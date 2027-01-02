//! §7.11 handle-only execution. The sandbox owns confinement; the custodian owns credential
//! placement; the SDK owns authority and journal-before-call. This assembler sees no value.
use crate::{Result, delegates::Live, ops::DispatchContext};
use rtk_api::{OperationId, dto::RunRequest};
use rtk_types::Outcome;
use serde_json::Value;
use std::sync::Arc;

/// Run a tool with a secret, for the caller itself or for its local delegate `behalf` (§12.5).
pub(crate) async fn run(
    input: RunRequest,
    context: Arc<DispatchContext>,
    behalf: Option<Arc<Live>>,
) -> Result<Value> {
    #[cfg(all(any(unix, windows), feature = "egress-proxy"))]
    {
        use rtk_types::HasOutcome;
        match Box::pin(implementation::run(input, context, behalf)).await {
            Ok(reply) => Ok(reply),
            Err(error) => {
                crate::api::reported(OperationId::Run, error.outcome(), None, error.reason())
            }
        }
    }
    #[cfg(not(all(any(unix, windows), feature = "egress-proxy")))]
    {
        let _ = (input, behalf);
        context.endpoint()?;
        crate::api::reported(
            OperationId::Run,
            Outcome::CapabilityAbsent,
            None,
            Some("credential routing requires a build with the egress proxy"),
        )
    }
}

#[cfg(all(any(unix, windows), feature = "egress-proxy"))]
mod tool;

#[cfg(all(any(unix, windows), feature = "egress-proxy"))]
pub(crate) mod implementation {
    use super::{
        tool::{PROGRAMS, Tool},
        *,
    };
    use crate::Error;
    use crate::ops::domain;
    use crate::{
        provider_budget::{self, ProviderBudget},
        sandbox::{SandboxRequest, ToolBootstrap},
        secret_proxy::{ProxyConnection, ProxyEvent, ProxyRequest},
    };
    use rtk_api::dto::{SecretMount, SecretPlacement};
    use rtk_crypto::{KeyClass, OsRng, SigningKey};
    use rtk_custodian::protocol::{GateAnswer, GateCall, GateFacts, UseAnswer, UseCall};
    use rtk_env::log::{Step, note};
    use rtk_proto::{Signed, UseEffect, UseRequest, UseResult};
    use rtk_sdk::{
        CallResult, EffectPermit, EffectRunner, ExternalDeclaration, ExternalResponse,
        ExternalSystem, LookupAnswer,
    };
    use rtk_secrets::policy::{Destination, Parameter, UseClause, UseForm};
    use rtk_types::{DurationMs, EnforcementClass, HasOutcome, MraClass, RequestId, UseClass};
    use std::{
        collections::{BTreeMap, BTreeSet},
        sync::{
            Mutex, PoisonError,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        time::Duration,
    };
    const WAIT: Duration = Duration::from_secs(30);
    /// The mount destination of a secret's veiled uses (`--secret VAR=<handle>@veiled`).
    const VEILED: &str = "veiled";

    fn random_id() -> RequestId {
        let mut bytes = [0; 16];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        RequestId::from_bytes(bytes)
    }
    fn approval_deadline(
        now: rtk_types::Timestamp,
        expires: rtk_types::Timestamp,
    ) -> rtk_types::Timestamp {
        // The sequencer can date the request ahead of this clock (§3.9).
        now.saturating_add(DurationMs::from_mins(15))
            .saturating_add(rtk_types::defaults::CLOCK_LEAD)
            .min(expires)
    }

    /// The requests that a run of this process is waiting for an approval of, or using. A tool
    /// cannot supply the request ID on a new invocation, so the endpoint keeps each request that
    /// was asked for and not claimed (`bound::keep_asked`), and a repeated run takes it up where no
    /// other run holds it.
    #[derive(Clone, Default)]
    pub(crate) struct PendingApprovals(Arc<Mutex<BTreeSet<RequestId>>>);

    impl PendingApprovals {
        fn hold(&self, id: RequestId) -> Option<HeldApproval> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id)
                .then(|| HeldApproval {
                    all: self.clone(),
                    id,
                })
        }

        /// A request that is kept for `purpose` and that nobody holds.
        async fn take(
            &self,
            endpoint: &rtk_sdk::Endpoint,
            purpose: [u8; 32],
        ) -> Result<Option<(HeldApproval, rtk_types::Timestamp)>> {
            use rtk_sdk::secret_driver::bound::asked;
            for (id, deadline) in asked(endpoint, purpose).await.map_err(domain)? {
                let Some(held) = self.hold(id) else {
                    continue;
                };
                // Whoever held it a moment ago may have claimed it.
                let kept = asked(endpoint, purpose).await.map_err(domain)?;
                if kept.iter().any(|(kept, _)| *kept == id) {
                    return Ok(Some((held, deadline)));
                }
            }
            Ok(None)
        }
    }

    struct HeldApproval {
        all: PendingApprovals,
        id: RequestId,
    }
    impl Drop for HeldApproval {
        fn drop(&mut self) {
            self.all
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.id);
        }
    }

    #[test]
    fn intercepted_approval_outlives_the_tool_wait() {
        let now = rtk_types::Timestamp::from_millis(1_700_000_000_000);
        let expires = now.saturating_add(DurationMs::from_mins(20));
        let after_wait = now
            .saturating_add(rtk_types::defaults::CLOCK_LEAD)
            .saturating_add(DurationMs::from_secs(31));
        assert!(approval_deadline(now, expires) > after_wait);
        assert_eq!(approval_deadline(now, after_wait), after_wait);

        let pending = PendingApprovals::default();
        let first = random_id();
        let held = pending.hold(first).unwrap();
        assert!(pending.hold(first).is_none(), "one run at a time");
        assert!(pending.hold(random_id()).is_some());
        drop(held);
        assert!(pending.hold(first).is_some());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    struct Binding {
        approvals: PendingApprovals,
        caller: Option<rtk_ipc::TokenId>,
        invocation: [u8; 32],
        endpoint: rtk_sdk::Endpoint,
        peer: crate::custody::CustodianPeer,
        policy_keys: Arc<rtk_crypto::FileKeyStore>,
        principal: rtk_types::PrincipalId,
        record: crate::secret_state::Usable,
        /// The caller and endpoint whose authority is rechecked at guest readiness.
        context: Arc<DispatchContext>,
        /// The revoked principals and devices among those the secret descends from.
        revoked: Vec<Vec<u8>>,
        /// The mounted clauses: the mount's own, or every allowed operation of a typed mount's
        /// adapter. A request names one of them.
        clauses: Vec<UseClause>,
        key: SigningKey,
        attestation: Vec<u8>,
        parameters: BTreeMap<String, Parameter>,
        enforcement: EnforcementClass,
        /// The run's monetary ledger, for a provider adapter's calls (§14.3).
        budget: Option<rtk_delivery::BudgetId>,
        /// The delegate the tool runs for.
        behalf: Option<Arc<Live>>,
        /// Whether a use was permitted and the custodian did not refuse it: it may have happened.
        begun: Arc<AtomicBool>,
        /// Whether that was so of a use before the latest one.
        used: Arc<AtomicBool>,
        steps: Arc<RunSteps>,
    }

    /// The run's one request, whose steps are its uses (§10.3), and what is still to be recorded of
    /// them. The tool never waits for that.
    struct RunSteps {
        client: Arc<rtk_sdk::BrokerClient>,
        current: tokio::sync::Mutex<Option<Arc<rtk_sdk::Steps>>>,
        /// A run that is cancelled leaves them behind: they go on by themselves.
        settling: Mutex<Vec<tokio::task::JoinHandle<()>>>,
        /// The uses whose end is not recorded.
        open: Arc<AtomicU64>,
    }
    impl RunSteps {
        fn new(client: Arc<rtk_sdk::BrokerClient>) -> Arc<Self> {
            Arc::new(Self {
                client,
                current: Default::default(),
                settling: Default::default(),
                open: Default::default(),
            })
        }
        /// Record in the background how a step ended, after the custodian's ledger entries for it.
        fn settle(
            &self,
            binding: &Binding,
            steps: Arc<rtk_sdk::Steps>,
            mut step: rtk_sdk::Unsettled,
            ledgers: Vec<Signed<rtk_custodian::UseLedgerEntry>>,
        ) {
            let (client, endpoint) = (self.client.clone(), binding.endpoint.clone());
            let space = binding.record.space;
            let open = self.open.clone();
            open.fetch_add(1, Ordering::SeqCst);
            let task = tokio::spawn(async move {
                let mut accounted = true;
                for ledger in ledgers {
                    if crate::ops::secret::post_ledger(&endpoint, &client, space, &ledger)
                        .await
                        .is_err()
                    {
                        accounted = false;
                        step.in_doubt();
                    }
                }
                match steps.settle(&client, step).await {
                    Ok(()) if accounted => {
                        open.fetch_sub(1, Ordering::SeqCst);
                    }
                    Ok(()) => note!(
                        Warn,
                        Step::Tool,
                        "a use of a secret could not be entered in the ledger; it is recorded as unknown",
                        outcome = Outcome::OutcomeUnknown { reason: None }
                    ),
                    Err(error) => note!(
                        Warn,
                        Step::Tool,
                        "how a use of a secret ended could not be recorded; it stays unknown",
                        outcome = error.outcome()
                    ),
                }
            });
            let mut settling = self.settling.lock().unwrap_or_else(PoisonError::into_inner);
            settling.retain(|task| !task.is_finished());
            settling.push(task);
        }
        /// Close a request that gets no further use.
        fn retire(&self, steps: Arc<rtk_sdk::Steps>) {
            let task = tokio::spawn(async move { close(&steps).await });
            self.settling
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(task);
        }
        /// Wait until every use is recorded, then close the request. Whether all were.
        async fn finish(&self) -> bool {
            let settling =
                std::mem::take(&mut *self.settling.lock().unwrap_or_else(PoisonError::into_inner));
            for task in settling {
                // One that broke off is still counted as open.
                let _ = task.await;
            }
            if let Some(steps) = self.current.lock().await.take() {
                close(&steps).await;
            }
            self.open.load(Ordering::SeqCst) == 0
        }
    }
    impl Drop for RunSteps {
        fn drop(&mut self) {
            // The run was cancelled, or it failed before its end.
            if let Some(steps) = self.current.get_mut().take()
                && let Ok(runtime) = tokio::runtime::Handle::try_current()
            {
                runtime.spawn(async move { close(&steps).await });
            }
        }
    }
    impl Binding {
        /// The tool made a new request, so every use before it has ended: what
        /// ends the run from here on is said of this request, not of one before it.
        fn next_request(&self) {
            if self.begun.swap(false, Ordering::SeqCst) {
                self.used.store(true, Ordering::SeqCst);
            }
        }
        /// The custodian did not release the output of a tool whose last request was a use it
        /// performed. That is no refusal: whoever reads one runs the tool again (§10.2).
        fn withheld(&self, outcome: Outcome) -> Error {
            if outcome != Outcome::PolicyInputStale {
                return Error::refused(outcome, "tool output");
            }
            let error = self.peer.refusal(outcome);
            let why = error.reason().unwrap_or("its evidence is not current");
            Error::Explained {
                outcome: Outcome::OutcomeUnknown { reason: None },
                reason: format!(
                    "the secret was used, and running the tool again uses it again. The tool's output was withheld afterwards: {why}"
                ),
            }
        }
        /// The delegate's authority for the request `id`, if the tool runs for one.
        async fn delegate(&self, id: RequestId) -> Result<Option<rtk_sdk::DelegatedEndpoint>> {
            match &self.behalf {
                Some(live) => crate::ops::delegate::using(live, self.record.policy.handle, id)
                    .await
                    .map(Some),
                None => Ok(None),
            }
        }
        /// The mounted clause a request names.
        fn clause(&self, use_name: &str) -> Result<&UseClause> {
            self.clauses
                .iter()
                .find(|clause| clause.name == use_name)
                .ok_or_else(|| {
                    Error::refused(
                        Outcome::SecretUseDenied {
                            reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
                        },
                        "the use is not mounted",
                    )
                })
        }
        /// A passport for one use of the mounted clause `use_name`: the mount's fixed
        /// parameters, or a typed use's own, and the digest of the content that stays in custody.
        async fn call(
            &self,
            request: RequestId,
            effect: UseEffect,
            use_name: &str,
            typed: Option<&BTreeMap<String, Parameter>>,
            content_digest: Option<[u8; 32]>,
            model_reservation: Option<rtk_custodian::ModelReservation>,
        ) -> Result<UseCall> {
            let clause = self.clause(use_name)?;
            if let Some(live) = &self.behalf {
                live.require_active()?;
            }
            crate::secret_state::require_not_ended(
                &self.context.state_dir,
                self.record.policy.handle,
            )?;
            crate::bound_use::require_path(
                &self.endpoint,
                self.record.space,
                clause,
                self.record.policy.budget.mode,
                self.enforcement,
            )
            .await?;
            let state = self
                .endpoint
                .secret_use_state(self.record.gift)
                .await
                .map_err(domain)?;
            state.require().map_err(domain)?;
            let longest = self
                .endpoint
                .security_bounds()
                .await
                .map_err(domain)?
                .longest_token(true);
            let mut nonce = [0; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
            let mut parameters = self.signed_parameters(typed, content_digest);
            // A provider call names the reservation its maximum is held under (§14.3).
            if let Some(reservation) = &model_reservation {
                parameters.insert(
                    "reservation_sha256".to_owned(),
                    Parameter::Text(reservation.digest().map_err(domain)?),
                );
            }
            let passport = Signed::sign(
                UseRequest {
                    handle: self.record.policy.handle,
                    use_name: clause.name.clone(),
                    parameters: rtk_codec::to_vec(&parameters).map_err(domain)?,
                    space: self.record.space,
                    request_id: request,
                    effect,
                    clause: clause.name.clone(),
                    nonce,
                    cell_key: self.key.verifying_key(),
                    attestation: self.attestation.clone(),
                    on_behalf_of: self.behalf.as_ref().map(|live| live.delegate.principal),
                },
                &self.key,
            )
            .map_err(domain)?;
            let attempt = self
                .endpoint
                .attempt_proof(&passport.statement)
                .await
                .map_err(domain)?;
            let token = self.record.credential(
                &self.policy_keys,
                self.principal,
                self.key.verifying_key().to_bytes(),
                self.endpoint.now(),
                longest,
            )?;
            Ok(UseCall {
                passport,
                token,
                facts: GateFacts {
                    model_reservation,
                    caller_is_agent: state.caller_is_agent,
                    enforcement: self.enforcement,
                    authority_allowed: state.authority_allowed,
                    approvals_satisfied: state.approvals_satisfied,
                    andon_clear: state.andon_clear,
                    revoked: [state.revoked, self.revoked.clone()].concat(),
                    revocation_as_of: state.revocation_as_of,
                    grant: self.record.grant(&clause.name).cloned(),
                    confirmed: None,
                },
                // The content stays with the custodian's session, which adds it in custody.
                content: None,
                register: None,
                attempt,
                taken_in: None,
            })
        }
        /// What a use of the mounted secret signs, but for a provider call's reservation.
        fn signed_parameters(
            &self,
            typed: Option<&BTreeMap<String, Parameter>>,
            content_digest: Option<[u8; 32]>,
        ) -> BTreeMap<String, Parameter> {
            let mut parameters = typed.unwrap_or(&self.parameters).clone();
            if let Some(digest) = &content_digest {
                parameters.insert("content_sha256".to_owned(), Parameter::Text(hex(digest)));
            }
            parameters
        }
        /// The provider operation the use is, if a provider is paid for it.
        fn provider_use(
            &self,
            use_name: &str,
        ) -> Result<Option<(&str, &'static rtk_custodian::adapter::OperationManifest)>> {
            let UseForm::Bound {
                adapter, operation, ..
            } = &self.clause(use_name)?.form
            else {
                return Ok(None);
            };
            Ok(rtk_custodian::adapter::built(adapter)
                .and_then(|manifest| manifest.operation(operation).ok())
                .filter(|operation| provider_budget::charges(operation))
                .map(|operation| (adapter.as_str(), operation)))
        }
        /// The reservation a provider adapter's call is admitted under (§14.3), if it is one.
        async fn provider_budget(
            &self,
            system: &ProxyEffect<'_>,
            request: RequestId,
        ) -> Result<Option<ProviderBudget>> {
            let Some((adapter, operation)) = self.provider_use(&system.use_name)? else {
                return Ok(None);
            };
            let ledger = self.budget.ok_or_else(|| {
                Error::refused(
                    Outcome::BudgetDenied,
                    "a provider call reserves against the run's budget ledger",
                )
            })?;
            ProviderBudget::reserve(
                &self.endpoint,
                ledger,
                self.record.space,
                request,
                adapter,
                operation,
                system.parameters.as_ref(),
            )
            .await
            .map(Some)
        }
        async fn ledger(&self, ledger: Signed<rtk_custodian::UseLedgerEntry>) -> Result<()> {
            let runtime = self.context.endpoint()?;
            crate::secret_reception::tell_use(&runtime, self.record.space, &ledger).await
        }
        /// §7.11 `sequenced`: before a use, win the next slot of the creating space's spend
        /// register (§6.13). The custodian runs the use's every check, signs its reservation and
        /// decides the winner from its own verified replay of the space; this endpoint only
        /// carries the sealed write and the space's messages, and the broker learns nothing.
        /// `Some` is the custodian's refusal of the use; a sequencer this endpoint cannot reach
        /// is `secret-budget-unreachable`, and no free slot `secret-budget-exhausted`.
        async fn reserve(
            &self,
            call: &UseCall,
            proxy: &ProxyConnection,
            client: &rtk_sdk::BrokerClient,
        ) -> Result<Option<UseAnswer>> {
            // The preflight runs in the custodian's session, which alone holds the request.
            match proxy.preflight(call.clone()).await? {
                // This use's winner, or its bound attempt, is already held in custody.
                None => return Ok(None),
                Some(answer) if answer.reserve.is_none() => return Ok(Some(answer)),
                Some(_) => {}
            }
            crate::secret_register::win(
                &self.endpoint,
                client,
                &self.peer,
                self.record.space,
                &call.passport,
            )
            .await
            .map(|()| None)
        }
    }
    struct ProxyEffect<'a> {
        binding: &'a Binding,
        proxy: ProxyConnection,
        /// The mounted clause the request is for.
        use_name: String,
        /// SHA-256 of the use's content, which stays in custody.
        content_digest: Option<[u8; 32]>,
        /// A typed use's parameters.
        parameters: Option<BTreeMap<String, Parameter>>,
        /// The journaled request's arguments: the approval digest, and a typed use's parameters.
        arguments: Vec<u8>,
        /// The request changes who may do what: a person has to confirm it, and only then is
        /// `confirmed` set.
        change: Option<Box<rtk_custodian::protocol::AuthorityChange>>,
        confirmed: Mutex<Option<Box<rtk_custodian::change::ChangeApproval>>>,
        target: String,
        client: &'a rtk_sdk::BrokerClient,
        /// The proxy's pending request has its one decision: a permit or a refusal.
        decided: AtomicBool,
        /// Why the gate refused a use it never sent: the typed outcome and its reason.
        refused: Mutex<Option<(Outcome, &'static str)>>,
        /// A provider call's reservation, made once its request is sequenced.
        provider: Mutex<Option<ProviderBudget>>,
        /// As a step of the run's request, a use leaves the custodian's ledger entries here: they
        /// are sent once the tool has its answer.
        step: AtomicBool,
        ledgers: Mutex<Vec<Signed<rtk_custodian::UseLedgerEntry>>>,
    }
    impl ExternalSystem for ProxyEffect<'_> {
        fn declaration(&self) -> ExternalDeclaration {
            ExternalDeclaration {
                durable_external_keys: false,
                external_lookup: false,
                external_retention: DurationMs::ZERO,
                duplicate_tolerant: false,
            }
        }
        fn target(&self) -> &str {
            &self.target
        }
        async fn uses(
            &self,
            _: Option<rtk_proto::LedgerId>,
            _: &str,
            _: &[u8],
        ) -> Option<[u8; 32]> {
            rtk_sdk::secret_driver::bound::uses(
                self.binding.record.policy.handle,
                &self.use_name,
                &self
                    .binding
                    .signed_parameters(self.parameters.as_ref(), self.content_digest),
            )
        }
        async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
            if op != "secret.use"
                || args != self.arguments
                || permit.space != self.binding.record.space
            {
                return CallResult::NotSent;
            }
            // A provider call carries its reservation, bound to this attempt's external key
            // and the conversation's digest, and is marked started before the custodian may
            // call the provider (§14.3).
            let provider = self
                .provider
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .cloned();
            let model_reservation = match &provider {
                Some(budget) => match budget.bound(permit, self.content_digest) {
                    Ok(model) => Some((budget.ledger, model)),
                    Err(error) => return self.not_sent(error).await,
                },
                None => None,
            };
            // A provider call is marked started only just before the custodian may call the
            // provider; every way out settles it (§14.3, spec 12 §4.3).
            let (result, answer, started) = self.send_use(permit, model_reservation).await;
            if let Some(budget) = provider {
                let usage = match &answer {
                    Some(UseAnswer {
                        result: UseResult::Done { output, .. },
                        ..
                    }) => serde_json::from_slice(output)
                        .ok()
                        .and_then(|output| provider_budget::usage(&output)),
                    Some(UseAnswer {
                        result: UseResult::Refused(_),
                        before_call: true,
                        ..
                    }) => Some((0, 0)),
                    _ => None,
                };
                provider_budget::settle(
                    &self.binding.endpoint,
                    budget.ledger,
                    permit.request,
                    started,
                    usage,
                )
                .await;
            }
            result
        }
        async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
            LookupAnswer::Unknown
        }
    }
    /// What is posted of the custodian's answer, for the other devices of whoever ran the tool: how
    /// the use ended. What it returned goes to the tool alone (§7.11 steps 7-8), and nothing
    /// derived from it here. The creator and recipients read the use ledger.
    fn receipt(answer: &UseAnswer) -> Vec<u8> {
        let mut receipt = answer.clone();
        if let UseResult::Done { output, .. } = &mut receipt.result {
            output.clear();
        }
        rtk_codec::to_vec(&receipt).unwrap_or_default()
    }
    impl ProxyEffect<'_> {
        /// Ask the custodian to perform the use and publish its use ledger. Returns the effect's
        /// result and the custodian's answer, when one arrived.
        /// Whether a provider call was marked started comes back too: until then, the provider
        /// cannot have been called.
        async fn send_use(
            &self,
            permit: &EffectPermit,
            model_reservation: Option<(rtk_delivery::BudgetId, rtk_custodian::ModelReservation)>,
        ) -> (CallResult, Option<UseAnswer>, bool) {
            let (ledger, model_reservation) = match model_reservation {
                Some((ledger, model)) => (Some(ledger), Some(model)),
                None => (None, None),
            };
            let call = match self
                .binding
                .call(
                    permit.request,
                    permit.custodian_effect(),
                    &self.use_name,
                    self.parameters.as_ref(),
                    self.content_digest,
                    model_reservation,
                )
                .await
            {
                Ok(mut call) => {
                    call.facts.confirmed = self
                        .confirmed
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    call
                }
                Err(error) => return (self.not_sent(error).await, None, false),
            };
            // A sequenced use wins its slot before the tool's pending request gets its one
            // decision: the custodian's use, or this refusal.
            if self.binding.record.policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced
            {
                match self.binding.reserve(&call, &self.proxy, self.client).await {
                    Ok(None) => {}
                    Ok(Some(answer)) => {
                        let refusal = answer.clone();
                        return (self.refused_use(answer).await, Some(refusal), false);
                    }
                    Err(error) => return (self.not_sent(error).await, None, false),
                }
            }
            if let Some(ledger) = ledger
                && let Err(error) = self
                    .binding
                    .endpoint
                    .begin_provider_usage(ledger, permit.request)
                    .await
            {
                return (self.not_sent(domain(error)).await, None, false);
            }
            let started = ledger.is_some();
            self.decided.store(true, Ordering::SeqCst);
            self.binding.begun.store(true, Ordering::SeqCst);
            let work = self.proxy.authorize(call, None);
            let answer = match ledger {
                Some(ledger) => {
                    provider_budget::watch(
                        &self.binding.endpoint,
                        ledger,
                        permit,
                        &self.binding.peer,
                        work,
                    )
                    .await
                }
                None => work.await,
            };
            let answer = match answer {
                Ok(answer) if rtk_env::failpoint!("secret.use.after_answer").is_ok() => answer,
                // The custodian's reply was lost: whether it reached the provider is unknown.
                _ => {
                    return (
                        CallResult::Ambiguous(ExternalResponse {
                            status: None,
                            body: Vec::new(),
                        }),
                        None,
                        started,
                    );
                }
            };
            if let Some(ledger) = answer.ledger.clone()
                && self.ledger(ledger).await.is_err()
            {
                return (
                    CallResult::Ambiguous(ExternalResponse {
                        status: None,
                        body: Vec::new(),
                    }),
                    Some(answer),
                    started,
                );
            }
            let response = ExternalResponse {
                status: None,
                body: receipt(&answer),
            };
            let result = match answer.result {
                UseResult::Done { .. } => CallResult::Done(response),
                _ if answer.in_doubt() => CallResult::Ambiguous(response),
                _ => {
                    self.binding.begun.store(false, Ordering::SeqCst);
                    CallResult::Refused(response)
                }
            };
            (result, Some(answer), started)
        }
        async fn ledger(&self, entry: Signed<rtk_custodian::UseLedgerEntry>) -> Result<()> {
            if self.step.load(Ordering::SeqCst) {
                let mut kept = self.ledgers.lock().unwrap_or_else(PoisonError::into_inner);
                kept.push(entry);
                return Ok(());
            }
            self.binding.ledger(entry).await
        }
        /// The gate refuses a use it never sent; the run reports this typed outcome.
        async fn not_sent(&self, error: Error) -> CallResult {
            self.decided.store(true, Ordering::SeqCst);
            let _ = self.proxy.refuse(error.outcome()).await;
            *self.refused.lock().unwrap_or_else(PoisonError::into_inner) = Some((
                error.outcome(),
                error.context().unwrap_or("secret effect gate"),
            ));
            CallResult::NotSent
        }
        /// Why the gate never sent the use, if it refused.
        fn not_sent_because(&self) -> Option<Error> {
            self.refused
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .map(|(outcome, reason)| Error::refused(outcome, reason))
        }
        /// The custodian refused the use before performing it, and recorded why.
        async fn refused_use(&self, answer: UseAnswer) -> CallResult {
            self.decided.store(true, Ordering::SeqCst);
            let outcome = match &answer.result {
                UseResult::Refused(outcome) => outcome.clone(),
                UseResult::Done { .. } => Outcome::Malformed,
            };
            let _ = self.proxy.refuse(outcome).await;
            let response = ExternalResponse {
                status: None,
                body: receipt(&answer),
            };
            if let Some(ledger) = answer.ledger
                && self.ledger(ledger).await.is_err()
            {
                return CallResult::Ambiguous(response);
            }
            CallResult::Refused(response)
        }
    }

    /// One intercepted request or typed use of a confined run: journal it, ask the custodian
    /// through the proxy and return the custodian's typed outcome. The proxy gets exactly one
    /// decision for the request: the custodian's answer once the use was permitted, otherwise
    /// this refusal.
    async fn execute_request(
        binding: &Binding,
        proxy: ProxyConnection,
        request: crate::secret_proxy::ProxyUse,
        client: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        binding.next_request();
        // The gate's own check: only a mounted clause is ever authorized.
        let clause = match binding.clause(&request.use_name) {
            Ok(clause) => clause,
            Err(error) => {
                let _ = proxy.refuse(error.outcome()).await;
                return Err(error);
            }
        };
        if clause.effect == rtk_types::EffectClass::E1 {
            return Box::pin(execute_internal(binding, proxy, request, client)).await;
        }
        // §7.11 step 4: both forms commit to the mounted handle and clause.
        // Only a typed operation has parameters. Content stays behind its digest.
        let arguments = rtk_codec::to_vec(&(
            binding.record.policy.handle,
            &request.use_name,
            &request.parameters,
            request.approval_digest,
        ))
        .map_err(domain)?;
        let system = ProxyEffect {
            binding,
            proxy: proxy.clone(),
            use_name: request.use_name.clone(),
            content_digest: request.content_digest,
            parameters: request.parameters,
            arguments: arguments.clone(),
            change: request.change,
            confirmed: Mutex::new(None),
            target: request.origin,
            client,
            decided: AtomicBool::new(false),
            refused: Mutex::new(None),
            provider: Mutex::new(None),
            step: AtomicBool::new(false),
            ledgers: Mutex::default(),
        };
        let result = match Box::pin(step_of(binding, &system, &arguments)).await {
            Some(result) => result,
            None => Box::pin(perform_request(binding, &system, arguments, client)).await,
        };
        if let Err(error) = &result
            && !system.decided.load(Ordering::SeqCst)
        {
            let _ = proxy.refuse(error.outcome()).await;
        }
        result
    }

    /// A typed E1 use: no external effect to journal (§7.11 step 4). The gate checks the
    /// caller's current authority, wins a sequenced slot first, and gives the pending request its
    /// one decision; the custodian records the use in the use ledger.
    async fn execute_internal(
        binding: &Binding,
        proxy: ProxyConnection,
        request: crate::secret_proxy::ProxyUse,
        client: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        let decided = AtomicBool::new(false);
        let result = async {
            let endpoint = binding.context.endpoint()?;
            let read = async {
                client.refresh_use_authority().await.map_err(|error| {
                    crate::endpoint::assembly(error, "secret use authority refresh")
                })
            };
            crate::secret_reception::read_for_use(
                &endpoint,
                binding.record.policy.budget.mode,
                rtk_types::EffectClass::E1,
                read,
            )
            .await?;
            let call = binding
                .call(
                    random_id(),
                    UseEffect::Internal,
                    &request.use_name,
                    request.parameters.as_ref(),
                    request.content_digest,
                    None,
                )
                .await?;
            let answer = match binding.record.policy.budget.mode {
                rtk_secrets::budget::BudgetMode::Sequenced => {
                    binding.reserve(&call, &proxy, client).await?
                }
                _ => None,
            };
            decided.store(true, Ordering::SeqCst);
            let answer = match answer {
                // The custodian refused before performing anything.
                Some(answer) => {
                    let outcome = match &answer.result {
                        UseResult::Refused(outcome) => outcome.clone(),
                        UseResult::Done { .. } => Outcome::Malformed,
                    };
                    proxy.refuse(outcome).await?;
                    answer
                }
                None => {
                    binding.begun.store(true, Ordering::SeqCst);
                    let gate = binding
                        .clause(&request.use_name)?
                        .form
                        .is_veiled()
                        .then_some(crate::custody::control::Gate {
                            context: &binding.context,
                            record: &binding.record,
                            name: &request.use_name,
                            enforcement: binding.enforcement,
                            behalf: binding.behalf.as_deref(),
                        });
                    let answer = proxy.authorize(call, gate).await?;
                    let refused = matches!(answer.result, UseResult::Refused(_));
                    if refused && !answer.in_doubt() {
                        binding.begun.store(false, Ordering::SeqCst);
                    }
                    answer
                }
            };
            if let Some(ledger) = answer.ledger.clone() {
                binding.ledger(ledger).await?;
            }
            match answer.result {
                UseResult::Done { .. } => Ok(()),
                UseResult::Refused(outcome) => Err(binding.peer.refusal(outcome)),
            }
        }
        .await;
        if let Err(error) = &result
            && !decided.load(Ordering::SeqCst)
        {
            let _ = proxy.refuse(error.outcome()).await;
        }
        result
    }

    /// Make one use as a step of the run's request (§10.3): of what comes before the call, only the
    /// attempt's append waits for the broker. None where the use needs a request of its own, and
    /// where no step began: then that request says why, or succeeds.
    async fn step_of(
        binding: &Binding,
        system: &ProxyEffect<'_>,
        arguments: &[u8],
    ) -> Option<Result<()>> {
        let steps = match run_steps(binding, system).await {
            Ok(steps) => steps?,
            Err(error) => {
                note!(
                    Info,
                    Step::Tool,
                    "the run has no request for its uses; this one asks for itself",
                    outcome = error.outcome()
                );
                return None;
            }
        };
        system.step.store(true, Ordering::SeqCst);
        let step = steps.step(&binding.steps.client, arguments, system).await;
        system.step.store(false, Ordering::SeqCst);
        let Some(unsettled) = step.unsettled else {
            // Nothing of it is in the journal. The next use asks for a new request.
            if let Some(steps) = binding.steps.current.lock().await.take() {
                binding.steps.retire(steps);
            }
            return None;
        };
        let ledgers = std::mem::take(
            &mut *system
                .ledgers
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        binding.steps.settle(binding, steps, unsettled, ledgers);
        Some(match step.result {
            Ok(CallResult::Done(_)) => Ok(()),
            Ok(CallResult::Refused(response)) => Err(refused_answer(binding, &response.body)),
            Ok(CallResult::Ambiguous(_)) => Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "secret effect outcome",
            )),
            Ok(CallResult::NotSent) => Err(system.not_sent_because().unwrap_or_else(|| {
                Error::refused(Outcome::TargetUnavailable, "secret effect gate")
            })),
            Err(error) => Err(Error::refused(error.outcome(), "secret effect journal")),
        })
    }

    /// The run's claimed request, asked for with its first use and again when its claim runs out.
    /// None for a use that is approved, or paid for, by itself.
    async fn run_steps(
        binding: &Binding,
        system: &ProxyEffect<'_>,
    ) -> Result<Option<Arc<rtk_sdk::Steps>>> {
        let space = binding.record.space;
        if system.change.is_some()
            || binding.provider_use(&system.use_name)?.is_some()
            || rtk_sdk::secret_driver::bound::asks_approval(&binding.endpoint, space)
                .await
                .map_err(domain)?
        {
            return Ok(None);
        }
        let client = &binding.steps.client;
        let mut current = binding.steps.current.lock().await;
        let now = binding.endpoint.now();
        if let Some(steps) = current.as_ref().filter(|steps| steps.usable(now)) {
            if let Some(live) = &binding.behalf {
                // The delegate's own authority, as for a request of its own.
                let handle = binding.record.policy.handle;
                crate::ops::delegate::using(live, handle, steps.request()).await?;
            }
            return Ok(Some(steps.clone()));
        }
        client
            .refresh_use_authority()
            .await
            .map_err(|error| crate::endpoint::assembly(error, "secret effect authority refresh"))?;
        let id = random_id();
        // It names the run where a use names itself, so no executor takes it for a use.
        let content = rtk_codec::to_vec(&(
            binding.record.policy.handle,
            "run",
            &None::<BTreeMap<String, Parameter>>,
            Some(binding.invocation),
        ))
        .map_err(domain)?;
        let intent =
            rtk_proto::tagged_digest("ratatoskr.daemon.run-request/1", &(binding.invocation, id))
                .map_err(domain)?;
        let delegate = binding.delegate(id).await?;
        ask(binding, id, delegate, content, intent, client).await?;
        let runner = EffectRunner::new(binding.endpoint.clone());
        runner
            .claim(client, space, id, rtk_types::Generation(1))
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect claim"))?;
        let steps = Arc::new(runner.steps(space, id).await.map_err(domain)?);
        if let Some(old) = current.replace(steps.clone()) {
            binding.steps.retire(old);
        }
        Ok(Some(steps))
    }

    /// Close a run's request. Its lease and its deadline end it otherwise.
    async fn close(steps: &rtk_sdk::Steps) {
        if let Err(error) = steps.finish().await {
            note!(
                Debug,
                Step::Tool,
                "run request not closed; its lease ends it",
                outcome = error.outcome()
            );
        }
    }

    /// The custodian's definite refusal (budget, rate, policy, revocation, expiry), in the PRD's
    /// exact words.
    fn refused_answer(binding: &Binding, body: &[u8]) -> Error {
        match rtk_codec::from_slice::<UseAnswer>(body).map(|answer| answer.result) {
            Ok(UseResult::Refused(outcome)) => binding.peer.refusal(outcome),
            _ => Error::malformed("secret effect answer"),
        }
    }

    /// Send the request `id` for `content`, and wait until it is sequenced.
    async fn ask(
        binding: &Binding,
        id: RequestId,
        delegate: Option<rtk_sdk::DelegatedEndpoint>,
        content: Vec<u8>,
        intent: [u8; 32],
        client: &rtk_sdk::BrokerClient,
    ) -> Result<rtk_types::Timestamp> {
        let position = binding
            .endpoint
            .space_position(binding.record.space)
            .await
            .map_err(domain)?;
        let mut deadline = approval_deadline(binding.endpoint.now(), binding.record.policy.expires);
        let mut thread = position.main_thread;
        if let Some(live) = &binding.behalf {
            deadline = deadline.min(live.delegate.scope.expires);
            thread = live.journal_thread(thread);
        }
        let outbox = rtk_sdk::secret_driver::bound::submit(
            &binding.endpoint,
            binding.principal,
            delegate,
            binding.record.space,
            thread,
            id,
            deadline,
            content,
            intent,
        )
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?;
        client
            .wait_accepted(outbox, WAIT)
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request acceptance"))?;
        Ok(deadline)
    }

    /// Wait until a person confirmed the change `system` makes, if it makes one.
    async fn confirm_change(
        binding: &Binding,
        system: &ProxyEffect<'_>,
        client: &rtk_sdk::BrokerClient,
        id: RequestId,
        deadline: rtk_types::Timestamp,
    ) -> Result<()> {
        let Some(change) = &system.change else {
            return Ok(());
        };
        let policy = &binding.record.policy;
        let ask = rtk_sdk::SecretChangeAsk {
            handle: policy.handle,
            generation: policy.generation,
            creator: policy.creator,
            requester: binding.principal,
            on_behalf_of: binding.behalf.as_ref().map(|live| live.delegate.principal),
            origin: system.target.clone(),
            change: change.as_ref().clone(),
            request: id,
            expires: deadline,
        };
        let (person, mut yes) = loop {
            if let Some(live) = &binding.behalf {
                live.require_active()?;
            }
            if binding.endpoint.now() >= deadline {
                return Err(Error::refused(
                    Outcome::TimedOut,
                    "nobody confirmed the change in time",
                ));
            }
            match binding
                .endpoint
                .secret_change_approval(client, binding.record.space, ask.clone(), WAIT)
                .await
                .map_err(|error| {
                    Error::refused(
                        error.outcome(),
                        "this request changes who may do what, and a person has to confirm it",
                    )
                })? {
                Some(yes) => break yes,
                None => tokio::time::sleep(Duration::from_secs(1)).await,
            }
        };
        // The custodian checks the yes itself, and where it stands apart it takes nobody's word for
        // whose device gave it.
        let device = yes.confirmation.statement.device;
        if binding.peer.stands_apart()
            || yes.confirmation.statement.channel != rtk_proto::CeremonyChannel::SeparateDevice
        {
            let runtime = binding.context.endpoint()?;
            match crate::ops::secret::recipients::evidence(&runtime, person, device).await {
                Ok(evidence) => yes.evidence.push(evidence),
                // A custodian without a log may have the device admitted by its administrator.
                Err(error) => note!(
                    Warn,
                    Step::Custodian,
                    "no log evidence for the confirming device; the custodian decides without it",
                    device,
                    outcome = error.outcome()
                ),
            }
        }
        *system
            .confirmed
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Box::new(yes));
        Ok(())
    }

    /// Claim the request `id`, unless an earlier run that ended before its call claimed it and the
    /// claim stands.
    async fn claim_kept(
        binding: &Binding,
        runner: &EffectRunner,
        client: &rtk_sdk::BrokerClient,
        id: RequestId,
    ) -> rtk_sdk::Result<()> {
        let (space, endpoint) = (binding.record.space, &binding.endpoint);
        let held = endpoint
            .request_snapshot(space, id)
            .await?
            .ok_or(Outcome::NotAdmitted)?;
        if held.claim.is_some_and(|claim| claim.0 == endpoint.device())
            && held
                .claim_expires_at
                .is_some_and(|until| until > endpoint.now())
        {
            return Ok(());
        }
        let generation = held.last_generation.next().ok_or(Outcome::Fenced)?;
        runner.claim(client, space, id, generation).await
    }

    async fn perform_request(
        binding: &Binding,
        system: &ProxyEffect<'_>,
        content: Vec<u8>,
        client: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        client
            .refresh_use_authority()
            .await
            .map_err(|error| crate::endpoint::assembly(error, "secret effect authority refresh"))?;
        binding
            .endpoint
            .secret_gate_state(binding.record.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .map_err(|error| Error::refused(error.outcome(), "secret effect authority"))?;
        let intent = rtk_proto::tagged_digest(
            "ratatoskr.daemon.intercepted-use/1",
            &(binding.invocation, &system.target, &content),
        )
        .map_err(domain)?;
        let purpose = rtk_proto::tagged_digest(
            "ratatoskr.daemon.approval-purpose/1",
            &(binding.caller.map(rtk_ipc::TokenId::as_u64), intent),
        )
        .map_err(domain)?;
        let pending = binding.approvals.take(&binding.endpoint, purpose).await?;
        let kept = pending.is_some();
        let (held, pending) = match pending {
            Some((held, deadline)) => (held, Some(deadline)),
            None => (
                binding
                    .approvals
                    .hold(random_id())
                    .ok_or_else(|| Error::malformed("request identity"))?,
                None,
            ),
        };
        let id = held.id;
        // Refresh delegated authority on a retry too, before using the approval.
        let delegate = binding.delegate(id).await?;
        let deadline = if let Some(deadline) = pending {
            deadline
        } else {
            ask(binding, id, delegate, content, intent, client).await?
        };
        let asks = kept
            || system.change.is_some()
            || rtk_sdk::secret_driver::bound::asks_approval(
                &binding.endpoint,
                binding.record.space,
            )
            .await
            .map_err(domain)?;
        if asks && !kept {
            // Before the wait, which a cancelled run or a restart can cut short.
            rtk_sdk::secret_driver::bound::keep_asked(&binding.endpoint, purpose, id, deadline)
                .await
                .map_err(domain)?;
        }
        let approval = async {
            while !rtk_sdk::secret_driver::bound::approved(
                &binding.endpoint,
                client,
                binding.record.space,
                id,
            )
            .await
            .map_err(domain)?
            {
                if let Some(live) = &binding.behalf {
                    live.require_active()?;
                }
                if binding.endpoint.now() >= deadline {
                    return Err(Error::refused(
                        Outcome::TimedOut,
                        "secret approval deadline",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            confirm_change(binding, system, client, id, deadline).await
        };
        tokio::time::timeout(WAIT, approval).await.map_err(|_| {
            Error::refused(
                Outcome::TimedOut,
                "waiting for approval; repeat the same tool request after approval",
            )
        })??;
        if let Some(budget) = binding.provider_budget(system, id).await? {
            *system
                .provider
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(budget);
        }
        let runner = EffectRunner::new(binding.endpoint.clone());
        let ran = match claim_kept(binding, &runner, client, id).await {
            Ok(()) => Box::pin(runner.run(client, binding.record.space, id, system))
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret effect runner")),
            Err(error) => Err(Error::refused(error.outcome(), "secret effect claim")),
        };
        // While nothing of it can have happened, the same run may take it up again with the answer it
        // has. The journal says so of a run that a crash ended too.
        if asks && rtk_sdk::secret_driver::bound::begun(&runner, binding.record.space, id).await {
            rtk_sdk::secret_driver::bound::forget_asked(&binding.endpoint, purpose, id)
                .await
                .map_err(domain)?;
        }
        // A reservation the call never reached is released; a settled one stays as it is.
        let provider = system
            .provider
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|budget| budget.ledger);
        if let Some(ledger) = provider {
            provider_budget::cancel_unstarted(&binding.endpoint, ledger, id).await;
        }
        let outcome = match ran {
            Ok(outcome) => outcome,
            Err(error) => {
                // A use the gate refused before sending ends the attempt as not sent; the
                // caller learns the gate's typed refusal, not the runner's retry outcome.
                return Err(system.not_sent_because().unwrap_or(error));
            }
        };
        match outcome {
            // The tool has its answer from the custodian's session.
            rtk_sdk::EffectOutcome::Done { .. } => Ok(()),
            rtk_sdk::EffectOutcome::FailedDefinite {
                response,
                result: Some(_),
                ..
            } => Err(refused_answer(binding, &response.body)),
            rtk_sdk::EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
                Outcome::OutcomeUnknown { reason },
                "secret effect outcome",
            )),
            rtk_sdk::EffectOutcome::DoneWithoutAnswer { .. } => Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "the secret was used, and this run does not have the answer",
            )),
            rtk_sdk::EffectOutcome::FailedDefinite { result: None, .. }
            | rtk_sdk::EffectOutcome::Recovered { .. }
            | rtk_sdk::EffectOutcome::Abandoned => Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "secret effect ended without this run's call",
            )),
        }
    }

    pub(super) async fn run(
        input: RunRequest,
        context: Arc<DispatchContext>,
        behalf: Option<Arc<Live>>,
    ) -> Result<Value> {
        let endpoint = context.endpoint()?;
        if input.secrets.len() != 1 || input.command.is_empty() {
            return Err(Error::malformed(
                "one secret mount and a tool command are required",
            ));
        }
        let mount = &input.secrets[0];
        let budget = input
            .budget
            .as_ref()
            .map(|ledger| ledger.decode())
            .transpose()
            .map_err(|_| Error::malformed("budget ledger"))?;
        let principal = endpoint.principal();
        let record = crate::secret_state::Usable::load(
            &context.state_dir,
            mount.handle,
            principal,
            endpoint.endpoint(),
        )
        .await?;
        let (clauses, origin, parameters) = mount_clauses(&record.policy, &mount.destination)?;
        // Before anybody is asked to confirm a use that stays refused.
        crate::secret_state::require_bound(
            endpoint.enrolls_as(),
            clauses
                .iter()
                .all(|clause| matches!(clause.form, UseForm::Bound { .. })),
        )?;
        let Some(payload) = record.payload.clone() else {
            return crate::api::reported(
                OperationId::Run,
                Outcome::CeremonyRequired,
                record.proposal,
                Some("secret import activation"),
            );
        };
        let invocation = rtk_proto::tagged_digest(
            "ratatoskr.daemon.tool-invocation/1",
            &(
                principal,
                behalf.as_ref().map(|live| live.delegate.principal),
                record.space,
                record.policy.generation,
                &input,
            ),
        )
        .map_err(domain)?;
        let pass_through = |clause: &&UseClause| clause.class == UseClass::Mediated(MraClass::Mra4);
        let policy_keys = endpoint.policy_keys(false).await?;
        if !clauses
            .iter()
            .filter(pass_through)
            .all(|clause| record.grant(&clause.name).is_some())
        {
            return crate::custody::ungranted(OperationId::Run, record.proposal);
        }
        let peer = context
            .custodian
            .as_ref()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?
            .clone();
        // Decide on current authority: a restarted endpoint refreshes it before its first use.
        let client = endpoint.sequencer().await?;
        let read = async {
            client
                .refresh_secret_authority(record.space)
                .await
                .map_err(crate::secret_reception::feed_error)
        };
        // Each use decides again. A run starts without the server where one of them can go on.
        let least = clauses.iter().map(|clause| clause.effect).min();
        crate::secret_reception::read_for_use(
            &endpoint,
            record.policy.budget.mode,
            least.unwrap_or(rtk_types::EffectClass::E3),
            read,
        )
        .await?;
        endpoint
            .endpoint()
            .secret_gate_state(record.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .map_err(domain)?;
        if let Some(live) = &behalf {
            crate::ops::delegate::using(live, mount.handle, random_id()).await?;
        }
        crate::secret_ends::require_standing(&endpoint, record.gift).await?;
        let revoked = endpoint.revoked_among(record.sources.clone()).await?;
        let mut request = SandboxRequest::new(Tool::executable(&input.command[0])?);
        request.args = input.command[1..].to_vec();
        request.environment.insert("PATH".into(), PROGRAMS.into());
        request.environment.insert("LANG".into(), "C".into());
        // Validates the environment name and origin before any process is started.
        let sandbox = match &origin {
            Some(origin) => {
                crate::forms::PassThroughPlan::new(
                    mount.handle,
                    &format!("{}/", origin.as_str()),
                    &mount.environment_name,
                    request,
                )?
                .sandbox
            }
            None => {
                crate::forms::check_variable(&mount.environment_name)?;
                request
            }
        };
        let place = Place::of(&clauses[0], mount, origin.is_some())?;
        let (mut tool, report) = Tool::launch(&peer, sandbox).await?;
        report.require_s2()?;
        // The caller's floor: a run never starts below the enforcement class it asked for.
        if report.x.class < input.enforcement {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "requested enforcement class",
            ));
        }
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let expires = record.policy.expires.min(
            endpoint
                .endpoint()
                .now()
                .saturating_add(DurationMs::from_mins(15)),
        );
        let (cell, attestation) = peer
            .isolated_cell(
                tool.evidence()?,
                endpoint.principal(),
                key.verifying_key(),
                expires,
                clauses
                    .iter()
                    .filter(|clause| clause.charged)
                    .map(|clause| {
                        clause
                            .response_alphabet
                            .factor()
                            .next_power_of_two()
                            .ilog2()
                    })
                    .max()
                    .unwrap_or(0),
            )
            .await?;
        let run_id = random_id();
        let begun = Arc::new(AtomicBool::new(false));
        let used = Arc::new(AtomicBool::new(false));
        let steps = RunSteps::new(client.clone());
        let result = async {
            peer.accept_in_cell(payload, record.facts.clone(), cell).await?;
            crate::secret_reception::carry_feed(&endpoint,&peer,record.space,mount.handle, record.policy.carry_key.as_ref().map(|_| record.gift)).await?;
            crate::secret_state::note_held(&context.state_dir, mount.handle, record.policy.generation).await?;
            let binding = Binding { approvals: context.lifecycle.approvals.clone(), caller: context.caller.map(|caller| caller.token), invocation, endpoint: endpoint.endpoint().clone(), peer: peer.clone(), policy_keys, principal, record, context: context.clone(), revoked, clauses, key, attestation, parameters, enforcement: report.x.class, budget, behalf, begun: begun.clone(), used: used.clone(), steps: steps.clone() };
            // Recheck D4 in this cell. Only the creator publishes the grant.
            for clause in binding.clauses.iter().filter(pass_through) {
                let grant_call = binding.call(random_id(), UseEffect::Internal, &clause.name, None, None, None).await?;
                match peer.gate(GateCall::RecordGrant(Box::new(grant_call))).await? {
                    GateAnswer::Grant(_) => {},
                    GateAnswer::Refused(outcome) => return Err(peer.refusal(outcome)),
                    _ => return Err(Error::malformed("controller grant ledger")),
                }
            }
            // The session owns the tool's output socket: stdout and stderr reach this endpoint
            // only scrubbed by the custodian (§7.11 scrubbing, §17.5).
            let proxy = tool.open(&peer, ProxyRequest { on_behalf_of: binding.behalf.as_ref().map(|live| live.delegate.principal), handle: mount.handle, use_name: binding.clauses[0].name.clone(), cell_key: binding.key.verifying_key(), expires }).await?;
            let ca = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", data_encoding::BASE64.encode(&proxy.info.ca_der));
            let address = format!("http://{}", proxy.info.address);
            // A typed mount's variable names where the tool sends `secret.use`: its session's
            // own address. Otherwise it holds the session's placeholder.
            let mounted = match &origin {
                Some(_) => proxy.info.placeholder.clone(),
                None => format!("{address}{}", rtk_custodian::sidecar::TYPED_USE_PATH),
            };
            let mut files = BTreeMap::from([("rtk-proxy-ca.pem".into(), ca)]);
            let (variable, stdin) = place.hold(mounted, &mut files);
            let mut environment = BTreeMap::from([("PATH".into(), PROGRAMS.into()), ("LANG".into(), "C".into()), ("HTTPS_PROXY".into(), address.clone()), ("https_proxy".into(), address), ("CURL_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("SSL_CERT_FILE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("REQUESTS_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into())]);
            environment.extend(variable.map(|held| (mount.environment_name.clone(), held)));
            tool.release(&proxy, &ToolBootstrap { environment, files, input: stdin }).await?;
            let deadline = tokio::time::Instant::now() + proxy.info.request_deadline();
            let mut pending = next_event(proxy.clone());
            let ended = async {
                match &binding.behalf {
                    Some(live) => live.ended.cancelled().await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(ended);
            let stopped = binding.endpoint.execution_stopped([binding.record.space].into());
            tokio::pin!(stopped);
            let (output, exit, refusals) = loop {
                tokio::select! {
                    // A use that is under way is finished and recorded first.
                    () = &mut ended => return Err(Error::denied("the delegate has ended")),
                    () = &mut stopped => return Err(Error::denied("work was stopped in the secret's space")),
                    _ = tokio::time::sleep_until(deadline) => return Err(Error::refused(Outcome::TimedOut, "tool run deadline")),
                    event = &mut pending => match event.map_err(|_| Error::refused(Outcome::Failed, "proxy event task"))?? {
                        ProxyEvent::Use(ready) => {
                            if !ready.credential_required { proxy.refuse(Outcome::SecretUseDenied { reason: None }).await?; }
                            else { Box::pin(execute_request(&binding, proxy.clone(), ready, &client)).await?; }
                            pending = next_event(proxy.clone());
                        }
                        ProxyEvent::Output(scrubbed) => {
                            let scrubbed = (*scrubbed).map_err(|outcome| binding.withheld(outcome))?;
                            for ledger in scrubbed.echoes { binding.ledger(ledger).await?; }
                            // The custodian refused, before this gate saw it, the tool's last
                            // request or all of them.
                            if let Some(outcome) = scrubbed.refused {
                                binding.next_request();
                                return Err(binding.peer.refusal(outcome));
                            }
                            break (scrubbed.output, scrubbed.exit, scrubbed.refusals);
                        }
                    },
                }
            };
            Ok((tool.exit(exit)?, String::from_utf8_lossy(&output).into_owned(), refusals))
        }.await;
        let terminated = tool.end();
        let destroyed = peer.gate(GateCall::DestroyCell { cell }).await;
        let recorded = steps.finish().await;
        let ended = result.and_then(|ended| {
            if !recorded {
                return Err(Error::refused(
                    Outcome::OutcomeUnknown { reason: None },
                    "the secret was used, and how a use ended could not be recorded",
                ));
            }
            terminated?;
            match destroyed? {
                GateAnswer::Done => Ok(ended),
                GateAnswer::Refused(outcome) => {
                    Err(Error::refused(outcome, "execution cell cleanup"))
                }
                _ => Err(Error::malformed("execution cell cleanup")),
            }
        });
        // Whoever reads a refusal runs the tool again. After a use that may have happened, that would
        // be a second one (§10.2).
        let (exit, output, refusals) = ended.map_err(|error| {
            let known = matches!(error.outcome(), Outcome::OutcomeUnknown { .. });
            if known {
                return error;
            }
            if !begun.load(Ordering::SeqCst) {
                if !used.load(Ordering::SeqCst) {
                    return error;
                }
                let why = error.reason().unwrap_or("the run failed");
                return Error::Explained {
                    outcome: error.outcome(),
                    reason: format!(
                        "{why}. An earlier use of the secret in this run was made, and running the tool again makes it again"
                    ),
                };
            }
            note!(Warn, Step::Tool, "a run failed after a use of its secret began; its outcome is unknown", outcome = error.outcome());
            Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "a use of the secret began, and the run failed afterwards",
            )
        })?;
        crate::api::completed(
            OperationId::Run,
            rtk_api::dto::RunResult {
                request: run_id,
                enforcement: report.x.class,
                exit,
                output,
                refusals,
            },
        )
    }
    /// A mount's clauses, the origin its tool's own requests reach (none for a typed mount), and
    /// the fixed parameters the gate signs for them.
    type Mount = (
        Vec<UseClause>,
        Option<rtk_net::Origin>,
        BTreeMap<String, Parameter>,
    );
    /// The clauses a mount names (§7.11 "Routing a credential-bearing tool"): an origin selects
    /// its pass-through use, and an adapter (`<handle>@<adapter>`) its adapter-backed uses. The
    /// adapter that routes a tool's own requests to its origin is the AWS SigV4 re-signer,
    /// whose grammar decides what reaches that origin; its fixed parameters are the creator's
    /// single enumerated values. Every other built adapter's uses are typed: the tool sends
    /// `secret.use{use, parameters}` to its session naming any operation of the adapter the
    /// policy allows (no origin, no fixed parameters). `veiled` mounts the policy's veiled uses
    /// the same way: the tool names one, and its program runs in a fresh T-CELL cell.
    /// Where the tool of a run finds its placeholder.
    enum Place {
        Environment,
        /// A file in /tmp, by its name there.
        File(String),
        Stdin,
    }
    impl Place {
        fn of(clause: &UseClause, mount: &SecretMount, pass_through: bool) -> Result<Self> {
            use rtk_secrets::policy::ContainedForm;
            let other = || {
                Error::denied(
                    "the secret's policy grants another variable, file or input than this",
                )
            };
            let asked = mount.placement;
            if let UseForm::Contained { form, position, .. } = &clause.form {
                let granted = match form {
                    ContainedForm::Env if *position == mount.environment_name => {
                        Some((SecretPlacement::Environment, Self::Environment))
                    }
                    ContainedForm::Env => return Err(other()),
                    ContainedForm::File => {
                        let name = position.strip_prefix("/tmp/").ok_or_else(other)?;
                        Some((SecretPlacement::File, Self::File(name.to_owned())))
                    }
                    ContainedForm::Stdin => Some((SecretPlacement::Stdin, Self::Stdin)),
                    _ => None,
                };
                if let Some((placement, place)) = granted {
                    if asked != SecretPlacement::Environment && asked != placement {
                        return Err(other());
                    }
                    return Ok(place);
                }
            }
            match asked {
                SecretPlacement::Environment => Ok(Self::Environment),
                // The address of a typed use is no credential a tool would read there.
                _ if !pass_through => Err(Error::malformed("a typed use has no placeholder")),
                SecretPlacement::File => Ok(Self::File("rtk-credential".into())),
                SecretPlacement::Stdin => Ok(Self::Stdin),
            }
        }
        /// What the mount's variable holds, and the tool's standard input.
        fn hold(
            self,
            placeholder: String,
            files: &mut BTreeMap<String, String>,
        ) -> (Option<String>, Option<String>) {
            match self {
                Self::Environment => (Some(placeholder), None),
                Self::File(name) => {
                    let path = format!("/tmp/{name}");
                    files.insert(name, placeholder);
                    (Some(path), None)
                }
                Self::Stdin => (None, Some(placeholder)),
            }
        }
    }

    fn mount_clauses(policy: &rtk_secrets::policy::UsePolicy, destination: &str) -> Result<Mount> {
        let unknown = || {
            Error::refused(
                Outcome::SecretUseDenied { reason: None },
                "secret mount destination",
            )
        };
        if destination == VEILED {
            let clauses: Vec<_> = policy
                .uses
                .iter()
                .filter(|clause| clause.form.is_veiled() && clause.class == UseClass::Veiled)
                .cloned()
                .collect();
            if clauses.is_empty() {
                return Err(unknown());
            }
            return Ok((clauses, None, BTreeMap::new()));
        }
        if let Ok(origin) = rtk_net::Origin::parse(destination) {
            let clause = policy
                .uses
                .iter()
                .find(|clause| {
                    matches!(clause.form, UseForm::Contained { .. })
                        && matches!(&clause.destination, Destination::Origin { origin: allowed, .. }
                            if rtk_net::Origin::parse(allowed).ok().as_ref() == Some(&origin))
                })
                .cloned()
                .ok_or_else(unknown)?;
            return Ok((vec![clause], Some(origin), BTreeMap::new()));
        }
        let clause = policy
            .uses
            .iter()
            .find(|clause| matches!(&clause.form, UseForm::Bound { adapter, .. } if adapter == destination))
            .cloned()
            .ok_or_else(unknown)?;
        if rtk_custodian::adapter::built(destination).is_none() {
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "the mounted adapter is not built",
            ));
        }
        if !matches!(&clause.form, UseForm::Bound { adapter, operation, .. }
            if adapter == "aws-sigv4" && operation == "request")
        {
            let clauses = policy
                .uses
                .iter()
                .filter(|clause| matches!(&clause.form, UseForm::Bound { adapter, .. } if adapter == destination))
                .cloned()
                .collect();
            return Ok((clauses, None, BTreeMap::new()));
        }
        let Destination::Origin { origin, .. } = &clause.destination else {
            return Err(unknown());
        };
        let origin = rtk_net::Origin::parse(origin).map_err(domain)?;
        let mut parameters = BTreeMap::new();
        for (name, rule) in &clause.parameters {
            if name == "content_sha256" {
                continue;
            }
            let rtk_secrets::policy::ParameterRule::Enumeration(values) = rule else {
                return Err(unknown());
            };
            let [value] = values.iter().collect::<Vec<_>>()[..] else {
                return Err(unknown());
            };
            parameters.insert(name.clone(), Parameter::Text(value.clone()));
        }
        Ok((vec![clause], Some(origin), parameters))
    }

    fn next_event(
        proxy: ProxyConnection,
    ) -> tokio_util::task::AbortOnDropHandle<Result<ProxyEvent>> {
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
            async move { proxy.next_event().await },
        ))
    }
}
