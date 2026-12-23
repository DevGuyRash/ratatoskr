//! §7.11 handle-only execution. The sandbox owns confinement; the custodian owns credential
//! placement; the SDK owns authority and journal-before-call. This assembler sees no value.
use crate::{Result, ops::DispatchContext};
use rtk_api::{OperationId, dto::RunRequest};
use rtk_types::{CustodianClass, EnforcementClass, Outcome};
use serde_json::Value;
use std::sync::Arc;

/// `secret.use` through the local API. S2 needs SC-1 or SC-2 and X1 or X2 on the path of use
/// (§7.11, §12.6), and every caller this build can classify is SC-3: an agent running
/// unconfined as the user gets SC-3 on a Linux user install (§17.5), and the confined tool of
/// `rtk run` cannot reach this API (its seccomp filter denies AF_UNIX) and uses its mount
/// through the sidecar instead. The PRD's refusal is `unsupported-for-recipient`. On a system
/// install at SC-2 the operation itself is `capability-absent`: this build carries an agent's
/// uses through `rtk run`, and a notify or bridge credential's through its worker.
pub(crate) async fn use_secret(context: Arc<DispatchContext>) -> Result<Value> {
    context.endpoint()?;
    let classes = context.current_classes().await;
    if classes.custodian == CustodianClass::Sc3 || classes.enforcement == EnforcementClass::X0 {
        return crate::api::reported(
            OperationId::SecretUse,
            Outcome::UnsupportedForRecipient,
            None,
            Some("S2 needs SC-1 or SC-2 custody and X1 or X2 on the path of use"),
        );
    }
    crate::api::reported(
        OperationId::SecretUse,
        Outcome::CapabilityAbsent,
        None,
        Some("a secret is used through rtk run or its registered worker, not by a local API call"),
    )
}

pub(crate) async fn run(input: RunRequest, context: Arc<DispatchContext>) -> Result<Value> {
    #[cfg(all(target_os = "linux", feature = "egress-proxy"))]
    {
        use rtk_types::HasOutcome;
        match Box::pin(implementation::run(input, context)).await {
            Ok(reply) => Ok(reply),
            Err(error) => {
                crate::api::reported(OperationId::Run, error.outcome(), None, error.context())
            }
        }
    }
    #[cfg(not(all(target_os = "linux", feature = "egress-proxy")))]
    {
        let _ = input;
        context.endpoint()?;
        crate::api::reported(
            OperationId::Run,
            Outcome::CapabilityAbsent,
            None,
            Some("credential routing requires the built Linux sandbox and egress proxy"),
        )
    }
}

#[cfg(all(target_os = "linux", feature = "egress-proxy"))]
mod implementation {
    use super::*;
    use crate::Error;
    use crate::ops::domain;
    use crate::{
        platform::{AgentPlacement, ClassContext, classify, probe_host},
        sandbox::{SandboxLauncher, SandboxRequest, ToolBootstrap},
        secret_proxy::{ProxyConnection, ProxyEvent, ProxyRequest},
    };
    use rtk_crypto::{KeyClass, OsRng, SigningKey};
    use rtk_custodian::{
        protocol::{
            AcceptFacts, GateAnswer, GateCall, GateFacts, ReserveProgress, ReserveProofBody,
            ReserveProofItem, UseAnswer, UseCall,
        },
        sidecar::HttpOutput,
    };
    use rtk_proto::{Signed, UseEffect, UseRequest, UseResult};
    use rtk_sdk::{
        CallResult, EffectPermit, EffectRunner, ExternalDeclaration, ExternalResponse,
        ExternalSystem, LookupAnswer, RequestSpec,
    };
    use rtk_secrets::policy::{Destination, Parameter, UseClause, UseForm};
    use rtk_types::{DurationMs, HasOutcome, MraClass, RequestId, UseClass};
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::Write,
        path::{Path, PathBuf},
        sync::{
            Mutex, PoisonError,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };
    const WAIT: Duration = Duration::from_secs(30);
    /// The mount destination of a secret's veiled uses (`--secret VAR=<handle>@veiled`).
    const VEILED: &str = "veiled";
    /// Reservations one use makes before it gives up on a contended spend register.
    const RESERVE_ROUNDS: usize = 8;

    fn random_id() -> RequestId {
        let mut bytes = [0; 16];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
        RequestId::from_bytes(bytes)
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    struct Binding {
        endpoint: rtk_sdk::Endpoint,
        peer: crate::custody::CustodianPeer,
        policy_keys: Arc<rtk_crypto::FileKeyStore>,
        record: crate::secret_state::Record,
        /// The mounted clauses: the mount's own, or every allowed operation of a typed mount's
        /// adapter. A request names one of them.
        clauses: Vec<UseClause>,
        key: SigningKey,
        attestation: Vec<u8>,
        parameters: BTreeMap<String, Parameter>,
        enforcement: EnforcementClass,
        /// The run's monetary ledger, for a provider adapter's calls (§14.3).
        budget: Option<rtk_delivery::BudgetId>,
    }
    /// A provider call's reservation: the ledger and the durable reservation of its maximum.
    struct ProviderBudget {
        ledger: rtk_delivery::BudgetId,
        reservation: rtk_delivery::Reservation,
    }
    impl Binding {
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
            // A withdrawn mechanism is refused at every use (§23.4).
            self.endpoint
                .require_mechanisms(crate::ops::withdrawal::use_mechanisms(&clause.form)?)
                .await
                .map_err(domain)?;
            let state = self
                .endpoint
                .secret_use_state(self.record.space, self.record.policy.handle)
                .await
                .map_err(domain)?;
            let mut nonce = [0; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
            let mut parameters = typed.unwrap_or(&self.parameters).clone();
            if let Some(digest) = &content_digest {
                parameters.insert("content_sha256".to_owned(), Parameter::Text(hex(digest)));
            }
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
                },
                &self.key,
            )
            .map_err(domain)?;
            let token = crate::secret_state::credential(
                &self.policy_keys,
                &self.record,
                self.key.verifying_key().to_bytes(),
                self.endpoint.now(),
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
                    revoked: state.revoked,
                    revocation_as_of: state.revocation_as_of,
                    grant: self
                        .record
                        .grants
                        .iter()
                        .find(|grant| grant.grant.statement.use_name == clause.name)
                        .cloned(),
                },
                // The content stays with the custodian's session, which adds it in custody.
                content: None,
                register: None,
            })
        }
        /// §14.3: a provider adapter's call is admitted only after its defensible maximum is
        /// reserved against the run's ledger: every input token the conversation can hold, and
        /// the output the provider's own limit is set to.
        async fn provider_budget(
            &self,
            system: &ProxyEffect<'_>,
            request: RequestId,
        ) -> Result<Option<ProviderBudget>> {
            let clause = self.clause(&system.use_name)?;
            let UseForm::Bound {
                adapter, operation, ..
            } = &clause.form
            else {
                return Ok(None);
            };
            let Some(operation) = rtk_custodian::adapter::built(adapter)
                .and_then(|manifest| manifest.operation(operation).ok())
            else {
                return Ok(None);
            };
            if !operation
                .params
                .iter()
                .any(|param| param.name == "reservation_sha256")
            {
                return Ok(None);
            }
            let ledger = self.budget.ok_or_else(|| {
                Error::refused(
                    Outcome::BudgetDenied,
                    "a provider call reserves against the run's budget ledger",
                )
            })?;
            let max_output = match system
                .parameters
                .as_ref()
                .and_then(|parameters| parameters.get("max_tokens"))
            {
                Some(Parameter::Integer(tokens)) if *tokens > 0 => *tokens as u64,
                _ => return Err(Error::malformed("a provider call names its output limit")),
            };
            self.endpoint
                .monetary_budget(rtk_delivery::BudgetCommand::Reserve {
                    ledger,
                    space: self.record.space,
                    request,
                    input: rtk_delivery::CostInput {
                        // A token is at least one byte of the conversation.
                        max_input: operation.content_max,
                        max_output: Some(max_output),
                        provider_output_cap: true,
                        // A provider call declares no tool or side effect beyond itself.
                        tool_cost: Some(0),
                    },
                })
                .await
                .map_err(|error| Error::refused(error.outcome(), "provider budget reservation"))?;
            let reservation = self
                .endpoint
                .model_cost_binding(ledger, request)
                .await
                .map_err(domain)?
                .reservation
                .ok_or_else(|| {
                    Error::refused(Outcome::BudgetUnboundable, "provider call maximum")
                })?;
            Ok(Some(ProviderBudget {
                ledger,
                reservation,
            }))
        }
        async fn ledger(
            &self,
            ledger: Signed<rtk_custodian::UseLedgerEntry>,
            client: &rtk_sdk::BrokerClient,
        ) -> Result<()> {
            crate::ops::secret::post_ledger(&self.endpoint, client, self.record.space, &ledger)
                .await
                .map(|_| ())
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
            let passport = &call.passport;
            let mut progress = match self
                .peer
                .gate(GateCall::ReserveStatus {
                    passport: passport.clone(),
                })
                .await?
            {
                GateAnswer::ReserveProgress(progress) => progress,
                GateAnswer::Refused(outcome) => {
                    return Err(Error::refused(outcome, "spend-register progress"));
                }
                _ => return Err(Error::malformed("spend-register progress")),
            };
            for _ in 0..RESERVE_ROUNDS {
                // Sign against everything this endpoint already holds, then let the space's
                // order decide; a lost race shows only in the custodian's replay.
                let held = self
                    .endpoint
                    .space_position(self.record.space)
                    .await
                    .map_err(domain)?
                    .cursor;
                progress = self.replay(passport, progress, held).await?;
                if progress.winner.is_some() {
                    return Ok(None);
                }
                let proposal = match self
                    .peer
                    .gate(GateCall::PrepareReserve {
                        passport: passport.clone(),
                    })
                    .await?
                {
                    GateAnswer::ReserveProposal(proposal) => proposal,
                    GateAnswer::Refused(outcome) => {
                        return Err(Error::refused(outcome, "spend-register reservation"));
                    }
                    _ => return Err(Error::malformed("spend-register reservation")),
                };
                let sequenced = self.publish_reservation(&proposal, client).await?;
                progress = self.replay(passport, progress, sequenced).await?;
                if progress.winner.is_some() {
                    return Ok(None);
                }
            }
            Err(Error::refused(
                Outcome::SecretBudgetUnreachable,
                "spend-register contention",
            ))
        }
        /// Publish a custodian-signed reservation as an ordinary sealed `state` write and return
        /// a sequence the space holds it by: its own, or, when this endpoint's register view saw a
        /// conflicting write first, the space's position after it.
        async fn publish_reservation(
            &self,
            proposal: &Signed<rtk_secrets::sealed_register::SpendProposal>,
            client: &rtk_sdk::BrokerClient,
        ) -> Result<rtk_types::Seq> {
            let unreachable = || {
                Error::refused(
                    Outcome::SecretBudgetUnreachable,
                    "the space sequencer did not sequence the reservation",
                )
            };
            rtk_env::failpoint!("secret.reserve.publish").map_err(|_| unreachable())?;
            let space = self.record.space;
            let position = self.endpoint.space_position(space).await.map_err(domain)?;
            let value = rtk_codec::to_vec(proposal).map_err(domain)?;
            let intent =
                rtk_proto::tagged_digest("ratatoskr.secret.spend-reservation/1", &(space, &value))
                    .map_err(domain)?;
            let key = RequestId::from_bytes(
                intent[..16]
                    .try_into()
                    .map_err(|_| Error::malformed("reservation key"))?,
            );
            let outbox = self
                .endpoint
                .send_idempotent(
                    rtk_sdk::Compose::new(
                        space,
                        position.main_thread,
                        rtk_proto::Payload::State(rtk_proto::RegisterWrite {
                            register: rtk_secrets::sealed_register::register_name(
                                self.record.policy.handle,
                            ),
                            value,
                            if_seq: proposal.statement.if_seq,
                        }),
                    ),
                    key,
                    intent,
                )
                .await
                .map_err(|_| unreachable())?;
            match client.wait_accepted(outbox, WAIT).await {
                Ok(seq) => Ok(seq),
                Err(error) if error.outcome() == Outcome::CasConflict => Ok(self
                    .endpoint
                    .space_position(space)
                    .await
                    .map_err(domain)?
                    .cursor),
                Err(_) => Err(unreachable()),
            }
        }
        /// Carry the space's messages through `terminal` to the custodian, a bounded page at a
        /// time. A message not yet held here is waited for, within the deadline.
        async fn replay(
            &self,
            passport: &Signed<UseRequest>,
            mut progress: ReserveProgress,
            terminal: rtk_types::Seq,
        ) -> Result<ReserveProgress> {
            let deadline = tokio::time::Instant::now() + WAIT;
            while progress.through < terminal {
                let page = self
                    .endpoint
                    .secret_spend_prefix(self.record.space, progress.through, terminal)
                    .await
                    .map_err(domain)?;
                if page.is_empty() {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(Error::refused(
                            Outcome::SecretBudgetUnreachable,
                            "the space's messages before the reservation",
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                let items = page
                    .into_iter()
                    .map(|item| ReserveProofItem {
                        annotation: item.annotation,
                        body: match item.body {
                            rtk_sdk::secret_gate::SpendPrefixBody::Message {
                                header,
                                mut opening,
                            } => ReserveProofBody::Message {
                                header,
                                opening: opening
                                    .as_mut()
                                    .map(|opening| std::mem::take(&mut **opening).into()),
                            },
                            rtk_sdk::secret_gate::SpendPrefixBody::Notice(encoded) => {
                                ReserveProofBody::Notice(encoded.into())
                            }
                        },
                    })
                    .collect();
                let previous = progress.through;
                progress = match self
                    .peer
                    .gate(GateCall::ReplayReserve {
                        passport: passport.clone(),
                        terminal,
                        items,
                    })
                    .await?
                {
                    GateAnswer::ReserveProgress(progress) => progress,
                    GateAnswer::Refused(outcome) => {
                        return Err(Error::refused(outcome, "spend-register proof"));
                    }
                    _ => return Err(Error::malformed("spend-register proof")),
                };
                if progress.through <= previous {
                    return Err(Error::refused(
                        Outcome::SecretBudgetUnreachable,
                        "the spend-register proof did not progress",
                    ));
                }
            }
            Ok(progress)
        }
    }
    struct ProxyEffect<'a> {
        binding: &'a Binding,
        proxy: ProxyConnection,
        /// The mounted clause the request is for.
        use_name: String,
        /// A pass-through use, whose answer is the scrubbed HTTP response.
        contained: bool,
        /// SHA-256 of the use's content, which stays in custody.
        content_digest: Option<[u8; 32]>,
        /// A typed use's parameters.
        parameters: Option<BTreeMap<String, Parameter>>,
        /// The journaled request's arguments: the content digest, and a typed use's parameters.
        arguments: Vec<u8>,
        target: String,
        client: &'a rtk_sdk::BrokerClient,
        /// The proxy's pending request has its one decision: a permit or a refusal.
        decided: AtomicBool,
        /// Why the gate refused a use it never sent: the typed outcome and its reason.
        refused: Mutex<Option<(Outcome, &'static str)>>,
        /// A provider call's reservation, made once its request is sequenced.
        provider: Mutex<Option<ProviderBudget>>,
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
                .map(|budget| (budget.ledger, budget.reservation.clone()));
            let model_reservation = match &provider {
                Some((ledger, reservation)) => {
                    let model = self
                        .content_digest
                        .ok_or_else(|| Error::malformed("a provider call names its conversation"))
                        .and_then(|digest| {
                            rtk_custodian::ModelReservation::from_reserved(
                                reservation,
                                permit.ext_key,
                                digest,
                            )
                            .map_err(domain)
                        });
                    match model {
                        Ok(model) => Some((*ledger, model)),
                        Err(error) => return self.not_sent(error).await,
                    }
                }
                None => None,
            };
            // A provider call is marked started only just before the custodian may call the
            // provider; every way out settles it (§14.3, spec 12 §4.3).
            let (result, answer, started) = self.send_use(permit, model_reservation).await;
            if let Some((ledger, _)) = provider {
                self.settle(ledger, permit.request, started, answer.as_ref())
                    .await;
            }
            result
        }
        async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
            LookupAnswer::Unknown
        }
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
                Ok(call) => call,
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
            let answer = match self.proxy.authorize(call).await {
                Ok(answer) => answer,
                // The custodian's reply was lost: whether it reached the provider is unknown.
                Err(_) => {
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
                && self.binding.ledger(ledger, self.client).await.is_err()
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
                body: rtk_codec::to_vec(&answer).unwrap_or_default(),
            };
            let result = match answer.result {
                UseResult::Done { .. } => CallResult::Done(response),
                UseResult::Refused(Outcome::OutcomeUnknown { .. } | Outcome::TimedOut) => {
                    CallResult::Ambiguous(response)
                }
                _ => CallResult::Refused(response),
            };
            (result, Some(answer), started)
        }
        /// Settle a provider call's reservation (§14.3, spec 12 §4.3). A call never marked
        /// started cannot have reached the provider: it is cancelled, which releases the
        /// reservation. A started call settles on the provider's usage as the custodian received
        /// it over its authenticated channel, or on none when the custodian states it refused the
        /// use at admission, with nothing sent for it.
        /// Anything else, a lost answer or a failure after admission, is held at the reserved
        /// maximum, disputed until usage reports reconcile it. Settlement does not wait on the
        /// use ledger's publication.
        async fn settle(
            &self,
            ledger: rtk_delivery::BudgetId,
            request: RequestId,
            started: bool,
            answer: Option<&UseAnswer>,
        ) {
            let endpoint = &self.binding.endpoint;
            if !started {
                cancel_unstarted(endpoint, ledger, request).await;
                return;
            }
            let usage = match answer {
                Some(UseAnswer {
                    result: UseResult::Done { output, .. },
                    ..
                }) => serde_json::from_slice::<serde_json::Value>(output)
                    .ok()
                    .and_then(|usage| {
                        Some((
                            usage["input_tokens"].as_u64()?,
                            usage["output_tokens"].as_u64()?,
                        ))
                    }),
                // The custodian states that it refused at admission and sent nothing (spec 12
                // §4.3): no provider work was accepted. Every other refusal, a failure after
                // the call included, is ambiguous and held at the maximum (spec 12 §6, 15–16).
                Some(UseAnswer {
                    result: UseResult::Refused(_),
                    before_call: true,
                    ..
                }) => Some((0, 0)),
                _ => None,
            };
            let settled = match usage {
                Some((input, output)) => endpoint
                    .settle_provider_usage(ledger, request, input, output)
                    .await
                    .map(|_| ()),
                None => Err(rtk_sdk::SdkError::Outcome(Outcome::OutcomeUnknown {
                    reason: None,
                })),
            };
            if settled.is_err()
                && let Err(error) = endpoint
                    .monetary_budget(rtk_delivery::BudgetCommand::Ambiguous { ledger, request })
                    .await
            {
                tracing::warn!(outcome = %rtk_types::HasOutcome::outcome(&error), "provider reservation stays reserved until recovery settles it");
            }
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
                body: rtk_codec::to_vec(&answer).unwrap_or_default(),
            };
            if let Some(ledger) = answer.ledger
                && self.binding.ledger(ledger, self.client).await.is_err()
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
        // The journal holds the digest of the use's content and a typed use's operation and
        // parameters, never the request or the value (§7.11 step 4).
        let arguments = match &request.parameters {
            None => request
                .content_digest
                .map_or_else(Vec::new, |digest| digest.to_vec()),
            Some(parameters) => {
                rtk_codec::to_vec(&(&request.use_name, parameters, request.content_digest))
                    .map_err(domain)?
            }
        };
        let system = ProxyEffect {
            binding,
            proxy: proxy.clone(),
            use_name: request.use_name.clone(),
            contained: matches!(clause.form, UseForm::Contained { .. }),
            content_digest: request.content_digest,
            parameters: request.parameters,
            arguments: arguments.clone(),
            target: request.origin,
            client,
            decided: AtomicBool::new(false),
            refused: Mutex::new(None),
            provider: Mutex::new(None),
        };
        let result = Box::pin(perform_request(binding, &system, arguments, client)).await;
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
            client
                .refresh_authority()
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret use authority refresh"))?;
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
                None => proxy.authorize(call).await?,
            };
            if let Some(ledger) = answer.ledger.clone() {
                binding.ledger(ledger, client).await?;
            }
            match answer.result {
                UseResult::Done { .. } => Ok(()),
                UseResult::Refused(outcome) => {
                    Err(Error::refused(outcome, "custodian refused the secret use"))
                }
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

    async fn perform_request(
        binding: &Binding,
        system: &ProxyEffect<'_>,
        content: Vec<u8>,
        client: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        client
            .refresh_authority()
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect authority refresh"))?;
        binding
            .endpoint
            .secret_gate_state(binding.record.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .map_err(|error| Error::refused(error.outcome(), "secret effect authority"))?;
        let id = random_id();
        let position = binding
            .endpoint
            .space_position(binding.record.space)
            .await
            .map_err(domain)?;
        let deadline = binding
            .endpoint
            .now()
            .saturating_add(DurationMs::from_secs(30))
            .min(binding.record.policy.expires);
        let capability = binding
            .endpoint
            .request_capability(
                binding.record.space,
                "secret.use".into(),
                deadline.saturating_since(binding.endpoint.now()),
            )
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect capability"))?;
        let (outbox, _) = binding
            .endpoint
            .request_with_id(
                RequestSpec {
                    space: binding.record.space,
                    thread: position.main_thread,
                    op: "secret.use".into(),
                    args: content,
                    capability,
                    deadline,
                    parent: None,
                    audience: rtk_proto::Audience::Principals(BTreeSet::from([binding
                        .record
                        .creator
                        .principal])),
                    wake: rtk_types::WakeLevel::None,
                    wake_targets: BTreeSet::new(),
                },
                id,
            )
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?;
        client
            .wait_accepted(outbox, WAIT)
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request acceptance"))?;
        if let Some(budget) = binding.provider_budget(system, id).await? {
            *system
                .provider
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(budget);
        }
        let runner = EffectRunner::new(binding.endpoint.clone());
        let claimed = runner
            .claim(client, binding.record.space, id, rtk_types::Generation(1))
            .await;
        let ran = match claimed {
            Ok(_) => Box::pin(runner.run(client, binding.record.space, id, system))
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret effect runner")),
            Err(error) => Err(Error::refused(error.outcome(), "secret effect claim")),
        };
        // A reservation the call never reached is released; a settled one stays as it is.
        let provider = system
            .provider
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|budget| budget.ledger);
        if let Some(ledger) = provider {
            cancel_unstarted(&binding.endpoint, ledger, id).await;
        }
        let outcome = match ran {
            Ok(outcome) => outcome,
            Err(error) => {
                // A use the gate refused before sending ends the attempt as not sent; the
                // caller learns the gate's typed refusal, not the runner's retry outcome.
                let refused = system
                    .refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                return Err(match refused {
                    Some((outcome, reason)) => Error::refused(outcome, reason),
                    None => error,
                });
            }
        };
        match outcome {
            rtk_sdk::EffectOutcome::Done { response, .. } => {
                let answer: rtk_custodian::protocol::UseAnswer =
                    rtk_codec::from_slice(&response.body)
                        .map_err(|_| Error::malformed("secret effect output"))?;
                // A pass-through use returns the scrubbed response; an adapter-backed one only
                // the adapter's projection, which the custodian's session already decoded.
                if let UseResult::Done { output, .. } = answer.result
                    && system.contained
                {
                    let _: HttpOutput = rtk_codec::from_slice(&output)
                        .map_err(|_| Error::malformed("scrubbed HTTP output"))?;
                }
                Ok(())
            }
            // The custodian's definite refusal (budget, rate, policy, revocation, expiry)
            // is the run's outcome, in the PRD's exact words.
            rtk_sdk::EffectOutcome::FailedDefinite { response, .. } => {
                let answer: rtk_custodian::protocol::UseAnswer =
                    rtk_codec::from_slice(&response.body)
                        .map_err(|_| Error::malformed("secret effect answer"))?;
                match answer.result {
                    UseResult::Refused(outcome) => {
                        Err(Error::refused(outcome, "custodian refused the secret use"))
                    }
                    UseResult::Done { .. } => Err(Error::malformed("secret effect answer")),
                }
            }
            rtk_sdk::EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
                Outcome::OutcomeUnknown { reason },
                "secret effect outcome",
            )),
            rtk_sdk::EffectOutcome::Recovered { .. } | rtk_sdk::EffectOutcome::Abandoned => {
                Err(Error::refused(
                    Outcome::Failed,
                    "secret effect ended without this run's call",
                ))
            }
        }
    }

    /// Cancel a provider call's reservation (§14.3, spec 12 §4.3): one the call never marked
    /// started was proved never sent and is released; a started one still reserved is held at
    /// its maximum, disputed; a settled or disputed one is left as it is.
    async fn cancel_unstarted(
        endpoint: &rtk_sdk::Endpoint,
        ledger: rtk_delivery::BudgetId,
        request: RequestId,
    ) {
        if let Err(error) = endpoint
            .monetary_budget(rtk_delivery::BudgetCommand::Cancel { ledger, request })
            .await
        {
            tracing::warn!(outcome = %rtk_types::HasOutcome::outcome(&error), "provider reservation stays reserved until recovery settles it");
        }
    }

    pub(super) async fn run(input: RunRequest, context: Arc<DispatchContext>) -> Result<Value> {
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
        let record = crate::secret_state::load(&context.state_dir, mount.handle)?;
        let Some(payload) = record.payload.clone() else {
            return crate::api::reported(
                OperationId::Run,
                Outcome::CeremonyRequired,
                Some(record.proposal.id),
                Some("secret import activation"),
            );
        };
        let (clauses, origin, parameters) = mount_clauses(&record.policy, &mount.destination)?;
        let pass_through = |clause: &&UseClause| clause.class == UseClass::Mediated(MraClass::Mra4);
        let policy_keys = endpoint.policy_keys(false).await?;
        if clauses
            .iter()
            .any(|clause| !pass_through(&clause) && clause.class != UseClass::Veiled)
        {
            return Err(Error::refused(
                Outcome::SecretUseDenied {
                    reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
                },
                "tool adapter grammar",
            ));
        }
        if !clauses.iter().filter(pass_through).all(|clause| {
            record
                .grants
                .iter()
                .any(|grant| grant.grant.statement.use_name == clause.name)
        }) {
            return crate::api::reported(
                OperationId::Run,
                Outcome::CeremonyRequired,
                Some(record.proposal.id),
                Some("creator pass-through grant"),
            );
        }
        let peer = context
            .custodian
            .as_ref()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?
            .clone();
        // Decide on current authority: a restarted endpoint refreshes it before its first use.
        let client = endpoint.sequencer().await?;
        client.refresh_authority().await.map_err(domain)?;
        endpoint
            .endpoint()
            .secret_gate_state(record.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .map_err(domain)?;
        let executable = if Path::new(&input.command[0]).is_absolute() {
            PathBuf::from(&input.command[0])
        } else {
            ["/usr/bin", "/bin"]
                .into_iter()
                .map(|path| Path::new(path).join(&input.command[0]))
                .find(|path| path.is_file())
                .ok_or_else(|| Error::refused(Outcome::NotFound, "tool executable"))?
        };
        let mut request = SandboxRequest::new(executable);
        request.args = input.command[1..].to_vec();
        request
            .environment
            .insert("PATH".into(), "/usr/bin:/bin".into());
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
        // E cells never run on the custodian's L-cell cores (§7.11 T-CELL).
        let launcher = SandboxLauncher::new(std::env::current_exe()?)
            .excluding_cores(peer.describe().await?.cell_cores);
        let (gate, child_gate) = std::os::unix::net::UnixStream::pair()?;
        gate.set_read_timeout(Some(WAIT))?;
        gate.set_write_timeout(Some(WAIT))?;
        let (host, mut child, listener) = tokio::task::spawn_blocking(move || {
            let host = probe_host(&launcher)?;
            let child = launcher.launch_proxy(sandbox, child_gate)?;
            let listener = crate::descriptor::receive(&gate)
                .map_err(|error| Error::refused(error.outcome(), "sandbox proxy listener"))?;
            Ok::<_, Error>((host, child, (listener, gate)))
        })
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "sandbox launch task"))??;
        let (listener, mut gate) = listener;
        let report = classify(
            &host,
            ClassContext {
                agent: AgentPlacement::Confined(child.evidence()?),
                ..Default::default()
            },
        );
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
                &mut child,
                endpoint.principal(),
                key.verifying_key(),
                expires,
            )
            .await?;
        let run_id = random_id();
        let result = async {
            peer.accept_in_cell(payload, AcceptFacts { creator_root: record.creator.root, space: record.space, sequencer: Some(endpoint.endpoint().secret_sequencer_key()), twin_of: None, origin: crate::ops::secret::creation_origin(&record)?, relay_signers: Vec::new(), activation: None }, cell).await?;
            let binding = Binding { endpoint: endpoint.endpoint().clone(), peer: peer.clone(), policy_keys, record, clauses, key, attestation, parameters, enforcement: report.x.class, budget };
            // D4: each mounted pass-through clause's grant is recorded before any use.
            for clause in binding.clauses.iter().filter(pass_through) {
                let grant_call = binding.call(random_id(), UseEffect::Internal, &clause.name, None, None, None).await?;
                match peer.gate(GateCall::RecordGrant(Box::new(grant_call))).await? {
                    GateAnswer::Grant(ledger) => binding.ledger(ledger, &client).await?,
                    GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "creator pass-through grant")),
                    _ => return Err(Error::malformed("controller grant ledger")),
                }
            }
            // The session owns the tool's output socket: stdout and stderr reach this endpoint
            // only scrubbed by the custodian (§7.11 scrubbing, §17.5).
            let proxy = peer.proxy(ProxyRequest { handle: mount.handle, use_name: binding.clauses[0].name.clone(), cell_key: binding.key.verifying_key(), expires }, listener, gate.try_clone()?).await?;
            let ca = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", data_encoding::BASE64.encode(&proxy.info.ca_der));
            let address = format!("http://{}", proxy.info.address);
            // A typed mount's variable names where the tool sends `secret.use`: its session's
            // own address. Otherwise it holds the session's placeholder.
            let mounted = match &origin {
                Some(_) => proxy.info.placeholder.clone(),
                None => format!("{address}{}", rtk_custodian::sidecar::TYPED_USE_PATH),
            };
            let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into()), ("LANG".into(), "C".into()), (mount.environment_name.clone(), mounted), ("HTTPS_PROXY".into(), address.clone()), ("https_proxy".into(), address), ("CURL_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("SSL_CERT_FILE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("REQUESTS_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into())]);
            let bootstrap = serde_json::to_vec(&ToolBootstrap { environment, ca_pem: ca }).map_err(|_| Error::malformed("tool bootstrap"))?;
            gate.write_all(&(bootstrap.len() as u32).to_be_bytes())?;
            gate.write_all(&bootstrap)?;
            drop(gate);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut pending = next_event(proxy.clone());
            let output = loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => return Err(Error::refused(Outcome::TimedOut, "tool run deadline")),
                    event = &mut pending => match event.map_err(|_| Error::refused(Outcome::Failed, "proxy event task"))?? {
                        ProxyEvent::Use(ready) => {
                            if !ready.credential_required { proxy.refuse(Outcome::SecretUseDenied { reason: None }).await?; }
                            else { Box::pin(execute_request(&binding, proxy.clone(), ready, &client)).await?; }
                            pending = next_event(proxy.clone());
                        }
                        ProxyEvent::Output(scrubbed) => {
                            let scrubbed = (*scrubbed).map_err(|outcome| Error::refused(outcome, "tool output"))?;
                            for ledger in scrubbed.echoes { binding.ledger(ledger, &client).await?; }
                            break scrubbed.output;
                        }
                    },
                }
            };
            let status = child.wait()?;
            Ok((status.code(), String::from_utf8_lossy(&output).into_owned()))
        }.await;
        let terminated = child.terminate();
        let destroyed = peer.gate(GateCall::DestroyCell { cell }).await;
        let (exit, output) = result?;
        terminated?;
        match destroyed? {
            GateAnswer::Done => {}
            GateAnswer::Refused(outcome) => {
                return Err(Error::refused(outcome, "execution cell cleanup"));
            }
            _ => return Err(Error::malformed("execution cell cleanup")),
        }
        crate::api::completed(
            OperationId::Run,
            rtk_api::dto::RunResult {
                request: run_id,
                enforcement: report.x.class,
                exit,
                output,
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
