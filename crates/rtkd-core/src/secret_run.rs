//! §7.11 handle-only execution. The sandbox owns confinement; the custodian owns credential
//! placement; the SDK owns authority and journal-before-call. This assembler sees no value.
use crate::{Result, ops::DispatchContext};
use rtk_api::{OperationId, dto::RunRequest};
use rtk_types::{CustodianClass, EnforcementClass, Outcome};
use serde_json::Value;
use std::sync::Arc;

/// `secret.use` through the local API. S2 needs SC-1 or SC-2 and X1 or X2 on the path of use
/// (§7.11, §12.6), and every caller this build can classify is SC-3: an agent running
/// unconfined as the user gets SC-3 on a Linux user install (§17.5), the confined tool of
/// `rtk run` cannot reach this API (its seccomp filter denies AF_UNIX) and uses its mount
/// through the sidecar instead, and neither the system-install separation nor a remote
/// custodian is assembled. The PRD's refusal is `unsupported-for-recipient`; a caller somehow
/// classified otherwise gets `capability-absent`, never a use on an unbuilt construction.
pub(crate) async fn use_secret(context: Arc<DispatchContext>) -> Result<Value> {
    context.endpoint()?;
    if context.classes.custodian == CustodianClass::Sc3
        || context.classes.enforcement == EnforcementClass::X0
    {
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
        Some("local-API secret use needs a separated custodian construction this build lacks"),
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
        secret_proxy::{ProxyConnection, ProxyRequest},
    };
    use rtk_crypto::{KeyClass, OsRng, SigningKey};
    use rtk_custodian::{
        protocol::{AcceptFacts, GateAnswer, GateCall, GateFacts, MAX_TOOL_OUTPUT, UseCall},
        sidecar::{HttpOutput, HttpUse},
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
    use tokio::io::AsyncReadExt;
    const WAIT: Duration = Duration::from_secs(30);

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
        state: PathBuf,
        record: crate::secret_state::Record,
        clause: UseClause,
        key: SigningKey,
        attestation: Vec<u8>,
        parameters: BTreeMap<String, Parameter>,
        enforcement: EnforcementClass,
    }
    impl Binding {
        async fn call(
            &self,
            request: RequestId,
            effect: UseEffect,
            content: Option<Vec<u8>>,
        ) -> Result<UseCall> {
            if self
                .endpoint
                .secret_is_revoked(self.record.policy.handle)
                .await
                .map_err(domain)?
            {
                return Err(Error::refused(
                    Outcome::SecretUseDenied { reason: None },
                    "secret revoked",
                ));
            }
            let state = self
                .endpoint
                .secret_gate_state(self.record.space, "secret:use".into())
                .await
                .map_err(domain)?;
            let mut nonce = [0; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
            let mut parameters = self.parameters.clone();
            if let Some(content) = &content {
                parameters.insert(
                    "content_sha256".to_owned(),
                    Parameter::Text(hex(&rtk_crypto::sha256(content))),
                );
            }
            let passport = Signed::sign(
                UseRequest {
                    handle: self.record.policy.handle,
                    use_name: self.clause.name.clone(),
                    parameters: rtk_codec::to_vec(&parameters).map_err(domain)?,
                    space: self.record.space,
                    request_id: request,
                    effect,
                    clause: self.clause.name.clone(),
                    nonce,
                    cell_key: self.key.verifying_key(),
                    attestation: self.attestation.clone(),
                },
                &self.key,
            )
            .map_err(domain)?;
            let token = crate::secret_state::credential(
                &self.state,
                &self.record,
                self.key.verifying_key().to_bytes(),
                self.endpoint.now(),
            )?;
            Ok(UseCall {
                passport,
                token,
                facts: GateFacts {
                    model_reservation: None,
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
                        .find(|grant| grant.grant.statement.use_name == self.clause.name)
                        .cloned(),
                },
                content: content.map(Into::into),
                register: None,
            })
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
    }
    struct ProxyEffect<'a> {
        binding: &'a Binding,
        proxy: ProxyConnection,
        content: Option<Vec<u8>>,
        arguments: Vec<u8>,
        target: String,
        client: &'a rtk_sdk::BrokerClient,
        /// The proxy's pending request has its one decision: a permit or a refusal.
        decided: AtomicBool,
        /// Why the gate refused a use it never sent, as the typed outcome.
        refused: Mutex<Option<Outcome>>,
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
            let call = match self
                .binding
                .call(
                    permit.request,
                    permit.custodian_effect(),
                    self.content.clone(),
                )
                .await
            {
                Ok(call) => call,
                Err(error) => {
                    self.decided.store(true, Ordering::SeqCst);
                    let _ = self.proxy.refuse(error.outcome()).await;
                    *self.refused.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(error.outcome());
                    return CallResult::NotSent;
                }
            };
            self.decided.store(true, Ordering::SeqCst);
            let reply = self.proxy.authorize(call).await;
            let answer = match reply {
                Ok(answer) => answer,
                Err(_) => {
                    return CallResult::Ambiguous(ExternalResponse {
                        status: None,
                        body: Vec::new(),
                    });
                }
            };
            if let Some(ledger) = answer.ledger.clone()
                && self.binding.ledger(ledger, self.client).await.is_err()
            {
                return CallResult::Ambiguous(ExternalResponse {
                    status: None,
                    body: Vec::new(),
                });
            }
            let response = ExternalResponse {
                status: None,
                body: rtk_codec::to_vec(&answer).unwrap_or_default(),
            };
            match answer.result {
                UseResult::Done { .. } => CallResult::Done(response),
                UseResult::Refused(Outcome::OutcomeUnknown { .. } | Outcome::TimedOut) => {
                    CallResult::Ambiguous(response)
                }
                _ => CallResult::Refused(response),
            }
        }
        async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
            LookupAnswer::Unknown
        }
    }

    /// One intercepted request of a confined run: journal it, ask the custodian through the
    /// proxy and return the custodian's typed outcome. The proxy gets exactly one decision for
    /// the request: the custodian's answer once the use was permitted, otherwise this refusal.
    async fn execute_request(
        binding: &Binding,
        proxy: ProxyConnection,
        request: HttpUse,
        client: &rtk_sdk::BrokerClient,
    ) -> Result<()> {
        let content = match request.encode() {
            Ok(content) => content,
            Err(error) => {
                let error = domain(error);
                let _ = proxy.refuse(error.outcome()).await;
                return Err(error);
            }
        };
        let system = ProxyEffect {
            binding,
            proxy: proxy.clone(),
            arguments: content.clone(),
            content: Some(content.clone()),
            target: request.origin,
            client,
            decided: AtomicBool::new(false),
            refused: Mutex::new(None),
        };
        let result = Box::pin(perform_request(binding, &system, content, client)).await;
        if let Err(error) = &result
            && !system.decided.load(Ordering::SeqCst)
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
        let info = binding
            .endpoint
            .space_info(binding.record.space)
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
                    thread: info.main_thread,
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
        let runner = EffectRunner::new(binding.endpoint.clone());
        runner
            .claim(client, binding.record.space, id, rtk_types::Generation(1))
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect claim"))?;
        let outcome = match Box::pin(runner.run(client, binding.record.space, id, system)).await {
            Ok(outcome) => outcome,
            Err(error) => {
                // A use the gate refused before sending ends the attempt as not sent; the
                // caller learns the gate's typed refusal, not the runner's retry outcome.
                let refused = system
                    .refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                return Err(Error::refused(
                    refused.unwrap_or_else(|| error.outcome()),
                    "secret effect runner",
                ));
            }
        };
        match outcome {
            rtk_sdk::EffectOutcome::Done { response, .. } => {
                let answer: rtk_custodian::protocol::UseAnswer =
                    rtk_codec::from_slice(&response.body)
                        .map_err(|_| Error::malformed("secret effect output"))?;
                if let UseResult::Done { output, .. } = answer.result {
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

    pub(super) async fn run(input: RunRequest, context: Arc<DispatchContext>) -> Result<Value> {
        let endpoint = context.endpoint()?;
        if input.secrets.len() != 1 || input.command.is_empty() {
            return Err(Error::malformed(
                "one secret mount and a tool command are required",
            ));
        }
        let mount = &input.secrets[0];
        let record = crate::secret_state::load(&context.state_dir, mount.handle)?;
        let Some(payload) = record.payload.clone() else {
            return crate::api::reported(
                OperationId::Run,
                Outcome::CeremonyRequired,
                Some(record.proposal.id),
                Some("secret import activation"),
            );
        };
        let origin = rtk_net::Origin::parse(&mount.destination).map_err(domain)?;
        let clause = record.policy.uses.iter().find(|clause| matches!(&clause.destination, Destination::Origin { origin: allowed, .. } if rtk_net::Origin::parse(allowed).ok().as_ref() == Some(&origin)) && matches!(clause.form, UseForm::Contained { .. })).cloned().ok_or_else(|| Error::refused(Outcome::SecretUseDenied { reason: None }, "secret mount destination"))?;
        if clause.class != UseClass::Mediated(MraClass::Mra4) {
            return Err(Error::refused(
                Outcome::SecretUseDenied {
                    reason: Some(rtk_types::SecretUseDeniedReason::OutsideAdapter),
                },
                "tool adapter grammar",
            ));
        }
        if !record
            .grants
            .iter()
            .any(|grant| grant.grant.statement.use_name == clause.name)
        {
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
        endpoint
            .endpoint()
            .secret_gate_state(record.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .map_err(domain)?;
        let client = endpoint.sequencer().await?;
        client.refresh_authority().await.map_err(domain)?;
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
        let plan = crate::forms::PassThroughPlan::new(
            mount.handle,
            &format!("{}/", origin.as_str()),
            &mount.environment_name,
            request,
        )?;
        let launcher = SandboxLauncher::new(std::env::current_exe()?);
        let (gate, child_gate) = std::os::unix::net::UnixStream::pair()?;
        gate.set_read_timeout(Some(WAIT))?;
        gate.set_write_timeout(Some(WAIT))?;
        let (host, mut child, listener) = tokio::task::spawn_blocking(move || {
            let host = probe_host(&launcher)?;
            let child = launcher.launch_proxy(plan.sandbox, child_gate)?;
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
            peer.accept_in_cell(payload, AcceptFacts { creator_root: record.creator.root, space: record.space, sequencer: None, twin_of: None, origin: rtk_proto::IngestOrigin::Import, relay_signers: Vec::new(), activation: None }, cell).await?;
            let binding = Binding { endpoint: endpoint.endpoint().clone(), state: context.state_dir.clone(), record, clause, key, attestation, parameters: BTreeMap::new(), enforcement: report.x.class };
            let grant_call = binding.call(run_id, UseEffect::Internal, None).await?;
            match peer.gate(GateCall::RecordGrant(Box::new(grant_call))).await? {
                GateAnswer::Grant(ledger) => binding.ledger(ledger, &client).await?,
                GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "creator pass-through grant")),
                _ => return Err(Error::malformed("controller grant ledger")),
            }
            let proxy = peer.proxy(ProxyRequest { handle: mount.handle, use_name: binding.clause.name.clone(), cell_key: binding.key.verifying_key(), expires }, listener).await?;
            let ca = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", data_encoding::BASE64.encode(&proxy.info.ca_der));
            let address = format!("http://{}", proxy.info.address);
            let environment = BTreeMap::from([("PATH".into(), "/usr/bin:/bin".into()), ("LANG".into(), "C".into()), (mount.environment_name.clone(), proxy.info.placeholder.clone()), ("HTTPS_PROXY".into(), address.clone()), ("https_proxy".into(), address), ("CURL_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("SSL_CERT_FILE".into(), "/tmp/rtk-proxy-ca.pem".into()), ("REQUESTS_CA_BUNDLE".into(), "/tmp/rtk-proxy-ca.pem".into())]);
            let bootstrap = serde_json::to_vec(&ToolBootstrap { environment, ca_pem: ca }).map_err(|_| Error::malformed("tool bootstrap"))?;
            gate.write_all(&(bootstrap.len() as u32).to_be_bytes())?;
            gate.write_all(&bootstrap)?;
            gate.set_nonblocking(true)?;
            let mut output = tokio::net::UnixStream::from_std(gate)?;
            // Held only until the custodian has scrubbed it; none of it is written anywhere.
            let mut captured = zeroize::Zeroizing::new(Vec::new());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            let mut buffer = [0; 8192];
            let mut pending = next_request(proxy.clone());
            loop {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => return Err(Error::refused(Outcome::TimedOut, "tool run deadline")),
                    ready = &mut pending => {
                        let ready = ready.map_err(|_| Error::refused(Outcome::Failed, "proxy request task"))??;
                        if !ready.credential_required { proxy.refuse(Outcome::SecretUseDenied { reason: None }).await?; }
                        else { Box::pin(execute_request(&binding, proxy.clone(), ready.request, &client)).await?; }
                        pending = next_request(proxy.clone());
                    },
                    bytes = output.read(&mut buffer) => {
                        let count = bytes?;
                        if count == 0 { break; }
                        if captured.len() + count > MAX_TOOL_OUTPUT { return Err(Error::refused(Outcome::Overloaded, "tool output bounds")); }
                        captured.extend_from_slice(&buffer[..count]);
                    },
                }
            }
            let status = child.wait()?;
            // §7.11 advisory scrubbing: stdout and stderr return only through the custodian,
            // which replaces the value and its common encodings and records an echo.
            let scrub = GateCall::ScrubOutput { handle: mount.handle, use_name: binding.clause.name.clone(), output: std::mem::take(&mut *captured) };
            let output = match peer.gate(scrub).await? {
                GateAnswer::Scrubbed { output, echo } => {
                    if let Some(ledger) = echo { binding.ledger(ledger, &client).await?; }
                    output
                }
                GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "tool output scrubbing")),
                _ => return Err(Error::malformed("tool output scrubbing")),
            };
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
    fn next_request(
        proxy: ProxyConnection,
    ) -> tokio_util::task::AbortOnDropHandle<Result<crate::secret_proxy::ProxyUse>> {
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move { proxy.pending().await }))
    }
}
