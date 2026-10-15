//! §7.11 handle-only execution. The sandbox owns confinement; the custodian owns credential
//! placement; the SDK owns authority and journal-before-call. This assembler sees no value.
use crate::{Result, ops::DispatchContext};
use rtk_api::{
    OperationId,
    dto::{RunRequest, SecretUseRequest},
};
use rtk_types::{CustodianClass, EnforcementClass, Outcome};
use serde_json::Value;
use std::sync::Arc;

pub(crate) async fn use_secret(
    input: SecretUseRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    context.endpoint()?;
    if context.classes.custodian == CustodianClass::Sc3
        || context.classes.enforcement == EnforcementClass::X0
    {
        return crate::api::reported(
            OperationId::SecretUse,
            Outcome::UnsupportedForRecipient,
            None,
            None,
        );
    }
    #[cfg(all(target_os = "linux", feature = "egress-proxy"))]
    {
        implementation::use_secret(input, context).await
    }
    #[cfg(not(all(target_os = "linux", feature = "egress-proxy")))]
    {
        let _ = input;
        crate::api::reported(
            OperationId::SecretUse,
            Outcome::CapabilityAbsent,
            None,
            None,
        )
    }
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
        protocol::{AcceptFacts, GateAnswer, GateCall, GateFacts, UseCall},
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
        peer: crate::custody::CustodianPeer,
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
                    authority_allowed: true,
                    approvals_satisfied: true,
                    andon_clear: true,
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
            let info = self
                .endpoint
                .space_info(self.record.space)
                .await
                .map_err(domain)?;
            let outbox = self
                .endpoint
                .send(rtk_sdk::Compose::new(
                    self.record.space,
                    info.main_thread,
                    rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
                        name: "rtk.secret.use-ledger/1".into(),
                        body: rtk_codec::to_vec(&ledger).map_err(domain)?,
                    }),
                ))
                .await
                .map_err(domain)?;
            client.wait_accepted(outbox, WAIT).await.map_err(domain)?;
            Ok(())
        }
    }
    struct ProxyEffect<'a> {
        binding: &'a Binding,
        proxy: Option<ProxyConnection>,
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
                    if let Some(proxy) = &self.proxy {
                        self.decided.store(true, Ordering::SeqCst);
                        let _ = proxy.refuse(error.outcome()).await;
                    }
                    *self.refused.lock().unwrap_or_else(PoisonError::into_inner) =
                        Some(error.outcome());
                    return CallResult::NotSent;
                }
            };
            let reply = match &self.proxy {
                Some(proxy) => {
                    self.decided.store(true, Ordering::SeqCst);
                    proxy.authorize(call).await
                }
                None => self
                    .binding
                    .peer
                    .gate(GateCall::Use(Box::new(call)))
                    .await
                    .and_then(|answer| match answer {
                        GateAnswer::Use(answer) => Ok(answer),
                        GateAnswer::Refused(outcome) => {
                            Err(Error::refused(outcome, "custodian use"))
                        }
                        _ => Err(Error::malformed("custodian use reply")),
                    }),
            };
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
            proxy: Some(proxy.clone()),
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

    pub(super) async fn use_secret(
        input: SecretUseRequest,
        context: Arc<DispatchContext>,
    ) -> Result<Value> {
        let runtime = context.endpoint()?;
        runtime
            .sequencer()
            .await?
            .refresh_authority()
            .await
            .map_err(domain)?;
        let endpoint = runtime.endpoint().clone();
        let record = crate::secret_state::load(&context.state_dir, input.handle)?;
        if record.space != input.space || input.deadline <= endpoint.now() {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "secret request scope or deadline",
            ));
        }
        endpoint
            .secret_gate_state(input.space, "secret:use".into())
            .await
            .map_err(domain)?;
        if endpoint
            .request_snapshot(input.space, input.request)
            .await
            .map_err(domain)?
            .is_none()
        {
            return Err(Error::refused(
                Outcome::NotFound,
                "executing secret request",
            ));
        }
        let clause = record
            .policy
            .clause(&input.use_name)
            .map_err(domain)?
            .clone();
        let (parameters, content) = if matches!(clause.form, UseForm::Contained { .. }) {
            let http: HttpUse = serde_json::from_value(input.args.clone())
                .map_err(|_| Error::malformed("credential-free HTTP use"))?;
            (BTreeMap::new(), Some(http.encode().map_err(domain)?))
        } else {
            let object = input
                .args
                .as_object()
                .ok_or_else(|| Error::malformed("adapter parameters"))?;
            let mut parameters = BTreeMap::new();
            for (name, value) in object {
                let parameter = match value {
                    Value::String(value) => Parameter::Text(value.clone()),
                    Value::Bool(value) => Parameter::Boolean(*value),
                    Value::Number(value) => Parameter::Integer(
                        value
                            .as_i64()
                            .ok_or_else(|| Error::malformed("adapter integer"))?,
                    ),
                    _ => return Err(Error::malformed("adapter parameter type")),
                };
                parameters.insert(name.clone(), parameter);
            }
            (parameters, None)
        };
        let peer = context
            .custodian
            .as_ref()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?
            .clone();
        let key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let expires = input.deadline.min(record.policy.expires);
        let (cell, attestation) = match peer
            .gate(GateCall::RegisterCell {
                kind: rtk_custodian::CellKind::Execution,
                principal: runtime.principal(),
                key: key.verifying_key(),
                valid_until: expires,
                need_bits: 0,
            })
            .await?
        {
            GateAnswer::Cell { cell, attestation } => (cell, attestation),
            GateAnswer::Refused(outcome) => return Err(Error::refused(outcome, "secret use cell")),
            _ => return Err(Error::malformed("secret use cell reply")),
        };
        let result = async {
            let client = runtime.sequencer().await?;
            let binding = Binding {
                endpoint: endpoint.clone(),
                peer: peer.clone(),
                state: context.state_dir.clone(),
                record,
                clause: clause.clone(),
                key,
                attestation,
                parameters,
                enforcement: context.classes.enforcement,
            };
            let runner = EffectRunner::new(endpoint);
            runner
                .claim(
                    &client,
                    input.space,
                    input.request,
                    rtk_types::Generation(1),
                )
                .await
                .map_err(domain)?;
            let target = match &clause.destination {
                Destination::Origin { origin, .. } => origin.clone(),
                Destination::Executable { digest, .. } => hex(digest),
            };
            let system = ProxyEffect {
                binding: &binding,
                proxy: None,
                content,
                arguments: rtk_codec::to_vec(&input.args).map_err(domain)?,
                target,
                client: &client,
                decided: AtomicBool::new(false),
                refused: Mutex::new(None),
            };
            let outcome = runner
                .run(&client, input.space, input.request, &system)
                .await
                .map_err(domain)?;
            let response = match outcome {
                rtk_sdk::EffectOutcome::Done { response, .. }
                | rtk_sdk::EffectOutcome::FailedDefinite { response, .. } => response,
                rtk_sdk::EffectOutcome::OutcomeUnknown { reason } => {
                    return crate::api::reported(
                        OperationId::SecretUse,
                        Outcome::OutcomeUnknown { reason },
                        None,
                        None,
                    );
                }
                _ => {
                    return Err(Error::refused(
                        Outcome::OutcomeUnknown { reason: None },
                        "secret effect recovery",
                    ));
                }
            };
            let answer: rtk_custodian::protocol::UseAnswer = rtk_codec::from_slice(&response.body)
                .map_err(|_| Error::malformed("secret effect answer"))?;
            match answer.result {
                UseResult::Refused(outcome) => {
                    crate::api::reported(OperationId::SecretUse, outcome, None, None)
                }
                UseResult::Done { output, .. } => {
                    let output = if matches!(clause.form, UseForm::Contained { .. }) {
                        let http: HttpOutput = rtk_codec::from_slice(&output)
                            .map_err(|_| Error::malformed("scrubbed HTTP output"))?;
                        serde_json::to_value(http)
                            .map_err(|_| Error::malformed("scrubbed HTTP output"))?
                    } else {
                        serde_json::from_slice(&output)
                            .map_err(|_| Error::malformed("adapter projection"))?
                    };
                    let attempt = runner
                        .attempts(input.space, input.request)
                        .await
                        .map_err(domain)?
                        .last()
                        .copied();
                    crate::api::completed(
                        OperationId::SecretUse,
                        rtk_api::dto::SecretUseResult {
                            handle: input.handle,
                            output,
                            use_class: clause.class,
                            attempt,
                            reveal_equivalent: clause.class == UseClass::Mediated(MraClass::Mra4),
                        },
                    )
                }
            }
        }
        .await;
        let destroyed = peer.gate(GateCall::DestroyCell { cell }).await;
        let value = result?;
        match destroyed? {
            GateAnswer::Done => Ok(value),
            GateAnswer::Refused(outcome) => Err(Error::refused(outcome, "secret use cell cleanup")),
            _ => Err(Error::malformed("secret use cell cleanup")),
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
            &mut OsRng,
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
            let binding = Binding { endpoint: endpoint.endpoint().clone(), peer: peer.clone(), state: context.state_dir.clone(), record, clause, key, attestation, parameters: BTreeMap::new(), enforcement: report.x.class };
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
            let capture_dir = context.state_dir.join("secret-runs");
            rtk_ipc::ensure_secure_socket_dir(&capture_dir)?;
            let mut capture = std::fs::File::create(capture_dir.join(format!("{run_id}.out")))?;
            let mut captured = 0usize;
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
                        captured += count;
                        if captured > 1024 * 1024 { return Err(Error::refused(Outcome::Overloaded, "tool output bounds")); }
                        capture.write_all(&buffer[..count])?;
                    },
                }
            }
            capture.sync_all()?;
            let status = child.wait()?;
            if !status.success() { return Err(Error::refused(Outcome::Failed, "tool exit")); }
            Ok(())
        }.await;
        let terminated = child.terminate();
        let destroyed = peer.gate(GateCall::DestroyCell { cell }).await;
        result?;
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
            },
        )
    }
    fn next_request(
        proxy: ProxyConnection,
    ) -> tokio_util::task::AbortOnDropHandle<Result<crate::secret_proxy::ProxyUse>> {
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move { proxy.pending().await }))
    }
}
