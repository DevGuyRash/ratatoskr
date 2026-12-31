//! External effects of an extension invocation (PRD §16.2, §16.4, §10; spec 12 §16).
//!
//! The sandboxed child asks for a network effect; this endpoint process, which holds the
//! request's authority and the journal key, decides whether it may happen. It checks the call
//! against what it admitted, then runs it through the one effect runner: signed attempt
//! journaled and acknowledged before the first byte, one call, durable outcome. The extension
//! process opens no socket (its seccomp filter refuses every one, so a compromised runtime
//! cannot reach a network around this module) and never sees a key, an idempotency key or a
//! journal receipt.
//!
//! An effect is E3 unless the signed manifest names the outcome lookup of an E2 operation (§10.2).
//! The runner then looks an ambiguous outcome up by its key, and sends again under the same key
//! only when the sink answers that it never acted on it. What is open when the invocation ends is
//! asked by `crate::reconciler`, which can finish the same prepaid E2 call.
use rtk_proto::{OutcomeStatus, Resolution};
use rtk_sdk::{
    BrokerClient, CallResult, Disclosure, EffectOutcome, EffectPermit, EffectRunner, EffectTarget,
    Endpoint, ExternalDeclaration, ExternalResponse, ExternalSystem, HttpSystem, LookupAnswer,
    Shown,
};
use rtk_types::{
    DurationMs, EffectClass, Generation, HasOutcome, MessageRef, Outcome, Param, RegistrationId,
    RequestId, Timestamp,
};
use rtk_wasm::{
    Capability, E2_SENDS, GatewayExecution, InvocationScope, OperationDescriptor,
    ipc::{EffectAnswer, EffectCall, SecretCall},
    lookup_origin,
};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use zeroize::Zeroizing;

/// How often a call that provably never left is tried again in one invocation, and the first wait.
const UNSENT_RETRIES: u32 = 3;
const UNSENT_WAIT: std::time::Duration = std::time::Duration::from_millis(500);

/// What the endpoint admitted for one invocation. The child's effect call must match it.
pub(crate) struct Admitted {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub scope: InvocationScope,
    /// The extension as what comes of the invocation names it (§16.2c).
    pub origin: rtk_proto::ExtensionOrigin,
    pub message: MessageRef,
    /// The operation as the module's verified manifest defines it.
    pub operation: OperationDescriptor,
    /// The grants this invocation was admitted under.
    pub grants: Vec<AdmittedGrant>,
}

/// One grant an invocation was admitted under: the request that made it, what it confers, and
/// when it stops conferring it (§16.4: capabilities expire, and with the invocation).
pub(crate) struct AdmittedGrant {
    pub source: RequestId,
    pub capability: Capability,
    pub expires_at: Timestamp,
}

impl Admitted {
    /// Whether a grant of exactly `capability` still confers it at `now`.
    pub fn holds(&self, capability: &Capability, now: Timestamp) -> bool {
        self.grants
            .iter()
            .any(|grant| grant.capability == *capability && now < grant.expires_at)
    }
}

/// What the operator's signed manifest says of the system an operation calls. An E3 operation's
/// origin promises nothing. An E2 operation's keeps the key for a stated time and answers a lookup
/// by it.
pub(super) fn declaration(operation: &OperationDescriptor) -> ExternalDeclaration {
    let keyed = operation.outcome_lookup.is_some();
    ExternalDeclaration {
        durable_external_keys: keyed,
        external_lookup: keyed,
        external_retention: operation
            .external_retention
            .filter(|_| keyed)
            .unwrap_or(DurationMs::ZERO),
        duplicate_tolerant: operation.duplicate_tolerant,
    }
}

/// The system behind `target`, called and asked as the signed manifest says.
fn http(
    network: &rtk_net::Network,
    operation: &OperationDescriptor,
    target: &str,
    request_bytes: usize,
    response_bytes: usize,
) -> HttpSystem {
    HttpSystem::new(
        network.clone(),
        rtk_net::Limits {
            request_bytes: request_bytes.max(1),
            response_bytes,
            ..Default::default()
        },
        EffectTarget {
            effect_url: target.to_owned(),
            lookup_url: operation.outcome_lookup.clone(),
            declaration: declaration(operation),
        },
    )
}

/// A missing key can still be in flight. A final negative promises that
/// the sink also fences any delayed delivery of this key.
enum Answer {
    Done(ExternalResponse),
    Absent,
    Missing,
    Unknown,
}

async fn asked(http: &HttpSystem, permit: &EffectPermit) -> Answer {
    let Some(reply) = http.lookup_response(permit).await else {
        return Answer::Unknown;
    };
    match reply.status.as_u16() {
        200 => Answer::Done(ExternalResponse {
            status: Some(200),
            body: reply.body.to_vec(),
        }),
        404 if reply.body.as_slice() == b"confirmed-not-done" => Answer::Absent,
        404 => Answer::Missing,
        _ => Answer::Unknown,
    }
}

/// What the system an extension called says about one attempt.
pub(crate) enum Looked {
    Shown(Shown),
    /// It does not know the key, now.
    Missing,
    Unanswered,
}

/// Read only. A retired request cannot resume, even on an ordinary miss.
pub(crate) async fn looked_up(
    service: &super::service::Extensions,
    operation: &OperationDescriptor,
    permit: &EffectPermit,
) -> Looked {
    let Some(prefix) = operation.outcome_lookup.as_deref() else {
        return Looked::Unanswered;
    };
    let limit = rtk_types::defaults::RESPONSE_BODY_READ_MAX as usize;
    match asked(&http(&service.network, operation, prefix, 0, limit), permit).await {
        Answer::Done(response) => Looked::Shown(Shown {
            resolution: Resolution::ConfirmedDone,
            response: Some(response),
            note: "the system the extension called shows that it acted on this call's key".into(),
        }),
        Answer::Missing => Looked::Missing,
        Answer::Absent => Looked::Shown(Shown {
            resolution: Resolution::ConfirmedNotDone,
            response: None,
            note: "the extension's call did not take effect".into(),
        }),
        Answer::Unknown => Looked::Unanswered,
    }
}

// No guest runs here. Revalidate the original signed network grant and
// request, then let the runner verify the exact input against the attempt.
pub(super) async fn resume(
    endpoint: &Endpoint,
    client: &BrokerClient,
    service: &super::service::Extensions,
    operation: &OperationDescriptor,
    permit: &EffectPermit,
) -> Result<(), Outcome> {
    let runner = EffectRunner::new(endpoint.clone());
    let Some((input, source, sends)) = runner
        .extension_replay(client, permit)
        .await
        .map_err(|e| e.outcome())?
    else {
        return Ok(());
    };
    if sends == 0 || sends >= E2_SENDS {
        return Ok(());
    }
    let (scope, network_call, original): (
        InvocationScope,
        rtk_wasm::NetworkRequest,
        OperationDescriptor,
    ) = rtk_codec::from_slice(&input).map_err(|_| Outcome::Malformed)?;
    let verified = endpoint
        .verified_request(permit.space, permit.request)
        .await
        .map_err(|e| e.outcome())?;
    let held = endpoint
        .verified_request(permit.space, source)
        .await
        .map_err(|e| e.outcome())?;
    let grant: rtk_wasm::Grant =
        rtk_codec::from_slice(&held.arguments).map_err(|_| Outcome::Malformed)?;
    if original != *operation
        || operation.effective_class() != EffectClass::E2
        || scope.space != permit.space
        || scope.request != permit.request
        || scope.principal != verified.requester
        || scope.operation != operation.name
        || verified.operation != operation.name.to_string()
        || verified.effect_class != EffectClass::E2
        || held.operation != "ext:grant:network"
        || grant.space != scope.space
        || grant.principal != scope.principal
        || grant.operation != scope.operation
        || grant.invocation.is_some_and(|id| id != scope.request)
    {
        return Err(Outcome::PolicyDenied);
    }
    // The request and exact network call survive a change of executor.
    // Instance and generation belong to the signed grant, not the target.
    let call = EffectCall {
        context: rtk_wasm::EffectContext {
            instance: grant.instance,
            generation: grant.generation,
            scope: scope.clone(),
            class: original.effective_class(),
            stance: original.effective_stance(),
        },
        network: network_call,
    };
    let admitted = Admitted {
        instance: grant.instance,
        generation: grant.generation,
        origin: rtk_proto::ExtensionOrigin {
            operation: scope.operation.clone(),
            module: None,
        },
        scope,
        message: verified.message,
        operation: original,
        grants: vec![AdmittedGrant {
            source,
            capability: grant.capability,
            expires_at: grant.expires_at,
        }],
    };
    let _lifecycle = service
        .continuation(endpoint, client, permit, &admitted)
        .await
        .map_err(|error| error.outcome())?;
    run(
        endpoint,
        client,
        &service.network,
        &admitted,
        call,
        Some((permit, sends)),
    )
    .await?;
    Ok(())
}

struct NetworkSystem<'a> {
    endpoint: &'a Endpoint,
    admitted: &'a Admitted,
    http: HttpSystem,
    /// The origin of `target`.
    origin: String,
    target: String,
    body: Zeroizing<Vec<u8>>,
    replay: Option<(Zeroizing<Vec<u8>>, RequestId, u32)>,
    // Consume the preceding GET once, while recovering that exact attempt.
    missing: AtomicBool,
    /// How often this run may still send.
    sends: AtomicU32,
    /// An earlier send under this key has no known outcome: the system was asked and had not acted
    /// on it, which does not say that it never will.
    earlier_open: AtomicBool,
}
impl ExternalSystem for NetworkSystem<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        declaration(&self.admitted.operation)
    }
    fn extension_lookup(&self) -> Option<&str> {
        self.admitted.operation.outcome_lookup.as_deref()
    }
    fn extension_replay(&self) -> Option<(&[u8], RequestId, u32)> {
        self.replay
            .as_ref()
            .map(|(input, source, sends)| (input.as_slice(), *source, *sends))
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn disclosure(&self) -> Option<Disclosure> {
        // The message plaintext leaves the group to the pinned destination (§7.10, §16.2a).
        Some(Disclosure {
            object: rtk_proto::DisclosedObject::Message(self.admitted.message),
            path: rtk_proto::DisclosurePath::Projection,
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            host_operated: false,
            expiry: None,
        })
    }
    async fn call(&self, permit: &EffectPermit, operation: &str, _: &[u8]) -> CallResult {
        let may_send = self
            .sends
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        // The runner just checked the committed approval. Planning it again
        // here would require a second approval for the same permit.
        let result = if may_send
            && self.admitted.holds(
                &Capability::Network {
                    origin: self.origin.clone(),
                },
                self.endpoint.now(),
            ) {
            self.http.call(permit, operation, &self.body).await
        } else {
            CallResult::NotSent
        };
        let earlier_open = self.earlier_open.load(Ordering::Relaxed);
        match result {
            // A 2xx says the sink accepted the request, and nothing follows about what it did
            // with it (§17.3). Only the operation's own contract makes a response completion;
            // without that, the outcome is unknown and never recorded as success (§10.2, P8).
            CallResult::Done(response)
                if !response
                    .status
                    .is_some_and(|status| self.admitted.operation.completion.contains(&status)) =>
            {
                CallResult::Ambiguous(response)
            }
            // That this send failed for certain says nothing about the one before it, and the
            // effect is one: it stays unknown until the system shows it or a person settles it.
            CallResult::Refused(response) if earlier_open => CallResult::Ambiguous(response),
            CallResult::NotSent if earlier_open => CallResult::Ambiguous(ExternalResponse {
                status: None,
                body: Vec::new(),
            }),
            result => result,
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        let answer = if self.missing.swap(false, Ordering::Relaxed) {
            Answer::Missing
        } else {
            asked(&self.http, permit).await
        };
        match answer {
            Answer::Done(response) => LookupAnswer::Found(response),
            // "Not acted on" is what permits another send. Where none is left, or the invocation
            // lost its authority to send meanwhile, the outcome stays open: for the reconciler,
            // for the request to be invoked again, or for a person.
            Answer::Missing => {
                self.earlier_open.store(true, Ordering::Relaxed);
                if self.sends.load(Ordering::Relaxed) == 0
                    || authorized(self.endpoint, self.admitted, &self.origin)
                        .await
                        .is_err()
                {
                    LookupAnswer::Unknown
                } else {
                    LookupAnswer::NotFound
                }
            }
            Answer::Absent | Answer::Unknown => LookupAnswer::Unknown,
        }
    }
}

/// Whether the invocation may send to `origin` now: the request, and a grant that confers exactly
/// this origin, verify, and the space allows the destination.
async fn authorized(endpoint: &Endpoint, admitted: &Admitted, origin: &str) -> Result<(), Outcome> {
    endpoint
        .verified_request(admitted.scope.space, admitted.scope.request)
        .await
        .map_err(|error| error.outcome())?;
    // A grant that has expired since admission confers nothing either, however long the
    // request itself stays valid: a process that waits for its grant to lapse gains nothing.
    let wanted = Capability::Network {
        origin: origin.to_owned(),
    };
    let mut named = false;
    for grant in admitted
        .grants
        .iter()
        .filter(|grant| grant.capability == wanted)
    {
        named = true;
        endpoint
            .verified_grant(
                admitted.scope.space,
                grant.source,
                Some((admitted.scope.operation.to_string(), Vec::new())),
            )
            .await
            .map_err(|error| error.outcome())?;
    }
    if !named {
        return Err(Outcome::CapabilityAbsent);
    }
    if !admitted.holds(&wanted, endpoint.now()) {
        return Err(Outcome::PolicyDenied);
    }
    endpoint
        .authorize_egress_destination(admitted.scope.space, super::service::fetch_service(origin)?)
        .await
        .map_err(|error| error.outcome())?;
    Ok(())
}

/// Run an effect, and again a bounded number of times while the journal proves that nothing left
/// (§10.2: a failure before the call is no attempt at the effect, so it is retried whatever the
/// class). Each run journals its own attempt. The invocation's deadline ends the wait.
async fn run_unsent<S: ExternalSystem>(
    runner: &EffectRunner,
    client: &BrokerClient,
    space: rtk_types::SpaceId,
    request: RequestId,
    system: &S,
    class: EffectClass,
) -> rtk_sdk::Result<EffectOutcome> {
    let mut wait = UNSENT_WAIT;
    for again in 1..=UNSENT_RETRIES {
        let result = runner.run(client, space, request, system).await;
        let retry = class == EffectClass::E3
            && matches!(&result, Err(error) if error.outcome() == Outcome::TargetUnavailable)
            && runner.last_never_left(space, request).await?;
        if !retry {
            return result;
        }
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Extension,
            "extension call not sent; trying again",
            space = space,
            request = request,
            again = again
        );
        let mut jitter = [0];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut jitter);
        tokio::time::sleep(wait + wait * u32::from(jitter[0]) / 512).await;
        wait *= 2;
    }
    runner.run(client, space, request, system).await
}

/// Perform the effect the child asked for, or refuse it. Refusal is always typed.
pub(crate) async fn perform(
    endpoint: &Endpoint,
    client: &BrokerClient,
    network: &rtk_net::Network,
    admitted: &Admitted,
    call: EffectCall,
) -> EffectAnswer {
    match run(endpoint, client, network, admitted, call, None).await {
        Ok(execution) => EffectAnswer::Executed(execution),
        Err(outcome) => EffectAnswer::Refused(outcome),
    }
}

/// Whether the child asks for what this invocation was admitted to do.
fn matches_admission(admitted: &Admitted, context: &rtk_wasm::EffectContext) -> bool {
    context.instance == admitted.instance
        && context.generation == admitted.generation
        && context.scope == admitted.scope
        && context.class == admitted.operation.effective_class()
        && context.stance == admitted.operation.effective_stance()
        && context.class != EffectClass::E1
}

/// Use a credential for the guest through the custodian's gate, as this device's principal would
/// (§7.11, §16.1): under the secret's own policy, class and counts, journaled as an effect of its
/// own. The guest gets the projection, never the value. A repeated invocation of the request reads
/// how a journaled use ended and makes no second one.
pub(crate) async fn use_secret(
    context: &std::sync::Arc<crate::ops::DispatchContext>,
    endpoint: &Endpoint,
    admitted: &Admitted,
    call: SecretCall,
) -> EffectAnswer {
    match gated(context, endpoint, admitted, call).await {
        Ok(output) => EffectAnswer::Used(output),
        Err(outcome) => EffectAnswer::Refused(outcome),
    }
}

async fn gated(
    context: &std::sync::Arc<crate::ops::DispatchContext>,
    endpoint: &Endpoint,
    admitted: &Admitted,
    call: SecretCall,
) -> Result<Zeroizing<Vec<u8>>, Outcome> {
    if !matches_admission(admitted, &call.context) {
        return Err(Outcome::PolicyDenied);
    }
    let (space, request) = (admitted.scope.space, admitted.scope.request);
    let wanted = Capability::SecretUse {
        handle: call.secret.handle,
        use_name: call.secret.use_name.clone(),
    };
    let grant = admitted
        .grants
        .iter()
        .find(|grant| grant.capability == wanted)
        .ok_or(Outcome::CapabilityAbsent)?;
    if !admitted.holds(&wanted, endpoint.now()) {
        return Err(Outcome::PolicyDenied);
    }
    endpoint
        .verified_request(space, request)
        .await
        .map_err(|error| error.outcome())?;
    endpoint
        .verified_grant(
            space,
            grant.source,
            Some((admitted.scope.operation.to_string(), Vec::new())),
        )
        .await
        .map_err(|error| error.outcome())?;
    let args = if call.secret.parameters.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice(&call.secret.parameters).map_err(|_| Outcome::Malformed)?
    };
    let digest = rtk_proto::tagged_digest("ratatoskr.extension.secret-use/1", &request)
        .map_err(|error| error.outcome())?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    let input = rtk_api::dto::SecretUseRequest {
        space,
        request: RequestId::from_bytes(id),
        handle: call.secret.handle,
        use_name: call.secret.use_name.clone(),
        args,
        deadline: grant.expires_at,
    };
    let used = crate::ops::secret::use_secret(input, context.clone(), None)
        .await
        .map_err(|error| error.outcome())?;
    let output = used
        .pointer("/reply/result/output")
        // A person has to confirm the use, or the gate said no.
        .ok_or_else(|| {
            used.pointer("/reply/outcome")
                .and_then(|outcome| serde_json::from_value(outcome.clone()).ok())
                .unwrap_or(Outcome::PolicyDenied)
        })?;
    let output = Zeroizing::new(serde_json::to_vec(output).map_err(|_| Outcome::Malformed)?);
    if output.len() > call.secret.response_limit as usize {
        return Err(Outcome::ExtensionBudgetExceeded {
            axis: rtk_types::MeterAxis::Output,
        });
    }
    Ok(output)
}

async fn run(
    endpoint: &Endpoint,
    client: &BrokerClient,
    network: &rtk_net::Network,
    admitted: &Admitted,
    call: EffectCall,
    resume: Option<(&EffectPermit, u32)>,
) -> Result<GatewayExecution, Outcome> {
    let context = &call.context;
    if !matches_admission(admitted, context) {
        return Err(Outcome::PolicyDenied);
    }
    let destination = rtk_net::Destination::parse(&call.network.destination)
        .map_err(|_| Outcome::PolicyDenied)?;
    if destination.protocol() != rtk_net::Protocol::Https {
        return Err(Outcome::PolicyDenied);
    }
    let origin = destination.origin().as_str().to_owned();
    // Another system's answer says nothing about an effect sent here.
    if let Some(prefix) = &admitted.operation.outcome_lookup
        && lookup_origin(prefix).as_ref() != Some(&origin)
    {
        return Err(Outcome::PolicyDenied);
    }
    // Authority is decided first, at the action boundary. A name no held grant confers is never
    // resolved, because a lookup is itself a way to send data out (§16.2), and it is never
    // journaled or sent.
    authorized(endpoint, admitted, &origin).await?;
    // Only then does the network policy decide, before anything is journaled: a destination it
    // refuses (a private address the operator did not allow, a port, a name that resolves
    // badly) never becomes an attempt. The send validates again, so a changed DNS answer is
    // refused too.
    network
        .validate(destination.clone(), rtk_net::Limits::default())
        .await
        .map_err(|error| error.outcome())?;
    let limit = call
        .network
        .response_limit
        .min(rtk_types::defaults::RESPONSE_BODY_READ_MAX as u32)
        .max(1) as usize;
    let body = Zeroizing::new(call.network.body.clone());
    let sends = if admitted.operation.outcome_lookup.is_some() {
        resume.map_or(E2_SENDS, |(_, left)| left)
    } else {
        // The runner repeats an E3 effect only where the operation allows duplicates, and bounds
        // that itself.
        u32::MAX
    };
    let replay = if admitted.operation.outcome_lookup.is_some() {
        let source = admitted.grants.iter().find(|g| matches!(&g.capability, Capability::Network { origin: granted } if granted == &origin)
            && endpoint.now() < g.expires_at).ok_or(Outcome::PolicyDenied)?.source;
        Some((
            Zeroizing::new(
                rtk_codec::to_vec(&(&call.context.scope, &call.network, &admitted.operation))
                    .map_err(|_| Outcome::Malformed)?,
            ),
            source,
            sends,
        ))
    } else {
        None
    };
    let system = NetworkSystem {
        replay,
        missing: AtomicBool::new(resume.is_some()),
        http: http(
            network,
            &admitted.operation,
            &call.network.destination,
            body.len(),
            limit,
        ),
        endpoint,
        admitted,
        origin,
        target: call.network.destination.clone(),
        body,
        sends: AtomicU32::new(sends),
        earlier_open: AtomicBool::new(resume.is_some()),
    };
    let runner = EffectRunner::for_extension(endpoint.clone(), admitted.origin.clone());
    // A sink that forgets its keys before this endpoint's retries and redrives end is not E2
    // (§10.2). Nothing is journaled or sent under a class it does not have.
    let class = runner
        .classification(&admitted.scope.operation.to_string(), system.declaration())
        .await
        .map_err(|error| error.outcome())?
        .class();
    if class != context.class {
        return Err(Outcome::BoundViolated {
            parameter: Param::DedupRetention,
        });
    }
    let space = admitted.scope.space;
    let request = admitted.scope.request;
    let result = if let Some((asked, _)) = resume {
        runner.resume_extension(client, asked, &system).await
    } else {
        run_unsent(&runner, client, space, request, &system, class).await
    }
    .map_err(|error| error.outcome())?;
    let (status, outcome, output) = match result {
        EffectOutcome::Done { response, .. } => {
            (OutcomeStatus::Done, None, Zeroizing::new(response.body))
        }
        EffectOutcome::FailedDefinite {
            earlier_open: false,
            ..
        } => (
            OutcomeStatus::FailedDefinite,
            Some(Outcome::Failed),
            Zeroizing::new(Vec::new()),
        ),
        EffectOutcome::OutcomeUnknown { reason } => (
            OutcomeStatus::Unknown,
            Some(Outcome::OutcomeUnknown { reason }),
            Zeroizing::new(Vec::new()),
        ),
        // It happened, and there is no response to pass to the guest: neither an empty one nor a
        // failure. `invoke` tells its caller what the closed request says.
        EffectOutcome::DoneWithoutAnswer { .. } | EffectOutcome::Recovered { .. } => {
            return Err(Outcome::OutcomeUnknown { reason: None });
        }
        EffectOutcome::FailedDefinite { .. } | EffectOutcome::Abandoned => (
            OutcomeStatus::Unknown,
            Some(Outcome::OutcomeUnknown { reason: None }),
            Zeroizing::new(Vec::new()),
        ),
    };
    // The journal, not this reply, is the record of the attempt. Name the attempt the runner
    // acknowledged so the extension's swap report can list it while its outcome is unknown.
    let attempt = runner
        .journaled_attempt(space, request)
        .await
        .map_err(|error| error.outcome())?
        .ok_or_else(|| outcome.clone().unwrap_or(Outcome::JournalUnavailable))?
        .statement;
    Ok(GatewayExecution {
        attempt,
        status,
        outcome,
        output,
    })
}
