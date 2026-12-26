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
//! asked by `crate::reconciler`, which never sends.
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
    ipc::{EffectAnswer, EffectCall},
    lookup_origin,
};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use zeroize::Zeroizing;

/// What the endpoint admitted for one invocation. The child's effect call must match it.
pub(crate) struct Admitted {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub scope: InvocationScope,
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

/// Only the key leaves the endpoint after the invocation has ended (§16.4).
pub(crate) async fn looked_up(
    network: &rtk_net::Network,
    operation: &OperationDescriptor,
    permit: &EffectPermit,
    never_started: bool,
) -> Option<Shown> {
    let prefix = operation.outcome_lookup.as_deref()?;
    let limit = rtk_types::defaults::RESPONSE_BODY_READ_MAX as usize;
    match asked(&http(network, operation, prefix, 0, limit), permit).await {
        Answer::Done(response) => Some(Shown {
            resolution: Resolution::ConfirmedDone,
            response: Some(response),
            note: "the system the extension called shows that it acted on this call's key".into(),
        }),
        Answer::Missing if !never_started => None,
        Answer::Absent | Answer::Missing => Some(Shown {
            resolution: Resolution::ConfirmedNotDone,
            response: None,
            note: "the extension's call did not take effect".into(),
        }),
        Answer::Unknown => None,
    }
}

struct NetworkSystem<'a> {
    endpoint: &'a Endpoint,
    admitted: &'a Admitted,
    http: HttpSystem,
    /// The origin of `target`.
    origin: String,
    target: String,
    body: Zeroizing<Vec<u8>>,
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
        // The body is the guest's; the attempt commits to the request's own arguments and target.
        let result = if may_send {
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
        match asked(&self.http, permit).await {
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
            .verified_request(admitted.scope.space, grant.source)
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

/// Perform the effect the child asked for, or refuse it. Refusal is always typed.
pub(crate) async fn perform(
    endpoint: &Endpoint,
    client: &BrokerClient,
    network: &rtk_net::Network,
    admitted: &Admitted,
    call: EffectCall,
) -> EffectAnswer {
    match run(endpoint, client, network, admitted, call).await {
        Ok(execution) => EffectAnswer::Executed(execution),
        Err(outcome) => EffectAnswer::Refused(outcome),
    }
}

async fn run(
    endpoint: &Endpoint,
    client: &BrokerClient,
    network: &rtk_net::Network,
    admitted: &Admitted,
    call: EffectCall,
) -> Result<GatewayExecution, Outcome> {
    let context = &call.context;
    if context.instance != admitted.instance
        || context.generation != admitted.generation
        || context.scope != admitted.scope
        || context.class != admitted.operation.effective_class()
        || context.stance != admitted.operation.effective_stance()
        || context.class == EffectClass::E1
    {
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
        E2_SENDS
    } else {
        // The runner repeats an E3 effect only where the operation allows duplicates, and bounds
        // that itself.
        u32::MAX
    };
    let system = NetworkSystem {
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
        earlier_open: AtomicBool::new(false),
    };
    let runner = EffectRunner::new(endpoint.clone());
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
    let result = runner
        .run(client, space, request, &system)
        .await
        .map_err(|error| error.outcome())?;
    let (status, outcome, output) = match result {
        EffectOutcome::Done { response, .. } => {
            (OutcomeStatus::Done, None, Zeroizing::new(response.body))
        }
        EffectOutcome::FailedDefinite { .. } => (
            OutcomeStatus::FailedDefinite,
            Some(Outcome::Failed),
            Zeroizing::new(Vec::new()),
        ),
        EffectOutcome::OutcomeUnknown { reason } => (
            OutcomeStatus::Unknown,
            Some(Outcome::OutcomeUnknown { reason }),
            Zeroizing::new(Vec::new()),
        ),
        EffectOutcome::Recovered { .. } | EffectOutcome::Abandoned => (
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
        .ok_or(Outcome::JournalUnavailable)?
        .statement;
    Ok(GatewayExecution {
        attempt,
        status,
        outcome,
        output,
    })
}
