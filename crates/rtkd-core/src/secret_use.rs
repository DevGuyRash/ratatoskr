//! `secret.use{handle, use, parameters}` through the local API (PRD §7.11 "Using a secret",
//! §10.2, §10.3): one operation of a bound-use adapter, for a caller this daemon mediates (X1) and
//! a custodian that is separate from it (SC-1 or SC-2). It is how a secret is used where no tool
//! runs confined: on macOS and Windows, and with a custodian on another machine.
//!
//! The caller names a use and its typed parameters and reads the adapter's projection; the value
//! stays with the custodian. The use goes through the same gate path as the daemon's own workers
//! ([`SecretUse`]). An operation with an external effect is journaled before the custodian is
//! asked, under the caller's request ID: the same call again reads that effect's outcome and
//! never causes a second one. Contained and veiled uses run a tool, which `rtk run` does.
use crate::{
    Error, Result,
    notify_worker::{BoundUse, Custody, SecretUse, Used},
    ops::{DispatchContext, domain},
};
use rtk_api::{
    OperationId,
    dto::{SecretUseRequest, SecretUseResult},
};
use rtk_sdk::{
    CallResult, EffectOutcome, EffectPermit, EffectRunner, ExternalDeclaration, ExternalResponse,
    ExternalSystem, LookupAnswer, RequestSpec,
};
use rtk_secrets::policy::{Destination, UseForm};
use rtk_types::{
    AttemptId, CustodianClass, DurationMs, EffectClass, EnforcementClass, Generation, HasOutcome,
    MraClass, Outcome, SecretUseDeniedReason, UseClass,
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

const WAIT: Duration = Duration::from_secs(30);
const OPERATION: &str = "secret.use";

/// `args`: the same shape a confined tool sends its session, without the use it names.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    #[serde(default)]
    parameters: BTreeMap<String, Value>,
    /// The document of an operation that consumes one.
    #[serde(default)]
    content_base64: Option<String>,
}

fn outside(context: &'static str) -> Error {
    Error::refused(
        Outcome::SecretUseDenied {
            reason: Some(SecretUseDeniedReason::OutsideAdapter),
        },
        context,
    )
}

pub(crate) async fn use_secret(
    input: SecretUseRequest,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let ceremony = |proposal, reason| {
        crate::api::reported(
            OperationId::SecretUse,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(reason),
        )
    };
    let classes = context.current_classes().await;
    if classes.custodian == CustodianClass::Sc3 || classes.enforcement == EnforcementClass::X0 {
        return Err(Error::refused(
            Outcome::UnsupportedForRecipient,
            context
                .custodian
                .as_ref()
                .and_then(crate::custody::CustodianPeer::withheld)
                .unwrap_or("S2 needs SC-1 or SC-2 custody and X1 or X2 on the path of use"),
        ));
    }
    let custodian = context
        .custodian
        .clone()
        .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "custodian peer"))?;
    let record = crate::secret_state::load(&context.state_dir, input.handle)?;
    if record.space != input.space {
        return Err(Error::refused(
            Outcome::NotFound,
            "the secret is not of this space",
        ));
    }
    if record.payload.is_none() {
        return ceremony(record.proposal.id, "secret activation");
    }
    let clause = record
        .policy
        .uses
        .iter()
        .find(|clause| clause.name == input.use_name)
        .ok_or_else(|| outside("the secret's policy has no such use"))?;
    let UseForm::Bound {
        adapter, operation, ..
    } = &clause.form
    else {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "a contained or veiled use runs a tool: use rtk run",
        ));
    };
    let manifest = rtk_custodian::adapter::built(adapter)
        .ok_or_else(|| Error::absent("the bound-use adapter is not built"))?
        .operation(operation)
        .map_err(domain)?;
    if manifest
        .params
        .iter()
        .any(|param| param.name == "reservation_sha256")
    {
        return Err(Error::absent(
            "a provider call reserves against a run's budget ledger: use rtk run",
        ));
    }
    let reveal_equivalent = clause.class == UseClass::Mediated(MraClass::Mra4);
    if reveal_equivalent
        && !record
            .grants
            .iter()
            .any(|grant| grant.grant.statement.use_name == clause.name)
    {
        return ceremony(record.proposal.id, "creator pass-through grant");
    }
    let arguments: Arguments = serde_json::from_value(input.args)
        .map_err(|_| Error::malformed("secret use parameters"))?;
    let parameters =
        rtk_custodian::adapter::typed_parameters(arguments.parameters).map_err(domain)?;
    let content = arguments
        .content_base64
        .map(|content| data_encoding::BASE64.decode(content.as_bytes()))
        .transpose()
        .map_err(|_| Error::malformed("secret use content"))?;
    if content.is_some() != manifest.content_max.is_some() {
        return Err(outside("the operation's document"));
    }
    let now = endpoint.endpoint().now();
    let deadline = input.deadline.min(record.policy.expires);
    if deadline <= now {
        return Err(Error::refused(Outcome::TimedOut, "secret use deadline"));
    }

    // Decide on current authority: a restarted endpoint refreshes it before its first use.
    let client = endpoint.sequencer().await?;
    client.refresh_authority().await.map_err(domain)?;
    endpoint
        .endpoint()
        .secret_gate_state(record.space, "secret:use".into())
        .await
        .and_then(|state| state.require())
        .map_err(|error| Error::refused(error.outcome(), "secret use authority"))?;

    let custody = SecretUse::new(context.clone(), Arc::new(custodian));
    let wanted = BoundUse::typed(clause.name.clone(), parameters, content);
    let (output, attempt) = if clause.effect == EffectClass::E1 {
        let used = custody.run(input.handle, wanted, None).await;
        // No worker comes back to a rejected signature's record that is still held here.
        custody.tell_rejections(true).await?;
        match used {
            Used::Done(output) => (output, None),
            Used::Refused(outcome) => {
                return Err(Error::refused(outcome, "custodian refused the secret use"));
            }
            Used::Unknown => {
                return Err(Error::refused(
                    Outcome::OutcomeUnknown { reason: None },
                    "the custodian's answer was lost",
                ));
            }
        }
    } else {
        let use_ = Journaled {
            custody: &custody,
            handle: input.handle,
            arguments: rtk_codec::to_vec(&(input.handle, wanted.name(), wanted.parameters()))
                .map_err(domain)?,
            wanted,
            target: match &clause.destination {
                Destination::Origin { origin, .. } => origin.clone(),
                Destination::Executable { .. } => return Err(outside("the use's destination")),
            },
            attempt: Mutex::new(None),
        };
        let spec = RequestSpec {
            space: record.space,
            thread: endpoint
                .endpoint()
                .space_position(record.space)
                .await
                .map_err(domain)?
                .main_thread,
            op: OPERATION.into(),
            args: use_.arguments.clone(),
            capability: endpoint
                .endpoint()
                .request_capability(
                    record.space,
                    OPERATION.into(),
                    deadline
                        .saturating_since(now)
                        .min(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME),
                )
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret effect capability"))?,
            deadline,
            parent: None,
            audience: rtk_proto::Audience::Principals(BTreeSet::from([endpoint.principal()])),
            wake: rtk_types::WakeLevel::None,
            wake_targets: BTreeSet::new(),
        };
        let output = perform(endpoint.endpoint(), &client, spec, input.request, &use_).await?;
        let attempt = *use_.attempt.lock().unwrap_or_else(PoisonError::into_inner);
        (output, attempt)
    };
    crate::api::completed(
        OperationId::SecretUse,
        SecretUseResult {
            handle: input.handle,
            output,
            use_class: clause.class,
            attempt,
            reveal_equivalent,
        },
    )
}

/// Journal the use under the caller's `request` and perform it, or read how the same call ended.
async fn perform(
    endpoint: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    spec: RequestSpec,
    request: rtk_types::RequestId,
    system: &Journaled<'_>,
) -> Result<Value> {
    let space = spec.space;
    let intent = rtk_proto::tagged_digest("ratatoskr.daemon.secret-use/1", &(space, &spec.args))
        .map_err(domain)?;
    let again = endpoint
        .request_submission(space, request, intent)
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?;
    let outbox = match again {
        Some((outbox, _)) => outbox,
        None => {
            endpoint
                .request_with_id_idempotent(spec, Some(request), request, intent)
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?
                .0
        }
    };
    client
        .wait_accepted(outbox, WAIT)
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret effect request acceptance"))?;
    let runner = EffectRunner::new(endpoint.clone());
    // A repeated call normally finds the request claimed already, and its attempt says the rest.
    let claimed = runner.claim(client, space, request, Generation(1)).await;
    if let Err(error) = claimed
        && again.is_none()
    {
        return Err(Error::refused(error.outcome(), "secret effect claim"));
    }
    match Box::pin(runner.run(client, space, request, system))
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret effect"))?
    {
        EffectOutcome::Done { response, .. } => serde_json::from_slice(&response.body)
            .map_err(|_| Error::malformed("secret use output")),
        EffectOutcome::FailedDefinite { response, .. } => Err(Error::refused(
            std::str::from_utf8(&response.body)
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or(Outcome::Failed),
            "custodian refused the secret use",
        )),
        EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
            Outcome::OutcomeUnknown { reason },
            "whether the use took effect must be reconciled",
        )),
        EffectOutcome::Recovered { .. } | EffectOutcome::Abandoned => Err(Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "the use ended without a result this endpoint holds",
        )),
    }
}

/// One use as the effect runner calls it. No destination of an adapter keeps an idempotency key
/// for us or answers a lookup, so every such use is at most once.
struct Journaled<'a> {
    custody: &'a SecretUse<crate::custody::CustodianPeer>,
    handle: rtk_types::SecretHandleId,
    wanted: BoundUse,
    /// The journaled arguments: the handle, the use and its parameters, a document by digest.
    arguments: Vec<u8>,
    target: String,
    attempt: Mutex<Option<AttemptId>>,
}
impl ExternalSystem for Journaled<'_> {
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
        if op != OPERATION || args != self.arguments {
            return CallResult::NotSent;
        }
        *self.attempt.lock().unwrap_or_else(PoisonError::into_inner) = Some(permit.attempt);
        let response = |body: Vec<u8>| ExternalResponse { status: None, body };
        match self
            .custody
            .run(self.handle, self.wanted.clone(), Some(permit))
            .await
        {
            Used::Done(output) => {
                CallResult::Done(response(serde_json::to_vec(&output).unwrap_or_default()))
            }
            // `failed` says nothing about whether the destination was reached.
            Used::Unknown | Used::Refused(Outcome::Failed) => {
                CallResult::Ambiguous(response(Vec::new()))
            }
            Used::Refused(outcome) => {
                CallResult::Refused(response(outcome.to_string().into_bytes()))
            }
        }
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
}
