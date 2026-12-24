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
    delegates::Live,
    notify_worker::{BoundUse, Custody, SecretUse, Used},
    ops::{DispatchContext, domain},
};
use rtk_api::{
    OperationId,
    dto::{SecretUseRequest, SecretUseResult},
};
use rtk_proto::OutcomeStatus;
use rtk_sdk::{
    CallResult, EffectOutcome, EffectPermit, EffectRunner, EffectStanding, ExternalDeclaration,
    ExternalResponse, ExternalSystem, LookupAnswer, RequestSpec,
};
use rtk_secrets::policy::{Destination, UseClause, UseForm};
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

/// What a call names, whatever the secret's policy says of it now.
struct Named {
    wanted: BoundUse,
    document: bool,
    /// The journaled arguments: the handle, the use and its parameters, a document by digest.
    arguments: Vec<u8>,
    /// Which call this is: another one may not take its request.
    intent: [u8; 32],
}
impl Named {
    /// A delegate's call is never its parent's or another delegate's, whatever request ID it names:
    /// what a use returned is for whoever asked.
    fn read(input: &SecretUseRequest, behalf: Option<&Live>) -> Result<Self> {
        let arguments = Arguments::deserialize(&input.args)
            .map_err(|_| Error::malformed("secret use parameters"))?;
        let parameters =
            rtk_custodian::adapter::typed_parameters(arguments.parameters).map_err(domain)?;
        let content = arguments
            .content_base64
            .map(|content| data_encoding::BASE64.decode(content.as_bytes()))
            .transpose()
            .map_err(|_| Error::malformed("secret use content"))?;
        let document = content.is_some();
        let wanted = BoundUse::typed(input.use_name.clone(), parameters, content);
        let arguments = rtk_codec::to_vec(&(input.handle, wanted.name(), wanted.parameters()))
            .map_err(domain)?;
        Ok(Self {
            intent: match behalf {
                None => rtk_proto::tagged_digest(
                    "ratatoskr.daemon.secret-use/1",
                    &(input.space, &arguments),
                ),
                Some(live) => rtk_proto::tagged_digest(
                    "ratatoskr.daemon.delegate-secret-use/1",
                    &(live.delegate.principal, input.space, &arguments),
                ),
            }
            .map_err(domain)?,
            wanted,
            document,
            arguments,
        })
    }
}

/// What a caller asks for, by the secret's own record.
struct Asked {
    record: crate::secret_state::Usable,
    clause: UseClause,
    manifest: &'static rtk_custodian::adapter::OperationManifest,
    wanted: BoundUse,
    /// How the use is journaled; one without an external effect is not.
    journaled: Option<Call>,
}
struct Call {
    arguments: Vec<u8>,
    target: String,
    intent: [u8; 32],
}
impl Asked {
    async fn read(
        input: &SecretUseRequest,
        named: Result<Named>,
        context: &DispatchContext,
    ) -> Result<Self> {
        let record = crate::bound_use::usable(context, input.handle).await?;
        if record.space != input.space {
            return Err(Error::refused(
                Outcome::NotFound,
                "the secret is not of this space",
            ));
        }
        let clause = record
            .policy
            .uses
            .iter()
            .find(|clause| clause.name == input.use_name)
            .cloned()
            .ok_or_else(|| outside("the secret's policy has no such use"))?;
        let UseForm::Bound {
            adapter, operation, ..
        } = &clause.form
        else {
            crate::secret_state::require_bound(context.endpoint()?.enrolls_as(), false)?;
            return Err(Error::absent(
                "a contained or veiled use runs a tool: use rtk run",
            ));
        };
        let manifest = rtk_custodian::adapter::built(adapter)
            .ok_or_else(|| Error::absent("the bound-use adapter is not built"))?
            .operation(operation)
            .map_err(domain)?;
        let Named {
            wanted,
            document,
            arguments,
            intent,
        } = named?;
        if document != manifest.content_max.is_some() {
            return Err(outside("the operation's document"));
        }
        let journaled = if clause.effect == EffectClass::E1 {
            None
        } else {
            let Destination::Origin { origin, .. } = &clause.destination else {
                return Err(outside("the use's destination"));
            };
            Some(Call {
                intent,
                arguments,
                target: origin.clone(),
            })
        };
        Ok(Self {
            record,
            clause,
            manifest,
            wanted,
            journaled,
        })
    }
}

pub(crate) async fn use_secret(
    input: SecretUseRequest,
    context: Arc<DispatchContext>,
    behalf: Option<Arc<Live>>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let classes = context.current_classes().await;
    let separate =
        classes.custodian != CustodianClass::Sc3 && classes.enforcement != EnforcementClass::X0;
    let unsupported = || {
        Error::refused(
            Outcome::UnsupportedForRecipient,
            context
                .custodian
                .as_ref()
                .and_then(crate::custody::CustodianPeer::withheld)
                .unwrap_or("S2 needs SC-1 or SC-2 custody and X1 or X2 on the path of use"),
        )
    };
    let request = input.request;
    let runner = EffectRunner::new(endpoint.endpoint().clone());
    // The same call, once it may have reached the destination, reads how that ended: nothing that
    // changed since, the secret's policy and the call's deadline included, can make it one that
    // did not happen. Only this endpoint's own records can show that it did not.
    let named = Named::read(&input, behalf.as_deref());
    let earlier = match &named {
        Ok(named) => endpoint
            .endpoint()
            .request_submission(input.space, request, named.intent)
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?,
        Err(_) => None,
    };
    let begun = earlier.is_some()
        && !matches!(
            runner.standing(input.space, request).await,
            Ok(EffectStanding::NotDone)
        );
    let asked = Asked::read(&input, named, &context).await;
    if begun && !matches!(&asked, Ok(asked) if asked.journaled.is_some()) {
        return Err(recorded(&runner, input.space, request).await);
    }
    let Asked {
        record,
        clause,
        manifest,
        wanted,
        journaled,
    } = match asked {
        Err(_) if !separate => return Err(unsupported()),
        asked => asked?,
    };
    let handle = record.policy.handle;
    // An agent with an identity of its own here has no custodian of its own (§4.9).
    let custodian = context.custodian.clone().ok_or_else(|| {
        Error::absent("this agent has no custodian: the daemon's first identity uses secrets")
    })?;
    let reveal_equivalent = clause.class == UseClass::Mediated(MraClass::Mra4);
    let answer = |output, attempt| {
        crate::api::completed(
            OperationId::SecretUse,
            SecretUseResult {
                handle,
                output,
                use_class: clause.class,
                attempt,
                reveal_equivalent,
            },
        )
        .map_err(|_| unknown("the use was performed, and its output does not fit an answer"))
    };
    let custodian = Arc::new(custodian);
    let custody = SecretUse::within(
        context.clone(),
        custodian.clone(),
        context.lifecycle.bound_uses.clone(),
    )
    .on_behalf_of(behalf.clone());
    if begun && let Some(call) = &journaled {
        let use_ = Journaled::new(&custody, &custodian, handle, wanted, call);
        let client = endpoint.sequencer().await.map_err(|_| {
            unknown("the use began, and no broker is attached to read how it ended")
        })?;
        let output = outcome(&runner, &client, record.space, request, &use_, true).await?;
        let attempts = runner.attempts(record.space, request).await;
        return answer(
            output,
            attempts.ok().and_then(|attempts| attempts.last().copied()),
        );
    }
    if !separate {
        return Err(unsupported());
    }
    if record.payload.is_none() {
        return crate::api::reported(
            OperationId::SecretUse,
            Outcome::CeremonyRequired,
            record.proposal,
            Some("secret activation"),
        );
    }
    if manifest
        .params
        .iter()
        .any(|param| param.name == "reservation_sha256")
    {
        return Err(Error::absent(
            "a provider call reserves against a run's budget ledger: use rtk run",
        ));
    }
    if reveal_equivalent && record.grant(&clause.name).is_none() {
        return crate::custody::ungranted(OperationId::SecretUse, record.proposal);
    }
    if record.policy.budget.mode == rtk_secrets::budget::BudgetMode::Sequenced {
        return Err(Error::absent(
            "a use of a sequenced budget wins its slot in a run: use rtk run",
        ));
    }
    let now = endpoint.endpoint().now();
    let mut deadline = input.deadline.min(record.policy.expires);
    if let Some(live) = &behalf {
        deadline = deadline.min(live.delegate.scope.expires);
    }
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
    let delegated = match &behalf {
        Some(live) => Some(crate::ops::delegate::using(live, handle, request).await?),
        None => None,
    };

    let Some(call) = journaled else {
        return match custody.run(handle, wanted, None).await {
            Used::Done(output) => answer(output, None),
            Used::Refused(outcome) => Err(custodian.refusal(outcome)),
            Used::Unknown => Err(unknown("the custodian's answer was lost")),
        };
    };
    let use_ = Journaled::new(&custody, &custodian, handle, wanted, &call);
    let outbox = match earlier {
        Some((outbox, _)) => outbox,
        None => {
            let main = endpoint
                .endpoint()
                .space_position(record.space)
                .await
                .map_err(domain)?
                .main_thread;
            let mut spec = RequestSpec {
                space: record.space,
                thread: behalf
                    .as_ref()
                    .map_or(main, |live| live.journal_thread(main)),
                op: OPERATION.into(),
                args: call.arguments.clone(),
                capability: rtk_proto::CapabilityRef(Vec::new()),
                deadline,
                parent: None,
                audience: rtk_proto::Audience::Principals(BTreeSet::from([endpoint.principal()])),
                wake: rtk_types::WakeLevel::None,
                wake_targets: BTreeSet::new(),
            };
            let submitted = match delegated {
                Some(delegated) => {
                    delegated
                        .request_idempotent(request, spec, call.intent)
                        .await
                }
                None => {
                    spec.capability = endpoint
                        .endpoint()
                        .request_capability(
                            record.space,
                            OPERATION.into(),
                            deadline
                                .saturating_since(now)
                                .min(rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME),
                        )
                        .await
                        .map_err(|error| {
                            Error::refused(error.outcome(), "secret effect capability")
                        })?;
                    endpoint
                        .endpoint()
                        .request_with_id_idempotent(spec, Some(request), request, call.intent)
                        .await
                }
            };
            submitted
                .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?
                .0
        }
    };
    client
        .wait_accepted(outbox, WAIT)
        .await
        .map_err(|error| Error::refused(error.outcome(), "secret effect request acceptance"))?;
    // An earlier call may have claimed the request and stopped there.
    if let Err(error) = runner
        .claim(&client, record.space, request, Generation(1))
        .await
        && earlier.is_none()
    {
        return Err(Error::refused(error.outcome(), "secret effect claim"));
    }
    let output = outcome(&runner, &client, record.space, request, &use_, false).await?;
    let attempt = *use_.attempt.lock().unwrap_or_else(PoisonError::into_inner);
    answer(output, attempt)
}

fn unknown(context: &'static str) -> Error {
    Error::refused(Outcome::OutcomeUnknown { reason: None }, context)
}

/// How a use that began ended, by its record alone: the secret's policy no longer covers it, so
/// nothing is asked of the custodian again and nothing the use returned is released.
async fn recorded(
    runner: &EffectRunner,
    space: rtk_types::SpaceId,
    request: rtk_types::RequestId,
) -> Error {
    let last = runner
        .attempts(space, request)
        .await
        .ok()
        .and_then(|attempts| attempts.last().copied());
    let status = runner
        .outcome_records(space, request)
        .await
        .ok()
        .and_then(|records| {
            records
                .into_iter()
                .find(|record| Some(record.statement.attempt_id) == last)
        })
        .map(|record| record.statement.status);
    match status {
        Some(OutcomeStatus::FailedDefinite) => {
            Error::refused(Outcome::Failed, "the use was refused at its destination")
        }
        Some(OutcomeStatus::Done) => {
            unknown("the use was performed, and the secret's policy no longer releases its output")
        }
        _ => unknown("the use began, and the secret's policy no longer covers it"),
    }
}

/// Perform the claimed use, or read how its attempt ended. Once an attempt has `begun`, here or in
/// an earlier call, whatever fails leaves its effect in doubt (§10.2, §10.3).
async fn outcome(
    runner: &EffectRunner,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
    request: rtk_types::RequestId,
    system: &Journaled<'_>,
    begun: bool,
) -> Result<Value> {
    let ended = Box::pin(runner.run(client, space, request, system))
        .await
        .map_err(|error| {
            let began = system
                .attempt
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some();
            if begun || began {
                unknown("the use began, and its outcome could not be recorded or read")
            } else {
                Error::refused(error.outcome(), "secret effect")
            }
        })?;
    match ended {
        EffectOutcome::Done { response, .. } => serde_json::from_slice(&response.body)
            .map_err(|_| unknown("the use was performed, and its output cannot be read")),
        EffectOutcome::FailedDefinite { response, .. } => Err(system.custodian.refusal(
            std::str::from_utf8(&response.body)
                .ok()
                .and_then(|text| text.parse().ok())
                .unwrap_or(Outcome::Failed),
        )),
        EffectOutcome::OutcomeUnknown { reason } => Err(Error::refused(
            Outcome::OutcomeUnknown { reason },
            "whether the use took effect must be reconciled",
        )),
        EffectOutcome::Recovered { .. } | EffectOutcome::Abandoned => Err(unknown(
            "the use ended without a result this endpoint holds",
        )),
    }
}

/// One use as the effect runner calls it. No destination of an adapter keeps an idempotency key
/// for us or answers a lookup, so every such use is at most once.
struct Journaled<'a> {
    custody: &'a SecretUse<crate::custody::CustodianPeer>,
    custodian: &'a crate::custody::CustodianPeer,
    handle: rtk_types::SecretHandleId,
    wanted: BoundUse,
    arguments: Vec<u8>,
    target: String,
    attempt: Mutex<Option<AttemptId>>,
}
impl<'a> Journaled<'a> {
    fn new(
        custody: &'a SecretUse<crate::custody::CustodianPeer>,
        custodian: &'a crate::custody::CustodianPeer,
        handle: rtk_types::SecretHandleId,
        wanted: BoundUse,
        call: &Call,
    ) -> Self {
        Self {
            custody,
            custodian,
            handle,
            wanted,
            arguments: call.arguments.clone(),
            target: call.target.clone(),
            attempt: Mutex::new(None),
        }
    }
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
    fn private(&self) -> bool {
        true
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
            Used::Unknown => CallResult::Ambiguous(response(Vec::new())),
            Used::Refused(outcome) => {
                CallResult::Refused(response(outcome.to_string().into_bytes()))
            }
        }
    }
    async fn lookup(&self, _: &EffectPermit) -> LookupAnswer {
        LookupAnswer::Unknown
    }
}
