//! `secret.use{handle, use, parameters}` through the local API (PRD §7.11 "Using a secret",
//! §10.2, §10.3): one use of a secret, for a caller this daemon mediates (X1) and a custodian that
//! is separate from it (SC-1 or SC-2). It is how a secret is used where no tool runs confined: on
//! macOS and Windows, and with a custodian on another machine.
//!
//! The caller names a use of the secret's policy and never gets the value. A bound use takes its
//! adapter's typed parameters and answers the adapter's projection. A contained use takes one
//! request, with the secret's ID where the credential goes, which the custodian puts there toward
//! the pinned origin; the response comes back scrubbed, and the use stays reveal-equivalent. A veiled
//! use takes nothing: its program runs in the custodian's own cell, where the value goes and no
//! caller, and one charged symbol comes back. Each is made with the class of its caller, X1 unless
//! the caller runs confined, and a space that asks for more refuses it
//! ([`crate::bound_use::require_path`]).
//!
//! The use goes through the same gate path as the daemon's own workers ([`SecretUse`]). One with an
//! external effect is journaled before the custodian is asked, under the caller's request ID: the
//! same call again reads that effect's outcome and never causes a second one. A use whose answer is
//! charged to the secret's leak budget is journaled too, whatever its effect: the custodian keeps
//! the answer under the attempt's key, and the same call again gets the same bytes. A provider call
//! reserves its maximum against the monetary ledger the caller names ([`ProviderBudget`]).
use crate::{
    Error, Result,
    delegates::Live,
    notify_worker::{BoundUse, SecretUse, Used},
    ops::{DispatchContext, domain},
    provider_budget::{self, ProviderBudget},
};
use rtk_api::{
    OperationId,
    dto::{SecretUseRequest, SecretUseResult},
};
use rtk_env::log::{Step, note};
use rtk_sdk::{
    CallResult, EffectPermit, EffectRunner, ExternalDeclaration, ExternalResponse, ExternalSystem,
    LookupAnswer,
};
use rtk_secrets::policy::{ContainedForm, Destination, Parameter, UseClause, UseForm};
use rtk_types::{
    AttemptId, CustodianClass, EffectClass, EnforcementClass, Generation, HasOutcome, MraClass,
    Outcome, SecretUseDeniedReason, Timestamp, UseClass,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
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
    /// The document of an operation that consumes one, or the body of `request`.
    #[serde(default)]
    content_base64: Option<String>,
    /// What a contained use sends.
    #[serde(default)]
    request: Option<HttpRequest>,
    /// The monetary ledger a provider call reserves its maximum against, as `rtk run` takes it.
    #[serde(default)]
    budget: Option<rtk_api::dto::Rce<rtk_delivery::BudgetId>>,
}
/// The request of a contained use, to the origin its policy pins. The secret's ID, without
/// `secret:`, stands where the credential goes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpRequest {
    method: String,
    path: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

fn outside(context: &'static str) -> Error {
    Error::refused(
        Outcome::SecretUseDenied {
            reason: Some(SecretUseDeniedReason::OutsideAdapter),
        },
        context,
    )
}

/// What a call gives its use.
enum Given {
    /// Typed parameters, and whether there is a document.
    Typed(BoundUse, bool),
    /// A request, and its body.
    Request(HttpRequest, Vec<u8>),
}

/// What a call names, whatever the secret's policy says of it now.
struct Named {
    given: Given,
    budget: Option<rtk_delivery::BudgetId>,
    /// The handle, the use and its parameters, a document or a request by digest.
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
        let budget = arguments
            .budget
            .map(|ledger| ledger.decode())
            .transpose()
            .map_err(|_| Error::malformed("budget ledger"))?;
        if behalf.is_some() && budget.is_some() {
            return Err(Error::refused(
                Outcome::UnsupportedForReachClass,
                "a delegate spends no budget of its parent",
            ));
        }
        let (given, signed) = match arguments.request {
            None => {
                let document = content.is_some();
                let wanted = BoundUse::typed(input.use_name.clone(), parameters, content);
                let signed = wanted.parameters().clone();
                (Given::Typed(wanted, document), signed)
            }
            Some(_) if !parameters.is_empty() => {
                return Err(Error::malformed(
                    "a use takes typed parameters or a request, not both",
                ));
            }
            Some(request) => {
                let body = content.unwrap_or_default();
                let digest = rtk_proto::tagged_digest(
                    "ratatoskr.daemon.contained-request/1",
                    &(&request, rtk_crypto::sha256(&body)),
                )
                .map_err(domain)?;
                let digest = Parameter::Text(data_encoding::HEXLOWER.encode(&digest));
                (
                    Given::Request(request, body),
                    BTreeMap::from([("request_sha256".to_owned(), digest)]),
                )
            }
        };
        let arguments =
            rtk_codec::to_vec(&(input.handle, &input.use_name, signed)).map_err(domain)?;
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
            given,
            budget,
            arguments,
        })
    }
}

/// The credential-free request of the contained use `clause`, as the custodian takes it.
#[cfg(feature = "egress-proxy")]
fn contained(
    handle: rtk_types::SecretHandleId,
    clause: &UseClause,
    request: HttpRequest,
    body: Vec<u8>,
) -> Result<BoundUse> {
    let Destination::Origin { origin, .. } = &clause.destination else {
        return Err(outside("the use's destination"));
    };
    let handle = handle.to_string();
    let request = rtk_custodian::sidecar::HttpUse {
        origin: origin.clone(),
        method: request.method,
        path: request.path,
        headers: request
            .headers
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect(),
        body,
        placeholder: handle
            .split_once(':')
            .map_or(handle.as_str(), |(_, id)| id)
            .to_owned(),
    };
    let request = request
        .encode()
        .map_err(|error| Error::refused(error.outcome, "the contained use's request"))?;
    rtk_custodian::sidecar::check_request(&request, clause).map_err(domain)?;
    Ok(BoundUse::contained(clause.name.clone(), request))
}
#[cfg(not(feature = "egress-proxy"))]
fn contained(
    _: rtk_types::SecretHandleId,
    _: &UseClause,
    _: HttpRequest,
    _: Vec<u8>,
) -> Result<BoundUse> {
    Err(Error::absent(
        "contained uses are not built into this daemon",
    ))
}

/// What a caller asks for, by the secret's own record.
struct Asked {
    record: crate::secret_state::Usable,
    clause: UseClause,
    wanted: BoundUse,
    /// The operation of a provider call, and the ledger that pays for it.
    provider: Option<(
        &'static rtk_custodian::adapter::OperationManifest,
        rtk_delivery::BudgetId,
    )>,
    /// How the use is journaled; one without an external effect or a charged answer is not.
    journaled: Option<Call>,
}
struct Call {
    operation: String,
    generation: Generation,
    arguments: Vec<u8>,
    target: String,
    intent: [u8; 32],
    /// The custodian keeps the answer (§7.11 CI-4′).
    kept: bool,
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
        crate::secret_state::require_bound(
            context.endpoint()?.enrolls_as(),
            matches!(clause.form, UseForm::Bound { .. }),
        )?;
        if clause.name == rtk_custodian::settle::ISSUE {
            return Err(Error::Explained {
                outcome: Outcome::CeremonyRequired,
                reason: format!(
                    "a person decides about each token this key has issued: put the new secret with `origin: exchange` and `mint: {{\"key\": \"{}\"}}`, then confirm it on a separate device",
                    input.handle
                ),
            });
        }
        let built = match &clause.form {
            UseForm::Bound {
                adapter, operation, ..
            } => Some(
                rtk_custodian::adapter::built(adapter)
                    .ok_or_else(|| Error::absent("the bound-use adapter is not built"))?
                    .operation(operation)
                    .map_err(domain)?,
            ),
            UseForm::Contained {
                form: ContainedForm::Env | ContainedForm::File | ContainedForm::Stdin,
                ..
            } => {
                return Err(Error::absent(
                    "a program gets a value only in a veiled use, or its placeholder in rtk run",
                ));
            }
            _ => None,
        };
        let Named {
            given,
            budget,
            arguments,
            intent,
        } = named?;
        let wanted = match (given, built) {
            (Given::Typed(wanted, document), Some(manifest)) => {
                if document != manifest.content_max.is_some() {
                    return Err(outside("the operation's document"));
                }
                wanted
            }
            (Given::Request(request, body), None) if !clause.form.is_veiled() => {
                contained(input.handle, &clause, request, body)?
            }
            (Given::Typed(wanted, false), None)
                if clause.form.is_veiled() && wanted.parameters().is_empty() =>
            {
                BoundUse::veiled(clause.name.clone())
            }
            _ if clause.form.is_veiled() => {
                return Err(outside("a veiled use takes nothing from its caller"));
            }
            (_, Some(_)) => return Err(outside("a bound use takes typed parameters")),
            _ => return Err(outside("a contained use takes a request")),
        };
        let provider = match (
            built.filter(|operation| provider_budget::charges(operation)),
            budget,
        ) {
            (Some(operation), Some(ledger)) => Some((operation, ledger)),
            (Some(_), None) => {
                return Err(Error::refused(
                    Outcome::BudgetDenied,
                    "a provider call reserves its maximum: name its ledger in `budget`",
                ));
            }
            (None, Some(_)) => return Err(Error::malformed("only a provider call takes a budget")),
            (None, None) => None,
        };
        let internal = clause.effect == EffectClass::E1;
        let kept = internal
            && (clause.form.is_veiled()
                || clause.charged
                || record.policy.require_charged
                || record.policy.high_value
                || built.is_some_and(|operation| operation.predicate.is_some()));
        let journaled = if internal && !kept {
            None
        } else {
            let target = match &clause.destination {
                Destination::Origin { origin, .. } => origin.clone(),
                // The program runs in the custodian's own cell.
                Destination::Executable { .. } if kept => "custodian:cell".to_owned(),
                _ => return Err(outside("the use's destination")),
            };
            // A request is journaled as the custodian gets it, so that it can compare the two.
            let arguments = if clause.form.is_veiled() || built.is_some() {
                arguments
            } else {
                rtk_codec::to_vec(&(input.handle, &input.use_name, wanted.parameters()))
                    .map_err(domain)?
            };
            Some(Call {
                operation: OPERATION.into(),
                generation: record.policy.generation,
                intent,
                arguments,
                target,
                kept,
            })
        };
        Ok(Self {
            record,
            clause,
            wanted,
            provider,
            journaled,
        })
    }
}

async fn separate(context: &DispatchContext) -> bool {
    let classes = context.current_classes().await;
    classes.custodian != CustodianClass::Sc3 && classes.enforcement != EnforcementClass::X0
}

fn confirmation(
    record: &crate::secret_state::Usable,
    clause: &UseClause,
) -> Result<Option<&'static str>> {
    if record.payload.is_none() {
        return Ok(Some("secret activation"));
    }
    if rtk_sdk::secret_driver::bound::needs_grant(
        &record.policy,
        clause,
        record.grant(&clause.name),
    ) {
        return crate::custody::grant_confirmation(record.proposal).map(Some);
    }
    Ok(None)
}

/// Check a new call up to the live authority and reservation boundary. Never submit a
/// request, refresh authority, or construct a reservation just to preview its digest.
pub(crate) async fn preview(
    input: &SecretUseRequest,
    context: &DispatchContext,
) -> Result<
    Option<(
        rtk_delivery::BudgetId,
        rtk_delivery::CostInput,
        rtk_delivery::ProviderModel,
    )>,
> {
    if !separate(context).await {
        return Err(Error::refused(
            Outcome::UnsupportedForRecipient,
            "secret use path",
        ));
    }
    let asked = Asked::read(input, Named::read(input, None), context).await?;
    if let Some(reason) = confirmation(&asked.record, &asked.clause)? {
        return Err(Error::refused(Outcome::CeremonyRequired, reason));
    }
    if input.deadline.min(asked.record.policy.expires) <= context.endpoint()?.endpoint().now() {
        return Err(Error::refused(Outcome::TimedOut, "secret use deadline"));
    }
    check_request(&asked, context.endpoint()?.endpoint().now())?;
    if let Some((operation, ledger)) = asked.provider {
        let UseForm::Bound { adapter, .. } = &asked.clause.form else {
            return Err(outside("a provider call requires a bound use"));
        };
        let (cost, model) =
            provider_budget::cost_input(adapter, operation, Some(asked.wanted.parameters()))?;
        return Ok(Some((ledger, cost, model)));
    }
    Ok(None)
}

/// What the creator's constraints or the adapter's own grammar cannot express is refused before
/// an effect is submitted and before a use is spent.
fn check_request(asked: &Asked, now: Timestamp) -> Result<()> {
    asked
        .clause
        .validate_before_reservation(asked.wanted.parameters())
        .map_err(domain)?;
    rtk_custodian::adapter::check_grammar(
        &asked.clause,
        asked.wanted.parameters(),
        asked.wanted.content(),
        now,
        asked.record.policy.expires,
    )
    .map_err(domain)
}

pub(crate) async fn use_secret(
    input: SecretUseRequest,
    context: Arc<DispatchContext>,
    behalf: Option<Arc<Live>>,
    extension: Option<(rtk_proto::ExtensionOrigin, rtk_sdk::VerifiedRequest)>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    let separate = separate(&context).await;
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
    let runner = match &extension {
        Some((origin, _)) => {
            EffectRunner::for_extension(endpoint.endpoint().clone(), origin.clone())
        }
        None => EffectRunner::new(endpoint.endpoint().clone()),
    };
    // The same call, once it may have reached the destination, reads how that ended: nothing that
    // changed since, the secret's policy and the call's deadline included, can make it one that
    // did not happen. Only this endpoint's own records can show that it did not.
    let named = Named::read(&input, behalf.as_deref());
    let earlier = match &named {
        Ok(named) if extension.is_none() => endpoint
            .endpoint()
            .request_submission(input.space, request, named.intent)
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?,
        _ => None,
    };
    let begun = (earlier.is_some() || extension.is_some())
        && rtk_sdk::secret_driver::bound::begun(&runner, input.space, request).await;
    let asked = Asked::read(&input, named, &context).await;
    if begun && !matches!(&asked, Ok(asked) if asked.journaled.is_some()) {
        let (outcome, reason) =
            rtk_sdk::secret_driver::bound::recorded(&runner, input.space, request).await;
        return Err(Error::refused(outcome, reason));
    }
    // A new call must fit the creator's constraints before asking for authority,
    // submitting an effect or reserving anything. A replay reads its prior result.
    let asked = asked.and_then(|asked| {
        if !begun && asked.record.payload.is_some() {
            check_request(&asked, endpoint.endpoint().now())?;
        }
        Ok(asked)
    });
    let Asked {
        record,
        clause,
        wanted,
        provider,
        journaled,
    } = match asked {
        Err(_) if !separate => return Err(unsupported()),
        Err(error) if matches!(error.outcome(), Outcome::SecretUseDenied { .. }) => {
            if let Ok(record) = crate::bound_use::usable(&context, input.handle).await
                && record.space == input.space
                && record.payload.is_some()
                && let Some(peer) = context.custodian.as_ref()
            {
                let uses = crate::bound_use::BoundUses::default();
                if let Err(failure) = uses
                    .record_denial(
                        &context,
                        peer,
                        &record,
                        &input.use_name,
                        request,
                        behalf.as_ref().map(|live| live.delegate.principal),
                    )
                    .await
                {
                    note!(
                        Warn,
                        Step::Custodian,
                        "a refused secret use is not on record",
                        handle = input.handle,
                        request,
                        outcome = failure.outcome()
                    );
                }
            }
            return Err(error);
        }
        asked => asked?,
    };
    let handle = record.policy.handle;
    let custodian = context
        .custodian
        .clone()
        .ok_or_else(|| Error::absent("this daemon has no custodian"))?;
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
    let provisioned = crate::ops::secret::network_directory(&context, &endpoint).await;
    // The custodian answers with an outcome alone. Where its operator has not opened the port, the
    // person is told the line that does.
    let refusal = |outcome: Outcome| {
        if matches!(
            outcome,
            Outcome::PolicyDenied | Outcome::SecretUseDenied { .. }
        ) && !custodian.names_own_network()
            && let Ok(Some(closed)) =
                crate::custody::closed_ports(&provisioned, crate::ops::secret::sent_to(&clause))
        {
            return closed.refusal();
        }
        custodian.refusal(outcome)
    };
    let mut custody =
        SecretUse::new(context.clone(), custodian.clone()).on_behalf_of(behalf.clone());
    custody.request = Some((record.space, request));
    // An extension has already submitted and claimed its operation. The attempt opens those
    // arguments and separately commits to the exact adapter parameters via Journaled::uses.
    let mut journaled = journaled;
    if let (Some((origin, held)), Some(call)) = (&extension, &mut journaled) {
        if held.operation != origin.operation.to_string() || held.effect_class != clause.effect {
            return Err(Error::denied("extension credential effect class"));
        }
        call.operation = held.operation.clone();
        call.arguments = held.arguments.to_vec();
    }
    // An operation whose signed manifest says how its outcome is looked up is E2 with a credential
    // as it is without one, if the credential goes to the very system that is asked.
    let extensions = endpoint.extensions().ok();
    let keyed = match (&extension, extensions, &clause.destination) {
        (Some((origin, _)), Some(extensions), Destination::Origin { origin: sink, .. }) => {
            extensions
                .e2_operation(&origin.operation.to_string())
                .filter(|operation| {
                    operation
                        .outcome_lookup
                        .as_deref()
                        .and_then(rtk_wasm::lookup_origin)
                        .is_some_and(|asked| asked == *sink)
                })
                .map(|operation| (&**extensions, operation))
        }
        _ => None,
    };
    let release = async |ended: rtk_sdk::EffectOutcome| {
        // Recheck only a successful result. Loss of authority must not
        // replace a destination's definite failure or an existing unknown.
        let withheld = matches!(&ended, rtk_sdk::EffectOutcome::Done { .. })
            && !may_release(&context, &record, &clause, behalf.as_deref()).await;
        let body = rtk_sdk::secret_driver::bound::released_projection(ended, !withheld)
            .map_err(|outcome| match outcome {
                Outcome::OutcomeUnknown { .. } if withheld => unknown(
                    "the use was performed, but current authority does not release its output",
                ),
                Outcome::OutcomeUnknown { .. } => Error::refused(outcome,
                    "the use began, but no verified output is available; check its recorded outcome"),
                _ => refusal(outcome),
            })?;
        // A new generation can have the same handle and clause name. It
        // cannot authorize reading the previous generation's private result.
        let (generation, output): (Generation, Value) = serde_json::from_slice(&body)
            .map_err(|_| unknown("the use was performed, and its output cannot be read"))?;
        if generation != record.policy.generation {
            return Err(unknown(
                "the use was performed under a secret that has since rotated",
            ));
        }
        Ok(output)
    };
    if begun && let Some(call) = &journaled {
        let mut use_ = Journaled::new(&custody, &custodian, handle, wanted, call);
        use_.keyed = keyed;
        let client = endpoint.sequencer().await.map_err(|_| {
            unknown("the use began, and no broker is attached to read how it ended")
        })?;
        // Where the destination does not know the key, the runner makes the call again under the
        // same one, and that is a use like any other.
        use_.withheld =
            keyed.is_some() && !may_release(&context, &record, &clause, behalf.as_deref()).await;
        let output = outcome(&runner, &client, record.space, request, &use_, true).await?;
        let attempts = runner.attempts(record.space, request).await;
        return answer(
            release(output).await?,
            attempts.ok().and_then(|attempts| attempts.last().copied()),
        );
    }
    if !separate {
        return Err(unsupported());
    }
    if let Some(reason) = confirmation(&record, &clause)? {
        return crate::api::reported(
            OperationId::SecretUse,
            Outcome::CeremonyRequired,
            record.proposal,
            Some(reason),
        );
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
    let client = current(&endpoint, &record, &clause).await?;
    endpoint
        .endpoint()
        .secret_gate_state(record.space, "secret:use".into())
        .await
        .and_then(|state| state.require())
        .map_err(|error| Error::refused(error.outcome(), "secret use authority"))?;
    crate::bound_use::require_path(
        endpoint.endpoint(),
        record.space,
        &clause,
        record.policy.budget.mode,
        context.classes.enforcement,
    )
    .await?;
    let delegated = match &behalf {
        Some(live) => Some(crate::ops::delegate::using(live, handle, request).await?),
        None => None,
    };

    let (Some(call), Some(client)) = (journaled, client) else {
        return match custody.perform_once(handle, wanted, None).await.used {
            Used::Done(output) => answer(output, None),
            Used::Refused(outcome) => Err(refusal(outcome)),
            Used::Unknown => Err(unknown("the custodian's answer was lost")),
        };
    };
    let mut use_ = Journaled::new(&custody, &custodian, handle, wanted, &call);
    use_.keyed = keyed;
    if extension.is_none() {
        let outbox = match earlier {
            Some((outbox, _)) => outbox,
            None => {
                let main = endpoint
                    .endpoint()
                    .space_position(record.space)
                    .await
                    .map_err(domain)?
                    .main_thread;
                let thread = behalf
                    .as_ref()
                    .map_or(main, |live| live.journal_thread(main));
                rtk_sdk::secret_driver::bound::submit(
                    endpoint.endpoint(),
                    endpoint.principal(),
                    delegated,
                    record.space,
                    thread,
                    request,
                    deadline,
                    call.arguments.clone(),
                    call.intent,
                )
                .await
                .map_err(|error| Error::refused(error.outcome(), "secret effect request"))?
            }
        };
        client
            .wait_accepted(outbox, WAIT)
            .await
            .map_err(|error| Error::refused(error.outcome(), "secret effect request acceptance"))?;
        if !rtk_sdk::secret_driver::bound::approved(
            endpoint.endpoint(),
            &client,
            record.space,
            request,
        )
        .await
        .map_err(domain)?
        {
            return Err(Error::denied(
                "the space requires approval of this external use; repeat the same request after approval",
            ));
        }
    }
    if let Some((operation, ledger)) = provider {
        let UseForm::Bound { adapter, .. } = &clause.form else {
            return Err(outside("a provider call requires a bound use"));
        };
        let budget = ProviderBudget::reserve(
            endpoint.endpoint(),
            ledger,
            record.space,
            request,
            adapter,
            operation,
            Some(use_.wanted.parameters()),
        )
        .await?;
        use_.provider = Some((endpoint.endpoint(), budget));
    }
    // An earlier call may have claimed the request and stopped there.
    let claimed = if extension.is_some() {
        Ok(())
    } else {
        runner
            .claim(&client, record.space, request, Generation(1))
            .await
    };
    let output = match claimed {
        Err(error) if earlier.is_none() => {
            Err(Error::refused(error.outcome(), "secret effect claim"))
        }
        _ => outcome(&runner, &client, record.space, request, &use_, false).await,
    };
    // A reservation the call never reached is released; a settled one stays as it is.
    if let Some((_, ledger)) = provider {
        provider_budget::cancel_unstarted(endpoint.endpoint(), ledger, request).await;
    }
    let output = release(output?).await?;
    let attempt = *use_.attempt.lock().unwrap_or_else(PoisonError::into_inner);
    answer(output, attempt)
}

/// The server of the secret's space, once this device read there what ended. `None` where the use
/// goes on without it.
async fn current(
    runtime: &crate::endpoint::EndpointRuntime,
    record: &crate::secret_state::Usable,
    clause: &UseClause,
) -> Result<Option<Arc<rtk_sdk::BrokerClient>>> {
    let read = async {
        let client = runtime.sequencer().await?;
        client
            .refresh_secret_authority(record.space)
            .await
            .map_err(crate::secret_reception::feed_error)?;
        Ok(client)
    };
    crate::secret_reception::read_for_use(runtime, record.policy.budget.mode, clause.effect, read)
        .await
}

/// Authority to read the private result, on the first answer and every replay.
async fn may_release(
    context: &DispatchContext,
    original: &crate::secret_state::Usable,
    clause: &UseClause,
    behalf: Option<&Live>,
) -> bool {
    let Ok(runtime) = context.endpoint() else {
        return false;
    };
    let endpoint = runtime.endpoint();
    if current(&runtime, original, clause).await.is_err()
        || !separate(context).await
        || crate::bound_use::require_path(
            endpoint,
            original.space,
            clause,
            original.policy.budget.mode,
            context.classes.enforcement,
        )
        .await
        .is_err()
        || crate::secret_ends::require_standing(&runtime, original.gift)
            .await
            .is_err()
        || !runtime
            .revoked_among(original.sources.clone())
            .await
            .is_ok_and(|revoked| revoked.is_empty())
        || endpoint
            .secret_gate_state(original.space, "secret:use".into())
            .await
            .and_then(|state| state.require())
            .is_err()
    {
        return false;
    }
    let Ok(identity) = endpoint.identity().await else {
        return false;
    };
    let Ok(current) = crate::bound_use::usable(context, original.policy.handle).await else {
        return false;
    };
    let now = endpoint.now();
    current.policy.generation == original.policy.generation
        && now < current.policy.expires
        && now < identity.credential.statement.expiry
        && confirmation(&current, clause).is_ok_and(|required| required.is_none())
        && current
            .grant(&clause.name)
            .is_none_or(|grant| now < grant.grant.statement.expires)
        && behalf.is_none_or(Live::active)
        && context
            .caller
            .is_none_or(|caller| context.tokens.is_active(caller.token))
}

fn unknown(context: &'static str) -> Error {
    Error::refused(Outcome::OutcomeUnknown { reason: None }, context)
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
) -> Result<rtk_sdk::EffectOutcome> {
    Box::pin(runner.run(client, space, request, system))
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
        })
}

/// A charged internal use retrieves its saved answer from the custodian. An E2 extension
/// can look up its key at the destination. Other adapter calls are at most once.
struct Journaled<'a> {
    custody: &'a SecretUse<crate::custody::CustodianPeer>,
    custodian: &'a crate::custody::CustodianPeer,
    handle: rtk_types::SecretHandleId,
    wanted: BoundUse,
    operation: String,
    generation: Generation,
    arguments: Vec<u8>,
    target: String,
    kept: bool,
    /// A provider call's reservation, made once its request is sequenced.
    provider: Option<(&'a rtk_sdk::Endpoint, ProviderBudget)>,
    attempt: Mutex<Option<AttemptId>>,
    /// The extension's operation that says how long the destination keeps a key and where it
    /// shows what became of one.
    keyed: Option<(
        &'a crate::extension::Extensions,
        &'a rtk_wasm::OperationDescriptor,
    )>,
    /// Current authority allows no further use. What an earlier one did can still be read.
    withheld: bool,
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
            operation: call.operation.clone(),
            generation: call.generation,
            arguments: call.arguments.clone(),
            target: call.target.clone(),
            kept: call.kept,
            provider: None,
            attempt: Mutex::new(None),
            keyed: None,
            withheld: false,
        }
    }
    fn answered(&self, output: Value) -> ExternalResponse {
        ExternalResponse {
            status: None,
            body: serde_json::to_vec(&(self.generation, output)).unwrap_or_default(),
        }
    }
}
impl ExternalSystem for Journaled<'_> {
    fn declaration(&self) -> ExternalDeclaration {
        if self.kept {
            rtk_sdk::secret_driver::bound::kept_declaration()
        } else if let Some((_, operation)) = self.keyed {
            crate::extension::declaration(operation)
        } else {
            rtk_sdk::secret_driver::bound::declaration()
        }
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn private(&self) -> bool {
        true
    }
    async fn uses(&self, _: Option<rtk_proto::LedgerId>, _: &str, _: &[u8]) -> Option<[u8; 32]> {
        self.wanted.digest(self.handle)
    }
    async fn call(&self, permit: &EffectPermit, op: &str, args: &[u8]) -> CallResult {
        if op != self.operation || args != self.arguments || self.withheld {
            return CallResult::NotSent;
        }
        *self.attempt.lock().unwrap_or_else(PoisonError::into_inner) = Some(permit.attempt);
        let response = |body: Vec<u8>| ExternalResponse { status: None, body };
        let refused =
            |outcome: Outcome| CallResult::Refused(response(outcome.to_string().into_bytes()));
        let mut wanted = self.wanted.clone();
        // The reservation is marked started just before the custodian may call the provider, and
        // every way out settles it (§14.3).
        if let Some((endpoint, budget)) = &self.provider {
            wanted = match budget
                .bound(permit, wanted.content_digest())
                .and_then(|reservation| wanted.under(reservation))
            {
                Ok(wanted) => wanted,
                Err(error) => return refused(error.outcome()),
            };
            if let Err(error) = endpoint
                .begin_provider_usage(budget.ledger, permit.request)
                .await
            {
                return refused(error.outcome());
            }
        }
        let work = self.custody.perform_once(self.handle, wanted, Some(permit));
        let performed = match &self.provider {
            Some((endpoint, budget)) => {
                provider_budget::watch(endpoint, budget.ledger, permit, self.custodian, work).await
            }
            None => work.await,
        };
        if let Some((endpoint, budget)) = &self.provider {
            let usage = match &performed.used {
                Used::Done(output) => provider_budget::usage(output),
                _ if performed.nothing_sent => Some((0, 0)),
                _ => None,
            };
            provider_budget::settle(endpoint, budget.ledger, permit.request, true, usage).await;
        }
        match performed.used {
            Used::Done(output) => CallResult::Done(self.answered(output)),
            Used::Unknown => CallResult::Ambiguous(response(Vec::new())),
            Used::Refused(outcome) => refused(outcome),
        }
    }
    async fn lookup(&self, permit: &EffectPermit) -> LookupAnswer {
        use crate::extension::Looked;
        use rtk_custodian::protocol::AttemptReport;
        if self.kept {
            return match self.custody.attempted(permit.ext_key).await {
                // Never admitted, so nothing was computed or charged. Were the first call still on its
                // way, the custodian would admit only one of the two under this key.
                Ok(AttemptReport::Absent) => LookupAnswer::NotFound,
                // The caller's authority is checked anew, and the custodian computes nothing.
                Ok(AttemptReport::Kept { .. }) => {
                    let work =
                        self.custody
                            .perform_once(self.handle, self.wanted.clone(), Some(permit));
                    match work.await.used {
                        Used::Done(output) => LookupAnswer::Found(self.answered(output)),
                        Used::Refused(outcome) => LookupAnswer::Refused(outcome),
                        Used::Unknown => LookupAnswer::Unknown,
                    }
                }
                _ => LookupAnswer::Unknown,
            };
        }
        let Some((extensions, operation)) = self.keyed else {
            return LookupAnswer::Unknown;
        };
        match extensions.shown_by_key(operation, permit).await {
            // A destination lookup establishes completion but cannot supply the adapter's projection.
            Looked::Shown(shown) if shown.resolution == rtk_proto::Resolution::ConfirmedDone => {
                LookupAnswer::Found(self.answered(Value::Null))
            }
            Looked::Shown(_) | Looked::Missing => LookupAnswer::NotFound,
            Looked::Unanswered => LookupAnswer::Unknown,
        }
    }
}
