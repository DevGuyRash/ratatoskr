//! The reconciler of this endpoint's own calls to the outside world whose outcome it does not know
//! (PRD §10.2, §10.6). It asks whoever knows by the call's own external key: the custodian that
//! made the call, the shortener, the issuer of an exchange, or the system an extension's E2
//! operation called. What they show settles the attempt as any reconciler's resolution does. What
//! nobody shows stays in the reconciliation inbox, for a person or a named reconciler
//! (`rtk reconcile`).
//!
//! Only an extension E2 call can continue under its original allowance. An answer that shows nothing for certain, such as "not found"
//! from a shortener that may still be working on the request, settles nothing.
use crate::{
    Error, Result,
    bound_use::BoundUses,
    endpoint::EndpointRuntime,
    extension::Looked,
    ops::{DispatchContext, domain, secret},
};
use rtk_custodian::protocol::AttemptReport;
use rtk_env::log::{Step, note};
use rtk_proto::Resolution;
use rtk_sdk::{EffectPermit, EffectRunner, Shown};
use rtk_types::{EffectClass, HasOutcome, RequestId};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::Instant;

/// How often it looks for calls nobody knows the end of.
const TICK: Duration = Duration::from_secs(20);
/// The wait after the first pass that settled nothing. It doubles with every further one.
const FIRST_WAIT: Duration = Duration::from_secs(30);
/// The longest wait: a daemon that was offline goes on soon after it is back.
const LONGEST_WAIT: Duration = Duration::from_secs(16 * 60);
/// How often the shortener or issuer is asked about one call while the daemon runs, which takes
/// about an hour. Each question to a shortener spends a use of its key, and an answer that late
/// rarely changes. The system of an extension's call is asked as often what a call returned that
/// the journal shows as done. What the daemon can find out without them has no such end.
const MOST_QUESTIONS: u32 = 8;

/// What the custodian does for this endpoint under the call's own key: every use of a secret with
/// an effect, of the local API and of `rtk run`, and an exchange, whose secret [`exchanges`]
/// finishes.
const IN_CUSTODY: [&str; 3] = ["secret.use", "secret.create", WEBHOOK_ONCE];
/// Only at-most-once deliveries are handed to the reconciler (§17.3).
pub(crate) const WEBHOOK_ONCE: &str = "rtk.webhooks.egress.once";

/// What became of one unknown outcome in one pass.
pub(crate) enum Pass {
    Settled,
    /// An outside system was asked, and the answer settled nothing.
    Unanswered,
    /// It stays open, and neither was asked.
    Open,
}
impl Pass {
    fn of(settled: bool) -> Self {
        if settled { Self::Settled } else { Self::Open }
    }
}

/// The calls that are still open.
#[derive(Default)]
struct Waits(BTreeMap<Waiting, Wait>);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Waiting {
    Request(RequestId),
    /// One use of a secret: a request can have many.
    Use(rtk_types::AttemptId),
}
impl From<RequestId> for Waiting {
    fn from(request: RequestId) -> Self {
        Self::Request(request)
    }
}
struct Wait {
    /// The questions to an outside system.
    asked: u32,
    passes: u32,
    next: Instant,
}
impl Waits {
    fn due(&self, of: impl Into<Waiting>) -> bool {
        self.0
            .get(&of.into())
            .is_none_or(|wait| Instant::now() >= wait.next)
    }
    fn asked(&self, of: impl Into<Waiting>) -> u32 {
        self.0.get(&of.into()).map_or(0, |wait| wait.asked)
    }
    /// Whether an outside system may be asked about it once more.
    fn may_ask(&self, of: impl Into<Waiting>) -> bool {
        self.asked(of) < MOST_QUESTIONS
    }
    fn again(&mut self, of: impl Into<Waiting>, asked: bool) {
        let wait = self.0.entry(of.into()).or_insert(Wait {
            asked: 0,
            passes: 0,
            next: Instant::now(),
        });
        wait.next = Instant::now()
            + FIRST_WAIT
                .saturating_mul(2u32.saturating_pow(wait.passes))
                .min(LONGEST_WAIT);
        wait.passes = wait.passes.saturating_add(1);
        wait.asked = wait.asked.saturating_add(u32::from(asked));
    }
}

/// One owner for each endpoint. A fault in one question never keeps the others. `context` is the
/// task's own.
pub(crate) async fn run(context: Arc<DispatchContext>) {
    let uses = BoundUses::default();
    let mut waits = Waits::default();
    // Exercise a whole backoff sequence against a real provider in process tests.
    let fast = rtk_env::failpoint!("reconciler.wait").is_err();
    let mut tick = tokio::time::interval(if fast {
        Duration::from_millis(250)
    } else {
        TICK
    });
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        if fast {
            for wait in waits.0.values_mut() {
                wait.next = Instant::now();
            }
        }
        let Ok(endpoint) = context.endpoint() else {
            continue;
        };
        for pass in [
            exchanges(&context, &endpoint, &mut waits).await,
            in_custody(&context, &endpoint, &mut waits).await,
            shortenings(&context, &endpoint, &uses, &mut waits).await,
            extension_calls(&context, &endpoint, &mut waits).await,
            extension_results(&endpoint).await,
        ] {
            if let Err(error) = pass {
                note!(
                    Debug,
                    Step::Attempt,
                    "a pass over unknown outcomes deferred",
                    outcome = error.outcome()
                );
            }
        }
    }
}

/// How the custodian says the call of `permit` ended.
pub(crate) async fn custodian_report(
    context: &DispatchContext,
    permit: &EffectPermit,
) -> Result<AttemptReport> {
    let endpoint = context.endpoint()?;
    context
        .custodian
        .as_ref()
        .ok_or_else(|| Error::absent("this agent has no custodian"))?
        .attempted(endpoint.principal(), permit.ext_key)
        .await
}

/// A call the custodian's record shows as answered.
pub(crate) fn answered(response: Option<rtk_sdk::ExternalResponse>) -> Shown {
    Shown {
        resolution: Resolution::ConfirmedDone,
        response,
        note: "the custodian recorded a completed call".into(),
    }
}

/// Calls the custodian made (§10.6). What a use returned is not asked for: the secret's policy may
/// no longer release it.
async fn in_custody(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    waits: &mut Waits,
) -> Result<()> {
    let inbox = endpoint
        .endpoint()
        .unknown_effects(None)
        .await
        .map_err(domain)?;
    for effect in inbox.effects {
        let waiting = match effect.attempt {
            Some(attempt) if effect.operation == "secret.use" => Waiting::Use(attempt),
            _ => effect.request.into(),
        };
        if !IN_CUSTODY.contains(&effect.operation.as_str())
            || effect.executor != Some(endpoint.device())
            || effect.evidence_gap
            || effect.held_answer.is_some()
            || !effect.may_reconcile
            || !waits.due(waiting)
        {
            continue;
        }
        let settled = async {
            // Only the activation owner can decide whether to install a sealed
            // answer or revoke it. An outstanding acknowledgement alone is fine.
            if effect.operation == "secret.create"
                && crate::secret_state::find(&context.state_dir, |record| {
                    record
                        .exchanging
                        .as_ref()
                        .is_some_and(|exchange| exchange.request == effect.request)
                })?
                .is_some()
            {
                return Ok(Pass::Open);
            }
            let runner = EffectRunner::new(endpoint.endpoint().clone());
            let client = endpoint.sequencer_for(effect.space).await?;
            let step = match waiting {
                Waiting::Use(attempt) => runner
                    .open_step(effect.space, effect.request, attempt)
                    .await
                    .map_err(domain)?,
                Waiting::Request(_) => None,
            };
            let is_step = step.is_some();
            let permit = match step {
                Some(permit) => Some(permit),
                None => runner
                    .open_question(&client, effect.space, effect.request)
                    .await
                    .map_err(domain)?,
            };
            let Some(permit) = permit else {
                return Ok(Pass::Open);
            };
            let shown = match custodian_report(context, &permit).await? {
                AttemptReport::Webhook { status } if effect.operation == WEBHOOK_ONCE => {
                    // ConfirmedNotDone would have the worker send again. A definite
                    // rejection ends this delivery, just as the live sink response does.
                    let resolution = match status {
                        200..=299 => Resolution::ConfirmedDone,
                        s if rtk_delivery::webhook_refusal(s) => Resolution::Abandoned,
                        _ => return Ok(Pass::Open),
                    };
                    Shown {
                        resolution,
                        response: None,
                        note: format!("the custodian recorded HTTP {status} from the webhook sink"),
                    }
                }
                // A direct secret.use asks for the adapter call, not delivery of a queued job.
                AttemptReport::Webhook { .. } if effect.operation == "secret.use" => answered(None),
                // Its caller can still get the answer by repeating the request.
                AttemptReport::Kept { until } if until > endpoint.endpoint().now() => {
                    return Ok(Pass::Open);
                }
                AttemptReport::Done { .. } | AttemptReport::Kept { .. }
                    if effect.operation != WEBHOOK_ONCE =>
                {
                    answered(None)
                }
                AttemptReport::Refused(_) if effect.operation == "secret.use" => Shown {
                    resolution: Resolution::ConfirmedNotDone,
                    response: None,
                    note: "the destination refused the use without taking effect".into(),
                },
                _ => return Ok(Pass::Open),
            };
            let settled = if is_step {
                runner.settle_step(&client, &permit, shown).await
            } else {
                runner.settle_shown(&client, &permit, shown).await
            };
            settled.map(Pass::of).map_err(domain)
        }
        .await;
        note(context, waits, effect.request, waiting, settled);
    }
    Ok(())
}

/// Short URLs that a shortener may have made or removed (§13.7).
async fn shortenings(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    uses: &BoundUses,
    waits: &mut Waits,
) -> Result<()> {
    let sdk = endpoint.endpoint();
    for call in sdk.open_shortenings().await.map_err(domain)? {
        if !waits.due(call.request) {
            continue;
        }
        let settled = async {
            let runner = EffectRunner::new(sdk.clone());
            let client = endpoint.sequencer_for(call.space).await?;
            if let Some(permit) = runner
                .open_question(&client, call.space, call.request)
                .await
                .map_err(domain)?
            {
                let shortener = crate::link_duties::shortener_at(
                    context,
                    endpoint,
                    uses,
                    call.args.credential,
                    call.args.origin.clone(),
                );
                let shown = match shortener.recorded(&call, &permit).await? {
                    Some(shown) => shown,
                    None if !waits.may_ask(call.request) => return Ok(Pass::Open),
                    // An error does not say that the key was not used.
                    None => match shortener.looked_up(&call, &permit).await {
                        Ok(Some(shown)) => shown,
                        Ok(None) | Err(_) => return Ok(Pass::Unanswered),
                    },
                };
                runner
                    .settle_shown(&client, &permit, shown)
                    .await
                    .map_err(domain)?;
            }
            // Also one that somebody else settled, or whose end was recorded just before a crash.
            sdk.keep_settled_shortening(&call)
                .await
                .map(Pass::of)
                .map_err(domain)
        }
        .await;
        note(context, waits, call.request, call.request.into(), settled);
    }
    Ok(())
}

/// E2 calls of extensions, whose operator named where their outcome is looked up (§10.2, §16.4).
async fn extension_calls(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    waits: &mut Waits,
) -> Result<()> {
    let runner = EffectRunner::new(endpoint.endpoint().clone());
    let Ok(extensions) = endpoint.extensions() else {
        return Ok(());
    };
    for effect in endpoint
        .endpoint()
        .extension_questions()
        .await
        .map_err(domain)?
    {
        let Some(operation) = extensions.e2_operation(&effect.operation) else {
            continue;
        };
        if effect.effect_class != Some(EffectClass::E2)
            || !effect.may_reconcile
            || !waits.due(effect.request)
        {
            continue;
        }
        let settled = async {
            let client = endpoint.sequencer_for(effect.space).await?;
            let (Some(prefix), Some(retention)) = (
                operation.outcome_lookup.as_deref(),
                operation.external_retention,
            ) else {
                return Ok(Pass::Open);
            };
            let Some(permit) = runner
                .open_extension_question(&client, effect.space, effect.request, prefix, retention)
                .await
                .map_err(domain)?
            else {
                return Ok(Pass::Open);
            };
            let known = match extensions
                .looked_up(operation, &permit, endpoint.endpoint(), &client)
                .await
            {
                Looked::Shown(shown) => runner
                    .settle_shown(&client, &permit, shown)
                    .await
                    .map_err(domain)?,
                // note() records this lookup only after the pass.
                Looked::Unanswered
                    if waits.asked(effect.request).saturating_add(1) < MOST_QUESTIONS =>
                {
                    return Ok(Pass::Unanswered);
                }
                Looked::Missing | Looked::Unanswered => false,
            };
            // The journal shows that it was done, and the system no longer says what it returned.
            if known
                || runner
                    .close_without_answer(&client, &permit)
                    .await
                    .map_err(domain)?
            {
                Ok(Pass::Settled)
            } else {
                Ok(Pass::Unanswered)
            }
        }
        .await;
        note(
            context,
            waits,
            effect.request,
            effect.request.into(),
            settled,
        );
    }
    Ok(())
}

/// Independent of the inbox and today's catalog. The resolution can survive
/// a crash before the original request's fenced result reaches the outbox.
async fn extension_results(endpoint: &EndpointRuntime) -> Result<()> {
    let runner = EffectRunner::new(endpoint.endpoint().clone());
    for (space, request) in runner.pending_extension_results().await.map_err(domain)? {
        let client = match endpoint.sequencer_for(space).await {
            Ok(client) => client,
            Err(error) => {
                note!(
                    Debug,
                    Step::Extension,
                    "extension result awaits its sequencer",
                    space,
                    request,
                    outcome = error.outcome()
                );
                continue;
            }
        };
        if let Err(error) = runner
            .finish_extension_result(&client, space, request)
            .await
        {
            note!(
                Debug,
                Step::Extension,
                "extension result deferred",
                space,
                request,
                outcome = error.outcome()
            );
        }
    }
    Ok(())
}

/// Exchanges a person activated (§7.11, §10.6): the secret is finished where the custodian holds
/// the credential, and an orphaned credential is revoked at an issuer that offers it.
async fn exchanges(
    context: &Arc<DispatchContext>,
    endpoint: &Arc<EndpointRuntime>,
    waits: &mut Waits,
) -> Result<()> {
    for entry in crate::secret_state::all_exchanging(&context.state_dir) {
        let (handle, request) = entry?;
        if waits.due(request) {
            let settled =
                secret::finish_exchange(handle, request, waits.may_ask(request), context, endpoint)
                    .await;
            note(context, waits, request, request.into(), settled);
        }
    }
    Ok(())
}

fn note(
    context: &DispatchContext,
    waits: &mut Waits,
    request: RequestId,
    waiting: Waiting,
    settled: Result<Pass>,
) {
    match settled {
        Ok(Pass::Settled) => {
            waits.0.remove(&waiting);
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            note!(
                Info,
                Step::Attempt,
                "an unknown outcome was settled",
                request
            );
        }
        Ok(Pass::Unanswered) => waits.again(waiting, true),
        Ok(Pass::Open) => waits.again(waiting, false),
        Err(error) => {
            note!(
                Debug,
                Step::Attempt,
                "an unknown outcome stays open; asked again later",
                request,
                outcome = error.outcome()
            );
            waits.again(waiting, false);
        }
    }
}
