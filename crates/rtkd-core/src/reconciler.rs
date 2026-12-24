//! The reconciler of this endpoint's own calls to the outside world whose outcome it does not know
//! (PRD §10.2, §10.6). It asks whoever knows by the call's own external key: the custodian that
//! made the call, the shortener, or the issuer of an exchange. What they show settles the attempt
//! as any reconciler's resolution does. What nobody shows stays in the reconciliation inbox, for a
//! person or a named reconciler (`rtk reconcile`).
//!
//! It never makes the call again. An answer that shows nothing for certain, such as "not found"
//! from a shortener that may still be working on the request, settles nothing.
use crate::{
    Error, Result,
    bound_use::BoundUses,
    endpoint::EndpointRuntime,
    ops::{DispatchContext, domain, secret},
};
use rtk_custodian::protocol::AttemptReport;
use rtk_proto::Resolution;
use rtk_sdk::{EffectPermit, EffectRunner, Shown};
use rtk_types::{HasOutcome, RequestId};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::time::Instant;

/// How often it looks for calls nobody knows the end of.
const TICK: Duration = Duration::from_secs(20);
/// The wait after the first answer that settled nothing, which doubles with every further one, and
/// after a call that nobody could be asked about, for example without the broker.
const FIRST_WAIT: Duration = Duration::from_secs(30);
/// How often one call is asked about while the daemon runs: for about two hours. Each question to
/// a shortener spends a use of its key, and an answer that late rarely changes.
const MOST_QUESTIONS: u32 = 8;

/// The operation every use of a secret with an effect is journaled as, of the local API and of
/// `rtk run`.
const SECRET_USE: &str = "secret.use";

/// What became of one unknown outcome in one pass.
pub(crate) enum Pass {
    Settled,
    /// Somebody was asked, and the answer settled nothing.
    Unanswered,
    NotAsked,
}
impl Pass {
    fn asked(settled: bool) -> Self {
        if settled {
            Self::Settled
        } else {
            Self::Unanswered
        }
    }
}

/// The calls that are still open: how often each was asked about, and when again.
#[derive(Default)]
struct Waits(BTreeMap<RequestId, (u32, Instant)>);
impl Waits {
    fn due(&self, request: RequestId) -> bool {
        self.0
            .get(&request)
            .is_none_or(|(asked, next)| *asked < MOST_QUESTIONS && Instant::now() >= *next)
    }
    fn unanswered(&mut self, request: RequestId) {
        let (asked, next) = self.0.entry(request).or_insert((0, Instant::now()));
        *next = Instant::now() + FIRST_WAIT * 2u32.pow(*asked);
        *asked += 1;
    }
    fn not_asked(&mut self, request: RequestId) {
        let (_, next) = self.0.entry(request).or_insert((0, Instant::now()));
        *next = Instant::now() + FIRST_WAIT;
    }
}

/// One owner for each endpoint. A fault in one question never keeps the others. `context` is the
/// task's own.
pub(crate) async fn run(context: Arc<DispatchContext>) {
    let uses = BoundUses::default();
    let mut waits = Waits::default();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let Ok(endpoint) = context.endpoint() else {
            continue;
        };
        for pass in [
            secret_uses(&context, &endpoint, &mut waits).await,
            shortenings(&context, &endpoint, &uses, &mut waits).await,
            exchanges(&context, &endpoint, &mut waits).await,
        ] {
            if let Err(error) = pass {
                tracing::debug!(outcome = %error.outcome(), "reconciler deferred");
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
        note: "the custodian made this call and holds its answer".into(),
    }
}

/// Uses of a secret (§10.6: the class of the operation they serve). What the use returned is not
/// asked for: the secret's policy may no longer release it.
async fn secret_uses(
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
        if effect.operation != SECRET_USE
            || effect.executor != Some(endpoint.device())
            || effect.evidence_gap
            || !effect.may_reconcile
            || !waits.due(effect.request)
        {
            continue;
        }
        let settled = async {
            let runner = EffectRunner::new(endpoint.endpoint().clone());
            let client = endpoint.sequencer().await?;
            let Some(permit) = runner
                .open_question(&client, effect.space, effect.request)
                .await
                .map_err(domain)?
            else {
                return Ok(Pass::NotAsked);
            };
            let AttemptReport::Done { .. } = custodian_report(context, &permit).await? else {
                return Ok(Pass::Unanswered);
            };
            runner
                .settle_shown(&client, &permit, answered(None))
                .await
                .map(Pass::asked)
                .map_err(domain)
        }
        .await;
        note(context, waits, effect.request, settled);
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
            let client = endpoint.sequencer().await?;
            if let Some(permit) = runner
                .open_question(&client, call.space, call.request)
                .await
                .map_err(domain)?
            {
                let Some(shown) = crate::link_duties::shortener_at(
                    context,
                    endpoint,
                    uses,
                    call.args.credential,
                    call.args.origin.clone(),
                )
                .ended(&call, &permit)
                .await?
                else {
                    return Ok(Pass::Unanswered);
                };
                runner
                    .settle_shown(&client, &permit, shown)
                    .await
                    .map_err(domain)?;
            }
            // Also one that somebody else settled, or whose end was recorded just before a crash.
            Ok(
                if sdk.keep_settled_shortening(&call).await.map_err(domain)? {
                    Pass::Settled
                } else {
                    Pass::NotAsked
                },
            )
        }
        .await;
        note(context, waits, call.request, settled);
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
    for (handle, request) in crate::secret_state::all_exchanging(&context.state_dir)? {
        if waits.due(request) {
            let settled = secret::finish_exchange(handle, request, context, endpoint).await;
            note(context, waits, request, settled);
        }
    }
    Ok(())
}

fn note(context: &DispatchContext, waits: &mut Waits, request: RequestId, settled: Result<Pass>) {
    match settled {
        Ok(Pass::Settled) => {
            waits.0.remove(&request);
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            tracing::info!(%request, "an unknown outcome was settled");
        }
        Ok(Pass::Unanswered) => waits.unanswered(request),
        Ok(Pass::NotAsked) => waits.not_asked(request),
        Err(error) => {
            tracing::debug!(%request, outcome = %error.outcome(), "an unknown outcome stays open");
            waits.not_asked(request);
        }
    }
}
