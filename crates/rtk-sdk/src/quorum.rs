//! Quorum wakes at the member that arranges one (PRD §6.6). The sequencer or this endpoint evaluates the
//! condition; this endpoint holds the message to send once it is met, sealed here and nowhere
//! else until then, and sends it exactly once.
use std::collections::BTreeSet;
use std::time::Duration;

use rtk_broker::quorum::{QuorumState, QuorumTarget, QuorumWatch};
use rtk_proto::{Payload, ReceiptKind, TextPayload};
use rtk_types::{DurationMs, Outcome, PrincipalId, RequestId, SpaceId, Timestamp, WakeLevel};
use rtk_wake::QuorumDecision;
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::{BrokerClient, Compose, Endpoint, OutboxId, Result, SdkError};

/// Every arranged quorum, with its message sealed beside it until it is sent.
const QUORUM: &str = "quorum-wake";
/// The IDs of the ones still pending.
const PENDING: &str = "quorum-wake-pending";
/// The most quorums one endpoint waits for at a time.
const MAX_PENDING: usize = 256;
/// How soon the sequencer is asked again when it did not answer for now, or when a deadline that
/// passed here has not passed by its clock.
const RETRY: DurationMs = DurationMs::from_secs(1);

/// A quorum wake to arrange.
#[derive(Clone, Debug)]
pub struct QuorumWakeSpec {
    /// The space.
    pub space: SpaceId,
    /// Its ID. Arranging the same one again answers how it stands.
    pub id: RequestId,
    /// What is watched.
    pub target: QuorumTarget,
    /// How many of `participants` it takes.
    pub required: u32,
    /// The members that count.
    pub participants: BTreeSet<PrincipalId>,
    /// When it lapses unmet.
    pub deadline: Timestamp,
    /// Whom the message wakes once the condition is met, and at which level.
    pub wake_targets: BTreeSet<PrincipalId>,
    pub wake: WakeLevel,
    /// The message.
    pub text: String,
}

/// What came of a quorum wake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuorumProgress {
    /// Neither met nor lapsed.
    Pending,
    /// Met: the message was queued.
    Fired(OutboxId),
    /// Over without a message: it was met and this endpoint may no longer send, or the sequencer
    /// no longer evaluates it for this member (it left the space, or the message burned).
    Refused(Outcome),
    /// The deadline passed first.
    ExpiredUnmet,
}

/// A quorum wake as it stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRecord {
    /// Private conditions never leave this endpoint.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
    /// The condition.
    pub watch: QuorumWatch,
    /// Whom it wakes, and at which level.
    pub wake_targets: BTreeSet<PrincipalId>,
    pub wake: WakeLevel,
    /// The participants counted so far.
    pub arrived: BTreeSet<PrincipalId>,
    /// What came of it.
    pub progress: QuorumProgress,
}

/// When the sequencer is asked next.
#[derive(Debug)]
pub(crate) struct QuorumClock {
    due: bool,
    next: Option<Timestamp>,
}
impl Default for QuorumClock {
    /// What happened while this endpoint was closed is not known.
    fn default() -> Self {
        QuorumClock {
            due: true,
            next: None,
        }
    }
}

impl QuorumClock {
    fn is_due(&self, now: Timestamp) -> bool {
        self.due || self.next.is_some_and(|next| next <= now)
    }
}

fn clock<'a>(ctx: &'a Ctx<'_>) -> std::sync::MutexGuard<'a, QuorumClock> {
    ctx.inner
        .quorum
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A member may have acknowledged or claimed something since the sequencer was last asked.
pub(crate) fn touch(ctx: &Ctx<'_>) {
    clock(ctx).due = true;
}

// First local observation per principal, including observations preceding registration.
// Never use an issuer's clock to decide whether the endpoint met its deadline.
const ARRIVALS: &str = "quorum-arrivals";

pub(crate) fn observe(
    ctx: &Ctx<'_>,
    space: SpaceId,
    target: QuorumTarget,
    principal: PrincipalId,
) -> Result<()> {
    let mut key = rtk_codec::to_vec(&(space, target))?;
    key.extend_from_slice(principal.as_bytes());
    if !ctx.tx.exists(ARRIVALS, &key)? {
        ctx.tx.put(ARRIVALS, &key, &(ctx.clock, principal))?;
        touch(ctx);
    }
    Ok(())
}

pub(crate) fn forget(ctx: &Ctx<'_>, message: rtk_types::MessageRef) -> Result<()> {
    ctx.tx.delete_prefix(
        ARRIVALS,
        &rtk_codec::to_vec(&(message.space, QuorumTarget::Message(message)))?,
    )?;
    touch(ctx);
    Ok(())
}

fn known(ctx: &Ctx<'_>, watch: &QuorumWatch) -> Result<bool> {
    let me = ctx.principal()?;
    Ok(match watch.target {
        QuorumTarget::Message(message) => {
            message.space == watch.space
                && crate::receive::message(ctx.tx, message.space, message.seq)?.is_some_and(
                    |held| held.reference() == message && held.sender == me && held.has_content(),
                )
        }
        QuorumTarget::Request(request) | QuorumTarget::Children(request) => {
            crate::request::load(ctx.tx, watch.space, request)?
                .is_some_and(|held| !held.history_only)
        }
    })
}

fn evaluate(ctx: &mut Ctx<'_>, mut record: QuorumRecord, new: bool) -> Result<QuorumRecord> {
    if !record.private || record.progress != QuorumProgress::Pending {
        return Ok(record);
    }
    let watch = &record.watch;
    if !known(ctx, watch)? {
        if new {
            return Err(Outcome::NotFound.into());
        }
        record.progress = QuorumProgress::Refused(Outcome::NotFound);
        close(ctx, &record)?;
        return Ok(record);
    }
    let mut condition = rtk_wake::QuorumWake::new(
        usize::try_from(watch.required).map_err(|_| Outcome::Malformed)?,
        watch.participants.iter().copied(),
        watch.deadline,
    )
    .map_err(|_| Outcome::Malformed)?;
    let mut observations = ctx.tx.scan::<(Timestamp, PrincipalId)>(
        ARRIVALS,
        &rtk_codec::to_vec(&(watch.space, watch.target))?,
    )?;
    observations.sort_unstable_by_key(|(_, observed)| *observed);
    for (_, (at, principal)) in observations {
        condition.record_receipt(if new { ctx.now } else { at }, principal);
    }
    let decision = condition.evaluate(ctx.now);
    if decision == QuorumDecision::Pending && record.arrived == *condition.arrived() {
        return Ok(record);
    }
    let id = watch.id;
    apply(ctx, record, condition.arrived().clone(), decision)?;
    ctx.tx
        .get(QUORUM, id.as_bytes())?
        .ok_or_else(|| Outcome::NotFound.into())
}

/// The pending quorums to ask the sequencer about now.
pub(crate) fn due(ctx: &mut Ctx<'_>) -> Result<Vec<QuorumWatch>> {
    let now = ctx.now;
    let mut watches = Vec::new();
    let mut local = None;
    for (key, ()) in ctx.tx.scan::<()>(PENDING, &[])? {
        if let Some(record) = ctx.tx.get::<QuorumRecord>(QUORUM, &key)? {
            if record.private {
                let record = evaluate(ctx, record, false)?;
                if record.progress == QuorumProgress::Pending {
                    local = Some(local.map_or(record.watch.deadline, |at: Timestamp| {
                        at.min(record.watch.deadline)
                    }));
                }
            } else {
                watches.push(record.watch);
            }
        }
    }
    let next = watches
        .iter()
        .map(|watch| watch.deadline.max(now.saturating_add(RETRY)))
        .chain(local)
        .min();
    // An event that arrives after this read sets `due` again.
    *clock(ctx) = QuorumClock { due: false, next };
    Ok(watches)
}

/// Take the sequencer's decision. Meeting the condition and queueing the message are one
/// transaction, so the message is sent once whatever happens to this endpoint.
pub(crate) fn settle(ctx: &mut Ctx<'_>, state: QuorumState) -> Result<()> {
    let key = state.id.as_bytes();
    let Some(record) = ctx
        .tx
        .get::<QuorumRecord>(QUORUM, key)?
        .filter(|record| record.watch.space == state.space)
        .filter(|record| !record.private && record.progress == QuorumProgress::Pending)
    else {
        return Ok(());
    };
    apply(ctx, record, state.arrived, state.decision)
}

fn apply(
    ctx: &mut Ctx<'_>,
    mut record: QuorumRecord,
    arrived: BTreeSet<PrincipalId>,
    decision: QuorumDecision,
) -> Result<()> {
    let key = record.watch.id.as_bytes();
    record.arrived = arrived;
    record.progress = match decision {
        QuorumDecision::Pending => return ctx.tx.put(QUORUM, key, &record),
        QuorumDecision::ExpiredUnmet => QuorumProgress::ExpiredUnmet,
        QuorumDecision::Fired => {
            let text = ctx
                .tx
                .get_secret(QUORUM, key)?
                .ok_or_else(|| crate::store::missing("quorum message"))?;
            let text = String::from_utf8(text.to_vec())
                .map_err(|_| crate::store::corrupt("quorum message"))?;
            match crate::receive::verdict(queue(ctx, &record, text))? {
                Ok(outbox) => QuorumProgress::Fired(outbox),
                Err(outcome) => QuorumProgress::Refused(outcome),
            }
        }
    };
    close(ctx, &record)
}

/// Whether the sequencer said no, as opposed to not answering for now.
fn is_final(outcome: &Outcome) -> bool {
    !matches!(
        outcome,
        Outcome::TimedOut
            | Outcome::TargetUnavailable
            | Outcome::Overloaded
            | Outcome::JournalUnavailable
            | Outcome::Fenced
            | Outcome::OutcomeUnknown { .. }
    )
}

/// The sequencer refused to say how a pending quorum stands. A final refusal ends it; after any
/// other it is asked again soon, because nothing else may happen before the deadline.
pub(crate) fn refused(ctx: &mut Ctx<'_>, id: RequestId, outcome: Outcome) -> Result<()> {
    if !is_final(&outcome) {
        let again = ctx.now.saturating_add(RETRY);
        let mut clock = clock(ctx);
        clock.next = Some(clock.next.map_or(again, |next| next.min(again)));
        return Ok(());
    }
    let key = id.as_bytes();
    let Some(mut record) = ctx
        .tx
        .get::<QuorumRecord>(QUORUM, key)?
        .filter(|record| !record.private && record.progress == QuorumProgress::Pending)
    else {
        return Ok(());
    };
    record.progress = QuorumProgress::Refused(outcome);
    close(ctx, &record)
}

/// Keep how a quorum ended, without the message it held.
fn close(ctx: &Ctx<'_>, record: &QuorumRecord) -> Result<()> {
    let key = record.watch.id.as_bytes();
    ctx.tx.delete(PENDING, key)?;
    ctx.tx.clear_secret(QUORUM, key)?;
    ctx.tx.put(QUORUM, key, record)
}

fn queue(ctx: &mut Ctx<'_>, record: &QuorumRecord, text: String) -> Result<OutboxId> {
    let space = crate::space::load(ctx.tx, record.watch.space)?;
    let mut compose = Compose::new(
        space.space,
        space.main_thread,
        Payload::Text(TextPayload {
            text,
            supersedes: None,
        }),
    );
    compose.wake = record.wake;
    compose.wake_targets.clone_from(&record.wake_targets);
    crate::outbox::queue_checked(ctx, compose)
}

impl Endpoint {
    /// Arrange a quorum wake (§6.6): once `required` of the participants have acknowledged the
    /// message or claimed the request, this endpoint sends its message and wakes its targets.
    /// Those that did so before now count.
    pub async fn arrange_quorum(
        &self,
        client: &BrokerClient,
        spec: QuorumWakeSpec,
    ) -> Result<QuorumRecord> {
        self.arrange(Some(client), spec).await
    }

    /// Evaluate only verified observations held here, without registering a broker watch.
    pub async fn arrange_private_quorum(&self, spec: QuorumWakeSpec) -> Result<QuorumRecord> {
        self.arrange(None, spec).await
    }

    async fn arrange(
        &self,
        client: Option<&BrokerClient>,
        spec: QuorumWakeSpec,
    ) -> Result<QuorumRecord> {
        if spec.wake == WakeLevel::None || spec.wake_targets.is_empty() || spec.text.is_empty() {
            return Err(Outcome::Malformed.into());
        }
        let record = QuorumRecord {
            private: client.is_none(),
            watch: QuorumWatch {
                space: spec.space,
                id: spec.id,
                target: spec.target,
                required: spec.required,
                participants: spec.participants,
                deadline: spec.deadline,
            },
            wake_targets: spec.wake_targets,
            wake: spec.wake,
            arrived: BTreeSet::new(),
            progress: QuorumProgress::Pending,
        };
        let text = spec.text;
        let watch = record.watch.clone();
        let kept = record.clone();
        let local = self
            .run(move |ctx| {
                crate::space::require_sendable(&crate::space::load(ctx.tx, kept.watch.space)?)?;
                crate::outbox::check_wake_targets(ctx, kept.watch.space, &kept.wake_targets)?;
                let key = kept.watch.id.as_bytes();
                if let Some(held) = ctx.tx.get::<QuorumRecord>(QUORUM, key)? {
                    return if held.private == kept.private
                        && held.watch == kept.watch
                        && held.wake == kept.wake
                        && held.wake_targets == kept.wake_targets
                    {
                        evaluate(ctx, held, false)
                    } else {
                        Err(Outcome::CasConflict.into())
                    };
                }
                if ctx.tx.scan::<()>(PENDING, &[])?.len() >= MAX_PENDING {
                    return Err(Outcome::Overloaded.into());
                }
                if kept.private {
                    crate::outbox::check_wake_targets(
                        ctx,
                        kept.watch.space,
                        &kept.watch.participants,
                    )?;
                }
                // Held before the sequencer is asked, so a decision that comes back finds it.
                ctx.tx
                    .put_with_secret(QUORUM, key, &kept, Some(text.as_bytes()))?;
                ctx.tx.put(PENDING, key, &())?;
                if kept.private {
                    touch(ctx);
                }
                evaluate(ctx, kept, true)
            })
            .await?;
        let Some(client) = client else {
            self.notify();
            return Ok(local);
        };
        let id = record.watch.id;
        let state: QuorumState = match client.request(&watch, Duration::from_secs(30)).await {
            Ok(state) => state,
            Err(error) => {
                // Refused, the condition does not exist. Unanswered, it may: it stays pending
                // here and is asked about again.
                if let SdkError::Outcome(outcome) = &error
                    && is_final(outcome)
                {
                    self.run(move |ctx| {
                        ctx.tx.delete(PENDING, id.as_bytes())?;
                        ctx.tx.clear_secret(QUORUM, id.as_bytes())?;
                        ctx.tx.delete(QUORUM, id.as_bytes())
                    })
                    .await?;
                }
                return Err(error);
            }
        };
        self.run_changed(move |ctx| {
            settle(ctx, state)?;
            touch(ctx);
            ctx.tx
                .get::<QuorumRecord>(QUORUM, id.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }

    /// The quorum wakes arranged here, those of `space` alone when given.
    pub async fn quorums(&self, space: Option<SpaceId>) -> Result<Vec<QuorumRecord>> {
        let (records, changed) = self
            .run(move |ctx| {
                let mut records = Vec::new();
                let mut changed = false;
                for (_, record) in ctx.tx.scan::<QuorumRecord>(QUORUM, &[])? {
                    if space.is_some_and(|space| record.watch.space != space) {
                        continue;
                    }
                    let pending = record.private && record.progress == QuorumProgress::Pending;
                    let record = evaluate(ctx, record, false)?;
                    changed |= pending && record.progress != QuorumProgress::Pending;
                    records.push(record);
                }
                Ok((records, changed))
            })
            .await?;
        if changed {
            self.notify();
        }
        Ok(records)
    }

    /// Whether a pending quorum may have been decided. Read on every turn of the session loop, so
    /// it does not touch the store.
    pub(crate) fn quorums_due(&self) -> bool {
        let now = self.now();
        self.inner
            .quorum
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_due(now)
    }

    /// The receipts a broker forwarded say whether a watched message was acknowledged.
    pub(crate) async fn quorum_receipts(&self, receipts: &rtk_proto::Receipts) -> Result<()> {
        let counts = receipts.receipts.iter().any(|receipt| {
            matches!(
                receipt.statement.kind(),
                ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon
            )
        });
        if counts {
            self.run(|ctx| {
                touch(ctx);
                Ok(())
            })
            .await?;
        }
        Ok(())
    }
}
