//! Durable, bounded full-jitter send retries (PRD §10.1). Reconnects retain the attempt count and due time; exhaustion retains the immutable send for late acceptance and reports uncertainty rather than unlinking a possibly accepted sender-chain entry. A later session that reads the space to its end without the send ends the uncertainty, and the same bytes go again: the horizon bounds how long a send is tried unanswered, not how long its machine may be off.
use crate::endpoint::Ctx;
use crate::outbox::{self, EntryState};
use crate::store::Tx;
use crate::{OutboxId, Result};
use rtk_delivery::RetryDecision;
use rtk_types::{DurationMs, Outcome, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

const RETRY: &str = "outbox-transmission-retry";
const LAST_REFUSAL: &str = "outbox-last-refusal";
const REFUSALS: &str = "outbox-transmission-refusals";
const REDRIVE: &str = "outbox-transmission-redrive";
// Other transports can carry these bytes without this session ever seeing an acknowledgment.
const EXPORTED: &str = "outbox-external-transport";
pub(crate) fn exported(tx: &Tx<'_>, id: OutboxId) -> Result<()> {
    tx.put(EXPORTED, &id.0, &())
}

/// Copies belong to the ciphertext. A definitive epoch refusal or a reseal
/// after applying a commit rules out every copy of the old bytes. Preserve
/// the retry clock and refusal count, including the current backoff.
pub(crate) fn retire_copies(tx: &Tx<'_>, id: OutboxId) -> Result<()> {
    tx.delete(EXPORTED, &id.0)?;
    tx.delete(RENEWED, &id.0)?;
    tx.delete(EXHAUSTED_AT, &id.0)?;
    if let Some(mut retry) = tx.get::<Retry>(RETRY, &id.0)? {
        retry.attempts = 0;
        retry.manual = false;
        tx.put(RETRY, &id.0, &retry)?;
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Outbox,
        "retired copies from an obsolete epoch"
    );
    Ok(())
}

// The broker did not answer an earlier budget of tries, and the entry got a new one.
const RENEWED: &str = "outbox-earlier-tries";

/// Whether the entry may have left before its present budget of tries: through another transport, or
/// in a try of an earlier budget.
fn left_before(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    Ok(handed_on(tx, id)? || tx.exists(RENEWED, &id.0)?)
}

/// Whether another transport than the broker's session was given the entry.
pub(crate) fn handed_on(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    tx.exists(EXPORTED, &id.0)
}

const EXHAUSTED_AT: &str = "outbox-transmission-exhausted-at";

#[derive(Serialize, Deserialize)]
struct Retry {
    started: Timestamp,
    attempts: u32,
    due: Timestamp,
    exhausted: bool,
    manual: bool,
}

// A missing acknowledgment can outlive its connection. Refresh exhaustion even
// when no new admission is attempted, so a live transport cannot strand redrive (§10.1).
fn current(ctx: &Ctx<'_>, id: OutboxId) -> Result<Option<Retry>> {
    let Some(mut retry) = ctx.tx.get::<Retry>(RETRY, &id.0)? else {
        return Ok(None);
    };
    let policy = crate::handling::policy(ctx)?;
    let exhausted_at = ctx.tx.get::<Timestamp>(EXHAUSTED_AT, &id.0)?;
    let horizon = retry.started.saturating_add(policy.horizon);
    // The seven-day cutoff bounds manual redrive only. A later applied
    // read can still reconcile the send after a long outage (§25 C1).
    let horizon = exhausted_at.filter(|_| retry.manual).map_or(horizon, |at| {
        horizon.min(at.saturating_add(rtk_types::defaults::REDRIVE_WINDOW))
    });
    let at = if retry.attempts >= policy.max_attempts {
        retry.due.min(horizon)
    } else {
        horizon
    };
    if !retry.exhausted && at <= ctx.now {
        retry.exhausted = true;
        ctx.tx.put(RETRY, &id.0, &retry)?;
    }
    if retry.exhausted && exhausted_at.is_none() && (retry.attempts > 0 || left_before(ctx.tx, id)?)
    {
        // Also backfill an exhausted row from an older endpoint, using when it exhausted,
        // rather than the later time at which this endpoint first observed it.
        ctx.tx.put(EXHAUSTED_AT, &id.0, &at)?;
    }
    Ok(Some(retry))
}
// Reads and admissions on different connections share the same durable
// order. A clock tick can contain any number of either.
const GENERATION: &str = "outbox-admission-generation";

pub(crate) fn generation(tx: &Tx<'_>, space: SpaceId) -> Result<u64> {
    Ok(tx.get(GENERATION, space.as_bytes())?.unwrap_or(0))
}

pub(crate) enum Decision {
    Send,
    Wait,
    Fail(Outcome),
}

/// Decide and, if justified, renew within the admission transaction.
pub(crate) fn decision(
    ctx: &Ctx<'_>,
    entry: &crate::outbox::OutboxEntry,
    before_read: Option<u64>,
) -> Result<Decision> {
    let id = entry.id;
    if settling(ctx.tx, id)? {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Outbox,
            "settlement pending",
            space = entry.space
        );
        return Ok(Decision::Wait);
    }
    let Some(retry) = current(ctx, id)? else {
        return Ok(Decision::Send);
    };
    if retry.exhausted {
        if let Some(reason) = final_refusal(ctx, id)? {
            return Ok(Decision::Fail(reason));
        }
        if before_read != Some(generation(ctx.tx, entry.space)?) {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Outbox,
                "retries spent pending full read",
                space = entry.space
            );
            return Ok(Decision::Wait);
        }
        again(ctx, id)?;
    }
    Ok(if retry.due <= ctx.now {
        Decision::Send
    } else {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Outbox,
            "retry not due",
            space = entry.space
        );
        Decision::Wait
    })
}

/// This session read the space of `entry` to its end after the last try, and the broker does not have
/// it. Another transport may still bring a copy, so one that was given out stays uncertain.
pub(crate) fn absent(
    ctx: &Ctx<'_>,
    entry: &crate::outbox::OutboxEntry,
    before_read: Option<u64>,
) -> Result<()> {
    if before_read == Some(generation(ctx.tx, entry.space)?) && !handed_on(ctx.tx, entry.id)? {
        settled(ctx.tx, entry.id)?;
    }
    Ok(())
}

/// A silent connection must eventually release its slots. Only the
/// durable retry policy decides whether those bytes can go out again.
pub(crate) const RESPONSE_LIMIT: DurationMs = DurationMs::from_secs(30);

#[derive(Clone, Copy)]
pub(crate) struct Admission {
    pub id: OutboxId,
    pub space: SpaceId,
    generation: u64,
    until: Timestamp,
}

impl Admission {
    pub fn space(self) -> SpaceId {
        self.space
    }

    pub fn latest(self, tx: &Tx<'_>) -> Result<bool> {
        Ok(generation(tx, self.space)? == self.generation)
    }

    pub fn pending(
        self,
        ctx: &Ctx<'_>,
        reread: &mut Vec<(SpaceId, rtk_types::Seq)>,
    ) -> Result<bool> {
        if ctx.now < self.until {
            return Ok(self.latest(ctx.tx)? && ctx.tx.exists(RETRY, &self.id.0)?);
        }
        reread.extend(self.reconcile(ctx)?);
        Ok(false)
    }

    /// Both silence and an explicit unknown answer leave the attempt
    /// charged. Check the log before allowing a later transmission.
    pub fn reconcile(self, ctx: &Ctx<'_>) -> Result<Option<(SpaceId, rtk_types::Seq)>> {
        if self.latest(ctx.tx)?
            && ctx.tx.exists(RETRY, &self.id.0)?
            && let Some(record) = crate::space::find(ctx.tx, self.space)?
            && (record.is_followed() || record.state == crate::SpaceState::Leaving)
        {
            return Ok(Some((self.space, record.cursor)));
        }
        Ok(None)
    }
}

/// Persist admission before handing bytes to the transport. A crash before or after the
/// write keeps the same immutable header/idempotency key and cannot reset the attempt cap.
pub(crate) fn admit(ctx: &mut Ctx<'_>, id: OutboxId) -> Result<Option<Admission>> {
    let entry = crate::store::kept(crate::outbox::load(ctx.tx, id)?, "outbox entry", || {
        Ok(false)
    })?;
    if settling(ctx.tx, id)? || !matches!(entry.state, EntryState::Prepared { .. }) {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Outbox,
            "admission awaits preparation or settlement",
            space = entry.space
        );
        return Ok(None);
    }
    let mut policy = crate::handling::policy(ctx)?;
    // Poison quarantine is for failed handlers after acceptance, not network uncertainty.
    policy.poison_after = u32::MAX;
    let mut retry = current(ctx, id)?.unwrap_or(Retry {
        started: ctx.now,
        attempts: 0,
        due: ctx.now,
        exhausted: false,
        manual: false,
    });
    if retry.exhausted || retry.due > ctx.now {
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Outbox,
            "retry not admissible",
            space = entry.space
        );
        return Ok(None);
    }
    let next = generation(ctx.tx, entry.space)?
        .checked_add(1)
        .ok_or(Outcome::Overloaded)?;
    ctx.tx.put(GENERATION, entry.space.as_bytes(), &next)?;
    retry.attempts += 1;
    rtk_env::log::Context::for_request(entry.meta.request_id).enter(|| {
        rtk_env::log::link(Some(entry.meta.request_id), None, None);
        if retry.attempts > 1 {
            rtk_env::log::retry(
                rtk_env::log::Step::Outbox,
                u64::from(retry.attempts - 1),
                &Outcome::OutcomeUnknown { reason: None },
            );
        }
    });
    let refused = refusals(ctx.tx, id)?;
    policy.max_attempts = u32::MAX;
    retry.due = match ctx.retry_after(
        policy,
        retry.attempts.saturating_add(refused),
        retry.started,
    )? {
        RetryDecision::RetryAt(at) => at,
        RetryDecision::DeadLetter | RetryDecision::Quarantine => {
            retry.started.saturating_add(policy.horizon)
        }
    };
    ctx.tx.put(RETRY, &id.0, &retry)?;
    // Peeks and offline export do not start a network attempt. Once admitted,
    // an ambiguous send must retain exactly these bytes until a definite refusal.
    ctx.tx.delete(crate::outbox::STALE, &id.0)?;
    Ok(Some(Admission {
        id,
        space: entry.space,
        generation: next,
        until: ctx
            .now
            .saturating_add(RESPONSE_LIMIT)
            .min(retry.started.saturating_add(policy.horizon)),
    }))
}

/// Whether a session has an unanswered attempt for `id`. A redrive
/// counts its attempts from nothing again; that it was exhausted before stays on record.
fn attempted(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    Ok(current(ctx, id)?.is_some_and(|retry| retry.attempts > 0)
        || ctx.tx.exists(EXHAUSTED_AT, &id.0)?)
}

/// A definite routing refusal may end this send only if no earlier
/// transmission remains unresolved. Count responses across reconnects.
fn retry_unavailable(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    let Some(retry) = ctx.tx.get::<Retry>(RETRY, &id.0)? else {
        return Ok(false);
    };
    let policy = crate::handling::policy(ctx)?;
    Ok(
        refusals(ctx.tx, id)?.saturating_add(1) < policy.max_attempts
            && ctx.now < retry.started.saturating_add(policy.horizon),
    )
}

fn hold(ctx: &Ctx<'_>, id: OutboxId) -> Result<()> {
    if let Some(mut retry) = ctx.tx.get::<Retry>(RETRY, &id.0)? {
        retry.exhausted = true;
        ctx.tx.put(RETRY, &id.0, &retry)?;
        if !ctx.tx.exists(EXHAUSTED_AT, &id.0)? {
            ctx.tx.put(EXHAUSTED_AT, &id.0, &ctx.now)?;
        }
    }
    Ok(())
}

/// Once the horizon expires with only definite refusals, the last
/// one is final. An in-flight or exported copy precludes this decision.
pub(crate) fn final_refusal(ctx: &Ctx<'_>, id: OutboxId) -> Result<Option<Outcome>> {
    if exhausted(ctx, id)? && !may_have_left(ctx, id)? {
        return ctx.tx.get(LAST_REFUSAL, &id.0);
    }
    Ok(None)
}

pub(crate) fn exhausted(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    Ok(current(ctx, id)?.is_some_and(|r| r.exhausted))
}

/// The broker does not have `id`: give the same bytes a new budget. They were handed to the broker
/// before, so they stay what they are ([`may_have_left`]).
fn again(ctx: &Ctx<'_>, id: OutboxId) -> Result<()> {
    let due = current(ctx, id)?.map_or(ctx.now, |previous| previous.due.max(ctx.now));
    clear(ctx.tx, id)?;
    // Keep the earlier uncertainty separate from the fresh attempt
    // count. Even a one-attempt budget must allow one actual retry.
    ctx.tx.put(RENEWED, &id.0, &())?;
    ctx.tx.put(
        RETRY,
        &id.0,
        &Retry {
            started: ctx.now,
            attempts: 0,
            due,
            exhausted: false,
            manual: false,
        },
    )
}

pub(crate) fn settled(tx: &Tx<'_>, id: OutboxId) -> Result<()> {
    tx.delete(EXHAUSTED_AT, &id.0)?;
    tx.delete(ANSWER, &id.0)?;
    tx.delete(EXPORTED, &id.0)?;
    tx.delete(RENEWED, &id.0)?;
    clear(tx, id)
}

pub(crate) fn may_have_left(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    Ok(left_before(ctx.tx, id)? || attempted(ctx, id)?)
}

/// A local cancellation or replacement must leave every still-usable
/// signed link intact. A policy change already applied in sequence
/// invalidates older headers: earlier acceptances preceded the change,
/// and the sequencer rejects them under the new generation.
pub(crate) fn can_recall(ctx: &Ctx<'_>, entry: &crate::outbox::OutboxEntry) -> Result<bool> {
    if !entry.waits() || settling(ctx.tx, entry.id)? {
        return Ok(false);
    }
    if !may_have_left(ctx, entry.id)? {
        return Ok(true);
    }
    if let EntryState::Prepared { header, .. } = &entry.state {
        let record = crate::space::load(ctx.tx, entry.space)?;
        let signed = header.statement.policy_generation;
        return Ok(signed < record.policy.generation
            && signed < crate::space::header_generation(ctx.tx, &record)?);
    }
    Ok(false)
}

// Reset this budget without moving the first exhaustion deadline.
pub(crate) fn clear(tx: &Tx<'_>, id: OutboxId) -> Result<()> {
    tx.delete(REDRIVE, &id.0)?;
    tx.delete(REFUSALS, &id.0)?;
    tx.delete(LAST_REFUSAL, &id.0)?;
    tx.delete(RETRY, &id.0)
}

// The answer and its retry charge commit together. Losing the local
// transaction which unlinks the entry must never reopen transmission.
const ANSWER: &str = "outbox-unsettled-answer";

pub(crate) fn settling(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    tx.exists(ANSWER, &id.0)
}

pub(crate) fn unsettled(tx: &Tx<'_>) -> Result<Vec<OutboxId>> {
    tx.scan::<Outcome>(ANSWER, &[])?
        .into_iter()
        .map(|(key, _)| Ok(OutboxId(crate::store::exact(&key, "unsettled send")?)))
        .collect()
}

pub(crate) fn answer(
    ctx: &Ctx<'_>,
    admission: Admission,
    outcome: Outcome,
    wait: DurationMs,
) -> Result<bool> {
    let id = admission.id;
    if !admission.latest(ctx.tx)? {
        return Ok(true);
    }
    let Some(entry) = outbox::load(ctx.tx, id)?.filter(outbox::OutboxEntry::waits) else {
        return Ok(false);
    };
    // A later routing failure says nothing about an earlier unanswered
    // attempt. Overload spends time but no ambiguous-attempt allowance.
    let retry = match outcome {
        // The message waits as for any other loss, until the broker has its record again.
        Outcome::BrokerRecordRegressed => {
            crate::contradiction::told(ctx, entry.space)?;
            crate::contradiction::lost(ctx.tx, entry.space)?
        }
        Outcome::TargetUnavailable => {
            let retry = retry_unavailable(ctx, id)?;
            if !retry && unanswered_before(ctx, id)? {
                hold(ctx, id)?;
                return Ok(true);
            }
            retry
        }
        Outcome::Overloaded => true,
        // A claim transition is fenced for good. Other sends wait for a leader.
        Outcome::Fenced => matches!(&entry.state, EntryState::Prepared { header, .. }
        if matches!(
            header.statement.claimed_state_change,
            None | Some(rtk_proto::StateChange::Submit(_) | rtk_proto::StateChange::Subscription(_) | rtk_proto::StateChange::RevokeApproval)
        )),
        Outcome::Failed
        | Outcome::TimedOut
        | Outcome::JournalUnavailable
        | Outcome::OutcomeUnknown {
            reason: Some(rtk_types::UnknownReason::EvidenceGap),
        } => unanswered_before(ctx, id)?,
        _ => false,
    };
    definite_refusal(ctx, id, &outcome, wait)?;
    if !retry {
        ctx.tx.put(ANSWER, &id.0, &outcome)?;
    }
    Ok(retry)
}

pub(crate) fn settle_answer(ctx: &mut Ctx<'_>, id: OutboxId) -> Result<bool> {
    let Some(outcome) = ctx.tx.get::<Outcome>(ANSWER, &id.0)? else {
        return Ok(true);
    };
    ctx.tx.delete(ANSWER, &id.0)?;
    let Some(entry) = outbox::load(ctx.tx, id)?.filter(outbox::OutboxEntry::waits) else {
        return Ok(true);
    };
    if outcome == Outcome::TargetUnavailable && may_have_left(ctx, id)? {
        hold(ctx, id)?;
        return Ok(false);
    }
    if outcome == Outcome::EpochStale && !matches!(entry.kind, outbox::EntryKind::Commit(_)) {
        return outbox::mark_stale(ctx, entry);
    }
    if outcome == Outcome::PolicyInputStale {
        if outbox::signed_before_change(ctx, &entry)? {
            return Ok(false);
        }
        // What the refusal calls stale can also be the key its files were declared under (§7.9).
        if matches!(&entry.state, outbox::EntryState::Prepared{header,..} if header.statement.file_commitment.is_some())
        {
            crate::attachment::stale(ctx.tx, entry.space)?;
        }
        if outbox::may_hear_of_change(ctx, &entry)? {
            return Ok(false);
        }
    }
    outbox::fail_refused(ctx, entry, outcome)?;
    Ok(true)
}

/// A signed pre-acceptance refusal proves this transmission was not ambiguous (§10.1).
fn definite_refusal(
    ctx: &Ctx<'_>,
    id: OutboxId,
    outcome: &Outcome,
    wait: DurationMs,
) -> Result<()> {
    if let Some(mut retry) = ctx.tx.get::<Retry>(RETRY, &id.0)? {
        retry.attempts = retry.attempts.saturating_sub(1);
        // A status read may have observed exhaustion before this late
        // answer. It is no longer uncertain if this was the only try.
        if retry.exhausted && retry.attempts == 0 && !prior_budget(ctx.tx, id, &retry)? {
            ctx.tx.delete(EXHAUSTED_AT, &id.0)?;
        }
        retry.exhausted = false;
        retry.due = retry.due.max(ctx.now.saturating_add(wait));
        ctx.tx.put(LAST_REFUSAL, &id.0, outcome)?;
        ctx.tx.put(RETRY, &id.0, &retry)?;
        let refused = refusals(ctx.tx, id)?.saturating_add(1);
        ctx.tx.put(REFUSALS, &id.0, &refused)?;
    }
    Ok(())
}

// With zero jitter, a first admission and exhaustion can share a
// timestamp. The budget itself records a manual redrive. Automatic
// recovery records the earlier tries beside it.
fn prior_budget(tx: &Tx<'_>, id: OutboxId, retry: &Retry) -> Result<bool> {
    Ok(retry.manual || left_before(tx, id)?)
}

/// Whether a try of `id` before the one the broker just answered went without an answer, so that the
/// broker may have it. Answered tries are taken off the count again ([`definite_refusal`]).
fn unanswered_before(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    let Some(retry) = ctx.tx.get::<Retry>(RETRY, &id.0)? else {
        return left_before(ctx.tx, id);
    };
    Ok(retry.attempts > 1 || prior_budget(ctx.tx, id, &retry)?)
}

/// How often the broker refused `id` since it was last sealed or given a new budget.
pub(crate) fn refusals(tx: &Tx<'_>, id: OutboxId) -> Result<u32> {
    Ok(tx.get(REFUSALS, &id.0)?.unwrap_or(0))
}

/// A frame could not be built, so this admission never reached the transport (§10.1).
/// Keep earlier actual transmissions and the original redrive window, but charge this failure
/// only to the client's preparation bound, not to the network's transmission budget.
pub(crate) fn unadmit(tx: &Tx<'_>, id: OutboxId, now: Timestamp) -> Result<()> {
    if let Some(mut retry) = tx.get::<Retry>(RETRY, &id.0)? {
        retry.attempts = retry.attempts.saturating_sub(1);
        if retry.attempts == 0 {
            tx.delete(RETRY, &id.0)?;
        } else {
            retry.exhausted = false;
            retry.due = now;
            tx.put(RETRY, &id.0, &retry)?;
        }
    }
    Ok(())
}

pub(crate) fn redrive(ctx: &Ctx<'_>, id: OutboxId) -> Result<()> {
    let previous = current(ctx, id)?.ok_or(Outcome::NotFound)?;
    if settling(ctx.tx, id)? || !previous.exhausted || final_refusal(ctx, id)?.is_some() {
        return Err(Outcome::PolicyDenied.into());
    }
    let at = ctx
        .tx
        .get::<Timestamp>(EXHAUSTED_AT, &id.0)?
        .ok_or_else(|| crate::store::missing("transmission exhaustion time"))?;
    if ctx.now < at {
        return Err(Outcome::Malformed.into());
    }
    if ctx.now.saturating_since(at) >= rtk_types::defaults::REDRIVE_WINDOW {
        return Err(Outcome::TimedOut.into());
    }
    clear(ctx.tx, id)?;
    ctx.tx.put(
        RETRY,
        &id.0,
        &Retry {
            started: ctx.now,
            attempts: 0,
            due: previous.due.max(ctx.now),
            exhausted: false,
            manual: true,
        },
    )?;
    ctx.tx.put(REDRIVE, &id.0, &id)
}

/// Durable user intent also invalidates an active connection's send de-duplication cache.
pub(crate) fn take_redrives(
    ctx: &Ctx<'_>,
    subscribed: Option<&std::collections::BTreeSet<rtk_types::SpaceId>>,
) -> Result<Vec<OutboxId>> {
    let rows = ctx.tx.scan::<OutboxId>(REDRIVE, &[])?;
    let mut ids = Vec::with_capacity(rows.len());
    for (key, id) in rows {
        if let Some(spaces) = subscribed
            && let Some(entry) = crate::outbox::load(ctx.tx, id)?
            && !spaces.contains(&entry.space)
        {
            continue;
        }
        ctx.tx.delete(REDRIVE, &key)?;
        ids.push(id);
    }
    Ok(ids)
}
