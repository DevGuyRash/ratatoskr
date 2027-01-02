//! Persistent request handling retries, poison quarantine and checked DLQ redrive (PRD §10.1).
//! Acceptance records a content-free delivery row in the request transaction. A failed handler never restarts an ambiguous external effect: EffectRunner remains the only external-effect owner (§10.2–10.4).
use crate::endpoint::{Ctx, Endpoint};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_delivery::{
    DeliveryChecks, DeliveryEntry, DeliveryItem, DeliveryQueue, DeliveryState, EffectDeclaration,
    RedriveMode, RetryDecision, RetryPolicy, classify_operation,
};
use rtk_types::{
    DurationMs, EffectClass, Generation, HasOutcome, MessageRef, Outcome, RequestId, SpaceId,
};

const ROW: &str = "delivery-handling";
const ARCHIVE: &str = "delivery-handling-retired";
const POLICY: &[u8] = b"handling-retry-policy";
pub(crate) fn policy(ctx: &Ctx<'_>) -> Result<RetryPolicy> {
    Ok(ctx
        .tx
        .get(kind::SINGLETON, POLICY)?
        .unwrap_or(RetryPolicy::webhook(8, 5)?))
}
fn queue(ctx: &Ctx<'_>, message: MessageRef) -> Result<DeliveryQueue> {
    let key = crate::store::seq_key(message.space, message.seq);
    let entry: Option<DeliveryEntry> = ctx.tx.get(ROW, &key)?.or(ctx.tx.get(ARCHIVE, &key)?);
    Ok(DeliveryQueue::from_stored(policy(ctx)?, 1, entry)?)
}
fn save(ctx: &Ctx<'_>, queue: &DeliveryQueue, message: MessageRef) -> Result<()> {
    let key = crate::store::seq_key(message.space, message.seq);
    let entry = queue.entry(message).ok_or(Outcome::NotFound)?;
    if matches!(
        entry.state(),
        DeliveryState::Handled | DeliveryState::DeadLettered | DeliveryState::Quarantined
    ) {
        let mut retired = queue.clone();
        ctx.tx.put(ARCHIVE, &key, &retired.retire(message)?)?;
        ctx.tx.delete(ROW, &key)
    } else {
        ctx.tx.delete(ARCHIVE, &key)?;
        ctx.tx.put(ROW, &key, entry)
    }
}

pub(crate) fn ready(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = crate::store::seq_key(message.space, message.seq);
    if let Some(outbox) = ctx
        .tx
        .get::<crate::OutboxId>("handling-redrive-pending", &key)?
    {
        match crate::outbox::load(ctx.tx, outbox)?.map(|entry| entry.state) {
            Some(crate::outbox::EntryState::Failed(reason)) => {
                // A definite refusal never reopened the request. Restore its DLQ row,
                // retaining the original holding window and failure count (§10.1).
                let mut queue = queue(ctx, message)?;
                queue.dead_letter(message, reason, ctx.now)?;
                save(ctx, &queue, message)?;
                ctx.tx.delete("handling-redrive-pending", &key)?;
            }
            _ => return Ok(false),
        }
    }
    let mut queue = queue(ctx, message)?;
    if queue.entry(message).is_none() {
        return Ok(true);
    }
    let ready = queue.next_ready(ctx.now) == Some(message);
    save(ctx, &queue, message)?;
    Ok(ready)
}
pub(crate) fn terminal_outcome(ctx: &Ctx<'_>, message: MessageRef) -> Result<Option<Outcome>> {
    Ok(queue(ctx, message)?
        .entry(message)
        .filter(|entry| {
            matches!(
                entry.state(),
                DeliveryState::Handled | DeliveryState::Quarantined | DeliveryState::DeadLettered
            )
        })
        .map(|entry| entry.outcome().cloned().unwrap_or(Outcome::Failed)))
}

pub(crate) fn retrying(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    Ok(queue(ctx, message)?.entry(message).is_some_and(|entry| {
        entry.state() == DeliveryState::RetryPending
            || (entry.state() == DeliveryState::Scheduled && entry.dead_letter().is_some())
    }) || ctx.tx.exists(
        DISPATCH_FAILURE,
        &crate::store::seq_key(message.space, message.seq),
    )? || ctx.tx.exists(
        ACTIVATION_FAILURE,
        &crate::store::seq_key(message.space, message.seq),
    )?)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DispatchFailure {
    started: rtk_types::Timestamp,
    failures: u32,
    due: rtk_types::Timestamp,
    quarantined: bool,
    reason: Outcome,
}
const DISPATCH_FAILURE: &str = "dispatch-failure";
/// Failed agent runs of a wake that has no handling row of its own (§10.1, §11.7). Unlike a
/// dispatch failure it outlives the next successful dispatch: only the run's end clears it.
const ACTIVATION_FAILURE: &str = "activation-failure";
pub(crate) fn dispatch_succeeded(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    ctx.tx.delete(
        DISPATCH_FAILURE,
        &crate::store::seq_key(message.space, message.seq),
    )
}
pub(crate) fn dispatch_ready(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = crate::store::seq_key(message.space, message.seq);
    for kind in [DISPATCH_FAILURE, ACTIVATION_FAILURE] {
        if ctx
            .tx
            .get::<DispatchFailure>(kind, &key)?
            .is_some_and(|entry| entry.quarantined || entry.due > ctx.now)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Count one failure of `message` under `kind` and decide what follows (§10.1).
fn count_failure(
    ctx: &mut Ctx<'_>,
    kind: &'static str,
    message: MessageRef,
    reason: Outcome,
) -> Result<(DispatchFailure, RetryDecision)> {
    let mut entry = ctx
        .tx
        .get::<DispatchFailure>(kind, &crate::store::seq_key(message.space, message.seq))?
        .unwrap_or(DispatchFailure {
            started: ctx.now,
            failures: 0,
            due: ctx.now,
            quarantined: false,
            reason: reason.clone(),
        });
    entry.failures = entry.failures.saturating_add(1);
    entry.reason = reason;
    let decision = ctx.retry_after(policy(ctx)?, entry.failures, entry.started)?;
    match decision {
        RetryDecision::RetryAt(at) => {
            entry.due = at.max(ctx.now.saturating_add(DurationMs::from_millis(1)));
        }
        _ => entry.quarantined = true,
    }
    Ok((entry, decision))
}

/// Whether an agent's handling of `message` was begun and has not been reported.
pub(crate) fn in_handling(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    Ok(queue(ctx, message)?
        .entry(message)
        .is_some_and(|entry| entry.state() == DeliveryState::Handling))
}

/// The agent a wake was taken for never ran: the wake is due again at once.
pub(crate) fn release(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    if in_handling(ctx, message)? {
        let mut queue = queue(ctx, message)?;
        queue.release(message)?;
        save(ctx, &queue, message)?;
    }
    let key = crate::store::seq_key(message.space, message.seq);
    // The wake was counted and deduplicated when it was taken. This row says that taking it
    // again is the same wake (§10.1), not a replay.
    if !ctx.tx.exists(ACTIVATION_FAILURE, &key)? {
        ctx.tx.put(
            ACTIVATION_FAILURE,
            &key,
            &DispatchFailure {
                started: ctx.now,
                failures: 0,
                due: ctx.now,
                quarantined: false,
                reason: Outcome::Failed,
            },
        )?;
    }
    Ok(())
}

/// The agent run that carried `message` failed: a failed handling attempt, retried with
/// backoff until the bound quarantines it. It says nothing about the message's sender, whose
/// reputation it leaves alone: the operator's command may be what is broken.
pub(crate) fn activation_failed(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    reason: Outcome,
) -> Result<crate::InboxState> {
    let rows = queue(ctx, message)?;
    if let Some(row) = rows.entry(message) {
        return match row.state() {
            DeliveryState::Handling => Ok(after_failure(&handling_failed(ctx, row, reason)?)),
            // The agent reported its own handling before the run failed.
            _ => Ok(crate::dispatch::inbox_entry(ctx.tx, message)?
                .map_or(crate::InboxState::InboxOnly, |entry| entry.state)),
        };
    }
    let (entry, decision) = count_failure(ctx, ACTIVATION_FAILURE, message, reason)?;
    ctx.tx.put(
        ACTIVATION_FAILURE,
        &crate::store::seq_key(message.space, message.seq),
        &entry,
    )?;
    Ok(after_failure(&decision))
}

fn after_failure(decision: &RetryDecision) -> crate::InboxState {
    match decision {
        RetryDecision::RetryAt(_) => crate::InboxState::Pending,
        _ => crate::InboxState::Held(Outcome::Failed),
    }
}

/// The agent that was given `message` ended normally. Its handling is over; what it did with a
/// request is the request's own lifecycle.
pub(crate) fn handled(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    if in_handling(ctx, message)? {
        let mut queue = queue(ctx, message)?;
        queue.handled(message)?;
        save(ctx, &queue, message)?;
    }
    Ok(())
}

pub(crate) fn activation_settled(tx: &crate::store::Tx<'_>, message: MessageRef) -> Result<()> {
    activation_settled_at(tx, message.space, message.seq)
}
pub(crate) fn activation_settled_at(
    tx: &crate::store::Tx<'_>,
    space: SpaceId,
    seq: rtk_types::Seq,
) -> Result<()> {
    tx.delete(ACTIVATION_FAILURE, &crate::store::seq_key(space, seq))
}

/// Requests whose handling at this endpoint has not ended.
pub(crate) fn unfinished(ctx: &Ctx<'_>) -> Result<Vec<(SpaceId, RequestId)>> {
    Ok(ctx
        .tx
        .scan::<DeliveryEntry>(ROW, &[])?
        .into_iter()
        .filter_map(|(_, row)| Some((row.item().message.space, row.item().request?)))
        .collect())
}
pub(crate) fn dispatch_failed(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    reason: Outcome,
) -> Result<crate::InboxState> {
    let key = crate::store::seq_key(message.space, message.seq);
    let (entry, decision) = count_failure(ctx, DISPATCH_FAILURE, message, reason.clone())?;
    let mut queue = match queue(ctx, message) {
        Ok(queue) => Some(queue),
        Err(error) => {
            // The handling row may itself be the corrupt stored copy. Preserve it while
            // bounding dispatch failures, without making later messages wait for repair.
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Agent,
                "failed dispatch has an unreadable handling row",
                space = message.space,
                seq = message.seq,
                outcome = error.outcome()
            );
            None
        }
    };
    let state = match decision {
        RetryDecision::RetryAt(_) => {
            if let Some(queue) = &mut queue
                && queue.entry(message).is_some_and(|e| {
                    matches!(
                        e.state(),
                        DeliveryState::Scheduled | DeliveryState::RetryPending
                    )
                })
            {
                if queue.defer(message, entry.due, ctx.now).is_err() {
                    queue.dead_letter(message, reason, ctx.now)?;
                }
                save(ctx, queue, message)?;
            }
            crate::InboxState::Pending
        }
        _ => {
            if let Some(queue) = &mut queue
                && queue.entry(message).is_some_and(|e| {
                    matches!(
                        e.state(),
                        DeliveryState::Scheduled | DeliveryState::RetryPending
                    )
                })
            {
                queue.dead_letter(message, reason, ctx.now)?;
                save(ctx, queue, message)?;
            }
            crate::reputation::quarantined(ctx, message)?;
            crate::InboxState::Held(Outcome::Failed)
        }
    };
    ctx.tx.put(DISPATCH_FAILURE, &key, &entry)?;
    Ok(state)
}

fn classification(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<rtk_delivery::EffectClassification> {
    let descriptor = ctx.inner.registry.resolve(&held.op);
    // This class describes the local transactional retry queue for an already
    // sequenced request. The broker checks its own durability at each E1 commit.
    let mut effect = delivery_effect(&descriptor);
    effect.synchronous_durability = true;
    Ok(classify_operation(Some(effect))?)
}

pub(crate) fn delivery_effect(descriptor: &rtk_policy::OperationDescriptor) -> EffectDeclaration {
    EffectDeclaration {
        class: Some(descriptor.effect_class),
        stance: descriptor.e3_stance,
        duplicate_tolerant: descriptor.e3_stance == rtk_types::E3Stance::AtLeastOnce,
        internal_transaction_dedup_fence: true,
        synchronous_durability: false,
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        retry_horizon: rtk_types::defaults::RETRY_HORIZON,
        redrive_horizon: rtk_types::defaults::REDRIVE_WINDOW,
        clock_skew: DurationMs::from_mins(5),
    }
}
fn checks(ctx: &mut Ctx<'_>, held: &crate::request::RequestRecord) -> Result<DeliveryChecks> {
    let record = ctx.tx.require(
        crate::store::kind::SPACE,
        held.space.as_bytes(),
        "space record",
    )?;
    crate::receive::held(ctx.tx, held.message())?;
    let authority = crate::dispatch::revalidated(ctx, &record, held.message())?.map(|_| ());
    let burn =
        crate::dispatch::retention_gate(ctx, held.message())?.map_err(|outcome| match outcome {
            Outcome::TargetBurned => Outcome::BurnedBeforeDelivery,
            other => other,
        });
    let effect = if held.header.statement.effect_class != Some(EffectClass::E1)
        && !crate::effect::unresolved_attempts(ctx, held.space, held.request_id())?.is_empty()
    {
        Err(Outcome::OutcomeUnknown { reason: None })
    } else {
        crate::receive::verdict(classification(ctx, held))?
    };
    Ok(DeliveryChecks {
        authority,
        burn,
        effect,
        budget: crate::receive::verdict(crate::budget::check(
            ctx,
            &record,
            &held.header,
            &held.annotation,
            held.deadline,
        ))?,
        consent: held
            .dispatch_allowed(ctx, &record)?
            .then_some(())
            .ok_or(Outcome::DeclinedByExecutor),
    })
}
pub(crate) fn enqueue(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<()> {
    if held.history_only || ctx.now >= held.deadline {
        return Ok(());
    }
    let message = held.message();
    let mut queue = queue(ctx, message)?;
    // The row waits by this device's own clock, which may be a little behind the sequencer's.
    let delivered_at = held.annotation.statement.delivered_at;
    let due = if delivered_at.is_ahead_of(ctx.clock) {
        delivered_at
    } else {
        delivered_at.min(ctx.clock)
    };
    if queue.entry(message).is_none() {
        queue.enqueue(
            DeliveryItem {
                message,
                request: Some(held.request_id()),
                effect: classification(ctx, held)?,
                deadline: held.deadline,
            },
            due,
        )?;
        save(ctx, &queue, message)?;
    }
    Ok(())
}
pub(crate) fn begin(ctx: &mut Ctx<'_>, message: MessageRef) -> Result<bool> {
    if !ready(ctx, message)? {
        return Ok(false);
    }
    let mut queue = queue(ctx, message)?;
    if queue.entry(message).is_none() {
        return Ok(true);
    }
    let request = queue
        .entry(message)
        .and_then(|e| e.item().request)
        .ok_or(SdkError::Outcome(Outcome::Malformed))?;
    let held = crate::request::require(ctx.tx, message.space, request)?;
    queue.begin(message, &checks(ctx, &held)?, ctx.now)?;
    save(ctx, &queue, message)?;
    Ok(true)
}
pub(crate) fn flush_closures(ctx: &mut Ctx<'_>) -> Result<()> {
    ctx.recover_records("handling-close-pending", |ctx, key| {
        let Some((space, request, reason)) = ctx
            .tx
            .get::<(SpaceId, RequestId, Outcome)>("handling-close-pending", key)?
        else {
            return Ok(());
        };
        let held = crate::request::require(ctx.tx, space, request)?;
        if crate::request_lifecycle::load(ctx, &held)?.state()
            != rtk_delivery::RequestState::Submitted
        {
            return ctx.tx.delete("handling-close-pending", key);
        }
        let Some(claim) = held.claim.filter(|claim| claim.is_own(ctx)) else {
            return Ok(());
        };
        crate::request_lifecycle::queue(
            ctx,
            space,
            crate::request_lifecycle::Change::DeadLetter {
                request,
                generation: claim.generation,
                reason,
            },
        )?;
        ctx.tx.delete("handling-close-pending", key)
    })
}

pub(crate) fn recover(ctx: &mut Ctx<'_>) -> Result<()> {
    ctx.recover_records(ROW, |ctx, key| {
        let Some(entry) = ctx.tx.get::<DeliveryEntry>(ROW, key)? else {
            return Ok(());
        };
        let message = entry.item().message;
        // An open agent run settles its own messages when its launcher learns how it ended.
        if entry.state() != DeliveryState::Handling || crate::activation::carries(ctx.tx, message)?
        {
            return Ok(());
        }
        let decision = handling_failed(ctx, &entry, Outcome::Failed)?;
        if matches!(decision, RetryDecision::Quarantine) {
            crate::reputation::quarantined(ctx, message)?;
        }
        if let Some(mut inbox) = crate::dispatch::inbox_entry(ctx.tx, message)? {
            inbox.state = after_failure(&decision);
            crate::dispatch::store_entry(ctx.tx, &inbox)?;
        }
        Ok(())
    })?;
    flush_closures(ctx)
}

/// A handler ended without a result: a failed attempt, or an unknown outcome where one of its
/// external attempts is unresolved. The state its inbox entry takes.
fn handling_failed(
    ctx: &mut Ctx<'_>,
    row: &DeliveryEntry,
    reason: Outcome,
) -> Result<RetryDecision> {
    let message = row.item().message;
    let request = row.item().request;
    let unknown = match request {
        Some(request) => {
            !crate::effect::unresolved_attempts(ctx, message.space, request)?.is_empty()
        }
        None => false,
    };
    let reason = if unknown {
        Outcome::OutcomeUnknown { reason: None }
    } else {
        reason
    };
    let mut queue = queue(ctx, message)?;
    let decision = queue.failed(message, reason.clone(), ctx.now, ctx.rng)?;
    save(ctx, &queue, message)?;
    if !matches!(decision, RetryDecision::RetryAt(_))
        && let Some(request) = request
    {
        ctx.tx.put(
            "handling-close-pending",
            &crate::store::seq_key(message.space, message.seq),
            &(message.space, request, reason),
        )?;
    }
    Ok(decision)
}

impl Endpoint {
    /// Claim the local handling slot only after every current delivery guard succeeds.
    pub async fn begin_handling(&self, space: SpaceId, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| {
            if crate::andon::on_own_work(ctx, space)?.engaged() {
                return Err(Outcome::PolicyDenied.into());
            }
            let held = crate::request::require(ctx.tx, space, request)?;
            crate::safety::require_current(ctx, &held)?;
            // Of what burned that is said, however old it is.
            let begun = begin(ctx, held.message())?;
            if crate::dispatch::is_agent(ctx)? {
                crate::dispatch::require_asked_since(ctx, &held)?;
            }
            if !begun {
                if in_handling(ctx, held.message())? {
                    return Err(SdkError::HandlingBegun);
                }
                return Err(Outcome::PolicyDenied.into());
            }
            Ok(())
        })
        .await
    }
    /// Record a handler result under its claim generation, with bounded jitter on failures (§10.1, §10.4 and §14.2).
    pub async fn report_handling(
        &self,
        space: SpaceId,
        request: RequestId,
        generation: Generation,
        failure: Option<Outcome>,
    ) -> Result<DeliveryEntry> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            if held.claim.is_none_or(|claim| {
                !claim.is_own(ctx) || claim.generation != generation || claim.expires() <= ctx.now
            }) {
                return Err(Outcome::Fenced.into());
            }
            let message = held.message();
            let mut queue = queue(ctx, message)?;
            if let Some(reason) = failure {
                let decision = queue.failed(message, reason.clone(), ctx.now, ctx.rng)?;
                if matches!(decision, RetryDecision::Quarantine) {
                    crate::reputation::quarantined(ctx, message)?;
                }
                if matches!(
                    decision,
                    RetryDecision::DeadLetter | RetryDecision::Quarantine
                ) && crate::request_lifecycle::load(ctx, &held)?.state()
                    == rtk_delivery::RequestState::Submitted
                {
                    crate::request_lifecycle::queue(
                        ctx,
                        space,
                        crate::request_lifecycle::Change::DeadLetter {
                            request,
                            generation,
                            reason,
                        },
                    )?;
                }
                if let Some(mut inbox) = crate::dispatch::inbox_entry(ctx.tx, message)? {
                    inbox.state = if matches!(decision, RetryDecision::RetryAt(_)) {
                        crate::InboxState::Pending
                    } else {
                        crate::InboxState::Held(Outcome::Failed)
                    };
                    crate::dispatch::store_entry(ctx.tx, &inbox)?;
                }
            } else {
                queue.handled(message)?;
            }
            save(ctx, &queue, message)?;
            queue
                .entry(message)
                .cloned()
                .ok_or(SdkError::Outcome(Outcome::NotFound))
        })
        .await
    }
    /// Query durable poison/DLQ evidence without including request content.
    pub async fn request_delivery(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<DeliveryEntry>> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            let mut queue = queue(ctx, held.message())?;
            queue.next_ready(ctx.now);
            if queue.entry(held.message()).is_some() {
                save(ctx, &queue, held.message())?;
            }
            Ok(queue.entry(held.message()).cloned())
        })
        .await
    }
    /// Deliberate redrive only, with fresh authority, budget, burn, consent and effect decisions.
    pub async fn redrive_request(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            // The authenticated local principal owns this endpoint's delivery row.
            // A different endpoint's Scheduled row is still refused by queue.redrive.
            ctx.principal()?;
            let message = held.message();
            ready(ctx, message)?;
            let mut queue = queue(ctx, message)?;
            if queue
                .entry(message)
                .is_some_and(|e| e.state() == DeliveryState::Quarantined)
            {
                queue.dead_letter(message, Outcome::Failed, ctx.now)?;
            }
            queue.redrive(message, RedriveMode::Manual, &checks(ctx, &held)?, ctx.now)?;
            ctx.tx.delete(
                "handling-close-pending",
                &crate::store::seq_key(space, message.seq),
            )?;
            let claim = held.claim.ok_or(Outcome::Fenced)?;
            let outbox = crate::request_lifecycle::queue(
                ctx,
                space,
                crate::request_lifecycle::Change::Redrive {
                    request,
                    generation: claim.generation,
                },
            )?;
            ctx.tx.put(
                "handling-redrive-pending",
                &crate::store::seq_key(space, message.seq),
                &outbox,
            )?;
            ctx.tx
                .delete(DISPATCH_FAILURE, &crate::store::seq_key(space, message.seq))?;
            save(ctx, &queue, message)?;
            if let Some(mut inbox) = crate::dispatch::inbox_entry(ctx.tx, message)? {
                inbox.state = crate::InboxState::Pending;
                crate::dispatch::store_entry(ctx.tx, &inbox)?;
            }
            Ok(outbox)
        })
        .await
    }
}
