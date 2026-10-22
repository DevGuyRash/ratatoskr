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
pub(crate) fn dispatch_succeeded(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    ctx.tx.delete(
        DISPATCH_FAILURE,
        &crate::store::seq_key(message.space, message.seq),
    )
}
pub(crate) fn dispatch_ready(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<DispatchFailure>(
            DISPATCH_FAILURE,
            &crate::store::seq_key(message.space, message.seq),
        )?
        .is_none_or(|entry| !entry.quarantined && entry.due <= ctx.now))
}
pub(crate) fn dispatch_failed(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    reason: Outcome,
) -> Result<crate::InboxState> {
    let key = crate::store::seq_key(message.space, message.seq);
    let mut entry = ctx
        .tx
        .get::<DispatchFailure>(DISPATCH_FAILURE, &key)?
        .unwrap_or(DispatchFailure {
            started: ctx.now,
            failures: 0,
            due: ctx.now,
            quarantined: false,
            reason: reason.clone(),
        });
    entry.failures = entry.failures.saturating_add(1);
    entry.reason = reason.clone();
    let decision = rtk_delivery::retry_after(
        policy(ctx)?,
        entry.failures,
        ctx.now,
        entry.started,
        ctx.rng,
    )?;
    let mut queue = match queue(ctx, message) {
        Ok(queue) => Some(queue),
        Err(error) => {
            // The handling row may itself be the corrupt stored copy. Preserve it while
            // bounding dispatch failures, without making later messages wait for repair.
            tracing::warn!(outcome = %error.outcome(), "failed dispatch has an unreadable handling row");
            None
        }
    };
    let state = match decision {
        RetryDecision::RetryAt(at) => {
            entry.due = at.max(ctx.now.saturating_add(DurationMs::from_millis(1)));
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
            entry.quarantined = true;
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
    Ok(classify_operation(Some(EffectDeclaration {
        class: Some(descriptor.effect_class),
        stance: descriptor.e3_stance,
        duplicate_tolerant: descriptor.e3_stance == rtk_types::E3Stance::AtLeastOnce,
        internal_transaction_dedup_fence: true,
        synchronous_durability: true,
        durable_external_keys: false,
        external_lookup: false,
        external_retention: DurationMs::ZERO,
        retry_horizon: rtk_types::defaults::RETRY_HORIZON,
        redrive_horizon: rtk_types::defaults::REDRIVE_WINDOW,
        clock_skew: DurationMs::from_mins(5),
    }))?)
}
fn checks(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<DeliveryChecks> {
    let record = crate::space::load(ctx.tx, held.space)?;
    let authority = crate::dispatch::revalidate(ctx, &record, held.message()).map(|_| ());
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
        classification(ctx, held).map_err(|e| e.outcome())
    };
    Ok(DeliveryChecks {
        authority,
        burn,
        effect,
        budget: crate::budget::check(ctx, &record, &held.header.statement).map_err(|e| e.outcome()),
        consent: crate::consent::decide(
            ctx,
            rtk_proto::ConsentAction::Dispatch,
            &record,
            held.requester,
            Some(held.header.statement.thread),
        )?
        .is_allow()
        .then_some(())
        .ok_or(Outcome::DeclinedByRecipientPolicy),
    })
}
pub(crate) fn enqueue(ctx: &Ctx<'_>, held: &crate::request::RequestRecord) -> Result<()> {
    if held.history_only || ctx.now >= held.deadline {
        return Ok(());
    }
    let message = held.message();
    let mut queue = queue(ctx, message)?;
    if queue.entry(message).is_none() {
        queue.enqueue(
            DeliveryItem {
                message,
                request: Some(held.request_id()),
                effect: classification(ctx, held)?,
                deadline: held.deadline,
            },
            held.annotation.statement.delivered_at,
        )?;
        save(ctx, &queue, message)?;
    }
    Ok(())
}
pub(crate) fn begin(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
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
    let keys = {
        let mut statement = ctx.tx.raw().prepare(
            "SELECT key FROM sdk_records WHERE kind='handling-close-pending' ORDER BY key",
        )?;
        statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for key in keys {
        ctx.tx.raw().execute_batch("SAVEPOINT handling_close")?;
        let result = (|| -> Result<()> {
            let Some((space, request, reason)) = ctx
                .tx
                .get::<(SpaceId, RequestId, Outcome)>("handling-close-pending", &key)?
            else {
                return Ok(());
            };
            let held = crate::request::require(ctx.tx, space, request)?;
            if crate::request_lifecycle::load(ctx, &held)?.state()
                != rtk_delivery::RequestState::Submitted
            {
                return ctx.tx.delete("handling-close-pending", &key);
            }
            let Some(claim) = held.claim.filter(|claim| claim.device == ctx.inner.device) else {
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
            ctx.tx.delete("handling-close-pending", &key)
        })();
        match result {
            Ok(()) => ctx.tx.raw().execute_batch("RELEASE handling_close")?,
            Err(error) => {
                ctx.tx
                    .raw()
                    .execute_batch("ROLLBACK TO handling_close; RELEASE handling_close")?;
                tracing::info!(outcome = %error.outcome(), "recovered handling closure remains held");
            }
        }
    }
    Ok(())
}

pub(crate) fn recover(ctx: &mut Ctx<'_>) -> Result<()> {
    let keys = {
        let mut statement = ctx
            .tx
            .raw()
            .prepare("SELECT key FROM sdk_records WHERE kind='delivery-handling' ORDER BY key")?;
        statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for key in keys {
        ctx.tx.raw().execute_batch("SAVEPOINT handling_recover")?;
        let result = (|| -> Result<()> {
            let Some(entry) = ctx.tx.get::<DeliveryEntry>(ROW, &key)? else {
                return Ok(());
            };
            if entry.state() != DeliveryState::Handling {
                return Ok(());
            }
            let message = entry.item().message;
            let mut queue = queue(ctx, message)?;
            let unknown = if let Some(request) = entry.item().request {
                !crate::effect::unresolved_attempts(ctx, message.space, request)?.is_empty()
            } else {
                false
            };
            let reason = if unknown {
                Outcome::OutcomeUnknown { reason: None }
            } else {
                Outcome::Failed
            };
            let decision = queue.failed(message, reason.clone(), ctx.now, ctx.rng)?;
            if let Some(mut inbox) = crate::dispatch::inbox_entry(ctx.tx, message)? {
                inbox.state = if matches!(decision, RetryDecision::RetryAt(_)) {
                    crate::InboxState::Pending
                } else {
                    crate::InboxState::Held(Outcome::Failed)
                };
                crate::dispatch::store_entry(ctx.tx, &inbox)?;
            }
            save(ctx, &queue, message)?;
            if !matches!(decision, RetryDecision::RetryAt(_))
                && let Some(request) = entry.item().request
            {
                ctx.tx.put(
                    "handling-close-pending",
                    &crate::store::seq_key(message.space, message.seq),
                    &(message.space, request, reason),
                )?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => ctx.tx.raw().execute_batch("RELEASE handling_recover")?,
            Err(error) => {
                ctx.tx
                    .raw()
                    .execute_batch("ROLLBACK TO handling_recover; RELEASE handling_recover")?;
                tracing::warn!(outcome = %error.outcome(), "stored handling row remains held");
            }
        }
    }
    flush_closures(ctx)
}

impl Endpoint {
    /// Configure the deployment's bounded handling attempts and poison threshold (§10.1).
    /// Send retransmissions use the same backoff, horizon and attempt cap; poison applies only after acceptance.
    pub async fn handling_policy(&self, retry: RetryPolicy) -> Result<()> {
        self.run_changed(move |ctx| {
            DeliveryQueue::new(retry, 1)?;
            ctx.tx.put(kind::SINGLETON, POLICY, &retry)
        })
        .await
    }
    /// Claim the local handling slot only after every current delivery guard succeeds.
    pub async fn begin_handling(&self, space: SpaceId, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| {
            if crate::andon::in_force(ctx.tx, space, ctx.principal()?)?.engaged() {
                return Err(Outcome::PolicyDenied.into());
            }
            let held = crate::request::require(ctx.tx, space, request)?;
            if !begin(ctx, held.message())? {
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
                claim.device != ctx.inner.device
                    || claim.generation != generation
                    || claim.at.saturating_add(crate::CLAIM_LEASE) <= ctx.now
            }) {
                return Err(Outcome::Fenced.into());
            }
            let message = held.message();
            let mut queue = queue(ctx, message)?;
            if let Some(reason) = failure {
                let decision = queue.failed(message, reason.clone(), ctx.now, ctx.rng)?;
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
