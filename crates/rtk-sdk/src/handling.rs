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
const POLICY: &[u8] = b"handling-retry-policy";
pub(crate) fn policy(ctx: &Ctx<'_>, space: SpaceId) -> Result<RetryPolicy> {
    if let Some(policy) = ctx.tx.get("space-handling-policy", space.as_bytes())? {
        return Ok(policy);
    }
    Ok(ctx
        .tx
        .get(kind::SINGLETON, POLICY)?
        .unwrap_or(RetryPolicy::webhook(8, 5)?))
}
fn queue(ctx: &Ctx<'_>, message: MessageRef) -> Result<DeliveryQueue> {
    let entry: Option<DeliveryEntry> = ctx
        .tx
        .get(ROW, &crate::store::seq_key(message.space, message.seq))?;
    Ok(DeliveryQueue::from_stored(
        policy(ctx, message.space)?,
        1,
        entry,
    )?)
}
fn save(ctx: &Ctx<'_>, queue: &DeliveryQueue, message: MessageRef) -> Result<()> {
    let entry = queue
        .entry(message)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    ctx.tx.put(
        ROW,
        &crate::store::seq_key(message.space, message.seq),
        entry,
    )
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
    let mut queue = queue(ctx, message)?;
    if queue.entry(message).is_none() {
        return Ok(true);
    }
    if queue.next_ready(ctx.now) != Some(message) {
        save(ctx, &queue, message)?;
        return Ok(false);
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
    pub async fn redrive_request(&self, space: SpaceId, request: RequestId) -> Result<()> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            let record = crate::space::load(ctx.tx, space)?;
            let principal = ctx.principal()?;
            if held.requester != principal && !record.policy.holds(principal, "space:admin") {
                return Err(Outcome::PolicyDenied.into());
            }
            let message = held.message();
            let mut queue = queue(ctx, message)?;
            if queue
                .entry(message)
                .is_some_and(|e| e.state() == DeliveryState::Quarantined)
            {
                queue.dead_letter(message, Outcome::Failed, ctx.now)?;
            }
            queue.redrive(message, RedriveMode::Manual, &checks(ctx, &held)?, ctx.now)?;
            let mut lifecycle = crate::request_lifecycle::load(ctx, &held)?;
            if lifecycle.state() != rtk_delivery::RequestState::Submitted {
                lifecycle.redrive(ctx.now)?;
                crate::request_lifecycle::store(ctx, space, &lifecycle)?;
            }
            save(ctx, &queue, message)?;
            if let Some(mut inbox) = crate::dispatch::inbox_entry(ctx.tx, message)? {
                inbox.state = crate::InboxState::Pending;
                crate::dispatch::store_entry(ctx.tx, &inbox)?;
            }
            Ok(())
        })
        .await
    }
}
