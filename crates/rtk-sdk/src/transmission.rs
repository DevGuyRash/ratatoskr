//! Durable, bounded full-jitter send retries (PRD §10.1). Reconnects retain the attempt count and due time; exhaustion retains the immutable send for late acceptance and reports uncertainty rather than unlinking a possibly accepted sender-chain entry.
use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{OutboxId, Result};
use rtk_delivery::RetryDecision;
use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};

const RETRY: &str = "outbox-transmission-retry";

#[derive(Serialize, Deserialize)]
struct Retry {
    started: Timestamp,
    attempts: u32,
    due: Timestamp,
    exhausted: bool,
}

pub(crate) fn ready(ctx: &Ctx<'_>, id: OutboxId) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<Retry>(RETRY, &id.0)?
        .is_none_or(|r| !r.exhausted && r.due <= ctx.now))
}

/// Persist admission before handing bytes to the transport. A crash before or after the
/// write keeps the same immutable header/idempotency key and cannot reset the attempt cap.
pub(crate) fn admit(ctx: &mut Ctx<'_>, id: OutboxId) -> Result<bool> {
    let entry = crate::outbox::load(ctx.tx, id)?.ok_or(Outcome::NotFound)?;
    if !matches!(entry.state, crate::outbox::EntryState::Prepared { .. }) {
        return Ok(false);
    }
    let mut policy = crate::handling::policy(ctx, entry.space)?;
    // Poison quarantine is for failed handlers after acceptance, not network uncertainty.
    policy.poison_after = u32::MAX;
    let mut retry = ctx.tx.get::<Retry>(RETRY, &id.0)?.unwrap_or(Retry {
        started: ctx.now,
        attempts: 0,
        due: ctx.now,
        exhausted: false,
    });
    if retry.exhausted || retry.due > ctx.now {
        return Ok(false);
    }
    if retry.attempts >= policy.max_attempts
        || ctx.now.saturating_since(retry.started) >= policy.horizon
    {
        retry.exhausted = true;
        ctx.tx.put(RETRY, &id.0, &retry)?;
        return Ok(false);
    }
    retry.attempts += 1;
    retry.due =
        match rtk_delivery::retry_after(policy, retry.attempts, ctx.now, retry.started, ctx.rng)? {
            RetryDecision::RetryAt(at) => at,
            RetryDecision::DeadLetter | RetryDecision::Quarantine => ctx.now,
        };
    ctx.tx.put(RETRY, &id.0, &retry)?;
    Ok(true)
}

pub(crate) fn exhausted(tx: &Tx<'_>, id: OutboxId) -> Result<bool> {
    Ok(tx.get::<Retry>(RETRY, &id.0)?.is_some_and(|r| r.exhausted))
}

pub(crate) fn clear(tx: &Tx<'_>, id: OutboxId) -> Result<()> {
    tx.delete(RETRY, &id.0)
}
