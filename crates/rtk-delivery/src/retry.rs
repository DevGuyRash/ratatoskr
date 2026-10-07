use rtk_crypto::Rng;
use rtk_types::{DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// Exponential full-jitter retry policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// First backoff before jitter.
    pub base: DurationMs,
    /// Maximum backoff before jitter.
    pub cap: DurationMs,
    /// Absolute retry horizon.
    pub horizon: DurationMs,
    /// Maximum handling attempts, including the first attempt.
    pub max_attempts: u32,
    /// Poison threshold.
    pub poison_after: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            base: DurationMs::from_secs(5),
            cap: DurationMs::from_hours(1),
            horizon: DurationMs::from_hours(24),
            max_attempts: 8,
            poison_after: 5,
        }
    }
}

/// The next retry decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDecision {
    /// Retry at this timestamp.
    RetryAt(Timestamp),
    /// Poison quarantine threshold was reached.
    Quarantine,
    /// No retry remains; move to the DLQ.
    DeadLetter,
}

/// Compute full-jitter backoff (`random(0, min(cap, base*2^attempt))`) with injected RNG.
pub fn retry_after(
    policy: RetryPolicy,
    attempt: u32,
    now: Timestamp,
    started_at: Timestamp,
    rng: &mut dyn Rng,
) -> Result<RetryDecision> {
    if attempt >= policy.poison_after {
        return Ok(RetryDecision::Quarantine);
    }
    if attempt >= policy.max_attempts {
        return Ok(RetryDecision::DeadLetter);
    }
    let multiplier = 1u64.checked_shl(attempt.min(63)).unwrap_or(u64::MAX);
    let raw = policy.base.as_millis().saturating_mul(multiplier);
    let bound = raw.min(policy.cap.as_millis());
    let jitter = if bound == 0 {
        0
    } else {
        rng.next_u64() % (bound.saturating_add(1))
    };
    let delay = DurationMs::from_millis(jitter);
    let due = now.saturating_add(delay);
    let horizon = started_at.saturating_add(policy.horizon);
    if due > horizon {
        Ok(RetryDecision::DeadLetter)
    } else {
        Ok(RetryDecision::RetryAt(due))
    }
}

/// A quarantined item and its visible retry history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry<R> {
    /// Application reference (message or request ID).
    pub reference: R,
    /// Failed handling attempts.
    pub attempts: u32,
    /// Quarantine time.
    pub quarantined_at: Timestamp,
}

/// A dead-letter entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetter<R> {
    /// Application reference.
    pub reference: R,
    /// Why handling stopped.
    pub reason: Outcome,
    /// Dead-letter time.
    pub dead_lettered_at: Timestamp,
    /// Effect class, if this request carries an external effect.
    pub effect_class: Option<rtk_types::EffectClass>,
}

/// Safe manual redrive checks. Automatic E3 redrive is always refused.
#[allow(clippy::too_many_arguments)]
pub fn safe_redrive(
    entry: &DeadLetter<impl Clone>,
    now: Timestamp,
    authority: bool,
    budget: bool,
    burned: bool,
    consent: bool,
    effect_class: Option<rtk_types::EffectClass>,
    manual: bool,
) -> Result<()> {
    if effect_class == Some(rtk_types::EffectClass::E3) && !manual {
        return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
    }
    if now.saturating_since(entry.dead_lettered_at) > rtk_types::defaults::REDRIVE_WINDOW {
        return Err(DeliveryError::Outcome(Outcome::ExpiredUndelivered));
    }
    if burned {
        return Err(DeliveryError::Outcome(Outcome::BurnedBeforeDelivery));
    }
    if !authority {
        return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
    }
    if !budget {
        return Err(DeliveryError::Outcome(Outcome::BudgetDenied));
    }
    if !consent {
        return Err(DeliveryError::Outcome(Outcome::DeclinedByRecipientPolicy));
    }
    Ok(())
}
