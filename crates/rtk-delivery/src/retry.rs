//! Bounded full-jitter delivery retries, poison quarantine and safe redrive (§10.1, C1).
use crate::{DeliveryError, Result};
use rtk_crypto::Rng;
use rtk_types::{DurationMs, Outcome, Timestamp, defaults};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    pub base: DurationMs,
    pub cap: DurationMs,
    pub horizon: DurationMs,
    pub max_attempts: u32,
    pub poison_after: u32,
}
impl RetryPolicy {
    /// N is an operator-supplied handling threshold: the PRD defines no default N.
    pub fn webhook(max_attempts: u32, poison_after: u32) -> Result<Self> {
        let p = Self {
            base: defaults::RETRY_BACKOFF_BASE,
            cap: defaults::RETRY_BACKOFF_CAP,
            horizon: defaults::RETRY_HORIZON,
            max_attempts,
            poison_after,
        };
        p.validate()?;
        Ok(p)
    }
    pub(crate) fn validate(self) -> Result<()> {
        if self.max_attempts == 0
            || self.poison_after == 0
            || self.base == DurationMs::ZERO
            || self.cap < self.base
            || self.horizon == DurationMs::ZERO
        {
            return Err(DeliveryError::Invalid("invalid retry policy"));
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RetryDecision {
    RetryAt(Timestamp),
    Quarantine,
    DeadLetter,
}
/// `failures` includes the just-failed call. The first retry has a 5-second jitter ceiling.
pub fn retry_after(
    policy: RetryPolicy,
    failures: u32,
    now: Timestamp,
    started_at: Timestamp,
    rng: &mut dyn Rng,
) -> Result<RetryDecision> {
    retry_with_samples(policy, failures, now, started_at, || Some(rng.next_u64()))
}

/// Same rejection sampling for a live source and a finite recording. A truncated
/// recording must fail instead of looping or drawing fresh randomness.
pub fn retry_with_samples(
    policy: RetryPolicy,
    failures: u32,
    now: Timestamp,
    started_at: Timestamp,
    mut sample: impl FnMut() -> Option<u64>,
) -> Result<RetryDecision> {
    policy.validate()?;
    if now < started_at {
        return Err(Outcome::Malformed.into());
    }
    if failures >= policy.poison_after {
        return Ok(RetryDecision::Quarantine);
    }
    if failures >= policy.max_attempts || now.saturating_since(started_at) >= policy.horizon {
        return Ok(RetryDecision::DeadLetter);
    }
    let bound = policy
        .base
        .as_millis()
        .saturating_mul(
            1u64.checked_shl(failures.saturating_sub(1))
                .unwrap_or(u64::MAX),
        )
        .min(policy.cap.as_millis());
    let delay = if let Some(span) = bound.checked_add(1) {
        let threshold = span.wrapping_neg() % span;
        loop {
            let sample = sample().ok_or(Outcome::Malformed)?;
            if sample >= threshold {
                break sample % span;
            }
        }
    } else {
        sample().ok_or(Outcome::Malformed)?
    };
    let Some(due) = now.checked_add(DurationMs::from_millis(delay)) else {
        return Ok(RetryDecision::DeadLetter);
    };
    if due.saturating_since(started_at) >= policy.horizon {
        Ok(RetryDecision::DeadLetter)
    } else {
        Ok(RetryDecision::RetryAt(due))
    }
}
