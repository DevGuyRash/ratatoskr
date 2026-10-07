//! Bounded full-jitter delivery retries, poison quarantine and safe redrive (§10.1, C1).
use crate::{DeliveryError, Result};
use rtk_crypto::Rng;
use rtk_types::{DurationMs, EffectClass, Outcome, Timestamp, defaults};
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
    fn validate(self) -> Result<()> {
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
            let sample = rng.next_u64();
            if sample >= threshold {
                break sample % span;
            }
        }
    } else {
        rng.next_u64()
    };
    let due = now
        .checked_add(DurationMs::from_millis(delay))
        .ok_or(Outcome::ExpiredUndelivered)?;
    if due.saturating_since(started_at) >= policy.horizon {
        Ok(RetryDecision::DeadLetter)
    } else {
        Ok(RetryDecision::RetryAt(due))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DeadLetter {
    pub request: rtk_types::RequestId,
    pub message: rtk_types::MessageRef,
    pub reason: Outcome,
    pub dead_lettered_at: Timestamp,
    pub effect_class: EffectClass,
    pub quarantined: bool,
    pub outcome_unknown: bool,
}
#[derive(Clone, Debug)]
pub struct RedriveChecks {
    pub authority: core::result::Result<(), Outcome>,
    pub budget: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub consent: core::result::Result<(), Outcome>,
    pub effect_class: EffectClass,
    pub manual: bool,
    pub reconciled_not_done: bool,
}
pub fn safe_redrive(entry: &DeadLetter, now: Timestamp, c: &RedriveChecks) -> Result<()> {
    c.authority.clone()?;
    c.budget.clone()?;
    c.burn.clone()?;
    c.consent.clone()?;
    if now < entry.dead_lettered_at
        || now.saturating_since(entry.dead_lettered_at) > defaults::REDRIVE_WINDOW
    {
        return Err(Outcome::ExpiredUndelivered.into());
    }
    if c.effect_class != entry.effect_class
        || (!c.manual
            && (entry.effect_class == EffectClass::E3 || c.effect_class == EffectClass::E3))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if entry.outcome_unknown && entry.effect_class == EffectClass::E3 && !c.reconciled_not_done {
        return Err(Outcome::OutcomeUnknown { reason: None }.into());
    }
    Ok(())
}
/// One queued item; a quarantine creates a visible DLQ record and stops scheduling it.
#[derive(Clone, Debug)]
pub struct DeliveryQueueItem {
    pub request: rtk_types::RequestId,
    pub message: rtk_types::MessageRef,
    pub class: EffectClass,
    pub deadline: Timestamp,
    started_at: Timestamp,
    failures: u32,
    dead_letter: Option<DeadLetter>,
    delivered: bool,
}
impl DeliveryQueueItem {
    pub fn new(
        request: rtk_types::RequestId,
        message: rtk_types::MessageRef,
        class: EffectClass,
        now: Timestamp,
        deadline: Timestamp,
    ) -> Result<Self> {
        if now >= deadline {
            return Err(Outcome::TimedOut.into());
        }
        Ok(Self {
            request,
            message,
            class,
            deadline,
            started_at: now,
            failures: 0,
            dead_letter: None,
            delivered: false,
        })
    }
    pub fn failed(
        &mut self,
        now: Timestamp,
        reason: Outcome,
        policy: RetryPolicy,
        rng: &mut dyn Rng,
    ) -> Result<RetryDecision> {
        if self.dead_letter.is_some() || self.delivered {
            return Err(Outcome::PolicyDenied.into());
        }
        if now >= self.deadline {
            return Err(Outcome::TimedOut.into());
        }
        self.failures = self.failures.saturating_add(1);
        let decision = retry_after(policy, self.failures, now, self.started_at, rng)?;
        if !matches!(decision, RetryDecision::RetryAt(_)) {
            self.dead_letter = Some(DeadLetter {
                request: self.request,
                message: self.message,
                reason: reason.clone(),
                dead_lettered_at: now,
                effect_class: self.class,
                quarantined: decision == RetryDecision::Quarantine,
                outcome_unknown: matches!(reason, Outcome::OutcomeUnknown { .. }),
            })
        }
        Ok(decision)
    }
    pub fn delivered(&mut self) -> Result<()> {
        if self.dead_letter.is_some() {
            return Err(Outcome::PolicyDenied.into());
        }
        self.delivered = true;
        Ok(())
    }
    pub fn dead_letter(&self) -> Option<&DeadLetter> {
        self.dead_letter.as_ref()
    }
    pub fn redrive(&mut self, now: Timestamp, checks: &RedriveChecks) -> Result<()> {
        let entry = self.dead_letter.as_ref().ok_or(Outcome::PolicyDenied)?;
        safe_redrive(entry, now, checks)?;
        if now >= self.deadline {
            return Err(Outcome::TimedOut.into());
        }
        self.dead_letter = None;
        self.failures = 0;
        self.started_at = now;
        Ok(())
    }
}
