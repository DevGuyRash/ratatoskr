//! Bounded message/request handling, poison quarantine and safe DLQ redrive (§10.1).
//! Mutate a fenced storage projection and commit it before dispatch; discard it on abort.
use crate::{EffectClassification, RedriveMode, Result, RetryDecision, RetryPolicy, retry_after};
use rtk_crypto::Rng;
use rtk_types::{EffectClass, MessageRef, Outcome, RequestId, Timestamp, defaults};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryItem {
    pub message: MessageRef,
    pub request: Option<RequestId>,
    pub effect: EffectClassification,
    pub deadline: Timestamp,
}

/// Current, authenticated domain decisions, re-evaluated on redrive AND before handling.
/// For external work `effect` must also deny an unresolved attempt with `outcome-unknown`:
/// redelivering a message never grants permission to bypass `EffectMachine`'s journal protocol.
#[derive(Clone, Debug)]
pub struct DeliveryChecks {
    pub authority: core::result::Result<(), Outcome>,
    pub budget: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub consent: core::result::Result<(), Outcome>,
    pub effect: core::result::Result<EffectClassification, Outcome>,
}
impl DeliveryChecks {
    fn check(&self, expected: EffectClassification) -> Result<()> {
        self.burn.clone()?;
        self.authority.clone()?;
        self.budget.clone()?;
        self.consent.clone()?;
        if self.effect.clone()? != expected {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryState {
    Scheduled,
    Handling,
    RetryPending,
    Handled,
    Quarantined,
    DeadLettered,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub message: MessageRef,
    pub request: Option<RequestId>,
    pub failed_attempts: u32,
    pub quarantined_at: Timestamp,
    pub reason: Outcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub message: MessageRef,
    pub request: Option<RequestId>,
    pub reason: Outcome,
    pub dead_lettered_at: Timestamp,
    pub effect: EffectClassification,
}

/// Content-free persisted handling state. This is a trusted storage projection, not wire input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryEntry {
    item: DeliveryItem,
    state: DeliveryState,
    failed_attempts: u32,
    started_at: Timestamp,
    next_at: Timestamp,
    quarantine: Option<QuarantineEntry>,
    dead_letter: Option<DeadLetterEntry>,
    outcome: Option<Outcome>,
}
impl DeliveryEntry {
    pub fn item(&self) -> &DeliveryItem {
        &self.item
    }
    pub const fn state(&self) -> DeliveryState {
        self.state
    }
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
    pub fn quarantine(&self) -> Option<&QuarantineEntry> {
        self.quarantine.as_ref()
    }
    pub fn dead_letter(&self) -> Option<&DeadLetterEntry> {
        self.dead_letter.as_ref()
    }
    pub fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }
    fn waiting(&self) -> bool {
        matches!(
            self.state,
            DeliveryState::Scheduled | DeliveryState::RetryPending
        )
    }
    fn deadline(&self, policy: RetryPolicy, now: Timestamp) -> Result<()> {
        if now < self.started_at {
            return Err(Outcome::Malformed.into());
        }
        if now >= self.item.deadline
            || now.saturating_since(self.started_at) >= policy.horizon
            || self.dead_letter.as_ref().is_some_and(|entry| {
                now.saturating_since(entry.dead_lettered_at) >= defaults::REDRIVE_WINDOW
            })
        {
            return Err(Outcome::TimedOut.into());
        }
        Ok(())
    }
    fn letter(&mut self, reason: Outcome, now: Timestamp) {
        // Quarantine starts the same bounded holding window. Neither a delayed DLQ transfer
        // nor a later redrive may renew it.
        let at = self
            .dead_letter
            .as_ref()
            .map(|entry| entry.dead_lettered_at)
            .or_else(|| self.quarantine.as_ref().map(|entry| entry.quarantined_at))
            .unwrap_or(now);
        self.dead_letter = Some(DeadLetterEntry {
            message: self.item.message,
            request: self.item.request,
            reason: reason.clone(),
            dead_lettered_at: at,
            effect: self.item.effect,
        });
        self.outcome = Some(reason);
        self.state = DeliveryState::DeadLettered;
    }
}

#[derive(Clone, Debug)]
pub struct DeliveryQueue {
    policy: RetryPolicy,
    capacity: usize,
    entries: BTreeMap<MessageRef, DeliveryEntry>,
}
impl DeliveryQueue {
    pub fn new(policy: RetryPolicy, capacity: usize) -> Result<Self> {
        policy.validate()?;
        if capacity == 0 {
            return Err(Outcome::Malformed.into());
        }
        Ok(Self {
            policy,
            capacity,
            entries: BTreeMap::new(),
        })
    }
    /// Restore rows read under the delivery driver's fence. A `Handling` row remains held
    /// until the driver recovers its result; restart does not imply a safe retry.
    pub fn from_stored(
        policy: RetryPolicy,
        capacity: usize,
        entries: impl IntoIterator<Item = DeliveryEntry>,
    ) -> Result<Self> {
        let mut queue = Self::new(policy, capacity)?;
        for entry in entries {
            if queue.entries.contains_key(&entry.item.message) {
                return Err(Outcome::CasConflict.into());
            }
            if queue.entries.len() >= capacity {
                return Err(Outcome::Overloaded.into());
            }
            queue.entries.insert(entry.item.message, entry);
        }
        Ok(queue)
    }
    /// Call only for accepted, deduplicated messages, inside the same scheduling transaction.
    pub fn enqueue(&mut self, item: DeliveryItem, now: Timestamp) -> Result<()> {
        if self.entries.contains_key(&item.message) {
            return Err(Outcome::CasConflict.into());
        }
        if self.entries.len() >= self.capacity {
            return Err(Outcome::Overloaded.into());
        }
        if now >= item.deadline {
            return Err(Outcome::TimedOut.into());
        }
        self.entries.insert(
            item.message,
            DeliveryEntry {
                item,
                state: DeliveryState::Scheduled,
                failed_attempts: 0,
                started_at: now,
                next_at: now,
                quarantine: None,
                dead_letter: None,
                outcome: None,
            },
        );
        Ok(())
    }
    pub fn entry(&self, message: MessageRef) -> Option<&DeliveryEntry> {
        self.entries.get(&message)
    }
    /// Expire waiting rows and select a due message, skipping poison, DLQ and in-flight work.
    /// A hung handler reports its deadline but stays held until its result is recovered, so a
    /// timeout cannot authorize a concurrent retry. Commit timeout records even with no ready item.
    pub fn next_ready(&mut self, now: Timestamp) -> Option<MessageRef> {
        for entry in self.entries.values_mut() {
            if entry.state == DeliveryState::Handling && now >= entry.item.deadline {
                entry.outcome = Some(Outcome::TimedOut);
            } else if entry.waiting()
                && entry.deadline(self.policy, now).is_err()
                && now >= entry.started_at
            {
                entry.letter(Outcome::TimedOut, now);
            }
        }
        self.entries
            .values()
            .filter(|entry| entry.waiting() && now >= entry.next_at)
            .min_by_key(|entry| (entry.next_at, entry.item.message))
            .map(|entry| entry.item.message)
    }
    pub fn begin(
        &mut self,
        message: MessageRef,
        checks: &DeliveryChecks,
        now: Timestamp,
    ) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if !entry.waiting() || now < entry.next_at {
            return Err(Outcome::PolicyDenied.into());
        }
        entry.deadline(self.policy, now)?;
        checks.check(entry.item.effect)?;
        entry.next_at = now;
        entry.state = DeliveryState::Handling;
        entry.outcome = None;
        Ok(())
    }
    /// After a transient `begin` refusal, defer the waiting row so other messages can proceed.
    /// Permanent refusals use `dead_letter`. Deferral cannot renew any deadline or retry budget.
    pub fn defer(&mut self, message: MessageRef, until: Timestamp, now: Timestamp) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if !entry.waiting() {
            return Err(Outcome::PolicyDenied.into());
        }
        entry.deadline(self.policy, now)?;
        if until <= now || until < entry.next_at {
            return Err(Outcome::Malformed.into());
        }
        entry.deadline(self.policy, until)?;
        entry.next_at = until;
        Ok(())
    }
    /// A handling attempt whose handler never started: the row waits again as it did before,
    /// due at once, with its retry budget unspent.
    pub fn release(&mut self, message: MessageRef) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if entry.state != DeliveryState::Handling {
            return Err(Outcome::PolicyDenied.into());
        }
        entry.state = if entry.failed_attempts > 0 {
            DeliveryState::RetryPending
        } else {
            DeliveryState::Scheduled
        };
        Ok(())
    }
    /// Records successful message handling, not the success of an external effect.
    pub fn handled(&mut self, message: MessageRef) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if entry.state != DeliveryState::Handling {
            return Err(Outcome::PolicyDenied.into());
        }
        entry.state = DeliveryState::Handled;
        entry.outcome = None;
        Ok(())
    }
    pub fn failed(
        &mut self,
        message: MessageRef,
        reason: Outcome,
        now: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<RetryDecision> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if entry.state != DeliveryState::Handling {
            return Err(Outcome::PolicyDenied.into());
        }
        if now < entry.next_at {
            return Err(Outcome::Malformed.into());
        }
        let failures = entry.failed_attempts.saturating_add(1);
        // An ambiguous external result is not a failed handling attempt that can be retried.
        let terminal = matches!(
            reason,
            Outcome::OutcomeUnknown { .. }
                | Outcome::BurnedBeforeDelivery
                | Outcome::ExpiredUndelivered
        );
        let decision = if terminal || now >= entry.item.deadline {
            RetryDecision::DeadLetter
        } else {
            retry_after(self.policy, failures, now, entry.started_at, rng)?
        };
        entry.failed_attempts = failures;
        entry.outcome = Some(reason.clone());
        match decision {
            RetryDecision::RetryAt(at) => {
                entry.next_at = at;
                entry.state = DeliveryState::RetryPending;
            }
            RetryDecision::Quarantine => {
                entry.quarantine = Some(QuarantineEntry {
                    message,
                    request: entry.item.request,
                    failed_attempts: failures,
                    quarantined_at: now,
                    reason,
                });
                entry.state = DeliveryState::Quarantined;
            }
            RetryDecision::DeadLetter => entry.letter(
                if !terminal && now >= entry.item.deadline {
                    Outcome::TimedOut
                } else {
                    reason
                },
                now,
            ),
        }
        Ok(decision)
    }
    /// Explicitly retire waiting, failed or quarantined work into the DLQ. A handling attempt
    /// must first report its result through `failed`; it cannot be redriven while still running.
    pub fn dead_letter(
        &mut self,
        message: MessageRef,
        reason: Outcome,
        now: Timestamp,
    ) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if !entry.waiting() && entry.state != DeliveryState::Quarantined {
            return Err(Outcome::PolicyDenied.into());
        }
        if now < entry.started_at
            || entry
                .quarantine
                .as_ref()
                .is_some_and(|q| now < q.quarantined_at)
        {
            return Err(Outcome::Malformed.into());
        }
        entry.letter(reason, now);
        Ok(())
    }
    pub fn redrive(
        &mut self,
        message: MessageRef,
        mode: RedriveMode,
        checks: &DeliveryChecks,
        now: Timestamp,
    ) -> Result<()> {
        let entry = self.entries.get_mut(&message).ok_or(Outcome::NotFound)?;
        if entry.state != DeliveryState::DeadLettered
            || (mode == RedriveMode::Automatic && entry.item.effect.class() == EffectClass::E3)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let letter = entry.dead_letter.as_ref().ok_or(Outcome::Malformed)?;
        if matches!(
            letter.reason,
            Outcome::BurnedBeforeDelivery | Outcome::ExpiredUndelivered
        ) {
            return Err(letter.reason.clone().into());
        }
        let at = letter.dead_lettered_at;
        if now < at {
            return Err(Outcome::Malformed.into());
        }
        if now >= entry.item.deadline || now.saturating_since(at) >= defaults::REDRIVE_WINDOW {
            return Err(Outcome::TimedOut.into());
        }
        checks.check(entry.item.effect)?;
        entry.started_at = now;
        entry.next_at = now;
        entry.state = DeliveryState::Scheduled;
        entry.outcome = None;
        Ok(())
    }
    /// Archive the terminal row in durable storage before releasing active capacity. Durable
    /// acceptance deduplication must outlive this projection so old sends cannot re-enqueue it.
    pub fn retire(&mut self, message: MessageRef) -> Result<DeliveryEntry> {
        let entry = self.entries.get(&message).ok_or(Outcome::NotFound)?;
        if !matches!(
            entry.state,
            DeliveryState::Handled | DeliveryState::Quarantined | DeliveryState::DeadLettered
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.entries
            .remove(&message)
            .ok_or_else(|| Outcome::NotFound.into())
    }
}
