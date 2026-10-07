use rtk_proto::{ArgsCommitment, AttemptRecord, OutcomeRecord, OutcomeStatus, Resolution};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, E3Stance, EffectClass, EffectId, Generation, Outcome,
    RequestId, Seq, Timestamp,
};
use serde::{Deserialize, Serialize};

use rtk_crypto::{EffectKey, args_commitment, effect_id, ext_key};

use crate::error::{DeliveryError, Result};

/// A registry operation's effect declaration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDescriptor {
    /// Stable operation name.
    pub name: String,
    /// Declared effect class. `None` means an undeclared external operation.
    pub effect_class: Option<EffectClass>,
    /// E3 stance.
    pub e3_stance: E3Stance,
    /// Whether duplicate execution is safe and explicitly declared.
    pub duplicate_tolerant: bool,
    /// E2 key retention at the external system.
    pub e2_retention: Option<DurationMs>,
    /// Longest automatic retry horizon.
    pub retry_horizon: DurationMs,
    /// Manual redrive horizon.
    pub redrive_horizon: DurationMs,
}

impl OperationDescriptor {
    /// Construct an internal E1 operation.
    pub fn e1(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            effect_class: Some(EffectClass::E1),
            e3_stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            e2_retention: None,
            retry_horizon: DurationMs::ZERO,
            redrive_horizon: DurationMs::ZERO,
        }
    }
    /// Construct an E2 operation.
    pub fn e2(
        name: impl Into<String>,
        retention: DurationMs,
        retry_horizon: DurationMs,
        redrive_horizon: DurationMs,
    ) -> Self {
        Self {
            name: name.into(),
            effect_class: Some(EffectClass::E2),
            e3_stance: E3Stance::AtMostOnce,
            duplicate_tolerant: false,
            e2_retention: Some(retention),
            retry_horizon,
            redrive_horizon,
        }
    }
    /// Construct an E3 operation.
    pub fn e3(
        name: impl Into<String>,
        stance: E3Stance,
        duplicate_tolerant: bool,
        retry_horizon: DurationMs,
        redrive_horizon: DurationMs,
    ) -> Self {
        Self {
            name: name.into(),
            effect_class: Some(EffectClass::E3),
            e3_stance: stance,
            duplicate_tolerant,
            e2_retention: None,
            retry_horizon,
            redrive_horizon,
        }
    }
}

/// The class selected by the registry and its reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectClassification {
    /// Internal transactional effect.
    E1,
    /// External effect with durable idempotency and lookup.
    E2,
    /// External effect requiring reconciliation.
    E3(E3Stance),
}

/// Classify an operation. Undeclared external operations are conservative E3 at-most-once;
/// short E2 retention is downgraded to E3 at-most-once.
pub fn classify_operation(
    descriptor: Option<&OperationDescriptor>,
) -> Result<EffectClassification> {
    let Some(descriptor) = descriptor else {
        return Ok(EffectClassification::E3(E3Stance::AtMostOnce));
    };
    match descriptor.effect_class {
        Some(EffectClass::E1) => Ok(EffectClassification::E1),
        Some(EffectClass::E2) => {
            let required = descriptor
                .retry_horizon
                .saturating_add(descriptor.redrive_horizon);
            if descriptor
                .e2_retention
                .is_some_and(|window| window > required)
            {
                Ok(EffectClassification::E2)
            } else {
                Ok(EffectClassification::E3(E3Stance::AtMostOnce))
            }
        }
        Some(EffectClass::E3) => {
            if descriptor.e3_stance == E3Stance::AtLeastOnce && !descriptor.duplicate_tolerant {
                return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
            }
            Ok(EffectClassification::E3(descriptor.e3_stance))
        }
        None => Ok(EffectClassification::E3(E3Stance::AtMostOnce)),
    }
}

/// Classify an internal operation's exactly-once guarantee. Without all three commit
/// prerequisites it cannot claim E1; the conservative fallback is E3 at-most-once.
pub fn classify_internal(
    deduplicated: bool,
    fenced: bool,
    synchronous_durability: bool,
) -> EffectClassification {
    if deduplicated && fenced && synchronous_durability {
        EffectClassification::E1
    } else {
        EffectClassification::E3(E3Stance::AtMostOnce)
    }
}

/// Explicit journal protocol boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptPhase {
    /// PB1: build and sign the attempt record.
    Pb1Prepare,
    /// PB2: append the attempt to the independent journal.
    Pb2JournalAppend,
    /// PB3: wait for durable acknowledgement.
    Pb3JournalAcknowledged,
    /// PB4: call the external system.
    Pb4ExternalCall,
    /// PB5: append the outcome.
    Pb5OutcomeRecord,
}

/// Result of the journal boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalResult {
    Acknowledged,
    Unavailable,
    Fenced,
    Deduplicated,
}

/// Result observed at the external boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalResult {
    /// Definite successful response.
    Done,
    /// Definite rejection/failure.
    FailedDefinite,
    /// Failure known to happen before any request byte left.
    PreCallFailure,
    /// Timeout, reset, crash, or ambiguous response.
    Ambiguous,
}

/// State of an effect attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptState {
    /// No durable attempt exists.
    NoAttempt,
    /// PB1/PB2 are in progress.
    Preparing,
    /// Durable `started` record exists.
    Journaled,
    /// The external call has begun.
    Started,
    /// E2 ambiguity is being resolved by external lookup.
    LookingUp,
    /// E3 at-least-once retry is pending.
    Retrying,
    /// Definite success.
    Done,
    /// Definite failure.
    FailedDefinite,
    /// Ambiguous and waiting for a reconciler.
    OutcomeUnknown,
    /// Reconciler abandoned it.
    Abandoned,
}

/// Decision emitted by one protocol transition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectDecision {
    /// No external call may happen.
    NoCall(Outcome),
    /// PB3 commit point reached; the driver may make exactly one call with `ext_key`.
    CallAllowed,
    /// The driver must query the external system by `ext_key`.
    LookupRequired,
    /// Retry is allowed (with the same or a new epoch as specified).
    RetryAllowed,
    /// The step is complete.
    Complete,
}

/// How a replacement executor treats a previous journaled attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeoverDecision {
    Lookup,
    Unknown,
    RetryDuplicate,
    Contradicted,
}

/// Reconciler transition result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileDecision {
    Completed,
    Rerun { attempt_epoch: u64 },
    Abandoned,
}

/// Pure E2/E3 attempt machine. Journal drivers persist the records it emits.
#[derive(Clone, Debug)]
pub struct EffectMachine {
    effect_id: EffectId,
    request_id: RequestId,
    effect_class: EffectClass,
    stance: E3Stance,
    state: AttemptState,
    attempt_epoch: u64,
    attempts: u32,
    duplicates: u32,
    record: Option<AttemptRecord>,
}

impl EffectMachine {
    /// Start a machine for one logical effect.
    pub const fn new(
        effect_id: EffectId,
        request_id: RequestId,
        class: EffectClass,
        stance: E3Stance,
    ) -> Self {
        Self {
            effect_id,
            request_id,
            effect_class: class,
            stance,
            state: AttemptState::NoAttempt,
            attempt_epoch: 0,
            attempts: 0,
            duplicates: 0,
            record: None,
        }
    }
    /// Current state.
    pub const fn state(&self) -> AttemptState {
        self.state
    }
    /// Current attempt epoch.
    pub const fn attempt_epoch(&self) -> u64 {
        self.attempt_epoch
    }
    /// Handling attempt count.
    pub const fn attempts(&self) -> u32 {
        self.attempts
    }
    /// Duplicate count for at-least-once effects.
    pub const fn duplicate_count(&self) -> u32 {
        self.duplicates
    }
    /// Last attempt record, if PB3 was reached.
    pub fn record(&self) -> Option<&AttemptRecord> {
        self.record.as_ref()
    }
    /// Derive the stable external idempotency key.
    pub fn external_key(&self, effect_key: &EffectKey) -> [u8; 32] {
        ext_key(effect_key, &self.effect_id, self.attempt_epoch)
    }
    /// Prepare and submit an attempt record. A missing journal or stale claim is a hard no-call.
    #[allow(clippy::too_many_arguments)]
    pub fn journal_attempt(
        &mut self,
        attempt_id: AttemptId,
        executor: DeviceId,
        claim_generation: Generation,
        now: Timestamp,
        args_commitment: ArgsCommitment,
        current_claim: bool,
        journal: JournalResult,
    ) -> Result<(AttemptRecord, EffectDecision)> {
        if self.effect_class == EffectClass::E1 {
            return Err(DeliveryError::Invalid(
                "E1 effects do not use the external attempt journal",
            ));
        }
        if !current_claim {
            self.state = AttemptState::NoAttempt;
            return Ok((
                self.placeholder_record(
                    attempt_id,
                    executor,
                    claim_generation,
                    now,
                    args_commitment,
                ),
                EffectDecision::NoCall(Outcome::Fenced),
            ));
        }
        if matches!(journal, JournalResult::Unavailable) {
            self.state = AttemptState::NoAttempt;
            return Ok((
                self.placeholder_record(
                    attempt_id,
                    executor,
                    claim_generation,
                    now,
                    args_commitment,
                ),
                EffectDecision::NoCall(Outcome::JournalUnavailable),
            ));
        }
        if matches!(journal, JournalResult::Fenced) {
            self.state = AttemptState::NoAttempt;
            return Ok((
                self.placeholder_record(
                    attempt_id,
                    executor,
                    claim_generation,
                    now,
                    args_commitment,
                ),
                EffectDecision::NoCall(Outcome::Fenced),
            ));
        }
        let record =
            self.placeholder_record(attempt_id, executor, claim_generation, now, args_commitment);
        self.record = Some(record.clone());
        self.state = AttemptState::Journaled;
        self.attempts = self.attempts.saturating_add(1);
        Ok((record, EffectDecision::CallAllowed))
    }

    fn placeholder_record(
        &self,
        attempt_id: AttemptId,
        executor: DeviceId,
        claim_generation: Generation,
        now: Timestamp,
        args_commitment: ArgsCommitment,
    ) -> AttemptRecord {
        AttemptRecord {
            attempt_id,
            effect_id: self.effect_id,
            request_id: self.request_id,
            claim_generation,
            effect_class: self.effect_class,
            executor,
            time: now,
            disclosure_ref: None,
            args_commitment,
        }
    }

    /// Mark PB4 as started after the driver writes the first byte.
    pub fn call_started(&mut self) -> Result<()> {
        if self.state != AttemptState::Journaled {
            return Err(DeliveryError::Invalid(
                "external call before durable journal acknowledgement",
            ));
        }
        self.state = AttemptState::Started;
        Ok(())
    }

    /// Apply the external result. `PreCallFailure` is retryable; ambiguity follows the class.
    pub fn external_result(&mut self, result: ExternalResult) -> Result<EffectDecision> {
        if !matches!(
            self.state,
            AttemptState::Journaled | AttemptState::Started | AttemptState::Retrying
        ) {
            return Err(DeliveryError::Invalid(
                "external result in invalid attempt state",
            ));
        }
        match result {
            ExternalResult::Done => {
                self.state = AttemptState::Done;
                Ok(EffectDecision::Complete)
            }
            ExternalResult::FailedDefinite => {
                self.state = AttemptState::FailedDefinite;
                Ok(EffectDecision::Complete)
            }
            ExternalResult::PreCallFailure => {
                self.state = AttemptState::NoAttempt;
                Ok(EffectDecision::RetryAllowed)
            }
            ExternalResult::Ambiguous => match self.effect_class {
                EffectClass::E2 => {
                    self.state = AttemptState::LookingUp;
                    Ok(EffectDecision::LookupRequired)
                }
                EffectClass::E3 if self.stance == E3Stance::AtLeastOnce => {
                    self.duplicates = self.duplicates.saturating_add(1);
                    self.state = AttemptState::Retrying;
                    Ok(EffectDecision::RetryAllowed)
                }
                EffectClass::E3 => {
                    self.state = AttemptState::OutcomeUnknown;
                    Ok(EffectDecision::NoCall(Outcome::OutcomeUnknown {
                        reason: None,
                    }))
                }
                EffectClass::E1 => Err(DeliveryError::Invalid("E1 effect ambiguity")),
            },
        }
    }

    /// Record an outcome after PB5 has durably appended it.
    pub fn outcome_recorded(
        &mut self,
        status: OutcomeStatus,
        _details_seq: Option<Seq>,
    ) -> Result<EffectDecision> {
        match status {
            OutcomeStatus::Done => self.state = AttemptState::Done,
            OutcomeStatus::FailedDefinite => self.state = AttemptState::FailedDefinite,
            OutcomeStatus::Unknown => self.state = AttemptState::OutcomeUnknown,
        }
        Ok(if self.state == AttemptState::OutcomeUnknown {
            EffectDecision::NoCall(Outcome::OutcomeUnknown { reason: None })
        } else {
            EffectDecision::Complete
        })
    }

    /// Resolve an E2 lookup result.
    pub fn lookup_result(&mut self, found_done: bool) -> Result<EffectDecision> {
        if self.state != AttemptState::LookingUp {
            return Err(DeliveryError::Invalid("lookup is not pending"));
        }
        if found_done {
            self.state = AttemptState::Done;
            Ok(EffectDecision::Complete)
        } else {
            self.state = AttemptState::NoAttempt;
            Ok(EffectDecision::RetryAllowed)
        }
    }

    /// Resolve an ambiguous attempt. Only `confirmed-not-done` increments the epoch.
    pub fn reconcile(&mut self, resolution: Resolution) -> Result<ReconcileDecision> {
        if self.state != AttemptState::OutcomeUnknown {
            return Err(DeliveryError::Invalid("effect is not outcome-unknown"));
        }
        match resolution {
            Resolution::ConfirmedDone => {
                self.state = AttemptState::Done;
                Ok(ReconcileDecision::Completed)
            }
            Resolution::ConfirmedNotDone => {
                self.attempt_epoch = self
                    .attempt_epoch
                    .checked_add(1)
                    .ok_or(DeliveryError::Outcome(Outcome::Failed))?;
                self.state = AttemptState::NoAttempt;
                Ok(ReconcileDecision::Rerun {
                    attempt_epoch: self.attempt_epoch,
                })
            }
            Resolution::Abandoned => {
                self.state = AttemptState::Abandoned;
                Ok(ReconcileDecision::Abandoned)
            }
        }
    }

    /// Validate a takeover record. A mismatch is a contradiction and must never execute.
    pub fn takeover(
        &mut self,
        expected: ArgsCommitment,
        observed: ArgsCommitment,
        signature_valid: bool,
    ) -> TakeoverDecision {
        if !signature_valid || expected != observed {
            self.state = AttemptState::OutcomeUnknown;
            TakeoverDecision::Contradicted
        } else {
            match self.effect_class {
                EffectClass::E2 => {
                    self.state = AttemptState::LookingUp;
                    TakeoverDecision::Lookup
                }
                EffectClass::E3 if self.stance == E3Stance::AtLeastOnce => {
                    self.state = AttemptState::Retrying;
                    self.duplicates = self.duplicates.saturating_add(1);
                    TakeoverDecision::RetryDuplicate
                }
                EffectClass::E3 => {
                    self.state = AttemptState::OutcomeUnknown;
                    TakeoverDecision::Unknown
                }
                EffectClass::E1 => TakeoverDecision::Unknown,
            }
        }
    }

    /// Construct the coarse outcome record for PB5.
    pub fn outcome_record(
        &self,
        executor: DeviceId,
        claim_generation: Generation,
        now: Timestamp,
        status: OutcomeStatus,
        details_seq: Option<Seq>,
    ) -> Option<OutcomeRecord> {
        self.record.as_ref().map(|record| OutcomeRecord {
            attempt_id: record.attempt_id,
            effect_id: self.effect_id,
            request_id: self.request_id,
            claim_generation,
            executor,
            time: now,
            status,
            details_seq,
            disclosure_state: None,
        })
    }
}

/// Convenience wrapper around the tier-0 effect derivation.
pub fn derive_effect_id_for(
    space: &rtk_types::SpaceId,
    request: &RequestId,
    step_id: &[u8],
) -> EffectId {
    effect_id(space, request, step_id)
}

/// Compute an attempt commitment with the canonical tier-0 encoder.
pub fn derive_attempt_commitment<A: serde::Serialize, T: serde::Serialize>(
    key: &EffectKey,
    op: &str,
    args: &A,
    target: &T,
    effect: &EffectId,
) -> Result<ArgsCommitment> {
    Ok(ArgsCommitment(args_commitment(
        key, op, args, target, effect,
    )?))
}

/// Compute the ext key as the protocol wrapper type.
pub fn derive_external_key(key: &EffectKey, effect: &EffectId, epoch: u64) -> rtk_proto::ExtKey {
    rtk_proto::ExtKey(ext_key(key, effect, epoch))
}
