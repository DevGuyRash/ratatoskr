//! Journal-first external effects (§10.2–10.4). Drivers sign returned records, persist every
//! returned `EvidenceEvent`, then report the durable append AND primary apply. No I/O occurs here.
use crate::{DeliveryError, Result};
use rtk_crypto::{EffectKey, VerifyingKey};
use rtk_proto::{
    ArgsCommitment, AttemptEvent, AttemptRecord, ControlPayload, DedupKey, DisclosureState,
    EvidenceEvent, ExtKey, OutcomeRecord, OutcomeStatus, ReconciliationRecord, Resolution, Signed,
};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, E3Stance, EffectClass, EffectId, Generation, HasOutcome,
    Outcome, RequestId, Seq, Timestamp, UnknownReason,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Facts supplied from the registry and deployment at classification time.
#[derive(Clone, Copy, Debug)]
pub struct EffectDeclaration {
    pub class: Option<EffectClass>,
    pub stance: E3Stance,
    pub duplicate_tolerant: bool,
    pub internal_transaction_dedup_fence: bool,
    pub synchronous_durability: bool,
    pub durable_external_keys: bool,
    pub external_lookup: bool,
    pub external_retention: DurationMs,
    pub retry_horizon: DurationMs,
    pub redrive_horizon: DurationMs,
    pub clock_skew: DurationMs,
}
/// Validated execution contract (§10.2, §10.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectClassification {
    class: EffectClass,
    stance: E3Stance,
    external_retention: DurationMs,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    checked_deletion: bool,
}
impl EffectClassification {
    /// §10.6 short URL removal checks the destination before deleting. Its
    /// postcondition can be read directly, even after any receipts expire.
    pub const fn short_url_deletion() -> Self {
        Self {
            class: EffectClass::E2,
            stance: E3Stance::AtMostOnce,
            external_retention: DurationMs::ZERO,
            checked_deletion: true,
        }
    }

    fn within_window(self, at: Timestamp, now: Timestamp) -> bool {
        now >= at && (self.checked_deletion || now.saturating_since(at) < self.external_retention)
    }

    pub const fn class(self) -> EffectClass {
        self.class
    }
    pub const fn stance(self) -> E3Stance {
        self.stance
    }
}
/// An undeclared external operation defaults to E3 at-most-once. A short E2 contract is E3;
/// a claimed E1 without its transaction/durability prerequisites is unavailable.
pub fn classify_operation(d: Option<EffectDeclaration>) -> Result<EffectClassification> {
    let Some(d) = d else {
        return Ok(EffectClassification {
            checked_deletion: false,
            class: EffectClass::E3,
            stance: E3Stance::AtMostOnce,
            external_retention: DurationMs::ZERO,
        });
    };
    if d.class.is_none() {
        return classify_operation(None);
    }
    if d.class == Some(EffectClass::E1) {
        if !d.internal_transaction_dedup_fence || !d.synchronous_durability {
            return Err(Outcome::CapabilityAbsent.into());
        }
        return Ok(EffectClassification {
            checked_deletion: false,
            class: EffectClass::E1,
            stance: E3Stance::AtMostOnce,
            external_retention: DurationMs::ZERO,
        });
    }
    if d.stance == E3Stance::AtLeastOnce && !d.duplicate_tolerant {
        return Err(Outcome::PolicyDenied.into());
    }
    let horizon = d
        .retry_horizon
        .checked_add(d.redrive_horizon)
        .ok_or(Outcome::BoundViolated {
            parameter: rtk_types::Param::DedupRetention,
        })?;
    let class = if d.class == Some(EffectClass::E2)
        && d.durable_external_keys
        && d.external_lookup
        && d.external_retention > horizon
    {
        rtk_types::defaults::check_dedup_retention(d.external_retention, horizon, d.clock_skew)?;
        EffectClass::E2
    } else {
        EffectClass::E3
    };
    Ok(EffectClassification {
        checked_deletion: false,
        class,
        stance: d.stance,
        external_retention: if class == EffectClass::E2 {
            d.external_retention
        } else {
            DurationMs::ZERO
        },
    })
}
/// Other domains' decisions, evaluated afresh by the driver at each boundary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectChecks {
    pub authority: core::result::Result<(), Outcome>,
    pub budget: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub consent: core::result::Result<(), Outcome>,
    pub current_holder: DeviceId,
    pub claim_generation: Generation,
    pub lease_expires: Timestamp,
    pub deadline: Timestamp,
    pub evidence_complete: bool,
    pub broker_regressed: bool,
}
impl EffectChecks {
    pub fn check(&self, executor: DeviceId, generation: Generation, now: Timestamp) -> Result<()> {
        self.check_fence(executor, generation, now)?;
        self.check_policy(now)
    }

    /// The lease/generation fence is the only state that must still be current when an
    /// already-started call records its outcome.
    pub fn check_fence(
        &self,
        executor: DeviceId,
        generation: Generation,
        now: Timestamp,
    ) -> Result<()> {
        if executor != self.current_holder
            || generation != self.claim_generation
            || now >= self.lease_expires
        {
            return Err(Outcome::Fenced.into());
        }
        Ok(())
    }

    fn check_policy(&self, now: Timestamp) -> Result<()> {
        self.authority.clone()?;
        self.budget.clone()?;
        self.burn.clone()?;
        self.consent.clone()?;
        if self.broker_regressed {
            return Err(Outcome::BrokerRecordRegressed.into());
        }
        if !self.evidence_complete {
            return Err(unknown(true).into());
        }
        if now >= self.deadline {
            return Err(Outcome::TimedOut.into());
        }
        Ok(())
    }
}
/// State persists in the executor's local attempt log. A restarted driver must call `recover`
/// before another call, using the independent journal's signed records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttemptState {
    NoAttempt,
    AppendPending,
    Journaled,
    Calling,
    OutcomePending,
    LookingUp,
    OutcomeUnknown,
    RetryReady,
    ReconciliationPending,
    Done,
    FailedDefinite,
    Abandoned,
}
/// Driver input is an acknowledgement of durable append AND primary apply, never just a send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalResult {
    DurableApplied,
    Unavailable,
    Fenced,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExternalResult {
    Done,
    FailedDefinite,
    PreCallFailure,
    Ambiguous,
}
/// Whether an HTTP answer with this status says that the request it answers did nothing. Any other
/// answer that is not a success leaves open what the request did.
pub const fn definite_refusal(status: u16) -> bool {
    matches!(status, 400 | 401 | 403 | 404 | 410 | 413 | 422)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RecoveryAction {
    Lookup(ExtKey),
    Reconcile,
    RetrySameKey,
    Complete,
    Contradicted,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupResult {
    Found,
    NotFound,
    Unknown,
}
/// Authenticated signer binding of an outcome recorded by the original or a replacement executor.
#[derive(Clone, Debug)]
pub struct RecoveredOutcome {
    pub record: Signed<OutcomeRecord>,
    pub binding: SignerBinding,
}
/// A device identity and the verifying key admitted for that device.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SignerBinding {
    pub device: DeviceId,
    pub key: VerifyingKey,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcilerDecision {
    Authorized,
    NotAuthorized,
}
/// A previously committed reconciler record, with the named-reconciler decision and signer
/// binding obtained by the driver from the authority projection.
#[derive(Clone, Debug)]
pub struct EpochResolution {
    pub record: Signed<ReconciliationRecord>,
    pub binding: SignerBinding,
    pub decision: ReconcilerDecision,
}
/// The PB3 permit must be obtained once, immediately before the call. It contains the same
/// external key for every executor in this epoch and the fence for systems that honor fences.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallPermit {
    pub attempt_id: AttemptId,
    pub ext_key: ExtKey,
    pub claim_generation: Generation,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectMachine {
    effect: EffectId,
    request: RequestId,
    contract: EffectClassification,
    state: AttemptState,
    epoch: u64,
    record: Option<Signed<AttemptRecord>>,
    pending: Option<EvidenceEvent>,
    observed: Option<ExternalResult>,
    expected_outcome: Option<OutcomeRecord>,
    used_attempts: BTreeSet<AttemptId>,
    possible_duplicates: u64,
    observed_duplicates: u64,
    first_attempt_at: Option<Timestamp>,
    evidence_gap: bool,
    contradicted: bool,
    disclosure: Option<DisclosureState>,
}
fn unknown(gap: bool) -> Outcome {
    Outcome::OutcomeUnknown {
        reason: gap.then_some(UnknownReason::EvidenceGap),
    }
}
impl EffectMachine {
    pub fn new(
        effect: EffectId,
        request: RequestId,
        contract: EffectClassification,
    ) -> Result<Self> {
        if contract.class == EffectClass::E1 {
            return Err(DeliveryError::Invalid(
                "E1 commits with its dedup key and fence in the primary transaction",
            ));
        }
        Ok(Self {
            effect,
            request,
            contract,
            state: AttemptState::NoAttempt,
            epoch: 0,
            record: None,
            pending: None,
            observed: None,
            expected_outcome: None,
            used_attempts: BTreeSet::new(),
            possible_duplicates: 0,
            observed_duplicates: 0,
            first_attempt_at: None,
            evidence_gap: false,
            contradicted: false,
            disclosure: None,
        })
    }
    pub const fn disclosure_state(&self) -> Option<DisclosureState> {
        self.disclosure
    }
    pub const fn state(&self) -> AttemptState {
        self.state
    }
    pub const fn attempt_epoch(&self) -> u64 {
        self.epoch
    }
    pub const fn classification(&self) -> EffectClassification {
        self.contract
    }
    pub const fn duplicate_count(&self) -> u64 {
        self.possible_duplicates
    }
    pub const fn observed_duplicate_count(&self) -> u64 {
        self.observed_duplicates
    }
    pub const fn contradicted(&self) -> bool {
        self.contradicted
    }
    pub const fn has_evidence_gap(&self) -> bool {
        self.evidence_gap
    }
    pub fn effect(&self) -> EffectId {
        self.effect
    }
    pub fn record(&self) -> Option<&Signed<AttemptRecord>> {
        self.record.as_ref()
    }
    /// Bound recovery of the current key by the first attempt already
    /// stored for this epoch (§10.2). A later retry cannot renew it.
    pub fn limit_key_window(&mut self, first: Timestamp) {
        self.first_attempt_at = Some(self.first_attempt_at.map_or(first, |at| at.min(first)));
    }
    /// A driver which persists the permit before dispatch must check
    /// again after that wait. Other effect classes have no E2 window.
    pub fn key_window_open(&self, now: Timestamp) -> bool {
        self.contract.class != EffectClass::E2
            || self
                .first_attempt_at
                .is_some_and(|at| self.contract.within_window(at, now))
    }
    pub fn external_key(&self, key: &EffectKey) -> ExtKey {
        ExtKey(rtk_crypto::ext_key(key, &self.effect, self.epoch))
    }
    /// PB1/PB2: validate and emit ONE append containing the attempt, disclosure intent and approvals.
    /// `expected` is recomputed from the sealed request using `rtk_crypto::args_commitment`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare<A: Serialize + ?Sized, T: Serialize + ?Sized>(
        &mut self,
        event: AttemptEvent,
        binding: &SignerBinding,
        effect_key: &EffectKey,
        op: &str,
        args: &A,
        target: &T,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<EvidenceEvent> {
        if !matches!(
            self.state,
            AttemptState::NoAttempt | AttemptState::RetryReady
        ) || self.contradicted
        {
            return Err(unknown(self.evidence_gap).into());
        }
        let r = event
            .record()
            .verify(&binding.key)
            .map_err(|e| DeliveryError::from(e.outcome()))?;
        if r.executor != binding.device {
            return Err(Outcome::HeaderMismatch.into());
        }
        checks.check(r.executor, r.claim_generation, now)?;
        let expected = ArgsCommitment(rtk_crypto::args_commitment(
            effect_key,
            op,
            args,
            target,
            &self.effect,
        )?);
        if r.effect_id != self.effect
            || r.request_id != self.request
            || r.effect_class != self.contract.class
            || r.args_commitment != expected
            || r.time > now
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        if self.used_attempts.contains(&r.attempt_id) {
            return Err(Outcome::CasConflict.into());
        }
        if let Some(intent) = event.disclosure() {
            intent
                .verify(&binding.key)
                .map_err(|e| DeliveryError::from(e.outcome()))?;
        }
        self.disclosure = event.disclosure().map(|_| DisclosureState::Authorized);
        self.record = Some(event.record().clone());
        let event = EvidenceEvent::Attempt(Box::new(event));
        self.pending = Some(event.clone());
        self.state = AttemptState::AppendPending;
        Ok(event)
    }
    /// PB3/PB5: only a matching append acknowledgement can advance the machine. A retry of the
    /// append reuses `pending_event`, so dropped acknowledgements never mint another attempt.
    pub fn journal_result(
        &mut self,
        dedup: DedupKey,
        result: JournalResult,
    ) -> Result<AttemptState> {
        let event = self
            .pending
            .as_ref()
            .ok_or(DeliveryError::Invalid("no append pending"))?;
        if event.dedup_key()? != dedup {
            return Err(Outcome::HeaderMismatch.into());
        }
        match result {
            JournalResult::Unavailable => return Err(Outcome::JournalUnavailable.into()),
            JournalResult::Fenced => return Err(Outcome::Fenced.into()),
            JournalResult::DurableApplied => {}
        }
        let next = match event {
            EvidenceEvent::Attempt(a) => {
                self.used_attempts.insert(a.record().statement.attempt_id);
                self.first_attempt_at
                    .get_or_insert(a.record().statement.time);
                AttemptState::Journaled
            }
            EvidenceEvent::Outcome(_) => match self
                .observed
                .ok_or(DeliveryError::Invalid("missing observed result"))?
            {
                ExternalResult::Done => AttemptState::Done,
                ExternalResult::FailedDefinite => AttemptState::FailedDefinite,
                ExternalResult::PreCallFailure => AttemptState::RetryReady,
                ExternalResult::Ambiguous => {
                    if self.contract.class == EffectClass::E2 {
                        AttemptState::LookingUp
                    } else if self.contract.stance == E3Stance::AtLeastOnce {
                        self.possible_duplicates = self.possible_duplicates.saturating_add(1);
                        AttemptState::RetryReady
                    } else {
                        AttemptState::OutcomeUnknown
                    }
                }
            },
            EvidenceEvent::Reconciliation(r) => {
                self.evidence_gap = false;
                self.contradicted = false;
                match r.statement.resolution {
                    Resolution::ConfirmedDone => AttemptState::Done,
                    Resolution::Abandoned => AttemptState::Abandoned,
                    Resolution::ConfirmedNotDone => {
                        self.epoch = r.statement.next_attempt_epoch.ok_or(Outcome::Malformed)?;
                        self.first_attempt_at = None;
                        AttemptState::RetryReady
                    }
                }
            }
            EvidenceEvent::ApprovalConsumption(_) => return Err(Outcome::Malformed.into()),
        };
        self.disclosure = match event {
            EvidenceEvent::Attempt(a) => a.disclosure().map(|_| DisclosureState::Possible),
            EvidenceEvent::Outcome(o) => o.statement.disclosure_state,
            EvidenceEvent::Reconciliation(r) => {
                self.disclosure.map(|_| match r.statement.resolution {
                    Resolution::ConfirmedDone => DisclosureState::Acknowledged,
                    Resolution::ConfirmedNotDone => DisclosureState::NotOccurred,
                    Resolution::Abandoned => DisclosureState::Possible,
                })
            }
            EvidenceEvent::ApprovalConsumption(_) => self.disclosure,
        };
        self.pending = None;
        self.state = next;
        Ok(next)
    }
    pub fn pending_event(&self) -> Option<&EvidenceEvent> {
        self.pending.as_ref()
    }
    /// The driver persists the attempt locally and sends this sealed sender-chain copy as well.
    pub fn attempt_copy(&self) -> Option<ControlPayload> {
        self.record.clone().map(ControlPayload::Attempt)
    }
    /// PB4: re-check the current domain decisions, consume the one-call permit, and return the key.
    pub fn start_call(
        &mut self,
        key: &EffectKey,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<CallPermit> {
        if self.state != AttemptState::Journaled || self.contradicted {
            return Err(unknown(self.evidence_gap).into());
        }
        let r = &self.record.as_ref().ok_or(Outcome::Malformed)?.statement;
        checks.check(r.executor, r.claim_generation, now)?;
        if !self.key_window_open(now) {
            // Once the sink may have forgotten its key, another call can duplicate an earlier
            // effect. Expiry proves neither non-delivery nor a retention burn.
            return Err(unknown(false).into());
        }
        let permit = CallPermit {
            attempt_id: r.attempt_id,
            ext_key: self.external_key(key),
            claim_generation: r.claim_generation,
        };
        self.state = AttemptState::Calling;
        Ok(permit)
    }
    /// PB5: return the coarse record for the driver to sign. Details are already sealed and
    /// sequenced, including pre-call failures. Recovery reads the pre-call distinction from
    /// those sealed details. Completion waits for the outcome's durable acknowledgement.
    pub fn observe(
        &mut self,
        result: ExternalResult,
        details: Option<Seq>,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        if self.state != AttemptState::Calling {
            return Err(DeliveryError::Invalid("call is not in flight"));
        }
        if details.is_none() {
            return Err(DeliveryError::Invalid("outcome requires sealed details"));
        }
        let r = &self.record.as_ref().ok_or(Outcome::Malformed)?.statement;
        let status = match result {
            ExternalResult::Done => OutcomeStatus::Done,
            ExternalResult::FailedDefinite | ExternalResult::PreCallFailure => {
                OutcomeStatus::FailedDefinite
            }
            ExternalResult::Ambiguous => OutcomeStatus::Unknown,
        };
        let disclosure_state = r.disclosure_ref.map(|_| match result {
            ExternalResult::Done => DisclosureState::Acknowledged,
            ExternalResult::FailedDefinite | ExternalResult::PreCallFailure => {
                DisclosureState::Rejected
            }
            ExternalResult::Ambiguous => DisclosureState::Possible,
        });
        self.observed = Some(result);
        self.state = AttemptState::OutcomePending;
        let record = OutcomeRecord {
            attempt_id: r.attempt_id,
            effect_id: self.effect,
            request_id: self.request,
            claim_generation: r.claim_generation,
            executor: r.executor,
            time: now,
            status,
            details_seq: details,
            disclosure_state,
        };
        self.expected_outcome = Some(record.clone());
        Ok(record)
    }
    pub fn record_outcome(
        &mut self,
        outcome: Signed<OutcomeRecord>,
        binding: &SignerBinding,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<EvidenceEvent> {
        if self.state != AttemptState::OutcomePending || self.pending.is_some() {
            return Err(Outcome::PolicyDenied.into());
        }
        let o = outcome
            .verify(&binding.key)
            .map_err(|e| DeliveryError::from(e.outcome()))?;
        if o.executor != binding.device {
            return Err(Outcome::HeaderMismatch.into());
        }
        checks.check_fence(o.executor, o.claim_generation, now)?;
        if self.expected_outcome.as_ref() != Some(o) {
            return Err(Outcome::HeaderMismatch.into());
        }
        let e = EvidenceEvent::Outcome(outcome);
        self.pending = Some(e.clone());
        Ok(e)
    }
    /// Recover PB1–PB5 after an executor crash. Signed records are authoritative only when the
    /// driver obtained them from the complete independent journal. Replay attempts in journal
    /// order, starting with the first attempt of the restored epoch, to retain its key window.
    /// E3 never infers "not called".
    #[allow(clippy::too_many_arguments)]
    pub fn recover<A: Serialize + ?Sized, T: Serialize + ?Sized>(
        &mut self,
        record: Signed<AttemptRecord>,
        outcome: Option<RecoveredOutcome>,
        binding: &SignerBinding,
        op: &str,
        args: &A,
        target: &T,
        evidence_complete: bool,
        effect_key: &EffectKey,
    ) -> Result<RecoveryAction> {
        self.recover_with_pre_call_failure(
            record,
            outcome,
            binding,
            op,
            args,
            target,
            evidence_complete,
            effect_key,
            false,
        )
    }
    /// Recover with proof from the authenticated sealed outcome details that no call byte left.
    /// `pre_call_failure` may be true only for the supplied outcome's `details_seq`; absent
    /// evidence never proves non-execution. The ordinary `recover` remains conservative.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_with_pre_call_failure<A: Serialize + ?Sized, T: Serialize + ?Sized>(
        &mut self,
        record: Signed<AttemptRecord>,
        outcome: Option<RecoveredOutcome>,
        binding: &SignerBinding,
        op: &str,
        args: &A,
        target: &T,
        evidence_complete: bool,
        effect_key: &EffectKey,
        pre_call_failure: bool,
    ) -> Result<RecoveryAction> {
        self.state = AttemptState::OutcomeUnknown;
        let r = record
            .verify(&binding.key)
            .map_err(|e| DeliveryError::from(e.outcome()))?;
        if r.executor != binding.device {
            return Err(Outcome::HeaderMismatch.into());
        }
        let expected = ArgsCommitment(rtk_crypto::args_commitment(
            effect_key,
            op,
            args,
            target,
            &self.effect,
        )?);
        if r.effect_id != self.effect
            || r.request_id != self.request
            || r.effect_class != self.contract.class
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        if r.args_commitment != expected {
            self.contradicted = true;
            self.state = AttemptState::OutcomeUnknown;
            return Ok(RecoveryAction::Contradicted);
        }
        if pre_call_failure && outcome.is_none() {
            return Err(Outcome::HeaderMismatch.into());
        }
        if let Some(ref o) = outcome {
            o.record
                .statement
                .validate()
                .map_err(|e| DeliveryError::from(e.outcome()))?;
            if pre_call_failure && o.record.statement.status != OutcomeStatus::FailedDefinite {
                return Err(Outcome::HeaderMismatch.into());
            }
            let signed_outcome = o;
            let o = o
                .record
                .verify(&o.binding.key)
                .map_err(|e| DeliveryError::from(e.outcome()))?;
            if !o.matches_attempt(r) || o.executor != signed_outcome.binding.device {
                return Err(Outcome::HeaderMismatch.into());
            }
        }
        self.disclosure = if evidence_complete {
            outcome
                .as_ref()
                .and_then(|o| o.record.statement.disclosure_state)
                .or(record
                    .statement
                    .disclosure_ref
                    .map(|_| DisclosureState::Possible))
        } else {
            record
                .statement
                .disclosure_ref
                .map(|_| DisclosureState::Possible)
        };
        self.used_attempts.insert(record.statement.attempt_id);
        self.first_attempt_at.get_or_insert(record.statement.time);
        self.record = Some(record);
        self.pending = None;
        self.observed = None;
        self.evidence_gap = !evidence_complete;
        if evidence_complete && let Some(o) = outcome {
            match o.record.statement.status {
                OutcomeStatus::Done => {
                    self.state = AttemptState::Done;
                    return Ok(RecoveryAction::Complete);
                }
                OutcomeStatus::FailedDefinite => {
                    // The sealed details distinguish a retryable pre-call failure from a
                    // terminal provider refusal; both have a details sequence.
                    if pre_call_failure {
                        self.state = AttemptState::RetryReady;
                        return Ok(RecoveryAction::RetrySameKey);
                    }
                    self.state = AttemptState::FailedDefinite;
                    return Ok(RecoveryAction::Complete);
                }
                OutcomeStatus::Unknown => {}
            }
        }
        if self.contract.class == EffectClass::E2 {
            self.state = AttemptState::LookingUp;
            return Ok(RecoveryAction::Lookup(self.external_key(effect_key)));
        }
        if evidence_complete && self.contract.stance == E3Stance::AtLeastOnce {
            self.state = AttemptState::RetryReady;
            self.possible_duplicates = self.possible_duplicates.saturating_add(1);
            return Ok(RecoveryAction::RetrySameKey);
        }
        self.state = AttemptState::OutcomeUnknown;
        Ok(RecoveryAction::Reconcile)
    }
    /// Replay epoch increments from committed reconciliations, then call `recover` for every
    /// attempt in the restored epoch in journal order, starting with its first attempt. Recovering
    /// only the latest attempt would incorrectly restart the E2 key-retention window. Both fresh
    /// recovery and trusted checkpoint restoration validate their epoch chain through this path.
    pub fn restore_epochs(&mut self, records: &[EpochResolution]) -> Result<()> {
        if self.state != AttemptState::NoAttempt || self.record.is_some() || self.epoch != 0 {
            return Err(Outcome::PolicyDenied.into());
        }
        let mut epoch = 0u64;
        for evidence in records {
            if evidence.decision != ReconcilerDecision::Authorized {
                return Err(Outcome::PolicyDenied.into());
            }
            let r = evidence
                .record
                .verify(&evidence.binding.key)
                .map_err(|e| DeliveryError::from(e.outcome()))?;
            epoch = epoch.checked_add(1).ok_or(Outcome::Malformed)?;
            if r.effect_id != self.effect
                || r.request_id != self.request
                || r.reconciler != evidence.binding.device
                || r.resolution != Resolution::ConfirmedNotDone
                || r.next_attempt_epoch != Some(epoch)
            {
                return Err(Outcome::HeaderMismatch.into());
            }
        }
        self.epoch = epoch;
        Ok(())
    }
    pub(crate) fn validate_checkpoint_epoch(&self, records: &[EpochResolution]) -> Result<()> {
        let mut replay = Self::new(self.effect, self.request, self.contract)?;
        replay.restore_epochs(records)?;
        if replay.epoch != self.epoch {
            return Err(Outcome::HeaderMismatch.into());
        }
        Ok(())
    }
    /// §18.4. The driver supplies the journal position on the discarded branch
    /// and the quorum-verified anchor for the same space. Withhold new
    /// call permits on the successor until reconciliation.
    pub fn reconcile_succession(
        &mut self,
        position: Seq,
        anchor: crate::Anchor,
        key: &EffectKey,
    ) -> Option<RecoveryAction> {
        if position <= anchor.seq {
            return None;
        }
        Some(self.mark_evidence_gap(key))
    }
    /// Restore with no usable attempt record still marks the request, never executes it.
    pub fn mark_evidence_gap(&mut self, key: &EffectKey) -> RecoveryAction {
        self.evidence_gap = true;
        self.pending = None;
        if self.contract.class == EffectClass::E2 {
            self.state = AttemptState::LookingUp;
            RecoveryAction::Lookup(self.external_key(key))
        } else {
            self.state = AttemptState::OutcomeUnknown;
            RecoveryAction::Reconcile
        }
    }
    /// An E2 lookup is safe even during an evidence gap; a negative answer only permits execution
    /// after the independent journal has been reconciled to completeness and while the external
    /// key is still retained. An expired or unknown retention origin cannot prove non-execution.
    pub fn lookup_result(
        &mut self,
        result: LookupResult,
        evidence_complete: bool,
        now: Timestamp,
    ) -> Result<AttemptState> {
        if self.state != AttemptState::LookingUp {
            return Err(Outcome::PolicyDenied.into());
        }
        if result == LookupResult::NotFound && evidence_complete && self.key_window_open(now) {
            self.evidence_gap = false;
            self.state = AttemptState::RetryReady;
        }
        // A positive result must be appended using `record_lookup`; no unjournaled success is exposed.
        Ok(self.state)
    }
    pub fn record_lookup(
        &mut self,
        result: LookupResult,
        details: Option<Seq>,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        if self.state != AttemptState::LookingUp {
            return Err(Outcome::PolicyDenied.into());
        }
        if result != LookupResult::Found {
            return Err(Outcome::HeaderMismatch.into());
        }
        let r = self.record.as_ref().ok_or(Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap),
        })?;
        checks.check_fence(checks.current_holder, checks.claim_generation, now)?;
        let record = OutcomeRecord {
            attempt_id: r.statement.attempt_id,
            effect_id: self.effect,
            request_id: self.request,
            claim_generation: checks.claim_generation,
            executor: checks.current_holder,
            time: now,
            status: OutcomeStatus::Done,
            details_seq: details,
            disclosure_state: r
                .statement
                .disclosure_ref
                .map(|_| DisclosureState::Acknowledged),
        };
        self.observed = Some(ExternalResult::Done);
        self.expected_outcome = Some(record.clone());
        self.state = AttemptState::OutcomePending;
        Ok(record)
    }

    /// Record that policy withheld a journaled attempt before any byte left the executor. The
    /// returned outcome must still be appended through the normal durable outcome boundary.
    pub fn withhold(
        &mut self,
        _reason: Outcome,
        details: Seq,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        if self.state != AttemptState::Journaled {
            return Err(DeliveryError::Invalid("attempt is not journaled"));
        }
        let r = &self.record.as_ref().ok_or(Outcome::Malformed)?.statement;
        self.observed = Some(ExternalResult::PreCallFailure);
        self.state = AttemptState::OutcomePending;
        let record = OutcomeRecord {
            attempt_id: r.attempt_id,
            effect_id: self.effect,
            request_id: self.request,
            claim_generation: r.claim_generation,
            executor: r.executor,
            time: now,
            status: OutcomeStatus::FailedDefinite,
            details_seq: Some(details),
            disclosure_state: r.disclosure_ref.map(|_| DisclosureState::Rejected),
        };
        self.expected_outcome = Some(record.clone());
        Ok(record)
    }
    /// The named reconciler's signed resolution is itself journaled; epoch changes only on its ack.
    pub fn reconcile(
        &mut self,
        record: Signed<ReconciliationRecord>,
        binding: &SignerBinding,
        decision: ReconcilerDecision,
        now: Timestamp,
    ) -> Result<EvidenceEvent> {
        if decision != ReconcilerDecision::Authorized
            || !matches!(
                self.state,
                AttemptState::OutcomeUnknown | AttemptState::LookingUp
            )
        {
            return Err(Outcome::PolicyDenied.into());
        }
        let r = record
            .verify(&binding.key)
            .map_err(|e| DeliveryError::from(e.outcome()))?;
        if r.reconciler != binding.device {
            return Err(Outcome::HeaderMismatch.into());
        }
        let expected_epoch = if r.resolution == Resolution::ConfirmedNotDone {
            Some(self.epoch.checked_add(1).ok_or(Outcome::PolicyDenied)?)
        } else {
            None
        };
        if r.effect_id != self.effect
            || r.request_id != self.request
            || self
                .record
                .as_ref()
                .is_some_and(|a| a.statement.attempt_id != r.attempt_id)
            || r.next_attempt_epoch != expected_epoch
            || r.time > now
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        let e = EvidenceEvent::Reconciliation(record);
        self.pending = Some(e.clone());
        self.state = AttemptState::ReconciliationPending;
        Ok(e)
    }
    /// External-system duplicates are reported even for a nonconforming E2 provider.
    pub fn report_duplicate(&mut self) {
        self.observed_duplicates = self.observed_duplicates.saturating_add(1)
    }
}
