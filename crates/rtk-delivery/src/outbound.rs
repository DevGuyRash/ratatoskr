//! Webhook, bridge and notify delivery (§10.6, §17.3, §17.6). The same effect protocol owns
//! the journal-before-call boundary for every emitter; this module adds authorization and horizons.
use crate::Result;
use crate::effect::{
    AttemptState, CallPermit, EffectChecks, EffectClassification, EffectMachine, ExternalResult,
    JournalResult, LookupResult, ReconcilerDecision, SignerBinding,
};
use crate::retry::{RetryDecision, RetryPolicy, retry_after};
use rtk_crypto::{EffectKey, Rng};
use rtk_proto::{ArgsCommitment, AttemptEvent, DedupKey, EvidenceEvent, OutcomeRecord, Signed};
use rtk_types::{
    E3Stance, EffectId, Generation, MessageRef, Outcome, RegistrationId, RequestId, Seq, Timestamp,
    defaults,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundKind {
    EgressWebhook,
    Ping,
    BridgeChat,
    BridgeEmail,
    BridgePhone,
    NotifyNotice,
    BurnDeletion,
    /// Ending a telephone call: it discloses nothing, and ending it twice ends it once.
    PhoneEnd,
}
impl OutboundKind {
    pub const fn default_stance(self) -> E3Stance {
        match self {
            Self::EgressWebhook | Self::BridgeEmail | Self::BridgePhone => E3Stance::AtMostOnce,
            _ => E3Stance::AtLeastOnce,
        }
    }
    pub const fn disclosure(self) -> bool {
        !matches!(self, Self::Ping | Self::BurnDeletion | Self::PhoneEnd)
    }
}
/// §17.3 counts all other 4xx responses as definite webhook refusals.
pub const fn webhook_refusal(status: u16) -> bool {
    matches!(status, 400..=499) && !matches!(status, 408 | 425 | 429)
}
/// Deterministic event identity, stable over attempts and manual redrive. `generation` names
/// the sink/platform configuration, not the executor claim. Notify uses a digest/notice reference.
pub fn outbound_event_id(
    registration: RegistrationId,
    message: MessageRef,
    _request: RequestId,
    generation: Generation,
) -> Result<EffectId> {
    let step =
        rtk_codec::to_vec(&(registration, message, generation)).map_err(|_| Outcome::Malformed)?;
    // §10.6 identifies a mediated effect by this tuple. A carrier request can expire.
    Ok(rtk_crypto::effect_id(
        &message.space,
        &RequestId::from_bytes([0; 16]),
        &step,
    ))
}
#[derive(Clone, Debug)]
pub struct EgressAuthorization {
    pub registration: core::result::Result<(), Outcome>,
    pub approval: core::result::Result<(), Outcome>,
    pub per_principal_burn: bool,
    pub author_consent: core::result::Result<(), Outcome>,
    pub authority: core::result::Result<(), Outcome>,
    pub budget: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub network: core::result::Result<(), Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Authorized,
    Deferred(Outcome),
    Rejected(Outcome),
}
pub fn authorize_egress(a: &EgressAuthorization) -> AuthorizationDecision {
    let checks = [
        a.registration.clone(),
        a.approval.clone(),
        if a.per_principal_burn {
            Err(Outcome::PolicyDenied)
        } else {
            Ok(())
        },
        a.author_consent.clone(),
        a.authority.clone(),
        a.budget.clone(),
        a.burn.clone(),
    ];
    // What refuses for good decides, whatever else is not known yet: a delivery nobody may send any
    // more does not wait for news about something else.
    let mut stale = a.network.clone().err();
    for check in checks {
        match check {
            Ok(()) => {}
            Err(
                e @ (Outcome::PolicyStaleSyncRequired
                | Outcome::PolicyInputStale
                | Outcome::QuoteHiddenSyncRequired),
            ) => {
                stale.get_or_insert(e);
            }
            Err(e) => return AuthorizationDecision::Rejected(e),
        }
    }
    stale.map_or(
        AuthorizationDecision::Authorized,
        AuthorizationDecision::Deferred,
    )
}
/// G1–G4 decide content eligibility; G5–G6 are `prepare` → durable `journal_result` → `start`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BridgeAuthorization {
    pub attachment: core::result::Result<(), Outcome>,
    pub approval: core::result::Result<(), Outcome>,
    pub operator_declared: bool,
    pub direct_space: bool,
    pub secret: bool,
    pub per_principal_burn: bool,
    pub consent: core::result::Result<(), Outcome>,
    pub burn: core::result::Result<(), Outcome>,
    pub authority: core::result::Result<(), Outcome>,
    pub network: core::result::Result<(), Outcome>,
    pub relay_header_protection: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BridgeRoute {
    Content,
    NotBridged(Outcome),
    Placeholder(Outcome),
}
pub fn bridge_route(a: &BridgeAuthorization, relay_sealed: bool) -> BridgeRoute {
    for r in [a.attachment.clone(), a.approval.clone()] {
        if let Err(e) = r {
            return BridgeRoute::NotBridged(e);
        }
    }
    if !a.operator_declared || a.direct_space {
        return BridgeRoute::NotBridged(Outcome::PolicyDenied);
    }
    if a.secret || a.per_principal_burn {
        return BridgeRoute::Placeholder(Outcome::PolicyDenied);
    }
    for r in [
        a.consent.clone(),
        a.burn.clone(),
        a.authority.clone(),
        a.network.clone(),
    ] {
        if let Err(e) = r {
            return BridgeRoute::Placeholder(e);
        }
    }
    if relay_sealed && !a.relay_header_protection {
        return BridgeRoute::Placeholder(Outcome::CapabilityAbsent);
    }
    BridgeRoute::Content
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotifyAuthorization {
    pub registration: core::result::Result<(), Outcome>,
    pub space_policy: core::result::Result<(), Outcome>,
    pub event_opted_in: bool,
    pub burn: core::result::Result<(), Outcome>,
}
pub fn authorize_notify(a: &NotifyAuthorization) -> Result<()> {
    a.registration.clone()?;
    a.space_policy.clone()?;
    a.burn.clone()?;
    if !a.event_opted_in {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundState {
    Queued,
    Deferred,
    Authorized,
    Journaled,
    Started,
    OutcomePending,
    Acknowledged,
    Rejected,
    OutcomeUnknown,
    Quarantined,
    DeadLettered,
    Abandoned,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedriveMode {
    Automatic,
    Manual,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundQuarantineEntry {
    pub event_id: EffectId,
    pub failed_attempts: u32,
    pub quarantined_at: Timestamp,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboundMachine {
    kind: OutboundKind,
    event_id: EffectId,
    state: OutboundState,
    effect: EffectMachine,
    queued_at: Timestamp,
    dead_lettered_at: Option<Timestamp>,
    attempt_started: Option<Timestamp>,
    failures: u32,
    next_at: Option<Timestamp>,
    payload_commitment: Option<ArgsCommitment>,
    unknown_before_dlq: bool,
    quarantine: Option<OutboundQuarantineEntry>,
}
impl OutboundMachine {
    pub fn new(
        kind: OutboundKind,
        event_id: EffectId,
        request: RequestId,
        contract: EffectClassification,
        now: Timestamp,
    ) -> Result<Self> {
        // Egress registrations and chat attachments declare their stance. Classification
        // already requires an explicit duplicate-tolerant opt-in for at-least-once.
        if contract.stance() != kind.default_stance()
            && !matches!(kind, OutboundKind::EgressWebhook | OutboundKind::BridgeChat)
        {
            return Err(Outcome::PolicyDenied.into());
        }
        Ok(Self {
            kind,
            event_id,
            state: OutboundState::Queued,
            effect: EffectMachine::new(event_id, request, contract)?,
            queued_at: now,
            dead_lettered_at: None,
            attempt_started: None,
            failures: 0,
            next_at: None,
            payload_commitment: None,
            unknown_before_dlq: false,
            quarantine: None,
        })
    }
    /// Persist in the authenticated local outbox transaction, along with the immutable payload.
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        rtk_codec::to_vec(self).map_err(|_| Outcome::Malformed.into())
    }
    /// Restore an epoch-zero trusted checkpoint. Nonzero epochs require `restore_with_epochs`.
    /// Replay any newer independent evidence before acting, using `recover` and, for newer
    /// reconciliations, `reconcile` followed by their durable `journal_result`.
    pub fn restore(bytes: &[u8]) -> Result<Self> {
        Self::restore_with_epochs(bytes, &[])
    }
    /// Restore trusted local state and clocks, validating the complete committed
    /// confirmed-not-done chain through the checkpoint's epoch. Bindings and authorization
    /// decisions must come from the authority projection, never from checkpoint bytes.
    pub fn restore_with_epochs(bytes: &[u8], epochs: &[crate::EpochResolution]) -> Result<Self> {
        let machine: Self = rtk_codec::from_slice_with_limits(
            bytes,
            rtk_codec::Limits {
                max_size: 4 * 1024 * 1024,
                max_depth: 64,
                max_seq_len: 100_000,
            },
        )
        .map_err(|_| Outcome::Malformed)?;
        machine.effect.validate_checkpoint_epoch(epochs)?;
        Ok(machine)
    }
    pub const fn dead_lettered_at(&self) -> Option<Timestamp> {
        self.dead_lettered_at
    }
    pub const fn quarantine(&self) -> Option<&OutboundQuarantineEntry> {
        self.quarantine.as_ref()
    }
    pub const fn state(&self) -> OutboundState {
        self.state
    }
    pub const fn event_id(&self) -> EffectId {
        self.event_id
    }
    pub const fn failures(&self) -> u32 {
        self.failures
    }
    pub const fn next_attempt_at(&self) -> Option<Timestamp> {
        self.next_at
    }
    /// Coarse disclosure status for the label/ledger driver. This never contains outcome details.
    pub fn disclosure_state(&self) -> Option<rtk_proto::DisclosureState> {
        if !self.kind.disclosure() {
            return None;
        }
        match self.state {
            OutboundState::Authorized => self
                .effect
                .disclosure_state()
                .or(Some(rtk_proto::DisclosureState::Authorized)),
            OutboundState::Journaled
            | OutboundState::Started
            | OutboundState::OutcomePending
            | OutboundState::Acknowledged
            | OutboundState::OutcomeUnknown
            | OutboundState::Quarantined
            | OutboundState::DeadLettered
            | OutboundState::Abandoned => self.effect.disclosure_state(),
            OutboundState::Queued => self.effect.disclosure_state(),
            OutboundState::Deferred | OutboundState::Rejected => None,
        }
    }
    pub fn effect(&self) -> &EffectMachine {
        &self.effect
    }
    pub fn authorize(
        &mut self,
        decision: AuthorizationDecision,
        now: Timestamp,
    ) -> Result<OutboundState> {
        if !matches!(self.state, OutboundState::Queued | OutboundState::Deferred) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.check_horizon(now)?;
        if self.next_at.is_some_and(|at| now < at) {
            return Err(Outcome::PolicyDenied.into());
        }
        self.state = match decision {
            AuthorizationDecision::Authorized => OutboundState::Authorized,
            AuthorizationDecision::Deferred(_) => OutboundState::Deferred,
            AuthorizationDecision::Rejected(_) => OutboundState::Rejected,
        };
        Ok(self.state)
    }
    /// G5: the disclosure must be in the same append as the attempt. The driver has already frozen
    /// and signed the exact payload; a different commitment under the same event ID is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare<A: serde::Serialize + ?Sized, T: serde::Serialize + ?Sized>(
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
        if self.state != OutboundState::Authorized {
            return Err(Outcome::PolicyDenied.into());
        }
        self.check_horizon(now)?;
        if self.kind.disclosure() && event.disclosure().is_none() {
            return Err(Outcome::PolicyDenied.into());
        }
        let commitment = event.record().statement.args_commitment;
        if self
            .payload_commitment
            .is_some_and(|expected| expected != commitment)
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        let e = self
            .effect
            .prepare(event, binding, effect_key, op, args, target, checks, now)?;
        self.payload_commitment = Some(commitment);
        Ok(e)
    }
    pub fn journal_result(
        &mut self,
        key: DedupKey,
        result: JournalResult,
    ) -> Result<OutboundState> {
        let phase = self.effect.journal_result(key, result)?;
        if matches!(
            self.state,
            OutboundState::Quarantined | OutboundState::DeadLettered
        ) && !matches!(
            phase,
            AttemptState::Done | AttemptState::Abandoned | AttemptState::FailedDefinite
        ) {
            return Ok(self.state);
        }
        self.state = match phase {
            AttemptState::Journaled => {
                self.attempt_started = None;
                OutboundState::Journaled
            }
            AttemptState::Done => OutboundState::Acknowledged,
            AttemptState::FailedDefinite => OutboundState::Rejected,
            AttemptState::RetryReady => {
                self.failures = self.failures.saturating_add(1);
                self.next_at = None;
                OutboundState::Queued
            }
            AttemptState::Abandoned => OutboundState::Abandoned,
            _ => OutboundState::OutcomeUnknown,
        };
        Ok(self.state)
    }

    /// Apply the bounded retry policy to the next queued failure and expose its due time to the
    /// driver. At-most-once ambiguous calls stay outcome-unknown and cannot enter this path.
    pub fn schedule_retry(
        &mut self,
        policy: RetryPolicy,
        now: Timestamp,
        rng: &mut dyn Rng,
    ) -> Result<RetryDecision> {
        if self.state != OutboundState::Queued || self.failures == 0 {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.effect.classification().class() == rtk_types::EffectClass::E3
            && self.effect.classification().stance() == E3Stance::AtMostOnce
            && self.effect.state() == AttemptState::OutcomeUnknown
        {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        let decision = retry_after(policy, self.failures, now, self.queued_at, rng)?;
        match decision {
            RetryDecision::RetryAt(at) => {
                self.next_at = Some(at);
            }
            RetryDecision::Quarantine => {
                self.quarantine = Some(OutboundQuarantineEntry {
                    event_id: self.event_id,
                    failed_attempts: self.failures,
                    quarantined_at: now,
                });
                self.state = OutboundState::Quarantined;
                self.next_at = None;
            }
            RetryDecision::DeadLetter => {
                self.unknown_before_dlq = false;
                self.state = OutboundState::DeadLettered;
                self.dead_lettered_at.get_or_insert(now);
                self.next_at = None;
            }
        }
        Ok(decision)
    }
    /// Quarantine is a separate holding entity, not an implicit DLQ entry. An operator may
    /// move it to the DLQ, where manual redrive still repeats all current checks.
    pub fn dead_letter_quarantine(&mut self, now: Timestamp) -> Result<()> {
        if self.state != OutboundState::Quarantined {
            return Err(Outcome::PolicyDenied.into());
        }
        let quarantined_at = self
            .quarantine
            .as_ref()
            .ok_or(Outcome::Malformed)?
            .quarantined_at;
        if now < quarantined_at {
            return Err(Outcome::Malformed.into());
        }
        self.unknown_before_dlq = !matches!(
            self.effect.state(),
            AttemptState::NoAttempt | AttemptState::RetryReady
        );
        self.state = OutboundState::DeadLettered;
        self.dead_lettered_at.get_or_insert(quarantined_at);
        Ok(())
    }
    /// G6: called immediately before connecting/writing. The driver re-checks consent, authority,
    /// burn and budget; an attempt deadline is absolute from here.
    pub fn start(
        &mut self,
        key: &EffectKey,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<CallPermit> {
        if self.state != OutboundState::Journaled {
            return Err(Outcome::PolicyDenied.into());
        }
        self.check_horizon(now)?;
        let p = self.effect.start_call(key, checks, now)?;
        self.attempt_started = Some(now);
        Ok(p)
    }
    pub fn first_byte_written(&mut self, _now: Timestamp) -> Result<()> {
        if self.state != OutboundState::Journaled || self.effect.state() != AttemptState::Calling {
            return Err(Outcome::PolicyDenied.into());
        }
        let _start = self.attempt_started.ok_or(Outcome::Malformed)?;
        // The transport owns the connect+TLS deadline. Once it reports a byte, the call is
        // started even when that observation arrives late; treating it as pre-call could permit a
        // duplicate delivery under the at-most-once stance.
        self.state = OutboundState::Started;
        Ok(())
    }
    /// All 4xx except 408/425/429 are definite refusals. No caller-provided byte flag can turn a
    /// started call into a pre-send failure. Timeout after first byte is always ambiguous.
    pub fn response(
        &mut self,
        status: Option<u16>,
        details: Option<Seq>,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        if !matches!(
            self.state,
            OutboundState::Journaled | OutboundState::Started
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
        let deadline = self
            .attempt_started
            .ok_or(Outcome::Malformed)?
            .saturating_add(defaults::WEBHOOK_ATTEMPT_DEADLINE);
        // A response proves the request left, even if the transport omitted its byte callback.
        // Retain this fact even if the caller still needs to supply sealed response details.
        if status.is_some() && self.effect.state() == AttemptState::Calling {
            self.state = OutboundState::Started;
        }
        let started = self.state == OutboundState::Started;
        let result = if !started {
            ExternalResult::PreCallFailure
        } else if now >= deadline {
            ExternalResult::Ambiguous
        } else {
            match status {
                Some(200..=299) => ExternalResult::Done,
                Some(code) if self.kind != OutboundKind::Ping && webhook_refusal(code) => {
                    ExternalResult::FailedDefinite
                }
                _ => ExternalResult::Ambiguous,
            }
        };
        let record = self.effect.observe(result, details, now)?;
        self.state = OutboundState::OutcomePending;
        Ok(record)
    }

    pub fn withhold(
        &mut self,
        reason: Outcome,
        details: Seq,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        if self.state != OutboundState::Journaled {
            return Err(Outcome::PolicyDenied.into());
        }
        let record = self.effect.withhold(reason, details, now)?;
        self.state = OutboundState::OutcomePending;
        Ok(record)
    }
    pub fn record_outcome(
        &mut self,
        record: Signed<OutcomeRecord>,
        binding: &SignerBinding,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<EvidenceEvent> {
        self.effect.record_outcome(record, binding, checks, now)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn recover<A: serde::Serialize + ?Sized, T: serde::Serialize + ?Sized>(
        &mut self,
        record: Signed<rtk_proto::AttemptRecord>,
        outcome: Option<crate::RecoveredOutcome>,
        binding: &SignerBinding,
        op: &str,
        args: &A,
        target: &T,
        complete: bool,
        effect_key: &EffectKey,
    ) -> Result<crate::RecoveryAction> {
        self.recover_with_pre_call_failure(
            record, outcome, binding, op, args, target, complete, effect_key, false,
        )
    }
    /// As `EffectMachine::recover_with_pre_call_failure`, using authenticated sealed details.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_with_pre_call_failure<
        A: serde::Serialize + ?Sized,
        T: serde::Serialize + ?Sized,
    >(
        &mut self,
        record: Signed<rtk_proto::AttemptRecord>,
        outcome: Option<crate::RecoveredOutcome>,
        binding: &SignerBinding,
        op: &str,
        args: &A,
        target: &T,
        complete: bool,
        effect_key: &EffectKey,
        pre_call_failure: bool,
    ) -> Result<crate::RecoveryAction> {
        let action = self.effect.recover_with_pre_call_failure(
            record,
            outcome,
            binding,
            op,
            args,
            target,
            complete,
            effect_key,
            pre_call_failure,
        )?;
        if matches!(
            self.state,
            OutboundState::Quarantined | OutboundState::DeadLettered
        ) && !matches!(
            self.effect.state(),
            AttemptState::Done | AttemptState::FailedDefinite | AttemptState::Abandoned
        ) {
            return Ok(action);
        }
        self.state = match self.effect.state() {
            AttemptState::Done => OutboundState::Acknowledged,
            AttemptState::FailedDefinite => OutboundState::Rejected,
            AttemptState::RetryReady => {
                self.failures = self.failures.saturating_add(1);
                self.next_at = None;
                OutboundState::Queued
            }
            _ => OutboundState::OutcomeUnknown,
        };
        Ok(action)
    }
    pub fn reconcile(
        &mut self,
        record: Signed<rtk_proto::ReconciliationRecord>,
        binding: &SignerBinding,
        decision: ReconcilerDecision,
        now: Timestamp,
    ) -> Result<EvidenceEvent> {
        self.effect.reconcile(record, binding, decision, now)
    }
    pub fn record_lookup(
        &mut self,
        result: LookupResult,
        details: Option<Seq>,
        checks: &EffectChecks,
        now: Timestamp,
    ) -> Result<OutcomeRecord> {
        let record = self.effect.record_lookup(result, details, checks, now)?;
        if !matches!(
            self.state,
            OutboundState::Quarantined | OutboundState::DeadLettered
        ) {
            self.state = OutboundState::OutcomePending;
        }
        Ok(record)
    }
    pub fn lookup_result(
        &mut self,
        result: LookupResult,
        complete: bool,
        now: Timestamp,
    ) -> Result<OutboundState> {
        let s = self.effect.lookup_result(result, complete, now)?;
        if matches!(
            self.state,
            OutboundState::Quarantined | OutboundState::DeadLettered
        ) && s != AttemptState::Done
        {
            return Ok(self.state);
        }
        self.state = match s {
            AttemptState::Done => OutboundState::Acknowledged,
            AttemptState::RetryReady => {
                self.failures = self.failures.saturating_add(1);
                self.next_at = None;
                OutboundState::Queued
            }
            _ => OutboundState::OutcomeUnknown,
        };
        Ok(self.state)
    }
    fn check_horizon(&self, now: Timestamp) -> Result<()> {
        if now < self.queued_at {
            return Err(Outcome::Malformed.into());
        }
        if now.saturating_since(self.queued_at) >= defaults::RETRY_HORIZON
            || self
                .dead_lettered_at
                .is_some_and(|at| now.saturating_since(at) >= defaults::REDRIVE_WINDOW)
        {
            return Err(Outcome::TimedOut.into());
        }
        Ok(())
    }
    pub fn expire(&mut self, now: Timestamp) -> bool {
        let idle = matches!(
            self.state,
            OutboundState::Queued | OutboundState::Deferred | OutboundState::OutcomeUnknown
        ) || (self.state == OutboundState::Authorized
            && matches!(
                self.effect.state(),
                AttemptState::NoAttempt | AttemptState::RetryReady
            ));
        if idle
            && matches!(
                self.check_horizon(now),
                Err(crate::DeliveryError::Outcome(Outcome::TimedOut))
            )
        {
            self.unknown_before_dlq = !matches!(
                self.effect.state(),
                AttemptState::NoAttempt | AttemptState::RetryReady
            );
            self.state = OutboundState::DeadLettered;
            self.dead_lettered_at.get_or_insert(now);
            true
        } else {
            false
        }
    }
    /// Webhook redrive is always manual and repeats all authorization checks. An ambiguous E3
    /// cannot use DLQ redrive to bypass reconciliation. The event ID remains unchanged.
    pub fn redrive(
        &mut self,
        mode: RedriveMode,
        decision: AuthorizationDecision,
        current_class: EffectClassification,
        now: Timestamp,
    ) -> Result<()> {
        if self.state != OutboundState::DeadLettered || mode != RedriveMode::Manual {
            return Err(Outcome::PolicyDenied.into());
        }
        let at = self.dead_lettered_at.ok_or(Outcome::Malformed)?;
        if now < at {
            return Err(Outcome::Malformed.into());
        }
        if now.saturating_since(at) >= defaults::REDRIVE_WINDOW {
            return Err(Outcome::TimedOut.into());
        }
        match decision {
            AuthorizationDecision::Authorized => {}
            AuthorizationDecision::Deferred(e) | AuthorizationDecision::Rejected(e) => {
                return Err(e.into());
            }
        }
        if current_class != self.effect.classification() {
            return Err(Outcome::PolicyDenied.into());
        }
        if self.unknown_before_dlq && self.effect.state() != AttemptState::RetryReady {
            return Err(Outcome::OutcomeUnknown { reason: None }.into());
        }
        self.queued_at = now;
        self.next_at = None;
        self.state = OutboundState::Queued;
        Ok(())
    }
}
