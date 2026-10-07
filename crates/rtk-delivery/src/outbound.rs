use rtk_types::{DurationMs, E3Stance, EffectClass, Outcome, RegistrationId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::effect::{EffectDecision, ExternalResult};
use crate::error::{DeliveryError, Result};

/// Egress webhook state machine (§17.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressState {
    Queued,
    Authorized,
    Deferred,
    Journaled,
    Started,
    Acknowledged,
    Rejected,
    OutcomeUnknown,
    Abandoned,
}

/// Why a pre-send authorization is deferred or rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationDecision {
    Authorized,
    Deferred,
    Rejected(Outcome),
}

/// Egress delivery machine. It shares the effect protocol and keeps event identity stable across
/// retries; the first byte boundary decides pre-call versus ambiguous handling.
#[derive(Clone, Debug)]
pub struct EgressMachine {
    /// Registration.
    pub registration: RegistrationId,
    /// Stable event ID.
    pub event_id: [u8; 32],
    /// Effect class.
    pub effect_class: EffectClass,
    /// E3 stance.
    pub stance: E3Stance,
    /// Current state.
    pub state: EgressState,
    /// Attempt epoch.
    pub attempt_epoch: u64,
    /// Attempt count.
    pub attempts: u32,
    /// Duplicate count.
    pub duplicates: u32,
    /// Dead-letter time.
    pub dead_lettered_at: Option<Timestamp>,
}

impl EgressMachine {
    /// New queued delivery.
    pub const fn new(
        registration: RegistrationId,
        event_id: [u8; 32],
        class: EffectClass,
        stance: E3Stance,
    ) -> Self {
        Self {
            registration,
            event_id,
            effect_class: class,
            stance,
            state: EgressState::Queued,
            attempt_epoch: 0,
            attempts: 0,
            duplicates: 0,
            dead_lettered_at: None,
        }
    }

    /// Apply the authorize gate. Stale burn/consent projections defer until synchronized.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize(
        &mut self,
        right: bool,
        approval: bool,
        consent_fresh: bool,
        burn_fresh: bool,
        burned: bool,
        network_allowed: bool,
        now: Timestamp,
    ) -> AuthorizationDecision {
        if burned {
            self.state = EgressState::Rejected;
            return AuthorizationDecision::Rejected(Outcome::BurnedBeforeDelivery);
        }
        if !consent_fresh || !burn_fresh {
            self.state = EgressState::Deferred;
            return AuthorizationDecision::Deferred;
        }
        if !(right && approval && network_allowed) {
            self.state = EgressState::Rejected;
            return AuthorizationDecision::Rejected(Outcome::PolicyDenied);
        }
        let _ = now;
        self.state = EgressState::Authorized;
        AuthorizationDecision::Authorized
    }

    /// PB3 journal acknowledgement.
    pub fn journal_acknowledged(&mut self) -> Result<()> {
        if self.state != EgressState::Authorized {
            return Err(DeliveryError::Invalid(
                "egress journal before authorization",
            ));
        }
        self.state = EgressState::Journaled;
        self.attempts = self.attempts.saturating_add(1);
        Ok(())
    }
    /// First request byte written.
    pub fn first_byte_written(&mut self) -> Result<()> {
        if self.state != EgressState::Journaled {
            return Err(DeliveryError::Invalid("egress call before journal"));
        }
        self.state = EgressState::Started;
        Ok(())
    }
    /// Apply an HTTP result with the exact pre-send/ambiguous boundary.
    pub fn response(&mut self, status: Option<u16>, bytes_written: bool) -> Result<EffectDecision> {
        if !matches!(self.state, EgressState::Journaled | EgressState::Started) {
            return Err(DeliveryError::Invalid("egress response in invalid state"));
        }
        match status {
            Some(code) if (200..300).contains(&code) => {
                self.state = EgressState::Acknowledged;
                Ok(EffectDecision::Complete)
            }
            Some(400 | 401 | 403 | 404 | 410 | 413 | 422) => {
                self.state = EgressState::Rejected;
                Ok(EffectDecision::Complete)
            }
            _ if !bytes_written => {
                self.state = EgressState::Queued;
                Ok(EffectDecision::RetryAllowed)
            }
            _ if self.effect_class == EffectClass::E2 => {
                self.state = EgressState::OutcomeUnknown;
                Ok(EffectDecision::LookupRequired)
            }
            _ if self.stance == E3Stance::AtLeastOnce => {
                self.state = EgressState::Queued;
                self.duplicates = self.duplicates.saturating_add(1);
                Ok(EffectDecision::RetryAllowed)
            }
            _ => {
                self.state = EgressState::OutcomeUnknown;
                Ok(EffectDecision::NoCall(Outcome::OutcomeUnknown {
                    reason: None,
                }))
            }
        }
    }

    /// Resolve an ambiguous egress attempt.
    pub fn reconcile(&mut self, done: Option<bool>) -> Result<EffectDecision> {
        if self.state != EgressState::OutcomeUnknown {
            return Err(DeliveryError::Invalid("egress is not outcome-unknown"));
        }
        match done {
            Some(true) => {
                self.state = EgressState::Acknowledged;
                Ok(EffectDecision::Complete)
            }
            Some(false) => {
                self.attempt_epoch = self
                    .attempt_epoch
                    .checked_add(1)
                    .ok_or(DeliveryError::Outcome(Outcome::Failed))?;
                self.state = EgressState::Queued;
                Ok(EffectDecision::RetryAllowed)
            }
            None => {
                self.state = EgressState::Abandoned;
                Ok(EffectDecision::Complete)
            }
        }
    }

    /// Dead-letter after the bounded horizon.
    pub fn dead_letter(&mut self, now: Timestamp) -> Result<()> {
        if !matches!(
            self.state,
            EgressState::Queued | EgressState::OutcomeUnknown
        ) {
            return Err(DeliveryError::Invalid(
                "egress cannot be dead-lettered here",
            ));
        }
        self.dead_lettered_at = Some(now);
        self.state = EgressState::Abandoned;
        Ok(())
    }
    /// Manual redrive only within the seven-day window; burned/unauthorized checks remain caller inputs.
    pub fn redrive(
        &mut self,
        now: Timestamp,
        right: bool,
        consent: bool,
        burn: bool,
    ) -> Result<()> {
        if self
            .dead_lettered_at
            .is_none_or(|at| now.saturating_since(at) > rtk_types::defaults::REDRIVE_WINDOW)
        {
            return Err(DeliveryError::Outcome(Outcome::ExpiredUndelivered));
        }
        if burn {
            return Err(DeliveryError::Outcome(Outcome::BurnedBeforeDelivery));
        }
        if !right {
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        if !consent {
            return Err(DeliveryError::Outcome(Outcome::DeclinedByRecipientPolicy));
        }
        self.state = EgressState::Queued;
        self.dead_lettered_at = None;
        Ok(())
    }
}

/// Other mediated outbound boundaries share this state machine shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutboundKind {
    Ping,
    MemberDelivery,
    BridgePost,
    NotifyNotice,
    BurnDeletion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboundState {
    Queued,
    Authorized,
    Journaled,
    Started,
    Acknowledged,
    Rejected,
    OutcomeUnknown,
    DeadLettered,
}

/// Generic bridge/notify state machine with deduplication and horizon enforcement.
#[derive(Clone, Debug)]
pub struct OutboundMachine {
    pub kind: OutboundKind,
    pub event_id: [u8; 32],
    pub state: OutboundState,
    pub stance: E3Stance,
    pub duplicates: u32,
    pub attempts: u32,
    pub first_queued_at: Timestamp,
}

impl OutboundMachine {
    /// Create an outbound item.
    pub const fn new(
        kind: OutboundKind,
        event_id: [u8; 32],
        stance: E3Stance,
        now: Timestamp,
    ) -> Self {
        Self {
            kind,
            event_id,
            state: OutboundState::Queued,
            stance,
            duplicates: 0,
            attempts: 0,
            first_queued_at: now,
        }
    }
    /// Authorize G1-G6 equivalent checks.
    pub fn authorize(&mut self, gates_passed: bool) -> Result<()> {
        if !gates_passed {
            self.state = OutboundState::Rejected;
            return Err(DeliveryError::Outcome(Outcome::PolicyDenied));
        }
        self.state = OutboundState::Authorized;
        Ok(())
    }
    /// Record ledger-before-send journal acknowledgement.
    pub fn journal(&mut self) -> Result<()> {
        if self.state != OutboundState::Authorized {
            return Err(DeliveryError::Invalid("outbound journal before authorize"));
        }
        self.state = OutboundState::Journaled;
        self.attempts = self.attempts.saturating_add(1);
        Ok(())
    }
    /// Mark first byte.
    pub fn start(&mut self) -> Result<()> {
        if self.state != OutboundState::Journaled {
            return Err(DeliveryError::Invalid("outbound call before journal"));
        }
        self.state = OutboundState::Started;
        Ok(())
    }
    /// Apply a result.
    pub fn result(&mut self, result: ExternalResult, _now: Timestamp) -> Result<EffectDecision> {
        if !matches!(
            self.state,
            OutboundState::Journaled | OutboundState::Started
        ) {
            return Err(DeliveryError::Invalid("outbound result in invalid state"));
        }
        match result {
            ExternalResult::Done => {
                self.state = OutboundState::Acknowledged;
                Ok(EffectDecision::Complete)
            }
            ExternalResult::FailedDefinite => {
                self.state = OutboundState::Rejected;
                Ok(EffectDecision::Complete)
            }
            ExternalResult::PreCallFailure => {
                self.state = OutboundState::Queued;
                Ok(EffectDecision::RetryAllowed)
            }
            ExternalResult::Ambiguous if self.stance == E3Stance::AtLeastOnce => {
                self.state = OutboundState::Queued;
                self.duplicates = self.duplicates.saturating_add(1);
                Ok(EffectDecision::RetryAllowed)
            }
            ExternalResult::Ambiguous => {
                self.state = OutboundState::OutcomeUnknown;
                Ok(EffectDecision::NoCall(Outcome::OutcomeUnknown {
                    reason: None,
                }))
            }
        }
    }
    /// Dead-letter after the caller's horizon.
    pub fn expire(&mut self, now: Timestamp, horizon: DurationMs) {
        if now.saturating_since(self.first_queued_at) >= horizon {
            self.state = OutboundState::DeadLettered;
        }
    }
}

/// Ordered bridge gate names G1-G6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BridgeGate {
    OperatorDeclared,
    AuthorOptIn,
    ConsentFresh,
    NotBurned,
    NoSecret,
    LedgerReady,
}

/// Evaluate all six bridge gates in order.
pub fn bridge_gates(g1: bool, g2: bool, g3: bool, g4: bool, g5: bool, g6: bool) -> Result<()> {
    for (ok, gate) in [
        (g1, BridgeGate::OperatorDeclared),
        (g2, BridgeGate::AuthorOptIn),
        (g3, BridgeGate::ConsentFresh),
        (g4, BridgeGate::NotBurned),
        (g5, BridgeGate::NoSecret),
        (g6, BridgeGate::LedgerReady),
    ] {
        if !ok {
            return Err(DeliveryError::Outcome(match gate {
                BridgeGate::ConsentFresh => Outcome::PolicyInputStale,
                BridgeGate::NotBurned => Outcome::BurnedBeforeDelivery,
                BridgeGate::NoSecret => Outcome::PolicyDenied,
                _ => Outcome::PolicyDenied,
            }));
        }
    }
    Ok(())
}
