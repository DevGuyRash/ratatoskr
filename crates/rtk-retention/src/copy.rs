//! Per-recipient state and principal-wide read claims. Persist mutations before their effects.
use crate::{
    Error,
    policy::{self, BurnCause, BurnDecision, Envelope, TriggerFacts, read_limit},
};
use rtk_proto::HeaderBurnClass;
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CopyState {
    Sequenced,
    Delivered,
    Hidden,
    Dispatched,
    Burned,
    BurnedBeforeDelivery,
    Erased,
    BurnedBeforeDeliveryErased,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientCopy {
    target: MessageRef,
    principal: PrincipalId,
    state: CopyState,
    sequenced_at: Timestamp,
    delivered: bool,
    acknowledged: bool,
    pending: Option<BurnCause>,
}

#[must_use = "commit the burn effects and sender outcome before performing the allowed action"]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyDecision {
    pub state: CopyState,
    pub burn: BurnDecision,
    pub sender_outcome: Option<Outcome>,
    pub stop_retries: bool,
    pub refusal: Option<Outcome>,
}

impl RecipientCopy {
    pub fn new(target: MessageRef, principal: PrincipalId, sequenced_at: Timestamp) -> Self {
        Self {
            target,
            principal,
            state: CopyState::Sequenced,
            sequenced_at,
            delivered: false,
            acknowledged: false,
            pending: None,
        }
    }
    pub fn state(&self) -> CopyState {
        self.state
    }
    pub fn is_deleted(&self) -> bool {
        matches!(
            self.state,
            CopyState::Burned
                | CopyState::BurnedBeforeDelivery
                | CopyState::Erased
                | CopyState::BurnedBeforeDeliveryErased
        )
    }
    pub fn may_deliver(&self) -> bool {
        !self.is_deleted() && self.pending.is_none()
    }

    /// Invoke under the same sequencer lock as `deliver`; persist the returned deletion
    /// effects before acknowledging a burn. Replaying a terminal burn is idempotent.
    pub fn evaluate(
        &mut self,
        envelope: &Envelope,
        class: &HeaderBurnClass,
        now: Timestamp,
        facts: TriggerFacts,
    ) -> Result<CopyDecision, Error> {
        if self.is_deleted() {
            return Ok(CopyDecision {
                state: self.state,
                burn: BurnDecision::Keep,
                sender_outcome: None,
                stop_retries: true,
                refusal: None,
            });
        }
        let burn = policy::evaluate(envelope, class, self.sequenced_at, now, facts, self.pending)?;
        let mut sender_outcome = None;
        match burn {
            BurnDecision::Keep => {}
            BurnDecision::Hide { cause, .. } => {
                self.pending = Some(cause);
                // The PRD has no Sequenced -> Hidden transition. Keep the queue record,
                // withhold delivery, and delete it as BurnedBeforeDelivery at the floor.
                if self.delivered {
                    self.state = CopyState::Hidden;
                }
            }
            BurnDecision::Delete(cause) => {
                self.pending = Some(cause);
                if cause == BurnCause::Ceiling {
                    sender_outcome = if !self.delivered {
                        Some(Outcome::ExpiredUndelivered)
                    } else if !self.acknowledged {
                        Some(Outcome::ExpiredUnacknowledged)
                    } else {
                        None
                    };
                }
                self.state = if self.delivered {
                    CopyState::Burned
                } else {
                    CopyState::BurnedBeforeDelivery
                };
            }
        }
        Ok(CopyDecision {
            state: self.state,
            burn,
            sender_outcome,
            stop_retries: !self.may_deliver(),
            refusal: None,
        })
    }

    /// Always evaluates burn first, including on delivery retries and offline bundle import.
    pub fn deliver(
        &mut self,
        envelope: &Envelope,
        class: &HeaderBurnClass,
        now: Timestamp,
        facts: TriggerFacts,
    ) -> Result<CopyDecision, Error> {
        let mut decision = self.evaluate(envelope, class, now, facts)?;
        if !self.may_deliver() {
            decision.refusal = Some(Outcome::BurnedBeforeDelivery);
            return Ok(decision);
        }
        if self.state == CopyState::Sequenced {
            self.state = CopyState::Delivered;
            self.delivered = true;
        }
        decision.state = self.state;
        Ok(decision)
    }

    /// Consume a message/principal-bound permit for per-principal classes. Persist the read
    /// attempt before calling this; the driver also checks all non-retention gates.
    pub fn dispatch(
        &mut self,
        envelope: &Envelope,
        class: &HeaderBurnClass,
        now: Timestamp,
        facts: TriggerFacts,
        permit: Option<DispatchPermit>,
    ) -> Result<CopyDecision, Error> {
        let valid_permit = permit.as_ref().is_some_and(|p| {
            p.target == self.target
                && p.principal == self.principal
                && p.ordinal > 0
                && read_limit(class).is_some_and(|limit| p.ordinal <= limit)
                && facts.read_attempts <= p.ordinal
        });
        let mut before_dispatch = facts;
        if valid_permit
            && permit
                .as_ref()
                .is_some_and(|p| facts.read_attempts == p.ordinal)
        {
            // Recording the final attempt consumes its ordinal before the model call.
            // Its one live permit may still dispatch; the next evaluate/ack/recovery burns
            // it. All global/time/floor gates remain in force at this boundary.
            before_dispatch.read_attempts -= 1;
        }
        let mut decision = self.evaluate(envelope, class, now, before_dispatch)?;
        if !self.may_deliver() {
            decision.refusal = Some(Outcome::BurnedBeforeDelivery);
            return Ok(decision);
        }
        if !matches!(self.state, CopyState::Delivered | CopyState::Dispatched) {
            return Err(Error::Invalid("dispatch before delivery"));
        }
        if class.is_per_principal() && !valid_permit {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.state = CopyState::Dispatched;
        decision.state = self.state;
        Ok(decision)
    }

    pub fn acknowledge(&mut self) -> Result<(), Error> {
        if !self.delivered || self.is_deleted() {
            return Err(Error::Invalid("acknowledgment without live delivery"));
        }
        self.acknowledged = true;
        Ok(())
    }

    /// The SDK supplies its recorded inventory of remaining local decrypting keys and the
    /// authenticated MLS epochs. Key destruction/epoch advancement are owned by rtk-sdk and
    /// rtk-mls. An empty inventory never makes a claim about another endpoint's copies.
    /// Returns false while erasure is pending; waiting is a lifecycle state, not stale policy.
    pub fn erase(
        &mut self,
        remaining_keys: &[KeyCopy],
        message_epoch: u64,
        current_epoch: u64,
    ) -> Result<bool, Error> {
        let erased = match self.state {
            CopyState::Burned => CopyState::Erased,
            CopyState::BurnedBeforeDelivery => CopyState::BurnedBeforeDeliveryErased,
            CopyState::Erased | CopyState::BurnedBeforeDeliveryErased => return Ok(true),
            _ => return Err(Error::Invalid("erasure before burn")),
        };
        if current_epoch <= message_epoch || !remaining_keys.is_empty() {
            return Ok(false);
        }
        self.state = erased;
        Ok(true)
    }
}

/// Categories in the SDK's local key inventory (§8.1). Each remaining record blocks erasure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyCopy {
    Message,
    PastEpoch,
    ArchiveWrapping,
    Backup,
    Custodian,
}

/// One row per (message, principal), shared by all of that principal's devices. The broker
/// serializes transitions. There is no lease expiry that can resurrect an attempted read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadClaims {
    target: MessageRef,
    principal: PrincipalId,
    limit: u32,
    attempts: u32,
    owner: Option<DeviceId>,
    recorded: bool,
}

/// Produced once by `record_attempt`. Persist that mutation AND the dispatch-attempted
/// receipt before consuming this permit at the model/render boundary. Never reconstruct a
/// permit after restart: use `recover_unconfirmed` instead.
#[derive(Debug, PartialEq, Eq)]
pub struct DispatchPermit {
    target: MessageRef,
    principal: PrincipalId,
    device: DeviceId,
    ordinal: u32,
}

impl DispatchPermit {
    pub fn ordinal(&self) -> u32 {
        self.ordinal
    }
}
impl ReadClaims {
    pub fn new(
        target: MessageRef,
        principal: PrincipalId,
        class: &HeaderBurnClass,
    ) -> Result<Self, Error> {
        let limit = read_limit(class).ok_or(Error::Invalid("no per-principal trigger"))?;
        if limit == 0 {
            return Err(Error::Invalid("zero read limit"));
        }
        Ok(Self {
            target,
            principal,
            limit,
            attempts: 0,
            owner: None,
            recorded: false,
        })
    }
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
    pub fn consumed(&self) -> bool {
        self.attempts >= self.limit && !self.recorded
    }
    pub fn claim(&mut self, device: DeviceId) -> Result<(), Error> {
        if self.owner.is_some() {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if self.attempts >= self.limit {
            return Err(Error::Refused(Outcome::TargetBurned));
        }
        self.owner = Some(device);
        Ok(())
    }
    pub fn abandon_unattempted(&mut self, device: DeviceId) -> Result<(), Error> {
        if self.owner != Some(device) || self.recorded {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.owner = None;
        Ok(())
    }
    /// Broker recovery of a dead/revoked owner's claim. An attempted ordinal cannot be released.
    pub fn release_unattempted(&mut self) -> Result<(), Error> {
        if self.recorded {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.owner = None;
        Ok(())
    }
    pub fn record_attempt(&mut self, device: DeviceId) -> Result<DispatchPermit, Error> {
        if self.owner != Some(device) || self.recorded || self.attempts >= self.limit {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.attempts += 1;
        self.recorded = true;
        Ok(DispatchPermit {
            target: self.target,
            principal: self.principal,
            device,
            ordinal: self.attempts,
        })
    }
    pub fn acknowledge(&mut self, device: DeviceId) -> Result<bool, Error> {
        if self.owner != Some(device) || !self.recorded {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.owner = None;
        self.recorded = false;
        Ok(self.attempts >= self.limit)
    }
    pub fn recover_unconfirmed(&mut self) -> Option<Outcome> {
        if !self.recorded {
            return None;
        }
        self.owner = None;
        self.recorded = false;
        Some(Outcome::ViewConsumedUnconfirmed)
    }
}
