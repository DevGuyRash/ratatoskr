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
    global_burn: bool,
}

#[must_use = "commit the burn effects and sender outcome before performing the allowed action"]
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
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
            global_burn: false,
        }
    }
    pub fn target(&self) -> MessageRef {
        self.target
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn state(&self) -> CopyState {
        self.state
    }
    /// Whether the burn was a global one, of every copy.
    pub fn burned_globally(&self) -> bool {
        self.global_burn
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

    /// Keep the source decision when a destination cannot yet establish
    /// its deletion time. Never replace a stronger, global cause.
    pub fn defer_source_burn(&mut self) {
        if self.pending.is_none() {
            self.hide(BurnCause::SourceBurn);
        }
    }

    fn hide(&mut self, cause: BurnCause) {
        self.pending = Some(cause);
        // There is no Sequenced -> Hidden transition. Withhold delivery
        // and burn undelivered copies at the floor.
        if self.delivered && !self.is_deleted() {
            self.state = CopyState::Hidden;
        }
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
        // The current envelope alone authorizes C. Obsolete event evidence cannot postpone
        // this independent, absolute deadline while the driver refreshes a policy projection.
        let facts = if envelope
            .ceiling_at(self.sequenced_at)?
            .is_some_and(|at| now >= at)
        {
            TriggerFacts::default()
        } else {
            facts
        };
        if facts.target.is_some_and(|target| target != self.target)
            || facts.principal.is_some_and(|p| p != self.principal)
        {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        if facts.generation.is_some_and(|g| g != envelope.generation)
            || facts.at.is_some_and(|at| at > now)
        {
            return Err(Error::Unverifiable("trigger evidence is not current"));
        }
        if self.is_deleted() && self.global_burn {
            return Ok(CopyDecision {
                state: self.state,
                burn: BurnDecision::Keep,
                sender_outcome: None,
                stop_retries: true,
                refusal: None,
            });
        }
        let deleted = self.is_deleted();
        let mut burn =
            policy::evaluate(envelope, class, self.sequenced_at, now, facts, self.pending)?;
        if deleted
            && matches!(burn, BurnDecision::Delete(cause) | BurnDecision::Hide { cause, .. } if cause.scope() == policy::BurnScope::RecipientLocal)
        {
            burn = BurnDecision::Keep;
        }
        let mut sender_outcome = None;
        match burn {
            BurnDecision::Keep => {}
            BurnDecision::Hide { cause, .. } => self.hide(cause),
            BurnDecision::Delete(cause) => {
                self.pending = Some(cause);
                self.global_burn |= cause.scope() == policy::BurnScope::Global;
                if cause == BurnCause::Ceiling && !deleted {
                    sender_outcome = expiry_outcome(self.delivered, self.acknowledged);
                }
                self.state = if deleted {
                    self.state
                } else if self.delivered {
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
                && facts.active_read == Some((p.device, p.ordinal))
                && facts.read_attempts == p.ordinal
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

    pub fn acknowledge(
        &mut self,
        receipt: &rtk_proto::Signed<rtk_proto::Receipt>,
        devices: &crate::integrity::DeviceRoster,
    ) -> Result<(), Error> {
        recipient_receipt(
            receipt,
            rtk_proto::ReceiptKind::AcknowledgedByAgent,
            self.target,
            self.principal,
            devices,
        )?;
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
    receipts: Vec<rtk_proto::Signed<rtk_proto::Receipt>>,
    last_attempt: Option<Timestamp>,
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
            receipts: Default::default(),
            last_attempt: None,
        })
    }
    pub fn target(&self) -> MessageRef {
        self.target
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn facts(&self) -> TriggerFacts {
        TriggerFacts {
            target: Some(self.target),
            principal: Some(self.principal),
            at: self.last_attempt,
            read_attempts: self.attempts,
            active_read: self
                .owner
                .filter(|_| self.recorded)
                .map(|owner| (owner, self.attempts)),
            ..Default::default()
        }
    }
    /// The device that may fetch another component within this attempt.
    pub fn open_for(&self, device: DeviceId) -> bool {
        self.recorded && self.owner == Some(device)
    }

    /// The signed attempts in counter order, including views on sibling devices (§8.6).
    pub fn views(&self) -> &[rtk_proto::Signed<rtk_proto::Receipt>] {
        &self.receipts
    }
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
    pub fn consumed(&self) -> bool {
        self.attempts >= self.limit && !self.recorded
    }
    /// Whether an attempt is left and none waits for its acknowledgment.
    pub fn available(&self) -> bool {
        self.attempts < self.limit && !self.recorded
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
    /// Whether `receipt` was recorded already or is older than the last attempt, so that it can
    /// never count as the next one: its device has to sign another.
    pub fn overtook(&self, receipt: &rtk_proto::Signed<rtk_proto::Receipt>) -> Result<bool, Error> {
        Ok(self
            .last_attempt
            .is_some_and(|at| receipt.statement.observed_at() < at)
            || self.receipts.contains(receipt))
    }
    pub fn record_attempt(
        &mut self,
        signed: &rtk_proto::Signed<rtk_proto::Receipt>,
        devices: &crate::integrity::DeviceRoster,
    ) -> Result<DispatchPermit, Error> {
        let rtk_proto::Issuer::Device(device) = signed.statement.issuer() else {
            return Err(Error::Refused(Outcome::PolicyDenied));
        };
        let authority = crate::integrity::holder(devices, device, |key| signed.verify(key).is_ok())
            .ok_or(Error::Unverifiable("read signer unavailable"))?;
        let receipt = signed.verify(&authority.key)?;
        if receipt.kind() != rtk_proto::ReceiptKind::DispatchAttempted
            || receipt.subject() != &rtk_proto::ReceiptSubject::Message(self.target)
            || authority.principal != self.principal
            || self.overtook(signed)?
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if self.owner != Some(device) || self.recorded || self.attempts >= self.limit {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        self.receipts.push(signed.clone());
        self.last_attempt = Some(receipt.observed_at());
        self.attempts += 1;
        self.recorded = true;
        Ok(DispatchPermit {
            target: self.target,
            principal: self.principal,
            device,
            ordinal: self.attempts,
        })
    }
    pub fn acknowledge(
        &mut self,
        receipt: &rtk_proto::Signed<rtk_proto::Receipt>,
        devices: &crate::integrity::DeviceRoster,
    ) -> Result<bool, Error> {
        let device = recipient_receipt(
            receipt,
            rtk_proto::ReceiptKind::AcknowledgedByAgent,
            self.target,
            self.principal,
            devices,
        )?;
        if self
            .last_attempt
            .is_some_and(|at| receipt.statement.observed_at() < at)
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if !self.open_for(device) || receipt.statement.view().is_some_and(|n| n != self.attempts) {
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

fn recipient_receipt(
    signed: &rtk_proto::Signed<rtk_proto::Receipt>,
    kind: rtk_proto::ReceiptKind,
    target: MessageRef,
    principal: PrincipalId,
    devices: &crate::integrity::DeviceRoster,
) -> Result<DeviceId, Error> {
    let rtk_proto::Issuer::Device(device) = signed.statement.issuer() else {
        return Err(Error::Refused(Outcome::PolicyDenied));
    };
    let authority = crate::integrity::holder(devices, device, |key| signed.verify(key).is_ok())
        .ok_or(Error::Unverifiable("receipt device unavailable"))?;
    let receipt = signed.verify(&authority.key)?;
    if authority.principal != principal
        || (receipt.kind() != kind && !(kind.acknowledges() && receipt.kind().acknowledges()))
        || receipt.subject() != &rtk_proto::ReceiptSubject::Message(target)
    {
        return Err(Error::Refused(Outcome::PolicyDenied));
    }
    Ok(device)
}

/// What the sender learns at a recipient's ceiling (§8.3). Acknowledgment settles
/// the obligation even when the separate delivery report has yet to arrive.
pub fn expiry_outcome(delivered: bool, acknowledged: bool) -> Option<Outcome> {
    if acknowledged {
        None
    } else if delivered {
        Some(Outcome::ExpiredUnacknowledged)
    } else {
        Some(Outcome::ExpiredUndelivered)
    }
}
