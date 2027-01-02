//! Metadata-only, broker-signed audit chain (§9.3). Publish `signed_head` to KT witnesses;
//! the KT driver supplies its verified head when checking rollback or rewriting.
use crate::{Error, error::require};
use rtk_crypto::{KeyClass, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{BrokerId, DedupKey, JournalEntry, JournalHead, Scope, Signed, Statement};
use rtk_types::{
    DeviceId, Generation, LinkId, MessageRef, PrincipalId, RegistrationId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditKind {
    Sent,
    Delivered,
    Burned,
    RoleChanged,
    GrantIssued,
    WakeDenied,
    Declassified,
    DeviceAdded,
    ControllerSetChanged,
    Recovery,
    Revocation,
    LinkCreated,
    LinkRevoked,
    WebhookRegistered,
    WebhookRemoved,
    BridgeAttached,
    BridgeDetached,
    NotifyRegistered,
    NotifyRemoved,
    SpaceListed,
    SpaceUnlisted,
    JoinRequestDecided,
    PolicyChanged,
    ProbationStarted,
    ProbationEnded,
}
impl AuditKind {
    pub const ALL: [Self; 25] = [
        Self::Sent,
        Self::Delivered,
        Self::Burned,
        Self::RoleChanged,
        Self::GrantIssued,
        Self::WakeDenied,
        Self::Declassified,
        Self::DeviceAdded,
        Self::ControllerSetChanged,
        Self::Recovery,
        Self::Revocation,
        Self::LinkCreated,
        Self::LinkRevoked,
        Self::WebhookRegistered,
        Self::WebhookRemoved,
        Self::BridgeAttached,
        Self::BridgeDetached,
        Self::NotifyRegistered,
        Self::NotifyRemoved,
        Self::SpaceListed,
        Self::SpaceUnlisted,
        Self::JoinRequestDecided,
        Self::PolicyChanged,
        Self::ProbationStarted,
        Self::ProbationEnded,
    ];
}

/// No arbitrary payload, plaintext hash, URL, credential, or secret value field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditSubject {
    Message(MessageRef),
    Principal(PrincipalId),
    Device(DeviceId),
    Space(SpaceId),
    Link(LinkId),
    Registration(RegistrationId),
    Policy(Generation),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub kind: AuditKind,
    pub subject: AuditSubject,
    pub actor: Option<DeviceId>,
    pub at: Timestamp,
    /// The space has moved since. The server of that time left this out of the log, and a later one
    /// added it from the journals and the messages, under its own key (§18.4).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recorded_after_move: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub broker: BrokerId,
    pub entry: JournalEntry,
}
impl Statement for AuditRecord {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.audit-record", KeyClass::Broker)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHead {
    pub broker: BrokerId,
    pub head: JournalHead,
}
impl Statement for AuditHead {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.audit-head", KeyClass::Broker)
    }
}

#[derive(Clone, Debug)]
pub struct AuditLog {
    head: JournalHead,
}
impl AuditLog {
    pub fn new(scope: Scope) -> Self {
        Self {
            head: JournalHead::genesis(scope),
        }
    }
    /// Resume a previously verified, durably stored local head, never a remote claim.
    pub fn from_head(head: JournalHead) -> Self {
        Self { head }
    }
    pub fn head(&self) -> JournalHead {
        self.head
    }
    /// Return a candidate record. Commit it durably, then use `apply`; failed signing or
    /// persistence cannot advance this pure machine's head.
    pub fn prepare(
        &self,
        event: AuditEvent,
        generation: Generation,
        key: &SigningKey,
    ) -> Result<Signed<AuditRecord>, Error> {
        if generation < self.head.generation {
            return Err(Error::Refused(rtk_types::Outcome::Fenced));
        }
        let bytes = rtk_codec::to_vec(&event)?;
        let dedup = DedupKey(rtk_proto::tagged_digest(
            "ratatoskr.audit-event",
            &(self.head, generation, &event),
        )?);
        let entry = JournalEntry::after(&self.head, generation, dedup, bytes)?;
        Ok(Signed::sign(
            AuditRecord {
                broker: BrokerId::from_key(&key.verifying_key()),
                entry,
            },
            key,
        )?)
    }
    pub fn apply(
        &mut self,
        signed: &Signed<AuditRecord>,
        broker: &VerifyingKey,
    ) -> Result<AuditEvent, Error> {
        let record = signed.verify(broker)?;
        require(
            record.broker == BrokerId::from_key(broker),
            "audit broker mismatch",
        )?;
        let next = rtk_proto::verify_chain(&self.head, std::slice::from_ref(&record.entry))
            .map_err(|_| Error::Contradicted("audit gap or rewrite"))?;
        let event: AuditEvent =
            rtk_codec::from_slice_with_limits(record.entry.body(), crate::DECODE_LIMITS)?;
        self.head = next;
        Ok(event)
    }
    pub fn signed_head(&self, key: &SigningKey) -> Result<Signed<AuditHead>, Error> {
        Ok(Signed::sign(
            AuditHead {
                broker: BrokerId::from_key(&key.verifying_key()),
                head: self.head,
            },
            key,
        )?)
    }
    /// Verify the signed suffix from a KT-verified observation to this local head. The KT
    /// driver owns witness signatures; callers read the suffix at the observation's position.
    pub fn check_witnessed_head(
        &self,
        witnessed: &JournalHead,
        suffix: &[Signed<AuditRecord>],
        broker: &VerifyingKey,
    ) -> Result<(), Error> {
        if witnessed.scope != self.head.scope {
            return Err(Error::Invalid("audit witness scope"));
        }
        if witnessed.position > self.head.position {
            return Err(Error::Unverifiable("audit behind witness"));
        }
        let mut replay = Self::from_head(*witnessed);
        for record in suffix {
            replay.apply(record, broker)?;
        }
        if replay.head.position < self.head.position {
            return Err(Error::Unverifiable("audit witness suffix missing"));
        }
        require(replay.head == self.head, "audit witness mismatch")
    }
}

pub fn decode_record(bytes: &[u8]) -> Result<Signed<AuditRecord>, Error> {
    Ok(rtk_codec::from_slice_with_limits(
        bytes,
        crate::DECODE_LIMITS,
    )?)
}
