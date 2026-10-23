//! The broker's domain frames and the records it keeps in each space's log.
//!
//! Core frames (session, send, deliver, receipts, denial, cursor, attempts, refusals) are
//! `rtk-proto`'s. The frames here are the broker's own message-plane operations, routed by
//! `(capability, op)` like every frame (architecture §4.3). They travel under the
//! mandatory-security capabilities every peer supports: space, membership, notice, push and
//! directory frames under `core.signature-binding` (they are sequenced message frames), and
//! authority submissions under `journal.authority.first`.
//!
//! # Space log records
//!
//! The space log stores exactly one record per sequenced item (store-once fan-out, §15.1):
//!
//! - [`LogRecord::Message`]: the sender-signed header and MLS ciphertext, with the sequencing
//!   time, the MLS epoch, and the wake level the broker granted each woken principal; in a
//!   transparent space, the post's text and its franking opening instead of ciphertext;
//! - [`LogRecord::Commit`]: an MLS commit with the broker-visible roster delta (the added
//!   devices' certificates and the removed device IDs) and the Welcome for the added devices;
//! - [`LogRecord::Notice`]: an authority event the space's members must see in order (a policy
//!   generation, a burn, a join request), with the authority-journal position it came from.
//!
//! A record holds only host-visible metadata (§3.3) and ciphertext. Delivery annotations and the
//! `accepted-by-broker` receipt are re-derived from a record deterministically (Ed25519 signing
//! is deterministic), so a catch-up read, a deduplicated send and the live fan-out all carry
//! byte-identical annotations.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{BrokerFrankingKey, ContentCommitment, FrankingContext, SigningKey, broker_tag};
use rtk_proto::{
    Audience, BrokerId, BurnNotice, BurnRequest, DeliveryAnnotation, DeviceCertificate, FrameBody,
    Issuer, Receipt, ReceiptKind, ReceiptSubject, RevocationId, RevocationTarget, Signed,
    SignedAnnotation, SignedHeader, caps, tagged_digest,
};
use rtk_types::{
    DeviceId, Generation, HeaderDigest, MessageRef, OrgId, Outcome, PrincipalId, Seq, SpaceId,
    Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::policy::SpacePolicy;

/// The broker's operation names.
pub mod ops {
    /// [`SpaceCreate`](super::SpaceCreate).
    pub const SPACE_CREATE: &str = "space.create";
    /// [`SpaceCreated`](super::SpaceCreated).
    pub const SPACE_CREATED: &str = "space.created";
    /// [`MembershipCommit`](super::MembershipCommit).
    pub const COMMIT: &str = "space.commit";
    /// [`WelcomeDeliver`](super::WelcomeDeliver).
    pub const WELCOME: &str = "space.welcome";
    /// [`NoticeDeliver`](super::NoticeDeliver).
    pub const NOTICE: &str = "space.notice";
    /// [`PolicyChange`](super::PolicyChange).
    pub const POLICY: &str = "space.policy";
    /// [`JoinRequestSubmit`](super::JoinRequestSubmit).
    pub const JOIN_REQUEST: &str = "space.join-request";
    /// [`JoinCardRead`](super::JoinCardRead).
    pub const JOIN_CARD: &str = "space.join-card";
    /// [`BridgeHandoffSubmit`](super::BridgeHandoffSubmit).
    pub const BRIDGE_HANDOFF: &str = "space.bridge-handoff";
    /// [`BridgeHandoffRead`](super::BridgeHandoffRead).
    pub const BRIDGE_HANDOFF_READ: &str = "space.bridge-handoff-read";
    /// [`BridgeHandoffs`](super::BridgeHandoffs).
    pub const BRIDGE_HANDOFFS: &str = "space.bridge-handoffs";
    /// [`Accepted`](super::Accepted).
    pub const ACCEPTED: &str = "accepted";
    /// [`BurnSubmit`](super::BurnSubmit).
    pub const BURN: &str = "authority.burn";
    /// [`RevokeSubmit`](super::RevokeSubmit).
    pub const REVOKE: &str = "authority.revoke";
    /// [`PrincipalStatusSubmit`](super::PrincipalStatusSubmit).
    pub const PRINCIPAL_STATUS: &str = "authority.principal-status";
    /// [`ConsentFilterSubmit`](super::ConsentFilterSubmit).
    pub const CONSENT_FILTER: &str = "authority.consent-filter";
    /// [`AuthorityAck`](super::AuthorityAck).
    pub const AUTHORITY_ACK: &str = "authority.ack";
    /// [`PushRegister`](super::PushRegister).
    pub const PUSH_REGISTER: &str = "push.register";
    /// [`CardPublish`](super::CardPublish).
    pub const CARD_PUBLISH: &str = "authority.card-publish";
    /// [`CardUnlist`](super::CardUnlist).
    pub const CARD_UNLIST: &str = "authority.card-unlist";
    /// [`CardAck`](super::CardAck).
    pub const CARD_ACK: &str = "authority.card-ack";
    /// [`ChildSend`](super::ChildSend).
    pub const SEND_CHILD: &str = "send.child";
    /// [`TransparentPost`](super::TransparentPost).
    pub const POST: &str = "space.post";
    /// [`PostDeliver`](super::PostDeliver).
    pub const POST_DELIVER: &str = "space.post-deliver";
    /// [`BlobPut`](crate::blob::BlobPut).
    pub const BLOB_PUT: &str = "blob.put";
    /// [`BlobSeal`](crate::blob::BlobSeal).
    pub const BLOB_SEAL: &str = "blob.seal";
    /// [`BlobGet`](crate::blob::BlobGet).
    pub const BLOB_GET: &str = "blob.get";
    /// [`BlobChunk`](crate::blob::BlobChunk).
    pub const BLOB_CHUNK: &str = "blob.chunk";
    /// [`BlobDelete`](crate::blob::BlobDelete).
    pub const BLOB_DELETE: &str = "blob.delete";
    pub const NOTIFY_DECLARE: &str = "authority.notify-declare";
    pub const NOTIFY_REMOVE: &str = "authority.notify-remove";
    pub const NOTIFY_GET: &str = "authority.notify-get";
    pub const NOTIFY_STATUS: &str = "authority.notify-status";
    pub const NOTIFY_REMOVED: &str = "authority.notify-removed";
    pub const BRIDGE_DECLARE: &str = "authority.bridge-declare";
    pub const BRIDGE_REMOVE: &str = "authority.bridge-remove";
    pub const BRIDGE_GET: &str = "authority.bridge-get";
    pub const BRIDGE_STATUS: &str = "authority.bridge-status";
    pub const BRIDGE_REMOVED: &str = "authority.bridge-removed";
    pub const APPROVAL_CONSUMPTION: &str = "approval.consumption";
    pub const APPROVAL_CONSUMPTION_STATUS: &str = "approval.consumption-status";
    pub const AUTHORITY_HEADS: &str = "authority.heads";
    pub const PRINCIPAL_AUTHORITY_HEADS: &str = "authority.principal-heads";
    pub const LINK_DIAGNOSTIC: &str = "authority.link-diagnostic";
    pub const LINK_DIAGNOSTIC_RESULT: &str = "authority.link-diagnostic-result";
    pub const AUTHORITY_HEADS_RESULT: &str = "authority.heads-result";
    pub const APPROVED_BUDGET_SETTLE: &str = "budget.settle-approved";
    pub const BUDGET_SETTLE: &str = "budget.settle";
    pub const BUDGET_SETTLED: &str = "budget.settled";
}

/// The capability authority submissions travel under.
pub const AUTHORITY_CAP: &str = "journal.authority.first";

/// Create a space; the sending device becomes its first member (§6.1). The space ID is the
/// creator's 128-bit random choice; the policy is the creator's starting policy (Sealed and
/// Private by default).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCreate {
    /// The space (the MLS group ID).
    pub space: SpaceId,
    /// The MLS epoch the creator's group starts at.
    pub epoch: u64,
    /// The starting policy (generation 1).
    pub policy: SpacePolicy,
}

/// The space exists; the creator may send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceCreated {
    /// The space.
    pub space: SpaceId,
    /// The sequencer generation now sequencing it.
    pub generation: Generation,
}

/// A sequenced MLS commit with its broker-visible roster delta (§6.11, §19): the broker orders
/// commits (one per epoch), learns which devices joined and left, and routes the Welcome to the
/// added devices. Admission itself is validated by every endpoint (§4.3), never by the broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipCommit {
    /// The sending device's durable MLS state generation.
    #[serde(default)]
    pub device_generation: u64,
    /// The sender-signed header (`op_class: membership`).
    pub header: SignedHeader,
    /// The MLS commit; its AAD is the signed header.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// The device certificates of the devices the commit adds.
    pub adds: Vec<Signed<DeviceCertificate>>,
    /// The devices the commit removes.
    pub removes: Vec<DeviceId>,
    /// The Welcome for the added devices (required exactly when devices are added).
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
}

/// An MLS Welcome delivered to an added device, with the commit's annotation and header.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeDeliver {
    /// The broker's annotation of the commit.
    pub annotation: SignedAnnotation,
    /// The commit's sender-signed header.
    pub header: SignedHeader,
    /// The Welcome (HPKE-encrypted to the invitee's KeyPackage).
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
}

/// An authority event delivered to a space's members in sequence order.
#[derive(Clone, Debug)]
pub struct NoticeDeliver {
    pub(crate) legacy_encoding: bool,
    /// The broker's annotation; its `header_digest` is the notice's digest.
    pub annotation: SignedAnnotation,
    /// The notice.
    pub notice: Notice,
    /// Checkable burn authorization and the target's sequencing evidence (§8.6).
    pub burn_proof: Option<Box<(Signed<rtk_proto::Tombstone>, SignedAnnotation)>>,
}

impl PartialEq for NoticeDeliver {
    fn eq(&self, other: &Self) -> bool {
        self.annotation == other.annotation
            && self.notice == other.notice
            && self.burn_proof == other.burn_proof
    }
}

impl Eq for NoticeDeliver {}

impl NoticeDeliver {
    /// Construct a notice in the proof-capable wire schema (§8.5–§8.6).
    pub fn new(
        annotation: SignedAnnotation,
        notice: Notice,
        burn_proof: Option<Box<(Signed<rtk_proto::Tombstone>, SignedAnnotation)>>,
    ) -> Self {
        Self {
            annotation,
            notice,
            burn_proof,
            legacy_encoding: false,
        }
    }
}

// Legacy records keep their original schema; new records use the extended schema.
// This also preserves RCE's decode/re-encode equality for old persisted bytes (§4.2).
impl Serialize for NoticeDeliver {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let legacy = self.legacy_encoding && self.burn_proof.is_none();
        let mut fields = match legacy {
            true => serializer.serialize_struct("NoticeDeliverV1", 2)?,
            false => serializer.serialize_struct("NoticeDeliverV2", 3)?,
        };
        fields.serialize_field("annotation", &self.annotation)?;
        fields.serialize_field("notice", &self.notice)?;
        if !legacy {
            fields.serialize_field("burn_proof", &self.burn_proof)?;
        }
        fields.end()
    }
}

// Accept exactly the pre-proof and proof-carrying schemas (architecture §4.2).
// RCE's map decoder still enforces canonical ordering, unique keys and size limits.
impl<'de> Deserialize<'de> for NoticeDeliver {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = NoticeDeliver;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("NoticeDeliver with or without burn_proof")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut annotation = None;
                let mut notice = None;
                let mut burn_proof = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "annotation" => annotation = Some(map.next_value()?),
                        "notice" => notice = Some(map.next_value()?),
                        "burn_proof" => burn_proof = Some(map.next_value()?),
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                &key,
                                &["annotation", "notice", "burn_proof"],
                            ));
                        }
                    }
                }
                Ok(NoticeDeliver {
                    legacy_encoding: burn_proof.is_none(),
                    annotation: annotation
                        .ok_or_else(|| serde::de::Error::missing_field("annotation"))?,
                    notice: notice.ok_or_else(|| serde::de::Error::missing_field("notice"))?,
                    burn_proof: burn_proof.unwrap_or(None),
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// What a notice tells members.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Notice {
    /// Floor state and its policy generation (§6.6), without changing old policy layouts.
    Floor {
        policy: Box<SpacePolicy>,
        floor: Option<rtk_delivery::FloorControl>,
    },
    /// An operator force-closed a request; members retain its unfinished-work report (§14.4).
    RequestForceClosed {
        operator: PrincipalId,
        report: rtk_delivery::ForceCloseRecord,
    },
    /// A monetary reservation settled in this space's order (§14.3).
    BudgetSettled {
        request: rtk_types::RequestId,
        ledger: String,
        settlement: crate::budget::Settlement,
    },
    /// A new policy generation is in force from this position (role changes, visibility,
    /// listing; §12.2, §13.9).
    Policy(Box<SpacePolicy>),
    /// A message burned (§8.5); in catch-up, notices are delivered before the messages after
    /// the cursor (§15.2).
    Burn(BurnNotice),
    /// A join request for the space's admission airlock (§13.9): the requester and its sealed
    /// request, never injected as an instruction.
    JoinRequest {
        /// Who asked.
        requester: PrincipalId,
        /// Stable request identity used by the admission airlock.
        request: rtk_types::RequestId,
        /// The request, sealed to the space's admission key.
        #[serde(with = "serde_bytes")]
        sealed: Vec<u8>,
    },
}

impl Notice {
    /// The digest a notice's annotation names in place of a header digest.
    pub fn digest(&self) -> BrokerResult<HeaderDigest> {
        Ok(HeaderDigest::from_bytes(tagged_digest(
            "ratatoskr.broker.notice",
            self,
        )?))
    }

    /// Notices delivered first in catch-up (burns and policy changes, §15.2).
    pub fn is_authority(&self) -> bool {
        matches!(
            self,
            Notice::Policy(_) | Notice::Floor { .. } | Notice::Burn(_)
        )
    }
}

/// Change the space's broker-enforced policy (a new policy generation, journal-first).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyChange {
    /// The space.
    pub space: SpaceId,
    /// The new policy, at the current generation plus one.
    pub policy: SpacePolicy,
}

/// Settle the caller's reservation using provider usage, or retain its maximum on ambiguity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSettle {
    pub space: SpaceId,
    pub ledger: String,
    pub request: rtk_types::RequestId,
    pub settlement: crate::budget::Settlement,
    pub idempotency_key: rtk_proto::IdempotencyKey,
}

/// Commit an E1 ledger settlement together with the endpoint-verified approval digests.
/// Approvals satisfy an additional requirement; the caller still needs its spending right
/// and ownership of the reservation. Consumption and settlement have one durable journal append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedBudgetSettle {
    pub operation: BudgetSettle,
    pub approvals: std::collections::BTreeSet<rtk_proto::ApprovalDigest>,
}

/// The durable settlement and the slice's resulting totals in ledger units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSettled {
    pub seq: Seq,
    pub reserved: u64,
    pub settled: u64,
    pub disputed: u64,
    pub deduplicated: bool,
}

/// A join request into a Listed or Unlisted space (§13.9), sealed to the admission key.
fn zero_request_id() -> rtk_types::RequestId {
    rtk_types::RequestId::from_bytes([0; 16])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequestSubmit {
    /// The space.
    pub space: SpaceId,
    /// The sealed request.
    #[serde(with = "serde_bytes")]
    pub sealed: Vec<u8>,
    /// Stable request identity.  A nonempty `response` is an approver-to-requester handoff;
    /// an empty `sealed` body polls for a response.
    #[serde(default = "zero_request_id")]
    pub request: rtk_types::RequestId,
    /// Optional response handoff, carried only over the authenticated broker session.
    #[serde(default, with = "serde_bytes")]
    pub response: Option<Vec<u8>>,
    /// Recipient principal for an approver's response; absent for requester polls.
    #[serde(default)]
    pub recipient: Option<rtk_types::PrincipalId>,
}

/// Read the signed public admission card for a deliberately Listed space (§13.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCardRead {
    pub space: SpaceId,
}

/// A sequenced parent request's proof, from the broker that sequenced it: its broker-signed
/// annotation and its sender-signed header (§6.4: ancestry across brokers is checked against a
/// signed receipt).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentProof {
    /// The parent's delivery annotation, signed by its sequencer.
    pub annotation: SignedAnnotation,
    /// The parent's header.
    pub header: SignedHeader,
}

/// A child request whose parent another broker sequenced, with the parent's proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSend {
    /// The child request.
    pub message: rtk_proto::SendMessage,
    /// Its parent's proof.
    pub parent: ParentProof,
}

/// A post into a transparent space (§6.2: broker-readable): the sender-signed header with the
/// text in the clear and the franking key that opens the header's content commitment over it
/// (§9.4), so the broker can check that the text is what the sender committed to. Sequenced like
/// any message; refused in a sealed space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransparentPost {
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The text.
    pub text: String,
    /// The franking key opening the header's content commitment.
    pub franking_key: [u8; 32],
}

/// A transparent post delivered to a member, with the broker's annotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostDeliver {
    /// The broker's annotation.
    pub annotation: SignedAnnotation,
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The text.
    pub text: String,
    /// The franking key opening the header's content commitment.
    pub franking_key: [u8; 32],
}

/// A generic acknowledgment of a request with no other result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accepted {
    /// The position the request was sequenced at, when it was.
    pub seq: Option<Seq>,
    /// Optional bounded join handoff returned by a poll.
    #[serde(default, with = "serde_bytes")]
    pub data: Option<Vec<u8>>,
}

/// An explicit burn by a holder of `burn` (§8.4): the signed request names the message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnSubmit {
    /// The requester's signed request.
    pub request: Signed<BurnRequest>,
}

/// A revocation submitted by a device of the revoked principal (§4.7).
///
/// The request is the authority event's whole content, so a retry of the same request (the
/// same ID and request time) is the same event: the journal answers it with the earlier
/// result instead of appending it twice (§19).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSubmit {
    /// The revocation's ID.
    pub id: RevocationId,
    /// What it revokes.
    pub target: RevocationTarget,
    /// A declared compromise time, if any.
    pub compromised_since: Option<Timestamp>,
    /// When the requester asked; within the broker's replay window of its own clock.
    pub requested_at: Timestamp,
}

/// Enrollment status certified by the principal's identity authority (§13.3, §13.5).
/// An enrollment-link issuer records `probationary = true` before releasing the credential;
/// only a later authority-signed version may end that probation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalStatus {
    /// The principal whose enrollment this describes.
    pub principal: PrincipalId,
    /// Its issuing org.
    pub org: OrgId,
    /// Monotonically increasing status version, starting at one.
    pub version: u64,
    /// Whether principal-level probation is in force.
    pub probationary: bool,
    /// Authority issuance time.
    pub issued_at: Timestamp,
}

impl rtk_proto::Statement for PrincipalStatus {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.principal-status",
            rtk_crypto::KeyClass::IdentityAuthority,
        )
    }
}

/// Authority-signed enrollment status, transportable through any authenticated session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalStatusSubmit {
    /// The issuer's signed status, also the complete journal replay input.
    pub status: Signed<PrincipalStatus>,
}

/// A principal's broker-enforced consent filter (§12.9): the opted-in coarse rules, published
/// as a manifest projection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentFilterSubmit {
    /// The filter's version; each change is the previous version plus one.
    pub version: u64,
    /// The opted-in projection.
    pub projection: rtk_proto::BrokerConsentFilter,
}

/// Publish or update the caller's own directory card (§13.1). The first publication lists the
/// principal: a visibility change committed journal-first (§13.9). Later publications update
/// the card; a change of its declared availability is accepted at most once an hour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPublish {
    /// The card, signed by the caller's device, its subject the caller's principal.
    pub card: Signed<rtk_proto::Card>,
}

/// Unlist the caller's principal: its card leaves the directory for future searches (§13.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardUnlist {
    /// The card version unlisted (the latest published).
    pub version: u64,
}

/// A card publication or unlisting took effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardAck {
    /// The card version now in force (for an unlisting, the version removed).
    pub version: u64,
    /// The authority-journal position of the visibility change, when there was one.
    pub position: Option<u64>,
}

/// The authority event committed: durable in the independent authority journal and applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAck {
    /// The journal position it committed at.
    pub position: u64,
    /// Whether it had already committed (a retry with the same deduplication key).
    pub deduplicated: bool,
}

/// A push platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PushPlatform {
    /// Apple Push Notification service.
    Apns,
    /// Firebase Cloud Messaging.
    Fcm,
}

/// Register this device's push token, for content-free pings while it is offline (§5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegister {
    /// The platform.
    pub platform: PushPlatform,
    /// The platform's device token.
    #[serde(with = "serde_bytes")]
    pub token: Vec<u8>,
}

macro_rules! frame_body {
    ($ty:ty, $cap:expr, $op:expr) => {
        impl FrameBody for $ty {
            const CAP: &'static str = $cap;
            const OP: &'static str = $op;
        }
    };
}

frame_body!(SpaceCreate, caps::SIGNATURE_BINDING, ops::SPACE_CREATE);
frame_body!(SpaceCreated, caps::SIGNATURE_BINDING, ops::SPACE_CREATED);
frame_body!(MembershipCommit, caps::SIGNATURE_BINDING, ops::COMMIT);
frame_body!(WelcomeDeliver, caps::SIGNATURE_BINDING, ops::WELCOME);
frame_body!(NoticeDeliver, caps::SIGNATURE_BINDING, ops::NOTICE);
frame_body!(PolicyChange, caps::SIGNATURE_BINDING, ops::POLICY);
frame_body!(BudgetSettle, caps::SIGNATURE_BINDING, ops::BUDGET_SETTLE);
frame_body!(
    ApprovedBudgetSettle,
    caps::SIGNATURE_BINDING,
    ops::APPROVED_BUDGET_SETTLE
);
frame_body!(BudgetSettled, caps::SIGNATURE_BINDING, ops::BUDGET_SETTLED);
frame_body!(
    JoinRequestSubmit,
    caps::SIGNATURE_BINDING,
    ops::JOIN_REQUEST
);
frame_body!(Accepted, caps::SIGNATURE_BINDING, ops::ACCEPTED);
/// The admission handoff of a bridge attachment (PRD §17.6, §4.3). The bridge endpoint is not
/// yet a member, so the signed invitation and the bridge's signed offer cross the broker as
/// opaque bytes: the registrant writes the invitation for the bridge it declared, the bridge
/// writes its offer, and neither can read the other's slot except as the addressee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHandoffSubmit {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
    /// The registrant's invitation; `recipient` names the bridge principal.
    #[serde(default, with = "serde_bytes")]
    pub invitation: Option<Vec<u8>>,
    /// The bridge's offer in answer to the invitation.
    #[serde(default, with = "serde_bytes")]
    pub offer: Option<Vec<u8>>,
    /// The registrant's Welcome for the admitted bridge device.
    #[serde(default, with = "serde_bytes")]
    pub welcome: Option<Vec<u8>>,
    #[serde(default)]
    pub recipient: Option<PrincipalId>,
}
/// Read the handoffs addressed to the caller in one space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHandoffRead {
    pub space: SpaceId,
}
/// Invitations and Welcomes awaiting the caller as the bridge, and offers awaiting the caller
/// as the registrant.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHandoffs {
    pub invitations: Vec<(rtk_types::RegistrationId, serde_bytes::ByteBuf)>,
    pub offers: Vec<(rtk_types::RegistrationId, serde_bytes::ByteBuf)>,
    pub welcomes: Vec<(rtk_types::RegistrationId, serde_bytes::ByteBuf)>,
}
frame_body!(
    BridgeHandoffSubmit,
    caps::SIGNATURE_BINDING,
    ops::BRIDGE_HANDOFF
);
frame_body!(
    BridgeHandoffRead,
    caps::SIGNATURE_BINDING,
    ops::BRIDGE_HANDOFF_READ
);
frame_body!(
    BridgeHandoffs,
    caps::SIGNATURE_BINDING,
    ops::BRIDGE_HANDOFFS
);
frame_body!(JoinCardRead, caps::SIGNATURE_BINDING, ops::JOIN_CARD);
frame_body!(TransparentPost, caps::SIGNATURE_BINDING, ops::POST);
frame_body!(ChildSend, caps::SIGNATURE_BINDING, ops::SEND_CHILD);
frame_body!(PostDeliver, caps::SIGNATURE_BINDING, ops::POST_DELIVER);
frame_body!(PushRegister, caps::SIGNATURE_BINDING, ops::PUSH_REGISTER);
/// Bind the authenticated recipient to its notify registration before publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyDeclare {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
/// Remove only a registration owned by the authenticated recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRemove {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
frame_body!(NotifyDeclare, AUTHORITY_CAP, ops::NOTIFY_DECLARE);
frame_body!(NotifyRemove, AUTHORITY_CAP, ops::NOTIFY_REMOVE);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyGet {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyStatus {
    pub removed: bool,
}
frame_body!(NotifyGet, AUTHORITY_CAP, ops::NOTIFY_GET);
frame_body!(NotifyStatus, AUTHORITY_CAP, ops::NOTIFY_STATUS);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRemoved {
    pub head: rtk_proto::JournalHead,
}
frame_body!(NotifyRemoved, AUTHORITY_CAP, ops::NOTIFY_REMOVED);
/// Record a mirror or relay-sealed bridge attachment in the authority journal (PRD §17.6, §19).
/// Only a holder of `bridge:attach` declares one; the broker never sees the attachment's content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeDeclare {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
/// Detach: an authority event committed before any further post may be made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeRemove {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
/// A member's read of an attachment's journaled state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeGet {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatus {
    pub registrant: PrincipalId,
    pub removed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeRemoved {
    pub head: rtk_proto::JournalHead,
}
frame_body!(BridgeDeclare, AUTHORITY_CAP, ops::BRIDGE_DECLARE);
frame_body!(BridgeRemove, AUTHORITY_CAP, ops::BRIDGE_REMOVE);
frame_body!(BridgeGet, AUTHORITY_CAP, ops::BRIDGE_GET);
frame_body!(BridgeStatus, AUTHORITY_CAP, ops::BRIDGE_STATUS);
frame_body!(BridgeRemoved, AUTHORITY_CAP, ops::BRIDGE_REMOVED);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityHeadsRead {
    pub space: SpaceId,
    pub after: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityHeads {
    pub heads: Vec<rtk_proto::JournalHead>,
    pub events: Vec<(rtk_proto::JournalHead, rtk_proto::AuthorityEvent)>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalAuthorityHeadsRead {
    pub principal: PrincipalId,
    pub after: u64,
}
frame_body!(
    PrincipalAuthorityHeadsRead,
    AUTHORITY_CAP,
    ops::PRINCIPAL_AUTHORITY_HEADS
);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDiagnosticRead {
    pub space: SpaceId,
    pub link: rtk_types::LinkId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDiagnostic {
    pub declaration: Vec<u8>,
    pub revoked: bool,
    pub fetches: u64,
    pub redemptions: u64,
    pub ip_classes: Vec<(String, u64)>,
}
frame_body!(LinkDiagnosticRead, AUTHORITY_CAP, ops::LINK_DIAGNOSTIC);
frame_body!(LinkDiagnostic, AUTHORITY_CAP, ops::LINK_DIAGNOSTIC_RESULT);
frame_body!(AuthorityHeadsRead, AUTHORITY_CAP, ops::AUTHORITY_HEADS);
frame_body!(AuthorityHeads, AUTHORITY_CAP, ops::AUTHORITY_HEADS_RESULT);
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalConsumptionQuery {
    pub space: SpaceId,
    pub approval: rtk_proto::ApprovalDigest,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalConsumptionStatus {
    pub consumed: bool,
}
frame_body!(
    ApprovalConsumptionQuery,
    caps::EVIDENCE_JOURNAL,
    ops::APPROVAL_CONSUMPTION
);
frame_body!(
    ApprovalConsumptionStatus,
    caps::EVIDENCE_JOURNAL,
    ops::APPROVAL_CONSUMPTION_STATUS
);
frame_body!(BurnSubmit, AUTHORITY_CAP, ops::BURN);
frame_body!(RevokeSubmit, AUTHORITY_CAP, ops::REVOKE);
frame_body!(PrincipalStatusSubmit, AUTHORITY_CAP, ops::PRINCIPAL_STATUS);
frame_body!(ConsentFilterSubmit, AUTHORITY_CAP, ops::CONSENT_FILTER);
frame_body!(AuthorityAck, AUTHORITY_CAP, ops::AUTHORITY_ACK);
frame_body!(CardPublish, AUTHORITY_CAP, ops::CARD_PUBLISH);
frame_body!(CardUnlist, AUTHORITY_CAP, ops::CARD_UNLIST);
frame_body!(CardAck, AUTHORITY_CAP, ops::CARD_ACK);

/// A pinned org: its root and the identity-authority key certificates principals' credentials
/// are verified with. Configured as RCE files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    /// The org.
    pub org: OrgId,
    /// The pinned root key.
    pub root: rtk_crypto::VerifyingKey,
    /// Its identity-authority key certificates.
    pub authorities: Vec<rtk_identity::IdentityAuthorityKeyCertificate>,
    /// Optional root-signed binding of this org to its handle namespace (F4).
    pub namespace: Option<Signed<rtk_identity::OrgNamespace>>,
    /// Whether the org is untrusted: its principals are probationary (§13.3).
    pub probationary: bool,
}

/// One record of a space log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogRecord {
    /// An application message.
    Message(MessageRecord),
    /// An MLS commit with its roster delta.
    Commit(CommitRecord),
    /// An authority notice.
    Notice(NoticeRecord),
}

/// A sequenced application message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageRecord {
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The MLS ciphertext.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// When the broker sequenced it.
    pub accepted_at: Timestamp,
    /// Its MLS epoch.
    pub epoch: u64,
    /// The wake level granted to each woken principal (absent: `none`).
    pub grants: BTreeMap<PrincipalId, WakeLevel>,
    /// The wake outcome reported to the sender, when a wake was reduced.
    pub wake: Option<Outcome>,
    /// A transparent post's text and franking key (its `mls` is then empty).
    pub post: Option<(String, [u8; 32])>,
}

/// A sequenced MLS commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The MLS commit.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// When the broker sequenced it.
    pub accepted_at: Timestamp,
    /// The epoch the commit was framed in; the space moves to the next one.
    pub epoch: u64,
    /// The added devices.
    pub adds: Vec<Signed<DeviceCertificate>>,
    /// The removed devices.
    pub removes: Vec<DeviceId>,
    /// The Welcome for the added devices.
    #[serde(with = "serde_bytes")]
    pub welcome: Vec<u8>,
}

/// A sequenced authority notice.
#[derive(Clone, Debug)]
pub struct NoticeRecord {
    pub(crate) legacy_encoding: bool,
    /// When the broker sequenced it.
    pub accepted_at: Timestamp,
    /// The space's epoch then.
    pub epoch: u64,
    /// The notice.
    pub notice: Notice,
    /// Retained with a burn so live delivery and catch-up carry the same evidence (§8.6).
    pub burn_proof: Option<Box<(Signed<rtk_proto::Tombstone>, SignedAnnotation)>>,
}

impl PartialEq for NoticeRecord {
    fn eq(&self, other: &Self) -> bool {
        self.accepted_at == other.accepted_at
            && self.epoch == other.epoch
            && self.notice == other.notice
            && self.burn_proof == other.burn_proof
    }
}

impl Eq for NoticeRecord {}

// Legacy records keep their original schema; new records use the extended schema.
// This also preserves RCE's decode/re-encode equality for old persisted bytes (§4.2).
impl Serialize for NoticeRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let legacy = self.legacy_encoding && self.burn_proof.is_none();
        let mut fields = match legacy {
            true => serializer.serialize_struct("NoticeRecordV1", 3)?,
            false => serializer.serialize_struct("NoticeRecordV2", 4)?,
        };
        fields.serialize_field("accepted_at", &self.accepted_at)?;
        fields.serialize_field("epoch", &self.epoch)?;
        fields.serialize_field("notice", &self.notice)?;
        if !legacy {
            fields.serialize_field("burn_proof", &self.burn_proof)?;
        }
        fields.end()
    }
}

// Accept exactly the pre-proof and proof-carrying schemas (architecture §4.2).
// RCE's map decoder still enforces canonical ordering, unique keys and size limits.
impl<'de> Deserialize<'de> for NoticeRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = NoticeRecord;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("NoticeRecord with or without burn_proof")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(
                self,
                mut map: M,
            ) -> Result<Self::Value, M::Error> {
                let mut accepted_at = None;
                let mut epoch = None;
                let mut notice = None;
                let mut burn_proof = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "accepted_at" => accepted_at = Some(map.next_value()?),
                        "epoch" => epoch = Some(map.next_value()?),
                        "notice" => notice = Some(map.next_value()?),
                        "burn_proof" => burn_proof = Some(map.next_value()?),
                        _ => {
                            return Err(serde::de::Error::unknown_field(
                                &key,
                                &["accepted_at", "epoch", "notice", "burn_proof"],
                            ));
                        }
                    }
                }
                Ok(NoticeRecord {
                    legacy_encoding: burn_proof.is_none(),
                    accepted_at: accepted_at
                        .ok_or_else(|| serde::de::Error::missing_field("accepted_at"))?,
                    epoch: epoch.ok_or_else(|| serde::de::Error::missing_field("epoch"))?,
                    notice: notice.ok_or_else(|| serde::de::Error::missing_field("notice"))?,
                    burn_proof: burn_proof.unwrap_or(None),
                })
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

impl LogRecord {
    /// The record's encoding as stored in the space log.
    pub fn encode(&self) -> BrokerResult<Vec<u8>> {
        Ok(rtk_codec::to_vec(self)?)
    }

    /// Decode a stored record. Records are written only by this broker, but a store can be
    /// tampered with: decoding is bounded and typed like any input.
    pub fn decode(bytes: &[u8]) -> BrokerResult<Self> {
        let limits = rtk_codec::Limits {
            max_size: bytes.len(),
            ..rtk_codec::Limits::DEFAULT
        };
        Ok(rtk_codec::from_slice_with_limits(bytes, limits)?)
    }

    /// When it was sequenced.
    pub fn accepted_at(&self) -> Timestamp {
        match self {
            LogRecord::Message(m) => m.accepted_at,
            LogRecord::Commit(c) => c.accepted_at,
            LogRecord::Notice(n) => n.accepted_at,
        }
    }

    /// The device that sent it, when a member did.
    pub fn sender(&self) -> Option<DeviceId> {
        match self {
            LogRecord::Message(m) => Some(m.header.statement.sender_device),
            LogRecord::Commit(c) => Some(c.header.statement.sender_device),
            LogRecord::Notice(_) => None,
        }
    }

    /// The digest a reference to this item names.
    pub fn digest(&self) -> BrokerResult<HeaderDigest> {
        match self {
            LogRecord::Message(m) => Ok(m.header.digest()?),
            LogRecord::Commit(c) => Ok(c.header.digest()?),
            LogRecord::Notice(n) => n.notice.digest(),
        }
    }
}

/// What the broker signs annotations and receipts with.
pub(crate) struct Signer<'a> {
    pub(crate) broker: BrokerId,
    pub(crate) key: &'a SigningKey,
    pub(crate) franking: &'a BrokerFrankingKey,
}

impl Signer<'_> {
    /// The annotation of item `(space, seq, generation)` for a recipient granted `wake`.
    pub(crate) fn annotation(
        &self,
        space: SpaceId,
        seq: Seq,
        generation: Generation,
        record: &LogRecord,
        wake: WakeLevel,
    ) -> BrokerResult<SignedAnnotation> {
        let (header_digest, epoch, commitment, sender) = match record {
            LogRecord::Message(m) => (
                m.header.digest()?,
                m.epoch,
                m.header.statement.content_commitment,
                m.header.statement.sender_device,
            ),
            LogRecord::Commit(c) => (
                c.header.digest()?,
                c.epoch,
                c.header.statement.content_commitment,
                c.header.statement.sender_device,
            ),
            LogRecord::Notice(n) => {
                let digest = n.notice.digest()?;
                (
                    digest,
                    n.epoch,
                    ContentCommitment(*digest.as_bytes()),
                    DeviceId::from_bytes([0; 16]),
                )
            }
        };
        let franking_tag = broker_tag(
            self.franking,
            &commitment,
            &FrankingContext {
                sender,
                space,
                epoch,
                seq,
            },
        );
        let annotation = DeliveryAnnotation {
            space,
            seq,
            generation,
            delivered_at: record.accepted_at(),
            wake_granted: wake,
            header_digest,
            epoch,
            franking_tag,
        };
        Ok(Signed::sign(annotation, self.key)?)
    }

    /// The `accepted-by-broker` receipt for an accepted message (§9.2).
    pub(crate) fn accepted_receipt(
        &self,
        message: MessageRef,
        at: Timestamp,
    ) -> BrokerResult<Signed<Receipt>> {
        let receipt = Receipt::new(
            ReceiptKind::AcceptedByBroker,
            ReceiptSubject::Message(message),
            Issuer::Broker(self.broker),
            at,
        )?;
        Ok(Signed::sign(receipt, self.key)?)
    }
}

/// A member device's place in a space: its principal, its key, and the position it joined at
/// (`0` for the space's creator, the adding commit's position for every other device).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterEntry {
    /// The principal.
    pub principal: PrincipalId,
    /// The device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The commit (or creation) position it joined at.
    pub joined_at: Seq,
}

impl RosterEntry {
    /// The device's key.
    pub fn key(&self) -> rtk_crypto::VerifyingKey {
        self.certificate.statement.device_key
    }
}

/// What the broker knows of a space's membership: the MLS epoch and the member devices. The
/// roster is visible to members and the host (§13.9), never to anyone else.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    /// The current MLS epoch.
    pub epoch: u64,
    /// Member devices.
    pub members: BTreeMap<DeviceId, RosterEntry>,
}

impl Roster {
    /// The member principals.
    pub fn principals(&self) -> BTreeSet<PrincipalId> {
        self.members.values().map(|m| m.principal).collect()
    }

    /// The devices of `principal`.
    pub fn devices_of(&self, principal: PrincipalId) -> impl Iterator<Item = DeviceId> + '_ {
        self.members
            .iter()
            .filter(move |(_, m)| m.principal == principal)
            .map(|(d, _)| *d)
    }
}

/// How a recipient device sees one log item, decided from the record alone, so the live
/// fan-out and a catch-up read deliver exactly the same frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ViewClass {
    /// Not for this device (before it joined, or outside the message's audience).
    Skip,
    /// An application message, with the wake level granted to the recipient's principal.
    Message(WakeLevel),
    /// A commit, to an existing member.
    Commit,
    /// A commit's Welcome, to a device it adds.
    Welcome,
    /// An authority notice.
    Notice,
}

/// One recipient: a device, its principal, and the position it joined at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recipient {
    pub(crate) device: DeviceId,
    pub(crate) principal: PrincipalId,
    pub(crate) joined_at: Seq,
}

/// What `recipient` receives for item `seq`.
pub(crate) fn classify(record: &LogRecord, seq: Seq, recipient: Recipient) -> ViewClass {
    if seq < recipient.joined_at {
        return ViewClass::Skip;
    }
    match record {
        LogRecord::Message(m) => {
            let addressed = match &m.header.statement.audience {
                Audience::ThreadSubscribers => true,
                Audience::Principals(set) => set.contains(&recipient.principal),
            };
            if !addressed {
                return ViewClass::Skip;
            }
            ViewClass::Message(
                m.grants
                    .get(&recipient.principal)
                    .copied()
                    .unwrap_or(WakeLevel::None),
            )
        }
        LogRecord::Commit(c) => {
            if c.adds
                .iter()
                .any(|cert| cert.statement.device == recipient.device)
            {
                ViewClass::Welcome
            } else {
                ViewClass::Commit
            }
        }
        LogRecord::Notice(_) => ViewClass::Notice,
    }
}

/// Every class some recipient of `record` can see, for precomputing the live fan-out's frames.
pub(crate) fn classes(record: &LogRecord) -> Vec<ViewClass> {
    match record {
        LogRecord::Message(m) => {
            let mut levels: BTreeSet<WakeLevel> = m.grants.values().copied().collect();
            levels.insert(WakeLevel::None);
            levels.into_iter().map(ViewClass::Message).collect()
        }
        LogRecord::Commit(c) if c.adds.is_empty() => vec![ViewClass::Commit],
        LogRecord::Commit(_) => vec![ViewClass::Commit, ViewClass::Welcome],
        LogRecord::Notice(_) => vec![ViewClass::Notice],
    }
}

/// The frame of class `class` for item `(space, seq, generation)`. Signing is CPU-bound: call it
/// on the compute pool.
pub(crate) fn frame(
    signer: &Signer<'_>,
    space: SpaceId,
    seq: Seq,
    generation: Generation,
    record: &LogRecord,
    class: ViewClass,
) -> BrokerResult<Option<rtk_proto::Frame>> {
    let frame = match (record, class) {
        (_, ViewClass::Skip) => return Ok(None),
        (LogRecord::Message(m), ViewClass::Message(wake)) => match &m.post {
            Some((text, franking_key)) => rtk_proto::Frame::wrap(
                0,
                &PostDeliver {
                    annotation: signer.annotation(space, seq, generation, record, wake)?,
                    header: m.header.clone(),
                    text: text.clone(),
                    franking_key: *franking_key,
                },
            )?,
            None => rtk_proto::Frame::wrap(
                0,
                &rtk_proto::Deliver {
                    annotation: signer.annotation(space, seq, generation, record, wake)?,
                    header: m.header.clone(),
                    mls: m.mls.clone(),
                },
            )?,
        },
        (LogRecord::Commit(c), ViewClass::Commit) => rtk_proto::Frame::wrap(
            0,
            &rtk_proto::Deliver {
                annotation: signer.annotation(space, seq, generation, record, WakeLevel::None)?,
                header: c.header.clone(),
                mls: c.mls.clone(),
            },
        )?,
        (LogRecord::Commit(c), ViewClass::Welcome) => rtk_proto::Frame::wrap(
            0,
            &WelcomeDeliver {
                annotation: signer.annotation(space, seq, generation, record, WakeLevel::None)?,
                header: c.header.clone(),
                welcome: c.welcome.clone(),
            },
        )?,
        (LogRecord::Notice(n), ViewClass::Notice) => rtk_proto::Frame::wrap(
            0,
            &NoticeDeliver {
                legacy_encoding: false,
                annotation: signer.annotation(space, seq, generation, record, WakeLevel::None)?,
                notice: n.notice.clone(),
                burn_proof: n.burn_proof.clone(),
            },
        )?,
        _ => return Err(BrokerError::Failed("view class does not fit the record")),
    };
    Ok(Some(frame))
}

/// The deduplication key a send's scoped idempotency key maps to in the store (§10.1).
pub(crate) fn send_dedup_key(key: &rtk_delivery::SendKey) -> BrokerResult<rtk_proto::DedupKey> {
    Ok(rtk_proto::DedupKey(tagged_digest(
        "ratatoskr.broker.send",
        key,
    )?))
}

/// A deduplication key for broker-originated log items.
pub(crate) fn notice_dedup_key(position: u64) -> BrokerResult<rtk_proto::DedupKey> {
    Ok(rtk_proto::DedupKey(tagged_digest(
        "ratatoskr.broker.notice-position",
        &position,
    )?))
}

/// The key a state record is stored under in a space's opaque state table.
pub(crate) fn state_key(label: &str, id: &[u8]) -> rtk_proto::DedupKey {
    let mut input = Vec::with_capacity(label.len() + id.len() + 8);
    rtk_codec::write_bytes(&mut input, label.as_bytes());
    rtk_codec::write_bytes(&mut input, id);
    rtk_proto::DedupKey(rtk_crypto::sha256(&input))
}

/// Decode a bounded RCE value from storage or the wire.
pub(crate) fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> BrokerResult<T> {
    let limits = rtk_codec::Limits {
        max_size: bytes.len(),
        ..rtk_codec::Limits::DEFAULT
    };
    rtk_codec::from_slice_with_limits(bytes, limits).map_err(|e| BrokerError::from_outcome(&e))
}

/// Encode an RCE value.
pub(crate) fn encode<T: Serialize>(value: &T) -> BrokerResult<Vec<u8>> {
    Ok(rtk_codec::to_vec(value)?)
}
