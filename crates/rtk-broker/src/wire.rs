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
//!   transparent space, the message in the clear ([`rtk_proto::ClearMessage`]) where its kind
//!   travels that way;
//! - [`LogRecord::Commit`]: an MLS commit with the broker-visible roster delta (the added
//!   devices' certificates and the removed device IDs) and the Welcome for the added devices;
//! - [`LogRecord::Notice`]: an authority event the space's members must see in order (a policy
//!   generation, a burn, a join request), with the authority-journal position it came from.
//!
//! A record holds only host-visible metadata (§3.3) and ciphertext, but for the clear messages of
//! a transparent space. Delivery annotations and the
//! `accepted-by-broker` receipt are re-derived from a record deterministically (Ed25519 signing
//! is deterministic), so a catch-up read, a deduplicated send and the live fan-out all carry
//! byte-identical annotations.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{BrokerFrankingKey, ContentCommitment, FrankingContext, SigningKey, broker_tag};
use rtk_proto::{
    Audience, BrokerId, BurnNotice, BurnRequest, DeliveryAnnotation, DeviceCertificate, FrameBody,
    Issuer, JoinConsent, Receipt, ReceiptKind, ReceiptSubject, RevocationId, RevocationTarget,
    Signed, SignedAnnotation, SignedHeader, caps, tagged_digest,
};
use rtk_types::{
    DeviceId, Generation, HeaderDigest, IntroductionId, MessageRef, OrgId, Outcome, PrincipalId,
    Seq, SpaceId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::error::{BrokerError, BrokerResult};
use crate::policy::SpacePolicy;

pub use rtk_proto::compat;

/// §12.3. On a proxied text or reply, the member signs these three values in
/// `capability_ref`. They can only narrow that member's own send authority. The
/// receiving endpoint also authenticates the issuer and sealed attribution.
pub type ProxySend = (
    rtk_policy::CapabilityRoot,
    [u8; 32],
    rtk_proto::CapabilityRef,
);

/// The broker's operation names.
pub mod ops {
    /// [`SpaceCreate`](super::SpaceCreate).
    pub const SPACE_CREATE: &str = "space.create";
    /// [`SpaceCreated`](super::SpaceCreated).
    pub const SPACE_CREATED: &str = "space.created";
    /// [`MembershipCommit`](super::MembershipCommit).
    pub const COMMIT: &str = "space.commit";
    /// Upgrade an existing admitted leaf with audience-bound journal permission.
    pub const IDENTITY_MEMBERSHIP: &str = "identity.membership";
    /// [`NoticeDeliver`](super::NoticeDeliver).
    pub use rtk_proto::ops::NOTICE;
    /// [`WelcomeDeliver`](super::WelcomeDeliver).
    pub use rtk_proto::ops::WELCOME;
    /// [`PolicyChange`](super::PolicyChange).
    pub const POLICY: &str = "space.policy";
    /// [`JoinRequestSubmit`](super::JoinRequestSubmit).
    pub const JOIN_REQUEST: &str = "space.join-request";
    /// [`JoinCardRead`](super::JoinCardRead).
    pub const JOIN_CARD: &str = "space.join-card";
    /// [`ReadmittersRead`](super::ReadmittersRead).
    pub const READMITTERS_READ: &str = "space.readmitters";
    /// [`Readmitters`](super::Readmitters).
    pub const READMITTERS: &str = "space.readmitters-list";
    /// [`SpaceLeave`](super::SpaceLeave).
    pub const LEAVE: &str = "space.leave";
    /// [`ReportsRead`](super::ReportsRead).
    pub const REPORTS_READ: &str = "reports.read";
    /// [`KeptReports`](super::KeptReports).
    pub const REPORTS_KEPT: &str = "reports.kept";
    /// [`BridgeHandoffSubmit`](super::BridgeHandoffSubmit).
    pub const BRIDGE_HANDOFF: &str = "space.bridge-handoff";
    /// [`BridgeHandoffRead`](super::BridgeHandoffRead).
    pub const BRIDGE_HANDOFF_READ: &str = "space.bridge-handoff-read";
    /// [`BridgeHandoffs`](super::BridgeHandoffs).
    pub const BRIDGE_HANDOFFS: &str = "space.bridge-handoffs";
    /// [`IntroductionCardPublish`](super::IntroductionCardPublish).
    pub const INTRODUCTION_PUBLISH: &str = "introduction.publish";
    /// [`IntroductionCardRead`](super::IntroductionCardRead).
    pub const INTRODUCTION_CARD_READ: &str = "introduction.card-read";
    /// [`IntroductionCards`](super::IntroductionCards).
    pub const INTRODUCTION_CARDS: &str = "introduction.cards";
    /// [`IntroductionSubmit`](super::IntroductionSubmit).
    pub const INTRODUCTION_SUBMIT: &str = "introduction.submit";
    /// [`IntroductionList`](super::IntroductionList).
    pub const INTRODUCTION_LIST: &str = "introduction.list";
    /// [`Introductions`](super::Introductions).
    pub const INTRODUCTIONS: &str = "introduction.listed";
    /// [`IntroductionRead`](super::IntroductionRead).
    pub const INTRODUCTION_READ: &str = "introduction.read";
    /// [`IntroductionContent`](super::IntroductionContent).
    pub const INTRODUCTION_CONTENT: &str = "introduction.content";
    /// [`IntroductionAcross`](super::IntroductionAcross).
    pub const INTRODUCTION_ACROSS: &str = "introduction.across";
    /// [`Accepted`](super::Accepted).
    pub const ACCEPTED: &str = "accepted";
    /// [`BurnSubmit`](super::BurnSubmit).
    pub const BURN: &str = "authority.burn";
    pub const CHECK_PROJECTION: &str = "authority.check-projection";
    pub const PROJECTION_BURN: &str = "authority.projection-burn";
    /// [`RevokeSubmit`](super::RevokeSubmit).
    pub const REVOKE: &str = "authority.revoke";
    /// [`PrincipalStatusSubmit`](super::PrincipalStatusSubmit).
    pub const PRINCIPAL_STATUS: &str = "authority.principal-status";
    /// [`OrgRootSubmit`](super::OrgRootSubmit).
    pub const ORG_ROOT_SUBMIT: &str = "authority.org-root-submit";
    /// [`OrgRootRead`](super::OrgRootRead).
    pub const ORG_ROOT_READ: &str = "authority.org-root-read";
    /// [`OrgRoots`](super::OrgRoots).
    pub const ORG_ROOTS: &str = "authority.org-roots";
    /// [`ConsentFilterSubmit`](super::ConsentFilterSubmit).
    pub const CONSENT_FILTER: &str = "authority.consent-filter";
    /// [`QuietHoursSubmit`](super::QuietHoursSubmit).
    pub const QUIET_HOURS: &str = "authority.quiet-hours";
    /// [`QuietHoursRead`](super::QuietHoursRead).
    pub const QUIET_HOURS_READ: &str = "authority.quiet-hours-read";
    /// [`QuietHoursCurrent`](super::QuietHoursCurrent).
    pub const QUIET_HOURS_CURRENT: &str = "authority.quiet-hours-current";
    /// [`GrantFence`](super::GrantFence).
    pub const GRANT_FENCE: &str = "authority.grant-fence";
    /// [`AuthorityAck`](super::AuthorityAck).
    pub const AUTHORITY_ACK: &str = "authority.ack";
    /// [`SecretRevocationAck`](super::SecretRevocationAck).
    pub const SECRET_REVOCATION_ACK: &str = "authority.secret-revocation-ack";
    /// [`PushRegister`](super::PushRegister).
    pub const PUSH_REGISTER: &str = "push.register";
    /// [`CardPublish`](super::CardPublish).
    pub const CARD_PUBLISH: &str = "authority.card-publish";
    /// [`CardEdit`](super::CardEdit).
    pub const CARD_EDIT: &str = "authority.card-edit";
    /// [`CardRead`](super::CardRead).
    pub const CARD_READ: &str = "authority.card-read";
    /// [`CardState`](super::CardState).
    pub const CARD_STATE: &str = "authority.card-state";
    /// [`CardUnlist`](super::CardUnlist).
    pub const CARD_UNLIST: &str = "authority.card-unlist";
    /// [`CardAck`](super::CardAck).
    pub const CARD_ACK: &str = "authority.card-ack";
    /// [`ChildSend`](super::ChildSend).
    pub const SEND_CHILD: &str = "send.child";
    /// [`RelayedSend`](super::RelayedSend).
    pub const SEND_RELAYED: &str = "send.relayed";
    /// Submit a membership commit from a bundle for the member that made it:
    /// [`RelayedCommit`](super::RelayedCommit).
    pub const COMMIT_RELAYED: &str = "commit.relayed";
    /// [`SpaceSearch`](super::SpaceSearch).
    pub const SPACE_SEARCH: &str = "space.search";
    /// [`SpaceSearchResults`](super::SpaceSearchResults).
    pub const SPACE_SEARCH_RESULTS: &str = "space.search-results";
    /// [`PostModeration`](super::PostModeration).
    pub const POST_MODERATION: &str = "space.moderate-post";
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
    pub const MEMBER_HOOK: &str = "authority.member-hook";
    pub const MEMBER_HOOK_STATUS: &str = "authority.member-hook-status";
    pub const OWN_PINGS: &str = "authority.own-pings";
    pub const OWN_PINGS_RESULT: &str = "authority.own-pings-result";
    pub const PING_HOOK: &str = "authority.ping-hook";
    pub const PING_HOOK_STATUS: &str = "authority.ping-hook-status";
    pub const INGEST_HOOK: &str = "authority.ingest-hook";
    pub const INGEST_HOOK_STATUS: &str = "authority.ingest-hook-status";
    pub const WEBHOOK_DECLARE: &str = "authority.webhook-declare";
    pub const WEBHOOK_GET: &str = "authority.webhook-get";
    pub const WEBHOOK_REMOVE: &str = "authority.webhook-remove";
    pub const WEBHOOK_REMOVED: &str = "authority.webhook-removed";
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
    pub const BUDGET_SETTLE: &str = "budget.settle";
    pub const BUDGET_SETTLED: &str = "budget.settled";
    /// [`IdentitySubmit`](super::IdentitySubmit).
    pub const IDENTITY_SUBMIT: &str = "authority.identity";
    /// [`IdentityReceipt`](super::IdentityReceipt).
    pub const IDENTITY_RECEIPT: &str = "authority.identity-receipt";
    /// [`IdentityLogRead`](super::IdentityLogRead).
    pub const IDENTITY_LOG: &str = "authority.identity-log";
    /// [`IdentityLog`](super::IdentityLog).
    pub const IDENTITY_LOG_RESULT: &str = "authority.identity-log-result";
    /// [`PeerDirectoryRead`](super::PeerDirectoryRead).
    pub const PEER_DIRECTORY: &str = "authority.peer-directory";
    /// [`PeerDirectoryResult`](super::PeerDirectoryResult).
    pub const PEER_DIRECTORY_RESULT: &str = "authority.peer-directory-result";
    /// [`KtPublish`](super::KtPublish).
    pub const KT_PUBLISH: &str = "authority.kt-publish";
    /// [`KtPublished`](super::KtPublished).
    pub const KT_PUBLISHED: &str = "authority.kt-published";
    /// [`KtRead`](super::KtRead).
    pub const KT_READ: &str = "authority.kt-read";
    /// [`KtCurrent`](super::KtCurrent).
    pub const KT_CURRENT: &str = "authority.kt-current";
    /// [`MemberRevoke`](super::MemberRevoke).
    pub const REVOKE_MEMBER: &str = "authority.revoke-member";
    /// [`DecidedRemoval`](super::DecidedRemoval).
    pub const REMOVE_DECIDED: &str = "authority.remove-decided";
    /// [`EnrollmentExchange`](super::EnrollmentExchange).
    pub const ENROLLMENT_EXCHANGE: &str = "authority.enrollment-exchange";
    /// [`EnrollmentPage`](super::EnrollmentPage).
    pub const ENROLLMENT_PAGE: &str = "authority.enrollment-page";
}

/// The capability authority submissions travel under.
pub const AUTHORITY_CAP: &str = "journal.authority.first";

/// Read what recipients reported of the calling device's messages in a space while it was away
/// (§6.4, §9.2), oldest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportsRead {
    /// The space.
    pub space: SpaceId,
    /// The `through` of the page this device has stored, which the broker then drops; 0 at first.
    pub taken: u64,
}

/// What a recipient's device reported of a message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Report {
    /// Its signed receipt.
    Receipt(Signed<rtk_proto::Receipt>),
    /// Its typed denial. It carries no signature: the broker alone answers for it.
    Denial(rtk_proto::Denial),
}

/// A page of the reports kept for the calling device; empty when none is left.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptReports {
    /// Highest report number evicted without acknowledgment. Never advances on an ACK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_through: Option<u64>,
    /// The space.
    pub space: SpaceId,
    /// The reports, oldest first.
    pub reports: Vec<Report>,
    /// The number of the last one, for the next read.
    pub through: u64,
}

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
    /// How long the space keeps what is said in it (§8.3). A client that does not say it leaves that
    /// to what each message names, until somebody publishes a policy with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<rtk_types::RetentionClass>,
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MembershipCommit {
    /// The sending device's durable MLS state generation.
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
    /// The committer's rotation of its own key, when the commit installs the new key in its
    /// leaf (§4.5). A commit without one keeps the shape written before rotations existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation: Option<Box<KeyRotation>>,
    /// The join-consent each added device signed before any commit or Welcome (§4.3), in
    /// `adds` order. At admission it must be live and name the actual inviter and one of the
    /// Welcome's KeyPackages. Consent alone never confers journal access. A commit without
    /// it keeps its earlier encoding and requires an explicit membership upgrade for access.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub consents: Vec<Signed<JoinConsent>>,
    /// Audience-bound permission for each added device. Legacy commits grant no peer access.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<Signed<crate::identity_admission::JournalPermission>>,
    /// On what the committer's right to it rests. A commit without one keeps its earlier encoding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rests_on: Option<CommitBasis>,
}

/// What a commit's committer knew of who may do what when it made it. Members judge a commit at its
/// position, by roles the sequencer cannot read, and one they reject stops the space. So a commit
/// that a change of authority or the end of a right overtook is refused before it is sequenced, and
/// its committer decides again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitBasis {
    /// The last position the committer had applied.
    pub after: Seq,
    /// When the right it used runs out by itself, if it does.
    pub until: Option<Timestamp>,
}

impl<'de> Deserialize<'de> for MembershipCommit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            device_generation: u64,
            header: SignedHeader,
            #[serde(with = "serde_bytes")]
            mls: Vec<u8>,
            adds: Vec<Signed<DeviceCertificate>>,
            removes: Vec<DeviceId>,
            #[serde(with = "serde_bytes")]
            welcome: Vec<u8>,
            #[serde(default)]
            rotation: compat::Newer<Option<Box<KeyRotation>>>,
            #[serde(default)]
            consents: compat::Newer<Vec<Signed<JoinConsent>>>,
            #[serde(default)]
            permissions: compat::Newer<Vec<Signed<crate::identity_admission::JournalPermission>>>,
            #[serde(default)]
            rests_on: compat::Newer<Option<CommitBasis>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(MembershipCommit {
            device_generation: fields.device_generation,
            header: fields.header,
            mls: fields.mls,
            adds: fields.adds,
            removes: fields.removes,
            welcome: fields.welcome,
            rotation: fields.rotation.0,
            consents: fields.consents.0,
            permissions: fields.permissions.0,
            rests_on: fields.rests_on.0,
        })
    }
}

/// A currently admitted device upgrades its own membership without changing the MLS leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityMembership {
    pub permission: Signed<crate::identity_admission::JournalPermission>,
}

/// The completed-membership proof retained by the sequencer after a verified upgrade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityMembershipAccepted {
    pub receipt: Signed<crate::identity_admission::AdmissionReceipt>,
}

/// What admitted a device to a space, as the space's sequencer holds it: the device's
/// certificate and the join-consent it signed for the space (§4.3). A sequencer gives it to the
/// peer homing the device's principal with a member's read of that principal's identity journal
/// (§4.6, §18.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinEvidence {
    /// The device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The join-consent it signed for the space.
    pub consent: Signed<JoinConsent>,
}

/// A device's rotation of its own key in a commit (§4.5): the rotation its previous key signed,
/// and its certificate naming the new key, admitted by the device itself and signed by the new
/// key. The space's roster takes the new key on once the commit is sequenced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRotation {
    /// The rotation.
    pub rotation: rtk_identity::DeviceKeyRotation,
    /// The certificate naming the new key.
    pub certificate: Signed<DeviceCertificate>,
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
    /// Recover the signed position only for an unfamiliar top-level notice (§15.2).
    /// RCE is not self-describing. In both supported envelopes the notice comes
    /// first and the fixed-schema annotation follows it. Never skip an unknown
    /// field inside a known notice or an envelope carrying a burn proof.
    pub fn unknown_position(frame: &rtk_proto::Frame) -> Option<SignedAnnotation> {
        if !frame.is::<Self>() {
            return None;
        }
        let mut body = frame.body.as_slice();
        let count = rtk_codec::read_uvarint(&mut body).ok()?;
        if rtk_codec::read_bytes(&mut body).ok()? != b"notice" {
            return None;
        }
        let body = match count {
            2 => body,
            3 => body.strip_suffix(b"\x0aburn_proof\x00")?,
            _ => return None,
        };
        let mut payload = body;
        rtk_codec::read_bytes(&mut payload).ok()?;
        let tag = &body[..body.len() - payload.len()];
        if !matches!(
            rtk_codec::from_slice::<Notice>(tag),
            Err(rtk_codec::Error::UnknownVariant(_))
        ) {
            return None;
        }
        // Even with maximal varints the signed annotation fits in 512 bytes.
        // Check the canonical suffix, then bind every opaque byte before it
        // to the digest signed by the sequencer. No scan over a large payload.
        const KEY: &[u8] = b"\x0aannotation";
        let start = body.len().saturating_sub(512 + KEY.len()).max(tag.len());
        for (offset, key) in body[start..].windows(KEY.len()).enumerate() {
            if key != KEY {
                continue;
            }
            let boundary = start + offset;
            let Ok(annotation) =
                rtk_codec::from_slice::<SignedAnnotation>(&body[boundary + KEY.len()..])
            else {
                continue;
            };
            let mut input = Vec::new();
            rtk_codec::write_bytes(&mut input, b"ratatoskr.broker.notice");
            input.extend_from_slice(&body[..boundary]);
            return (annotation.statement.header_digest
                == HeaderDigest::from_bytes(rtk_crypto::sha256(&input)))
            .then_some(annotation);
        }
        None
    }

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
    /// The device asks for removal from this exact admission (§4.3).
    WelcomeRefused(Signed<RefusedWelcome>),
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
    /// Every recipient endpoint of an `after-ack` message acknowledged it (§8.4): the signed
    /// acknowledgments its burn refers to (§8.6). A message whose floor has not passed is hidden
    /// from here on (§8.3).
    Acknowledged {
        target: rtk_types::MessageRef,
        acknowledgments: Vec<Signed<Receipt>>,
    },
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
    /// The space sequencer's statement of a committed secret end (§7.11, §18.6).
    SecretRevoked(crate::endpoint_feeds::RevokedSecret),
}

impl Notice {
    /// The digest a notice's annotation names in place of a header digest.
    pub fn digest(&self) -> BrokerResult<HeaderDigest> {
        Ok(HeaderDigest::from_bytes(tagged_digest(
            "ratatoskr.broker.notice",
            self,
        )?))
    }

    /// Notices delivered first in catch-up (burns, secret ends and policy changes, §15.2).
    pub fn is_authority(&self) -> bool {
        matches!(
            self,
            Notice::Policy(_) | Notice::Floor { .. } | Notice::Burn(_) | Notice::SecretRevoked(_)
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
    /// Only approvals for this settlement itself. Omitted in the original
    /// journal encoding and for ordinary fixed-cost accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<SettlementApprovals>,
}

/// Commit an E1 ledger settlement together with the endpoint-verified approval digests.
/// Approvals satisfy an additional requirement; the caller still needs its spending right
/// and ownership of the reservation. Consumption and settlement have one durable journal append.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementApprovals {
    /// Space cursor at which the executor last checked these approvals (§6.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals_through: Option<Seq>,
    pub digests: std::collections::BTreeSet<rtk_proto::ApprovalDigest>,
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

/// How long after the deadline of a join its Welcome is still kept for a requester that was added
/// before that (§4.3): it is a member, and nothing else brings it in.
pub const WELCOME_KEPT: rtk_types::DurationMs = rtk_types::DurationMs::from_days(14);

/// A requester cancels a guest reservation before sending its offer.
/// Sent as the response of a JoinRequestSubmit without a recipient.
pub const CANCEL_GUEST: &[u8] = b"ratatoskr.join.cancel-guest";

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

/// Read who may readmit the calling member device after a restore (PRD §4.6 step 4). The restored
/// device cannot know who joined or left since its snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadmittersRead {
    pub space: SpaceId,
}
/// A device that declined the Welcome for this Add asks the space to remove it (§4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefusedWelcome {
    pub space: SpaceId,
    pub device: DeviceId,
    pub joined_at: Seq,
    pub package: rtk_proto::KeyPackageRef,
}
impl rtk_proto::Statement for RefusedWelcome {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.space.refused-welcome/1",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// The calling member device leaves the space (PRD §12.4). A commit can't remove its own sender, so
/// another member makes it: once asked, the sequencer takes the removal of that device from any of
/// them, until it is out. It answers [`Accepted`] without a position, and the same to a repetition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLeave {
    /// Published to members instead of granting a general leave authorization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<Signed<RefusedWelcome>>,
    pub space: SpaceId,
    /// How far the device has read the space. A request from before its present stay began, which
    /// arrives late, is refused: it ended with the stay it was made in.
    pub read: Seq,
}
/// The principals to ask, best first; empty when the space has no other device that could.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Readmitters {
    pub principals: Vec<PrincipalId>,
}

pub use rtk_proto::ParentProof;

/// A child request whose parent another broker sequenced, with the parent's proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSend {
    /// The child request.
    pub message: rtk_proto::SendMessage,
    /// Its parent's proof.
    pub parent: ParentProof,
}

/// A send another member wrote while offline and put in a bundle addressed to the sequencer
/// (§5.1), submitted by whoever carries the bundle. It carries the sender's send signed whole by
/// the sender's device (header, ciphertext and device generation), with the sender's certificate
/// and credential; the carrier can change none of it and gains nothing by it, and the send is
/// checked and deduplicated exactly as if its sender had sent it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayedSend {
    /// The sender's send, as it wrote and signed it.
    pub message: Signed<rtk_proto::SendMessage>,
    /// The sender device's certificate.
    pub certificate: Signed<rtk_proto::DeviceCertificate>,
    /// The sender principal's credential.
    pub credential: Signed<rtk_proto::PrincipalCredential>,
}

/// A membership commit another member made while offline and put in a bundle (§5.1), as
/// [`RelayedSend`] brings a send. Its admission is checked as if its committer had sent it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayedCommit {
    /// The commit with whom it adds and removes, as the committer wrote and signed it.
    pub commit: Signed<MembershipCommit>,
    /// The committer device's certificate.
    pub certificate: Signed<rtk_proto::DeviceCertificate>,
    /// The committer principal's credential.
    pub credential: Signed<rtk_proto::PrincipalCredential>,
}

impl rtk_proto::Statement for MembershipCommit {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.bundle.commit", rtk_crypto::KeyClass::Device)
    }
}

/// Search the posts of a transparent space at the broker (§6.10, §13.1). The broker reads the
/// query. A sealed space answers as one that does not exist.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSearch {
    /// The space.
    pub space: SpaceId,
    /// Every word of it occurs in a post found; empty finds every post.
    pub query: String,
    /// The order of the answer.
    pub order: PostOrder,
    /// Only posts sequenced before this position, for [`PostOrder::Newest`].
    pub before: Option<Seq>,
    /// How many posts to answer with, at most 50.
    pub limit: u32,
}

/// The order a search answers in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostOrder {
    /// Newest first.
    #[default]
    Newest,
    /// By how many principals reacted, most first, over the posts with a reaction. Listed spaces
    /// only (§6.9).
    Reactions,
}

/// How a post is shown to whoever searched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShownPost {
    /// As a member would receive it, so that its author, order and content are checked and never
    /// believed.
    Signed(Box<rtk_proto::Deliver>),
    /// Its words, on the broker's word. A reader who is no member gets this where the signed
    /// message says more than they do: whom it wakes or mentions, which are members, or what it
    /// quotes, which they may not be shown.
    Told {
        /// The post.
        message: MessageRef,
        /// Its thread.
        thread: rtk_types::ThreadId,
        /// The device that sent it.
        device: DeviceId,
        /// Its text.
        text: String,
        /// When it was sequenced.
        at: Timestamp,
    },
}

/// A post a search found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoundPost {
    /// The post.
    pub post: ShownPost,
    /// The broker's count of the reactions to it, in a Listed space.
    pub reactions: BTreeMap<rtk_proto::ReactionToken, u32>,
}

/// Take a post of a transparent space out of what the broker shows, or put it back (§12.7,
/// §13.1): from a principal the operator named as a moderator, member or not. The members keep
/// what they hold: removing it there takes a burn by a holder of `burn`, whose authorization
/// each of them can check (§8.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostModeration {
    /// The post, in any of its versions.
    pub post: MessageRef,
    /// Whether the broker's search and feed leave it out.
    pub hidden: bool,
}

/// What a search found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceSearchResults {
    /// The posts.
    pub posts: Vec<FoundPost>,
    /// The search stopped here; the same search `before` this position continues it. It can stop
    /// without having found anything.
    pub continue_before: Option<Seq>,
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

/// Possession of the exact original references permits only this one-bit
/// question. No destination name or source header crosses the boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckProjection {
    pub sources: Vec<MessageRef>,
    pub salt: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionStatus {
    pub end: Signed<rtk_proto::ProjectionEnd>,
    /// Each former server's word for the one after it, oldest first (§18.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handovers: Vec<Signed<rtk_proto::SequencerHandover>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionBurn {
    pub target: MessageRef,
    pub end: rtk_proto::ProjectionProof,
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

/// An org's identity authority expels a principal it certified (§4.1, §4.7). Answered with
/// [`AuthorityAck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRevoke {
    /// Signed by the authority, for the principal it expels.
    pub access: AuthorityAccess,
    /// That principal's credential, which tells other brokers whose member it was.
    pub credential: Signed<rtk_proto::PrincipalCredential>,
    /// The decision the members of its spaces act on, committed with the revocation.
    pub expulsion: Signed<rtk_identity::Expulsion>,
}

/// The removal of a device by another one of its principal (§4.6, §4.7). Answered with
/// [`AuthorityAck`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecidedRemoval {
    /// The revocation of exactly that device.
    pub revocation: RevokeSubmit,
    /// Who decided it, which the broker asks for where the device holds the principal's controllers.
    pub ground: Option<RemovalGround>,
    /// The removal as the caller signed it for the principal's journal. The broker journals it with
    /// the revocation, so that no objection comes between the two.
    pub removal: Option<Signed<rtk_identity::DeviceSetRemoval>>,
}

pub use rtk_identity::RemovalGround;

pub use rtk_identity::PrincipalStatus;

/// Authority-signed enrollment status, transportable through any authenticated session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalStatusSubmit {
    /// The issuer's signed status, also the complete journal replay input.
    pub status: Signed<PrincipalStatus>,
}

/// A rotation or compromise of an org's root (§18.6). It proves itself, so any device may bring it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRootSubmit {
    /// The statement.
    pub statement: rtk_identity::OrgRootStatement,
}

/// Ask for the statements this broker holds about an org's root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRootRead {
    /// The org.
    pub org: OrgId,
}

/// The statements about an org's root, oldest first, and the root the broker stands on with them.
/// The reader checks each statement itself, and tells whoever runs it where the two disagree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRoots {
    /// The statements.
    pub statements: Vec<rtk_identity::OrgRootStatement>,
    /// The root the broker checks everybody of the org under.
    pub root: rtk_crypto::VerifyingKey,
    /// Its generation.
    pub generation: u64,
    /// Whether the broker knows it as compromised.
    pub compromised: bool,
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

/// The quiet hours the broker applies when it grants a wake of the caller's principal (§11.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursSubmit {
    /// When the principal chose them. The latest choice stands.
    pub at: Timestamp,
    /// The hours, or none.
    pub hours: Option<rtk_types::QuietHours>,
    /// Take them only if they let no wake through that the ones in force hold back: the choice
    /// of an agent, which may not loosen what its controller set meanwhile (§12.9).
    pub tighten: bool,
}

/// Ask which quiet hours the broker applies to the caller's principal: any of its devices may
/// have chosen them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursRead {}

/// The choice in force at the broker, or none if the principal never made one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursCurrent {
    /// The choice.
    pub choice: Option<QuietHoursChoice>,
}

/// A principal's choice of quiet hours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursChoice {
    /// When it was made.
    pub at: Timestamp,
    /// The hours, or none.
    pub hours: Option<rtk_types::QuietHours>,
}

/// Publish or update the caller's own directory card (§13.1). The first publication lists the
/// principal: a visibility change committed journal-first (§13.9). Later publications update
/// the card; a change of its declared availability is accepted at most once an hour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPublish {
    /// The card, signed by the caller's device, its subject the caller's principal.
    pub card: Signed<rtk_proto::Card>,
}

/// Replace the card of the caller's listed principal, under the rules of [`CardPublish`]. It
/// never lists: a principal that is not listed is refused (§13.9, §23.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardEdit {
    /// The card, signed by the caller's device, its subject the caller's principal.
    pub card: Signed<rtk_proto::Card>,
}

/// Read the caller's own listing, listed or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardRead {}

/// The caller's own listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardState {
    /// Whether the directory shows the card now.
    pub listed: bool,
    /// The last card published, kept after unlisting so that its version is never reused.
    pub card: Option<Signed<rtk_proto::Card>>,
    /// When the declared availability may next change (§13.1), if a card was ever published.
    pub availability_editable_at: Option<Timestamp>,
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

/// The answer to a revocation of a secret (§7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecretRevocationAck {
    /// The end is in the space's authority journal, at this position.
    Committed {
        /// The journal position.
        position: u64,
    },
    /// No device of the asking principal is in the space, so nothing is journaled: what it gave
    /// there ended for each holder with the removal. An answer, so that no refusal, whatever its
    /// cause, can be taken for it.
    NoneOfYours,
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
    /// The platform's device token. An empty one withdraws the device's registration.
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

/// §18.7. Ask the sequencer about forwarding brokers observed on this space.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardersRead {
    /// Only members may learn this route.
    pub space: SpaceId,
}

/// A forwarding broker's own signed public statement. Its key identifies
/// the corresponding entry in the federation path, never an identity authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarder {
    /// Broker signing key.
    pub key: rtk_crypto::VerifyingKey,
    /// Public operator statement (§3.8).
    pub statement: rtk_kt::SignedOperatorStatement,
}

/// Statements observed on requests since the sequencer started. A server that members appointed
/// adds its own (§18.4).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarders {
    /// The distinct forwarding brokers observed here.
    pub operators: Vec<Forwarder>,
}

frame_body!(
    ForwardersRead,
    caps::SIGNATURE_BINDING,
    "space.forwarders.read"
);
frame_body!(Forwarders, caps::SIGNATURE_BINDING, "space.forwarders");
frame_body!(ReportsRead, caps::SIGNATURE_BINDING, ops::REPORTS_READ);
frame_body!(KeptReports, caps::SIGNATURE_BINDING, ops::REPORTS_KEPT);
frame_body!(SpaceCreate, caps::SIGNATURE_BINDING, ops::SPACE_CREATE);
frame_body!(SpaceCreated, caps::SIGNATURE_BINDING, ops::SPACE_CREATED);
frame_body!(MembershipCommit, caps::SIGNATURE_BINDING, ops::COMMIT);
frame_body!(IdentityMembership, AUTHORITY_CAP, ops::IDENTITY_MEMBERSHIP);
frame_body!(
    IdentityMembershipAccepted,
    AUTHORITY_CAP,
    "identity.membership-accepted"
);
frame_body!(WelcomeDeliver, caps::SIGNATURE_BINDING, ops::WELCOME);
frame_body!(NoticeDeliver, caps::SIGNATURE_BINDING, ops::NOTICE);
frame_body!(PolicyChange, caps::SIGNATURE_BINDING, ops::POLICY);
frame_body!(BudgetSettle, caps::SIGNATURE_BINDING, ops::BUDGET_SETTLE);
frame_body!(BudgetSettled, caps::SIGNATURE_BINDING, ops::BUDGET_SETTLED);
frame_body!(
    JoinRequestSubmit,
    caps::SIGNATURE_BINDING,
    ops::JOIN_REQUEST
);
frame_body!(Accepted, caps::SIGNATURE_BINDING, ops::ACCEPTED);
/// How long a bridge's admission handoff waits at the broker, from its invitation on.
pub const BRIDGE_HANDOFF_KEPT: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);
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
/// What a device publishes so a principal it shares no space with can encrypt an introduction to
/// it (PRD §12.9): opaque here, and authenticated by its reader against the publisher's own device
/// certificates. It replaces the device's earlier one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionCardPublish {
    #[serde(with = "serde_bytes")]
    pub card: Vec<u8>,
}
/// Read a principal's introduction cards by its exact ID; `not-found` for one without any.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionCardRead {
    pub principal: PrincipalId,
}
/// The cards of a principal's devices that are not revoked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionCards {
    pub cards: Vec<(DeviceId, serde_bytes::ByteBuf)>,
}
/// One step of an introduction (PRD §12.9). Its content is sealed end to end; the broker sees who
/// introduces itself to whom, and carries each step to the other party alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntroductionStep {
    /// The sender's invitation.
    Introduce(serde_bytes::ByteBuf),
    /// Retry with an existing shared roster the recipient's broker can check (§12.9).
    /// The proposed space stays sealed.
    FromMember {
        shared_space: SpaceId,
        sealed: serde_bytes::ByteBuf,
    },
    /// Ask only the named sequencer to attest an existing shared membership (§12.9).
    FromPartnerSpace {
        shared_space: SpaceId,
        sequencer: rtk_proto::BrokerId,
        sealed: serde_bytes::ByteBuf,
    },
    /// The recipient's answer. A later answer replaces it until the sender admits one.
    Answer(serde_bytes::ByteBuf),
    /// The recipient's refusal of the Welcome it was sent: it takes no part in the join, and asks
    /// for its removal (§4.3).
    Refuse(serde_bytes::ByteBuf),
    /// The sender's Welcome for the join it admitted.
    Welcome(serde_bytes::ByteBuf),
    /// The recipient took the Welcome and is in: the content is deleted.
    Joined,
    /// Either party ends it without a join: the content is deleted, and the introduction cannot be
    /// sent again. Not for a recipient that was handed a Welcome: it is a member by then, and says
    /// `Joined` or `Refuse`.
    End,
}
/// Submit one step of the introduction of the calling principal, or to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionSubmit {
    /// Whom the introduction is to.
    pub recipient: PrincipalId,
    /// Its sender's random name for it. What it proposes is sealed.
    pub id: IntroductionId,
    pub step: IntroductionStep,
}
/// List the introductions to the calling principal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionList {}
/// An introduction to the calling principal, without its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionSummary {
    pub id: IntroductionId,
    pub sender: PrincipalId,
    pub answered: bool,
    pub welcomed: bool,
    pub ended: bool,
}
/// The introductions to the calling principal that have not lapsed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Introductions {
    pub introductions: Vec<IntroductionSummary>,
}
/// Read what an introduction holds for the calling party.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionRead {
    pub recipient: PrincipalId,
    pub id: IntroductionId,
}
/// The sender's side of an introduction to a principal that another broker serves (PRD §18.1): the
/// caller's broker hands it to the peer that homes `org`, which answers as if it had been asked
/// itself. The recipient's side needs none of this: its introductions are kept at its own broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionAcross {
    /// The recipient's org, by the sender's own list of partners.
    pub org: OrgId,
    pub request: AcrossRequest,
}
/// What a sender asks of the recipient's broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcrossRequest {
    /// Answered with [`IntroductionCards`].
    Cards(IntroductionCardRead),
    /// Answered with [`Accepted`].
    Submit(IntroductionSubmit),
    /// Answered with [`IntroductionContent`].
    Read(IntroductionRead),
}
/// For the recipient, the introduction and the Welcome; for the sender, the answer, or the refusal
/// of its Welcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntroductionContent {
    pub introduction: Option<serde_bytes::ByteBuf>,
    pub answer: Option<serde_bytes::ByteBuf>,
    pub welcome: Option<serde_bytes::ByteBuf>,
    pub ended: bool,
    /// It ended because the recipient took the Welcome.
    pub joined: bool,
}
frame_body!(
    IntroductionCardPublish,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_PUBLISH
);
frame_body!(
    IntroductionCardRead,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_CARD_READ
);
frame_body!(
    IntroductionCards,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_CARDS
);
frame_body!(
    IntroductionSubmit,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_SUBMIT
);
frame_body!(
    IntroductionList,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_LIST
);
frame_body!(Introductions, caps::SIGNATURE_BINDING, ops::INTRODUCTIONS);
frame_body!(
    IntroductionAcross,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_ACROSS
);
frame_body!(
    IntroductionRead,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_READ
);
frame_body!(
    IntroductionContent,
    caps::SIGNATURE_BINDING,
    ops::INTRODUCTION_CONTENT
);
frame_body!(JoinCardRead, caps::SIGNATURE_BINDING, ops::JOIN_CARD);
frame_body!(
    PostModeration,
    caps::SIGNATURE_BINDING,
    ops::POST_MODERATION
);
frame_body!(SpaceSearch, caps::SIGNATURE_BINDING, ops::SPACE_SEARCH);
frame_body!(
    ReadmittersRead,
    caps::SIGNATURE_BINDING,
    ops::READMITTERS_READ
);
frame_body!(Readmitters, caps::SIGNATURE_BINDING, ops::READMITTERS);
frame_body!(SpaceLeave, caps::SIGNATURE_BINDING, ops::LEAVE);
frame_body!(ChildSend, caps::SIGNATURE_BINDING, ops::SEND_CHILD);
frame_body!(RelayedSend, caps::SIGNATURE_BINDING, ops::SEND_RELAYED);
frame_body!(RelayedCommit, caps::SIGNATURE_BINDING, ops::COMMIT_RELAYED);
frame_body!(
    SpaceSearchResults,
    caps::SIGNATURE_BINDING,
    ops::SPACE_SEARCH_RESULTS
);
frame_body!(PushRegister, caps::SIGNATURE_BINDING, ops::PUSH_REGISTER);
/// Check the issuer's applied position under the current writable space lease (§18.4).
/// The issuer alone holds the grant payload, recipient and signing material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantFence {
    pub space: SpaceId,
    pub applied: Seq,
}
frame_body!(GrantFence, AUTHORITY_CAP, ops::GRANT_FENCE);

/// §17.3. Only the authenticated device can access its transport.
#[derive(Clone, Serialize, Deserialize)]
pub struct MemberHook {
    pub space: SpaceId,
    pub action: MemberHookAction,
}

#[derive(Clone, Serialize, Deserialize)]
pub enum MemberHookAction {
    Declare {
        sink_url: String,
        expires: Timestamp,
    },
    Inspect,
    Verify(rtk_types::RegistrationId),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct MemberHookStatus {
    pub registration: rtk_types::RegistrationId,
    pub sink_url: String,
    pub expires: Timestamp,
    pub state: rtk_webhooks::registration::State,
    pub internal_exception: Option<String>,
    pub challenge: Option<OriginChallenge>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OriginChallenge {
    pub url: String,
    pub token: String,
}
frame_body!(MemberHook, AUTHORITY_CAP, ops::MEMBER_HOOK);
frame_body!(MemberHookStatus, AUTHORITY_CAP, ops::MEMBER_HOOK_STATUS);

/// §17.3. A ping registration, which the broker itself delivers for and so holds the sink of.
/// Only its registrant can act on it.
#[derive(Clone, Serialize, Deserialize)]
pub struct PingHook {
    pub space: SpaceId,
    pub action: PingHookAction,
}
#[derive(Clone, Serialize, Deserialize)]
pub enum PingHookAction {
    /// Needs `webhook:register:ping`. The registrant's endpoint chose the ID, which its sealed
    /// `webhook-declared` control already names to every member.
    Declare {
        registration: rtk_types::RegistrationId,
        sink_url: String,
        expires: Timestamp,
        signing: rtk_webhooks::SigningMode,
        /// Add the kind of what was last said, and the highest wake granted, to every ping.
        kind: bool,
        wake_granted: bool,
    },
    Inspect(rtk_types::RegistrationId),
    /// Fetch the origin's proof, or issue a new challenge when one is due.
    Verify(rtk_types::RegistrationId),
    /// Sign with a new key beside the current one, and challenge the origin again.
    Rotate(rtk_types::RegistrationId),
}
#[derive(Clone, Serialize, Deserialize)]
pub struct PingHookStatus {
    /// Last sink acceptance, retained with the ping cursor (§9.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_delivery: Option<Signed<Receipt>>,
    pub registration: rtk_types::RegistrationId,
    pub sink_url: String,
    pub generation: rtk_types::Generation,
    pub expires: Timestamp,
    pub state: rtk_webhooks::registration::State,
    pub internal_exception: Option<String>,
    pub challenge: Option<OriginChallenge>,
    /// The Ed25519 keys the sink pins: the one in force first, then those being retired.
    pub keys: Vec<[u8; 32]>,
    /// The `compat-hmac` secret, in the one answer that made it.
    pub secret: Option<String>,
    /// Failed attempts of the ping now waiting.
    pub retrying: u32,
    /// Pings given up after the retry horizon, newest last.
    pub dead: Vec<rtk_webhooks::records::DeadLettered>,
}
frame_body!(PingHook, AUTHORITY_CAP, ops::PING_HOOK);
frame_body!(PingHookStatus, AUTHORITY_CAP, ops::PING_HOOK_STATUS);

/// §17.3, §23.4. Find the caller's outstanding ping registrations for removal.
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnPings {
    pub space: SpaceId,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct OwnPingsResult {
    pub registrations: Vec<rtk_types::RegistrationId>,
}
frame_body!(OwnPings, AUTHORITY_CAP, ops::OWN_PINGS);
frame_body!(OwnPingsResult, AUTHORITY_CAP, ops::OWN_PINGS_RESULT);

/// §17.3, I-2. An ingest registration this broker terminates and verifies for its registrant's
/// device, which seals what it is handed on the broker's word alone.
#[derive(Clone, Serialize, Deserialize)]
pub struct IngestHook {
    pub space: SpaceId,
    pub action: IngestHookAction,
}
#[derive(Clone, Serialize, Deserialize)]
pub enum IngestHookAction {
    /// Needs `webhook:register:ingest`. A sender that shares a secret is given one the broker
    /// makes; any other is known by its public key.
    Declare {
        registration: rtk_types::RegistrationId,
        sender: rtk_webhooks::ingest::Sender,
        /// The broker's own origin, as the registrant reaches it.
        origin: String,
        key: Option<[u8; 32]>,
        expires: Timestamp,
        /// What the sender published of itself, where it is another deployment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        published: Option<rtk_webhooks::ingest::Published>,
    },
    Inspect(rtk_types::RegistrationId),
    /// Accept a new key beside the current one: the sender's next public key, or a new secret.
    Rotate {
        registration: rtk_types::RegistrationId,
        key: Option<[u8; 32]>,
    },
    /// The oldest event waiting to be sealed. It stays until it is reported sealed.
    Take(rtk_types::RegistrationId),
    /// More of that event's body, from `offset` on.
    TakeMore {
        registration: rtk_types::RegistrationId,
        event: rtk_proto::DedupKey,
        offset: u32,
    },
    Sealed {
        registration: rtk_types::RegistrationId,
        event: rtk_proto::DedupKey,
    },
}
#[derive(Clone, Serialize, Deserialize)]
pub struct IngestHookStatus {
    pub expires: Timestamp,
    pub removed: bool,
    pub generation: rtk_types::Generation,
    /// The sender's accepted public keys, newest first.
    pub keys: Vec<[u8; 32]>,
    /// The secret to give the sender, in the one answer that made it.
    pub secret: Option<String>,
    /// What `Take` found.
    pub event: Option<HostVerified>,
}
/// An event whose signature this broker says it verified (`provenance: host-asserted`).
#[derive(Clone, Serialize, Deserialize)]
pub struct HostVerified {
    pub key: rtk_proto::DedupKey,
    pub event_id: String,
    pub received_at: Timestamp,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    /// The size of the whole body where `body` is a part of it, as no frame holds it all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
}
frame_body!(IngestHook, AUTHORITY_CAP, ops::INGEST_HOOK);
frame_body!(IngestHookStatus, AUTHORITY_CAP, ops::INGEST_HOOK_STATUS);

/// §17.3. Record an egress or ingest registration, which its member's own endpoint serves, in the
/// authority journal. The broker learns that it exists and whose it is, never a sink URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeclare {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
    /// Which right the registrant must hold.
    pub ingest: bool,
}
frame_body!(WebhookDeclare, AUTHORITY_CAP, ops::WEBHOOK_DECLARE);
/// The registrant's read of its registration's journaled state, answered as [`NotifyStatus`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookGet {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
    /// What its owner has read of the space.
    pub after: rtk_types::Seq,
}
frame_body!(WebhookGet, AUTHORITY_CAP, ops::WEBHOOK_GET);

/// §17.3. Only the principal recorded in the authority journal can remove its webhook.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRemove {
    pub space: SpaceId,
    pub registration: rtk_types::RegistrationId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRemoved {
    pub head: rtk_proto::JournalHead,
}
frame_body!(WebhookRemove, AUTHORITY_CAP, ops::WEBHOOK_REMOVE);
frame_body!(WebhookRemoved, AUTHORITY_CAP, ops::WEBHOOK_REMOVED);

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
    /// The last thing this space sequenced, for a webhook's owner: whoever decides by what the
    /// space says now has to have read that far.
    pub through: rtk_types::Seq,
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
    /// The registrant's device that declared it, as the space's state names it.
    pub device: DeviceId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeStatus {
    pub registrant: PrincipalId,
    /// It was removed, or its registrant or the device that declared it is revoked.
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
    /// Receipt numbers start at one.
    pub after: u32,
    pub space: SpaceId,
    pub link: rtk_types::LinkId,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkDiagnostic {
    pub receipts: Vec<Signed<Receipt>>,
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
frame_body!(CheckProjection, AUTHORITY_CAP, ops::CHECK_PROJECTION);
frame_body!(
    ProjectionStatus,
    AUTHORITY_CAP,
    "authority.projection-status"
);
frame_body!(ProjectionBurn, AUTHORITY_CAP, ops::PROJECTION_BURN);
frame_body!(IdentitySubmit, AUTHORITY_CAP, ops::IDENTITY_SUBMIT);
frame_body!(IdentityReceipt, AUTHORITY_CAP, ops::IDENTITY_RECEIPT);
frame_body!(IdentityLogRead, AUTHORITY_CAP, ops::IDENTITY_LOG);
frame_body!(IdentityLog, AUTHORITY_CAP, ops::IDENTITY_LOG_RESULT);
frame_body!(PeerDirectoryRead, AUTHORITY_CAP, ops::PEER_DIRECTORY);
frame_body!(
    PeerDirectoryResult,
    AUTHORITY_CAP,
    ops::PEER_DIRECTORY_RESULT
);
frame_body!(KtPublish, AUTHORITY_CAP, ops::KT_PUBLISH);
frame_body!(KtPublished, AUTHORITY_CAP, ops::KT_PUBLISHED);
frame_body!(KtRead, AUTHORITY_CAP, ops::KT_READ);
frame_body!(MemberRevoke, AUTHORITY_CAP, ops::REVOKE_MEMBER);
frame_body!(DecidedRemoval, AUTHORITY_CAP, ops::REMOVE_DECIDED);
frame_body!(EnrollmentExchange, AUTHORITY_CAP, ops::ENROLLMENT_EXCHANGE);
frame_body!(EnrollmentPage, AUTHORITY_CAP, ops::ENROLLMENT_PAGE);
frame_body!(KtCurrent, AUTHORITY_CAP, ops::KT_CURRENT);
frame_body!(RevokeSubmit, AUTHORITY_CAP, ops::REVOKE);
frame_body!(PrincipalStatusSubmit, AUTHORITY_CAP, ops::PRINCIPAL_STATUS);
frame_body!(OrgRootSubmit, AUTHORITY_CAP, ops::ORG_ROOT_SUBMIT);
frame_body!(OrgRootRead, AUTHORITY_CAP, ops::ORG_ROOT_READ);
frame_body!(OrgRoots, AUTHORITY_CAP, ops::ORG_ROOTS);
frame_body!(ConsentFilterSubmit, AUTHORITY_CAP, ops::CONSENT_FILTER);
frame_body!(QuietHoursSubmit, AUTHORITY_CAP, ops::QUIET_HOURS);
frame_body!(QuietHoursRead, AUTHORITY_CAP, ops::QUIET_HOURS_READ);
frame_body!(QuietHoursCurrent, AUTHORITY_CAP, ops::QUIET_HOURS_CURRENT);
frame_body!(AuthorityAck, AUTHORITY_CAP, ops::AUTHORITY_ACK);
frame_body!(
    SecretRevocationAck,
    AUTHORITY_CAP,
    ops::SECRET_REVOCATION_ACK
);
frame_body!(CardPublish, AUTHORITY_CAP, ops::CARD_PUBLISH);
frame_body!(CardEdit, AUTHORITY_CAP, ops::CARD_EDIT);
frame_body!(CardRead, AUTHORITY_CAP, ops::CARD_READ);
frame_body!(CardState, AUTHORITY_CAP, ops::CARD_STATE);
frame_body!(CardUnlist, AUTHORITY_CAP, ops::CARD_UNLIST);
frame_body!(CardAck, AUTHORITY_CAP, ops::CARD_ACK);

/// A principal identity event submitted by one of the principal's own devices (§4.6, §12.9):
/// a controller-set change or one-key high-risk statement
/// ([`AuthorityEvent::ControllerSetChange`](rtk_proto::AuthorityEvent::ControllerSetChange)), a
/// controller veto ([`ControllerVeto`](rtk_proto::AuthorityEvent::ControllerVeto)), or a device,
/// recovery-signer or identity-authority veto or recovery announcement
/// ([`IdentityRecord`](rtk_proto::AuthorityEvent::IdentityRecord)). It is committed
/// journal-first under the principal's scope (§19); the broker evaluates no window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IdentitySubmit {
    /// The event.
    pub event: rtk_proto::AuthorityEvent,
    /// The identity authority's access, when it journals one of its own records for a
    /// principal of its org: a re-issuance, the re-establishment of a contested controller set,
    /// the veto of a one-key set's change, a recovery by code. The last one takes it for the
    /// submitter's own principal too. A submission without one keeps the shape written
    /// before authority access existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<AuthorityAccess>,
}

impl<'de> Deserialize<'de> for IdentitySubmit {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            event: rtk_proto::AuthorityEvent,
            #[serde(default)]
            authority: compat::Newer<Option<AuthorityAccess>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(IdentitySubmit {
            event: fields.event,
            authority: fields.authority.0,
        })
    }
}

/// An identity authority's access to one principal's identity journal (§4.6, §12.9), signed by
/// an identity-authority key the pinned root of the principal's org certifies, shortly before
/// use. It is how the authority reads the journal of a principal that may have no device left,
/// and journals its own records there; it opens nothing else.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuthorityAccess {
    /// The org.
    pub org: OrgId,
    /// The principal whose journal it opens.
    pub principal: PrincipalId,
    /// When the authority signed it.
    pub issued_at: Timestamp,
}

impl rtk_proto::Statement for IdentityAuthorityAccess {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.identity-authority-access",
            rtk_crypto::KeyClass::IdentityAuthority,
        )
    }
}

/// A signed [`IdentityAuthorityAccess`] with the certificate of the key that signed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityAccess {
    /// The signed access.
    pub access: Signed<IdentityAuthorityAccess>,
    /// The signing key's certificate under the org root.
    pub authority: rtk_identity::IdentityAuthorityKeyCertificate,
}

pub use rtk_identity::IdentitySequenced;

/// The broker-signed receipt of a journaled identity event; a retry of the same event returns
/// the receipt of its first commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityReceipt {
    /// The signed receipt.
    pub receipt: Signed<IdentitySequenced>,
}

/// Read a principal's identity journal after a position: the caller's own principal's; with
/// its identity authority's access, a principal of the authority's org; or, through a space the
/// caller and the principal are both members of, a principal of that space, whose identity
/// events are broadcast to every space it belongs to (§4.6, §12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IdentityLogRead {
    /// The principal; only its own devices, its org's identity authority and the members of its
    /// spaces may read it.
    pub principal: PrincipalId,
    /// The last position the reader holds.
    pub after: u64,
    /// The identity authority's access, when another principal's journal is read. A read
    /// without one keeps the shape written before authority access existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<AuthorityAccess>,
    /// The space the caller shares with the principal, when a member reads another principal's
    /// journal. A read without one keeps the shape written before member reads existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<SpaceId>,
    /// The principal's org, with a member's read: where the space's sequencer does not home the
    /// principal, it asks the peer that homes this org for the journal (§18.1). A read without
    /// one keeps the shape written before.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<OrgId>,
}

impl<'de> Deserialize<'de> for IdentityLogRead {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            principal: PrincipalId,
            after: u64,
            #[serde(default)]
            authority: compat::Newer<Option<AuthorityAccess>>,
            #[serde(default)]
            space: compat::Newer<Option<SpaceId>>,
            #[serde(default)]
            org: compat::Newer<Option<OrgId>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(IdentityLogRead {
            principal: fields.principal,
            after: fields.after,
            authority: fields.authority.0,
            space: fields.space.0,
            org: fields.org.0,
        })
    }
}

/// What a device may send without a session about a recovery of its principal (§4.6): the one that the
/// recovered device removed, whose sessions the broker ended, and the person's own device, which
/// reads no broker. Each proves itself against the devices the principal had immediately before the
/// recovery was announced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecoveryAppeal {
    /// Read the recoveries it can object to, or whose contest it can settle.
    Read(Signed<RecoveryRead>),
    /// Object to one of them.
    Object(Signed<rtk_identity::DeviceControllerVeto>),
    /// Remove the device that a contested recovery brought, as a device that holds the controllers
    /// in force.
    Remove {
        removal: Signed<rtk_identity::DeviceSetRemoval>,
        /// The principal's, by which this broker's peers know whose device they shut out (§18.6).
        credential: Box<Signed<rtk_proto::PrincipalCredential>>,
    },
}

/// The read of [`RecoveryAppeal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRead {
    /// The principal.
    pub principal: PrincipalId,
    /// The journal position after which to read. The answer is one page; an empty one is the end.
    pub after: u64,
    /// When it was signed; it is good for the broker's replay window.
    pub at: Timestamp,
}

impl rtk_proto::Statement for RecoveryRead {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.recovery-read",
            rtk_crypto::KeyClass::Device,
        )
    }
}

/// One journaled identity event with its receipt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityLogEntry {
    /// The broker-signed receipt.
    pub receipt: Signed<IdentitySequenced>,
    /// The event.
    pub event: rtk_proto::AuthorityEvent,
}

/// A page of the principal's identity journal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct IdentityLog {
    /// The identity events in the page, in journal order.
    pub entries: Vec<IdentityLogEntry>,
    /// The last journal position the page covered; read on from here.
    pub through: u64,
    /// What the page covers, signed by the broker whose journal it is. A page written before
    /// pages were signed has none (`compat`); a reader moves on through no such page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<Signed<IdentityLogProgress>>,
}

impl<'de> Deserialize<'de> for IdentityLog {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            entries: Vec<IdentityLogEntry>,
            through: u64,
            #[serde(default)]
            progress: compat::Newer<Option<Signed<IdentityLogProgress>>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(IdentityLog {
            entries: fields.entries,
            through: fields.through,
            progress: fields.progress.0,
        })
    }
}

/// What one page of a principal's identity journal covers, signed by the broker whose journal
/// it is (§4.6): the principal, the position the page reads after, the last position it covers
/// and the receipts it holds. A reader moves its position on only through a page whose progress
/// verifies with the key it expects for that principal's journal, so no broker that forwards a
/// page can move a reader on, hold back an entry the page covers, or answer for a journal it
/// does not hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityLogProgress {
    /// Sequencer time before reading the page. Only a dated, signed end
    /// of the log establishes that the objection window has elapsed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<Timestamp>,
    /// The principal whose journal it is.
    pub principal: PrincipalId,
    /// The position the page reads after.
    pub after: u64,
    /// The last position the page covers.
    pub through: u64,
    /// The digest of the page's receipts, in order ([`IdentityLogProgress::receipts`]).
    pub receipts: [u8; 32],
}

impl rtk_proto::Statement for IdentityLogProgress {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.identity-log-progress",
            rtk_crypto::KeyClass::Broker,
        )
    }
}

impl IdentityLogProgress {
    /// The digest that binds a page's progress to its receipts, in order.
    pub fn receipts(entries: &[IdentityLogEntry]) -> Result<[u8; 32], rtk_proto::ProtoError> {
        let receipts: Vec<&IdentitySequenced> = entries
            .iter()
            .map(|entry| &entry.receipt.statement)
            .collect();
        rtk_proto::tagged_digest("ratatoskr.broker.identity-log-receipts", &receipts)
    }
}

/// Read the brokers this broker federates with.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDirectoryRead {}

/// A broker this broker federates with: its broker key and the orgs whose principals it homes,
/// as this broker pins them (§18.1). The principals of those orgs have their identity journals
/// sequenced there, and their receipts signed with this key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerKey {
    /// The peer's broker key.
    pub key: rtk_crypto::VerifyingKey,
    /// The orgs it homes.
    pub orgs: Vec<OrgId>,
}

/// The brokers a broker federates with, signed by it. Its endpoints, which pin its key, verify
/// with these the identity-journal receipts of the principals its peers home (§4.6, §18.1).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDirectory {
    /// The pinned peers.
    pub peers: Vec<PeerKey>,
}

impl rtk_proto::Statement for PeerDirectory {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.peer-directory",
            rtk_crypto::KeyClass::Broker,
        )
    }
}

/// The broker's signed peer directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDirectoryResult {
    /// The directory, signed with the broker key.
    pub directory: Signed<PeerDirectory>,
}

/// A principal's KT entry, published by its org's identity authority (§4.1, §7.6). It replaces
/// exactly the entry whose digest it names, so an older publication can never roll a device or
/// controller set back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KtPublication {
    /// The principal's org.
    pub org: OrgId,
    /// The new entry.
    pub entry: rtk_kt::KtEntry,
    /// The digest ([`kt_entry_digest`]) of the entry it replaces; `None` for the first one.
    pub previous: Option<[u8; 32]>,
    /// The position of the principal's identity journal the entry reflects. It must be the
    /// journal's head: an entry built before the latest device-set change, binding or controller
    /// change was journaled would roll it back, so it is refused. A publication that reflects an
    /// empty journal (`0`) keeps the shape signed before journal positions existed, which names
    /// none and so reflects the empty journal only.
    #[serde(skip_serializing_if = "compat::is_zero")]
    pub journal: u64,
    /// When the identity authority issued it.
    pub issued_at: Timestamp,
}

impl<'de> Deserialize<'de> for KtPublication {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            org: OrgId,
            entry: rtk_kt::KtEntry,
            previous: Option<[u8; 32]>,
            #[serde(default)]
            journal: compat::Newer<u64>,
            issued_at: Timestamp,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(KtPublication {
            org: fields.org,
            entry: fields.entry,
            previous: fields.previous,
            journal: fields.journal.0,
            issued_at: fields.issued_at,
        })
    }
}

impl rtk_proto::Statement for KtPublication {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.broker.kt-publication",
            rtk_crypto::KeyClass::IdentityAuthority,
        )
    }
}

/// The digest a [`KtPublication`] names its predecessor by.
pub fn kt_entry_digest(entry: &rtk_kt::KtEntry) -> BrokerResult<[u8; 32]> {
    Ok(tagged_digest("ratatoskr.broker.kt-entry", entry)?)
}

/// Submit an identity-authority-signed KT publication through any authenticated session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtPublish {
    /// The signed publication.
    pub publication: Signed<KtPublication>,
}

/// The KT head after a publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtPublished {
    /// The log size.
    pub size: u64,
    /// The log root.
    pub root: [u8; 32],
    /// The digest of the published entry, which the next publication names.
    pub entry: [u8; 32],
}

/// Read a principal's current KT entry by its exact ID, as a public KT lookup would (§7.6): the
/// identity authority names it as the predecessor of its next publication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtRead {
    /// The principal.
    pub principal: PrincipalId,
}

/// A principal's current KT entry, if the log holds one, and the log's size: the position the
/// next publication takes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtCurrent {
    /// The entry.
    pub entry: Option<rtk_kt::KtEntry>,
    /// The log's size.
    pub size: u64,
}

/// What a device without an identity posts to `/v1/enrollment/request` for its org's identity
/// authority (§4.2, §4.6). The broker relays the body and reads none of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPost {
    /// The org whose authority is asked.
    pub org: OrgId,
    /// The request, between the device and the authority.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// One relayed request, as the authority takes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    /// The broker holding the device's connection. Request numbers are local to it.
    pub broker: BrokerId,
    /// Names the request in the authority's answer.
    pub id: u64,
    /// The request.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// The authority's answer to one relayed request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAnswer {
    /// The broker holding the device's connection. Request numbers are local to it.
    pub broker: BrokerId,
    /// The request it answers.
    pub id: u64,
    /// The answer.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// An org's identity authority delivers its answers and takes the requests that wait for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentExchange {
    /// Signed by the authority, for the principal whose session this is.
    pub access: AuthorityAccess,
    /// Answers to requests taken before.
    pub answers: Vec<EnrollmentAnswer>,
}

/// Requests waiting for an identity authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentPage {
    /// The requests, oldest first.
    pub requests: Vec<EnrollmentRequest>,
}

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
    /// The generation of `root`: how often the org had rotated its root when it was pinned.
    #[serde(default)]
    pub generation: u64,
    /// The org's signers, whose threshold a rotation of `root` needs (§18.6). Without them the
    /// root changes only by pinning another here.
    #[serde(default)]
    pub signers: Option<rtk_identity::OrgSigners>,
}

impl TrustAnchor {
    /// The root as this anchor pins it, with its generation, signers, namespace and the online
    /// keys certified under it.
    pub fn org_root(&self) -> Result<rtk_identity::OrgRoot, rtk_identity::IdentityError> {
        let mut root = rtk_identity::OrgRoot::new(self.org, self.root)
            .pinned(self.generation, self.signers.clone())?;
        if let Some(namespace) = &self.namespace {
            root.pin_namespace(namespace)?;
        }
        for authority in &self.authorities {
            // One this root did not sign certifies nothing.
            let _ = root.recertify(authority.clone());
        }
        Ok(root)
    }
}

impl TrustAnchor {
    /// Whether `certificate` is one pinned here, or renews one (§4.1). That the root signed it is
    /// for the caller to verify.
    pub fn names(&self, certificate: &rtk_identity::IdentityAuthorityKeyCertificate) -> bool {
        self.authorities
            .iter()
            .any(|pinned| pinned == certificate || certificate.renews(pinned))
    }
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
    /// Principal authenticated at sequencing, retained for author burns after
    /// the original device leaves (§6.10). Only in the sequencer's log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<PrincipalId>,
    /// Internal queue address when another principal uses the same device number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_slot: Option<DeviceId>,
    /// The coordinator's decision on this decline, retained for catch-up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub claim_exhausted: bool,
    /// Effective space and server ceiling at sequencing for a request (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_hop_limit: Option<u32>,
    /// Ancestry verified by this sequencer against a foreign receipt (§6.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proven_parent: Option<(rtk_proto::AncestryDigest, u32)>,
    /// The sender-signed header.
    pub header: SignedHeader,
    /// The MLS ciphertext, or the clear message, as it was sent.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// When the broker sequenced it.
    pub accepted_at: Timestamp,
    /// Its MLS epoch.
    pub epoch: u64,
    /// The wake level granted to each woken principal (absent: `none`).
    pub grants: BTreeMap<PrincipalId, WakeLevel>,
    /// Keep the original interval through replay and offline delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_window: Option<(Timestamp, rtk_types::DurationMs)>,
    /// Broker-confirmed joins and their dispatch ceilings. Old log entries prove no join.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub joins: BTreeMap<PrincipalId, WakeLevel>,
    /// The wake outcome reported to the sender, when a wake was reduced.
    pub wake: Option<Outcome>,
    /// Always absent. It stays so that stored records keep their encoding.
    pub post: Option<()>,
    /// The link of its sender's chain after it, which outlives its header (§8.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<rtk_proto::ChainLink>,
}

/// A sequenced MLS commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    /// Internal queue address when another principal uses the same device number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_slot: Option<DeviceId>,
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
    pub(crate) fn wake_denied(&self) -> bool {
        matches!(self, Self::Message(message) if matches!(message.wake, Some(rtk_types::Outcome::WakeDenied { .. })))
    }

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
            LogRecord::Message(m) => {
                Some(m.sender_slot.unwrap_or(m.header.statement.sender_device))
            }
            LogRecord::Commit(c) => Some(c.sender_slot.unwrap_or(c.header.statement.sender_device)),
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

/// The single-device replacement committed by an inviter for a returning device (§4.6).
pub fn readmitted_device(
    adds: &[Signed<DeviceCertificate>],
    removes: &[DeviceId],
) -> Option<DeviceId> {
    let [added] = adds else { return None };
    let device = added.statement.device;
    removes.contains(&device).then_some(device)
}

/// What the broker signs annotations and receipts with.
pub(crate) struct Signer<'a> {
    pub(crate) broker: BrokerId,
    pub(crate) key: &'a SigningKey,
    pub(crate) franking: &'a BrokerFrankingKey,
}

impl Signer<'_> {
    pub(crate) fn join(
        &self,
        message: MessageRef,
        recipient: PrincipalId,
        level: WakeLevel,
        wake_window: Option<(Timestamp, rtk_types::DurationMs)>,
    ) -> BrokerResult<Signed<rtk_proto::WakeJoin>> {
        Ok(Signed::sign(
            rtk_proto::WakeJoin {
                wake_window,
                message,
                recipient,
                level,
            },
            self.key,
        )?)
    }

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
        let readmitted = match record {
            LogRecord::Commit(c) => readmitted_device(&c.adds, &c.removes),
            _ => None,
        };
        let annotation = DeliveryAnnotation {
            readmitted,
            proven_parent: match record {
                LogRecord::Message(message) => message.proven_parent,
                _ => None,
            },
            request_hop_limit: match record {
                LogRecord::Message(message) => message.request_hop_limit,
                _ => None,
            },
            claim_exhausted: matches!(record,LogRecord::Message(message) if message.claim_exhausted),
            space,
            seq,
            generation,
            delivered_at: record.accepted_at(),
            wake_granted: wake,
            wake_window: match record {
                LogRecord::Message(m) if wake != WakeLevel::None => m.wake_window,
                _ => None,
            },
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

/// The journal entitlement of a newly admitted leaf (§4.6, §18.2). Keeping its receipt
/// with the roster preserves the original admission across rotation and roster recovery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JournalAdmission {
    /// Ordinary membership is known, but journal access still needs home authentication.
    Pending,
    /// Home-authenticated, completed admission at the named sequencer.
    Admitted(Box<Signed<crate::identity_admission::AdmissionReceipt>>),
}

/// How the principal of a roster entry came by a join link (§13.5): the link, who created it, and
/// the threads it may send in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guest {
    pub link: rtk_types::LinkId,
    pub creator: PrincipalId,
    pub threads: BTreeSet<rtk_types::ThreadId>,
}

/// A member device's place in a space: its principal, its key, and the position it joined at
/// (`0` for the space's creator, the adding commit's position for every other device).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RosterEntry {
    /// The principal.
    pub principal: PrincipalId,
    /// The device's certificate.
    pub certificate: Signed<DeviceCertificate>,
    /// The commit (or creation) position it joined at.
    pub joined_at: Seq,
    /// The key the device rotated away from in its latest rotation here (§4.5). A session the
    /// device still authenticates with that key (KT lists it until the rotation is published)
    /// reads the space, and does nothing else in it, so it learns that its rotation landed. An
    /// entry without one keeps the shape stored before rotations existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotated_from: Option<rtk_crypto::VerifyingKey>,
    /// The join-consent the device signed for the space, when the commit that added it carried
    /// one ([`MembershipCommit::consents`]). An entry without one keeps the shape stored before
    /// consents were kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consent: Option<Signed<JoinConsent>>,
    /// `None` preserves earlier local membership authorization. New additions always
    /// have a status, so omitting wire metadata never grants journal authority by default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub journal_admission: Option<JournalAdmission>,
    /// The join link the principal came by, whose threads bound what it sends (§13.5). The
    /// sequencer takes it from its own ticket; a member that came otherwise has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guest: Option<Guest>,
}

impl<'de> Deserialize<'de> for RosterEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            principal: PrincipalId,
            certificate: Signed<DeviceCertificate>,
            joined_at: Seq,
            #[serde(default)]
            rotated_from: compat::Newer<Option<rtk_crypto::VerifyingKey>>,
            #[serde(default)]
            consent: compat::Newer<Option<Signed<JoinConsent>>>,
            #[serde(default)]
            journal_admission: compat::Newer<Option<JournalAdmission>>,
            #[serde(default)]
            guest: compat::Newer<Option<Guest>>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(RosterEntry {
            guest: fields.guest.0,
            principal: fields.principal,
            certificate: fields.certificate,
            joined_at: fields.joined_at,
            rotated_from: fields.rotated_from.0,
            consent: fields.consent.0,
            journal_admission: fields.journal_admission.0,
        })
    }
}

pub(crate) enum MemberKey {
    Current,
    CurrentOrPrevious,
}

impl RosterEntry {
    /// After lookup by device ID, match the principal and the key admitted here (§4.1, §4.5).
    pub(crate) fn matches_caller(&self, caller: &crate::Caller, key: MemberKey) -> bool {
        self.principal == caller.principal
            && self.certificate.statement.device == caller.device
            && (self.key() == caller.key
                || matches!(key, MemberKey::CurrentOrPrevious)
                    && self.rotated_from == Some(caller.key))
    }

    /// The device's key.
    pub fn key(&self) -> rtk_crypto::VerifyingKey {
        self.certificate.statement.device_key
    }

    /// What admitted the device, when its adding commit carried its join-consent.
    pub fn evidence(&self) -> Option<JoinEvidence> {
        Some(JoinEvidence {
            certificate: self.certificate.clone(),
            consent: self.consent.clone()?,
        })
    }
}

/// What the broker knows of a space's membership: the MLS epoch and the member devices. The
/// roster is visible to members and the host (§13.9), never to anyone else.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Roster {
    /// The current MLS epoch.
    pub epoch: u64,
    /// Storage slots, including the pre-collision device numbers. Look
    /// up an authenticated member with both parts of its identity.
    pub members: BTreeMap<DeviceId, RosterEntry>,
    /// The ended stays of devices, so that one that was away can still read up to its removal and
    /// learn of it. A roster without any keeps the shape stored before.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub departed: BTreeMap<DeviceId, Departure>,
    /// Who held a device number first, where another person came in under the same one after the
    /// first had left and this roster had no more room for that departure. The members' devices
    /// don't forget the first holder, so neither may the slots here ([`Self::slot`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub first_holders: BTreeMap<DeviceId, PrincipalId>,
}

impl<'de> Deserialize<'de> for Roster {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            epoch: u64,
            members: BTreeMap<DeviceId, RosterEntry>,
            #[serde(default)]
            departed: compat::Newer<BTreeMap<DeviceId, Departure>>,
            #[serde(default)]
            first_holders: BTreeMap<DeviceId, PrincipalId>,
        }
        let fields: Fields = compat::fields(deserializer)?;
        Ok(Roster {
            epoch: fields.epoch,
            members: fields.members,
            departed: fields.departed.0,
            first_holders: fields.first_holders,
        })
    }
}

/// The latest stay of a device that a commit ended, and those before it that it may not have read to
/// their end: it has to learn of each, and in their order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Departure {
    /// The device as the roster held it.
    pub entry: RosterEntry,
    /// The position of the commit that removed it, the last item it may read.
    pub until: Seq,
    /// Its unread stays before that, oldest first, at most [`MAX_UNREAD`]. One may stand for
    /// several, each of which began with the commit that ended the one before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier: Vec<Stay>,
}

/// From where to where a device was in a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stay {
    /// The position of the commit that added it.
    pub joined_at: Seq,
    /// The position of the commit that removed it.
    pub until: Seq,
}

impl Departure {
    /// Every stay it remembers, oldest first.
    pub(crate) fn stays(&self) -> impl Iterator<Item = Stay> + '_ {
        let latest = Stay {
            joined_at: self.entry.joined_at,
            until: self.until,
        };
        self.earlier.iter().copied().chain([latest])
    }
}

/// How many unread stays before the latest a space remembers of one device. Each of them took a request
/// of that device's own, and a device that is away makes none. So more take one that asks and never gets
/// a Welcome. Then the latest two of which one began with the commit that ended the other are kept as
/// one: whoever reads them tells them apart by that commit. A Welcome that comes late may begin any of
/// them. One is left out only where the device was no member for a time between any two of them.
const MAX_UNREAD: usize = 64;

/// How many departures a roster names, latest first. The others stand in registers of their own.
const MAX_DEPARTED: usize = 256;

/// Where a space keeps the departure of a device that its roster has no more room for.
pub(crate) fn departure_key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("departure", device.as_bytes())
}

pub use rtk_proto::qualified_device;

impl Roster {
    /// The members as a custodian reads them, with the grants that `anchor` names. It admits nobody
    /// while the controls after the anchor are not with it.
    pub(crate) fn custody_head(
        &self,
        anchor: Signed<rtk_proto::custody::GrantAnchor>,
    ) -> rtk_proto::custody::CustodyHead {
        let members = self.members.iter().map(|(id, entry)| {
            let member = rtk_proto::custody::CustodyMember {
                principal: entry.principal,
                key: entry.key(),
                since: entry.joined_at,
            };
            (*id, member)
        });
        rtk_proto::custody::CustodyHead {
            anchor,
            members: members.collect(),
            controls: Vec::new(),
            through: Seq(0),
            more: true,
        }
    }

    /// Preserve the existing queue, cursor and sender chain of the first
    /// holder. The other holder retains its slot when the first leaves.
    pub fn slot(&self, principal: PrincipalId, device: DeviceId) -> DeviceId {
        let matches = |entry: &RosterEntry| {
            entry.principal == principal && entry.certificate.statement.device == device
        };
        let held = |id: &DeviceId| {
            self.members
                .get(id)
                .or_else(|| self.departed.get(id).map(|d| &d.entry))
        };
        let first = held(&device)
            .map(|entry| entry.principal)
            .or_else(|| self.first_holders.get(&device).copied());
        if let Some(first) = first {
            return if first == principal {
                device
            } else {
                qualified_device(principal, device)
            };
        }
        let other = qualified_device(principal, device);
        if held(&other).is_some_and(matches) {
            other
        } else {
            device
        }
    }

    /// Whether an older departure can still tell who held `device` first.
    pub(crate) fn forgot(&self, device: DeviceId) -> bool {
        !self.members.contains_key(&device)
            && !self.departed.contains_key(&device)
            && !self.first_holders.contains_key(&device)
    }

    pub fn member(&self, principal: PrincipalId, device: DeviceId) -> Option<&RosterEntry> {
        self.members
            .get(&self.slot(principal, device))
            .filter(|entry| {
                entry.principal == principal && entry.certificate.statement.device == device
            })
    }

    /// The commit at `seq` removes `device`, which has read the space up to `read` and whose departure
    /// `before` stands in a register, if the roster names none. Returns the departure the roster has no
    /// more room for, which its caller stores under [`departure_key`].
    pub fn remove(
        &mut self,
        device: DeviceId,
        seq: Seq,
        before: Option<Departure>,
        read: Seq,
    ) -> Option<(DeviceId, Departure)> {
        let entry = self.members.remove(&device)?;
        let before = self.departed.remove(&device).or(before);
        let mut earlier: Vec<Stay> = before.iter().flat_map(Departure::stays).collect();
        earlier.retain(|stay| stay.until > read);
        if earlier.len() > MAX_UNREAD
            && let Some(at) = earlier
                .windows(2)
                .rposition(|two| two[0].until == two[1].joined_at)
        {
            earlier[at].until = earlier.remove(at + 1).until;
        }
        earlier.truncate(MAX_UNREAD);
        let left = Departure {
            entry,
            until: seq,
            earlier,
        };
        self.departed.insert(device, left);
        if self.departed.len() <= MAX_DEPARTED {
            return None;
        }
        let oldest = self.departed.iter().min_by_key(|(_, left)| left.until);
        let oldest = oldest.map(|(device, _)| *device)?;
        self.departed.remove(&oldest).map(|left| (oldest, left))
    }

    /// The member principals.
    pub fn principals(&self) -> BTreeSet<PrincipalId> {
        self.members.values().map(|m| m.principal).collect()
    }

    /// The devices of `principal`.
    pub fn devices_of(&self, principal: PrincipalId) -> impl Iterator<Item = DeviceId> + '_ {
        self.members
            .values()
            .filter(move |m| m.principal == principal)
            .map(|m| m.certificate.statement.device)
    }
}

/// How a recipient device sees one log item, decided from the record alone, so the live
/// fan-out and a catch-up read deliver exactly the same frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ViewClass {
    /// Not for this device (before it joined).
    Skip,
    /// A message outside this member's audience: its header alone (§6.3), which the member needs
    /// to move its cursor and to continue the sender's chain. It is no delivery of the message.
    Header,
    /// An application message, with the wake level granted to the recipient's principal.
    Message(WakeLevel),
    /// A delivery with recipient-specific proof of coalescing.
    Joined(PrincipalId),
    /// A commit, to an existing member.
    Commit,
    /// A commit's Welcome, to a device it adds.
    Welcome,
    /// An authority notice.
    Notice,
}

impl ViewClass {
    /// A legacy recipient sees the same item without the optional proof.
    pub(crate) fn negotiated(self, joins: bool) -> Self {
        match self {
            Self::Joined(_) if !joins => Self::Message(WakeLevel::None),
            class => class,
        }
    }
}

/// One recipient: a device, its principal, the position it joined at and, for one that was removed,
/// the position of its removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Recipient {
    pub(crate) slot: DeviceId,
    pub(crate) device: DeviceId,
    pub(crate) principal: PrincipalId,
    pub(crate) joined_at: Seq,
    pub(crate) until: Option<Seq>,
}

/// Common audience check for prepared queue pointers and the eventual delivery view.
pub(crate) fn addressed(audience: &Audience, principal: PrincipalId) -> bool {
    match audience {
        Audience::ThreadSubscribers => true,
        Audience::Principals(set) => set.contains(&principal),
    }
}

/// What `recipient` receives for item `seq`.
pub(crate) fn classify(record: &LogRecord, seq: Seq, recipient: Recipient) -> ViewClass {
    if seq < recipient.joined_at || recipient.until.is_some_and(|until| seq > until) {
        return ViewClass::Skip;
    }
    match record {
        LogRecord::Message(m) => {
            if !addressed(&m.header.statement.audience, recipient.principal) {
                return ViewClass::Header;
            }
            if m.joins.contains_key(&recipient.principal) {
                return ViewClass::Joined(recipient.principal);
            }
            ViewClass::Message(
                m.grants
                    .get(&recipient.principal)
                    .copied()
                    .unwrap_or(WakeLevel::None),
            )
        }
        LogRecord::Commit(c) => {
            // A device whose leaf it replaces (§4.6) reads the commit: its old leaf has to judge it.
            if !c.removes.contains(&recipient.slot)
                && c.adds.iter().any(|cert| {
                    cert.statement.principal == recipient.principal
                        && cert.statement.device == recipient.device
                })
            {
                ViewClass::Welcome
            } else {
                ViewClass::Commit
            }
        }
        LogRecord::Notice(_) => ViewClass::Notice,
    }
}

/// Shared frames for live fan-out. Recipient-specific proofs are prepared separately.
pub(crate) fn classes(record: &LogRecord) -> Vec<ViewClass> {
    match record {
        LogRecord::Message(m) => {
            let mut levels: BTreeSet<WakeLevel> = m.grants.values().copied().collect();
            levels.insert(WakeLevel::None);
            let mut classes: Vec<_> = levels.into_iter().map(ViewClass::Message).collect();
            if matches!(m.header.statement.audience, Audience::Principals(_)) {
                classes.push(ViewClass::Header);
            }
            classes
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
        (LogRecord::Message(m), ViewClass::Joined(recipient)) => {
            let annotation = signer.annotation(space, seq, generation, record, WakeLevel::None)?;
            let level = *m
                .joins
                .get(&recipient)
                .ok_or(BrokerError::Failed("missing joined wake"))?;
            let join = signer.join(
                annotation.statement.message_ref(),
                recipient,
                level,
                m.wake_window,
            )?;
            rtk_proto::Frame::wrap(
                0,
                &rtk_proto::JoinedDelivery {
                    delivery: rtk_proto::Deliver {
                        annotation,
                        header: m.header.clone(),
                        mls: m.mls.clone(),
                    },
                    join,
                },
            )?
        }
        (LogRecord::Message(m), ViewClass::Message(wake)) => rtk_proto::Frame::wrap(
            0,
            &rtk_proto::Deliver {
                annotation: signer.annotation(space, seq, generation, record, wake)?,
                header: m.header.clone(),
                mls: m.mls.clone(),
            },
        )?,
        (LogRecord::Message(m), ViewClass::Header) => rtk_proto::Frame::wrap(
            0,
            &rtk_proto::Deliver {
                annotation: signer.annotation(space, seq, generation, record, WakeLevel::None)?,
                header: m.header.clone(),
                mls: Vec::new(),
            },
        )?,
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
