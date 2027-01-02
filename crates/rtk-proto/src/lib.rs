//! Contracts: every core wire structure of Ratatoskr's one wire protocol, the records the
//! journals hold, the frames, and the message typestate.
//!
//! PRD sections implemented: §3.3 (the host-visible metadata contract: the header carries only
//! what the broker enforces or routes on), §4.1–§4.3 (device certificates, principal credentials,
//! controller sets, join-consent), §4.9 (session authentication by session-key proof of
//! possession), §5 (frames, size-padding buckets, cursor resume, scoped send idempotency), §5.1
//! (bundles: freshness stamp, limits, QR reassembly), §6.3 (public header, sealed body, delivery
//! annotations), §6.4 (the validation pipeline's typestate), §6.7–§6.9 and §6.12–§6.13 (sealed
//! replies, quotes, mentions, locators, register writes, approvals, reactions, progress), §7.10
//! (disclosure intents), §7.11 (secret payloads and the custodian protocol), §8.5–§8.6 (burn
//! notices, tombstones), §9.1–§9.2 (checkpoints, issuer-labeled receipts), §10.3 (attempt and
//! outcome records), §12.9 (consent manifests, controller statements, derivative policies), §13.1
//! (cards), §19 (journal entries, authority and evidence events), §20.1 (ceremony proposals and
//! confirmations), §23.4 (capability offers, selections, negotiation).
//!
//! Every structure is encoded in RCE (`rtk_codec`), and every signature covers
//! `RCE(domain_tag) ‖ RCE(value)` under an `rtk_crypto::StatementClass` that names the one key
//! class allowed to sign it ([`sign::classes`]).
//!
//! # Public API
//!
//! - **Signing:** [`Statement`], [`Signed`], [`tagged_digest`], [`sign::classes`].
//! - **Messages:** [`PublicHeader`] (the §6.3 fields; no reply, mention, locator,
//!   register-name, or secret field) and [`SignedHeader`]; [`SealedBody`] (the ten sealed fields,
//!   encoded only as zeroizing padded plaintext) with [`Payload`] and the sealed reference types;
//!   [`DeliveryAnnotation`] (broker-signed, separate from the header).
//! - **Transparent spaces (§6.2):** [`ClearMessage`] and [`ClearFrame`], the clear counterpart
//!   of MLS framing; [`travels_clear`].
//! - **Typestate (§6.4):** [`UnvalidatedMessage`] → ([`Opened`], [`AdmissionChecked`],
//!   [`HeaderHonest`], [`RequestChecked`], [`ConsentApplied`]) → [`ValidatedMessage`] →
//!   ([`GatesPassed`], and [`DispatchRecorded`] for a per-principal burn trigger) →
//!   [`DispatchableMessage`].
//! - **Records:** [`Receipt`] (15 kinds, issuer-checked), [`BurnNotice`], [`Tombstone`],
//!   [`BurnAuthorization`], [`Checkpoint`], [`Approval`], [`AttemptRecord`], [`OutcomeRecord`],
//!   [`ReconciliationRecord`], [`DisclosureIntent`], [`EvidenceEvent`] (an attempt and its
//!   disclosure intent as one append), [`AuthorityEvent`] (the twelve §19 categories).
//! - **Journals:** [`Scope`], [`JournalEntry`], [`JournalHead`], [`verify_chain`].
//! - **Identity and consent:** [`DeviceCertificate`], [`CustodianKeyCertificate`],
//!   [`PrincipalCredential`], [`ControllerSet`], [`JoinConsent`], [`ConsentManifest`],
//!   [`ConsentRule`], [`DerivativePolicy`], [`ControllerStatement`],
//!   [`SignedControllerStatement`].
//! - **Negotiation and sessions:** [`CapabilityOffer`], [`CapabilitySelection`], [`negotiate`],
//!   [`check_requirements`]; [`ClientHello`], [`BrokerChallenge`], [`SessionProof`],
//!   [`SessionProve`], [`SessionReady`], [`SessionResume`], [`FrameBatch`],
//!   [`HttpRequestProof`].
//! - **Frames:** [`Frame`], [`FrameBody`], the core bodies ([`SendMessage`], [`SendAccepted`],
//!   [`Deliver`], [`Receipts`], [`Denial`], [`CursorRead`], [`CursorEnd`], [`AttemptAppend`],
//!   [`AttemptAck`], [`Refused`], [`Overloaded`]), the [`FrameTransport`] trait and the bounded
//!   [`MemoryTransport`].
//! - **Custodian protocol:** [`UseRequest`] (E2/E3 uses carry `attempt_id` and `ext_key`),
//!   [`IngestRequest`], [`RelayRequest`], [`ReserveRequest`] and their results.
//! - **Bundles:** [`UnverifiedBundle`] (a decoded file; verify the exporter's signature to get a
//!   [`Bundle`]), [`FreshnessStamp`], [`BundleItem`], [`split_export`], [`QrPart`],
//!   [`QrReassembly`].
//! - **Ceremonies and cards:** [`Proposal`], [`CeremonyConfirmation`], [`rendered_digest`];
//!   [`Card`].
//!
//! Errors are [`ProtoError`] and [`TransportError`], both `rtk_types::HasOutcome`.
#![forbid(unsafe_code)]

/// Encodings that gained a field after records and frames without it were written
/// (architecture §4.2, §19). The newer field is written only when it holds a value, so a record
/// or frame without one keeps the shape written before the field existed (both shapes read back
/// byte for byte, and earlier readers still read it); a signature over the earlier shape still
/// verifies. RCE's strict struct decoder needs the exact field count, so these are read as a
/// map of their fields, which keeps its canonical key order, unique keys and limits; a newer
/// field written with its default value is not canonical and is refused.
pub mod compat {
    use serde::{Deserialize, Deserializer, de::Error as _};

    /// `T`, the derived shape of a versioned encoding (its newer fields [`Newer`], defaulted),
    /// read from its fields.
    pub fn fields<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        struct Fields<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Fields<T> {
            type Value = T;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the fields of a versioned encoding")
            }
            fn visit_map<M: serde::de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        deserializer.deserialize_map(Fields(std::marker::PhantomData))
    }

    /// A newer field as read: absent (its default), or present with any other value.
    #[derive(Default)]
    pub struct Newer<T>(pub T);

    impl<'de, T: Deserialize<'de> + Default + PartialEq> Deserialize<'de> for Newer<T> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let value = T::deserialize(deserializer)?;
            if value == T::default() {
                return Err(D::Error::custom("a newer field written with its default"));
            }
            Ok(Newer(value))
        }
    }

    /// Whether a newer mark holds its default.
    pub fn is_unset(value: &bool) -> bool {
        !*value
    }

    /// Whether a newer counter holds its default.
    pub fn is_zero(value: &u64) -> bool {
        *value == 0
    }
}

pub mod admission;
mod annotation;
mod approval;
mod authority;
mod body;
mod bundle;
mod burn;
mod card;
mod ceremony;
mod clear;
mod consent;
mod custodian;
pub mod custody;
mod effect;
pub mod endpoint_feeds;
mod error;
pub mod files;
mod frame;
mod header;
mod identity;
mod ids;
mod journal;
mod json;
mod message;
mod negotiation;
mod receipt;
mod session;
pub mod sign;

pub use annotation::{DeliveryAnnotation, SignedAnnotation, WAKE_WINDOW, WakeJoin};
pub use approval::{
    Approval, ApprovalDecision, ApprovalDigest, ApprovalScope, HumanApprovalDecision, args_digest,
    operation_digest,
};
pub use authority::{
    AuthorityCategory, AuthorityEvent, LinkEnd, RegistrationKind, RevocationTarget,
    VisibilityTarget,
};
pub use body::{
    AndonControl, AndonScope, ApprovalRequestPayload, Attachment, ControlPayload, DefectReport,
    Excerpt, ExtensionOrigin, ExternalPayload, InterruptPayload, IntroductionPayload, Locator,
    LocatorKeyId, LocatorKind, LocatorTarget, Mention, MentionTarget, MessageLineage,
    NoticePayload, Payload, ProgressPayload, Quote, Reaction, ReactionToken, RegisterWrite,
    RequestPayload, ResultPayload, ResultStatus, SealedBody, SecretEnvelope, SecretPayload,
    Severity, TextPayload, TrustFloor,
};
pub use bundle::{
    Bundle, BundleItem, BundleManifest, FeedHead, FreshnessStamp, HighWaterMarks, KtTreeHead,
    MAX_BUNDLE_ITEMS, MAX_BUNDLE_LEN, MAX_QR_PART_LEN, MAX_QR_PARTS, Mark, QrPart, QrReassembly,
    UnverifiedBundle, qr_parts, split_export,
};
pub use burn::{
    BurnAuthorization, BurnNotice, BurnRequest, BurnTriggerClass, ChainHead, Checkpoint,
    CompactSigner, CompactStatement, CompactTombstone, Compaction, ProjectionBinding,
    ProjectionEnd, ProjectionProof, SequencerHandover, Tombstone, qualified_device,
};
pub use card::{
    BridgeMode, Card, CardAvailability, CardBridge, CardSubject, EgressSummary, JoinMode,
};
pub use ceremony::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, Presence,
    PresenceStatement, Proposal, RenderedDigest, rendered_digest,
};
pub use clear::{ClearFrame, ClearMessage, travels_clear};
pub use consent::{
    AskAnswer, BindingRole, BridgeTarget, BrokerConsentFilter, ConsentAction, ConsentDecision,
    ConsentManifest, ConsentOpening, ConsentReissue, ConsentRenewal, ConsentRule, ConsentScope,
    ConsentSubject, ControllerSetChange, ControllerSignature, ControllerStatement,
    ControllerStatementBody, DerivativePolicy, DerivativeValue, DeviceNarrowing, RoleBinding,
    SealedConsent, SignedControllerStatement,
};
pub use custodian::{
    CustodianRecipient, CustodyBackup, ExternalClass, IngestOrigin, IngestRequest, IngestResult,
    RelayRequest, RelayResult, RelayTarget, ReserveRequest, ReserveResult, SecretAcceptance,
    SecretAuthority, SecretDeliveryReply, SecretDeliveryRequest, SecretEnd, SecretGift,
    SecretProof, SecretReceipt, SecretRepair, UseEffect, UseRequest, UseResult, secret_handle_id,
    secret_scope,
};
pub use effect::{
    ApprovalConsumption, ArgsCommitment, AttemptCommit, AttemptEvent, AttemptRecord,
    DisclosedObject, DisclosureIntent, DisclosurePath, DisclosureState, EvidenceEvent, ExtKey,
    GapResolution, HostService, OutcomeRecord, OutcomeStatus, RecipientClass,
    ReconciliationCeremony, ReconciliationCommit, ReconciliationRecord, Resolution,
    WebhookEvidence,
};
pub use error::ProtoError;
pub use frame::{
    AttemptAck, AttemptAppend, CursorEnd, CursorRead, Deliver, Denial, Frame, FrameBody,
    FrameTransport, GenerationExchange, JoinedDelivery, MAX_ATTACHMENTS, MAX_FRAME_LEN,
    MemoryTransport, Overloaded, ParentProof, PeerGeneration, Receipts, Refused, SendAccepted,
    SendAudit, SendMessage, TransportError, caps, ops,
};
pub use header::{
    AncestryDigest, Audience, BudgetClaim, CLAIM_LEASE, CapabilityRef, ChainLink,
    DEFAULT_SIZE_BUCKETS, FRANKING_VERSION, HeaderBurnClass, IdempotencyKey, PublicHeader,
    SignedHeader, SizeBucket, StateChange,
};
pub use identity::{
    Admitter, ControllerSet, CredentialRole, CustodianKeyCertificate, DeviceCertificate,
    JoinConsent, KeyMaterial, KeyPackageRef, ObjectionWindows, PasskeyKind, PrincipalCredential,
    PrincipalKind, RejoinPoint, SponsoredAdmission,
};
pub use ids::{BrokerId, ControllerKeyId, LedgerId, RevocationId, SessionId};
pub use journal::{
    DedupKey, EntryHash, JournalEntry, JournalHead, Scope, enrollment_departure_key, verify_chain,
};
pub use json::{Decimal, JsonDocument, JsonForm, JsonValue};
pub use message::{
    AdmissionChecked, ConsentApplied, DispatchPayload, DispatchRecorded, DispatchableMessage,
    GatesPassed, HeaderHonest, Opened, OperationClasses, RequestChecked, UnvalidatedMessage,
    ValidatedMessage, WakeCleared,
};
pub use negotiation::{
    CapabilityOffer, CapabilitySelection, check_requirements, check_unattested, mandatory,
    negotiate,
};
pub use receipt::{Issuer, Receipt, ReceiptIssuer, ReceiptKind, ReceiptSubject};
pub use session::{
    BrokerChallenge, ClientHello, Cursor, FrameBatch, HttpRequestProof, SessionClose, SessionProof,
    SessionProve, SessionReady, SessionResume, transcript,
};
pub use sign::{Signed, Statement, tagged_digest};
