//! Services: the endpoint library ("the library").
//!
//! PRD sections implemented by this core pass: §4.1–§4.6 (device identity and keys through the
//! key store, enrollment client side, admission checks (a)–(f) at every member, join-consent
//! before any Welcome, the pre-send rule with its change banner and ceremony hold, recovery and
//! safe rejoin with the monotonic state generation), §4.9 (session proof of possession), §4.10
//! (capability tokens checked at every boundary, `policy-input-stale`), §5 (frames over a
//! `FrameTransport`, cursor resume, scoped send idempotency, offline outbox, reconnect), §5.1
//! (bundles with freshness stamps, `bundle-stale`, `offline-stale`, crash-safe import, the
//! stale-authority gate), §6.1–§6.5 (spaces from signed templates, threads, typed requests with
//! capability tokens, header honesty, the seven-step validation pipeline, dispatch gates and the
//! tool gate), §6.7–§6.13 (replies and gated quotes, mentions, approvals, reactions, progress,
//! edits as supersede, notices, endpoint-local reminders, direct and note-to-self spaces and
//! `rtk dm`, locators, registers with CAS), §7.1–§7.4 (MLS through `rtk-mls`, with its state
//! committed in the endpoint transaction), §8.1–§8.5 (erasure after burn, recipient-copy burns,
//! view-once claims, the per-space burn feed and its sync gate), §10.3–§10.4 (the
//! [`EffectRunner`], journal-first, with replacement-executor takeover), §18.5 (equivocation
//! detection), §19 (`broker-record-regressed`), §20 (automation pauses under a warning).
//!
//! # Shape
//!
//! An [`Endpoint`] owns one private SQLite database ([`rtk_store::EndpointStore`]). Every
//! read/decide/write sequence runs as one `BEGIN IMMEDIATE` transaction on the bounded
//! [`rtk_crypto::ComputePool`], never on the I/O executor; OpenMLS state lives in the same
//! transaction ([`rtk_mls::MlsKv`] over it), so MLS state commits atomically with the outbox and
//! history rows it belongs to and rolls back with them. Application openings across spaces
//! can be prepared on the pool before this transaction, which rechecks their inputs (§15.1).
//! Decisions come from the tier-1 crates:
//! admission from `rtk-identity`, authority and consent from `rtk-policy`, burn from
//! `rtk-retention`, wake from `rtk-wake`, sequencing and effects from `rtk-delivery`.
//!
//! A [`BrokerClient`] drives one broker session over any [`rtk_proto::FrameTransport`]: it
//! authenticates with a device-certified session key, resumes every space from its cursor,
//! flushes the offline outbox with stable idempotency keys, feeds deliveries through the
//! validation pipeline, and reconnects with bounded backoff. [`WssConnector`] dials the broker
//! over WSS with automatic HTTPS fallback through `rtk-net`. The [`EffectRunner`] runs every E2/E3 effect journal-first
//! through the client, with failpoints `executor.pb1`–`executor.pb5` at its persistence
//! boundaries; deliveries carry `endpoint.apply_delivery`, bundle import `import.after_item`.
//!
//! Seams for services built elsewhere are explicit inputs: [`PrincipalFacts`] (device-set chains
//! and KT evidence from KT serving), [`AuthorityFeeds`] (revocation, burn and KT heads from the
//! broker or identity authority), [`BurnFeedEntry`] with a signed head (a space's burn feed
//! served by the broker), device-signed [`CommitterAdmission`](rtk_identity::CommitterAdmission)
//! claims (also carried by the sealed admission control before each Add),
//! Welcome/KeyPackage artifacts the caller carries between endpoints, and the signed
//! [`BurnRequest`](rtk_proto::BurnRequest) the broker's burn path consumes.
#![forbid(unsafe_code)]

#[cfg(feature = "calls")]
pub mod calls;
mod server_keys;

pub mod public_fetch;
mod push;
/// Canonical managed-quote digest from the retention implementation (PRD §6.7).
pub use org_reissue::{CarriedDecision, IssuedCredential, OrgCredentials};
pub use rtk_retention::derivatives::excerpt_digest;

/// Public service contracts for the separately built gateway (PRD B2). These are the
/// same implementations the SDK builds on; no daemon implementation is linked.
#[cfg(feature = "gateway")]
pub mod services {
    pub use crate::keys::bootstrap_ipc_token;
    pub use rtk_api as api;
    pub use rtk_broker::gateway as gateway_protocol;
    pub use rtk_codec as codec;
    pub use rtk_crypto as crypto;
    pub use rtk_custodian as custodian;
    pub use rtk_env as env;
    pub use rtk_identity as identity;
    pub use rtk_ipc as ipc;
    pub use rtk_kt as kt;
    pub use rtk_labels as labels;
    pub use rtk_links as links;
    pub use rtk_mls as mls;
    pub use rtk_net as net;
    pub use rtk_policy as policy;
    pub use rtk_proto as proto;
    pub use rtk_retention as retention;
    pub use rtk_secrets as secrets;
    pub use rtk_secrets::custody;
    pub use rtk_store as store;
    pub use rtk_types as types;
    pub use rtk_webhooks::Ed25519VerifyingKey;
    pub use rtk_webhooks::http_signatures;
}

mod acceptance;
mod acknowledgment;
mod activation;
pub use activation::{
    ActivationEnd, ActivationRun, FollowedRegister, OpenRequest, OpenRequestPage, Unread,
    UnreadPage, WokenMessage,
};
mod admission_key;
pub use acceptance::{AcceptanceView, EvidenceCitation};
mod andon;
mod approval;
mod archive;
mod arguments;
pub use arguments::{
    DecodedValue, canonical_json, decode_json, decode_untyped, encode_json, is_arguments_schema,
};
mod attachment;
mod auto_admit;
pub use auto_admit::AutoAdmitRule;
mod availability;
pub use availability::{Availability, MemberAvailability, QuietHoursShown};
mod authority;
mod backup;
mod blocks;
pub use blocks::BLOCK_ACTIONS;
mod bridge_approval;
mod bridge_support;
mod budget;
mod bundle;
mod burn;
mod capability;
pub use bridge_approval::{
    ATTACHMENT_CONTROL as BRIDGE_ATTACHMENT_CONTROL, ApprovalAsk, BridgeAnnouncement,
    BridgeApproved, BridgeAttachment, BridgeDeclaration, EgressWebhook, HeldAttachment,
    MIRROR_APPROVAL, OP as BRIDGE_ATTACH_OP, RELAY_LABEL, SecretApproval, SecretChangeAsk,
    SecretRelayAsk, SecretTopUpAsk, StandingApproval, UNPROTECTED_FIELDS, attachment_of,
    platform_display, platform_effect,
};
pub use bridge_support::{BridgeCandidate, BridgeMessage, ControlRecord, MessageFacts};
mod burn_sync;
mod ceremony;
mod chain;
mod client;
mod compaction;
mod conditions;
mod conformance;
mod consent;
mod consent_ask;
pub use consent_ask::{Incoming, Inquiry};
mod consent_review;
mod contacts;
mod contradiction;
mod contradiction_notice;
pub mod controller_trace;
mod coordination;
mod credential_renewal;
mod custodian_kt;
mod custody_evidence;
mod declaration;
mod delegate;
mod departure;
mod derivation;
mod device_changes;
mod device_history;
mod device_rotation;
pub use device_rotation::{DEVICE_ROTATION_CONTROL, DeviceRotationNotice};
mod diagnostics;
pub use diagnostics::{MessageExplanation, MessageTrace, RoleObservation};
mod directory;
pub use directory::{CardEdit, Listing, PrincipalDisclosure, SpaceCard};
mod dispatch;
mod effect;
mod egress;
mod registrations;
pub use registrations::{NOTIFY_CONTROL, Registration as ExportRegistration};
mod endpoint;
mod error;
mod evidence;
mod extension;
pub mod external;
pub use egress::{EgressGrowth, OrgDestinations, StandingPath};
pub use join_link::{Guest, JoinLinks, MAX_JOIN_USES};
pub use link_enroll::{EnrollSpec, LinkAnswer, LinkEnrollment};
pub use link_join::{LinkParty, LinkRedemption, OpenedJoinTicket};
mod facts;
mod first_code;
mod transparency;
mod transparent;
pub use consent_review::{ConsentReview, ConsentUnderReview};
pub use transparency::{KT_CHECKPOINT_PATH, KT_LOOKUP_PATH, kt_lookup_proof, kt_lookup_request};
pub use transparency::{
    KtSource, LogFork, MonitorState, OperatorChange, OperatorObservation, TransparencyStatus,
    alert_id, describe_alert,
};
mod gateway_inventory;
mod governance;
pub mod identity_ops;
pub mod installation;
mod runtime_facts;
pub use gateway_inventory::{
    GATEWAY_UNMEDIATED_PATH, GATEWAY_UNNAMED_SERVICES, GatewayInventory, StatedModel, Undeclared,
};
#[cfg(feature = "gateway")]
mod gateway_read;
mod handling;
mod handoff;
mod identity_bindings;
pub use identity_bindings::replay_authority;
mod identity_card;
mod identity_confirm;
mod identity_journal;
mod identity_kt;
pub use identity_kt::{MailEncryptionBinding, MailSigningBinding, NamedKey};
mod contact;
mod identity_link;
mod identity_recovery;
mod identity_ticket;
mod parent_ticket;
pub use parent_ticket::{
    AddedAgent, AgentTicketRefusal, AgentTicketRequest, AgentTicketRules, MayAddAgents, OpenTicket,
    OpenTickets, OpenTicketsRequest,
};
mod probation;
pub use probation::OwnProbation;
mod introduction;
mod join;
mod join_flow;
mod join_packages;
mod let_in;
mod space_archive;
pub use contact::{
    IntroductionKey, IntroductionStatus, SentIntroduction, WelcomeRefusal, Withdrawn,
};
mod join_link;
pub use introduction::Introduction;
pub use space_archive::{ArchivedMessage, SpaceArchive, archive_warning};
mod keys;
mod label_state;
mod ledger_retention;
mod lineage;
mod link_enroll;
mod link_join;
mod link_refusal;
pub mod links;
mod org_handles;
pub use label_state::{LabelStateSnapshot, SpaceInventories};
pub use org_handles::{HandleChange, SuccessorIdentity};
pub mod local_broker;
mod local_delegate;
mod mention;
mod missed;
mod monetary;
mod native_broker;
mod newcomer;
pub mod pair_service;
mod partner;
pub mod provision;
mod sequencer;
mod succession;
pub use native_broker::UnpublishedSpace;
pub use partner::{MAX_PARTNERS, PartnerList, PartnerOrg};
pub use succession::{
    FreshArchive, FreshDraft, LateChange, LateList, LateStep, Losses, WaitingChanges, files_ahead,
};
mod state_control;
#[cfg(feature = "test-support")]
pub use newcomer::FalseState;
pub use newcomer::StateConfirmation;
mod operational;
mod operator_labels;
pub use operator_labels::{GUEST_ROUTE, PARTNER_EXPOSURE};
mod ops;
mod org_reissue;
mod quiet_hours;
mod quorum;
mod reminder;
pub use conditions::CustodyObservations;
pub use reminder::{Reminder, ReminderId};
pub use security_answers::{CheckedConditions, HeldVisibility};
mod openings;
mod outbound;
mod outbox;
mod permission;
mod posts;
mod posture;
mod preflight;
pub use preflight::{EndpointPreview, RequestPreviewInput, SendPreview, SendPreviewInput};
mod opening;
mod qr;
mod read_claim;
mod receive;
mod recovery_evidence;
mod recovery_handoff;
pub use identity_ticket::{
    FirstDeviceDecision, TicketBearer, TicketHandoff, TicketPresented,
    binding_of as presented_recovery_binding, presentation_rendering,
};
pub use recovery_handoff::{BackupRecipient, RECOVERY_CODE_CONTEXT, ReleasedCode};
mod broker_consent;
mod reinitialize;
mod rejoin;
mod removal;
mod reporting;
mod reputation;
mod request;
mod request_close;
mod reshare;
mod resumption;
pub use reshare::Provenance;
mod request_lifecycle;
mod safety;
mod search;
mod security_answers;
mod summary;
#[cfg(feature = "surface")]
mod surface;
#[cfg(feature = "surface")]
pub use surface::HistoricalMessage;
mod transmission;
pub use summary::{CONTROL as SUMMARY_CONTROL, SummaryContent};
mod secret_audit;
mod secret_carry;
mod secret_consent;
mod secret_delivery;
#[cfg(feature = "secret-driver")]
pub mod secret_driver;
pub mod secret_gate;
mod secret_proof;
mod secret_standing;
mod secret_word;
mod set_aside;
mod space;
mod space_close;
pub use removal::{Removal, RemovalCause, SignedRemoval};
pub use space_close::SpaceClosure;
pub mod space_management;
mod store;
#[doc(hidden)]
pub use store::{Work, watch_work};
mod trust;
mod verification;
mod who;
mod withdrawal;
pub use broker_consent::BrokerConsentDisclosure;
mod https;
mod wss;

pub use admission_key::{
    AdmissionPublicKey, AdmissionReceiver, EncryptedJoinRequest, JoinRequestData,
};
pub use andon::{Andon, AndonScope, AndonTarget, JoinedLater};
pub use archive::{
    ArchiveConsent, ArchiveId, ArchivePackage, ArchivePlan, ArchiveSystem, ArchivedCiphertext,
};
pub use attachment::{
    AttachmentInfo, BlobTransport, PreparedAttachment,
    validate_metadata as validate_attachment_metadata,
};
pub use authority::{
    AuthorityAction, AuthorityRules, AuthoritySnapshot, AuthorityView, ExportGrant,
};
pub use backup::{
    BACKUP_OPERATION, BackupEnvelope, BackupMetadata, BackupOmission, BackupPlan, BackupRestored,
    BackupSystem, CreatedBackup, MAX_BACKUP_HISTORY, RestoredBackup, RestoredMessage,
    SpaceContents,
};
pub use budget::BudgetReservation;
pub use bundle::{BundleHandoff, BundleImport, ImportedItem};
pub use capability::IssuerKey;
pub use ceremony::{
    AddedDevice, AdmissionApproval, AirlockDecision, CeremonyLabel, ContradictionDecision,
    EvidenceGapDecision, GapResolution, GrowthDecision, HumanApprovalDecision,
    IntroductionDecision, RecoverySetupDecision, RenderedProposal, Separation, TypedDecision,
    complete as verify_confirmation, decision as proposal_decision, proposal as make_proposal,
    render as render_proposal,
};
pub use client::{
    BrokerClient, ClientStatus, Connector, MAX_APPLY_ATTEMPTS, SESSION_BATCH_OP, SessionBatch,
    SessionStep,
};
pub use conformance::{ReleaseTrust, VerifiedRelease};
pub use contradiction::{Acknowledge, EVIDENCE_CONFLICT, Fork, Regression, Trouble};
pub use contradiction_notice::{ContradictionNotice, StoppedSpace};
pub use custody_evidence::AuthorityChanges;
pub use declaration::{DeviceKeys, IssuedPosture};
pub use delegate::{
    DelegateAttribution, DelegateContext, DelegateRequestInfo, DelegatedEndpoint, GATEWAY_READ,
};
pub use departure::{Departure, DepartureReason};
pub use derivation::{
    DerivedContent, ExportSelection, ExportSystem, ProjectionCopy, ProjectionManifest,
};
pub use dispatch::{Dispatched, InboxEntry, InboxState, SealedBodyView, WakeLimits};
pub use effect::steps::{Step, Steps, Unsettled};
pub use effect::{
    CLAIM_LEASE, CallResult, Disclosure, DisclosureEvidence, EffectOutcome, EffectPermit,
    EffectRunner, EffectStanding, EffectTarget, ExternalDeclaration, ExternalResponse,
    ExternalSystem, HttpSystem, LookupAnswer, Shown,
};
pub use endpoint::{Endpoint, EndpointConfig, Identity, TrustAnchors};
pub use error::{
    CLOCKS_APART, ConsentRefused, DATED_AHEAD, NotifyRefused, Result, SdkError, Withheld,
};
pub use evidence::EvidenceHead;
pub use extension::VerifiedRequest;
pub use facts::{
    AuthorityFeeds, BurnFeedEntry, ChainEntry, DeviceRemoval, KeyRotationRecord, KtProof, KtTrust,
    PrincipalFacts, RecoveryBinding, RecoveryChange,
};
pub use first_code::AcceptedCode;
#[cfg(feature = "gateway")]
pub use gateway_read::{GatewayDisclosure, GatewayRecipients, PreparedGatewayRead};
pub use governance::{
    ControllerWrite, GrantIssuance, GrantPublication, GrantRecord, Replacement, RoleEdit,
    RoleMutation, RoleRecord, RoleWrite,
};
pub use handoff::{
    IngestAttachments, IngestEvent, IngestRoute, SecretDeliveryConstraints, VerifiedSecret,
};
pub use identity_card::{HoldReason, IdentityCard, StoredIntroductions};
pub use identity_confirm::IdentityOutcome;
pub use identity_journal::{IdentityNotice, RevealStanding, proposal_id};
pub use identity_link::{DeviceSetNotice, LinkProposal};
pub use join::{JoinHandoff, JoinIntent, JoinRequestInfo};
pub use join_flow::{JoinDriver, JoinProgress, JoinStatus};
pub use keys::{DEVICE_KEY, SealedLocal, WRAP_KEY};
pub use local_delegate::{DelegateEnd, DelegateScope, LocalDelegate, delegate_principal};
pub use mention::{ALL_MEMBERS_ROLE, MentionPullAllowance, PULL_LIFETIME};
pub use monetary::RequestCharge;
pub use ops::{
    ApprovalRequest, LocatorResolution, MentionResult, NoticeView, ObservedError, Quoted,
    RegisterValue, ReplyMeta, ReplyState, RequestSnapshot, RequestSpec, RequestTerms,
    WATCH_OPERATION, native_locator, parse_locator, web_locator,
};
pub use outbound::OutboundEvent;
pub use outbox::{Compose, OutboxId, OutboxStatus, RequestHeader};
pub use posts::{FoundPosts, Post};
pub use posture::{ControllerLocation, MemberPosture};
pub use push::{PingDecision, PushPlatform, PushStatus};
pub use qr::QrReceiver;
pub use quiet_hours::{BrokerQuietHours, QuietHoursReach, QuietHoursView};
pub use quorum::{QuorumProgress, QuorumRecord, QuorumWakeSpec};
pub use read_claim::{ReadClaimGrant, ReadClaimRequest, ViewTombstone};
pub use receive::{
    DeliveryReport, Erasure, HistoryEntry, HistoryStatus, Refusal, VisibleMessage, item_error,
};
pub use recovery_evidence::{
    DeviceState, EpochObservation, PeerGeneration, StartupChallenge, StartupEvidence,
};
pub use reinitialize::{
    RecoveryAgreement, RecoveryAnswer, RecoveryInvitation, RecoveryMembership, RecoveryProposal,
    ReinitializationDecision, ReinitializationPlan,
};
pub use rejoin::{RejoinRequest, RejoinState, StartupState};
pub use reporting::{
    EncryptedReport, MAX_REASON, MAX_REPORTED, REPORT_OPERATION, ReceivedReport, ReportBundle,
    ReportDraft, ReportPlan, ReportRecipient, ReportSystem, ReportedMessage, Reporting,
    ReportingPolicy, VerifiedMessage,
};
pub use reputation::{
    REPUTATION_HALF_LIFE, REPUTATION_RESPONSE_CONTROL, ReputationResponse, ReputationSignal,
    ReputationView, SignalId, SignalKind,
};
pub use rtk_broker::quorum::QuorumTarget;
pub use rtk_broker::wire::{PostOrder, SecretRevocationAck};
pub use rtk_identity::{BindingEvidence, BindingRevocationProof};
pub use rtk_kt::ForkResponse;
pub use rtk_labels::evidence as build_evidence;
pub use rtk_retention::report::REPORTING_LIMITS;
pub use secret_consent::{OfferedSecret, SecretConsent, SecretRecipient};
pub use secret_delivery::SecretDeliveryRequest;
pub use secret_gate::SecretGateState;
pub use secret_proof::is_carried_gift;
pub use secret_standing::{GivenSecret, SecretEnd, SecretGift, SecretStanding};
pub use secret_word::SECRET_WORD_LASTS;
pub use space::{
    AirlockItem, DirectSpace, IncomingDirect, Invitation, JoinDecision, JoinOffer, MemberClasses,
    MembershipChanges, PendingAdmission, PolicyStatement, RegisterWriters, SpaceInfo, SpaceKind,
    SpacePolicy, SpacePosition, SpaceState, Welcome,
};
pub use trust::{OrgRootStatement, RootDifference};
pub use verification::VerifiedWithin;
pub use who::{AgentOf, Name, Who};
pub use wss::{EXPORTER_LABEL, WssConnector, WssTransport};
