//! Services: the endpoint library ("the library").
//!
//! PRD sections implemented by this core pass: §4.1–§4.6 (device identity and keys through the
//! key store, enrollment client side, admission checks (a)–(f) at every member, join-consent
//! before any Welcome, the pre-send rule's inputs, recovery and safe rejoin with the monotonic
//! state generation), §4.9 (session proof of possession), §5 (frames over a `FrameTransport`,
//! cursor resume, scoped send idempotency, offline outbox, reconnect), §5.1 (bundles with
//! freshness stamps, `bundle-stale`, `offline-stale`, crash-safe import), §6.1–§6.5 (spaces,
//! threads, typed requests with capability tokens, header honesty, the seven-step validation
//! pipeline and dispatch gates), §6.7–§6.13 (replies, mentions, approvals, reactions, progress,
//! edits as supersede, direct and note-to-self spaces, locators, registers with CAS), §7.1–§7.4
//! (MLS through `rtk-mls`, with its state committed in the endpoint transaction), §8.4–§8.5
//! (burn and view-once gates on the endpoint), §10.3 (the [`EffectRunner`]), §19
//! (`broker-record-regressed`).
//!
//! # Shape
//!
//! An [`Endpoint`] owns one private SQLite database ([`rtk_store::EndpointStore`]). Every
//! read/decide/write sequence runs as one `BEGIN IMMEDIATE` transaction on the bounded
//! [`rtk_crypto::ComputePool`], never on the I/O executor; OpenMLS state lives in the same
//! transaction ([`rtk_mls::MlsKv`] over it), so MLS state commits atomically with the outbox and
//! history rows it belongs to and rolls back with them. Decisions come from the tier-1 crates:
//! admission from `rtk-identity`, authority and consent from `rtk-policy`, burn from
//! `rtk-retention`, wake from `rtk-wake`, sequencing and effects from `rtk-delivery`.
//!
//! A [`BrokerClient`] drives one broker session over any [`rtk_proto::FrameTransport`]: it
//! authenticates with a device-certified session key, resumes every space from its cursor,
//! flushes the offline outbox with stable idempotency keys, feeds deliveries through the
//! validation pipeline, and reconnects with bounded backoff. [`WssConnector`] dials the broker
//! over WSS through `rtk-net`.
//!
//! Seams for services built elsewhere (the broker's directory, KT serving, the identity
//! authority, the custodian) are explicit inputs: [`PrincipalFacts`], [`AuthorityFeeds`],
//! [`CommitterAdmission`](rtk_identity::CommitterAdmission) records, and Welcome/KeyPackage
//! artifacts the caller carries between endpoints.
#![forbid(unsafe_code)]

mod bundle;
mod client;
mod dispatch;
mod effect;
mod endpoint;
mod error;
mod facts;
mod keys;
mod ops;
mod outbox;
mod receive;
mod rejoin;
mod space;
mod store;
mod wss;

pub use bundle::{BundleImport, ImportedItem};
pub use client::{BrokerClient, ClientStatus, Connector, SESSION_BATCH_OP, SessionBatch};
pub use dispatch::{Dispatched, InboxEntry, InboxState, SealedBodyView};
pub use effect::{
    EffectOutcome, EffectRunner, EffectTarget, ExternalDeclaration, ExternalResponse,
};
pub use endpoint::{Endpoint, EndpointConfig, Identity, TrustAnchors};
pub use error::{Result, SdkError};
pub use facts::{AuthorityFeeds, BurnFeedEntry, ChainEntry, PrincipalFacts};
pub use keys::{DEVICE_KEY, SealedLocal, WRAP_KEY};
pub use ops::{
    ApprovalRequest, LocatorResolution, MentionResult, NoticeView, Quoted, RegisterValue, Reminder,
    ReminderId, ReplyState, RequestSpec,
};
pub use outbox::{Compose, OutboxId, OutboxStatus};
pub use receive::{DeliveryReport, Erasure, HistoryEntry, HistoryStatus};
pub use rejoin::{RejoinState, StartupState};
pub use space::{
    DirectSpace, Invitation, JoinDecision, JoinOffer, MembershipChanges, PendingAdmission,
    SpaceInfo, SpaceKind, SpaceState, Welcome,
};
pub use wss::{EXPORTER_LABEL, WssConnector, WssTransport};
