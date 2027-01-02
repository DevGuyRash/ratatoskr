//! Services: the Ratatoskr broker and sequencer.
//!
//! PRD sections implemented: §3.3 (the broker sees only host-visible metadata and
//! ciphertext), §3.8 (the signed operator statement), §4.4 (`device-duplicate`), §4.7
//! (revocation enforced after its journal commit), §4.9 (session proof of possession on every
//! binding, edge hardening), §5 (WSS, HTTPS, SSE and long-poll bindings over TLS 1.3, cursor
//! resume, scoped send idempotency, content-free push, attachments as ciphertext chunks), §6.3–
//! §6.4 (broker-signed delivery annotations; header-level checks only; ancestry, also across
//! brokers by the parent's signed receipt), §10.1 and §10.3 (acceptance, deduplication and
//! scheduling in one fenced transaction; the journal-first execution-evidence protocol), §11.2
//! (wake grants), §13.1 and §13.3 (the directory of listed spaces and principals; rate limits
//! and probation), §13.4 and §13.9 (link fetches through the link service; non-enumeration and
//! the uniform not-found), §15.1–§15.2 (one single-writer actor per space, store-once fan-out
//! with pointer queues, catch-up, bounded channels and worker pools, `overloaded`), §17.3
//! (socketless members through frame sinks), §6.2, §6.9 and §17.5 (search, reaction ranking and
//! feeds of transparent spaces),
//! §18.1–§18.3 and §18.6–§18.7 (federation by peering: forwarding to a space's one sequencer,
//! handle resolution through the hosting peer's KT, revocations first, route headers and
//! message-ID deduplication; sequencer leases and generations), §4.6 and §12.9 (each
//! principal's identity journal: controller-set changes, one-key high-risk statements, vetoes
//! and recovery announcements committed journal-first with the sequencer's time, read back by
//! the principal's devices), §7.6 (identity-authority KT publications by compare-and-set),
//! §19 (the authority and execution-evidence journals, startup repair, restore and its two
//! fail-closed modes),
//! Appendix A (the broker as the MLS delivery service, reading framing only).
//!
//! # Public API
//!
//! - [`BrokerBuilder`] assembles a [`Broker`] over any `rtk-store` [`PrimaryStore`] and
//!   [`JournalStore`]; [`launch`] builds one from a [`BrokerConfig`] (the `rtk-broker` binary).
//! - [`BrokerKeys`] (one seed file), [`Leases`] (single node, PostgreSQL row, or Raft cluster),
//!   [`PushDispatcher`] ([`ProviderPush`], [`RecordingPush`]).
//! - The service seams: [`Router`] and [`FrameService`] (frames by `(capability, op)`),
//!   [`LinkService`] (link fetches on `/l/<id>`), [`FrameSink`] with [`Broker::attach_sink`]
//!   and [`SinkSession`] (socketless members), each kind of outbound work in its own
//!   [`PoolClass`] pool; [`Authority`], with every service request, commits the authority
//!   events a service owns (link ends, registration removals) journal-first and reads them.
//! - [`federation`]: peering settings ([`federation::FederationSettings`],
//!   [`federation::Peer`]) and the link protocol ([`federation::PeerMessage`]).
//! - The broker's domain frames and records ([`wire`], [`blob`]), its space policy
//!   ([`SpacePolicy`]), the MLS framing reader ([`mls`]), and its outcomes ([`BrokerError`],
//!   every variant typed).
//!
//! [`PrimaryStore`]: rtk_store::PrimaryStore
//! [`JournalStore`]: rtk_store::JournalStore
#![forbid(unsafe_code)]
pub mod audit;
pub mod burn_feed;
pub mod retention_policy;
pub mod wake_trace;
pub mod witnessing;

mod acknowledgment;
mod authority;
pub mod blob;
mod broker;
pub mod budget;
mod closure;
mod cluster_node;
pub mod compact;
pub mod config;
mod context;
mod delivery_outcome;
mod device_sessions;
mod directory;
mod e1;
pub mod endpoint_evidence;
pub mod endpoint_feeds;
pub mod endpoint_state;
mod enrollment_relay;
mod error;
pub mod federation;
mod feed;
pub mod floor;
#[cfg(feature = "gateway-links")]
pub mod gateway;
mod hub;
mod identity;
pub mod identity_admission;
/// Deciding a traced reading of a principal's journal again (§15.4).
pub mod identity_trace {
    pub use crate::identity::trace::{MACHINE, replay};
}
mod ingest_hook;
mod introduction;
mod journal;
mod journal_move;
mod journal_report;
mod keys;
mod kt;
mod lanes;
mod launch;
mod launch_store;
mod lease;
mod limits;
#[cfg(feature = "gateway-links")]
mod links;
mod member_hook;
mod membership;
pub mod metadata;
pub mod mirror;
pub mod mls;
mod object_store;
mod operator;
mod org_root;
mod partner_hook;
mod partner_keys;
mod partner_return;
mod peer_trust;
#[cfg(feature = "postgres")]
pub mod pg;
mod ping_hook;
pub mod place;
pub mod policy;
mod pool;
mod posts;
mod projection;
mod push;
pub mod quorum;
#[cfg(feature = "raft")]
mod raft;
#[cfg(feature = "raft")]
mod raft_store;
pub mod read_claim;
pub mod registration;
pub mod report_tag;
mod reports;
mod router;
pub mod sequencer_key;
mod server;
mod session;
mod sink;
mod space;
mod tenure;
mod unproven;
pub mod wire;

pub use broker::{Broker, BrokerBuilder, OperatorEntry, OperatorInclusion};
pub use cluster_node::{STOOD_DOWN, add_node};
pub use config::BrokerConfig;
pub use context::Caller;
/// Device identifiers are local to the enrolling principal (§4.4).
pub type DeviceAddress = (rtk_types::PrincipalId, rtk_types::DeviceId);
pub use directory::{Directory, MAX_RESULTS as DIRECTORY_BATCH};
pub use error::{BrokerError, BrokerResult};
pub use journal::{Acceptance, RestoreReport, SPACE_CLOSED, ServingMode, WitnessedHeads};
pub use journal_move::{move_journals, move_journals_held};
pub use journal_report::{JournalReport, JournalSeen};
pub use keys::{
    BrokerKeys, KeyChange, KeyLine, KeyNews, PinnedLog, ServerKeyRotation, ServerLog, cut,
    export_journal_key,
};
pub use kt::{KtLog, logged_principals};
pub use launch::{
    KT_KEY_NAME, KT_ORIGIN, Rebuild, accept_fresh_agreements, accept_loss, change_keys,
    check_fresh_appointment, launch, launch_with_enrollment, launch_with_metadata, open_successor,
    operator_statement, rebuild_succession, retire_vote, selected_succession, succession_offer,
    succession_status, take_over,
};
pub use lease::Leases;
pub use metadata::MetadataExtension;
pub use object_store::object_store_credentials;
pub use operator::{OperatorRelease, earlier_entries};
pub use peer_trust::{KEY_CHANGES, LogSource, MAX_KEY_CHANGES, PeerKt};
pub use policy::SpacePolicy;
pub use pool::PoolClass;
pub use push::{
    APNS_ENDPOINT, Apns, FCM_ENDPOINT, Fcm, ProviderPush, PushDispatcher, PushPing, RecordingPush,
};
pub use router::{
    AddressClass, Authority, AuthorityChange, CommittedAuthority, DeviceCodeReply,
    DeviceCodeService, Expelled, Followed, FrameService, FrameSink, JournalPage, LinkAnswer,
    LinkRequest, LinkResponse, LinkService, Listing, News, Pending, Router, SecretRevocations,
    ServiceRequest, TransparencyQuery,
};
pub use server::{EXPORTER_LABEL, PROOF_HEADER};
pub use session::{archive_request, hold_refusal, refusal, refusal_floor, spaces_of};
pub use sink::SinkSession;
pub use wire::TrustAnchor;

pub mod request_control;
pub mod succession;

/// Maximum public enrollment request including the first-device ceremony
/// and WebAuthn assertion (§4.2). The broker, relay and native client agree.
pub const ENROLLMENT_REQUEST_BYTES: usize = 64 * 1024;

/// Flush using the writing handle. Windows cannot flush a read-only file.
async fn publish_bytes(
    temporary: &std::path::Path,
    path: &std::path::Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::File::create(temporary).await?;
    file.write_all(bytes).await?;
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(temporary, path).await
}

/// Supervised broker lifetime (§17.5). The parent owns the only writer and
/// never sends data. Keep the blocking read off the Tokio runtime so a normal
/// shutdown cannot wait on a still-running parent's stdin handle.
pub async fn parent_closed() -> std::io::Result<()> {
    use std::io::Read;
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("broker-parent".into())
        .spawn(move || {
            let result = std::io::stdin().read(&mut [0]).map(|_| ());
            let _ = tx.send(result);
        })?;
    rx.await.map_err(std::io::Error::other)?
}
