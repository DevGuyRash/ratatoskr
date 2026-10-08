//! Services: the Ratatoskr broker and sequencer.
//!
//! PRD sections implemented: §3.3 (the broker sees only host-visible metadata and
//! ciphertext), §3.8 (the signed operator statement), §4.4 (`device-duplicate`), §4.7
//! (revocation enforced after its journal commit), §4.9 (session proof of possession on every
//! binding, edge hardening), §5 (WSS, HTTPS, SSE and long-poll bindings over TLS 1.3, cursor
//! resume, scoped send idempotency, content-free push), §6.3–§6.4 (broker-signed delivery
//! annotations; header-level checks only), §10.1 and §10.3 (acceptance, deduplication and
//! scheduling in one fenced transaction; the journal-first execution-evidence protocol), §11.2
//! (wake grants), §13.1 and §13.3 (the directory of listed spaces; rate limits and probation),
//! §13.9 (non-enumeration and the uniform not-found), §15.1–§15.2 (one single-writer actor per
//! space, store-once fan-out with pointer queues, catch-up, bounded channels, `overloaded`),
//! §18.2–§18.3 (sequencer leases and generations), §19 (the authority and execution-evidence
//! journals, startup repair, restore and its two fail-closed modes), Appendix A (the broker as
//! the MLS delivery service, reading framing only).
//!
//! # Public API
//!
//! - [`BrokerBuilder`] assembles a [`Broker`] over any `rtk-store` [`PrimaryStore`] and
//!   [`JournalStore`]; [`launch`] builds one from a [`BrokerConfig`] (the `rtk-broker` binary).
//! - [`BrokerKeys`] (one seed file), [`Leases`] (single node or a PostgreSQL lease row),
//!   [`PushDispatcher`] ([`ProviderPush`], [`RecordingPush`]), [`Router`] and [`FrameService`]
//!   (the `(capability, op)` seam for links, webhooks and federation).
//! - The broker's domain frames and records ([`wire`]), its space policy ([`SpacePolicy`]), the
//!   MLS framing reader ([`mls`]), and its outcomes ([`BrokerError`], every variant typed).
//!
//! [`PrimaryStore`]: rtk_store::PrimaryStore
//! [`JournalStore`]: rtk_store::JournalStore
#![forbid(unsafe_code)]

mod authority;
pub mod blob;
mod broker;
pub mod config;
mod context;
mod directory;
mod error;
pub mod federation;
mod feed;
mod hub;
mod journal;
mod keys;
mod kt;
mod launch;
mod lease;
mod limits;
pub mod mls;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod policy;
mod push;
mod router;
mod server;
mod session;
mod space;
pub mod wire;

pub use broker::{Broker, BrokerBuilder};
pub use config::BrokerConfig;
pub use context::Caller;
pub use directory::Directory;
pub use error::{BrokerError, BrokerResult};
pub use journal::{RestoreReport, ServingMode};
pub use keys::BrokerKeys;
pub use kt::KtLog;
pub use launch::{launch, operator_statement};
pub use lease::Leases;
pub use policy::SpacePolicy;
pub use push::{ProviderPush, PushDispatcher, PushPing, RecordingPush};
pub use router::{FrameService, Router, ServiceRequest};
pub use server::{EXPORTER_LABEL, PROOF_HEADER};
pub use wire::TrustAnchor;
