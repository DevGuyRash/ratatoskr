//! Shareable links and sealed references (PRD §6.12, §13.4–13.10, §17.4, C1, E5).
//!
//! Decision inputs are authenticated snapshots supplied by the broker or endpoint, never
//! assertions accepted from an HTTP caller. Crypto belongs on [`rtk_crypto::ComputePool`].
//! All network operations use [`rtk_net::Network`]. The Ratatoskr compositions remain
//! [`rtk_types::EvidenceStatus::Unreviewed`].
#![forbid(unsafe_code)]

pub mod admission;
pub mod client;
pub mod deposits;
pub mod discovery;
pub mod dropbox;
pub mod endpoint;
mod error;
pub mod gateway;
pub mod linkbox;
pub mod locator;
pub mod machine;
pub mod notify;
pub mod pages;
pub mod paste;
pub mod queue;
pub mod serving;
pub mod shortener;
pub mod snapshot;
pub mod ticket;
pub mod tickets;
pub mod urls;
pub mod wire;

pub use error::{Error, LINK_MISSING, Result};
pub use rtk_policy::{GatewayDeclaration, LinkVerb, RetrievalMode};
pub use rtk_types::{LinkId, LinkLevel};
