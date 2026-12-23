//! Deterministic retention and accountability decisions (PRD §6.7, §6.10, §8, §9).
//!
//! Drivers supply sequencer timestamps, authenticated policy and lifecycle decisions, and
//! signing keys. This crate never reads clocks, performs I/O, or obtains ambient randomness.
//! It reuses the core records in `rtk-proto` and classes, bounds and outcomes in `rtk-types`.
//! The driver must commit decisions and their effects under the sequencer lock, journal-first,
//! and persist endpoint deletions, redaction markers and cursors atomically before serving.
//!
//! - [`policy`]: envelopes, five policy levels, trigger evaluation and acceptance windows.
//! - [`copy`]: delivery/burn ordering, read claims and erasure of controlled copies.
//! - [`integrity`]: authenticated tombstones, sender chains and covering checkpoints.
//! - [`request`]: which sequenced statements close a request, and when.
//! - [`feed`]: ordered authority replay and the five burn freshness gates.
//! - [`derivatives`]: inherited classes, managed quotes, redaction and export decisions.
//! - [`receipts`], [`audit`], [`report`]: issuer roles, metadata audit and franked reports.
//! - [`limits`]: the fixed burn provisions and the twelve limits every surface must state.
//!
//! A verified chain proves consistency and authorization, never deletion or agreement on
//! rendered content. Reporting is accountability, not prevention; its MLS composition remains
//! `unreviewed` and cannot be labeled enforced.
#![forbid(unsafe_code)]

pub mod audit;
pub mod copy;
pub mod derivatives;
mod error;
pub mod feed;
pub mod integrity;
pub mod limits;
pub mod policy;
pub mod receipts;
pub mod report;
pub mod request;

pub use error::Error;

// One bound for domain wire records and local cursor snapshots.
pub(crate) const DECODE_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: rtk_proto::MAX_FRAME_LEN,
    max_depth: 32,
    max_seq_len: 65_536,
};
