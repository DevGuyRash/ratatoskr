//! Read-only diagnostic composition (PRD §21.1, §21.5, §3.5 and §12.9).
//!
//! Drivers gather authenticated, caller-visible inputs; this tier-1 crate does no I/O,
//! clock reads, randomness, storage, or execution. Published consent is an explicit trust
//! boundary: never pass a private manifest to [`consent::PublishedRules::new`].
//! Reports contain metadata only, never message bodies, credential values, tokens or keys.
#![forbid(unsafe_code)]

pub mod consent;
pub mod diagram;
pub mod explain;
pub mod preflight;

use rtk_types::{HasOutcome, Outcome};
use serde::Serialize;

/// The assembler's identity for the exact captured policy state. Supplied, never generated here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct SnapshotId(pub [u8; 32]);

/// A diagnostic failure contains only its shared typed outcome, never input bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Error(pub Outcome);

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.0.clone()
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}
impl std::error::Error for Error {}
