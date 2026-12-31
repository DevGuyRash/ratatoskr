//! Calls (§6.14, §25 B4, T40): typed daemon operations, MLS-exported SFrame keys,
//! authenticated local handoff, and a separate WebRTC media process and keyless SFU.
//!
//! [`machine::Call`] owns admission and lifecycle. Its inputs are authenticated policy
//! decisions from the daemon, never claims supplied by a joining device. Persist its
//! state before publishing effects, including stream counter reservations. [`keys::EpochKeys`]
//! derives from the existing MLS exporter; only this zeroizing value crosses into media.
//!
//! Calls are available with unreviewed assurance (§6.14, §22.3, B4): no §22.4 media
//! review record is shipped, so [`ASSURANCE`] stays `unreviewed` and every surface labels
//! calls "unproven in this build". The `test-support` feature adds evidence fixtures only.
#![forbid(unsafe_code)]

pub mod audio;
pub mod driver;
mod error;
pub mod ipc;
pub mod keys;
mod link;
pub mod machine;
pub mod media;
pub mod process;
mod recording;
pub mod service;
pub mod signaling;
pub mod video;
mod vp8;

pub use error::Error;
#[cfg(feature = "test-support")]
pub use recording::Recording;

/// What this build can claim about call media (PRD §6.14, §22.3). No §22.4 record for the
/// media transport exists, so the status is `unreviewed` and every surface labels calls
/// "unproven in this build". Availability never depends on it, and no operation upgrades it.
pub const ASSURANCE: rtk_types::EvidenceStatus = rtk_types::EvidenceStatus::Unreviewed;
