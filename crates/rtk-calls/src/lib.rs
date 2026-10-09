//! Calls (§6.14, §25 B4, T40): typed daemon operations, MLS-exported SFrame keys,
//! authenticated local handoff, and a separate WebRTC media process and keyless SFU.
//!
//! [`machine::Call`] owns admission and lifecycle. Its inputs are authenticated policy
//! decisions from the daemon, never claims supplied by a joining device. Persist its
//! state before publishing effects, including stream counter reservations. [`keys::EpochKeys`]
//! derives from the existing MLS exporter; only this zeroizing value crosses into media.
//!
//! No §22.4 record is shipped: [`BuildGate::current`] refuses with `capability-absent`
//! and the exact reason "unproven in this build". The `test-support` feature enables
//! explicit media evidence, not a reviewed release or a capability advertisement.
#![forbid(unsafe_code)]

pub mod audio;
mod error;
pub mod ipc;
pub mod keys;
pub mod machine;
pub mod media;
#[cfg(unix)]
pub mod process;
pub mod signaling;

pub use error::Error;

/// The release gate cannot be opened by a runtime request or a fabricated review string.
#[derive(Clone, Copy, Debug, Default)]
pub struct BuildGate(bool);

impl BuildGate {
    pub const fn current() -> Self {
        Self(false)
    }

    /// Test-only, never a §22.4 attestation.
    #[cfg(feature = "test-support")]
    pub const fn for_test() -> Self {
        Self(true)
    }

    pub fn check(self) -> Result<(), Error> {
        if self.0 { Ok(()) } else { Err(Error::Unproven) }
    }

    /// Gated capabilities must not appear in a production capability offer.
    pub fn offered_capabilities(self) -> Vec<rtk_types::CapabilityId> {
        if self.0 {
            rtk_types::capabilities::lookup("call.sframe")
                .map(|entry| vec![entry.capability_id()])
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }
}
