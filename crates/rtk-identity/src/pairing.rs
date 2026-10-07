//! D1 pairing gate.  CPace is intentionally not implemented or advertised in this build.

use rtk_types::{HasOutcome, Outcome};

use crate::error::IdentityError;

/// The exact reason pairing is unavailable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingUnavailable {
    /// Missing review record.
    pub record: &'static str,
}

impl std::fmt::Display for PairingUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "capability-absent: pairing.cpace ({})", self.record)
    }
}

impl std::error::Error for PairingUnavailable {}

impl HasOutcome for PairingUnavailable {
    fn outcome(&self) -> Outcome {
        Outcome::CapabilityAbsent
    }
}

/// Returns the gated refusal for `rtk pair` and bridge-entered pairing codes.
pub fn pairing() -> Result<(), PairingUnavailable> {
    Err(PairingUnavailable {
        record: "no §22.4 record",
    })
}

/// Pairing is never included in capability offers in this build.
pub const fn pairing_capability_offered() -> bool {
    false
}

/// Converts the pairing gate to the crate's common error when a caller wants one error type.
pub fn require_pairing() -> Result<(), IdentityError> {
    pairing().map_err(|_| IdentityError::PairingUnavailable)
}
