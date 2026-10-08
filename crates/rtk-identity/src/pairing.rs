//! D1 pairing gate. CPace is unavailable in this build.

use crate::error::IdentityError;

/// Returns the exact typed refusal for every pairing request.
pub fn pairing() -> Result<(), IdentityError> {
    Err(IdentityError::PairingUnavailable)
}
