//! Whom a secret may go to: its creator's own devices, and members of its space the creator gives it
//! to directly (PRD §7.11 "Relaying a secret", "Three ways to carry a secret").
//!
//! Handing on somebody else's secret stays closed ([`onward`]): whether it still stands is judged by
//! its creator's own message, which a relayed or forwarded copy is not ([`rtk_sdk::SecretStanding`]).
use crate::{Error, Result};

/// Refuse to relay or forward a secret (PRD §7.11).
pub(crate) fn onward() -> Result<()> {
    Err(Error::absent(
        "this version hands no secret onward: ask whoever created it to give it to the next person or agent directly",
    ))
}
