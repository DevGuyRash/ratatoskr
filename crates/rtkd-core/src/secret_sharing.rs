//! Whom a secret may go to in this release: its creator's own devices, and nobody else (PRD §7.11
//! "Relaying a secret", "Three ways to carry a secret").
//!
//! Sealing one to another principal is built, and so is taking one in from somebody else. Both stay
//! closed until what a creator takes back is shown to end at every recipient. Every surface asks
//! here, so one change opens them together ([`with_others`]).
//!
//! Handing on somebody else's secret stays closed also then ([`onward`]): whether it still stands is
//! judged by its creator's own message, which a relayed or forwarded copy is not
//! ([`rtk_sdk::SecretStanding`]).
use crate::{Error, Result};

/// Refuse what would put a secret into another principal's hands, or take one of theirs in.
pub(crate) fn with_others() -> Result<()> {
    #[cfg(feature = "test-support")]
    if OPEN.load(std::sync::atomic::Ordering::Acquire) {
        return Ok(());
    }
    Err(Error::absent(
        "this version keeps a secret on its creator's own devices: it is not shared with, relayed to or taken from anybody else; give each person or agent a credential of its own at the service that issued it",
    ))
}

/// Refuse to relay or forward a secret (PRD §7.11).
pub(crate) fn onward() -> Result<()> {
    Err(Error::absent(
        "this version hands no secret onward: ask whoever created it to give it to the next person or agent directly",
    ))
}

#[cfg(feature = "test-support")]
static OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Open sharing in this process, for the tests of what is built behind the gate.
#[cfg(feature = "test-support")]
pub fn open() {
    OPEN.store(true, std::sync::atomic::Ordering::Release);
}
