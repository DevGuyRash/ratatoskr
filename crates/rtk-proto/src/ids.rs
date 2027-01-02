//! Identifiers the wire protocol introduces beyond `rtk_types`'s: they name protocol objects
//! (sessions, brokers, ledger entries, revocations, controller keys) and are carried as raw
//! fixed-size bytes.

use std::fmt;

pub use rtk_types::BrokerId;
use serde::{Deserialize, Serialize};

macro_rules! raw_id {
    ($(#[$meta:meta])* $name:ident, $len:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            /// Wraps raw bytes; the caller draws or derives them.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", stringify!($name))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                write!(f, ")")
            }
        }
    };
}

raw_id!(
    /// A session the broker assigned at session start (§4.9).
    SessionId, 16
);
raw_id!(
    /// A disclosure-ledger entry; the attempt record's `disclosure_ref` (§7.10, §10.3).
    LedgerId, 16
);
raw_id!(
    /// A revocation, as `rtk explain revocation <id>` names it (§4.7).
    RevocationId, 16
);
raw_id!(
    /// A controller key: the SHA-256 of its key material's encoding (§12.9).
    ControllerKeyId, 32
);
