//! Newtype identifiers.
//!
//! Space, thread, principal, link, and secret IDs are 128-bit random values (§13.9); the
//! other opaque IDs use the same width. Constructors take bytes: the caller draws the
//! randomness (or derives the value), never this crate.
//!
//! Textual form: `<prefix>:<base32>`, where base32 is RFC 4648 lowercase without padding
//! (26 characters for 128 bits, 52 for 256 bits). A secret handle therefore reads
//! `secret:<id>`, exactly as §7.11 shows it. Parsing accepts only that canonical form.
//! Serde uses the textual form in every format.

use crate::error::ParseError;
use serde::{Deserialize, Serialize};
use std::fmt;

const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";

fn encode_base32(bytes: &[u8]) -> String {
    let upper = data_encoding::BASE32_NOPAD.encode(bytes);
    upper.to_ascii_lowercase()
}

/// Decodes canonical lowercase unpadded base32 of exactly `N` bytes.
fn decode_base32<const N: usize>(text: &str) -> Option<[u8; N]> {
    let expected_len = data_encoding::BASE32_NOPAD.encode_len(N);
    if text.len() != expected_len || !text.bytes().all(|b| ALPHABET.contains(&b)) {
        return None;
    }
    // BASE32_NOPAD rejects non-zero trailing bits, so every accepted string is canonical.
    let decoded = data_encoding::BASE32_NOPAD
        .decode(text.to_ascii_uppercase().as_bytes())
        .ok()?;
    decoded.try_into().ok()
}

macro_rules! byte_id {
    ($(#[$meta:meta])* $name:ident, $len:literal, $prefix:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; $len]);

        impl $name {
            /// Textual prefix, without the separating colon.
            pub const PREFIX: &'static str = $prefix;

            /// Wraps raw bytes. The caller supplies randomness or the derived value.
            pub const fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// The raw bytes.
            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// The base32 part alone, for places that already know the type: a URL path, or a file
            /// name, where Windows allows no colon.
            pub fn to_bare_string(&self) -> String {
                encode_base32(&self.0)
            }

            /// Parses the base32 part alone.
            pub fn from_bare_str(text: &str) -> Result<Self, ParseError> {
                decode_base32::<$len>(text)
                    .map(Self)
                    .ok_or(ParseError::new(stringify!($name)))
            }
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}:{}", $prefix, encode_base32(&self.0))
            }
        }

        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }

        impl ::core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s.split_once(':') {
                    Some(($prefix, rest)) => Self::from_bare_str(rest),
                    _ => Err(ParseError::new(stringify!($name))),
                }
            }
        }

        crate::macros::serde_via_str!($name);
    };
}

byte_id!(
    /// A principal: a human, agent, service, or extension host (§4.1). 128-bit random.
    PrincipalId, 16, "principal"
);
byte_id!(
    /// One device of a principal (§4.1).
    DeviceId, 16, "device"
);
byte_id!(
    /// An organization and its identity authority (§4.2).
    OrgId, 16, "org"
);
byte_id!(
    /// A space (§6.1). 128-bit random.
    SpaceId, 16, "space"
);
byte_id!(
    /// A thread: an opaque random ID in the public header (§6.1, §6.3). 128-bit random.
    ThreadId, 16, "thread"
);
byte_id!(
    /// A request (§6.4, §6.5).
    RequestId, 16, "request"
);
byte_id!(
    /// A sealed secret, shown to models as `secret:<id>` (§7.11). 128-bit random.
    SecretHandleId, 16, "secret"
);
byte_id!(
    /// A link (§13.4); a random 128-bit identifier, never a credential.
    LinkId, 16, "link"
);
byte_id!(
    /// One introduction of a principal to another (§12.9). 128-bit random, so that the host that
    /// carries it learns nothing of the space it proposes.
    IntroductionId, 16, "introduction"
);
byte_id!(
    /// A webhook, notify, or ingest registration (§17.3, §17.6).
    RegistrationId, 16, "registration"
);
byte_id!(
    /// One execution attempt of an effect (§10.3).
    AttemptId, 16, "attempt"
);
byte_id!(
    /// One run of an agent, launched for the wakes that reached it (§11.7).
    ActivationId, 16, "activation"
);
byte_id!(
    /// A ceremony proposal awaiting a human decision (§20.1).
    ProposalId, 16, "proposal"
);
byte_id!(
    /// A secret lineage ℓ: an opaque identifier every secret version belongs to (§7.11).
    LineageId, 16, "lineage"
);
byte_id!(
    /// The logical effect `H("ratatoskr.effect" ‖ space ‖ request_id ‖ step_id)` (§10.3).
    EffectId, 32, "effect"
);
byte_id!(
    /// Digest of a sender-signed public header, used in message references (§6.7).
    HeaderDigest, 32, "header"
);

/// A broker: the SHA-256 of its broker-class Ed25519 public key, so the name commits to the key that
/// signs its annotations, receipts, and challenges.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BrokerId(pub [u8; 32]);

/// A broker's signing key, which its identifier is the digest of.
pub trait BrokerKey {
    /// The SHA-256 of the key's bytes.
    fn digest(&self) -> [u8; 32];
}

impl BrokerId {
    /// Wraps raw bytes; the caller draws or derives them.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The identifier of the broker whose signing key is `key`.
    pub fn from_key(key: &impl BrokerKey) -> Self {
        Self(key.digest())
    }
}

impl fmt::Debug for BrokerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BrokerId(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

/// A sequence number in a space's total order (§6.3 delivery annotations).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Seq(pub u64);

/// A monotonically increasing generation: sequencer, claim, or policy (§6.3, §18.2).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Generation(pub u64);

impl Generation {
    /// The next generation, or `None` at the maximum.
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

/// A reference to an earlier message in a space: `{space, seq, header_digest}` (§6.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MessageRef {
    /// The space the message was sequenced in.
    pub space: SpaceId,
    /// Its sequence number there.
    pub seq: Seq,
    /// The digest of its signed header.
    pub header_digest: HeaderDigest,
}
