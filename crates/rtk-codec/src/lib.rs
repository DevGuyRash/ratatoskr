//! Contracts: RCE, the canonical deterministic binary encoding of the wire protocol.
//!
//! PRD: §5 (one canonical, deterministic binary wire protocol owned by Ratatoskr), §6.9 and
//! §10.3 (`canonical` is this encoding wherever a statement or commitment is signed or MACed),
//! §4.9 and §22.8 (parsers of untrusted input bound sizes, return typed errors, never panic).
//! Architecture: `docs/ARCHITECTURE.md` §4.2.
//!
//! # Public API
//!
//! - [`to_vec`] encodes any `serde::Serialize` value.
//! - [`from_slice`] decodes with [`Limits::DEFAULT`]; [`from_slice_with_limits`] takes the
//!   caller's [`Limits`] (maximum input size, nesting depth, and sequence/map element count).
//!   Both re-encode what they decoded and refuse input that is not exactly that encoding.
//! - [`write_uvarint`] and [`write_bytes`] append the encoding of one integer or byte string, for
//!   callers that frame a few fields by hand (key derivations, MAC inputs) without a fallible
//!   serializer; [`read_uvarint`] and [`read_bytes`] read them back with the decoder's checks.
//! - [`Error`] is the single error type for both directions.
//!
//! # The encoding
//!
//! Every value has exactly one encoding, and every encoding is self-delimiting:
//!
//! | Type | Encoding |
//! |---|---|
//! | `bool` | one byte, `0x00` or `0x01` |
//! | `u8`, `i8` | one raw byte (two's complement for `i8`) |
//! | `u16`–`u128` | unsigned LEB128 varint, minimal (no trailing `0x00` continuation byte) |
//! | `i16`–`i128` | zigzag, then as unsigned |
//! | `f32`, `f64` | IEEE-754 bits, big-endian, 4 or 8 bytes; NaN is refused both ways |
//! | `char` | its scalar value as a `u32` varint |
//! | `str`, byte strings | length varint, then the bytes (strings must be UTF-8) |
//! | `Option<T>` | tag byte `0x00` (None) or `0x01` followed by `T` |
//! | `()`, unit structs | nothing |
//! | newtype structs | the inner value (so ID newtypes encode as what they wrap) |
//! | sequences (`Vec<T>`, `BTreeSet<T>`) | element count varint, then the elements (a `BTreeSet` in its own order, without duplicates) |
//! | tuples, tuple structs, `[T; N]` | the elements concatenated (arity comes from the type) |
//! | maps (`BTreeMap`, `HashMap`) | entry count varint, then `key value` pairs |
//! | structs | a map keyed by field name; every declared field present, no others, except as [below](#a-field-added-later) |
//! | enums | variant name as a string, then the payload: nothing, the newtype value, the tuple elements, or the struct map |
//!
//! Map and struct entries are sorted by the bytewise order of their **encoded keys** and keys are
//! unique, the rule of RFC 8949 §4.2.1. For string keys the length prefix sorts first, so a
//! struct `Frame { body, cap, corr, op }` encodes its fields in the order `op`, `cap`, `body`,
//! `corr`. The encoder sorts, so a `HashMap` encodes the same as the equivalent `BTreeMap`.
//!
//! Because `u8` is one raw byte, a `Vec<u8>` encodes exactly like a `serde_bytes` byte string
//! (length, then the bytes), and `[u8; N]` is `N` raw bytes.
//!
//! Decoding accepts only that form: it rejects non-minimal or overflowing varints, unsorted or
//! duplicate keys, unknown struct fields, missing ones that the type always writes, unknown enum
//! variants, invalid UTF-8, booleans and option tags other than `0`/`1`, trailing bytes, and
//! anything over the limits.
//! Finally it re-encodes the decoded value and refuses the input with [`Error::NonCanonical`]
//! unless the two are identical, which catches what a type's own `Deserialize` normalizes (a
//! `BTreeSet` silently drops duplicate and reorders permuted elements). So decoding and
//! re-encoding any accepted input reproduces it byte for byte.
//!
//! # A field added later
//!
//! What a build stored or signed must stay readable, byte for byte, in the builds after it. So a
//! field that joins a type which already exists is left out of the encoding while it holds its
//! default:
//!
//! ```
//! # use serde::{Deserialize, Serialize};
//! #[derive(Serialize, Deserialize)]
//! struct Record {
//!     name: String,
//!     #[serde(default, skip_serializing_if = "Option::is_none")]
//!     added_later: Option<u64>,
//! }
//! ```
//!
//! A value from before the field then has one encoding still, the one it was signed or hashed in.
//! `#[serde(default)]` alone is not enough: the value would encode in a second way, and the old
//! bytes are refused as [`Error::NonCanonical`]. An older build refuses a value in which the field
//! is set ([`Error::is_from_newer`]) and never drops it. Whatever else changes an encoding (a field
//! removed, renamed or of another type, a variant removed, a tuple that grows) needs a type of its
//! own beside the old one. `cargo xtask layouts` compares every type with the last release.
//!
//! Not supported: self-describing input (`deserialize_any`), so untagged, internally or
//! adjacently tagged enums and `#[serde(flatten)]` fail with [`Error::Unsupported`]; and
//! `HashSet`, which encodes in its iteration order (use a `BTreeSet`, or a `BTreeMap<K, ()>`).
#![forbid(unsafe_code)]

mod de;
mod error;
mod ser;

/// PRD §5 and architecture §4.2. A formerly required field may be omitted.
/// Use with `default` and `skip_serializing_if = "Option::is_none"` to preserve
/// the original bytes of a present field without adding an option tag.
pub mod present {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::Error as _};

    pub fn serialize<T: Serialize, S: Serializer>(
        value: &Option<T>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value
            .as_ref()
            .ok_or_else(|| S::Error::custom("missing field"))?
            .serialize(serializer)
    }

    pub fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<T>, D::Error> {
        T::deserialize(deserializer).map(Some)
    }
}

use serde::{Deserialize, Serialize};

pub use de::{read_bytes, read_uvarint};
pub use error::Error;
/// PRD §4.2 / §22.8: explicit incompatible record revision, prefixed before its payload.
pub const RECORD_VERSION: u32 = 0x5254_4b02;
/// Stable refusal raised by a record deserializer before it reads an unsupported layout.
pub const UNSUPPORTED_RECORD_VERSION: &str = "unsupported-rce-record-version";
/// What a store says of a record that [`Error::is_from_newer`] refuses.
pub const WRITTEN_BY_NEWER: &str =
    "was written by a newer version of Ratatoskr; install that version or a later one to read it";
pub use ser::{write_bytes, write_uvarint};

/// An explicit discriminator for a standalone version-one file. Keep this
/// reader for the lifetime of that format. Each file family can introduce
/// a separate reader without changing the others or any inner RCE value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct FormatV1;

impl From<FormatV1> for u32 {
    fn from(_: FormatV1) -> Self {
        1
    }
}

impl TryFrom<u32> for FormatV1 {
    type Error = &'static str;
    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self),
            0 => Err("invalid file format"),
            _ => Err(UNSUPPORTED_RECORD_VERSION),
        }
    }
}

/// Decoding limits applied to untrusted input before and during parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum input size in bytes.
    pub max_size: usize,
    /// Maximum nesting of sequences, tuples, maps, structs, enums, options and newtypes.
    pub max_depth: u32,
    /// Maximum element count of any one sequence or map.
    pub max_seq_len: usize,
}

impl Limits {
    /// Codec defaults: 16 MiB, depth 64, one million elements. Callers parsing a specific frame
    /// or file pass tighter limits.
    pub const DEFAULT: Limits = Limits {
        max_size: 16 * 1024 * 1024,
        max_depth: 64,
        max_seq_len: 1 << 20,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Limits::DEFAULT
    }
}

/// Encode `value` in RCE.
///
/// Fails only for values RCE cannot represent canonically: a NaN float, a map with two keys of
/// equal encoding, or a `Serialize` implementation that reports an error or a wrong length.
pub fn to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
    let mut encoder = ser::Encoder::new();
    value.serialize(&mut encoder)?;
    Ok(encoder.out)
}

/// Decode one RCE value that must span all of `bytes` and be its canonical encoding, under
/// [`Limits::DEFAULT`].
pub fn from_slice<'de, T: Deserialize<'de> + Serialize>(bytes: &'de [u8]) -> Result<T, Error> {
    from_slice_with_limits(bytes, Limits::DEFAULT)
}

/// Decode one RCE value that must span all of `bytes` and be its canonical encoding, under the
/// caller's `limits`.
pub fn from_slice_with_limits<'de, T: Deserialize<'de> + Serialize>(
    bytes: &'de [u8],
    limits: Limits,
) -> Result<T, Error> {
    if bytes.len() > limits.max_size {
        return Err(Error::TooLarge {
            size: bytes.len(),
            limit: limits.max_size,
        });
    }
    let mut decoder = de::Decoder::new(bytes, limits);
    let value = T::deserialize(&mut decoder)?;
    match decoder.remaining() {
        0 => {}
        trailing => return Err(Error::TrailingBytes(trailing)),
    }
    match to_vec(&value) {
        Ok(canonical) if canonical == bytes => Ok(value),
        _ => Err(Error::NonCanonical),
    }
}
