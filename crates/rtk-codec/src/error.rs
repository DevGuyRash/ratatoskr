//! The single error type for RCE encoding and decoding.

use std::fmt::Display;

use rtk_types::{HasOutcome, Outcome};

/// Why a value could not be encoded, or why bytes were refused as RCE.
///
/// Every refusal of untrusted input is one of these variants; decoding never panics.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The input ended in the middle of a value.
    #[error("rce: unexpected end of input")]
    UnexpectedEnd,
    /// Bytes remained after the top-level value.
    #[error("rce: {0} trailing byte(s) after the value")]
    TrailingBytes(usize),
    /// A varint used more bytes than its value needs.
    #[error("rce: non-minimal varint")]
    NonMinimalVarint,
    /// A varint does not fit the integer type being decoded.
    #[error("rce: varint out of range for the target integer")]
    VarintOverflow,
    /// A boolean byte other than `0x00` or `0x01`.
    #[error("rce: invalid boolean byte {0:#04x}")]
    InvalidBool(u8),
    /// An `Option` tag byte other than `0x00` or `0x01`.
    #[error("rce: invalid option tag {0:#04x}")]
    InvalidOptionTag(u8),
    /// A string that is not valid UTF-8.
    #[error("rce: string is not valid UTF-8")]
    InvalidUtf8,
    /// A `char` that is not a Unicode scalar value.
    #[error("rce: invalid char {0:#x}")]
    InvalidChar(u32),
    /// A floating-point NaN; RCE has no canonical NaN and refuses it in both directions.
    #[error("rce: NaN is not encodable")]
    NaN,
    /// Map or struct keys not in strictly increasing bytewise order of their encodings.
    #[error("rce: map keys are not sorted")]
    UnsortedKeys,
    /// The same key appears twice in a map or struct.
    #[error("rce: duplicate map key")]
    DuplicateKey,
    /// A struct carries a field its type does not declare.
    #[error("rce: unknown field `{0}`")]
    UnknownField(String),
    /// A struct lacks a field its type cannot do without.
    #[error("rce: missing field `{0}`")]
    MissingField(&'static str),
    /// A struct carries more fields than its type declares.
    #[error("rce: struct has {found} field(s), this version knows {expected}")]
    FieldCount {
        /// Fields the type declares.
        expected: usize,
        /// Fields present in the input.
        found: u64,
    },
    /// An enum variant name the type does not declare.
    #[error("rce: unknown variant `{0}`")]
    UnknownVariant(String),
    /// The input decodes, but re-encoding the value does not reproduce it: it is not the value's
    /// one canonical encoding (for example a set with duplicate or unordered elements).
    #[error("rce: input is not the canonical encoding of its value")]
    NonCanonical,
    /// A sequence or tuple was not fully consumed, or produced a different length than declared.
    #[error("rce: sequence length mismatch")]
    LengthMismatch,
    /// The input exceeds [`Limits::max_size`](crate::Limits::max_size).
    #[error("rce: input of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// Input size in bytes.
        size: usize,
        /// The configured limit.
        limit: usize,
    },
    /// Nesting exceeds [`Limits::max_depth`](crate::Limits::max_depth).
    #[error("rce: nesting deeper than {0}")]
    TooDeep(u32),
    /// A sequence or map count exceeds [`Limits::max_seq_len`](crate::Limits::max_seq_len).
    #[error("rce: sequence of {len} elements exceeds the limit of {limit}")]
    SequenceTooLong {
        /// Declared element count.
        len: u64,
        /// The configured limit.
        limit: usize,
    },
    /// A serde feature RCE does not support (self-describing input, ignored values).
    #[error("rce: unsupported: {0}")]
    Unsupported(&'static str),
    /// A message raised by a `Serialize` or `Deserialize` implementation.
    #[error("rce: {0}")]
    Custom(String),
}

impl Error {
    /// Whether the input holds something this build has no name for: a field or a variant. A newer build wrote it, unless it is damaged. A store says so in place of
    /// calling its own record malformed ([`WRITTEN_BY_NEWER`](crate::WRITTEN_BY_NEWER)).
    pub fn is_from_newer(&self) -> bool {
        matches!(
            self,
            Self::UnknownField(_) | Self::FieldCount { .. } | Self::UnknownVariant(_)
        ) || matches!(self, Self::Custom(message) if message == crate::UNSUPPORTED_RECORD_VERSION)
    }
}

impl HasOutcome for Error {
    /// `malformed` for invalid input; an explicit unsupported record revision is `capability-absent`.
    /// [`Error::Unsupported`] is `failed`: the
    /// type being coded asks for a serde feature RCE lacks, whatever the bytes are.
    fn outcome(&self) -> Outcome {
        match self {
            Self::Custom(message) if message == crate::UNSUPPORTED_RECORD_VERSION => {
                Outcome::CapabilityAbsent
            }
            Error::Unsupported(_) => Outcome::Failed,
            Error::UnexpectedEnd
            | Error::TrailingBytes(_)
            | Error::NonMinimalVarint
            | Error::VarintOverflow
            | Error::InvalidBool(_)
            | Error::InvalidOptionTag(_)
            | Error::InvalidUtf8
            | Error::InvalidChar(_)
            | Error::NaN
            | Error::UnsortedKeys
            | Error::DuplicateKey
            | Error::UnknownField(_)
            | Error::MissingField(_)
            | Error::FieldCount { .. }
            | Error::UnknownVariant(_)
            | Error::NonCanonical
            | Error::LengthMismatch
            | Error::TooLarge { .. }
            | Error::TooDeep(_)
            | Error::SequenceTooLong { .. }
            | Error::Custom(_) => Outcome::Malformed,
        }
    }

    fn explanation(&self) -> Option<String> {
        self.is_from_newer()
            .then(|| format!("it {}", crate::WRITTEN_BY_NEWER))
    }
}

impl serde::ser::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error::Custom(msg.to_string())
    }
}

impl serde::de::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error::Custom(msg.to_string())
    }

    fn unknown_variant(variant: &str, _expected: &'static [&'static str]) -> Self {
        Error::UnknownVariant(variant.to_owned())
    }

    fn missing_field(field: &'static str) -> Self {
        Error::MissingField(field)
    }

    fn unknown_field(field: &str, _expected: &'static [&'static str]) -> Self {
        Error::UnknownField(field.to_owned())
    }
}
