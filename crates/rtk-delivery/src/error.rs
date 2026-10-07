use core::fmt;

use rtk_types::{HasOutcome, Outcome};

/// Errors returned by the deterministic delivery machines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryError {
    /// A named protocol outcome.
    Outcome(Outcome),
    /// An input failed a local invariant. The text is deliberately static so an untrusted
    /// payload cannot turn into an unbounded error or a log injection.
    Invalid(&'static str),
}

impl DeliveryError {
    /// Construct an outcome error without shadowing the [`HasOutcome::outcome`] method.
    pub const fn from_outcome(outcome: Outcome) -> Self {
        Self::Outcome(outcome)
    }
}

impl HasOutcome for DeliveryError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Outcome(outcome) => outcome.clone(),
            Self::Invalid(_) => Outcome::Malformed,
        }
    }
}

impl fmt::Display for DeliveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Outcome(outcome) => outcome.fmt(f),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DeliveryError {}

impl From<Outcome> for DeliveryError {
    fn from(value: Outcome) -> Self {
        Self::Outcome(value)
    }
}

impl From<rtk_proto::ProtoError> for DeliveryError {
    fn from(value: rtk_proto::ProtoError) -> Self {
        Self::Outcome(value.outcome())
    }
}

impl From<rtk_crypto::CryptoError> for DeliveryError {
    fn from(value: rtk_crypto::CryptoError) -> Self {
        Self::Outcome(value.outcome())
    }
}

/// Result alias used by all delivery machines.
pub type Result<T> = core::result::Result<T, DeliveryError>;
