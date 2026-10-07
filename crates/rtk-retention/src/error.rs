use rtk_types::{HasOutcome, Outcome};

/// Retention failures. Conditions without a PRD outcome use an existing generic outcome;
/// `Contradicted` additionally requires the §7.7 response (stop sending and automation,
/// preserve evidence, alert the owner and operator). It is a verification state, not a new
/// outcome string in the shared registry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Refused(Outcome),
    #[error("invalid retention input: {0}")]
    Invalid(&'static str),
    #[error("contradicted: {0}")]
    Contradicted(&'static str),
    #[error("unverifiable: {0}")]
    Unverifiable(&'static str),
    #[error("compaction awaits a covering checkpoint from every member")]
    CompactionPending,
    #[error("reporting is disabled")]
    ReportingDisabled,
    #[error(transparent)]
    Proto(#[from] rtk_proto::ProtoError),
    #[error(transparent)]
    Crypto(#[from] rtk_crypto::CryptoError),
    #[error(transparent)]
    Codec(#[from] rtk_codec::Error),
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Refused(outcome) => outcome.clone(),
            Self::Invalid(_) => Outcome::Malformed,
            Self::Contradicted(_) => Outcome::PolicyDenied,
            Self::Unverifiable(_) | Self::CompactionPending => Outcome::PolicyInputStale,
            Self::ReportingDisabled => Outcome::PolicyDenied,
            Self::Proto(error) => error.outcome(),
            Self::Crypto(error) => error.outcome(),
            Self::Codec(error) => error.outcome(),
        }
    }
}

pub(crate) fn prohibited(rule: &'static str) -> Error {
    match rule.parse() {
        Ok(rule) => Error::Refused(Outcome::ProhibitedCombination { rule }),
        Err(_) => Error::Invalid("unknown combination rule"),
    }
}

pub(crate) fn require(condition: bool, reason: &'static str) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::Contradicted(reason))
    }
}
