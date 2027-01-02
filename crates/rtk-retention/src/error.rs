use rtk_types::{HasOutcome, Outcome, RuleId};
use std::sync::LazyLock;

/// Retention failures. Conditions without a PRD outcome use an existing generic outcome;
/// `Contradicted` additionally requires the §7.7 response (stop sending and automation,
/// preserve evidence, alert the owner and operator). It is a verification state, not a new
/// outcome string in the shared registry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Refused(Outcome),
    #[error(
        "The default burn ceiling is below the floor. Set an explicit ceiling at least as long as the floor, lower the floor or disable burns."
    )]
    DefaultCeilingBelowFloor,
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
            Self::DefaultCeilingBelowFloor => Outcome::BurnConflictsRetentionFloor,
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

// RuleId owns a String and cannot be const-constructed by consumers. These fixed literals
// are parsed once; no caller string or silent malformed-rule fallback exists.
pub(crate) static PC_05: LazyLock<RuleId> =
    LazyLock::new(|| "PC-05".parse().expect("fixed PC-05 rule"));
pub(crate) static PC_11: LazyLock<RuleId> =
    LazyLock::new(|| "PC-11".parse().expect("fixed PC-11 rule"));
pub(crate) static PC_35: LazyLock<RuleId> =
    LazyLock::new(|| "PC-35".parse().expect("fixed PC-35 rule"));
pub(crate) static PC_40: LazyLock<RuleId> =
    LazyLock::new(|| "PC-40".parse().expect("fixed PC-40 rule"));
pub(crate) fn prohibited(rule: &RuleId) -> Error {
    Error::Refused(Outcome::ProhibitedCombination { rule: rule.clone() })
}

pub(crate) fn require(condition: bool, reason: &'static str) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::Contradicted(reason))
    }
}
