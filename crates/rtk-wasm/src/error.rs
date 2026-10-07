use rtk_types::{HasOutcome, MeterAxis, Outcome};
use serde::{Deserialize, Serialize};

/// Bounded diagnostics: never includes guest strings, plaintext, URLs or runtime backtraces.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Error {
    #[error("{0}")]
    Refused(Outcome),
    #[error("invalid extension: {0}")]
    Invalid(Invalid),
    #[error("extension cancelled")]
    Cancelled,
    #[error("extension trapped")]
    Trap,
    #[error("stale extension handle or generation")]
    StaleHandle,
    #[error("extension reentrancy denied")]
    Reentrancy,
    #[error("extension did not quiesce; supervisor termination required")]
    QuiesceTimeout,
    #[error("extension is quiescing")]
    Quiescing,
    #[error("extension state changed concurrently")]
    StateConflict,
    #[error("extension host failed")]
    Host,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Invalid {
    #[error("module")]
    Module,
    #[error("manifest")]
    Manifest,
    #[error("namespace")]
    Namespace,
    #[error("ABI")]
    Abi,
    #[error("state schema")]
    StateSchema,
    #[error("wire record")]
    Wire,
    #[error("limits")]
    Limits,
}
impl Error {
    pub(crate) fn budget(axis: MeterAxis) -> Self {
        Self::Refused(Outcome::ExtensionBudgetExceeded { axis })
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Refused(o) => o.clone(),
            Self::Invalid(_) => Outcome::Malformed,
            Self::StaleHandle => Outcome::Fenced,
            Self::Reentrancy => Outcome::PolicyDenied,
            Self::Quiescing | Self::StateConflict => Outcome::Overloaded,
            Self::Cancelled | Self::QuiesceTimeout => Outcome::TimedOut,
            Self::Trap | Self::Host => Outcome::Failed,
        }
    }
}
impl wasmi::errors::HostError for Error {}
pub type Result<T> = std::result::Result<T, Error>;

impl HasOutcome for Invalid {
    fn outcome(&self) -> Outcome {
        Outcome::Malformed
    }
}
