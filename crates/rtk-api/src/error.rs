use rtk_types::{HasOutcome, Outcome};

/// Diagnostics never retain an HTTP body, credential, URL, parser input or secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ErrorKind {
    #[error("invalid local API input")]
    InvalidInput,
    #[error("local API size limit exceeded")]
    SizeLimit,
    #[error("local API bound violated: {0}")]
    BoundViolated(rtk_types::Param),
    #[error("unknown local API operation")]
    UnknownOperation,
    #[error("unsupported canonical record version")]
    UnsupportedEncoding,
    #[error("local API connection unavailable")]
    Connect,
    #[error("local API exchange interrupted")]
    Transport,
    #[error("local API deadline elapsed")]
    Timeout,
    #[error("invalid local API response")]
    InvalidResponse,
    #[error("unexpected local API HTTP status")]
    HttpStatus,
    #[error("local API authentication rejected")]
    Authentication,
}

impl HasOutcome for ErrorKind {
    fn outcome(&self) -> Outcome {
        match self {
            Self::InvalidInput | Self::SizeLimit => Outcome::Malformed,
            Self::BoundViolated(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::UnknownOperation | Self::UnsupportedEncoding => Outcome::CapabilityAbsent,
            Self::Connect => Outcome::TargetUnavailable,
            Self::Authentication => Outcome::PolicyDenied,
            Self::Timeout => Outcome::TimedOut,
            Self::Transport | Self::InvalidResponse | Self::HttpStatus => {
                Outcome::OutcomeUnknown { reason: None }
            }
        }
    }
}

/// Transport errors are separate from valid domain responses. After submission they
/// never assert that an operation failed, and the client never retries automatically.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{kind}")]
pub struct ApiError {
    pub kind: ErrorKind,
}

impl ApiError {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }
}
impl HasOutcome for ApiError {
    fn outcome(&self) -> Outcome {
        self.kind.outcome()
    }
}
