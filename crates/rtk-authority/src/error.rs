use rtk_types::{DurationMs, HasOutcome, Outcome, ProposalId};

/// Service refusals retain the shared protocol outcome, without request or secret data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An identity history reached a lifetime limit.
    #[error("identity history full ({0})")]
    HistoryFull(#[from] rtk_identity::history::HistoryLimit),
    #[error("{0}")]
    Refused(Outcome),
    #[error("overloaded; retry-after={retry_after_ms}ms", retry_after_ms = retry_after.as_millis())]
    Overloaded { retry_after: DurationMs },
    #[error("ceremony-required")]
    CeremonyRequired { proposal: ProposalId },
    #[error(transparent)]
    Identity(#[from] rtk_identity::IdentityError),
    #[error(transparent)]
    Store(#[from] rtk_store::StoreError),
    #[error(transparent)]
    Crypto(#[from] rtk_crypto::CryptoError),
    #[error(transparent)]
    KeyStore(#[from] rtk_crypto::KeyStoreError),
    #[error(transparent)]
    Compute(#[from] rtk_crypto::PoolError),
    #[error(transparent)]
    Proto(#[from] rtk_proto::ProtoError),
    #[error(transparent)]
    Codec(#[from] rtk_codec::Error),
    #[error(transparent)]
    Kt(#[from] rtk_kt::KtError),
    #[error(transparent)]
    Network(#[from] rtk_net::Error),
}
impl HasOutcome for Error {
    fn explanation(&self) -> Option<String> {
        match self {
            Self::HistoryFull(limit) => Some(limit.explanation()),
            _ => None,
        }
    }

    fn outcome(&self) -> Outcome {
        match self {
            Self::HistoryFull(rtk_identity::history::HistoryLimit::Recoveries) => {
                Outcome::PolicyDenied
            }
            Self::HistoryFull(_) => Outcome::NotAdmitted,
            Self::Refused(o) => o.clone(),
            Self::Overloaded { .. } => Outcome::Overloaded,
            Self::CeremonyRequired { .. } => Outcome::CeremonyRequired,
            Self::Identity(e) => e.outcome(),
            Self::Store(e) => e.outcome(),
            Self::Crypto(e) => e.outcome(),
            Self::KeyStore(e) => e.outcome(),
            Self::Compute(e) => e.outcome(),
            Self::Proto(e) => e.outcome(),
            Self::Codec(e) => e.outcome(),
            Self::Kt(e) => e.outcome(),
            Self::Network(e) => e.outcome(),
        }
    }
}
impl Error {
    /// Suggested delay before retrying an overloaded request.
    pub fn retry_after(&self) -> Option<DurationMs> {
        match self {
            Self::Overloaded { retry_after } => Some(*retry_after),
            _ => None,
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn denied() -> Error {
    Error::Refused(Outcome::PolicyDenied)
}
pub(crate) fn missing() -> Error {
    Error::Refused(Outcome::NotAdmitted)
}

pub(crate) fn overloaded(retry_after: DurationMs) -> Error {
    Error::Overloaded { retry_after }
}
