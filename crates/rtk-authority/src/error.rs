use rtk_types::{HasOutcome, Outcome, ProposalId};

/// Service refusals retain the shared protocol outcome, without request or secret data.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Binding status overlay; shared Outcome currently represents stale input generically.
    #[error("external-status-stale")]
    ExternalStatusStale,
    #[error("{0}")]
    Refused(Outcome),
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
    fn outcome(&self) -> Outcome {
        match self {
            Self::ExternalStatusStale => Outcome::PolicyInputStale,
            Self::Refused(o) => o.clone(),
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
pub type Result<T> = std::result::Result<T, Error>;
pub(crate) fn denied() -> Error {
    Error::Refused(Outcome::PolicyDenied)
}
pub(crate) fn missing() -> Error {
    Error::Refused(Outcome::NotAdmitted)
}
