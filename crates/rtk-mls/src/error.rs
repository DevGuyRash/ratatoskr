use rtk_types::{HasOutcome, Outcome};

/// MLS refusals. Diagnostics never include plaintext, keys, or provider debug output.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported-requirement")]
    UnsupportedProfile,
    #[error("{0}")]
    Refused(Outcome),
    #[error("malformed MLS input")]
    Malformed,
    #[error("device credential or certificate-key binding is invalid")]
    Credential,
    #[error("membership lock violated; mark the space contradicted")]
    MembershipLock,
    #[error("authenticated group policy violated; mark the space contradicted")]
    PolicyChanged,
    #[error("join consent is absent, invalid, expired, or for another invitation")]
    JoinConsent,
    #[error("header-mismatch")]
    AadMismatch,
    #[error("epoch-stale")]
    EpochStale,
    #[error("external commits and external proposals are prohibited")]
    ExternalCommit,
    #[error("group is absent")]
    GroupNotFound,
    #[error("group already exists")]
    GroupExists,
    #[error("group is inactive, retired, or contradicted")]
    Inactive,
    #[error("staged commit no longer belongs to this transaction or epoch")]
    StaleCommit,
    #[error("MLS authentication or decryption failed")]
    Authentication,
    #[error("MLS operation failed: {0}")]
    Protocol(&'static str),
    #[error(transparent)]
    Storage(#[from] crate::KvError),
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            // Tier 0 currently models only the qualified §23.4 form. Display above preserves
            // the bare §7.2 refusal; downstream should retain the Error variant as well.
            Self::UnsupportedProfile => match "long-term-confidential".parse() {
                Ok(id) => Outcome::UnsupportedRequirement { id },
                Err(_) => Outcome::Failed,
            },
            Self::Refused(outcome) => outcome.clone(),
            Self::Malformed => Outcome::Malformed,
            Self::Credential => Outcome::SignatureInvalid,
            Self::AadMismatch => Outcome::HeaderMismatch,
            Self::EpochStale | Self::StaleCommit => Outcome::EpochStale,
            Self::JoinConsent => Outcome::NotAdmitted,
            Self::MembershipLock | Self::PolicyChanged | Self::ExternalCommit | Self::Inactive => {
                Outcome::PolicyDenied
            }
            Self::GroupNotFound => Outcome::NotFound,
            Self::GroupExists => Outcome::CasConflict,
            Self::Authentication => Outcome::DecryptFailed,
            Self::Protocol(_) => Outcome::Failed,
            Self::Storage(error) => error.outcome(),
        }
    }
}

impl From<rtk_codec::Error> for Error {
    fn from(_: rtk_codec::Error) -> Self {
        Self::Malformed
    }
}

impl From<rtk_proto::ProtoError> for Error {
    fn from(error: rtk_proto::ProtoError) -> Self {
        Self::Refused(error.outcome())
    }
}
