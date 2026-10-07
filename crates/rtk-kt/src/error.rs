//! Errors returned by the transparency, witness, and release-trust APIs.

use rtk_types::{HasOutcome, Outcome, Param};

/// Published uniform service-policy clauses (A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WitnessRefusalClause {
    RegistrationRateLimit,
    CheckpointRateLimit,
    LogKeyChange,
}
impl std::fmt::Display for WitnessRefusalClause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::RegistrationRateLimit => "registration-rate-limit",
            Self::CheckpointRateLimit => "checkpoint-rate-limit",
            Self::LogKeyChange => "log-key-change",
        })
    }
}

/// A refusal or storage failure in `rtk-kt`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KtError {
    #[error("witness-refused:{0}")]
    WitnessRefused(WitnessRefusalClause),
    /// Input did not satisfy a bounded wire or protocol grammar.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// A signature or proof did not verify.
    #[error("signature or proof invalid")]
    SignatureInvalid,
    /// The requested exact-match identifier does not resolve.
    #[error("not-found")]
    NotFound,
    /// The configured security bound is outside its allowed range.
    #[error("bound-violated:{0}")]
    Bound(Param),
    /// A head is not fresh or does not have the required independent signatures.
    #[error("kt-stale")]
    Stale,
    #[error("verification-stale")]
    VerificationStale,
    #[error("outcome-unknown: evidence-gap")]
    EvidenceGap,
    /// A consistency or authenticated comparison found a contradiction.
    #[error("contradicted")]
    Contradicted,
    /// Fewer than the required independent witnesses signed the head.
    #[error("not enough independent witnesses")]
    NoQuorum,
    /// A witness refused to sign a non-contiguous head.
    #[error("witness consistency refusal")]
    WitnessConsistency,
    /// An operation requires a ceremony acknowledgement.
    #[error("ceremony-required")]
    CeremonyRequired,
    /// A release signature threshold was not met.
    #[error("release-signature-invalid")]
    ReleaseSignatureInvalid,
    /// A release was not included in the witnessed release log.
    #[error("release-not-logged")]
    ReleaseNotLogged,
    /// A rollback lacks a signed downgrade statement.
    #[error("release-rollback-refused")]
    ReleaseRollbackRefused,
    #[error("tested-listing-lapsed")]
    ListingLapsed,
    /// A daily gateway configuration violates A4.
    #[error("gateway-key-config-invalid")]
    GatewayKeyConfigInvalid,
    /// A relay is not from a signed source or is equivalent to a direct fetch.
    #[error("relay-not-allowed")]
    RelayNotAllowed,
    /// A witness list rotation is not authenticated by the list it replaces.
    #[error("witness-list-invalid")]
    WitnessListInvalid,
    /// A deployment registration did not meet curation terms.
    #[error("pool-registration-denied")]
    PoolRegistrationDenied,
    /// A second daily configuration or a revoked configuration suspended oblivious fetch.
    #[error("oblivious-fetch-suspended")]
    ObliviousFetchSuspended,
    /// An external role binding was revoked at the requested KT position.
    #[error("role-binding-revoked")]
    RoleBindingRevoked,
    /// Durable state could not be read or written.
    #[error("storage failure")]
    Storage,
    /// A durable compare-and-swap lost.
    #[error("cas-conflict")]
    StorageConflict,
}

impl HasOutcome for KtError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::WitnessRefused(_) => Outcome::PolicyDenied,
            Self::Malformed(_) => Outcome::Malformed,
            Self::SignatureInvalid => Outcome::SignatureInvalid,
            Self::NotFound => Outcome::NotFound,
            Self::Bound(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::Stale | Self::NoQuorum | Self::VerificationStale => Outcome::PolicyDenied,
            Self::Contradicted | Self::WitnessConsistency => Outcome::PolicyDenied,
            Self::CeremonyRequired => Outcome::CeremonyRequired,
            Self::ReleaseSignatureInvalid | Self::GatewayKeyConfigInvalid => {
                Outcome::SignatureInvalid
            }
            Self::ReleaseNotLogged | Self::WitnessListInvalid => Outcome::PolicyDenied,
            Self::PoolRegistrationDenied => Outcome::PolicyDenied,
            Self::ReleaseRollbackRefused | Self::ListingLapsed => Outcome::PolicyDenied,
            Self::RelayNotAllowed | Self::ObliviousFetchSuspended => Outcome::PolicyDenied,
            Self::RoleBindingRevoked => Outcome::PolicyDenied,
            Self::Storage => Outcome::Unknown,
            Self::EvidenceGap => Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap),
            },
            Self::StorageConflict => Outcome::CasConflict,
        }
    }
}

impl From<rtk_codec::Error> for KtError {
    fn from(_: rtk_codec::Error) -> Self {
        Self::Malformed("canonical encoding")
    }
}

impl From<rtk_proto::ProtoError> for KtError {
    fn from(error: rtk_proto::ProtoError) -> Self {
        match error.outcome() {
            Outcome::SignatureInvalid => Self::SignatureInvalid,
            _ => Self::Malformed("protocol value"),
        }
    }
}

impl From<rusqlite::Error> for KtError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

impl From<signed_note::NoteError> for KtError {
    fn from(_: signed_note::NoteError) -> Self {
        Self::Malformed("signed note")
    }
}

impl From<vrf_rfc9381::error::VrfError> for KtError {
    fn from(_: vrf_rfc9381::error::VrfError) -> Self {
        Self::Malformed("VRF proof")
    }
}

impl From<rtk_crypto::CryptoError> for KtError {
    fn from(_: rtk_crypto::CryptoError) -> Self {
        Self::SignatureInvalid
    }
}
