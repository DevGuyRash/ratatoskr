use rtk_types::{HasOutcome, Outcome};

/// A typed failure with a static, non-sensitive diagnostic. `Display` is the exact PRD outcome;
/// the reason never carries a secret value, a token, a URL or a request body.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{outcome}")]
pub struct Error {
    /// The typed outcome a caller reports.
    pub outcome: Outcome,
    /// A fixed diagnostic for logs and tests.
    pub reason: &'static str,
}

/// The reason of every failure of the key store itself.
pub(crate) const KEY_STORE: &str = "custodian key store";

impl Error {
    /// A typed failure.
    pub const fn new(outcome: Outcome, reason: &'static str) -> Self {
        Self { outcome, reason }
    }
    pub(crate) fn denied(reason: &'static str) -> Self {
        Self::new(Outcome::SecretUseDenied { reason: None }, reason)
    }
    pub(crate) fn policy(reason: &'static str) -> Self {
        Self::new(Outcome::PolicyDenied, reason)
    }
    pub(crate) fn malformed(reason: &'static str) -> Self {
        Self::new(Outcome::Malformed, reason)
    }
    /// Why this custodian's own record does not decode.
    pub(crate) fn unreadable(error: rtk_codec::Error) -> Self {
        if error.is_from_newer() {
            Self::new(Outcome::CapabilityAbsent, rtk_codec::WRITTEN_BY_NEWER)
        } else {
            Self::malformed("custodian record")
        }
    }
    pub(crate) fn failed(reason: &'static str) -> Self {
        Self::new(Outcome::Failed, reason)
    }
    pub(crate) fn unknown(reason: &'static str) -> Self {
        Self::new(Outcome::OutcomeUnknown { reason: None }, reason)
    }
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}

impl From<Outcome> for Error {
    fn from(outcome: Outcome) -> Self {
        Self::new(outcome, "typed refusal")
    }
}

impl From<rtk_secrets::Error> for Error {
    fn from(e: rtk_secrets::Error) -> Self {
        Self::new(e.outcome, e.reason)
    }
}

impl From<rtk_crypto::CryptoError> for Error {
    fn from(e: rtk_crypto::CryptoError) -> Self {
        Self::new(e.outcome(), "cryptographic operation refused")
    }
}

impl From<rtk_crypto::PoolError> for Error {
    fn from(e: rtk_crypto::PoolError) -> Self {
        Self::new(e.outcome(), "compute pool refused the job")
    }
}

impl From<rtk_crypto::KeyStoreError> for Error {
    fn from(e: rtk_crypto::KeyStoreError) -> Self {
        Self::new(e.outcome(), KEY_STORE)
    }
}

impl From<rtk_codec::Error> for Error {
    fn from(_: rtk_codec::Error) -> Self {
        Self::malformed("canonical encoding")
    }
}

impl From<rtk_proto::ProtoError> for Error {
    fn from(e: rtk_proto::ProtoError) -> Self {
        Self::new(e.outcome(), "protocol message")
    }
}

impl From<rtk_ipc::IpcError> for Error {
    fn from(e: rtk_ipc::IpcError) -> Self {
        Self::new(e.outcome(), "local IPC")
    }
}

impl From<rtk_net::Error> for Error {
    fn from(e: rtk_net::Error) -> Self {
        Self::new(e.outcome(), "network policy or transport")
    }
}

impl From<rtk_env::FailpointError> for Error {
    fn from(_: rtk_env::FailpointError) -> Self {
        Self::new(Outcome::Failed, "injected failpoint error")
    }
}

impl From<rtk_policy::PolicyError> for Error {
    fn from(e: rtk_policy::PolicyError) -> Self {
        Self::new(e.outcome(), "capability token")
    }
}

/// Results of custodian operations.
pub type Result<T> = std::result::Result<T, Error>;
