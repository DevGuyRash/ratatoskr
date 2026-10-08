use rtk_types::{HasOutcome, Outcome};

/// Errors contain only fixed diagnostic labels, never URLs, keys or decrypted content.
#[derive(Debug, thiserror::Error)]
#[error("{outcome}: {reason}")]
pub struct Error {
    pub outcome: Outcome,
    pub reason: &'static str,
    pub proposal: Option<rtk_types::ProposalId>,
}

impl Error {
    pub const fn new(outcome: Outcome, reason: &'static str) -> Self {
        Self {
            outcome,
            reason,
            proposal: None,
        }
    }
    pub(crate) fn ceremony(id: rtk_types::ProposalId) -> Self {
        Self {
            outcome: Outcome::CeremonyRequired,
            reason: "human ceremony required",
            proposal: Some(id),
        }
    }
    pub(crate) fn malformed() -> Self {
        Self::new(Outcome::Malformed, "invalid link data")
    }
    pub(crate) fn denied() -> Self {
        Self::new(Outcome::PolicyDenied, "link policy")
    }
    pub(crate) fn hidden() -> Self {
        Self::new(Outcome::NotFound, "not found")
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}
pub type Result<T> = std::result::Result<T, Error>;

macro_rules! convert {
    ($ty:path, $reason:literal) => {
        impl From<$ty> for Error {
            fn from(value: $ty) -> Self {
                Self::new(value.outcome(), $reason)
            }
        }
    };
}
convert!(rtk_crypto::CryptoError, "link cryptography");
convert!(rtk_crypto::PoolError, "link compute capacity");
convert!(rtk_codec::Error, "link encoding");
convert!(rtk_proto::ProtoError, "link protocol");
convert!(rtk_policy::PolicyError, "link policy");
convert!(rtk_identity::IdentityError, "link admission");
convert!(rtk_labels::Error, "link disclosure");
convert!(rtk_net::Error, "link network");
convert!(rtk_store::StoreError, "link storage");
convert!(rtk_kt::KtError, "link transparency");
