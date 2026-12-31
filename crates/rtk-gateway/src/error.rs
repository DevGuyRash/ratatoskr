use rtk_sdk::services::types::{HasOutcome, Outcome};
#[derive(Debug, thiserror::Error)]
#[error("{outcome}: {reason}")]
pub struct Error {
    pub outcome: Outcome,
    pub reason: std::borrow::Cow<'static, str>,
    pub proposal: Option<rtk_sdk::services::types::ProposalId>,
}
impl Error {
    pub fn new(outcome: Outcome, reason: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self {
            outcome,
            reason: reason.into(),
            proposal: None,
        }
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}
impl From<rtk_sdk::SdkError> for Error {
    fn from(e: rtk_sdk::SdkError) -> Self {
        let proposal = match &e {
            rtk_sdk::SdkError::CeremonyRequired(id) => Some(*id),
            _ => None,
        };
        let reason = match &e {
            rtk_sdk::SdkError::ClocksApart => rtk_sdk::CLOCKS_APART,
            _ if matches!(e.outcome(), Outcome::OutcomeUnknown { .. }) => {
                "whether the operation took effect is unknown"
            }
            _ => "endpoint refused",
        };
        Self {
            outcome: e.outcome(),
            reason: reason.into(),
            proposal,
        }
    }
}
impl From<rtk_sdk::services::store::StoreError> for Error {
    fn from(e: rtk_sdk::services::store::StoreError) -> Self {
        Self::new(e.outcome(), "gateway state unavailable")
    }
}
impl From<rtk_sdk::services::crypto::PoolError> for Error {
    fn from(e: rtk_sdk::services::crypto::PoolError) -> Self {
        Self::new(e.outcome(), "gateway compute unavailable")
    }
}
impl From<Outcome> for Error {
    fn from(o: Outcome) -> Self {
        if matches!(o, Outcome::OutcomeUnknown { .. }) {
            Self::new(o, "whether the operation took effect is unknown")
        } else {
            Self::new(o, "request refused")
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;
