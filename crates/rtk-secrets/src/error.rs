use rtk_types::{HasOutcome, Outcome, Param, SecretUseDeniedReason};

/// A typed refusal with a static, non-sensitive diagnostic. Display is the exact outcome.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{outcome}")]
pub struct Error {
    pub outcome: Outcome,
    pub reason: &'static str,
}

impl Error {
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
    pub(crate) fn bound(parameter: Param) -> Self {
        Self::new(Outcome::BoundViolated { parameter }, "security bound")
    }
    pub(crate) fn outside() -> Self {
        Self::new(
            Outcome::SecretUseDenied {
                reason: Some(SecretUseDeniedReason::OutsideAdapter),
            },
            "outside adapter",
        )
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }
}
impl From<Outcome> for Error {
    fn from(outcome: Outcome) -> Self {
        Self::new(outcome, "dependency refusal")
    }
}
pub type Result<T> = std::result::Result<T, Error>;
