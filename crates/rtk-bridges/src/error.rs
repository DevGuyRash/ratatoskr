use rtk_types::{HasOutcome, Outcome};

/// Errors contain only a typed outcome, never platform bodies, tokens or mail addresses.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub Outcome);
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.0.clone()
    }
}
impl From<Outcome> for Error {
    fn from(value: Outcome) -> Self {
        Self(value)
    }
}
pub type Result<T> = core::result::Result<T, Error>;
pub(crate) fn mapped(error: impl HasOutcome) -> Error {
    Error(error.outcome())
}
pub(crate) fn malformed(_: impl core::fmt::Display) -> Error {
    Error(Outcome::Malformed)
}
