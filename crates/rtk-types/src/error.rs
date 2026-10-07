//! The one parse error every textual form in this crate returns.

use crate::outcome::{HasOutcome, Outcome};

/// A string did not parse as the named type.
///
/// It never echoes the rejected input, so error messages stay bounded and never repeat
/// untrusted bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what}")]
pub struct ParseError {
    what: &'static str,
}

impl ParseError {
    pub(crate) const fn new(what: &'static str) -> Self {
        Self { what }
    }

    /// The name of the type that failed to parse.
    pub const fn what(&self) -> &'static str {
        self.what
    }
}

impl HasOutcome for ParseError {
    fn outcome(&self) -> Outcome {
        Outcome::Malformed
    }
}
