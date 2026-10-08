use rtk_types::{HasOutcome, Outcome, Param};

/// Errors at a webhook boundary. The reason is a short, non-secret category; request URLs,
/// headers, bodies and key material are deliberately never copied into an error.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("webhook {outcome}: {reason}")]
pub struct Error {
    outcome: Outcome,
    reason: &'static str,
    skipped: Option<Box<crate::records::Skipped>>,
}

impl Error {
    pub const fn new(outcome: Outcome, reason: &'static str) -> Self {
        Self {
            outcome,
            reason,
            skipped: None,
        }
    }

    pub(crate) const fn malformed(reason: &'static str) -> Self {
        Self::new(Outcome::Malformed, reason)
    }

    pub(crate) const fn signature(reason: &'static str) -> Self {
        Self::new(Outcome::SignatureInvalid, reason)
    }

    pub(crate) const fn bound(parameter: Param) -> Self {
        Self::new(
            Outcome::BoundViolated { parameter },
            "configured webhook bound",
        )
    }

    pub(crate) fn prohibited(id: &'static str) -> Self {
        match id.parse() {
            Ok(rule) => Self::new(
                Outcome::ProhibitedCombination { rule },
                "prohibited webhook combination",
            ),
            Err(_) => Self::malformed("unknown combination rule"),
        }
    }

    pub(crate) const fn policy(reason: &'static str) -> Self {
        Self::new(Outcome::PolicyDenied, reason)
    }

    pub(crate) const fn unknown(reason: &'static str) -> Self {
        Self::new(Outcome::OutcomeUnknown { reason: None }, reason)
    }

    pub(crate) const fn overloaded(reason: &'static str) -> Self {
        Self::new(Outcome::Overloaded, reason)
    }

    /// A required registrant-visible skip report; the caller seals and publishes it.
    pub fn skipped(&self) -> Option<&crate::records::Skipped> {
        self.skipped.as_deref()
    }
    pub(crate) fn with_skip(
        mut self,
        event: crate::event::EventId,
        message: Option<rtk_types::MessageRef>,
    ) -> Self {
        self.skipped = Some(Box::new(crate::records::Skipped {
            event,
            message,
            reason: self.outcome.clone(),
        }));
        self
    }
    /// The exact typed outcome for this refusal.
    pub fn outcome(&self) -> Outcome {
        self.outcome.clone()
    }

    /// A non-secret diagnostic category suitable for logs and tests.
    pub const fn reason(&self) -> &'static str {
        self.reason
    }
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        self.outcome()
    }
}

impl From<rtk_net::Error> for Error {
    fn from(value: rtk_net::Error) -> Self {
        Self::new(value.outcome(), "network operation failed")
    }
}

impl From<rtk_delivery::DeliveryError> for Error {
    fn from(value: rtk_delivery::DeliveryError) -> Self {
        Self::new(value.outcome(), "delivery state transition failed")
    }
}

impl From<rtk_crypto::CryptoError> for Error {
    fn from(value: rtk_crypto::CryptoError) -> Self {
        Self::new(value.outcome(), "cryptographic operation failed")
    }
}

/// Result returned by this crate.
pub type Result<T> = core::result::Result<T, Error>;

impl From<rtk_crypto::PoolError> for Error {
    fn from(value: rtk_crypto::PoolError) -> Self {
        Self::new(value.outcome(), "bounded crypto pool")
    }
}
