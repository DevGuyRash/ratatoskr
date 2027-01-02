//! The broker's one error type.

use rtk_env::log::{Step, note};
use rtk_types::{DurationMs, HasOutcome, Outcome};

/// Why the broker refused or could not complete an operation.
///
/// Every variant maps to exactly one typed outcome ([`HasOutcome`]); a refusal sent to a client
/// carries that outcome (and, for backpressure, the retry delay). Messages never echo request
/// bytes, keys or sealed content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BrokerError {
    /// The appointment would omit positions or require records this server lacks.
    #[error(transparent)]
    SuccessionHistory(#[from] crate::succession::HistoryGap),
    /// An older primary cannot be served, even in read-only mode.
    #[error("{}", rtk_store::StoreError::IncompatiblePrimary)]
    IncompatiblePrimary,
    #[error("{}", rtk_store::StoreError::IncompatibleJournal)]
    IncompatibleJournal,
    /// The installed executable predates the store.
    #[error("{0}")]
    NewerStore(String),
    /// An embedded sequencer must not run as another computer's copy (§4.4, §5.1).
    #[error(
        "This personal broker belongs to another machine. Running both copies can create conflicting histories. Restore the original machine identity or enroll a separate device in a fresh directory. --restored cannot transfer device keys."
    )]
    OtherMachine,
    /// Another startup changed the partner recovery during inspection.
    #[error("fenced: another start began or finished this recovery. Start again")]
    RecoveryFenced,
    /// A typed refusal from a decision (policy, wake, sequencing, journal, storage).
    #[error("{0}")]
    Refused(Outcome),
    /// Backpressure: the caller retries after the delay (§15.2).
    #[error("overloaded; retry after {} ms", .retry_after.as_millis())]
    Overloaded {
        /// When to retry.
        retry_after: DurationMs,
    },
    /// The broker could not complete the operation and nothing took effect.
    #[error("failed: {0}")]
    Failed(&'static str),
    /// A returned partner copy stops before a promised journal position.
    #[error(
        "journal-unavailable: {kind} {scope:?} missing or invalid at position {position} (expected through {end})"
    )]
    MirrorGap {
        kind: &'static str,
        scope: rtk_proto::Scope,
        position: u64,
        end: u64,
    },
    /// The configuration is unusable; the broker does not start.
    #[error("configuration: {0}")]
    Config(String),
}

impl BrokerError {
    /// A refusal with `outcome`.
    #[track_caller]
    pub fn refused(outcome: Outcome) -> Self {
        eprintln!("DIAG refused {outcome:?} at {}", std::panic::Location::caller());
        BrokerError::Refused(outcome)
    }

    /// The uniform not-found every API returns for an identifier that does not exist, is
    /// private, or that the caller may not see (§13.9).
    pub fn not_found() -> Self {
        BrokerError::Refused(Outcome::NotFound)
    }

    /// Map any typed error into a refusal carrying its outcome.
    pub fn from_outcome<E: HasOutcome>(error: &E) -> Self {
        match error.outcome() {
            Outcome::Overloaded => BrokerError::Overloaded {
                retry_after: DurationMs::from_secs(1),
            },
            outcome => BrokerError::Refused(outcome),
        }
    }
}

impl HasOutcome for BrokerError {
    fn outcome(&self) -> Outcome {
        match self {
            BrokerError::SuccessionHistory(gap) => gap.outcome(),
            BrokerError::MirrorGap { .. } => Outcome::JournalUnavailable,
            BrokerError::IncompatiblePrimary
            | BrokerError::IncompatibleJournal
            | BrokerError::NewerStore(_) => Outcome::CapabilityAbsent,
            BrokerError::OtherMachine => Outcome::PolicyDenied,
            BrokerError::RecoveryFenced => Outcome::Fenced,
            BrokerError::Refused(outcome) => outcome.clone(),
            BrokerError::Overloaded { .. } => Outcome::Overloaded,
            BrokerError::Failed(_) | BrokerError::Config(_) => Outcome::Failed,
        }
    }

    fn explanation(&self) -> Option<String> {
        match self {
            Self::SuccessionHistory(gap) => gap.explanation(),
            Self::IncompatiblePrimary | Self::IncompatibleJournal | Self::NewerStore(_) => {
                Some(self.to_string())
            }
            _ => None,
        }
    }
}

impl From<rtk_store::StoreError> for BrokerError {
    fn from(error: rtk_store::StoreError) -> Self {
        if matches!(error, rtk_store::StoreError::Newer(_)) {
            return Self::NewerStore(error.to_string());
        }
        if matches!(error, rtk_store::StoreError::IncompatiblePrimary) {
            return Self::IncompatiblePrimary;
        }
        if matches!(error, rtk_store::StoreError::IncompatibleJournal) {
            return Self::IncompatibleJournal;
        }
        if matches!(error, rtk_store::StoreError::E1Unavailable) {
            note!(
                Refused,
                Step::Storage,
                "operation needs a database that confirms each write on a second server (E1)",
                outcome = error.outcome()
            );
        }
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_proto::ProtoError> for BrokerError {
    fn from(error: rtk_proto::ProtoError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_codec::Error> for BrokerError {
    fn from(error: rtk_codec::Error) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_crypto::CryptoError> for BrokerError {
    fn from(error: rtk_crypto::CryptoError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_crypto::PoolError> for BrokerError {
    fn from(error: rtk_crypto::PoolError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_delivery::DeliveryError> for BrokerError {
    fn from(error: rtk_delivery::DeliveryError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_policy::PolicyError> for BrokerError {
    fn from(error: rtk_policy::PolicyError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_wake::WakeError> for BrokerError {
    fn from(error: rtk_wake::WakeError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_identity::IdentityError> for BrokerError {
    fn from(error: rtk_identity::IdentityError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<rtk_kt::KtError> for BrokerError {
    fn from(error: rtk_kt::KtError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

impl From<crate::mls::FramingError> for BrokerError {
    fn from(error: crate::mls::FramingError) -> Self {
        BrokerError::from_outcome(&error)
    }
}

/// The broker's result alias.
pub type BrokerResult<T> = Result<T, BrokerError>;
