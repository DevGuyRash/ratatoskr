use std::io;

use rtk_types::{HasOutcome, Outcome, RuleId};

/// Errors returned by the member adapter surfaces.
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    /// This build lacks a required platform or qualification capability.
    #[error("adapter capability is absent: {0}")]
    CapabilityAbsent(&'static str),
    /// A local file operation failed.
    #[error("adapter I/O failed")]
    Io(#[source] io::Error),
    /// A Claude settings document was not valid JSON.
    #[error("invalid Claude Code settings")]
    InvalidClaudeSettings(#[source] serde_json::Error),
    /// A Codex configuration document was not valid TOML.
    #[error("invalid Codex configuration")]
    InvalidCodexConfig(#[source] toml::de::Error),
    /// A Codex configuration could not be rendered after an update.
    #[error("could not render Codex configuration")]
    RenderCodexConfig(#[source] toml::ser::Error),
    /// A bounded adapter record could not be encoded or decoded.
    #[error("invalid adapter record")]
    Codec(#[from] rtk_codec::Error),
    /// An adopted cryptographic operation failed.
    #[error("adapter cryptographic operation failed")]
    Crypto(#[from] rtk_crypto::CryptoError),
    /// A caller supplied an invalid bounded value.
    #[error("invalid adapter input: {0}")]
    InvalidInput(&'static str),
    /// A configuration violates a fixed adapter rule.
    #[error("invalid adapter configuration: {0}")]
    InvalidConfiguration(&'static str),
    /// An existing file or directory is not protected by the required owner permissions.
    #[error("adapter path permissions are insufficient")]
    PermissionDenied,
    /// A hook document did not contain the Ratatoskr hook to remove.
    #[error("Ratatoskr hook is not installed")]
    HookNotInstalled,
    /// A signed Tier C listing failed signature verification.
    #[error("Tier C listing signature is invalid")]
    ListingSignatureInvalid,
    /// A signed Tier C listing did not reach its signature threshold.
    #[error("Tier C listing signature threshold is not met")]
    ListingThreshold,
    /// The installed harness artifact does not have the listed digest.
    #[error("Tier C harness digest does not match its listing")]
    ArtifactDigestMismatch,
    /// The wrapper's runtime envelope is not the listed envelope.
    #[error("Tier C terminal envelope does not match its listing")]
    EnvelopeMismatch,
    /// Tier C cannot safely inject in this screen state and must fall back to D/E.
    #[error("Tier C screen was not a positively recognized idle screen")]
    TierCFallback {
        /// The reason the screen was refused.
        reason: TierCFallbackReason,
    },
    /// Tier C cannot be combined with an interrupt wake.
    #[error("Tier C cannot be configured with interrupt wake")]
    InterruptNotSupported,
    /// A bounded file-drop queue or activation limiter is full.
    #[error("adapter is overloaded")]
    Overloaded,
    /// A semantic activation was requested without a validated message.
    #[error("activation requires a validated message")]
    NotValidated,
    /// A bounded file-drop record was too large.
    #[error("file-drop record is too large")]
    RecordTooLarge,
    /// The optional PTY implementation failed to create or use a terminal.
    #[cfg(feature = "pty")]
    #[error("PTY operation failed")]
    Pty,
    /// A rule ID is needed for a prohibited combination but could not be built.
    #[error("prohibited adapter combination")]
    ProhibitedCombination,
}

/// Why a Tier C wrapper refused to inject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TierCFallbackReason {
    /// The supplied screen contains user-entered text.
    PartialInput,
    /// A permission prompt is awaiting a human decision.
    PermissionPrompt,
    /// A confirmation prompt is awaiting a human decision.
    ConfirmationPrompt,
    /// The harness is producing streaming output.
    Streaming,
    /// The complete screen did not match the listed signature.
    UnrecognizedScreen,
    /// The listing or installed artifact was not verified.
    ListingMismatch,
}

impl HasOutcome for AdapterError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::CapabilityAbsent(_) => Outcome::CapabilityAbsent,
            Self::Io(_) => Outcome::Failed,
            #[cfg(feature = "pty")]
            Self::Pty => Outcome::Failed,
            Self::InvalidClaudeSettings(_)
            | Self::InvalidCodexConfig(_)
            | Self::RenderCodexConfig(_)
            | Self::Codec(_)
            | Self::InvalidInput(_)
            | Self::InvalidConfiguration(_)
            | Self::RecordTooLarge => Outcome::Malformed,
            Self::Crypto(error) => error.outcome(),
            Self::PermissionDenied | Self::HookNotInstalled => Outcome::PolicyDenied,
            Self::ListingSignatureInvalid => Outcome::SignatureInvalid,
            Self::ListingThreshold => Outcome::SignatureInvalid,
            Self::ArtifactDigestMismatch | Self::EnvelopeMismatch => {
                Outcome::UnsupportedForReachClass
            }
            Self::TierCFallback { .. } => Outcome::UnsupportedForReachClass,
            Self::InterruptNotSupported | Self::ProhibitedCombination => {
                // This rule is stable and is useful to callers that want to show the exact
                // prohibition while retaining the single typed outcome vocabulary.
                match "ADP-TIER-C-INTERRUPT".parse::<RuleId>() {
                    Ok(rule) => Outcome::ProhibitedCombination { rule },
                    Err(_) => Outcome::PolicyDenied,
                }
            }
            Self::Overloaded => Outcome::Overloaded,
            Self::NotValidated => Outcome::SignatureInvalid,
        }
    }
}

impl From<io::Error> for AdapterError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
