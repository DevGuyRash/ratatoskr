use rtk_types::{DurationMs, HasOutcome, Outcome, ProposalId};

pub type Result<T> = std::result::Result<T, Error>;

/// Diagnostics use static field/layer names. Parser input, tokens and environment values are
/// deliberately never included, including when a dependency's error would echo them.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{outcome}: {context}")]
    Refused {
        outcome: Outcome,
        context: &'static str,
    },
    /// A decision only a human may make, with the proposal their ceremony completes (§20.1).
    #[error("ceremony-required: {0}")]
    Ceremony(ProposalId),
    /// Directories of this installation that keep an agent from being reached or added, in words
    /// for the person who can repair them. It names files of theirs and nothing else.
    #[error("target-unavailable: {0}")]
    Agents(String),
    /// A refusal that says why in words of its own (see [`HasOutcome::explanation`]).
    #[error("{outcome}: {reason}")]
    Explained { outcome: Outcome, reason: String },
    /// One of those that the same request may overcome (see [`HasOutcome::retry_after`]).
    #[error("{outcome}: {reason}")]
    Passing {
        outcome: Outcome,
        reason: String,
        retry_after: DurationMs,
    },
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("IPC: {0}")]
    Ipc(#[from] rtk_ipc::IpcError),
}
impl Error {
    pub fn refused(outcome: Outcome, context: &'static str) -> Self {
        Self::Refused { outcome, context }
    }
    pub(crate) fn malformed(context: &'static str) -> Self {
        Self::refused(Outcome::Malformed, context)
    }
    /// Why this daemon's own record `context` does not decode: a newer build wrote it, or it is
    /// damaged.
    pub(crate) fn unreadable(context: &'static str) -> impl Fn(rtk_codec::Error) -> Self {
        move |error| {
            if error.is_from_newer() {
                Self::Explained {
                    outcome: Outcome::CapabilityAbsent,
                    reason: format!("{context} {}", rtk_codec::WRITTEN_BY_NEWER),
                }
            } else {
                Self::refused(error.outcome(), context)
            }
        }
    }
    pub(crate) fn absent(context: &'static str) -> Self {
        Self::refused(Outcome::CapabilityAbsent, context)
    }
    pub(crate) fn denied(context: &'static str) -> Self {
        Self::refused(Outcome::PolicyDenied, context)
    }
    /// What to tell the person about agents that are off (see [`Error::Agents`]).
    pub fn agents(&self) -> Option<&str> {
        match self {
            Self::Agents(reason) => Some(reason),
            _ => None,
        }
    }
    /// Why, as an answer to the person who asked says it.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Agents(reason)
            | Self::Explained { reason, .. }
            | Self::Passing { reason, .. } => Some(reason),
            _ => self.context(),
        }
    }
    /// Why, in words that name no input.
    pub fn context(&self) -> Option<&'static str> {
        match self {
            Self::Refused { context, .. } => Some(context),
            Self::Ceremony(_) | Self::Agents(_) | Self::Explained { .. } | Self::Passing { .. } => {
                None
            }
            Self::Io(_) => Some("this daemon's input or output"),
            Self::Ipc(rtk_ipc::IpcError::UnexpectedEof) => {
                Some("another process of this daemon closed its connection")
            }
            Self::Ipc(_) => Some("a connection to another process of this daemon"),
        }
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Refused { outcome, .. }
            | Self::Explained { outcome, .. }
            | Self::Passing { outcome, .. } => outcome.clone(),
            Self::Ceremony(_) => Outcome::CeremonyRequired,
            Self::Agents(_) => Outcome::TargetUnavailable,
            Self::Io(_) => Outcome::Failed,
            Self::Ipc(error) => error.outcome(),
        }
    }
    fn proposal(&self) -> Option<ProposalId> {
        match self {
            Self::Ceremony(proposal) => Some(*proposal),
            _ => None,
        }
    }
    fn explanation(&self) -> Option<String> {
        match self {
            Self::Explained { reason, .. } | Self::Passing { reason, .. } => Some(reason.clone()),
            _ => None,
        }
    }
    fn retry_after(&self) -> Option<DurationMs> {
        match self {
            Self::Passing { retry_after, .. } => Some(*retry_after),
            _ => None,
        }
    }
}
