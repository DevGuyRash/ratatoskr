use rtk_types::{HasOutcome, Outcome, ProposalId};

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
    pub(crate) fn absent(context: &'static str) -> Self {
        Self::refused(Outcome::CapabilityAbsent, context)
    }
    pub(crate) fn denied(context: &'static str) -> Self {
        Self::refused(Outcome::PolicyDenied, context)
    }
    /// Why, in words that name no input.
    pub fn context(&self) -> Option<&'static str> {
        match self {
            Self::Refused { context, .. } => Some(context),
            Self::Ceremony(_) => None,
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
            Self::Refused { outcome, .. } => outcome.clone(),
            Self::Ceremony(_) => Outcome::CeremonyRequired,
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
}
