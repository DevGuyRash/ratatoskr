use rtk_types::{HasOutcome, Outcome};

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
    pub(crate) fn context(&self) -> Option<&'static str> {
        match self {
            Self::Refused { context, .. } => Some(context),
            Self::Io(_) | Self::Ipc(_) => None,
        }
    }
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Refused { outcome, .. } => outcome.clone(),
            Self::Io(_) => Outcome::Failed,
            Self::Ipc(error) => error.outcome(),
        }
    }
}
