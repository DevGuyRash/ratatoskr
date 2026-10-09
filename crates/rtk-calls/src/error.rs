use rtk_types::{HasOutcome, Outcome};

/// Local reasons preserve distinctions absent from the shared outcome vocabulary.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unproven in this build")]
    Unproven,
    #[error("call-hidden-mode-nonconforming")]
    Nonconforming,
    #[error("call-participant-cap")]
    ParticipantCap,
    #[error("call audio queue full")]
    AudioQueueFull,
    #[error("video: capability-absent")]
    VideoUnavailable,
    #[error("policy-denied")]
    PolicyDenied,
    #[error("call is not active")]
    Inactive,
    #[error("call state conflict")]
    Conflict,
    #[error("malformed call input")]
    Malformed,
    #[error("epoch-stale")]
    EpochStale,
    #[error("decrypt-failed")]
    DecryptFailed,
    #[error("media transport failed")]
    Transport,
    #[error("media counter exhausted")]
    CounterExhausted,
    #[error("call I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("call IPC failed: {0}")]
    Ipc(#[from] rtk_ipc::IpcError),
    #[error("call MLS failed: {0}")]
    Mls(#[from] rtk_mls::Error),
}

impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Unproven | Self::VideoUnavailable => Outcome::CapabilityAbsent,
            Self::Nonconforming | Self::PolicyDenied | Self::Conflict => Outcome::PolicyDenied,
            Self::ParticipantCap | Self::AudioQueueFull => Outcome::Overloaded,
            Self::Inactive => Outcome::TargetUnavailable,
            Self::Malformed => Outcome::Malformed,
            Self::EpochStale => Outcome::EpochStale,
            Self::DecryptFailed => Outcome::DecryptFailed,
            Self::Transport | Self::CounterExhausted | Self::Io(_) => Outcome::Failed,
            Self::Ipc(error) => error.outcome(),
            Self::Mls(error) => error.outcome(),
        }
    }
}
