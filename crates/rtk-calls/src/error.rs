use rtk_types::{HasOutcome, Outcome};

/// Local reasons preserve distinctions absent from the shared outcome vocabulary.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("call-hidden-mode-nonconforming")]
    Nonconforming,
    #[error("call-participant-cap")]
    ParticipantCap,
    #[error("call-audio-queue-full")]
    AudioQueueFull,
    #[error("hidden video lacks B4 traffic and bandwidth evidence")]
    VideoUnavailable,
    #[error("the VP8 media worker is unavailable")]
    VideoCodec,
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
    #[error("the call's forwarder cannot be reached")]
    Unreachable,
    #[error("the forwarder has no room for another call")]
    Full,
    #[error("media counter exhausted")]
    CounterExhausted,
    /// A component refused a command; its typed outcome passes through unchanged.
    #[error("component refused: {0}")]
    Peer(Outcome),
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
            Self::VideoUnavailable | Self::VideoCodec => Outcome::CapabilityAbsent,
            Self::Nonconforming | Self::PolicyDenied | Self::Conflict => Outcome::PolicyDenied,
            Self::ParticipantCap | Self::AudioQueueFull | Self::Full => Outcome::Overloaded,
            Self::Inactive | Self::Unreachable => Outcome::TargetUnavailable,
            Self::Malformed => Outcome::Malformed,
            Self::EpochStale => Outcome::EpochStale,
            Self::DecryptFailed => Outcome::DecryptFailed,
            Self::Transport | Self::CounterExhausted | Self::Io(_) => Outcome::Failed,
            Self::Peer(outcome) => outcome.clone(),
            Self::Ipc(error) => error.outcome(),
            Self::Mls(error) => error.outcome(),
        }
    }
}
