use rtk_types::{HasOutcome, Outcome};

/// Harness failures contain coordinates and typed outcomes, never recorded payload bytes.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Refused(Outcome),
    #[error("malformed rehearsal input")]
    Malformed,
    #[error("trace record {index}: {kind}")]
    Trace { index: usize, kind: TraceFailure },
    #[error("seed {seed}, case {case}: invariant {invariant}")]
    Invariant {
        seed: u64,
        case: usize,
        invariant: &'static str,
    },
    #[error("seed worker could not start or terminated unexpectedly")]
    Worker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TraceFailure {
    #[error("input digest mismatch")]
    Digest,
    #[error("unknown machine or schema")]
    Machine,
    #[error("malformed or oversized input")]
    Input,
    #[error("missing private replay material")]
    Material,
    #[error("decision differs")]
    Decision,
}
impl HasOutcome for Error {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Refused(o) => o.clone(),
            Self::Malformed | Self::Trace { .. } => Outcome::Malformed,
            Self::Invariant { .. } | Self::Worker => Outcome::Failed,
        }
    }
}
impl HasOutcome for TraceFailure {
    fn outcome(&self) -> Outcome {
        Outcome::Malformed
    }
}
impl From<rtk_codec::Error> for Error {
    fn from(_: rtk_codec::Error) -> Self {
        Self::Malformed
    }
}
macro_rules! domain_error {
    ($($t:ty),+ $(,)?) => {$ (impl From<$t> for Error {
        fn from(e: $t) -> Self { Self::Refused(e.outcome()) }
    })+};
}
domain_error!(
    rtk_delivery::DeliveryError,
    rtk_proto::ProtoError,
    rtk_crypto::CryptoError,
    rtk_store::StoreError,
    rtk_labels::Error,
    rtk_retention::Error,
    rtk_wake::WakeError
);

pub(crate) fn require(
    yes: bool,
    seed: u64,
    case: usize,
    invariant: &'static str,
) -> Result<(), Error> {
    if yes {
        Ok(())
    } else {
        Err(Error::Invariant {
            seed,
            case,
            invariant,
        })
    }
}
