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
    #[error("seed worker could not start or terminated unexpectedly")]
    Worker,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TraceFailure {
    #[error("missing decision")]
    Missing,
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
            Self::Worker => Outcome::Failed,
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
    rtk_adapters::AdapterError,
    rtk_explain::Error,
    rtk_custodian::Error,
    rtk_sdk::SdkError,
    rtk_mls::Error,
    rtk_broker::BrokerError,
    rtk_wasm::Error,
    rtk_delivery::DeliveryError,
    rtk_identity::IdentityError,
    rtk_links::Error,
    rtk_ipc::IpcError,
    rtk_bridges::Error,
    rtk_net::Error,
    rtk_webhooks::Error,
    rtk_policy::PolicyError,
    rtk_secrets::Error,
    rtk_proto::ProtoError,
    rtk_crypto::CryptoError,
    rtk_store::StoreError,
    rtk_kt::KtError,
    rtk_labels::Error,
    rtk_retention::Error,
    rtk_wake::WakeError
);
