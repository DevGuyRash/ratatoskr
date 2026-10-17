//! Journaled rotating send grants for floor control (PRD §6.6 and §19).
use rtk_types::SpaceId;
use serde::{Deserialize, Serialize};

pub use rtk_delivery::{FloorAction, FloorStatus};

/// Versioned policy-journal payload (§6.6, §19). Ordinary policy records retain
/// the original eleven-field layout; floor data lives in a separate state row.
#[derive(Serialize, Deserialize)]
pub(crate) enum PolicyRecord {
    FloorV1 {
        policy: crate::policy::SpacePolicy,
        floor: Option<rtk_delivery::FloorControl>,
    },
}

pub(crate) fn decode_policy(
    bytes: &[u8],
) -> crate::error::BrokerResult<(
    crate::policy::SpacePolicy,
    Option<Option<rtk_delivery::FloorControl>>,
)> {
    match rtk_codec::from_slice::<PolicyRecord>(bytes) {
        Ok(PolicyRecord::FloorV1 { policy, floor }) => Ok((policy, Some(floor))),
        Err(_) => Ok((rtk_codec::from_slice(bytes)?, None)),
    }
}

pub(crate) fn state_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("space-floor", &[])
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorChange {
    pub space: SpaceId,
    pub action: FloorAction,
}
impl rtk_proto::FrameBody for FloorChange {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "floor.change";
}
