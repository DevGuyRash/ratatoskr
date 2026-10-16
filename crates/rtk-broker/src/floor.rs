//! Journaled rotating send grants for floor control (PRD §6.6 and §19).
use rtk_types::SpaceId;
use serde::{Deserialize, Serialize};

pub use rtk_delivery::{FloorAction, FloorStatus};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorChange {
    pub space: SpaceId,
    pub action: FloorAction,
}
impl rtk_proto::FrameBody for FloorChange {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "floor.change";
}

/// The operator's content-free force-close statement; committed as a policy restriction in the authority journal (§14.4, §19).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceClose {
    pub space: SpaceId,
    pub record: rtk_delivery::ForceCloseRecord,
}
impl rtk_proto::FrameBody for ForceClose {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "request.force-close";
}
