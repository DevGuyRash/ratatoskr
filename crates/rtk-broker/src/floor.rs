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
