//! Operator force-close records and their request fence projection (PRD §14.4 and §19).
use rtk_delivery::ForceCloseRecord;
use rtk_proto::FrameBody;
use rtk_types::{RequestId, SpaceId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceClose {
    pub space: SpaceId,
    pub record: ForceCloseRecord,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForceClosed {
    pub space: SpaceId,
    pub record: ForceCloseRecord,
    pub acknowledgement: crate::wire::AuthorityAck,
}
impl FrameBody for ForceClose {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "request.force-close";
}
impl FrameBody for ForceClosed {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "request.force-closed";
}
pub(crate) fn key(request: RequestId) -> rtk_proto::DedupKey {
    crate::wire::state_key("request-force-close", request.as_bytes())
}
