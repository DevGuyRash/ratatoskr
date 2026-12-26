//! Native retention envelope committed with its broker policy generation (PRD §8.3, §19).
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::Statement;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    pub policy: crate::wire::PolicyChange,
    pub retention: rtk_types::RetentionClass,
    /// The last position the publisher applied when it chose this envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<rtk_types::Seq>,
}
impl Statement for Change {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.retention-policy", KeyClass::Device)
    }
}
pub(crate) fn key() -> rtk_proto::DedupKey {
    crate::wire::state_key("retention-envelope", b"")
}

/// The next time-based deletion, derived under the space's sequencer fence (PRD §8.1).
pub(crate) fn deadline_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("retention-next", b"")
}

/// Read the policy and retention envelope together from the space actor (§8.3).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Read {
    pub space: rtk_types::SpaceId,
}

impl rtk_proto::FrameBody for Read {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = READ;
}

pub(crate) const READ: &str = "retention.read";

/// The last fully published settings. A missing retention means the initial
/// envelope or an ordered floor raise still needs publication.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Current {
    pub space: rtk_types::SpaceId,
    pub policy: crate::SpacePolicy,
    pub retention: Option<rtk_types::RetentionClass>,
}

impl rtk_proto::FrameBody for Current {
    const CAP: &'static str = rtk_proto::caps::SIGNATURE_BINDING;
    const OP: &'static str = "retention.current";
}
