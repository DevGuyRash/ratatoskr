//! Native retention envelope committed with its broker policy generation (PRD §8.3, §19).
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::Statement;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Change {
    pub policy: crate::wire::PolicyChange,
    pub retention: rtk_types::RetentionClass,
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
