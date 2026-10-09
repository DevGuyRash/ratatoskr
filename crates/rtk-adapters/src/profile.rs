use rtk_types::{CustodianClass, EnforcementClass, ReachClass, WakeTier};
use serde::{Deserialize, Serialize};

/// The four independently reported properties of a member adapter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterProfile {
    /// How promptly the member can be reached.
    pub wake_tier: WakeTier,
    /// What Ratatoskr can stop this member from doing.
    pub enforcement_class: EnforcementClass,
    /// Where the member endpoint lives.
    pub reach_class: ReachClass,
    /// Where the member's secret custody lives.
    pub custodian_class: CustodianClass,
}

impl AdapterProfile {
    /// Records the configured wake tier and independent class outputs from the rtkd-core classifier.
    pub const fn new(
        wake_tier: WakeTier,
        enforcement_class: EnforcementClass,
        reach_class: ReachClass,
        custodian_class: CustodianClass,
    ) -> Self {
        Self {
            wake_tier,
            enforcement_class,
            reach_class,
            custodian_class,
        }
    }
}
