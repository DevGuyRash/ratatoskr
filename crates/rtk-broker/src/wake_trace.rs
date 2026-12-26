//! §15.4 broker wake inputs. A start at actor load or checkpoint refresh, followed by committed grants in actor order.
use rtk_types::{DurationMs, PrincipalId, Seq, SpaceId, WakeLevel};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Start {
    pub space: SpaceId,
    pub sender: u32,
    pub recipient: u32,
    pub window: DurationMs,
    pub coalesce: DurationMs,
    pub history: rtk_wake::WakeHistory,
}

impl Start {
    pub fn restore(
        self,
    ) -> (
        rtk_wake::WakeBudgetLedger,
        rtk_wake::WakeCoalescer,
        rtk_wake::WakeCycleDetector,
    ) {
        self.history.restore(
            rtk_wake::WakeBudget::new(self.sender, self.window),
            rtk_wake::WakeBudget::new(self.recipient, self.window),
            self.coalesce,
        )
    }
}

#[derive(Serialize, Deserialize)]
pub struct Grant {
    pub space: SpaceId,
    pub sender: PrincipalId,
    pub recipient: PrincipalId,
    pub request: rtk_wake::WakeRequest,
    pub rights: rtk_wake::WakeRights,
    pub consent: WakeLevel,
    pub quiet: WakeLevel,
    pub seq: Seq,
}
