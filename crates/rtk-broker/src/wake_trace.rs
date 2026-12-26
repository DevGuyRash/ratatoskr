//! §15.4 broker wake inputs. A start at actor load, late attachment or checkpoint refresh, followed by committed grants in actor order.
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
    pub(crate) fn new(
        space: SpaceId,
        limits: &crate::config::Limits,
        history: rtk_wake::WakeHistory,
    ) -> Self {
        Self {
            history,
            space,
            sender: limits.wake_sender_budget,
            recipient: limits.wake_recipient_budget,
            window: DurationMs::from_millis(limits.wake_budget_window_ms),
            coalesce: DurationMs::from_millis(limits.wake_window_ms),
        }
    }

    pub(crate) fn record(&self, sink: &dyn rtk_env::TraceSink, at: rtk_types::Timestamp) {
        sink.record(rtk_env::TraceRecord::new(
            "runtime.wake.start",
            rtk_codec::to_vec(self).unwrap_or_default(),
            rtk_codec::to_vec(&()).unwrap_or_default(),
            at,
        ));
    }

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
