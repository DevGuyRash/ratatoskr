//! §15.4 broker wake inputs. One start per space actor, followed by committed grants in actor order.
use rtk_types::{DurationMs, PrincipalId, Seq, SpaceId, WakeLevel};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct Start {
    pub space: SpaceId,
    pub sender: u32,
    pub recipient: u32,
    pub window: DurationMs,
    pub coalesce: DurationMs,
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
