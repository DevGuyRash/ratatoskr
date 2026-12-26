//! Public decision inputs for §15.4 trace checking. Each observation stands alone, even
//! across restart or rollback. Register names and contents have no bearing on resolution.
use crate::{
    BudgetLedger, Claim, DefensibleCost, RetryPolicy, SendRequest, SequencerConfig,
    StoredAcceptance,
};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, EffectId, Generation, RequestId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize)]
pub enum Input {
    Sequence {
        space: SpaceId,
        generation: Generation,
        holder: DeviceId,
        next: Seq,
        config: SequencerConfig,
        rows: Vec<StoredAcceptance>,
        request: SendRequest,
    },
    Acquire {
        request: RequestId,
        last: Generation,
        previous: Option<Claim>,
        eligible: BTreeSet<DeviceId>,
        declined: BTreeSet<DeviceId>,
        holder: DeviceId,
        lease: DurationMs,
    },
    Reserve {
        ledger: BudgetLedger,
        attempt: AttemptId,
        effect: EffectId,
        maximum: DefensibleCost,
    },
    ReserveTree {
        ledger: BudgetLedger,
        attempt: AttemptId,
        effect: EffectId,
        maximum: DefensibleCost,
        path: Vec<crate::BudgetSlot>,
    },
    Register(Vec<(Seq, bool)>),
    Retry {
        policy: RetryPolicy,
        failures: u32,
        started: Timestamp,
        samples: Vec<u64>,
    },
}

impl Input {
    pub fn machine(&self) -> &'static str {
        match self {
            Self::Sequence { .. } => "runtime.sequence",
            Self::Acquire { .. } => "runtime.claim",
            Self::Reserve { .. } | Self::ReserveTree { .. } => "runtime.reserve",
            Self::Register(_) => "runtime.register",
            Self::Retry { .. } => "runtime.retry",
        }
    }
}

/// The same result encoding at the observation and replay boundaries. Only the
/// typed refusal crosses the boundary, never the driver's diagnostic context.
pub fn encode<T: Serialize>(result: &crate::Result<T>) -> Result<Vec<u8>, rtk_codec::Error> {
    rtk_codec::to_vec(&result.as_ref().map_err(rtk_types::HasOutcome::outcome))
}
