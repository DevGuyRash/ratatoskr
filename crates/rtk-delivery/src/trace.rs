//! Public decision inputs for §15.4 trace checking. Each observation stands alone, even
//! across restart or rollback. Register names and contents have no bearing on resolution.
use crate::{
    BudgetLedger, Claim, DefensibleCost, EffectMachine, ReconcilerDecision, Reservation,
    RetryPolicy, SendRequest, SequencerConfig, SignerBinding, StoredAcceptance,
};
use rtk_proto::{ReconciliationRecord, Signed};
use rtk_types::{
    AttemptId, DeviceId, DurationMs, EffectId, Generation, RequestId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// How a reservation ends: by the provider's report, without one, or by a person's word later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Settle {
    Usage(u64),
    Ambiguous,
    Reconcile(u64),
}
impl Settle {
    pub fn apply(self, ledger: &mut BudgetLedger, id: AttemptId) -> crate::Result<Reservation> {
        match self {
            Self::Usage(actual) => ledger.settle(id, actual),
            Self::Ambiguous => ledger.settle_ambiguous(id),
            Self::Reconcile(actual) => ledger.reconcile(id, actual),
        }
    }
}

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
    Settle {
        ledger: BudgetLedger,
        attempt: AttemptId,
        settle: Settle,
    },
    /// A person's resolution of an unknown outcome, against the attempt as the endpoint holds it.
    Reconcile {
        machine: Box<EffectMachine>,
        record: Box<Signed<ReconciliationRecord>>,
        binding: SignerBinding,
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
            Self::Settle { .. } => "runtime.settle",
            Self::Reconcile { .. } => "runtime.reconcile",
        }
    }

    /// Decide a recorded settlement or resolution again, as the driver encoded it. None for any
    /// other input.
    pub fn settled(self, at: Timestamp) -> Option<Result<Vec<u8>, rtk_codec::Error>> {
        Some(match self {
            Self::Settle {
                mut ledger,
                attempt,
                settle,
            } => encode(&settle.apply(&mut ledger, attempt)),
            Self::Reconcile {
                mut machine,
                record,
                binding,
            } => encode(&machine.reconcile(*record, &binding, ReconcilerDecision::Authorized, at)),
            _ => return None,
        })
    }
}

/// The same result encoding at the observation and replay boundaries. Only the
/// typed refusal crosses the boundary, never the driver's diagnostic context.
pub fn encode<T: Serialize>(result: &crate::Result<T>) -> Result<Vec<u8>, rtk_codec::Error> {
    rtk_codec::to_vec(&result.as_ref().map_err(rtk_types::HasOutcome::outcome))
}
