//! Durable monetary-budget operation records (PRD §14.3).
//! The service persists these existing BudgetLedger decisions. Provider usage is an authenticated service input; no caller-authored usage amount can refund a reservation.
use crate::{BudgetId, BudgetMode, CostInput, CredentialControl, PriceTable, Reservation};
use rtk_types::{RequestId, SpaceId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum BudgetCommand {
    Create {
        ledger: BudgetId,
        mode: BudgetMode,
        control: CredentialControl,
        ceiling: u64,
        concurrency: u32,
    },
    Delegate {
        parent: BudgetId,
        child: BudgetId,
        amount: u64,
        concurrency: u32,
    },
    Rebalance {
        parent: BudgetId,
        child: BudgetId,
        amount: u64,
    },
    Prices {
        ledger: BudgetId,
        prices: PriceTable,
    },
    Reserve {
        ledger: BudgetId,
        space: SpaceId,
        request: RequestId,
        input: CostInput,
    },
    Ambiguous {
        ledger: BudgetId,
        request: RequestId,
    },
    SelfReport {
        ledger: BudgetId,
        amount: u64,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BudgetView {
    pub ledger: BudgetId,
    pub reserved: u64,
    pub settled: u64,
    pub disputed: u64,
    pub headroom: u64,
    pub advisory: bool,
    /// Uncontrolled credential spend is always marked unverified and has no finite overshoot bound.
    pub self_reported_unverified: u128,
    pub finite_overshoot_bound: Option<u64>,
    pub reservations: Vec<Reservation>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCostBinding {
    pub ledger: BudgetId,
    pub space: SpaceId,
    pub request: RequestId,
    /// The request header's hiding commitment, never a plaintext hash.
    pub content: [u8; 32],
    pub input: CostInput,
    pub prices: Option<PriceTable>,
    pub reservation: Option<Reservation>,
}
