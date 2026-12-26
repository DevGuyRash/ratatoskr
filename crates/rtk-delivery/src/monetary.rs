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
    Cancel {
        ledger: BudgetId,
        request: RequestId,
    },
    /// One unverified report, deduplicated by the reporting principal and report ID (§14.3).
    SelfReport {
        report: RequestId,
        ledger: BudgetId,
        amount: u64,
    },
    /// The human operator attests that a disputed generation ended. This asserts no usage.
    ConfirmGenerationEnded {
        ledger: BudgetId,
        request: RequestId,
    },
}
/// Device-signed operator evidence for releasing concurrency only (§14.3–14.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationEnded {
    pub ledger: BudgetId,
    pub request: RequestId,
    pub space: SpaceId,
    pub operator: rtk_types::PrincipalId,
    pub device: rtk_types::DeviceId,
    pub at: rtk_types::Timestamp,
    pub disputed_maximum: u64,
}
impl rtk_proto::Statement for GenerationEnded {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.budget.generation-ended",
            rtk_crypto::KeyClass::Device,
        )
    }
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
    /// The zero bound is enforced-conditional on correct prices and the provider honoring
    /// its output limit. Uncontrolled/advisory ledgers have no finite bound (§14.3).
    pub bound_requires_correct_prices_and_provider_output_limit: bool,
    pub reservations: Vec<Reservation>,
    /// Returned on confirmation and every retry, even after late usage reconciles the charge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_ended: Option<rtk_proto::Signed<GenerationEnded>>,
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
