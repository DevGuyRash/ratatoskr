//! Cost reservations and hierarchical budget slices (§14.3). Monetary amounts are integer
//! ledger units. The price table fixes those units; no floating-point rounding is implicit.
use crate::{DeliveryError, Result};
use rtk_types::{AttemptId, EffectId, Generation, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
/// Identifier of a budget ledger (distinct from a disclosure-ledger entry).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BudgetId(pub [u8; 16]);
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetMode {
    Strict,
    Advisory,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialControl {
    Controlled,
    Uncontrolled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTable {
    pub version: Generation,
    pub input_price: u64,
    pub output_price: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostInput {
    pub max_input: Option<u64>,
    pub max_output: Option<u64>,
    pub provider_output_cap: bool,
    pub tool_cost: Option<u64>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefensibleCost {
    /// A slot-only advisory admission. Its ledger debit is zero, its price is unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unpriced: bool,
    amount: u64,
    price_version: Generation,
    provider_output_limit: u64,
}
impl DefensibleCost {
    /// This reserves a provider slot only. No finite monetary maximum is known.
    pub const fn unpriced(self) -> bool {
        self.unpriced
    }
    pub const fn amount(self) -> u64 {
        self.amount
    }
    pub const fn price_version(self) -> Generation {
        self.price_version
    }
    pub const fn provider_output_limit(self) -> u64 {
        self.provider_output_limit
    }
}
/// Explicit advisory policy may allow an unboundable operation. `None` must be presented as
/// advisory, never as an enforced zero-cost reservation.
pub fn defensible_maximum(
    input: CostInput,
    prices: Option<PriceTable>,
    mode: BudgetMode,
) -> Result<Option<DefensibleCost>> {
    let bounded = || -> Option<DefensibleCost> {
        let p = prices?;
        if !input.provider_output_cap {
            return None;
        }
        let output = input.max_output?;
        let amount = input
            .max_input?
            .checked_mul(p.input_price)?
            .checked_add(output.checked_mul(p.output_price)?)?
            .checked_add(input.tool_cost?)?;
        Some(DefensibleCost {
            unpriced: false,
            amount,
            price_version: p.version,
            provider_output_limit: output,
        })
    };
    match bounded() {
        Some(cost) => Ok(Some(cost)),
        None if mode == BudgetMode::Advisory => Ok(None),
        None => Err(Outcome::BudgetUnboundable.into()),
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReservationState {
    Reserved,
    Settled,
    Disputed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub id: AttemptId,
    pub operation: EffectId,
    pub maximum: DefensibleCost,
    pub settled: u64,
    pub disputed: u64,
    pub state: ReservationState,
    pub at: Timestamp,
}
/// Occupancy at one level of the endpoint reservation path (§14.3).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct BudgetSlot {
    pub ledger: BudgetId,
    pub used: u64,
    pub cap: u32,
}

impl BudgetSlot {
    pub fn admit(path: &[Self]) -> core::result::Result<(), Outcome> {
        if path.iter().any(|slot| slot.used >= u64::from(slot.cap)) {
            return Err(Outcome::BudgetDenied);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BudgetLedger {
    id: BudgetId,
    parent: Option<BudgetId>,
    mode: BudgetMode,
    control: CredentialControl,
    ceiling: u64,
    concurrency_cap: u32,
    reservations: BTreeMap<AttemptId, Reservation>,
    slices: BTreeMap<BudgetId, u64>,
    advisory_spend: u128,
    compacted_settled: u64,
}
impl BudgetLedger {
    pub fn new(
        id: BudgetId,
        mode: BudgetMode,
        control: CredentialControl,
        ceiling: u64,
        concurrency_cap: u32,
    ) -> Self {
        Self {
            id,
            parent: None,
            mode,
            control,
            ceiling,
            concurrency_cap,
            reservations: BTreeMap::new(),
            slices: BTreeMap::new(),
            advisory_spend: 0,
            compacted_settled: 0,
        }
    }
    /// Rebuild a freshly constructed ledger from its locked reservation projection. The driver
    /// reconstructs each defensible maximum from the reservation's immutable price-table version.
    pub fn restore_reservations(mut self, rows: Vec<Reservation>) -> Result<Self> {
        if !self.reservations.is_empty() {
            return Err(Outcome::PolicyDenied.into());
        }
        for row in rows {
            let valid = match row.state {
                ReservationState::Reserved => row.settled == 0 && row.disputed == 0,
                ReservationState::Settled => row.settled <= row.maximum.amount && row.disputed == 0,
                ReservationState::Disputed => {
                    row.settled == row.maximum.amount && row.disputed == row.maximum.amount
                }
            };
            if !valid || self.reservations.contains_key(&row.id) {
                return Err(Outcome::Malformed.into());
            }
            self.reservations.insert(row.id, row);
        }
        if self.committed() > u128::from(self.ceiling)
            || self
                .reservations
                .values()
                .filter(|r| r.state == ReservationState::Reserved)
                .count()
                > self.concurrency_cap as usize
        {
            return Err(Outcome::BudgetDenied.into());
        }
        Ok(self)
    }
    /// Restore the charged total of immutable settled rows removed from the active projection.
    /// Call on a new ledger before restoring its active/disputed reservations.
    pub fn restore_compacted_settled(mut self, amount: u64) -> Result<Self> {
        if !self.reservations.is_empty() || self.compacted_settled != 0 {
            return Err(Outcome::PolicyDenied.into());
        }
        if amount > self.ceiling {
            return Err(Outcome::BudgetDenied.into());
        }
        self.compacted_settled = amount;
        Ok(self)
    }
    /// The bounded ledger header; reservations are stored as independently keyed rows (§14.3, §15.3).
    pub fn storage_header(&self) -> Self {
        let mut header = self.clone();
        header.reservations.clear();
        header
    }
    /// Retire settled evidence while keeping its immutable charge in the ledger total (§14.3).
    pub fn retire_settled(&mut self, id: AttemptId) -> Result<Reservation> {
        let row = self.reservations.get(&id).ok_or(Outcome::NotFound)?;
        if row.state != ReservationState::Settled {
            return Err(Outcome::PolicyDenied.into());
        }
        self.compacted_settled = self
            .compacted_settled
            .checked_add(row.settled)
            .ok_or(Outcome::BudgetDenied)?;
        self.reservations
            .remove(&id)
            .ok_or_else(|| Outcome::NotFound.into())
    }
    pub fn reservations(&self) -> impl Iterator<Item = &Reservation> {
        self.reservations.values()
    }
    pub const fn id(&self) -> BudgetId {
        self.id
    }
    /// The driver accounts for concurrent reservations along this chain (§14.3).
    pub const fn parent(&self) -> Option<BudgetId> {
        self.parent
    }
    pub fn children(&self) -> impl Iterator<Item = BudgetId> + '_ {
        self.slices.keys().copied()
    }
    pub const fn concurrency_cap(&self) -> u32 {
        self.concurrency_cap
    }
    /// Only an explicitly advisory controlled ledger may admit unpriced generation.
    /// The provider still receives a finite limit and the slot lasts through ambiguity.
    pub fn advisory_slot(&self, output: Option<u64>) -> Result<DefensibleCost> {
        if self.mode != BudgetMode::Advisory || self.control != CredentialControl::Controlled {
            return Err(Outcome::BudgetUnboundable.into());
        }
        Ok(DefensibleCost {
            amount: 0,
            price_version: Generation(0),
            unpriced: true,
            provider_output_limit: output
                .filter(|limit| *limit > 0)
                .ok_or(Outcome::BudgetUnboundable)?,
        })
    }
    pub const fn control(&self) -> CredentialControl {
        self.control
    }
    pub fn advisory(&self) -> bool {
        self.mode == BudgetMode::Advisory || self.control == CredentialControl::Uncontrolled
    }
    pub fn totals(&self) -> (u128, u128, u128) {
        self.reservations.values().fold(
            (0, u128::from(self.compacted_settled), 0),
            |(r, s, d), v| {
                if v.state == ReservationState::Reserved {
                    (r + u128::from(v.maximum.amount), s, d)
                } else {
                    (r, s + u128::from(v.settled), d + u128::from(v.disputed))
                }
            },
        )
    }
    fn committed(&self) -> u128 {
        let (r, s, _) = self.totals();
        r + s + self.slices.values().map(|n| u128::from(*n)).sum::<u128>()
    }
    pub fn headroom(&self) -> u64 {
        u64::try_from(u128::from(self.ceiling).saturating_sub(self.committed())).unwrap_or(0)
    }
    /// Delegation reserves the slice against the parent once. The returned child reserves locally.
    pub fn delegate_slice(
        &mut self,
        id: BudgetId,
        amount: u64,
        concurrency_cap: u32,
    ) -> Result<Self> {
        if id == self.id || self.slices.contains_key(&id) {
            return Err(Outcome::CasConflict.into());
        }
        if amount > self.headroom() {
            return Err(Outcome::BudgetDenied.into());
        }
        self.slices.insert(id, amount);
        let mut child = Self::new(id, self.mode, self.control, amount, concurrency_cap);
        child.parent = Some(self.id);
        Ok(child)
    }
    /// The parent and child snapshots must be applied together by their owning transaction. Child
    /// reservations otherwise require no parent/global lock.
    pub fn rebalance(&mut self, child: &mut Self, amount: u64) -> Result<()> {
        let old = self
            .slices
            .get(&child.id)
            .copied()
            .ok_or(Outcome::NotFound)?;
        if child.parent != Some(self.id) || old != child.ceiling {
            return Err(DeliveryError::Invalid(
                "inconsistent budget slice projection",
            ));
        }
        if child.committed() > u128::from(amount)
            || self.committed() - u128::from(old) + u128::from(amount) > u128::from(self.ceiling)
        {
            return Err(Outcome::BudgetDenied.into());
        }
        self.slices.insert(child.id, amount);
        child.ceiling = amount;
        Ok(())
    }
    /// Reserve before provider execution. A duplicate operation/attempt returns the earlier
    /// reservation. The driver must set the provider's output limit to `maximum.provider_output_limit`.
    pub fn reserve(
        &mut self,
        id: AttemptId,
        operation: EffectId,
        cost: DefensibleCost,
        authority: core::result::Result<(), Outcome>,
        now: Timestamp,
    ) -> Result<Reservation> {
        authority?;
        if cost.unpriced && self.advisory_slot(Some(cost.provider_output_limit))? != cost {
            return Err(Outcome::BudgetUnboundable.into());
        }
        if let Some(old) = self.reservations.get(&id) {
            return if old.operation == operation && old.maximum == cost {
                Ok(old.clone())
            } else {
                Err(Outcome::CasConflict.into())
            };
        }
        let active = self
            .reservations
            .values()
            .filter(|r| r.state == ReservationState::Reserved)
            .count();
        if active >= self.concurrency_cap as usize || cost.amount > self.headroom() {
            return Err(Outcome::BudgetDenied.into());
        }
        let r = Reservation {
            id,
            operation,
            maximum: cost,
            settled: 0,
            disputed: 0,
            state: ReservationState::Reserved,
            at: now,
        };
        self.reservations.insert(id, r.clone());
        Ok(r)
    }
    pub fn settle(&mut self, id: AttemptId, actual: u64) -> Result<Reservation> {
        let r = self.reservations.get_mut(&id).ok_or(Outcome::NotFound)?;
        if r.state != ReservationState::Reserved {
            return Err(Outcome::CasConflict.into());
        }
        if actual > r.maximum.amount {
            return Err(Outcome::BudgetDenied.into());
        }
        r.settled = actual;
        r.state = ReservationState::Settled;
        Ok(r.clone())
    }
    /// A timeout/crash returns no headroom: maximum spend remains charged until a usage report.
    pub fn settle_ambiguous(&mut self, id: AttemptId) -> Result<Reservation> {
        let r = self.reservations.get_mut(&id).ok_or(Outcome::NotFound)?;
        if r.state != ReservationState::Reserved {
            return Err(Outcome::CasConflict.into());
        }
        r.settled = r.maximum.amount;
        r.disputed = r.maximum.amount;
        r.state = ReservationState::Disputed;
        Ok(r.clone())
    }
    pub fn reconcile(&mut self, id: AttemptId, actual: u64) -> Result<Reservation> {
        let r = self.reservations.get_mut(&id).ok_or(Outcome::NotFound)?;
        if r.state != ReservationState::Disputed {
            return Err(Outcome::CasConflict.into());
        }
        if actual > r.maximum.amount {
            return Err(Outcome::BudgetDenied.into());
        }
        r.settled = actual;
        r.disputed = 0;
        r.state = ReservationState::Settled;
        Ok(r.clone())
    }
    /// Cancellation cannot refund accepted work. A proved pre-call cancellation can settle to zero;
    /// otherwise cancellation settles at maximum pending reconciliation.
    pub fn cancel(&mut self, id: AttemptId, proved_not_accepted: bool) -> Result<Reservation> {
        if proved_not_accepted {
            self.settle(id, 0)
        } else {
            self.settle_ambiguous(id)
        }
    }
    pub fn reservation(&self, id: AttemptId) -> Option<&Reservation> {
        self.reservations.get(&id)
    }
    pub fn self_report(&mut self, amount: u64) -> Result<()> {
        if self.control != CredentialControl::Uncontrolled {
            return Err(DeliveryError::Invalid(
                "self reports require uncontrolled credentials",
            ));
        }
        self.advisory_spend = self
            .advisory_spend
            .checked_add(u128::from(amount))
            .ok_or(Outcome::BudgetDenied)?;
        Ok(())
    }
    pub const fn self_reported_spend(&self) -> u128 {
        self.advisory_spend
    }
}
