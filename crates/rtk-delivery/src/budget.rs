use std::collections::BTreeMap;

use rtk_types::{Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{DeliveryError, Result};

/// Budget enforcement mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetMode {
    Strict,
    Advisory,
}

/// Whether the credential is mediated by a custodian.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CredentialControl {
    Controlled,
    Uncontrolled,
}

/// Versioned prices used to compute defensible maximum cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceTable {
    /// Version identifier.
    pub version: u64,
    /// Price per input unit.
    pub input_price: u64,
    /// Price per output unit.
    pub output_price: u64,
}

/// Cost request at a budget boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CostInput {
    /// Maximum input units.
    pub max_input: Option<u64>,
    /// Maximum output units.
    pub max_output: Option<u64>,
    /// Fixed declared side-effect cost.
    pub tool_cost: u64,
}

/// Defensible maximum cost and price version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefensibleCost {
    /// Calculated maximum.
    pub amount: u64,
    /// Price version used.
    pub price_version: u64,
}

/// Calculate a defensible maximum. Unknown maxima are unboundable under a strict budget.
pub fn defensible_maximum(
    input: CostInput,
    prices: PriceTable,
    mode: BudgetMode,
) -> Result<Option<DefensibleCost>> {
    let Some(max_input) = input.max_input else {
        return if mode == BudgetMode::Strict {
            Err(DeliveryError::Outcome(Outcome::BudgetUnboundable))
        } else {
            Ok(None)
        };
    };
    let Some(max_output) = input.max_output else {
        return if mode == BudgetMode::Strict {
            Err(DeliveryError::Outcome(Outcome::BudgetUnboundable))
        } else {
            Ok(None)
        };
    };
    let amount = max_input
        .checked_mul(prices.input_price)
        .and_then(|value| {
            max_output
                .checked_mul(prices.output_price)
                .and_then(|out| value.checked_add(out))
        })
        .and_then(|value| value.checked_add(input.tool_cost))
        .ok_or(DeliveryError::Outcome(Outcome::BudgetUnboundable))?;
    Ok(Some(DefensibleCost {
        amount,
        price_version: prices.version,
    }))
}

/// Reservation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReservationState {
    Reserved,
    Settled,
    Disputed,
    Cancelled,
}

/// One budget reservation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    /// Stable operation reference.
    pub operation: String,
    /// Reserved maximum.
    pub reserved: u64,
    /// Settled amount, if known.
    pub settled: u64,
    /// Disputed amount.
    pub disputed: u64,
    /// Price table in force at reservation time.
    pub price_version: u64,
    /// Reservation state.
    pub state: ReservationState,
    /// Reservation timestamp.
    pub at: Timestamp,
}

/// A hierarchical ledger. Child slices are explicitly accounted for so their sum cannot exceed
/// the parent ceiling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLedger {
    /// Stable ledger name.
    pub name: String,
    /// Enforcement mode.
    pub mode: BudgetMode,
    /// Credential control state.
    pub control: CredentialControl,
    /// Ceiling.
    pub ceiling: Option<u64>,
    /// Reserved total.
    pub reserved: u64,
    /// Settled total.
    pub settled: u64,
    /// Disputed total.
    pub disputed: u64,
    /// Maximum concurrent reservations.
    pub concurrency_cap: Option<u32>,
    active: u32,
    slices: BTreeMap<String, u64>,
    reservations: BTreeMap<String, Reservation>,
}

impl BudgetLedger {
    /// Create a ledger.
    pub fn new(
        name: impl Into<String>,
        mode: BudgetMode,
        control: CredentialControl,
        ceiling: Option<u64>,
        concurrency_cap: Option<u32>,
    ) -> Self {
        Self {
            name: name.into(),
            mode,
            control,
            ceiling,
            reserved: 0,
            settled: 0,
            disputed: 0,
            concurrency_cap,
            active: 0,
            slices: BTreeMap::new(),
            reservations: BTreeMap::new(),
        }
    }

    /// Whether this budget is advisory because the agent directly holds credentials.
    pub const fn advisory(&self) -> bool {
        matches!(self.control, CredentialControl::Uncontrolled)
            || matches!(self.mode, BudgetMode::Advisory)
    }

    /// Delegate a child slice without exceeding the parent ceiling.
    pub fn delegate_slice(&mut self, child: impl Into<String>, amount: u64) -> Result<()> {
        let used: u64 = self.slices.values().copied().sum();
        if self
            .ceiling
            .is_some_and(|ceiling| used.saturating_add(amount) > ceiling)
        {
            return Err(DeliveryError::Outcome(Outcome::BudgetDenied));
        }
        self.slices.insert(child.into(), amount);
        Ok(())
    }

    /// Rebalance an existing slice.
    pub fn rebalance(&mut self, child: &str, amount: u64) -> Result<()> {
        if !self.slices.contains_key(child) {
            return Err(DeliveryError::Invalid("unknown budget slice"));
        }
        let used: u64 = self
            .slices
            .iter()
            .filter(|(name, _)| name.as_str() != child)
            .map(|(_, value)| *value)
            .sum();
        if self
            .ceiling
            .is_some_and(|ceiling| used.saturating_add(amount) > ceiling)
        {
            return Err(DeliveryError::Outcome(Outcome::BudgetDenied));
        }
        self.slices.insert(child.to_owned(), amount);
        Ok(())
    }

    /// Reserve the defensible maximum before an external provider call.
    pub fn reserve(
        &mut self,
        id: impl Into<String>,
        operation: impl Into<String>,
        cost: DefensibleCost,
        now: Timestamp,
    ) -> Result<Reservation> {
        if self.concurrency_cap.is_some_and(|cap| self.active >= cap) {
            return Err(DeliveryError::Outcome(Outcome::BudgetDenied));
        }
        if self
            .ceiling
            .is_some_and(|ceiling| self.reserved.saturating_add(cost.amount) > ceiling)
        {
            return Err(DeliveryError::Outcome(Outcome::BudgetDenied));
        }
        let id = id.into();
        if self.reservations.contains_key(&id) {
            return Err(DeliveryError::Outcome(Outcome::CasConflict));
        }
        let reservation = Reservation {
            operation: operation.into(),
            reserved: cost.amount,
            settled: 0,
            disputed: 0,
            price_version: cost.price_version,
            state: ReservationState::Reserved,
            at: now,
        };
        self.reserved = self.reserved.saturating_add(cost.amount);
        self.active = self.active.saturating_add(1);
        self.reservations.insert(id, reservation.clone());
        Ok(reservation)
    }

    /// Settle a known provider usage; headroom is returned only here.
    pub fn settle(&mut self, id: &str, actual: u64) -> Result<Reservation> {
        let reservation = self
            .reservations
            .get_mut(id)
            .ok_or(DeliveryError::Invalid("unknown reservation"))?;
        if reservation.state != ReservationState::Reserved {
            return Err(DeliveryError::Invalid("reservation is not active"));
        }
        self.reserved = self.reserved.saturating_sub(reservation.reserved);
        self.settled = self.settled.saturating_add(actual);
        reservation.settled = actual;
        reservation.state = ReservationState::Settled;
        self.active = self.active.saturating_sub(1);
        Ok(reservation.clone())
    }

    /// Mark a lost provider report as settled-at-max pending reconciliation.
    pub fn settle_ambiguous(&mut self, id: &str) -> Result<Reservation> {
        let reservation = self
            .reservations
            .get_mut(id)
            .ok_or(DeliveryError::Invalid("unknown reservation"))?;
        if reservation.state != ReservationState::Reserved {
            return Err(DeliveryError::Invalid("reservation is not active"));
        }
        self.reserved = self.reserved.saturating_sub(reservation.reserved);
        self.settled = self.settled.saturating_add(reservation.reserved);
        self.disputed = self.disputed.saturating_add(reservation.reserved);
        reservation.settled = reservation.reserved;
        reservation.disputed = reservation.reserved;
        reservation.state = ReservationState::Disputed;
        self.active = self.active.saturating_sub(1);
        Ok(reservation.clone())
    }

    /// Reconcile an ambiguous usage report.
    pub fn reconcile(&mut self, id: &str, actual: u64) -> Result<Reservation> {
        let reservation = self
            .reservations
            .get_mut(id)
            .ok_or(DeliveryError::Invalid("unknown reservation"))?;
        if reservation.state != ReservationState::Disputed {
            return Err(DeliveryError::Invalid("reservation is not disputed"));
        }
        self.settled = self.settled.saturating_sub(reservation.settled);
        self.settled = self.settled.saturating_add(actual);
        self.disputed = self.disputed.saturating_sub(reservation.disputed);
        reservation.settled = actual;
        reservation.disputed = 0;
        reservation.state = ReservationState::Settled;
        Ok(reservation.clone())
    }

    /// Read a reservation.
    pub fn reservation(&self, id: &str) -> Option<&Reservation> {
        self.reservations.get(id)
    }
}
