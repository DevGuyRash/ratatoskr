//! Monetary ledger slices (§14.3), re-read and reserved under the space transaction (§19).
//! The credential proxy computes the defensible maximum from its price table and provider
//! output cap. The broker reserves that signed header claim; it never prices sealed work.

use rtk_delivery::{
    BudgetId, BudgetLedger, BudgetMode, CostInput, CredentialControl, PriceTable, Reservation,
    ReservationState, defensible_maximum,
};
use rtk_proto::{DedupKey, PublicHeader};
use rtk_store::{SequencedTxn, StateTable};
use rtk_types::{AttemptId, EffectId, Generation, Outcome, PrincipalId, RequestId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::wire::{decode, encode, state_key};
use crate::{BrokerError, BrokerResult};

/// One space-local slice, allocated by its administrator. Parent allocations are made by the
/// owning ledger; independent spaces do not take a global lock to reserve their own slices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSlice {
    pub ceiling: u64,
    pub concurrency: u32,
}

/// Settlement requires the provider's usage report; ambiguity retains the maximum charge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Settlement {
    Usage { actual: u64 },
    Ambiguous,
    Reconcile { actual: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Status {
    Reserved,
    Settled,
    Disputed,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Row {
    id: AttemptId,
    owner: PrincipalId,
    operation: EffectId,
    maximum: u64,
    at: Timestamp,
    status: Status,
    settled: u64,
    disputed: u64,
}

fn maximum(amount: u64) -> BrokerResult<rtk_delivery::DefensibleCost> {
    // The proxy already priced the operation. Treat the claimed maximum as a fixed side
    // effect cost in ledger units, without inventing a broker-side token price table.
    defensible_maximum(
        CostInput {
            max_input: Some(0),
            max_output: Some(0),
            provider_output_cap: true,
            tool_cost: Some(amount),
        },
        Some(PriceTable {
            version: Generation(1),
            input_price: 0,
            output_price: 0,
        }),
        BudgetMode::Strict,
    )?
    .ok_or_else(|| BrokerError::refused(Outcome::BudgetUnboundable))
}

fn ledger(slice: &BudgetSlice, rows: &[Row]) -> BrokerResult<BudgetLedger> {
    let reservations = rows
        .iter()
        .map(|row| {
            Ok(Reservation {
                id: row.id,
                operation: row.operation,
                maximum: maximum(row.maximum)?,
                settled: row.settled,
                disputed: row.disputed,
                at: row.at,
                state: match row.status {
                    Status::Reserved => ReservationState::Reserved,
                    Status::Settled => ReservationState::Settled,
                    Status::Disputed => ReservationState::Disputed,
                },
            })
        })
        .collect::<BrokerResult<Vec<_>>>()?;
    // The machine's ID is local to this projection; the storage key supplies the space/name.
    Ok(BudgetLedger::new(
        BudgetId([0; 16]),
        BudgetMode::Strict,
        CredentialControl::Controlled,
        slice.ceiling,
        slice.concurrency,
    )
    .restore_reservations(reservations)?)
}

pub(crate) fn key(name: &str) -> DedupKey {
    state_key("budget-slice", name.as_bytes())
}

pub(crate) async fn validate_slices<T: rtk_store::ApplyTxn>(
    tx: &mut T,
    slices: &std::collections::BTreeMap<String, BudgetSlice>,
) -> rtk_store::StoreResult<()> {
    for (name, slice) in slices {
        let rows: Vec<Row> = tx
            .get_sequenced(StateTable::LedgerSlices, key(name))
            .await?
            .map(|bytes| rtk_codec::from_slice(&bytes))
            .transpose()
            .map_err(|error| rtk_store::StoreError::Invalid(error.to_string()))?
            .unwrap_or_default();
        ledger(slice, &rows).map_err(|error| {
            rtk_store::StoreError::Refused(rtk_types::HasOutcome::outcome(&error))
        })?;
    }
    Ok(())
}

async fn rows<T: SequencedTxn>(tx: &mut T, name: &str) -> BrokerResult<Vec<Row>> {
    tx.get(StateTable::LedgerSlices, key(name))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(crate) async fn reserve<T: SequencedTxn>(
    tx: &mut T,
    slice: &BudgetSlice,
    header: &PublicHeader,
    owner: PrincipalId,
    now: Timestamp,
) -> BrokerResult<()> {
    let Some(claim) = &header.budget_claim else {
        return Ok(());
    };
    let mut rows = rows(tx, &claim.ledger).await?;
    let id = AttemptId::from_bytes(*header.request_id.as_bytes());
    if rows.len() >= 4096 && !rows.iter().any(|row| row.id == id) {
        return Err(BrokerError::refused(Outcome::Overloaded));
    }
    let operation = EffectId::from_bytes(rtk_proto::tagged_digest(
        "ratatoskr.broker.budget-request",
        header,
    )?);
    let mut ledger = ledger(slice, &rows)?;
    let reservation = ledger.reserve(id, operation, maximum(claim.amount)?, Ok(()), now)?;
    if rows.iter().any(|row| row.id == id) {
        return Ok(());
    }
    rows.push(Row {
        id,
        owner,
        operation,
        maximum: claim.amount,
        at: reservation.at,
        status: Status::Reserved,
        settled: 0,
        disputed: 0,
    });
    tx.put(StateTable::LedgerSlices, key(&claim.ledger), encode(&rows)?)
        .await?;
    Ok(())
}

pub(crate) async fn settle<T: SequencedTxn>(
    tx: &mut T,
    slice: &BudgetSlice,
    name: &str,
    request: RequestId,
    owner: PrincipalId,
    settlement: &Settlement,
) -> BrokerResult<(u64, u64, u64)> {
    let mut rows = rows(tx, name).await?;
    let id = AttemptId::from_bytes(*request.as_bytes());
    let index = rows
        .iter()
        .position(|row| row.id == id && row.owner == owner)
        .ok_or_else(BrokerError::not_found)?;
    let mut ledger = ledger(slice, &rows)?;
    let reservation = match settlement {
        Settlement::Usage { actual } => ledger.settle(id, *actual)?,
        Settlement::Ambiguous => ledger.settle_ambiguous(id)?,
        Settlement::Reconcile { actual } => ledger.reconcile(id, *actual)?,
    };
    let row = &mut rows[index];
    row.status = match reservation.state {
        ReservationState::Reserved => Status::Reserved,
        ReservationState::Settled => Status::Settled,
        ReservationState::Disputed => Status::Disputed,
    };
    row.settled = reservation.settled;
    row.disputed = reservation.disputed;
    let (reserved, settled, disputed) = ledger.totals();
    tx.put(StateTable::LedgerSlices, key(name), encode(&rows)?)
        .await?;
    Ok((reserved as u64, settled as u64, disputed as u64)) // Each total is bounded by the u64 ceiling.
}
