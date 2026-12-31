//! Monetary ledger slices (§14.3), re-read and reserved under the space transaction (§19).
//! The credential proxy computes the defensible maximum from its price table and provider
//! output cap. The broker reserves that signed header claim; it never prices sealed work.

use rtk_delivery::{
    BudgetId, BudgetLedger, BudgetMode, CostInput, CredentialControl, PriceTable, Reservation,
    ReservationState, defensible_maximum,
    trace::{Input, Settle},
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

#[derive(Default, Serialize, Deserialize)]
struct Snapshot {
    settled: u64,
    rows: Vec<Row>,
}

pub(crate) fn settled_key(name: &str, request: RequestId) -> DedupKey {
    let mut bytes = name.as_bytes().to_vec();
    bytes.extend_from_slice(request.as_bytes());
    state_key("settled-budget-request", &bytes)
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

fn ledger(slice: &BudgetSlice, snapshot: &Snapshot) -> BrokerResult<BudgetLedger> {
    let reservations = snapshot
        .rows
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
    .restore_compacted_settled(snapshot.settled)?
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
        let rows: Snapshot = tx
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

async fn rows<T: SequencedTxn>(tx: &mut T, name: &str) -> BrokerResult<Snapshot> {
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
    trace: Option<&dyn rtk_env::TraceSink>,
) -> BrokerResult<()> {
    let Some(claim) = &header.budget_claim else {
        return Ok(());
    };
    if claim.amount == 0 {
        return Err(BrokerError::refused(Outcome::BudgetDenied));
    }
    let mut rows = rows(tx, &claim.ledger).await?;
    let id = AttemptId::from_bytes(*header.request_id.as_bytes());
    if rows.rows.len() >= 4096 && !rows.rows.iter().any(|row| row.id == id) {
        return Err(BrokerError::refused(Outcome::BudgetDenied));
    }
    let operation = EffectId::from_bytes(rtk_proto::tagged_digest(
        "ratatoskr.broker.budget-request",
        header,
    )?);
    if let Some(bytes) = tx
        .get(
            StateTable::LedgerSlices,
            settled_key(&claim.ledger, header.request_id),
        )
        .await?
    {
        let old: Row = decode(&bytes)?;
        return if old.operation == operation && old.maximum == claim.amount {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::CasConflict))
        };
    }
    let mut ledger = ledger(slice, &rows)?;
    let maximum = maximum(claim.amount)?;
    let observation = trace.map(|sink| {
        (
            sink,
            Input::Reserve {
                ledger: ledger.clone(),
                attempt: id,
                effect: operation,
                maximum,
            },
        )
    });
    let result = ledger.reserve(id, operation, maximum, Ok(()), now);
    if let Some((sink, input)) = observation {
        sink.record(rtk_env::TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input).unwrap_or_default(),
            rtk_delivery::trace::encode(&result).unwrap_or_default(),
            now,
        ));
    }
    let reservation = result?;
    if rows.rows.iter().any(|row| row.id == id) {
        return Ok(());
    }
    rows.rows.push(Row {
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
    trace: Option<(&dyn rtk_env::TraceSink, Timestamp)>,
) -> BrokerResult<(u64, u64, u64)> {
    let mut rows = rows(tx, name).await?;
    let id = AttemptId::from_bytes(*request.as_bytes());
    if let Some(bytes) = tx
        .get(StateTable::LedgerSlices, settled_key(name, request))
        .await?
    {
        let old: Row = decode(&bytes)?;
        return Err(if old.owner == owner {
            BrokerError::refused(Outcome::CasConflict)
        } else {
            BrokerError::not_found()
        });
    }
    let index = rows
        .rows
        .iter()
        .position(|row| row.id == id && row.owner == owner)
        .ok_or_else(BrokerError::not_found)?;
    let mut ledger = ledger(slice, &rows)?;
    let settle = match *settlement {
        Settlement::Usage { actual } => Settle::Usage(actual),
        Settlement::Ambiguous => Settle::Ambiguous,
        Settlement::Reconcile { actual } => Settle::Reconcile(actual),
    };
    let observation = trace.map(|(sink, now)| {
        let input = Input::Settle {
            ledger: ledger.clone(),
            attempt: id,
            settle,
        };
        (sink, now, input)
    });
    let result = settle.apply(&mut ledger, id);
    if let Some((sink, now, input)) = observation {
        sink.record(rtk_env::TraceRecord::new(
            input.machine(),
            rtk_codec::to_vec(&input).unwrap_or_default(),
            rtk_delivery::trace::encode(&result).unwrap_or_default(),
            now,
        ));
    }
    let reservation = result?;
    let row = &mut rows.rows[index];
    row.status = match reservation.state {
        ReservationState::Reserved => Status::Reserved,
        ReservationState::Settled => Status::Settled,
        ReservationState::Disputed => Status::Disputed,
    };
    row.settled = reservation.settled;
    row.disputed = reservation.disputed;
    if row.status == Status::Settled {
        tx.put(
            StateTable::LedgerSlices,
            settled_key(name, request),
            encode(row)?,
        )
        .await?;
        rows.settled = rows
            .settled
            .checked_add(row.settled)
            .ok_or_else(|| BrokerError::refused(Outcome::BudgetDenied))?;
        rows.rows.remove(index);
    }
    let (reserved, settled, disputed) = ledger.totals();
    tx.put(StateTable::LedgerSlices, key(name), encode(&rows)?)
        .await?;
    Ok((reserved as u64, settled as u64, disputed as u64)) // Each total is bounded by the u64 ceiling.
}

/// PRD §§14.3, 18.4. Compute the uncommitted allowance under the old
/// writer fence. A disputed call still costs its maximum. No reservation
/// ID, usage report or permission changes scope.
pub(crate) async fn remaining<T: SequencedTxn>(
    tx: &mut T,
    name: &str,
    slice: &BudgetSlice,
) -> BrokerResult<BudgetSlice> {
    allowance(slice, &rows(tx, name).await?)
}

fn allowance(slice: &BudgetSlice, snapshot: &Snapshot) -> BrokerResult<BudgetSlice> {
    let headroom = ledger(slice, snapshot)?.headroom();
    let occupied = snapshot
        .rows
        .iter()
        .filter(|r| r.status == Status::Reserved)
        .count();
    let free = slice
        .concurrency
        .checked_sub(
            u32::try_from(occupied).map_err(|_| BrokerError::refused(Outcome::BudgetDenied))?,
        )
        .ok_or_else(|| BrokerError::refused(Outcome::BudgetDenied))?;
    // The policy format requires at least one slot. Keep the monetary
    // ceiling closed if every slot is occupied by old work.
    Ok(BudgetSlice {
        ceiling: if free == 0 { 0 } else { headroom },
        concurrency: free.max(1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dispute_and_an_open_call_each_count_once_after_recovery() {
        let row = |id: u8, status: Status, maximum, charged| Row {
            id: AttemptId::from_bytes([id; 16]),
            owner: PrincipalId::from_bytes([1; 16]),
            operation: EffectId::from_bytes([id; 32]),
            maximum,
            at: Timestamp::UNIX_EPOCH,
            status,
            settled: charged,
            disputed: charged,
        };
        let saved = Snapshot {
            settled: 13,
            rows: vec![
                row(1, Status::Reserved, 7, 0),
                row(2, Status::Disputed, 11, 11),
            ],
        };
        let slice = BudgetSlice {
            ceiling: 50,
            concurrency: 3,
        };
        assert_eq!(
            allowance(&slice, &saved).unwrap(),
            BudgetSlice {
                ceiling: 19,
                concurrency: 2
            }
        );
        let full = BudgetSlice {
            concurrency: 1,
            ..slice
        };
        assert_eq!(allowance(&full, &saved).unwrap().ceiling, 0);
        assert!(
            allowance(
                &BudgetSlice {
                    ceiling: 30,
                    ..full
                },
                &saved
            )
            .is_err()
        );
    }
}
