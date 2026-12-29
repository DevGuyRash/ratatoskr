//! E1 ledger operation and approval consumption share one replayable evidence append (§6.9).
//! Only broker-visible ledger metadata and a completion notice enter the journal.
use crate::wire::{BudgetSettle, state_key};
use rtk_proto::{ApprovalDigest, DedupKey};
use rtk_store::{ApplyTxn, SequencedItem, StateTable, StoreError, StoreResult};
use rtk_types::{DeviceId, Outcome, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Serialize, Deserialize)]
pub(crate) struct Record {
    pub(crate) operation: BudgetSettle,
    pub(crate) item: SequencedItem,
    pub(crate) acknowledgement: Vec<u8>,
    pub(crate) recipients: Vec<DeviceId>,
    pub(crate) state_key: DedupKey,
    pub(crate) state: Vec<u8>,
    pub(crate) ledger: Vec<u8>,
    pub(crate) settled: Option<(DedupKey, Vec<u8>)>,
    pub(crate) approvals: BTreeSet<ApprovalDigest>,
    pub(crate) at: Timestamp,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Envelope {
    pub(crate) e1: Record,
}

pub(crate) fn key(dedup: DedupKey) -> DedupKey {
    state_key("e1-budget-settlement", &dedup.0)
}
pub(crate) fn approvals_key(dedup: DedupKey) -> DedupKey {
    state_key("e1-approvals", &dedup.0)
}

pub(crate) async fn apply<T: ApplyTxn>(
    tx: &mut T,
    record: Record,
    slots: Option<&crate::journal::ReplaySlots>,
) -> StoreResult<()> {
    let encode = |value: &BTreeSet<ApprovalDigest>| {
        rtk_codec::to_vec(value).map_err(|e| StoreError::Invalid(e.to_string()))
    };
    if record.state_key != crate::journal::space_state_key() {
        return Err(StoreError::EvidenceGap);
    }
    let mut current = crate::journal::replay_state(tx, record.item.seq, slots).await?;
    let said = crate::wire::LogRecord::decode(&record.item.ciphertext)
        .and_then(|said| said.digest())
        .map_err(crate::journal::store_invalid)?;
    crate::journal::close_at_conflict(tx, &mut current, record.item.seq, said).await?;
    let gap = current.gap;
    let restored = rtk_codec::from_slice(&record.state).map_err(crate::journal::store_invalid)?;
    let state = crate::space::merge_replay_state(current, restored, record.item.seq)?;
    // Behind a gap the settlement still counts, but the log ends where the gap begins.
    if gap.is_none_or(|gap| record.item.seq < gap) {
        tx.apply_sequenced(
            record.item.clone(),
            record.recipients,
            record.acknowledgement,
        )
        .await?;
    }
    tx.put_sequenced(StateTable::Registers, record.state_key, state)
        .await?;
    tx.put_sequenced(
        StateTable::LedgerSlices,
        crate::budget::key(&record.operation.ledger),
        record.ledger,
    )
    .await?;
    if let Some((key, value)) = record.settled {
        tx.put_sequenced(StateTable::LedgerSlices, key, value)
            .await?;
    }
    let consumption = rtk_codec::to_vec(&(
        record.operation.request,
        record.at,
        key(record.item.dedup_key),
    ))
    .map_err(|e| StoreError::Invalid(e.to_string()))?;
    for approval in &record.approvals {
        let key = state_key("approval", &approval.0);
        if tx.get(key).await?.is_some_and(|prior| prior != consumption) {
            return Err(StoreError::Refused(Outcome::PolicyDenied));
        }
        tx.put(key, consumption.clone()).await?;
    }
    tx.put(
        approvals_key(record.item.dedup_key),
        encode(&record.approvals)?,
    )
    .await
}
