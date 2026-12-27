//! What recipients reported of a device's messages, kept until that device has taken it: their
//! receipts (PRD §9.2) and typed denials (§6.4). A sender that is connected gets each of them at
//! once. One that was away, or whose connection broke, reads here what it missed.
//!
//! Each sending device has its own numbered list in each space, in the space's own state, so a
//! report is kept in the transaction that records it.

use rtk_proto::{DedupKey, Denial, Signed};
use rtk_store::{SequencedTxn, StateTable};
use rtk_types::{DeviceId, MessageRef};
use serde::{Deserialize, Serialize};

use crate::BrokerResult;
use crate::wire::{LogRecord, Report, decode, state_key};

/// How many reports a space keeps for one device, latest first.
const MAX_KEPT: u64 = 8_192;
/// How many reports one read answers.
const PAGE: u64 = 128;

/// The numbers of the reports kept: from `first` up to, and without, `next`.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Range {
    first: u64,
    next: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost_through: Option<u64>,
}

fn range_key(device: DeviceId) -> DedupKey {
    state_key("report-range", device.as_bytes())
}

fn report_key(device: DeviceId, number: u64) -> DedupKey {
    let mut id = device.as_bytes().to_vec();
    id.extend_from_slice(&number.to_be_bytes());
    state_key("report", &id)
}

async fn range<T: SequencedTxn>(txn: &mut T, device: DeviceId) -> BrokerResult<Range> {
    Ok(txn
        .get(StateTable::Registers, range_key(device))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or(Range {
            first: 1,
            next: 1,
            lost_through: None,
        }))
}

async fn set_range<T: SequencedTxn>(
    txn: &mut T,
    device: DeviceId,
    range: Range,
) -> BrokerResult<()> {
    let bytes = rtk_codec::to_vec(&range)?;
    Ok(txn
        .put(StateTable::Registers, range_key(device), bytes)
        .await?)
}

/// Drop the oldest reports of `range` until it begins at `first`.
async fn drop_until<T: SequencedTxn>(
    txn: &mut T,
    device: DeviceId,
    range: &mut Range,
    first: u64,
) -> BrokerResult<()> {
    while range.first < first {
        txn.delete(StateTable::Registers, report_key(device, range.first))
            .await?;
        range.first += 1;
    }
    Ok(())
}

/// The device that sent `message`, if the space still holds exactly that message.
pub(crate) async fn sender<T: SequencedTxn>(
    txn: &mut T,
    message: &MessageRef,
    after_burn: bool,
    deletion: Option<(DeviceId, &crate::wire::Roster)>,
) -> BrokerResult<Option<DeviceId>> {
    let Some(item) = txn.ciphertext(message.seq).await? else {
        if !after_burn {
            return Ok(None);
        }
        // A recipient can only report its global deletion after ciphertext has gone.
        let history = txn
            .get(
                StateTable::Registers,
                crate::delivery_outcome::key(message.seq),
            )
            .await?
            .map(|bytes| decode::<crate::delivery_outcome::DeliveryHistory>(&bytes))
            .transpose()?;
        return Ok(history
            .filter(|h| {
                h.target == *message
                    && deletion.is_none_or(|(device, _)| h.delivered.contains(&device))
            })
            .and_then(|h| h.claim.map(|(sender, _)| sender))
            .filter(|sender| deletion.is_none_or(|(device, _)| device != *sender)));
    };
    let record = LogRecord::decode(&item)?;
    if record.digest()? != message.header_digest {
        return Ok(None);
    }
    if let Some((device, roster)) = deletion
        && !crate::acknowledgment::audience(&record, message.seq, roster).contains(&device)
    {
        return Ok(None);
    }
    Ok(record.sender())
}

/// Keep `reports`, oldest first, for `device`. Beyond [`MAX_KEPT`] the oldest go.
pub(crate) async fn keep<T: SequencedTxn>(
    txn: &mut T,
    device: DeviceId,
    reports: &[Report],
) -> BrokerResult<()> {
    let mut range = range(txn, device).await?;
    for report in reports {
        txn.put(
            StateTable::Registers,
            report_key(device, range.next),
            rtk_codec::to_vec(report)?,
        )
        .await?;
        range.next = range.next.saturating_add(1);
    }
    let first = range.next.saturating_sub(MAX_KEPT);
    if first > range.first {
        range.lost_through = Some(first - 1);
    }
    drop_until(txn, device, &mut range, first).await?;
    set_range(txn, device, range).await
}

/// The oldest reports kept for `device`, and the number of the last of them, after dropping those
/// up to `taken`, which it has. A number this list never gave out drops nothing.
pub(crate) async fn read<T: SequencedTxn>(
    txn: &mut T,
    device: DeviceId,
    taken: u64,
) -> BrokerResult<(Vec<Report>, u64, Option<u64>)> {
    let mut range = range(txn, device).await?;
    if range.first <= taken && taken < range.next {
        drop_until(txn, device, &mut range, taken + 1).await?;
        set_range(txn, device, range).await?;
    }
    let end = range.next.min(range.first.saturating_add(PAGE));
    let mut reports = Vec::new();
    for number in range.first..end {
        if let Some(bytes) = txn
            .get(StateTable::Registers, report_key(device, number))
            .await?
        {
            reports.push(decode(&bytes)?);
        } else {
            return Err(crate::BrokerError::Failed("missing retained report"));
        }
    }
    Ok((reports, end.saturating_sub(1), range.lost_through))
}

impl From<Denial> for Report {
    fn from(denial: Denial) -> Self {
        Report::Denial(denial)
    }
}

impl From<Signed<rtk_proto::Receipt>> for Report {
    fn from(receipt: Signed<rtk_proto::Receipt>) -> Self {
        Report::Receipt(receipt)
    }
}

/// Apply the journaled broker claim in the same transaction that deletes the ciphertext.
pub(crate) async fn keep_burn<T: rtk_store::ApplyTxn>(
    tx: &mut T,
    device: DeviceId,
    receipt: &Signed<rtk_proto::Receipt>,
) -> rtk_store::StoreResult<()> {
    use crate::journal::{store_encode, store_invalid};
    let table = StateTable::Registers;
    let key = range_key(device);
    let mut range = tx
        .get_sequenced(table, key)
        .await?
        .map(|bytes| decode::<Range>(&bytes).map_err(store_invalid))
        .transpose()?
        .unwrap_or(Range {
            first: 1,
            next: 1,
            lost_through: None,
        });
    tx.put_sequenced(
        table,
        report_key(device, range.next),
        store_encode(&Report::Receipt(receipt.clone()))?,
    )
    .await?;
    range.next = range.next.saturating_add(1);
    if range.next.saturating_sub(range.first) > MAX_KEPT {
        range.lost_through = Some(range.first);
        tx.delete_sequenced(table, report_key(device, range.first))
            .await?;
        range.first += 1;
    }
    tx.put_sequenced(table, key, store_encode(&range)?).await
}
