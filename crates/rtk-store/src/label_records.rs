//! Permanent §3.5 history. The label layer owns the RCE payload; storage preserves its order
//! and bytes. Broker label-history and exposure appends must use `ApplyTxn::put_sequenced`
//! inside the journal apply handler so the record and journal progress commit together.
//! `SequencedTxn::put` alone cannot satisfy broker restore. Replay uses the same key and bytes.
use crate::{DedupKey, PrimaryStore, StateTable, StoreResult};
use rtk_types::SpaceId;
use std::future::Future;

#[derive(Clone, Copy, Debug)]
pub enum LabelRecordKind {
    History,
    Exposure,
}
impl From<LabelRecordKind> for StateTable {
    fn from(kind: LabelRecordKind) -> Self {
        match kind {
            LabelRecordKind::History => Self::LabelHistory,
            LabelRecordKind::Exposure => Self::ExposureMarks,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelRecord {
    /// One-based append position within this space and kind.
    pub position: u64,
    pub key: DedupKey,
    /// Serialized label history or exposure event, supplied by the label layer.
    pub value: Vec<u8>,
}

/// Read side for the permanent records written through the existing fenced transactions.
pub trait LabelRecordStore: PrimaryStore {
    /// Read a bounded page in append order, starting at `from` (inclusive).
    fn label_records(
        &self,
        space: SpaceId,
        kind: LabelRecordKind,
        from: u64,
        max: usize,
    ) -> impl Future<Output = StoreResult<Vec<LabelRecord>>> + Send;
}
