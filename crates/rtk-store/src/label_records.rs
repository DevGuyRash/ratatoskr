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

/// Install the same immutable record tables in broker and endpoint SQLite stores (§3.5).
pub(crate) fn initialize_sqlite(connection: &rusqlite::Connection) -> StoreResult<()> {
    for table in [StateTable::LabelHistory, StateTable::ExposureMarks] {
        let name = table.name();
        connection.execute_batch(&format!("
            CREATE TABLE IF NOT EXISTS {name}(space_id BLOB NOT NULL,key BLOB NOT NULL,value BLOB NOT NULL,position INTEGER NOT NULL CHECK(position>0),PRIMARY KEY(space_id,key),UNIQUE(space_id,position));
            CREATE TRIGGER IF NOT EXISTS {name}_no_update BEFORE UPDATE ON {name} BEGIN SELECT RAISE(ABORT,'append-only label record'); END;
            CREATE TRIGGER IF NOT EXISTS {name}_no_delete BEFORE DELETE ON {name} BEGIN SELECT RAISE(ABORT,'append-only label record'); END;
            CREATE TRIGGER IF NOT EXISTS {name}_no_replace BEFORE INSERT ON {name} WHEN EXISTS(SELECT 1 FROM {name} WHERE space_id=NEW.space_id AND (key=NEW.key OR position=NEW.position)) BEGIN SELECT RAISE(ABORT,'append-only label record'); END;
        ")).map_err(|e| crate::StoreError::Backend(e.to_string()))?;
    }
    Ok(())
}
