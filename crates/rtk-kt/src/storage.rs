//! Persistence for log updates and atomic witness high-water marks.

use crate::{CheckpointNote, KtError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::collections::BTreeMap;

const MAX_LEAF_BYTES: usize = 1_048_576;

/// Durable private log updates, streamed when rebuilding the public commitment tree.
pub trait LogStore {
    fn visit_leaves(
        &self,
        origin: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<(), KtError>,
    ) -> Result<(), KtError>;
    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError>;
}

/// The durable high-water mark and cosigned checkpoint must change in one compare-and-swap.
pub trait WitnessStore {
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError>;
    fn witness_checkpoint(&self, witness: &str, origin: &str) -> Result<Option<Vec<u8>>, KtError>;
    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        expected: Option<StoredHead>,
        head: StoredHead,
        checkpoint: &[u8],
    ) -> Result<(), KtError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHead {
    pub size: u64,
    pub root: [u8; 32],
}

fn check_update(
    expected: Option<StoredHead>,
    head: StoredHead,
    origin: &str,
    bytes: &[u8],
) -> Result<(), KtError> {
    if expected
        .is_some_and(|old| head.size < old.size || (head.size == old.size && head.root != old.root))
    {
        return Err(KtError::StorageConflict);
    }
    let note = CheckpointNote::from_note(bytes.to_vec())?;
    if note.head().origin != origin
        || note.head().size != head.size
        || note.head().root != head.root
    {
        return Err(KtError::Malformed("stored checkpoint"));
    }
    Ok(())
}

/// Nondurable test/rehearsal storage; never a deployed witness's rollback anchor.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    leaves: BTreeMap<String, Vec<Vec<u8>>>,
    heads: BTreeMap<(String, String), (StoredHead, Vec<u8>)>,
}
impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}
impl LogStore for MemoryStore {
    fn visit_leaves(
        &self,
        origin: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<(), KtError>,
    ) -> Result<(), KtError> {
        for leaf in self.leaves.get(origin).into_iter().flatten() {
            visit(leaf)?;
        }
        Ok(())
    }
    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        if leaf.len() > MAX_LEAF_BYTES {
            return Err(KtError::Malformed("log leaf too large"));
        }
        let leaves = self.leaves.entry(origin.to_owned()).or_default();
        if position != leaves.len() as u64 + 1 {
            return Err(KtError::StorageConflict);
        }
        leaves.push(leaf.to_vec());
        Ok(())
    }
}
impl WitnessStore for MemoryStore {
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError> {
        Ok(self
            .heads
            .get(&(witness.into(), origin.into()))
            .map(|(head, _)| *head))
    }
    fn witness_checkpoint(&self, witness: &str, origin: &str) -> Result<Option<Vec<u8>>, KtError> {
        Ok(self
            .heads
            .get(&(witness.into(), origin.into()))
            .map(|(_, note)| note.clone()))
    }
    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        expected: Option<StoredHead>,
        head: StoredHead,
        checkpoint: &[u8],
    ) -> Result<(), KtError> {
        if self.witness_head(witness, origin)? != expected {
            return Err(KtError::StorageConflict);
        }
        check_update(expected, head, origin, checkpoint)?;
        self.heads
            .insert((witness.into(), origin.into()), (head, checkpoint.to_vec()));
        Ok(())
    }
}

/// SQLite WAL/FULL storage with reads and writes inside an immediate transaction.
pub struct SqliteStore {
    connection: Connection,
}
impl SqliteStore {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, KtError> {
        let connection = Connection::open(path)?;
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS kt_leaf (origin TEXT NOT NULL, position INTEGER NOT NULL, leaf BLOB NOT NULL, PRIMARY KEY(origin,position));
            CREATE INDEX IF NOT EXISTS kt_leaf_value ON kt_leaf(origin,leaf,position);
            CREATE TABLE IF NOT EXISTS kt_witness_head (witness TEXT NOT NULL, origin TEXT NOT NULL, size INTEGER NOT NULL, root BLOB NOT NULL, PRIMARY KEY(witness,origin));
            CREATE TABLE IF NOT EXISTS kt_witness_checkpoint (witness TEXT NOT NULL, origin TEXT NOT NULL, note BLOB NOT NULL, PRIMARY KEY(witness,origin));")?;
        Ok(Self { connection })
    }
}
impl SqliteStore {
    /// Snapshot a stopped legacy log into separately retained storage, including its WAL.
    pub fn copy_to(&self, path: &std::path::Path) -> Result<(), KtError> {
        let path = path.to_str().ok_or(KtError::Storage)?;
        self.connection.execute("VACUUM INTO ?1", [path])?;
        Ok(())
    }

    pub(crate) fn find_leaf(&self, origin: &str, leaf: &[u8]) -> Result<Option<u64>, KtError> {
        let position: Option<i64> = self.connection.query_row(
            "SELECT position FROM kt_leaf WHERE origin=?1 AND leaf=?2 ORDER BY position LIMIT 1",
            params![origin, leaf], |row| row.get(0),
        ).optional()?;
        position
            .map(|position| {
                let index = position.checked_sub(1).ok_or(KtError::Storage)?;
                u64::try_from(index).map_err(|_| KtError::Storage)
            })
            .transpose()
    }
}

fn read_head(
    connection: &Connection,
    witness: &str,
    origin: &str,
) -> Result<Option<StoredHead>, KtError> {
    let row = connection
        .query_row(
            "SELECT size, root FROM kt_witness_head WHERE witness=?1 AND origin=?2",
            params![witness, origin],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    row.map(|(size, root)| {
        Ok(StoredHead {
            size: u64::try_from(size).map_err(|_| KtError::Storage)?,
            root: root.try_into().map_err(|_| KtError::Storage)?,
        })
    })
    .transpose()
}
impl LogStore for SqliteStore {
    fn visit_leaves(
        &self,
        origin: &str,
        visit: &mut dyn FnMut(&[u8]) -> Result<(), KtError>,
    ) -> Result<(), KtError> {
        let mut statement = self
            .connection
            .prepare("SELECT position,leaf FROM kt_leaf WHERE origin=?1 ORDER BY position")?;
        let mut rows = statement.query(params![origin])?;
        let mut expected = 1i64;
        while let Some(row) = rows.next()? {
            if row.get::<_, i64>(0)? != expected {
                return Err(KtError::Storage);
            }
            let bytes = row.get_ref(1)?.as_blob().map_err(|_| KtError::Storage)?;
            if bytes.len() > MAX_LEAF_BYTES {
                return Err(KtError::Storage);
            }
            visit(bytes)?;
            expected = expected.checked_add(1).ok_or(KtError::Storage)?;
        }
        Ok(())
    }
    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        if leaf.len() > MAX_LEAF_BYTES {
            return Err(KtError::Malformed("log leaf too large"));
        }
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let last: Option<i64> = transaction.query_row(
            "SELECT MAX(position) FROM kt_leaf WHERE origin=?1",
            params![origin],
            |row| row.get(0),
        )?;
        let position = i64::try_from(position).map_err(|_| KtError::Storage)?;
        if last.unwrap_or(0).checked_add(1) != Some(position) {
            return Err(KtError::StorageConflict);
        }
        transaction.execute(
            "INSERT INTO kt_leaf(origin,position,leaf) VALUES (?1,?2,?3)",
            params![origin, position, leaf],
        )?;
        transaction.commit()?;
        Ok(())
    }
}
impl WitnessStore for SqliteStore {
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError> {
        read_head(&self.connection, witness, origin)
    }
    fn witness_checkpoint(&self, witness: &str, origin: &str) -> Result<Option<Vec<u8>>, KtError> {
        Ok(self
            .connection
            .query_row(
                "SELECT note FROM kt_witness_checkpoint WHERE witness=?1 AND origin=?2",
                params![witness, origin],
                |row| row.get(0),
            )
            .optional()?)
    }
    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        expected: Option<StoredHead>,
        head: StoredHead,
        checkpoint: &[u8],
    ) -> Result<(), KtError> {
        check_update(expected, head, origin, checkpoint)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if read_head(&transaction, witness, origin)? != expected {
            return Err(KtError::StorageConflict);
        }
        let size = i64::try_from(head.size).map_err(|_| KtError::Storage)?;
        transaction.execute("INSERT INTO kt_witness_head(witness,origin,size,root) VALUES (?1,?2,?3,?4) ON CONFLICT(witness,origin) DO UPDATE SET size=excluded.size,root=excluded.root",params![witness,origin,size,head.root.as_slice()])?;
        transaction.execute("INSERT INTO kt_witness_checkpoint(witness,origin,note) VALUES (?1,?2,?3) ON CONFLICT(witness,origin) DO UPDATE SET note=excluded.note",params![witness,origin,checkpoint])?;
        transaction.commit()?;
        Ok(())
    }
}
