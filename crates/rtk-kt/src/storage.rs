//! Narrow persistence seams for log leaves and witness high-water marks.

use crate::error::KtError;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;

const MAX_LEAF_BYTES: usize = 1_048_576;

/// Persistence required by a transparency log. Implementations must make `append_leaf` durable
/// before returning success and must reject a position other than the next position.
pub trait LogStore {
    /// Read all leaves for one origin in position order.
    fn leaves(&self, origin: &str) -> Result<Vec<Vec<u8>>, KtError>;
    /// Append exactly one leaf at `position` (positions start at one).
    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError>;
}

/// Durable state needed by a witness. A successful save is a compare-and-swap high-water mark.
pub trait WitnessStore {
    /// Return the last head this witness accepted for `(witness, origin)`.
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError>;
    /// Persist a new head, refusing rollback or a same-size different root.
    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        head: StoredHead,
    ) -> Result<(), KtError>;
}

/// The compact state persisted by a witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHead {
    /// Tree size.
    pub size: u64,
    /// RFC 6962 root hash.
    pub root: [u8; 32],
}

/// An in-memory implementation for tests, the rehearsal harness, and embedded deployments.
#[derive(Clone, Debug, Default)]
pub struct MemoryStore {
    leaves: BTreeMap<String, Vec<Vec<u8>>>,
    heads: BTreeMap<(String, String), StoredHead>,
}

impl MemoryStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl LogStore for MemoryStore {
    fn leaves(&self, origin: &str) -> Result<Vec<Vec<u8>>, KtError> {
        Ok(self.leaves.get(origin).cloned().unwrap_or_default())
    }

    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        if leaf.len() > MAX_LEAF_BYTES {
            return Err(KtError::Malformed("log leaf too large"));
        }
        let values = self.leaves.entry(origin.to_owned()).or_default();
        let expected = u64::try_from(values.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or(KtError::Storage)?;
        if position != expected {
            return Err(KtError::WitnessConsistency);
        }
        values.push(leaf.to_vec());
        Ok(())
    }
}

impl WitnessStore for MemoryStore {
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError> {
        Ok(self
            .heads
            .get(&(witness.to_owned(), origin.to_owned()))
            .copied())
    }

    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        head: StoredHead,
    ) -> Result<(), KtError> {
        let key = (witness.to_owned(), origin.to_owned());
        if let Some(previous) = self.heads.get(&key)
            && (head.size < previous.size
                || (head.size == previous.size && head.root != previous.root))
        {
            return Err(KtError::WitnessConsistency);
        }
        self.heads.insert(key, head);
        Ok(())
    }
}

/// SQLite-backed log and witness state. The caller owns the connection and may place it inside
/// the deployment's existing `BEGIN IMMEDIATE` writer transaction.
pub struct SqliteStore {
    connection: Connection,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore").finish_non_exhaustive()
    }
}

impl SqliteStore {
    /// Open or create a store at `path` and create its two bounded tables.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, KtError> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS kt_leaf (
                 origin TEXT NOT NULL,
                 position INTEGER NOT NULL,
                 leaf BLOB NOT NULL,
                 PRIMARY KEY(origin, position)
             );
             CREATE TABLE IF NOT EXISTS kt_witness_head (
                 witness TEXT NOT NULL,
                 origin TEXT NOT NULL,
                 size INTEGER NOT NULL,
                 root BLOB NOT NULL,
                 PRIMARY KEY(witness, origin)
             );",
        )?;
        Ok(Self { connection })
    }

    /// Borrow the underlying connection for a caller-owned transaction.
    pub fn connection(&self) -> &Connection {
        &self.connection
    }
}

impl LogStore for SqliteStore {
    fn leaves(&self, origin: &str) -> Result<Vec<Vec<u8>>, KtError> {
        let mut statement = self
            .connection
            .prepare("SELECT leaf FROM kt_leaf WHERE origin = ?1 ORDER BY position")?;
        let rows = statement.query_map(params![origin], |row| row.get::<_, Vec<u8>>(0))?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    fn append_leaf(&mut self, origin: &str, position: u64, leaf: &[u8]) -> Result<(), KtError> {
        if leaf.len() > MAX_LEAF_BYTES {
            return Err(KtError::Malformed("log leaf too large"));
        }
        let count: i64 = self.connection.query_row(
            "SELECT COUNT(*) FROM kt_leaf WHERE origin = ?1",
            params![origin],
            |row| row.get(0),
        )?;
        let count = u64::try_from(count).map_err(|_| KtError::Storage)?;
        if position != count.saturating_add(1) {
            return Err(KtError::WitnessConsistency);
        }
        self.connection.execute(
            "INSERT INTO kt_leaf(origin, position, leaf) VALUES (?1, ?2, ?3)",
            params![
                origin,
                i64::try_from(position).map_err(|_| KtError::Storage)?,
                leaf
            ],
        )?;
        Ok(())
    }
}

impl WitnessStore for SqliteStore {
    fn witness_head(&self, witness: &str, origin: &str) -> Result<Option<StoredHead>, KtError> {
        let row = self
            .connection
            .query_row(
                "SELECT size, root FROM kt_witness_head WHERE witness = ?1 AND origin = ?2",
                params![witness, origin],
                |row| {
                    let size: i64 = row.get(0)?;
                    let root: Vec<u8> = row.get(1)?;
                    Ok((size, root))
                },
            )
            .optional()?;
        let Some((size, root)) = row else {
            return Ok(None);
        };
        let size = u64::try_from(size).map_err(|_| KtError::Storage)?;
        let root: [u8; 32] = root.try_into().map_err(|_| KtError::Storage)?;
        Ok(Some(StoredHead { size, root }))
    }

    fn save_witness_head(
        &mut self,
        witness: &str,
        origin: &str,
        head: StoredHead,
    ) -> Result<(), KtError> {
        let old = self.witness_head(witness, origin)?;
        if let Some(previous) = old
            && (head.size < previous.size
                || (head.size == previous.size && head.root != previous.root))
        {
            return Err(KtError::WitnessConsistency);
        }
        let size = i64::try_from(head.size).map_err(|_| KtError::Storage)?;
        self.connection.execute_batch("BEGIN IMMEDIATE")?;
        let write = self.connection.execute(
            "INSERT INTO kt_witness_head(witness, origin, size, root) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(witness, origin) DO UPDATE SET size = excluded.size, root = excluded.root",
            params![witness, origin, size, head.root.as_slice()],
        );
        match write {
            Ok(_) => {
                self.connection.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(error) => {
                let _ = self.connection.execute_batch("ROLLBACK");
                Err(error.into())
            }
        }
    }
}
