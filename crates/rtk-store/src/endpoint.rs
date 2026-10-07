//! Endpoint-local SQLite state and transactional byte key/value access for the MLS provider.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{StoreError, StoreResult};
use rtk_types::AttemptId;

/// A local offline-outbox record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxRecord {
    /// Scoped idempotency key.
    #[serde(with = "serde_bytes")]
    pub dedup_key: Vec<u8>,
    /// Encoded outbound frame/ciphertext.
    #[serde(with = "serde_bytes")]
    pub frame: Vec<u8>,
}

/// A decrypted history record retained under endpoint policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryRecord {
    /// Space sequence.
    pub seq: u64,
    /// Ciphertext/message reference used by the local index.
    #[serde(with = "serde_bytes")]
    pub message: Vec<u8>,
    /// Plaintext index text. The endpoint owns this local plaintext.
    pub search_text: String,
}

/// Durable per-item bundle import progress.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleImportProgress {
    /// Bundle identifier.
    #[serde(with = "serde_bytes")]
    pub bundle_id: Vec<u8>,
    /// Next item to process.
    pub item_index: u64,
}

/// A local attempt-log record retained for restart/reconciliation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptLogRecord {
    /// The effect attempt.
    pub attempt_id: AttemptId,
    /// Broker-visible encoded attempt/outcome state.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// Endpoint-local SQLite store. The connection is WAL-enabled and all writes use transactions.
#[derive(Clone)]
pub struct EndpointStore {
    connection: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for EndpointStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointStore").finish_non_exhaustive()
    }
}

impl EndpointStore {
    /// Opens an endpoint database.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let connection = Connection::open(path).map_err(sqlite_error)?;
        configure(&connection)?;
        migrate(&connection)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Opens an in-memory endpoint database.
    pub fn in_memory() -> StoreResult<Self> {
        let connection = Connection::open_in_memory().map_err(sqlite_error)?;
        configure(&connection)?;
        migrate(&connection)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Starts one transaction. MLS storage calls and outbox/history writes can use this same
    /// transaction and commit atomically.
    pub fn transaction(&self) -> StoreResult<EndpointTxn> {
        Ok(EndpointTxn {
            connection: Arc::clone(&self.connection),
            kv: Vec::new(),
            outbox: Vec::new(),
            history: Vec::new(),
            progress: Vec::new(),
            attempts: Vec::new(),
            deletes: Vec::new(),
        })
    }

    /// Reads an endpoint-local key outside a transaction.
    pub fn get(&self, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        let guard = self.lock_connection()?;
        guard
            .query_row(
                "SELECT value FROM endpoint_kv WHERE key=?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_error)
    }

    /// Writes a key in a short durable transaction.
    pub fn put(&self, key: &[u8], value: &[u8]) -> StoreResult<()> {
        let mut txn = self.transaction()?;
        txn.put(key, value)?;
        txn.commit()
    }

    /// Deletes a key in a short durable transaction.
    pub fn delete(&self, key: &[u8]) -> StoreResult<()> {
        let mut txn = self.transaction()?;
        txn.delete(key)?;
        txn.commit()
    }

    /// Adds an outbox item in its own transaction.
    pub fn enqueue(&self, record: OutboxRecord) -> StoreResult<()> {
        let mut txn = self.transaction()?;
        txn.enqueue(record)?;
        txn.commit()
    }

    /// Lists outbox items in insertion order.
    pub fn outbox(&self, max: usize) -> StoreResult<Vec<OutboxRecord>> {
        let guard = self.lock_connection()?;
        let mut stmt = guard
            .prepare("SELECT dedup_key, frame FROM endpoint_outbox ORDER BY rowid LIMIT ?1")
            .map_err(sqlite_error)?;
        let rows = stmt
            .query_map(
                [i64::try_from(max)
                    .map_err(|_| StoreError::Invalid("outbox limit too large".to_owned()))?],
                |row| {
                    Ok(OutboxRecord {
                        dedup_key: row.get(0)?,
                        frame: row.get(1)?,
                    })
                },
            )
            .map_err(sqlite_error)?;
        rows.map(|row| row.map_err(sqlite_error)).collect()
    }

    /// Removes one outbox item by key.
    pub fn dequeue(&self, dedup_key: &[u8]) -> StoreResult<()> {
        let guard = self.lock_connection()?;
        guard
            .execute(
                "DELETE FROM endpoint_outbox WHERE dedup_key=?1",
                params![dedup_key],
            )
            .map_err(sqlite_error)?;
        Ok(())
    }

    /// Stores decrypted history and its local search text.
    pub fn put_history(&self, record: HistoryRecord) -> StoreResult<()> {
        let mut txn = self.transaction()?;
        txn.put_history(record)?;
        txn.commit()
    }

    /// Searches local plaintext history. It never queries a broker.
    pub fn search_history(&self, query: &str, max: usize) -> StoreResult<Vec<HistoryRecord>> {
        let guard = self.lock_connection()?;
        let pattern = format!("%{query}%");
        let mut stmt = guard
            .prepare("SELECT seq, message, search_text FROM decrypted_history WHERE search_text LIKE ?1 ORDER BY seq LIMIT ?2")
            .map_err(sqlite_error)?;
        let rows = stmt
            .query_map(
                params![
                    pattern,
                    i64::try_from(max)
                        .map_err(|_| StoreError::Invalid("history limit too large".to_owned()))?
                ],
                |row| {
                    Ok(HistoryRecord {
                        seq: row.get::<_, i64>(0)? as u64,
                        message: row.get(1)?,
                        search_text: row.get(2)?,
                    })
                },
            )
            .map_err(sqlite_error)?;
        rows.map(|row| row.map_err(sqlite_error)).collect()
    }

    /// Burns a message from local history and the local search index.
    pub fn burn_history(&self, seq: u64) -> StoreResult<()> {
        let guard = self.lock_connection()?;
        guard
            .execute(
                "DELETE FROM decrypted_history WHERE seq=?1",
                params![
                    i64::try_from(seq)
                        .map_err(|_| StoreError::Invalid("sequence too large".to_owned()))?
                ],
            )
            .map_err(sqlite_error)?;
        Ok(())
    }

    /// Reads the durable import progress for a bundle.
    pub fn import_progress(&self, bundle_id: &[u8]) -> StoreResult<Option<BundleImportProgress>> {
        let guard = self.lock_connection()?;
        guard
            .query_row(
                "SELECT item_index FROM bundle_import_progress WHERE bundle_id=?1",
                params![bundle_id],
                |row| {
                    Ok(BundleImportProgress {
                        bundle_id: bundle_id.to_vec(),
                        item_index: row.get::<_, i64>(0)? as u64,
                    })
                },
            )
            .optional()
            .map_err(sqlite_error)
    }

    /// Stores a local attempt record.
    pub fn put_attempt(&self, record: AttemptLogRecord) -> StoreResult<()> {
        let mut txn = self.transaction()?;
        txn.put_attempt(record)?;
        txn.commit()
    }

    /// Reads a local attempt record.
    pub fn attempt(&self, attempt_id: AttemptId) -> StoreResult<Option<AttemptLogRecord>> {
        let guard = self.lock_connection()?;
        guard
            .query_row(
                "SELECT value FROM endpoint_attempt_log WHERE attempt_id=?1",
                params![attempt_id.as_bytes().to_vec()],
                |row| {
                    Ok(AttemptLogRecord {
                        attempt_id,
                        value: row.get(0)?,
                    })
                },
            )
            .optional()
            .map_err(sqlite_error)
    }

    fn lock_connection(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))
    }
}

/// A transaction over the endpoint store. The key/value methods are intentionally synchronous so
/// `rtk-mls` can implement OpenMLS `StorageProvider` over the same SQLite transaction.
pub struct EndpointTxn {
    connection: Arc<Mutex<Connection>>,
    kv: Vec<(Vec<u8>, Vec<u8>)>,
    outbox: Vec<OutboxRecord>,
    history: Vec<HistoryRecord>,
    progress: Vec<BundleImportProgress>,
    attempts: Vec<AttemptLogRecord>,
    deletes: Vec<Vec<u8>>,
}

impl std::fmt::Debug for EndpointTxn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EndpointTxn")
            .field("pending_kv", &self.kv.len())
            .finish()
    }
}

impl EndpointTxn {
    /// Reads a key, including uncommitted writes in this transaction.
    pub fn get(&self, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        if self.deletes.iter().any(|candidate| candidate == key) {
            return Ok(None);
        }
        if let Some((_, value)) = self.kv.iter().rev().find(|(candidate, _)| candidate == key) {
            return Ok(Some(value.clone()));
        }
        let guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        guard
            .query_row(
                "SELECT value FROM endpoint_kv WHERE key=?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_error)
    }

    /// Stages a key/value write.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> StoreResult<()> {
        self.deletes.retain(|candidate| candidate != key);
        self.kv.push((key.to_vec(), value.to_vec()));
        Ok(())
    }

    /// Stages a key deletion.
    pub fn delete(&mut self, key: &[u8]) -> StoreResult<()> {
        self.kv.retain(|(candidate, _)| candidate != key);
        if !self.deletes.iter().any(|candidate| candidate == key) {
            self.deletes.push(key.to_vec());
        }
        Ok(())
    }

    /// Stages an outbox record.
    pub fn enqueue(&mut self, record: OutboxRecord) -> StoreResult<()> {
        self.outbox.push(record);
        Ok(())
    }

    /// Stages a decrypted history record.
    pub fn put_history(&mut self, record: HistoryRecord) -> StoreResult<()> {
        self.history.push(record);
        Ok(())
    }

    /// Stages import progress.
    pub fn set_import_progress(&mut self, progress: BundleImportProgress) -> StoreResult<()> {
        self.progress.push(progress);
        Ok(())
    }

    /// Stages a local attempt record.
    pub fn put_attempt(&mut self, record: AttemptLogRecord) -> StoreResult<()> {
        self.attempts.push(record);
        Ok(())
    }

    /// Commits every staged mutation atomically.
    pub fn commit(self) -> StoreResult<()> {
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        rtk_env::failpoint!("endpoint.before_commit").map_err(|_| StoreError::Unavailable)?;
        for key in self.deletes {
            tx.execute("DELETE FROM endpoint_kv WHERE key=?1", params![key])
                .map_err(sqlite_error)?;
        }
        for (key, value) in self.kv {
            tx.execute("INSERT INTO endpoint_kv(key,value) VALUES (?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value", params![key, value]).map_err(sqlite_error)?;
        }
        for record in self.outbox {
            tx.execute("INSERT INTO endpoint_outbox(dedup_key,frame) VALUES (?1,?2) ON CONFLICT(dedup_key) DO NOTHING", params![record.dedup_key, record.frame]).map_err(sqlite_error)?;
        }
        for record in self.history {
            tx.execute("INSERT INTO decrypted_history(seq,message,search_text) VALUES (?1,?2,?3) ON CONFLICT(seq) DO UPDATE SET message=excluded.message, search_text=excluded.search_text", params![i64::try_from(record.seq).map_err(|_| StoreError::Invalid("sequence too large".to_owned()))?, record.message, record.search_text]).map_err(sqlite_error)?;
        }
        for progress in self.progress {
            tx.execute("INSERT INTO bundle_import_progress(bundle_id,item_index) VALUES (?1,?2) ON CONFLICT(bundle_id) DO UPDATE SET item_index=excluded.item_index", params![progress.bundle_id, i64::try_from(progress.item_index).map_err(|_| StoreError::Invalid("item index too large".to_owned()))?]).map_err(sqlite_error)?;
        }
        for attempt in self.attempts {
            tx.execute(
                "INSERT INTO endpoint_attempt_log(attempt_id,value) VALUES (?1,?2)
                 ON CONFLICT(attempt_id) DO UPDATE SET value=excluded.value",
                params![attempt.attempt_id.as_bytes().to_vec(), attempt.value],
            )
            .map_err(sqlite_error)?;
        }
        rtk_env::failpoint!("endpoint.after_commit").map_err(|_| StoreError::Unavailable)?;
        tx.commit().map_err(sqlite_error)
    }

    /// Discards all staged mutations. This is explicit for callers that reject an MLS staged
    /// commit; dropping a transaction also discards its staged changes.
    pub fn rollback(self) {}
}

fn configure(connection: &Connection) -> StoreResult<()> {
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .map_err(sqlite_error)?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(sqlite_error)?;
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(sqlite_error)
}

fn migrate(connection: &Connection) -> StoreResult<()> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS endpoint_kv(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS endpoint_outbox(dedup_key BLOB PRIMARY KEY NOT NULL, frame BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS decrypted_history(seq INTEGER PRIMARY KEY NOT NULL, message BLOB NOT NULL, search_text TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS bundle_import_progress(bundle_id BLOB PRIMARY KEY NOT NULL, item_index INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS endpoint_attempt_log(attempt_id BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL);",
    ).map_err(sqlite_error)
}

fn sqlite_error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}
