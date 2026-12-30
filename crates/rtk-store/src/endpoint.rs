//! Endpoint transaction boundary (§5.1); MLS, outbox and history schemas belong to rtk-sdk.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::{StoreError, StoreResult};
use rusqlite::{Connection, Transaction, TransactionBehavior};

/// A local, private SQLite database. SDK storage providers borrow a real transaction.
#[derive(Clone)]
pub struct EndpointStore {
    connection: Arc<Mutex<Connection>>,
}

impl EndpointStore {
    /// Opens a private endpoint database, including private WAL files.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let path = path.as_ref();
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = path.as_os_str().to_os_string();
                sidecar.push(suffix);
                match std::fs::OpenOptions::new()
                    .write(true)
                    .open(std::path::PathBuf::from(sidecar))
                {
                    Ok(file) => file
                        .set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| StoreError::Backend(e.to_string()))?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(StoreError::Backend(error.to_string())),
                }
            }
        }
        drop(file);
        Self::from_connection(Connection::open(path).map_err(sqlite_error)?)
    }

    /// Opens a temporary in-memory endpoint database.
    pub fn in_memory() -> StoreResult<Self> {
        Self::from_connection(Connection::open_in_memory().map_err(sqlite_error)?)
    }

    fn from_connection(connection: Connection) -> StoreResult<Self> {
        connection.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS endpoint_kv(key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL) WITHOUT ROWID;")
            .map_err(sqlite_error)?;
        crate::label_records::initialize_sqlite(&connection)?;
        connection
            .busy_timeout(Duration::from_secs(5))
            .map_err(sqlite_error)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    /// Inspect a consistent snapshot without a commit or WAL checkpoint (§21.5).
    /// A lookup that issued a write is rolled back and cannot report success.
    pub fn inspect<T>(
        &self,
        apply: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        self.simulate(|tx| {
            let before = tx.total_changes();
            let value = apply(tx)?;
            if tx.total_changes() != before {
                return Err(StoreError::Invalid(
                    "write during endpoint inspection".into(),
                ));
            }
            Ok(value)
        })
    }

    /// Evaluate a diagnostic replay in a disposable transaction (§21.1).
    /// As with inspect, even a successful evaluation never commits.
    pub fn simulate<T>(
        &self,
        apply: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("endpoint mutex poisoned".into()))?;
        let tx = connection.transaction().map_err(sqlite_error)?;
        let value = apply(&tx)?;
        tx.rollback().map_err(sqlite_error)?;
        Ok(value)
    }

    /// Runs the entire read/decision/write sequence under BEGIN IMMEDIATE. An error or
    /// unwind before commit rolls it back. A lost commit acknowledgment is `outcome-unknown`.
    /// Cleanup failure after a known commit returns `StoreError::CommittedCheckpointPending`;
    /// the caller must retry cleanup, not assume the write rolled back.
    /// Call this synchronous API on the SDK's blocking/MLS thread.
    /// Providers use &Transaction, matching OpenMLS's shared-reference storage methods.
    pub fn with_txn<T>(
        &self,
        apply: impl FnOnce(&Transaction<'_>) -> StoreResult<T>,
    ) -> StoreResult<T> {
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("endpoint mutex poisoned".into()))?;
        let tx = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let value = apply(&tx)?;
        rtk_env::failpoint!("endpoint.before_commit")
            .map_err(|_| StoreError::Backend("endpoint commit refused".into()))?;
        tx.commit().map_err(|_| StoreError::CommitUnknown)?;
        rtk_env::failpoint!("endpoint.after_commit").map_err(|_| StoreError::CommitUnknown)?;
        // Deleted plaintext must not remain in this connection's WAL after a burn.
        let checkpoint = || {
            connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                r.get::<_, i64>(0)
            })
        };
        let result = checkpoint().or_else(|_| checkpoint());
        match result {
            Ok(0) => Ok(value),
            Ok(_) | Err(_) => Err(StoreError::CommittedCheckpointPending),
        }
    }
}

fn sqlite_error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}
