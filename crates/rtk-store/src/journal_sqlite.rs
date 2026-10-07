//! SQLite journal backend with a durable hash chain and generation fence.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_types::Generation;

use crate::{
    AppendOutcome, IndependentKind, Qualification, StoreError, StoreResult, encode_scope, i64_u64,
    u64_i64,
};

const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// Builder for [`SqliteJournalStore`].
#[derive(Clone, Debug)]
pub struct SqliteJournalStoreBuilder {
    path: Option<PathBuf>,
    qualification: Qualification,
    busy_timeout: Duration,
}

impl SqliteJournalStoreBuilder {
    /// Creates a builder for a SQLite file. The default qualification is `LocalOnly`.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: Some(path.as_ref().to_owned()),
            qualification: Qualification::LocalOnly,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
        }
    }

    /// Creates an in-memory journal, useful for conformance tests.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            qualification: Qualification::LocalOnly,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
        }
    }

    /// Explicitly declares this SQLite file independent. The operator is responsible for keeping
    /// it outside the primary database and its backups.
    pub fn independent(mut self) -> Self {
        self.qualification = Qualification::Independent {
            kind: IndependentKind::SqliteFile,
        };
        self
    }

    /// Sets the SQLite busy timeout used by readers and the single writer.
    pub fn busy_timeout(mut self, timeout: Duration) -> Self {
        self.busy_timeout = timeout;
        self
    }

    /// Opens and migrates the journal database.
    pub fn build(self) -> StoreResult<SqliteJournalStore> {
        let connection = match self.path {
            Some(path) => Connection::open(path),
            None => Connection::open_in_memory(),
        }
        .map_err(sqlite_error)?;
        configure(&connection, self.busy_timeout)?;
        migrate(&connection)?;
        Ok(SqliteJournalStore {
            connection: Arc::new(Mutex::new(connection)),
            qualification: self.qualification,
        })
    }
}

/// A WAL SQLite journal store. A single mutex serializes writes while WAL permits readers to
/// proceed concurrently with a committed writer.
#[derive(Clone)]
pub struct SqliteJournalStore {
    pub(crate) connection: Arc<Mutex<Connection>>,
    qualification: Qualification,
}

impl std::fmt::Debug for SqliteJournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteJournalStore")
            .field("qualification", &self.qualification)
            .finish_non_exhaustive()
    }
}

impl SqliteJournalStore {
    /// Opens a local-only SQLite journal at `path`.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        SqliteJournalStoreBuilder::new(path).build()
    }

    /// Opens an in-memory local-only journal.
    pub fn in_memory() -> StoreResult<Self> {
        SqliteJournalStoreBuilder::in_memory().build()
    }

    /// Opens a SQLite journal explicitly declared independent.
    pub fn open_independent(path: impl AsRef<Path>) -> StoreResult<Self> {
        SqliteJournalStoreBuilder::new(path).independent().build()
    }

    /// Returns the underlying database path only when the caller supplied one. This is a
    /// diagnostic helper and never exposes journal content.
    pub fn is_local_only(&self) -> bool {
        matches!(self.qualification, Qualification::LocalOnly)
    }
}

#[allow(async_fn_in_trait)]
impl crate::JournalStore for SqliteJournalStore {
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        let key = encode_scope(scope)?;
        let guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        load_head(&guard, scope, &key)
    }

    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let key = encode_scope(scope)?;
        let position = u64_i64(position, "journal position")?;
        let limit = i64::try_from(max).unwrap_or(i64::MAX);
        let guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        let mut statement = guard
            .prepare(
                "SELECT position, generation, prev_hash, dedup_key, body, hash
                 FROM journal_entries WHERE scope = ?1 AND position >= ?2
                 ORDER BY position LIMIT ?3",
            )
            .map_err(sqlite_error)?;
        let rows = statement
            .query_map(params![key, position, limit], |row| {
                let position: i64 = row.get(0)?;
                let generation: i64 = row.get(1)?;
                let prev_hash: Vec<u8> = row.get(2)?;
                let dedup_key: Vec<u8> = row.get(3)?;
                let body: Vec<u8> = row.get(4)?;
                let hash: Vec<u8> = row.get(5)?;
                Ok((position, generation, prev_hash, dedup_key, body, hash))
            })
            .map_err(sqlite_error)?;
        let mut entries = Vec::new();
        for row in rows {
            let (position, generation, prev_hash, dedup_key, body, hash) =
                row.map_err(sqlite_error)?;
            entries.push(decode_entry(
                scope, position, generation, &prev_hash, &dedup_key, body, &hash,
            )?);
        }
        Ok(entries)
    }

    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let key = encode_scope(scope)?;
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let current = load_head_tx(&tx, scope, &key)?;
        let current_holder = load_holder_tx(&tx, &key)?;
        if generation.0 < current.generation.0
            || (generation.0 == current.generation.0
                && current_holder
                    .as_ref()
                    .is_some_and(|old| old != holder.as_bytes()))
        {
            return Err(StoreError::Fenced);
        }
        if generation.0 == current.generation.0
            && current_holder
                .as_ref()
                .is_some_and(|old| old == holder.as_bytes())
        {
            tx.commit().map_err(sqlite_error)?;
            return Ok(());
        }
        let generation_i = u64_i64(generation.0, "generation")?;
        let position_i = u64_i64(current.position, "journal position")?;
        let hash = current.hash.0.to_vec();
        tx.execute(
            "INSERT INTO journal_heads(scope, position, generation, hash, holder)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(scope) DO UPDATE SET position=excluded.position,
               generation=excluded.generation, hash=excluded.hash, holder=excluded.holder",
            params![
                key,
                position_i,
                generation_i,
                hash,
                holder.as_bytes().to_vec()
            ],
        )
        .map_err(sqlite_error)?;
        tx.commit().map_err(sqlite_error)
    }

    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        generation: Generation,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        let key = encode_scope(scope)?;
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;

        let dedup = tx
            .query_row(
                "SELECT position, generation, prev_hash, dedup_key, body, hash
                 FROM journal_entries WHERE scope = ?1 AND dedup_key = ?2",
                params![key, dedup_key.0.to_vec()],
                |row| {
                    let position: i64 = row.get(0)?;
                    let generation: i64 = row.get(1)?;
                    let prev_hash: Vec<u8> = row.get(2)?;
                    let dedup_key: Vec<u8> = row.get(3)?;
                    let body: Vec<u8> = row.get(4)?;
                    let hash: Vec<u8> = row.get(5)?;
                    Ok((position, generation, prev_hash, dedup_key, body, hash))
                },
            )
            .optional()
            .map_err(sqlite_error)?;
        if let Some((position, generation, prev_hash, dedup_key, body, hash)) = dedup {
            let entry = decode_entry(
                scope, position, generation, &prev_hash, &dedup_key, body, &hash,
            )?;
            tx.commit().map_err(sqlite_error)?;
            return Ok(AppendOutcome::Deduplicated(entry));
        }

        let current = load_head_tx(&tx, scope, &key)?;
        let expected = current
            .position
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("journal position overflow".to_owned()))?;
        if position != expected || generation != current.generation || prev_hash != current.hash {
            return Err(StoreError::Fenced);
        }
        let entry = JournalEntry::new(scope, position, generation, prev_hash, dedup_key, body)
            .map_err(|e| StoreError::Invalid(format!("journal entry: {e}")))?;
        rtk_env::failpoint!("journal.append").map_err(|_| StoreError::Unavailable)?;
        tx.execute(
            "INSERT INTO journal_entries(scope, position, generation, prev_hash, dedup_key, body, hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                key,
                u64_i64(position, "journal position")?,
                u64_i64(generation.0, "generation")?,
                entry.prev_hash().0.to_vec(),
                entry.dedup_key().0.to_vec(),
                entry.body(),
                entry.hash().0.to_vec(),
            ],
        )
        .map_err(sqlite_error)?;
        tx.execute(
            "INSERT INTO journal_heads(scope, position, generation, hash, holder)
             VALUES (?1, ?2, ?3, ?4, COALESCE((SELECT holder FROM journal_heads WHERE scope=?1), NULL))
             ON CONFLICT(scope) DO UPDATE SET position=excluded.position,
               generation=excluded.generation, hash=excluded.hash",
            params![
                encode_scope(scope)?,
                u64_i64(position, "journal position")?,
                u64_i64(generation.0, "generation")?,
                entry.hash().0.to_vec(),
            ],
        )
        .map_err(sqlite_error)?;
        tx.commit().map_err(sqlite_error)?;
        Ok(AppendOutcome::Committed(entry.head()))
    }

    fn qualification(&self) -> Qualification {
        self.qualification
    }
}

fn configure(connection: &Connection, timeout: Duration) -> StoreResult<()> {
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .map_err(sqlite_error)?;
    connection
        .pragma_update(None, "synchronous", "FULL")
        .map_err(sqlite_error)?;
    connection.busy_timeout(timeout).map_err(sqlite_error)
}

fn migrate(connection: &Connection) -> StoreResult<()> {
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS journal_heads(
                scope BLOB PRIMARY KEY NOT NULL,
                position INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                hash BLOB NOT NULL,
                holder BLOB
            );
            CREATE TABLE IF NOT EXISTS journal_entries(
                scope BLOB NOT NULL,
                position INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                prev_hash BLOB NOT NULL,
                dedup_key BLOB NOT NULL,
                body BLOB NOT NULL,
                hash BLOB NOT NULL,
                PRIMARY KEY(scope, position),
                UNIQUE(scope, dedup_key)
            );
            CREATE INDEX IF NOT EXISTS journal_entries_scope_position
                ON journal_entries(scope, position);",
        )
        .map_err(sqlite_error)
}

fn load_head(connection: &Connection, scope: Scope, key: &[u8]) -> StoreResult<JournalHead> {
    let row = connection
        .query_row(
            "SELECT position, generation, hash FROM journal_heads WHERE scope=?1",
            params![key],
            |row| {
                let position: i64 = row.get(0)?;
                let generation: i64 = row.get(1)?;
                let hash: Vec<u8> = row.get(2)?;
                Ok((position, generation, hash))
            },
        )
        .optional()
        .map_err(sqlite_error)?;
    row_to_head(scope, row)
}

fn load_head_tx(
    tx: &rusqlite::Transaction<'_>,
    scope: Scope,
    key: &[u8],
) -> StoreResult<JournalHead> {
    let row = tx
        .query_row(
            "SELECT position, generation, hash FROM journal_heads WHERE scope=?1",
            params![key],
            |row| {
                let position: i64 = row.get(0)?;
                let generation: i64 = row.get(1)?;
                let hash: Vec<u8> = row.get(2)?;
                Ok((position, generation, hash))
            },
        )
        .optional()
        .map_err(sqlite_error)?;
    row_to_head(scope, row)
}

fn load_holder_tx(tx: &rusqlite::Transaction<'_>, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
    tx.query_row(
        "SELECT holder FROM journal_heads WHERE scope=?1",
        params![key],
        |row| row.get(0),
    )
    .optional()
    .map_err(sqlite_error)
}

fn row_to_head(scope: Scope, row: Option<(i64, i64, Vec<u8>)>) -> StoreResult<JournalHead> {
    let Some((position, generation, hash)) = row else {
        return Ok(JournalHead::genesis(scope));
    };
    if hash.len() != 32 {
        return Err(StoreError::Invalid("journal head hash length".to_owned()));
    }
    Ok(JournalHead {
        scope,
        position: i64_u64(position, "journal position")?,
        generation: Generation(i64_u64(generation, "generation")?),
        hash: EntryHash(
            hash.try_into()
                .map_err(|_| StoreError::Invalid("journal head hash length".to_owned()))?,
        ),
    })
}

fn decode_entry(
    scope: Scope,
    position: i64,
    generation: i64,
    prev_hash: &[u8],
    dedup_key: &[u8],
    body: Vec<u8>,
    hash: &[u8],
) -> StoreResult<JournalEntry> {
    let prev_hash: [u8; 32] = prev_hash
        .try_into()
        .map_err(|_| StoreError::Invalid("journal previous hash length".to_owned()))?;
    let dedup_key: [u8; 32] = dedup_key
        .try_into()
        .map_err(|_| StoreError::Invalid("journal dedup key length".to_owned()))?;
    let hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| StoreError::Invalid("journal hash length".to_owned()))?;
    let entry = JournalEntry::new(
        scope,
        i64_u64(position, "journal position")?,
        Generation(i64_u64(generation, "generation")?),
        EntryHash(prev_hash),
        DedupKey(dedup_key),
        body,
    )
    .map_err(|e| StoreError::Invalid(format!("journal entry: {e}")))?;
    if entry.hash().0 != hash {
        return Err(StoreError::Invalid(
            "journal entry hash mismatch".to_owned(),
        ));
    }
    Ok(entry)
}

fn sqlite_error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}
