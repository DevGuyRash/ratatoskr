//! SQLite primary store: one fenced writer per database and WAL readers.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use rtk_proto::{BrokerId, DedupKey, JournalEntry, Scope};
use rtk_types::{DeviceId, Generation, Seq, SpaceId};

use crate::{
    JournalApplier, PrimaryStore, QueuePointer, SeqClaim, SeqLedgerSlice, SeqReceipt, SeqRegister,
    SequencedItem, SequencedTxn, SequencerLease, StoreError, StoreResult, WriterSettings, i64_u64,
    u64_i64,
};

/// SQLite writer configuration. The database itself remains the serialization point; these
/// bounded settings describe batching and fair scheduling for a broker integration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterConfig {
    /// Queue and group-commit settings.
    pub settings: WriterSettings,
    /// SQLite busy timeout.
    pub busy_timeout: Duration,
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            settings: WriterSettings::default(),
            busy_timeout: Duration::from_secs(5),
        }
    }
}

/// Basic writer counters, useful for scale evidence without exposing SQL internals.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriterStats {
    /// Number of durable group commits.
    pub commits: u64,
    /// Number of operations committed in those groups.
    pub operations: u64,
}

/// A SQLite primary store. `BEGIN IMMEDIATE` is used for each sequenced transaction and the
/// generation plus holder are checked inside that transaction.
#[derive(Clone)]
pub struct SqlitePrimaryStore {
    connection: Arc<Mutex<Connection>>,
    config: WriterConfig,
    stats: Arc<Mutex<WriterStats>>,
}

impl std::fmt::Debug for SqlitePrimaryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlitePrimaryStore")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SqlitePrimaryStore {
    /// Opens a primary database at `path` and applies the schema.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::open_with_config(path, WriterConfig::default())
    }

    /// Opens an in-memory primary database.
    pub fn in_memory() -> StoreResult<Self> {
        let connection = Connection::open_in_memory().map_err(sqlite_error)?;
        configure(&connection, WriterConfig::default().busy_timeout)?;
        migrate(&connection)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            config: WriterConfig::default(),
            stats: Arc::new(Mutex::new(WriterStats::default())),
        })
    }

    /// Opens a primary with explicit batching and busy-timeout settings.
    pub fn open_with_config(path: impl AsRef<Path>, config: WriterConfig) -> StoreResult<Self> {
        let connection = Connection::open(path).map_err(sqlite_error)?;
        configure(&connection, config.busy_timeout)?;
        migrate(&connection)?;
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            config,
            stats: Arc::new(Mutex::new(WriterStats::default())),
        })
    }

    /// Creates or updates the fenced sequencer row for a space. A new row starts at generation
    /// zero with a zero holder; callers normally call this before acquiring the first lease.
    pub fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        let guard = self.lock_connection()?;
        guard
            .execute(
                "INSERT INTO sequencer(space_id, generation, holder_id, next_seq)
                 VALUES (?1, 0, ?2, 1) ON CONFLICT(space_id) DO NOTHING",
                params![
                    space.as_bytes().to_vec(),
                    BrokerId::from_bytes([0; 32]).as_bytes().to_vec()
                ],
            )
            .map_err(sqlite_error)?;
        Ok(())
    }

    /// Advances the sequencer fence using the same monotone rule as PostgreSQL.
    pub fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let mut guard = self.lock_connection()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        if let Some((current_generation, current_holder)) = tx
            .query_row(
                "SELECT generation, holder_id FROM sequencer WHERE space_id=?1",
                params![space.as_bytes().to_vec()],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(sqlite_error)?
        {
            let current_generation = Generation(i64_u64(current_generation, "generation")?);
            if generation < current_generation
                || (generation == current_generation
                    && current_holder.as_slice() != holder.as_bytes())
            {
                return Err(StoreError::Fenced);
            }
            if generation == current_generation {
                tx.commit().map_err(sqlite_error)?;
                return Ok(());
            }
        }
        tx.execute(
            "INSERT INTO sequencer(space_id, generation, holder_id, next_seq)
             VALUES (?1, ?2, ?3, 1)
             ON CONFLICT(space_id) DO UPDATE SET generation=excluded.generation,
                holder_id=excluded.holder_id
             WHERE sequencer.generation < excluded.generation",
            params![
                space.as_bytes().to_vec(),
                u64_i64(generation.0, "generation")?,
                holder.as_bytes().to_vec(),
            ],
        )
        .map_err(sqlite_error)?;
        tx.commit().map_err(sqlite_error)
    }

    /// Reads committed ciphertexts by space cursor.
    pub fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        let guard = self.lock_connection()?;
        let mut stmt = guard
            .prepare(
                "SELECT seq, generation, dedup_key, ciphertext FROM space_log
                 WHERE space_id=?1 AND seq>=?2 ORDER BY seq LIMIT ?3",
            )
            .map_err(sqlite_error)?;
        let rows = stmt
            .query_map(
                params![
                    space.as_bytes().to_vec(),
                    u64_i64(from.0, "sequence")?,
                    i64::try_from(max)
                        .map_err(|_| StoreError::Invalid("read limit too large".to_owned()))?
                ],
                |row| {
                    let seq: i64 = row.get(0)?;
                    let generation: i64 = row.get(1)?;
                    let dedup: Vec<u8> = row.get(2)?;
                    let ciphertext: Vec<u8> = row.get(3)?;
                    Ok((seq, generation, dedup, ciphertext))
                },
            )
            .map_err(sqlite_error)?;
        let mut result = Vec::new();
        for row in rows {
            let (seq, generation, dedup, ciphertext) = row.map_err(sqlite_error)?;
            let dedup_key: [u8; 32] = dedup
                .try_into()
                .map_err(|_| StoreError::Invalid("dedup key length".to_owned()))?;
            result.push(SequencedItem {
                space,
                seq: Seq(i64_u64(seq, "sequence")?),
                generation: Generation(i64_u64(generation, "generation")?),
                dedup_key: DedupKey(dedup_key),
                ciphertext,
            });
        }
        Ok(result)
    }

    /// Returns a copy of writer counters.
    pub fn stats(&self) -> StoreResult<WriterStats> {
        self.stats
            .lock()
            .map(|stats| *stats)
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))
    }

    pub(crate) fn lock_connection(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))
    }
}

impl PrimaryStore for SqlitePrimaryStore {
    type Txn = SqliteSequencedTxn;

    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        SqlitePrimaryStore::ensure_space(self, space)
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        SqlitePrimaryStore::advance_generation(self, space, generation, holder)
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        SqlitePrimaryStore::read_space_from(self, space, from, max)
    }

    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let mut guard = self.lock_connection()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let row = tx
            .query_row(
                "SELECT generation, holder_id, next_seq FROM sequencer WHERE space_id=?1",
                params![space.as_bytes().to_vec()],
                |row| {
                    let generation: i64 = row.get(0)?;
                    let holder: Vec<u8> = row.get(1)?;
                    let next_seq: i64 = row.get(2)?;
                    Ok((generation, holder, next_seq))
                },
            )
            .optional()
            .map_err(sqlite_error)?
            .ok_or(StoreError::Fenced)?;
        let holder: [u8; 32] = row
            .1
            .try_into()
            .map_err(|_| StoreError::Invalid("sequencer holder length".to_owned()))?;
        if Generation(i64_u64(row.0, "generation")?) != lease.generation
            || holder != *lease.holder.as_bytes()
        {
            return Err(StoreError::Fenced);
        }
        tx.commit().map_err(sqlite_error)?;
        Ok(SqliteSequencedTxn {
            connection: Arc::clone(&self.connection),
            space,
            lease,
            next_seq: Seq(i64_u64(row.2, "next sequence")?),
            pending: Vec::new(),
            stats: Arc::clone(&self.stats),
        })
    }
}

/// A transaction holding the SQLite write lock from construction through commit.
pub struct SqliteSequencedTxn {
    connection: Arc<Mutex<Connection>>,
    space: SpaceId,
    lease: SequencerLease,
    next_seq: Seq,
    pending: Vec<PendingOp>,
    stats: Arc<Mutex<WriterStats>>,
}

#[derive(Debug)]
enum PendingOp {
    Ciphertext {
        dedup_key: DedupKey,
        ciphertext: Vec<u8>,
    },
    Queue(QueuePointer),
    Cursor {
        recipient: DeviceId,
        cursor: Seq,
    },
    Receipt(SeqReceipt),
    Claim(SeqClaim),
    Ledger(SeqLedgerSlice),
    Register(SeqRegister),
    Dedup {
        key: DedupKey,
        value: Vec<u8>,
    },
}

impl std::fmt::Debug for SqliteSequencedTxn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteSequencedTxn")
            .field("space", &self.space)
            .field("lease", &self.lease)
            .field("next_seq", &self.next_seq)
            .field("pending", &self.pending.len())
            .finish()
    }
}

impl SequencedTxn for SqliteSequencedTxn {
    async fn append_ciphertext(
        &mut self,
        dedup_key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> StoreResult<SequencedItem> {
        let guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        if let Some((seq, generation, ciphertext)) = guard
            .query_row(
                "SELECT seq, generation, ciphertext FROM space_log WHERE space_id=?1 AND dedup_key=?2",
                params![self.space.as_bytes().to_vec(), dedup_key.0.to_vec()],
                |row| {
                    let seq: i64 = row.get(0)?;
                    let generation: i64 = row.get(1)?;
                    let ciphertext: Vec<u8> = row.get(2)?;
                    Ok((seq, generation, ciphertext))
                },
            )
            .optional()
            .map_err(sqlite_error)?
        {
            return Ok(SequencedItem {
                space: self.space,
                seq: Seq(i64_u64(seq, "sequence")?),
                generation: Generation(i64_u64(generation, "generation")?),
                dedup_key,
                ciphertext,
            });
        }
        let item = SequencedItem {
            space: self.space,
            seq: self.next_seq,
            generation: self.lease.generation,
            dedup_key,
            ciphertext: ciphertext.clone(),
        };
        self.next_seq = Seq(self
            .next_seq
            .0
            .checked_add(1)
            .ok_or_else(|| StoreError::Invalid("sequence overflow".to_owned()))?);
        self.pending.push(PendingOp::Ciphertext {
            dedup_key,
            ciphertext,
        });
        Ok(item)
    }

    async fn queue_pointer(&mut self, pointer: QueuePointer) -> StoreResult<()> {
        self.pending.push(PendingOp::Queue(pointer));
        Ok(())
    }

    async fn set_cursor(&mut self, recipient: DeviceId, cursor: Seq) -> StoreResult<()> {
        self.pending.push(PendingOp::Cursor { recipient, cursor });
        Ok(())
    }

    async fn put_receipt(&mut self, receipt: SeqReceipt) -> StoreResult<()> {
        self.pending.push(PendingOp::Receipt(receipt));
        Ok(())
    }

    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        self.pending.push(PendingOp::Claim(claim));
        Ok(())
    }

    async fn put_ledger_slice(&mut self, slice: SeqLedgerSlice) -> StoreResult<()> {
        self.pending.push(PendingOp::Ledger(slice));
        Ok(())
    }

    async fn put_register(&mut self, register: SeqRegister) -> StoreResult<()> {
        self.pending.push(PendingOp::Register(register));
        Ok(())
    }

    async fn put_dedup(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        self.pending.push(PendingOp::Dedup { key, value });
        Ok(())
    }

    async fn commit(self) -> StoreResult<Vec<SequencedItem>> {
        let mut guard = self
            .connection
            .lock()
            .map_err(|_| StoreError::Backend("storage mutex poisoned".to_owned()))?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        rtk_env::failpoint!("sequenced.before_apply").map_err(|_| StoreError::Unavailable)?;
        // Re-read the fence immediately before applying. Succession waits on this transaction's
        // write lock, so this check and commit are atomic with respect to succession.
        let (generation, holder, stored_next): (i64, Vec<u8>, i64) = tx
            .query_row(
                "SELECT generation, holder_id, next_seq FROM sequencer WHERE space_id=?1",
                params![self.space.as_bytes().to_vec()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(sqlite_error)?;
        if Generation(i64_u64(generation, "generation")?) != self.lease.generation
            || holder.as_slice() != self.lease.holder.as_bytes()
        {
            return Err(StoreError::Fenced);
        }
        let mut items = Vec::new();
        let mut current_next = i64_u64(stored_next, "next sequence")?;
        for op in self.pending {
            match op {
                PendingOp::Ciphertext {
                    dedup_key,
                    ciphertext,
                } => {
                    let existing = tx
                        .query_row(
                            "SELECT seq, generation, ciphertext FROM space_log WHERE space_id=?1 AND dedup_key=?2",
                            params![self.space.as_bytes().to_vec(), dedup_key.0.to_vec()],
                            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, Vec<u8>>(2)?)),
                        )
                        .optional()
                        .map_err(sqlite_error)?;
                    if let Some((existing_seq, existing_generation, existing_ciphertext)) = existing
                    {
                        items.push(SequencedItem {
                            space: self.space,
                            seq: Seq(i64_u64(existing_seq, "sequence")?),
                            generation: Generation(i64_u64(existing_generation, "generation")?),
                            dedup_key,
                            ciphertext: existing_ciphertext,
                        });
                        continue;
                    }
                    let actual_seq = Seq(current_next);
                    current_next = current_next
                        .checked_add(1)
                        .ok_or_else(|| StoreError::Invalid("sequence overflow".to_owned()))?;
                    tx.execute(
                        "INSERT INTO space_log(space_id, seq, generation, dedup_key, ciphertext)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            self.space.as_bytes().to_vec(),
                            u64_i64(actual_seq.0, "sequence")?,
                            u64_i64(self.lease.generation.0, "generation")?,
                            dedup_key.0.to_vec(),
                            ciphertext
                        ],
                    )
                    .map_err(sqlite_error)?;
                    items.push(SequencedItem {
                        space: self.space,
                        seq: actual_seq,
                        generation: self.lease.generation,
                        dedup_key,
                        ciphertext,
                    });
                }
                PendingOp::Queue(pointer) => {
                    tx.execute("INSERT OR REPLACE INTO queue_pointers(space_id, recipient, seq) VALUES (?1, ?2, ?3)", params![self.space.as_bytes().to_vec(), pointer.recipient.as_bytes().to_vec(), u64_i64(pointer.seq.0, "sequence")?]).map_err(sqlite_error)?;
                }
                PendingOp::Cursor { recipient, cursor } => {
                    tx.execute("INSERT INTO cursors(space_id, recipient, cursor) VALUES (?1, ?2, ?3) ON CONFLICT(space_id, recipient) DO UPDATE SET cursor=excluded.cursor", params![self.space.as_bytes().to_vec(), recipient.as_bytes().to_vec(), u64_i64(cursor.0, "cursor")?]).map_err(sqlite_error)?;
                }
                PendingOp::Receipt(receipt) => {
                    tx.execute(
                        "INSERT OR REPLACE INTO receipts(space_id, key, value) VALUES (?1, ?2, ?3)",
                        params![self.space.as_bytes().to_vec(), receipt.key, receipt.value],
                    )
                    .map_err(sqlite_error)?;
                }
                PendingOp::Claim(claim) => {
                    tx.execute("INSERT OR REPLACE INTO claims(space_id, key, generation, value) VALUES (?1, ?2, ?3, ?4)", params![self.space.as_bytes().to_vec(), claim.key, u64_i64(claim.generation.0, "generation")?, claim.value]).map_err(sqlite_error)?;
                }
                PendingOp::Ledger(slice) => {
                    tx.execute("INSERT OR REPLACE INTO ledger_slices(space_id, key, value) VALUES (?1, ?2, ?3)", params![self.space.as_bytes().to_vec(), slice.key, slice.value]).map_err(sqlite_error)?;
                }
                PendingOp::Register(register) => {
                    tx.execute("INSERT OR REPLACE INTO registers(space_id, key, value) VALUES (?1, ?2, ?3)", params![self.space.as_bytes().to_vec(), register.key, register.value]).map_err(sqlite_error)?;
                }
                PendingOp::Dedup { key, value } => {
                    tx.execute("INSERT OR REPLACE INTO sequenced_dedup(space_id, dedup_key, value) VALUES (?1, ?2, ?3)", params![self.space.as_bytes().to_vec(), key.0.to_vec(), value]).map_err(sqlite_error)?;
                }
            }
        }
        tx.execute(
            "UPDATE sequencer SET next_seq=?2 WHERE space_id=?1",
            params![
                self.space.as_bytes().to_vec(),
                u64_i64(current_next, "next sequence")?
            ],
        )
        .map_err(sqlite_error)?;
        rtk_env::failpoint!("sequenced.after_apply").map_err(|_| StoreError::Unavailable)?;
        tx.commit().map_err(sqlite_error)?;
        if let Ok(mut stats) = self.stats.lock() {
            stats.commits = stats.commits.saturating_add(1);
            stats.operations = stats.operations.saturating_add(items.len() as u64);
        }
        Ok(items)
    }
}

impl JournalApplier for SqlitePrimaryStore {
    async fn applied_through(&self, scope: Scope) -> StoreResult<u64> {
        let guard = self.lock_connection()?;
        let key = rtk_codec::to_vec(&scope).map_err(|e| StoreError::Invalid(e.to_string()))?;
        guard
            .query_row(
                "SELECT applied_through FROM applied_journal WHERE scope=?1",
                params![key],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map(|value| value.map_or(0, |v| i64_u64(v, "applied-through").unwrap_or(0)))
            .map_err(sqlite_error)
    }

    async fn apply_journal_entry(&self, entry: &JournalEntry) -> StoreResult<()> {
        let scope_key =
            rtk_codec::to_vec(&entry.scope()).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let mut guard = self.lock_connection()?;
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
        let applied: Option<i64> = tx
            .query_row(
                "SELECT applied_through FROM applied_journal WHERE scope=?1",
                params![scope_key.clone()],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_error)?;
        let applied = applied.map_or(0, |v| i64_u64(v, "applied-through").unwrap_or(0));
        if entry.position() <= applied {
            tx.commit().map_err(sqlite_error)?;
            return Ok(());
        }
        if entry.position() != applied.saturating_add(1) {
            return Err(StoreError::Invalid("journal apply gap".to_owned()));
        }
        rtk_env::failpoint!("journal.apply").map_err(|_| StoreError::Unavailable)?;
        tx.execute("INSERT INTO applied_journal(scope, applied_through) VALUES (?1, ?2) ON CONFLICT(scope) DO UPDATE SET applied_through=excluded.applied_through", params![scope_key, u64_i64(entry.position(), "position")?]).map_err(sqlite_error)?;
        tx.commit().map_err(sqlite_error)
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
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS sequencer(space_id BLOB PRIMARY KEY, generation INTEGER NOT NULL, holder_id BLOB NOT NULL, next_seq INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS space_log(space_id BLOB NOT NULL, seq INTEGER NOT NULL, generation INTEGER NOT NULL, dedup_key BLOB NOT NULL, ciphertext BLOB NOT NULL, PRIMARY KEY(space_id, seq), UNIQUE(space_id, dedup_key));
         CREATE TABLE IF NOT EXISTS queue_pointers(space_id BLOB NOT NULL, recipient BLOB NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(space_id, recipient, seq));
         CREATE TABLE IF NOT EXISTS cursors(space_id BLOB NOT NULL, recipient BLOB NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY(space_id, recipient));
         CREATE TABLE IF NOT EXISTS receipts(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS claims(space_id BLOB NOT NULL, key BLOB NOT NULL, generation INTEGER NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS ledger_slices(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS registers(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS sequenced_dedup(space_id BLOB NOT NULL, dedup_key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,dedup_key));
         CREATE TABLE IF NOT EXISTS applied_journal(scope BLOB PRIMARY KEY, applied_through INTEGER NOT NULL);",
    ).map_err(sqlite_error)
}

fn sqlite_error(error: rusqlite::Error) -> StoreError {
    StoreError::Backend(error.to_string())
}
