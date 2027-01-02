//! SQLite journal backend with a durable hash chain and generation fence.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_types::Generation;

use crate::{
    AppendOutcome, Qualification, StoreError, StoreResult, encode_scope, i64_u64, u64_i64,
};

use crate::layout::{Schema, sqlite_steps, sqlite_version};
use crate::sqlite::Database;

/// A local SQLite journal. It never qualifies as an independent C3 store.
#[derive(Clone)]
pub struct SqliteJournalStore {
    database: Database,
}

impl SqliteJournalStore {
    pub fn check_layout(path: &Path) -> StoreResult<()> {
        if path
            .try_exists()
            .map_err(|e| StoreError::Backend(e.to_string()))?
        {
            let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(sqlite_error)?;
            sqlite_version(&db, Schema::Journal, crate::JOURNAL_LAYOUT)?;
        }
        Ok(())
    }

    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::check_layout(path.as_ref())?;
        Ok(Self {
            database: Database::open(Some(path.as_ref()), migrate)?,
        })
    }
    /// §5.1. Like [`crate::SqlitePrimaryStore::open_observed`], for a local journal.
    pub fn open_observed(path: &Path, record: &Path) -> StoreResult<(Self, bool)> {
        Self::check_layout(path)?;
        let (database, older) = Database::open_observed(path, migrate, record)?;
        Ok((Self { database }, older))
    }

    pub fn in_memory() -> StoreResult<Self> {
        Ok(Self {
            database: Database::open(None, migrate)?,
        })
    }
}

impl crate::JournalStore for SqliteJournalStore {
    async fn recovery(&self) -> StoreResult<Option<crate::Recovery>> {
        self.database
            .read(|db| {
                db.query_row(
                    "SELECT record FROM journal_recovery WHERE id=1",
                    [],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .map_err(sqlite_error)?
                .map(|bytes| {
                    rtk_codec::from_slice(&bytes).map_err(|e| StoreError::Invalid(e.to_string()))
                })
                .transpose()
            })
            .await
            .map_err(journal_failure)
    }

    async fn save_recovery(&self, record: &crate::Recovery) -> StoreResult<()> {
        let (next, previous) = record.transition()?;
        self.database
            .write(Scope::Deployment, move |tx| {
                let changed = match previous {
                    None => tx.execute(
                        "INSERT INTO journal_recovery VALUES(1,?1) ON CONFLICT DO NOTHING",
                        [next],
                    ),
                    Some(old) => tx.execute(
                        "UPDATE journal_recovery SET record=?1 WHERE id=1 AND record=?2",
                        params![next, old],
                    ),
                }
                .map_err(sqlite_error)?;
                if changed != 1 {
                    return Err(StoreError::Fenced);
                }
                Ok(())
            })
            .await
            .map_err(journal_failure)
    }

    async fn holder(&self, scope: Scope) -> StoreResult<Option<BrokerId>> {
        self.database
            .read(move |db| {
                load_holder_tx(db, &encode_scope(scope)?)?
                    .map(|bytes| {
                        bytes
                            .try_into()
                            .map(BrokerId::from_bytes)
                            .map_err(|_| StoreError::Invalid("journal holder length".into()))
                    })
                    .transpose()
            })
            .await
            .map_err(journal_failure)
    }

    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.database
            .read(|db| {
                let mut q = db
                    .prepare("SELECT scope FROM journal_heads ORDER BY scope")
                    .map_err(sqlite_error)?;
                let rows = q
                    .query_map([], |r| r.get::<_, Vec<u8>>(0))
                    .map_err(sqlite_error)?;
                rows.map(|r| {
                    rtk_codec::from_slice(&r.map_err(sqlite_error)?)
                        .map_err(|e| StoreError::Invalid(e.to_string()))
                })
                .collect()
            })
            .await
            .map_err(journal_failure)
    }

    async fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> StoreResult<Vec<(Scope, Option<u64>)>> {
        let start = after.map(encode_scope).transpose()?.unwrap_or_default();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.database
            .read(move |db| {
                let mut q = db
                    .prepare(
                        "SELECT scope, position FROM journal_pending
                 WHERE scope > ?1 ORDER BY scope LIMIT ?2",
                    )
                    .map_err(sqlite_error)?;
                let rows = q
                    .query_map(params![start, limit], |r| {
                        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(sqlite_error)?;
                rows.map(|row| {
                    let (key, position) = row.map_err(sqlite_error)?;
                    let scope = rtk_codec::from_slice(&key)
                        .map_err(|e| StoreError::Invalid(e.to_string()))?;
                    Ok((scope, Some(i64_u64(position, "journal position")?)))
                })
                .collect()
            })
            .await
            .map_err(journal_failure)
    }

    async fn acknowledge_applications(&self, applied: &[(Scope, u64)]) -> StoreResult<()> {
        let page = applied.to_vec();
        self.database
            .write(Scope::Deployment, move |tx| {
                let mut delete = tx
                    .prepare("DELETE FROM journal_pending WHERE scope = ?1 AND position <= ?2")
                    .map_err(sqlite_error)?;
                for (scope, position) in page {
                    delete
                        .execute(params![
                            encode_scope(scope)?,
                            u64_i64(position, "journal position")?
                        ])
                        .map_err(sqlite_error)?;
                }
                Ok(())
            })
            .await
            .map_err(journal_failure)
    }

    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.database
            .read(move |guard| {
                let key = encode_scope(scope)?;
                load_head(guard, scope, &key)
            })
            .await
            .map_err(journal_failure)
    }

    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.read_page(scope, position, max, usize::MAX).await
    }
    async fn read_page(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
        bytes: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.database
            .read(move |guard| {
                if max == 0 {
                    return Ok(Vec::new());
                }
                let key = encode_scope(scope)?;
                let position = u64_i64(position, "journal position")?;
                let limit = i64::try_from(max).unwrap_or(i64::MAX);
                let mut statement = guard
                    .prepare(
                        "SELECT position, generation, prev_hash, dedup_key, body, hash
                 FROM journal_entries WHERE scope = ?1 AND position >= ?2 AND position <= COALESCE((SELECT position FROM journal_heads WHERE scope=?1),0)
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
                let mut remaining = bytes;
                for row in rows {
                    let (position, generation, prev_hash, dedup_key, body, hash) =
                        row.map_err(sqlite_error)?;
                    if !entries.is_empty() && body.len() > remaining {
                        break;
                    }
                    remaining = remaining.saturating_sub(body.len());
                    entries.push(decode_entry(
                        scope, position, generation, &prev_hash, &dedup_key, body, &hash,
                    )?);
                }
                Ok(entries)
            })
            .await.map_err(journal_failure)
    }

    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.database
            .read(move |db| {
                db.query_row(
                    "SELECT e.position, e.generation, e.prev_hash, e.dedup_key, e.body, e.hash,
                            h.position, h.hash
                     FROM journal_entries e JOIN journal_heads h ON e.scope = h.scope
                     WHERE e.scope = ?1 AND e.dedup_key = ?2",
                    params![encode_scope(scope)?, key.0.as_slice()],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                            row.get::<_, Vec<u8>>(4)?,
                            row.get::<_, Vec<u8>>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, Vec<u8>>(7)?,
                        ))
                    },
                )
                .optional()
                .map_err(sqlite_error)?
                .map(
                    |(position, generation, prev, dedup, body, hash, head_position, head_hash)| {
                        let entry =
                            decode_entry(scope, position, generation, &prev, &dedup, body, &hash)?;
                        if position > head_position
                            || (position == head_position && hash != head_hash)
                        {
                            return Err(StoreError::Invalid(
                                "dedup entry is outside the committed head".into(),
                            ));
                        }
                        Ok(entry)
                    },
                )
                .transpose()
            })
            .await
            .map_err(journal_failure)
    }

    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.database
            .write(scope, move |tx| {
                let key = encode_scope(scope)?;
                let current = load_head(tx, scope, &key)?;
                let current_holder = load_holder_tx(tx, &key)?;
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
                    return Ok(());
                }
                rtk_env::failpoint!("journal.advance_generation")
                    .map_err(|_| StoreError::Unavailable)?;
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
                Ok(())
            })
            .await
            .map_err(journal_failure)
    }

    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: crate::SequencerLease,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        let generation = lease.generation;
        self.database.write(scope, move |tx| {
        let key = encode_scope(scope)?;

        let current = load_head(tx, scope, &key)?;
        let holder=load_holder_tx(tx,&key)?.unwrap_or_else(||vec![0;32]);
        if generation!=current.generation || holder!=lease.holder.as_bytes() { return Err(StoreError::Fenced); }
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
            if entry.position()>current.position || (entry.position()==current.position && entry.hash()!=current.hash) {return Err(StoreError::Invalid("dedup entry is outside the committed head".into()));}
            return Ok(AppendOutcome::Deduplicated(entry));
        }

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
        tx.execute(
            "INSERT INTO journal_pending(scope,position) VALUES (?1,?2)
             ON CONFLICT(scope) DO UPDATE SET position=excluded.position",
            params![key, u64_i64(position, "journal position")?],
        ).map_err(sqlite_error)?;
        Ok(AppendOutcome::Committed(entry.head()))

        }).await.map_err(journal_failure)
    }

    async fn put_beside(
        &self,
        scope: Scope,
        name: crate::Beside,
        bytes: Vec<u8>,
    ) -> StoreResult<()> {
        self.database
            .write(scope, move |tx| {
                tx.execute(
                    "INSERT INTO journal_beside VALUES(?1,?2,?3,?4) ON CONFLICT DO NOTHING",
                    params![encode_scope(scope)?, name.entry.0, name.digest, bytes],
                )
                .map(drop)
                .map_err(sqlite_error)
            })
            .await
            .map_err(journal_failure)
    }

    async fn beside(
        &self,
        scope: Scope,
        names: Vec<crate::Beside>,
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        self.database
            .read(move |db| {
                let scope = encode_scope(scope)?;
                let mut query = db
                    .prepare(
                        "SELECT body FROM journal_beside
                         WHERE scope=?1 AND dedup_key=?2 AND digest=?3",
                    )
                    .map_err(sqlite_error)?;
                names
                    .iter()
                    .map(|name| {
                        query
                            .query_row(params![scope, name.entry.0, name.digest], |row| row.get(0))
                            .optional()
                            .map_err(sqlite_error)
                    })
                    .collect()
            })
            .await
            .map_err(journal_failure)
    }

    async fn forget_beside(&self, scope: Scope, names: Vec<crate::Beside>) -> StoreResult<()> {
        self.database
            .write(scope, move |tx| {
                let scope = encode_scope(scope)?;
                for name in &names {
                    tx.execute(
                        "DELETE FROM journal_beside WHERE scope=?1 AND dedup_key=?2 AND digest=?3",
                        params![scope, name.entry.0, name.digest],
                    )
                    .map_err(sqlite_error)?;
                }
                Ok(())
            })
            .await
            .map_err(journal_failure)
    }

    fn qualification(&self) -> Qualification {
        Qualification::LocalOnly
    }
}

fn migrate(connection: &Connection) -> StoreResult<()> {
    let tx =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
    let version = sqlite_version(&tx, Schema::Journal, crate::JOURNAL_LAYOUT)?;
    tx
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS journal_recovery(id INTEGER PRIMARY KEY CHECK(id=1), record BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_heads(
                scope BLOB PRIMARY KEY NOT NULL,
                position INTEGER NOT NULL,
                generation INTEGER NOT NULL,
                hash BLOB NOT NULL,
                holder BLOB
            );
            CREATE TABLE IF NOT EXISTS journal_pending(
                scope BLOB PRIMARY KEY NOT NULL, position INTEGER NOT NULL);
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
        .map_err(sqlite_error)?;
    let migration = sqlite_steps(&tx, Schema::Journal, version, crate::layout::JOURNAL_STEPS)?;
    tx.commit().map_err(sqlite_error)?;
    migration.committed();
    Ok(())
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

fn load_holder_tx(tx: &Connection, key: &[u8]) -> StoreResult<Option<Vec<u8>>> {
    tx.query_row(
        "SELECT holder FROM journal_heads WHERE scope=?1",
        params![key],
        |row| row.get::<_, Option<Vec<u8>>>(0),
    )
    .optional()
    .map(|value| value.flatten())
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
    journal_failure(crate::sqlite::error(error))
}

fn journal_failure(error: StoreError) -> StoreError {
    match error {
        StoreError::Backend(_) | StoreError::Medium { .. } => StoreError::Unavailable,
        other => other,
    }
}
