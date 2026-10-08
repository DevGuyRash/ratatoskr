//! Space routing and fenced, resumable movement to a dedicated SQLite database (§15.2).
use super::*;

/// Stable initial shard order is deployment configuration. Per-space moves are durable in
/// the source database; route again after `fenced` instead of retaining a stale shard handle.
#[derive(Clone)]
pub struct SqliteShardRouter {
    initial: Arc<Vec<SqlitePrimaryStore>>,
    layout_checked: Arc<tokio::sync::OnceCell<()>>,
    opened: Arc<tokio::sync::Mutex<BTreeMap<PathBuf, SqlitePrimaryStore>>>,
}
impl SqliteShardRouter {
    pub fn new(shards: Vec<SqlitePrimaryStore>) -> StoreResult<Self> {
        if shards.is_empty() {
            return Err(StoreError::Invalid(
                "at least one SQLite shard is required".into(),
            ));
        }
        let mut opened = BTreeMap::new();
        for shard in &shards {
            let path = shard.file_path()?.to_owned();
            if opened.insert(path, shard.clone()).is_some() {
                return Err(StoreError::Invalid("duplicate SQLite shard".into()));
            }
        }
        Ok(Self {
            initial: Arc::new(shards),
            layout_checked: Arc::default(),
            opened: Arc::new(tokio::sync::Mutex::new(opened)),
        })
    }
    async fn check_layout(&self) -> StoreResult<()> {
        self.layout_checked
            .get_or_try_init(|| async {
                let paths = self
                    .initial
                    .iter()
                    .map(|s| {
                        s.file_path()?
                            .to_str()
                            .ok_or_else(|| StoreError::Invalid("SQLite path is not UTF-8".into()))
                    })
                    .collect::<StoreResult<Vec<_>>>()?;
                let encoded =
                    rtk_codec::to_vec(&paths).map_err(|e| StoreError::Invalid(e.to_string()))?;
                let fingerprint = rtk_crypto::sha256(&encoded);
                for shard in self.initial.iter() {
                    shard
                        .database
                        .write_isolated(Scope::Deployment, move |db| {
                            db.execute(
                                "INSERT INTO shard_layout VALUES(1,?1) ON CONFLICT DO NOTHING",
                                [fingerprint],
                            )
                            .map_err(sqlite_error)?;
                            let recorded: Vec<u8> = db
                                .query_row(
                                    "SELECT fingerprint FROM shard_layout WHERE id=1",
                                    [],
                                    |r| r.get(0),
                                )
                                .map_err(sqlite_error)?;
                            if recorded != fingerprint {
                                return Err(StoreError::Invalid(
                                    "configured SQLite shard count or order changed".into(),
                                ));
                            }
                            Ok(())
                        })
                        .await?;
                }
                Ok(())
            })
            .await
            .copied()
    }
    pub async fn route(&self, space: SpaceId) -> StoreResult<SqlitePrimaryStore> {
        self.check_layout().await?;
        let hash = rtk_crypto::sha256(space.as_bytes());
        let bucket = hash.iter().fold(0usize, |n, b| {
            ((n as u128 * 256 + u128::from(*b)) % self.initial.len() as u128) as usize
        });
        let mut shard = self.initial[bucket].clone();
        let mut seen = std::collections::BTreeSet::new();
        loop {
            if !seen.insert(shard.file_path()?.to_owned()) {
                return Err(StoreError::Invalid("SQLite shard relocation cycle".into()));
            }
            let Some(path) = shard.relocated_to(space).await? else {
                return Ok(shard);
            };
            let mut opened = self.opened.lock().await;
            if let Some(next) = opened.get(&path) {
                shard = next.clone();
                continue;
            }
            let location = path.clone();
            let next = tokio::task::spawn_blocking(move || {
                let database = Database::open_existing(&location, migrate)?;
                Ok::<_, StoreError>(SqlitePrimaryStore {
                    database,
                    path: Some(location),
                    weights: Arc::default(),
                })
            })
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))??;
            next.database
                .read(move |db| {
                    let recorded: bool = db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM space_moves WHERE space_id=?1)",
                            [space.as_bytes()],
                            |r| r.get(0),
                        )
                        .map_err(sqlite_error)?;
                    if !recorded {
                        return Err(StoreError::Invalid(
                            "relocation destination has lost its space state".into(),
                        ));
                    }
                    Ok(())
                })
                .await?;
            opened.insert(path, next.clone());
            shard = next;
        }
    }
}

impl SqlitePrimaryStore {
    fn file_path(&self) -> StoreResult<&Path> {
        self.path
            .as_deref()
            .ok_or(StoreError::Refused(rtk_types::Outcome::CapabilityAbsent))
    }
    /// Recorded route after cutover. Source transactions remain permanently fenced.
    pub async fn relocated_to(&self, space: SpaceId) -> StoreResult<Option<PathBuf>> {
        self.database
            .read(move |db| {
                let path: Option<String> = db
                    .query_row(
                        "SELECT target FROM space_moves WHERE space_id=?1 AND phase='retired'",
                        [space.as_bytes()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                Ok(path.map(PathBuf::from))
            })
            .await
    }
    /// Copy all owned space state under the source fence, retire the source, then activate the
    /// destination. A crash leaves at most one active writer. Retry this same operation after
    /// interruption; an incoming destination is never usable as a partial primary.
    /// The destination must not already own this space. Archived source records stay intact.
    pub async fn move_space_to(
        &self,
        destination: &Self,
        space: SpaceId,
        lease: SequencerLease,
    ) -> StoreResult<()> {
        let source = self
            .file_path()?
            .to_str()
            .ok_or_else(|| StoreError::Invalid("SQLite path is not UTF-8".into()))?
            .to_owned();
        let target = destination
            .file_path()?
            .to_str()
            .ok_or_else(|| StoreError::Invalid("SQLite path is not UTF-8".into()))?
            .to_owned();
        if source == target {
            return Err(StoreError::Invalid("space already uses this shard".into()));
        }
        // A fixed database lock order also covers concurrent moves in opposite directions.
        let source_lock = || {
            self.database
                .isolated_session(Scope::Space(space), move |db| check_lease(db, space, lease))
        };
        let target_lock = || {
            destination
                .database
                .isolated_session(Scope::Space(space), |_| Ok(()))
        };
        let (mut locked, mut incoming) = if source < target {
            let locked = source_lock().await?;
            (locked, target_lock().await?)
        } else {
            let incoming = target_lock().await?;
            (source_lock().await?, incoming)
        };
        let target_check = target.clone();
        let retired = locked
            .call(move |db| {
                let row: Option<(String, String)> = db
                    .query_row(
                        "SELECT phase,target FROM space_moves WHERE space_id=?1",
                        [space.as_bytes()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                match row {
                    Some((phase, target)) if phase == "retired" && target == target_check => {
                        Ok(true)
                    }
                    Some((phase, _)) if phase != "active" => Err(StoreError::Fenced),
                    _ => Ok(false),
                }
            })
            .await?;
        if !retired {
            let from = source.clone();
            let to = target.clone();
            incoming
                .call(move |db| copy_space(db, &from, &to, space))
                .await?;
            incoming.commit().await?;
            rtk_env::failpoint!("sqlite.move_after_copy")
                .map_err(|_| StoreError::Backend("space move interrupted before cutover".into()))?;
            let from = source.clone();
            let to = target.clone();
            locked.call(move|db| {
                db.execute("INSERT INTO space_moves VALUES(?1,?2,?3,'retired') ON CONFLICT(space_id) DO UPDATE SET source=excluded.source,target=excluded.target,phase='retired'",params![space.as_bytes(),from,to]).map_err(sqlite_error)?;
                Ok(())
            }).await?;
        } else {
            drop(incoming);
        }
        locked.commit().await?;
        rtk_env::failpoint!("sqlite.move_after_retire").map_err(|_| StoreError::CommitUnknown)?;
        destination.database.write_isolated(Scope::Space(space),move|db| {
            let changed=db.execute("UPDATE space_moves SET phase='active' WHERE space_id=?1 AND source=?2 AND target=?3 AND phase IN ('incoming','active')",params![space.as_bytes(),source,target]).map_err(sqlite_error)?;
            if changed!=1 {return Err(StoreError::Invalid("space move destination is not prepared".into()));}
            Ok(())
        }).await.map_err(|_|StoreError::CommitUnknown)
    }
}

fn copy_space(
    destination: &Connection,
    source_path: &str,
    target: &str,
    space: SpaceId,
) -> StoreResult<()> {
    let previous: Option<(String, String)> = destination
        .query_row(
            "SELECT phase,source FROM space_moves WHERE space_id=?1",
            [space.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    if let Some((phase, source)) = previous {
        if phase != "incoming" || source != source_path {
            return Err(StoreError::Fenced);
        }
    } else {
        let occupied: bool = destination
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sequencer WHERE space_id=?1)",
                [space.as_bytes()],
                |r| r.get(0),
            )
            .map_err(sqlite_error)?;
        if occupied {
            return Err(StoreError::Fenced);
        }
    }
    destination
        .execute(
            "INSERT INTO space_moves VALUES(?1,?2,?3,'incoming') ON CONFLICT DO NOTHING",
            params![space.as_bytes(), source_path, target],
        )
        .map_err(sqlite_error)?;
    // The source's writer transaction is held throughout this read and destination commit.
    let source =
        Connection::open_with_flags(source_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sqlite_error)?;
    for table in [
        "sequencer",
        "space_log",
        "queue_pointers",
        "cursors",
        "receipts",
        "claims",
        "ledger_slices",
        "registers",
        "sequenced_dedup",
        "label_history",
        "exposure_marks",
        "journal_progress",
        "journal_state",
    ] {
        let journal = matches!(table, "journal_progress" | "journal_state");
        let immutable = matches!(table, "label_history" | "exposure_marks");
        let column = if journal { "scope" } else { "space_id" };
        let key = if journal {
            encode_scope(Scope::Space(space))?
        } else {
            space.as_bytes().to_vec()
        };
        if !immutable {
            destination
                .execute(&format!("DELETE FROM {table} WHERE {column}=?1"), [&key])
                .map_err(sqlite_error)?;
        }
        let mut query = source
            .prepare(&format!("SELECT * FROM {table} WHERE {column}=?1"))
            .map_err(sqlite_error)?;
        let columns = query.column_count();
        let rows = query
            .query_map([&key], |r| {
                (0..columns)
                    .map(|i| r.get::<_, rusqlite::types::Value>(i))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(sqlite_error)?;
        let placeholders = std::iter::repeat_n("?", columns)
            .collect::<Vec<_>>()
            .join(",");
        let mut count = 0;
        for row in rows {
            let values = row.map_err(sqlite_error)?;
            count += 1;
            if immutable {
                let prior: Option<(rusqlite::types::Value, rusqlite::types::Value)> = destination
                    .query_row(
                        &format!("SELECT value,position FROM {table} WHERE space_id=?1 AND key=?2"),
                        rusqlite::params_from_iter(&values[..2]),
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                if let Some((value, position)) = prior {
                    if value != values[2] || position != values[3] {
                        return Err(StoreError::Invalid(
                            "label history differs during shard move".into(),
                        ));
                    }
                    continue;
                }
            }
            destination
                .execute(
                    &format!("INSERT INTO {table} VALUES({placeholders})"),
                    rusqlite::params_from_iter(values),
                )
                .map_err(sqlite_error)?;
        }
        if immutable {
            let copied: i64 = destination
                .query_row(
                    &format!("SELECT count(*) FROM {table} WHERE space_id=?1"),
                    [&key],
                    |r| r.get(0),
                )
                .map_err(sqlite_error)?;
            if copied != count {
                return Err(StoreError::Invalid(
                    "destination has additional label history".into(),
                ));
            }
        }
    }
    let (refusal, local_only): (Option<String>, bool) = source
        .query_row(
            "SELECT refusal,local_only FROM restore_gate WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sqlite_error)?;
    if refusal.is_some() {
        destination.execute("UPDATE restore_gate SET refusal=?1,local_only=?2 WHERE id=1 AND (refusal IS NULL OR (local_only=1 AND ?2=0))", params![refusal,local_only]).map_err(sqlite_error)?;
    }
    Ok(())
}
