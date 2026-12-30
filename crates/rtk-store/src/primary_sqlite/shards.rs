//! Space routing and fenced, resumable movement to a dedicated SQLite database (§15.2).
use super::*;
use crate::{RestoreDecision, RestoreStore};
use std::future::Future;

/// Stable initial shard order is deployment configuration. Per-space moves are durable in
/// the source database; route again after `fenced` instead of retaining a stale shard handle.
/// Each initial shard records its index and the total count, independently of its path.
/// Legacy path-based layouts must be opened once at their original paths before relocation.
#[derive(Clone)]
pub struct SqliteShardRouter {
    initial: Arc<Vec<SqlitePrimaryStore>>,
    layout_checked: Arc<tokio::sync::OnceCell<()>>,
    opened: Arc<tokio::sync::Mutex<BTreeMap<PathBuf, SqlitePrimaryStore>>>,
    placements: Arc<BTreeMap<SpaceId, SpacePlacement>>,
    /// Where each space was last found. A space that another process moved since answers
    /// `fenced` at its old shard, which discards the entry.
    routes: Arc<Mutex<BTreeMap<SpaceId, SqlitePrimaryStore>>>,
}

/// An operator's choice for one space (§15.2).
#[derive(Clone)]
pub struct SpacePlacement {
    /// The database the space moves to, when it is not already there.
    pub database: Option<SqlitePrimaryStore>,
    /// Its share of its shard's writer, relative to the other spaces' 1.
    pub weight: std::num::NonZeroU16,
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
            placements: Arc::default(),
            routes: Arc::default(),
        })
    }
    /// Keep live object-journal hints on the deployment shard so that
    /// relocating a space cannot lose its pending position.
    pub fn object_journal_index(&self) -> Arc<dyn crate::ObjectJournalIndex> {
        Arc::new(self.initial[0].clone())
    }

    /// Apply `placements` as each space's sequencer lease is acquired: the lease is what fences
    /// every other writer while its state moves.
    pub fn with_placements(
        mut self,
        placements: BTreeMap<SpaceId, SpacePlacement>,
    ) -> StoreResult<Self> {
        let mut opened = BTreeMap::new();
        for shard in self
            .initial
            .iter()
            .chain(placements.values().filter_map(|p| p.database.as_ref()))
        {
            // One handle per database: its writer queue and weights are shared by its clones.
            opened
                .entry(shard.file_path()?.to_owned())
                .or_insert_with(|| shard.clone());
        }
        self.opened = Arc::new(tokio::sync::Mutex::new(opened));
        self.placements = Arc::new(placements);
        Ok(self)
    }
    /// Run `op` at the shard that holds `space`.
    async fn routed<T, F, Fut>(&self, space: SpaceId, op: F) -> StoreResult<T>
    where
        F: Fn(SqlitePrimaryStore) -> Fut,
        Fut: Future<Output = StoreResult<T>>,
    {
        let routes = || self.routes.lock().unwrap_or_else(|e| e.into_inner());
        let known = routes().get(&space).cloned();
        if let Some(shard) = known {
            match op(shard).await {
                Err(StoreError::Fenced) => routes().remove(&space),
                result => return result,
            };
        }
        let shard = self.route(space).await?;
        routes().insert(space, shard.clone());
        op(shard).await
    }
    /// Run `op` at the shard that holds `scope`; only spaces are ever moved.
    async fn at<T, F, Fut>(&self, scope: Scope, op: F) -> StoreResult<T>
    where
        F: Fn(SqlitePrimaryStore) -> Fut,
        Fut: Future<Output = StoreResult<T>>,
    {
        match scope {
            Scope::Space(space) => self.routed(space, op).await,
            _ => {
                self.check_layout().await?;
                op(self.initial[0].clone()).await
            }
        }
    }
    /// Finish an interrupted move, or start the one the operator asked for, under `lease`.
    async fn place(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<()> {
        let mut shard = self.route(space).await?;
        let placement = self.placements.get(&space);
        let destination = match shard.unfinished_move(space).await? {
            Some(path) => Some(self.open_shard(path).await?),
            None => match placement.and_then(|p| p.database.as_ref()) {
                Some(database) if database.file_path()? != shard.file_path()? => {
                    Some(self.open_shard(database.file_path()?.to_owned()).await?)
                }
                _ => None,
            },
        };
        if let Some(destination) = destination {
            shard.move_space_to(&destination, space, lease).await?;
            self.routes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(space, destination.clone());
            shard = destination;
        }
        if let Some(placement) = placement {
            shard.set_weight(space, placement.weight)?;
        }
        Ok(())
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
                let legacy_fingerprint = rtk_crypto::sha256(&encoded);
                let count = self.initial.len() as u64;
                for (index, shard) in self.initial.iter().enumerate() {
                    let encoded = rtk_codec::to_vec(&(index as u64, count))
                        .map_err(|e| StoreError::Invalid(e.to_string()))?;
                    let fingerprint = rtk_crypto::sha256(&encoded);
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
                            if recorded == legacy_fingerprint {
                                db.execute("UPDATE shard_layout SET fingerprint=?1 WHERE id=1", [fingerprint])
                                    .map_err(sqlite_error)?;
                            } else if recorded != fingerprint {
                                return Err(StoreError::Invalid(
                                    "configured SQLite shard count or order changed (legacy layouts require their original paths for upgrade)".into(),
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
            let source = shard;
            shard = self.open_shard(path).await?;
            let phase = shard
                .database
                .read(move |db| {
                    db.query_row(
                        "SELECT phase FROM space_moves WHERE space_id=?1",
                        [space.as_bytes()],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()
                    .map_err(sqlite_error)?
                    .ok_or_else(|| {
                        StoreError::Invalid(
                            "relocation destination has lost its space state".into(),
                        )
                    })
                })
                .await?;
            if phase == "incoming" {
                // The process stopped between retiring the source and activating this copy.
                // The space has no active writer until the move is finished, which a retired
                // source permits without its old lease.
                source
                    .move_space_to(
                        &shard,
                        space,
                        SequencerLease::new(Generation(0), BrokerId::from_bytes([0; 32])),
                    )
                    .await?;
            }
        }
    }
    async fn open_shard(&self, path: PathBuf) -> StoreResult<SqlitePrimaryStore> {
        let mut opened = self.opened.lock().await;
        if let Some(shard) = opened.get(&path) {
            return Ok(shard.clone());
        }
        let location = path.clone();
        let shard = tokio::task::spawn_blocking(move || {
            SqlitePrimaryStore::check_layout(&location)?;
            let database = Database::open_existing(&location, migrate)?;
            Ok::<_, StoreError>(SqlitePrimaryStore {
                database,
                reservations: Reservations::File(location.clone()),
                path: Some(location),
                weights: Arc::default(),
            })
        })
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))??;
        opened.insert(path, shard.clone());
        Ok(shard)
    }
    // Write the decision BEFORE reading outgoing moves. A later move copies the decision
    // under the source lock; an earlier move is traversed here, including prepared copies.
    async fn shards(
        &self,
        decision: Option<&RestoreDecision>,
    ) -> StoreResult<Vec<SqlitePrimaryStore>> {
        self.check_layout().await?;
        let mut pending = self.initial.as_ref().clone();
        let mut seen = std::collections::BTreeSet::new();
        let mut shards = Vec::new();
        while let Some(shard) = pending.pop() {
            if !seen.insert(shard.file_path()?.to_owned()) {
                continue;
            }
            if let Some(decision) = decision {
                shard.set_restore_decision(decision).await?;
            }
            let paths = shard
                .database
                .read(|db| {
                    let mut query = db
                        .prepare("SELECT DISTINCT target FROM space_moves")
                        .map_err(sqlite_error)?;
                    query
                        .query_map([], |r| r.get::<_, String>(0))
                        .map_err(sqlite_error)?
                        .map(|r| r.map(PathBuf::from).map_err(sqlite_error))
                        .collect::<StoreResult<Vec<_>>>()
                })
                .await?;
            for path in paths {
                if !seen.contains(&path) {
                    pending.push(self.open_shard(path).await?);
                }
            }
            shards.push(shard);
        }
        Ok(shards)
    }
    /// Mark every surviving claim copy, including a prepared destination interrupted mid-move.
    pub async fn mark_evidence_gaps(
        &self,
        space: SpaceId,
        since: rtk_types::Timestamp,
    ) -> StoreResult<Vec<crate::EvidenceGap>> {
        let mut gaps = BTreeMap::new();
        for shard in self.shards(None).await? {
            if shard
                .claims_since(since)
                .await?
                .iter()
                .any(|(s, _)| *s == space)
            {
                for gap in crate::mark_evidence_gaps(&shard, space, since).await? {
                    gaps.insert(gap.request_id, gap);
                }
            }
        }
        Ok(gaps.into_values().collect())
    }
}
impl PrimaryStore for SqliteShardRouter {
    type Txn = SqliteSequencedTxn;
    async fn claims_since(
        &self,
        since: rtk_types::Timestamp,
    ) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        let mut claims = Vec::new();
        for shard in self.shards(None).await? {
            claims.extend(shard.claims_since(since).await?);
        }
        claims.sort_by_key(|(space, c)| (*space, c.request, c.generation));
        claims.dedup();
        Ok(claims)
    }
    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        self.routed(
            space,
            |shard| async move { shard.ensure_space(space).await },
        )
        .await
    }
    async fn generation(&self, space: SpaceId) -> StoreResult<Generation> {
        self.routed(space, |shard| async move { shard.generation(space).await })
            .await
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.routed(space, |shard| async move {
            shard.advance_generation(space, generation, holder).await
        })
        .await?;
        self.place(space, SequencerLease::new(generation, holder))
            .await
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.routed(space, |shard| async move {
            shard.read_space_from(space, from, max).await
        })
        .await
    }
    async fn read_register(&self, space: SpaceId, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        self.routed(space, |shard| async move {
            shard.read_register(space, key).await
        })
        .await
    }
    async fn read_cursor(&self, space: SpaceId, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        self.route(space).await?.read_cursor(space, recipient).await
    }
    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let root = &self.initial[0];
        self.routed(space, |shard| async move {
            let mut tx = shard.sequenced(space, lease).await?;
            // All non-space scopes live on the first shard, even after a move.
            // Routers only admit file-backed shards, so this uses a WAL reader.
            if shard.path != root.path {
                tx.principal_store = Some(root.database.clone());
            }
            Ok(tx)
        })
        .await
    }
}
impl JournalApplier for SqliteShardRouter {
    async fn begin_gap_mark(
        &self,
        space: SpaceId,
        key: DedupKey,
    ) -> StoreResult<(Self::ApplyTxn, Option<Vec<u8>>)> {
        self.route(space)
            .await?
            .begin_mark(space, key, &self.initial[0])
            .await
    }
    type ApplyTxn = <SqlitePrimaryStore as JournalApplier>::ApplyTxn;
    async fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        self.at(scope, |shard| async move {
            shard.begin_apply(kind, scope, lease).await
        })
        .await
    }
    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        self.at(Scope::Deployment, |shard| async move {
            shard.revocations(after, limit).await
        })
        .await
    }
    async fn applied_head(&self, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
        self.at(scope, |shard| async move {
            shard.applied_head(kind, scope).await
        })
        .await
    }
    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        self.at(
            scope,
            |shard| async move { shard.state(kind, scope, key).await },
        )
        .await
    }
    async fn states(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        self.at(scope, |shard| async move {
            shard.states(kind, scope, keys).await
        })
        .await
    }
    async fn contains_either(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: [DedupKey; 2],
    ) -> StoreResult<bool> {
        self.at(scope, |shard| async move {
            shard.contains_either(kind, scope, keys).await
        })
        .await
    }
}
impl RestoreStore for SqliteShardRouter {
    async fn set_restore_decision(&self, decision: &RestoreDecision) -> StoreResult<()> {
        self.shards(Some(decision)).await.map(|_| ())
    }
    async fn restore_refusal(&self) -> StoreResult<Option<rtk_types::Outcome>> {
        let mut refusal = None;
        for shard in self.shards(None).await? {
            if let Some(outcome) = shard.restore_refusal().await? {
                if outcome == rtk_types::Outcome::JournalUnavailable {
                    return Ok(Some(outcome));
                }
                refusal = Some(outcome);
            }
        }
        Ok(refusal)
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
        let own = self.file_path()?.to_owned();
        self.database
            .read(move |db| {
                let moved: Option<(String, String)> = db
                    .query_row(
                        "SELECT source,target FROM space_moves WHERE space_id=?1 AND phase='retired'",
                        [space.as_bytes()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                let Some((source, target)) = moved else {
                    return Ok(None);
                };
                own_path(space, &own, &source, &target)?;
                Ok(Some(PathBuf::from(target)))
            })
            .await
    }
    /// The database an interrupted move was copying `space` to. The space is still active here.
    async fn unfinished_move(&self, space: SpaceId) -> StoreResult<Option<PathBuf>> {
        let own = self.file_path()?.to_owned();
        self.database
            .read(move |db| {
                let moving: Option<(String, String)> = db
                    .query_row(
                        "SELECT source,target FROM space_moves WHERE space_id=?1 AND phase='active'",
                        [space.as_bytes()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                match moving {
                    Some((source, target)) if Path::new(&target) != own => {
                        own_path(space, &own, &source, &target)?;
                        Ok(Some(PathBuf::from(target)))
                    }
                    _ => Ok(None),
                }
            })
            .await
    }
    /// Copy all owned space state under the source fence, retire the source, then activate the
    /// destination. A crash leaves at most one active writer. Retry this same operation after
    /// interruption; an incoming destination is never usable as a partial primary.
    /// The destination must not already own this space. Retirement deletes mutable source
    /// state; only its routing tombstone and immutable label records remain. Activation waits
    /// for source WAL cleanup. A retired move can be resumed without its original lease.
    /// An interrupted move MUST be resumed, not abandoned: an incoming copy can still contain
    /// ciphertext burned later on the active source. It remains a retention obligation until
    /// resumption re-copies current source state and completes cutover. There is no abort API;
    /// do not report burn cleanup complete while such an incoming copy remains outstanding.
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
        let from = source.clone();
        let to = target.clone();
        self.database.write_isolated(Scope::Space(space), move |db| {
            let prior: Option<(String,String)> = db.query_row("SELECT phase,target FROM space_moves WHERE space_id=?1", [space.as_bytes()], |r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sqlite_error)?;
            if let Some((phase,target)) = prior {
                if phase == "retired" && target == to { return Ok(()); }
                if phase != "active" || (target != from && target != to) { return Err(StoreError::Fenced); }
            }
            check_fence(db,space,lease)?;
            db.execute("INSERT INTO space_moves VALUES(?1,?2,?3,'active') ON CONFLICT(space_id) DO UPDATE SET source=excluded.source,target=excluded.target", params![space.as_bytes(),from,to]).map_err(sqlite_error)?;
            Ok(())
        }).await?;
        // A fixed database lock order also covers concurrent moves in opposite directions.
        let source_lock = || {
            let target_for_check = target.clone();
            let reservations = self.reservations.clone();
            self.database.isolated_session(Scope::Space(space), move |db| {
                reservations.check(Scope::Space(space))?;
                let prior: Option<(String, String)> = db.query_row("SELECT phase,target FROM space_moves WHERE space_id=?1", [space.as_bytes()], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(sqlite_error)?;
                if matches!(prior, Some((ref phase, ref recorded)) if phase == "retired" && recorded == &target_for_check) {
                    return Ok(());
                }
                check_lease(db, space, lease)
            })
        };
        let target_lock = || {
            let reservations = destination.reservations.clone();
            destination
                .database
                .isolated_session(Scope::Space(space), move |_| {
                    reservations.check(Scope::Space(space))?;
                    reservations.check_restore_change()
                })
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
            locked.call(move |db| {
                db.execute("INSERT INTO space_moves VALUES(?1,?2,?3,'retired') ON CONFLICT(space_id) DO UPDATE SET source=excluded.source,target=excluded.target,phase='retired'", params![space.as_bytes(), from, to]).map_err(sqlite_error)?;
                purge_moved_space(db, space)?;
                Ok(())
            }).await?;
        } else {
            drop(incoming);
        }
        locked.commit().await?;
        self.database.checkpoint().await?;
        rtk_env::failpoint!("sqlite.move_after_retire").map_err(|_| StoreError::CommitUnknown)?;
        destination.database.write_isolated(Scope::Space(space),move|db| {
            let changed=db.execute("UPDATE space_moves SET phase='active' WHERE space_id=?1 AND source=?2 AND target=?3 AND phase IN ('incoming','active')",params![space.as_bytes(),source,target]).map_err(sqlite_error)?;
            if changed!=1 {return Err(StoreError::Invalid("space move destination is not prepared".into()));}
            Ok(())
        }).await
    }
}

/// Refuse to follow a move out of a copied database. A route is an absolute path, so in a copy of
/// the databases it leads out of the copy, into the ones it was made from.
fn own_path(space: SpaceId, own: &Path, source: &str, target: &str) -> StoreResult<()> {
    if Path::new(source) == own {
        return Ok(());
    }
    Err(StoreError::Invalid(format!(
        "{space} was moved to {target} while this database was {source}: databases with moved \
         spaces are restored to their own paths"
    )))
}

fn purge_moved_space(db: &Connection, space: SpaceId) -> StoreResult<()> {
    for table in [
        "space_log",
        "queue_pointers",
        "cursors",
        "receipts",
        "claims",
        "ledger_slices",
        "registers",
        "sequenced_dedup",
        "sequencer",
    ] {
        db.execute(
            &format!("DELETE FROM {table} WHERE space_id=?1"),
            [space.as_bytes()],
        )
        .map_err(sqlite_error)?;
    }
    let scope = encode_scope(Scope::Space(space))?;
    for table in ["journal_progress", "journal_state"] {
        db.execute(&format!("DELETE FROM {table} WHERE scope=?1"), [&scope])
            .map_err(sqlite_error)?;
    }
    Ok(())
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
