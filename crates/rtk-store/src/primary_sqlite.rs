//! SQLite primary: fenced transactions on the shard writer; concurrent WAL cursor reads.

use crate::sqlite::{Database, Session, error as sqlite_error};
use crate::{
    ApplyTxn, EntryHash, JournalApplier, JournalHead, JournalKind, PrimaryStore, SeqClaim,
    SequencedItem, SequencedTxn, SequencerLease, StateTable, StoreError, StoreResult, encode_scope,
    i64_u64, u64_i64,
};
use rtk_proto::{BrokerId, DedupKey, JournalEntry, Scope};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
mod reservation;
use reservation::{Reservation, Reservations, admitted};
mod shards;
pub use shards::{SpacePlacement, SqliteShardRouter};
use std::sync::{Arc, Mutex};

/// One shard. Clone shares its bounded writer and WAL reader pool.
#[derive(Clone)]
pub struct SqlitePrimaryStore {
    database: Database,
    path: Option<PathBuf>,
    reservations: Reservations,
    weights: Arc<Mutex<BTreeMap<SpaceId, u16>>>,
}
impl SqlitePrimaryStore {
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::check_layout(path.as_ref())?;
        Self::new(Some(path.as_ref()))
    }

    /// Check before WAL setup, or before consuming a server backup. A missing
    /// database can be created on first start or rebuilt from journals.
    pub fn check_layout(path: &Path) -> StoreResult<()> {
        if !path
            .try_exists()
            .map_err(|e| StoreError::Backend(e.to_string()))?
        {
            return Ok(());
        }
        let mut db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(sqlite_error)?;
        let tx = db.transaction().map_err(sqlite_error)?;
        has_layout(&tx)?;
        Ok(())
    }
    pub fn in_memory() -> StoreResult<Self> {
        Self::new(None)
    }
    fn new(path: Option<&Path>) -> StoreResult<Self> {
        let database = Database::open(path, migrate)?;
        Self::from_database(path, database)
    }

    /// §5.1. Open under the embedded broker's exclusive lock. The flag means that the
    /// separately retained record is newer. Declare a restore before using the store.
    pub fn open_observed(path: &Path, record: &Path) -> StoreResult<(Self, bool)> {
        Self::check_layout(path)?;
        let (database, older) = Database::open_observed(path, migrate, record)?;
        Ok((Self::from_database(Some(path), database)?, older))
    }

    fn from_database(path: Option<&Path>, database: Database) -> StoreResult<Self> {
        let path = path
            .map(rtk_crypto::private_fs::canonical)
            .transpose()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Self {
            database,
            reservations: match &path {
                Some(path) => Reservations::File(path.clone()),
                None => Reservations::Memory(Arc::default()),
            },
            path,
            weights: Arc::default(),
        })
    }
    /// Sets a space's relative service weight. Idle queues are removed after draining.
    pub fn set_weight(&self, space: SpaceId, weight: std::num::NonZeroU16) -> StoreResult<()> {
        let mut weights = self
            .weights
            .lock()
            .map_err(|_| StoreError::Backend("SQLite primary unavailable".into()))?;
        if weight.get() == 1 {
            weights.remove(&space);
        } else {
            weights.insert(space, weight.get());
        }
        Ok(())
    }
}
fn cursor(
    db: &rusqlite::Connection,
    space: SpaceId,
    recipient: DeviceId,
) -> StoreResult<Option<Seq>> {
    let v: Option<i64> = db
        .query_row(
            "SELECT cursor FROM cursors WHERE space_id=?1 AND recipient=?2",
            params![space.as_bytes(), recipient.as_bytes()],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_error)?;
    v.map(|v| i64_u64(v, "cursor").map(Seq)).transpose()
}

impl PrimaryStore for SqlitePrimaryStore {
    type Txn = SqliteSequencedTxn;
    async fn claims_since(
        &self,
        since: rtk_types::Timestamp,
    ) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        self.database
            .read(move |db| {
                let mut q = db
                    .prepare("SELECT space_id,key,generation,value FROM claims WHERE NOT EXISTS(SELECT 1 FROM space_moves WHERE space_moves.space_id=claims.space_id AND phase='retired')")
                    .map_err(sqlite_error)?;
                let rows = q
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                        ))
                    })
                    .map_err(sqlite_error)?;
                let mut claims = Vec::new();
                for row in rows {
                    let (space, request, generation, value) = row.map_err(sqlite_error)?;
                    let space = SpaceId::from_bytes(
                        space
                            .try_into()
                            .map_err(|_| StoreError::Invalid("space ID length".into()))?,
                    );
                    let request = RequestId::from_bytes(
                        request
                            .try_into()
                            .map_err(|_| StoreError::Invalid("request ID length".into()))?,
                    );
                    let claim = SeqClaim::from_record(
                        request,
                        Generation(i64_u64(generation, "claim generation")?),
                        &value,
                    )?;
                    if claim.closed_at.is_none_or(|t| t >= since) {
                        claims.push((space, claim));
                    }
                }
                Ok(claims)
            })
            .await
    }
    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        self.database
            .write(Scope::Space(space), move |db| {
                check_active_space(db, space)?;
                db.execute(
                    "INSERT INTO sequencer VALUES (?1,0,?2,1) ON CONFLICT DO NOTHING",
                    params![space.as_bytes(), [0u8; 32]],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn generation(&self, space: SpaceId) -> StoreResult<Generation> {
        self.database
            .read(move |db| {
                check_active_space(db, space)?;
                let generation = db
                    .query_row(
                        "SELECT generation FROM sequencer WHERE space_id=?1",
                        [space.as_bytes()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                generation.map_or(Ok(Generation(0)), |found| {
                    i64_u64(found, "generation").map(Generation)
                })
            })
            .await
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        admitted(|| {
            let reservations = self.reservations.clone();
            self.database.write(Scope::Space(space), move |db| {
                reservations.check(Scope::Space(space))?;
                check_active_space(db, space)?;
                let current: Option<(i64, Vec<u8>)> = db.query_row(
                    "SELECT generation,holder_id FROM sequencer WHERE space_id=?1",
                    [space.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                ).optional().map_err(sqlite_error)?;
            let blocked: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM registers WHERE space_id=?1 AND (key=?2 OR (key=?3 AND value<>?4)))",
                params![space.as_bytes(), crate::pending_transfer().0, crate::designated_broker().0, holder.as_bytes()],
                |row| row.get(0),
            ).map_err(sqlite_error)?;
            if blocked { return Err(StoreError::Fenced); }
                if let Some((old, owner)) = current {
                    let old = Generation(i64_u64(old, "generation")?);
                    if generation < old || (generation == old && owner != holder.as_bytes()) {
                        return Err(StoreError::Fenced);
                    }
                }
                db.execute(
                    "INSERT INTO sequencer VALUES (?1,?2,?3,1) ON CONFLICT(space_id) DO UPDATE SET generation=excluded.generation,holder_id=excluded.holder_id WHERE sequencer.generation < excluded.generation",
                    params![space.as_bytes(), u64_i64(generation.0, "generation")?, holder.as_bytes()],
                ).map_err(sqlite_error)?;
                Ok(())
            })
        }).await
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.database.read(move |db| {
            check_active_space(db,space)?;
            let mut query = db.prepare("SELECT seq,generation,dedup_key,ciphertext FROM space_log WHERE space_id=?1 AND seq>=?2 AND burned=0 ORDER BY seq LIMIT ?3").map_err(sqlite_error)?;
            let rows = query.query_map(params![space.as_bytes(), u64_i64(from.0,"sequence")?, i64::try_from(max).unwrap_or(i64::MAX)], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(sqlite_error)?;
            rows.map(|r| { let (seq,generation,key,ciphertext)=r.map_err(sqlite_error)?; Ok(SequencedItem { space, seq:Seq(i64_u64(seq,"sequence")?),generation:Generation(i64_u64(generation,"generation")?),dedup_key:DedupKey(key.try_into().map_err(|_| StoreError::Invalid("dedup key length".into()))?),ciphertext }) }).collect()
        }).await
    }
    async fn read_register(&self, space: SpaceId, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        self.database
            .read(move |db| {
                check_active_space(db, space)?;
                db.query_row(
                    "SELECT value FROM registers WHERE space_id=?1 AND key=?2",
                    params![space.as_bytes(), key.0],
                    |row| row.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn read_cursor(&self, space: SpaceId, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        self.database
            .read(move |db| {
                check_active_space(db, space)?;
                cursor(db, space, recipient)
            })
            .await
    }
    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let weight = *self
            .weights
            .lock()
            .map_err(|_| StoreError::Backend("SQLite primary unavailable".into()))?
            .get(&space)
            .unwrap_or(&1);
        let session = admitted(|| {
            let reservations = self.reservations.clone();
            self.database
                .session(Scope::Space(space), weight, move |db| {
                    reservations.check(Scope::Space(space))?;
                    check_fence(db, space, lease)?;
                    let pending: bool = db
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM registers WHERE space_id=?1 AND key=?2)",
                            params![space.as_bytes(), crate::pending_transfer().0],
                            |row| row.get(0),
                        )
                        .map_err(sqlite_error)?;
                    if pending {
                        return Err(StoreError::Fenced);
                    }
                    check_restore(db, false)
                })
        })
        .await?;
        Ok(SqliteSequencedTxn {
            principal_store: None,
            session,
            space,
            lease,
            items: Vec::new(),
        })
    }
}

/// Owns the shard writer's actual transaction until commit or drop.
pub struct SqliteSequencedTxn {
    principal_store: Option<Database>,
    session: Session,
    space: SpaceId,
    lease: SequencerLease,
    items: Vec<SequencedItem>,
}
async fn clear_pointer(
    session: &mut Session,
    space: SpaceId,
    recipient: DeviceId,
    seq: Seq,
) -> StoreResult<()> {
    session
        .call(move |db| {
            db.execute(
                "DELETE FROM queue_pointers WHERE space_id=?1 AND recipient=?2 AND seq=?3",
                params![
                    space.as_bytes(),
                    recipient.as_bytes(),
                    u64_i64(seq.0, "sequence")?
                ],
            )
            .map_err(sqlite_error)?;
            Ok(())
        })
        .await
}

impl SequencedTxn for SqliteSequencedTxn {
    async fn transfer_space(
        mut self,
        holder: BrokerId,
        next: Seq,
        appointment: Vec<u8>,
    ) -> StoreResult<()> {
        let generation = self.lease.generation.next().ok_or(StoreError::Fenced)?;
        if !self.items.is_empty() || self.lease.holder == holder {
            return Err(StoreError::Fenced);
        }
        self.put(
            StateTable::Registers,
            crate::pending_transfer(),
            appointment,
        )
        .await?;
        self.put(
            StateTable::Registers,
            crate::designated_broker(),
            holder.as_bytes().to_vec(),
        )
        .await?;
        let space = self.space;
        self.session.call(move |db| {
            check_restore(db, true)?;
            let changed = db.execute(
                "UPDATE sequencer SET generation=?2, holder_id=?3 WHERE space_id=?1 AND next_seq=?4",
                params![space.as_bytes(), u64_i64(generation.0, "generation")?, holder.as_bytes(), u64_i64(next.0, "sequence")?],
            ).map_err(sqlite_error)?;
            if changed != 1 { return Err(StoreError::Fenced); }
            Ok(())
        }).await?;
        self.lease = SequencerLease::new(generation, holder);
        self.commit().await.map(|_| ())
    }

    async fn journal_values(
        &mut self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let keys = keys.to_vec();
        let read = move |db: &Connection| journal_values(db, kind, scope, &keys);
        if let Scope::Space(space) = scope {
            if space != self.space {
                return Err(StoreError::Fenced);
            }
        } else if let Some(store) = &self.principal_store {
            return self.session.read_from(store, read).await;
        }
        self.session.call(read).await
    }

    async fn delete(&mut self, table: StateTable, key: DedupKey) -> StoreResult<()> {
        let space = self.space;
        self.session
            .call(move |db| {
                db.execute(
                    &format!("DELETE FROM {} WHERE space_id=?1 AND key=?2", table.name()),
                    params![space.as_bytes(), key.0],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn append_ciphertext(
        &mut self,
        key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> StoreResult<SequencedItem> {
        let space = self.space;
        let generation = self.lease.generation;
        let item = self.session.call(move |db| {
            let prior: Option<(i64,i64,Vec<u8>,bool)> = db.query_row("SELECT seq,generation,ciphertext,burned FROM space_log WHERE space_id=?1 AND dedup_key=?2",params![space.as_bytes(),key.0], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(sqlite_error)?;
            if let Some((seq,generation,ciphertext,burned))=prior { if burned {return Err(StoreError::Burned);} return Ok(SequencedItem { space, seq:Seq(i64_u64(seq,"sequence")?),generation:Generation(i64_u64(generation,"generation")?),dedup_key:key,ciphertext }); }
            let seq:i64=db.query_row("SELECT next_seq FROM sequencer WHERE space_id=?1",[space.as_bytes()],|r|r.get(0)).map_err(sqlite_error)?;
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            db.execute("INSERT INTO space_log(space_id,seq,generation,dedup_key,ciphertext) VALUES (?1,?2,?3,?4,?5)",params![space.as_bytes(),seq,u64_i64(generation.0,"generation")?,key.0,ciphertext]).map_err(sqlite_error)?;
            db.execute("UPDATE sequencer SET next_seq=?2 WHERE space_id=?1",params![space.as_bytes(),next]).map_err(sqlite_error)?;
            Ok(SequencedItem { space,seq:Seq(i64_u64(seq,"sequence")?),generation,dedup_key:key,ciphertext })
        }).await?;
        self.items.push(item.clone());
        Ok(item)
    }
    async fn ciphertext(&mut self, seq: Seq) -> StoreResult<Option<Vec<u8>>> {
        read_ciphertext(&mut self.session, self.space, seq).await
    }
    async fn queue_recipients(
        &mut self,
        seq: Seq,
        recipients: Vec<DeviceId>,
        limit: usize,
    ) -> StoreResult<Vec<DeviceId>> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let space = self.space;
        self.session
            .call(move |db| {
                let seq = u64_i64(seq.0, "sequence")?;
                let query = "SELECT (SELECT MAX(seq) FROM space_log WHERE space_id=?1)
                             FROM space_log WHERE space_id=?1 AND seq=?2 AND burned=0";
                let latest: Option<i64> = db
                    .query_row(query, params![space.as_bytes(), seq], |r| r.get(0))
                    .optional()
                    .map_err(sqlite_error)?;
                let Some(latest) = latest else {
                    return Err(StoreError::Invalid(
                        "queue pointer has no ciphertext".into(),
                    ));
                };
                // One pointer per sequence. If the whole unacknowledged range fits,
                // an insert cannot exceed the limit, even during out-of-order replay.
                let sql = "INSERT INTO queue_pointers SELECT ?1,?2,?3
                       FROM (SELECT COALESCE((SELECT cursor FROM cursors
                             WHERE space_id=?1 AND recipient=?2), 0) AS acknowledged)
                       WHERE ?3 > acknowledged AND (?5 - acknowledged <= ?4
                             OR ?4 > (SELECT count(*) FROM queue_pointers
                             WHERE space_id=?1 AND recipient=?2 AND seq>acknowledged))
                       ON CONFLICT DO NOTHING";
                let mut insert = db.prepare(sql).map_err(sqlite_error)?;
                let mut queued = Vec::new();
                for recipient in recipients {
                    if insert
                        .execute(params![
                            space.as_bytes(),
                            recipient.as_bytes(),
                            seq,
                            limit,
                            latest
                        ])
                        .map_err(sqlite_error)?
                        != 0
                    {
                        queued.push(recipient);
                    }
                }
                Ok(queued)
            })
            .await
    }
    async fn set_cursor(&mut self, recipient: DeviceId, cursor: Seq) -> StoreResult<()> {
        let s = self.space;
        self.session.call(move |db| { db.execute("INSERT INTO cursors VALUES (?1,?2,?3) ON CONFLICT(space_id,recipient) DO UPDATE SET cursor=MAX(cursors.cursor,excluded.cursor)",params![s.as_bytes(),recipient.as_bytes(),u64_i64(cursor.0,"cursor")?]).map_err(sqlite_error)?; Ok(()) }).await
    }
    async fn get_cursor(&mut self, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        let s = self.space;
        self.session.call(move |db| cursor(db, s, recipient)).await
    }
    async fn queue(&mut self, recipient: DeviceId) -> StoreResult<Vec<Seq>> {
        let s = self.space;
        self.session.call(move |db| { let mut q=db.prepare("SELECT seq FROM queue_pointers WHERE space_id=?1 AND recipient=?2 ORDER BY seq").map_err(sqlite_error)?; let rows=q.query_map(params![s.as_bytes(),recipient.as_bytes()],|r|r.get::<_,i64>(0)).map_err(sqlite_error)?; rows.map(|r|i64_u64(r.map_err(sqlite_error)?,"sequence").map(Seq)).collect() }).await
    }
    async fn clear_pointer(&mut self, recipient: DeviceId, seq: Seq) -> StoreResult<()> {
        clear_pointer(&mut self.session, self.space, recipient, seq).await
    }
    async fn prune_acknowledged(&mut self, recipient: DeviceId) -> StoreResult<u64> {
        let space = self.space;
        self.session.call(move |db| {
            let removed = db.execute(
                "DELETE FROM queue_pointers WHERE space_id=?1 AND recipient=?2 AND seq <= (SELECT cursor FROM cursors WHERE space_id=?1 AND recipient=?2)",
                params![space.as_bytes(), recipient.as_bytes()],
            ).map_err(sqlite_error)?;
            Ok(removed as u64)
        }).await
    }
    async fn get_claim(&mut self, request: RequestId) -> StoreResult<Option<SeqClaim>> {
        let s = self.space;
        self.session
            .call(move |db| {
                let v: Option<(i64, Vec<u8>)> = db
                    .query_row(
                        "SELECT generation,value FROM claims WHERE space_id=?1 AND key=?2",
                        params![s.as_bytes(), request.as_bytes()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                v.map(|(g, value)| {
                    SeqClaim::from_record(
                        request,
                        Generation(i64_u64(g, "claim generation")?),
                        &value,
                    )
                })
                .transpose()
            })
            .await
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let space = self.space;
        self.session
            .call(move |db| {
                if claim.effect_class != rtk_types::EffectClass::E1 {
                    check_restore(db, true)?;
                }
                write_claim(db, space, &claim)
            })
            .await
    }
    async fn get(&mut self, table: StateTable, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let s = self.space;
        self.session
            .call(move |db| {
                db.query_row(
                    &format!(
                        "SELECT value FROM {} WHERE space_id=?1 AND key=?2",
                        table.name()
                    ),
                    params![s.as_bytes(), key.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn put(&mut self, table: StateTable, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        let s = self.space;
        self.session
            .call(move |db| write_state(db, s, table, key, &value))
            .await
    }
    async fn get_dedup(&mut self, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let s = self.space;
        self.session
            .call(move |db| {
                db.query_row(
                    "SELECT value FROM sequenced_dedup WHERE space_id=?1 AND dedup_key=?2",
                    params![s.as_bytes(), key.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn put_dedup(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<Vec<u8>> {
        let s = self.space;
        self.session
            .call(move |db| {
                db.execute(
                    "INSERT INTO sequenced_dedup(space_id,dedup_key,value) VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
                    params![s.as_bytes(), key.0, value],
                )
                .map_err(sqlite_error)?;
                db.query_row(
                    "SELECT value FROM sequenced_dedup WHERE space_id=?1 AND dedup_key=?2",
                    params![s.as_bytes(), key.0],
                    |r| r.get(0),
                )
                .map_err(sqlite_error)
            })
            .await
    }
    async fn ingest_once(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
        created: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
        retention: crate::DedupRetention,
    ) -> StoreResult<Vec<u8>> {
        let space = self.space;
        self.session.call(move |db| {
            let expiry=retention.expiry(created,now)?;
            db.execute("DELETE FROM sequenced_dedup WHERE space_id=?1 AND dedup_key=?2 AND expires_at<=?3",params![space.as_bytes(),key.0,u64_i64(now.as_millis(),"dedup time")?]).map_err(sqlite_error)?;
            db.execute("INSERT INTO sequenced_dedup(space_id,dedup_key,value,expires_at) VALUES (?1,?2,?3,?4) ON CONFLICT DO NOTHING",params![space.as_bytes(),key.0,value,u64_i64(expiry.as_millis(),"dedup expiry")?]).map_err(sqlite_error)?;
            db.query_row("SELECT value FROM sequenced_dedup WHERE space_id=?1 AND dedup_key=?2",params![space.as_bytes(),key.0],|r|r.get(0)).map_err(sqlite_error)
        }).await
    }
    async fn expire_dedup(&mut self, now: rtk_types::Timestamp) -> StoreResult<u64> {
        let space = self.space;
        self.session
            .call(move |db| {
                let n = db
                    .execute(
                        "DELETE FROM sequenced_dedup WHERE space_id=?1 AND expires_at<=?2",
                        params![space.as_bytes(), u64_i64(now.as_millis(), "dedup time")?],
                    )
                    .map_err(sqlite_error)?;
                Ok(n as u64)
            })
            .await
    }
    async fn commit(mut self) -> StoreResult<Vec<SequencedItem>> {
        let s = self.space;
        let lease = self.lease;
        self.session
            .call(move |db| {
                rtk_env::failpoint!("sequenced.before_commit")
                    .map_err(|_| StoreError::Backend("SQLite primary unavailable".into()))?;
                check_fence(db, s, lease)
            })
            .await?;
        self.session.commit().await?;
        rtk_env::failpoint!("sequenced.after_commit").map_err(|_| StoreError::CommitUnknown)?;
        Ok(self.items)
    }
}
fn check_fence(db: &Connection, space: SpaceId, lease: SequencerLease) -> StoreResult<()> {
    check_active_space(db, space)?;
    check_lease(db, space, lease)
}
fn check_lease(db: &Connection, space: SpaceId, lease: SequencerLease) -> StoreResult<()> {
    let row: Option<(i64, Vec<u8>)> = db
        .query_row(
            "SELECT generation,holder_id FROM sequencer WHERE space_id=?1",
            [space.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    match row {
        Some((g, h))
            if Generation(i64_u64(g, "generation")?) == lease.generation
                && h == lease.holder.as_bytes() =>
        {
            Ok(())
        }
        _ => Err(StoreError::Fenced),
    }
}
/// Transactional derived journal state and progress on the shard writer.
pub struct SqliteApplyTxn {
    // A different shard owns deployment state. Keep its writer until this commit.
    deployment: Option<Session>,
    database: Database,
    lease: Option<SequencerLease>,
    reservations: Reservations,
    reservation: Option<Reservation>,
    changes: u64,
    session: Session,
    kind: JournalKind,
    head: JournalHead,
}
fn journal_values(
    db: &Connection,
    kind: JournalKind,
    scope: Scope,
    keys: &[DedupKey],
) -> StoreResult<Vec<Option<Vec<u8>>>> {
    let scope = encode_scope(scope)?;
    let mut query = db
        .prepare("SELECT value FROM journal_state WHERE kind=?1 AND scope=?2 AND key=?3")
        .map_err(sqlite_error)?;
    keys.iter()
        .map(|key| {
            query
                .query_row(params![kind.name(), scope, key.0], |row| row.get(0))
                .optional()
                .map_err(sqlite_error)
        })
        .collect()
}

async fn apply_session(
    database: &Database,
    scope: Scope,
    lease: Option<SequencerLease>,
) -> StoreResult<Session> {
    database.isolated_session(scope, move |db| {
        if let Scope::Space(space) = scope {
            if lease.is_none() {
                let retired: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM space_moves WHERE space_id=?1 AND phase='retired')",
                    [space.as_bytes()], |r| r.get(0),
                ).map_err(sqlite_error)?;
                if retired {
                    return Err(StoreError::Fenced);
                }
            }
            db.execute(
                "INSERT INTO sequencer VALUES (?1,0,?2,1) ON CONFLICT DO NOTHING",
                params![space.as_bytes(), [0u8; 32]],
            ).map_err(sqlite_error)?;
            if let Some(lease) = lease {
                check_fence(db, space, lease)?;
            }
        }
        if lease.is_some() {
            check_restore(db, true)?;
        }
        Ok(())
    }).await
}

impl SqlitePrimaryStore {
    async fn begin_mark(
        &self,
        space: SpaceId,
        key: DedupKey,
        root: &Self,
    ) -> StoreResult<(SqliteApplyTxn, Option<Vec<u8>>)> {
        let mut tx = self
            .begin_apply(JournalKind::Evidence, Scope::Space(space), None)
            .await?;
        tx.session
            .call(move |db| check_active_space(db, space))
            .await?;
        // The first shard's BEGIN IMMEDIATE serializes all starts, irrespective of
        // state.dir. No other shard is needed while its writer is held.
        if self.path != root.path {
            tx.deployment = Some(apply_session(&root.database, Scope::Deployment, None).await?);
        }
        let session = tx.deployment.as_mut().unwrap_or(&mut tx.session);
        let completed = session
            .call(move |db| {
                journal_values(db, JournalKind::Evidence, Scope::Deployment, &[key])
                    .map(|mut values| values.pop().flatten())
            })
            .await?;
        Ok((tx, completed))
    }
}

impl crate::ObjectJournalIndex for SqlitePrimaryStore {
    fn record(&self, kind: JournalKind, scope: Scope, position: u64) -> crate::ApplyFuture<'_> {
        // The apply transaction released the writer and kept its scope
        // reservation. This independent write touches no fenced domain state.
        Box::pin(self.database.write(scope, move |db| {
            db.execute(
                "INSERT INTO object_pending(kind,scope,position) VALUES (?1,?2,?3)
                 ON CONFLICT(kind,scope) DO UPDATE SET position=max(object_pending.position,excluded.position)",
                params![kind.name(), encode_scope(scope)?, u64_i64(position, "journal position")?],
            ).map_err(sqlite_error)?;
            Ok(())
        }))
    }

    fn page(
        &self,
        kind: JournalKind,
        after: Option<Scope>,
        limit: usize,
    ) -> crate::PendingPage<'_> {
        Box::pin(self.database.read(move |db| {
            let start = after.map(encode_scope).transpose()?.unwrap_or_default();
            let mut statement = db.prepare(
                "SELECT scope,position FROM object_pending WHERE kind=?1 AND scope>?2 ORDER BY scope LIMIT ?3",
            ).map_err(sqlite_error)?;
            let mut rows = statement.query(params![kind.name(), start, i64::try_from(limit).unwrap_or(i64::MAX)]).map_err(sqlite_error)?;
            let mut page = Vec::new();
            while let Some(row) = rows.next().map_err(sqlite_error)? {
                let key: Vec<u8> = row.get(0).map_err(sqlite_error)?;
                let scope = rtk_codec::from_slice(&key).map_err(|e| StoreError::Invalid(e.to_string()))?;
                page.push((scope, i64_u64(row.get(1).map_err(sqlite_error)?, "journal position")?));
            }
            Ok(page)
        }))
    }

    fn acknowledge<'a>(
        &'a self,
        kind: JournalKind,
        applied: &'a [(Scope, u64)],
    ) -> crate::ApplyFuture<'a> {
        let page = applied.to_vec();
        Box::pin(self.database.write(Scope::Deployment, move |db| {
            let mut delete = db
                .prepare("DELETE FROM object_pending WHERE kind=?1 AND scope=?2 AND position<=?3")
                .map_err(sqlite_error)?;
            for (scope, position) in page {
                delete
                    .execute(params![
                        kind.name(),
                        encode_scope(scope)?,
                        u64_i64(position, "journal position")?
                    ])
                    .map_err(sqlite_error)?;
            }
            Ok(())
        }))
    }
}

impl JournalApplier for SqlitePrimaryStore {
    async fn begin_gap_mark(
        &self,
        space: SpaceId,
        key: DedupKey,
    ) -> StoreResult<(Self::ApplyTxn, Option<Vec<u8>>)> {
        self.begin_mark(space, key, self).await
    }
    type ApplyTxn = SqliteApplyTxn;
    async fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        admitted(|| async {
            let mut session = apply_session(&self.database, scope, lease).await?;
            let reservations = self.reservations.clone();
            let (head, changes) = session
                .call(move |db| {
                    reservations.check(scope)?;
                    Ok((applied(db, kind, scope)?, db.total_changes()))
                })
                .await?;
            Ok(SqliteApplyTxn {
                deployment: None,
                session,
                kind,
                head,
                lease,
                changes,
                database: self.database.clone(),
                reservations: self.reservations.clone(),
                reservation: None,
            })
        })
        .await
    }
    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        self.database.read(move |db| {
            let sql = if after.is_some() {
                "SELECT id,scope,position FROM applied_revocations WHERE id > ?1 ORDER BY id LIMIT ?2"
            } else {
                "SELECT id,scope,position FROM applied_revocations ORDER BY id DESC LIMIT 1"
            };
            let mut stmt = db.prepare(sql).map_err(sqlite_error)?;
            let mut rows = match after {
                Some(cursor) => stmt.query(params![u64_i64(cursor, "cursor")?, u64_i64(limit as u64, "limit")?]),
                None => stmt.query([]),
            }.map_err(sqlite_error)?;
            let mut result = Vec::new();
            while let Some(row) = rows.next().map_err(sqlite_error)? {
                let scope: Vec<u8> = row.get(1).map_err(sqlite_error)?;
                result.push((
                    i64_u64(row.get(0).map_err(sqlite_error)?, "cursor")?,
                    rtk_codec::from_slice(&scope).map_err(|e| StoreError::Invalid(e.to_string()))?,
                    i64_u64(row.get(2).map_err(sqlite_error)?, "position")?,
                ));
            }
            Ok(result)
        }).await
    }
    async fn applied_head(&self, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
        self.database
            .read(move |db| {
                if let Scope::Space(space) = scope {
                    check_active_space(db, space)?;
                }
                applied(db, kind, scope)
            })
            .await
    }
    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        self.database
            .read(move |db| {
                if let Scope::Space(space) = scope {
                    check_active_space(db, space)?;
                }
                db.query_row(
                    "SELECT value FROM journal_state WHERE kind=?1 AND scope=?2 AND key=?3",
                    params![kind.name(), encode_scope(scope)?, key.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn states(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let keys = keys.to_vec();
        self.database
            .read(move |db| {
                if let Scope::Space(space) = scope {
                    check_active_space(db, space)?;
                }
                journal_values(db, kind, scope, &keys)
            })
            .await
    }
    async fn contains_either(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: [DedupKey; 2],
    ) -> StoreResult<bool> {
        self.database
            .read(move |db| {
                if let Scope::Space(space) = scope {
                    check_active_space(db, space)?;
                }
                db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM journal_state
                        WHERE kind=?1 AND scope=?2 AND key IN (?3,?4))",
                    params![kind.name(), encode_scope(scope)?, keys[0].0, keys[1].0],
                    |row| row.get(0),
                )
                .map_err(sqlite_error)
            })
            .await
    }
}
async fn read_ciphertext(
    session: &mut Session,
    space: SpaceId,
    seq: Seq,
) -> StoreResult<Option<Vec<u8>>> {
    session
        .call(move |db| {
            let sql = "SELECT ciphertext FROM space_log
                       WHERE space_id=?1 AND seq=?2 AND burned=0";
            db.query_row(
                sql,
                params![space.as_bytes(), u64_i64(seq.0, "sequence")?],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_error)
        })
        .await
}

impl ApplyTxn for SqliteApplyTxn {
    fn staging_directory(&self) -> Option<PathBuf> {
        match &self.reservations {
            Reservations::File(path) => path.parent().map(Path::to_owned),
            Reservations::Memory(_) => Some(std::env::temp_dir()),
        }
    }

    async fn release_writer(&mut self) -> StoreResult<()> {
        let changes = self.changes;
        let scope = self.head.scope;
        let reservations = self.reservations.clone();
        self.reservation = Some(
            self.session
                .call(move |db| {
                    if db.total_changes() != changes {
                        return Err(StoreError::Invalid(
                            "journal validation must be read-only".into(),
                        ));
                    }
                    reservations.reserve(scope)
                })
                .await?,
        );
        // Roll back the read-only session. Hand the fence back only under BEGIN IMMEDIATE.
        self.session.rollback();
        Ok(())
    }

    async fn reacquire_writer(&mut self) -> StoreResult<()> {
        let _held = self
            .reservation
            .take()
            .ok_or_else(|| StoreError::Invalid("no suspended journal transaction".into()))?;
        let head = self.head;
        let kind = self.kind;
        let mut session = apply_session(&self.database, head.scope, self.lease).await?;
        self.changes = session
            .call(move |db| {
                if applied(db, kind, head.scope)? != head {
                    return Err(StoreError::Fenced);
                }
                Ok(db.total_changes())
            })
            .await?;
        self.session = session;
        Ok(())
    }

    async fn apply_sequenced(
        &mut self,
        item: SequencedItem,
        recipients: Vec<DeviceId>,
        acknowledgement: Vec<u8>,
    ) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session.call(move |db| {
            if space_scope(scope)? != item.space { return Err(StoreError::Invalid("message scope mismatch".into())); }
            let space = item.space;
            let prior: Option<(i64, i64, Vec<u8>, bool)> = db.query_row(
                "SELECT seq,generation,ciphertext,burned FROM space_log WHERE space_id=?1 AND dedup_key=?2",
                params![space.as_bytes(), item.dedup_key.0], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))
            ).optional().map_err(sqlite_error)?;
            if let Some((seq, generation, ciphertext, burned)) = prior {
                if seq != u64_i64(item.seq.0,"sequence")? || generation != u64_i64(item.generation.0,"generation")?
                    || (!burned && ciphertext != item.ciphertext) {
                    return Err(StoreError::Invalid("journaled message conflict".into()));
                }
                let saved: Vec<u8> = db.query_row("SELECT value FROM sequenced_dedup WHERE space_id=?1 AND dedup_key=?2",
                    params![space.as_bytes(),item.dedup_key.0], |r|r.get(0)).map_err(sqlite_error)?;
                if saved != acknowledgement { return Err(StoreError::Invalid("acknowledgement conflict".into())); }
                return Ok(());
            }
            let seq = u64_i64(item.seq.0,"sequence")?;
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            db.execute("INSERT INTO space_log(space_id,seq,generation,dedup_key,ciphertext) VALUES (?1,?2,?3,?4,?5)",
                params![space.as_bytes(),seq,u64_i64(item.generation.0,"generation")?,item.dedup_key.0,item.ciphertext]).map_err(sqlite_error)?;
            db.execute("UPDATE sequencer SET next_seq=MAX(next_seq,?2) WHERE space_id=?1",params![space.as_bytes(),next]).map_err(sqlite_error)?;
            db.execute("INSERT INTO sequenced_dedup(space_id,dedup_key,value) VALUES (?1,?2,?3)",params![space.as_bytes(),item.dedup_key.0,acknowledgement]).map_err(sqlite_error)?;
            for recipient in recipients {
                db.execute("INSERT INTO queue_pointers SELECT ?1,?2,?3 WHERE ?3 > COALESCE((SELECT cursor FROM cursors WHERE space_id=?1 AND recipient=?2),0) ON CONFLICT DO NOTHING",
                    params![space.as_bytes(), recipient.as_bytes(), seq]).map_err(sqlite_error)?;
            }
            Ok(())
        }).await
    }

    async fn claims(&mut self) -> StoreResult<Vec<SeqClaim>> {
        let Scope::Space(space) = self.head.scope else {
            return Ok(Vec::new());
        };
        self.session
            .call(move |db| {
                let mut q = db
                    .prepare("SELECT key,generation,value FROM claims WHERE space_id=?1")
                    .map_err(sqlite_error)?;
                let rows = q
                    .query_map([space.as_bytes()], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                        ))
                    })
                    .map_err(sqlite_error)?;
                rows.map(|r| {
                    let (request, generation, value) = r.map_err(sqlite_error)?;
                    let request = RequestId::from_bytes(
                        request
                            .try_into()
                            .map_err(|_| StoreError::Invalid("request ID length".into()))?,
                    );
                    SeqClaim::from_record(
                        request,
                        Generation(i64_u64(generation, "generation")?),
                        &value,
                    )
                })
                .collect()
            })
            .await
    }
    async fn get_sequenced(
        &mut self,
        table: StateTable,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        let scope = self.head.scope;
        self.session
            .call(move |db| {
                let space = space_scope(scope)?;
                db.query_row(
                    &format!(
                        "SELECT value FROM {} WHERE space_id=?1 AND key=?2",
                        table.name()
                    ),
                    params![space.as_bytes(), key.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn put_sequenced(
        &mut self,
        table: StateTable,
        key: DedupKey,
        value: Vec<u8>,
    ) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| write_state(db, space_scope(scope)?, table, key, &value))
            .await
    }
    async fn delete_sequenced(&mut self, table: StateTable, key: DedupKey) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| {
                db.execute(
                    &format!("DELETE FROM {} WHERE space_id=?1 AND key=?2", table.name()),
                    params![space_scope(scope)?.as_bytes(), key.0],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| write_claim(db, space_scope(scope)?, &claim))
            .await
    }
    async fn ciphertext(&mut self, seq: Seq) -> StoreResult<Option<Vec<u8>>> {
        read_ciphertext(&mut self.session, space_scope(self.head.scope)?, seq).await
    }
    async fn replace_ciphertext(&mut self, seq: Seq, item: Vec<u8>) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| {
                db.execute(
                    "UPDATE space_log SET ciphertext=?3 WHERE space_id=?1 AND seq=?2 AND burned=0",
                    params![
                        space_scope(scope)?.as_bytes(),
                        u64_i64(seq.0, "log sequence")?,
                        item
                    ],
                )
                .map(drop)
                .map_err(sqlite_error)
            })
            .await
    }

    async fn clear_pointer(&mut self, recipient: DeviceId, seq: Seq) -> StoreResult<()> {
        clear_pointer(
            &mut self.session,
            space_scope(self.head.scope)?,
            recipient,
            seq,
        )
        .await
    }

    async fn burn_ciphertext(&mut self, seq: Seq) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| {
                let space = space_scope(scope)?;
                let seq = u64_i64(seq.0, "burn sequence")?;
                let next = seq
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Invalid("burn sequence overflow".into()))?;
                db.execute(
                    "UPDATE space_log SET ciphertext=X'',burned=1 WHERE space_id=?1 AND seq=?2",
                    params![space.as_bytes(), seq],
                )
                .map_err(sqlite_error)?;
                db.execute(
                    "DELETE FROM queue_pointers WHERE space_id=?1 AND seq=?2",
                    params![space.as_bytes(), seq],
                )
                .map_err(sqlite_error)?;
                db.execute(
                    "UPDATE sequencer SET next_seq=MAX(next_seq,?2) WHERE space_id=?1",
                    params![space.as_bytes(), next],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }

    fn head(&self) -> JournalHead {
        self.head
    }
    async fn claim(&mut self, request: RequestId) -> StoreResult<Option<SeqClaim>> {
        let Scope::Space(space) = self.head.scope else {
            return Ok(None);
        };
        self.session
            .call(move |db| {
                let row: Option<(i64, Vec<u8>)> = db
                    .query_row(
                        "SELECT generation,value FROM claims WHERE space_id=?1 AND key=?2",
                        params![space.as_bytes(), request.as_bytes()],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                row.map(|(g, v)| {
                    SeqClaim::from_record(request, Generation(i64_u64(g, "generation")?), &v)
                })
                .transpose()
            })
            .await
    }
    async fn get(&mut self, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let scope = self.head.scope;
        let kind = self.kind;
        self.session
            .call(move |db| {
                db.query_row(
                    "SELECT value FROM journal_state WHERE kind=?1 AND scope=?2 AND key=?3",
                    params![kind.name(), encode_scope(scope)?, key.0],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sqlite_error)
            })
            .await
    }
    async fn get_many(&mut self, keys: &[DedupKey]) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let scope = self.head.scope;
        let kind = self.kind;
        let keys = keys.to_vec();
        self.session
            .call(move |db| journal_values(db, kind, scope, &keys))
            .await
    }
    async fn put(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        let scope = self.head.scope;
        let kind = self.kind;
        self.session.call(move |db| { db.execute("INSERT INTO journal_state VALUES (?1,?2,?3,?4) ON CONFLICT(kind,scope,key) DO UPDATE SET value=excluded.value",params![kind.name(),encode_scope(scope)?,key.0,value]).map_err(sqlite_error)?; Ok(()) }).await
    }
    async fn delete(&mut self, key: DedupKey) -> StoreResult<()> {
        let scope = self.head.scope;
        let kind = self.kind;
        self.session
            .call(move |db| {
                db.execute(
                    "DELETE FROM journal_state WHERE kind=?1 AND scope=?2 AND key=?3",
                    params![kind.name(), encode_scope(scope)?, key.0],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn index_revocation(&mut self, position: u64) -> StoreResult<()> {
        let scope = self.head.scope;
        self.session
            .call(move |db| {
                db.execute(
                    "INSERT INTO applied_revocations(scope,position) VALUES (?1,?2)",
                    params![encode_scope(scope)?, u64_i64(position, "position")?],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn record_applied(&mut self, entry: &JournalEntry) -> StoreResult<()> {
        rtk_proto::verify_chain(&self.head, std::slice::from_ref(entry))
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let head = entry.head();
        let kind = self.kind;
        self.session.call(move |db| { db.execute("INSERT INTO journal_progress VALUES (?1,?2,?3,?4,?5) ON CONFLICT(kind,scope) DO UPDATE SET position=excluded.position,generation=excluded.generation,hash=excluded.hash",params![kind.name(),encode_scope(head.scope)?,u64_i64(head.position,"position")?,u64_i64(head.generation.0,"generation")?,head.hash.0]).map_err(sqlite_error)?; Ok(()) }).await?;
        self.head = head;
        Ok(())
    }
    async fn commit(self) -> StoreResult<()> {
        self.session.commit().await
    }
}
fn applied(db: &Connection, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
    let row: Option<(i64, i64, Vec<u8>)> = db
        .query_row(
            "SELECT position,generation,hash FROM journal_progress WHERE kind=?1 AND scope=?2",
            params![kind.name(), encode_scope(scope)?],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    row.map(|(position, generation, hash)| {
        Ok(JournalHead {
            scope,
            position: i64_u64(position, "position")?,
            generation: Generation(i64_u64(generation, "generation")?),
            hash: EntryHash(
                hash.try_into()
                    .map_err(|_| StoreError::Invalid("applied hash length".into()))?,
            ),
        })
    })
    .unwrap_or_else(|| Ok(JournalHead::genesis(scope)))
}

fn has_layout(db: &Connection) -> StoreResult<bool> {
    if db
        .table_exists(None, "rtk_primary_layout")
        .map_err(sqlite_error)?
    {
        let current: bool = db
            .query_row(
                "SELECT count(*)=1 AND min(version)=?1 FROM rtk_primary_layout",
                [crate::PRIMARY_LAYOUT],
                |row| row.get(0),
            )
            .map_err(sqlite_error)?;
        return current
            .then_some(true)
            .ok_or(StoreError::IncompatiblePrimary);
    }
    if db.table_exists(None, "space_log").map_err(sqlite_error)? {
        return Err(StoreError::IncompatiblePrimary);
    }
    Ok(false)
}

fn migrate(connection: &Connection) -> StoreResult<()> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, rusqlite::TransactionBehavior::Immediate)
            .map_err(sqlite_error)?;
    let connection = &transaction;
    if !has_layout(connection)? {
        connection
            .execute_batch("CREATE TABLE rtk_primary_layout(version INTEGER NOT NULL)")
            .map_err(sqlite_error)?;
        connection
            .execute(
                "INSERT INTO rtk_primary_layout VALUES (?1)",
                [crate::PRIMARY_LAYOUT],
            )
            .map_err(sqlite_error)?;
    }
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS shard_layout(id INTEGER PRIMARY KEY CHECK(id=1),fingerprint BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS space_moves(space_id BLOB PRIMARY KEY,source TEXT NOT NULL,target TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase IN ('incoming','retired','active')));
         CREATE TABLE IF NOT EXISTS restore_gate(id INTEGER PRIMARY KEY CHECK(id=1),refusal TEXT CHECK(refusal IN ('journal-unavailable','outcome-unknown: evidence-gap')));
         INSERT INTO restore_gate(id,refusal) VALUES(1,NULL) ON CONFLICT DO NOTHING;
         CREATE TABLE IF NOT EXISTS sequencer(space_id BLOB PRIMARY KEY, generation INTEGER NOT NULL, holder_id BLOB NOT NULL, next_seq INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS space_log(space_id BLOB NOT NULL, seq INTEGER NOT NULL, generation INTEGER NOT NULL, dedup_key BLOB NOT NULL, ciphertext BLOB NOT NULL, burned INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(space_id, seq), UNIQUE(space_id, dedup_key));
         CREATE TABLE IF NOT EXISTS queue_pointers(space_id BLOB NOT NULL, recipient BLOB NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY(space_id, recipient, seq)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS cursors(space_id BLOB NOT NULL, recipient BLOB NOT NULL, cursor INTEGER NOT NULL, PRIMARY KEY(space_id, recipient));
         CREATE TABLE IF NOT EXISTS receipts(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS claims(space_id BLOB NOT NULL, key BLOB NOT NULL, generation INTEGER NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS ledger_slices(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS registers(space_id BLOB NOT NULL, key BLOB NOT NULL, value BLOB NOT NULL, PRIMARY KEY(space_id,key));
         CREATE TABLE IF NOT EXISTS sequenced_dedup(space_id BLOB NOT NULL, dedup_key BLOB NOT NULL, value BLOB NOT NULL, expires_at INTEGER, PRIMARY KEY(space_id,dedup_key));
         CREATE TABLE IF NOT EXISTS object_pending(kind TEXT NOT NULL,scope BLOB NOT NULL,position INTEGER NOT NULL,PRIMARY KEY(kind,scope));
         CREATE TABLE IF NOT EXISTS journal_progress(kind TEXT NOT NULL,scope BLOB NOT NULL,position INTEGER NOT NULL,generation INTEGER NOT NULL,hash BLOB NOT NULL,PRIMARY KEY(kind,scope));
         CREATE TABLE IF NOT EXISTS applied_revocations(id INTEGER PRIMARY KEY, scope BLOB NOT NULL, position INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS journal_state(kind TEXT NOT NULL,scope BLOB NOT NULL,key BLOB NOT NULL,value BLOB NOT NULL,PRIMARY KEY(kind,scope,key));",
    ).map_err(sqlite_error)?;
    let has_local_only: bool = connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('restore_gate') WHERE name='local_only')", [], |r| r.get(0)).map_err(sqlite_error)?;
    if !has_local_only {
        connection.execute_batch("ALTER TABLE restore_gate ADD COLUMN local_only INTEGER NOT NULL DEFAULT 0 CHECK(local_only IN (0,1))").map_err(sqlite_error)?;
    }
    connection.execute("UPDATE restore_gate SET refusal='outcome-unknown: evidence-gap' WHERE local_only=1 AND refusal='journal-unavailable'", []).map_err(sqlite_error)?;
    let has_expiry:bool=connection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('sequenced_dedup') WHERE name='expires_at')",[],|row|row.get(0)).map_err(sqlite_error)?;
    if !has_expiry {
        connection
            .execute_batch("ALTER TABLE sequenced_dedup ADD COLUMN expires_at INTEGER")
            .map_err(sqlite_error)?;
    }
    let has_burned: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('space_log') WHERE name='burned')",
            [],
            |r| r.get(0),
        )
        .map_err(sqlite_error)?;
    if !has_burned {
        connection
            .execute_batch("ALTER TABLE space_log ADD COLUMN burned INTEGER NOT NULL DEFAULT 0")
            .map_err(sqlite_error)?;
    }
    crate::label_records::initialize_sqlite(connection)?;
    transaction.commit().map_err(sqlite_error)
}

fn space_scope(scope: Scope) -> StoreResult<SpaceId> {
    match scope {
        Scope::Space(space) => Ok(space),
        _ => Err(StoreError::Invalid(
            "sequenced state requires a space scope".into(),
        )),
    }
}
fn write_claim(db: &Connection, space: SpaceId, claim: &SeqClaim) -> StoreResult<()> {
    let old: Option<(i64, Vec<u8>)> = db
        .query_row(
            "SELECT generation,value FROM claims WHERE space_id=?1 AND key=?2",
            params![space.as_bytes(), claim.request.as_bytes()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(sqlite_error)?;
    if let Some((g, v)) = old {
        let old = SeqClaim::from_record(claim.request, Generation(i64_u64(g, "generation")?), &v)?;
        if old.generation == claim.generation
            && (old.executor != claim.executor
                || old.executor_key != claim.executor_key
                || old.effect_class != claim.effect_class)
        {
            return Err(StoreError::Fenced);
        }
    }
    let n=db.execute("INSERT INTO claims VALUES (?1,?2,?3,?4) ON CONFLICT(space_id,key) DO UPDATE SET generation=excluded.generation,value=excluded.value WHERE claims.generation<=excluded.generation",params![space.as_bytes(),claim.request.as_bytes(),u64_i64(claim.generation.0,"generation")?,claim.to_record()?]).map_err(sqlite_error)?;
    if n == 0 {
        Err(StoreError::Fenced)
    } else {
        Ok(())
    }
}

impl crate::LabelRecordStore for SqlitePrimaryStore {
    async fn label_records(
        &self,
        space: SpaceId,
        kind: crate::LabelRecordKind,
        from: u64,
        max: usize,
    ) -> StoreResult<Vec<crate::LabelRecord>> {
        self.database.read(move |db| {
            check_active_space(db, space)?;
            let table = StateTable::from(kind).name();
            let mut query = db.prepare(&format!("SELECT position,key,value FROM {table} WHERE space_id=?1 AND position>=?2 ORDER BY position LIMIT ?3")).map_err(sqlite_error)?;
            let rows = query.query_map(params![space.as_bytes(), u64_i64(from,"label position")?, i64::try_from(max).unwrap_or(i64::MAX)], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?))).map_err(sqlite_error)?;
            rows.map(|row| { let (position,key,value)=row.map_err(sqlite_error)?; Ok(crate::LabelRecord { position:i64_u64(position,"label position")?, key:DedupKey(key.try_into().map_err(|_|StoreError::Invalid("label key length".into()))?), value }) }).collect()
        }).await
    }
}

fn write_state(
    db: &Connection,
    space: SpaceId,
    table: StateTable,
    key: DedupKey,
    value: &[u8],
) -> StoreResult<()> {
    let name = table.name();
    if table.append_only() {
        let prior: Option<Vec<u8>> = db
            .query_row(
                &format!("SELECT value FROM {name} WHERE space_id=?1 AND key=?2"),
                params![space.as_bytes(), key.0],
                |r| r.get(0),
            )
            .optional()
            .map_err(sqlite_error)?;
        if let Some(prior) = prior {
            return if prior == value {
                Ok(())
            } else {
                Err(StoreError::Invalid(
                    "append-only label record differs".into(),
                ))
            };
        }
        db.execute(&format!("INSERT INTO {name}(space_id,key,value,position) SELECT ?1,?2,?3,COALESCE(MAX(position),0)+1 FROM {name} WHERE space_id=?1"),params![space.as_bytes(),key.0,value]).map_err(sqlite_error)?;
    } else {
        db.execute(&format!("INSERT INTO {name} VALUES (?1,?2,?3) ON CONFLICT(space_id,key) DO UPDATE SET value=excluded.value"),params![space.as_bytes(),key.0,value]).map_err(sqlite_error)?;
    }
    Ok(())
}

fn check_restore(db: &Connection, effect_or_authority: bool) -> StoreResult<()> {
    let (value, local_only): (Option<String>, bool) = db
        .query_row(
            "SELECT refusal,local_only FROM restore_gate WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(sqlite_error)?;
    match crate::restore_refusal_from_record(value.as_deref())? {
        Some(outcome) if effect_or_authority => Err(StoreError::Refused(outcome)),
        Some(_) if !local_only => Err(StoreError::Unavailable),
        _ => Ok(()),
    }
}
impl crate::RestoreStore for SqlitePrimaryStore {
    async fn set_restore_decision(&self, decision: &crate::RestoreDecision) -> StoreResult<()> {
        let value = decision.refusal().map(|o| o.to_string());
        let local_only = decision.evidence_gap_only();
        admitted(|| {
            let reservations = self.reservations.clone();
            let value = value.clone();
            self.database.write(Scope::Deployment, move |db| {
                reservations.check_restore_change()?;
                db.execute(
                    "UPDATE restore_gate SET refusal=?1,local_only=?2 WHERE id=1",
                    params![value, local_only],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
        })
        .await
    }
    async fn restore_refusal(&self) -> StoreResult<Option<rtk_types::Outcome>> {
        self.database
            .read(|db| {
                let value: Option<String> = db
                    .query_row("SELECT refusal FROM restore_gate WHERE id=1", [], |r| {
                        r.get(0)
                    })
                    .map_err(sqlite_error)?;
                crate::restore_refusal_from_record(value.as_deref())
            })
            .await
    }
}

fn check_active_space(db: &Connection, space: SpaceId) -> StoreResult<()> {
    let inactive: bool = db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM space_moves WHERE space_id=?1 AND phase!='active')",
            [space.as_bytes()],
            |r| r.get(0),
        )
        .map_err(sqlite_error)?;
    if inactive {
        Err(StoreError::Fenced)
    } else {
        Ok(())
    }
}
