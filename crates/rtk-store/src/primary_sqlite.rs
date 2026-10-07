//! SQLite primary: fenced transactions on the shard writer; concurrent WAL cursor reads.

use crate::sqlite::{Database, Session, error as sqlite_error};
use crate::{
    JournalApplier, PrimaryStore, QueuePointer, SeqClaim, SequencedItem, SequencedTxn,
    SequencerLease, StateTable, StoreError, StoreResult, encode_scope, i64_u64, u64_i64,
};
use rtk_proto::{BrokerId, DedupKey, JournalEntry, Scope};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// One shard. Clone shares its bounded writer and WAL reader pool.
#[derive(Clone)]
pub struct SqlitePrimaryStore {
    database: Database,
    weights: Arc<Mutex<BTreeMap<SpaceId, u16>>>,
}
impl SqlitePrimaryStore {
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        Self::new(Some(path.as_ref()))
    }
    pub fn in_memory() -> StoreResult<Self> {
        Self::new(None)
    }
    fn new(path: Option<&Path>) -> StoreResult<Self> {
        Ok(Self {
            database: Database::open(path, migrate)?,
            weights: Arc::default(),
        })
    }
    /// Sets a space's relative service weight. Idle queues are removed after draining.
    pub fn set_weight(&self, space: SpaceId, weight: std::num::NonZeroU16) -> StoreResult<()> {
        let mut weights = self.weights.lock().map_err(|_| StoreError::Unavailable)?;
        if weight.get() == 1 {
            weights.remove(&space);
        } else {
            weights.insert(space, weight.get());
        }
        Ok(())
    }
}
impl PrimaryStore for SqlitePrimaryStore {
    type Txn = SqliteSequencedTxn;
    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        self.database
            .write(Scope::Space(space), move |db| {
                db.execute(
                    "INSERT INTO sequencer VALUES (?1,0,?2,1) ON CONFLICT DO NOTHING",
                    params![space.as_bytes(), [0u8; 32]],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.database.write(Scope::Space(space), move |db| {
            let current: Option<(i64, Vec<u8>)> = db.query_row("SELECT generation,holder_id FROM sequencer WHERE space_id=?1", [space.as_bytes()], |r| Ok((r.get(0)?,r.get(1)?))).optional().map_err(sqlite_error)?;
            if let Some((old, owner)) = current {
                let old = Generation(i64_u64(old, "generation")?);
                if generation < old || (generation == old && owner != holder.as_bytes()) { return Err(StoreError::Fenced); }
            }
            db.execute("INSERT INTO sequencer VALUES (?1,?2,?3,1) ON CONFLICT(space_id) DO UPDATE SET generation=excluded.generation,holder_id=excluded.holder_id WHERE sequencer.generation < excluded.generation", params![space.as_bytes(), u64_i64(generation.0,"generation")?, holder.as_bytes()]).map_err(sqlite_error)?;
            Ok(())
        }).await
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        self.database.read(move |db| {
            let mut query = db.prepare("SELECT seq,generation,dedup_key,ciphertext FROM space_log WHERE space_id=?1 AND seq>=?2 ORDER BY seq LIMIT ?3").map_err(sqlite_error)?;
            let rows = query.query_map(params![space.as_bytes(), u64_i64(from.0,"sequence")?, i64::try_from(max).unwrap_or(i64::MAX)], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(sqlite_error)?;
            rows.map(|r| { let (seq,generation,key,ciphertext)=r.map_err(sqlite_error)?; Ok(SequencedItem { space, seq:Seq(i64_u64(seq,"sequence")?),generation:Generation(i64_u64(generation,"generation")?),dedup_key:DedupKey(key.try_into().map_err(|_| StoreError::Invalid("dedup key length".into()))?),ciphertext }) }).collect()
        }).await
    }
    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let weight = *self
            .weights
            .lock()
            .map_err(|_| StoreError::Unavailable)?
            .get(&space)
            .unwrap_or(&1);
        let session = self
            .database
            .session(Scope::Space(space), weight, move |db| {
                check_fence(db, space, lease)
            })
            .await?;
        Ok(SqliteSequencedTxn {
            session,
            space,
            lease,
            items: Vec::new(),
        })
    }
}

/// Owns the shard writer's actual transaction until commit or drop.
pub struct SqliteSequencedTxn {
    session: Session,
    space: SpaceId,
    lease: SequencerLease,
    items: Vec<SequencedItem>,
}
impl SequencedTxn for SqliteSequencedTxn {
    async fn append_ciphertext(
        &mut self,
        key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> StoreResult<SequencedItem> {
        let space = self.space;
        let generation = self.lease.generation;
        let item = self.session.call(move |db| {
            let prior: Option<(i64,i64,Vec<u8>)> = db.query_row("SELECT seq,generation,ciphertext FROM space_log WHERE space_id=?1 AND dedup_key=?2",params![space.as_bytes(),key.0], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sqlite_error)?;
            if let Some((seq,generation,ciphertext))=prior { return Ok(SequencedItem { space, seq:Seq(i64_u64(seq,"sequence")?),generation:Generation(i64_u64(generation,"generation")?),dedup_key:key,ciphertext }); }
            let seq:i64=db.query_row("SELECT next_seq FROM sequencer WHERE space_id=?1",[space.as_bytes()],|r|r.get(0)).map_err(sqlite_error)?;
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            db.execute("INSERT INTO space_log VALUES (?1,?2,?3,?4,?5)",params![space.as_bytes(),seq,u64_i64(generation.0,"generation")?,key.0,ciphertext]).map_err(sqlite_error)?;
            db.execute("UPDATE sequencer SET next_seq=?2 WHERE space_id=?1",params![space.as_bytes(),next]).map_err(sqlite_error)?;
            Ok(SequencedItem { space,seq:Seq(i64_u64(seq,"sequence")?),generation,dedup_key:key,ciphertext })
        }).await?;
        self.items.push(item.clone());
        Ok(item)
    }
    async fn queue_pointer(&mut self, pointer: QueuePointer) -> StoreResult<()> {
        let s = self.space;
        self.session
            .call(move |db| {
                let exists: bool = db
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM space_log WHERE space_id=?1 AND seq=?2)",
                        params![s.as_bytes(), u64_i64(pointer.seq.0, "sequence")?],
                        |r| r.get(0),
                    )
                    .map_err(sqlite_error)?;
                if !exists {
                    return Err(StoreError::Invalid(
                        "queue pointer has no ciphertext".into(),
                    ));
                }
                db.execute(
                    "INSERT INTO queue_pointers VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
                    params![
                        s.as_bytes(),
                        pointer.recipient.as_bytes(),
                        u64_i64(pointer.seq.0, "sequence")?
                    ],
                )
                .map_err(sqlite_error)?;
                Ok(())
            })
            .await
    }
    async fn set_cursor(&mut self, recipient: DeviceId, cursor: Seq) -> StoreResult<()> {
        let s = self.space;
        self.session.call(move |db| { db.execute("INSERT INTO cursors VALUES (?1,?2,?3) ON CONFLICT(space_id,recipient) DO UPDATE SET cursor=MAX(cursors.cursor,excluded.cursor)",params![s.as_bytes(),recipient.as_bytes(),u64_i64(cursor.0,"cursor")?]).map_err(sqlite_error)?; Ok(()) }).await
    }
    async fn get_cursor(&mut self, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        let s = self.space;
        self.session
            .call(move |db| {
                let v: Option<i64> = db
                    .query_row(
                        "SELECT cursor FROM cursors WHERE space_id=?1 AND recipient=?2",
                        params![s.as_bytes(), recipient.as_bytes()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(sqlite_error)?;
                v.map(|v| i64_u64(v, "cursor").map(Seq)).transpose()
            })
            .await
    }
    async fn queue(&mut self, recipient: DeviceId) -> StoreResult<Vec<Seq>> {
        let s = self.space;
        self.session.call(move |db| { let mut q=db.prepare("SELECT seq FROM queue_pointers WHERE space_id=?1 AND recipient=?2 ORDER BY seq").map_err(sqlite_error)?; let rows=q.query_map(params![s.as_bytes(),recipient.as_bytes()],|r|r.get::<_,i64>(0)).map_err(sqlite_error)?; rows.map(|r|i64_u64(r.map_err(sqlite_error)?,"sequence").map(Seq)).collect() }).await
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
                    Ok(SeqClaim {
                        request,
                        generation: Generation(i64_u64(g, "claim generation")?),
                        value,
                    })
                })
                .transpose()
            })
            .await
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let s = self.space;
        self.session.call(move |db| { let n=db.execute("INSERT INTO claims VALUES (?1,?2,?3,?4) ON CONFLICT(space_id,key) DO UPDATE SET generation=excluded.generation,value=excluded.value WHERE claims.generation <= excluded.generation",params![s.as_bytes(),claim.request.as_bytes(),u64_i64(claim.generation.0,"claim generation")?,claim.value]).map_err(sqlite_error)?; if n==0 { Err(StoreError::Fenced) } else { Ok(()) } }).await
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
        self.session.call(move |db| { db.execute(&format!("INSERT INTO {} VALUES (?1,?2,?3) ON CONFLICT(space_id,key) DO UPDATE SET value=excluded.value",table.name()),params![s.as_bytes(),key.0,value]).map_err(sqlite_error)?; Ok(()) }).await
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
                    "INSERT INTO sequenced_dedup VALUES (?1,?2,?3) ON CONFLICT DO NOTHING",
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
    async fn commit(mut self) -> StoreResult<Vec<SequencedItem>> {
        let s = self.space;
        let lease = self.lease;
        self.session
            .call(move |db| {
                rtk_env::failpoint!("sequenced.before_commit")
                    .map_err(|_| StoreError::Unavailable)?;
                check_fence(db, s, lease)
            })
            .await?;
        self.session.commit().await?;
        rtk_env::failpoint!("sequenced.after_commit").map_err(|_| StoreError::Unavailable)?;
        Ok(self.items)
    }
}
fn check_fence(db: &Connection, space: SpaceId, lease: SequencerLease) -> StoreResult<()> {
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
impl JournalApplier for SqlitePrimaryStore {
    async fn applied_through(&self, scope: Scope) -> StoreResult<u64> {
        self.database.read(move |db| applied(db, scope)).await
    }
    async fn apply_journal_entry(&self, entry: &JournalEntry) -> StoreResult<()> {
        let entry = entry.clone();
        self.database.write(entry.scope(),move |db| {
            let current=applied(db,entry.scope())?;
            if entry.position()<=current { return Ok(()); }
            if Some(entry.position())!=current.checked_add(1) { return Err(StoreError::Invalid("journal apply gap".into())); }
            rtk_env::failpoint!("journal.apply").map_err(|_|StoreError::Unavailable)?;
            db.execute("INSERT INTO applied_journal VALUES (?1,?2) ON CONFLICT(scope) DO UPDATE SET applied_through=excluded.applied_through",params![encode_scope(entry.scope())?,u64_i64(entry.position(),"position")?]).map_err(sqlite_error)?; Ok(())
        }).await
    }
}
fn applied(db: &Connection, scope: Scope) -> StoreResult<u64> {
    let v: Option<i64> = db
        .query_row(
            "SELECT applied_through FROM applied_journal WHERE scope=?1",
            [encode_scope(scope)?],
            |r| r.get(0),
        )
        .optional()
        .map_err(sqlite_error)?;
    v.map(|v| i64_u64(v, "applied-through"))
        .transpose()
        .map(|v| v.unwrap_or(0))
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
