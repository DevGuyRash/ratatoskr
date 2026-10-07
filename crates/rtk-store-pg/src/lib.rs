//! PostgreSQL reference storage backend for Ratatoskr §19/C3.
//!
//! Every sequenced transaction starts with `SELECT ... FOR UPDATE`, re-reads the generation and
//! holder under that lock, and commits at `READ COMMITTED`. Journal appends use the same position
//! plus generation CAS and a unique `(scope, position)` and `(scope, dedup_key)` constraint.
#![forbid(unsafe_code)]

use deadpool_postgres::Pool;
use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_store::{
    AppendOutcome, JournalApplier, JournalStore, PrimaryStore, Qualification, QueuePointer,
    SeqClaim, SequencedItem, SequencedTxn, SequencerLease, StateTable, StoreError, StoreResult,
};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use tokio_postgres::Row;

// Guard owns the client before BEGIN is polled. Cancellation or any error discards the
// session rather than returning an open/aborted transaction to the pool.
struct TransactionClient(Option<deadpool_postgres::Client>);

impl TransactionClient {
    async fn begin(client: deadpool_postgres::Client) -> StoreResult<Self> {
        let guard = Self(Some(client));
        guard
            .batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
            .map_err(pg_error)?;
        Ok(guard)
    }

    async fn commit(mut self) -> StoreResult<()> {
        self.batch_execute("COMMIT").await.map_err(pg_error)?;
        self.0.take(); // Only a successfully committed session returns to the pool.
        Ok(())
    }
}

impl std::ops::Deref for TransactionClient {
    type Target = deadpool_postgres::Client;
    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("transaction owns its client until commit")
    }
}

impl Drop for TransactionClient {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            drop(deadpool_postgres::Client::take(client));
        }
    }
}

/// Durability label for a PostgreSQL deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Durability {
    /// `synchronous_commit=on` with a non-empty synchronous standby quorum.
    SynchronousQuorum,
    /// Acknowledged writes may be lost on failover; E1 is unavailable.
    AsyncOnly,
}

impl Durability {
    /// The exact operator-facing label required by §19.
    pub const fn label(self) -> &'static str {
        match self {
            Self::SynchronousQuorum => "synchronous quorum",
            Self::AsyncOnly => "acknowledged writes may be lost on failover",
        }
    }
}

/// A topology observation used during startup checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Topology {
    /// Server major version.
    pub server_major: u32,
    /// `synchronous_commit` setting.
    pub synchronous_commit: String,
    /// `synchronous_standby_names` setting.
    pub synchronous_standby_names: String,
}

impl Topology {
    /// Whether the observed settings meet C3's durability gate.
    pub fn durability(&self) -> Durability {
        let sync = matches!(self.synchronous_commit.as_str(), "on" | "remote_apply");
        if self.server_major >= 17
            && sync
            && self.synchronous_standby_names.trim().starts_with("ANY ")
        {
            Durability::SynchronousQuorum
        } else {
            Durability::AsyncOnly
        }
    }
}

/// PostgreSQL primary backend. The pool also serves concurrent cursor readers.
#[derive(Clone)]
pub struct PostgresPrimaryStore {
    pool: Pool,
    durability: Durability,
    cluster_id: String,
}

impl std::fmt::Debug for PostgresPrimaryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresPrimaryStore")
            .field("durability", &self.durability)
            .finish_non_exhaustive()
    }
}

impl PostgresPrimaryStore {
    /// Uses a pool assembled with the deployment's TLS connector by rtk-broker/rtk-net.
    /// Startup observes server version, synchronous settings and cluster identity.
    pub async fn from_pool(pool: Pool) -> StoreResult<Self> {
        let client = checked_client(&pool).await?;
        let topology = topology(&client).await?;
        let cluster_id = cluster_id(&client).await?;
        let store = Self {
            pool,
            durability: topology.durability(),
            cluster_id,
        };
        drop(client);
        store.migrate().await?;
        Ok(store)
    }

    /// Returns the configured durability label.
    pub const fn durability(&self) -> Durability {
        self.durability
    }

    /// E1 is available only for a synchronous quorum deployment.
    pub async fn ensure_e1_available(&self) -> StoreResult<()> {
        if self.inspect_topology().await?.durability() == Durability::SynchronousQuorum {
            Ok(())
        } else {
            Err(StoreError::E1Unavailable)
        }
    }

    /// Observes the current connection's actual settings, including changes after startup.
    pub async fn inspect_topology(&self) -> StoreResult<Topology> {
        let client = self.client().await?;
        topology(&client).await
    }

    /// Creates a sequencer row for a space if it does not already exist.
    pub async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        let client = self.client().await?;
        client
            .execute(
                "INSERT INTO sequencer(space_id,generation,holder_id,next_seq) VALUES ($1,0,$2,1) ON CONFLICT DO NOTHING",
                &[&space_bytes(space), &[0_u8; 32].as_slice()],
            )
            .await
            .map_err(pg_error)?;
        Ok(())
    }

    /// Advances the per-space fence before a new holder sequences.
    pub async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let client = TransactionClient::begin(self.client().await?).await?;
        let row = client
            .query_opt(
                "SELECT generation, holder_id FROM sequencer WHERE space_id=$1 FOR UPDATE",
                &[&space_bytes(space)],
            )
            .await
            .map_err(pg_error)?;
        if let Some(row) = row {
            let current = Generation(i64_u64(row.get::<_, i64>(0), "generation")?);
            let current_holder: Vec<u8> = row.get(1);
            if generation < current
                || (generation == current && current_holder.as_slice() != holder.as_bytes())
            {
                let _ = client.batch_execute("ROLLBACK").await;
                return Err(StoreError::Fenced);
            }
            if generation == current {
                client.commit().await?;
                return Ok(());
            }
        }
        client
            .execute(
                "INSERT INTO sequencer(space_id,generation,holder_id,next_seq) VALUES ($1,$2,$3,1)
                 ON CONFLICT(space_id) DO UPDATE SET generation=excluded.generation, holder_id=excluded.holder_id
                 WHERE sequencer.generation < excluded.generation",
                &[&space_bytes(space), &u64_i64(generation.0, "storage integer")?, &holder.as_bytes().as_slice()],
            )
            .await
            .map_err(pg_error)?;
        client.commit().await?;
        Ok(())
    }

    /// Returns committed ciphertexts by cursor.
    pub async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        let client = checked_client(&self.pool).await?;
        let rows = client.query("SELECT seq, generation, dedup_key, ciphertext FROM space_log WHERE space_id=$1 AND seq >= $2 ORDER BY seq LIMIT $3", &[&space.as_bytes().as_slice(), &u64_i64(from.0, "storage integer")?, &i64::try_from(max).unwrap_or(i64::MAX)]).await.map_err(pg_error)?;
        rows.into_iter()
            .map(|row| row_to_item(space, row))
            .collect()
    }

    async fn migrate(&self) -> StoreResult<()> {
        let client = checked_client(&self.pool).await?;
        client.batch_execute("SET default_transaction_isolation = 'read committed';
            CREATE TABLE IF NOT EXISTS sequencer(space_id BYTEA PRIMARY KEY, generation BIGINT NOT NULL, holder_id BYTEA NOT NULL, next_seq BIGINT NOT NULL);
            CREATE TABLE IF NOT EXISTS space_log(space_id BYTEA NOT NULL, seq BIGINT NOT NULL, generation BIGINT NOT NULL, dedup_key BYTEA NOT NULL, ciphertext BYTEA NOT NULL, PRIMARY KEY(space_id,seq), UNIQUE(space_id,dedup_key));
            CREATE TABLE IF NOT EXISTS queue_pointers(space_id BYTEA NOT NULL, recipient BYTEA NOT NULL, seq BIGINT NOT NULL, PRIMARY KEY(space_id,recipient,seq));
            CREATE TABLE IF NOT EXISTS cursors(space_id BYTEA NOT NULL, recipient BYTEA NOT NULL, cursor BIGINT NOT NULL, PRIMARY KEY(space_id,recipient));
            CREATE TABLE IF NOT EXISTS receipts(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS claims(space_id BYTEA NOT NULL, key BYTEA NOT NULL, generation BIGINT NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS ledger_slices(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS registers(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS sequenced_dedup(space_id BYTEA NOT NULL, dedup_key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,dedup_key));
            CREATE TABLE IF NOT EXISTS applied_journal(scope BYTEA PRIMARY KEY, applied_through BIGINT NOT NULL);
").await.map_err(pg_error)
    }

    async fn client(&self) -> StoreResult<deadpool_postgres::Client> {
        checked_client(&self.pool).await
    }
}

impl PrimaryStore for PostgresPrimaryStore {
    type Txn = PgSequencedTxn;

    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        PostgresPrimaryStore::ensure_space(self, space).await
    }
    async fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        PostgresPrimaryStore::advance_generation(self, space, generation, holder).await
    }
    async fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> StoreResult<Vec<SequencedItem>> {
        PostgresPrimaryStore::read_space_from(self, space, from, max).await
    }

    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let client = TransactionClient::begin(self.client().await?).await?;
        let row = client.query_opt("SELECT generation, holder_id, next_seq FROM sequencer WHERE space_id=$1 FOR UPDATE", &[&space.as_bytes().as_slice()]).await.map_err(pg_error)?;
        let Some(row) = row else {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(StoreError::Fenced);
        };
        let (generation, holder, _) = read_fence(&row)?;
        if generation != lease.generation || holder != *lease.holder.as_bytes() {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(StoreError::Fenced);
        }
        Ok(PgSequencedTxn {
            client: Some(client),
            space,
            lease,
            items: Vec::new(),
        })
    }
}

/// A live transaction; reads and writes occur after the fence lock and before COMMIT.
pub struct PgSequencedTxn {
    client: Option<TransactionClient>,
    space: SpaceId,
    lease: SequencerLease,
    items: Vec<SequencedItem>,
}
impl PgSequencedTxn {
    fn client(&self) -> StoreResult<&TransactionClient> {
        self.client.as_ref().ok_or(StoreError::Unavailable)
    }
    fn checked<T>(&mut self, result: StoreResult<T>) -> StoreResult<T> {
        if result.is_err() {
            self.client.take();
        }
        result
    }
}
impl SequencedTxn for PgSequencedTxn {
    async fn append_ciphertext(
        &mut self,
        key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> StoreResult<SequencedItem> {
        let result = async {
            let client=self.client()?;
            if let Some(row)=client.query_opt("SELECT seq,generation,dedup_key,ciphertext FROM space_log WHERE space_id=$1 AND dedup_key=$2", &[&space_bytes(self.space), &key.0.as_slice()]).await.map_err(pg_error)? { return row_to_item(self.space,row); }
            let row=client.query_one("SELECT next_seq FROM sequencer WHERE space_id=$1", &[&space_bytes(self.space)]).await.map_err(pg_error)?;
            let seq:i64=row.get(0);
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            client.execute("INSERT INTO space_log VALUES ($1,$2,$3,$4,$5)", &[&space_bytes(self.space),&seq,&u64_i64(self.lease.generation.0,"generation")?,&key.0.as_slice(),&ciphertext]).await.map_err(pg_error)?;
            client.execute("UPDATE sequencer SET next_seq=$2 WHERE space_id=$1", &[&space_bytes(self.space),&next]).await.map_err(pg_error)?;
            Ok(SequencedItem { space:self.space,seq:Seq(i64_u64(seq,"sequence")?),generation:self.lease.generation,dedup_key:key,ciphertext })
        }.await;
        let item = self.checked(result)?;
        self.items.push(item.clone());
        Ok(item)
    }
    async fn queue_pointer(&mut self, pointer: QueuePointer) -> StoreResult<()> {
        let result = async {
            let client = self.client()?;
            let exists: bool = client
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM space_log WHERE space_id=$1 AND seq=$2)",
                    &[
                        &space_bytes(self.space),
                        &u64_i64(pointer.seq.0, "sequence")?,
                    ],
                )
                .await
                .map_err(pg_error)?
                .get(0);
            if !exists {
                return Err(StoreError::Invalid(
                    "queue pointer has no ciphertext".into(),
                ));
            }
            client
                .execute(
                    "INSERT INTO queue_pointers VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                    &[
                        &space_bytes(self.space),
                        &pointer.recipient.as_bytes().as_slice(),
                        &u64_i64(pointer.seq.0, "sequence")?,
                    ],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        self.checked(result)
    }
    async fn set_cursor(&mut self, recipient: DeviceId, cursor: Seq) -> StoreResult<()> {
        let result=async { self.client()?.execute("INSERT INTO cursors VALUES ($1,$2,$3) ON CONFLICT(space_id,recipient) DO UPDATE SET cursor=GREATEST(cursors.cursor,excluded.cursor)", &[&space_bytes(self.space),&recipient.as_bytes().as_slice(),&u64_i64(cursor.0,"cursor")?]).await.map_err(pg_error)?; Ok(()) }.await;
        self.checked(result)
    }
    async fn get_cursor(&mut self, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        let result = async {
            let row = self
                .client()?
                .query_opt(
                    "SELECT cursor FROM cursors WHERE space_id=$1 AND recipient=$2",
                    &[&space_bytes(self.space), &recipient.as_bytes().as_slice()],
                )
                .await
                .map_err(pg_error)?;
            row.map(|r| i64_u64(r.get(0), "cursor").map(Seq))
                .transpose()
        }
        .await;
        self.checked(result)
    }
    async fn queue(&mut self, recipient: DeviceId) -> StoreResult<Vec<Seq>> {
        let result=async { self.client()?.query("SELECT seq FROM queue_pointers WHERE space_id=$1 AND recipient=$2 ORDER BY seq", &[&space_bytes(self.space),&recipient.as_bytes().as_slice()]).await.map_err(pg_error)?.into_iter().map(|r|i64_u64(r.get(0),"sequence").map(Seq)).collect() }.await;
        self.checked(result)
    }
    async fn get_claim(&mut self, request: RequestId) -> StoreResult<Option<SeqClaim>> {
        let result = async {
            self.client()?
                .query_opt(
                    "SELECT generation,value FROM claims WHERE space_id=$1 AND key=$2",
                    &[&space_bytes(self.space), &request.as_bytes().as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| {
                    Ok(SeqClaim {
                        request,
                        generation: Generation(i64_u64(r.get(0), "claim generation")?),
                        value: r.get(1),
                    })
                })
                .transpose()
        }
        .await;
        self.checked(result)
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let result=async { let n=self.client()?.execute("INSERT INTO claims VALUES ($1,$2,$3,$4) ON CONFLICT(space_id,key) DO UPDATE SET generation=excluded.generation,value=excluded.value WHERE claims.generation <= excluded.generation", &[&space_bytes(self.space),&claim.request.as_bytes().as_slice(),&u64_i64(claim.generation.0,"claim generation")?,&claim.value]).await.map_err(pg_error)?; if n==0 { Err(StoreError::Fenced) } else { Ok(()) } }.await;
        self.checked(result)
    }
    async fn get(&mut self, table: StateTable, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let result = async {
            Ok(self
                .client()?
                .query_opt(
                    &format!(
                        "SELECT value FROM {} WHERE space_id=$1 AND key=$2",
                        table.name()
                    ),
                    &[&space_bytes(self.space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| r.get(0)))
        }
        .await;
        self.checked(result)
    }
    async fn put(&mut self, table: StateTable, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        let result=async { self.client()?.execute(&format!("INSERT INTO {} VALUES ($1,$2,$3) ON CONFLICT(space_id,key) DO UPDATE SET value=excluded.value",table.name()), &[&space_bytes(self.space),&key.0.as_slice(),&value]).await.map_err(pg_error)?; Ok(()) }.await;
        self.checked(result)
    }
    async fn get_dedup(&mut self, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let result = async {
            Ok(self
                .client()?
                .query_opt(
                    "SELECT value FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2",
                    &[&space_bytes(self.space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| r.get(0)))
        }
        .await;
        self.checked(result)
    }
    async fn put_dedup(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<Vec<u8>> {
        let result = async {
            let client = self.client()?;
            client
                .execute(
                    "INSERT INTO sequenced_dedup VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                    &[&space_bytes(self.space), &key.0.as_slice(), &value],
                )
                .await
                .map_err(pg_error)?;
            Ok(client
                .query_one(
                    "SELECT value FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2",
                    &[&space_bytes(self.space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?
                .get(0))
        }
        .await;
        self.checked(result)
    }
    async fn commit(mut self) -> StoreResult<Vec<SequencedItem>> {
        let client = self.client.take().ok_or(StoreError::Unavailable)?;
        rtk_env::failpoint!("sequenced.before_commit").map_err(|_| StoreError::Unavailable)?;
        let row = client
            .query_one(
                "SELECT generation,holder_id,next_seq FROM sequencer WHERE space_id=$1 FOR UPDATE",
                &[&space_bytes(self.space)],
            )
            .await
            .map_err(pg_error)?;
        let (generation, holder, _) = read_fence(&row)?;
        if generation != self.lease.generation || holder != *self.lease.holder.as_bytes() {
            return Err(StoreError::Fenced);
        }
        client.commit().await?;
        rtk_env::failpoint!("sequenced.after_commit").map_err(|_| StoreError::Unavailable)?;
        Ok(self.items)
    }
}

/// PostgreSQL journal store. A second cluster should be used for C3 independence.
#[derive(Clone)]
pub struct PostgresJournalStore {
    pool: Pool,
    qualification: Qualification,
}

impl std::fmt::Debug for PostgresJournalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresJournalStore")
            .field("qualification", &self.qualification)
            .finish_non_exhaustive()
    }
}

impl PostgresJournalStore {
    /// Compares the server's cluster identifier with the primary; even a different database
    /// on the primary cluster cannot qualify as independent. Operational failure-domain,
    /// credentials and backup separation are attested by rtk-broker's operator statement.
    pub async fn from_pool(pool: Pool, primary: &PostgresPrimaryStore) -> StoreResult<Self> {
        let client = checked_client(&pool).await.map_err(journal_failure)?;
        let observed = topology(&client).await.map_err(journal_failure)?;
        let separate = cluster_id(&client).await.map_err(journal_failure)? != primary.cluster_id;
        let qualification = if separate && observed.durability() == Durability::SynchronousQuorum {
            Qualification::Independent {
                kind: rtk_store::IndependentKind::PostgresSynchronous,
            }
        } else {
            Qualification::LocalOnly
        };
        let store = Self {
            pool,
            qualification,
        };
        drop(client);
        store.migrate().await?;
        Ok(store)
    }
    async fn migrate(&self) -> StoreResult<()> {
        let client = checked_client(&self.pool).await?;
        client.batch_execute("CREATE TABLE IF NOT EXISTS journal_heads(scope BYTEA PRIMARY KEY,position BIGINT NOT NULL,generation BIGINT NOT NULL,hash BYTEA NOT NULL,holder_id BYTEA); CREATE TABLE IF NOT EXISTS journal_entries(scope BYTEA NOT NULL,position BIGINT NOT NULL,generation BIGINT NOT NULL,prev_hash BYTEA NOT NULL,dedup_key BYTEA NOT NULL,body BYTEA NOT NULL,hash BYTEA NOT NULL,PRIMARY KEY(scope,position),UNIQUE(scope,dedup_key));").await.map_err(journal_error)
    }
    async fn client(&self) -> StoreResult<deadpool_postgres::Client> {
        let client = checked_client(&self.pool).await.map_err(journal_failure)?;
        if matches!(self.qualification, Qualification::Independent { .. })
            && topology(&client)
                .await
                .map_err(journal_failure)?
                .durability()
                != Durability::SynchronousQuorum
        {
            return Err(StoreError::Unavailable);
        }
        Ok(client)
    }
    async fn load_head(&self, scope: Scope) -> StoreResult<JournalHead> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT position,generation,hash FROM journal_heads WHERE scope=$1",
                &[&scope_bytes(scope)?],
            )
            .await
            .map_err(journal_error)?;
        row.map(|row| {
            Ok(JournalHead {
                scope,
                position: i64_u64(row.get(0), "journal position")?,
                generation: Generation(i64_u64(row.get(1), "generation")?),
                hash: EntryHash(
                    row.get::<_, Vec<u8>>(2)
                        .try_into()
                        .map_err(|_| StoreError::Invalid("journal hash length".into()))?,
                ),
            })
        })
        .unwrap_or_else(|| Ok(JournalHead::genesis(scope)))
    }
}

impl JournalStore for PostgresJournalStore {
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.load_head(scope).await
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        let client = self.client().await?;
        let limit = i64::try_from(max).unwrap_or(i64::MAX);
        let rows = client.query("SELECT position,generation,prev_hash,dedup_key,body,hash FROM journal_entries WHERE scope=$1 AND position >= $2 ORDER BY position LIMIT $3", &[&scope_bytes(scope)?, &u64_i64(position, "storage integer")?, &limit]).await.map_err(journal_error)?;
        rows.into_iter()
            .map(|row| row_to_entry(scope, row))
            .collect()
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let client = TransactionClient::begin(self.client().await?)
            .await
            .map_err(journal_failure)?;
        let key = scope_bytes(scope)?;
        let row = client
            .query_opt(
                "SELECT position,generation,hash,holder_id FROM journal_heads WHERE scope=$1 FOR UPDATE",
                &[&key],
            )
            .await
            .map_err(journal_error)?;
        let Some(row) = row else {
            client.execute("INSERT INTO journal_heads(scope,position,generation,hash,holder_id) VALUES ($1,0,$2,$3,$4) ON CONFLICT DO NOTHING", &[&key,&u64_i64(generation.0, "storage integer")?,&EntryHash::GENESIS.0.as_slice(),&holder.as_bytes().as_slice()]).await.map_err(journal_error)?;
            client.commit().await.map_err(journal_failure)?;
            return Ok(());
        };
        let current: i64 = row.get(1);
        let current_holder: Option<Vec<u8>> = row.get(3);
        let current = i64_u64(current, "generation")?;
        if generation.0 < current
            || (generation.0 == current
                && current_holder
                    .as_deref()
                    .is_some_and(|old| old != holder.as_bytes()))
        {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(StoreError::Fenced);
        }
        if generation.0 == current {
            client.commit().await.map_err(journal_failure)?;
            return Ok(());
        }
        client.execute("UPDATE journal_heads SET generation=$2,holder_id=$3 WHERE scope=$1 AND generation < $2", &[&key,&u64_i64(generation.0, "storage integer")?,&holder.as_bytes().as_slice()]).await.map_err(journal_error)?;
        client.commit().await.map_err(journal_failure)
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
        let client = TransactionClient::begin(self.client().await?)
            .await
            .map_err(journal_failure)?;
        let key = scope_bytes(scope)?;
        if let Some(row) = client.query_opt("SELECT position,generation,prev_hash,dedup_key,body,hash FROM journal_entries WHERE scope=$1 AND dedup_key=$2", &[&key,&dedup_key.0.as_slice()]).await.map_err(journal_error)? { let entry=row_to_entry(scope,row)?; client.commit().await.map_err(journal_failure)?; return Ok(AppendOutcome::Deduplicated(entry)); }
        let row = client
            .query_opt(
                "SELECT position,generation,hash FROM journal_heads WHERE scope=$1 FOR UPDATE",
                &[&key],
            )
            .await
            .map_err(journal_error)?;
        let (current_pos, current_gen, current_hash) = if let Some(row) = row {
            (
                i64_u64(row.get::<_, i64>(0), "journal position")?,
                Generation(i64_u64(row.get::<_, i64>(1), "generation")?),
                EntryHash(
                    row.get::<_, Vec<u8>>(2)
                        .try_into()
                        .map_err(|_| StoreError::Invalid("journal hash length".to_owned()))?,
                ),
            )
        } else {
            (0, Generation(0), EntryHash::GENESIS)
        };
        if position != current_pos.saturating_add(1)
            || generation != current_gen
            || prev_hash != current_hash
        {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(StoreError::Fenced);
        }
        let entry = JournalEntry::new(scope, position, generation, prev_hash, dedup_key, body)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        rtk_env::failpoint!("journal.append").map_err(|_| StoreError::Unavailable)?;
        client.execute("INSERT INTO journal_entries(scope,position,generation,prev_hash,dedup_key,body,hash) VALUES ($1,$2,$3,$4,$5,$6,$7)", &[&key,&u64_i64(position, "storage integer")?,&u64_i64(generation.0, "storage integer")?,&entry.prev_hash().0.as_slice(),&entry.dedup_key().0.as_slice(),&entry.body(),&entry.hash().0.as_slice()]).await.map_err(journal_error)?;
        client.execute("INSERT INTO journal_heads(scope,position,generation,hash) VALUES ($1,$2,$3,$4) ON CONFLICT(scope) DO UPDATE SET position=excluded.position,generation=excluded.generation,hash=excluded.hash", &[&key,&u64_i64(position, "storage integer")?,&u64_i64(generation.0, "storage integer")?,&entry.hash().0.as_slice()]).await.map_err(journal_error)?;
        client.commit().await.map_err(journal_failure)?;
        Ok(AppendOutcome::Committed(entry.head()))
    }
    fn qualification(&self) -> Qualification {
        self.qualification
    }
}

impl JournalApplier for PostgresPrimaryStore {
    async fn applied_through(&self, scope: Scope) -> StoreResult<u64> {
        let client = self.client().await?;
        let row = client
            .query_opt(
                "SELECT applied_through FROM applied_journal WHERE scope=$1",
                &[&scope_bytes(scope)?],
            )
            .await
            .map_err(pg_error)?;
        row.map(|r| i64_u64(r.get::<_, i64>(0), "applied-through"))
            .transpose()
            .map(|value| value.unwrap_or(0))
    }
    async fn apply_journal_entry(&self, entry: &JournalEntry) -> StoreResult<()> {
        let client = TransactionClient::begin(self.client().await?).await?;
        let key = scope_bytes(entry.scope())?;
        let current = client
            .query_opt(
                "SELECT applied_through FROM applied_journal WHERE scope=$1 FOR UPDATE",
                &[&key],
            )
            .await
            .map_err(pg_error)?
            .map(|r| i64_u64(r.get::<_, i64>(0), "applied-through"))
            .transpose()?
            .unwrap_or(0);
        if entry.position() <= current {
            client.commit().await?;
            return Ok(());
        }
        if entry.position() != current.saturating_add(1) {
            let _ = client.batch_execute("ROLLBACK").await;
            return Err(StoreError::Invalid("journal apply gap".to_owned()));
        }
        rtk_env::failpoint!("journal.apply").map_err(|_| StoreError::Unavailable)?;
        client.execute("INSERT INTO applied_journal(scope,applied_through) VALUES ($1,$2) ON CONFLICT(scope) DO UPDATE SET applied_through=excluded.applied_through", &[&key,&u64_i64(entry.position(), "storage integer")?]).await.map_err(pg_error)?;
        client.commit().await
    }
}

fn space_bytes(space: SpaceId) -> Vec<u8> {
    space.as_bytes().to_vec()
}
fn scope_bytes(scope: Scope) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(&scope).map_err(|e| StoreError::Invalid(e.to_string()))
}
fn read_fence(row: &Row) -> StoreResult<(Generation, [u8; 32], u64)> {
    let generation = Generation(i64_u64(row.get::<_, i64>(0), "generation")?);
    let holder: [u8; 32] = row
        .get::<_, Vec<u8>>(1)
        .try_into()
        .map_err(|_| StoreError::Invalid("holder length".to_owned()))?;
    let next_seq = i64_u64(row.get::<_, i64>(2), "next sequence")?;
    Ok((generation, holder, next_seq))
}
fn row_to_item(space: SpaceId, row: Row) -> StoreResult<SequencedItem> {
    Ok(SequencedItem {
        space,
        seq: Seq(i64_u64(row.get::<_, i64>(0), "sequence")?),
        generation: Generation(i64_u64(row.get::<_, i64>(1), "generation")?),
        dedup_key: DedupKey(
            row.get::<_, Vec<u8>>(2)
                .try_into()
                .map_err(|_| StoreError::Invalid("dedup key length".to_owned()))?,
        ),
        ciphertext: row.get(3),
    })
}
fn row_to_entry(scope: Scope, row: Row) -> StoreResult<JournalEntry> {
    let stored_hash: Vec<u8> = row.get(5);
    JournalEntry::new(
        scope,
        i64_u64(row.get::<_, i64>(0), "journal position")?,
        Generation(i64_u64(row.get::<_, i64>(1), "generation")?),
        EntryHash(
            row.get::<_, Vec<u8>>(2)
                .try_into()
                .map_err(|_| StoreError::Invalid("prev hash length".to_owned()))?,
        ),
        DedupKey(
            row.get::<_, Vec<u8>>(3)
                .try_into()
                .map_err(|_| StoreError::Invalid("dedup key length".to_owned()))?,
        ),
        row.get(4),
    )
    .map_err(|e| StoreError::Invalid(e.to_string()))
    .and_then(|entry| {
        if entry.hash().0.as_slice() == stored_hash.as_slice() {
            Ok(entry)
        } else {
            Err(StoreError::Invalid("journal hash mismatch".to_owned()))
        }
    })
}
fn pg_error(error: impl std::fmt::Debug) -> StoreError {
    StoreError::Backend(format!("{error:?}"))
}

fn i64_u64(value: i64, field: &'static str) -> StoreResult<u64> {
    u64::try_from(value).map_err(|_| StoreError::Invalid(format!("negative {field}")))
}

fn u64_i64(value: u64, field: &str) -> StoreResult<i64> {
    i64::try_from(value)
        .map_err(|_| StoreError::Invalid(format!("{field} exceeds PostgreSQL range")))
}

async fn checked_client(pool: &Pool) -> StoreResult<deadpool_postgres::Client> {
    let client = pool.get().await.map_err(pg_error)?;
    let row=client.query_one("SELECT inet_client_addr() IS NULL, COALESCE((SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid()), '')", &[]).await.map_err(pg_error)?;
    if !row.get::<_, bool>(0) && row.get::<_, String>(1) != "TLSv1.3" {
        drop(deadpool_postgres::Client::take(client));
        return Err(StoreError::Invalid(
            "PostgreSQL TCP requires TLS 1.3".into(),
        ));
    }
    client
        .batch_execute(
            "SET synchronous_commit=on; SET default_transaction_isolation='read committed'",
        )
        .await
        .map_err(pg_error)?;
    Ok(client)
}
async fn topology(client: &deadpool_postgres::Client) -> StoreResult<Topology> {
    let row=client.query_one("SELECT current_setting('server_version_num'),current_setting('synchronous_commit'),current_setting('synchronous_standby_names')", &[]).await.map_err(pg_error)?;
    let version: String = row.get(0);
    let server_major = version
        .parse::<u32>()
        .map_err(|_| StoreError::Invalid("invalid PostgreSQL version".into()))?
        / 10_000;
    if server_major < 17 {
        return Err(StoreError::Invalid(
            "PostgreSQL 17 or newer required".into(),
        ));
    }
    Ok(Topology {
        server_major,
        synchronous_commit: row.get(1),
        synchronous_standby_names: row.get(2),
    })
}
async fn cluster_id(client: &deadpool_postgres::Client) -> StoreResult<String> {
    Ok(client
        .query_one(
            "SELECT system_identifier::text FROM pg_control_system()",
            &[],
        )
        .await
        .map_err(pg_error)?
        .get(0))
}
fn journal_error(error: tokio_postgres::Error) -> StoreError {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        StoreError::Fenced
    } else {
        StoreError::Unavailable
    }
}
fn journal_failure(error: StoreError) -> StoreError {
    match error {
        StoreError::Backend(_) => StoreError::Unavailable,
        other => other,
    }
}
