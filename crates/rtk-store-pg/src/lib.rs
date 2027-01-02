//! PostgreSQL reference storage backend for Ratatoskr §19/C3.
//!
//! Every sequenced transaction starts with `SELECT ... FOR UPDATE`, re-reads the generation and
//! holder under that lock, and commits at `READ COMMITTED`. Journal appends use the same position
//! plus generation CAS and a unique `(scope, position)` and `(scope, dedup_key)` constraint.
#![forbid(unsafe_code)]

mod pooled;
mod writers;

use deadpool_postgres::Pool;
use pooled::Pooled;
use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
pub use rtk_store::Durability;
use rtk_store::{
    AppendOutcome, ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore,
    Qualification, SeqClaim, SequencedItem, SequencedTxn, SequencerLease, StateTable, StoreError,
    StoreResult,
};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};
use tokio_postgres::Row;

// Guard owns the client before BEGIN is polled. Cancellation or any error discards the
// session rather than returning an open/aborted transaction to the pool.
struct TransactionClient(Option<Pooled>);

impl TransactionClient {
    async fn begin(client: Pooled) -> StoreResult<Self> {
        let guard = Self(Some(client));
        // A frozen broker cannot cancel its own transaction. Release row and
        // revocation-index locks at the server even if its socket stays open.
        // This limits idle time between statements, not total replay time.
        guard
            .batch_execute("BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL idle_in_transaction_session_timeout = '10s'")
            .await
            .map_err(pg_error)?;
        Ok(guard)
    }

    async fn begin_schema(client: Pooled) -> StoreResult<Self> {
        // Building indexes can take longer than the fallback for live writes.
        // Restore the administrator's timeout before BEGIN, even on a reused
        // connection. The next checkout applies the live fallback again.
        client
            .batch_execute("RESET transaction_timeout")
            .await
            .map_err(pg_error)?;
        let client = Self::begin(client).await?;
        client
            .batch_execute("SELECT pg_advisory_xact_lock(hashtext('rtk-store-pg-schema'))")
            .await
            .map_err(pg_error)?;
        Ok(client)
    }

    fn finish<T>(self, slot: &mut Option<Self>, result: StoreResult<T>) -> StoreResult<T> {
        if result.is_ok() {
            *slot = Some(self);
        }
        result
    }

    async fn check_e1(&self) -> StoreResult<()> {
        let (durability, newly_replicated) = read_primary(self).await?;
        if newly_replicated {
            if !durability.supports_e1() {
                // Refusing this transaction must not discard the only observation
                // of a standby. End the write first, then persist the observation.
                self.batch_execute("ROLLBACK").await.map_err(pg_error)?;
            }
            remember_replication(self).await?;
        }
        durability.require_e1()
    }

    async fn require_e1(slot: &mut Option<Self>) -> StoreResult<()> {
        let client = slot.take().ok_or(StoreError::Fenced)?;
        let result = client.check_e1().await;
        client.finish(slot, result)
    }

    async fn commit(self) -> StoreResult<()> {
        self.commit_sequenced(false).await
    }

    async fn commit_sequenced(mut self, require_e1: bool) -> StoreResult<()> {
        rtk_env::log::transaction(
            async {
                if require_e1 {
                    self.check_e1().await?;
                } else {
                    self.simple_query("SELECT 1").await.map_err(pg_error)?;
                }
                self.batch_execute("COMMIT").await.map_err(|error| {
                    // Constraint/serialization failures explicitly abort. A lost connection,
                    // server shutdown or canceled synchronous-commit wait cannot prove rollback.
                    if error.code().is_some_and(|code| {
                        code.code().starts_with("23")
                    || (code.code().starts_with("40")
                        && code
                            != &tokio_postgres::error::SqlState::T_R_STATEMENT_COMPLETION_UNKNOWN)
                    }) {
                        pg_error(error)
                    } else {
                        StoreError::CommitUnknown
                    }
                })?;
                // Removing the quorum can release a COMMIT already waiting on replication.
                // Once sent, its local effects may exist even if we cannot acknowledge them.
                if require_e1 {
                    observe_primary(&self)
                        .await
                        .and_then(Durability::require_e1)
                        .map_err(|_| StoreError::CommitUnknown)?;
                }
                self.0.take(); // Only a successfully committed session returns to the pool.
                Ok(())
            }
            .await,
        )
    }
}

impl std::ops::Deref for TransactionClient {
    type Target = Pooled;
    fn deref(&self) -> &Self::Target {
        self.0
            .as_ref()
            .expect("transaction owns its client until commit")
    }
}

impl Drop for TransactionClient {
    fn drop(&mut self) {
        if let Some(client) = self.0.take() {
            client.discard();
        }
    }
}

/// What a running server says of itself, for the inventory of a deployment (§22.2).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct ServerDescription {
    /// `server_version`, with the distributor's suffix.
    pub version: String,
    /// Every setting this role may read, as the server runs it. One that can carry a credential
    /// is named without its value.
    pub settings: std::collections::BTreeMap<String, String>,
}

/// Stands for the value of a setting that can carry a credential.
pub const WITHHELD: &str = "withheld";

/// Whether the value may hold a password: connection strings, commands, and what an extension
/// this program does not know keeps there.
fn may_hold_a_credential(name: &str) -> bool {
    name.contains("conninfo") || name.ends_with("_command") || name.contains('.')
}

/// Ask the server behind `pool` for its version and settings.
pub async fn describe_server(pool: &Pool) -> StoreResult<ServerDescription> {
    let client = checked_client(pool).await?;
    // `reset_val`: this session has changed some for itself.
    let rows = client
        .query(
            "SELECT name, COALESCE(reset_val, setting, '') FROM pg_settings",
            &[],
        )
        .await
        .map_err(pg_error)?;
    let settings = rows
        .iter()
        .map(|row| {
            let (name, value) = (row.get::<_, String>(0), row.get::<_, String>(1));
            let value = if may_hold_a_credential(&name) && !value.is_empty() {
                WITHHELD.to_owned()
            } else {
                value
            };
            (name, value)
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let version = settings
        .get("server_version")
        .cloned()
        .ok_or_else(|| StoreError::Invalid("PostgreSQL did not say its version".into()))?;
    Ok(ServerDescription { version, settings })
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
    /// Whether the server writes through to its disk: `fsync` and `full_page_writes` are on.
    /// Without them a power cut can take back what it acknowledged, or damage it.
    pub flushes: bool,
}

impl Topology {
    /// Whether the observed settings meet C3's durability gate.
    pub fn durability(&self) -> Durability {
        if !self.flushes {
            return Durability::Unflushed;
        }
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
    writers: std::sync::Arc<writers::Writers>,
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

use rtk_store::layout::{JOURNAL_STEPS, Migration, PRIMARY_STEPS, Schema};

async fn version(client: &Pooled, schema: Schema, current: i32) -> StoreResult<Option<i32>> {
    let table = schema.marker();
    let tables = client
        .query_one(
            "SELECT to_regclass($1::text) IS NOT NULL, to_regclass('space_log') IS NOT NULL",
            &[&table],
        )
        .await
        .map_err(pg_error)?;
    if !tables.get::<_, bool>(0) {
        if matches!(schema, Schema::Primary) && tables.get::<_, bool>(1) {
            return Err(StoreError::IncompatiblePrimary);
        }
        return Ok(None);
    }
    let row = client
        .query_one(
            &format!("SELECT CASE WHEN count(*)=1 THEN min(version)::bigint END FROM {table}"),
            &[],
        )
        .await
        .map_err(pg_error)?;
    let version = row
        .try_get::<_, Option<i64>>(0)
        .map_err(pg_error)?
        .ok_or(StoreError::IncompatiblePrimary)?;
    schema.validate(version, current).map(Some)
}

async fn migrate_steps(
    client: &Pooled,
    schema: Schema,
    version: Option<i32>,
    steps: &[&str],
) -> StoreResult<Migration> {
    let table = schema.marker();
    if version.is_none() {
        client
            .batch_execute(&format!(
                "CREATE TABLE {table}(version INTEGER NOT NULL); INSERT INTO {table} VALUES (1);"
            ))
            .await
            .map_err(pg_error)?;
    }
    let migration = schema.start(version.unwrap_or(1), 1 + steps.len() as i32);
    for to in migration.steps() {
        client
            .batch_execute(steps[(to - 2) as usize])
            .await
            .map_err(pg_error)?;
        if client
            .execute(
                &format!("UPDATE {table} SET version=$1 WHERE version=$2"),
                &[&to, &(to - 1)],
            )
            .await
            .map_err(pg_error)?
            != 1
        {
            return Err(StoreError::IncompatiblePrimary);
        }
        migration.step(to);
    }
    Ok(migration)
}

impl PostgresPrimaryStore {
    /// Uses a pool assembled with the deployment's TLS connector by rtk-broker/rtk-net.
    /// Startup observes server version, synchronous settings and cluster identity.
    pub async fn from_pool(pool: Pool) -> StoreResult<Self> {
        Self::with_weights(pool, Default::default()).await
    }

    /// Weight each space's share of sequenced writes when the pool is busy (§15.2).
    pub async fn with_weights(
        pool: Pool,
        weights: std::collections::BTreeMap<SpaceId, std::num::NonZeroU16>,
    ) -> StoreResult<Self> {
        let client = checked_client(&pool).await?;
        warn_unflushed(&topology(&client).await?); // Reject unsupported versions before migration.
        let cluster_id = cluster_id(&client).await?;
        let durability = Self::migrate(client).await?;
        Ok(Self {
            writers: writers::Writers::new(pool.status().max_size, weights),
            pool,
            durability,
            cluster_id,
        })
    }

    /// Returns the startup observation. Use PrimaryStore::primary_durability for live decisions.
    pub const fn durability(&self) -> Durability {
        self.durability
    }

    /// A replicated primary needs synchronous quorum durability for E1.
    pub async fn ensure_e1_available(&self) -> StoreResult<()> {
        self.primary_durability().await?.require_e1()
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
        client.execute("INSERT INTO sequencer(space_id,generation,holder_id,next_seq) VALUES ($1,0,$2,1) ON CONFLICT DO NOTHING", &[&space_bytes(space),&[0u8;32].as_slice()]).await.map_err(pg_error)?;
        let row = client
            .query_opt(
                "SELECT generation, holder_id FROM sequencer WHERE space_id=$1 FOR UPDATE",
                &[&space_bytes(space)],
            )
            .await
            .map_err(pg_error)?;
        let blocked = client
            .query_opt(
                "SELECT 1 FROM registers WHERE space_id=$1 AND (key=$2 OR (key=$3 AND value<>$4)) LIMIT 1",
                &[
                    &space_bytes(space),
                    &rtk_store::pending_transfer().0.as_slice(),
                    &rtk_store::designated_broker().0.as_slice(),
                    &holder.as_bytes().as_slice(),
                ],
            )
            .await
            .map_err(pg_error)?;
        if blocked.is_some() {
            return Err(StoreError::Fenced);
        }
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
        let rows = client.query("SELECT seq, generation, dedup_key, ciphertext FROM space_log WHERE space_id=$1 AND seq >= $2 AND NOT burned ORDER BY seq LIMIT $3", &[&space.as_bytes().as_slice(), &u64_i64(from.0, "storage integer")?, &i64::try_from(max).unwrap_or(i64::MAX)]).await.map_err(pg_error)?;
        rows.into_iter()
            .map(|row| row_to_item(space, row))
            .collect()
    }

    /// Check compatibility before a launcher changes its state directory.
    pub async fn check_layout(pool: &Pool) -> StoreResult<()> {
        let client = checked_client(pool).await?;
        version(&client, Schema::Primary, rtk_store::PRIMARY_LAYOUT).await?;
        Ok(())
    }

    async fn migrate(client: Pooled) -> StoreResult<Durability> {
        let client = TransactionClient::begin_schema(client).await?;
        // Check again under the schema lock before making any changes.
        let version = version(&client, Schema::Primary, rtk_store::PRIMARY_LAYOUT).await?;
        client.batch_execute("SET default_transaction_isolation = 'read committed';
            CREATE TABLE IF NOT EXISTS restore_gate(id INTEGER PRIMARY KEY CHECK(id=1),refusal TEXT CHECK(refusal IN ('journal-unavailable','outcome-unknown: evidence-gap')));
            ALTER TABLE restore_gate ADD COLUMN IF NOT EXISTS local_only BOOLEAN NOT NULL DEFAULT false;
            ALTER TABLE restore_gate ADD COLUMN IF NOT EXISTS replication_seen BOOLEAN NOT NULL DEFAULT false;
            UPDATE restore_gate SET refusal='outcome-unknown: evidence-gap' WHERE local_only AND refusal='journal-unavailable';
            INSERT INTO restore_gate(id,refusal) VALUES(1,NULL) ON CONFLICT DO NOTHING;
            CREATE TABLE IF NOT EXISTS sequencer(space_id BYTEA PRIMARY KEY, generation BIGINT NOT NULL, holder_id BYTEA NOT NULL, next_seq BIGINT NOT NULL);
            CREATE TABLE IF NOT EXISTS space_log(space_id BYTEA NOT NULL, seq BIGINT NOT NULL, generation BIGINT NOT NULL, dedup_key BYTEA NOT NULL, ciphertext BYTEA NOT NULL, burned BOOLEAN NOT NULL DEFAULT false, PRIMARY KEY(space_id,seq), UNIQUE(space_id,dedup_key));
            CREATE TABLE IF NOT EXISTS queue_pointers(space_id BYTEA NOT NULL, recipient BYTEA NOT NULL, seq BIGINT NOT NULL, PRIMARY KEY(space_id,recipient,seq));
            CREATE TABLE IF NOT EXISTS cursors(space_id BYTEA NOT NULL, recipient BYTEA NOT NULL, cursor BIGINT NOT NULL, PRIMARY KEY(space_id,recipient));
            CREATE TABLE IF NOT EXISTS receipts(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS claims(space_id BYTEA NOT NULL, key BYTEA NOT NULL, generation BIGINT NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS ledger_slices(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS registers(space_id BYTEA NOT NULL, key BYTEA NOT NULL, value BYTEA NOT NULL, PRIMARY KEY(space_id,key));
            CREATE TABLE IF NOT EXISTS sequenced_dedup(space_id BYTEA NOT NULL, dedup_key BYTEA NOT NULL, value BYTEA NOT NULL, expires_at BIGINT, PRIMARY KEY(space_id,dedup_key));
            ALTER TABLE space_log ADD COLUMN IF NOT EXISTS burned BOOLEAN NOT NULL DEFAULT false;
            ALTER TABLE sequenced_dedup ADD COLUMN IF NOT EXISTS expires_at BIGINT;
            CREATE TABLE IF NOT EXISTS object_pending(kind TEXT NOT NULL,scope BYTEA NOT NULL,position BIGINT NOT NULL,PRIMARY KEY(kind,scope));
            CREATE TABLE IF NOT EXISTS journal_progress(kind TEXT NOT NULL,scope BYTEA NOT NULL,position BIGINT NOT NULL,generation BIGINT NOT NULL,hash BYTEA NOT NULL,PRIMARY KEY(kind,scope));
            CREATE TABLE IF NOT EXISTS applied_revocations(id BIGSERIAL PRIMARY KEY, scope BYTEA NOT NULL, position BIGINT NOT NULL);
            CREATE TABLE IF NOT EXISTS journal_state(kind TEXT NOT NULL,scope BYTEA NOT NULL,key BYTEA NOT NULL,value BYTEA NOT NULL,PRIMARY KEY(kind,scope,key));
").await.map_err(pg_error)?;
        client.batch_execute("CREATE OR REPLACE FUNCTION reject_label_mutation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only label record'; END $$").await.map_err(pg_error)?;
        for table in [StateTable::LabelHistory, StateTable::ExposureMarks] {
            let name = table.name();
            client.batch_execute(&format!("
                CREATE TABLE IF NOT EXISTS {name}(space_id BYTEA NOT NULL,key BYTEA NOT NULL,value BYTEA NOT NULL,position BIGINT NOT NULL CHECK(position>0),PRIMARY KEY(space_id,key),UNIQUE(space_id,position));
                CREATE OR REPLACE TRIGGER {name}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {name} FOR EACH STATEMENT EXECUTE FUNCTION reject_label_mutation();
            ")).await.map_err(pg_error)?;
        }
        let migration = migrate_steps(&client, Schema::Primary, version, PRIMARY_STEPS).await?;
        let durability = observe_primary(&client).await?;
        client.commit().await?;
        migration.committed();
        Ok(durability)
    }

    async fn client(&self) -> StoreResult<Pooled> {
        checked_client(&self.pool).await
    }
}

// A disconnected standby without a physical slot disappears from pg_stat_replication.
// Remember positive observations across pool changes and broker restarts. A fresh
// PostgreSQL installation enables WAL senders even when it has never replicated.
async fn read_primary(client: &Pooled) -> StoreResult<(Durability, bool)> {
    let row = client
        .query_one(
            "SELECT current_setting('server_version_num'), current_setting('synchronous_commit'),
                current_setting('synchronous_standby_names'),
                current_setting('fsync')='on' AND current_setting('full_page_writes')='on',
                replication_seen,
                EXISTS (SELECT FROM pg_stat_replication) OR
                EXISTS (SELECT FROM pg_replication_slots WHERE slot_type = 'physical')
         FROM restore_gate WHERE id = 1",
            &[],
        )
        .await
        .map_err(pg_error)?;
    let topology = parse_topology(&row)?;
    let seen: bool = row.get(4);
    let replicated = row.get::<_, bool>(5) || !topology.synchronous_standby_names.trim().is_empty();
    let durability = if seen || replicated || !topology.flushes {
        topology.durability()
    } else {
        Durability::Standalone
    };
    Ok((durability, replicated && !seen))
}

async fn remember_replication(client: &Pooled) -> StoreResult<()> {
    client
        .execute(
            "UPDATE restore_gate SET replication_seen=true WHERE id=1 AND NOT replication_seen",
            &[],
        )
        .await
        .map_err(pg_error)?;
    Ok(())
}

async fn observe_primary(client: &Pooled) -> StoreResult<Durability> {
    let (durability, newly_replicated) = read_primary(client).await?;
    if newly_replicated {
        remember_replication(client).await?;
    }
    Ok(durability)
}

impl PrimaryStore for PostgresPrimaryStore {
    async fn primary_durability(&self) -> StoreResult<Durability> {
        observe_primary(&self.client().await?).await
    }

    type Txn = PgSequencedTxn;
    async fn claims_since(
        &self,
        since: rtk_types::Timestamp,
    ) -> StoreResult<Vec<(SpaceId, SeqClaim)>> {
        let client = self.client().await?;
        let mut claims = Vec::new();
        for row in client
            .query("SELECT space_id,key,generation,value FROM claims", &[])
            .await
            .map_err(pg_error)?
        {
            let space = SpaceId::from_bytes(
                row.get::<_, Vec<u8>>(0)
                    .try_into()
                    .map_err(|_| StoreError::Invalid("space ID length".into()))?,
            );
            let request = RequestId::from_bytes(
                row.get::<_, Vec<u8>>(1)
                    .try_into()
                    .map_err(|_| StoreError::Invalid("request ID length".into()))?,
            );
            let claim = SeqClaim::from_record(
                request,
                Generation(i64_u64(row.get(2), "claim generation")?),
                &row.get::<_, Vec<u8>>(3),
            )?;
            if claim.closed_at.is_none_or(|t| t >= since) {
                claims.push((space, claim));
            }
        }
        Ok(claims)
    }

    async fn ensure_space(&self, space: SpaceId) -> StoreResult<()> {
        PostgresPrimaryStore::ensure_space(self, space).await
    }
    async fn generation(&self, space: SpaceId) -> StoreResult<Generation> {
        self.client()
            .await?
            .query_opt(
                "SELECT generation FROM sequencer WHERE space_id=$1",
                &[&space_bytes(space)],
            )
            .await
            .map_err(pg_error)?
            .map_or(Ok(Generation(0)), |row| {
                i64_u64(row.get(0), "generation").map(Generation)
            })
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
    async fn read_register(&self, space: SpaceId, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client().await?;
        client
            .query_opt(
                "SELECT value FROM registers WHERE space_id=$1 AND key=$2",
                &[&space.as_bytes().as_slice(), &key.0.as_slice()],
            )
            .await
            .map(|row| row.map(|row| row.get(0)))
            .map_err(pg_error)
    }

    async fn read_cursor(&self, space: SpaceId, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        self.client()
            .await?
            .query_opt(
                "SELECT cursor FROM cursors WHERE space_id=$1 AND recipient=$2",
                &[&space_bytes(space), &recipient.as_bytes().as_slice()],
            )
            .await
            .map_err(pg_error)?
            .map(|row| i64_u64(row.get(0), "cursor").map(Seq))
            .transpose()
    }

    async fn sequenced(&self, space: SpaceId, lease: SequencerLease) -> StoreResult<Self::Txn> {
        let turn = self.writers.enter(space).await?;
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
        if client
            .query_opt(
                "SELECT 1 FROM registers WHERE space_id=$1 AND key=$2",
                &[
                    &space_bytes(space),
                    &rtk_store::pending_transfer().0.as_slice(),
                ],
            )
            .await
            .map_err(pg_error)?
            .is_some()
        {
            return Err(StoreError::Fenced);
        }
        check_restore(&client, false).await?;
        Ok(PgSequencedTxn {
            _turn: turn,
            require_e1: false,
            client: Some(client),
            space,
            lease,
            items: Vec::new(),
        })
    }
}

/// A live transaction; reads and writes occur after the fence lock and before COMMIT.
pub struct PgSequencedTxn {
    require_e1: bool,
    client: Option<TransactionClient>,
    space: SpaceId,
    lease: SequencerLease,
    items: Vec<SequencedItem>,
    _turn: writers::Turn,
}
async fn clear_pointer(
    slot: &mut Option<TransactionClient>,
    space: SpaceId,
    recipient: DeviceId,
    seq: Seq,
) -> StoreResult<()> {
    let seq = u64_i64(seq.0, "sequence")?;
    let client = slot.take().ok_or(StoreError::Backend(
        "primary transaction unavailable".into(),
    ))?;
    let result = client
        .execute(
            "DELETE FROM queue_pointers WHERE space_id=$1 AND recipient=$2 AND seq=$3",
            &[&space_bytes(space), &recipient.as_bytes().as_slice(), &seq],
        )
        .await
        .map_err(pg_error);
    client.finish(slot, result).map(|_| ())
}

impl SequencedTxn for PgSequencedTxn {
    async fn transfer_space(
        mut self,
        holder: BrokerId,
        next: Seq,
        appointment: Vec<u8>,
    ) -> StoreResult<()> {
        // Changing the writer is an E1 decision even without a message.
        self.require_e1().await?;
        let generation = self.lease.generation.next().ok_or(StoreError::Fenced)?;
        if !self.items.is_empty() || self.lease.holder == holder {
            return Err(StoreError::Fenced);
        }
        self.put(
            StateTable::Registers,
            rtk_store::pending_transfer(),
            appointment,
        )
        .await?;
        self.put(
            StateTable::Registers,
            rtk_store::designated_broker(),
            holder.as_bytes().to_vec(),
        )
        .await?;
        let space = self.space;
        let client = self.client.as_ref().ok_or(StoreError::Fenced)?;
        check_restore(client, true).await?;
        let changed = client
            .execute(
                "UPDATE sequencer SET generation=$2, holder_id=$3 WHERE space_id=$1 AND next_seq=$4",
                &[
                    &space_bytes(space),
                    &u64_i64(generation.0, "generation")?,
                    &holder.as_bytes().as_slice(),
                    &u64_i64(next.0, "sequence")?,
                ],
            )
            .await
            .map_err(pg_error)?;
        if changed != 1 {
            return Err(StoreError::Fenced);
        }
        self.lease = SequencerLease::new(generation, holder);
        self.commit().await.map(|_| ())
    }

    async fn journal_values(
        &mut self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        if matches!(scope, Scope::Space(space) if space != self.space) {
            return Err(StoreError::Fenced);
        }
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = journal_values(&client, kind, scope, keys).await;
        client.finish(&mut self.client, result)
    }

    async fn require_e1(&mut self) -> StoreResult<()> {
        TransactionClient::require_e1(&mut self.client).await?;
        self.require_e1 = true;
        Ok(())
    }

    async fn delete(&mut self, table: StateTable, key: DedupKey) -> StoreResult<()> {
        self.client
            .as_ref()
            .ok_or(StoreError::Invalid(
                "primary transaction unavailable".into(),
            ))?
            .execute(
                &format!("DELETE FROM {} WHERE space_id=$1 AND key=$2", table.name()),
                &[&self.space.as_bytes().as_slice(), &key.0.as_slice()],
            )
            .await
            .map_err(pg_error)?;
        Ok(())
    }
    async fn append_ciphertext(
        &mut self,
        key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> StoreResult<SequencedItem> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {

            if let Some(row)=client.query_opt("SELECT seq,generation,dedup_key,ciphertext,burned FROM space_log WHERE space_id=$1 AND dedup_key=$2", &[&space_bytes(self.space), &key.0.as_slice()]).await.map_err(pg_error)? { if row.get::<_,bool>(4) {return Err(StoreError::Burned);} return row_to_item(self.space,row); }
            let row=client.query_one("SELECT next_seq FROM sequencer WHERE space_id=$1", &[&space_bytes(self.space)]).await.map_err(pg_error)?;
            let seq:i64=row.get(0);
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            client.execute("INSERT INTO space_log(space_id,seq,generation,dedup_key,ciphertext) VALUES ($1,$2,$3,$4,$5)", &[&space_bytes(self.space),&seq,&u64_i64(self.lease.generation.0,"generation")?,&key.0.as_slice(),&ciphertext]).await.map_err(pg_error)?;
            client.execute("UPDATE sequencer SET next_seq=$2 WHERE space_id=$1", &[&space_bytes(self.space),&next]).await.map_err(pg_error)?;
            Ok(SequencedItem { space:self.space,seq:Seq(i64_u64(seq,"sequence")?),generation:self.lease.generation,dedup_key:key,ciphertext })
        }.await;
        let item = client.finish(&mut self.client, result)?;
        self.items.push(item.clone());
        Ok(item)
    }
    async fn ciphertext(&mut self, seq: Seq) -> StoreResult<Option<Vec<u8>>> {
        read_ciphertext(&mut self.client, self.space, seq).await
    }
    async fn queue_recipients(
        &mut self,
        seq: Seq,
        recipients: Vec<DeviceId>,
        limit: usize,
    ) -> StoreResult<Vec<DeviceId>> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let seq = u64_i64(seq.0, "sequence")?;
            let space = space_bytes(self.space);
            let query = "SELECT EXISTS(SELECT 1 FROM space_log
                         WHERE space_id=$1 AND seq=$2 AND NOT burned)";
            let exists: bool = client.query_one(query, &[&space, &seq]).await.map_err(pg_error)?.get(0);
            if !exists {
                return Err(StoreError::Invalid("queue pointer has no ciphertext".into()));
            }
            let ids: Vec<_> = recipients.iter().map(|id| id.as_bytes().as_slice()).collect();
            let sql = "INSERT INTO queue_pointers(space_id,recipient,seq)
                       SELECT $1, pending.device, $3 FROM unnest($2::bytea[]) AS pending(device)
                       LEFT JOIN cursors c ON c.space_id=$1 AND c.recipient=pending.device
                       WHERE $3::bigint > COALESCE(c.cursor,0)
                       AND $4::bigint > (SELECT count(*) FROM queue_pointers q
                           WHERE q.space_id=$1 AND q.recipient=pending.device AND q.seq>COALESCE(c.cursor,0))
                       ON CONFLICT DO NOTHING RETURNING recipient";
            client.query(sql, &[&space, &ids, &seq, &limit]).await.map_err(pg_error)?.into_iter().map(|row| {
                let bytes = row.get::<_, Vec<u8>>(0);
                Ok(DeviceId::from_bytes(bytes.try_into().map_err(|_| StoreError::Invalid("recipient length".into()))?))
            }).collect()
        }.await;
        client.finish(&mut self.client, result)
    }
    async fn set_cursor(&mut self, recipient: DeviceId, cursor: Seq) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result=async { client.execute("INSERT INTO cursors VALUES ($1,$2,$3) ON CONFLICT(space_id,recipient) DO UPDATE SET cursor=GREATEST(cursors.cursor,excluded.cursor)", &[&space_bytes(self.space),&recipient.as_bytes().as_slice(),&u64_i64(cursor.0,"cursor")?]).await.map_err(pg_error)?; Ok(()) }.await;
        client.finish(&mut self.client, result)
    }
    async fn get_cursor(&mut self, recipient: DeviceId) -> StoreResult<Option<Seq>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let row = client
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
        client.finish(&mut self.client, result)
    }
    async fn queue(&mut self, recipient: DeviceId) -> StoreResult<Vec<Seq>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result=async { client.query("SELECT seq FROM queue_pointers WHERE space_id=$1 AND recipient=$2 ORDER BY seq", &[&space_bytes(self.space),&recipient.as_bytes().as_slice()]).await.map_err(pg_error)?.into_iter().map(|r|i64_u64(r.get(0),"sequence").map(Seq)).collect() }.await;
        client.finish(&mut self.client, result)
    }
    async fn clear_pointer(&mut self, recipient: DeviceId, seq: Seq) -> StoreResult<()> {
        clear_pointer(&mut self.client, self.space, recipient, seq).await
    }
    async fn prune_acknowledged(&mut self, recipient: DeviceId) -> StoreResult<u64> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = client.execute(
            "DELETE FROM queue_pointers WHERE space_id=$1 AND recipient=$2 AND seq <= (SELECT cursor FROM cursors WHERE space_id=$1 AND recipient=$2)",
            &[&space_bytes(self.space), &recipient.as_bytes().as_slice()],
        ).await.map_err(pg_error);
        client.finish(&mut self.client, result)
    }
    async fn get_claim(&mut self, request: RequestId) -> StoreResult<Option<SeqClaim>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            client
                .query_opt(
                    "SELECT generation,value FROM claims WHERE space_id=$1 AND key=$2",
                    &[&space_bytes(self.space), &request.as_bytes().as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| {
                    SeqClaim::from_record(
                        request,
                        Generation(i64_u64(r.get(0), "claim generation")?),
                        &r.get::<_, Vec<u8>>(1),
                    )
                })
                .transpose()
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            if claim.effect_class != rtk_types::EffectClass::E1 {
                check_restore(&client, true).await?;
            }
            write_claim(&client, self.space, &claim).await
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn get(&mut self, table: StateTable, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            Ok(client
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
        client.finish(&mut self.client, result)
    }
    async fn put(&mut self, table: StateTable, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = write_state(&client, self.space, table, key, &value).await;
        client.finish(&mut self.client, result)
    }
    async fn get_dedup(&mut self, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            Ok(client
                .query_opt(
                    "SELECT value FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2",
                    &[&space_bytes(self.space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| r.get(0)))
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn put_dedup(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<Vec<u8>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            client
                .execute(
                    "INSERT INTO sequenced_dedup(space_id,dedup_key,value) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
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
        client.finish(&mut self.client, result)
    }
    async fn ingest_once(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
        created: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
        retention: rtk_store::DedupRetention,
    ) -> StoreResult<Vec<u8>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result=async {
            let expiry=retention.expiry(created,now)?;
            client.execute("DELETE FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2 AND expires_at<=$3", &[&space_bytes(self.space),&key.0.as_slice(),&u64_i64(now.as_millis(),"dedup time")?]).await.map_err(pg_error)?;
            client.execute("INSERT INTO sequenced_dedup(space_id,dedup_key,value,expires_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&space_bytes(self.space),&key.0.as_slice(),&value,&u64_i64(expiry.as_millis(),"dedup expiry")?]).await.map_err(pg_error)?;
            Ok(client.query_one("SELECT value FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2", &[&space_bytes(self.space),&key.0.as_slice()]).await.map_err(pg_error)?.get(0))
        }.await;
        client.finish(&mut self.client, result)
    }
    async fn expire_dedup(&mut self, now: rtk_types::Timestamp) -> StoreResult<u64> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            client
                .execute(
                    "DELETE FROM sequenced_dedup WHERE space_id=$1 AND expires_at<=$2",
                    &[
                        &space_bytes(self.space),
                        &u64_i64(now.as_millis(), "dedup time")?,
                    ],
                )
                .await
                .map_err(pg_error)
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn commit(mut self) -> StoreResult<Vec<SequencedItem>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        rtk_env::failpoint!("sequenced.before_commit")
            .map_err(|_| StoreError::Backend("primary commit refused".into()))?;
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
        client.commit_sequenced(self.require_e1).await?;
        rtk_env::failpoint!("sequenced.after_commit").map_err(|_| StoreError::CommitUnknown)?;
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
        warn_unflushed(&observed);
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
        store.migrate().await.map_err(journal_failure)?;
        Ok(store)
    }
    /// The journal of a server that is gone, for reading alone. Nothing is created in it, and it
    /// qualifies for nothing, since its primary store is not there to compare with.
    pub fn of_lost_server(pool: Pool) -> Self {
        Self {
            pool,
            qualification: Qualification::LocalOnly,
        }
    }

    pub async fn check_layout(pool: &Pool) -> StoreResult<()> {
        let client = checked_client(pool).await.map_err(journal_failure)?;
        version(&client, Schema::Journal, rtk_store::JOURNAL_LAYOUT)
            .await
            .map_err(journal_failure)?;
        Ok(())
    }

    async fn migrate(&self) -> StoreResult<()> {
        let client = TransactionClient::begin_schema(checked_client(&self.pool).await?).await?;
        let version = version(&client, Schema::Journal, rtk_store::JOURNAL_LAYOUT).await?;
        client.batch_execute("CREATE TABLE IF NOT EXISTS journal_recovery(id INTEGER PRIMARY KEY CHECK(id=1),record BYTEA NOT NULL); CREATE TABLE IF NOT EXISTS journal_pending(scope BYTEA PRIMARY KEY,position BIGINT NOT NULL); CREATE TABLE IF NOT EXISTS journal_heads(scope BYTEA PRIMARY KEY,position BIGINT NOT NULL,generation BIGINT NOT NULL,hash BYTEA NOT NULL,holder_id BYTEA); CREATE TABLE IF NOT EXISTS journal_entries(scope BYTEA NOT NULL,position BIGINT NOT NULL,generation BIGINT NOT NULL,prev_hash BYTEA NOT NULL,dedup_key BYTEA NOT NULL,body BYTEA NOT NULL,hash BYTEA NOT NULL,PRIMARY KEY(scope,position),UNIQUE(scope,dedup_key));").await.map_err(pg_error)?;
        let migration = migrate_steps(&client, Schema::Journal, version, JOURNAL_STEPS).await?;
        client.commit().await?;
        migration.committed();
        Ok(())
    }
    async fn client(&self) -> StoreResult<Pooled> {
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

fn beside_names(names: &[rtk_store::Beside]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    names
        .iter()
        .map(|name| (name.entry.0.to_vec(), name.digest.to_vec()))
        .unzip()
}

impl JournalStore for PostgresJournalStore {
    async fn recovery(&self) -> StoreResult<Option<rtk_store::Recovery>> {
        self.client()
            .await?
            .query_opt("SELECT record FROM journal_recovery WHERE id=1", &[])
            .await
            .map_err(journal_error)?
            .map(|row| {
                rtk_codec::from_slice(&row.get::<_, Vec<u8>>(0))
                    .map_err(|e| StoreError::Invalid(e.to_string()))
            })
            .transpose()
    }

    async fn save_recovery(&self, record: &rtk_store::Recovery) -> StoreResult<()> {
        let (next, previous) = record.transition()?;
        let client = self.client().await?;
        let changed = match previous {
            None => {
                client
                    .execute(
                        "INSERT INTO journal_recovery VALUES(1,$1) ON CONFLICT DO NOTHING",
                        &[&next],
                    )
                    .await
            }
            Some(old) => {
                client
                    .execute(
                        "UPDATE journal_recovery SET record=$1 WHERE id=1 AND record=$2",
                        &[&next, &old],
                    )
                    .await
            }
        }
        .map_err(journal_error)?;
        if changed != 1 {
            return Err(StoreError::Fenced);
        }
        Ok(())
    }

    async fn holder(&self, scope: Scope) -> StoreResult<Option<BrokerId>> {
        self.client()
            .await?
            .query_opt(
                "SELECT holder_id FROM journal_heads WHERE scope=$1",
                &[&scope_bytes(scope)?],
            )
            .await
            .map_err(journal_error)?
            .and_then(|row| row.get::<_, Option<Vec<u8>>>(0))
            .map(|bytes| {
                bytes
                    .try_into()
                    .map(BrokerId::from_bytes)
                    .map_err(|_| StoreError::Invalid("journal holder length".into()))
            })
            .transpose()
    }

    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        self.client()
            .await?
            .query_opt(
                "SELECT e.position, e.generation, e.prev_hash, e.dedup_key, e.body, e.hash,
                        h.position, h.hash
                 FROM journal_entries e JOIN journal_heads h ON e.scope = h.scope
                 WHERE e.scope = $1 AND e.dedup_key = $2",
                &[&scope_bytes(scope)?, &key.0.as_slice()],
            )
            .await
            .map_err(journal_error)?
            .map(|row| {
                let position: i64 = row.get(0);
                let head_position: i64 = row.get(6);
                let head_hash: Vec<u8> = row.get(7);
                let entry = row_to_entry(scope, row)?;
                if position > head_position
                    || (position == head_position && entry.hash().0.as_slice() != head_hash)
                {
                    return Err(StoreError::Invalid(
                        "dedup entry is outside the committed head".into(),
                    ));
                }
                Ok(entry)
            })
            .transpose()
    }

    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.client()
            .await?
            .query("SELECT scope FROM journal_heads ORDER BY scope", &[])
            .await
            .map_err(journal_error)?
            .into_iter()
            .map(|r| {
                rtk_codec::from_slice(&r.get::<_, Vec<u8>>(0))
                    .map_err(|e| StoreError::Invalid(e.to_string()))
            })
            .collect()
    }

    async fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> StoreResult<Vec<(Scope, Option<u64>)>> {
        let start = after.map(scope_bytes).transpose()?.unwrap_or_default();
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.client().await?.query("SELECT scope,position FROM journal_pending WHERE scope > $1 ORDER BY scope LIMIT $2", &[&start, &limit]).await.map_err(journal_error)?
            .into_iter().map(|r| {
                let scope = rtk_codec::from_slice(&r.get::<_, Vec<u8>>(0)).map_err(|e| StoreError::Invalid(e.to_string()))?;
                Ok((scope, Some(i64_u64(r.get(1), "journal position")?)))
            }).collect()
    }

    async fn acknowledge_applications(&self, applied: &[(Scope, u64)]) -> StoreResult<()> {
        let mut keys = Vec::with_capacity(applied.len());
        let mut positions = Vec::with_capacity(applied.len());
        for &(scope, position) in applied {
            keys.push(scope_bytes(scope)?);
            positions.push(u64_i64(position, "journal position")?);
        }
        self.client().await?.execute("DELETE FROM journal_pending p USING unnest($1::bytea[], $2::bigint[]) AS a(scope,position) WHERE p.scope=a.scope AND p.position <= a.position", &[&keys, &positions]).await.map_err(journal_error)?;
        Ok(())
    }

    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.load_head(scope).await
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
        let client = self.client().await?;
        let limit = i64::try_from(max).unwrap_or(i64::MAX);
        let rows = if let Ok(bound) = i64::try_from(bytes) {
            // Limit before transferring bytea values into the client.
            client.query("WITH page AS (
                SELECT position, generation, prev_hash, dedup_key, body, hash
                FROM journal_entries WHERE scope=$1 AND position >= $2 AND position <= COALESCE((SELECT position FROM journal_heads WHERE scope=$1),0)
                ORDER BY position LIMIT $3)
                SELECT * FROM (SELECT *, sum(octet_length(body)) OVER (ORDER BY position) AS used FROM page) entries
                WHERE position=GREATEST($2,1) OR used <= $4 ORDER BY position",
                &[&scope_bytes(scope)?, &u64_i64(position,"storage integer")?, &limit, &bound]).await.map_err(journal_error)?
        } else {
            client.query("SELECT position,generation,prev_hash,dedup_key,body,hash FROM journal_entries WHERE scope=$1 AND position >= $2 AND position <= COALESCE((SELECT position FROM journal_heads WHERE scope=$1),0) ORDER BY position LIMIT $3", &[&scope_bytes(scope)?, &u64_i64(position, "storage integer")?, &limit]).await.map_err(journal_error)?
        };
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
        client.execute("INSERT INTO journal_heads(scope,position,generation,hash,holder_id) VALUES ($1,0,0,$2,NULL) ON CONFLICT DO NOTHING", &[&key,&EntryHash::GENESIS.0.as_slice()]).await.map_err(journal_error)?;
        let row = client
            .query_opt(
                "SELECT position,generation,hash,holder_id FROM journal_heads WHERE scope=$1 FOR UPDATE",
                &[&key],
            )
            .await
            .map_err(journal_error)?;
        let row = row.ok_or_else(|| StoreError::Invalid("missing journal fence".into()))?;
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
        if generation.0 == current && current_holder.is_some() {
            client.commit().await.map_err(journal_failure)?;
            return Ok(());
        }
        rtk_env::failpoint!("journal.advance_generation").map_err(|_| StoreError::Unavailable)?;
        client.execute("UPDATE journal_heads SET generation=$2,holder_id=$3 WHERE scope=$1 AND generation <= $2", &[&key,&u64_i64(generation.0, "storage integer")?,&holder.as_bytes().as_slice()]).await.map_err(journal_error)?;
        client.commit().await.map_err(journal_failure)
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        let generation = lease.generation;
        let client = TransactionClient::begin(self.client().await?)
            .await
            .map_err(journal_failure)?;
        let key = scope_bytes(scope)?;
        client.execute("INSERT INTO journal_heads(scope,position,generation,hash,holder_id) VALUES ($1,0,0,$2,NULL) ON CONFLICT DO NOTHING", &[&key,&EntryHash::GENESIS.0.as_slice()]).await.map_err(journal_error)?;

        let row = client
            .query_opt(
                "SELECT position,generation,hash,holder_id FROM journal_heads WHERE scope=$1 FOR UPDATE",
                &[&key],
            )
            .await
            .map_err(journal_error)?;
        let holder = row
            .as_ref()
            .and_then(|r| r.get::<_, Option<Vec<u8>>>(3))
            .unwrap_or_else(|| vec![0; 32]);
        if holder != lease.holder.as_bytes() {
            return Err(StoreError::Fenced);
        }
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
        if generation != current_gen {
            return Err(StoreError::Fenced);
        }
        if let Some(row) = client.query_opt("SELECT position,generation,prev_hash,dedup_key,body,hash FROM journal_entries WHERE scope=$1 AND dedup_key=$2", &[&key,&dedup_key.0.as_slice()]).await.map_err(journal_error)? { let entry=row_to_entry(scope,row)?; if entry.position()>current_pos || (entry.position()==current_pos && entry.hash()!=current_hash) {return Err(StoreError::Invalid("dedup entry is outside the committed head".into()));} client.commit().await.map_err(journal_failure)?; return Ok(AppendOutcome::Deduplicated(entry)); }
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
        client.execute("WITH advanced AS (
            INSERT INTO journal_heads(scope,position,generation,hash) VALUES ($1,$2,$3,$4)
            ON CONFLICT(scope) DO UPDATE SET position=excluded.position,generation=excluded.generation,hash=excluded.hash
            RETURNING scope,position)
            INSERT INTO journal_pending SELECT scope,position FROM advanced
            ON CONFLICT(scope) DO UPDATE SET position=excluded.position", &[&key,&u64_i64(position, "storage integer")?,&u64_i64(generation.0, "storage integer")?,&entry.hash().0.as_slice()]).await.map_err(journal_error)?;
        client.commit().await.map_err(journal_failure)?;
        Ok(AppendOutcome::Committed(entry.head()))
    }
    async fn put_beside(
        &self,
        scope: Scope,
        name: rtk_store::Beside,
        bytes: Vec<u8>,
    ) -> StoreResult<()> {
        self.client()
            .await?
            .execute(
                "INSERT INTO journal_beside VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &[
                    &scope_bytes(scope)?,
                    &name.entry.0.as_slice(),
                    &name.digest.as_slice(),
                    &bytes,
                ],
            )
            .await
            .map(drop)
            .map_err(journal_error)
    }
    async fn beside(
        &self,
        scope: Scope,
        names: Vec<rtk_store::Beside>,
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let (entries, digests) = beside_names(&names);
        Ok(self
            .client()
            .await?
            .query(
                "SELECT b.body FROM unnest($2::bytea[],$3::bytea[]) WITH ORDINALITY AS n(entry,digest,at)
                 LEFT JOIN journal_beside b ON b.scope=$1 AND b.dedup_key=n.entry AND b.digest=n.digest
                 ORDER BY n.at",
                &[&scope_bytes(scope)?, &entries, &digests],
            )
            .await
            .map_err(journal_error)?
            .into_iter()
            .map(|row| row.get(0))
            .collect())
    }
    async fn forget_beside(&self, scope: Scope, names: Vec<rtk_store::Beside>) -> StoreResult<()> {
        let (entries, digests) = beside_names(&names);
        self.client()
            .await?
            .execute(
                "DELETE FROM journal_beside b USING unnest($2::bytea[],$3::bytea[]) AS n(entry,digest)
                 WHERE b.scope=$1 AND b.dedup_key=n.entry AND b.digest=n.digest",
                &[&scope_bytes(scope)?, &entries, &digests],
            )
            .await
            .map(drop)
            .map_err(journal_error)
    }
    fn qualification(&self) -> Qualification {
        self.qualification
    }
}

/// The primary's object-journal index (§19). Supply a separate pool to the
/// same database: every ordinary connection could already hold an apply lock
/// while its writer waits for a hint to commit.
pub struct PostgresObjectIndex(pub Pool);

impl rtk_store::ObjectJournalIndex for PostgresObjectIndex {
    fn record(&self, kind: JournalKind, scope: Scope, position: u64) -> rtk_store::ApplyFuture<'_> {
        Box::pin(async move {
            checked_client(&self.0).await?.execute(
                "INSERT INTO object_pending(kind,scope,position) VALUES ($1,$2,$3)
                 ON CONFLICT(kind,scope) DO UPDATE SET position=GREATEST(object_pending.position,excluded.position)",
                &[&kind.name(), &scope_bytes(scope)?, &u64_i64(position, "journal position")?],
            ).await.map_err(pg_error)?;
            Ok(())
        })
    }

    fn page(
        &self,
        kind: JournalKind,
        after: Option<Scope>,
        limit: usize,
    ) -> rtk_store::PendingPage<'_> {
        Box::pin(async move {
            let start = after.map(scope_bytes).transpose()?.unwrap_or_default();
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            checked_client(&self.0).await?.query(
                "SELECT scope,position FROM object_pending WHERE kind=$1 AND scope>$2 ORDER BY scope LIMIT $3",
                &[&kind.name(), &start, &limit],
            ).await.map_err(pg_error)?.into_iter().map(|row| {
                let scope = rtk_codec::from_slice(&row.get::<_, Vec<u8>>(0)).map_err(|e| StoreError::Invalid(e.to_string()))?;
                Ok((scope, i64_u64(row.get(1), "journal position")?))
            }).collect()
        })
    }

    fn acknowledge<'a>(
        &'a self,
        kind: JournalKind,
        applied: &'a [(Scope, u64)],
    ) -> rtk_store::ApplyFuture<'a> {
        Box::pin(async move {
            let mut keys = Vec::with_capacity(applied.len());
            let mut positions = Vec::with_capacity(applied.len());
            for &(scope, position) in applied {
                keys.push(scope_bytes(scope)?);
                positions.push(u64_i64(position, "journal position")?);
            }
            checked_client(&self.0).await?.execute(
                "DELETE FROM object_pending p USING unnest($2::bytea[], $3::bigint[]) AS a(scope,position)
                 WHERE p.kind=$1 AND p.scope=a.scope AND p.position<=a.position",
                &[&kind.name(), &keys, &positions],
            ).await.map_err(pg_error)?;
            Ok(())
        })
    }
}

pub struct PgApplyTxn {
    require_e1: bool,
    client: Option<TransactionClient>,
    next_ping: tokio::time::Instant,
    kind: JournalKind,
    head: JournalHead,
}
// Leave room for scheduling and the round trip within the ten-second server limit.
const PING_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3);
async fn journal_values(
    client: &Pooled,
    kind: JournalKind,
    scope: Scope,
    keys: &[DedupKey],
) -> StoreResult<Vec<Option<Vec<u8>>>> {
    let keys: Vec<_> = keys.iter().map(|key| key.0.as_slice()).collect();
    client
        .query(
            "SELECT j.value FROM unnest($3::bytea[]) WITH ORDINALITY AS k(id, ord)
         LEFT JOIN journal_state j ON j.kind=$1 AND j.scope=$2 AND j.key=k.id ORDER BY k.ord",
            &[&kind.name(), &scope_bytes(scope)?, &keys],
        )
        .await
        .map_err(pg_error)?
        .into_iter()
        .map(|r| r.try_get(0).map_err(pg_error))
        .collect()
}

async fn lock_progress(
    client: &Pooled,
    kind: JournalKind,
    scope: Scope,
) -> StoreResult<JournalHead> {
    client
        .execute(
            "INSERT INTO journal_progress VALUES ($1,$2,0,0,$3) ON CONFLICT DO NOTHING",
            &[
                &kind.name(),
                &scope_bytes(scope)?,
                &EntryHash::GENESIS.0.as_slice(),
            ],
        )
        .await
        .map_err(pg_error)?;
    let row=client.query_one("SELECT position,generation,hash FROM journal_progress WHERE kind=$1 AND scope=$2 FOR UPDATE", &[&kind.name(),&scope_bytes(scope)?]).await.map_err(pg_error)?;
    progress_head(scope, row)
}

impl JournalApplier for PostgresPrimaryStore {
    async fn begin_gap_mark(
        &self,
        space: SpaceId,
        key: DedupKey,
    ) -> StoreResult<(Self::ApplyTxn, Option<Vec<u8>>)> {
        let mut tx = self
            .begin_apply(JournalKind::Evidence, Scope::Space(space), None)
            .await?;
        let client = tx.client.as_mut().ok_or(StoreError::Fenced)?;
        lock_progress(client, JournalKind::Evidence, Scope::Deployment).await?;
        let completed = journal_values(client, JournalKind::Evidence, Scope::Deployment, &[key])
            .await?
            .pop()
            .flatten();
        Ok((tx, completed))
    }
    type ApplyTxn = PgApplyTxn;
    async fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> StoreResult<Self::ApplyTxn> {
        let client = TransactionClient::begin(self.client().await?).await?;
        if let Scope::Space(space) = scope {
            client
                .execute(
                    "INSERT INTO sequencer VALUES ($1,0,$2,1) ON CONFLICT DO NOTHING",
                    &[&space_bytes(space), &[0u8; 32].as_slice()],
                )
                .await
                .map_err(pg_error)?;

            let row=client.query_opt("SELECT generation,holder_id,next_seq FROM sequencer WHERE space_id=$1 FOR UPDATE", &[&space_bytes(space)]).await.map_err(pg_error)?;
            if let Some(lease) = lease {
                let row = row.ok_or(StoreError::Fenced)?;
                let (generation, holder, _) = read_fence(&row)?;
                if generation != lease.generation || holder != *lease.holder.as_bytes() {
                    return Err(StoreError::Fenced);
                }
            }
        }
        let head = lock_progress(&client, kind, scope).await?;
        if lease.is_some() {
            check_restore(&client, true).await?;
        }
        Ok(PgApplyTxn {
            require_e1: false,
            client: Some(client),
            next_ping: tokio::time::Instant::now() + PING_INTERVAL,
            kind,
            head,
        })
    }
    async fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> StoreResult<Vec<(u64, Scope, u64)>> {
        let client = self.client().await?;
        let rows = match after {
            Some(cursor) => client.query("SELECT id,scope,position FROM applied_revocations WHERE id > $1 ORDER BY id LIMIT $2",
                &[&u64_i64(cursor, "cursor")?, &u64_i64(limit as u64, "limit")?]).await,
            None => client.query("SELECT id,scope,position FROM applied_revocations ORDER BY id DESC LIMIT 1", &[]).await,
        }.map_err(pg_error)?;
        rows.into_iter()
            .map(|row| {
                Ok((
                    i64_u64(row.get(0), "cursor")?,
                    rtk_codec::from_slice(&row.get::<_, Vec<u8>>(1))
                        .map_err(|e| StoreError::Invalid(e.to_string()))?,
                    i64_u64(row.get(2), "position")?,
                ))
            })
            .collect()
    }
    async fn applied_head(&self, kind: JournalKind, scope: Scope) -> StoreResult<JournalHead> {
        let client = self.client().await?;
        client
            .query_opt(
                "SELECT position,generation,hash FROM journal_progress WHERE kind=$1 AND scope=$2",
                &[&kind.name(), &scope_bytes(scope)?],
            )
            .await
            .map_err(pg_error)?
            .map(|r| progress_head(scope, r))
            .unwrap_or_else(|| Ok(JournalHead::genesis(scope)))
    }
    async fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client().await?;
        Ok(client
            .query_opt(
                "SELECT value FROM journal_state WHERE kind=$1 AND scope=$2 AND key=$3",
                &[&kind.name(), &scope_bytes(scope)?, &key.0.as_slice()],
            )
            .await
            .map_err(pg_error)?
            .map(|r| r.get(0)))
    }
    async fn states(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let client = self.client().await?;
        journal_values(&client, kind, scope, keys).await
    }
    async fn contains_either(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: [DedupKey; 2],
    ) -> StoreResult<bool> {
        let client = self.client().await?;
        let query = client
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM journal_state
            WHERE kind=$1 AND scope=$2 AND key IN ($3,$4))",
            )
            .await
            .map_err(pg_error)?;
        let row = client
            .query_one(
                &query,
                &[
                    &kind.name(),
                    &scope_bytes(scope)?,
                    &keys[0].0.as_slice(),
                    &keys[1].0.as_slice(),
                ],
            )
            .await
            .map_err(pg_error)?;
        row.try_get(0).map_err(pg_error)
    }
}
async fn read_ciphertext(
    slot: &mut Option<TransactionClient>,
    space: SpaceId,
    seq: Seq,
) -> StoreResult<Option<Vec<u8>>> {
    let seq = u64_i64(seq.0, "sequence")?;
    let client = slot.take().ok_or(StoreError::Backend(
        "primary transaction unavailable".into(),
    ))?;
    let sql = "SELECT ciphertext FROM space_log
                   WHERE space_id=$1 AND seq=$2 AND NOT burned";
    let result = client
        .query_opt(sql, &[&space_bytes(space), &seq])
        .await
        .map(|row| row.map(|r| r.get(0)))
        .map_err(pg_error);
    client.finish(slot, result)
}

impl ApplyTxn for PgApplyTxn {
    async fn journal_io<R: Send>(&mut self, io: impl Future<Output = R> + Send) -> StoreResult<R> {
        // Share one deadline across the head, dedup, append and page reads.
        // Only the caller polls this timer. A frozen runtime still loses its locks.
        tokio::pin!(io);
        loop {
            tokio::select! {
                biased;
                () = tokio::time::sleep_until(self.next_ping) => {
                    let client = self.client.take().ok_or(StoreError::Fenced)?;
                    client.batch_execute("SELECT 1").await.map_err(pg_error)?;
                    self.client = Some(client);
                    self.next_ping = tokio::time::Instant::now() + PING_INTERVAL;
                }
                result = &mut io => return Ok(result),
            }
        }
    }

    async fn require_e1(&mut self) -> StoreResult<()> {
        TransactionClient::require_e1(&mut self.client).await?;
        self.require_e1 = true;
        Ok(())
    }

    async fn apply_sequenced(
        &mut self,
        item: SequencedItem,
        recipients: Vec<DeviceId>,
        acknowledgement: Vec<u8>,
    ) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            if self.head.scope != Scope::Space(item.space) { return Err(StoreError::Invalid("message scope mismatch".into())); }
            let space = space_bytes(item.space);
            if let Some(row) = client.query_opt("SELECT seq,generation,ciphertext,burned FROM space_log WHERE space_id=$1 AND dedup_key=$2", &[&space,&item.dedup_key.0.as_slice()]).await.map_err(pg_error)? {
                if row.get::<_,i64>(0) != u64_i64(item.seq.0,"sequence")? || row.get::<_,i64>(1) != u64_i64(item.generation.0,"generation")?
                    || (!row.get::<_,bool>(3) && row.get::<_,Vec<u8>>(2) != item.ciphertext) {
                    return Err(StoreError::Invalid("journaled message conflict".into()));
                }
                let saved: Vec<u8> = client.query_one("SELECT value FROM sequenced_dedup WHERE space_id=$1 AND dedup_key=$2", &[&space,&item.dedup_key.0.as_slice()]).await.map_err(pg_error)?.get(0);
                if saved != acknowledgement { return Err(StoreError::Invalid("acknowledgement conflict".into())); }
                return Ok(());
            }
            let seq = u64_i64(item.seq.0,"sequence")?;
            let next=seq.checked_add(1).ok_or_else(||StoreError::Invalid("sequence overflow".into()))?;
            client.execute("INSERT INTO space_log(space_id,seq,generation,dedup_key,ciphertext) VALUES ($1,$2,$3,$4,$5)",
                &[&space,&seq,&u64_i64(item.generation.0,"generation")?,&item.dedup_key.0.as_slice(),&item.ciphertext]).await.map_err(pg_error)?;
            client.execute("UPDATE sequencer SET next_seq=GREATEST(next_seq,$2) WHERE space_id=$1", &[&space,&next]).await.map_err(pg_error)?;
            client.execute("INSERT INTO sequenced_dedup(space_id,dedup_key,value) VALUES ($1,$2,$3)", &[&space,&item.dedup_key.0.as_slice(),&acknowledgement]).await.map_err(pg_error)?;
            for recipient in recipients {
                client.execute("INSERT INTO queue_pointers SELECT $1,$2,$3 WHERE $3 > COALESCE((SELECT cursor FROM cursors WHERE space_id=$1 AND recipient=$2),0) ON CONFLICT DO NOTHING", &[&space,&recipient.as_bytes().as_slice(),&seq]).await.map_err(pg_error)?;
            }
            Ok(())
        }.await;
        client.finish(&mut self.client, result)
    }

    fn head(&self) -> JournalHead {
        self.head
    }
    async fn claims(&mut self) -> StoreResult<Vec<SeqClaim>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let Scope::Space(space) = self.head.scope else {
                return Ok(Vec::new());
            };
            client
                .query(
                    "SELECT key,generation,value FROM claims WHERE space_id=$1",
                    &[&space_bytes(space)],
                )
                .await
                .map_err(pg_error)?
                .into_iter()
                .map(|r| {
                    let request = RequestId::from_bytes(
                        r.get::<_, Vec<u8>>(0)
                            .try_into()
                            .map_err(|_| StoreError::Invalid("request ID length".into()))?,
                    );
                    SeqClaim::from_record(
                        request,
                        Generation(i64_u64(r.get(1), "generation")?),
                        &r.get::<_, Vec<u8>>(2),
                    )
                })
                .collect()
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn claim(&mut self, request: RequestId) -> StoreResult<Option<SeqClaim>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let Scope::Space(space) = self.head.scope else {
                return Ok(None);
            };
            client
                .query_opt(
                    "SELECT generation,value FROM claims WHERE space_id=$1 AND key=$2",
                    &[&space_bytes(space), &request.as_bytes().as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| {
                    SeqClaim::from_record(
                        request,
                        Generation(i64_u64(r.get(0), "generation")?),
                        &r.get::<_, Vec<u8>>(1),
                    )
                })
                .transpose()
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn get(&mut self, key: DedupKey) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            Ok(client
                .query_opt(
                    "SELECT value FROM journal_state WHERE kind=$1 AND scope=$2 AND key=$3",
                    &[
                        &self.kind.name(),
                        &scope_bytes(self.head.scope)?,
                        &key.0.as_slice(),
                    ],
                )
                .await
                .map_err(pg_error)?
                .map(|r| r.get(0)))
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn get_many(&mut self, keys: &[DedupKey]) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = journal_values(&client, self.kind, self.head.scope, keys).await;
        client.finish(&mut self.client, result)
    }

    async fn put_many(
        &mut self,
        entries: std::collections::BTreeMap<DedupKey, Vec<u8>>,
    ) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let (keys, values): (Vec<_>, Vec<_>) = entries
                .iter()
                .map(|(key, value)| (key.0.as_slice(), value.as_slice()))
                .unzip();
            client
                .execute(
                    "INSERT INTO journal_state(kind,scope,key,value)
                 SELECT $1,$2,k.id,k.data FROM unnest($3::bytea[], $4::bytea[]) AS k(id,data)
                 ON CONFLICT(kind,scope,key) DO UPDATE SET value=excluded.value",
                    &[
                        &self.kind.name(),
                        &scope_bytes(self.head.scope)?,
                        &keys,
                        &values,
                    ],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn put(&mut self, key: DedupKey, value: Vec<u8>) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result=async {client.execute("INSERT INTO journal_state VALUES ($1,$2,$3,$4) ON CONFLICT(kind,scope,key) DO UPDATE SET value=excluded.value", &[&self.kind.name(),&scope_bytes(self.head.scope)?,&key.0.as_slice(),&value]).await.map_err(pg_error)?;Ok(())}.await;
        client.finish(&mut self.client, result)
    }
    async fn delete(&mut self, key: DedupKey) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            client
                .execute(
                    "DELETE FROM journal_state WHERE kind=$1 AND scope=$2 AND key=$3",
                    &[
                        &self.kind.name(),
                        &scope_bytes(self.head.scope)?,
                        &key.0.as_slice(),
                    ],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn get_sequenced(
        &mut self,
        table: StateTable,
        key: DedupKey,
    ) -> StoreResult<Option<Vec<u8>>> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let space = space_scope(self.head.scope)?;
            Ok(client
                .query_opt(
                    &format!(
                        "SELECT value FROM {} WHERE space_id=$1 AND key=$2",
                        table.name()
                    ),
                    &[&space_bytes(space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?
                .map(|r| r.get(0)))
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn put_sequenced(
        &mut self,
        table: StateTable,
        key: DedupKey,
        value: Vec<u8>,
    ) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result =
            async { write_state(&client, space_scope(self.head.scope)?, table, key, &value).await }
                .await;
        client.finish(&mut self.client, result)
    }
    async fn delete_sequenced(&mut self, table: StateTable, key: DedupKey) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let space = space_scope(self.head.scope)?;
            client
                .execute(
                    &format!("DELETE FROM {} WHERE space_id=$1 AND key=$2", table.name()),
                    &[&space_bytes(space), &key.0.as_slice()],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn put_claim(&mut self, claim: SeqClaim) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result =
            async { write_claim(&client, space_scope(self.head.scope)?, &claim).await }.await;
        client.finish(&mut self.client, result)
    }
    async fn ciphertext(&mut self, seq: Seq) -> StoreResult<Option<Vec<u8>>> {
        read_ciphertext(&mut self.client, space_scope(self.head.scope)?, seq).await
    }
    async fn replace_ciphertext(&mut self, seq: Seq, item: Vec<u8>) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let space = space_scope(self.head.scope)?;
            let seq = u64_i64(seq.0, "log sequence")?;
            client
                .execute(
                    "UPDATE space_log SET ciphertext=$3 WHERE space_id=$1 AND seq=$2 AND NOT burned",
                    &[&space_bytes(space), &seq, &item],
                )
                .await
                .map(drop)
                .map_err(pg_error)
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn clear_pointer(&mut self, recipient: DeviceId, seq: Seq) -> StoreResult<()> {
        clear_pointer(
            &mut self.client,
            space_scope(self.head.scope)?,
            recipient,
            seq,
        )
        .await
    }

    async fn burn_ciphertext(&mut self, seq: Seq) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            let space = space_scope(self.head.scope)?;
            let seq = u64_i64(seq.0, "burn sequence")?;
            let next = seq
                .checked_add(1)
                .ok_or_else(|| StoreError::Invalid("burn sequence overflow".into()))?;
            client
                .execute(
                    "UPDATE space_log SET ciphertext=$3,burned=true WHERE space_id=$1 AND seq=$2",
                    &[&space_bytes(space), &seq, &b"".as_slice()],
                )
                .await
                .map_err(pg_error)?;
            client
                .execute(
                    "DELETE FROM queue_pointers WHERE space_id=$1 AND seq=$2",
                    &[&space_bytes(space), &seq],
                )
                .await
                .map_err(pg_error)?;
            client
                .execute(
                    "UPDATE sequencer SET next_seq=GREATEST(next_seq,$2) WHERE space_id=$1",
                    &[&space_bytes(space), &next],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn index_revocation(&mut self, position: u64) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result = async {
            // Sequence allocation alone can commit out of order. Serialize writers of this
            // index through commit so a reader never skips a still invisible row.
            client
                .batch_execute("LOCK TABLE applied_revocations IN SHARE ROW EXCLUSIVE MODE")
                .await
                .map_err(pg_error)?;
            client
                .execute(
                    "INSERT INTO applied_revocations(scope,position) VALUES ($1,$2)",
                    &[
                        &scope_bytes(self.head.scope)?,
                        &u64_i64(position, "position")?,
                    ],
                )
                .await
                .map_err(pg_error)?;
            Ok(())
        }
        .await;
        client.finish(&mut self.client, result)
    }
    async fn record_applied(&mut self, entry: &JournalEntry) -> StoreResult<()> {
        let client = self.client.take().ok_or(StoreError::Backend(
            "primary transaction unavailable".into(),
        ))?;
        let result=async {
            rtk_proto::verify_chain(&self.head,std::slice::from_ref(entry)).map_err(|e|StoreError::Invalid(e.to_string()))?;
            client.execute("UPDATE journal_progress SET position=$3,generation=$4,hash=$5 WHERE kind=$1 AND scope=$2", &[&self.kind.name(),&scope_bytes(self.head.scope)?,&u64_i64(entry.position(),"position")?,&u64_i64(entry.generation().0,"generation")?,&entry.hash().0.as_slice()]).await.map_err(pg_error)?;Ok(())
        }.await;
        client.finish(&mut self.client, result)?;
        self.head = entry.head();
        Ok(())
    }
    async fn commit(mut self) -> StoreResult<()> {
        self.client
            .take()
            .ok_or(StoreError::Backend(
                "primary transaction unavailable".into(),
            ))?
            .commit_sequenced(self.require_e1)
            .await
    }
}
fn space_scope(scope: Scope) -> StoreResult<SpaceId> {
    match scope {
        Scope::Space(space) => Ok(space),
        _ => Err(StoreError::Invalid(
            "sequenced state requires a space scope".into(),
        )),
    }
}
async fn write_claim(
    client: &TransactionClient,
    space: SpaceId,
    claim: &SeqClaim,
) -> StoreResult<()> {
    if let Some(row) = client
        .query_opt(
            "SELECT generation,value FROM claims WHERE space_id=$1 AND key=$2",
            &[&space_bytes(space), &claim.request.as_bytes().as_slice()],
        )
        .await
        .map_err(pg_error)?
    {
        let old = SeqClaim::from_record(
            claim.request,
            Generation(i64_u64(row.get(0), "generation")?),
            &row.get::<_, Vec<u8>>(1),
        )?;
        if old.generation == claim.generation
            && (old.executor != claim.executor
                || old.executor_key != claim.executor_key
                || old.effect_class != claim.effect_class)
        {
            return Err(StoreError::Fenced);
        }
    }
    let n=client.execute("INSERT INTO claims VALUES ($1,$2,$3,$4) ON CONFLICT(space_id,key) DO UPDATE SET generation=excluded.generation,value=excluded.value WHERE claims.generation<=excluded.generation", &[&space_bytes(space),&claim.request.as_bytes().as_slice(),&u64_i64(claim.generation.0,"generation")?,&claim.to_record()?]).await.map_err(pg_error)?;
    if n == 0 {
        Err(StoreError::Fenced)
    } else {
        Ok(())
    }
}
fn progress_head(scope: Scope, row: Row) -> StoreResult<JournalHead> {
    Ok(JournalHead {
        scope,
        position: i64_u64(row.get(0), "position")?,
        generation: Generation(i64_u64(row.get(1), "generation")?),
        hash: EntryHash(
            row.get::<_, Vec<u8>>(2)
                .try_into()
                .map_err(|_| StoreError::Invalid("applied hash length".into()))?,
        ),
    })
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
    let failure = StoreError::Backend(format!("{error:?}"));
    rtk_env::log::failure(
        rtk_env::log::Step::Transaction,
        &rtk_types::HasOutcome::outcome(&failure),
    );
    failure
}

fn i64_u64(value: i64, field: &'static str) -> StoreResult<u64> {
    u64::try_from(value).map_err(|_| StoreError::Invalid(format!("negative {field}")))
}

fn u64_i64(value: u64, field: &str) -> StoreResult<i64> {
    i64::try_from(value)
        .map_err(|_| StoreError::Invalid(format!("{field} exceeds PostgreSQL range")))
}

async fn checked_client(pool: &Pool) -> StoreResult<Pooled> {
    let client = Pooled::get(pool).await.map_err(pg_error)?;
    let row=client.query_one("SELECT inet_client_addr() IS NULL, COALESCE((SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid()), '')", &[]).await.map_err(pg_error)?;
    if !row.get::<_, bool>(0) && row.get::<_, String>(1) != "TLSv1.3" {
        client.discard();
        return Err(StoreError::Invalid(
            "PostgreSQL TCP requires TLS 1.3".into(),
        ));
    }
    client
        .batch_execute(
            // §25 C3: a stuck transaction holds its space's row lock. The role's own limit counts;
            // where it has none, this one does. An older server has no such setting and is refused
            // for its version.
            "SET synchronous_commit=on; SET default_transaction_isolation='read committed';
             SELECT set_config('transaction_timeout', '10min', false)
             WHERE current_setting('transaction_timeout', true) = '0'",
        )
        .await
        .map_err(pg_error)?;
    Ok(client)
}
async fn topology(client: &Pooled) -> StoreResult<Topology> {
    let row=client.query_one("SELECT current_setting('server_version_num'),current_setting('synchronous_commit'),current_setting('synchronous_standby_names'), current_setting('fsync')='on' AND current_setting('full_page_writes')='on'", &[]).await.map_err(pg_error)?;
    parse_topology(&row)
}

fn parse_topology(row: &Row) -> StoreResult<Topology> {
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
        flushes: row.get(3),
    })
}

/// §19. A commit that a power cut can take back is no commit point, and only the operator can
/// change these settings.
fn warn_unflushed(topology: &Topology) {
    if !topology.flushes {
        rtk_env::note!(
            Warn,
            rtk_env::log::Step::Storage,
            "this PostgreSQL server runs with fsync or full_page_writes off: acknowledged writes may be lost on a crash. Neither E1 on this primary nor independent journals on this server qualify. Turn both on"
        );
    }
}
async fn cluster_id(client: &Pooled) -> StoreResult<String> {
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
        StoreError::Backend(_) => {
            rtk_env::note!(
                Error,
                rtk_env::log::Step::Journal,
                "PostgreSQL journal unavailable",
                outcome = rtk_types::Outcome::JournalUnavailable
            );
            StoreError::Unavailable
        }
        other => other,
    }
}

impl rtk_store::LabelRecordStore for PostgresPrimaryStore {
    async fn label_records(
        &self,
        space: SpaceId,
        kind: rtk_store::LabelRecordKind,
        from: u64,
        max: usize,
    ) -> StoreResult<Vec<rtk_store::LabelRecord>> {
        let client = self.client().await?;
        let table = StateTable::from(kind).name();
        client.query(&format!("SELECT position,key,value FROM {table} WHERE space_id=$1 AND position>=$2 ORDER BY position LIMIT $3"), &[&space_bytes(space),&u64_i64(from,"label position")?,&i64::try_from(max).unwrap_or(i64::MAX)]).await.map_err(pg_error)?.into_iter().map(|row| {
            let key:Vec<u8>=row.get(1);
            Ok(rtk_store::LabelRecord { position:i64_u64(row.get(0),"label position")?, key:DedupKey(key.try_into().map_err(|_|StoreError::Invalid("label key length".into()))?), value:row.get(2) })
        }).collect()
    }
}
async fn write_state(
    client: &TransactionClient,
    space: SpaceId,
    table: StateTable,
    key: DedupKey,
    value: &[u8],
) -> StoreResult<()> {
    let name = table.name();
    if table.append_only() {
        if let Some(row) = client
            .query_opt(
                &format!("SELECT value FROM {name} WHERE space_id=$1 AND key=$2"),
                &[&space_bytes(space), &key.0.as_slice()],
            )
            .await
            .map_err(pg_error)?
        {
            let prior: Vec<u8> = row.get(0);
            return if prior == value {
                Ok(())
            } else {
                Err(StoreError::Invalid(
                    "append-only label record differs".into(),
                ))
            };
        }
        client.execute(&format!("INSERT INTO {name}(space_id,key,value,position) SELECT $1,$2,$3,COALESCE(MAX(position),0)+1 FROM {name} WHERE space_id=$1"), &[&space_bytes(space),&key.0.as_slice(),&value]).await.map_err(pg_error)?;
    } else {
        client.execute(&format!("INSERT INTO {name} VALUES ($1,$2,$3) ON CONFLICT(space_id,key) DO UPDATE SET value=excluded.value"), &[&space_bytes(space),&key.0.as_slice(),&value]).await.map_err(pg_error)?;
    }
    Ok(())
}

// Transaction-scoped restore barrier shared by live writers; no tuple locks or MultiXacts.
const RESTORE_LOCK: i64 = 0x72746b5f72657374;
async fn check_restore(client: &TransactionClient, effect_or_authority: bool) -> StoreResult<()> {
    client
        .query_one("SELECT pg_advisory_xact_lock_shared($1)", &[&RESTORE_LOCK])
        .await
        .map_err(pg_error)?;
    let row = client
        .query_one(
            "SELECT refusal,local_only FROM restore_gate WHERE id=1",
            &[],
        )
        .await
        .map_err(pg_error)?;
    let value: Option<String> = row.get(0);
    let local_only: bool = row.get(1);
    match rtk_store::restore_refusal_from_record(value.as_deref())? {
        Some(outcome) if effect_or_authority => Err(StoreError::Refused(outcome)),
        Some(_) if !local_only => Err(StoreError::Unavailable),
        _ => Ok(()),
    }
}
impl rtk_store::RestoreStore for PostgresPrimaryStore {
    async fn set_restore_decision(&self, decision: &rtk_store::RestoreDecision) -> StoreResult<()> {
        let value = decision.refusal().map(|o| o.to_string());
        let local_only = decision.evidence_gap_only();
        let client = TransactionClient::begin(self.client().await?).await?;
        client
            .query_one("SELECT pg_advisory_xact_lock($1)", &[&RESTORE_LOCK])
            .await
            .map_err(pg_error)?;
        client
            .execute(
                "UPDATE restore_gate SET refusal=$1,local_only=$2 WHERE id=1",
                &[&value, &local_only],
            )
            .await
            .map_err(pg_error)?;
        client.commit().await
    }
    async fn restore_refusal(&self) -> StoreResult<Option<rtk_types::Outcome>> {
        let client = self.client().await?;
        let value: Option<String> = client
            .query_one("SELECT refusal FROM restore_gate WHERE id=1", &[])
            .await
            .map_err(pg_error)?
            .get(0);
        rtk_store::restore_refusal_from_record(value.as_deref())
    }
}
