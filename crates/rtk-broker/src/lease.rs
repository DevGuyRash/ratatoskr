//! The sequencer lease coordinator (§18.2–§18.3).
//!
//! Exactly one sequencer holds a scope at a time, at a generation no earlier acquisition held,
//! with this broker's ID as the unique holder. Safety never depends on the lease's timing
//! (INV-SEQ-5): after acquiring, the broker advances the storage fences (the primary's
//! sequencer row and both journals' heads) to the new generation, so a deposed or paused
//! sequencer fails at storage with `fenced` even before it notices (INV-SEQ-6).
//!
//! - **Single node.** One broker sequences every scope it serves. Each start is a new
//!   acquisition: the generation is one above the highest the stores have fenced.
//! - **Raft cluster.** OpenRaft commits acquisitions and renewals to a majority of explicitly
//!   pinned broker nodes, persisting votes, log entries, state and snapshots on each node.
//!   Losing that majority removes every locally held lease before further sequencing.
//! - **PostgreSQL lease row.** For a cluster, a `broker_leases` row per scope records the
//!   generation, holder and expiry. An expired row (or one this broker already holds) is taken
//!   over at the next generation; only a verified expulsion can preempt another active holder.
//!   Held leases are renewed every third of their TTL; a broker that cannot renew (for example
//!   on the minority side of a partition) loses the lease and stops sequencing that scope.
//!   This is the separately named PostgreSQL coordinator; use `raft` for the §18.3 broker
//!   majority contract.

use std::collections::BTreeMap;
#[cfg(any(feature = "postgres", feature = "raft"))]
use std::sync::Arc;
use std::sync::Mutex;

#[cfg(any(feature = "postgres", feature = "raft"))]
use rtk_env::Clock;
use rtk_proto::{BrokerId, Scope};
use rtk_store::SequencerLease;
use rtk_types::{DurationMs, Generation, Outcome};

use crate::error::{BrokerError, BrokerResult};

/// The lease coordinator.
pub struct Leases {
    holder: BrokerId,
    backend: Backend,
    held: Mutex<BTreeMap<Scope, SequencerLease>>,
    lead: Option<Lead>,
}

/// The nodes of an appointed cluster share one key (§18.4), so the stores know them under one name
/// and only the coordinator tells them apart. One of them leads and serves. The others stand by.
struct Lead {
    /// The lease that a node needs before it may take any other.
    scope: Scope,
    /// The appointed server, whose name the stores' fences carry.
    appointed: BrokerId,
    /// Cancelled once this node led and no longer does.
    lost: tokio_util::sync::CancellationToken,
}

enum Backend {
    Single,
    #[cfg(feature = "raft")]
    Raft {
        members: crate::raft::Members,
        path: std::path::PathBuf,
        ttl: DurationMs,
        clock: Arc<dyn Clock>,
        coordinator: Box<tokio::sync::OnceCell<crate::raft::Coordinator>>,
    },
    #[cfg(feature = "postgres")]
    Postgres {
        pool: deadpool_postgres::Pool,
        ttl: DurationMs,
        clock: Arc<dyn Clock>,
    },
}

impl Leases {
    /// A durable Raft coordinator, activated by BrokerBuilder once its listeners are bound.
    /// `members` is the explicitly configured cluster, including this broker; every other
    /// member must also be a pinned peer. Federation peers outside this set cannot vote.
    #[cfg(feature = "raft")]
    pub(crate) fn raft(
        holder: BrokerId,
        clock: Arc<dyn Clock>,
        path: std::path::PathBuf,
        members: crate::raft::Members,
        ttl: DurationMs,
    ) -> Self {
        Self {
            holder,
            backend: Backend::Raft {
                members,
                path,
                ttl,
                clock,
                coordinator: Box::default(),
            },
            held: Mutex::new(BTreeMap::new()),
            lead: None,
        }
    }

    #[cfg(feature = "raft")]
    pub(crate) async fn start_raft(
        &self,
        primary: &impl rtk_store::JournalApplier,
        federation: Option<&Arc<crate::federation::Federation>>,
        compute: Arc<rtk_crypto::ComputePool>,
        tracker: tokio_util::task::TaskTracker,
        cancel: tokio_util::sync::CancellationToken,
    ) -> BrokerResult<()> {
        if let Backend::Raft {
            members,
            path,
            ttl,
            coordinator,
            ..
        } = &self.backend
        {
            let federation = federation.ok_or_else(|| {
                BrokerError::Config("Raft requires pinned peer connections".into())
            })?;
            if members
                .now
                .iter()
                .any(|peer| *peer != self.holder && !federation.is_pinned(*peer))
            {
                return Err(BrokerError::Config(
                    "each Raft member must be a pinned peer".into(),
                ));
            }
            federation.set_cluster(members.now.clone());
            let known = crate::raft::known(primary).await?;
            let running = crate::raft::Coordinator::start(
                self.holder,
                members.clone(),
                &known,
                path.clone(),
                *ttl,
                federation,
                compute,
                tracker,
                cancel,
            )
            .await?;
            crate::raft::remember(primary, self.holder, running.settled()).await?;
            if let Err(error) = coordinator.set(running) {
                let running = match error {
                    tokio::sync::SetError::AlreadyInitializedError(running)
                    | tokio::sync::SetError::InitializingError(running) => running,
                };
                running.stop();
                return Err(BrokerError::Failed("Raft coordinator already started"));
            }
        }
        Ok(())
    }

    #[cfg(feature = "raft")]
    pub(crate) async fn raft_rpc(
        &self,
        peer: BrokerId,
        request: crate::raft::Rpc,
    ) -> Option<crate::raft::Answer> {
        match &self.backend {
            Backend::Raft { coordinator, .. } => coordinator.get()?.rpc(peer, request).await,
            _ => None,
        }
    }

    pub(crate) fn stop(&self) {
        #[cfg(feature = "raft")]
        if let Backend::Raft { coordinator, .. } = &self.backend
            && let Some(coordinator) = coordinator.get()
        {
            coordinator.stop();
        }
    }
    /// A single-node coordinator.
    pub fn single(holder: BrokerId) -> Self {
        Self {
            holder,
            backend: Backend::Single,
            held: Mutex::new(BTreeMap::new()),
            lead: None,
        }
    }

    /// A PostgreSQL lease-row coordinator.
    #[cfg(feature = "postgres")]
    pub async fn postgres(
        holder: BrokerId,
        clock: Arc<dyn Clock>,
        pool: deadpool_postgres::Pool,
        ttl: DurationMs,
    ) -> BrokerResult<Self> {
        let client = pool
            .get()
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS broker_leases(scope BYTEA PRIMARY KEY, generation BIGINT NOT NULL, holder BYTEA NOT NULL, expires_at BIGINT NOT NULL)",
            )
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        drop(client);
        crate::enrollment_relay::postgres::init(&pool).await?;
        Ok(Self {
            holder,
            backend: Backend::Postgres { pool, ttl, clock },
            held: Mutex::new(BTreeMap::new()),
            lead: None,
        })
    }

    /// Let the node with `keys` take leases only while it leads its cluster, where other nodes
    /// hold the same appointed key.
    pub(crate) fn led(mut self, keys: &crate::BrokerKeys) -> BrokerResult<Self> {
        if keys.is_shared() {
            let digest = rtk_proto::tagged_digest("ratatoskr.broker.leading", &keys.original_id())?;
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            self.lead = Some(Lead {
                scope: Scope::Org(rtk_types::OrgId::from_bytes(id)),
                appointed: keys.broker_id(),
                lost: Default::default(),
            });
        }
        Ok(self)
    }

    /// Whether only the node that leads serves.
    pub(crate) fn needs_lead(&self) -> bool {
        self.lead.is_some()
    }

    /// Whether this node may serve.
    pub(crate) fn leads(&self) -> bool {
        self.lead
            .as_ref()
            .is_none_or(|lead| self.held(lead.scope).is_some())
    }

    /// Cancelled once this node led and no longer does.
    pub(crate) fn lead_lost(&self) -> Option<&tokio_util::sync::CancellationToken> {
        self.lead.as_ref().map(|lead| &lead.lost)
    }

    /// Wait until this node leads. It asks again at every renewal period.
    pub(crate) async fn take_lead(&self) -> BrokerResult<()> {
        let (Some(lead), Some(period)) = (&self.lead, self.renew_interval()) else {
            return Ok(());
        };
        let period = std::time::Duration::from_millis(period.as_millis());
        let mut waits = false;
        loop {
            match self.acquire(lead.scope, Generation(0)).await {
                Ok(_) => return Ok(()),
                // Another node leads, or the coordinator has no majority yet or can't be reached.
                Err(
                    BrokerError::Refused(Outcome::Fenced | Outcome::TargetUnavailable)
                    | BrokerError::Overloaded { .. },
                ) => {}
                Err(error) => return Err(error),
            }
            if !std::mem::replace(&mut waits, true) {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Broker,
                    "stands by: another node of this cluster serves, or the nodes have not agreed on one yet"
                );
            }
            tokio::time::sleep(period).await;
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn postgres_pool(&self) -> Option<&deadpool_postgres::Pool> {
        match &self.backend {
            Backend::Postgres { pool, .. } => Some(pool),
            _ => None,
        }
    }

    /// Whether a majority of several brokers grants the leases.
    pub(crate) fn is_cluster(&self) -> bool {
        #[cfg(feature = "raft")]
        if let Backend::Raft { .. } = &self.backend {
            return true;
        }
        false
    }

    /// This broker's holder ID.
    pub fn holder(&self) -> BrokerId {
        self.holder
    }

    /// The lease this broker holds for `scope`, if any.
    pub fn held(&self, scope: Scope) -> Option<SequencerLease> {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&scope)
            .copied()
    }

    /// Filter a bounded set of pending scopes before fetching their payloads. This
    /// only schedules work. A writer still needs the lease and both storage fences.
    pub(crate) async fn available(
        &self,
        scopes: std::collections::BTreeSet<Scope>,
    ) -> BrokerResult<std::collections::BTreeSet<Scope>> {
        match &self.backend {
            Backend::Single => Ok(scopes),
            #[cfg(feature = "postgres")]
            Backend::Postgres { pool, clock, .. } => {
                let encoded = scopes
                    .iter()
                    .copied()
                    .map(scope_bytes)
                    .collect::<BrokerResult<Vec<_>>>()?;
                let client = pool
                    .get()
                    .await
                    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                let rows = client.query(
                    "SELECT scope FROM broker_leases WHERE scope = ANY($1) AND holder <> $2 AND expires_at > $3",
                    &[&encoded, &self.holder.as_bytes().as_slice(), &to_i64(clock.now().as_millis())?],
                ).await.map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                let mut available = scopes;
                for row in rows {
                    let scope: Scope = rtk_codec::from_slice(&row.get::<_, Vec<u8>>(0))?;
                    available.remove(&scope);
                }
                Ok(available)
            }
            #[cfg(feature = "raft")]
            Backend::Raft {
                coordinator, clock, ..
            } => {
                coordinator
                    .get()
                    .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?
                    .storage
                    .available(scopes, self.holder, clock.now())
                    .await
            }
        }
    }

    /// Acquire `scope` at a generation above `fenced`, the highest generation its stores have
    /// fenced. The caller then advances every store's fence to the returned lease.
    pub async fn acquire(&self, scope: Scope, fenced: Generation) -> BrokerResult<SequencerLease> {
        self.acquire_for(scope, fenced, false).await
    }

    /// Only an authority expulsion can preempt a live principal writer (§4.7).
    pub(crate) async fn acquire_for(
        &self,
        scope: Scope,
        fenced: Generation,
        expulsion: bool,
    ) -> BrokerResult<SequencerLease> {
        if expulsion && !matches!(scope, Scope::Principal(_)) {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        if self
            .lead
            .as_ref()
            .is_some_and(|lead| lead.scope != scope && !self.leads())
        {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        let floor = fenced.next().ok_or(BrokerError::refused(Outcome::Fenced))?;
        let generation = match &self.backend {
            Backend::Single => floor,
            #[cfg(feature = "raft")]
            Backend::Raft {
                coordinator,
                clock,
                ttl,
                ..
            } => {
                coordinator
                    .get()
                    .ok_or_else(|| BrokerError::refused(Outcome::Fenced))?
                    .write(crate::raft::LeaseRequest {
                        scope,
                        holder: self.holder,
                        fenced,
                        renew: None,
                        expulsion,
                        now: clock.now(),
                        ttl: *ttl,
                    })
                    .await?
                    .generation
            }
            #[cfg(feature = "postgres")]
            Backend::Postgres { pool, ttl, clock } => {
                let now = clock.now();
                let expires = now.saturating_add(*ttl);
                let client = pool
                    .get()
                    .await
                    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                let row = client
                    .query_opt(
                        "INSERT INTO broker_leases(scope, generation, holder, expires_at) VALUES ($1, $2, $3, $4) \
                         ON CONFLICT (scope) DO UPDATE SET generation = GREATEST(broker_leases.generation + 1, EXCLUDED.generation), \
                         holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at \
                         WHERE $6 OR broker_leases.expires_at <= $5 OR broker_leases.holder = EXCLUDED.holder \
                         RETURNING generation",
                        &[
                            &scope_bytes(scope)?,
                            &to_i64(floor.0)?,
                            &self.holder.as_bytes().as_slice(),
                            &to_i64(expires.as_millis())?,
                            &to_i64(now.as_millis())?,
                            &expulsion,
                        ],
                    )
                    .await
                    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                let row = row.ok_or(BrokerError::refused(Outcome::Fenced))?;
                Generation(
                    u64::try_from(row.get::<_, i64>(0))
                        .map_err(|_| BrokerError::Failed("lease generation"))?,
                )
            }
        };
        let holder = self
            .lead
            .as_ref()
            .map_or(self.holder, |lead| lead.appointed);
        let lease = SequencerLease::new(generation, holder);
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(scope, lease);
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Broker,
            "sequencer lease acquired",
            space = scope.space(),
            principal = scope.principal(),
            org = scope.org(),
            generation
        );
        Ok(lease)
    }

    /// Renew every held lease; returns the scopes whose lease was lost. A single-node
    /// coordinator never loses its leases.
    pub async fn renew(&self) -> Vec<Scope> {
        let snapshot = self.held.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut lost = match &self.backend {
            Backend::Single => Vec::new(),
            #[cfg(feature = "raft")]
            Backend::Raft {
                coordinator,
                clock,
                ttl,
                ..
            } => {
                let held: Vec<_> = snapshot
                    .iter()
                    .map(|(scope, lease)| (*scope, *lease))
                    .collect();
                let mut lost = Vec::new();
                for chunk in held.chunks(crate::raft::MAX_BATCH) {
                    let now = clock.now();
                    let requests = chunk
                        .iter()
                        .map(|(scope, lease)| crate::raft::LeaseRequest {
                            scope: *scope,
                            holder: self.holder,
                            fenced: lease.generation,
                            renew: Some(lease.generation),
                            expulsion: false,
                            now,
                            ttl: *ttl,
                        })
                        .collect();
                    let renewed = match coordinator.get() {
                        Some(coordinator) => coordinator.write_batch(requests).await,
                        None => Err(BrokerError::refused(Outcome::Fenced)),
                    };
                    match renewed {
                        Ok(replies) => {
                            lost.extend(chunk.iter().zip(replies).filter_map(
                                |((scope, _), reply)| reply.is_err().then_some(*scope),
                            ));
                        }
                        Err(error) => {
                            rtk_env::log::note!(
                                Warn,
                                rtk_env::log::Step::Broker,
                                "no quorum renewed the sequencer leases; all of them are given up",
                                leases = held.len(),
                                outcome = rtk_types::HasOutcome::outcome(&error)
                            );
                            // No quorum: stop every local sequencer after this one bounded
                            // attempt, rather than waiting a timeout for each scope.
                            lost = held.iter().map(|(scope, _)| *scope).collect();
                            break;
                        }
                    }
                }
                lost
            }
            #[cfg(feature = "postgres")]
            Backend::Postgres { pool, ttl, clock } => {
                self.renew_rows(pool, *ttl, clock.as_ref(), &snapshot).await
            }
        };
        if let Some(lead) = &self.lead
            && lost.contains(&lead.scope)
        {
            lead.lost.cancel();
            lost = snapshot.keys().copied().collect();
        }
        if !lost.is_empty() {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            lost.retain(|scope| {
                // A concurrent acquisition may already own a newer generation.
                if held.get(scope) != snapshot.get(scope) {
                    return false;
                }
                held.remove(scope);
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Broker,
                    "sequencer lease lost; this broker stops sequencing it",
                    space = scope.space(),
                    principal = scope.principal(),
                    org = scope.org()
                );
                true
            });
        }
        lost
    }

    #[cfg(feature = "postgres")]
    async fn renew_rows(
        &self,
        pool: &deadpool_postgres::Pool,
        ttl: DurationMs,
        clock: &dyn Clock,
        snapshot: &BTreeMap<Scope, SequencerLease>,
    ) -> Vec<Scope> {
        let mut lost = Vec::new();
        if rtk_env::failpoint!("lease.renew").is_err() {
            return lost;
        }
        // One durable UPDATE per page. Leave the next third of the TTL for
        // scheduling and handover instead of waiting indefinitely for the pool.
        const RENEW_BATCH: usize = 256;
        let budget = std::time::Duration::from_millis((ttl.as_millis() / 3).max(1));
        let deadline = tokio::time::Instant::now() + budget;
        let start = clock.now();
        let mut pending = snapshot.iter().peekable();
        while pending.peek().is_some() {
            let batch: Vec<_> = pending.by_ref().take(RENEW_BATCH).collect();
            let update = async {
                let mut scopes = Vec::with_capacity(batch.len());
                let mut generations = Vec::with_capacity(batch.len());
                for &(scope, lease) in &batch {
                    scopes.push(scope_bytes(*scope).ok()?);
                    generations.push(to_i64(lease.generation.0).ok()?);
                }
                let client = pool.get().await.ok()?;
                let now = clock.now();
                let expires = to_i64(now.saturating_add(ttl).as_millis()).ok()?;
                // Never let a single contested row stall unrelated scopes.
                let sql = "WITH live AS (
                    SELECT lease.scope FROM broker_leases AS lease
                    JOIN unnest($2::bytea[], $3::bigint[]) AS wanted(scope,generation)
                      ON lease.scope=wanted.scope AND lease.generation=wanted.generation
                    WHERE lease.holder=$4 AND lease.expires_at>$5
                    FOR UPDATE OF lease SKIP LOCKED)
                    UPDATE broker_leases AS b SET expires_at=$1
                    FROM live WHERE b.scope=live.scope RETURNING b.scope";
                let rows = client
                    .query(
                        sql,
                        &[
                            &expires,
                            &scopes,
                            &generations,
                            &self.holder.as_bytes().as_slice(),
                            &to_i64(now.as_millis()).ok()?,
                        ],
                    )
                    .await
                    .ok()?;
                let live: std::collections::BTreeSet<Vec<u8>> =
                    rows.iter().map(|row| row.get(0)).collect();
                Some((scopes, live))
            };
            let Ok(Some((scopes, live))) = tokio::time::timeout_at(deadline, update).await else {
                rtk_env::log::note!(
                    Wait,
                    rtk_env::log::Step::Broker,
                    "renewal of sequencer leases in the database",
                    limit = budget,
                    elapsed = deadline.elapsed(),
                    renewed = false
                );
                lost.extend(batch.into_iter().chain(pending).map(|(scope, _)| *scope));
                break;
            };
            for ((scope, _), key) in batch.into_iter().zip(scopes) {
                if !live.contains(&key) {
                    lost.push(*scope);
                }
            }
        }
        let finished = clock.now();
        if finished < start || finished >= start.saturating_add(ttl) {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Broker,
                "renewing the sequencer leases took longer than they last; all of them are given up",
                leases = snapshot.len(),
                started = start,
                finished,
                ttl
            );
            return snapshot.keys().copied().collect();
        }
        lost
    }

    /// How often held leases are renewed, if they need renewing.
    pub fn renew_interval(&self) -> Option<DurationMs> {
        match &self.backend {
            Backend::Single => None,
            #[cfg(feature = "raft")]
            Backend::Raft { ttl, .. } => Some(DurationMs::from_millis(ttl.as_millis() / 3)),
            #[cfg(feature = "postgres")]
            Backend::Postgres { ttl, .. } => {
                Some(DurationMs::from_millis((ttl.as_millis() / 3).max(1)))
            }
        }
    }

    /// A stopped or failed actor cannot retire its successor's generation.
    pub(crate) fn release_if_held(&self, scope: Scope, lease: SequencerLease) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.get(&scope) == Some(&lease) {
            held.remove(&scope);
        }
    }

    /// Forget a lease (its sequencer stopped).
    pub fn release(&self, scope: Scope) {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&scope);
    }
}

#[cfg(feature = "postgres")]
fn scope_bytes(scope: Scope) -> BrokerResult<Vec<u8>> {
    Ok(rtk_codec::to_vec(&scope)?)
}

#[cfg(feature = "postgres")]
fn to_i64(value: u64) -> BrokerResult<i64> {
    i64::try_from(value).map_err(|_| BrokerError::Failed("value exceeds the database range"))
}
