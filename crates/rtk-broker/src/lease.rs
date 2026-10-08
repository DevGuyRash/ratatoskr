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
//! - **PostgreSQL lease row.** For a cluster, a `broker_leases` row per scope records the
//!   generation, holder and expiry. An expired row (or one this broker already holds) is taken
//!   over at the next generation; a live row held by another broker refuses with `fenced`.
//!   Held leases are renewed every third of their TTL; a broker that cannot renew (for example
//!   on the minority side of a partition) loses the lease and stops sequencing that scope.
//!   Consensus comes from PostgreSQL's synchronous quorum (Appendix C3) rather than a separate
//!   Raft group.

use std::collections::BTreeMap;
#[cfg(feature = "postgres")]
use std::sync::Arc;
use std::sync::Mutex;

#[cfg(feature = "postgres")]
use rtk_env::Clock;
use rtk_proto::{BrokerId, Scope, SessionId};
use rtk_store::SequencerLease;
use rtk_types::{DeviceId, DurationMs, Generation, Outcome};

use crate::error::{BrokerError, BrokerResult};

/// The lease coordinator.
pub struct Leases {
    holder: BrokerId,
    backend: Backend,
    held: Mutex<BTreeMap<Scope, SequencerLease>>,
}

enum Backend {
    Single,
    #[cfg(feature = "postgres")]
    Postgres {
        pool: deadpool_postgres::Pool,
        ttl: DurationMs,
        clock: Arc<dyn Clock>,
    },
}

impl Leases {
    /// A single-node coordinator.
    pub fn single(holder: BrokerId) -> Self {
        Self {
            holder,
            backend: Backend::Single,
            held: Mutex::new(BTreeMap::new()),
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
                "CREATE TABLE IF NOT EXISTS broker_leases(scope BYTEA PRIMARY KEY, generation BIGINT NOT NULL, holder BYTEA NOT NULL, expires_at BIGINT NOT NULL); \
                 CREATE TABLE IF NOT EXISTS broker_live_devices(device BYTEA PRIMARY KEY, session BYTEA NOT NULL, broker BYTEA NOT NULL, expires_at BIGINT NOT NULL)",
            )
            .await
            .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
        Ok(Self {
            holder,
            backend: Backend::Postgres { pool, ttl, clock },
            held: Mutex::new(BTreeMap::new()),
        })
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

    /// Acquire `scope` at a generation above `fenced`, the highest generation its stores have
    /// fenced. The caller then advances every store's fence to the returned lease.
    pub async fn acquire(&self, scope: Scope, fenced: Generation) -> BrokerResult<SequencerLease> {
        let floor = fenced.next().ok_or(BrokerError::refused(Outcome::Fenced))?;
        let generation = match &self.backend {
            Backend::Single => floor,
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
                         WHERE broker_leases.expires_at <= $5 OR broker_leases.holder = EXCLUDED.holder \
                         RETURNING generation",
                        &[
                            &scope_bytes(scope)?,
                            &to_i64(floor.0)?,
                            &self.holder.as_bytes().as_slice(),
                            &to_i64(expires.as_millis())?,
                            &to_i64(now.as_millis())?,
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
        let lease = SequencerLease::new(generation, self.holder);
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(scope, lease);
        tracing::info!(
            ?scope,
            generation = generation.0,
            "sequencer lease acquired"
        );
        Ok(lease)
    }

    /// Claim a live device slot across the PostgreSQL broker cluster. A second broker cannot
    /// register the same device while the prior slot is fresh; a crashed holder is reclaimed
    /// after the coordinator TTL. Single-node brokers use the in-process hub only.
    pub async fn register_device(&self, device: DeviceId, session: SessionId) -> BrokerResult<()> {
        match &self.backend {
            Backend::Single => Ok(()),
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
                        "INSERT INTO broker_live_devices(device, session, broker, expires_at) VALUES ($1,$2,$3,$4) \
                         ON CONFLICT (device) DO UPDATE SET session = EXCLUDED.session, broker = EXCLUDED.broker, expires_at = EXCLUDED.expires_at \
                         WHERE broker_live_devices.expires_at <= $5 OR (broker_live_devices.broker = EXCLUDED.broker AND broker_live_devices.session = EXCLUDED.session) \
                         RETURNING device",
                        &[
                            &device.as_bytes().as_slice(),
                            &session.as_bytes().as_slice(),
                            &self.holder.as_bytes().as_slice(),
                            &to_i64(expires.as_millis())?,
                            &to_i64(now.as_millis())?,
                        ],
                    )
                    .await
                    .map_err(|_| BrokerError::refused(Outcome::TargetUnavailable))?;
                if row.is_none() {
                    return Err(BrokerError::refused(Outcome::DeviceDuplicate));
                }
                Ok(())
            }
        }
    }

    /// Release this broker's live device slot after a clean session end.
    pub async fn release_device(&self, device: DeviceId, session: SessionId) {
        #[cfg(feature = "postgres")]
        if let Backend::Postgres { pool, .. } = &self.backend {
            if let Ok(client) = pool.get().await {
                let _ = client
                    .execute(
                        "DELETE FROM broker_live_devices WHERE device = $1 AND broker = $2 AND session = $3",
                        &[
                            &device.as_bytes().as_slice(),
                            &self.holder.as_bytes().as_slice(),
                            &session.as_bytes().as_slice(),
                        ],
                    )
                    .await;
            }
        }
    }

    /// Renew every held lease; returns the scopes whose lease was lost. A single-node
    /// coordinator never loses its leases.
    pub async fn renew(&self) -> Vec<Scope> {
        let lost = match &self.backend {
            Backend::Single => Vec::new(),
            #[cfg(feature = "postgres")]
            Backend::Postgres { pool, ttl, clock } => {
                self.renew_rows(pool, *ttl, clock.now()).await
            }
        };
        #[cfg(feature = "postgres")]
        if lost.is_empty()
            && let Backend::Postgres { pool, ttl, clock } = &self.backend
        {
            let now = clock.now();
            if let Ok(client) = pool.get().await
                && let Ok(expires) = to_i64(now.saturating_add(*ttl).as_millis())
                && let Ok(now) = to_i64(now.as_millis())
            {
                let _ = client
                    .execute(
                        "UPDATE broker_live_devices SET expires_at = $1 WHERE broker = $2 AND expires_at > $3",
                        &[&expires, &self.holder.as_bytes().as_slice(), &now],
                    )
                    .await;
            }
        }
        if !lost.is_empty() {
            let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
            for scope in &lost {
                held.remove(scope);
                tracing::warn!(
                    ?scope,
                    "sequencer lease lost; this broker stops sequencing it"
                );
            }
        }
        lost
    }

    #[cfg(feature = "postgres")]
    async fn renew_rows(
        &self,
        pool: &deadpool_postgres::Pool,
        ttl: DurationMs,
        now: rtk_types::Timestamp,
    ) -> Vec<Scope> {
        let mut lost = Vec::new();
        if rtk_env::failpoint!("lease.renew").is_err() {
            return self
                .held
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .keys()
                .filter_map(|scope| matches!(scope, Scope::Space(_)).then_some(*scope))
                .collect();
        }
        let held: Vec<(Scope, SequencerLease)> = self
            .held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(s, l)| (*s, *l))
            .collect();
        let expires = now.saturating_add(ttl);
        for (scope, lease) in held {
            let renewed = async {
                let client = pool.get().await.ok()?;
                client
                    .execute(
                        "UPDATE broker_leases SET expires_at = $1 WHERE scope = $2 AND holder = $3 AND generation = $4 AND expires_at > $5",
                        &[
                            &to_i64(expires.as_millis()).ok()?,
                            &scope_bytes(scope).ok()?,
                            &self.holder.as_bytes().as_slice(),
                            &to_i64(lease.generation.0).ok()?,
                            &to_i64(now.as_millis()).ok()?,
                        ],
                    )
                    .await
                    .ok()
            }
            .await;
            if renewed != Some(1) {
                lost.push(scope);
            }
        }
        lost
    }

    /// How often held leases are renewed, if they need renewing.
    pub fn renew_interval(&self) -> Option<DurationMs> {
        match &self.backend {
            Backend::Single => None,
            #[cfg(feature = "postgres")]
            Backend::Postgres { ttl, .. } => {
                Some(DurationMs::from_millis((ttl.as_millis() / 3).max(1)))
            }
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
