//! Cluster device ownership (§4.4). A shared primary row serializes contenders. An unexpired
//! row is only an owner to probe, never evidence of a clone. Its broker must positively test
//! the existing session before recording a duplicate. Expired owners cannot authorize work.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures::StreamExt;
use rtk_env::log::{Step, note};
use rtk_proto::{BrokerId, Scope, SessionId};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DeviceId, DurationMs, Outcome, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    BrokerError, BrokerResult,
    context::Shared,
    session::{Session, Sessions},
    wire::{decode, encode, state_key},
};

/// Maintenance holds ownership facts, never a session's connection-admission permit.
struct Renewal {
    id: SessionId,
    principal: rtk_types::PrincipalId,
    device: DeviceId,
    expires: Timestamp,
    closer: Arc<crate::hub::Closer>,
    liveness: Arc<crate::hub::Liveness>,
    ownership_until: Arc<AtomicU64>,
}
impl Renewal {
    fn new(session: &Session) -> Self {
        Self {
            id: session.id,
            principal: session.caller.principal,
            device: session.caller.device,
            expires: session.expires,
            closer: session.closer.clone(),
            liveness: session.liveness.clone(),
            ownership_until: session.ownership_until.clone(),
        }
    }
    fn ended(&self, now: Timestamp) -> Option<Outcome> {
        crate::session::ended(&self.closer, self.expires, now)
    }
}

fn lease<P, J>(shared: &Shared<P, J>) -> DurationMs {
    DurationMs::from_millis(shared.leases.renew_interval().map_or(5_000, |interval| {
        interval.as_millis().saturating_mul(3).min(5_000)
    }))
}
const TICK: Duration = Duration::from_millis(250);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Ownership {
    Active {
        broker: BrokerId,
        session: SessionId,
        until: Timestamp,
        probe: bool,
    },
    Duplicate,
}

fn key(principal: rtk_types::PrincipalId, device: DeviceId) -> rtk_proto::DedupKey {
    // Share the transaction scope without merging different principals' ownership keys.
    let mut identity = principal.as_bytes().to_vec();
    identity.extend_from_slice(device.as_bytes());
    state_key("live-device-owner", &identity)
}

pub(crate) async fn claim<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    session: &Session,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut retries = 0u64;
    let started = tokio::time::Instant::now();
    let deadline = started + Duration::from_millis(lease(shared).as_millis() + 1_000);
    let span = rtk_env::log::Span::begin(rtk_env::log::Step::Ownership, Some(deadline - started));
    loop {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, None)
            .await?;
        let previous = tx
            .get(key(session.caller.principal, session.caller.device))
            .await?
            .map(|bytes| decode::<Ownership>(&bytes))
            .transpose()?;
        match previous {
            Some(Ownership::Duplicate) => {
                return Err(BrokerError::refused(Outcome::DeviceDuplicate));
            }
            Some(Ownership::Active {
                broker,
                session: owner,
                until,
                ..
            }) if until > shared.now() => {
                tx.put(
                    key(session.caller.principal, session.caller.device),
                    encode(&Ownership::Active {
                        broker,
                        session: owner,
                        until,
                        probe: true,
                    })?,
                )
                .await?;
                tx.commit().await?;
            }
            old => {
                // A failed process or expired lease is a reconnect, not a live clone.
                if let Some(Ownership::Active {
                    broker,
                    session: owner,
                    ..
                }) = old
                    && broker == shared.broker_id()
                    && let Some(old) = sessions.get(owner, shared.now())
                {
                    old.closer.close(Outcome::TimedOut);
                }
                let until = shared
                    .now()
                    .saturating_add(lease(shared))
                    .min(session.expires);
                tx.put(
                    key(session.caller.principal, session.caller.device),
                    encode(&Ownership::Active {
                        broker: shared.broker_id(),
                        session: session.id,
                        until,
                        probe: false,
                    })?,
                )
                .await?;
                tx.commit().await?;
                session
                    .ownership_until
                    .store(until.as_millis(), Ordering::Release);
                span.finish(None);
                note!(
                    Debug,
                    Step::Ownership,
                    "device ownership acquired",
                    device = session.caller.device,
                    retries
                );
                return Ok(());
            }
        }
        retries += 1;
        note!(
            Warn,
            Step::Ownership,
            "waiting for the previous owner of a device",
            device = session.caller.device,
            attempt = retries,
            wait = TICK
        );
        tokio::select! {
            () = shared.cancel.cancelled() => return Err(BrokerError::refused(Outcome::TargetUnavailable)),
            () = tokio::time::sleep_until(deadline) => return Err(BrokerError::Overloaded { retry_after: lease(shared) }),
            () = tokio::time::sleep(TICK) => {}
        }
    }
}

pub(crate) async fn check<P, J>(shared: &Shared<P, J>, session: &Session) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !session.cluster_managed {
        return Ok(());
    }
    let state = shared
        .journals
        .primary
        .state(
            JournalKind::Authority,
            Scope::Deployment,
            key(session.caller.principal, session.caller.device),
        )
        .await?
        .map(|bytes| decode::<Ownership>(&bytes))
        .transpose()?;
    let reason = match state {
        Some(Ownership::Active {
            broker,
            session: owner,
            until,
            ..
        }) if broker == shared.broker_id() && owner == session.id && until > shared.now() => {
            return Ok(());
        }
        Some(Ownership::Active {
            broker,
            session: owner,
            probe: false,
            ..
        }) if broker == shared.broker_id() && owner == session.id => {
            // A clock jump or a suspended owner may renew only while the primary still
            // names it and no contender is probing it. The transaction rechecks ownership;
            // an owner that lost the row never comes back by renewing an old lease.
            renew(shared, &[Renewal::new(session)]).await?;
            if let Some(reason) = session.ended(shared.now()) {
                return Err(BrokerError::refused(reason));
            }
            return Ok(());
        }
        Some(Ownership::Duplicate) => Outcome::DeviceDuplicate,
        _ => Outcome::TimedOut,
    };
    session.closer.close(reason.clone());
    Err(BrokerError::refused(reason))
}

pub(crate) async fn release<P, J>(
    shared: &Shared<P, J>,
    principal: rtk_types::PrincipalId,
    device: DeviceId,
    session_id: SessionId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Deployment, None)
        .await?;
    let state = tx
        .get(key(principal, device))
        .await?
        .map(|bytes| decode::<Ownership>(&bytes))
        .transpose()?;
    if matches!(state, Some(Ownership::Active { broker, session: owner, .. }) if broker == shared.broker_id() && owner == session_id)
    {
        tx.delete(key(principal, device)).await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn probe(
    session: &Renewal,
    state: Option<Ownership>,
    local: BrokerId,
    now: Timestamp,
) -> (&Renewal, Option<Ownership>, Option<bool>) {
    let alive = match state {
        Some(Ownership::Active {
            broker,
            session: owner,
            until,
            probe: true,
        }) if broker == local
            && owner == session.id
            && until > now
            && session.ended(now).is_none() =>
        {
            Some(session.liveness.alive().await)
        }
        _ => None,
    };
    (session, state, alive)
}

/// Probe outside the transaction, then renew every due owner in one primary commit.
async fn renew<P, J>(shared: &Shared<P, J>, sessions: &[Renewal]) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if sessions.is_empty() {
        return Ok(());
    }
    // Keep database work bounded even when a broker hosts the entire fleet.
    const PAGE: usize = 256;
    let mut probes = Vec::with_capacity(sessions.len());
    for page in sessions.chunks(PAGE) {
        let keys: Vec<_> = page.iter().map(|s| key(s.principal, s.device)).collect();
        let rows = shared
            .journals
            .primary
            .states(JournalKind::Authority, Scope::Deployment, &keys)
            .await?;
        let mut pending = futures::stream::FuturesUnordered::new();
        for (session, row) in page.iter().zip(rows) {
            let state = row.map(|bytes| decode::<Ownership>(&bytes)).transpose()?;
            pending.push(probe(session, state, shared.broker_id(), shared.now()));
            if pending.len() == 16
                && let Some(result) = pending.next().await
            {
                probes.push(result);
            }
        }
        while let Some(result) = pending.next().await {
            probes.push(result);
        }
    }
    let now = shared.now();
    let half = DurationMs::from_millis(lease(shared).as_millis() / 2);
    // The probe already read each row without a write lock. Only candidates needing a
    // decision enter the deployment transaction, where they are revalidated under its fence.
    probes.retain(|(session, state, _)| {
        !matches!(state, Some(Ownership::Active { broker, session: owner, until, probe: false })
            if *broker == shared.broker_id() && *owner == session.id
                && session.ended(now).is_none()
                && (*until > now.saturating_add(half) || *until == session.expires))
    });
    if probes.is_empty() {
        return Ok(());
    }
    rtk_env::failpoint!("broker.before_session_renew")
        .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Deployment, None)
        .await?;
    let mut renewed = Vec::new();
    let mut ended = Vec::new();
    let mut dirty = false;
    for page in probes.chunks(PAGE) {
        let keys: Vec<_> = page
            .iter()
            .map(|(s, _, _)| key(s.principal, s.device))
            .collect();
        let rows = tx.get_many(&keys).await?;
        let mut updates = std::collections::BTreeMap::new();
        for ((session, _, alive), row) in page.iter().zip(rows) {
            let (session, alive) = (*session, *alive);
            let state = row.map(|bytes| decode::<Ownership>(&bytes)).transpose()?;
            let Some(Ownership::Active {
                broker,
                session: owner,
                until,
                probe,
            }) = state
            else {
                session
                    .closer
                    .close(if state == Some(Ownership::Duplicate) {
                        Outcome::DeviceDuplicate
                    } else {
                        Outcome::TimedOut
                    });
                continue;
            };
            if broker != shared.broker_id()
                || owner != session.id
                || (until <= shared.now() && probe)
            {
                session.closer.close(Outcome::TimedOut);
                continue;
            }
            if session.ended(shared.now()).is_some() || (probe && alive == Some(false)) {
                tx.delete(key(session.principal, session.device)).await?;
                ended.push((session, Outcome::TimedOut));
            } else if probe && alive == Some(true) {
                updates.insert(
                    key(session.principal, session.device),
                    encode(&Ownership::Duplicate)?,
                );
                ended.push((session, Outcome::DeviceDuplicate));
            } else {
                let half = DurationMs::from_millis(lease(shared).as_millis() / 2);
                if until > shared.now().saturating_add(half) || until == session.expires {
                    continue;
                }
                let until = shared
                    .now()
                    .saturating_add(lease(shared))
                    .min(session.expires);
                updates.insert(
                    key(session.principal, session.device),
                    encode(&Ownership::Active {
                        broker,
                        session: owner,
                        until,
                        probe,
                    })?,
                );
                renewed.push((session, until));
            }
            dirty = true;
        }
        if !updates.is_empty() {
            tx.put_many(updates).await?;
        }
    }
    if dirty {
        tx.commit().await?;
        for (session, until) in renewed {
            session
                .ownership_until
                .store(until.as_millis(), Ordering::Release);
        }
        for (session, reason) in ended {
            session.closer.close(reason);
        }
    }
    Ok(())
}

pub(crate) async fn run<P, J>(shared: Arc<Shared<P, J>>, sessions: Arc<Sessions>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    loop {
        let local: Vec<_> = sessions
            .cluster_sessions()
            .iter()
            .map(|session| Renewal::new(session))
            .collect();
        let refresh = async {
            if renew(&shared, &local).await.is_err() {
                // A transient failure cannot revoke an otherwise valid ownership lease.
                for session in &local {
                    if session.ownership_until.load(Ordering::Acquire) <= shared.now().as_millis() {
                        session.closer.close(Outcome::JournalUnavailable);
                    }
                }
            }
        };
        tokio::select! { () = shared.cancel.cancelled() => return, () = refresh => {} }
        tokio::select! { () = shared.cancel.cancelled() => return, () = tokio::time::sleep(TICK) => {} }
    }
}
