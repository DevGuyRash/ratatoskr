//! Cluster device ownership (§4.4). A shared primary row serializes contenders. An unexpired
//! row is only an owner to probe, never evidence of a clone. Its broker must positively test
//! the existing session before recording a duplicate. Expired owners cannot authorize work.

use std::{sync::Arc, time::Duration};

use futures::StreamExt;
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

fn key(device: DeviceId) -> rtk_proto::DedupKey {
    state_key("live-device-owner", device.as_bytes())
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
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(lease(shared).as_millis() + 1_000);
    loop {
        let mut tx = shared
            .journals
            .primary
            .begin_apply(
                JournalKind::Authority,
                Scope::Principal(session.caller.principal),
                None,
            )
            .await?;
        let previous = tx
            .get(key(session.caller.device))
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
                    key(session.caller.device),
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
                tx.put(
                    key(session.caller.device),
                    encode(&Ownership::Active {
                        broker: shared.broker_id(),
                        session: session.id,
                        until: shared
                            .now()
                            .saturating_add(lease(shared))
                            .min(session.expires),
                        probe: false,
                    })?,
                )
                .await?;
                tx.commit().await?;
                return Ok(());
            }
        }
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
            Scope::Principal(session.caller.principal),
            key(session.caller.device),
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
            renew(shared, session).await?;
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
        .begin_apply(JournalKind::Authority, Scope::Principal(principal), None)
        .await?;
    let state = tx
        .get(key(device))
        .await?
        .map(|bytes| decode::<Ownership>(&bytes))
        .transpose()?;
    if matches!(state, Some(Ownership::Active { broker, session: owner, .. }) if broker == shared.broker_id() && owner == session_id)
    {
        tx.delete(key(device)).await?;
        tx.commit().await?;
    }
    Ok(())
}

async fn renew<P, J>(shared: &Shared<P, J>, session: &Session) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if session.ended(shared.now()).is_some() {
        return release(
            shared,
            session.caller.principal,
            session.caller.device,
            session.id,
        )
        .await;
    }
    let state = shared
        .journals
        .primary
        .state(
            JournalKind::Authority,
            Scope::Principal(session.caller.principal),
            key(session.caller.device),
        )
        .await?
        .map(|bytes| decode::<Ownership>(&bytes))
        .transpose()?;
    let probed = if let Some(Ownership::Active {
        broker,
        session: owner,
        until,
        probe,
    }) = state
    {
        if broker != shared.broker_id() || owner != session.id || (until <= shared.now() && probe) {
            session.closer.close(Outcome::TimedOut);
            return Ok(());
        }
        probe.then_some(session.liveness.clone())
    } else {
        if state == Some(Ownership::Duplicate) {
            session.closer.close(Outcome::DeviceDuplicate);
        } else {
            session.closer.close(Outcome::TimedOut);
        }
        return Ok(());
    };
    // Do not hold a storage transaction while waiting on the device's liveness response.
    let alive = match probed {
        Some(liveness) => Some(liveness.alive().await),
        None => None,
    };
    let mut tx = shared
        .journals
        .primary
        .begin_apply(
            JournalKind::Authority,
            Scope::Principal(session.caller.principal),
            None,
        )
        .await?;
    let state = tx
        .get(key(session.caller.device))
        .await?
        .map(|bytes| decode::<Ownership>(&bytes))
        .transpose()?;
    let Some(Ownership::Active {
        broker,
        session: owner,
        until,
        probe,
    }) = state
    else {
        return Ok(());
    };
    if broker != shared.broker_id() || owner != session.id || (until <= shared.now() && probe) {
        session.closer.close(Outcome::TimedOut);
        return Ok(());
    }
    match alive {
        Some(true) if probe => {
            tx.put(key(session.caller.device), encode(&Ownership::Duplicate)?)
                .await?;
            tx.commit().await?;
            session.closer.close(Outcome::DeviceDuplicate);
        }
        Some(false) if probe => {
            tx.delete(key(session.caller.device)).await?;
            tx.commit().await?;
            session.closer.close(Outcome::TimedOut);
        }
        _ => {
            tx.put(
                key(session.caller.device),
                encode(&Ownership::Active {
                    broker,
                    session: owner,
                    until: shared
                        .now()
                        .saturating_add(lease(shared))
                        .min(session.expires),
                    probe,
                })?,
            )
            .await?;
            tx.commit().await?;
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
        let local = sessions.cluster_sessions();
        let refresh = futures::stream::iter(local)
            .map(|session| {
                let shared = &shared;
                async move {
                    if renew(shared, &session).await.is_err() {
                        session.closer.close(Outcome::JournalUnavailable);
                    }
                }
            })
            .buffer_unordered(16)
            .collect::<()>();
        tokio::select! { () = shared.cancel.cancelled() => return, () = refresh => {} }
        tokio::select! { () = shared.cancel.cancelled() => return, () = tokio::time::sleep(TICK) => {} }
    }
}
