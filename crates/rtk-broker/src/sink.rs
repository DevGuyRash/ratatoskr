//! Socketless members (§17.3): a member that cannot hold a socket gets the frames a WSS
//! session would carry through a [`FrameSink`] (the member delivery webhook; bridge posting and
//! notify delivery likewise). The broker runs the device's session itself, subscribed from the
//! member's cursors, and hands each batch to the sink inside the class's worker pool, so a slow
//! or failing sink holds only its share of that pool and never delays sequencing.

use std::sync::Arc;
use std::time::Duration;

use rtk_proto::{Cursor, DeviceCertificate, PrincipalCredential, Signed};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{HasOutcome, Outcome};

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::pool::{PoolClass, WorkerPool};
use crate::router::FrameSink;
use crate::session::{Session, Sessions};

/// A running socketless session.
pub struct SinkSession {
    session: Arc<Session>,
}

impl SinkSession {
    /// End it.
    pub fn close(&self) {
        self.session.closer.close(Outcome::Failed);
    }

    /// Wait until it ends; why it ended (`overloaded` when its pool had no room, `timed-out`
    /// when the device connected or the session expired, `policy-denied` when the device was
    /// revoked, `target-unavailable` when the sink gave up).
    pub async fn ended(&self) -> Outcome {
        self.session.closer.closed().await;
        self.session.closer.reason().unwrap_or(Outcome::Failed)
    }
}

/// Start a socketless session for a device homed here, subscribed from `cursors`.
pub(crate) async fn attach<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Arc<Sessions>,
    class: PoolClass,
    certificate: Signed<DeviceCertificate>,
    credential: Signed<PrincipalCredential>,
    cursors: Vec<Cursor>,
    sink: Arc<dyn FrameSink>,
) -> BrokerResult<SinkSession>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if cursors.len() > 1_024 {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    // Fail-closed (§19 step 3): no webhook is emitted, nothing is posted through a bridge, and
    // no notice is sent.
    shared.journals.require_not_fail_closed()?;
    let session = sessions.socketless(shared, certificate, credential).await?;
    let subscribed = async {
        let mut outbox = session.outbox.lock().await;
        for cursor in cursors {
            outbox.subscribe(shared, &session, cursor).await?;
        }
        BrokerResult::Ok(())
    }
    .await;
    if let Err(error) = subscribed {
        session.closer.close(error.outcome());
        sessions.end(shared, &session);
        return Err(error);
    }
    let pool = shared.pools.get(class).clone();
    shared.tracker.spawn(pump(
        shared.clone(),
        sessions.clone(),
        pool,
        session.clone(),
        sink,
    ));
    Ok(SinkSession { session })
}

/// Hand the session's frames to its sink until the session ends.
async fn pump<P, J>(
    shared: Arc<Shared<P, J>>,
    sessions: Arc<Sessions>,
    pool: WorkerPool,
    session: Arc<Session>,
    sink: Arc<dyn FrameSink>,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let device = session.caller.device;
    let mut delivery_changed = session.delivery_changed.subscribe();
    let key = sink.key();
    let expiry = Duration::from_millis(session.expires.saturating_since(shared.now()).as_millis());
    let expired = tokio::time::sleep(expiry);
    tokio::pin!(expired);
    let reason = loop {
        let frames = match session
            .ready_frames(&shared, shared.limits.catch_up_page)
            .await
        {
            Ok(frames) => frames,
            Err(error) => break error.outcome(),
        };
        if !frames.is_empty() {
            let delivered = tokio::select! {
                delivered = pool.run(&key, sink.deliver(device, frames, crate::context::authority(&shared))) => delivered,
                () = session.closer.closed() => break Outcome::Failed,
                () = shared.cancel.cancelled() => break Outcome::Failed,
            };
            match delivered {
                Ok(true) => continue,
                Ok(false) => break Outcome::TargetUnavailable,
                Err(error) => break error.outcome(),
            }
        }
        let pending = session.delivery_pending().await;
        tokio::select! {
            () = tokio::time::sleep(crate::session::DELIVERY_RETRY), if pending => {}
            _ = delivery_changed.changed() => {}
            live = session.next_live(), if !pending => match live {
                Some(live) => session.absorb(live).await,
                None => break Outcome::Failed,
            },
            () = &mut expired => break Outcome::TimedOut,
            () = session.closer.closed() => break Outcome::Failed,
            () = shared.cancel.cancelled() => break Outcome::Failed,
        }
    };
    session.closer.close(reason);
    sessions.end(&shared, &session);
}
