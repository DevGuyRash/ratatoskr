//! Session scheduling (PRD §4.9, §15.1–2, §16.1, §18.1). An actor, policy or partner
//! can take time to answer without stopping requests about other spaces.
//!
//! Requests about one space, one person's journal or one org keep their order: each such [`Lane`] has
//! one request under way. What a connection may have waiting is bounded, and a request beyond that is
//! answered `overloaded`. All of it ends with the connection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use rtk_proto::{BrokerId, Frame, caps, ops as core_ops};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, OrgId, PrincipalId, SpaceId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tokio::task::JoinSet;

use crate::config::Limits;
use crate::error::{BrokerError, BrokerResult};
use crate::server::Server;
use crate::session::{Session, dispatch, only_asks, refusal, spaces_of};
use crate::wire;

/// Half of the spare window lets another partner progress and half
/// remains available for home even when several partners are silent.
const RUNNING: usize = 96;
const PER_PEER: usize = 64;
const FOREIGN: usize = PER_PEER + (RUNNING - PER_PEER) / 2;
/// Additional waiting requests, together at most one request body.
const WAITING: usize = 256;
/// Request bodies of the largest size that the answers may come to together until they are taken. A read
/// that finds no room then is to be asked again.
const ANSWERED: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Lane {
    Space(SpaceId),
    Journal(PrincipalId),
    Org(OrgId),
}

/// Session permits are keyed by configured brokers, never by untrusted space IDs.
/// Completion and cancellation both return the permit.
pub(crate) struct PeerSlots {
    foreign: Semaphore,
    peers: Mutex<HashMap<BrokerId, Arc<Semaphore>>>,
}

impl Default for PeerSlots {
    fn default() -> Self {
        Self {
            foreign: Semaphore::new(FOREIGN),
            peers: Mutex::default(),
        }
    }
}

impl PeerSlots {
    /// Charge even a discovery or a request waiting for several homes.
    /// Waiting for a permit here would itself occupy a running slot.
    pub(crate) fn reserve(&self, limits: &Limits) -> BrokerResult<SemaphorePermit<'_>> {
        self.foreign.try_acquire().map_err(|_| overloaded(limits))
    }

    pub(crate) fn take(
        &self,
        peer: BrokerId,
        limits: &Limits,
    ) -> BrokerResult<(SemaphorePermit<'_>, OwnedSemaphorePermit)> {
        let foreign = self.reserve(limits)?;
        let mut slots = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let place = slots
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(PER_PEER)))
            .clone()
            .try_acquire_owned()
            .map_err(|_| overloaded(limits))?;
        Ok((foreign, place))
    }

    pub(crate) fn full(&self) -> bool {
        self.foreign.available_permits() == 0
            || self
                .peers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .any(|s| s.available_permits() == 0)
    }
}

/// Where a request went.
pub(crate) enum Placed {
    /// Connection-wide work, including closing the session, stays in order here.
    Here(Frame),
    /// In a lane. Its answer comes from [`Lanes::answers`].
    Waits,
    /// Nowhere, with the answer that says so.
    Full(Frame),
}

pub(crate) fn overloaded(limits: &Limits) -> BrokerError {
    BrokerError::Overloaded {
        retry_after: DurationMs::from_millis(limits.retry_after_ms),
    }
}

/// The answer to the request `corr` that says to ask again.
fn later(limits: &Limits, corr: u64) -> Frame {
    let mut later = refusal(&overloaded(limits));
    later.corr = corr;
    later
}

fn bytes(frames: &[Frame]) -> usize {
    frames.iter().map(|frame| frame.body.len()).sum()
}

#[derive(Default)]
pub(crate) struct Lanes {
    active: HashSet<Lane>,
    waiting: VecDeque<(Vec<Lane>, Frame)>,
    queued: HashSet<Lane>,
    waiting_bytes: usize,
    running: JoinSet<(Vec<Lane>, Vec<Frame>)>,
    /// The bytes of the answers that were not taken yet.
    answered: Arc<AtomicUsize>,
}

impl Lanes {
    pub(crate) fn place<P, J>(
        &mut self,
        server: &Arc<Server<P, J>>,
        session: &Arc<Session>,
        frame: Frame,
    ) -> Placed
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let Some(lanes) = lanes_for(&frame, server.shared.federation.as_deref()) else {
            return Placed::Here(frame);
        };
        let limits = &server.shared.limits;
        if self.ready(&lanes) {
            self.run(server, session, lanes, frame);
            return Placed::Waits;
        }
        let bytes = self.waiting_bytes.saturating_add(frame.body.len());
        if self.waiting.len() >= WAITING || bytes > limits.max_body_bytes {
            return Placed::Full(later(limits, frame.corr));
        }
        self.waiting_bytes = bytes;
        self.queued.extend(lanes.iter().copied());
        self.waiting.push_back((lanes, frame));
        Placed::Waits
    }

    fn ready(&self, lanes: &[Lane]) -> bool {
        self.running.len() < RUNNING
            && lanes
                .iter()
                .all(|key| !self.active.contains(key) && !self.queued.contains(key))
    }

    /// The answers to the next request that is done, whose lane then goes on; `None` while nothing is
    /// under way. Cancellation-safe: nothing is awaited once a request was taken out.
    pub(crate) async fn answers<P, J>(
        &mut self,
        server: &Arc<Server<P, J>>,
        session: &Arc<Session>,
    ) -> Option<BrokerResult<Vec<Frame>>>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let Ok((lanes, answers)) = self.running.join_next().await? else {
            return Some(Err(BrokerError::Failed("a request's task")));
        };
        self.answered.fetch_sub(bytes(&answers), Ordering::Relaxed);
        for lane in lanes {
            self.active.remove(&lane);
        }
        // A resume, receipt batch or feed may touch several spaces. Reserve
        // all of them in arrival order, including while waiting for another
        // one. Disjoint work can pass without acquiring locks out of order.
        if !self.waiting.is_empty() {
            self.queued.clear();
            for _ in 0..self.waiting.len() {
                let Some((keys, frame)) = self.waiting.pop_front() else {
                    break;
                };
                if self.ready(&keys) {
                    self.waiting_bytes -= frame.body.len();
                    self.run(server, session, keys, frame);
                } else {
                    self.queued.extend(keys.iter().copied());
                    self.waiting.push_back((keys, frame));
                }
            }
        }
        Some(Ok(answers))
    }

    fn run<P, J>(
        &mut self,
        server: &Arc<Server<P, J>>,
        session: &Arc<Session>,
        lanes: Vec<Lane>,
        frame: Frame,
    ) where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        self.active.extend(lanes.iter().copied());
        let (server, session) = (server.clone(), session.clone());
        let answered = self.answered.clone();
        self.running.spawn(async move {
            let Server {
                shared,
                sessions,
                router,
                ..
            } = &*server;
            let (corr, asks) = (frame.corr, only_asks(frame.cap.as_str(), &frame.op));
            let mut answers = dispatch(shared, sessions, router, &session, frame).await;
            let before = answered.fetch_add(bytes(&answers), Ordering::Relaxed);
            let most = shared.limits.max_body_bytes.saturating_mul(ANSWERED);
            if asks && before > 0 && before.saturating_add(bytes(&answers)) > most {
                let instead = vec![later(&shared.limits, corr)];
                answered.fetch_add(bytes(&instead), Ordering::Relaxed);
                answered.fetch_sub(bytes(&answers), Ordering::Relaxed);
                answers = instead;
            }
            (lanes, answers)
        });
    }
}

/// Only inspect the request here. In particular neither membership nor policy
/// coverage can affect placement of a private or unknown space (§13.9).
fn lanes_for(
    frame: &Frame,
    federation: Option<&crate::federation::Federation>,
) -> Option<Vec<Lane>> {
    let abroad = |org| federation.is_some_and(|f| f.home_of(org).is_some());
    let spaces = match (frame.cap.as_str(), frame.op.as_str()) {
        // Creation is always local, so it is deliberately absent from spaces_of.
        (caps::SIGNATURE_BINDING, wire::ops::SPACE_CREATE) => {
            vec![frame.open::<wire::SpaceCreate>().ok()?.space]
        }
        (caps::SIGNATURE_BINDING, wire::ops::INTRODUCTION_ACROSS) => {
            let org = frame.open::<wire::IntroductionAcross>().ok()?.org;
            return abroad(org).then_some(vec![Lane::Org(org)]);
        }
        (caps::SIGNATURE_BINDING, core_ops::SESSION_RESUME) => {
            let resume: rtk_proto::SessionResume = frame.open().ok()?;
            resume.cursors.iter().map(|cursor| cursor.space).collect()
        }
        (caps::SIGNATURE_BINDING, core_ops::RECEIPTS) => {
            let receipts: rtk_proto::Receipts = frame.open().ok()?;
            let space = |receipt: rtk_proto::Signed<rtk_proto::Receipt>| match receipt
                .statement
                .subject()
            {
                rtk_proto::ReceiptSubject::Message(message) => Some(message.space),
                _ => None,
            };
            receipts.receipts.into_iter().filter_map(space).collect()
        }
        (wire::AUTHORITY_CAP, wire::ops::IDENTITY_LOG) => {
            let read: wire::IdentityLogRead = frame.open().ok()?;
            if read.authority.is_none() && read.org.is_some_and(abroad) {
                return Some(vec![Lane::Journal(read.principal)]);
            }
            spaces_of(frame)?
        }
        _ => spaces_of(frame)?,
    };
    (!spaces.is_empty()).then(|| spaces.into_iter().map(Lane::Space).collect())
}

/// A client receiving live answers on poll/events can leave a request with the
/// same scheduler WSS uses. The POST waits only for placement in the lane.
pub(crate) struct HttpLanes(
    tokio::sync::mpsc::Sender<(Frame, tokio::sync::oneshot::Sender<Placed>)>,
);

impl HttpLanes {
    pub(crate) fn start<P, J>(server: &Arc<Server<P, J>>, session: &Arc<Session>) -> Self
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let (tx, mut rx) =
            tokio::sync::mpsc::channel::<(Frame, tokio::sync::oneshot::Sender<Placed>)>(1);
        let (owner, session) = (server.clone(), session.clone());
        server.shared.tracker.spawn(async move {
            let live = session.outbox.lock().await.tx.clone();
            let mut lanes = Lanes::default();
            let lifetime = std::time::Duration::from_millis(
                session
                    .expires
                    .saturating_since(owner.shared.now())
                    .as_millis(),
            );
            let serve = async {
                loop {
                    tokio::select! {
                        Some((frame, reply)) = rx.recv() => {
                            if session.ended(owner.shared.now()).is_some() {return;}
                            let _ = reply.send(lanes.place(&owner, &session, frame));
                        }
                        Some(answers) = lanes.answers(&owner, &session) => {
                            let Ok(answers) = answers else {
                                session.closer.close(rtk_types::Outcome::Failed);
                                return;
                            };
                            for frame in answers {
                                if live.try_send(crate::hub::Live::Frame(frame)).is_err() {
                                    // An answer cannot be skipped. Resume from the durable cursor.
                                    session.closer.close(rtk_types::Outcome::TargetUnavailable);
                                    return;
                                }
                            }
                        }
                    }
                }
            };
            tokio::select! {
                () = serve => {}
                () = tokio::time::sleep(lifetime) => {}
                () = session.closer.closed() => {}
                () = owner.shared.cancel.cancelled() => {}
            }
        });
        Self(tx)
    }

    pub(crate) async fn place(&self, limits: &Limits, frame: Frame) -> Placed {
        let corr = frame.corr;
        let (tx, rx) = tokio::sync::oneshot::channel();
        if self.0.try_send((frame, tx)).is_ok()
            && let Ok(placed) = rx.await
        {
            return placed;
        }
        Placed::Full(later(limits, corr))
    }
}
