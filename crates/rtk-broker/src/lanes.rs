//! Connection requests that may wait for another broker or policy (PRD §4.9, §16.1, §18.1). The connection
//! answers its other requests, and delivers, while these wait.
//!
//! Requests about one space, one person's journal or one org keep their order: each such [`Lane`] has
//! one request under way. What a connection may have waiting is bounded, and a request beyond that is
//! answered `overloaded`. All of it ends with the connection.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rtk_proto::{Frame, caps, ops as core_ops};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, OrgId, PrincipalId, SpaceId};
use tokio::task::JoinSet;

use crate::config::Limits;
use crate::error::{BrokerError, BrokerResult};
use crate::server::Server;
use crate::session::{Session, dispatch, member_of, only_asks, refusal, spaces_of};
use crate::wire;

/// Lanes a connection may have at once.
const LANES: usize = 64;
/// Requests that may wait in all of them, besides the one under way in each.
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

/// Where a request went.
pub(crate) enum Placed {
    /// Nowhere: no other broker is needed, so the connection answers it itself.
    Here(Frame),
    /// In a lane. Its answer comes from [`Lanes::answers`].
    Waits,
    /// Nowhere, with the answer that says so.
    Full(Frame),
}

/// The answer to the request `corr` that says to ask again.
fn later(limits: &Limits, corr: u64) -> Frame {
    let mut later = refusal(&BrokerError::Overloaded {
        retry_after: DurationMs::from_millis(limits.retry_after_ms),
    });
    later.corr = corr;
    later
}

fn bytes(frames: &[Frame]) -> usize {
    frames.iter().map(|frame| frame.body.len()).sum()
}

#[derive(Default)]
pub(crate) struct Lanes {
    /// What waits behind the request under way in each lane.
    lanes: HashMap<Lane, VecDeque<Frame>>,
    waiting: usize,
    waiting_bytes: usize,
    running: JoinSet<(Lane, Vec<Frame>)>,
    /// The bytes of the answers that were not taken yet.
    answered: Arc<AtomicUsize>,
}

impl Lanes {
    pub(crate) async fn place<P, J>(
        &mut self,
        server: &Arc<Server<P, J>>,
        session: &Arc<Session>,
        frame: Frame,
    ) -> Placed
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let Some(lane) = self.lane(server, session, &frame).await else {
            return Placed::Here(frame);
        };
        let limits = &server.shared.limits;
        if let Some(behind) = self.lanes.get_mut(&lane) {
            let bytes = self.waiting_bytes.saturating_add(frame.body.len());
            if self.waiting < WAITING && bytes <= limits.max_body_bytes {
                self.waiting += 1;
                self.waiting_bytes = bytes;
                behind.push_back(frame);
                return Placed::Waits;
            }
        } else if self.lanes.len() < LANES {
            self.lanes.insert(lane, VecDeque::new());
            self.run(server, session, lane, frame);
            return Placed::Waits;
        }
        Placed::Full(later(limits, frame.corr))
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
        let Ok((lane, answers)) = self.running.join_next().await? else {
            return Some(Err(BrokerError::Failed("a request's task")));
        };
        self.answered.fetch_sub(bytes(&answers), Ordering::Relaxed);
        match self.lanes.get_mut(&lane).and_then(VecDeque::pop_front) {
            Some(next) => {
                self.waiting -= 1;
                self.waiting_bytes -= next.body.len();
                self.run(server, session, lane, next);
            }
            None => {
                self.lanes.remove(&lane);
            }
        }
        Some(Ok(answers))
    }

    fn run<P, J>(
        &mut self,
        server: &Arc<Server<P, J>>,
        session: &Arc<Session>,
        lane: Lane,
        frame: Frame,
    ) where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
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
            (lane, answers)
        });
    }

    /// A request may wait on federation or an operator policy. Whether an
    /// unfollowed space is private here or missing must never show in how
    /// long the connection's next answers take (§13.9).
    async fn lane<P, J>(
        &self,
        server: &Arc<Server<P, J>>,
        session: &Session,
        frame: &Frame,
    ) -> Option<Lane>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let federation = server.shared.federation.as_ref();
        let policy = server.shared.metadata.as_ref();
        if federation.is_none() && policy.is_none() {
            return None;
        }
        let sequenced = crate::session::is_sequenced(frame.cap.as_str(), &frame.op);
        if federation.is_none() && !sequenced && self.lanes.is_empty() {
            return None;
        }
        let abroad = |org| federation.is_some_and(|f| f.home_of(org).is_some());
        let spaces = match (frame.cap.as_str(), frame.op.as_str()) {
            (caps::SIGNATURE_BINDING, wire::ops::INTRODUCTION_ACROSS) => {
                let org = frame.open::<wire::IntroductionAcross>().ok()?.org;
                return abroad(org).then_some(Lane::Org(org));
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
            // The home of whoever a commit adds is asked whether it knows the device.
            (caps::SIGNATURE_BINDING, wire::ops::COMMIT) => {
                let commit: wire::MembershipCommit = frame.open().ok()?;
                let space = commit.header.statement.space;
                let mut permissions = commit.permissions.iter();
                if permissions.any(|permission| abroad(permission.statement.org)) {
                    return Some(Lane::Space(space));
                }
                vec![space]
            }
            (wire::AUTHORITY_CAP, wire::ops::IDENTITY_LOG) => {
                let read: wire::IdentityLogRead = frame.open().ok()?;
                if read.authority.is_none() && read.org.is_some_and(abroad) {
                    return Some(Lane::Journal(read.principal));
                }
                spaces_of(frame)?
            }
            _ => spaces_of(frame)?,
        };
        for space in spaces {
            // What follows a request in a lane stays behind it, also where this broker has the space.
            let follows = session.follows(space).await;
            // Never reveal which unfollowed identifiers have a policy by
            // the order of responses. A local guest wait belongs to the
            // same bounded per-space lane as a remote wait.
            let evaluate = policy.is_some_and(|p| sequenced && (!follows || p.covers(space)));
            if self.lanes.contains_key(&Lane::Space(space))
                || evaluate
                || (federation.is_some()
                    && (!follows
                        || member_of(&server.shared, &session.caller, space)
                            .await
                            .is_err()))
            {
                return Some(Lane::Space(space));
            }
        }
        None
    }
}

/// A client receiving live answers on poll/events can leave a request with the
/// same scheduler WSS uses. Only placement waits here, never a partner's reply.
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
                            let _ = reply.send(lanes.place(&owner, &session, frame).await);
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
