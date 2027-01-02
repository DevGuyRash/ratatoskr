//! Live delivery plumbing: what a session receives, the per-item frames the fan-out shares, and
//! the hub that reaches a device's live sessions.
//!
//! Every channel here is bounded. A session that cannot keep up with a space is marked lagging
//! (its subscription's flag) instead of growing a queue: it then catches up from the space log by
//! cursor, so a lagging recipient never makes broker memory grow (§15.2).

use rtk_env::log::{Step, note};
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rtk_proto::{Frame, SessionId};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};
use tokio::sync::mpsc;

use crate::error::{BrokerError, BrokerResult};
use crate::wire::{LogRecord, Recipient, ViewClass, classify};

/// One committed space-log item with the frames each recipient class receives, signed once on
/// the compute pool and shared by every subscriber.
#[derive(Debug)]
pub(crate) struct LiveItem {
    pub(crate) space: SpaceId,
    pub(crate) seq: Seq,
    /// The space's burn count when the item was committed (see [`Burns`]).
    pub(crate) burns: u64,
    pub(crate) record: Arc<LogRecord>,
    pub(crate) frames: BTreeMap<ViewClass, Frame>,
    pub(crate) joins: BTreeMap<rtk_types::PrincipalId, rtk_proto::Signed<rtk_proto::WakeJoin>>,
}

/// How many recent burns a space keeps by position.
const RECENT_BURNS: usize = 64;

/// A space's burn decisions, as its sequencer makes them (§8.5): the per-recipient outcome is
/// exactly one of delivered-then-burned or burned-before-delivery, and nothing is delivered after
/// the burn decision. A frame of an item waits for its session to send it (in a session's live
/// channel or its ready queue) holding the space's burn count from when its content was
/// produced; before it is sent, a later burn of its position drops it. The recent burns are kept
/// by position; a frame older than all of them is checked against the store, from which a burn
/// removed the ciphertext.
#[derive(Debug, Default)]
pub(crate) struct Burns {
    count: std::sync::atomic::AtomicU64,
    recent: Mutex<std::collections::VecDeque<(u64, Seq)>>,
}

/// Whether an item produced at one burn count was burned since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Burned {
    /// Not burned since.
    No,
    /// Burned since.
    Yes,
    /// More burns happened since than are kept: ask the store.
    Unknown,
}

impl Burns {
    /// The number of burns decided so far.
    pub(crate) fn count(&self) -> u64 {
        self.count.load(Ordering::Acquire)
    }

    /// Record the burn of `seq`, decided by the sequencer.
    pub(crate) fn burn(&self, seq: Seq) {
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        let count = self.count.load(Ordering::Acquire) + 1;
        recent.push_back((count, seq));
        if recent.len() > RECENT_BURNS {
            recent.pop_front();
        }
        self.count.store(count, Ordering::Release);
    }

    /// Whether `seq`, produced when the count was `then`, was burned since.
    pub(crate) fn since(&self, then: u64, seq: Seq) -> Burned {
        if self.count() == then {
            return Burned::No;
        }
        let recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if recent
            .iter()
            .any(|(count, burned)| *count > then && *burned == seq)
        {
            return Burned::Yes;
        }
        match recent.front() {
            // Every burn since `then` is still kept: none of them was this one.
            Some((oldest, _)) if *oldest <= then.saturating_add(1) => Burned::No,
            _ => Burned::Unknown,
        }
    }
}

impl LiveItem {
    /// The frame `recipient` receives, if any.
    pub(crate) fn frame_for(
        &self,
        recipient: Recipient,
        joins: bool,
    ) -> BrokerResult<Option<Frame>> {
        let class = classify(&self.record, self.seq, recipient).negotiated(joins);
        if let ViewClass::Joined(principal) = class {
            let delivery = self
                .frames
                .get(&ViewClass::Message(rtk_types::WakeLevel::None))
                .ok_or(BrokerError::Failed("missing delivery"))?
                .open()?;
            let join = self
                .joins
                .get(&principal)
                .ok_or(BrokerError::Failed("missing joined wake"))?
                .clone();
            return Ok(Some(Frame::wrap(
                0,
                &rtk_proto::JoinedDelivery { delivery, join },
            )?));
        }
        Ok(self.frames.get(&class).cloned())
    }
}

/// What a session's live channel carries.
#[derive(Debug)]
pub(crate) enum Live {
    /// Wake the receiver to service a subscription flagged for cursor delivery.
    CatchUp,
    /// A committed item of a subscribed space.
    Item(Arc<LiveItem>),
    /// A frame addressed to this device (forwarded receipts and denials).
    Frame(Frame),
}

/// A session's subscription to one space, as the fan-out sees it.
#[derive(Debug)]
pub(crate) struct Subscriber {
    pub(crate) closer: Arc<Closer>,
    pub(crate) session: SessionId,
    pub(crate) tx: mpsc::Sender<Live>,
    pub(crate) lagged: AtomicBool,
}

impl Subscriber {
    pub(crate) fn cursor(&self) -> bool {
        if !self.lagged.swap(true, Ordering::AcqRel) {
            // A full channel already wakes the receiver.
            let _ = self.tx.try_send(Live::CatchUp);
        }
        !self.tx.is_closed()
    }

    /// Offer an item; a full channel marks the subscription lagging (it catches up by cursor)
    /// and a closed one reports that the session is gone.
    pub(crate) fn offer(&self, item: &Arc<LiveItem>) -> bool {
        if self.lagged.load(Ordering::Acquire) {
            return !self.tx.is_closed();
        }
        match self.tx.try_send(Live::Item(item.clone())) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => self.cursor(),
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

/// How the broker reaches one live session: its bounded live channel, a close signal that
/// cannot be lost to a full channel, and its liveness.
#[derive(Clone, Debug)]
pub(crate) struct SessionLink {
    pub(crate) session: SessionId,
    pub(crate) tx: mpsc::Sender<Live>,
    pub(crate) closer: Arc<Closer>,
    pub(crate) liveness: Arc<Liveness>,
}

/// How long a liveness probe waits for the client's answer.
pub(crate) const PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Whether a session's client is still there (§4.4: only two *live* sessions are a clone).
///
/// A WSS session answers a probe with a WebSocket pong on its own connection; a session over
/// HTTPS has no connection to probe and counts as live while a long-poll or event stream is
/// open, or for one long-poll period after its last request.
#[derive(Debug)]
pub(crate) struct Liveness {
    probes: Option<mpsc::Sender<tokio::sync::oneshot::Sender<()>>>,
    open_streams: std::sync::atomic::AtomicUsize,
    heard: Mutex<std::time::Instant>,
    idle: std::time::Duration,
}

impl Liveness {
    /// A WSS session: probes go to its connection task through `probes`.
    pub(crate) fn wss(probes: mpsc::Sender<tokio::sync::oneshot::Sender<()>>) -> Self {
        Self {
            probes: Some(probes),
            open_streams: std::sync::atomic::AtomicUsize::new(0),
            heard: Mutex::new(std::time::Instant::now()),
            idle: std::time::Duration::ZERO,
        }
    }

    /// A proxied session of a device homed at a peer: live while the peer link carries it.
    pub(crate) fn proxied() -> Self {
        Self {
            probes: None,
            open_streams: std::sync::atomic::AtomicUsize::new(1),
            heard: Mutex::new(std::time::Instant::now()),
            idle: std::time::Duration::ZERO,
        }
    }

    /// A socketless session (its frames go to a sink): it never answers a probe, so a
    /// connecting session of the device ends it instead of being taken for a clone.
    pub(crate) fn passive() -> Self {
        Self::https(std::time::Duration::ZERO)
    }

    /// An HTTPS session, live for `idle` after its last request.
    pub(crate) fn https(idle: std::time::Duration) -> Self {
        Self {
            probes: None,
            open_streams: std::sync::atomic::AtomicUsize::new(0),
            heard: Mutex::new(std::time::Instant::now()),
            idle,
        }
    }

    /// The client was just heard from.
    pub(crate) fn heard(&self) {
        *self.heard.lock().unwrap_or_else(|e| e.into_inner()) = std::time::Instant::now();
    }

    /// A long-poll or event stream opened; it counts as live until the guard drops.
    pub(crate) fn stream(self: &Arc<Self>) -> StreamGuard {
        self.open_streams.fetch_add(1, Ordering::AcqRel);
        StreamGuard(self.clone())
    }

    /// Whether the client answers now (WSS) or is in contact (HTTPS).
    pub(crate) async fn alive(&self) -> bool {
        match &self.probes {
            Some(probes) => {
                let (answer, answered) = tokio::sync::oneshot::channel();
                if probes.try_send(answer).is_err() {
                    return false;
                }
                matches!(tokio::time::timeout(PROBE_WAIT, answered).await, Ok(Ok(())))
            }
            None => {
                self.open_streams.load(Ordering::Acquire) > 0
                    || self
                        .heard
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .elapsed()
                        < self.idle
            }
        }
    }
}

/// An open long-poll or event stream of an HTTPS session.
pub(crate) struct StreamGuard(Arc<Liveness>);

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.0.open_streams.fetch_sub(1, Ordering::AcqRel);
        self.0.heard();
    }
}

/// A session's close signal and the outcome it closes with.
#[derive(Debug, Default)]
pub(crate) struct Closer {
    token: tokio_util::sync::CancellationToken,
    reason: Mutex<Option<Outcome>>,
}

impl Closer {
    /// Close with `outcome` (the first reason wins).
    pub(crate) fn close(&self, outcome: Outcome) {
        let mut reason = self.reason.lock().unwrap_or_else(|e| e.into_inner());
        if reason.is_none() {
            *reason = Some(outcome);
        }
        self.token.cancel();
    }

    /// Resolves once the session must close.
    pub(crate) async fn closed(&self) {
        self.token.cancelled().await;
    }

    /// Whether the session was closed, and why.
    pub(crate) fn reason(&self) -> Option<Outcome> {
        if self.token.is_cancelled() {
            self.reason
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        } else {
            None
        }
    }
}

/// The live sessions of each device, for broker-initiated frames and session closes, and the
/// devices flagged `device-duplicate` (§4.4).
#[derive(Default)]
pub(crate) struct Hub {
    sessions: Mutex<HashMap<crate::DeviceAddress, Vec<SessionLink>>>,
    duplicates: Mutex<std::collections::HashSet<crate::DeviceAddress>>,
    /// Where the flagged devices are recorded, so a restarted broker keeps refusing them.
    record: Option<PathBuf>,
    /// Serializes writes of the record.
    writing: tokio::sync::Mutex<()>,
}

impl Hub {
    // A non-multiple of 16 distinguishes every new file from legacy lists of device IDs.
    const HEADER: &[u8] = b"RTK-duplicates-2\n";

    /// Load the principal and device of each duplicate before taking sessions.
    pub(crate) fn recorded(record: PathBuf) -> BrokerResult<Self> {
        let duplicates = match std::fs::read(&record) {
            Ok(bytes) => {
                let Some(entries) = bytes
                    .strip_prefix(Self::HEADER)
                    .filter(|entries| entries.len().is_multiple_of(32))
                else {
                    return Err(BrokerError::Config(format!(
                        "legacy or damaged device-duplicates record {}. Restore a principal-scoped backup or revoke the affected devices before removing this file and restarting",
                        record.display()
                    )));
                };
                entries
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .map(|entry| {
                        let (owner, device) = entry.split_at(16);
                        let mut principal = [0; 16];
                        let mut id = [0; 16];
                        principal.copy_from_slice(owner);
                        id.copy_from_slice(device);
                        (
                            rtk_types::PrincipalId::from_bytes(principal),
                            DeviceId::from_bytes(id),
                        )
                    })
                    .collect()
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(error) => {
                return Err(BrokerError::Config(format!(
                    "cannot read {}: {error}",
                    record.display()
                )));
            }
        };
        Ok(Self {
            duplicates: Mutex::new(duplicates),
            record: Some(record),
            ..Self::default()
        })
    }

    /// Write the flagged devices to the record, through a temporary file and a rename.
    async fn persist(&self) {
        let Some(record) = &self.record else {
            return;
        };
        let _writing = self.writing.lock().await;
        let mut snapshot = Self::HEADER.to_vec();
        for (principal, device) in self
            .duplicates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            snapshot.extend_from_slice(principal.as_bytes());
            snapshot.extend_from_slice(device.as_bytes());
        }
        let temporary = record.with_extension("partial");
        let written = crate::publish_bytes(&temporary, record, &snapshot).await;
        if let Err(error) = written {
            note!(
                Error,
                Step::Storage,
                "the device-duplicate record was not written; a restart forgets which devices are refused",
                devices = (snapshot.len() - Self::HEADER.len()) / 32,
                os_error = error.raw_os_error().unwrap_or_default(),
                development_detail = rtk_env::log::causes(&error)
            );
        }
    }

    /// Register a live session of `device`. When another session of the same device is still
    /// live (it answers a probe), every live session of the device is closed with
    /// `device-duplicate` and the device stays refused: two live copies of one device key mean a
    /// cloned workspace (§4.4). A session that no longer answers (a dropped connection the
    /// broker has not noticed yet) is ended instead, so a reconnect is never mistaken for a
    /// clone.
    pub(crate) async fn register(
        &self,
        device: crate::DeviceAddress,
        link: SessionLink,
    ) -> Result<(), Outcome> {
        loop {
            let others = {
                if self
                    .duplicates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&device)
                {
                    return Err(Outcome::DeviceDuplicate);
                }
                let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
                let live = sessions.entry(device).or_default();
                live.retain(|other| !other.tx.is_closed() && other.closer.reason().is_none());
                if live.is_empty() {
                    live.push(link);
                    return Ok(());
                }
                live.clone()
            };
            let mut any_alive = false;
            for other in &others {
                if other.liveness.alive().await {
                    any_alive = true;
                }
            }
            if any_alive {
                let closed = self
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&device);
                for other in closed.into_iter().flatten() {
                    other.closer.close(Outcome::DeviceDuplicate);
                }
                self.duplicates
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(device);
                note!(
                    Refused,
                    Step::Session,
                    "two live sessions present one device key; both closed and the device refused",
                    principal = device.0,
                    device = device.1,
                    sessions = others.len() + 1,
                    outcome = Outcome::DeviceDuplicate
                );
                self.persist().await;
                return Err(Outcome::DeviceDuplicate);
            }
            let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            // Every earlier session is gone: end them and try again.
            if let Some(live) = sessions.get_mut(&device) {
                live.retain(|other| {
                    let stale = others.iter().any(|o| o.session == other.session);
                    if stale {
                        other.closer.close(Outcome::TimedOut);
                    }
                    !stale
                });
            }
        }
    }

    /// Register a socketless session of `device`: refused `device-duplicate` while the device
    /// has a live session, without flagging it (a socketless session is no clone); a session
    /// that connects later ends it (see [`Liveness::passive`]).
    pub(crate) fn register_passive(
        &self,
        device: crate::DeviceAddress,
        link: SessionLink,
    ) -> Result<(), Outcome> {
        if self
            .duplicates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&device)
        {
            return Err(Outcome::DeviceDuplicate);
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let live = sessions.entry(device).or_default();
        live.retain(|other| !other.tx.is_closed() && other.closer.reason().is_none());
        if !live.is_empty() {
            return Err(Outcome::DeviceDuplicate);
        }
        live.push(link);
        Ok(())
    }

    /// Forget a session.
    pub(crate) fn unregister(&self, device: crate::DeviceAddress, session: SessionId) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.get_mut(&device) {
            live.retain(|link| link.session != session);
            if live.is_empty() {
                sessions.remove(&device);
            }
        }
    }

    /// Whether `device` has a live session.
    pub(crate) fn is_online(&self, device: crate::DeviceAddress) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .is_some_and(|live| live.iter().any(|link| !link.tx.is_closed()))
    }

    /// Deliver a frame to every live session of `device` (best effort: a full session channel
    /// drops it, and the receipt or denial stays recorded at the broker).
    pub(crate) fn send(&self, device: crate::DeviceAddress, frame: &Frame) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.get(&device) {
            for link in live {
                if link.tx.try_send(Live::Frame(frame.clone())).is_err() {
                    note!(
                        Warn,
                        Step::Delivery,
                        "session channel full; forwarded frame dropped",
                        principal = device.0,
                        device = device.1
                    );
                }
            }
        }
    }

    /// Offer a frame a peer delivered for `device` to its live sessions. A session whose channel
    /// is full is closed (it resumes from its cursor, like any slow client); false when no
    /// session took the frame.
    pub(crate) fn offer(&self, device: crate::DeviceAddress, frame: Frame) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(live) = sessions.get_mut(&device) else {
            return false;
        };
        let mut delivered = false;
        live.retain(|link| match link.tx.try_send(Live::Frame(frame.clone())) {
            Ok(()) => {
                delivered = true;
                true
            }
            Err(_) => {
                note!(
                    Warn,
                    Step::Delivery,
                    "session channel full; session closed so that it resumes from its cursor",
                    principal = device.0,
                    device = device.1,
                    outcome = Outcome::Overloaded
                );
                link.closer.close(Outcome::Overloaded);
                false
            }
        });
        if live.is_empty() {
            sessions.remove(&device);
        }
        delivered
    }

    /// End every live session of `device` with `outcome`.
    pub(crate) fn close(&self, device: crate::DeviceAddress, outcome: &Outcome) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.remove(&device) {
            for link in live {
                link.closer.close(outcome.clone());
            }
        }
    }

    /// End one session of `device` with `outcome`.
    pub(crate) fn close_session(
        &self,
        device: crate::DeviceAddress,
        session: SessionId,
        outcome: &Outcome,
    ) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.get_mut(&device) {
            live.retain(|link| {
                if link.session == session {
                    link.closer.close(outcome.clone());
                    false
                } else {
                    true
                }
            });
            if live.is_empty() {
                sessions.remove(&device);
            }
        }
    }

    /// End every live session of every device in `devices`.
    pub(crate) fn close_all(
        &self,
        devices: impl IntoIterator<Item = crate::DeviceAddress>,
        outcome: &Outcome,
    ) {
        for device in devices {
            self.close(device, outcome);
        }
    }
}
