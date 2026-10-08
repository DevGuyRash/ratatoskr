//! Live delivery plumbing: what a session receives, the per-item frames the fan-out shares, and
//! the hub that reaches a device's live sessions.
//!
//! Every channel here is bounded. A session that cannot keep up with a space is marked lagging
//! (its subscription's flag) instead of growing a queue: it then catches up from the space log by
//! cursor, so a lagging recipient never makes broker memory grow (§15.2).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rtk_proto::{Frame, SessionId};
use rtk_types::{DeviceId, Outcome, Seq, SpaceId};
use tokio::sync::mpsc;

use crate::wire::{LogRecord, Recipient, ViewClass, classify};

/// One committed space-log item with the frames each recipient class receives, signed once on
/// the compute pool and shared by every subscriber.
#[derive(Debug)]
pub(crate) struct LiveItem {
    pub(crate) space: SpaceId,
    pub(crate) seq: Seq,
    pub(crate) record: Arc<LogRecord>,
    pub(crate) frames: BTreeMap<ViewClass, Frame>,
}

impl LiveItem {
    /// The frame `recipient` receives, if any.
    pub(crate) fn frame_for(&self, recipient: Recipient) -> Option<&Frame> {
        match classify(&self.record, self.seq, recipient) {
            ViewClass::Skip => None,
            class => self.frames.get(&class),
        }
    }
}

/// What a session's live channel carries.
#[derive(Debug)]
pub(crate) enum Live {
    /// A committed item of a subscribed space.
    Item(Arc<LiveItem>),
    /// A frame addressed to this device (forwarded receipts and denials).
    Frame(Frame),
}

/// A session's subscription to one space, as the fan-out sees it.
#[derive(Clone, Debug)]
pub(crate) struct Subscriber {
    pub(crate) session: SessionId,
    pub(crate) tx: mpsc::Sender<Live>,
    pub(crate) lagged: Arc<AtomicBool>,
}

impl Subscriber {
    /// Offer an item; a full channel marks the subscription lagging (it catches up by cursor)
    /// and a closed one reports that the session is gone.
    pub(crate) fn offer(&self, item: &Arc<LiveItem>) -> bool {
        if self.lagged.load(Ordering::Acquire) {
            return !self.tx.is_closed();
        }
        match self.tx.try_send(Live::Item(item.clone())) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.lagged.store(true, Ordering::Release);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    }
}

/// How the broker reaches one live session: its bounded live channel, and a close signal that
/// cannot be lost to a full channel.
#[derive(Clone, Debug)]
pub(crate) struct SessionLink {
    pub(crate) session: SessionId,
    pub(crate) tx: mpsc::Sender<Live>,
    pub(crate) closer: Arc<Closer>,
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
    sessions: Mutex<HashMap<DeviceId, Vec<SessionLink>>>,
    duplicates: Mutex<std::collections::HashSet<DeviceId>>,
}

impl Hub {
    /// Register a live session of `device`. When another live session of the same device
    /// exists, both are closed with `device-duplicate` and the device stays fail-closed: two
    /// live copies of one device key mean a cloned workspace (§4.4).
    pub(crate) fn register(&self, device: DeviceId, link: SessionLink) -> Result<(), Outcome> {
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
            for other in live.drain(..) {
                other.closer.close(Outcome::DeviceDuplicate);
            }
            sessions.remove(&device);
            self.duplicates
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(device);
            tracing::warn!(%device, "two live sessions present one device key; both closed");
            return Err(Outcome::DeviceDuplicate);
        }
        live.push(link);
        Ok(())
    }

    /// Forget a session.
    pub(crate) fn unregister(&self, device: DeviceId, session: SessionId) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.get_mut(&device) {
            live.retain(|link| link.session != session);
            if live.is_empty() {
                sessions.remove(&device);
            }
        }
    }

    /// Whether `device` has a live session.
    pub(crate) fn is_online(&self, device: DeviceId) -> bool {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .is_some_and(|live| live.iter().any(|link| !link.tx.is_closed()))
    }

    /// Deliver a frame to every live session of `device` (best effort: a full session channel
    /// drops it, and the receipt or denial stays recorded at the broker).
    pub(crate) fn send(&self, device: DeviceId, frame: &Frame) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.get(&device) {
            for link in live {
                if link.tx.try_send(Live::Frame(frame.clone())).is_err() {
                    tracing::debug!(%device, "session channel full; forwarded frame dropped");
                }
            }
        }
    }

    /// End every live session of `device` with `outcome`.
    pub(crate) fn close(&self, device: DeviceId, outcome: &Outcome) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(live) = sessions.remove(&device) {
            for link in live {
                link.closer.close(outcome.clone());
            }
        }
    }

    /// End every live session of every device in `devices`.
    pub(crate) fn close_all(&self, devices: impl IntoIterator<Item = DeviceId>, outcome: &Outcome) {
        for device in devices {
            self.close(device, outcome);
        }
    }
}
