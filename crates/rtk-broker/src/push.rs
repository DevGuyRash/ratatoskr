//! Content-free push pings (§5, §11.4).
//!
//! A ping says only "you have something on broker X": its payload is the broker's ID and
//! nothing else, so APNs and FCM learn that a ping was sent to a device, and when (§3.3). The
//! device then fetches over WSS; a forged ping costs it a fetch and nothing more, and endpoints
//! rate-limit pings locally. The broker sends a ping only for a granted wake to a device with no
//! live session, and rate-limits pings per device.
//!
//! The provider transports need operator credentials (an APNs signing key, an FCM service
//! account): without them, registration answers `capability-absent` and nothing is
//! substituted. Real provider transports are exercised against conforming fakes (architecture
//! §10); [`RecordingPush`] is that fake.

use std::collections::{BTreeMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;

use tokio::sync::mpsc;

use rtk_proto::BrokerId;
use rtk_types::{DeviceId, Outcome, Timestamp};

use crate::wire::PushPlatform;

/// The entire content of a push ping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushPing {
    /// The device pinged.
    pub device: DeviceId,
    /// The platform it registered with.
    pub platform: PushPlatform,
    /// "You have something on broker X."
    pub broker: BrokerId,
    /// When the ping was sent.
    pub at: Timestamp,
}

/// A push provider seam.
pub trait PushDispatcher: Send + Sync {
    /// Register `device`'s token on `platform`; `capability-absent` when the platform's
    /// credentials are not configured.
    fn register(
        &self,
        device: DeviceId,
        platform: PushPlatform,
        token: &[u8],
    ) -> Result<(), Outcome>;

    /// Send a content-free ping to a registered device; `capability-absent` when it has no
    /// registration.
    fn ping(
        &self,
        ping: PushPing,
    ) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>>;
}

/// APNs and FCM as configured. Without credentials every registration is `capability-absent`;
/// this build has no provider transport, so configured credentials are reported the same way
/// rather than accepted and silently dropped.
pub struct ProviderPush {
    apns: bool,
    fcm: bool,
}

impl ProviderPush {
    /// From the configured credentials.
    pub fn new(apns_configured: bool, fcm_configured: bool) -> Self {
        Self {
            apns: apns_configured,
            fcm: fcm_configured,
        }
    }
}

impl PushDispatcher for ProviderPush {
    fn register(&self, _: DeviceId, platform: PushPlatform, _: &[u8]) -> Result<(), Outcome> {
        let configured = match platform {
            PushPlatform::Apns => self.apns,
            PushPlatform::Fcm => self.fcm,
        };
        if configured {
            tracing::warn!(
                ?platform,
                "push credentials configured but no provider transport in this build"
            );
        }
        Err(Outcome::CapabilityAbsent)
    }

    fn ping(&self, _: PushPing) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>> {
        Box::pin(async { Err(Outcome::CapabilityAbsent) })
    }
}

/// A recording fake: accepts every registration and records every ping.
#[derive(Default)]
pub struct RecordingPush {
    registrations: Mutex<BTreeMap<DeviceId, (PushPlatform, Vec<u8>)>>,
    pings: Mutex<Vec<PushPing>>,
}

impl RecordingPush {
    /// An empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every ping sent so far.
    pub fn pings(&self) -> Vec<PushPing> {
        self.pings.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl PushDispatcher for RecordingPush {
    fn register(
        &self,
        device: DeviceId,
        platform: PushPlatform,
        token: &[u8],
    ) -> Result<(), Outcome> {
        self.registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, (platform, token.to_vec()));
        Ok(())
    }

    fn ping(
        &self,
        ping: PushPing,
    ) -> Pin<Box<dyn Future<Output = Result<(), Outcome>> + Send + '_>> {
        let registered = self
            .registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ping.device)
            .is_some_and(|(platform, _)| *platform == ping.platform);
        if registered {
            self.pings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ping);
        }
        Box::pin(async move {
            if registered {
                Ok(())
            } else {
                Err(Outcome::CapabilityAbsent)
            }
        })
    }
}

/// Which platform each device registered (kept by the broker to address pings).
#[derive(Default)]
pub(crate) struct Registrations {
    devices: Mutex<BTreeMap<DeviceId, PushPlatform>>,
}

impl Registrations {
    pub(crate) fn insert(&self, device: DeviceId, platform: PushPlatform) {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(device, platform);
    }

    pub(crate) fn platform(&self, device: DeviceId) -> Option<PushPlatform> {
        self.devices
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&device)
            .copied()
    }
}

/// The push worker pool's queue (§15.1: dispatch to providers runs on its own bounded pool, never
/// on the sequencing path). A device already waiting for a ping is not queued twice (one ping
/// says everything a second would), and a full queue drops the ping: a ping is a content-free
/// hint, and the device fetches everything on its next connection anyway.
pub(crate) struct PushQueue {
    tx: mpsc::Sender<PushPing>,
    pending: Mutex<HashSet<DeviceId>>,
}

impl PushQueue {
    /// A queue of `capacity` pings and its receiving end, for the workers.
    pub(crate) fn new(capacity: usize) -> (Self, mpsc::Receiver<PushPing>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                tx,
                pending: Mutex::new(HashSet::new()),
            },
            rx,
        )
    }

    /// Queue a ping unless one is already waiting for the device or the queue is full.
    pub(crate) fn offer(&self, ping: PushPing) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if !pending.insert(ping.device) {
            return;
        }
        if self.tx.try_send(ping).is_err() {
            pending.remove(&ping.device);
            tracing::debug!(device = %ping.device, "push queue full; ping not sent");
        }
    }

    /// A worker took the device's ping.
    pub(crate) fn taken(&self, device: DeviceId) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&device);
    }
}
