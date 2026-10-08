//! The seams services plug into (architecture §4.3).
//!
//! - **Frames.** The broker's own operations are dispatched by the core; every other frame goes
//!   to the service registered for its `(capability, op)`: `rtk-links` (link creation and
//!   redemption requests), `rtk-webhooks` (webhook registration) and others implement
//!   [`FrameService`] and register with [`crate::BrokerBuilder::service`]. A frame whose
//!   capability the session did not select, or for which nothing is registered, is refused
//!   with `capability-absent`; nothing is substituted (§23.4).
//! - **Link fetches.** `GET` and `POST` on `/l/<id>` from any reader, without a session (§13.4),
//!   go to the [`LinkService`] given to [`crate::BrokerBuilder::links`] (`rtk-links`), in the
//!   links worker pool; the broker owns the URL rules, the response headers, the rate limit
//!   and the uniform not-found.
//! - **Socketless members.** A member that cannot hold a socket gets the frames a WSS session
//!   would carry through a [`FrameSink`] attached with [`crate::Broker::attach_sink`]: the
//!   member delivery webhook (`rtk-webhooks`, §17.3), and bridge posting and notify delivery,
//!   each in its own worker pool.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use rtk_proto::{CapabilitySelection, Frame};
use rtk_types::{CapabilityId, DeviceId};

use crate::context::Caller;
use crate::error::{BrokerError, BrokerResult};

/// One authenticated request for a registered service.
#[derive(Clone, Debug)]
pub struct ServiceRequest {
    /// The authenticated device and principal.
    pub caller: Caller,
    /// The session's negotiated capabilities.
    pub selection: CapabilitySelection,
    /// The request frame.
    pub frame: Frame,
}

/// A service handling the frames of one or more `(capability, op)` pairs.
pub trait FrameService: Send + Sync {
    /// Handle `request`, returning the response frames (their `corr` is set by the broker).
    fn handle(
        &self,
        request: ServiceRequest,
    ) -> Pin<Box<dyn Future<Output = Vec<Frame>> + Send + '_>>;
}

/// The routing table.
#[derive(Clone, Default)]
pub struct Router {
    routes: BTreeMap<(CapabilityId, String), Arc<dyn FrameService>>,
}

impl Router {
    /// Register `service` for `(cap, op)`. Refused for a pair the core owns or one already
    /// registered.
    pub fn register(
        &mut self,
        cap: CapabilityId,
        op: &str,
        service: Arc<dyn FrameService>,
    ) -> BrokerResult<()> {
        if crate::session::is_core(cap.as_str(), op) {
            return Err(BrokerError::Config(format!(
                "({cap}, {op}) is a core broker operation"
            )));
        }
        if rtk_types::capabilities::check_required(&cap).is_err() {
            // An unregistered (gated) or withdrawn capability is never offered (§23.4).
            return Err(BrokerError::Config(format!(
                "{cap} is not an active registered capability"
            )));
        }
        let key = (cap, op.to_owned());
        if self.routes.contains_key(&key) {
            return Err(BrokerError::Config(format!(
                "({}, {}) is already registered",
                key.0, key.1
            )));
        }
        self.routes.insert(key, service);
        Ok(())
    }

    /// The service for `(cap, op)`, if one is registered.
    pub fn route(&self, cap: &CapabilityId, op: &str) -> Option<Arc<dyn FrameService>> {
        self.routes.get(&(cap.clone(), op.to_owned())).cloned()
    }

    /// The capabilities the registered services handle.
    pub(crate) fn capabilities(&self) -> std::collections::BTreeSet<CapabilityId> {
        self.routes.keys().map(|(cap, _)| cap.clone()).collect()
    }
}

/// A link fetch (§13.4): `GET` or `POST` on `/l/<id>`. A `GET` never changes state;
/// redemption and drop-box deposits are `POST`s. Link URLs carry no credentials: the box key
/// stays in the fragment, which never reaches the broker.
#[derive(Clone, Debug)]
pub struct LinkRequest {
    /// Whether it is a `POST`.
    pub post: bool,
    /// The link ID.
    pub id: String,
    /// The `Accept` header, if any (an L0 instruction page varies by it).
    pub accept: Option<String>,
    /// The body of a `POST` (a redeemer's fresh public key, a deposit's ciphertext).
    pub body: Bytes,
}

/// A link's answer, served with `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex` and
/// `Cache-Control: no-store`, and never as a redirect.
#[derive(Clone, Debug)]
pub struct LinkResponse {
    /// Its media type.
    pub content_type: String,
    /// Its body.
    pub body: Bytes,
}

/// The link service (`rtk-links`): the answer to a fetch, or `None` for the uniform not-found,
/// so that an unknown, expired, revoked and already redeemed link are indistinguishable
/// (§13.4).
pub trait LinkService: Send + Sync {
    /// Answer `request`.
    fn serve(
        &self,
        request: LinkRequest,
    ) -> Pin<Box<dyn Future<Output = Option<LinkResponse>> + Send + '_>>;
}

/// Where a socketless member's frames go: the frames a WSS session would carry (ciphertext,
/// annotations, forwarded receipts), in order.
pub trait FrameSink: Send + Sync {
    /// The sink's identity for its pool's per-sink bound (a webhook endpoint, a platform).
    fn key(&self) -> Vec<u8>;

    /// Take `frames` for `device`; once taken, delivering them (and retrying, deduplicated by
    /// message ID at the member) is the sink's. False ends the session, and a new one resumes
    /// from the member's cursors.
    fn deliver(
        &self,
        device: DeviceId,
        frames: Vec<Frame>,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>>;
}
