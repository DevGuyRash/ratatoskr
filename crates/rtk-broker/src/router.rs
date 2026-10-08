//! Service routing by `(capability, op)` (architecture §4.3).
//!
//! The broker's own operations are dispatched by the core; every other frame goes to the
//! service registered for its `(capability, op)`. This is the seam through which `rtk-links`
//! (link serving and redemption), `rtk-webhooks` (ping and member-delivery webhooks) and
//! federation handlers plug in without touching the core: they implement [`FrameService`] and
//! register with [`crate::BrokerBuilder::service`]. A frame whose capability the session did not
//! select, or for which nothing is registered, is refused with `capability-absent`; nothing is
//! substituted (§23.4).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use rtk_proto::{CapabilitySelection, Frame};
use rtk_types::CapabilityId;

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
}
