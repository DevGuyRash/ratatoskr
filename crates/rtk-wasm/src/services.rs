use crate::Result;
use rtk_env::{Clock, SystemClock};
use rtk_proto::{AttemptRecord, ExtKey, OutcomeStatus};
use rtk_types::{
    E3Stance, EffectClass, ExtensionKind, Generation, PrincipalId, RegistrationId, RequestId,
    SecretHandleId, SpaceId,
};
use serde::{Deserialize, Serialize};
use std::{future::Future, pin::Pin, sync::Arc};
use zeroize::Zeroizing;

/// Scope comes from the authenticated caller, never from guest memory. Output
/// steering does not add rights to this original request's authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationScope {
    pub space: SpaceId,
    pub principal: PrincipalId,
    pub request: RequestId,
    pub operation: ExtensionKind,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectContext {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub scope: InvocationScope,
    pub class: EffectClass,
    pub stance: E3Stance,
}
/// Guest-supplied request. No arbitrary headers, methods, redirects, proxy settings
/// or credentials. The supervisor commits an attempt before the first request byte.
#[derive(Clone, Serialize, Deserialize)]
pub struct NetworkRequest {
    pub destination: String,
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
    pub response_limit: u32,
}
impl Drop for NetworkRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.body.zeroize();
        self.destination.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct SecretRequest {
    pub handle: SecretHandleId,
    pub use_name: String,
    #[serde(with = "serde_bytes")]
    pub parameters: Vec<u8>,
    pub response_limit: u32,
}
impl Drop for SecretRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.parameters.zeroize();
    }
}
#[derive(Clone, Debug)]
pub struct JournaledAttempt {
    pub record: AttemptRecord,
    pub ext_key: ExtKey,
}
/// What a gateway that executes the whole external effect reports back: the journaled attempt
/// (kept for the swap report while its outcome is unknown) and the bounded, scrubbed response.
/// It carries no idempotency key, credential or journal acknowledgment of its own.
#[derive(Serialize, Deserialize)]
pub struct GatewayExecution {
    pub attempt: AttemptRecord,
    pub status: OutcomeStatus,
    pub outcome: Option<rtk_types::Outcome>,
    #[serde(with = "crate::ipc::erased_bytes")]
    pub output: Zeroizing<Vec<u8>>,
}
pub type HostFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// The assembly seam to `rtk_sdk::EffectRunner` and the custodian gate. Implementers
/// must authorize against the ORIGINAL request, durably journal before returning
/// from `begin`, preserve cancelled/unknown attempts for reconciliation, and obey
/// the response cap in `use_secret`. Dropped futures must cancel their local I/O.
/// This process makes no network connection of its own: a network effect is performed by
/// the gateway's `execute`, in the process that holds the request's authority.
/// A durable write whose `begin` receipt is lost to cancellation is visible ONLY
/// to the independent journal reconciler, not the local SwapReport. The reconciler
/// must discover such records without relying on this host to name their IDs.
/// The extension host never accepts a guest-created journal acknowledgment.
pub enum EffectRequest<'a> {
    Network(&'a NetworkRequest),
    Secret(&'a SecretRequest),
}
pub trait HostGateway: Send + Sync {
    /// A gateway in another process that owns the original request's authority runs the whole
    /// external effect: authorization, acknowledged journal admission, the one external call and
    /// the durable outcome, so the sandboxed extension process needs no network and no journal
    /// key. A gateway that returns `None` performs no network effect: the guest's call is
    /// refused `capability-absent`. (`begin`/`finish` serve credential use.)
    fn execute<'a>(
        &'a self,
        _context: &'a EffectContext,
        _request: EffectRequest<'a>,
    ) -> Option<HostFuture<'a, GatewayExecution>> {
        None
    }
    /// A gateway in another process that uses a credential for the guest: it authorizes the use,
    /// journals it as an effect of its own and returns only the scrubbed projection. A gateway
    /// that returns `None` serves the use with `begin`, `use_secret` and `finish`.
    fn gate<'a>(
        &'a self,
        _context: &'a EffectContext,
        _request: &'a SecretRequest,
    ) -> Option<HostFuture<'a, Zeroizing<Vec<u8>>>> {
        None
    }
    fn begin<'a>(
        &'a self,
        context: &'a EffectContext,
        request: EffectRequest<'a>,
    ) -> HostFuture<'a, JournaledAttempt>;
    fn finish<'a>(
        &'a self,
        attempt: &'a JournaledAttempt,
        status: OutcomeStatus,
    ) -> HostFuture<'a, ()>;
    /// Performs a bound/contained use and returns only the scrubbed projection,
    /// never a credential value. This path itself runs through the effect runner.
    fn use_secret<'a>(
        &'a self,
        context: &'a EffectContext,
        request: &'a SecretRequest,
        attempt: &'a JournaledAttempt,
    ) -> HostFuture<'a, Zeroizing<Vec<u8>>>;
}

#[derive(Clone)]
pub struct HostServices {
    pub clock: Arc<dyn Clock>,
    pub gateway: Option<Arc<dyn HostGateway>>,
    /// Needed only for async host calls. Invoke on a blocking worker, not an I/O task.
    pub async_runtime: Option<tokio::runtime::Handle>,
}
impl Default for HostServices {
    fn default() -> Self {
        Self {
            clock: Arc::new(SystemClock),
            gateway: None,
            async_runtime: None,
        }
    }
}
