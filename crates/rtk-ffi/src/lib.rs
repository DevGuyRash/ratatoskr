//! C ABI over the endpoint SDK, PRD §17.5 (DMN-17.5-LIBRARY).
//!
//! The trusted Rust host supplies SDK configuration, key stores and network policy through
//! [`prepare`], [`prepare_existing`], [`prepare_connector`] and [`prepare_enrollment_token`].
//! C receives opaque integer handles only. See `include/rtk.h` and `README.md` for the C
//! ownership, threading, UTF-8, error and callback contracts. No exported function returns
//! a private key, credential value, recovery code or custodian secret value, and only
//! [`rtk_client_secret`] accepts one, which it passes to the custodian's ingest API alone.
//!
//! Synchronous C calls must run outside Tokio runtime contexts. They serialize mutations
//! per client with fail-fast `overloaded` admission. Event callbacks run on the polling
//! thread, never on a runtime worker, and may call client operations. There are no detached
//! FFI workers: each client owns its runtime and SDK broker driver; free closes and joins it.

mod api;
mod driver;
mod handles;
mod operations;

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::Duration;

use handles::{Configuration, Resource};
use rtk_identity::EnrollmentToken;
use rtk_sdk::{Connector, Endpoint, EndpointConfig, SdkError, WssConnector};
use rtk_store::EndpointStore;
use rtk_types::{HasOutcome, Outcome};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::runtime::{Handle, Runtime};
use tokio::sync::watch;

/// Maximum input and result buffer length, shared with the local API.
pub const MAX_BYTES: usize = rtk_api::dto::MAX_JSON_BYTES;
/// Maximum event wait; callers can poll again without losing the SDK's change signal.
pub const MAX_WAIT_MS: u32 = 60_000;
/// Storage for every outcome spelling in the current `rtk-api` catalogue (tested).
pub const OUTCOME_BYTES: usize = 192;
/// Stable C ABI revision. The header and [`rtk_abi_version`] expose the same value.
pub const ABI_VERSION: u32 = 1;

/// ABI v1 result. `code` is exactly `rtk_api::outcomes::exit_code` for a reported outcome.
/// Success has `code == 0` and `outcome_len == 0`. `value` is documented per function:
/// a handle, byte count, or zero. A nonzero code may still carry an owned result buffer
/// (notably `send`: `durably-queued` and the outbox ID, or a ceremony proposal ID).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtkResult {
    pub code: u32,
    pub outcome_len: u32,
    pub value: u64,
    pub outcome: [u8; OUTCOME_BYTES],
}

impl RtkResult {
    fn success(value: u64) -> Self {
        Self {
            code: 0,
            value,
            outcome_len: 0,
            outcome: [0; OUTCOME_BYTES],
        }
    }

    fn reported(outcome: Outcome, value: u64) -> Self {
        let text = outcome.to_string();
        if text.len() > OUTCOME_BYTES {
            return Self::panic();
        }
        let mut result = Self::success(value);
        result.code = u32::from(rtk_api::outcomes::exit_code(&outcome));
        result.outcome_len = text.len() as u32;
        result.outcome[..text.len()].copy_from_slice(text.as_bytes());
        result
    }

    fn panic() -> Self {
        // No allocation or user-defined destructor runs while containing an unwind.
        let mut result = Self::success(0);
        result.code = u32::from(rtk_api::outcomes::exit_code(&Outcome::OutcomeUnknown {
            reason: None,
        }));
        let text = b"outcome-unknown";
        result.outcome[..text.len()].copy_from_slice(text);
        result.outcome_len = text.len() as u32;
        result
    }
}

fn boundary(f: impl FnOnce() -> Result<RtkResult, Outcome>) -> RtkResult {
    match catch_unwind(AssertUnwindSafe(|| match f() {
        Ok(result) => result,
        Err(outcome) => RtkResult::reported(outcome, 0),
    })) {
        Ok(result) => result,
        Err(payload) => {
            // A panic payload may itself have a panicking destructor. It must not unwind
            // through C. Only this exceptional payload is intentionally leaked.
            std::mem::forget(payload);
            RtkResult::panic()
        }
    }
}

fn outside_runtime() -> Result<(), Outcome> {
    if Handle::try_current().is_ok() {
        Err(Outcome::Failed)
    } else {
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, Outcome> {
    mutex.try_lock().map_err(|e| match e {
        TryLockError::WouldBlock => Outcome::Overloaded,
        TryLockError::Poisoned(_) => Outcome::OutcomeUnknown { reason: None },
    })
}

fn buffer(slot: handles::Reservation, value: serde_json::Value) -> Result<u64, Outcome> {
    let bytes = serde_json::to_vec(&value).map_err(|_| Outcome::Failed)?;
    if bytes.len() > MAX_BYTES {
        return Err(Outcome::Overloaded);
    }
    slot.finish(Resource::Buffer(bytes))
}

fn sdk_error(slot: handles::Reservation, error: SdkError) -> Result<RtkResult, Outcome> {
    let value = if let SdkError::CeremonyRequired(id) = &error {
        let mut object = Map::new();
        object.insert(
            "proposal_id".into(),
            serde_json::to_value(id).map_err(|_| Outcome::Failed)?,
        );
        buffer(slot, Value::Object(object))?
    } else {
        0
    };
    Ok(RtkResult::reported(error.outcome(), value))
}

/// What one client holds. A client of a daemon has no endpoint of its own.
#[derive(Default)]
struct Session {
    endpoint: Option<Endpoint>,
    /// Set where this library opened the endpoint: it takes part in the operations' broker use.
    opened: Option<Arc<rtkd_core::endpoint::EndpointRuntime>>,
    operations: Option<api::Operations>,
    broker: Option<driver::Driver>,
}

impl Session {
    fn endpoint(&self) -> Result<&Endpoint, Outcome> {
        self.endpoint.as_ref().ok_or(Outcome::CapabilityAbsent)
    }

    fn connect<C: Connector>(&mut self, runtime: &Runtime, connector: C) -> Result<(), Outcome> {
        let endpoint = self.endpoint()?.clone();
        if self.broker.is_some() {
            return Err(Outcome::CasConflict);
        }
        let _enter = runtime.enter();
        if let Some(opened) = &self.opened
            && runtime.block_on(opened.broker_status()).is_some()
        {
            return Err(Outcome::CasConflict);
        }
        let driver = driver::Driver::start(endpoint, connector);
        if let Some(opened) = &self.opened {
            runtime
                .block_on(opened.attach_client(driver.client().clone()))
                .map_err(|error| error.outcome())?;
        }
        self.broker = Some(driver);
        Ok(())
    }
}

fn client_runtime() -> Result<Runtime, Outcome> {
    tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(rtk_env::STACK)
        .worker_threads(1)
        .max_blocking_threads(2)
        .enable_all()
        .build()
        .map_err(|_| Outcome::Failed)
}

struct Client {
    session: Mutex<Option<Session>>,
    streams: AtomicUsize,
    runtime: Runtime,
}

impl Client {
    fn close(&self) -> Result<(), Outcome> {
        outside_runtime()?;
        // No new stream or operation can be admitted while closing. Poison is recovered
        // only for teardown, never for another domain operation.
        let mut session = match self.session.try_lock() {
            Ok(session) => session,
            Err(TryLockError::WouldBlock) => return Err(Outcome::Overloaded),
            Err(TryLockError::Poisoned(poison)) => poison.into_inner(),
        };
        if self.streams.load(Ordering::Acquire) != 0 {
            return Err(Outcome::Overloaded);
        }
        if let Some(mut session) = session.take() {
            if let Some(broker) = session.broker.take() {
                self.runtime.block_on(broker.close());
            }
            if let Some(api::Operations::InProcess(context)) = session.operations.take() {
                self.runtime.block_on(context.close_joins());
            }
            if let Some(opened) = session.opened.take() {
                self.runtime.block_on(opened.shutdown());
            }
            drop(session);
        }
        Ok(())
    }
}

struct EventStream {
    client: Arc<Client>,
    state: Mutex<StreamState>,
    cancelled: watch::Sender<bool>,
}

struct StreamState {
    changes: watch::Receiver<u64>,
    initial: bool,
}

impl Drop for EventStream {
    fn drop(&mut self) {
        self.client.streams.fetch_sub(1, Ordering::Release);
    }
}

/// Provision the host's SDK store and configuration without exposing key material to C.
/// `reopen` selects SDK `Endpoint::open` (including its safe-rejoin checks) instead of
/// `Endpoint::create`. The returned handle must be freed even after client creation.
/// Configuration is consumed once by `rtk_client_create`, including on SDK failure.
pub fn prepare(store: EndpointStore, config: EndpointConfig, reopen: bool) -> Result<u64, Outcome> {
    handles::insert(Resource::Configuration(Mutex::new(Some(
        Configuration::New(Box::new((store, config)), reopen),
    ))))
}

/// Provision an endpoint already managed by a trusted host. C owns its clone; the host can
/// continue feeding authenticated identity/KT/burn/startup evidence through the SDK.
pub fn prepare_existing(endpoint: Endpoint) -> Result<u64, Outcome> {
    handles::insert(Resource::Configuration(Mutex::new(Some(
        Configuration::Attached(endpoint),
    ))))
}

/// Provision an outbound WSS connector built under the host's `rtk-net` network policy.
/// The connector is consumed once by `rtk_client_connect`; its handle still needs freeing.
pub fn prepare_connector(connector: WssConnector) -> Result<u64, Outcome> {
    handles::insert(Resource::Connector(Box::new(Mutex::new(Some(connector)))))
}

/// Provision a zeroizing enrollment token. C can use the handle for `enrollment-proof` and
/// free it, but cannot read, print or serialize the token. Keep it only as long as needed.
pub fn prepare_enrollment_token(token: Arc<EnrollmentToken>) -> Result<u64, Outcome> {
    handles::insert(Resource::Token(token))
}

fn open_bootstrapped_endpoint(path: &Path) -> Result<Configuration, Outcome> {
    let runtime = client_runtime()?;
    let endpoint = runtime.block_on(api::InProcess::open(path))?;
    Ok(Configuration::Opened(Box::new(endpoint), runtime))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WssProvision {
    endpoint: String,
    ca: Vec<u8>,
    addresses: Vec<std::net::IpAddr>,
    /// As the broker's connection file says (§4.9).
    #[serde(default)]
    behind_proxy: bool,
}

#[cfg(any(unix, windows))]
fn provisioned_connector(config: WssProvision) -> Result<WssConnector, Outcome> {
    rtkd_core::endpoint::remote_connector(&config.endpoint, config.ca, config.addresses)
        .map(|connector| connector.behind_proxy(config.behind_proxy))
        .map_err(|error| error.outcome())
}

#[cfg(not(any(unix, windows)))]
fn provisioned_connector(_config: WssProvision) -> Result<WssConnector, Outcome> {
    Err(Outcome::CapabilityAbsent)
}

/// Bootstrap an endpoint from a private state directory and return a configuration handle.
/// The path is public configuration only; endpoint keys, the local store and enrollment
/// material are generated and kept by the SDK/daemon assembly. On targets without the daemon's
/// platform keystore construction this returns `capability-absent`.
///
/// # Safety
/// When `len` is nonzero, `data` must point to `len` initialized, readable bytes that remain
/// unchanged for the duration of this call. A null pointer is valid only when `len` is zero; no
/// pointer is retained after return. Lengths above [`MAX_BYTES`] are rejected before access.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_endpoint_open(data: *const u8, len: usize) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        let text = std::str::from_utf8(bytes).map_err(|_| Outcome::Malformed)?;
        if text.is_empty() || text.as_bytes().contains(&0) {
            return Err(Outcome::Malformed);
        }
        let endpoint = open_bootstrapped_endpoint(Path::new(text))?;
        let configuration = handles::insert(Resource::Configuration(Mutex::new(Some(endpoint))))?;
        Ok(RtkResult::success(configuration))
    })
}

/// Build a pinned outbound WSS connector from public remote-broker configuration and return its
/// handle. The document contains an exact `wss://…/v1/ws` endpoint, a DER private CA root and a
/// bounded address allowlist; it never contains endpoint keys or credentials.
///
/// # Safety
/// When `len` is nonzero, `data` must point to `len` initialized, readable bytes that remain
/// unchanged for the duration of this call. A null pointer is valid only when `len` is zero; no
/// pointer is retained after return. Lengths above [`MAX_BYTES`] are rejected before access.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_connector_wss(data: *const u8, len: usize) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        let config =
            serde_json::from_slice::<WssProvision>(bytes).map_err(|_| Outcome::Malformed)?;
        let connector = provisioned_connector(config)?;
        let handle = handles::insert(Resource::Connector(Box::new(Mutex::new(Some(connector)))))?;
        Ok(RtkResult::success(handle))
    })
}

/// Return a client of the daemon that runs for an installation. The document is
/// `{"state_dir": …, "agent": …}`, both optional: without a directory the environment names the
/// daemon and its credential, as it does for `rtk`. The library starts no daemon.
///
/// # Safety
/// As [`rtk_connector_wss`].
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_daemon_open(data: *const u8, len: usize) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        let address =
            serde_json::from_slice::<api::DaemonAddress>(bytes).map_err(|_| Outcome::Malformed)?;
        let slot = handles::Reservation::new()?;
        let runtime = client_runtime()?;
        let daemon = runtime.block_on(address.connect())?;
        let client = Client {
            session: Mutex::new(Some(Session {
                operations: Some(api::Operations::Daemon(daemon)),
                ..Session::default()
            })),
            streams: AtomicUsize::new(0),
            runtime,
        };
        Ok(RtkResult::success(
            slot.finish(Resource::Client(Arc::new(client)))?,
        ))
    })
}

/// Return the ABI revision compiled into this library.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_abi_version() -> u32 {
    ABI_VERSION
}

/// Attach an SDK transport supplied by the trusted host (for example authenticated IPC).
/// Replacing a live broker driver is refused. Like C calls, run this outside a Tokio context.
pub fn connect<C: Connector>(client: u64, connector: C) -> Result<(), Outcome> {
    outside_runtime()?;
    let client = handles::client(client)?;
    let mut session = lock(&client.session)?;
    let session = session.as_mut().ok_or(Outcome::TargetUnavailable)?;
    session.connect(&client.runtime, connector)
}

/// Create one client from a provisioned configuration. `value` is an owned client handle.
// SAFETY: All exported symbols use the unique rtk_ prefix and match include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_client_create(configuration: u64) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        let resource = handles::get(configuration)?;
        let Resource::Configuration(config) = &*resource else {
            return Err(Outcome::Malformed);
        };
        let slot = handles::Reservation::new()?;
        let config = lock(config)?.take().ok_or(Outcome::Malformed)?;
        let (runtime, session) = match config {
            Configuration::Opened(opened, runtime) => (
                runtime,
                Session {
                    endpoint: Some(opened.runtime.endpoint().clone()),
                    operations: Some(api::Operations::InProcess(opened.context)),
                    opened: Some(opened.runtime),
                    broker: None,
                },
            ),
            Configuration::Attached(endpoint) => (
                client_runtime()?,
                Session {
                    endpoint: Some(endpoint),
                    ..Session::default()
                },
            ),
            Configuration::New(pair, reopen) => {
                let runtime = client_runtime()?;
                let (store, config) = *pair;
                let result = if reopen {
                    runtime.block_on(Endpoint::open(store, config))
                } else {
                    runtime.block_on(Endpoint::create(store, config))
                };
                match result {
                    Ok(endpoint) => (
                        runtime,
                        Session {
                            endpoint: Some(endpoint),
                            ..Session::default()
                        },
                    ),
                    Err(error) => return sdk_error(slot, error),
                }
            }
        };
        let client = Client {
            session: Mutex::new(Some(session)),
            streams: AtomicUsize::new(0),
            runtime,
        };
        Ok(RtkResult::success(
            slot.finish(Resource::Client(Arc::new(client)))?,
        ))
    })
}

/// Start an owned SDK broker driver. Connection and authentication proceed asynchronously;
/// send remains durably queued while offline. `value` is zero.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_client_connect(client: u64, connector: u64) -> RtkResult {
    boundary(|| {
        connect_handle(client, connector)?;
        Ok(RtkResult::success(0))
    })
}

fn connect_handle(client_id: u64, connector_id: u64) -> Result<(), Outcome> {
    outside_runtime()?;
    let client = handles::client(client_id)?;
    let resource = handles::get(connector_id)?;
    let Resource::Connector(connector) = &*resource else {
        return Err(Outcome::Malformed);
    };
    let mut session = lock(&client.session)?;
    let session = session.as_mut().ok_or(Outcome::TargetUnavailable)?;
    session.endpoint()?;
    if session.broker.is_some() {
        return Err(Outcome::CasConflict);
    }
    let connector = lock(connector)?.take().ok_or(Outcome::Malformed)?;
    session.connect(&client.runtime, connector)
}

/// Execute a UTF-8 JSON frontend operation. `value`, when nonzero, is an owned JSON buffer.
///
/// # Safety
/// For non-null `data` and nonzero `len <= MAX_BYTES`, `data` must point to `len` initialized
/// readable bytes in one allocation, unchanged for this call. Null with nonzero length and
/// oversized ranges may be passed and are rejected before access. No pointer is retained.
/// Invalid UTF-8/JSON is refused; zero length never accesses `data`.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_client_call(client: u64, data: *const u8, len: usize) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        let text = std::str::from_utf8(bytes).map_err(|_| Outcome::Malformed)?;
        if names_operation(text)? {
            return registry_call(client, text, None);
        }
        let request =
            serde_json::from_str::<operations::Request>(text).map_err(|_| Outcome::Malformed)?;
        let client = handles::client(client)?;
        let mut session = lock(&client.session)?;
        let session = session.as_mut().ok_or(Outcome::TargetUnavailable)?;
        let endpoint = session.endpoint()?;
        let slot = handles::Reservation::new()?;
        let ping = matches!(request, operations::Request::ReceivePushPing {});
        let result = client.runtime.block_on(operations::execute(
            endpoint,
            session
                .broker
                .as_ref()
                .map(|broker| broker.client().as_ref()),
            request,
        ));
        // SDK flush is a bounded, nonblocking hint. Outbox persistence is the authority.
        if !ping && let Some(broker) = &session.broker {
            broker.flush();
        }
        match result {
            Ok((value, outcome)) => {
                let handle = buffer(slot, value)?;
                Ok(match outcome {
                    Some(outcome) => RtkResult::reported(outcome, handle),
                    None => RtkResult::success(handle),
                })
            }
            Err(error) => sdk_error(slot, error),
        }
    })
}

/// Whether the document is a request of the operation registry (`{"operation": …}`) instead of one
/// of this library's own small grammar (`{"op": …}`).
fn names_operation(text: &str) -> Result<bool, Outcome> {
    #[derive(Deserialize)]
    struct Named {
        #[serde(default)]
        operation: Option<serde::de::IgnoredAny>,
    }
    serde_json::from_str::<Named>(text)
        .map(|named| named.operation.is_some())
        .map_err(|_| Outcome::Malformed)
}

/// Carry out one of the registry's operations. The buffer holds its whole answer, also of a
/// refusal; `outcome` repeats what the answer reports.
fn registry_call(
    client: u64,
    text: &str,
    secret: Option<zeroize::Zeroizing<Vec<u8>>>,
) -> Result<RtkResult, Outcome> {
    let request = rtk_api::Request::from_json(text.as_bytes()).map_err(|error| error.outcome())?;
    let client = handles::client(client)?;
    let session = lock(&client.session)?;
    let session = session.as_ref().ok_or(Outcome::TargetUnavailable)?;
    // An endpoint the host provisioned itself has no installation the operations could act on.
    let operations = session
        .operations
        .clone()
        .ok_or(Outcome::CapabilityAbsent)?;
    let slot = handles::Reservation::new()?;
    let answer = client.runtime.block_on(operations.call(request, secret))?;
    if let Some(broker) = &session.broker {
        broker.flush();
    }
    let reported = api::outcome(&answer)?;
    let handle = buffer(slot, answer)?;
    Ok(match reported {
        Some(outcome) => RtkResult::reported(outcome, handle),
        None => RtkResult::success(handle),
    })
}

/// Carry out `secret.put` or `secret.restore` with the value it stores. The value goes to the
/// custodian's ingest API and nowhere else; it is in no answer and no log. The library wipes its
/// copy; the caller wipes its own.
///
/// # Safety
/// As [`rtk_client_call`], for both ranges.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_client_secret(
    client: u64,
    data: *const u8,
    len: usize,
    secret: *const u8,
    secret_len: usize,
) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        // SAFETY: The same contract holds for the value's own range.
        let secret = zeroize::Zeroizing::new(unsafe { input(secret, secret_len)? }.to_vec());
        let text = std::str::from_utf8(bytes).map_err(|_| Outcome::Malformed)?;
        registry_call(client, text, Some(secret))
    })
}

/// Open the answers of one of the registry's streaming operations, such as `inbox.watch`.
/// `value` is an owned stream handle for [`rtk_answers_next`].
///
/// # Safety
/// As [`rtk_client_call`].
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_answers_open(client: u64, data: *const u8, len: usize) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        // SAFETY: The C caller owns and keeps the documented byte range readable during this call.
        let bytes = unsafe { input(data, len)? };
        let request = rtk_api::Request::from_json(bytes).map_err(|error| error.outcome())?;
        let client = handles::client(client)?;
        let session = lock(&client.session)?;
        let operations = session
            .as_ref()
            .ok_or(Outcome::TargetUnavailable)?
            .operations
            .clone()
            .ok_or(Outcome::CapabilityAbsent)?;
        let slot = handles::Reservation::new()?;
        let answers = client.runtime.block_on(api::AnswerStream::open(
            client.clone(),
            operations,
            request,
        ))?;
        Ok(RtkResult::success(
            slot.finish(Resource::Answers(Arc::new(answers)))?,
        ))
    })
}

/// Wait at most `timeout_ms` for the next answer. `value` is an owned JSON buffer, or zero when
/// none came in time. A stream that ended or was cancelled answers `target-unavailable`.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_answers_next(answers: u64, timeout_ms: u32) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        if timeout_ms > MAX_WAIT_MS {
            return Err(Outcome::Malformed);
        }
        let resource = handles::get(answers)?;
        let Resource::Answers(answers) = &*resource else {
            return Err(Outcome::Malformed);
        };
        let slot = handles::Reservation::new()?;
        let Some(answer) = answers.next(Duration::from_millis(u64::from(timeout_ms)))? else {
            return Ok(RtkResult::success(0));
        };
        let reported = api::outcome(&answer)?;
        let handle = buffer(slot, answer)?;
        Ok(match reported {
            Some(outcome) => RtkResult::reported(outcome, handle),
            None => RtkResult::success(handle),
        })
    })
}

/// # Safety
/// For a nonempty accepted length the caller guarantees one live readable initialized allocation
/// of `len` bytes and no mutation for the returned borrow. The borrow never leaves the C call.
unsafe fn input<'a>(data: *const u8, len: usize) -> Result<&'a [u8], Outcome> {
    if len > MAX_BYTES || len > isize::MAX as usize {
        return Err(Outcome::Malformed);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() {
        return Err(Outcome::Malformed);
    }
    // SAFETY: The caller's contract establishes allocation, initialization and lifetime; u8 has
    // alignment 1, and the non-null and isize length checks above establish slice requirements.
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}

/// Return the size of an immutable output buffer in `value`; this value is not a handle.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_buffer_len(buffer: u64) -> RtkResult {
    boundary(|| {
        let resource = handles::get(buffer)?;
        let Resource::Buffer(bytes) = &*resource else {
            return Err(Outcome::Malformed);
        };
        Ok(RtkResult::success(bytes.len() as u64))
    })
}

/// Copy a whole output buffer. `value` is bytes copied, not a handle. Short capacity is
/// `malformed` and writes nothing. No terminator is written (embedded NUL is ordinary data).
///
/// # Safety
/// If the buffer exists, capacity is sufficient, and `destination` is non-null with nonzero
/// length, `destination` must identify writable
/// storage for at least the buffer's length, without concurrent readers or writers. Null or
/// short capacity is rejected before access. The destination must not overlap library memory.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_buffer_copy(
    buffer: u64,
    destination: *mut u8,
    capacity: usize,
) -> RtkResult {
    boundary(|| {
        let resource = handles::get(buffer)?;
        let Resource::Buffer(bytes) = &*resource else {
            return Err(Outcome::Malformed);
        };
        if capacity < bytes.len() || (!bytes.is_empty() && destination.is_null()) {
            return Err(Outcome::Malformed);
        }
        if !bytes.is_empty() {
            // SAFETY: Source is pinned by resource's Arc during the copy, and the caller owns
            // a disjoint writable destination of the checked size for this call.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), destination, bytes.len());
            }
        }
        Ok(RtkResult::success(bytes.len() as u64))
    })
}

/// Subscribe to the SDK's coalescing change signal (inbox, outbox and space changes).
/// The first poll immediately supplies the current revision so callers can load a snapshot.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_stream_create(client: u64) -> RtkResult {
    boundary(|| {
        let client = handles::client(client)?;
        let session = lock(&client.session)?;
        let session = session.as_ref().ok_or(Outcome::TargetUnavailable)?;
        let changes = session.endpoint()?.changes();
        client.streams.fetch_add(1, Ordering::AcqRel);
        let (cancelled, _) = watch::channel(false);
        let stream = EventStream {
            client: client.clone(),
            state: Mutex::new(StreamState {
                changes,
                initial: true,
            }),
            cancelled,
        };
        Ok(RtkResult::success(handles::insert(Resource::Stream(
            Arc::new(stream),
        ))?))
    })
}

/// Callback invoked synchronously on the polling thread. The revision is a change signal,
/// not a message cursor; reload inbox/outbox/space state using SDK operations.
pub type RtkEventCallback = unsafe extern "C" fn(context: *mut c_void, revision: u64);

/// Wait for one change and call the callback once. Idle timeout succeeds without a callback;
/// `value` is 1 if a callback ran, otherwise 0 (not a handle). Cancelled streams return
/// `target-unavailable`. Only one poll may run per stream; another poll returns `overloaded`.
///
/// # Safety
/// A non-null callback must have this ABI and remain callable throughout the call. It owns
/// the validity of `context` and may not throw, unwind, longjmp, or retain borrowed Rust data.
/// No context pointer is retained by the library. Callbacks may use client operations and
/// cancel this stream; recursively polling/freeing this stream returns `overloaded`.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rtk_stream_poll(
    stream: u64,
    timeout_ms: u32,
    callback: Option<RtkEventCallback>,
    context: *mut c_void,
) -> RtkResult {
    boundary(|| {
        outside_runtime()?;
        let callback = callback.ok_or(Outcome::Malformed)?;
        if timeout_ms > MAX_WAIT_MS {
            return Err(Outcome::Malformed);
        }
        let stream = handles::stream(stream)?;
        let mut state = lock(&stream.state)?;
        let mut cancelled = stream.cancelled.subscribe();
        if *cancelled.borrow() {
            return Err(Outcome::TargetUnavailable);
        }
        let ready = if state.initial {
            state.initial = false;
            true
        } else {
            stream.client.runtime.block_on(async {
                tokio::select! {
                    biased;
                    _ = cancelled.changed() => Err(Outcome::TargetUnavailable),
                    changed = state.changes.changed() => changed.map(|_| true).map_err(|_| Outcome::TargetUnavailable),
                    _ = tokio::time::sleep(Duration::from_millis(u64::from(timeout_ms))) => Ok(false),
                }
            })?
        };
        if ready {
            if *cancelled.borrow() {
                return Err(Outcome::TargetUnavailable);
            }
            let revision = *state.changes.borrow_and_update();
            // SAFETY: The caller supplied a callback/context valid for this synchronous call.
            // No client/table lock is held. The stream poll guard prevents concurrent callbacks
            // and successful free until this invocation has returned.
            unsafe {
                callback(context, revision);
            }
        }
        Ok(RtkResult::success(u64::from(ready)))
    })
}

/// Request cancellation from any thread (also from a callback). Wakes a pending poll.
/// Already admitted callbacks may finish; successful free is the quiescence boundary.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_stream_cancel(stream: u64) -> RtkResult {
    boundary(|| {
        match &*handles::get(stream)? {
            Resource::Stream(stream) => {
                stream.cancelled.send_replace(true);
            }
            Resource::Answers(answers) => answers.cancel(),
            _ => return Err(Outcome::Malformed),
        }
        Ok(RtkResult::success(0))
    })
}

/// Release any handle exactly once. Zero is a no-op; stale/wrong handles are `malformed`.
/// A busy stream/client or a client with live streams returns `overloaded`, retains the
/// handle, and must be retried after polls and streams have been stopped/freed. Client free
/// closes and joins the SDK driver before dropping its runtime. Free never starts a retry.
// SAFETY: Unique symbol; declaration matches include/rtk.h.
#[unsafe(no_mangle)]
pub extern "C" fn rtk_free(handle: u64) -> RtkResult {
    boundary(|| {
        if handle == 0 {
            return Ok(RtkResult::success(0));
        }
        let resource = handles::get(handle)?;
        match &*resource {
            Resource::Client(client) => client.close()?,
            Resource::Answers(answers) => {
                if !answers.idle() {
                    return Err(Outcome::Overloaded);
                }
                answers.cancel();
            }
            Resource::Stream(stream) => {
                let _poll = match stream.state.try_lock() {
                    Ok(guard) => guard,
                    Err(TryLockError::WouldBlock) => return Err(Outcome::Overloaded),
                    Err(TryLockError::Poisoned(poison)) => poison.into_inner(),
                };
                stream.cancelled.send_replace(true);
                handles::remove(handle)?;
                return Ok(RtkResult::success(0));
            }
            _ => {}
        }
        handles::remove(handle)?;
        Ok(RtkResult::success(0))
    })
}

#[cfg(test)]
mod memory_tests;
