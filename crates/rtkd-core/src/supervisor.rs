//! Separate role processes with per-incarnation IPC tokens, peer PID/UID checks, readiness,
//! bounded restart backoff, and fail-closed required peers. No endpoint/custodian body lives here.
use crate::process::ProcessRole;
use rtk_types::{Outcome, Timestamp};
use std::{path::PathBuf, time::Duration};

/// How long a part of an installation may take to start, and an installation to be founded, while
/// the process that does it is alive. One that ended is not waited for. A slow or busy computer
/// needs minutes for what takes seconds elsewhere, and ending the work half way helps nobody.
pub const START_PATIENCE: Duration = Duration::from_secs(600);

#[derive(Clone, Debug)]
pub struct RestartPolicy {
    pub max_restarts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// Maximum initialization time before readiness, in (0, 24h].
    pub start_timeout: Duration,
    /// Maximum admitted application exchange time, in (0, 24h]. Late replies are drained before reuse.
    pub call_timeout: Duration,
}
impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            max_restarts: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(5),
            start_timeout: Duration::from_secs(3),
            // Leave room for admission, the network attempt and durable settlement.
            call_timeout: Duration::from_millis(rtk_net::Limits::default().absolute.as_millis())
                * 3,
        }
    }
}
impl RestartPolicy {
    pub fn delay(&self, failures: u32) -> Duration {
        self.initial_backoff
            .saturating_mul(1u32.checked_shl(failures.min(31)).unwrap_or(u32::MAX))
            .min(self.max_backoff)
    }
}
#[derive(Clone, Copy, Debug)]
pub struct ChildSpec {
    pub role: ProcessRole,
    pub required: bool,
}
#[derive(Clone, Debug)]
pub struct SupervisorPlan {
    pub executable: PathBuf,
    pub children: Vec<ChildSpec>,
}
impl SupervisorPlan {
    pub fn user(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            children: vec![ChildSpec {
                role: ProcessRole::Custodian,
                required: true,
            }],
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoleState {
    Starting,
    Running {
        pid: u32,
        incarnation: u32,
        at: Timestamp,
    },
    Backoff {
        attempt: u32,
        at: Timestamp,
    },
    Failed(Outcome),
    Stopped,
}

#[cfg(any(unix, windows))]
pub(crate) use local::PLATFORM_LIMIT;
#[cfg(any(unix, windows))]
pub(crate) use local::token_from_entropy;
#[cfg(any(unix, windows))]
pub use local::{
    ChildBootstrap, RoleContext, RoleHandle, Supervisor, read_child_bootstrap, run_child,
};

#[cfg(any(unix, windows))]
mod local {
    use super::*;
    use crate::{Error, Result};
    use rand_core::{CryptoRng, RngCore};
    use rtk_env::{Clock, failpoints::ENV_VAR as FAILPOINTS};
    use rtk_ipc::{
        AuthenticatedStream, ClientToken, IpcListener, PeerAuthorization, PeerRequired,
        TokenRegistry,
    };
    use serde::{Deserialize, Serialize};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::{collections::BTreeMap, io::Read, process::Stdio};
    use tokio::{
        io::AsyncWriteExt,
        process::{Child, Command},
        sync::{mpsc, oneshot, watch},
        task::JoinSet,
    };
    use tokio_util::sync::CancellationToken;
    use zeroize::{Zeroize, Zeroizing};
    const BOOT_LIMIT: usize = 4096;
    const READY: &[u8] = b"role-ready-v1";

    // An extension host may hold no log file. These are its only other
    // readiness frames, before it receives any module or guest data.
    const ISOLATION: &[u8] = b"ext-isolation";
    const RUNTIME: &[u8] = b"ext-runtime";
    const INVALID: &[u8] = b"ext-invalid-provision";
    const MISSING: &[u8] = b"ext-missing-provision";
    const FAILED: &[u8] = b"ext-start-failed";

    fn extension_refusal(error: &Error) -> &'static [u8] {
        match rtk_types::HasOutcome::outcome(error) {
            Outcome::CapabilityAbsent if error.context() == Some("extension runtime") => RUNTIME,
            Outcome::CapabilityAbsent => ISOLATION,
            Outcome::Malformed => INVALID,
            Outcome::TargetUnavailable => MISSING,
            _ => FAILED,
        }
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BootstrapMetadata {
        socket: PathBuf,
        role: ProcessRole,
        #[serde(default)]
        bridge: bool,
        supervisor_uid: u32,
        supervisor_pid: u32,
        #[serde(default)]
        state_directory: Option<PathBuf>,
    }
    pub struct ChildBootstrap {
        metadata: BootstrapMetadata,
        entropy: Zeroizing<[u8; 32]>,
    }
    /// Read once from the child's private pipe before Tokio. Tokens never appear in argv, env,
    /// configuration, temporary files or Debug. A new seed/token is minted after every restart.
    pub fn read_child_bootstrap(role: ProcessRole) -> Result<ChildBootstrap> {
        #[cfg(target_os = "linux")]
        crate::process::prepare_child_process(true)?;
        let mut input = std::io::stdin().lock();
        let mut entropy = Zeroizing::new([0; 32]);
        input.read_exact(&mut *entropy)?;
        let mut len = [0; 4];
        input.read_exact(&mut len)?;
        let n = u32::from_be_bytes(len) as usize;
        if n > BOOT_LIMIT {
            return Err(Error::malformed("role bootstrap size"));
        }
        let mut bytes = vec![0; n];
        input.read_exact(&mut bytes)?;
        let metadata: BootstrapMetadata =
            serde_json::from_slice(&bytes).map_err(|_| Error::malformed("role bootstrap"))?;
        if metadata.role != role {
            return Err(Error::denied("bootstrap role binding"));
        }
        Ok(ChildBootstrap { metadata, entropy })
    }
    // rtk-ipc has no import-token API. Replay exactly one fresh CSPRNG draw into a new private
    // registry on each side (id=1). This adapter is private, used only by TokenRegistry::mint,
    // and erases its one-use input. It cannot be used as a stream cipher or general RNG.
    struct TokenEntropy {
        bytes: Zeroizing<[u8; 32]>,
        consumed: usize,
    }
    impl RngCore for TokenEntropy {
        fn next_u32(&mut self) -> u32 {
            rand_core::impls::next_u32_via_fill(self)
        }
        fn next_u64(&mut self) -> u64 {
            rand_core::impls::next_u64_via_fill(self)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            // RngCore's infallible methods may panic on exhaustion. The sole consumer mints
            // one 32-byte token; reading it in words or chunks must work just as a single fill.
            self.try_fill_bytes(dest)
                .expect("one token's entropy exhausted");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            if dest.len() > self.bytes.len() - self.consumed {
                return Err(rand_core::Error::from(std::num::NonZeroU32::MIN));
            }
            let end = self.consumed + dest.len();
            dest.copy_from_slice(&self.bytes[self.consumed..end]);
            self.bytes[self.consumed..end].zeroize();
            self.consumed = end;
            Ok(())
        }
    }
    impl CryptoRng for TokenEntropy {}
    pub(crate) fn token_from_entropy(
        bytes: Zeroizing<[u8; 32]>,
    ) -> Result<(TokenRegistry, ClientToken)> {
        let registry = TokenRegistry::new();
        let token = registry.mint(&mut TokenEntropy { bytes, consumed: 0 })?;
        Ok((registry, token))
    }

    #[cfg(test)]
    mod entropy_tests {
        use super::*;

        #[test]
        fn a_token_draw_can_be_consumed_through_every_rng_method() {
            let mut entropy = TokenEntropy {
                bytes: Zeroizing::new(std::array::from_fn(|n| n as u8)),
                consumed: 0,
            };
            assert_eq!(entropy.next_u32(), 0x0302_0100);
            assert_eq!(entropy.next_u64(), 0x0b0a_0908_0706_0504);
            let mut middle = [0; 4];
            entropy.fill_bytes(&mut middle);
            assert_eq!(middle, [12, 13, 14, 15]);
            let mut tail = [0; 16];
            entropy.try_fill_bytes(&mut tail).unwrap();
            assert_eq!(tail, std::array::from_fn(|n| 16 + n as u8));
            assert_eq!(*entropy.bytes, [0; 32]);
            assert!(entropy.try_fill_bytes(&mut [0; 1]).is_err());
        }
    }

    struct RevokeOnDrop {
        tokens: TokenRegistry,
        id: rtk_ipc::TokenId,
    }
    impl Drop for RevokeOnDrop {
        fn drop(&mut self) {
            self.tokens.revoke(self.id);
        }
    }

    /// How many uses run side by side, each for another destination. A service that answers slowly
    /// holds one of them for as long as [`RestartPolicy::call_timeout`].
    pub(crate) const PLATFORM_LIMIT: usize = 16;
    /// How many calls may wait for a role. The upkeep of many spaces asks many small questions at
    /// once, and leaves room here for the user's own.
    const WAITING_CALLS: usize = 64;
    // One extra stream exclusively for local lifecycle operations.
    const CUSTODY_STREAMS: usize = PLATFORM_LIMIT + 1;
    pub struct RoleContext {
        /// Local custody use streams followed by one lifecycle stream (§17.6).
        pub platforms: Vec<AuthenticatedStream>,
        pub(crate) bridge: bool,
        pub role: ProcessRole,
        /// Application traffic has its own authenticated stream so the lifetime monitor can keep
        /// recv pending while a role body waits for work or performs an operation.
        pub channel: AuthenticatedStream,
        /// This incarnation's private supervisor registry, usable by rtk-wasm's host loop. Never
        /// replace it with an agent-facing registry or expose it to guest code.
        pub tokens: TokenRegistry,
        /// Credential for this incarnation's gate, never an agent-facing credential.
        pub token: ClientToken,
        pub state_directory: Option<PathBuf>,
        pub runtime_directory: PathBuf,
        pub supervisor_uid: u32,
        pub cancellation: CancellationToken,
        ready: Option<oneshot::Sender<Option<rtk_custodian::Custodian>>>,
    }
    impl RoleContext {
        /// Call after initialization and required-peer authentication, before accepting work.
        pub fn ready(&mut self) -> Result<()> {
            self.ready_with(None)
        }
        pub(crate) fn ready_with(
            &mut self,
            custody: Option<rtk_custodian::Custodian>,
        ) -> Result<()> {
            self.ready
                .take()
                .ok_or_else(|| Error::denied("role already ready"))?
                .send(custody)
                .map_err(|_| Error::refused(Outcome::TargetUnavailable, "supervisor gone"))
        }
    }
    /// The role body is a single owned future. The monitor closes admission on supervisor loss,
    /// cancels the body and waits for it; a noncooperative child is killed/reaped by its parent.
    /// No task is spawned by this seam. Existing wasm hosts can receive `context.channel` here.
    pub async fn run_child<F, Fut>(bootstrap: ChildBootstrap, body: F) -> Result<()>
    where
        F: FnOnce(RoleContext) -> Fut,
        Fut: std::future::Future<Output = Result<()>>,
    {
        let (tokens, token) = token_from_entropy(bootstrap.entropy)?;
        let _revoke = RevokeOnDrop {
            tokens: tokens.clone(),
            id: token.id(),
        };
        let connect = || {
            rtk_ipc::connect_with_server_uid(
                &bootstrap.metadata.socket,
                &token,
                bootstrap.metadata.supervisor_uid,
            )
        };
        let mut monitor = connect().await?;
        if monitor.peer_credentials().pid != Some(bootstrap.metadata.supervisor_pid) {
            return Err(Error::denied("supervisor PID"));
        }
        monitor.send(b"monitor").await?;
        let mut channel = connect().await?;
        if channel.peer_credentials().pid != Some(bootstrap.metadata.supervisor_pid) {
            return Err(Error::denied("supervisor application PID"));
        }
        channel.send(b"application").await?;
        let mut platforms = Vec::new();
        if bootstrap.metadata.role == ProcessRole::Custodian {
            for _ in 0..CUSTODY_STREAMS {
                let mut stream = connect().await?;
                if stream.peer_credentials().pid != Some(bootstrap.metadata.supervisor_pid) {
                    return Err(Error::denied("supervisor platform PID"));
                }
                stream.send(b"platform").await?;
                platforms.push(stream);
            }
        }
        let cancellation = CancellationToken::new();
        let (ready, wait_ready) = oneshot::channel();
        let work = body(RoleContext {
            role: bootstrap.metadata.role,
            bridge: bootstrap.metadata.bridge,
            channel,
            platforms,
            tokens: tokens.clone(),
            token: token.clone(),
            state_directory: bootstrap.metadata.state_directory,
            runtime_directory: bootstrap
                .metadata
                .socket
                .parent()
                .ok_or_else(|| Error::malformed("role runtime directory"))?
                .to_path_buf(),
            supervisor_uid: bootstrap.metadata.supervisor_uid,
            cancellation: cancellation.clone(),
            ready: Some(ready),
        });
        tokio::pin!(work);
        // recv cancellation below always discards its stream; partial framing is never reused.
        let custody = tokio::select! {
            result = &mut work => {
                if bootstrap.metadata.role == ProcessRole::ExtHost && let Err(error) = &result {
                    monitor.send(extension_refusal(error)).await?;
                    // Keep the child alive until the supervisor has read the
                    // refusal. Otherwise its exit can win the startup race.
                    let _ = tokio::time::timeout(Duration::from_secs(1), monitor.recv()).await;
                }
                return result;
            },
            result=wait_ready=>{result.map_err(|_|Error::refused(Outcome::TargetUnavailable,"role not ready"))?},
            _=monitor.recv()=>{tokens.revoke(token.id());cancellation.cancel();return work.await;}
        };
        monitor.send(READY).await?;
        let heartbeat = async {
            while let Ok(frame) = monitor.recv().await {
                if let Some(custodian) = &custody {
                    custodian.wait_responsive().await;
                }
                if frame != READY || monitor.send(READY).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {result=&mut work=>result,_=heartbeat=>{tokens.revoke(token.id());cancellation.cancel();work.await}}
    }

    type Reply = oneshot::Sender<Result<Zeroizing<Vec<u8>>>>;
    struct Call {
        context: rtk_env::log::Context,
        payload: Zeroizing<Vec<u8>>,
        reply: Reply,
        /// Set by whichever comes first: the call goes out, or its caller stops waiting for that.
        taken: Arc<AtomicBool>,
        _permit: Option<tokio::sync::OwnedSemaphorePermit>,
    }
    impl Call {
        /// Whether the call may still go out.
        fn take(&self) -> bool {
            !self.taken.swap(true, Ordering::AcqRel)
        }
    }
    type Destinations =
        Arc<std::sync::Mutex<BTreeMap<[u8; 32], std::sync::Weak<tokio::sync::Semaphore>>>>;
    #[derive(Clone)]
    pub struct RoleHandle {
        role: ProcessRole,
        state: watch::Receiver<RoleState>,
        guard: PeerRequired,
        calls: mpsc::Sender<Call>,
        platforms: mpsc::Sender<([u8; 32], Call)>,
        ends: mpsc::Sender<([u8; 32], Call)>,
        destinations: Destinations,
        deadline: Duration,
        enabled: watch::Sender<bool>,
    }
    impl RoleHandle {
        /// Deliberately stop this owned role, revoke its incarnation credential and await
        /// cleanup. The supervisor keeps the configured role available for a later start.
        pub async fn stop(&mut self) -> Result<()> {
            self.enabled.send_replace(false);
            loop {
                if self.state() == RoleState::Stopped {
                    return Ok(());
                }
                self.state
                    .changed()
                    .await
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "supervisor ended"))?;
            }
        }
        /// Resume a deliberately stopped role using a fresh authenticated incarnation.
        pub async fn start(&mut self) -> Result<()> {
            if self.calls.is_closed() {
                return Err(Error::refused(
                    Outcome::TargetUnavailable,
                    "supervisor ended",
                ));
            }
            self.enabled.send_replace(true);
            while self.state() == RoleState::Stopped {
                self.state
                    .changed()
                    .await
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "supervisor ended"))?;
            }
            self.wait_running().await?;
            Ok(())
        }
        pub fn state(&self) -> RoleState {
            self.state.borrow().clone()
        }
        pub fn check(&self) -> Result<()> {
            if !matches!(self.state(), RoleState::Running { .. }) {
                return Err(Error::refused(
                    Outcome::TargetUnavailable,
                    "required role not running",
                ));
            }
            self.guard.check()?;
            Ok(())
        }
        /// Wait only for the first start attempt. A failed optional
        /// custodian retries in the background while messages are served.
        pub async fn first_start(&mut self) -> Result<()> {
            while matches!(self.state(), RoleState::Starting) {
                self.state
                    .changed()
                    .await
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "supervisor ended"))?;
            }
            self.check().map_err(|error| {
                Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    never_started(self.role),
                )
            })
        }

        pub async fn wait_running(&mut self) -> Result<RoleState> {
            loop {
                match self.state() {
                    s @ RoleState::Running { .. } => {
                        self.check()?;
                        return Ok(s);
                    }
                    RoleState::Failed(outcome) => {
                        return Err(Error::refused(outcome, never_started(self.role)));
                    }
                    RoleState::Stopped => {
                        return Err(Error::refused(Outcome::TargetUnavailable, "child stopped"));
                    }
                    _ => {}
                }
                self.state
                    .changed()
                    .await
                    .map_err(|_| Error::refused(Outcome::TargetUnavailable, "supervisor ended"))?;
            }
        }
        /// Bounded request/reply IPC for the role body. Part B owns the payload's typed schema.
        /// A lost reply after admission is `outcome-unknown`; requests are never resent on restart.
        pub async fn call(&self, payload: Vec<u8>) -> Result<Vec<u8>> {
            // A call frame can carry a credential seed; it is zeroized on every path.
            let mut reply = self.call_private(Zeroizing::new(payload)).await?;
            Ok(std::mem::take(&mut *reply))
        }
        /// [`Self::call`] for frames that carry secrets in either direction: the request and the
        /// reply stay in zeroizing allocations from the caller to the role and back. The kernel's
        /// socket buffers between the two processes are not this code's to wipe.
        pub async fn call_private(
            &self,
            payload: Zeroizing<Vec<u8>>,
        ) -> Result<Zeroizing<Vec<u8>>> {
            self.enqueue(None, payload, false).await
        }

        /// One bound platform use. Calls for a destination keep admission order
        /// even if their caller stops waiting after the attempt was recorded.
        pub async fn platform_call(
            &self,
            destination: [u8; 32],
            payload: Vec<u8>,
        ) -> Result<Vec<u8>> {
            if self.role != ProcessRole::Custodian {
                return Err(Error::denied("platform use requires a custodian"));
            }
            let mut reply = self
                .enqueue(Some(destination), Zeroizing::new(payload), false)
                .await?;
            Ok(std::mem::take(&mut *reply))
        }

        /// Custody lifecycle traffic never queues behind an issuer or use.
        pub async fn end_call(&self, payload: Vec<u8>) -> Result<Vec<u8>> {
            if self.role != ProcessRole::Custodian {
                return Err(Error::denied("end requires a custodian"));
            }
            let mut reply = self.enqueue(None, Zeroizing::new(payload), true).await?;
            Ok(std::mem::take(&mut *reply))
        }

        async fn enqueue(
            &self,
            destination: Option<[u8; 32]>,
            payload: Zeroizing<Vec<u8>>,
            end: bool,
        ) -> Result<Zeroizing<Vec<u8>>> {
            let limit = (self.role == ProcessRole::Custodian).then_some(self.deadline);
            rtk_env::log::observe(rtk_env::log::Step::Ipc, limit, async {
                self.check()?;
                if payload.len() > rtk_ipc::MAX_FRAME_SIZE {
                    return Err(Error::malformed("role frame size"));
                }
                let (reply, received) = oneshot::channel();
                let full = || Error::refused(Outcome::Overloaded, "role request queue");
                let taken = Arc::new(AtomicBool::new(false));
                // One running and one waiting per destination, including the
                // input channel and replies that still have to be drained.
                let permit = if let Some(key) = destination {
                    let mut keys = self
                        .destinations
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    keys.retain(|_, weak| weak.strong_count() != 0);
                    let limit = keys.entry(key).or_default();
                    let slots = limit.upgrade().unwrap_or_else(|| {
                        let slots = Arc::new(tokio::sync::Semaphore::new(2));
                        *limit = Arc::downgrade(&slots);
                        slots
                    });
                    Some(slots.try_acquire_owned().map_err(|_| full())?)
                } else {
                    None
                };
                let call = Call {
                    context: rtk_env::log::Context::current(),
                    payload,
                    reply,
                    taken: taken.clone(),
                    _permit: permit,
                };
                if end {
                    self.ends.try_send(([0; 32], call)).map_err(|_| full())?;
                } else if let Some(key) = destination {
                    self.platforms.try_send((key, call)).map_err(|_| full())?;
                } else {
                    self.calls.try_send(call).map_err(|_| full())?;
                }
                let result = if self.role == ProcessRole::Custodian {
                    tokio::time::timeout(self.deadline, received)
                        .await
                        .map_err(|_| {
                            // A call that still waits here never reaches the custodian (P8).
                            if !taken.swap(true, Ordering::AcqRel) {
                                return full();
                            }
                            Error::refused(
                                Outcome::OutcomeUnknown { reason: None },
                                "role deadline",
                            )
                        })?
                } else {
                    received.await
                };
                result.map_err(|_| {
                    if !taken.swap(true, Ordering::AcqRel) {
                        return Error::refused(Outcome::TargetUnavailable, "role not reached");
                    }
                    Error::refused(
                        Outcome::OutcomeUnknown { reason: None },
                        "role disconnected",
                    )
                })?
            })
            .await
        }
    }
    pub struct Supervisor {
        handles: BTreeMap<ProcessRole, (bool, RoleHandle)>,
        tasks: JoinSet<Result<()>>,
        cancel: CancellationToken,
    }
    impl Supervisor {
        pub fn start(
            plan: SupervisorPlan,
            restart: RestartPolicy,
            clock: Arc<dyn Clock>,
        ) -> Result<Self> {
            Self::start_configured(plan, restart, clock, None, false)
        }
        /// Configure a state directory before readiness. Each role appends its closed role
        /// name and opens only its own state; no secret value or key crosses this boundary.
        pub fn start_in(
            plan: SupervisorPlan,
            restart: RestartPolicy,
            clock: Arc<dyn Clock>,
            state_directory: PathBuf,
        ) -> Result<Self> {
            Self::start_for(plan, restart, clock, state_directory, false)
        }
        /// A bridge's custodian has a narrower role on every restart (§17.5).
        pub fn start_for(
            plan: SupervisorPlan,
            restart: RestartPolicy,
            clock: Arc<dyn Clock>,
            state_directory: PathBuf,
            bridge: bool,
        ) -> Result<Self> {
            if !state_directory.is_absolute() {
                return Err(Error::malformed("role state directory must be absolute"));
            }
            Self::start_configured(plan, restart, clock, Some(state_directory), bridge)
        }
        fn start_configured(
            plan: SupervisorPlan,
            restart: RestartPolicy,
            clock: Arc<dyn Clock>,
            state_directory: Option<PathBuf>,
            bridge: bool,
        ) -> Result<Self> {
            if !cfg!(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            )) {
                return Err(Error::absent("authenticated role IPC construction"));
            }
            if !plan.executable.is_absolute()
                || plan.children.is_empty()
                || plan.children.len() > 32
                || restart.max_restarts > 100
                || restart.initial_backoff.is_zero()
                || restart.max_backoff < restart.initial_backoff
                || restart.max_backoff > Duration::from_secs(60)
                || [restart.start_timeout, restart.call_timeout]
                    .iter()
                    .any(|timeout| {
                        timeout.is_zero() || *timeout > Duration::from_secs(24 * 60 * 60)
                    })
            {
                return Err(Error::malformed("supervisor limits"));
            }
            let mut unique = std::collections::BTreeSet::new();
            if plan
                .children
                .iter()
                .any(|s| s.role == ProcessRole::Run || !unique.insert(s.role))
            {
                return Err(Error::malformed("duplicate or recursive child role"));
            }
            let cancel = CancellationToken::new();
            let mut handles: BTreeMap<ProcessRole, (bool, RoleHandle)> = BTreeMap::new();
            let mut tasks = JoinSet::new();
            let mut children = plan.children;
            children.sort_by_key(|spec| spec.role == ProcessRole::Broker);
            for spec in children {
                let authority = if spec.role == ProcessRole::Broker && state_directory.is_some() {
                    handles
                        .get(&ProcessRole::Authority)
                        .map(|(_, role)| role.clone())
                } else {
                    None
                };
                let (enabled, desired) = watch::channel(true);
                let (publish, state) = watch::channel(RoleState::Starting);
                let (calls, receiver) = mpsc::channel(WAITING_CALLS);
                let (platforms, platform_rx) = mpsc::channel(PLATFORM_LIMIT);
                let (ends, end_rx) = mpsc::channel(8);
                let guard = PeerRequired::new();
                handles.insert(
                    spec.role,
                    (
                        spec.required,
                        RoleHandle {
                            role: spec.role,
                            state,
                            guard: guard.clone(),
                            calls,
                            platforms,
                            ends,
                            deadline: restart.call_timeout,
                            destinations: Default::default(),
                            enabled,
                        },
                    ),
                );
                tasks.spawn(rtk_env::log::task(
                    rtk_env::log::Step::Supervisor,
                    role_loop(
                        plan.executable.clone(),
                        spec.role,
                        !spec.required && spec.role == ProcessRole::Custodian,
                        restart.clone(),
                        clock.clone(),
                        cancel.child_token(),
                        publish,
                        guard,
                        receiver,
                        platform_rx,
                        end_rx,
                        bridge,
                        state_directory.clone(),
                        desired,
                        authority,
                    ),
                ));
            }
            Ok(Self {
                handles,
                tasks,
                cancel,
            })
        }
        pub fn role(&self, role: ProcessRole) -> Result<RoleHandle> {
            self.handles
                .get(&role)
                .map(|(_, h)| h.clone())
                .ok_or_else(|| Error::malformed("unconfigured role"))
        }
        pub fn require_peers(&self) -> Result<()> {
            for (required, handle) in self.handles.values() {
                if *required {
                    handle.check()?;
                }
            }
            Ok(())
        }
        pub async fn shutdown(mut self) -> Result<()> {
            self.cancel.cancel();
            let mut failed = false;
            while let Some(result) = self.tasks.join_next().await {
                failed |= !matches!(result, Ok(Ok(())));
            }
            if failed {
                Err(Error::refused(Outcome::Failed, "supervisor task failed"))
            } else {
                Ok(())
            }
        }
    }
    impl Drop for Supervisor {
        fn drop(&mut self) {
            self.cancel.cancel();
            self.tasks.abort_all();
        }
    }

    struct OwnedChild(Child, #[cfg(unix)] Option<i32>);
    impl OwnedChild {
        async fn stop(&mut self, role: ProcessRole) -> Result<()> {
            let child_pid = self.0.id();
            #[cfg(unix)]
            let group_result = self.kill_group();
            let direct_result = if self.0.id().is_some() {
                self.0.start_kill()
            } else {
                Ok(())
            };
            let waited = self.0.wait().await;
            #[cfg(unix)]
            group_result?;
            direct_result?;
            let status = waited?;
            if role == ProcessRole::ExtHost {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Extension,
                    "extension host ended",
                    child_pid,
                    supervisor_stop = child_pid.is_some(),
                    exit_code = status.code(),
                    success = status.success()
                );
            }
            #[cfg(unix)]
            {
                self.1 = None;
            }
            Ok(())
        }
        #[cfg(unix)]
        fn kill_group(&self) -> Result<()> {
            let Some(pid) = self.1 else {
                return Ok(());
            };
            match nix::sys::signal::killpg(
                nix::unistd::Pid::from_raw(pid),
                nix::sys::signal::Signal::SIGKILL,
            ) {
                Ok(()) | Err(nix::errno::Errno::ESRCH) => Ok(()),
                Err(error) => Err(Error::Io(std::io::Error::from_raw_os_error(error as i32))),
            }
        }
    }
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            #[cfg(unix)]
            let _ = self.kill_group();
            let _ = self.0.start_kill();
        }
    }
    struct Incarnation {
        child: OwnedChild,
        monitor: AuthenticatedStream,
        application: AuthenticatedStream,
        platforms: Vec<AuthenticatedStream>,
        tokens: TokenRegistry,
        token: ClientToken,
        _directory: tempfile::TempDir,
    }
    impl Drop for Incarnation {
        fn drop(&mut self) {
            self.tokens.revoke(self.token.id());
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn start_child(
        executable: &std::path::Path,
        role: ProcessRole,
        guard: &PeerRequired,
        deadline: Duration,
        cancel: &CancellationToken,
        state_directory: Option<&std::path::Path>,
        enrollment: bool,
        bridge: bool,
    ) -> Result<Incarnation> {
        let directory = tempfile::Builder::new().prefix("rtkd-role-").tempdir()?;
        #[cfg(windows)]
        rtk_crypto::private_fs::restrict_empty_directory(directory.path())?;
        let socket = directory.path().join("peer.sock");
        let mut entropy = Zeroizing::new([0; 32]);
        rand_core::OsRng
            .try_fill_bytes(&mut *entropy)
            .map_err(|_| Error::refused(Outcome::Failed, "role token entropy"))?;
        let (tokens, token) = token_from_entropy(entropy.clone())?;
        let listener =
            IpcListener::bind(&socket, PeerAuthorization::for_current_user(tokens.clone())).await?;
        let mut command = Command::new(executable);
        command
            .args(role.argv())
            .env_clear()
            .envs(crate::process::child_environment())
            .envs(rtk_env::log::child_env())
            // What stops or fails this daemon at a chosen step does so in its roles as well.
            .envs(std::env::var_os(FAILPOINTS).map(|spec| (FAILPOINTS, spec)))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        #[cfg(windows)]
        command.creation_flags(0x200); // CREATE_NEW_PROCESS_GROUP
        if enrollment {
            command.arg("--enrollment-child");
        }
        let spawned = command.spawn()?;
        let pid = spawned
            .id()
            .ok_or_else(|| Error::refused(Outcome::Failed, "child PID"))?;
        if role == ProcessRole::ExtHost {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Extension,
                "extension host started",
                child_pid = pid
            );
        }
        let mut child = OwnedChild(
            spawned,
            #[cfg(unix)]
            Some(i32::try_from(pid).map_err(|_| Error::malformed("child PID"))?),
        );
        let metadata = BootstrapMetadata {
            socket,
            role,
            bridge,
            supervisor_uid: rtk_ipc::current_user_id(),
            supervisor_pid: std::process::id(),
            state_directory: state_directory.map(std::path::Path::to_path_buf),
        };
        let bytes =
            serde_json::to_vec(&metadata).map_err(|_| Error::malformed("role bootstrap"))?;
        let mut stdin = child
            .0
            .stdin
            .take()
            .ok_or_else(|| Error::refused(Outcome::Failed, "child pipe"))?;
        stdin.write_all(&*entropy).await?;
        entropy.zeroize();
        stdin.write_all(&(bytes.len() as u32).to_be_bytes()).await?;
        stdin.write_all(&bytes).await?;
        stdin.shutdown().await?;
        drop(stdin);
        let handshake = async {
            let mut monitor = accept_child(&listener, pid, b"monitor").await?;
            let application = accept_child(&listener, pid, b"application").await?;
            let mut platforms = Vec::new();
            if role == ProcessRole::Custodian {
                for _ in 0..CUSTODY_STREAMS {
                    platforms.push(accept_child(&listener, pid, b"platform").await?);
                }
            }
            let frame = monitor.recv().await?;
            if role == ProcessRole::ExtHost {
                use rtk_env::log::{Step, note};
                if frame != READY {
                    let outcome = match frame.as_slice() {
                        ISOLATION | RUNTIME => Outcome::CapabilityAbsent,
                        INVALID => Outcome::Malformed,
                        MISSING => Outcome::TargetUnavailable,
                        FAILED => Outcome::Failed,
                        _ => return Err(Error::denied("child readiness")),
                    };
                    note!(
                        Refused,
                        Step::Extension,
                        "extension host could not start",
                        child_pid = pid,
                        outcome,
                        isolation = frame == ISOLATION,
                        runtime = frame == RUNTIME,
                        provision = frame == INVALID || frame == MISSING
                    );
                    return Err(Error::refused(outcome, "extension host startup"));
                }
                note!(
                    Info,
                    Step::Extension,
                    "extension host ready",
                    child_pid = pid
                );
            } else if frame != READY {
                return Err(Error::denied("child readiness"));
            }
            Ok::<_, Error>((monitor.hold(guard), application, platforms))
        };
        let started = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(Error::refused(Outcome::TargetUnavailable, "role startup cancelled")),
            status = child.0.wait() => match status {
                Ok(_) => Err(Error::refused(Outcome::TargetUnavailable, "child exited before readiness")),
                Err(error) => Err(error.into()),
            },
            result = tokio::time::timeout(deadline, handshake) => result.unwrap_or_else(|_| Err(Error::refused(Outcome::TimedOut, "child readiness timeout"))),
        };
        match started {
            Ok((monitor, application, platforms)) => Ok(Incarnation {
                platforms,
                child,
                monitor,
                application,
                tokens,
                token,
                _directory: directory,
            }),
            Err(error) => {
                tokens.revoke(token.id());
                child.stop(role).await?;
                Err(error)
            }
        }
    }
    async fn accept_child(
        listener: &IpcListener,
        pid: u32,
        kind: &[u8],
    ) -> Result<AuthenticatedStream> {
        // The total start deadline bounds rogue handshakes; only this child's kernel PID can hold
        // the required-peer lease. An agent with another token/UID/PID never establishes readiness.
        loop {
            let pending = listener.accept().await?;
            if let Ok(mut stream) = pending.authenticate().await
                && stream.peer_credentials().pid == Some(pid)
                && stream.recv().await? == kind
            {
                return Ok(stream);
            }
        }
    }
    fn never_started(role: ProcessRole) -> &'static str {
        match role {
            ProcessRole::Custodian => "the custodian process does not start or keeps ending",
            ProcessRole::Broker => "the broker process does not start or keeps ending",
            ProcessRole::Authority => "the authority process does not start or keeps ending",
            _ => "a process of the daemon does not start or keeps ending",
        }
    }
    // Check the process independently of any particular worker. A slow
    // destination must never be evidence of an unresponsive child.
    async fn watchdog(monitor: &mut AuthenticatedStream, deadline: Duration) -> Result<()> {
        loop {
            tokio::time::sleep(deadline).await;
            tokio::time::timeout(deadline, async {
                monitor.send(READY).await?;
                if monitor.recv().await? != READY {
                    return Err(Error::denied("role heartbeat"));
                }
                Ok(())
            })
            .await
            .map_err(|_| Error::refused(Outcome::TimedOut, "role stopped answering"))??;
        }
    }

    // A caller deadline does not cancel a write or start a second read in
    // the middle of a frame. Keep ownership of this stream and destination
    // until the late reply is drained. Never retry an admitted operation.
    async fn exchange(
        stream: &mut AuthenticatedStream,
        payload: &[u8],
        scoped: bool,
        reply: &mut Option<Reply>,
        deadline: Duration,
    ) -> Result<()> {
        let io = async {
            if scoped {
                stream.send_call(payload).await?;
            } else {
                stream.send(payload).await?;
            }
            stream.recv_secret(rtk_ipc::MAX_FRAME_SIZE).await
        };
        tokio::pin!(io);
        let lost = || Error::refused(Outcome::OutcomeUnknown { reason: None }, "role reply lost");
        match tokio::time::timeout(deadline, &mut io).await {
            Ok(Ok(frame)) => {
                if let Some(reply) = reply.take() {
                    let _ = reply.send(Ok(frame));
                }
                Ok(())
            }
            Ok(Err(_)) => Err(lost()),
            Err(_) => {
                if let Some(reply) = reply.take() {
                    let _ = reply.send(Err(lost()));
                }
                io.await.map(drop).map_err(|_| lost())
            }
        }
    }

    async fn platform_calls(
        mut idle: Vec<AuthenticatedStream>,
        rx: &mut mpsc::Receiver<([u8; 32], Call)>,
        deadline: Duration,
    ) -> Error {
        use futures::StreamExt;
        if idle.is_empty() {
            return std::future::pending().await;
        }
        // A destination has one call running and one waiting. This many places keep a call that
        // could run from standing behind others that cannot.
        let places = idle.len() + 8;
        let mut busy = std::collections::BTreeSet::new();
        let mut waiting = std::collections::VecDeque::<([u8; 32], Call)>::new();
        let mut running = futures::stream::FuturesUnordered::new();
        loop {
            while !idle.is_empty() {
                let Some(index) = waiting.iter().position(|(key, _)| !busy.contains(key)) else {
                    break;
                };
                let Some((key, call)) = waiting.remove(index) else {
                    break;
                };
                if !call.take() {
                    continue;
                }
                let Some(mut stream) = idle.pop() else { break };
                busy.insert(key);
                running.push(async move {
                    let _permit = call._permit;
                    let result = call
                        .context
                        .scope(exchange(
                            &mut stream,
                            &call.payload,
                            true,
                            &mut Some(call.reply),
                            deadline,
                        ))
                        .await;
                    (key, stream, result)
                });
            }
            tokio::select! {
                Some((key, stream, result)) = running.next(), if !running.is_empty() => {
                    if let Err(error) = result { return error; }
                    busy.remove(&key);
                    idle.push(stream);
                }
                Some(item) = rx.recv(), if waiting.len() < places => waiting.push_back(item),
                else => return std::future::pending().await,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn role_loop(
        executable: PathBuf,
        role: ProcessRole,
        retry_custody: bool,
        restart: RestartPolicy,
        clock: Arc<dyn Clock>,
        cancel: CancellationToken,
        publish: watch::Sender<RoleState>,
        guard: PeerRequired,
        mut calls: mpsc::Receiver<Call>,
        mut platform_rx: mpsc::Receiver<([u8; 32], Call)>,
        mut end_rx: mpsc::Receiver<([u8; 32], Call)>,
        bridge: bool,
        state_directory: Option<PathBuf>,
        mut enabled: watch::Receiver<bool>,
        authority: Option<RoleHandle>,
    ) -> Result<()> {
        let mut attempt = 0;
        let mut generation: u32 = 0;
        loop {
            while !*enabled.borrow() {
                publish.send_replace(RoleState::Stopped);
                tokio::select! { biased; _ = cancel.cancelled() => return Ok(()), changed = enabled.changed() => { if changed.is_err() { return Ok(()); } } }
            }
            publish.send_replace(RoleState::Starting);
            if cancel.is_cancelled() {
                break;
            }
            // Startup has its own finite handshake deadline and owns cleanup; shutdown waits
            // for that boundary instead of dropping a startup future before its child is reaped.
            let (mut incarnation, mut last_outcome) = match start_child(
                &executable,
                role,
                &guard,
                restart.start_timeout,
                &cancel,
                state_directory.as_deref(),
                authority.is_some(),
                bridge,
            )
            .await
            {
                Ok(session) => (Some(session), Outcome::TargetUnavailable),
                Err(error) => {
                    if !cancel.is_cancelled() {
                        rtk_env::log::failure(
                            rtk_env::log::Step::Supervisor,
                            &rtk_types::HasOutcome::outcome(&error),
                        );
                    }
                    (None, rtk_types::HasOutcome::outcome(&error))
                }
            };
            if let Some(session) = incarnation.as_mut() {
                let pid = session.child.0.id().unwrap_or(0);
                let running_at = clock.now();
                publish.send_replace(RoleState::Running {
                    pid,
                    incarnation: generation,
                    at: running_at,
                });
                // Monitor stays pinned across application requests. Framing futures canceled by
                // a child exit, timeout or shutdown are discarded together with their stream.
                let monitor = watchdog(&mut session.monitor, restart.call_timeout);
                tokio::pin!(monitor);
                if let Some(authority) = &authority {
                    // The enrollment broker initiates requests on its authenticated
                    // stream. Only the two private enrollment messages may cross it.
                    tokio::select! {
                        _ = cancel.cancelled() => {},
                        _ = enabled.wait_for(|on| !*on) => {},
                        _ = async {
                            while let Some(call) = calls.recv().await {
                                let _ = call.reply.send(Err(Error::absent("broker initiates the enrollment channel")));
                            }
                        } => {},
                        _ = session.child.0.wait() => {},
                        _ = &mut monitor => {},
                        _ = crate::roles::enrollment::relay(authority, &mut session.application) => {},
                    }
                } else {
                    let ends = platform_calls(
                        session.platforms.pop().into_iter().collect(),
                        &mut end_rx,
                        restart.call_timeout,
                    );
                    let platforms = platform_calls(
                        std::mem::take(&mut session.platforms),
                        &mut platform_rx,
                        restart.call_timeout,
                    );
                    tokio::pin!(platforms);
                    let mut active = None;
                    let application = async {
                        while let Some(call) = calls.recv().await {
                            if !call.take() {
                                continue;
                            }
                            active = Some(call.reply);
                            call.context
                                .scope(exchange(
                                    &mut session.application,
                                    &call.payload,
                                    role == ProcessRole::Custodian,
                                    &mut active,
                                    restart.call_timeout,
                                ))
                                .await?;
                        }
                        Ok(())
                    };
                    let result = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => Ok(()),
                        _ = enabled.wait_for(|on| !*on) => Ok(()),
                        result = &mut monitor => result,
                        _ = session.child.0.wait() => Ok(()),
                        error = &mut platforms => Err(error),
                        error = ends => Err(error),
                        result = application => result,
                    };
                    if let Err(error) = result {
                        last_outcome = rtk_types::HasOutcome::outcome(&error);
                    }
                    if active.is_some() {
                        if last_outcome != Outcome::TimedOut {
                            last_outcome = Outcome::OutcomeUnknown { reason: None };
                        }
                        publish.send_replace(RoleState::Backoff {
                            attempt,
                            at: clock.now(),
                        });
                    }
                }
                if Duration::from_millis(clock.now().saturating_since(running_at).as_millis())
                    >= restart.max_backoff
                {
                    attempt = 0;
                }
            }
            // Invalidate availability before awaiting process cleanup or considering a restart.
            publish.send_replace(RoleState::Backoff {
                attempt,
                at: clock.now(),
            });
            if let Some(mut session) = incarnation.take() {
                session.tokens.revoke(session.token.id());
                if let Err(error) = session.child.stop(role).await {
                    publish.send_replace(RoleState::Failed(rtk_types::HasOutcome::outcome(&error)));
                    return Err(error);
                }
                drop(session);
            }
            for rx in [&mut platform_rx, &mut end_rx] {
                while let Ok((_, call)) = rx.try_recv() {
                    let _ = call.reply.send(Err(Error::refused(
                        Outcome::TargetUnavailable,
                        "role incarnation ended",
                    )));
                }
            }
            while let Ok(call) = calls.try_recv() {
                let _ = call.reply.send(Err(Error::refused(
                    Outcome::TargetUnavailable,
                    "role incarnation ended",
                )));
            }
            if cancel.is_cancelled() {
                break;
            }
            if !*enabled.borrow() {
                attempt = 0;
                continue;
            }
            if !retry_custody && attempt >= restart.max_restarts {
                publish.send_replace(RoleState::Failed(last_outcome));
                return Ok(());
            }
            let delay = restart.delay(attempt);
            attempt = attempt.saturating_add(1);
            rtk_env::log::retry(
                rtk_env::log::Step::Supervisor,
                u64::from(attempt),
                &last_outcome,
            );
            generation = generation.saturating_add(1);
            tokio::select! {biased;_=cancel.cancelled()=>break,_=tokio::time::sleep(delay)=>{}}
        }
        publish.send_replace(RoleState::Stopped);
        Ok(())
    }
}
