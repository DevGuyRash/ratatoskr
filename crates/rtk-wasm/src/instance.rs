use crate::{
    Budgets, Capability, CompiledExtension, Declaration, Error, Grant, GrantAuthority,
    HostServices, Invalid, InvocationScope, Result, Side, Usage,
};
use crate::{
    host::HostContext,
    meter::{Account, Meter, SharedAccount},
};
use rtk_proto::{AttemptRecord, PublicHeader};
use rtk_types::{AttemptId, DurationMs, Generation, MeterAxis, Outcome, RegistrationId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Proof that this distinct ext-host process installed its filesystem, key-access and
/// network filter across ALL threads: it can open no file and make no connection. Construct
/// before receiving guest work. The launcher still owns namespaces, identity, and starting a
/// fresh process without key material.
#[derive(Clone, Copy, Debug)]
pub struct IsolatedProcess {
    _private: (),
}
impl IsolatedProcess {
    /// Confine this process to the streams it already holds: it can open no file and make no
    /// network connection, so every external effect it asks for is performed, journaled and
    /// pinned by its supervisor (PRD §16.2, §16.6). This is what the shipped `rtkd ext-host`
    /// uses, and the only confinement there is.
    #[cfg(any(unix, windows))]
    pub fn from_authenticated_supervisor(stream: &rtk_ipc::AuthenticatedStream) -> Result<Self> {
        let absent = || Error::Refused(Outcome::CapabilityAbsent);
        let pid = stream.peer_credentials().pid.ok_or_else(absent)?;
        if pid == std::process::id() {
            return Err(absent());
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            // No inherited file/directory or io_uring handles may bypass open denial.
            // read_dir's own temporary descriptor is the sole directory exception.
            let fd_directory = format!("/proc/{}/fd", std::process::id());
            for entry in std::fs::read_dir("/proc/self/fd").map_err(|_| absent())? {
                let target = std::fs::read_link(entry.map_err(|_| absent())?.path())
                    .map_err(|_| absent())?;
                let target = target.to_str().ok_or_else(absent)?;
                if !(target.starts_with("socket:[")
                    || target.starts_with("pipe:[")
                    || matches!(
                        target,
                        "anon_inode:[eventpoll]" | "anon_inode:[eventfd]" | "/dev/null"
                    )
                    || target == fd_directory)
                {
                    return Err(absent());
                }
            }
            use nix::libc;
            // rtk-ipc framing uses read/write on the streams that already exist, never recvmsg,
            // descriptor passing or a new socket.
            let denied = [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_connect,
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
                libc::SYS_sendmsg,
                libc::SYS_sendmmsg,
                libc::SYS_open,
                libc::SYS_openat,
                libc::SYS_openat2,
                libc::SYS_creat,
                libc::SYS_open_by_handle_at,
                libc::SYS_pidfd_getfd,
                libc::SYS_ptrace,
                libc::SYS_process_vm_readv,
                libc::SYS_process_vm_writev,
                libc::SYS_io_uring_setup,
                libc::SYS_io_uring_enter,
                libc::SYS_io_uring_register,
                libc::SYS_execve,
                libc::SYS_execveat,
                libc::SYS_recvmsg,
                libc::SYS_recvmmsg,
                libc::SYS_mount,
                libc::SYS_umount2,
                libc::SYS_setns,
                libc::SYS_unshare,
                libc::SYS_bpf,
                libc::SYS_userfaultfd,
                libc::SYS_keyctl,
                libc::SYS_add_key,
                libc::SYS_request_key,
            ];
            // `send(2)` is `sendto(2)` with no address, and it is how an existing stream is
            // written; only a send that names an address could reach a peer we hold no
            // connection to.
            let addressed = seccompiler::SeccompRule::new(vec![
                seccompiler::SeccompCondition::new(
                    4,
                    seccompiler::SeccompCmpArgLen::Qword,
                    seccompiler::SeccompCmpOp::Ne,
                    0,
                )
                .map_err(|_| absent())?,
            ])
            .map_err(|_| absent())?;
            let mut rules: std::collections::BTreeMap<i64, Vec<seccompiler::SeccompRule>> = denied
                .into_iter()
                .flat_map(|call| [call, call | 0x4000_0000])
                // x32 also has distinct compat entries (execve, ptrace, recvmsg).
                .chain((512..=547).map(|call| call | 0x4000_0000))
                .map(|call| (call, Vec::new()))
                .collect();
            for call in [libc::SYS_sendto, libc::SYS_sendto | 0x4000_0000] {
                rules.insert(call, vec![addressed.clone()]);
            }
            let filter = seccompiler::SeccompFilter::new(
                rules,
                seccompiler::SeccompAction::Allow,
                seccompiler::SeccompAction::Errno(libc::EPERM as u32),
                seccompiler::TargetArch::x86_64,
            )
            .map_err(|_| absent())?;
            let program: seccompiler::BpfProgram = filter.try_into().map_err(|_| absent())?;
            seccompiler::apply_filter_all_threads(&program).map_err(|_| absent())?;
            Ok(Self { _private: () })
        }
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        Err(absent())
    }
}
#[derive(Clone, Copy, Debug)]
pub enum Placement {
    Broker,
    Endpoint,
    Isolated(IsolatedProcess),
}
impl Placement {
    pub(crate) fn check(self, m: &crate::Manifest) -> Result<()> {
        match (self, m.side) {
            (Self::Broker, Side::Broker) if !m.has_egress() => Ok(()),
            (Self::Endpoint, Side::Endpoint) if !m.has_egress() => Ok(()),
            (Self::Isolated(_), _) => Ok(()),
            _ => Err(Error::Refused(Outcome::CapabilityAbsent)),
        }
    }
}

/// The broker variant has no body field or generic byte input. Endpoint plaintext
/// is erased on drop and never formatted as Debug or logged by this crate.
#[derive(Serialize, Deserialize)]
pub enum InvocationInput {
    Empty,
    Broker(PublicHeader),
    Listed(Box<rtk_proto::Card>),
    Endpoint {
        header: Option<PublicHeader>,
        #[serde(with = "crate::ipc::erased_bytes")]
        plaintext: Zeroizing<Vec<u8>>,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub namespace: String,
    pub module_hash: [u8; 32],
}
/// Extension output is always at the lowest trust floor. It carries no authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustFloor {
    External,
}
#[derive(Serialize, Deserialize)]
pub struct ExtensionOutput {
    pub provenance: Provenance,
    pub trust_floor: TrustFloor,
    pub kind: Option<rtk_types::ExtensionKind>,
    #[serde(with = "crate::ipc::erased_bytes")]
    pub bytes: Zeroizing<Vec<u8>>,
}
#[derive(Serialize, Deserialize)]
pub struct InvocationResult {
    pub value: i32,
    pub output: Vec<ExtensionOutput>,
    logs: Vec<String>,
    pub usage: Usage,
}
impl InvocationResult {
    /// Local inspection only. Exporters must use `logs_for_export`.
    pub fn logs(&self) -> &[String] {
        &self.logs
    }
    /// The logs that may leave for `destination` (§16.2d). The decision is the exporter's own:
    /// `declared` is the manifest it verified, never anything this result carries, because a
    /// result decoded from an extension process says only what that process chose. For the same
    /// reason each line is sanitized again here, and no more than `limit` bytes leave in all.
    pub fn logs_for_export(
        &self,
        declared: &crate::Manifest,
        destination: &str,
        limit: u64,
    ) -> Result<Vec<String>> {
        if !declared.log_destinations.contains(destination) {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let mut left = usize::try_from(limit).unwrap_or(usize::MAX);
        let mut lines = Vec::new();
        for log in &self.logs {
            let line = crate::host::sanitize_log(log.as_bytes());
            if line.len() > left {
                break;
            }
            left -= line.len();
            lines.push(line);
        }
        Ok(lines)
    }
}
impl Drop for InvocationResult {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.logs.zeroize();
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EffectReport {
    pub generation: Generation,
    pub attempt: AttemptRecord,
    pub status: rtk_proto::OutcomeStatus,
    pub outcome: Option<Outcome>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SwapStatus {
    Activated,
    RolledBack { cause: Error },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SwapReport {
    pub old_generation: Generation,
    pub generation: Generation,
    pub status: SwapStatus,
    pub effects: Vec<EffectReport>,
}

pub(crate) struct Control {
    pub module: CompiledExtension,
    pub generation: Generation,
    pub grants: BTreeMap<crate::manifest::GrantKey, Grant>,
    pub declaration: Option<Declaration>,
    pub quiescing: bool,
    pub state: Zeroizing<Vec<u8>>,
    pub state_version: u64,
    pub active: BTreeMap<u64, CancellationToken>,
    pub next_invocation: u64,
    pub effects: BTreeMap<AttemptId, EffectReport>,
    pub pending_effects: usize,
}
pub(crate) struct Inner {
    pub id: RegistrationId,
    pub placement: Placement,
    pub budgets: Budgets,
    pub services: HostServices,
    pub control: Mutex<Control>,
    pub finished: Condvar,
    pub account: SharedAccount,
    pub next_handle: AtomicU64,
}
/// Cloneable instance owner. All admissions happen before allocating a Store; traps
/// drop the Store and its resources. `invoke` and `hot_swap` are blocking APIs.
#[derive(Clone)]
pub struct ExtensionInstance {
    pub(crate) inner: Arc<Inner>,
}
impl ExtensionInstance {
    pub fn install(
        id: RegistrationId,
        module: CompiledExtension,
        placement: Placement,
        budgets: Budgets,
        services: HostServices,
    ) -> Result<Self> {
        Self::install_at_generation(id, module, placement, budgets, services, Generation(1))
    }
    /// Install under a generation the native owner has already made durable, so that grants
    /// and handles of an earlier incarnation of this instance can never match (PRD §16.4–16.5).
    pub fn install_at_generation(
        id: RegistrationId,
        module: CompiledExtension,
        placement: Placement,
        budgets: Budgets,
        services: HostServices,
        generation: Generation,
    ) -> Result<Self> {
        if generation == Generation::default() {
            return Err(Error::StaleHandle);
        }
        placement.check(module.manifest())?;
        budgets.validate()?;
        Ok(Self {
            inner: Arc::new(Inner {
                id,
                placement,
                budgets,
                services,
                control: Mutex::new(Control {
                    module,
                    generation,
                    grants: BTreeMap::new(),
                    declaration: None,
                    quiescing: false,
                    state: Zeroizing::new(Vec::new()),
                    state_version: 0,
                    active: BTreeMap::new(),
                    next_invocation: 1,
                    effects: BTreeMap::new(),
                    pending_effects: 0,
                }),
                finished: Condvar::new(),
                account: Arc::new(Mutex::new(Account::default())),
                next_handle: AtomicU64::new(1),
            }),
        })
    }
    pub fn generation(&self) -> Result<Generation> {
        Ok(self
            .inner
            .control
            .lock()
            .map_err(|_| Error::Host)?
            .generation)
    }
    pub fn declaration(&self) -> Result<Declaration> {
        let c = self.inner.control.lock().map_err(|_| Error::Host)?;
        Ok(Declaration::for_module(
            self.inner.id,
            c.generation,
            c.module.manifest(),
            c.module.hash,
        ))
    }
    /// Call only AFTER committing this exact record to the plaintext inventory and
    /// destinations. Any module/generation change invalidates the acknowledgment.
    pub fn acknowledge_declaration(&self, committed: Declaration) -> Result<()> {
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        if committed
            != Declaration::for_module(
                self.inner.id,
                c.generation,
                c.module.manifest(),
                c.module.hash,
            )
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        c.declaration = Some(committed);
        Ok(())
    }
    pub fn grant(&self, authority: &GrantAuthority, grant: Grant) -> Result<()> {
        let now = self.inner.services.clock.now();
        authority.authorize(&grant, now)?;
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        if c.quiescing {
            return Err(Error::Quiescing);
        }
        if grant.instance != self.inner.id || grant.generation != c.generation {
            return Err(Error::StaleHandle);
        }
        c.module.manifest().operation(&grant.operation)?;
        if !c.module.manifest().capabilities.contains(&grant.capability) {
            return Err(Error::Refused(Outcome::CapabilityAbsent));
        }
        c.grants.retain(|_, g| now < g.expires_at);
        if c.grants.len() >= self.inner.budgets.grants as usize
            && !c.grants.contains_key(&grant.key())
        {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        c.grants.insert(grant.key(), grant);
        Ok(())
    }
    /// Conservatively cancels ALL active calls, including blocked host calls, even
    /// when a call has not used this capability yet. A handle
    /// opened under this capability cannot be used after a later regrant.
    pub fn revoke(&self, capability: &Capability) -> Result<()> {
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        c.grants.retain(|_, g| &g.capability != capability);
        for token in c.active.values() {
            token.cancel();
        }
        Ok(())
    }
    pub fn stop(&self) -> Result<()> {
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        c.quiescing = true;
        c.grants.clear();
        for token in c.active.values() {
            token.cancel();
        }
        Ok(())
    }
    pub fn usage(&self) -> Result<Usage> {
        Ok(self
            .inner
            .account
            .lock()
            .map_err(|_| Error::Host)?
            .usage
            .clone())
    }
    pub fn active_invocations(&self) -> Result<usize> {
        Ok(self
            .inner
            .control
            .lock()
            .map_err(|_| Error::Host)?
            .active
            .len())
    }
    /// Runs synchronously; async drivers should use `spawn_blocking`. Host waits
    /// yield multithread Tokio workers with `block_in_place`; a current-thread
    /// runtime cannot provide cancellable host waits and returns `capability-absent`.
    pub fn invoke(
        &self,
        scope: InvocationScope,
        input: InvocationInput,
    ) -> Result<InvocationResult> {
        let prepared = self.prepare(scope, input)?;
        self.run_prepared(prepared)
    }
    pub(crate) fn run_prepared(
        &self,
        prepared: (CompiledExtension, String, HostContext),
    ) -> Result<InvocationResult> {
        let (module, export, mut host) = prepared;
        host.check()?;
        let (value, mut host) = module.execute(host, &export)?;
        host.check()?;
        // The value the export returns leaves the guest like any output (§16.3).
        host.meter
            .charge(MeterAxis::Output, std::mem::size_of_val(&value) as u64)?;
        host.meter.finish_time()?;
        if host.state_changed {
            let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
            if c.generation != host.generation {
                return Err(Error::StaleHandle);
            }
            if c.state_version != host.state_version {
                return Err(Error::StateConflict);
            }
            c.state_version = c.state_version.checked_add(1).ok_or(Error::Host)?;
            host.meter.retain_allocation(host.state.len() as u64)?;
            host.meter.release_retained(c.state.len() as u64)?;
            c.state = std::mem::replace(&mut host.state, Zeroizing::new(Vec::new()));
        }
        Ok(InvocationResult {
            value,
            output: std::mem::take(&mut host.output),
            logs: std::mem::take(&mut host.logs),
            usage: host.meter.usage.clone(),
        })
    }
    pub(crate) fn prepare(
        &self,
        scope: InvocationScope,
        input: InvocationInput,
    ) -> Result<(CompiledExtension, String, HostContext)> {
        self.prepare_authorized(scope, input, None)
    }

    /// Broker grants are presented and consumed in the same critical section.
    /// A concurrent swap cannot split the grants across generations or leave
    /// a partial grant behind if the admission budget is exhausted.
    pub(crate) fn prepare_authorized(
        &self,
        scope: InvocationScope,
        input: InvocationInput,
        once: Option<GrantAuthority>,
    ) -> Result<(CompiledExtension, String, HostContext)> {
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        // This invocation's own grants are consumed here, before anything can refuse it: one
        // that is refused leaves nothing behind to count against later invocations (§16.4).
        let mut invocation_grants = Vec::new();
        c.grants.retain(|_, g| {
            if g.invocation == Some(scope.request)
                && g.space == scope.space
                && g.principal == scope.principal
                && g.operation == scope.operation
            {
                invocation_grants.push(g.clone());
                false
            } else {
                true
            }
        });
        if c.quiescing {
            return Err(Error::Quiescing);
        }
        let header = match &input {
            InvocationInput::Broker(h) => Some(h),
            InvocationInput::Endpoint { header, .. } => header.as_ref(),
            InvocationInput::Listed(card) => {
                if card.subject != rtk_proto::CardSubject::Space(scope.space) {
                    return Err(Error::Refused(Outcome::TargetMismatch));
                }
                None
            }
            InvocationInput::Empty => None,
        };
        if header.is_some_and(|h| h.space != scope.space) {
            return Err(Error::Refused(Outcome::TargetMismatch));
        }
        let now = self.inner.services.clock.now();
        c.grants.retain(|_, g| now < g.expires_at);
        if let Some(authority) = once {
            if authority.capabilities.len() > self.inner.budgets.grants as usize {
                return Err(Error::Refused(Outcome::Overloaded));
            }
            for capability in &authority.capabilities {
                if !c.module.manifest().capabilities.contains(capability) {
                    return Err(Error::Refused(Outcome::CapabilityAbsent));
                }
                let grant = Grant {
                    instance: self.inner.id,
                    generation: c.generation,
                    space: scope.space,
                    principal: scope.principal,
                    operation: scope.operation.clone(),
                    capability: capability.clone(),
                    invocation: Some(scope.request),
                    expires_at: authority.expires_at,
                };
                authority.authorize(&grant, now)?;
                invocation_grants.push(grant);
            }
        }
        let op = c.module.manifest().operation(&scope.operation)?.clone();
        match (&input, c.module.manifest().side) {
            (InvocationInput::Broker(_) | InvocationInput::Listed(_), Side::Endpoint)
            | (InvocationInput::Endpoint { .. }, Side::Broker) => {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
            _ => {}
        }
        if matches!(&input,InvocationInput::Endpoint{plaintext,..} if !plaintext.is_empty())
            && (!c
                .module
                .manifest()
                .capabilities
                .contains(&Capability::Plaintext)
                || c.declaration.is_none())
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        if c.module.manifest().has_egress() && c.declaration.is_none() {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        let mut meter = Meter::new(self.inner.budgets, self.inner.account.clone())?;
        // Runtime stack reservation and retained state are charged BEFORE copying.
        meter.charge(MeterAxis::HostAllocation, 192 * 1024 + c.state.len() as u64)?;
        let invocation = c.next_invocation;
        c.next_invocation = c.next_invocation.checked_add(1).ok_or(Error::Host)?;
        let cancel = CancellationToken::new();
        c.active.insert(invocation, cancel.clone());
        let module = c.module.clone();
        let generation = c.generation;
        let state = c.state.clone();
        let state_version = c.state_version;
        drop(c);
        let lease = InvocationLease {
            inner: self.inner.clone(),
            invocation,
        };
        let host = HostContext::new(
            self.inner.clone(),
            generation,
            scope,
            op,
            meter,
            cancel,
            Some(lease),
            state,
            state_version,
            input,
            false,
            invocation_grants,
        )?;
        Ok((
            module.clone(),
            module
                .manifest()
                .operation(&host.scope.operation)?
                .export
                .clone(),
            host,
        ))
    }
    /// Validate was already performed by ExtensionHost::compile. New-generation
    /// grants are explicit, including expansion; old grants expire on revoke.
    /// Rollback restores code/state under n+2 with no grants, requiring fresh grants.
    pub fn hot_swap(
        &self,
        new: CompiledExtension,
        grants: Vec<(GrantAuthority, Grant)>,
        committed_declaration: Option<Declaration>,
        quiesce: DurationMs,
    ) -> Result<SwapReport> {
        self.hot_swap_with(new, grants, committed_declaration, quiesce, || Ok(()))
    }

    /// The broker can publish the checked module for restart before the
    /// generation opens to traffic. A failed publication follows the same
    /// rollback path as a failed health check.
    pub(crate) fn hot_swap_with(
        &self,
        new: CompiledExtension,
        grants: Vec<(GrantAuthority, Grant)>,
        committed_declaration: Option<Declaration>,
        quiesce: DurationMs,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<SwapReport> {
        self.inner.placement.check(new.manifest())?;
        if grants.len() > self.inner.budgets.grants as usize {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(quiesce.as_millis()))
            .ok_or(Error::Invalid(Invalid::Limits))?;
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        if c.quiescing {
            return Err(Error::Quiescing);
        }
        if c.module.manifest().namespace != new.manifest().namespace
            || c.module.manifest().side != new.manifest().side
        {
            return Err(Error::Invalid(Invalid::Namespace));
        }
        if c.module.manifest().state.is_some() != new.manifest().state.is_some() {
            return Err(Error::Invalid(Invalid::StateSchema));
        }
        let old_generation = c.generation;
        let next = Generation(old_generation.0.checked_add(1).ok_or(Error::Host)?);
        let rollback = Generation(old_generation.0.checked_add(2).ok_or(Error::Host)?);
        for (a, g) in &grants {
            a.authorize(g, self.inner.services.clock.now())?;
            if g.instance != self.inner.id
                || g.generation != next
                || !new.manifest().capabilities.contains(&g.capability)
            {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
            new.manifest().operation(&g.operation)?;
        }
        for added in new
            .manifest()
            .capabilities
            .difference(&c.module.manifest().capabilities)
        {
            if !grants.iter().any(|(_, g)| &g.capability == added) {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
        }
        let expected = Declaration::for_module(self.inner.id, next, new.manifest(), new.hash);
        if committed_declaration
            .as_ref()
            .is_some_and(|d| d != &expected)
            || ((expected.plaintext_recipient || new.manifest().has_egress())
                && committed_declaration.is_none())
        {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        c.quiescing = true;
        let terminal_deadline = deadline
            .checked_add(Duration::from_millis(500))
            .ok_or(Error::Invalid(Invalid::Limits))?;
        while !c.active.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                for token in c.active.values() {
                    token.cancel();
                }
                let remaining = terminal_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    c.grants.clear();
                    return Err(Error::QuiesceTimeout);
                }
                c = self
                    .inner
                    .finished
                    .wait_timeout(c, remaining)
                    .map_err(|_| Error::Host)?
                    .0;
            } else {
                c = self
                    .inner
                    .finished
                    .wait_timeout(c, left)
                    .map_err(|_| Error::Host)?
                    .0;
            }
        }
        let old = c.module.clone();
        let scratch = c.state.len() as u64
            + u64::from(
                old.manifest()
                    .state
                    .as_ref()
                    .map_or(0, |s| s.max_bytes)
                    .max(new.manifest().state.as_ref().map_or(0, |s| s.max_bytes)),
            );
        let reservation = (|| {
            let mut m = Meter::new(self.inner.budgets, self.inner.account.clone())?;
            m.refund(MeterAxis::Concurrency, 1);
            m.charge(MeterAxis::HostAllocation, scratch)?;
            Ok::<_, Error>(m)
        })();
        let mut swap_meter = match reservation {
            Ok(m) => m,
            Err(e) => {
                c.quiescing = false;
                return Err(e);
            }
        };
        let snapshot = c.state.clone();
        c.generation = next;
        c.grants.clear();
        c.declaration = None;
        drop(c);
        let maintenance_account = Arc::new(Mutex::new(Account::default()));
        let migration = (|| {
            let mut state = snapshot.clone();
            if old.manifest().state.is_some() {
                state = self.maintenance(
                    &old,
                    next,
                    state,
                    "export_state",
                    maintenance_account.clone(),
                )?;
                state =
                    self.maintenance(&new, next, state, "migrate", maintenance_account.clone())?;
            }
            state = self.maintenance(
                &new,
                next,
                state,
                "health_check",
                maintenance_account.clone(),
            )?;
            publish()?;
            Ok::<_, Error>(state)
        })();
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        let status = match migration {
            Ok(state) => {
                swap_meter.retain_allocation(state.len() as u64)?;
                swap_meter.release_retained(c.state.len() as u64)?;
                c.module = new;
                c.state = state;
                c.grants = grants.into_iter().map(|(_, g)| (g.key(), g)).collect();
                c.declaration = committed_declaration;
                SwapStatus::Activated
            }
            Err(cause) => {
                c.module = old;
                c.state = snapshot;
                c.generation = rollback;
                SwapStatus::RolledBack { cause }
            }
        };
        // Finish the allocation reservation on the old account before resetting spend.
        drop(swap_meter);
        // All old invocations drained; the generation tag fences reused serials.
        self.inner.next_handle.store(1, Ordering::Release);
        // No old invocations remain; the fresh generation owns fresh spend ceilings.
        {
            let mut account = self.inner.account.lock().map_err(|_| Error::Host)?;
            account.usage.fuel = 0;
            account.usage.wall_clock_ms = 0;
            account.usage.output = 0;
        }
        c.state_version = c.state_version.saturating_add(1);
        c.quiescing = false;
        // An effect stays reported until it is acknowledged as reconciled, whichever generation
        // started it: a restored one from several swaps ago is as unfinished as the last one's.
        let effects = c
            .effects
            .values()
            .filter(|e| e.generation <= old_generation)
            .cloned()
            .collect();
        self.inner.finished.notify_all();
        Ok(SwapReport {
            old_generation,
            generation: c.generation,
            status,
            effects,
        })
    }
    fn maintenance(
        &self,
        module: &CompiledExtension,
        generation: Generation,
        state: Zeroizing<Vec<u8>>,
        export: &str,
        account: SharedAccount,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let op = module
            .manifest()
            .operations
            .first()
            .ok_or(Error::Invalid(Invalid::Manifest))?
            .clone();
        let scope = InvocationScope {
            space: rtk_types::SpaceId::from_bytes([0; 16]),
            principal: rtk_types::PrincipalId::from_bytes([0; 16]),
            request: rtk_types::RequestId::from_bytes([0; 16]),
            operation: op.name.clone(),
        };
        let mut meter = Meter::new(self.inner.budgets, account)?;
        meter.charge(MeterAxis::HostAllocation, 192 * 1024 + state.len() as u64)?;
        let mut host = HostContext::new(
            self.inner.clone(),
            generation,
            scope,
            op,
            meter,
            CancellationToken::new(),
            None,
            state,
            0,
            InvocationInput::Empty,
            true,
            Vec::new(),
        )?;
        host.manifest = module.manifest().clone();
        let (result, host) = module.execute(host, export)?;
        if result != 0
            || module
                .manifest()
                .state
                .as_ref()
                .is_some_and(|schema| host.state.len() > schema.max_bytes as usize)
        {
            return Err(Error::Invalid(Invalid::StateSchema));
        }
        Ok(host.state)
    }
    /// After durable reconciliation/recording, release bounded report storage. This
    /// never deletes an attempt from the independent journal.
    /// Start a new budget window for the instance-wide cumulative axes (fuel, wall clock and
    /// output, §16.3). The live gauges are left alone: they track what is held now.
    pub(crate) fn renew_cumulative_usage(&self) -> Result<()> {
        let mut account = self.inner.account.lock().map_err(|_| Error::Host)?;
        account.usage.fuel = 0;
        account.usage.wall_clock_ms = 0;
        account.usage.output = 0;
        Ok(())
    }
    pub fn acknowledge_effect(&self, attempt: AttemptId) -> Result<()> {
        let removed = self
            .inner
            .control
            .lock()
            .map_err(|_| Error::Host)?
            .effects
            .remove(&attempt)
            .is_some();
        if removed {
            let mut a = self.inner.account.lock().map_err(|_| Error::Host)?;
            a.usage.host_allocation = a.usage.host_allocation.saturating_sub(EFFECT_REPORT_BYTES);
        }
        Ok(())
    }
}
pub(crate) struct InvocationLease {
    inner: Arc<Inner>,
    invocation: u64,
}
impl Drop for InvocationLease {
    fn drop(&mut self) {
        let mut c = self.inner.control.lock().unwrap_or_else(|p| p.into_inner());
        c.active.remove(&self.invocation);
        self.inner.finished.notify_all();
    }
}
impl Inner {
    pub fn serial(&self) -> Result<u64> {
        self.next_handle
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1))
            .map_err(|_| Error::Host)
    }
}

pub(crate) const EFFECT_REPORT_BYTES: u64 = 2 * std::mem::size_of::<EffectReport>() as u64 + 256;
/// A report slot is owned before journaling starts, including while begin awaits.
pub(crate) struct EffectReservation {
    inner: Arc<Inner>,
    active: bool,
}
impl EffectReservation {
    pub fn new(inner: Arc<Inner>) -> Result<Self> {
        {
            let mut c = inner.control.lock().map_err(|_| Error::Host)?;
            if c.effects.len() + c.pending_effects >= 256 {
                return Err(Error::Refused(Outcome::Overloaded));
            }
            c.pending_effects += 1;
        }
        Ok(Self {
            inner,
            active: true,
        })
    }
    pub fn retain(mut self, report: EffectReport) -> Result<()> {
        let mut c = self.inner.control.lock().map_err(|_| Error::Host)?;
        if c.effects.contains_key(&report.attempt.attempt_id) {
            return Err(Error::Refused(Outcome::PolicyDenied));
        }
        c.effects.insert(report.attempt.attempt_id, report);
        c.pending_effects -= 1;
        self.active = false;
        Ok(())
    }
}
impl Drop for EffectReservation {
    fn drop(&mut self) {
        if self.active {
            let mut c = self.inner.control.lock().unwrap_or_else(|p| p.into_inner());
            c.pending_effects = c.pending_effects.saturating_sub(1);
        }
    }
}
