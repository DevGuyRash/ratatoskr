//! X2 (§17.5). On macOS and Windows the program runs in a Linux virtual machine without a network,
//! and on FreeBSD in a jail with a network stack of its own: [`machine`] speaks to it and [`guest`]
//! is its other end. An installed service has the [`launcher`] service start them.
//!
//! The rest of this file is the Linux construction: fresh re-exec, user/mount/PID/network namespaces, private root, Landlock and seccomp.
//! `nix`, `landlock`, `seccompiler` and std's process API supply safe wrappers. PID namespace
//! entry uses a second `Command` re-exec instead of a first-party unsafe fork/pre-exec hook.
use crate::{Error, Result};
#[cfg(target_os = "linux")]
use rtk_env::log::{Step, note};
#[cfg(target_os = "linux")]
use rtk_types::HasOutcome;
use rtk_types::Outcome;
#[cfg(unix)]
use rtk_types::SandboxLayer;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod guest;
#[cfg(target_os = "freebsd")]
pub mod jail;
#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
pub mod launcher;
#[cfg(any(unix, windows))]
mod link;
#[cfg(any(unix, windows))]
pub mod machine;
#[cfg(any(target_os = "linux", target_os = "freebsd"))]
mod program;

const MAX_PLAN: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const SUBMOUNT: &str = "a mount under the runtime or workspace could not be isolated";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxRequest {
    /// Executable copied into the private mount view at /program (read-only bind mount).
    pub executable: PathBuf,
    pub args: Vec<String>,
    /// Explicit non-secret environment only. No variables from the launcher are inherited.
    pub environment: BTreeMap<String, String>,
    /// Optional operator-approved workspace. No daemon state, keys or sockets may be stored here.
    /// This tree, including its own filesystems, is the only persistent writable area.
    pub workspace: Option<PathBuf>,
    /// Further executables bound read-only at /tools/<name>. The caller puts /tools on PATH.
    #[serde(default)]
    pub tools: BTreeMap<String, PathBuf>,
}
impl SandboxRequest {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            args: Vec::new(),
            environment: BTreeMap::new(),
            workspace: None,
            tools: BTreeMap::new(),
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !self.executable.is_absolute() {
            return Err(Error::malformed("sandbox command bounds"));
        }
        self.validate_content()
    }
    /// What holds for a program of any file system. One in a virtual machine is named as that
    /// machine's image has it.
    pub(crate) fn validate_content(&self) -> Result<()> {
        if self.args.len() > 256 || self.environment.len() > 128 {
            return Err(Error::malformed("sandbox command bounds"));
        }
        if self.tools.len() > 8
            || self
                .tools
                .iter()
                .any(|(name, path)| !valid_file_name(name) || !path.is_absolute())
        {
            return Err(Error::malformed("sandbox tools"));
        }
        if self
            .environment
            .iter()
            .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
            || self.args.iter().any(|s| s.contains('\0'))
        {
            return Err(Error::malformed("sandbox command encoding"));
        }
        if serde_json::to_vec(self)
            .map_err(|_| Error::malformed("sandbox plan"))?
            .len()
            > MAX_PLAN
        {
            return Err(Error::malformed("sandbox plan size"));
        }
        Ok(())
    }
}

/// One plain path component, so a name can never lead out of the directory it is made in.
pub(crate) fn valid_file_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Facts observed in a dedicated process. They report support, never a running agent's class.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxSupport {
    pub user_namespaces: bool,
    pub seccomp: bool,
    pub landlock_abi: Option<u32>,
    pub complete_construction: bool,
    pub refusal: Option<Outcome>,
    pub failed_layer: Option<String>,
}

/// Only the launcher creates this after a trusted helper has installed all layers. No public
/// constructor or Deserialize exists. It describes a launch, not remote attestation (F2).
#[derive(Debug)]
pub struct SandboxEvidence {
    _private: (),
}
#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
impl SandboxEvidence {
    /// For a machine that the custodian, another process of this program, started and holds.
    #[cfg(feature = "egress-proxy")]
    pub(crate) fn seen_by_custodian() -> Self {
        Self { _private: () }
    }
}

#[derive(Clone, Debug)]
pub struct SandboxLauncher {
    #[cfg(target_os = "linux")]
    executable: PathBuf,
    /// Cores no E cell this launcher starts may run on: T-CELL's L-cell cores (§7.11).
    #[cfg(target_os = "linux")]
    excluded: Vec<usize>,
}
impl SandboxLauncher {
    /// The binary must dispatch `sandbox` through `reexec_entry` before starting any runtime.
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        #[cfg(not(target_os = "linux"))]
        let _ = executable;
        Self {
            #[cfg(target_os = "linux")]
            executable: executable.into(),
            #[cfg(target_os = "linux")]
            excluded: Vec::new(),
        }
    }
    /// Keep every E cell off `cores`, the cores the custodian's L cells run on (§7.11 T-CELL:
    /// "L cells run on cores not shared with E cells"). A launch is refused
    /// (`capability-absent`) when no other core is allowed, and the cell may not move itself.
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    pub fn excluding_cores(mut self, cores: Vec<usize>) -> Self {
        #[cfg(target_os = "linux")]
        {
            self.excluded = cores;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = cores;
        self
    }
}

#[cfg(target_os = "linux")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    root: PathBuf,
    request: Option<SandboxRequest>,
    supervisor_pid: u32,
    #[serde(default)]
    proxy: bool,
    /// The cores the cell may run on: every allowed one but the L cells'.
    #[serde(default)]
    cores: Option<Vec<usize>>,
}

/// What a paused, already-confined program is given before it starts: public material and the
/// credentials meant for that program. Private CA keys and provider credentials never enter it.
#[derive(Serialize, Deserialize)]
pub struct ToolBootstrap {
    pub environment: BTreeMap<String, String>,
    /// Files the program finds at /tmp/<name>.
    pub files: BTreeMap<String, String>,
    /// What the program reads from its standard input, in place of the gate.
    #[serde(default)]
    pub input: Option<String>,
}
impl ToolBootstrap {
    /// Release the program waiting at the other end of `gate`.
    pub fn send(&self, gate: &mut impl std::io::Write) -> Result<()> {
        let bytes = zeroize::Zeroizing::new(
            serde_json::to_vec(self).map_err(|_| Error::malformed("tool bootstrap"))?,
        );
        if bytes.len() > MAX_PLAN {
            return Err(Error::malformed("tool bootstrap bounds"));
        }
        gate.write_all(&(bytes.len() as u32).to_be_bytes())?;
        gate.write_all(&bytes)?;
        Ok(())
    }
}
#[cfg(unix)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    layer: String,
    /// The part of the setup that this process had come to.
    reached: SandboxLayer,
    outcome: Option<Outcome>,
    landlock_abi: Option<u32>,
    host_pid: Option<u32>,
}

#[cfg(target_os = "linux")]
pub(crate) use guest::no_way_out;

/// The cores this process may run on, without `excluded`.
#[cfg(target_os = "linux")]
fn cores_besides(excluded: &[usize]) -> Result<Vec<usize>> {
    let allowed = nix::sched::sched_getaffinity(nix::unistd::Pid::from_raw(0))
        .map_err(|_| Error::absent("E-cell cores"))?;
    Ok((0..nix::sched::CpuSet::count())
        .filter(|cpu| allowed.is_set(*cpu).unwrap_or(false) && !excluded.contains(cpu))
        .collect())
}

/// Keep this thread, and what it starts, on `cores`.
#[cfg(target_os = "linux")]
fn run_on(cores: &[usize]) -> Result<()> {
    let mut set = nix::sched::CpuSet::new();
    cores
        .iter()
        .try_for_each(|core| set.set(*core))
        .and_then(|()| nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &set))
        .map_err(|_| Error::absent("E-cell cores"))
}

/// Start the program of `request` as the account `user` in this container, which the agent has for
/// itself (PRD §17.5 "Containers"; [`crate::service::container::agent_apart`] checks that it does).
/// It gets no privilege, the system-call filter of the nested construction, and `gate` as its input
/// and output, on which it waits for its [`ToolBootstrap`].
#[cfg(target_os = "linux")]
pub(crate) fn start_in_container(
    request: &SandboxRequest,
    gate: std::os::unix::net::UnixStream,
    excluded: &[usize],
    user: (u32, u32),
) -> Result<std::process::Child> {
    use std::{
        os::{fd::OwnedFd, unix::process::CommandExt},
        process::{Command, Stdio},
    };
    request.validate_content()?;
    if !excluded.is_empty() {
        run_on(&cores_besides(excluded)?)?;
    }
    Ok(Command::new(crate::process::program()?)
        .args(["sandbox", "guest-program"])
        .env_clear()
        .env(
            "RTK_GUEST_REQUEST",
            serde_json::to_string(request).map_err(|_| Error::malformed("sandbox plan"))?,
        )
        .stdin(Stdio::from(OwnedFd::from(gate)))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .gid(user.1)
        .uid(user.0)
        .process_group(0)
        .spawn()?)
}

/// The binary calls this first in main. Ordinary roles return None. Sandbox invocations always
/// terminate through the returned exit code and must never fall through into role dispatch.
/// Internal stages are bounded, argv-only plans containing no tokens or secret values.
pub fn reexec_entry() -> Result<Option<i32>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.first().is_none_or(|a| a != "sandbox") {
        return Ok(None);
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let [_, stage] = args.as_slice() {
        if stage == "guest" {
            return guest::run().map(Some);
        }
        if stage == "guest-program" {
            return guest::program().map(Some);
        }
    }
    #[cfg(target_os = "linux")]
    {
        let result = linux::entry(&args[1..]);
        match result {
            Ok(code) => Ok(Some(code)),
            Err(error) => {
                // The parent reads a bounded typed failure; no OS/parser error can echo a value.
                let layer = match &error {
                    Error::Refused { context, .. } => *context,
                    Error::Explained { reason, .. } if reason.starts_with(SUBMOUNT) => {
                        reason.as_str()
                    }
                    _ => "sandbox I/O",
                };
                let _ = linux::reply(&Reply {
                    layer: layer.into(),
                    reached: linux::reached(),
                    outcome: Some(error.outcome()),
                    landlock_abi: None,
                    host_pid: None,
                });
                Ok(Some(125))
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(Error::absent(
            "sandbox construction not built for this platform",
        ))
    }
}

#[cfg(unix)]
pub use linux_or_unix::SandboxChild;

#[cfg(unix)]
mod linux_or_unix {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::{
        io::{Read, Write},
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::Duration,
    };
    use std::{
        os::unix::net::UnixStream,
        process::{Child, ExitStatus},
    };
    use tempfile::TempDir;

    /// Owns the namespace keeper and its mountpoint. Drop kills and reaps the keeper; the PID-1
    /// helper has a parent-death signal, so killing it also destroys every process in its namespace.
    pub struct SandboxChild {
        child: Child,
        root: TempDir,
        evidence: SandboxEvidence,
        namespace_init: u32,
    }
    impl SandboxChild {
        pub fn id(&self) -> u32 {
            self.child.id()
        }
        /// The sandbox's first process, whose namespaces are the sandbox's.
        pub fn namespace_init(&self) -> u32 {
            self.namespace_init
        }
        pub fn evidence(&mut self) -> Result<&SandboxEvidence> {
            if self.child.try_wait()?.is_some() {
                return Err(Error::refused(
                    Outcome::Failed,
                    "sandbox process has exited",
                ));
            }
            Ok(&self.evidence)
        }
        pub fn wait(&mut self) -> Result<ExitStatus> {
            Ok(self.child.wait()?)
        }
        pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
            Ok(self.child.try_wait()?)
        }
        pub fn terminate(&mut self) -> Result<()> {
            if self.child.try_wait()?.is_none() {
                let pid = i32::try_from(self.namespace_init)
                    .map_err(|_| Error::malformed("namespace PID"))?;
                match nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                ) {
                    Ok(()) | Err(nix::errno::Errno::ESRCH) => {}
                    Err(_) => return Err(Error::absent("terminate namespace init")),
                }
            }
            self.child.wait()?;
            Ok(())
        }
    }
    impl Drop for SandboxChild {
        fn drop(&mut self) {
            let _ = self.terminate();
            let _ = &self.root;
        }
    }

    impl SandboxLauncher {
        /// The sole inherited application descriptor is `gate`, connected before confinement.
        /// Target fd 0/1/2 refer to it and RTK_GATE_FD=0. The gate owns request/output framing.
        /// No pathname to the custodian or daemon is exposed inside the private root.
        pub fn launch(&self, request: SandboxRequest, gate: UnixStream) -> Result<SandboxChild> {
            self.launch_mode(request, gate, false)
        }
        /// Pause inside the complete construction before exec. A loopback listener is sent
        /// over `gate` with SCM_RIGHTS; the custodian can operate it outside the namespace.
        /// The tool waits for a bounded ToolBootstrap on the same descriptor.
        #[cfg(target_os = "linux")]
        pub fn launch_proxy(
            &self,
            request: SandboxRequest,
            gate: UnixStream,
        ) -> Result<SandboxChild> {
            self.launch_mode(request, gate, true)
        }
        fn launch_mode(
            &self,
            mut request: SandboxRequest,
            gate: UnixStream,
            proxy: bool,
        ) -> Result<SandboxChild> {
            request.validate()?;
            request.executable = request.executable.canonicalize()?;
            if let Some(path) = &mut request.workspace {
                *path = path.canonicalize()?;
            }
            for path in request.tools.values_mut() {
                *path = path.canonicalize()?;
            }
            let (mut child, root, status) = self.start(Some(request), gate, "launch", proxy)?;
            if status.outcome.is_some() {
                return Err(Error::absent("sandbox layer could not be applied"));
            }
            let Some(namespace_init) = status.host_pid else {
                let _ = child.kill();
                child.wait()?;
                return Err(Error::absent("namespace init identity"));
            };
            Ok(SandboxChild {
                child,
                root,
                evidence: SandboxEvidence { _private: () },
                namespace_init,
            })
        }
        /// Independent syscall probes and the complete construction run in disposable children.
        pub fn probe(&self) -> Result<SandboxSupport> {
            let mut support = SandboxSupport::default();
            for stage in ["probe-user", "probe-seccomp", "probe-landlock", "launch"] {
                let (unused, gate) = UnixStream::pair()?;
                let (mut child, root, response) = self.start(None, gate, stage, false)?;
                let status = child.wait()?;
                drop(unused);
                drop(root);
                if let Some(outcome) = &response.outcome {
                    if *outcome != Outcome::CapabilityAbsent {
                        return Err(Error::refused(outcome.clone(), "sandbox probe setup"));
                    }
                } else if !status.success() {
                    return Err(Error::refused(
                        Outcome::Failed,
                        "sandbox probe process exited",
                    ));
                }
                let ok = response.outcome.is_none() && status.success();
                match stage {
                    "probe-user" => support.user_namespaces = ok,
                    "probe-seccomp" => support.seccomp = ok,
                    "probe-landlock" => support.landlock_abi = response.landlock_abi,
                    _ => {
                        support.complete_construction = ok;
                        if !ok {
                            note!(
                                Warn,
                                Step::CellPrepare,
                                "this host cannot confine an agent",
                                layer = response.reached,
                                outcome = response.outcome
                            );
                            support.refusal = Some(Outcome::CapabilityAbsent);
                            support.failed_layer = Some(response.layer);
                        }
                    }
                }
            }
            Ok(support)
        }
        fn start(
            &self,
            request: Option<SandboxRequest>,
            gate: UnixStream,
            stage: &str,
            proxy: bool,
        ) -> Result<(Child, TempDir, Reply)> {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (request, gate, stage, proxy);
                Err(Error::absent("Linux sandbox"))
            }
            #[cfg(target_os = "linux")]
            {
                let cores = self.e_cell_cores()?;
                let root = tempfile::Builder::new().prefix("rtkd-cell-").tempdir()?;
                let has_request = request.is_some();
                let plan = serde_json::to_string(&Plan {
                    root: root.path().to_owned(),
                    request,
                    supervisor_pid: std::process::id(),
                    proxy,
                    cores,
                })
                .map_err(|_| Error::malformed("sandbox plan"))?;
                let (mut report, output) = UnixStream::pair()?;
                report.set_read_timeout(Some(Duration::from_secs(10)))?;
                let mut child = Command::new(&self.executable)
                    .args(["sandbox", stage, &plan])
                    .env_clear()
                    .stdin(Stdio::from(std::os::fd::OwnedFd::from(gate)))
                    .stdout(Stdio::from(std::os::fd::OwnedFd::from(output)))
                    .stderr(Stdio::null())
                    .process_group(0)
                    .spawn()?;
                let received = read_reply(&mut report);
                match received {
                    Ok(response)
                        if response.outcome.is_none() || stage != "launch" || !has_request =>
                    {
                        Ok((child, root, response))
                    }
                    Ok(response) => {
                        let _ = child.kill();
                        child.wait()?;
                        note!(
                            Warn,
                            Step::CellPrepare,
                            "sandbox setup failed before the program started",
                            layer = response.reached,
                            outcome = response
                                .outcome
                                .as_ref()
                                .unwrap_or(&Outcome::CapabilityAbsent)
                        );
                        let reason = if response.layer.starts_with(SUBMOUNT) {
                            SUBMOUNT
                        } else {
                            "sandbox setup"
                        };
                        Err(Error::refused(
                            response.outcome.unwrap_or(Outcome::CapabilityAbsent),
                            reason,
                        ))
                    }
                    Err(error) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        Err(error)
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    impl SandboxLauncher {
        /// The cores an E cell may run on: every core this process may, but the excluded L-cell
        /// cores. `None` when no core is excluded. With none left, the cell's keeper cannot
        /// place itself, and the launch is refused.
        fn e_cell_cores(&self) -> Result<Option<Vec<usize>>> {
            if self.excluded.is_empty() {
                return Ok(None);
            }
            super::cores_besides(&self.excluded).map(Some)
        }
    }
    #[cfg(target_os = "linux")]
    fn read_reply(reader: &mut impl Read) -> Result<Reply> {
        let mut length = [0; 4];
        reader.read_exact(&mut length).map_err(reply_io_error)?;
        let n = u32::from_be_bytes(length) as usize;
        if n > 4096 {
            return Err(Error::malformed("sandbox reply size"));
        }
        let mut bytes = vec![0; n];
        reader.read_exact(&mut bytes).map_err(reply_io_error)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::malformed("sandbox reply"))
    }
    #[cfg(target_os = "linux")]
    fn reply_io_error(error: std::io::Error) -> Error {
        let outcome = match error.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Outcome::TimedOut,
            _ => Outcome::Failed,
        };
        Error::refused(outcome, "sandbox setup reply")
    }
    #[cfg(target_os = "linux")]
    pub(super) fn write_reply(value: &Reply) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| Error::malformed("sandbox reply"))?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&(bytes.len() as u32).to_be_bytes())?;
        stdout.write_all(&bytes)?;
        stdout.flush()?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    pub(super) use super::linux_or_unix::write_reply as reply;
    use super::*;
    use landlock::{
        ABI, Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr,
        RulesetStatus,
    };
    use nix::{
        mount::{MntFlags, MsFlags, mount, umount2},
        sched::{CloneFlags, unshare},
        sys::{
            prctl,
            signal::Signal,
            statvfs::{FsFlags, statvfs},
        },
        unistd,
    };
    use std::{
        ffi::OsString,
        fs,
        path::Path,
        process::{Command, Stdio},
    };

    // A stage of the setup is a process of its own with one thread.
    static REACHED: std::sync::Mutex<SandboxLayer> = std::sync::Mutex::new(SandboxLayer::Plan);
    fn reach(layer: SandboxLayer) {
        *REACHED.lock().unwrap_or_else(|e| e.into_inner()) = layer;
    }
    pub(super) fn reached() -> SandboxLayer {
        *REACHED.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn layer<T, E>(result: std::result::Result<T, E>, name: &'static str) -> Result<T> {
        result.map_err(|_| Error::absent(name))
    }
    pub(super) fn entry(args: &[OsString]) -> Result<i32> {
        if args.len() != 2 {
            return Err(Error::malformed("sandbox arguments"));
        }
        let stage = args[0]
            .to_str()
            .ok_or_else(|| Error::malformed("sandbox stage"))?;
        let raw = args[1]
            .to_str()
            .filter(|v| v.len() <= MAX_PLAN + 4096)
            .ok_or_else(|| Error::malformed("sandbox plan size"))?;
        let plan: Plan = serde_json::from_str(raw).map_err(|_| Error::malformed("sandbox plan"))?;
        if let Some(request) = &plan.request {
            request.validate()?;
        }
        // PDEATHSIG follows the spawning thread, not the process. Only PID 1 uses it: its
        // parent is the single-threaded keeper, which watches the supervisor process below.
        crate::process::prepare_child_process(stage == "init")?;
        match stage {
            "probe-user" => {
                reach(SandboxLayer::Namespaces);
                layer(unshare(CloneFlags::CLONE_NEWUSER), "user namespace")?;
                success(None)?;
                Ok(0)
            }
            "probe-seccomp" => {
                seccomp()?;
                success(None)?;
                Ok(0)
            }
            "probe-landlock" => {
                let abi = restrict(&[], false)?;
                success(abi)?;
                Ok(0)
            }
            "launch" => keeper(&plan, raw),
            "init" => init(&plan),
            _ => Err(Error::malformed("sandbox stage")),
        }
    }
    fn success(abi: Option<u32>) -> Result<()> {
        reply(&Reply {
            layer: "all requested layers applied".into(),
            reached: reached(),
            outcome: None,
            landlock_abi: abi,
            host_pid: None,
        })
    }
    fn keeper(plan: &Plan, raw: &str) -> Result<i32> {
        // Off the L cells' cores before anything of the cell exists: init, the program and
        // every process they start inherit this set, and seccomp forbids changing it.
        if let Some(cores) = &plan.cores {
            run_on(cores)?;
        }
        let executable = crate::process::program()?;
        reach(SandboxLayer::Namespaces);
        let (uid, gid) = (unistd::getuid().as_raw(), unistd::getgid().as_raw());
        layer(
            unshare(
                CloneFlags::CLONE_NEWUSER
                    | CloneFlags::CLONE_NEWNS
                    | CloneFlags::CLONE_NEWPID
                    | CloneFlags::CLONE_NEWNET
                    | CloneFlags::CLONE_NEWIPC,
            ),
            "user/mount/PID/network/IPC namespaces",
        )?;
        layer(fs::write("/proc/self/setgroups", "deny"), "setgroups")?;
        layer(
            fs::write("/proc/self/uid_map", format!("0 {uid} 1\n")),
            "uid map",
        )?;
        layer(
            fs::write("/proc/self/gid_map", format!("0 {gid} 1\n")),
            "gid map",
        )?;
        // init shares our mount namespace and pivots away from the host root. Keep a
        // directory reference outside that root so cleanup still resolves after pivot_root.
        let root_name = plan
            .root
            .file_name()
            .ok_or_else(|| Error::malformed("cell root"))?;
        std::env::set_current_dir(
            plan.root
                .parent()
                .ok_or_else(|| Error::malformed("cell root parent"))?,
        )?;
        let mut child = Command::new(executable)
            .args(["sandbox", "init", raw])
            .env_clear()
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::null())
            .spawn()?;
        let status = loop {
            if unistd::getppid().as_raw() as u32 != plan.supervisor_pid {
                let killed = child.kill();
                let status = child.wait()?;
                // The supervisor cannot drop its TempDir after SIGKILL. The keeper has reaped
                // PID 1. Our retained cwd still reaches the empty host mountpoint.
                fs::remove_dir(root_name)?;
                killed?;
                break status;
            }
            if let Some(status) = child.try_wait()? {
                break status;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        };
        Ok(status.code().unwrap_or(125))
    }
    fn init(plan: &Plan) -> Result<i32> {
        reach(SandboxLayer::Init);
        // CLONE_NEWPID affects the Command child, not its keeper. Check before mounting /proc.
        if unistd::getpid().as_raw() != 1 {
            return Err(Error::absent("PID namespace init"));
        }
        layer(
            prctl::set_pdeathsig(Signal::SIGKILL),
            "namespace keeper lifetime",
        )?;
        layer(
            mount(
                None::<&str>,
                "/",
                None::<&str>,
                MsFlags::MS_REC | MsFlags::MS_PRIVATE,
                None::<&str>,
            ),
            "private mounts",
        )?;
        // iproute2 is the documented safe helper for bringing lo up; no interface or route is added.
        let status = layer(
            Command::new("/usr/bin/ip")
                .args(["link", "set", "lo", "up"])
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status(),
            "loopback link",
        )?;
        if !status.success() {
            return Err(Error::absent("loopback link"));
        }
        let host_pid = fs::read_link("/proc/self")?
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| Error::absent("namespace init host PID"))?;
        reach(SandboxLayer::Mounts);
        let root = &plan.root;
        let md = layer(fs::symlink_metadata(root), "private root")?;
        if !md.is_dir() || md.file_type().is_symlink() {
            return Err(Error::absent("private root"));
        }
        layer(
            mount(
                Some("tmpfs"),
                root,
                Some("tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some("size=64m,mode=0700"),
            ),
            "private root tmpfs",
        )?;
        // A workspace containing the temporary directory must not recursively
        // copy the cell under construction into itself.
        layer(
            mount(
                None::<&str>,
                root,
                None::<&str>,
                MsFlags::MS_UNBINDABLE,
                None::<&str>,
            ),
            "exclude private root from binds",
        )?;
        // Bind only system runtime files and the one executable, never /home, /run, /etc or host /proc.
        for name in ["usr", "dev", "proc", "tmp", "tools", "workspace", ".old"] {
            fs::create_dir(root.join(name))?;
        }
        bind(Path::new("/usr"), &root.join("usr"), true)?;
        for name in ["bin", "sbin", "lib", "lib64"] {
            let source = PathBuf::from(format!("/{name}"));
            match fs::symlink_metadata(&source) {
                Ok(md) if md.file_type().is_symlink() => {
                    std::os::unix::fs::symlink(fs::read_link(&source)?, root.join(name))?;
                }
                Ok(_) => {
                    fs::create_dir(root.join(name))?;
                    bind(&source, &root.join(name), true)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        for name in ["null", "zero", "urandom"] {
            let dest = root.join("dev").join(name);
            fs::File::create(&dest)?;
            bind(&PathBuf::from(format!("/dev/{name}")), &dest, false)?;
        }
        if let Some(request) = &plan.request {
            fs::File::create(root.join("program"))?;
            bind(&request.executable, &root.join("program"), true)?;
            for (name, executable) in &request.tools {
                let target = root.join("tools").join(name);
                fs::File::create(&target)?;
                bind(executable, &target, true)?;
            }
            if let Some(workspace) = &request.workspace {
                bind(workspace, &root.join("workspace"), false)?;
            }
        }
        layer(
            mount(
                Some("proc"),
                &root.join("proc"),
                Some("proc"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                None::<&str>,
            ),
            "PID-scoped proc",
        )?;
        layer(
            unistd::pivot_root(root, &root.join(".old")),
            "pivot private root",
        )?;
        std::env::set_current_dir("/")?;
        reach(SandboxLayer::Submounts);
        protect_submounts()?;
        reach(SandboxLayer::Mounts);
        layer(umount2("/.old", MntFlags::MNT_DETACH), "detach host root")?;
        fs::remove_dir("/.old")?;
        let writable = plan.request.as_ref().is_some_and(|r| r.workspace.is_some());
        let mut paths = vec![PathBuf::from("/usr"), PathBuf::from("/proc")];
        for name in ["/bin", "/sbin", "/lib", "/lib64", "/program", "/tools"] {
            if Path::new(name).exists() {
                paths.push(name.into());
            }
        }
        let proxy_listener = if plan.proxy {
            Some(std::net::TcpListener::bind((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))?)
        } else {
            None
        };
        let abi = restrict(&paths, writable)?;
        seccomp()?;
        reply(&Reply {
            layer: "all requested layers applied".into(),
            reached: reached(),
            outcome: None,
            landlock_abi: abi,
            host_pid: Some(host_pid),
        })?;
        let Some(request) = &plan.request else {
            return Ok(0);
        };
        let mut environment = request.environment.clone();
        let mut input = None;
        if let Some(listener) = proxy_listener {
            crate::descriptor::send(std::io::stdin(), &listener)?;
            drop(listener);
            (environment, input) = program::take_bootstrap(request)?;
        }
        let directory = if writable { "/workspace" } else { "/tmp" };
        program::become_program(
            Path::new("/program"),
            &request.args,
            &environment,
            directory,
            input,
        )
    }
    fn bind(source: &Path, target: &Path, readonly: bool) -> Result<()> {
        // In a less privileged namespace inherited submounts are locked to their
        // parent. Omitting them would reveal whatever the host mounted over.
        let mut flags = MsFlags::MS_BIND;
        if layer(target.metadata(), "bind target")?.is_dir() {
            flags |= MsFlags::MS_REC;
        }
        layer(
            mount(Some(source), target, None::<&str>, flags, None::<&str>),
            "bind mount",
        )?;
        if readonly {
            remount(target, MsFlags::MS_RDONLY, "read-only bind")?;
        }
        Ok(())
    }
    fn remount(target: &Path, mut flags: MsFlags, reason: &'static str) -> Result<()> {
        flags |= MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_NOSUID;
        // A bind remount replaces mount flags. Keep the source's restrictions.
        let source = layer(statvfs(target), reason)?.flags();
        if source.contains(FsFlags::ST_RDONLY) {
            flags |= MsFlags::MS_RDONLY;
        }
        if source.contains(FsFlags::ST_NODEV) {
            flags |= MsFlags::MS_NODEV;
        }
        if source.contains(FsFlags::ST_NOEXEC) {
            flags |= MsFlags::MS_NOEXEC;
        }
        layer(
            mount(None::<&str>, target, None::<&str>, flags, None::<&str>),
            reason,
        )
    }

    // A bind remount changes one mount only. Work on the copies in the private
    // root, while /.old still lets us distinguish a partition from a second
    // name for another host tree (possibly the daemon's own state).
    fn protect_submounts() -> Result<()> {
        use std::{collections::BTreeSet, os::unix::ffi::OsStrExt};

        let table = layer(fs::read("/proc/self/mountinfo"), SUBMOUNT)?;
        let mut host: BTreeMap<_, Vec<&Path>> = BTreeMap::new();
        let mut nested = Vec::new();
        let mut covered = BTreeSet::new();
        for line in table.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut fields = line.split(|&b| b == b' ');
            let [
                Some(id),
                Some(parent),
                Some(device),
                Some(root),
                Some(name),
                Some(options),
            ] = std::array::from_fn(|_| fields.next())
            else {
                return Err(Error::absent(SUBMOUNT));
            };
            // mountinfo escapes neither slashes nor component boundaries.
            let root = Path::new(std::ffi::OsStr::from_bytes(root));
            if name == b"/.old" || name.starts_with(b"/.old/") {
                host.entry(device).or_default().push(root);
            } else if [
                "/usr/",
                "/bin/",
                "/sbin/",
                "/lib/",
                "/lib64/",
                "/workspace/",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix.as_bytes()))
            {
                covered.insert((parent, name));
                nested.push((id, device, root, name, options));
            }
        }
        for (id, device, root, name, options) in nested {
            // A mounted automounter has a child at its own mount point.
            if covered.contains(&(id, name)) {
                continue;
            }
            let bytes = mount_path(name)?;
            let path = Path::new(std::ffi::OsStr::from_bytes(&bytes));
            // Require the original and no other overlapping host root. Sibling
            // btrfs subvolumes can share the same device number.
            let mut overlaps = host
                .get(device)
                .into_iter()
                .flatten()
                .copied()
                .filter(|other| root.starts_with(other) || other.starts_with(root));
            if overlaps.next() != Some(root)
                || overlaps.next().is_some()
                || protect_mount(path, id, options).is_err()
            {
                // Escape control characters and bound the diagnostic for the setup reply.
                let mut detail = format!("{SUBMOUNT} at {path:?}");
                if detail.len() > 1800 {
                    detail.truncate(detail.floor_char_boundary(1800));
                    detail.push('…');
                }
                return Err(Error::Explained {
                    outcome: Outcome::CapabilityAbsent,
                    reason: detail,
                });
            }
        }
        Ok(())
    }

    fn protect_mount(path: &Path, id: &[u8], options: &[u8]) -> Result<()> {
        use rustix::fs::{AtFlags, Mode, OFlags, StatxFlags, open, statx};
        use std::os::fd::AsRawFd;
        // Pin the exact mount. A concurrent rename must never let a
        // successful remount of a different path count.
        let fd = layer(
            open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()),
            SUBMOUNT,
        )?;
        let info = layer(
            statx(&fd, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID),
            SUBMOUNT,
        )?;
        if info.stx_mnt_id.to_string().as_bytes() != id {
            return Err(Error::absent(SUBMOUNT));
        }
        let mut flags = MsFlags::MS_NODEV;
        if !path.starts_with("/workspace") {
            flags |= MsFlags::MS_RDONLY;
        }
        if options
            .split(|&b| b == b',')
            .any(|flag| flag == b"nosymfollow")
        {
            flags |= MsFlags::from_bits_retain(nix::libc::MS_NOSYMFOLLOW);
        }
        let target = format!("/proc/self/fd/{}", fd.as_raw_fd());
        remount(Path::new(&target), flags, SUBMOUNT)
    }

    // Linux mountinfo escapes whitespace and backslashes, even in non-UTF-8 paths.
    fn mount_path(mut name: &[u8]) -> Result<Vec<u8>> {
        let mut path = Vec::with_capacity(name.len());
        while let Some((&byte, rest)) = name.split_first() {
            name = rest;
            if byte == b'\\' {
                let Some((escape, rest)) = name.split_at_checked(3) else {
                    return Err(Error::absent(SUBMOUNT));
                };
                path.push(match escape {
                    b"040" => b' ',
                    b"011" => b'\t',
                    b"012" => b'\n',
                    b"134" => b'\\',
                    _ => return Err(Error::absent(SUBMOUNT)),
                });
                name = rest;
            } else {
                path.push(byte);
            }
        }
        Ok(path)
    }
    fn restrict(reads: &[PathBuf], workspace: bool) -> Result<Option<u32>> {
        reach(SandboxLayer::Landlock);
        let abi = ABI::V5;
        let mut rules = layer(
            layer(
                Ruleset::default().handle_access(AccessFs::from_all(abi)),
                "Landlock access",
            )?
            .create(),
            "Landlock ruleset",
        )?;
        for path in reads {
            let access = if path.is_file() {
                AccessFs::ReadFile | AccessFs::Execute
            } else {
                AccessFs::from_read(abi)
            };
            rules = layer(
                rules.add_rule(PathBeneath::new(
                    layer(PathFd::new(path), "Landlock path")?,
                    access,
                )),
                "Landlock read rule",
            )?;
        }
        if !reads.is_empty() {
            for path in ["/tmp"]
                .into_iter()
                .chain(workspace.then_some("/workspace"))
            {
                rules = layer(
                    rules.add_rule(PathBeneath::new(
                        layer(PathFd::new(path), "Landlock writable path")?,
                        AccessFs::from_all(abi),
                    )),
                    "Landlock write rule",
                )?;
            }
            for path in ["/dev/null", "/dev/zero", "/dev/urandom"] {
                rules = layer(
                    rules.add_rule(PathBeneath::new(
                        layer(PathFd::new(path), "Landlock device")?,
                        AccessFs::ReadFile | AccessFs::WriteFile,
                    )),
                    "Landlock device rule",
                )?;
            }
        }
        let status = layer(rules.restrict_self(), "Landlock restrict")?;
        if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
            return Err(Error::absent("Landlock FullyEnforced"));
        }
        let kernel = match status.landlock {
            landlock::LandlockStatus::Available {
                effective_abi,
                kernel_abi,
            } => Some(kernel_abi.unwrap_or(effective_abi as i32) as u32),
            _ => None,
        };
        Ok(kernel)
    }
    pub(super) fn seccomp() -> Result<()> {
        reach(SandboxLayer::SystemCalls);
        use nix::libc;
        use seccompiler::{
            SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
            SeccompRule,
        };
        let denied = vec![
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_process_vm_writev,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_open_tree,
            libc::SYS_move_mount,
            libc::SYS_mount_setattr,
            libc::SYS_pivot_root,
            libc::SYS_chroot,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_recvmsg,
            libc::SYS_recvmmsg,
            libc::SYS_pidfd_getfd,
            libc::SYS_open_by_handle_at,
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_keyctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_bpf,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_mknodat,
            // An E cell stays off the L cells' cores (§7.11 T-CELL).
            libc::SYS_sched_setaffinity,
        ];
        #[cfg(target_arch = "x86_64")]
        let denied = {
            let mut denied = denied;
            denied.push(libc::SYS_mknod);
            denied.extend((512..=547).map(|n| n | 0x4000_0000));
            denied
        };
        #[cfg(target_arch = "x86_64")]
        let denied: Vec<_> = denied
            .into_iter()
            .flat_map(|n| [n, n | 0x4000_0000])
            .collect();
        let arch = layer(std::env::consts::ARCH.try_into(), "seccomp architecture")?;
        let mut rules: BTreeMap<_, Vec<SeccompRule>> =
            denied.into_iter().map(|n| (n, vec![])).collect();
        // AF_INET/AF_INET6 work only inside the empty network namespace. This leaves loopback
        // usable for Part B's tool proxy; there is still no veth/default route. Other families
        // (notably pathname UNIX, netlink, packet and vsock) cannot create a bypass to the host.
        let socket_rule = layer(
            SeccompRule::new(vec![
                layer(
                    SeccompCondition::new(
                        0,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::Ne,
                        libc::AF_INET as u64,
                    ),
                    "socket IPv4 condition",
                )?,
                layer(
                    SeccompCondition::new(
                        0,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::Ne,
                        libc::AF_INET6 as u64,
                    ),
                    "socket IPv6 condition",
                )?,
            ]),
            "socket rule",
        )?;
        #[cfg(target_arch = "x86_64")]
        rules.insert(libc::SYS_socket | 0x4000_0000, vec![socket_rule.clone()]);
        rules.insert(libc::SYS_socket, vec![socket_rule]);
        // A connected stream pair has no address and cannot be given one, so it opens no way out;
        // runtimes make one for signals and child processes. A datagram end could still be
        // aimed at a host path, so every other pair stays denied.
        let mut pair_rules = vec![layer(
            SeccompRule::new(vec![layer(
                SeccompCondition::new(
                    0,
                    SeccompCmpArgLen::Dword,
                    SeccompCmpOp::Ne,
                    libc::AF_UNIX as u64,
                ),
                "socket pair family",
            )?]),
            "socket pair rule",
        )?];
        const TYPE_MASK: u64 = 0xf;
        for kind in (0..=TYPE_MASK).filter(|kind| *kind != libc::SOCK_STREAM as u64) {
            pair_rules.push(layer(
                SeccompRule::new(vec![layer(
                    SeccompCondition::new(
                        1,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::MaskedEq(TYPE_MASK),
                        kind,
                    ),
                    "socket pair type",
                )?]),
                "socket pair rule",
            )?);
        }
        #[cfg(target_arch = "x86_64")]
        rules.insert(libc::SYS_socketpair | 0x4000_0000, pair_rules.clone());
        rules.insert(libc::SYS_socketpair, pair_rules);
        let mut clone_rules = Vec::new();
        for flag in [
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWNS,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWIPC,
        ] {
            clone_rules.push(layer(
                SeccompRule::new(vec![layer(
                    SeccompCondition::new(
                        0,
                        SeccompCmpArgLen::Dword,
                        SeccompCmpOp::MaskedEq(flag as u64),
                        flag as u64,
                    ),
                    "clone condition",
                )?]),
                "clone rule",
            )?);
        }
        #[cfg(target_arch = "x86_64")]
        rules.insert(libc::SYS_clone | 0x4000_0000, clone_rules.clone());
        rules.insert(libc::SYS_clone, clone_rules);
        // clone3 uses a pointer: refuse it with ENOSYS so libc falls back to filtered clone.
        let clone3_calls = BTreeMap::from([(libc::SYS_clone3, vec![])]);
        #[cfg(target_arch = "x86_64")]
        let clone3_calls = {
            let mut calls = clone3_calls;
            calls.insert(libc::SYS_clone3 | 0x4000_0000, vec![]);
            calls
        };
        let clone3 = layer(
            SeccompFilter::new(
                clone3_calls,
                SeccompAction::Allow,
                SeccompAction::Errno(libc::ENOSYS as u32),
                arch,
            ),
            "clone3 filter",
        )?;
        let clone3: seccompiler::BpfProgram = layer(clone3.try_into(), "clone3 compile")?;
        layer(seccompiler::apply_filter(&clone3), "clone3 apply")?;
        let filter = layer(
            SeccompFilter::new(
                rules,
                SeccompAction::Allow,
                SeccompAction::Errno(libc::EPERM as u32),
                arch,
            ),
            "seccomp filter",
        )?;
        let program: seccompiler::BpfProgram = layer(filter.try_into(), "seccomp compile")?;
        layer(seccompiler::apply_filter(&program), "seccomp apply")?;
        Ok(())
    }
}
