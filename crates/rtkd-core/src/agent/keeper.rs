//! The keeper process of an activated agent (PRD §11.7, §12.6, §17.5): `rtkd agent-keeper`.
//!
//! `rtk-adapters` owns its protocol. This module supplies the platform's confinement, X2: the
//! launcher's construction on Linux, or the container the agent has for itself, a virtual machine on
//! macOS and Windows, and a jail on FreeBSD. The only route out of each is the local API of the
//! agent's own daemon.
use crate::{Error, Result};
use rtk_adapters::activation::{Confined, RunSettings};
use rtk_types::HasOutcome;

/// The process entry. It reads its plan from standard input and returns when the run is over.
pub fn run() -> Result<()> {
    rtk_adapters::activation::keep(std::io::stdin(), confine)
        .map_err(|error| Error::refused(error.outcome(), "agent keeper"))
}

#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
fn confine(
    settings: &RunSettings,
    briefing: String,
) -> std::result::Result<Box<dyn Confined>, String> {
    machine::confine(settings, briefing)
        .map(|agent| Box::new(agent) as Box<dyn Confined>)
        .map_err(|error| error.reason().unwrap_or("virtual machine").to_owned())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn confine(_: &RunSettings, _: String) -> std::result::Result<Box<dyn Confined>, String> {
    Err("agent confinement is not built for this platform".into())
}

#[cfg(target_os = "linux")]
fn confine(
    settings: &RunSettings,
    briefing: String,
) -> std::result::Result<Box<dyn Confined>, String> {
    let confined = match linux::in_own_container() {
        Ok(Some(account)) => linux::confine_in_container(settings, briefing, account),
        Ok(None) => linux::confine(settings, briefing),
        Err(error) => Err(error),
    };
    confined
        .map(|agent| Box::new(agent) as Box<dyn Confined>)
        .map_err(|error| error.context().unwrap_or("sandbox I/O").to_owned())
}

/// The agent in a virtual machine of its own ([`crate::sandbox::machine`]). Its command is one of
/// the operator's image, which also holds the `rtk` it reaches the daemon with.
#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
mod machine {
    use super::*;
    use crate::platform::{
        AgentPlacement, ClassContext, HostProbe, InstallType, Platform, classify,
    };
    use crate::sandbox::{
        SandboxRequest, ToolBootstrap,
        machine::{Machine, Runtime, WORKSPACE},
    };
    use rtk_adapters::activation::RunClass;
    use rtk_types::EnforcementClass;
    use std::{collections::BTreeMap, io, path::PathBuf};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(super) struct Cell {
        runtime: tokio::runtime::Runtime,
        machine: Machine,
        class: RunClass,
        unread: bool,
    }
    impl Confined for Cell {
        fn class(&self) -> RunClass {
            self.class
        }
        fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
            let ended = self.machine.try_wait().map_err(io::Error::other)?;
            Ok(ended.map(|ended| {
                self.unread = ended.unread;
                ended.code
            }))
        }
        fn terminate(&mut self) {
            self.runtime.block_on(self.machine.terminate());
        }
        fn left_unread(&mut self) -> bool {
            self.unread
        }
    }

    pub(super) fn confine(settings: &RunSettings, briefing: String) -> Result<Cell> {
        // §17.5 names no such construction for a user install of Windows.
        let installed = crate::service::Installation::whole()
            .and_then(|installation| installation.verify_self())
            .is_ok();
        let install = if installed {
            InstallType::System
        } else {
            InstallType::User
        };
        let mut environment: BTreeMap<String, String> =
            settings.environment.0.iter().cloned().collect();
        let api = environment
            .remove("RTK_API_SOCKET")
            .map(PathBuf::from)
            .ok_or_else(|| Error::malformed("agent API socket"))?;
        let mut request = SandboxRequest::new(settings.command.program());
        request.args = settings.command.args().to_vec();
        request.workspace = settings
            .workspace
            .as_deref()
            .map(std::path::Path::canonicalize)
            .transpose()?;
        let home = request.workspace.as_ref().map_or("/tmp", |_| WORKSPACE);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let mut machine = runtime.block_on(Runtime::of_daemon()?.launch(request))?;
        let report = classify(
            &HostProbe::unsupported(Platform::current()),
            ClassContext {
                install,
                agent: AgentPlacement::Confined(machine.evidence()),
                ..Default::default()
            },
        );
        if report.x.class != EnforcementClass::X2 {
            runtime.block_on(machine.terminate());
            return Err(Error::absent(
                "agents are confined only by a system install on this system",
            ));
        }
        let class = RunClass {
            enforcement: report.x.class,
            custodian: report.sc.class,
        };
        // Nothing of the host's file system is there, so its paths mean nothing inside.
        environment.insert(
            "PATH".into(),
            // The jail has this installation's `rtk` there.
            #[cfg(target_os = "freebsd")]
            "/opt/ratatoskr:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
            #[cfg(not(target_os = "freebsd"))]
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into(),
        );
        environment.insert("HOME".into(), home.into());
        environment.insert("RTK_API_LOOPBACK".into(), machine.address().to_string());
        let gate = runtime.block_on(machine.release(&ToolBootstrap {
            environment,
            files: BTreeMap::new(),
            input: None,
        }))?;
        let mut connections = machine
            .connections()
            .ok_or_else(|| Error::malformed("machine started twice"))?;
        // The API checks every request's credential; this adds none and reads nothing.
        runtime.spawn(async move {
            while let Some(mut inside) = connections.recv().await {
                let api = api.clone();
                tokio::spawn(async move {
                    if let Ok(mut outside) = rtk_ipc::connect_stream(&api).await {
                        let _ = tokio::io::copy_bidirectional(&mut inside, &mut outside).await;
                    }
                });
            }
        });
        let (mut output, mut input) = tokio::io::split(gate);
        runtime.spawn(async move {
            // The end of the briefing is the agent's end of input.
            if input.write_all(briefing.as_bytes()).await.is_ok() {
                let _ = input.shutdown().await;
            }
        });
        runtime.spawn(async move {
            // What the agent prints can repeat sealed content; it is kept nowhere.
            let mut printed = [0; 4096];
            while matches!(output.read(&mut printed).await, Ok(length) if length > 0) {}
        });
        Ok(Cell {
            runtime,
            machine,
            class,
            unread: false,
        })
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::platform::{AgentPlacement, ClassContext, classify, probe_host};
    use crate::sandbox::{SandboxChild, SandboxLauncher, SandboxRequest, ToolBootstrap};
    use crate::service::{Installation, container};
    use rtk_adapters::activation::{GivenBriefing, RunClass};
    use rtk_types::{CustodianClass, EnforcementClass};
    use std::{
        collections::BTreeMap,
        io::{self, Write},
        net::{Shutdown, TcpListener, TcpStream},
        os::unix::net::UnixStream,
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    const WAIT: Duration = Duration::from_secs(30);
    /// Connections of one agent the relay carries at once.
    const MAX_CONNECTIONS: usize = 16;

    /// The agent's first process: in namespaces of its own, or in the container it has for itself.
    enum Program {
        Nested(SandboxChild),
        Container(std::process::Child),
    }
    pub(super) struct Cell {
        child: Program,
        class: RunClass,
        briefing: Option<GivenBriefing<UnixStream>>,
    }

    /// The half of the gate the briefing goes through. Its end is the agent's end of input.
    struct Input(UnixStream);
    impl Write for Input {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.write(bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.0.flush()
        }
    }
    impl Drop for Input {
        fn drop(&mut self) {
            let _ = self.0.shutdown(Shutdown::Write);
        }
    }
    impl Confined for Cell {
        fn class(&self) -> RunClass {
            self.class
        }
        fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
            let ended = match &mut self.child {
                Program::Nested(child) => child.try_wait().map_err(io::Error::other)?,
                Program::Container(child) => child.try_wait()?,
            };
            Ok(ended.map(|status| status.code()))
        }
        fn terminate(&mut self) {
            match &mut self.child {
                Program::Nested(child) => {
                    let _ = child.terminate();
                }
                // What it started besides ends when the container's first process hears of the end.
                Program::Container(child) => {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
        fn left_unread(&mut self) -> bool {
            self.briefing.take().is_none_or(GivenBriefing::left_unread)
        }
    }

    pub(super) fn confine(settings: &RunSettings, briefing: String) -> Result<Cell> {
        let mut environment: BTreeMap<String, String> =
            settings.environment.0.iter().cloned().collect();
        let program = resolve(settings.command.program(), environment.get("PATH"))?;
        let api = environment
            .remove("RTK_API_SOCKET")
            .map(PathBuf::from)
            .ok_or_else(|| Error::malformed("agent API socket"))?;
        let mut request = SandboxRequest::new(program);
        request.args = settings.command.args().to_vec();
        request.workspace.clone_from(&settings.workspace);

        let installed = crate::process::program()?;
        // The client the agent reaches the daemon with: the one installed beside it, or, as a
        // system install has none there, the operator's own.
        let rtk = Some(installed.with_file_name("rtk"))
            .filter(|rtk| rtk.is_file())
            .or_else(|| resolve("rtk", environment.get("PATH")).ok());
        if let Some(rtk) = rtk {
            request.tools.insert("rtk".into(), rtk);
        }

        let launcher =
            SandboxLauncher::new(installed).excluding_cores(settings.excluded_cores.clone());
        let host = probe_host(&launcher)?;
        let (gate, cell_gate) = UnixStream::pair()?;
        gate.set_read_timeout(Some(WAIT))?;
        let agent_end = cell_gate.try_clone()?;
        let mut child = launcher.launch_proxy(request, cell_gate)?;
        let listener = crate::descriptor::receive(&gate)?;
        let report = classify(
            &host,
            ClassContext {
                agent: AgentPlacement::Confined(child.evidence()?),
                ..Default::default()
            },
        );
        if report.x.class != EnforcementClass::X2 {
            return Err(Error::absent("X2 construction on this host"));
        }
        let class = RunClass {
            enforcement: report.x.class,
            custodian: report.sc.class,
        };

        // Nothing of the host's file system is there, so its paths mean nothing inside.
        environment.insert("PATH".into(), "/tools:/usr/bin:/bin".into());
        environment.insert("HOME".into(), "/workspace".into());
        Setup {
            child: Program::Nested(child),
            class,
            gate,
            agent_end,
            listener,
            api,
            environment,
        }
        .release(briefing, None)
    }

    /// The account an agent has in the container this process runs in, where that is one of the
    /// installation's ([`container`]). The operator's own container has none for them.
    pub(super) fn in_own_container() -> Result<Option<(u32, u32)>> {
        let Some(installation) = Installation::whole()
            .ok()
            .filter(Installation::in_container)
        else {
            return Ok(None);
        };
        if !nix::unistd::geteuid().is_root() {
            return Err(Error::absent(
                "a container of the agent's own, which `rtkd agent-starter` starts as root",
            ));
        }
        let operator = installation.operator_uid();
        let account = nix::unistd::User::from_uid(operator.into())
            .ok()
            .flatten()
            .ok_or_else(|| Error::absent("the operator's account in this container"))?;
        Ok(Some((operator, account.gid.as_raw())))
    }

    /// The starter found that this container holds the agent ([`container::agent_apart`]) and asked
    /// for this run after that; it has only one at a time.
    pub(super) fn confine_in_container(
        settings: &RunSettings,
        briefing: String,
        account: (u32, u32),
    ) -> Result<Cell> {
        let mut environment: BTreeMap<String, String> =
            settings.environment.0.iter().cloned().collect();
        let api = environment
            .remove("RTK_API_SOCKET")
            .map(PathBuf::from)
            .ok_or_else(|| Error::malformed("agent API socket"))?;
        let mut request = SandboxRequest::new(settings.command.program());
        request.args = settings.command.args().to_vec();
        request.workspace = Some(container::WORKSPACE.into());
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let (gate, cell_gate) = UnixStream::pair()?;
        let agent_end = cell_gate.try_clone()?;
        let child = crate::sandbox::start_in_container(
            &request,
            cell_gate,
            &settings.excluded_cores,
            account,
        )?;
        environment.insert("HOME".into(), container::WORKSPACE.into());
        environment.remove("USER");
        Setup {
            child: Program::Container(child),
            // How far the custodian is from it is for the service to say.
            class: RunClass {
                enforcement: EnforcementClass::X2,
                custodian: CustodianClass::Sc3,
            },
            gate,
            agent_end,
            listener,
            api,
            environment,
        }
        .release(briefing, Some(account))
    }

    /// A program that waits for its bootstrap in the finished construction.
    struct Setup {
        child: Program,
        class: RunClass,
        gate: UnixStream,
        agent_end: UnixStream,
        listener: TcpListener,
        api: PathBuf,
        environment: BTreeMap<String, String>,
    }
    impl Setup {
        /// Let it begin. Its connections reach the API as `account`, or as this process's own.
        fn release(self, briefing: String, account: Option<(u32, u32)>) -> Result<Cell> {
            let Self {
                child,
                class,
                mut gate,
                agent_end,
                listener,
                api,
                mut environment,
            } = self;
            environment.insert(
                "RTK_API_LOOPBACK".into(),
                listener.local_addr()?.to_string(),
            );
            ToolBootstrap {
                environment,
                files: BTreeMap::new(),
                input: None,
            }
            .send(&mut gate)?;
            listener.set_nonblocking(false)?;
            std::thread::spawn(move || {
                // The API takes root for the administrator, and this carries what the agent says.
                if account.is_none_or(|account| become_account(account).is_ok()) {
                    relay(&listener, &api);
                }
            });
            gate.set_read_timeout(None)?;
            let mut output = gate.try_clone()?;
            // What the agent prints can repeat sealed content; it is kept nowhere.
            std::thread::spawn(move || io::copy(&mut output, &mut io::sink()));
            let briefing = GivenBriefing::write(Input(gate), agent_end, briefing);
            Ok(Cell {
                child,
                class,
                briefing: Some(briefing),
            })
        }
    }

    /// Make this thread, and those it starts, act as `account` for good. Every other thread of the
    /// process stays what it is.
    fn become_account((user, group): (u32, u32)) -> io::Result<()> {
        use rustix::thread::{Gid, Uid};
        let (user, group) = (Uid::from_raw(user), Gid::from_raw(group));
        rustix::thread::set_thread_groups(&[])?;
        rustix::thread::set_thread_res_gid(group, group, group)?;
        rustix::thread::set_thread_res_uid(user, user, user)?;
        Ok(())
    }

    /// The program's file: an absolute path, or a name found on the operator's `PATH`.
    fn resolve(program: &str, path: Option<&String>) -> Result<PathBuf> {
        let program = Path::new(program);
        if program.is_absolute() {
            return Ok(program.to_owned());
        }
        path.into_iter()
            .flat_map(std::env::split_paths)
            .map(|directory| directory.join(program))
            .find(|candidate| candidate.is_file())
            .ok_or_else(|| Error::absent("agent program on PATH"))
    }

    /// Carry the cell's connections to the daemon's local API. The API checks every request's
    /// credential; the relay adds none and reads nothing.
    fn relay(listener: &TcpListener, api: &Path) {
        let open = Arc::new(AtomicUsize::new(0));
        while let Ok((inside, _)) = listener.accept() {
            if open.load(Ordering::Acquire) >= MAX_CONNECTIONS {
                continue;
            }
            let Ok(outside) = UnixStream::connect(api) else {
                continue;
            };
            open.fetch_add(1, Ordering::AcqRel);
            let open = Arc::clone(&open);
            std::thread::spawn(move || {
                let _ = join(&inside, &outside);
                let _ = inside.shutdown(Shutdown::Both);
                let _ = outside.shutdown(Shutdown::Both);
                open.fetch_sub(1, Ordering::AcqRel);
            });
        }
    }

    fn join(inside: &TcpStream, outside: &UnixStream) -> io::Result<()> {
        let (mut request, mut to_api) = (inside.try_clone()?, outside.try_clone()?);
        let up = std::thread::spawn(move || {
            let _ = io::copy(&mut request, &mut to_api);
            let _ = to_api.shutdown(Shutdown::Write);
        });
        let copied = io::copy(&mut &*outside, &mut &*inside);
        let _ = inside.shutdown(Shutdown::Both);
        let _ = up.join();
        copied.map(|_| ())
    }
}
