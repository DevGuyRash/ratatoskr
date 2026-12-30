//! The keeper process of an activated agent (PRD §11.7, §12.6, §17.5): `rtkd agent-keeper`.
//!
//! `rtk-adapters` owns its protocol. This module supplies the platform's confinement: the
//! launcher's X2 construction, whose only route out is the local API of the agent's own daemon.
use crate::{Error, Result};
use rtk_adapters::activation::{Confined, RunSettings};
use rtk_types::HasOutcome;

/// The process entry. It reads its plan from standard input and returns when the run is over.
pub fn run() -> Result<()> {
    rtk_adapters::activation::keep(std::io::stdin(), confine)
        .map_err(|error| Error::refused(error.outcome(), "agent keeper"))
}

#[cfg(not(target_os = "linux"))]
fn confine(_: &RunSettings, _: String) -> std::result::Result<Box<dyn Confined>, String> {
    Err("agent confinement is not built for this platform".into())
}

#[cfg(target_os = "linux")]
fn confine(
    settings: &RunSettings,
    briefing: String,
) -> std::result::Result<Box<dyn Confined>, String> {
    linux::confine(settings, briefing)
        .map(|agent| Box::new(agent) as Box<dyn Confined>)
        .map_err(|error| error.context().unwrap_or("sandbox I/O").to_owned())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::platform::{AgentPlacement, ClassContext, classify, probe_host};
    use crate::sandbox::{SandboxChild, SandboxLauncher, SandboxRequest, ToolBootstrap};
    use rtk_adapters::activation::{GivenBriefing, RunClass};
    use rtk_types::EnforcementClass;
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

    pub(super) struct Cell {
        child: SandboxChild,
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
            self.child
                .try_wait()
                .map(|status| status.map(|status| status.code()))
                .map_err(io::Error::other)
        }
        fn terminate(&mut self) {
            let _ = self.child.terminate();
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
        request.workspace = Some(settings.workspace.clone());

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
        let (mut gate, cell_gate) = UnixStream::pair()?;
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
        environment.insert(
            "RTK_API_LOOPBACK".into(),
            listener.local_addr()?.to_string(),
        );
        ToolBootstrap {
            environment,
            files: BTreeMap::new(),
        }
        .send(&mut gate)?;
        listener.set_nonblocking(false)?;
        std::thread::spawn(move || relay(&listener, &api));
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
