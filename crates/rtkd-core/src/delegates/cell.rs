//! D1 on Linux (PRD §12.5, §17.5): the delegate's program runs in the sandbox of X2. The sandbox
//! has a network of its own that holds one listener, and the daemon serves the local API on it
//! for this delegate alone. The daemon's files, sockets and memory are out of reach.
use super::*;
use crate::{
    platform::{AgentPlacement, ClassContext, PlatformReport, classify, probe_host},
    sandbox::{SandboxChild, SandboxLauncher, SandboxRequest},
};
use rtk_api::dto::DelegateProgram;
use rtk_types::DelegateClass;
use std::{os::unix::net::UnixStream, time::Duration};

const SETUP: Duration = Duration::from_secs(10);

/// A program held back inside its finished sandbox until it is given its credential.
pub(super) struct Cell {
    child: SandboxChild,
    gate: UnixStream,
    listener: std::net::TcpListener,
    report: PlatformReport,
}
impl Cell {
    pub fn class(&self) -> DelegateClass {
        self.report.delegate.class
    }
    pub fn address(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }
}

pub(super) async fn confine(
    program: DelegateProgram,
    parent: &DispatchContext,
) -> std::result::Result<Cell, Unavailable> {
    let request = sandbox_request(program, parent)?;
    let mut launcher = SandboxLauncher::new(crate::process::program()?);
    // No cell of an agent runs on the custodian's own cores (§7.11 T-CELL).
    if let Some(custodian) = &parent.custodian {
        launcher = launcher.excluding_cores(custodian.describe().await?.cell_cores);
    }
    tokio::task::spawn_blocking(move || {
        let host = probe_host(&launcher)?;
        if !host.sandbox.complete_construction {
            let report = classify(&host, ClassContext::default());
            return Err(Unavailable::Isolation(
                report
                    .d1_unavailable
                    .map_or_else(String::new, |unavailable| unavailable.reason),
            ));
        }
        let (gate, inside) = UnixStream::pair().map_err(Error::from)?;
        gate.set_read_timeout(Some(SETUP)).map_err(Error::from)?;
        gate.set_write_timeout(Some(SETUP)).map_err(Error::from)?;
        let mut child = launcher.launch_proxy(request, inside)?;
        let listener = crate::descriptor::receive(&gate)?;
        let report = classify(
            &host,
            ClassContext {
                agent: AgentPlacement::Confined(child.evidence()?),
                ..Default::default()
            },
        );
        if report.delegate.class != DelegateClass::D1 {
            return Err(Unavailable::Isolation(
                report
                    .d1_unavailable
                    .map_or_else(String::new, |unavailable| unavailable.reason),
            ));
        }
        Ok(Cell {
            child,
            gate,
            listener,
            report,
        })
    })
    .await
    .map_err(|_| Error::refused(Outcome::Failed, "delegate launch task"))?
}

fn sandbox_request(program: DelegateProgram, parent: &DispatchContext) -> Result<SandboxRequest> {
    let (name, args) = program
        .command
        .split_first()
        .ok_or_else(|| Error::malformed("delegate program"))?;
    let executable = if Path::new(name).is_absolute() {
        PathBuf::from(name)
    } else if name.contains('/') {
        return Err(Error::malformed("delegate program path"));
    } else {
        ["/usr/bin", "/bin"]
            .into_iter()
            .map(|directory| Path::new(directory).join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| Error::refused(Outcome::NotFound, "delegate program"))?
    };
    let mut request = SandboxRequest::new(executable);
    request.args = args.to_vec();
    if let Some(workspace) = program.workspace {
        let workspace = Path::new(&workspace);
        if !workspace.is_absolute() {
            return Err(Error::malformed("delegate workspace"));
        }
        let workspace = workspace.canonicalize()?;
        parent.delegates.check_workspace(&workspace)?;
        request.workspace = Some(workspace);
    }
    // The clients a delegate reaches the daemon with, where they are installed beside it.
    let installed = crate::process::program()?;
    for tool in ["rtk", "rtk-mcp"] {
        let path = installed.with_file_name(tool);
        if path.is_file() {
            request.tools.insert(tool.into(), path);
        }
    }
    Ok(request)
}

impl Running for SandboxChild {
    fn ended(&mut self) -> Result<Option<Option<i32>>> {
        Ok(self.try_wait()?.map(|status| status.code()))
    }
    async fn stop(mut self) -> Result<()> {
        tokio::task::spawn_blocking(move || self.terminate())
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "delegate stop task"))?
    }
}

impl Delegates {
    /// Let the program run: serve its listener, give it its credential, and stay with it until
    /// it has ended.
    pub(super) async fn start(
        &self,
        live: Arc<Live>,
        cell: Cell,
        credential: DelegateCredential,
    ) -> Result<()> {
        let Cell {
            child,
            mut gate,
            listener,
            ..
        } = cell;
        self.admit(
            &live,
            DoorConnections::Listener {
                listener,
                namespace_init: child.namespace_init(),
            },
        )?;
        let bootstrap = bootstrap("/tools:/usr/bin:/bin", None, &credential)?;
        let gate = tokio::task::spawn_blocking(move || {
            bootstrap
                .send(&mut gate)
                // The program's input ends here. What it prints still comes back.
                .and_then(|()| Ok(gate.shutdown(std::net::Shutdown::Write)?))
                .and_then(|()| Ok(gate.set_nonblocking(true)?))
                .map(|()| gate)
        })
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "delegate start task"))??;
        self.attend(live, tokio::net::UnixStream::from_std(gate)?, child);
        Ok(())
    }
}

/// The user behind a connection to a listener in another network namespace, as the kernel lists
/// it there. TCP has no `SO_PEERCRED`, and this is its counterpart (§4.9).
pub fn peer_uid(namespace_init: u32, peer: SocketAddr, listener: SocketAddr) -> Option<u32> {
    let table = std::fs::read_to_string(format!("/proc/{namespace_init}/net/tcp")).ok()?;
    let entry = |address: SocketAddr| match address {
        SocketAddr::V4(address) => Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(address.ip().octets()),
            address.port()
        )),
        SocketAddr::V6(_) => None,
    };
    let (peer, listener) = (entry(peer)?, entry(listener)?);
    table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.get(1) == Some(&peer.as_str()) && fields.get(2) == Some(&listener.as_str()))
            .then(|| fields.get(7)?.parse().ok())
            .flatten()
    })
}
