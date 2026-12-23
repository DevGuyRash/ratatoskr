//! D1 on Linux (PRD §12.5, §17.5): the delegate's program runs in the sandbox of X2. The sandbox
//! has a network of its own that holds one listener, and the daemon serves the local API on it
//! for this delegate alone. The daemon's files, sockets and memory are out of reach.
use super::*;
use crate::{
    platform::{AgentPlacement, ClassContext, PlatformReport, classify, probe_host},
    sandbox::{SandboxChild, SandboxLauncher, SandboxRequest, ToolBootstrap},
};
use rtk_api::dto::DelegateProgram;
use rtk_types::DelegateClass;
use std::{os::unix::net::UnixStream, time::Duration};
use tokio::io::AsyncReadExt;

const CREDENTIAL_FILE: &str = "rtk-credential.json";
/// How much of the end of a program's output is kept for the parent.
const OUTPUT: usize = 64 * 1024;
const SETUP: Duration = Duration::from_secs(10);

/// Why a program was not confined.
pub(super) enum Unavailable {
    /// This machine cannot build the sandbox, so the delegate is D2.
    Isolation(String),
    /// The program or its workspace is no good in any class.
    Refused(Error),
}
impl From<Error> for Unavailable {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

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
    let mut launcher = SandboxLauncher::new(std::env::current_exe().map_err(Error::from)?);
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
        // What the sandbox keeps away must not come back in through the workspace.
        for kept in parent.delegates.private_directories() {
            let kept = kept.canonicalize()?;
            if kept.starts_with(&workspace) || workspace.starts_with(&kept) {
                return Err(Error::denied("the workspace holds the daemon's own state"));
            }
        }
        request.workspace = Some(workspace);
    }
    // The clients a delegate reaches the daemon with, where they are installed beside it.
    let installed = std::env::current_exe()?;
    for tool in ["rtk", "rtk-mcp"] {
        let path = installed.with_file_name(tool);
        if path.is_file() {
            request.tools.insert(tool.into(), path);
        }
    }
    Ok(request)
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
            mut child,
            mut gate,
            listener,
            ..
        } = cell;
        self.0
            .doors
            .try_send(Door {
                live: live.clone(),
                listener,
                namespace_init: child.namespace_init(),
            })
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "local API"))?;
        let bootstrap = ToolBootstrap {
            environment: [
                ("PATH".to_owned(), "/tools:/usr/bin:/bin".to_owned()),
                ("LANG".to_owned(), "C.UTF-8".to_owned()),
                ("HOME".to_owned(), "/tmp".to_owned()),
                (CREDENTIAL_ENV.to_owned(), format!("/tmp/{CREDENTIAL_FILE}")),
            ]
            .into(),
            files: [(CREDENTIAL_FILE.to_owned(), encode(&credential)?.to_string())].into(),
        };
        let (gate, mut child) = tokio::task::spawn_blocking(move || {
            let sent = bootstrap
                .send(&mut gate)
                // The program's input ends here. What it prints still comes back.
                .and_then(|()| Ok(gate.shutdown(std::net::Shutdown::Write)?))
                .and_then(|()| Ok(gate.set_nonblocking(true)?));
            sent.map(|()| (gate, child))
        })
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "delegate start task"))??;
        let mut gate = tokio::net::UnixStream::from_std(gate)?;
        let delegates = self.clone();
        self.0.tasks.spawn(async move {
            let mut output = Vec::new();
            let mut buffer = vec![0; 8192];
            let mut open = true;
            let mut exit = None;
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            let expiry = expiry(&live);
            tokio::pin!(expiry);
            let reason = loop {
                tokio::select! {
                    biased;
                    () = live.ended.cancelled() => break None,
                    () = &mut expiry => break Some(DelegateEnd::Expired),
                    read = gate.read(&mut buffer), if open => match read {
                        Ok(0) | Err(_) => open = false,
                        Ok(length) => keep_end(&mut output, &buffer[..length]),
                    },
                    _ = tick.tick() => match child.try_wait() {
                        Ok(None) => {}
                        Ok(Some(status)) => {
                            exit = status.code();
                            break Some(DelegateEnd::Exited);
                        }
                        Err(_) => break Some(DelegateEnd::Exited),
                    },
                }
            };
            // The rest of what it printed is already here.
            while let Ok(length) = gate.try_read(&mut buffer)
                && length > 0
            {
                keep_end(&mut output, &buffer[..length]);
            }
            {
                let mut finished = locked(&delegates.0.finished);
                if finished.len() >= MAX_FINISHED {
                    finished.remove(0);
                }
                finished.push((
                    live.delegate.principal,
                    Finished {
                        exit,
                        output: String::from_utf8_lossy(&output).into_owned(),
                    },
                ));
            }
            if let Some(reason) = reason {
                delegates.record(&live, reason).await;
            }
            let stopped = tokio::task::spawn_blocking(move || child.terminate()).await;
            if !matches!(stopped, Ok(Ok(()))) {
                tracing::warn!(delegate = %live.delegate.principal, "delegate process did not stop cleanly");
            }
            live.gone.cancel();
        });
        Ok(())
    }
}

fn keep_end(output: &mut Vec<u8>, more: &[u8]) {
    output.extend_from_slice(more);
    if output.len() > OUTPUT {
        output.drain(..output.len() - OUTPUT);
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
