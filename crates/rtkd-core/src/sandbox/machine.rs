//! X2 on macOS and Windows (PRD §17.5): the program runs in a Linux virtual machine without a
//! network, and its only way out is the connection this process holds to it.
//!
//! The system's own program starts the machine: Apple's `container`, which uses the Virtualization
//! framework, or `wslc`, which comes with WSL and keeps its containers in a virtual machine of the
//! account. The operator installs it and builds the image [`IMAGE`] with the agents' programs and
//! the Linux `rtkd` in it; that image is the whole configuration. Without either, a launch is
//! refused as `capability-absent` with what to do.
//!
//! What counts as confined is what the guest observed in the running machine, not what was asked
//! of the runtime: see [`super::guest`]. Sources and limits: `docs/notes/agent-machines.md`.
use super::{
    SandboxEvidence, SandboxRequest, SandboxSupport, ToolBootstrap,
    link::{self, Frame, GATE, Kind, Link},
};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream},
    process::{Child, Command},
    sync::{mpsc, watch},
};
use tokio_util::task::AbortOnDropHandle;

/// The image the operator builds. No registry can serve a name of this machine, so a missing image
/// is never replaced by somebody else's.
pub const IMAGE: &str = "localhost/ratatoskr-agent:latest";
/// Where the image has the Linux `rtkd`.
const GUEST: &str = "/usr/local/bin/rtkd";
/// Where the program finds the operator's workspace.
pub const WORKSPACE: &str = "/workspace";
/// The version of what the two ends say to each other.
pub(super) const PROTOCOL: u32 = 1;
/// Connections of one program that are carried at once.
pub(super) const MAX_CONNECTIONS: usize = 16;
/// A machine starts within this time, its first start included.
const START: Duration = Duration::from_secs(90);
/// A question to the runtime, or an order to it.
const ANSWER: Duration = Duration::from_secs(20);

/// What the guest is asked to do; without a request it only observes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Plan {
    pub protocol: u32,
    pub request: Option<SandboxRequest>,
}
/// What the guest found before anything else ran in the machine.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Report {
    pub protocol: u32,
    pub refusal: Option<String>,
    /// The gate's address inside.
    pub address: Option<SocketAddr>,
}
/// How the program ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ended {
    pub code: Option<i32>,
    /// Whether it left some of its input.
    pub unread: bool,
}

/// The variables by which a runtime finds its account's settings and images. The process that
/// starts one has a cleared environment, and nothing of it reaches the machine.
#[cfg(any(target_os = "macos", windows))]
pub(crate) fn account_environment() -> impl Iterator<Item = (&'static str, std::ffi::OsString)> {
    let names: &[&'static str] = if cfg!(windows) {
        &[
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "ProgramData",
            "USERNAME",
        ]
    } else {
        &["HOME", "USER", "TMPDIR"]
    };
    names
        .iter()
        .filter_map(|name| Some((*name, std::env::var_os(name)?)))
}

/// Who starts the machines.
#[derive(Clone, Debug)]
pub struct Runtime(Source);
#[derive(Clone, Debug)]
enum Source {
    /// A program of this account: `container`, `wslc`, or one that takes the same arguments.
    Program(PathBuf),
    /// The launcher service of a system install ([`super::launcher`]), and its account.
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    Service { socket: PathBuf, account: u32 },
}

/// A machine that was started: the stream to its guest, and what ends it.
pub(super) struct Begun {
    pub input: Box<dyn AsyncWrite + Send + Unpin>,
    pub output: Box<dyn AsyncRead + Send + Unpin>,
    pub held: Held,
}
/// What keeps a machine. Dropping it ends the machine too, only less promptly.
pub(super) enum Held {
    Command {
        program: PathBuf,
        name: String,
        child: Box<Child>,
    },
    /// The launcher service ends the machine when its connection closes.
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    Service,
    #[cfg(target_os = "freebsd")]
    Jail(super::jail::Jail),
}
impl Held {
    pub async fn end(&mut self) {
        match self {
            Self::Command {
                program,
                name,
                child,
            } => {
                answers(program, &["rm", "--force", name]).await;
                let _ = child.kill().await;
            }
            #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
            Self::Service => {}
            #[cfg(target_os = "freebsd")]
            Self::Jail(jail) => jail.end().await,
        }
    }
}

fn command(program: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    command
}
/// Whether an order to `program` succeeds.
pub(super) async fn answers(program: &Path, args: &[&str]) -> bool {
    answers_within(ANSWER, program, args).await
}
pub(super) async fn answers_within(limit: Duration, program: &Path, args: &[&str]) -> bool {
    let answer = tokio::time::timeout(limit, command(program, args).status()).await;
    matches!(answer, Ok(Ok(status)) if status.success())
}

impl Runtime {
    /// What starts the machines this process of the daemon asks for: the launcher service for a
    /// service of a system install, and otherwise the runtime of its own account.
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    pub fn of_daemon() -> Result<Self> {
        // One that sees no files is a custodian of the installation. Its launcher is root.
        #[cfg(target_os = "freebsd")]
        if crate::outside::held().is_some() {
            return Ok(Self(Source::Service {
                socket: crate::service::launcher_socket(),
                account: rtk_ipc::ADMINISTRATORS,
            }));
        }
        match crate::service::Installation::for_service() {
            Ok(installation) if installation.is_service(rtk_ipc::current_user_id()) => {
                Self::service(&installation)
            }
            _ => Self::installed(),
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    fn service(installation: &crate::service::Installation) -> Result<Self> {
        Ok(Self(Source::Service {
            socket: crate::service::launcher_socket(),
            account: installation.launcher_uid()?,
        }))
    }
    /// Whether the machines come from the launcher service of a system install.
    #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
    pub fn is_service(&self) -> bool {
        matches!(self.0, Source::Service { .. })
    }
    /// On FreeBSD only a service that root installed can make a jail, for whichever account.
    #[cfg(target_os = "freebsd")]
    pub fn installed() -> Result<Self> {
        let installation = crate::service::Installation::for_service().map_err(|_| {
            Error::absent(
                "agent confinement needs a system install, whose launcher makes the jails: run `rtk install --system` as root",
            )
        })?;
        Self::service(&installation)
    }
    /// The runtime of this account, or what to install.
    #[cfg(not(target_os = "freebsd"))]
    pub fn installed() -> Result<Self> {
        let (places, absent): (&[&str], _) = if cfg!(target_os = "macos") {
            (
                &["/usr/local/bin/container", "/opt/homebrew/bin/container"],
                "agent confinement needs Apple's `container`: install it, then run `container system start`",
            )
        } else if cfg!(windows) {
            (
                &[r"C:\Program Files\WSL\wslc.exe"],
                "agent confinement needs WSL 2.9.3 or later: run `wsl --install` or `wsl --update`",
            )
        } else {
            (&[], "no virtual machine is used for agents on this system")
        };
        places
            .iter()
            .map(PathBuf::from)
            .find(|program| program.is_file())
            .map(Self::at)
            .ok_or_else(|| Error::absent(absent))
    }
    /// A program that takes the same arguments.
    pub fn at(program: impl Into<PathBuf>) -> Self {
        Self(Source::Program(program.into()))
    }
    /// The program itself, where this account runs one.
    #[cfg(any(target_os = "macos", windows))]
    pub(super) fn program(&self) -> Option<&Path> {
        match &self.0 {
            Source::Program(program) => Some(program),
            Source::Service { .. } => None,
        }
    }

    /// Start a machine that only observes itself, and say what it found.
    pub async fn probe(&self) -> SandboxSupport {
        let found = match self.start(None).await {
            Ok(mut machine) => {
                machine.terminate().await;
                None
            }
            Err(error) => Some(error.reason().unwrap_or("virtual machine").to_owned()),
        };
        SandboxSupport {
            // The system-call filter is part of the guest's construction.
            seccomp: found.is_none() && !cfg!(target_os = "freebsd"),
            complete_construction: found.is_none(),
            refusal: found.is_some().then_some(Outcome::CapabilityAbsent),
            failed_layer: found,
            ..Default::default()
        }
    }

    /// Start `request`'s program in a machine of its own. It waits there for its bootstrap.
    pub async fn launch(&self, request: SandboxRequest) -> Result<Machine> {
        request.validate_content()?;
        if !request.tools.is_empty() {
            // A program of this system does not run in the machine. The image brings its own.
            return Err(Error::malformed("tools for a virtual machine"));
        }
        self.start(Some(request)).await
    }

    /// Start a machine with `workspace` in it, and connect to its guest.
    pub(super) async fn begin(&self, workspace: Option<&Path>) -> Result<Begun> {
        #[cfg_attr(
            target_os = "linux",
            expect(
                clippy::infallible_destructuring_match,
                reason = "Linux has no launcher service"
            )
        )]
        let program = match &self.0 {
            Source::Program(program) => program,
            #[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
            Source::Service { socket, account } => {
                let stream = super::launcher::order(socket, *account, workspace).await?;
                let (output, input) = tokio::io::split(stream);
                return Ok(Begun {
                    input: Box::new(input),
                    output: Box::new(output),
                    held: Held::Service,
                });
            }
        };
        if !answers(program, &["image", "inspect", IMAGE]).await {
            return Err(Error::absent(
                "there is no image `localhost/ratatoskr-agent` with the agents' programs: build one as the operator guide says",
            ));
        }
        let mut unique = [0; 8];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut unique);
        let name = format!("rtk-agent-{:016x}", u64::from_be_bytes(unique));
        let mut command = command(program, &["run", "--rm", "--interactive", "--name", &name]);
        command.args(["--network", "none", "--cap-drop", "ALL", "--user", "0"]);
        command.args(["--tmpfs", "/tmp", "--entrypoint", GUEST]);
        if let Some(workspace) = workspace {
            command.arg("--volume").arg(volume(workspace)?);
        }
        let mut child = command
            .args([IMAGE, "sandbox", "guest"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| Error::absent("the program that runs virtual machines"))?;
        let (Some(input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Error::absent("virtual machine connection"));
        };
        Ok(Begun {
            input: Box::new(input),
            output: Box::new(output),
            held: Held::Command {
                program: program.clone(),
                name,
                child: Box::new(child),
            },
        })
    }

    async fn start(&self, request: Option<SandboxRequest>) -> Result<Machine> {
        let workspace = request.as_ref().and_then(|r| r.workspace.clone());
        let Begun {
            input,
            mut output,
            mut held,
        } = self.begin(workspace.as_deref()).await?;
        let (link, writer) = Link::new(input);
        let writer = AbortOnDropHandle::new(writer);
        let greeting = async {
            link.send(Frame::setup(&Plan {
                protocol: PROTOCOL,
                request,
            })?)
            .await?;
            link::read(&mut output).await?.read_setup::<Report>()
        };
        let report = match tokio::time::timeout(START, greeting).await {
            Ok(Ok(report)) => report,
            Ok(Err(_)) => {
                return refuse(&mut held, "the virtual machine did not start").await;
            }
            Err(_) => {
                return refuse(&mut held, "the virtual machine did not answer in time").await;
            }
        };
        let address = match (report.protocol, report.refusal, report.address) {
            (PROTOCOL, None, Some(address)) if address.ip().is_loopback() => address,
            (PROTOCOL, Some(refusal), _) => {
                // The image is the operator's, and its text goes into a status they read.
                let reason: String = refusal
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect();
                held.end().await;
                return Err(Error::Explained {
                    outcome: Outcome::CapabilityAbsent,
                    reason,
                });
            }
            _ => {
                return refuse(&mut held, "the image holds another version of rtkd").await;
            }
        };
        note!(
            Info,
            Step::CellReady,
            "an agent's virtual machine has no way out but its gate"
        );
        let (gate, inside) = tokio::io::duplex(64 * 1024);
        let attached = link.attach(GATE);
        let carrier = link.clone();
        tokio::spawn(async move { carrier.carry(attached, inside).await });
        let (opened, connections) = mpsc::channel(MAX_CONNECTIONS);
        let (ending, ended) = watch::channel(None);
        let receiver = tokio::spawn(receive(link, output, opened, ending));
        Ok(Machine {
            held,
            tasks: (writer, AbortOnDropHandle::new(receiver)),
            address,
            ended,
            gate: Some(gate),
            connections: Some(connections),
            evidence: SandboxEvidence { _private: () },
        })
    }
}

async fn refuse<T>(held: &mut Held, reason: &'static str) -> Result<T> {
    note!(
        Warn,
        Step::CellPrepare,
        "an agent's virtual machine was refused"
    );
    held.end().await;
    Err(Error::absent(reason))
}

/// `host:guest`, which both runtimes read. A path that would say something else in it is refused.
fn volume(workspace: &Path) -> Result<String> {
    let path = workspace
        .to_str()
        .ok_or_else(|| Error::malformed("agent workspace encoding"))?;
    // Windows returns the extended form of a path, which `wslc` does not read.
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let drive = usize::from(cfg!(windows)) * 2;
    if !workspace.is_absolute() || path.get(drive..).is_none_or(|rest| rest.contains(':')) {
        return Err(Error::malformed("agent workspace path"));
    }
    Ok(format!("{path}:{WORKSPACE}"))
}

/// Take the guest's frames until it ends or breaks the rules; either ends the machine's use.
async fn receive(
    link: Link,
    mut output: impl tokio::io::AsyncRead + Unpin,
    opened: mpsc::Sender<DuplexStream>,
    ending: watch::Sender<Option<Ended>>,
) {
    let mut last = GATE;
    while let Ok(frame) = link::read(&mut output).await {
        match frame.kind {
            Kind::Setup => {
                if let Ok(ended) = frame.read_setup::<Ended>() {
                    ending.send_replace(Some(ended));
                }
                return;
            }
            Kind::Open if frame.channel > last => {
                last = frame.channel;
                let (outside, inside) = tokio::io::duplex(64 * 1024);
                // The gate's own channel is one of them.
                if link.open_channels() > MAX_CONNECTIONS || opened.try_send(outside).is_err() {
                    let reset = Frame::new(Kind::Reset, last, Vec::new());
                    if link.send(reset).await.is_err() {
                        return;
                    }
                    continue;
                }
                let (attached, link) = (link.attach(last), link.clone());
                tokio::spawn(async move { link.carry(attached, inside).await });
            }
            _ => {
                if link.dispatch(frame).is_err() {
                    note!(
                        Warn,
                        Step::CellConfinement,
                        "an agent's virtual machine broke its protocol"
                    );
                    return;
                }
            }
        }
    }
}

/// A running machine. Dropping it closes the connection, which ends the guest and with it
/// the machine.
pub struct Machine {
    held: Held,
    /// The two ends of the connection to the guest, which ends without them.
    tasks: (AbortOnDropHandle<Result<()>>, AbortOnDropHandle<()>),
    address: SocketAddr,
    ended: watch::Receiver<Option<Ended>>,
    gate: Option<DuplexStream>,
    connections: Option<mpsc::Receiver<DuplexStream>>,
    evidence: SandboxEvidence,
}
impl Machine {
    /// Where the program reaches the gate, inside the machine.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn evidence(&self) -> &SandboxEvidence {
        &self.evidence
    }
    /// Let the program start, and take its input and output.
    pub async fn release(&mut self, bootstrap: &ToolBootstrap) -> Result<DuplexStream> {
        let mut gate = self
            .gate
            .take()
            .ok_or_else(|| Error::malformed("machine started twice"))?;
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        bootstrap.send(&mut *bytes)?;
        gate.write_all(&bytes).await?;
        Ok(gate)
    }
    /// The connections the program makes to the gate.
    pub fn connections(&mut self) -> Option<mpsc::Receiver<DuplexStream>> {
        self.connections.take()
    }
    /// How the program ended, once it has; an error when its machine went away instead.
    pub fn try_wait(&mut self) -> Result<Option<Ended>> {
        if let Some(ended) = *self.ended.borrow() {
            return Ok(Some(ended));
        }
        if self.ended.has_changed().is_err() {
            return Err(Error::refused(
                Outcome::Failed,
                "the virtual machine has ended",
            ));
        }
        Ok(None)
    }
    /// End the machine and everything in it.
    pub async fn terminate(&mut self) {
        self.held.end().await;
        self.tasks.0.abort();
        self.tasks.1.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_workspace_is_one_folder_and_nothing_else() {
        let folder = if cfg!(windows) { r"C:\work" } else { "/work" };
        assert_eq!(
            volume(Path::new(folder)).unwrap(),
            format!("{folder}:/workspace")
        );
        assert!(volume(Path::new(&format!("{folder}:/etc"))).is_err());
        assert!(volume(Path::new("work")).is_err());
    }
}
