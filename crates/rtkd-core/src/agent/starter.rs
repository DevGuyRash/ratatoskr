//! Waking an agent of a system install (PRD §11.7, §17.5): `rtkd agent-starter`.
//!
//! An installed service runs under its own account and can start nothing in a person's session,
//! which is what keeps its keys away from the agents there. So the operator runs this small
//! program in that session. It connects to the service, which tells it that an agent was woken
//! and gives it the briefing and the credential of that one run. What it starts for the agent is
//! in the operator's own `agents.toml`: the service names no program, argument or directory.
//!
//! Each end checks the other by the account the kernel names. The service also asks for the
//! operator's own credential, so that the token of a run or of a further agent opens nothing here.
//! Whoever has the operator's credential could already have one issued for every local agent. The
//! class a run got is this account's word alone, so the service keeps counting the run as
//! unconfined.
//!
//! Where the services have containers of their own, each agent has one too (PRD §17.5 "Containers",
//! X2), and this program is the first process there, as the container's root. The agent runs under the
//! operator's account, which can neither speak for the starter nor reach into it, and the container
//! holds no credential of the operator's: the kernel's word that root of another container asks is
//! enough. Before each run the starter looks at what the container really has
//! ([`crate::service::container::agent_apart`]) and starts nothing in one that has a network or a
//! volume of the services. A run it did start counts as confined (X2).
//!
//! The service asks and the starter answers, one frame each. When the connection ends the starter
//! ends its runs, as a keeper does when its daemon is gone. The record of a run
//! ([`rtk_adapters::activation`]) is with the starter, so an interrupted run is settled with the
//! next starter that connects.
use super::{Found, keeper, launch_environment, overlaps};
use crate::ops::DispatchContext;
use crate::service::{Access, Installation, Service, own_installer};
use crate::{Error, Result};
use rtk_adapters::activation::{ActivationCommand, Authorized, Recovered, Run, RunSettings};
use rtk_ipc::{LocalStream, MAX_FRAME_SIZE, PeerListener, read_frame, write_frame};
use rtk_types::{ActivationId, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// How long the other end may take for one frame of the greeting.
const GREETING: Duration = Duration::from_secs(5);
/// How long the starter may take for one answer. Starting a keeper is the longest of them.
const ANSWER: Duration = Duration::from_secs(30);
/// How often an idle connection is checked: a starter that went away says nothing.
const PULSE: Duration = Duration::from_secs(10);
/// How long either end waits after a connection that failed.
const AGAIN: Duration = Duration::from_secs(2);
const MAX_CREDENTIAL: usize = 4096;

/// The same where each agent has a container of its own.
#[cfg(target_os = "linux")]
const NO_CONTAINER: &str = "its container does not run: start one from `packaging/container/compose.yaml` (service `agent`; `rtkd agent-starter --agent NAME` is its command for a further agent)";

/// Why no wake starts an agent of a system install, for `rtk adapter status`.
pub(super) const ABSENT: &str = if cfg!(target_os = "linux") {
    "nothing starts it: run `systemctl --user enable --now rtkd-starter` as the account that operates this service"
} else if cfg!(target_os = "freebsd") {
    "it does not run: an administrator starts it with `service rtkd_starter start`"
} else {
    "nothing starts it: it runs while the account that operates this service is logged in"
};

/// One run for the starter. It names the agent and no program.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Order {
    pub run: ActivationId,
    pub agent: PrincipalId,
    /// What the operator calls it; `None` is the installation's own agent.
    pub name: Option<String>,
    pub authorized: Authorized,
    /// The run's own credential, as an `Authorization` value.
    pub credential: String,
    pub limit_ms: u64,
    pub excluded_cores: Vec<usize>,
    /// The volumes that a container of the agent's own must not have.
    pub kept_volumes: Vec<String>,
}

/// What the service asks.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Ask {
    /// Whether the starter is there.
    Pulse,
    /// No run data goes to the session for an administrator-listed agent.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    CheckAbsent(PrincipalId, Option<String>),
    Start(Box<Order>),
    Stop(ActivationId),
    State(ActivationId),
    /// Forget a settled run.
    Discard(ActivationId),
}

/// What the starter answers. The first answer of a connection is the service's.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Answer {
    Done,
    Refused(String),
    State(Found),
}

async fn send(stream: &mut LocalStream, value: &impl Serialize) -> Result<()> {
    let bytes = Zeroizing::new(
        serde_json::to_vec(value).map_err(|_| Error::malformed("agent starter frame"))?,
    );
    Ok(write_frame(stream, &bytes, MAX_FRAME_SIZE).await?)
}
async fn receive<T: serde::de::DeserializeOwned>(stream: &mut LocalStream) -> Result<T> {
    let bytes = Zeroizing::new(read_frame(stream, MAX_FRAME_SIZE).await?);
    serde_json::from_slice(&bytes).map_err(|_| Error::malformed("agent starter frame"))
}
async fn within<T>(limit: Duration, work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .map_err(|_| Error::refused(Outcome::TimedOut, "agent starter"))?
}

// ---- The service's end ------------------------------------------------------------------------

/// Whom a connected starter starts: one agent in the container that is its own, or, as `None`, every
/// agent in the operator's session.
type Whom = Option<PrincipalId>;
/// The connection to a starter. It is empty once a question on it went unanswered.
type Link = Arc<Mutex<Option<LocalStream>>>;

/// Only the same authenticated container connection can vouch for a previous run.
#[derive(Clone)]
pub(super) struct Container {
    reach: Reach,
    link: std::sync::Weak<Mutex<Option<LocalStream>>>,
}
impl Container {
    pub(super) fn current(&self) -> bool {
        self.reach
            .starter
            .links
            .borrow()
            .get(&self.reach.whom)
            .is_some_and(|link| self.link.ptr_eq(&Arc::downgrade(link)))
    }
}

/// The starters of an installed service's operator that are connected.
pub struct Starter {
    listener: PeerListener,
    /// Whether each agent has a container of its own.
    containers: bool,
    links: tokio::sync::watch::Sender<BTreeMap<Whom, Link>>,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    programs: Option<std::result::Result<Programs, String>>,
}

impl Starter {
    /// Listen at `socket` for the starter that `operator`'s account runs.
    pub async fn bind(socket: &Path, operator: u32) -> Result<Arc<Self>> {
        Self::listen_for(socket, operator, false).await
    }

    /// Listen at `socket` for the starters of `installation`'s agents.
    pub async fn of(installation: &Installation, socket: &Path) -> Result<Arc<Self>> {
        #[cfg(target_os = "linux")]
        if installation.in_container() {
            return Self::listen_for(socket, 0, true).await;
        }
        Self::bind(socket, installation.operator_uid()).await
    }

    async fn listen_for(socket: &Path, account: u32, containers: bool) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            listener: PeerListener::bind_for(socket, &[account]).await?,
            containers,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            programs: (!containers && socket == Service::Endpoint.starter_socket())
                .then(Programs::installed),
            links: tokio::sync::watch::Sender::default(),
        }))
    }

    /// Take starters in until the daemon stops. The one that is connected stays usable after
    /// that, because the runs in progress end through it.
    pub(super) async fn listen(
        self: Arc<Self>,
        context: Arc<DispatchContext>,
        stop: CancellationToken,
    ) {
        loop {
            tokio::select! {
                () = stop.cancelled() => return,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        if let Err(error) = self.greet(&context, stream, peer).await {
                            rtk_env::log::note!(Refused, rtk_env::log::Step::Agent, "an agent starter was not admitted", containers = self.containers, outcome = rtk_types::HasOutcome::outcome(&error), development_detail = rtk_env::log::causes(&error));
                        }
                    }
                    Err(error @ (rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_))) => {
                        rtk_env::log::note!(Refused, rtk_env::log::Step::Agent, "a program of another account wanted to start agents", containers = self.containers, outcome = rtk_types::HasOutcome::outcome(&error));
                    }
                    Err(error) => {
                        rtk_env::log::note!(Warn, rtk_env::log::Step::Agent, "agent starters cannot be taken in; tried again after the wait", containers = self.containers, wait = AGAIN, outcome = rtk_types::HasOutcome::outcome(&error));
                        tokio::time::sleep(AGAIN).await;
                    }
                },
                () = tokio::time::sleep(PULSE) => {
                    let connected: Vec<_> = self.links.borrow().keys().copied().collect();
                    for whom in connected {
                        if let Err(error) = self.pulse(whom).await {
                            rtk_env::log::note!(Warn, rtk_env::log::Step::Agent, "an agent starter does not answer any more; its runs end", containers = self.containers, outcome = rtk_types::HasOutcome::outcome(&error));
                        }
                    }
                }
            }
        }
    }

    async fn greet(
        &self,
        context: &DispatchContext,
        mut stream: LocalStream,
        peer: rtk_ipc::PeerCredentials,
    ) -> Result<()> {
        let greeting = within(GREETING, async {
            Ok(rtk_ipc::read_secret_frame(&mut stream, MAX_CREDENTIAL).await?)
        })
        .await?;
        let greeting = std::str::from_utf8(&greeting).unwrap_or_default();
        let admitted = if self.containers {
            contained(context, greeting, peer).await.map(Some)
        } else {
            match context.tokens.verify_authorization(greeting) {
                Ok(token) if context.agents.is_owner(token).await => Ok(None),
                _ => Err("only the operator's own credential may start agents"),
            }
        };
        // The pulse has no shorter limit here: a question that is given up closes the connection it
        // was asked on, and that ends the runs of the starter that is there.
        let admitted = match admitted {
            Ok(whom) if self.pulse(whom).await.is_ok() => Err("another agent starter is connected"),
            admitted => admitted,
        };
        let whom = match admitted {
            Ok(whom) => whom,
            Err(reason) => {
                within(GREETING, send(&mut stream, &Answer::Refused(reason.into()))).await?;
                return Err(Error::denied(reason));
            }
        };
        within(GREETING, send(&mut stream, &Answer::Done)).await?;
        let link = Arc::new(Mutex::new(Some(stream)));
        self.links.send_modify(|links| {
            links.insert(whom, link);
        });
        Ok(())
    }

    /// One question and its answer. A connection that fails in between is closed: the next answer
    /// on it could belong to another question.
    async fn ask(&self, whom: Whom, ask: &Ask) -> Result<Answer> {
        let absent = || {
            Error::refused(
                Outcome::TargetUnavailable,
                if self.containers {
                    "the agent's container does not run"
                } else {
                    "no agent starter runs in the operator's session"
                },
            )
        };
        let link = self.links.borrow().get(&whom).cloned().ok_or_else(absent)?;
        let mut held = link.lock().await;
        let mut stream = held.take().ok_or_else(absent)?;
        let answer = within(ANSWER, async {
            send(&mut stream, ask).await?;
            receive(&mut stream).await
        })
        .await;
        if answer.is_ok() {
            *held = Some(stream);
        } else {
            self.links.send_modify(|links| {
                if links
                    .get(&whom)
                    .is_some_and(|known| Arc::ptr_eq(known, &link))
                {
                    links.remove(&whom);
                }
            });
        }
        answer
    }

    /// Whether the starter answers.
    async fn pulse(&self, whom: Whom) -> Result<()> {
        done(self.ask(whom, &Ask::Pulse).await?)
    }
}

fn done(answer: Answer) -> Result<()> {
    match answer {
        Answer::Done => Ok(()),
        _ => Err(Error::malformed("agent starter answer")),
    }
}

/// The agent whose container `peer` is the root of. `greeting` names it as the operator calls it, or
/// is `null` for the installation's own.
async fn contained(
    context: &DispatchContext,
    greeting: &str,
    peer: rtk_ipc::PeerCredentials,
) -> std::result::Result<PrincipalId, &'static str> {
    #[cfg(target_os = "linux")]
    let apart = crate::service::container::hidden(&peer);
    #[cfg(not(target_os = "linux"))]
    let apart = {
        let _ = peer;
        false
    };
    if !apart {
        return Err("an agent is started only in a container of its own");
    }
    let unknown = "no agent here has the name its container was started with";
    let Ok(Some(name)) = serde_json::from_str::<Option<String>>(greeting) else {
        return context
            .endpoint()
            .map(|runtime| runtime.principal())
            .map_err(|_| unknown);
    };
    for (runtime, state_dir) in context.agents.bindings().await {
        if runtime.principal().to_string() == name
            || crate::api::agent_name(&state_dir).is_some_and(|known| known == name)
        {
            return Ok(runtime.principal());
        }
    }
    Err(unknown)
}

/// How one agent of the service is started: by the starter in its own container, or by the one in the
/// operator's session.
#[derive(Clone)]
pub struct Reach {
    starter: Arc<Starter>,
    whom: Whom,
    // Once a collision is reported, disconnecting the session cannot clear it.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    conflict: Arc<std::sync::atomic::AtomicBool>,
}
impl Reach {
    /// For the service itself, which has not said yet which agent it means.
    pub(super) fn any(starter: Arc<Starter>) -> Self {
        Self {
            starter,
            whom: None,
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            conflict: Default::default(),
        }
    }
    pub(super) fn of(&self, agent: PrincipalId) -> Self {
        Self {
            starter: self.starter.clone(),
            whom: self.starter.containers.then_some(agent),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            conflict: Default::default(),
        }
    }
    pub(super) fn starter(&self) -> Arc<Starter> {
        self.starter.clone()
    }
    /// Whether what this starts runs in a container that holds it.
    pub(super) fn contains(&self) -> bool {
        self.whom.is_some()
    }
    pub(super) fn container(&self) -> Option<Container> {
        self.whom?;
        Some(Container {
            reach: self.clone(),
            link: Arc::downgrade(self.starter.links.borrow().get(&self.whom)?),
        })
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(super) fn installed(&self) -> bool {
        self.starter.programs.is_some()
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(super) fn current(&self) -> bool {
        self.starter
            .programs
            .as_ref()
            .is_none_or(|held| held.is_ok() && *held == Programs::installed())
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(super) fn configure(
        &self,
        agent: PrincipalId,
        name: Option<&str>,
        config: &mut crate::config::AgentConfig,
    ) -> std::result::Result<bool, String> {
        let Some(programs) = &self.starter.programs else {
            return Ok(false);
        };
        let programs = programs.as_ref().map_err(Clone::clone)?;
        let Some(program) = programs.of(agent, name) else {
            return Ok(false);
        };
        if !program.confined
            || !config.confined
            || !program.pass_environment.is_empty()
            || !config.pass_environment.is_empty()
            || config.terminal.is_some()
            || config.file_drop.is_some()
            || config.workspace.is_some()
            // Everywhere a path of the system it runs in, which is not always this one.
            || !program.command.program().starts_with('/')
        {
            return Err("an administrator-listed agent needs an absolute command, confinement and only the listed workspace; no terminal, file drop or inherited variables".into());
        }
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        program
            .workspace
            .as_deref()
            .ok_or_else(|| Error::malformed("agent workspace"))
            .and_then(|workspace| Service::Endpoint.check_agent_workspace(workspace))
            .map_err(|_| "the administrator must give this agent a separate private workspace owned by the endpoint service".to_owned())?;
        #[cfg(any(target_os = "macos", windows))]
        if program.workspace.is_some() {
            return Err("an administrator-listed agent runs in a virtual machine that sees no folder of this computer; leave its workspace out".into());
        }
        config.command = Some(program.command.clone());
        config.workspace.clone_from(&program.workspace);
        Ok(true)
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(super) async fn check_absent(
        &self,
        principal: PrincipalId,
        name: Option<String>,
    ) -> std::result::Result<(), String> {
        use std::sync::atomic::Ordering;
        if self.is_connected() {
            let answer = self.ask(&Ask::CheckAbsent(principal, name)).await;
            let collision = !matches!(answer, Ok(Answer::Done));
            let before = self.conflict.swap(collision, Ordering::AcqRel);
            if before != collision {
                rtk_env::log::note!(
                    Change,
                    rtk_env::log::Step::Agent,
                    "the operator list blocks the installed agent",
                    from = before,
                    to = collision,
                    principal
                );
            }
            if let Ok(Answer::Refused(reason)) = answer {
                return Err(reason);
            }
        }
        if self.conflict.load(Ordering::Acquire) {
            return Err("check the operator's agents.toml and reconnect the starter".into());
        }
        Ok(())
    }

    /// Why nothing starts the agent while no starter is connected.
    pub(super) fn absent(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if self.contains() {
            return NO_CONTAINER;
        }
        ABSENT
    }
    pub(super) fn is_connected(&self) -> bool {
        self.starter.links.borrow().contains_key(&self.whom)
    }
    pub(super) async fn connected(&self) {
        let _ = self
            .starter
            .links
            .subscribe()
            .wait_for(|links| links.contains_key(&self.whom))
            .await;
    }
    async fn ask(&self, ask: &Ask) -> Result<Answer> {
        self.starter.ask(self.whom, ask).await
    }
    pub(super) async fn pulse(&self) -> Result<()> {
        self.starter.pulse(self.whom).await
    }
    /// Start a run. `Err` in the answer is why the starter did not; its record then says whether
    /// anything can have run.
    pub(super) async fn start(&self, order: Box<Order>) -> Result<std::result::Result<(), String>> {
        match self.ask(&Ask::Start(order)).await? {
            Answer::Done => Ok(Ok(())),
            Answer::Refused(reason) => Ok(Err(reason)),
            Answer::State(_) => Err(Error::malformed("agent starter answer")),
        }
    }
    pub(super) async fn stop(&self, run: ActivationId) -> Result<()> {
        done(self.ask(&Ask::Stop(run)).await?)
    }
    pub(super) async fn discard(&self, run: ActivationId) -> Result<()> {
        done(self.ask(&Ask::Discard(run)).await?)
    }
    pub(super) async fn find(&self, run: ActivationId) -> Result<Found> {
        match self.ask(&Ask::State(run)).await? {
            Answer::State(found) => Ok(found),
            Answer::Refused(reason) => Err(Error::Explained {
                outcome: Outcome::Failed,
                reason,
            }),
            Answer::Done => Err(Error::malformed("agent starter answer")),
        }
    }
}

/// The workspaces of the administrator's list. The endpoint itself reports a list that cannot be read.
#[cfg(target_os = "freebsd")]
pub(crate) fn listed_workspaces() -> std::collections::BTreeSet<PathBuf> {
    Programs::installed().unwrap_or_default().workspaces()
}

// ---- The operator's end -----------------------------------------------------------------------

/// What the operator starts for one agent, in `agents.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    command: ActivationCommand,
    /// Only an agent that the installation itself starts in a virtual machine has none.
    workspace: Option<PathBuf>,
    /// As in a user install's `daemon.toml`: confined unless the operator says otherwise.
    #[serde(default = "crate::config::confined")]
    confined: bool,
    /// Variables of the starter's environment the command also gets, by name.
    #[serde(default)]
    pass_environment: Vec<String>,
}

/// The whole file: the installation's own agent, and the others by name or principal.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Programs {
    agent: Option<Program>,
    #[serde(default)]
    agents: BTreeMap<String, Program>,
}
impl Programs {
    fn read(path: &Path) -> std::result::Result<Option<Self>, String> {
        let shown = path.display();
        crate::operator_files::read(path)
            .map_err(|error| format!("{shown} cannot be read: {error}"))?
            .map(|bytes| Self::parse(&bytes).map_err(|error| format!("{shown}: {error}")))
            .transpose()
    }
    /// Every workspace this list names.
    #[cfg(any(target_os = "freebsd", test))]
    fn workspaces(&self) -> std::collections::BTreeSet<PathBuf> {
        self.agent
            .iter()
            .chain(self.agents.values())
            .filter_map(|program| program.workspace.clone())
            .collect()
    }
    fn load(path: &Path) -> std::result::Result<Self, String> {
        let shown = path.display();
        Self::read(path)?
            .ok_or_else(|| format!("{shown} does not exist; it says what a wake starts"))
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    fn installed() -> std::result::Result<Self, String> {
        Service::Endpoint
            .agent_programs()
            .map_err(|_| {
                format!(
                    "agents-endpoint.toml must be a readable file controlled by {} alone",
                    if cfg!(windows) {
                        "the administrators"
                    } else {
                        "root"
                    }
                )
            })?
            .map(|bytes| Self::parse(&bytes).map_err(|_| "invalid agents-endpoint.toml".to_owned()))
            .unwrap_or_else(|| Ok(Self::default()))
    }
    fn parse(bytes: &[u8]) -> std::result::Result<Self, String> {
        std::str::from_utf8(bytes)
            .map_err(|error| error.to_string())
            .and_then(|text| toml::from_str(text).map_err(|error| error.message().to_owned()))
    }
    fn of(&self, agent: PrincipalId, name: Option<&str>) -> Option<&Program> {
        match name {
            None => self.agent.as_ref(),
            Some(name) => self
                .agents
                .get(&agent.to_string())
                .or_else(|| self.agents.get(name)),
        }
    }
}

/// Where a starter finds what it needs.
#[derive(Clone, Debug)]
pub struct Place {
    /// The operator's `agents.toml`.
    pub programs: PathBuf,
    /// The starter's own directory, for the records of its runs.
    pub state: PathBuf,
    /// The `rtkd` whose keeper runs each agent.
    pub executable: PathBuf,
    /// The service's local API, for the agents, and the account that serves it.
    pub api: PathBuf,
    pub service: u32,
    /// Whether this is a container that one agent has for itself.
    pub container: bool,
}
impl Place {
    /// The places of the account this process runs under, for the installed `service`.
    fn of_session(service: &Access) -> Result<Self> {
        let own = |variable: &str| {
            std::env::var_os(variable)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let base = |variable: &str, beneath: &str| {
            own(variable)
                .or_else(|| Some(own("HOME")?.join(beneath)))
                .ok_or_else(|| Error::absent("the agent starter needs its account's folders"))
        };
        let (configuration, state) = if cfg!(windows) {
            ("APPDATA", "LOCALAPPDATA")
        } else {
            ("XDG_CONFIG_HOME", "XDG_STATE_HOME")
        };
        Ok(Self {
            programs: base(configuration, ".config")?.join("ratatoskr/agents.toml"),
            state: base(state, ".local/state")?.join("ratatoskr-starter"),
            executable: crate::process::program()?,
            api: service.socket.clone(),
            service: service.server_uid,
            container: false,
        })
    }
    /// The places in a container of the agent's own.
    #[cfg(target_os = "linux")]
    fn of_container(service: u32) -> Result<Self> {
        Ok(Self {
            programs: "/etc/ratatoskr/agents.toml".into(),
            state: crate::service::container::AGENT_RUNS.into(),
            executable: crate::process::program()?,
            api: Service::Endpoint.api_socket(),
            service,
            container: true,
        })
    }
    fn record(&self, run: ActivationId) -> PathBuf {
        self.state.join("runs").join(run.to_bare_string())
    }

    /// Start `order`'s run. The error is for the operator.
    fn start(&self, order: Order) -> std::result::Result<Run, String> {
        let program = Programs::load(&self.programs)?
            .of(order.agent, order.name.as_deref())
            .cloned()
            .ok_or_else(|| {
                let table = match order.name.as_deref() {
                    None => "[agent]".to_owned(),
                    Some("") => format!("[agents.\"{}\"]", order.agent),
                    Some(name) => format!("[agents.{name}]"),
                };
                format!("{} has no {table}", self.programs.display())
            })?;
        let Some(workspace) = program.workspace else {
            return Err(format!("{}: missing workspace", self.programs.display()));
        };
        #[cfg(target_os = "linux")]
        if self.container {
            use crate::service::container::{WORKSPACE, agent_apart};
            if !program.confined || workspace != Path::new(WORKSPACE) {
                return Err(format!(
                    "{}: in a container of its own an agent is always confined and works in {WORKSPACE}",
                    self.programs.display()
                ));
            }
            agent_apart(&order.kept_volumes)
                .map_err(|error| error.context().unwrap_or("this container").to_owned())?;
        }
        crate::config::check_agent_directory(&workspace)
            .and_then(|()| crate::config::check_pass_environment(&program.pass_environment))
            .map_err(|error| format!("{}: {error}", self.programs.display()))?;
        // From in there a confined agent could write what the next wake starts, unconfined. The
        // file itself counts too: it may be a link to somewhere else.
        if program.confined
            && [
                Some(self.state.as_path()),
                self.programs.parent(),
                Some(self.programs.as_path()),
            ]
            .into_iter()
            .flatten()
            .any(|own| overlaps(&workspace, own))
        {
            return Err("its workspace holds the starter's own files".into());
        }
        let mut environment =
            launch_environment(&program.pass_environment, &self.api, &order.credential)
                .map_err(|error| error.to_string())?;
        environment
            .0
            .push(("RTK_SERVER_UID".into(), self.service.to_string()));
        let settings = RunSettings {
            command: program.command,
            workspace: Some(workspace),
            confined: program.confined,
            limit_ms: order.limit_ms,
            environment,
            excluded_cores: order.excluded_cores,
        };
        order
            .authorized
            .with(settings, self.record(order.run))
            .launch(keeper(&self.executable))
            .map_err(|error| format!("its keeper could not start: {error}"))
    }
}

/// The runs of one connection.
struct Runs<'a> {
    place: &'a Place,
    held: BTreeMap<ActivationId, Run>,
}
impl Runs<'_> {
    /// Nothing an agent started outlives its run where the container is its confinement. `false`
    /// while a run is still going.
    fn end_agent(&mut self) -> bool {
        if !self.place.container {
            return true;
        }
        if self
            .held
            .values_mut()
            .any(|run| matches!(run.poll(), Ok(Recovered::Ending)))
        {
            return false;
        }
        #[cfg(target_os = "linux")]
        crate::service::container::end_agent();
        true
    }
    fn answer(&mut self, ask: Ask) -> Answer {
        match ask {
            Ask::Pulse => Answer::Done,
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd", windows))]
            Ask::CheckAbsent(agent, name) => {
                match Programs::read(&self.place.programs) {
                    Ok(Some(programs)) if programs.of(agent, name.as_deref()).is_some() =>
                        Answer::Refused("listed in both agents-endpoint.toml and the operator's agents.toml; remove one entry".into()),
                    Ok(_) => Answer::Done,
                    Err(_) => Answer::Refused("cannot check the operator's agents.toml".into()),
                }
            }
            Ask::Start(order) => {
                let id = order.run;
                if !self.end_agent() {
                    return Answer::Refused("an earlier run of this agent has not ended".into());
                }
                match self.place.start(*order) {
                    Ok(run) => {
                        self.held.insert(id, run);
                        Answer::Done
                    }
                    Err(reason) => Answer::Refused(reason),
                }
            }
            Ask::Stop(run) => {
                if let Some(run) = self.held.get_mut(&run) {
                    run.stop();
                }
                Answer::Done
            }
            Ask::State(id) => {
                // While its keeper lives, also one that has not taken its lock yet, it has the run.
                let found =
                    match self.held.get_mut(&id).map(Run::poll) {
                        Some(Ok(state)) => Ok(Found {
                            state,
                            recorded: true,
                            confined: self.held.get(&id).and_then(Run::class).is_some_and(
                                |class| class.enforcement == rtk_types::EnforcementClass::X2,
                            ),
                        }),
                        Some(Err(error)) => Err(super::domain(error)),
                        None => Found::of(&self.place.record(id), None),
                    };
                match found {
                    Ok(found) => {
                        if found.state != Recovered::Ending {
                            self.end_agent();
                        }
                        Answer::State(found)
                    }
                    Err(error) => {
                        Answer::Refused(format!("the record of a run cannot be read: {error}"))
                    }
                }
            }
            Ask::Discard(run) => {
                self.held.remove(&run);
                super::discard(&self.place.record(run));
                Answer::Done
            }
        }
    }
}

/// Serve one connection to the service until it ends. `greeting` is the operator's credential, or
/// from a container of the agent's own the agent's name as JSON.
pub async fn serve(mut stream: LocalStream, greeting: &str, place: &Place) -> Result<()> {
    let greeted = within(GREETING * 2, async {
        write_frame(&mut stream, greeting.as_bytes(), MAX_CREDENTIAL).await?;
        receive::<Answer>(&mut stream).await
    })
    .await?;
    if let Answer::Refused(reason) = greeted {
        return Err(Error::Explained {
            outcome: Outcome::PolicyDenied,
            reason,
        });
    }
    let mut runs = Runs {
        place,
        held: BTreeMap::new(),
    };
    let ended = answer_all(&mut stream, &mut runs).await;
    // Whoever answers for these runs next finds them over. A keeper needs a few seconds at most.
    drop(stream);
    runs.held.values_mut().for_each(Run::stop);
    let deadline = tokio::time::Instant::now() + super::STOP;
    while runs
        .held
        .values_mut()
        .any(|run| matches!(run.poll(), Ok(Recovered::Ending)))
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(super::POLL).await;
    }
    runs.end_agent();
    ended
}

async fn answer_all(stream: &mut LocalStream, runs: &mut Runs<'_>) -> Result<()> {
    loop {
        let ask = match receive::<Ask>(stream).await {
            Err(Error::Ipc(_)) => return Ok(()),
            ask => ask?,
        };
        // Nothing else runs in this process, so an answer may block it.
        let answer = runs.answer(ask);
        send(stream, &answer).await?;
    }
}

/// The process entry: stay connected to the installed endpoint service. It ends when the
/// installation is gone, and with an error when an upgrade replaced this executable; the user's
/// service manager then starts the new one. `agent` is the one whose container this is the first
/// process of; the installation's own needs no name.
pub async fn run(agent: Option<String>) -> Result<()> {
    #[cfg(target_os = "linux")]
    if Installation::whole().is_ok_and(|installation| installation.in_container()) {
        return run_in_container(agent).await;
    }
    if agent.is_some() {
        return Err(Error::denied(
            "only an agent that has a container of its own is named here: agents.toml has every agent of this account",
        ));
    }
    #[cfg(unix)]
    let administrator = nix::unistd::geteuid().is_root();
    #[cfg(windows)]
    let administrator = rtk_ipc::current_user_id() == rtk_ipc::ADMINISTRATORS;
    if administrator {
        return Err(Error::denied(
            "agents are started by the account that operates the service, never by an administrator",
        ));
    }
    // launchd starts it for everybody who logs in.
    #[cfg(target_os = "macos")]
    if Installation::load()
        .is_ok_and(|installation| installation.operator_uid() != rtk_ipc::current_user_id())
    {
        return Ok(());
    }
    let mut held = Held::default();
    stay_connected(async || connect(&mut held).await).await
}

/// The first process of an agent's container. It ends when the runtime stops the container, and
/// everything in it ends with it.
#[cfg(target_os = "linux")]
async fn run_in_container(agent: Option<String>) -> Result<()> {
    if !nix::unistd::geteuid().is_root() || std::process::id() != 1 {
        return Err(Error::denied(
            "an agent has a container of its own, whose first process is this one, as root",
        ));
    }
    let greeting =
        serde_json::to_string(&agent).map_err(|_| Error::malformed("the agent's name"))?;
    let mut stopped = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut held = Held::default();
    tokio::select! {
        ended = stay_connected(async || connect_from_container(&mut held, &greeting).await) => ended,
        _ = stopped.recv() => Ok(()),
    }
}

async fn stay_connected(mut connect: impl AsyncFnMut() -> Result<()>) -> Result<()> {
    let mut said = None;
    loop {
        let ended = connect().await;
        if own_installer().is_none() {
            return Ok(());
        }
        match ended {
            Err(
                error @ Error::Refused {
                    outcome: Outcome::CasConflict,
                    ..
                },
            ) => return Err(error),
            // The same obstacle is said once, not every two seconds.
            Err(error) if said.as_ref() != Some(&error.to_string()) => {
                eprintln!("rtkd: agents are not started now: {error}");
                said = Some(error.to_string());
            }
            Err(_) => {}
            Ok(()) => said = None,
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// What this process keeps from one connection to the next.
#[derive(Default)]
struct Held {
    /// See [`claim`].
    lock: Option<std::fs::File>,
    /// The installed build this process was found to be. Reading a whole executable can take
    /// longer than the service waits for a greeting; the next connection then finds it here.
    build: Option<[u8; 32]>,
}

async fn connect(held: &mut Held) -> Result<()> {
    let access = Access::load(Service::Endpoint)?;
    let stream = rtk_ipc::connect_stream(Service::Endpoint.starter_socket()).await?;
    if rtk_ipc::peer_credentials(&stream)?.uid != access.server_uid {
        return Err(Error::denied("another account answers for the service"));
    }
    let place = Place::of_session(&access)?;
    held.prepare(&Installation::whole()?, &place)?;
    serve(stream, &access.authorization, &place).await
}

#[cfg(target_os = "linux")]
async fn connect_from_container(held: &mut Held, greeting: &str) -> Result<()> {
    let installation = Installation::whole()?;
    let service = installation.service_uid(Service::Endpoint)?;
    let stream = rtk_ipc::connect_stream(Service::Endpoint.starter_socket()).await?;
    let peer = rtk_ipc::peer_credentials(&stream)?;
    if peer.uid != service || !crate::service::container::hidden(&peer) {
        return Err(Error::denied(
            "the service does not run under its own account in another container",
        ));
    }
    let place = Place::of_container(service)?;
    held.prepare(&installation, &place)?;
    serve(stream, greeting, &place).await
}

impl Held {
    /// Be the installed build, and the only starter that uses `place`.
    fn prepare(&mut self, installation: &Installation, place: &Place) -> Result<()> {
        if self.build != Some(installation.build()) {
            if installation.verify_self().is_err() {
                return Err(Error::refused(
                    Outcome::CasConflict,
                    "this is not the installed rtkd; start the installed one",
                ));
            }
            self.build = Some(installation.build());
        }
        if self.lock.is_none() {
            self.lock = Some(claim(&place.state)?);
        }
        Ok(())
    }
}

/// One starter for each account: another could still be starting a run this one is asked about.
fn claim(state: &Path) -> Result<std::fs::File> {
    rtk_ipc::ensure_secure_socket_dir(state)?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join("lock"))?;
    lock.try_lock()
        .map_err(|_| Error::refused(Outcome::Overloaded, "another agent starter is running"))?;
    Ok(lock)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a FreeBSD service's jail shows beside the service's own directories.
    #[test]
    fn a_list_names_each_workspace_once() {
        let list = Programs::parse(
            b"[agent]\ncommand = [\"/bin/a\"]\nworkspace = \"/srv/agents/own\"\n\
              [agents.bob]\ncommand = [\"/bin/b\"]\nworkspace = \"/srv/agents/bob\"\n\
              [agents.ann]\ncommand = [\"/bin/c\"]\nworkspace = \"/srv/agents/bob\"\n\
              [agents.eve]\ncommand = [\"/bin/d\"]\n",
        )
        .unwrap();
        assert_eq!(
            list.workspaces(),
            ["/srv/agents/bob", "/srv/agents/own"]
                .map(PathBuf::from)
                .into()
        );
        assert!(Programs::default().workspaces().is_empty());
    }
}
