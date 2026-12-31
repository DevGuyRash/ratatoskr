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
}

/// What the service asks.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Ask {
    /// Whether the starter is there.
    Pulse,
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

/// The starter of an installed service's operator, while one is connected.
pub struct Starter {
    listener: PeerListener,
    link: Mutex<Option<LocalStream>>,
    connected: tokio::sync::watch::Sender<bool>,
}

impl Starter {
    /// Listen at `socket` for the starter that `operator`'s account runs.
    pub async fn bind(socket: &Path, operator: u32) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            listener: PeerListener::bind_for(socket, &[operator]).await?,
            link: Mutex::new(None),
            connected: tokio::sync::watch::Sender::new(false),
        }))
    }

    pub(super) fn connected(&self) -> tokio::sync::watch::Receiver<bool> {
        self.connected.subscribe()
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
                    Ok((stream, _)) => {
                        if let Err(error) = self.greet(&context, stream).await {
                            tracing::warn!(%error, "an agent starter was not admitted");
                        }
                    }
                    Err(rtk_ipc::IpcError::PeerUidMismatch { .. } | rtk_ipc::IpcError::PeerCredentials(_)) => {}
                    Err(_) => tokio::time::sleep(AGAIN).await,
                },
                () = tokio::time::sleep(PULSE) => {
                    let _ = self.pulse().await;
                }
            }
        }
    }

    async fn greet(&self, context: &DispatchContext, mut stream: LocalStream) -> Result<()> {
        let credential = within(GREETING, async {
            Ok(rtk_ipc::read_secret_frame(&mut stream, MAX_CREDENTIAL).await?)
        })
        .await?;
        let owner = match std::str::from_utf8(&credential)
            .ok()
            .and_then(|value| context.tokens.verify_authorization(value).ok())
        {
            Some(token) => context.agents.is_owner(token).await,
            None => false,
        };
        // The pulse has no shorter limit here: a question that is given up closes the connection it
        // was asked on, and that ends the runs of the starter that is there.
        let refusal = if !owner {
            Some("only the operator's own credential may start agents")
        } else if self.pulse().await.is_ok() {
            Some("another agent starter is connected")
        } else {
            None
        };
        if let Some(reason) = refusal {
            within(GREETING, send(&mut stream, &Answer::Refused(reason.into()))).await?;
            return Err(Error::denied(reason));
        }
        within(GREETING, send(&mut stream, &Answer::Done)).await?;
        *self.link.lock().await = Some(stream);
        self.connected.send_replace(true);
        Ok(())
    }

    /// One question and its answer. A connection that fails in between is closed: the next answer
    /// on it could belong to another question.
    async fn ask(&self, ask: &Ask) -> Result<Answer> {
        let mut link = self.link.lock().await;
        let Some(mut stream) = link.take() else {
            self.connected.send_replace(false);
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "no agent starter runs in the operator's session",
            ));
        };
        let answer = within(ANSWER, async {
            send(&mut stream, ask).await?;
            receive(&mut stream).await
        })
        .await;
        match answer {
            Ok(answer) => {
                *link = Some(stream);
                Ok(answer)
            }
            Err(error) => {
                self.connected.send_replace(false);
                Err(error)
            }
        }
    }

    /// Whether a starter answers.
    pub(super) async fn pulse(&self) -> Result<()> {
        self.done(&Ask::Pulse).await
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
        self.done(&Ask::Stop(run)).await
    }
    pub(super) async fn discard(&self, run: ActivationId) -> Result<()> {
        self.done(&Ask::Discard(run)).await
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
    async fn done(&self, ask: &Ask) -> Result<()> {
        match self.ask(ask).await? {
            Answer::Done => Ok(()),
            _ => Err(Error::malformed("agent starter answer")),
        }
    }
}

// ---- The operator's end -----------------------------------------------------------------------

/// What the operator starts for one agent, in `agents.toml`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Program {
    command: ActivationCommand,
    workspace: PathBuf,
    /// As in a user install's `daemon.toml`: confined unless the operator says otherwise.
    #[serde(default = "crate::config::confined")]
    confined: bool,
    /// Variables of the starter's environment the command also gets, by name.
    #[serde(default)]
    pass_environment: Vec<String>,
}

/// The whole file: the installation's own agent, and the others by name or principal.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Programs {
    agent: Option<Program>,
    #[serde(default)]
    agents: BTreeMap<String, Program>,
}
impl Programs {
    fn load(path: &Path) -> std::result::Result<Self, String> {
        let shown = path.display();
        let bytes = crate::operator_files::read(path)
            .map_err(|error| format!("{shown} cannot be read: {error}"))?
            .ok_or_else(|| format!("{shown} does not exist; it says what a wake starts"))?;
        std::str::from_utf8(&bytes)
            .map_err(|error| error.to_string())
            .and_then(|text| toml::from_str(text).map_err(|error| error.message().to_owned()))
            .map_err(|error| format!("{shown}: {error}"))
    }
    fn of(mut self, agent: PrincipalId, name: Option<&str>) -> Option<Program> {
        match name {
            None => self.agent,
            Some(name) => self
                .agents
                .remove(&agent.to_string())
                .or_else(|| self.agents.remove(name)),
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
        })
    }
    fn record(&self, run: ActivationId) -> PathBuf {
        self.state.join("runs").join(run.to_bare_string())
    }

    /// Start `order`'s run. The error is for the operator.
    fn start(&self, order: Order) -> std::result::Result<Run, String> {
        let program = Programs::load(&self.programs)?
            .of(order.agent, order.name.as_deref())
            .ok_or_else(|| {
                let table = match order.name.as_deref() {
                    None => "[agent]".to_owned(),
                    Some("") => format!("[agents.\"{}\"]", order.agent),
                    Some(name) => format!("[agents.{name}]"),
                };
                format!("{} has no {table}", self.programs.display())
            })?;
        crate::config::check_agent_directory(&program.workspace)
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
            .any(|own| overlaps(&program.workspace, own))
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
            workspace: program.workspace,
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
    fn answer(&mut self, ask: Ask) -> Answer {
        match ask {
            Ask::Pulse => Answer::Done,
            Ask::Start(order) => {
                let id = order.run;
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
                let found = match self.held.get_mut(&id).map(Run::poll) {
                    Some(Ok(state)) => Ok(Found {
                        state,
                        recorded: true,
                    }),
                    Some(Err(error)) => Err(super::domain(error)),
                    None => Found::of(&self.place.record(id), None),
                };
                match found {
                    Ok(found) => Answer::State(found),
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

/// Serve one connection to the service until it ends. `credential` is the operator's.
pub async fn serve(mut stream: LocalStream, credential: &str, place: &Place) -> Result<()> {
    let greeted = within(GREETING * 2, async {
        write_frame(&mut stream, credential.as_bytes(), MAX_CREDENTIAL).await?;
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
/// service manager then starts the new one.
pub async fn run() -> Result<()> {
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
    let mut said = None;
    loop {
        let ended = connect(&mut held).await;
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
    let installation = Installation::for_service()?;
    if held.build != Some(installation.build()) {
        if installation.verify_self().is_err() {
            return Err(Error::refused(
                Outcome::CasConflict,
                "this is not the installed rtkd; start the installed one",
            ));
        }
        held.build = Some(installation.build());
    }
    let place = Place::of_session(&access)?;
    if held.lock.is_none() {
        held.lock = Some(claim(&place.state)?);
    }
    serve(stream, &access.authorization, &place).await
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
