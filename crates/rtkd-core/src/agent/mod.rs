//! Waking local agents (PRD §11.5–11.7, §17.1): the daemon's side of the member adapters.
//!
//! Each configured agent has one task that waits for its wakes. With tier D it starts the
//! operator's command for them, one run at a time, under one bound for the whole daemon. With a
//! file drop it keeps the agent's directory in step with its inbox. Tier B needs no task: the
//! harness asks through `inbox.hook`. Tier C runs a harness in a [`terminal`] of the daemon's own,
//! only where a signed release record lists it as it is installed (§25 E2). Without one it is
//! `capability-absent`, and the agent falls back to tier D or E.
//!
//! The SDK decides what is due and what a run's end means for its wakes. The keeper process
//! owns the agent. This module connects the two and settles what an earlier daemon left. On a
//! system install an administrator can name confined programs. Other agents use the [`starter`].
pub(crate) mod briefing;
mod file_drop;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod installed;
pub mod keeper;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub mod starter;
#[cfg(unix)]
mod terminal;

use crate::api::RunBinding;
use crate::config::AgentConfig;
use crate::endpoint::EndpointRuntime;
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::activation::{
    Activation, Authorized, Environment, Recovered, Run, RunClass, RunEnd, RunSettings, recover,
};
use rtk_adapters::briefing::{Occasion, RUN_LIMIT};
use rtk_api::dto;
use rtk_env::log::{Step, note};
use rtk_sdk::{ActivationEnd, WokenMessage};
use rtk_types::{
    ActivationId, CustodianClass, EnforcementClass, HasOutcome, Outcome, PrincipalId, ReachClass,
    WakeTier,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// How often an agent's inbox is looked at without a change being signalled: a retry that has
/// become due signals nothing.
const TICK: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);
/// The longest wait after faults of the daemon's own.
const MAX_REST: Duration = Duration::from_secs(300);
/// How long a stopping daemon waits for a run to end. The keeper ends the agent within its own
/// grace period; a run that is not settled by then is settled by the next daemon.
const STOP: Duration = Duration::from_secs(15);
/// The wakes one run takes at most. The rest are due again when it ends.
const MAX_WAKES: usize = 64;

/// What each configured agent's adapter is doing, for `adapter.status`.
#[derive(Default)]
pub struct Adapters {
    views: Mutex<BTreeMap<PrincipalId, dto::AdapterView>>,
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    installed: installed::Installed,
}

impl Adapters {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) async fn confines(&self, runtime: &EndpointRuntime) -> bool {
        self.installed.confines(runtime).await
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) fn outside(&self, principal: PrincipalId) {
        self.installed.outside(principal);
    }
    fn update(&self, principal: PrincipalId, change: impl FnOnce(&mut dto::AdapterView)) {
        let mut agents = self.views.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(view) = agents.get_mut(&principal) {
            change(view);
        }
    }

    /// Show the operator how the agent's latest run ended.
    fn ended(
        &self,
        principal: PrincipalId,
        run: ActivationId,
        wakes: usize,
        ended_at: rtk_types::Timestamp,
        (outcome, detail): (Option<Outcome>, String),
    ) {
        self.update(principal, |view| {
            if let Some(activation) = &mut view.activation {
                activation.last = Some(dto::ActivationRunView {
                    run,
                    wakes: u32::try_from(wakes).unwrap_or(u32::MAX),
                    ended_at,
                    outcome,
                    detail,
                });
            }
        });
    }

    /// A run was refused something that its controller decides. What the agent prints is kept
    /// nowhere, so the controller learns it here.
    pub(crate) fn needs_controller(&self, principal: PrincipalId, reason: &str) {
        note!(
            Warn,
            Step::Agent,
            "an activated agent needs its controller",
            agent = principal
        );
        self.update(principal, |view| {
            if let Some(activation) = &mut view.activation {
                activation.needs_controller = Some(reason.to_owned());
            }
        });
    }
    fn set(&self, view: dto::AdapterView) {
        self.views
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(view.principal, view);
    }
    /// The view of `principal`, or of an agent nothing is configured for.
    pub(crate) fn view(&self, principal: PrincipalId) -> dto::AdapterView {
        self.views
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&principal)
            .cloned()
            .unwrap_or_else(|| unconfigured(principal))
    }
}

/// An agent without an adapter reaches its messages with `rtk` alone: tier E, X0 (§17.1).
fn unconfigured(principal: PrincipalId) -> dto::AdapterView {
    dto::AdapterView {
        principal,
        wake_tier: WakeTier::E,
        enforcement: EnforcementClass::X0,
        custodian: CustodianClass::Sc3,
        reach: ReachClass::R3,
        wake: rtk_types::WakeLevel::Urgent,
        unavailable: None,
        activation: None,
        file_drop: None,
    }
}

/// Where a daemon's agents run.
#[derive(Clone)]
pub enum Host {
    /// Under the daemon's own account, started by it.
    Here,
    /// In the operator's session, or each in a container of its own, started there for the installed
    /// service (§17.5).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Session(starter::Reach),
}

/// A run's record: its state, and whether there is a record at all.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Found {
    state: Recovered,
    recorded: bool,
    #[serde(default)]
    confined: bool,
}
impl Found {
    fn of(directory: &Path, endpoint: Option<&rtk_sdk::Endpoint>) -> Result<Self> {
        let state = if let Some(endpoint) = endpoint
            && let Some(sink) = endpoint.decision_trace()
        {
            rtk_adapters::activation::recover_traced(directory, sink.as_ref(), endpoint.now())
        } else {
            recover(directory)
        }
        .map_err(domain)?;
        Ok(Self {
            state,
            recorded: directory.exists(),
            confined: false,
        })
    }
}

impl Host {
    /// Where `starter` lets the agents of an installed service be started.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub fn session(starter: Arc<starter::Starter>) -> Self {
        Self::Session(starter::Reach::any(starter))
    }
    /// The same place for one of its agents.
    fn of(&self, agent: PrincipalId) -> Self {
        match self {
            Self::Here => {
                let _ = agent;
                Self::Here
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session(reach) => Self::Session(reach.of(agent)),
        }
    }
    fn is_here(&self) -> bool {
        matches!(self, Self::Here)
    }
    /// What became of `run`, whose launcher may be gone.
    async fn find(
        &self,
        state_dir: &Path,
        run: ActivationId,
        endpoint: &rtk_sdk::Endpoint,
    ) -> Result<Found> {
        match self {
            Self::Here => Found::of(&directory(state_dir, run), Some(endpoint)),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session(reach) => reach.find(run).await,
        }
    }
    /// Wait until something can start agents again.
    async fn connected(&self) {
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Self::Session(reach) = self {
            reach.connected().await;
        }
    }
    /// Forget a settled run.
    async fn discard(&self, state_dir: &Path, run: ActivationId) {
        match self {
            Self::Here => discard(&directory(state_dir, run)),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session(reach) => {
                if let Err(error) = reach.discard(run).await {
                    note!(
                        Warn,
                        Step::Agent,
                        "an agent run's record was not removed",
                        outcome = error.outcome()
                    );
                }
            }
        }
    }
}

/// One local agent and how the operator set it up.
#[derive(Clone)]
struct Agent {
    runtime: Arc<EndpointRuntime>,
    state_dir: PathBuf,
    config: AgentConfig,
    host: Host,
    /// Retained for list checks even when the installation supplies its own keeper.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    installation: Option<starter::Reach>,
    /// What its user calls it; `None` is the installation's own agent.
    #[cfg_attr(
        not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        )),
        allow(dead_code)
    )]
    name: Option<String>,
}
impl Agent {
    /// Show whether something can start the agent now, and say so.
    fn startable(&self, adapters: &Adapters) -> bool {
        match &self.host {
            Host::Here => {
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                if self.installation.is_some() {
                    adapters.update(self.runtime.principal(), |view| {
                        view.wake_tier = WakeTier::D;
                        view.unavailable = no_tier_c(&self.config);
                    });
                }
                true
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Host::Session(reach) => {
                let connected = reach.is_connected();
                adapters.update(self.runtime.principal(), |view| {
                    (view.wake_tier, view.unavailable) = if connected {
                        (WakeTier::D, no_tier_c(&self.config))
                    } else {
                        let absent = refusal(&self.config, reach.absent().to_owned());
                        (WakeTier::E, Some(absent))
                    };
                });
                connected
            }
        }
    }
    /// Wait until something can start the agent; `false` when the daemon stops first.
    async fn until_startable(&self, adapters: &Adapters, stop: &CancellationToken) -> bool {
        loop {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            if self.installation.is_some()
                && let Err(reason) = self.check_list().await
            {
                let principal = self.runtime.principal();
                adapters.installed.forget(principal);
                adapters.update(principal, |view| {
                    if view.wake_tier != WakeTier::E {
                        note!(
                            Refused,
                            Step::Agent,
                            "the installed agent list or workspace is no longer usable",
                            principal
                        );
                    }
                    view.wake_tier = WakeTier::E;
                    view.unavailable = Some(refusal(&self.config, reason));
                });
                tokio::select! {
                    () = stop.cancelled() => return false,
                    () = tokio::time::sleep(TICK) => continue,
                }
            }
            if self.startable(adapters) {
                return true;
            }
            tokio::select! {
                () = stop.cancelled() => return false,
                () = self.host.connected() => {}
            }
        }
    }
}

/// The tasks of every configured agent.
pub struct AgentWorker {
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl AgentWorker {
    /// Start the adapters of `context`'s agents as its active configuration has them.
    pub async fn start(context: Arc<DispatchContext>, host: Host) -> Result<Self> {
        let config = context.config.active()?;
        let mut worker = Self {
            stop: CancellationToken::new(),
            tasks: JoinSet::new(),
        };
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        if let Host::Session(reach) = &host {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            context
                .lifecycle
                .adapters
                .installed
                .watch(&context, worker.stop.clone());
            let listening = reach.starter().listen(context.clone(), worker.stop.clone());
            worker.tasks.spawn(listening);
        }
        let slots = Arc::new(Semaphore::new(config.activation_concurrency()));
        let mut local = vec![(
            context.endpoint()?,
            context.state_dir.clone(),
            config.agent().cloned(),
            None,
        )];
        let mut configured = config.agents().clone();
        for (runtime, state_dir) in context.agents.bindings().await {
            let name = crate::api::agent_name(&state_dir);
            let agent = configured
                .remove(&runtime.principal().to_string())
                .or_else(|| configured.remove(name.as_deref()?));
            local.push((runtime, state_dir, agent, Some(name.unwrap_or_default())));
        }
        for agent in configured.keys() {
            note!(
                Warn,
                Step::Agent,
                "an agent is configured that does not exist here",
                agent = agent.parse::<PrincipalId>().ok(),
                development_detail = agent.clone()
            );
        }
        let confinement =
            confinement(local.iter().filter_map(|(_, _, agent, _)| agent.as_ref())).await;
        for (runtime, state_dir, config, name) in local {
            let host = host.of(runtime.principal());
            *runtime
                .adapters
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(context.lifecycle.adapters.clone());
            // Whatever is configured now, a run an earlier daemon left has to be settled.
            let Some(config) = config else {
                let (context, stop) = (context.clone(), worker.stop.clone());
                worker.tasks.spawn(async move {
                    let adapters = &context.lifecycle.adapters;
                    settle_earlier(adapters, &runtime, &host, &state_dir, &stop).await;
                });
                continue;
            };
            let agent = Agent {
                runtime,
                state_dir,
                config,
                host,
                name,
                #[cfg(any(
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "freebsd",
                    windows
                ))]
                installation: None,
            };
            let obstacle = if !agent.host.is_here() {
                // This file can be written through the service's API, and by the service.
                agent.config.command.is_some().then(|| {
                    "on a system install its `command` and `workspace` belong in the operator's own agents.toml, and not in the service's configuration".to_owned()
                })
            } else if !agent.config.confined {
                None
            } else if agent
                .config
                .workspace
                .as_deref()
                .is_some_and(|workspace| overlaps(workspace, &context.state_dir))
            {
                Some("its workspace holds the daemon's own state".to_owned())
            } else {
                confinement.as_ref().err().map(|layer| {
                    format!(
                        "this host cannot confine it ({layer}). `confined = false` starts it \
                         unconfined, as X0"
                    )
                })
            };
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            let (agent, obstacle) = agent.configured(obstacle);
            worker.add(&context, agent, obstacle, &slots);
        }
        Ok(worker)
    }

    fn add(
        &mut self,
        context: &Arc<DispatchContext>,
        agent: Agent,
        obstacle: Option<String>,
        slots: &Arc<Semaphore>,
    ) {
        let endpoint = agent.runtime.endpoint();
        endpoint.set_wake_ceiling(agent.config.wake);
        let named = agent.config.command.is_some() || !agent.host.is_here();
        let (view, activates) = plan(agent.runtime.principal(), &agent.config, named, obstacle);
        context.lifecycle.adapters.set(view);
        if activates {
            agent.startable(&context.lifecycle.adapters);
        }
        if agent.config.file_drop.is_some() {
            self.tasks.spawn(file_drop::run(
                context.clone(),
                agent.clone(),
                activates,
                self.stop.clone(),
            ));
        }
        let (context, slots, stop) = (context.clone(), slots.clone(), self.stop.clone());
        #[cfg(unix)]
        let terminal = agent
            .host
            .is_here()
            .then(|| terminal::Terminal::of(&agent.config))
            .flatten();
        self.tasks.spawn(async move {
            settle_earlier(
                &context.lifecycle.adapters,
                &agent.runtime,
                &agent.host,
                &agent.state_dir,
                &stop,
            )
            .await;
            #[cfg(unix)]
            if let Some(terminal) = terminal {
                activate(context, agent, slots, stop, Some(terminal), activates).await;
                return;
            }
            if activates {
                #[cfg(unix)]
                activate(context, agent, slots, stop, None, true).await;
                #[cfg(not(unix))]
                activate(context, agent, slots, stop).await;
            }
        });
    }

    /// Stop starting runs, end the ones in progress and settle them.
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        while self.tasks.join_next().await.is_some() {}
    }
}

/// Whether what confinement keeps away would come back in through the workspace (§17.5).
pub(crate) fn overlaps(workspace: &Path, private: &Path) -> bool {
    let real =
        |path: &Path| rtk_crypto::private_fs::canonical(path).unwrap_or_else(|_| path.to_owned());
    let (workspace, private) = (real(workspace), real(private));
    private.starts_with(&workspace) || workspace.starts_with(&private)
}

/// Whether this host can confine an agent, where one asks for it: the reason it cannot.
async fn confinement<'a>(
    mut agents: impl Iterator<Item = &'a AgentConfig>,
) -> std::result::Result<(), String> {
    if !agents.any(|agent| agent.confined && agent.command.is_some()) {
        return Ok(());
    }
    launcher_confines().await
}

/// Whether the launcher's whole construction works on this host: the layer that does not.
pub(crate) async fn launcher_confines() -> std::result::Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let probed = tokio::task::spawn_blocking(|| {
            crate::sandbox::SandboxLauncher::new(crate::process::program()?).probe()
        })
        .await;
        match probed {
            Ok(Ok(support)) if support.complete_construction => Ok(()),
            Ok(Ok(support)) => Err(support
                .failed_layer
                .unwrap_or_else(|| "sandbox construction".into())),
            _ => Err("sandbox probe".into()),
        }
    }
    // Where this decides, the daemon starts its agents itself: a user install (§17.5).
    #[cfg(any(target_os = "freebsd", windows))]
    return Err("this system confines agents only in a system install".into());
    #[cfg(target_os = "macos")]
    {
        let support = match crate::sandbox::machine::Runtime::installed() {
            Ok(runtime) => runtime.probe().await,
            Err(error) => return Err(error.context().unwrap_or("virtual machine").to_owned()),
        };
        support.failed_layer.map_or(Ok(()), Err)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )))]
    Err("agent confinement is not built for this platform".into())
}

/// Why the tier in `config` is not the one in use.
fn refusal(config: &AgentConfig, reason: String) -> dto::AdapterRefusal {
    dto::AdapterRefusal {
        wake_tier: config.wake_tier,
        outcome: Outcome::CapabilityAbsent,
        reason,
    }
}

fn no_tier_c(config: &AgentConfig) -> Option<dto::AdapterRefusal> {
    (config.wake_tier == WakeTier::C).then(|| {
        refusal(
            config,
            if config.terminal.is_some() {
                "the terminal is not open yet; only a user install on Linux, macOS or FreeBSD opens one"
            } else {
                "tier C needs `terminal`: a harness, a release channel's file and the signed release record that lists the harness"
            }
            .to_owned(),
        )
    })
}

/// The tier an agent really has, and whether a wake starts its command. `named` says that there is
/// one to start, or that its host knows it; `obstacle` why it cannot be started.
fn plan(
    principal: PrincipalId,
    config: &AgentConfig,
    named: bool,
    obstacle: Option<String>,
) -> (dto::AdapterView, bool) {
    let wanted = matches!(config.wake_tier, WakeTier::C | WakeTier::D) && named;
    let activates = wanted && obstacle.is_none();
    let unavailable = match obstacle {
        Some(obstacle) if wanted => Some(refusal(
            config,
            format!("the agent is not started: {obstacle}"),
        )),
        _ => no_tier_c(config),
    };
    let mut view = unconfigured(principal);
    view.wake = config.wake;
    view.wake_tier = match config.wake_tier {
        WakeTier::C | WakeTier::D if activates => WakeTier::D,
        WakeTier::C | WakeTier::D => WakeTier::E,
        tier => tier,
    };
    view.unavailable = unavailable;
    view.activation = activates.then_some(dto::ActivationView {
        state: dto::ActivationState::Dormant,
        last: None,
        needs_controller: None,
    });
    (view, activates)
}

fn directory(state_dir: &Path, run: ActivationId) -> PathBuf {
    state_dir.join("activations").join(run.to_bare_string())
}

/// Settle the run an earlier daemon left open, and show the operator how it ended. Until its keeper
/// has ended the agent nothing else starts, so one wake never has two agents at once.
async fn settle_earlier(
    adapters: &Adapters,
    runtime: &EndpointRuntime,
    host: &Host,
    state_dir: &Path,
    stop: &CancellationToken,
) {
    let endpoint = runtime.endpoint();
    loop {
        let settled = async {
            let Some(run) = endpoint.open_activation().await.map_err(domain)? else {
                return Ok(true);
            };
            let found = host.find(state_dir, run.id, endpoint).await?;
            let (end, shown) = match found.state {
                Recovered::Ending => return Ok(false),
                Recovered::NotStarted if run.started && !found.recorded => (
                    // The launch was authorized and left no record: the agent may have run.
                    ActivationEnd::Failed(Outcome::Failed),
                    Some((
                        Some(Outcome::OutcomeUnknown { reason: None }),
                        "it left no record, so the agent may have run".to_owned(),
                    )),
                ),
                Recovered::NotStarted => (ActivationEnd::NotStarted, None),
                Recovered::Ended(end) => {
                    (activation_end(&end), Some((end.failure(), end.describe())))
                }
            };
            note!(
                Info,
                Step::Agent,
                "settled an earlier agent run",
                agent = runtime.principal(),
                started = end != ActivationEnd::NotStarted,
                outcome = match &end {
                    ActivationEnd::Failed(outcome) => Some(outcome),
                    _ => None,
                }
            );
            endpoint
                .finish_activation(run.id, end)
                .await
                .map_err(domain)?;
            host.discard(state_dir, run.id).await;
            if let Some((outcome, detail)) = shown {
                let how = (outcome, format!("{detail}; the daemon learned of it later"));
                let (principal, now) = (runtime.principal(), endpoint.now());
                adapters.ended(principal, run.id, run.messages.len(), now, how);
            }
            Ok::<_, Error>(true)
        }
        .await;
        let wait = match settled {
            Ok(true) => return,
            Ok(false) => POLL,
            Err(error) => {
                note!(
                    Warn,
                    Step::Agent,
                    "an earlier agent run is not settled",
                    agent = runtime.principal(),
                    wait = TICK,
                    outcome = error.outcome()
                );
                TICK
            }
        };
        tokio::select! {
            () = stop.cancelled() => return,
            // Without an operator's session there is nobody to ask, possibly for days.
            () = async {
                tokio::time::sleep(wait).await;
                host.connected().await;
            } => {}
        }
    }
}

/// Say how a run failed, without the words of the command or the host.
fn failed(agent: PrincipalId, end: &RunEnd, outcome: Outcome) {
    macro_rules! say {
        ($sentence:literal $(, $key:ident = $value:expr)?) => {
            note!(Warn, Step::Agent, $sentence, agent $(, $key = $value)?, outcome,
                development_detail = end.describe())
        };
    }
    match end {
        RunEnd::Completed => {}
        RunEnd::StartFailed(_) => say!("an agent's command could not start"),
        RunEnd::ConfinementAbsent(_) => say!("an agent's confinement could not be constructed"),
        RunEnd::Exited(code) => say!("an agent's command exited with an error", status = *code),
        RunEnd::Killed => say!("a signal ended an agent's command"),
        RunEnd::BriefingUnread => say!("an agent's command did not read its briefing"),
        RunEnd::TimeLimit => say!("an agent's command ran past its time limit"),
        RunEnd::Interrupted => say!("the daemon stopped while an agent's command ran"),
        RunEnd::Stopped => say!("an agent's work was stopped in a space that woke it"),
    }
}

fn activation_end(end: &RunEnd) -> ActivationEnd {
    match end {
        // Without its confinement the command was never run.
        RunEnd::ConfinementAbsent(_) => ActivationEnd::NotStarted,
        end => end
            .failure()
            .map_or(ActivationEnd::Completed, ActivationEnd::Failed),
    }
}

fn discard(directory: &Path) {
    if let Err(error) = std::fs::remove_dir_all(directory)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        note!(
            Warn,
            Step::Storage,
            "an agent run's directory was not removed",
            os_error = error.raw_os_error()
        );
    }
}

/// Wait for wakes and start the agent for them, until the daemon stops. A `terminal` has them
/// first. Without `runs` nothing else takes what it leaves: the agent reads that itself.
async fn activate(
    context: Arc<DispatchContext>,
    agent: Agent,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
    #[cfg(unix)] mut terminal: Option<terminal::Terminal>,
    #[cfg(unix)] runs: bool,
) {
    let endpoint = agent.runtime.endpoint();
    let principal = agent.runtime.principal();
    let adapters = context.lifecycle.adapters.clone();
    let window = Duration::from_millis(agent.config.wake_window.as_millis());
    let mut changes = endpoint.changes();
    let state = |state| {
        adapters.update(principal, |view| {
            if let Some(activation) = &mut view.activation {
                activation.state = state;
            }
        });
    };
    let mut faults = 0;
    while !stop.is_cancelled() {
        // Wakes wait in the inbox until something can start the agent.
        if !agent.until_startable(&adapters, &stop).await {
            return;
        }
        #[cfg(unix)]
        if let Some(terminal) = &mut terminal {
            let below = if runs { WakeTier::D } else { WakeTier::E };
            terminal.keep_open(&agent, &adapters, below).await;
        }
        let waiting = endpoint.dispatch_waiting().await.unwrap_or_else(|error| {
            note!(
                Warn,
                Step::Agent,
                "an agent's inbox is not readable",
                agent = agent.runtime.principal(),
                outcome = error.outcome()
            );
            false
        });
        if !waiting {
            tokio::select! {
                () = stop.cancelled() => return,
                _ = changes.changed() => {}
                () = tokio::time::sleep(TICK) => {}
            }
            continue;
        }
        #[cfg(unix)]
        if let Some(terminal) = &mut terminal {
            let delivered = tokio::select! {
                () = stop.cancelled() => return,
                delivered = terminal.deliver(&agent) => delivered,
            };
            match delivered {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    note!(
                        Warn,
                        Step::Agent,
                        "an agent's terminal delivery failed",
                        outcome = error.outcome()
                    );
                }
            }
            if !runs {
                pause(&stop, &mut changes).await;
                continue;
            }
        }
        // Ordinary arrivals share one fixed window. An urgent grant closes
        // it immediately, including one arriving while we collect (§11.5).
        let collect = tokio::time::sleep(window);
        tokio::pin!(collect);
        while !endpoint.priority_waiting().await.unwrap_or(false) {
            tokio::select! {
                () = stop.cancelled() => return,
                () = &mut collect => break,
                result = changes.changed() => if result.is_err() { return; },
            }
        }
        // Wakes stay due in the durable inbox while every slot is taken: `overloaded` here
        // delays them and drops none (§15.3 W4).
        let slot = match slots.try_acquire() {
            Ok(slot) => slot,
            Err(_) => {
                state(dto::ActivationState::Overloaded);
                note!(
                    Warn,
                    Step::Agent,
                    "every place for a run is taken; what wakes the agent waits",
                    agent = agent.runtime.principal()
                );
                // Keep one FIFO permit request alive while notifying senders, including
                // those whose wakes arrive after the wait starts.
                let report = async {
                    loop {
                        changes.mark_unchanged();
                        if let Err(error) = endpoint.report_activation_overload().await {
                            note!(
                                Warn,
                                Step::Agent,
                                "could not report activation pressure",
                                agent = agent.runtime.principal(),
                                outcome = error.outcome()
                            );
                            tokio::time::sleep(TICK).await;
                            continue;
                        }
                        if changes.changed().await.is_err() {
                            return;
                        }
                        // Coalesce changes from the same burst, including our own outbox.
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                };
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = report => return,
                    slot = slots.acquire() => match slot {
                        Ok(slot) => slot,
                        Err(_) => return,
                    },
                }
            }
        };
        let ran = run_once(&context, &agent, &stop).await;
        drop(slot);
        state(dto::ActivationState::Dormant);
        match ran {
            Ok(Ran::Settled) => faults = 0,
            // Every waiting message is held by something that signals nothing when it ends.
            Ok(Ran::Nothing) => pause(&stop, &mut changes).await,
            Ok(Ran::Fault) => {
                faults += 1;
                rest(&stop, faults).await;
            }
            Err(error) => {
                note!(
                    Warn,
                    Step::Agent,
                    "agent activation failed",
                    agent = agent.runtime.principal(),
                    outcome = error.outcome(),
                    development_detail = rtk_env::log::causes(&error)
                );
                agent.startable(&adapters);
                settle_earlier(
                    &context.lifecycle.adapters,
                    &agent.runtime,
                    &agent.host,
                    &agent.state_dir,
                    &stop,
                )
                .await;
                faults += 1;
                rest(&stop, faults).await;
            }
        }
    }
}

async fn pause(stop: &CancellationToken, changes: &mut tokio::sync::watch::Receiver<u64>) {
    changes.mark_unchanged();
    tokio::select! {
        () = stop.cancelled() => {}
        _ = changes.changed() => {}
        () = tokio::time::sleep(TICK) => {}
    }
}

/// Wait after `faults` faults of the daemon in a row. No wake shortens it: each would meet the
/// same fault.
async fn rest(stop: &CancellationToken, faults: u32) {
    let wait = TICK
        .saturating_mul(1 << faults.saturating_sub(1).min(6))
        .min(MAX_REST);
    tokio::select! {
        () = stop.cancelled() => {}
        () = tokio::time::sleep(wait) => {}
    }
}

/// What came of looking for due wakes.
enum Ran {
    /// None was due.
    Nothing,
    /// A run took them and is settled.
    Settled,
    /// The daemon could not start the agent. The wakes are due again and nothing counts
    /// against them.
    Fault,
}

/// Take the wakes that are due and run the agent for them.
async fn run_once(
    context: &Arc<DispatchContext>,
    agent: &Agent,
    stop: &CancellationToken,
) -> Result<Ran> {
    let endpoint = agent.runtime.endpoint();
    let principal = agent.runtime.principal();
    let adapters = &context.lifecycle.adapters;
    let Some((run, wakes)) = endpoint
        .prepare_activation(MAX_WAKES)
        .await
        .map_err(domain)?
    else {
        return Ok(Ran::Nothing);
    };
    adapters.update(principal, |view| {
        if let Some(activation) = &mut view.activation {
            activation.state = dto::ActivationState::Running;
            activation.needs_controller = None;
        }
    });
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    adapters.installed.forget(principal);
    let (observed, class) = tokio::sync::watch::channel(None);
    let token = context
        .agents
        .lend_run(
            &context.tokens,
            RunBinding {
                endpoint: agent.runtime.clone(),
                state_dir: agent.state_dir.clone(),
                class,
            },
        )
        .await?;
    let id = token.id();
    let end = launch_and_wait(context, agent, stop, run, &wakes, token, observed).await;
    context.agents.withdraw_run(&context.tokens, id).await;
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if !end
        .as_ref()
        .is_ok_and(|end| !end.fault && end.run.is_some())
    {
        adapters.installed.forget(principal);
    }
    let end = end?;
    endpoint
        .finish_activation(run, end.settlement)
        .await
        .map_err(domain)?;
    agent.host.discard(&agent.state_dir, run).await;
    if let Some(ended) = end.run {
        if let Some(outcome) = ended.failure() {
            failed(principal, &ended, outcome);
        }
        let ended_at = endpoint.now();
        adapters.update(principal, |view| {
            if let Some(class) = end.class {
                view.enforcement = class.enforcement;
                view.custodian = class.custodian;
            }
        });
        let how = (ended.failure(), ended.describe());
        adapters.ended(principal, run, wakes.len(), ended_at, how);
    }
    Ok(if end.fault { Ran::Fault } else { Ran::Settled })
}

/// What a run came to: for its wakes, and for the operator where the agent ran.
struct Ended {
    settlement: ActivationEnd,
    run: Option<RunEnd>,
    class: Option<RunClass>,
    /// Whether the daemon, and neither the command nor a message, kept the agent from running.
    fault: bool,
}

impl Ended {
    /// The agent never ran, for a reason of the daemon's own. The operator sees it.
    fn fault(reason: String) -> Self {
        Self {
            settlement: ActivationEnd::NotStarted,
            run: Some(RunEnd::StartFailed(format!(
                "{reason}; its wakes wait and are tried again"
            ))),
            class: None,
            fault: true,
        }
    }

    fn of(end: RunEnd, class: Option<RunClass>) -> Self {
        Self {
            settlement: activation_end(&end),
            fault: matches!(end, RunEnd::ConfinementAbsent(_)),
            run: Some(end),
            class,
        }
    }
}

/// A run that is ready to start, for its host.
enum Ready {
    Here(Box<(Activation, std::process::Command)>),
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Session(starter::Reach, CustodianClass, Box<starter::Order>),
}
impl Ready {
    /// Start it. The inner error is why its host did not; the run's own record then decides
    /// whether the agent can have run.
    async fn launch(self) -> Result<std::result::Result<Process, String>> {
        match self {
            Self::Here(run) => {
                let (activation, keeper) = *run;
                Ok(
                    tokio::task::spawn_blocking(move || activation.launch(keeper))
                        .await
                        .map_err(|_| Error::refused(Outcome::Failed, "agent launch task"))?
                        .map(Process::Here)
                        .map_err(|error| format!("its keeper could not start: {error}")),
                )
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session(reach, custodian, order) => {
                let run = order.run;
                let container = reach.container();
                Ok(reach.start(order).await?.map(|()| Process::Session {
                    container,
                    confined: false,
                    reach,
                    run,
                    custodian,
                }))
            }
        }
    }
}

/// A run in progress, wherever it is.
enum Process {
    Here(Run),
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    Session {
        reach: starter::Reach,
        container: Option<starter::Container>,
        confined: bool,
        run: ActivationId,
        /// How far the service's custodian is from an agent in a container of its own.
        custodian: CustodianClass,
    },
}
impl Process {
    async fn poll(&mut self) -> Result<Recovered> {
        match self {
            Self::Here(run) => run.poll().map_err(domain),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session {
                reach,
                run,
                confined,
                ..
            } => {
                let found = reach.find(*run).await?;
                *confined = found.confined;
                Ok(found.state)
            }
        }
    }
    /// The class its construction earns, where this daemon's own keeper built it, or where the agent
    /// has a container for itself, whose root starts nothing that the container does not confine.
    /// What another account says of itself earns none.
    fn class(&self) -> Option<RunClass> {
        match self {
            Self::Here(run) => run.class(),
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session {
                reach,
                container,
                confined,
                custodian,
                ..
            } => {
                if !reach.contains() {
                    return Some(RunClass::UNCONFINED);
                }
                (*confined && container.as_ref().is_some_and(starter::Container::current))
                    .then_some(RunClass {
                        enforcement: EnforcementClass::X2,
                        custodian: *custodian,
                    })
            }
        }
    }
    async fn stop(&mut self) -> Result<()> {
        match self {
            Self::Here(run) => {
                run.stop();
                Ok(())
            }
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            Self::Session { reach, run, .. } => reach.stop(*run).await,
        }
    }
}

/// The briefing and the settings of a run, and the messages its briefing shows.
async fn prepare(
    context: &Arc<DispatchContext>,
    agent: &Agent,
    run: ActivationId,
    wakes: &[WokenMessage],
    token: &rtk_ipc::ClientToken,
) -> Result<(
    Ready,
    Vec<rtk_types::MessageRef>,
    Vec<rtk_types::MessageRef>,
)> {
    let (briefing, references) = briefing::assemble(
        context,
        &agent.runtime,
        &agent.state_dir,
        Occasion::Activated,
        wakes,
        RUN_LIMIT,
    )
    .await?;
    let endpoint = agent.runtime.endpoint();
    let authorized = Authorized::by_traced(
        agent.runtime.principal(),
        wakes.iter().map(|wake| &wake.evidence),
        &briefing,
        endpoint
            .decision_trace()
            .map(|sink| (sink.as_ref(), endpoint.now())),
    )
    .map_err(domain)?;
    let ready = match &agent.host {
        Host::Here => Ready::Here(Box::new((
            authorized.with(
                settings(context, agent, token).await?,
                directory(&agent.state_dir, run),
            ),
            keeper(&crate::process::program()?),
        ))),
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            windows
        ))]
        Host::Session(reach) => {
            // Once the run counts as started, a session that is gone counts against its wakes.
            reach.pulse().await?;
            Ready::Session(
                reach.clone(),
                context.current_classes().await.custodian,
                Box::new(starter::Order {
                    run,
                    agent: agent.runtime.principal(),
                    name: agent.name.clone(),
                    authorized,
                    credential: token.authorization_header().as_str().to_owned(),
                    limit_ms: agent.config.run_limit.as_millis(),
                    excluded_cores: excluded_cores(context).await?,
                    kept_volumes: if reach.contains() {
                        kept_volumes(context).await?
                    } else {
                        Vec::new()
                    },
                }),
            )
        }
    };
    Ok((ready, briefing.shown, references))
}

async fn launch_and_wait(
    context: &Arc<DispatchContext>,
    agent: &Agent,
    stop: &CancellationToken,
    run: ActivationId,
    wakes: &[WokenMessage],
    token: rtk_ipc::ClientToken,
    observed: tokio::sync::watch::Sender<Option<RunClass>>,
) -> Result<Ended> {
    let endpoint = agent.runtime.endpoint();
    let (ready, shown, references) = match prepare(context, agent, run, wakes, &token).await {
        Ok(prepared) => prepared,
        // A message that cannot be read is named as that in the briefing, so what fails here is
        // the store, the custodian or the configuration.
        Err(error) => return Ok(Ended::fault(format!("it could not be prepared: {error}"))),
    };
    drop(token);
    rtk_env::failpoint!("agent.prepared").map_err(domain)?;
    if let Err(error) = endpoint
        .authorize_briefing(Some(run), shown, references)
        .await
    {
        if error.outcome() == Outcome::DeclinedByExecutor {
            return Ok(Ended {
                settlement: ActivationEnd::NotStarted,
                run: None,
                class: None,
                fault: false,
            });
        }
        return Err(domain(error));
    }
    rtk_env::failpoint!("agent.authorized").map_err(domain)?;
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if let Err(reason) = agent.check_list().await {
        note!(
            Refused,
            Step::Agent,
            "the installed agent lists do not permit this launch",
            principal = agent.runtime.principal()
        );
        return Ok(Ended::fault(reason));
    }
    let mut process = match ready.launch().await? {
        Ok(process) => process,
        Err(reason) => {
            // The run's own record decides whether the agent can have run.
            return match agent
                .host
                .find(&agent.state_dir, run, endpoint)
                .await?
                .state
            {
                Recovered::NotStarted => Ok(Ended::fault(reason)),
                Recovered::Ended(end) => Ok(Ended::of(end, None)),
                Recovered::Ending => Err(Error::Explained {
                    outcome: Outcome::Failed,
                    reason,
                }),
            };
        }
    };
    rtk_env::failpoint!("agent.launched").map_err(domain)?;
    let mut class = None;
    let mut stopping = None;
    // A stop of execution ends the command as the daemon's own end does (PRD §14.5).
    let spaces = wakes.iter().map(|wake| wake.message.space).collect();
    let halt = endpoint.execution_stopped(spaces);
    tokio::pin!(halt);
    let mut halted = false;
    loop {
        let state = process.poll().await?;
        if class.is_none()
            && let Some(real) = process.class()
        {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            let real = if agent.installation.is_some()
                && agent.host.is_here()
                && real.enforcement == EnforcementClass::X2
            {
                RunClass {
                    custodian: context.current_classes().await.custodian,
                    ..real
                }
            } else {
                real
            };
            class = Some(real);
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            if real.enforcement == EnforcementClass::X2
                && agent.config.file_drop.is_none()
                && agent.config.terminal.is_none()
            {
                context
                    .lifecycle
                    .adapters
                    .installed
                    .observe(agent, &process);
            }
            observed.send_replace(class);
        }
        match state {
            Recovered::Ended(end) => {
                let end = match end {
                    RunEnd::Interrupted if halted => RunEnd::Stopped,
                    end => end,
                };
                return Ok(Ended::of(end, class.or_else(|| process.class())));
            }
            // The keeper obeyed the order to stop before it started the agent.
            Recovered::NotStarted if stopping.is_some() => {
                return Ok(Ended {
                    settlement: ActivationEnd::NotStarted,
                    run: None,
                    class: None,
                    fault: false,
                });
            }
            Recovered::NotStarted => {
                return Ok(Ended::fault("its keeper ended first".into()));
            }
            Recovered::Ending => {}
        }
        match stopping {
            None => tokio::select! {
                () = stop.cancelled() => {
                    process.stop().await?;
                    stopping = Some(tokio::time::Instant::now() + STOP);
                }
                () = &mut halt => {
                    note!(Info, Step::Agent, "a stop of execution ends an agent run");
                    process.stop().await?;
                    stopping = Some(tokio::time::Instant::now() + STOP);
                    halted = true;
                }
                () = tokio::time::sleep(POLL) => {}
            },
            Some(deadline) if tokio::time::Instant::now() >= deadline => {
                return Err(Error::refused(Outcome::TimedOut, "agent run did not end"));
            }
            Some(_) => tokio::time::sleep(POLL).await,
        }
    }
}

/// The keeper: this `executable`, run again. It inherits nothing it does not need.
fn keeper(executable: &Path) -> std::process::Command {
    let mut keeper = std::process::Command::new(executable);
    keeper
        .arg("agent-keeper")
        .env_clear()
        .envs(crate::process::child_environment())
        .envs(rtk_env::log::child_env())
        .stderr(std::process::Stdio::inherit());
    #[cfg(any(target_os = "macos", windows))]
    keeper.envs(crate::sandbox::machine::account_environment());
    keeper
}

async fn settings(
    context: &DispatchContext,
    agent: &Agent,
    token: &rtk_ipc::ClientToken,
) -> Result<RunSettings> {
    let config = &agent.config;
    let Some(command) = &config.command else {
        return Err(Error::malformed("agent command"));
    };
    let workspace = config.workspace.clone();
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if agent.installation.is_some() {
        return Ok(RunSettings {
            command: command.clone(),
            workspace,
            confined: true,
            limit_ms: config.run_limit.as_millis(),
            environment: Environment(vec![
                ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
                (
                    "RTK_API_SOCKET".into(),
                    crate::service::Service::Endpoint
                        .keeper_socket()
                        .to_string_lossy()
                        .into_owned(),
                ),
                (
                    "RTK_API_TOKEN".into(),
                    token.authorization_header().as_str().to_owned(),
                ),
            ]),
            excluded_cores: excluded_cores(context).await?,
        });
    }
    Ok(RunSettings {
        command: command.clone(),
        workspace,
        confined: config.confined,
        limit_ms: config.run_limit.as_millis(),
        environment: launch_environment(
            &config.pass_environment,
            &context.config.active()?.api_socket(&context.state_dir),
            token.authorization_header().as_str(),
        )?,
        excluded_cores: if config.confined {
            excluded_cores(context).await?
        } else {
            Vec::new()
        },
    })
}

/// The cores a confined agent may not run on (§7.11 T-CELL).
async fn excluded_cores(context: &DispatchContext) -> Result<Vec<usize>> {
    match &context.custodian {
        Some(peer) => Ok(peer.describe().await?.cell_cores),
        None => Ok(Vec::new()),
    }
}

/// The volumes that a container of an agent's own must not have: this service's, and the custodian's.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
async fn kept_volumes(context: &DispatchContext) -> Result<Vec<String>> {
    #[cfg(target_os = "linux")]
    {
        let mut kept = crate::service::container::endpoint_volumes()?;
        if let Some(peer) = &context.custodian {
            kept.extend(peer.describe().await?.volume);
        }
        Ok(kept)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = context;
        Ok(Vec::new())
    }
}

/// An agent's whole environment: what every program needs of this process's own, what the
/// operator names in `passed`, and the run's `credential` for the local API at `socket`.
fn launch_environment(passed: &[String], socket: &Path, credential: &str) -> Result<Environment> {
    let mut environment = Vec::new();
    for name in ["PATH", "HOME", "USER", "LANG", "LC_ALL"]
        .into_iter()
        .chain(passed.iter().map(String::as_str))
    {
        if let Ok(value) = std::env::var(name) {
            environment.push((name.to_owned(), value));
        }
    }
    environment.extend(
        crate::process::child_environment()
            .filter_map(|(name, value)| Some((name.to_owned(), value.into_string().ok()?))),
    );
    environment.push((
        "RTK_API_SOCKET".into(),
        socket
            .to_str()
            .ok_or_else(|| Error::malformed("local API socket path"))?
            .to_owned(),
    ));
    environment.push(("RTK_API_TOKEN".into(), credential.to_owned()));
    Ok(Environment(environment))
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "agent adapter")
}
