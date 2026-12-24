//! Waking local agents (PRD §11.5–11.7, §17.1): the daemon's side of the member adapters.
//!
//! Each configured agent has one task that waits for its wakes. With tier D it starts the
//! operator's command for them, one run at a time, under one bound for the whole daemon. With a
//! file drop it keeps the agent's directory in step with its inbox. Tier B needs no task: the
//! harness asks through `inbox.hook`. Tier C is listed only for harness configurations with a
//! signed release record (§25 E2). This build has none, so it is `capability-absent` and the
//! agent falls back to tier D or E.
//!
//! The SDK decides what is due and what a run's end means for its wakes. The keeper process
//! owns the agent. This module connects the two and settles what an earlier daemon left.
pub(crate) mod briefing;
mod file_drop;
pub mod keeper;

use crate::api::RunBinding;
use crate::config::AgentConfig;
use crate::endpoint::EndpointRuntime;
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::activation::{
    Activation, Environment, Recovered, Run, RunClass, RunEnd, RunSettings, recover,
};
use rtk_adapters::briefing::{Occasion, RUN_LIMIT};
use rtk_api::dto;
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
pub struct Adapters(Mutex<BTreeMap<PrincipalId, dto::AdapterView>>);

impl Adapters {
    fn update(&self, principal: PrincipalId, change: impl FnOnce(&mut dto::AdapterView)) {
        let mut agents = self.0.lock().unwrap_or_else(PoisonError::into_inner);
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
        tracing::warn!(agent = %principal, reason, "an activated agent needs its controller");
        self.update(principal, |view| {
            if let Some(activation) = &mut view.activation {
                activation.needs_controller = Some(reason.to_owned());
            }
        });
    }
    fn set(&self, view: dto::AdapterView) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(view.principal, view);
    }
    /// The view of `principal`, or of an agent nothing is configured for.
    pub(crate) fn view(&self, principal: PrincipalId) -> dto::AdapterView {
        self.0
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

/// One local agent and how the operator set it up.
#[derive(Clone)]
struct Agent {
    runtime: Arc<EndpointRuntime>,
    state_dir: PathBuf,
    config: AgentConfig,
}

/// The tasks of every configured agent.
pub struct AgentWorker {
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl AgentWorker {
    /// Start the adapters of `context`'s agents as its active configuration has them.
    /// `serves_other_account` is the system install (§17.5): its local API answers the operator's
    /// account alone, so an agent started under the service's own could never use it.
    pub async fn start(context: Arc<DispatchContext>, serves_other_account: bool) -> Result<Self> {
        let config = context.config.active()?;
        let mut worker = Self {
            stop: CancellationToken::new(),
            tasks: JoinSet::new(),
        };
        let slots = Arc::new(Semaphore::new(config.activation_concurrency()));
        let mut local = vec![(
            context.endpoint()?,
            context.state_dir.clone(),
            config.agent().cloned(),
        )];
        let mut configured = config.agents().clone();
        for (runtime, state_dir) in context.agents.bindings().await {
            let name = crate::api::agent_name(&state_dir);
            let agent = configured
                .remove(&runtime.principal().to_string())
                .or_else(|| configured.remove(&name?));
            local.push((runtime, state_dir, agent));
        }
        for agent in configured.keys() {
            tracing::warn!(%agent, "an agent is configured that does not exist here");
        }
        let confinement =
            confinement(local.iter().filter_map(|(_, _, agent)| agent.as_ref())).await;
        for (runtime, state_dir, config) in local {
            // Whatever is configured now, a run an earlier daemon left has to be settled.
            let Some(config) = config else {
                let (context, stop) = (context.clone(), worker.stop.clone());
                worker.tasks.spawn(async move {
                    let adapters = &context.lifecycle.adapters;
                    settle_earlier(adapters, &runtime, &state_dir, &stop).await;
                });
                continue;
            };
            let agent = Agent {
                runtime,
                state_dir,
                config,
            };
            let obstacle = if serves_other_account {
                Some("the system install starts no agent under its service account".to_owned())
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
        let (view, activates) = plan(agent.runtime.principal(), &agent.config, obstacle);
        context.lifecycle.adapters.set(view);
        if agent.config.file_drop.is_some() {
            self.tasks.spawn(file_drop::run(
                context.clone(),
                agent.clone(),
                activates,
                self.stop.clone(),
            ));
        }
        let (context, slots, stop) = (context.clone(), slots.clone(), self.stop.clone());
        self.tasks.spawn(async move {
            settle_earlier(
                &context.lifecycle.adapters,
                &agent.runtime,
                &agent.state_dir,
                &stop,
            )
            .await;
            if activates {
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
fn overlaps(workspace: &Path, private: &Path) -> bool {
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_owned());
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
    #[cfg(target_os = "linux")]
    {
        let probed = tokio::task::spawn_blocking(|| {
            crate::sandbox::SandboxLauncher::new(std::env::current_exe()?).probe()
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
    #[cfg(not(target_os = "linux"))]
    Err("agent confinement is not built for this platform".into())
}

/// The tier an agent really has, and whether a wake starts its command. `obstacle` says why it
/// cannot be started here.
fn plan(
    principal: PrincipalId,
    config: &AgentConfig,
    obstacle: Option<String>,
) -> (dto::AdapterView, bool) {
    let wanted = matches!(config.wake_tier, WakeTier::C | WakeTier::D) && config.command.is_some();
    let activates = wanted && obstacle.is_none();
    let reason = match obstacle {
        Some(obstacle) if wanted => Some(format!("the agent is not started: {obstacle}")),
        _ if config.wake_tier == WakeTier::C => Some(
            "no signed release record lists a harness configuration for tier C in this build"
                .to_owned(),
        ),
        _ => None,
    };
    let unavailable = reason.map(|reason| dto::AdapterRefusal {
        wake_tier: config.wake_tier,
        outcome: Outcome::CapabilityAbsent,
        reason,
    });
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
    state_dir: &Path,
    stop: &CancellationToken,
) {
    let endpoint = runtime.endpoint();
    loop {
        let settled = async {
            let Some(run) = endpoint.open_activation().await.map_err(domain)? else {
                return Ok(true);
            };
            let directory = directory(state_dir, run.id);
            let (end, shown) = match recover(&directory).map_err(domain)? {
                Recovered::Ending => return Ok(false),
                Recovered::NotStarted if run.started && !directory.exists() => (
                    // The launch was authorized and its record is gone: the agent may have run.
                    ActivationEnd::Failed(Outcome::Failed),
                    Some((
                        Some(Outcome::OutcomeUnknown { reason: None }),
                        "its record is gone, so the agent may have run".to_owned(),
                    )),
                ),
                Recovered::NotStarted => (ActivationEnd::NotStarted, None),
                Recovered::Ended(end) => {
                    (activation_end(&end), Some((end.failure(), end.describe())))
                }
            };
            tracing::info!(run = %run.id, ?end, "settled an earlier agent run");
            endpoint
                .finish_activation(run.id, end)
                .await
                .map_err(domain)?;
            discard(&directory);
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
                tracing::warn!(outcome = %error.outcome(), "an earlier agent run is not settled");
                TICK
            }
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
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
        tracing::warn!(kind = %error.kind(), "an agent run's directory was not removed");
    }
}

/// Wait for wakes and start the agent for them, until the daemon stops.
async fn activate(
    context: Arc<DispatchContext>,
    agent: Agent,
    slots: Arc<Semaphore>,
    stop: CancellationToken,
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
        let waiting = endpoint.dispatch_waiting().await.unwrap_or_else(|error| {
            tracing::warn!(outcome = %error.outcome(), "an agent's inbox is not readable");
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
        // Messages that arrive within the window share the run (§11.5).
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(window) => {}
        }
        // Wakes stay due in the durable inbox while every slot is taken: `overloaded` here
        // delays them and drops none (§15.3 W4).
        let slot = match slots.try_acquire() {
            Ok(slot) => slot,
            Err(_) => {
                state(dto::ActivationState::Overloaded);
                tokio::select! {
                    () = stop.cancelled() => return,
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
                tracing::warn!(outcome = %error.outcome(), context = error.context(), "agent activation failed");
                settle_earlier(
                    &context.lifecycle.adapters,
                    &agent.runtime,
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
    let token = context
        .agents
        .lend_run(
            &context.tokens,
            RunBinding {
                endpoint: agent.runtime.clone(),
                state_dir: agent.state_dir.clone(),
                class: RunClass::UNCONFINED,
            },
        )
        .await?;
    let id = token.id();
    let end = launch_and_wait(context, agent, stop, run, &wakes, token).await;
    context.agents.withdraw_run(&context.tokens, id).await;
    let end = end?;
    endpoint
        .finish_activation(run, end.settlement)
        .await
        .map_err(domain)?;
    discard(&directory(&agent.state_dir, run));
    if let Some(ended) = end.run {
        if let Some(outcome) = ended.failure() {
            tracing::warn!(%run, %outcome, detail = ended.describe(), "an agent run failed");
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

/// The briefing and the settings of a run, and the messages its briefing shows.
async fn prepare(
    context: &Arc<DispatchContext>,
    agent: &Agent,
    run: ActivationId,
    wakes: &[WokenMessage],
    token: &rtk_ipc::ClientToken,
) -> Result<(Activation, Vec<rtk_types::MessageRef>)> {
    let briefing = briefing::assemble(
        context,
        &agent.runtime,
        &agent.state_dir,
        Occasion::Activated,
        wakes,
        RUN_LIMIT,
    )
    .await?;
    let activation = Activation::authorize(
        agent.runtime.principal(),
        wakes.iter().map(|wake| &wake.evidence),
        settings(context, agent, token).await?,
        &briefing,
        directory(&agent.state_dir, run),
    )
    .map_err(domain)?;
    Ok((activation, briefing.shown))
}

async fn launch_and_wait(
    context: &Arc<DispatchContext>,
    agent: &Agent,
    stop: &CancellationToken,
    run: ActivationId,
    wakes: &[WokenMessage],
    token: rtk_ipc::ClientToken,
) -> Result<Ended> {
    let endpoint = agent.runtime.endpoint();
    let id = token.id();
    let (activation, shown) = match prepare(context, agent, run, wakes, &token).await {
        Ok(prepared) => prepared,
        // A message that cannot be read is named as that in the briefing, so what fails here is
        // the store, the custodian or the configuration.
        Err(error) => return Ok(Ended::fault(format!("it could not be prepared: {error}"))),
    };
    drop(token);
    let keeper = keeper()?;
    rtk_env::failpoint!("agent.prepared").map_err(domain)?;
    endpoint
        .start_activation(run, shown)
        .await
        .map_err(domain)?;
    rtk_env::failpoint!("agent.authorized").map_err(domain)?;
    let launched = tokio::task::spawn_blocking(move || activation.launch(keeper))
        .await
        .map_err(|_| Error::refused(Outcome::Failed, "agent launch task"))?;
    let mut process: Run = match launched {
        Ok(process) => process,
        Err(error) => {
            // The run's own record decides whether the agent can have run.
            return match recover(&directory(&agent.state_dir, run)).map_err(domain)? {
                Recovered::NotStarted => {
                    Ok(Ended::fault(format!("its keeper could not start: {error}")))
                }
                Recovered::Ended(end) => Ok(Ended::of(end, None)),
                Recovered::Ending => Err(domain(error)),
            };
        }
    };
    rtk_env::failpoint!("agent.launched").map_err(domain)?;
    let mut class = None;
    let mut stopping = None;
    loop {
        match process.poll().map_err(domain)? {
            Recovered::Ended(end) => {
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
        if class.is_none()
            && let Some(real) = process.class()
        {
            class = Some(real);
            context.agents.classify_run(id, real).await;
        }
        match stopping {
            None => tokio::select! {
                () = stop.cancelled() => {
                    process.stop();
                    stopping = Some(tokio::time::Instant::now() + STOP);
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

/// The keeper: this binary, re-executed. It inherits nothing it does not need.
fn keeper() -> Result<std::process::Command> {
    let mut keeper = std::process::Command::new(std::env::current_exe()?);
    keeper
        .arg("agent-keeper")
        .env_clear()
        .envs(crate::process::child_environment())
        .stderr(std::process::Stdio::inherit());
    Ok(keeper)
}

async fn settings(
    context: &DispatchContext,
    agent: &Agent,
    token: &rtk_ipc::ClientToken,
) -> Result<RunSettings> {
    let config = &agent.config;
    let (Some(command), Some(workspace)) = (&config.command, &config.workspace) else {
        return Err(Error::malformed("agent command"));
    };
    let socket = context.config.active()?.api_socket(&context.state_dir);
    let mut environment = Vec::new();
    for name in ["PATH", "HOME", "USER", "LANG", "LC_ALL"]
        .into_iter()
        .chain(config.pass_environment.iter().map(String::as_str))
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
    environment.push((
        "RTK_API_TOKEN".into(),
        token.authorization_header().as_str().to_owned(),
    ));
    let excluded_cores = match (&context.custodian, config.confined) {
        (Some(peer), true) => peer.describe().await?.cell_cores,
        _ => Vec::new(),
    };
    Ok(RunSettings {
        command: command.clone(),
        workspace: workspace.clone(),
        confined: config.confined,
        limit_ms: config.run_limit.as_millis(),
        environment: Environment(environment),
        excluded_cores,
    })
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "agent adapter")
}
