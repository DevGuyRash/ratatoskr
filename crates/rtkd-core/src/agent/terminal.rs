//! Tier C (PRD §17.1, §25 E2): the terminal this daemon runs an agent's harness in.
//!
//! The operator names the installed harness, the release channel's file and a tested listing that
//! the release signers signed. Only a harness that is exactly the one listed is started, in the
//! environment it was tested in. A wake is written where the whole screen is the tested idle
//! prompt, and nowhere else. Every other time it waits, and then another tier has it.
use super::{Adapters, Agent, MAX_REST, TICK, refusal};
use crate::config::{AgentConfig, TerminalConfig};
use crate::release::{ListingRecord, ReleaseConfiguration, read_public};
use crate::{Error, Result};
use rtk_adapters::pty::{PtySession, TierCDecision, TierCWrapper, TierCWrapperInputs};
use rtk_env::Clock;
use rtk_env::log::{Step, note};
use rtk_proto::DispatchableMessage;
use rtk_types::{HasOutcome, SpaceId, WakeTier};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

/// How often the terminal's output is read.
const LOOK: Duration = Duration::from_millis(100);
/// How long a wake waits for the idle prompt before another tier may take it.
const PATIENCE: Duration = Duration::from_secs(30);

enum Job {
    /// Wait for the idle prompt.
    Idle(oneshot::Sender<bool>),
    /// Write a message, if the prompt is still idle.
    Write(Box<DispatchableMessage>, oneshot::Sender<bool>),
}

/// An agent's terminal, open or not.
pub(super) struct Terminal {
    /// The thread that owns the harness, which ends with it, and the way to ask it.
    open: Option<(SyncSender<Job>, std::thread::JoinHandle<()>)>,
    /// Ends the harness that is open.
    halt: CancellationToken,
    /// Waits for a stop of the work that the harness was last given, until it is idle again.
    watch: Option<AbortOnDropHandle<()>>,
    retry: Instant,
    faults: u32,
}

impl Terminal {
    /// The terminal of an agent whose operator set one up.
    pub(super) fn of(config: &AgentConfig) -> Option<Self> {
        (config.wake_tier == WakeTier::C && config.terminal.is_some()).then(|| Self {
            open: None,
            halt: CancellationToken::new(),
            watch: None,
            retry: Instant::now(),
            faults: 0,
        })
    }

    /// Start the harness where it does not run. After a fault it waits longer each time. `below` is
    /// the tier the agent has without its terminal.
    pub(super) async fn keep_open(&mut self, agent: &Agent, adapters: &Adapters, below: WakeTier) {
        if self
            .open
            .as_ref()
            .is_some_and(|(_, kept)| kept.is_finished())
        {
            self.open = None;
            self.watch = None;
            self.fault(
                agent,
                adapters,
                below,
                "the harness ended; it is started again",
            );
        }
        if self.open.is_some() || Instant::now() < self.retry {
            return;
        }
        match open(&agent.config, agent.runtime.endpoint().clock()).await {
            Ok(mut session) => {
                if let Some(sink) = agent.runtime.endpoint().decision_trace() {
                    session.trace_decisions(sink.clone());
                }
                let (jobs, received) = sync_channel(1);
                self.halt = CancellationToken::new();
                let halt = self.halt.clone();
                let kept = std::thread::Builder::new()
                    .name("agent-terminal".into())
                    .spawn(move || keep(session, &received, &halt));
                let Ok(kept) = kept else {
                    self.fault(
                        agent,
                        adapters,
                        below,
                        "its terminal's thread could not start",
                    );
                    return;
                };
                self.open = Some((jobs, kept));
                note!(
                    Info,
                    Step::Agent,
                    "a listed harness runs in its terminal",
                    principal = agent.runtime.principal()
                );
                adapters.update(agent.runtime.principal(), |view| {
                    view.wake_tier = WakeTier::C;
                    view.unavailable = None;
                });
            }
            Err(error) => {
                let reason = error.context().unwrap_or("the harness could not start");
                self.fault(agent, adapters, below, reason);
            }
        }
    }

    fn fault(&mut self, agent: &Agent, adapters: &Adapters, below: WakeTier, reason: &str) {
        let wait = TICK.saturating_mul(1 << self.faults.min(6)).min(MAX_REST);
        note!(
            Warn,
            Step::Agent,
            "an agent has no terminal; it is tried again",
            principal = agent.runtime.principal(),
            attempt = self.faults,
            wait
        );
        self.retry = Instant::now() + wait;
        self.faults = self.faults.saturating_add(1);
        let refused = refusal(&agent.config, reason.to_owned());
        adapters.update(agent.runtime.principal(), |view| {
            view.wake_tier = below;
            view.unavailable = Some(refused);
        });
    }

    async fn ask(&self, job: impl FnOnce(oneshot::Sender<bool>) -> Job) -> bool {
        let Some((jobs, _)) = &self.open else {
            return false;
        };
        let (answer, answered) = oneshot::channel();
        // One caller asks at a time, so the place in the queue is free or the thread is gone.
        jobs.try_send(job(answer)).is_ok() && answered.await.unwrap_or(false)
    }

    /// End the harness when execution is stopped for the work it is about to get (PRD §14.5): it
    /// may ask this daemon nothing that a gate could refuse.
    fn end_when_stopped(&self, agent: &Agent, space: SpaceId) -> AbortOnDropHandle<()> {
        let (runtime, halt) = (agent.runtime.clone(), self.halt.clone());
        AbortOnDropHandle::new(tokio::spawn(async move {
            runtime.endpoint().execution_stopped([space].into()).await;
            note!(
                Info,
                Step::Agent,
                "a stop of execution ends the harness in a terminal",
                principal = runtime.principal()
            );
            halt.cancel();
        }))
    }

    /// Write every wake that is due. `false` when some are left for another tier.
    pub(super) async fn deliver(&mut self, agent: &Agent) -> Result<bool> {
        let endpoint = agent.runtime.endpoint();
        loop {
            if !endpoint.dispatch_waiting().await.map_err(domain)? {
                return Ok(true);
            }
            if !self.ask(Job::Idle).await {
                return Ok(false);
            }
            self.watch = None;
            let Some(wake) = endpoint.take_terminal_wake().await.map_err(domain)? else {
                return Ok(false);
            };
            let written = match endpoint.dispatch(wake.message).await {
                Ok(dispatched) => {
                    let message = Box::new(dispatched.message_value);
                    self.watch = Some(self.end_when_stopped(agent, wake.message.space));
                    self.ask(|answer| Job::Write(message, answer)).await
                }
                Err(error) => {
                    note!(
                        Debug,
                        Step::Agent,
                        "a message is not written to a terminal",
                        outcome = error.outcome()
                    );
                    false
                }
            };
            if !written {
                endpoint.not_written(wake.message).await.map_err(domain)?;
                return Ok(false);
            }
            endpoint
                .written_to_terminal(wake.message)
                .await
                .map_err(domain)?;
            self.faults = 0;
        }
    }
}

fn domain(error: impl HasOutcome) -> Error {
    Error::refused(error.outcome(), "agent terminal")
}

/// Start the harness, if it and its environment are the tested ones.
async fn open(config: &AgentConfig, clock: Arc<dyn Clock>) -> Result<PtySession> {
    let terminal = config
        .terminal
        .clone()
        .ok_or_else(|| Error::absent("a terminal"))?;
    let (workspace, wake) = (config.workspace.clone(), config.wake);
    tokio::task::spawn_blocking(move || {
        let TerminalConfig {
            harness,
            listing,
            channel,
        } = terminal;
        let trust = read_public::<ReleaseConfiguration>(&channel)
            .map_err(|_| Error::absent("the release channel's file is not readable"))?
            .trust;
        let record = read_public::<ListingRecord>(&listing)
            .map_err(|_| Error::absent("the tested listing's file is not readable"))?;
        let signers = record.signers(&trust.signers)?;
        let wrapper = TierCWrapper::new(TierCWrapperInputs {
            listing: record.listing,
            artifact: &harness,
            release: &record.release,
            signers: &signers,
            witnesses: &trust.witnesses,
            release_origin: &trust.origin,
            release_log_key: &trust.log_key,
            now: clock.now(),
            max_staleness: trust.max_staleness,
            wake_level: wake,
        })
        .map_err(|error| {
            note!(
                Refused,
                Step::Agent,
                "a harness needs a fresh signed listing of its exact build",
                outcome = error.outcome()
            );
            Error::absent(
                "no fresh signed release record lists this harness, as it is installed, for tier C",
            )
        })?;
        wrapper
            .launch_in(workspace.as_deref(), clock)
            .map_err(|error| {
                note!(
                    Warn,
                    Step::Agent,
                    "a listed harness did not start",
                    outcome = error.outcome()
                );
                Error::absent("the listed harness did not start in its tested environment")
            })
    })
    .await
    .map_err(|_| Error::absent("the terminal's task"))?
}

/// Own the harness until it ends, is to be halted or the daemon lets go of it. Its output is read all the time: a
/// full terminal would stop it, and only a screen that has settled is judged.
fn keep(mut session: PtySession, jobs: &Receiver<Job>, halt: &CancellationToken) {
    loop {
        match jobs.recv_timeout(LOOK) {
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {
                let _ = session.read_available();
            }
            Ok(Job::Idle(answer)) => {
                let until = std::time::Instant::now() + PATIENCE;
                let idle = loop {
                    if session.is_idle().unwrap_or(false) {
                        break true;
                    }
                    if session.is_closed()
                        || answer.is_closed()
                        || halt.is_cancelled()
                        || std::time::Instant::now() >= until
                    {
                        break false;
                    }
                    std::thread::sleep(LOOK);
                };
                let _ = answer.send(idle);
            }
            Ok(Job::Write(message, answer)) => {
                // An uncertain write has ended the harness. Another tier then has the message.
                let written = matches!(
                    session.inject_if_idle(&message),
                    Ok(TierCDecision::Injected { .. })
                );
                let _ = answer.send(written);
            }
        }
        if session.is_closed() || halt.is_cancelled() {
            return;
        }
    }
}
