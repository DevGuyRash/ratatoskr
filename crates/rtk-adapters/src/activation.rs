//! Tier D: a validated wake starts the agent's configured command once (§11.7, §17.1).
//!
//! The daemon does not run the agent itself. It starts a **keeper** (its own binary, re-executed)
//! for each run, and the keeper runs the command, bounds its time, kills it when the daemon
//! goes away and records how it ended. The run's private directory carries that record across
//! a daemon crash:
//!
//! - `lock` is held by the keeper for its whole life, so a new daemon knows when the old run
//!   is really over;
//! - `started` is created exclusively before the command can run. Whoever creates it decides:
//!   the keeper, and the command runs; or a recovering daemon, and it never will;
//! - `agent` names the process and the class the agent really got (§12.6);
//! - `exit` says how the run ended.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rtk_proto::WakeCleared;
use rtk_types::{CustodianClass, EnforcementClass, Outcome, PrincipalId};
use serde::{Deserialize, Serialize};

use crate::AdapterError;
use crate::briefing::Rendered;

const LOCK: &str = "lock";
const STARTED: &str = "started";
const AGENT: &str = "agent";
const EXIT: &str = "exit";
const MAX_PLAN: usize = 1024 * 1024;
const MAX_RECORD: u64 = 64 * 1024;
const MAX_ARGUMENTS: usize = 256;
const MAX_ARGUMENT: usize = 16 * 1024;
const POLL: Duration = Duration::from_millis(50);
/// How long an agent that is told to stop may take before it is killed.
#[cfg(unix)]
const GRACE: Duration = Duration::from_secs(5);

/// The operator's command for an activated agent: a program and its arguments, passed to the
/// operating system as they are. No shell reads them, and nothing from a message is added.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct ActivationCommand {
    program: String,
    args: Vec<String>,
}

impl ActivationCommand {
    /// The program.
    pub fn program(&self) -> &str {
        &self.program
    }

    /// Its arguments.
    pub fn args(&self) -> &[String] {
        &self.args
    }
}

impl TryFrom<Vec<String>> for ActivationCommand {
    type Error = AdapterError;

    fn try_from(argv: Vec<String>) -> Result<Self, AdapterError> {
        let mut argv = argv.into_iter();
        let program = argv
            .next()
            .filter(|program| !program.is_empty())
            .ok_or(AdapterError::InvalidInput("activation program"))?;
        let args: Vec<String> = argv.collect();
        if args.len() > MAX_ARGUMENTS
            || std::iter::once(&program)
                .chain(&args)
                .any(|arg| arg.len() > MAX_ARGUMENT || arg.contains('\0'))
        {
            return Err(AdapterError::InvalidInput("activation command"));
        }
        Ok(Self { program, args })
    }
}

impl From<ActivationCommand> for Vec<String> {
    fn from(command: ActivationCommand) -> Self {
        std::iter::once(command.program)
            .chain(command.args)
            .collect()
    }
}

/// An agent's whole environment. It carries the run's credential, so it shows only names.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Environment(pub Vec<(String, String)>);

impl std::fmt::Debug for Environment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

/// How an agent is run, as the operator configured it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSettings {
    /// The command.
    pub command: ActivationCommand,
    /// The directory it works in. Only one in a virtual machine can have none.
    pub workspace: Option<PathBuf>,
    /// Whether it runs inside the platform's confinement (X2) or directly as this user (X0).
    pub confined: bool,
    /// How long a run may take, in milliseconds.
    pub limit_ms: u64,
    /// Its whole environment. Nothing else of the daemon's is inherited.
    pub environment: Environment,
    /// Cores a confined agent may not run on (§7.11 T-CELL).
    pub excluded_cores: Vec<usize>,
}

/// A run that validated wakes authorize. It can be made only from the dispatch evidence of
/// messages that passed the pipeline and the gates and that name this agent (§11.4): a ping,
/// a forged delivery or a message for someone else never becomes one.
#[derive(Debug)]
pub struct Activation {
    plan: Plan,
}

/// What the keeper is told, on its standard input.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    directory: PathBuf,
    settings: RunSettings,
    briefing: String,
}

/// That validated wakes authorize a run, and the briefing it gets. Whoever holds one still needs
/// the operator's own settings to run anything: it names no program. A system install's service
/// gives it to the starter in the operator's session (§17.5), which has them.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct Authorized {
    briefing: String,
}

/// Inputs to Tier D admission, without the briefing or the power to launch.
#[derive(Serialize, Deserialize)]
pub struct WakeBatch {
    agent: PrincipalId,
    wakes: Vec<(
        rtk_types::WakeLevel,
        std::collections::BTreeSet<PrincipalId>,
    )>,
}

impl WakeBatch {
    pub const MACHINE: &'static str = "runtime.activation.authorize";

    pub fn decide(&self) -> bool {
        !self.wakes.is_empty()
            && self
                .wakes
                .iter()
                .all(|(level, targets)| WakeCleared::starts_from(*level, targets, self.agent))
    }
}

impl Authorized {
    /// Authorize a run of `agent` for `wakes`, which must all have reached it as wakes.
    pub fn by<'a>(
        agent: PrincipalId,
        wakes: impl IntoIterator<Item = &'a WakeCleared>,
        briefing: &Rendered,
    ) -> Result<Self, AdapterError> {
        Self::by_traced(agent, wakes, briefing, None)
    }

    /// Observe the same admission that supplies the launch capability.
    pub fn by_traced<'a>(
        agent: PrincipalId,
        wakes: impl IntoIterator<Item = &'a WakeCleared>,
        briefing: &Rendered,
        trace: Option<(&dyn rtk_env::TraceSink, rtk_types::Timestamp)>,
    ) -> Result<Self, AdapterError> {
        let batch = WakeBatch {
            agent,
            wakes: wakes
                .into_iter()
                .map(|wake| (wake.level(), wake.targets().clone()))
                .collect(),
        };
        let allowed = batch.decide();
        if let Some((sink, at)) = trace {
            sink.record(rtk_env::TraceRecord::new(
                WakeBatch::MACHINE,
                rtk_codec::to_vec(&batch).unwrap_or_default(),
                rtk_codec::to_vec(&allowed).unwrap_or_default(),
                at,
            ));
        }
        if !allowed {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Agent,
                "activation requires a nonempty batch of wakes for this agent",
                agent,
                count = batch.wakes.len()
            );
            return Err(AdapterError::NotValidated);
        }
        Ok(Self {
            briefing: briefing.text.clone(),
        })
    }

    /// Run it as `settings` say, with its record in `directory`.
    pub fn with(self, settings: RunSettings, directory: PathBuf) -> Activation {
        Activation {
            plan: Plan {
                directory,
                settings,
                briefing: self.briefing,
            },
        }
    }
}

impl Activation {
    /// Authorize a run of `agent` for `wakes`, which must all have reached it as wakes.
    pub fn authorize<'a>(
        agent: PrincipalId,
        wakes: impl IntoIterator<Item = &'a WakeCleared>,
        settings: RunSettings,
        briefing: &Rendered,
        directory: PathBuf,
    ) -> Result<Self, AdapterError> {
        Ok(Authorized::by(agent, wakes, briefing)?.with(settings, directory))
    }

    /// Start the keeper, which starts the agent. `keeper` runs [`keep`] on its standard input.
    pub fn launch(self, mut keeper: Command) -> Result<Run, AdapterError> {
        let plan = serde_json::to_vec(&self.plan)
            .ok()
            .filter(|plan| plan.len() <= MAX_PLAN)
            .ok_or(AdapterError::RecordTooLarge)?;
        create_private_directory(&self.plan.directory)?;
        // The keeper outlives a signal sent to the daemon's process group, so that it can end
        // the agent and record how.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut keeper, 0);
        let mut child = keeper.stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        let sent = child
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
            .and_then(|stdin| {
                stdin.write_all(&(plan.len() as u64).to_be_bytes())?;
                stdin.write_all(&plan)?;
                stdin.flush()
            });
        if let Err(error) = sent {
            // Without its plan the keeper ends by itself and launches nothing.
            drop(child.stdin.take());
            let _ = child.wait();
            return Err(error.into());
        }
        Ok(Run {
            child,
            directory: self.plan.directory,
        })
    }
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "end", content = "detail")]
pub enum RunEnd {
    /// The command read the whole briefing and exited with success.
    Completed,
    /// The command could not be started.
    StartFailed(String),
    /// The confinement could not be constructed; the command did not run.
    ConfinementAbsent(String),
    /// The command exited with this status.
    Exited(i32),
    /// A signal ended the command.
    Killed,
    /// The command exited with success without reading the briefing.
    BriefingUnread,
    /// The command ran past its limit and was stopped.
    TimeLimit,
    /// The daemon stopped or failed while the command ran, and the command was stopped.
    Interrupted,
    /// A stop of execution was raised over the command's work, and the daemon ended it (§14.5).
    /// The keeper only knows that it was told to end; whoever told it says this.
    Stopped,
}

impl RunEnd {
    /// The typed outcome of a run that did not complete.
    pub fn failure(&self) -> Option<Outcome> {
        match self {
            Self::Completed => None,
            Self::ConfinementAbsent(_) => Some(Outcome::CapabilityAbsent),
            Self::TimeLimit => Some(Outcome::TimedOut),
            _ => Some(Outcome::Failed),
        }
    }

    /// One line for the operator.
    pub fn describe(&self) -> String {
        match self {
            Self::Completed => "completed".into(),
            Self::StartFailed(reason) => format!("the command could not start: {reason}"),
            Self::ConfinementAbsent(layer) => {
                format!("confinement could not be constructed: {layer}")
            }
            Self::Exited(code) => format!("the command exited with status {code}"),
            Self::Killed => "a signal ended the command".into(),
            Self::BriefingUnread => "the command did not read the briefing".into(),
            Self::TimeLimit => "the command ran past its time limit".into(),
            Self::Interrupted => "the daemon stopped while the command ran".into(),
            Self::Stopped => {
                "work was stopped in a space it was woken from; the wakes wait for the stop to be lifted"
                    .into()
            }
        }
    }
}

/// The class an agent really got, from the construction it runs in (§12.6, §17.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunClass {
    /// What Ratatoskr can stop the agent from doing.
    pub enforcement: EnforcementClass,
    /// How separated the custodian is from it.
    pub custodian: CustodianClass,
}

impl RunClass {
    /// An agent started directly as the daemon's user: its tools, files and network are
    /// outside Ratatoskr.
    pub const UNCONFINED: RunClass = RunClass {
        enforcement: EnforcementClass::X0,
        custodian: CustodianClass::Sc3,
    };
}

#[derive(Debug, Serialize, Deserialize)]
struct AgentRecord {
    class: RunClass,
    /// The agent's process group and its leader's start time, where this process can name them.
    process: Option<(i32, u64)>,
}

/// A run in progress. Dropping it stops the agent.
#[derive(Debug)]
pub struct Run {
    child: Child,
    directory: PathBuf,
}

impl Run {
    /// What became of the run: [`Recovered::Ending`] until it is over. Never blocks.
    pub fn poll(&mut self) -> Result<Recovered, AdapterError> {
        if self.child.try_wait()?.is_none() {
            return Ok(Recovered::Ending);
        }
        recover(&self.directory)
    }

    /// The class the agent got, once it is running.
    pub fn class(&self) -> Option<RunClass> {
        read_record::<AgentRecord>(&self.directory.join(AGENT)).map(|record| record.class)
    }

    /// Tell the keeper to end the agent. [`poll`](Self::poll) reports when it has.
    pub fn stop(&mut self) {
        drop(self.child.stdin.take());
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop();
        let _ = self.child.try_wait();
    }
}

/// What a run's directory says about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Recovered {
    /// The command never ran, and now never will.
    NotStarted,
    /// The keeper still has the agent, or is ending it.
    Ending,
    /// The run is over.
    Ended(RunEnd),
}

/// Filesystem observations for §15.4. Exit diagnostics stay out of the trace.
#[derive(Clone, Serialize, Deserialize)]
pub enum RecoveryInput {
    Absent,
    Locked,
    Exit(#[serde(with = "ExitCode")] RunEnd),
    MarkerCreated(bool),
}

// The keeper's tagged JSON representation cannot be decoded by RCE.
#[derive(Serialize, Deserialize)]
#[serde(remote = "RunEnd")]
enum ExitCode {
    Completed,
    StartFailed(String),
    ConfinementAbsent(String),
    Exited(i32),
    Killed,
    BriefingUnread,
    TimeLimit,
    Interrupted,
    Stopped,
}

impl RecoveryInput {
    pub fn decide(self) -> Recovered {
        match self {
            Self::Absent | Self::MarkerCreated(true) => Recovered::NotStarted,
            Self::Locked => Recovered::Ending,
            Self::Exit(end) => Recovered::Ended(end),
            Self::MarkerCreated(false) => Recovered::Ended(RunEnd::Interrupted),
        }
    }
}

/// Record the keeper's real observations, excluding any diagnostic text.
pub fn recover_traced(
    directory: &Path,
    sink: &dyn rtk_env::TraceSink,
    at: rtk_types::Timestamp,
) -> Result<Recovered, AdapterError> {
    let mut input = observe(directory)?;
    let decision = input.clone().decide();
    if let RecoveryInput::Exit(RunEnd::StartFailed(text) | RunEnd::ConfinementAbsent(text)) =
        &mut input
    {
        text.clear();
    }
    let mut recorded = decision.clone();
    if let Recovered::Ended(RunEnd::StartFailed(text) | RunEnd::ConfinementAbsent(text)) =
        &mut recorded
    {
        text.clear();
    }
    sink.record(rtk_env::TraceRecord::new(
        "runtime.activation",
        rtk_codec::to_vec(&input).unwrap_or_default(),
        rtk_codec::to_vec(&recorded).unwrap_or_default(),
        at,
    ));
    Ok(decision)
}

/// Settle a run whose launcher is gone. After [`Recovered::NotStarted`] or
/// [`Recovered::Ended`] no process of the run is left that could still act on the wake, as far
/// as the platform lets this process establish it.
pub fn recover(directory: &Path) -> Result<Recovered, AdapterError> {
    Ok(observe(directory)?.decide())
}

fn observe(directory: &Path) -> Result<RecoveryInput, AdapterError> {
    match fs::symlink_metadata(directory) {
        Ok(_) => {}
        // Nothing can have run from a directory that was never made.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(RecoveryInput::Absent);
        }
        Err(error) => return Err(error.into()),
    }
    let lock = open_lock(directory)?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Ok(RecoveryInput::Locked),
        Err(fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    if let Some(end) = read_record(&directory.join(EXIT)) {
        return Ok(RecoveryInput::Exit(end));
    }
    if create_marker(directory)? {
        return Ok(RecoveryInput::MarkerCreated(true));
    }
    // The keeper was killed before it could end the agent.
    if let Some(AgentRecord {
        process: Some((group, started)),
        ..
    }) = read_record(&directory.join(AGENT))
    {
        end_orphan(group, started);
    }
    Ok(RecoveryInput::MarkerCreated(false))
}

fn create_private_directory(directory: &Path) -> io::Result<()> {
    if let Some(parent) = directory.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(directory)
    }
    #[cfg(windows)]
    {
        rtk_crypto::private_fs::directory(directory)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::create_dir(directory)
    }
}

fn open_lock(directory: &Path) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory.join(LOCK))
}

/// Create `started`. `false` when it exists.
fn create_marker(directory: &Path) -> io::Result<bool> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(STARTED))
    {
        Ok(file) => {
            file.sync_all()?;
            rtk_crypto::private_fs::sync_directory(directory)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

fn read_record<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_RECORD)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_record(directory: &Path, name: &str, record: &impl Serialize) -> io::Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    file.write_all(&serde_json::to_vec(record)?)?;
    file.as_file().sync_all()?;
    file.persist(directory.join(name))
        .map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)
}

/// An agent the keeper started inside the platform's confinement.
pub trait Confined {
    /// The class the live construction earns.
    fn class(&self) -> RunClass;
    /// The end of the agent, once it has ended: its exit status, or `None` for a signal.
    fn try_wait(&mut self) -> io::Result<Option<Option<i32>>>;
    /// End every process of the confinement.
    fn terminate(&mut self);
    /// Whether the agent left part of the briefing unread. Asked after it was terminated.
    fn left_unread(&mut self) -> bool;
}

/// Start `settings.command` confined, with `briefing` on its standard input. The error names the
/// layer that is missing.
pub type Confine = fn(&RunSettings, String) -> Result<Box<dyn Confined>, String>;

/// The keeper's whole life: read a plan from `input`, run the agent, record how it ended. The
/// end of `input` is the daemon's end, or its order to stop.
pub fn keep(mut input: impl Read + Send + 'static, confine: Confine) -> Result<(), AdapterError> {
    let mut length = [0; 8];
    input.read_exact(&mut length)?;
    let length = u64::from_be_bytes(length);
    if length > MAX_PLAN as u64 {
        return Err(AdapterError::RecordTooLarge);
    }
    let mut plan = vec![0; length as usize];
    input.read_exact(&mut plan)?;
    let plan: Plan =
        serde_json::from_slice(&plan).map_err(|_| AdapterError::InvalidInput("activation plan"))?;

    let lock = open_lock(&plan.directory)?;
    // A recovering daemon holds it only while it decides this run.
    lock.lock()?;
    let stop = Arc::new(AtomicBool::new(false));
    let watched = Arc::clone(&stop);
    std::thread::spawn(move || {
        let _ = input.read(&mut [0]);
        watched.store(true, Ordering::Release);
    });
    if stop.load(Ordering::Acquire) || !create_marker(&plan.directory)? {
        return Ok(());
    }
    let end = if plan.settings.confined {
        run_confined(&plan, &stop, confine)?
    } else {
        run_unconfined(&plan, &stop)?
    };
    write_record(&plan.directory, EXIT, &end)?;
    drop(lock);
    Ok(())
}

/// A briefing on its way to an agent. A pipe takes a whole briefing before anybody reads it, so
/// that it was written says nothing; what is still in it when the agent has ended does.
pub struct GivenBriefing<R> {
    unread: R,
}

impl<R: Read> GivenBriefing<R> {
    /// Write `briefing` without waiting for the agent. `unread` is a second hold on the end the
    /// agent reads from.
    pub fn write(mut writer: impl Write + Send + 'static, unread: R, briefing: String) -> Self {
        std::thread::spawn(move || writer.write_all(briefing.as_bytes()));
        Self { unread }
    }

    /// Whether the agent, which has ended with every process that could still read, left any of
    /// it. What it left is read here, so the writer always finishes.
    pub fn left_unread(mut self) -> bool {
        let mut left = false;
        let mut rest = [0; 8192];
        loop {
            match self.unread.read(&mut rest) {
                Ok(0) => return left,
                Ok(_) => left = true,
                // The agent shared this end and may have made it non-blocking.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(POLL);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return true,
            }
        }
    }
}

/// Wait for the agent to end, its limit, or the order to stop.
fn supervise<T>(
    limit_ms: u64,
    stop: &AtomicBool,
    mut ended: impl FnMut() -> io::Result<Option<T>>,
) -> io::Result<Result<T, RunEnd>> {
    let deadline = Instant::now().checked_add(Duration::from_millis(limit_ms));
    loop {
        if let Some(status) = ended()? {
            return Ok(Ok(status));
        }
        if stop.load(Ordering::Acquire) {
            return Ok(Err(RunEnd::Interrupted));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Ok(Err(RunEnd::TimeLimit));
        }
        std::thread::sleep(POLL);
    }
}

fn run_confined(plan: &Plan, stop: &AtomicBool, confine: Confine) -> Result<RunEnd, AdapterError> {
    let mut agent = match confine(&plan.settings, plan.briefing.clone()) {
        Ok(agent) => agent,
        Err(layer) => return Ok(RunEnd::ConfinementAbsent(layer)),
    };
    let record = AgentRecord {
        class: agent.class(),
        process: None,
    };
    write_record(&plan.directory, AGENT, &record)?;
    let end = supervise(plan.settings.limit_ms, stop, || agent.try_wait());
    agent.terminate();
    Ok(match end? {
        Ok(Some(0)) if agent.left_unread() => RunEnd::BriefingUnread,
        Ok(Some(0)) => RunEnd::Completed,
        Ok(Some(code)) => RunEnd::Exited(code),
        Ok(None) => RunEnd::Killed,
        Err(end) => end,
    })
}

fn run_unconfined(plan: &Plan, stop: &AtomicBool) -> Result<RunEnd, AdapterError> {
    let settings = &plan.settings;
    let workspace = (settings.workspace.as_deref())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let (reader, writer) = io::pipe()?;
    let mut command = Command::new(settings.command.program());
    command
        .args(settings.command.args())
        .stdin(reader.try_clone()?)
        .current_dir(workspace)
        .env_clear()
        .envs(
            settings
                .environment
                .0
                .iter()
                .map(|(name, value)| (name, value)),
        )
        // What an agent prints can repeat sealed content; it is kept nowhere (§8).
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Ok(RunEnd::StartFailed(error.kind().to_string())),
    };
    let record = AgentRecord {
        class: RunClass::UNCONFINED,
        process: process_identity(child.id()),
    };
    if let Err(error) = write_record(&plan.directory, AGENT, &record) {
        end_group(&mut child);
        return Err(error.into());
    }
    let briefing = GivenBriefing::write(writer, reader, plan.briefing.clone());
    let end = supervise(settings.limit_ms, stop, || child.try_wait());
    // The run is over for every process it started that stayed in its group.
    end_group(&mut child);
    Ok(match end? {
        Ok(status) if status.success() => {
            if briefing.left_unread() {
                RunEnd::BriefingUnread
            } else {
                RunEnd::Completed
            }
        }
        Ok(status) => status.code().map_or(RunEnd::Killed, RunEnd::Exited),
        Err(end) => end,
    })
}

/// Ask the agent's process group to end, then make it.
#[cfg(unix)]
fn end_group(child: &mut Child) {
    use nix::sys::signal::{Signal, killpg};
    let Ok(group) = i32::try_from(child.id()).map(nix::unistd::Pid::from_raw) else {
        return;
    };
    let deadline = Instant::now() + GRACE;
    let _ = killpg(group, Signal::SIGTERM);
    while matches!(child.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(POLL);
    }
    let _ = killpg(group, Signal::SIGKILL);
    let _ = child.wait();
}

#[cfg(not(unix))]
fn end_group(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// The process group and start time of `pid`. The start time tells it from a later process with
/// the same number.
fn process_identity(pid: u32) -> Option<(i32, u64)> {
    Some((i32::try_from(pid).ok()?, start_time(pid)?))
}

#[cfg(target_os = "linux")]
fn start_time(pid: u32) -> Option<u64> {
    // Field 22 of proc_pid_stat(5); the name in parentheses can hold anything.
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

#[cfg(not(target_os = "linux"))]
fn start_time(_pid: u32) -> Option<u64> {
    None
}

#[cfg(unix)]
fn end_orphan(group: i32, started: u64) {
    if u32::try_from(group).ok().and_then(start_time) == Some(started) {
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(group),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
}

#[cfg(not(unix))]
fn end_orphan(_group: i32, _started: u64) {}
