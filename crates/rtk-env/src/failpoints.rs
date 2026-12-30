//! Named failpoints at persistence boundaries (§15.4 real-runtime fault injection).
//!
//! A failpoint is compiled into every build and is inert until configured. Configuration
//! comes from `RTK_FAILPOINTS`, read once on first use, as a comma-separated list of
//! `name=action` entries:
//!
//! - `crash`: write a line naming the failpoint to stderr, flush it, and
//!   `std::process::abort()`. Nothing else runs, as with `kill -9`.
//! - `error`: return [`FailpointError`]; the caller maps it to the typed failure that site
//!   produces in reality (for example `journal-unavailable`).
//! - `sleep(ms)`: block the calling thread for `ms` milliseconds, or until the entry is changed
//!   or removed, then continue.
//!
//! Example: `RTK_FAILPOINTS=executor.after_journal=crash,journal.append=sleep(250)`.
//! A malformed `RTK_FAILPOINTS` aborts the process at first use with a message, so a typo
//! in a fault-injection run is never mistaken for a pass.
//!
//! Tests running in one process can also [`set`] and [`remove`] single entries.
//!
//! A crash raises `SIGABRT`; harnesses that crash child processes on purpose should run
//! them with a zero core-file limit (`ulimit -c 0`) so no core dumps accumulate.

use rtk_types::{HasOutcome, Outcome};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once, RwLock, mpsc};
use std::time::{Duration, Instant};

/// The environment variable holding the failpoint configuration.
pub const ENV_VAR: &str = "RTK_FAILPOINTS";

const MAX_NAME_LEN: usize = 128;

/// What a configured failpoint does when reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Abort the process after flushing a line to stderr.
    Crash,
    /// Return [`FailpointError`] to the caller.
    Error,
    /// Block the thread for this many milliseconds, or until the entry is changed or removed, then
    /// continue.
    Sleep(u64),
}

/// The error a failpoint configured with `error` returns.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("failpoint {name} injected an error")]
pub struct FailpointError {
    name: String,
}

impl FailpointError {
    /// The failpoint that fired.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl HasOutcome for FailpointError {
    /// `failed`. Callers normally map the error to the outcome their site produces.
    fn outcome(&self) -> Outcome {
        Outcome::Failed
    }
}

/// A malformed failpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("malformed {ENV_VAR} entry {entry}: {reason}")]
pub struct ConfigError {
    entry: usize,
    reason: &'static str,
}

impl HasOutcome for ConfigError {
    fn outcome(&self) -> Outcome {
        Outcome::Malformed
    }
}

/// Evaluates the failpoint `name`: `Ok(())` unless it is configured to fail here.
///
/// ```
/// fn append() -> Result<(), rtk_env::FailpointError> {
///     rtk_env::failpoint!("journal.append")?;
///     Ok(())
/// }
/// assert!(append().is_ok());
/// ```
#[macro_export]
macro_rules! failpoint {
    ($name:expr) => {
        $crate::failpoints::eval($name)
    };
}

static ENV_LOADED: Once = Once::new();
static ACTIVE: AtomicBool = AtomicBool::new(false);
static TABLE: RwLock<BTreeMap<String, Entry>> = RwLock::new(BTreeMap::new());

/// A one-shot pause for a real runtime test. Drop it to release the thread
/// stopped at the named persistence boundary, including on test failure.
pub struct Pause {
    name: &'static str,
    entered: Arc<AtomicBool>,
    release: mpsc::Sender<()>,
}

struct Stop {
    entered: Arc<AtomicBool>,
    wait: mpsc::Receiver<()>,
}

static PAUSES: Mutex<BTreeMap<&'static str, Stop>> = Mutex::new(BTreeMap::new());

/// Pause the next visit to this name before evaluating any configured action.
pub fn pause(name: &'static str) -> Pause {
    let (release, wait) = mpsc::channel();
    let entered = Arc::new(AtomicBool::new(false));
    PAUSES.lock().unwrap_or_else(|e| e.into_inner()).insert(
        name,
        Stop {
            entered: entered.clone(),
            wait,
        },
    );
    ACTIVE.store(true, Ordering::Release);
    Pause {
        name,
        entered,
        release,
    }
}

impl Pause {
    /// Release just this invocation with an injected error. Concurrent visits
    /// to the same name continue normally.
    pub fn fail(self) {
        let _ = self.release.send(());
    }

    /// Whether the calling thread reached this pause.
    pub fn entered(&self) -> bool {
        self.entered.load(Ordering::Acquire)
    }
}

impl Drop for Pause {
    fn drop(&mut self) {
        let mut pauses = PAUSES.lock().unwrap_or_else(|e| e.into_inner());
        if pauses
            .get(self.name)
            .is_some_and(|p| Arc::ptr_eq(&p.entered, &self.entered))
        {
            pauses.remove(self.name);
        }
    }
}

/// Parses a configuration string into `(name, action)` entries. An empty string is an empty
/// configuration.
pub fn parse(spec: &str) -> Result<Vec<(String, Action)>, ConfigError> {
    spec.split(',')
        .map(str::trim)
        .enumerate()
        .filter(|(_, entry)| !entry.is_empty())
        .map(|(index, entry)| {
            parse_entry(entry).map_err(|reason| ConfigError {
                entry: index,
                reason,
            })
        })
        .collect()
}

fn parse_entry(entry: &str) -> Result<(String, Action), &'static str> {
    let (name, action) = entry.split_once('=').ok_or("expected name=action")?;
    let (name, action) = (name.trim(), action.trim());
    let valid_name = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid_name {
        return Err("invalid failpoint name");
    }
    let action = match action {
        "crash" => Action::Crash,
        "error" => Action::Error,
        other => {
            let ms = other
                .strip_prefix("sleep(")
                .and_then(|rest| rest.strip_suffix(')'))
                .ok_or("unknown action")?;
            Action::Sleep(ms.parse().map_err(|_| "invalid sleep milliseconds")?)
        }
    };
    Ok((name.to_owned(), action))
}

fn load_env() {
    let spec = match std::env::var(ENV_VAR) {
        Ok(spec) => spec,
        Err(std::env::VarError::NotPresent) => return,
        Err(std::env::VarError::NotUnicode(_)) => {
            abort_malformed(format_args!("malformed {ENV_VAR}: not valid UTF-8"))
        }
    };
    match parse(&spec) {
        Ok(entries) => {
            for (name, action) in entries {
                insert(name, action);
            }
        }
        Err(err) => abort_malformed(format_args!("{err}")),
    }
}

/// A fault-injection run with an unusable configuration must not pass as a clean run.
fn abort_malformed(message: std::fmt::Arguments<'_>) -> ! {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "rtk failpoints: {message}");
    let _ = stderr.flush();
    std::process::abort()
}

#[derive(Clone)]
enum Entry {
    Crash,
    Error,
    Sleep(SleepHandle),
}

#[derive(Default)]
struct State {
    first: Option<Instant>,
    released: bool,
}

/// Observes the first evaluation of one installed sleep, even when the
/// same name is reused. Dropping a handle does not change the configuration.
#[derive(Clone)]
pub struct SleepHandle {
    run: fn(&dyn Fn()),
    duration: Duration,
    shared: Arc<(Mutex<State>, Condvar)>,
}

impl SleepHandle {
    fn block(&self) {
        let (state, changed) = &*self.shared;
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        if state.first.is_none() && !state.released {
            state.first = Some(Instant::now());
            changed.notify_all();
        }
        // Each evaluation gets its full interval. Waiting unlocks the same
        // mutex the observer takes, so it cannot signal before entry.
        drop(
            changed
                .wait_timeout_while(state, self.duration, |s| !s.released)
                .unwrap_or_else(|e| e.into_inner()),
        );
    }

    fn release(&self) {
        let (state, changed) = &*self.shared;
        state.lock().unwrap_or_else(|e| e.into_inner()).released = true;
        changed.notify_all();
    }

    /// Block the observing thread until the first worker is held. Returns
    /// false on timeout, expiry, removal or replacement.
    pub fn wait_until_held(&self, timeout: Duration) -> bool {
        let (state, changed) = &*self.shared;
        let state = state.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _) = changed
            .wait_timeout_while(state, timeout, |s| s.first.is_none() && !s.released)
            .unwrap_or_else(|e| e.into_inner());
        !state.released && state.first.is_some_and(|at| at.elapsed() < self.duration)
    }

    /// Whether the first worker is still paused. A later arrival cannot
    /// make this true again after the first worker's timeout.
    pub fn is_held(&self) -> bool {
        self.wait_until_held(Duration::ZERO)
    }
}

fn replace(name: String, entry: Entry) {
    let mut table = TABLE.write().unwrap_or_else(|e| e.into_inner());
    if let Some(Entry::Sleep(old)) = table.insert(name, entry) {
        old.release();
    }
    ACTIVE.store(true, Ordering::Release);
}

/// Install a sleep with a hang guard in milliseconds and observe its first worker.
pub fn set_sleep(name: &str, millis: u64) -> SleepHandle {
    set_sleep_with(name, millis, |wait| wait())
}

/// As [`set_sleep`], with a synchronous blocking region supplied by
/// the test runtime. `run` must call the wait once before returning.
pub fn set_sleep_with(name: &str, millis: u64, run: fn(&dyn Fn())) -> SleepHandle {
    ENV_LOADED.call_once(load_env);
    install_sleep(name.to_owned(), millis, run)
}

fn install_sleep(name: String, millis: u64, run: fn(&dyn Fn())) -> SleepHandle {
    let handle = SleepHandle {
        run,
        duration: Duration::from_millis(millis),
        shared: Arc::default(),
    };
    replace(name, Entry::Sleep(handle.clone()));
    handle
}

fn insert(name: String, action: Action) {
    match action {
        Action::Crash => replace(name, Entry::Crash),
        Action::Error => replace(name, Entry::Error),
        Action::Sleep(ms) => {
            install_sleep(name, ms, |wait| wait());
        }
    }
}

/// Configures `name` in this process, replacing any earlier action for it.
pub fn set(name: &str, action: Action) {
    ENV_LOADED.call_once(load_env);
    insert(name.to_owned(), action);
}

/// Clears `name` in this process.
pub fn remove(name: &str) {
    ENV_LOADED.call_once(load_env);
    let mut table = TABLE
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(Entry::Sleep(old)) = table.remove(name) {
        old.release();
    }
}

fn configured(name: &str) -> Option<Entry> {
    let table = TABLE
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    table.get(name).cloned()
}

/// Evaluates a failpoint; use the [`failpoint!`](crate::failpoint) macro at call sites.
/// When nothing is configured this is two atomic loads.
pub fn eval(name: &str) -> Result<(), FailpointError> {
    ENV_LOADED.call_once(load_env);
    if !ACTIVE.load(Ordering::Acquire) {
        return Ok(());
    }
    let stop = PAUSES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(name);
    if let Some(stop) = stop {
        stop.entered.store(true, Ordering::Release);
        if stop.wait.recv().is_ok() {
            return Err(FailpointError {
                name: name.to_owned(),
            });
        }
    }
    match configured(name) {
        None => Ok(()),
        Some(Entry::Error) => Err(FailpointError {
            name: name.to_owned(),
        }),
        Some(Entry::Sleep(handle)) => {
            (handle.run)(&|| handle.block());
            Ok(())
        }
        Some(Entry::Crash) => {
            crate::log::exit(false);
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "rtk failpoint {name}: crash");
            let _ = stderr.flush();
            std::process::abort()
        }
    }
}

type AsyncPause = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;
static ASYNC_PAUSES: std::sync::OnceLock<std::sync::Mutex<BTreeMap<&'static str, AsyncPause>>> =
    std::sync::OnceLock::new();

/// Arrange one in-process rendezvous at a named async boundary (§15.4).
/// Tests can signal entry and await release without blocking an executor thread.
pub fn pause_once(name: &'static str, pause: impl Future<Output = ()> + Send + 'static) {
    ASYNC_PAUSES
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(name, Box::pin(pause));
}

/// Take the configured pause before polling it, so other callers keep moving.
pub async fn rendezvous(name: &'static str) {
    let Some(pauses) = ASYNC_PAUSES.get() else {
        return;
    };
    let pause = pauses
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(name);
    if let Some(pause) = pause {
        pause.await;
    }
}
