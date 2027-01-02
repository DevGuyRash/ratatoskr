//! Local diagnostics (§§7.5, 7.11, 9.3, 16.2d, 17.5). No subscriber consumes arbitrary
//! tracing fields. The only producer queue accepts the private Record type.
//!
//! The ordinary form accepts only literal sentences and individually admitted types.
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! let private = "runtime text";
//! note!(Warn, Step::Api, private);
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = "text");
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = String::new());
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = [0u8; 32]);
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = vec![0u8]);
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = std::io::Error::other("private"));
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = format_args!("{:?}", 1));
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = format_args!("{}", 1));
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! note!(Warn, Step::Api, "refused", cause = rtk_types::Kind::Text);
//! ```
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! fn reject(handle: rtk_types::SecretHandle) {
//!     note!(Info, Step::Api, "handle selected", handle);
//! }
//! ```
//! A link's identifier is part of what its holder has.
//! ```compile_fail
//! use rtk_env::log::{note, Step};
//! fn ended(link: rtk_types::LinkId) {
//!     note!(Info, Step::Api, "link ended", link);
//! }
//! ```
mod fields;
pub use crate::note;
#[doc(hidden)]
pub use fields::{__write_note, Form};
mod files;
pub use files::{Files, Filter, LEVELS, human, next_segment as segment, read, select};
use rtk_types::{AttemptId, HasOutcome, MessageRef, Outcome, RequestId};
use serde::Serialize;
use std::{
    cell::Cell,
    future::{Future, poll_fn},
    path::PathBuf,
    pin::pin,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const DEVELOPMENT: bool = cfg!(feature = "dev-logs");
#[cfg(feature = "dev-logs")]
pub const NOTICE: &str = "RTK DEV-LOGS: this build writes private contents to local logs readable by every process of this account";
#[cfg(not(feature = "dev-logs"))]
pub const NOTICE: &str = "Local diagnostic metadata, readable by every process of this account";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Program {
    Cli,
    Daemon,
    Broker,
    Mcp,
    Gateway,
    Custodian,
    Bridge,
    Media,
    Forwarder,
    Extension,
    Authority,
    Witness,
    Verifier,
    Keeper,
    Starter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Step {
    Process,
    Api,
    Tool,
    Client,
    Ipc,
    Network,
    Transaction,
    Journal,
    Agent,
    Attach,
    Consent,
    Disclosure,
    Operator,
    Discovery,
    Enrollment,
    Supervisor,
    Worker,
    Broker,
    Gateway,
    Media,
    Custodian,
    Bridge,
    CellPrepare,
    Extension,
    Challenge,
    Proof,
    Ownership,
    CellStart,
    CellReady,
    CellConfinement,
    Dns,
    Connect,
    Tls,
    Address,
    Port,
    Origin,
    Session,
    Admission,
    Readmission,
    Introductions,
    Archives,
    Reminders,
    Reception,
    Maintenance,
    Listener,
    Outbox,
    Delivery,
    Attempt,
    Message,
    Authentication,
    Policy,
    Deadline,
    Stream,
    Control,
    Storage,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Start,
    Stop,
    Exit,
    Cancelled,
    Panic,
    Failed,
    Refused,
    Retry,
    Link,
    Lost,
    Ready,
    Note,
    Change,
    Wait,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

#[derive(Serialize)]
struct Record {
    version: u8,
    time_us: u64,
    pid: u32,
    program: Program,
    story: String,
    level: Level,
    step: Step,
    event: Event,
    operation: Option<&'static str>,
    outcome: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sentence: Option<&'static str>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    fields: std::collections::BTreeMap<&'static str, fields::Value>,
    elapsed_us: Option<u64>,
    limit_us: Option<u64>,
    number: Option<u64>,
    request: Option<RequestId>,
    attempt: Option<AttemptId>,
    message: Option<MessageRef>,
    file: String,
    line: u32,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    detail_omitted: bool,
    dev: bool,
    #[cfg(feature = "dev-logs")]
    detail: Option<String>,
}

impl Record {
    fn locate(&mut self, site: &std::panic::Location<'_>) {
        self.file = source_file(site.file());
        self.line = site.line();
    }
}

fn micros(d: Duration) -> u64 {
    d.as_micros().min(u128::from(u64::MAX)) as u64
}
fn now() -> u64 {
    micros(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default(),
    )
}

/// Only for this machine's private channels. A diagnostic label grants no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Story(u128);

impl Story {
    pub fn fresh() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let nonce = NEXT.fetch_add(1, Relaxed);
        Self(
            (u128::from(now()) << 64)
                | (u128::from(std::process::id()) << 32)
                | u128::from(nonce as u32),
        )
    }
    pub fn local(wire: &str) -> Option<Self> {
        if wire.len() != 32 || !wire.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self(u128::from_str_radix(wire, 16).ok()?))
    }
    pub fn wire(self) -> String {
        format!("{:032x}", self.0)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Context {
    story: Option<Story>,
    quiet: bool,
    operation: Option<&'static str>,
}
thread_local! { static CURRENT: Cell<Context> = const { Cell::new(Context {story:None,quiet:false,operation:None}) }; }

impl Context {
    pub fn current() -> Self {
        CURRENT.get()
    }
    pub fn story(self) -> Option<Story> {
        if self.quiet { None } else { self.local_story() }
    }
    /// A private transport may pass an ID to correlate pre-delivery setup even when
    /// the observations that follow it are suppressed.
    pub fn local_story(self) -> Option<Story> {
        self.story.or_else(|| LOG.get().map(|l| l.root))
    }
    /// Only the launcher may use this, strictly before the first secret-dependent step.
    pub fn cell_preparation() -> Self {
        Self {
            quiet: false,
            ..Self::current()
        }
    }
    pub fn for_request(request: RequestId) -> Self {
        Self::incoming(Some(Story(u128::from_be_bytes(*request.as_bytes()))))
    }
    pub fn client() -> Self {
        let current = Self::current();
        if current.story.is_none() && LOG.get().is_some_and(|l| l.program != Program::Cli) {
            Self::incoming(None)
        } else {
            current
        }
    }
    pub fn incoming(story: Option<Story>) -> Self {
        Self {
            story: Some(story.unwrap_or_else(Story::fresh)),
            ..Self::current()
        }
    }
    /// Suppress the whole subtree, including nested network errors and panic callbacks.
    pub fn sealed(mut self) -> Self {
        self.quiet = true;
        self
    }
    /// Bind the API catalogue by index. Only the surface registry supplies the lookup.
    pub fn operation(mut self, index: usize) -> Self {
        self.operation = CATALOGUE.get().and_then(|lookup| lookup(index));
        self
    }
    pub fn enter<T>(self, action: impl FnOnce() -> T) -> T {
        struct Restore(Context);
        impl Drop for Restore {
            fn drop(&mut self) {
                CURRENT.set(self.0);
            }
        }
        let _restore = Restore(CURRENT.replace(self));
        action()
    }
    pub async fn scope<F: Future>(self, f: F) -> F::Output {
        let mut f = pin!(f);
        poll_fn(|cx| self.enter(|| f.as_mut().poll(cx))).await
    }
}

type Lookup = fn(usize) -> Option<&'static str>;
static CATALOGUE: OnceLock<Lookup> = OnceLock::new();
pub fn catalogue(lookup: Lookup) {
    let _ = CATALOGUE.set(lookup);
}

struct Logger {
    program: Program,
    root: Story,
    directory: PathBuf,
    sender: SyncSender<Command>,
    lost: AtomicU64,
}
enum Command {
    Write(Box<Record>),
    Flush(Box<Record>, SyncSender<()>),
}
static LOG: OnceLock<Logger> = OnceLock::new();

// Cargo normally supplies a workspace-relative name. Strip any absolute or
// remapped prefix. A panic in a dependency may only give us a basename.
fn source_file(file: &str) -> String {
    let file = file.replace('\\', "/");
    for (offset, _) in file.rmatch_indices("crates/") {
        let path = &file[offset..];
        if (offset == 0 || file[..offset].ends_with('/'))
            && path.starts_with("crates/rtk")
            && !path.split('/').any(|p| p == "..")
        {
            return path.to_owned();
        }
    }
    file.rsplit('/').next().unwrap_or_default().to_owned()
}

impl Logger {
    #[track_caller]
    fn record(&self, step: Step, event: Event, level: Level) -> Record {
        let context = Context::current();
        Record {
            version: 1,
            time_us: now(),
            pid: std::process::id(),
            program: self.program,
            story: context.story().unwrap_or(self.root).wire(),
            level,
            step,
            event,
            operation: context.operation,
            outcome: None,
            sentence: None,
            fields: Default::default(),
            elapsed_us: None,
            limit_us: None,
            number: None,
            request: None,
            attempt: None,
            message: None,
            file: source_file(std::panic::Location::caller().file()),
            line: std::panic::Location::caller().line(),
            detail_omitted: false,
            dev: DEVELOPMENT,
            #[cfg(feature = "dev-logs")]
            detail: None,
        }
    }
}

#[track_caller]
fn emit(step: Step, event: Event, level: Level, fields: impl FnOnce(&mut Record)) {
    let Some(log) = LOG.get() else { return };
    if Context::current().quiet {
        return;
    }
    let mut record = log.record(step, event, level);
    fields(&mut record);
    if (record.sentence.is_some() || record.outcome.is_some()) && !matches!(level, Level::Debug) {
        eprintln!("DIAG {} {}:{} {} {:?} {}", record.time_us % 1_000_000_000, record.file, record.line, record.sentence.unwrap_or(""), record.outcome, serde_json::to_string(&record.fields).unwrap_or_default());
    }
    if log
        .sender
        .try_send(Command::Write(Box::new(record)))
        .is_err()
    {
        log.lost.fetch_add(1, Relaxed);
    }
}

#[track_caller]
pub fn ready(step: Step) {
    emit(step, Event::Ready, Level::Info, |_| {});
}

#[track_caller]
pub fn failure(step: Step, outcome: &Outcome) {
    emit(step, Event::Failed, Level::Error, |r| {
        r.outcome = Some(outcome.diagnostic_name())
    });
}
#[track_caller]
pub fn retry(step: Step, number: u64, reason: &Outcome) {
    emit(step, Event::Retry, Level::Warn, |r| {
        r.number = Some(number);
        r.outcome = Some(reason.diagnostic_name())
    });
}
#[track_caller]
pub fn link(request: Option<RequestId>, attempt: Option<AttemptId>, message: Option<MessageRef>) {
    emit(Step::Delivery, Event::Link, Level::Info, |r| {
        r.request = request;
        r.attempt = attempt;
        r.message = message
    });
}

/// For a reviewed source outside credential handling. Bound causal chains too,
/// including a third-party error that returns itself as its source.
pub fn causes(error: &(dyn std::error::Error + 'static)) -> String {
    #[cfg(feature = "dev-logs")]
    {
        let mut message = error.to_string();
        let mut source = error.source();
        for _ in 0..8 {
            let Some(cause) = source else { break };
            if message.len() >= 2048 {
                break;
            }
            message.push_str(" <- ");
            message.push_str(&cause.to_string());
            source = cause.source();
        }
        message
    }
    #[cfg(not(feature = "dev-logs"))]
    {
        let _ = error;
        String::new()
    }
}

/// A start and exactly one completion, cancellation or unwind.
pub struct Span {
    step: Step,
    site: &'static std::panic::Location<'static>,
    start: Instant,
    limit: Option<u64>,
    context: Context,
    done: bool,
}
impl Span {
    #[track_caller]
    pub fn begin(step: Step, limit: Option<Duration>) -> Self {
        Self::at(step, limit, std::panic::Location::caller())
    }
    fn at(
        step: Step,
        limit: Option<Duration>,
        site: &'static std::panic::Location<'static>,
    ) -> Self {
        let limit = limit.map(micros);
        emit(step, Event::Start, Level::Info, |r| {
            r.locate(site);
            r.limit_us = limit;
        });
        Self {
            step,
            site,
            start: Instant::now(),
            limit,
            context: Context::current(),
            done: false,
        }
    }
    fn close(&mut self, event: Event, level: Level, outcome: Option<&Outcome>) {
        self.done = true;
        self.context.enter(|| {
            emit(self.step, event, level, |r| {
                r.locate(self.site);
                r.elapsed_us = Some(micros(self.start.elapsed()));
                r.limit_us = self.limit;
                r.outcome = outcome.map(Outcome::diagnostic_name);
            })
        });
    }
    pub fn finish(mut self, outcome: Option<&Outcome>) {
        self.close(
            Event::Stop,
            if outcome.is_some() {
                Level::Warn
            } else {
                Level::Info
            },
            outcome,
        );
    }
    pub fn result<T, E: HasOutcome>(self, result: Result<T, E>) -> Result<T, E> {
        self.finish(result.as_ref().err().map(HasOutcome::outcome).as_ref());
        result
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if !self.done {
            self.close(
                if std::thread::panicking() {
                    Event::Panic
                } else {
                    Event::Cancelled
                },
                Level::Warn,
                None,
            );
        }
    }
}

#[track_caller]
pub fn observe<T, E: HasOutcome>(
    step: Step,
    limit: Option<Duration>,
    f: impl Future<Output = Result<T, E>>,
) -> impl Future<Output = Result<T, E>> {
    let site = std::panic::Location::caller();
    async move { Span::at(step, limit, site).result(f.await) }
}

/// Preserve the typed result at a transaction boundary, including rollback.
#[track_caller]
pub fn transaction<T, E: HasOutcome>(result: Result<T, E>) -> Result<T, E> {
    if let Err(error) = &result {
        failure(Step::Transaction, &error.outcome());
    }
    result
}

#[track_caller]
pub fn task<F: Future>(step: Step, f: F) -> impl Future<Output = F::Output> {
    let ctx = Context::current();
    let site = std::panic::Location::caller();
    ctx.scope(async move {
        let span = Span::at(step, None, site);
        let value = f.await;
        span.finish(None);
        value
    })
}

pub fn child_env() -> Vec<(&'static str, std::ffi::OsString)> {
    let mut vars = Vec::new();
    if let Some(log) = LOG.get() {
        vars.push(("RTK_LOG_DIRECTORY", log.directory.clone().into_os_string()));
        if let Some(id) = Context::current().story() {
            vars.push(("RTK_LOCAL_STORY", id.wire().into()));
        }
    }
    vars
}

pub fn directory() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("RTK_LOG_DIRECTORY")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
    {
        return Some(path);
    }
    #[cfg(feature = "dev-logs")]
    if let Ok(exe) = std::env::current_exe()
        && let Some(root) = exe.ancestors().skip(1).take(2).find(|dir| {
            dir.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("rtk-test-run-"))
        })
    {
        return Some(root.join("diagnostics"));
    }
    #[cfg(windows)]
    let home = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let home = std::env::home_dir();
    home.filter(|p| p.is_absolute())
        .map(|p| p.join(".ratatoskr-logs"))
}

#[track_caller]
pub fn start(program: Program, directory: Option<PathBuf>, files: Files) {
    #[cfg(feature = "dev-logs")]
    {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{NOTICE}");
    }
    let Some(directory) = directory.or_else(self::directory) else {
        return;
    };
    let root = std::env::var("RTK_LOCAL_STORY")
        .ok()
        .and_then(|s| Story::local(&s))
        .unwrap_or_else(Story::fresh);
    let (sender, rx) = mpsc::sync_channel(2048);
    if LOG
        .set(Logger {
            program,
            root,
            directory,
            sender,
            lost: AtomicU64::new(0),
        })
        .is_err()
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("rtk-diagnostics".into())
        .spawn(move || files::run(files, rx));
    let old = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if !Context::current().quiet && std::thread::current().name() != Some("rtk-diagnostics") {
            flush(Event::Panic, Level::Error, |r| {
                if let Some(site) = info.location() {
                    r.locate(site);
                }
            });
        }
        old(info);
    }));
    emit(Step::Process, Event::Start, Level::Info, |_| {});
}

// The terminal record and the sync acknowledgement travel together. Even if ordinary
// events have filled the queue it cannot sync successfully without the last record.
#[track_caller]
fn flush(event: Event, level: Level, fields: impl FnOnce(&mut Record)) {
    let Some(log) = LOG.get() else { return };
    if Context::current().quiet {
        return;
    }
    let mut record = log.record(Step::Process, event, level);
    fields(&mut record);
    let (reply, rx) = mpsc::sync_channel(1);
    let mut command = Command::Flush(Box::new(record), reply);
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        match log.sender.try_send(command) {
            Ok(()) => {
                let _ = rx.recv_timeout(until.saturating_duration_since(Instant::now()));
                return;
            }
            Err(mpsc::TrySendError::Disconnected(_)) => return,
            Err(mpsc::TrySendError::Full(pending)) => command = pending,
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Call before process::exit, which does not run destructors.
#[track_caller]
pub fn exit(success: bool) {
    let level = if success { Level::Info } else { Level::Error };
    flush(Event::Exit, level, |r| {
        if !success {
            r.outcome = Some(Outcome::Failed.diagnostic_name());
        }
    });
}

// Strip each address fragment separately. A hash in prose, a source location
// or an issue number is ordinary text. Keep the rest of a chain of causes.
#[cfg(feature = "dev-logs")]
fn without_fragments(text: &str) -> String {
    let mut result = String::new();
    let mut start = 0;
    let mut fragment = false;
    for (i, ch) in text.char_indices() {
        if ch.is_whitespace() || matches!(ch, '"' | '<' | '>' | '`') {
            start = i + ch.len_utf8();
            fragment = false;
        } else if ch == '#' && !fragment {
            let prefix = &text[start..i];
            fragment = prefix.contains("://")
                || prefix.starts_with("//")
                || prefix.to_ascii_lowercase().contains("ratatoskr:");
            start = i + 1;
        }
        if !fragment {
            if result.len() + ch.len_utf8() > 2048 {
                break;
            }
            result.push(ch);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_repository_paths_retain_directories() {
        for file in [
            "crates/rtk-env/src/log/mod.rs",
            "/build/root/crates/rtk-env/src/log/mod.rs",
            r"C:\build\root\crates\rtk-env\src\log\mod.rs",
        ] {
            assert_eq!(super::source_file(file), "crates/rtk-env/src/log/mod.rs");
        }
        assert_eq!(
            super::source_file("/build/cache/dependency/src/lib.rs"),
            "lib.rs"
        );
    }
}
