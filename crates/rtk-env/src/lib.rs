//! The injection seam between the deterministic core and the real runtime: time, fault
//! injection, and decision traces.
//!
//! PRD sections implemented: §15.4 (the deterministic domain: injected time, real-runtime
//! fault injection, trace checking) and §21.2 (the rehearsal harness replays recorded
//! decisions). Architecture: §3.3.
//!
//! Public API for downstream crates:
//! - [`Clock`] (`now() -> Timestamp`), with [`SystemClock`] for real drivers and
//!   [`ManualClock`] (shareable, `advance`, `set`) for tests and the harness. Decision code
//!   never reads a clock; drivers pass `clock.now()` in.
//! - [`failpoint!`] at every persistence boundary: `rtk_env::failpoint!("executor.after_journal")?`
//!   returns `Result<(), FailpointError>`. Inert unless `RTK_FAILPOINTS` (or
//!   [`failpoints::set`]) configures `crash`, `error`, or `sleep(ms)` for that name.
//! - [`TraceSink`] and [`TraceRecord`] (`machine`, `input_digest`, `input`, `decision`,
//!   `at`), with [`MemorySink`] and [`JsonLinesSink`], and [`read_json_lines`] to load a
//!   trace for replay. Trace file failures are [`TraceError`].
//! - [`STACK`], the stack of every thread that runs our code, and [`on_main_stack`], which every
//!   program's `main` runs in, so that it has the same stack on
//!   every platform.
#![forbid(unsafe_code)]

mod clock;
mod entry;
pub mod failpoints;
pub mod log;
mod trace;

pub use clock::{Clock, ManualClock, SystemClock};
pub use entry::{STACK, on_main_stack};
pub use failpoints::FailpointError;
pub use trace::{
    JsonLinesSink, MemorySink, TraceError, TraceRecord, TraceSink, parse_line, read_json_lines,
};
