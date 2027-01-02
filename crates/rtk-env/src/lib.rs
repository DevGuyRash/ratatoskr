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
//! - [`failpoint!`] at every persistence boundary: `rtk_env::failpoint!("journal.after_append")?`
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

/// The licenses and notices of this program and everything in it (PRD §25 B1), which a release puts
/// into the programs it ships alone. Each prints them with `notices`.
pub fn notices() -> &'static str {
    match include_str!(concat!(env!("OUT_DIR"), "/notices.txt")) {
        "" => {
            "This build carries no notices, because no release made it. \
               `cargo xtask auditable` puts them in."
        }
        text => text,
    }
}

/// The executable whose evidence a peer should look up (§23.2). Hash once per
/// process, using the running inode on Linux even after an atomic upgrade.
pub fn evidence_build() -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    static BUILD: std::sync::OnceLock<Option<[u8; 32]>> = std::sync::OnceLock::new();
    *BUILD.get_or_init(|| {
        #[cfg(target_os = "linux")]
        let path = "/proc/self/exe";
        #[cfg(not(target_os = "linux"))]
        let path = std::env::current_exe().ok()?;
        let mut file = std::fs::File::open(path).ok()?;
        let mut digest = Sha256::new();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = file.read(&mut buffer).ok()?;
            if read == 0 {
                return Some(digest.finalize().into());
            }
            digest.update(&buffer[..read]);
        }
    })
}

/// What a program says of itself when asked for its version: never without its evidence (§23.2).
pub fn build_description(program: &str, version: &str) -> String {
    format!("{program} {version}\n{}", evidence_reference())
}

/// A lookup reference grants no evidence by itself (§23.2).
pub fn evidence_reference() -> String {
    let Some(build) = evidence_build() else {
        return "evidence unavailable, unproven in this build".into();
    };
    let hex: String = build.iter().map(|b| format!("{b:02x}")).collect();
    format!("evidence manifest sha256:{hex} (executable), unproven in this build until verified")
}
