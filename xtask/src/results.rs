//! Results that tests record for the build's evidence (docs/ARCHITECTURE.md §7 item 6; PRD
//! §23.2: a capability lacking its evidence is "unproven in this build").
//!
//! `cargo xtask ci` runs `cargo test` with [`RESULTS_ENV`] naming a fresh directory, then reads
//! what the tests recorded there. Today the one record is [`POSTGRES_SKIPPED`], written by
//! `rtk_testkit::Skip::report` when `RTK_ALLOW_SKIP_PG=1` lets a test skip PostgreSQL.

use std::io::ErrorKind;
use std::path::Path;

/// Environment variable naming the results directory.
pub const RESULTS_ENV: &str = "RTK_RESULTS_DIR";

/// File listing the tests that skipped PostgreSQL, one `<test>\t<reason>` line each.
pub const POSTGRES_SKIPPED: &str = "postgres-skipped";

/// What the results in `dir` leave unproven in this build, one line per backend or capability.
pub fn unproven(dir: &Path) -> Result<Vec<String>, String> {
    let path = dir.join(POSTGRES_SKIPPED);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let mut tests: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split('\t').next())
        .filter(|test| !test.is_empty())
        .collect();
    tests.sort_unstable();
    tests.dedup();
    if tests.is_empty() {
        return Ok(Vec::new());
    }
    Ok(vec![format!(
        "PostgreSQL backend: unproven in this build ({} test(s) skipped it under RTK_ALLOW_SKIP_PG=1: {})",
        tests.len(),
        tests.join(", ")
    )])
}
