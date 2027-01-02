//! `rehearse` for clients of the local API and of MCP (PRD §2 P15, §17.2, §21.2). The scenarios
//! carry fixtures and a reflecting adapter that no daemon should contain, so they are part of
//! `rtk`. The daemon runs the one that its own package put beside it.
use super::*;

use rtk_api::dto::{RehearsalBackend, RehearseRequest};

/// A run uses every processor, so one at a time.
static RUNNING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Room for the largest request, 64 seeds of the whole catalogue, on a slow and busy machine.
const LONGEST: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// What `rtk rehearse --seeds` accepts.
const RUNS: std::ops::RangeInclusive<u32> = 1..=64;

pub(super) async fn run(input: RehearseRequest, state_dir: &std::path::Path) -> Result<Value> {
    let operation = OperationId::Rehearse;
    if !RUNS.contains(&input.runs) {
        return Err(Error::malformed("a rehearsal has 1 to 64 runs"));
    }
    let backend = match input.backend {
        RehearsalBackend::Sqlite => "sqlite",
        RehearsalBackend::Postgres => "postgres",
        RehearsalBackend::Both => "both",
    };
    let program =
        crate::process::program()?.with_file_name(format!("rtk{}", std::env::consts::EXE_SUFFIX));
    if !program.is_file() {
        return unavailable(
            operation,
            "the scenarios are part of the rtk program, which isn't beside this daemon's program",
        );
    }
    let Ok(_running) = RUNNING.try_acquire() else {
        return crate::api::reported(
            operation,
            Outcome::Overloaded,
            None,
            Some("another rehearsal is running"),
        );
    };
    let run = tokio::process::Command::new(program)
        .arg("--state-dir")
        .arg(state_dir)
        .args(["--json", "rehearse"])
        // One argument each, so that a value cannot be read as another option.
        .arg(format!("--scenario={}", input.scenario))
        .arg(format!("--seed={}", input.seed))
        .arg(format!("--seeds={}", input.runs))
        .arg(format!("--backend={backend}"))
        .env_clear()
        .envs(crate::process::child_environment())
        .stdin(rtk_crypto::private_fs::nowhere())
        .stderr(rtk_crypto::private_fs::nowhere())
        .kill_on_drop(true)
        .output();
    let output = tokio::time::timeout(LONGEST, run).await.map_err(|_| {
        Error::refused(Outcome::Failed, "the rehearsal took longer than 30 minutes")
    })??;
    // Its exit code says no more than the outcome in the answer.
    operation
        .spec()
        .validate_response(&output.stdout)
        .map_err(|_| Error::refused(Outcome::Failed, "the rehearsal ended without an answer"))?;
    serde_json::from_slice(&output.stdout).map_err(|_| Error::malformed("rehearsal answer"))
}
