//! Failpoints are inert until configured, and when configured they crash the real process,
//! return an error, or stall, exactly as named.
//!
//! The configuration is process-global, so each in-process test uses its own failpoint
//! names, and environment-driven behavior runs in a child process (this test binary
//! re-executed with `RTK_ENV_CHILD` set).

use proptest::prelude::*;
use rtk_env::failpoints::{self, Action};
use rtk_env::{FailpointError, JsonLinesSink, TraceRecord, TraceSink, failpoint};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const CHILD_MODE: &str = "RTK_ENV_CHILD";
const CHILD_TRACE: &str = "RTK_ENV_CHILD_TRACE";

/// The body the parent tests run in a child process; a no-op in a normal test run.
#[test]
fn child_process_entry() {
    let Ok(mode) = std::env::var(CHILD_MODE) else {
        return;
    };
    match mode.as_str() {
        "env-config" => {
            assert_eq!(failpoint!("child.err").unwrap_err().name(), "child.err");
            assert!(failpoint!("child.sleep").is_ok());
            assert!(failpoint!("child.unconfigured").is_ok());
        }
        "crash" => {
            let path = std::env::var(CHILD_TRACE).unwrap();
            let sink = JsonLinesSink::open(&path).unwrap();
            for i in 0..3u8 {
                sink.record(TraceRecord::new(
                    "child.machine",
                    vec![i],
                    vec![i, i],
                    Timestamp::from_millis(u64::from(i)),
                ));
            }
            let _ = failpoint!("child.crash");
            // Unreachable when the failpoint crashes: exit cleanly so the parent can tell.
        }
        "malformed" => {
            let _ = failpoint!("anything");
        }
        other => panic!("unknown child mode {other}"),
    }
}

/// Runs this test binary's `child_process_entry` in a child. On Unix the child runs with a
/// zero core-file limit, so deliberate crashes leave no core dumps behind.
fn run_child(
    mode: &str,
    failpoints_spec: impl AsRef<std::ffi::OsStr>,
    extra: &[(&str, &str)],
) -> Output {
    let exe = std::env::current_exe().unwrap();
    let mut command = if cfg!(unix) {
        let mut sh = Command::new("sh");
        sh.args(["-c", r#"ulimit -c 0 && exec "$0" "$@""#]).arg(exe);
        sh
    } else {
        Command::new(exe)
    };
    command
        .args([
            "--exact",
            "child_process_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_MODE, mode)
        .env(failpoints::ENV_VAR, failpoints_spec);
    for (key, value) in extra {
        command.env(key, value);
    }
    command.output().unwrap()
}

#[cfg(unix)]
fn assert_aborted(output: &Output) {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(
        output.status.signal(),
        Some(6),
        "expected SIGABRT, got {:?}",
        output.status
    );
}

#[cfg(not(unix))]
fn assert_aborted(output: &Output) {
    assert!(!output.status.success());
}

#[test]
fn unconfigured_failpoints_are_inert() {
    for _ in 0..1_000 {
        assert_eq!(failpoint!("test.never-configured"), Ok(()));
    }
}

#[test]
fn an_error_failpoint_returns_an_error_until_removed() {
    fn append() -> Result<(), FailpointError> {
        failpoint!("test.error")?;
        Ok(())
    }
    assert!(append().is_ok());
    failpoints::set("test.error", Action::Error);
    let err = append().unwrap_err();
    assert_eq!(err.name(), "test.error");
    assert_eq!(err.outcome(), Outcome::Failed);
    assert!(failpoint!("test.other-name").is_ok());
    failpoints::remove("test.error");
    assert!(append().is_ok());
}

#[test]
fn a_sleep_failpoint_stalls_then_continues() {
    failpoints::set("test.sleep", Action::Sleep(60));
    let start = Instant::now();
    assert!(failpoint!("test.sleep").is_ok());
    assert!(start.elapsed() >= Duration::from_millis(60));
    failpoints::remove("test.sleep");
}

#[test]
fn reinstalling_an_equal_sleep_releases_only_the_old_workers() {
    const NAME: &str = "test.reinstalled";
    let limit = Duration::from_secs(5);
    for remove_first in [true, false] {
        let old = failpoints::set_sleep(NAME, 60_000);
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || done.send(failpoint!(NAME)).unwrap());
        assert!(old.wait_until_held(limit));
        if remove_first {
            failpoints::remove(NAME);
        }
        let new = failpoints::set_sleep(NAME, 60_000);
        assert!(!old.is_held());
        assert!(!new.is_held());
        finished.recv_timeout(limit).unwrap().unwrap();
        worker.join().unwrap();

        let next = std::thread::spawn(|| failpoint!(NAME));
        assert!(new.wait_until_held(limit));
        failpoints::set(NAME, Action::Error);
        next.join().unwrap().unwrap();
        assert!(!new.is_held());
        assert!(failpoint!(NAME).is_err());
        failpoints::remove(NAME);
    }
}

#[test]
fn an_expired_pause_does_not_claim_the_first_worker_is_still_held() {
    let pause = failpoints::set_sleep("test.expired", 1);
    failpoint!("test.expired").unwrap();
    assert!(!pause.is_held());
    failpoints::remove("test.expired");
}

#[test]
fn removing_a_sleep_failpoint_ends_its_pause() {
    let pause = failpoints::set_sleep("test.held", 60_000);
    let (done, finished) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || done.send(failpoint!("test.held")).unwrap());
    let limit = Duration::from_secs(5);
    assert!(
        pause.wait_until_held(limit),
        "worker never entered the pause"
    );
    failpoints::remove("test.held");
    finished
        .recv_timeout(limit)
        .expect("removal must wake the worker before its one-minute guard")
        .unwrap();
    worker.join().unwrap();
}

#[test]
fn the_environment_configures_failpoints() {
    let output = run_child("env-config", "child.err=error, child.sleep=sleep(1)", &[]);
    assert!(
        output.status.success(),
        "child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_crash_failpoint_aborts_after_earlier_trace_records_are_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("trace.jsonl");
    let output = run_child(
        "crash",
        "child.crash=crash",
        &[(CHILD_TRACE, trace.to_str().unwrap())],
    );
    assert_aborted(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("rtk failpoint child.crash: crash"),
        "{stderr}"
    );

    let records = rtk_env::read_json_lines(&trace).unwrap();
    assert_eq!(
        records.len(),
        3,
        "every record written before the crash survives"
    );
    assert_eq!(records[2].decision, vec![2, 2]);
}

#[test]
fn a_malformed_environment_aborts_with_a_message() {
    let output = run_child("malformed", "child.x=explode", &[]);
    assert_aborted(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("malformed RTK_FAILPOINTS"), "{stderr}");
}

#[cfg(unix)]
#[test]
fn a_non_utf8_environment_aborts_without_echoing_it() {
    use std::os::unix::ffi::OsStringExt;
    let spec = std::ffi::OsString::from_vec(b"child.crash=crash,\xffsecret".to_vec());
    let output = run_child("malformed", spec, &[]);
    assert_aborted(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("malformed RTK_FAILPOINTS"), "{stderr}");
    assert!(!stderr.contains("secret"), "{stderr}");
}

#[test]
fn configuration_syntax() {
    assert_eq!(failpoints::parse(""), Ok(vec![]));
    assert_eq!(
        failpoints::parse("a.b=crash, c_d=error ,e-f=sleep(250)"),
        Ok(vec![
            ("a.b".to_owned(), Action::Crash),
            ("c_d".to_owned(), Action::Error),
            ("e-f".to_owned(), Action::Sleep(250)),
        ])
    );
    for bad in [
        "x",
        "=crash",
        "x=",
        "x=boom",
        "x=sleep()",
        "x=sleep(-1)",
        "x=sleep(1",
        "bad name=crash",
    ] {
        let err = failpoints::parse(bad).unwrap_err();
        assert_eq!(err.outcome(), Outcome::Malformed, "{bad}");
    }
}

proptest! {
    #[test]
    fn parsing_arbitrary_configuration_never_panics(spec in ".{0,120}") {
        let _ = failpoints::parse(&spec);
    }
}
