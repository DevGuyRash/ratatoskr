//! Real shipped process boundaries and executable prerequisites for CANON-21.3-NOLEAK.
#![cfg(unix)]
#![forbid(unsafe_code)]
mod support;
use rtk_api::{dto::*, ops};
use rtk_testkit::canary::{Canary, CanaryScanner};
use std::{os::unix::fs::FileTypeExt, path::Path, process::Command};
use support::{Daemon, Process, completed};

fn scan_files(scanner: &CanaryScanner, path: &Path, count: &mut usize) {
    for entry in std::fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        let kind = std::fs::symlink_metadata(&path).unwrap().file_type();
        if kind.is_dir() {
            scan_files(scanner, &path, count);
        } else if kind.is_file() {
            *count += 1;
            assert!(
                scanner.scan_file(&path).unwrap().is_empty(),
                "canary reached stored sink {}",
                path.display()
            );
        } else {
            assert!(
                kind.is_socket(),
                "unexpected unscanned filesystem object {}",
                path.display()
            );
        }
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secret_ingest_requires_a_completed_direct_custodian_handoff() {
    let mut daemon = Daemon::start().await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let canary = Canary::generate(&mut rand_core::OsRng);
    let fixtures: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../rtk-api/tests/golden/requests.json")).unwrap();
    let mut metadata = fixtures["secret.put"]["metadata"].clone();
    metadata["space"] = serde_json::json!(up.solo.space);
    metadata["display_name"] = "e2e contained credential".into();
    metadata["origin"] = "import".into();
    metadata["value_len"] = canary.value().len().into();
    metadata["declared_entropy_bits"] = 256.into();
    // PRD §7.11: an actual permitted use, bounded rate and explicit pass-through acknowledgment.
    metadata["policy"]["contained_uses"] = serde_json::json!([{
        "form": {"kind": "http-header", "name": "authorization"},
        "destination": {"kind": "origin", "origin": "https://example.org", "method": "GET", "path_prefix": "/resource"},
        "rate": {"uses": 1, "per": 60_000}
    }]);
    metadata["policy"]["acknowledgments"] = serde_json::json!(["acknowledged: reveal-equivalent"]);
    metadata["policy"]["require_charged"] = false.into();
    metadata["recipients"] = serde_json::json!([up.principal]);
    metadata["policy"]["budget"]["slices"][0]["recipient"] = serde_json::json!(up.principal);
    metadata["policy"]["expiry"] = serde_json::json!(
        rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_mins(20))
    );
    let text = serde_json::to_string(&metadata).unwrap();
    let (status, response) = daemon
        .cli(
            &["secret", "put", "--metadata", &text],
            Some(canary.value()),
        )
        .await;
    // Scan even a refused ingest; the failure below prevents treating refusal as use evidence.
    let scanner = CanaryScanner::new([canary]).unwrap();
    drop(daemon.process.take());
    let mut scanned = 0;
    scan_files(&scanner, daemon.state.path(), &mut scanned);
    assert!(
        scanned > 5,
        "scan process captures, endpoint/custodian databases, WAL and keys"
    );
    assert!(
        status.success(),
        "secret ingest prerequisite failed: {response}"
    );
    assert_eq!(response["reply"]["status"], "completed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rtk_run_secret_is_not_reported_successful_without_a_custodian_proxy() {
    let daemon = Daemon::start().await;
    let handle = rtk_types::SecretHandleId::from_bytes([49; 16]);
    let mount = format!("CREDENTIAL={handle}@https://example.invalid");
    let (status, response) = daemon
        .cli(&["run", "--secret", &mount, "--", "/usr/bin/true"], None)
        .await;
    assert!(!status.success());
    assert_eq!(response["reply"]["outcome"], "target-unavailable");
    assert_eq!(
        response["reply"]["reason"],
        "custodian proxy lifecycle is not exposed by the managed peer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_media_executables_preserve_the_production_review_gate() {
    let captures = tempfile::tempdir().unwrap();
    for name in ["rtk-calls-media", "rtk-forwarder"] {
        let binary = support::binary("rtk-calls", name).await;
        for args in [Vec::new(), vec!["--media-test"], vec!["--synthetic-test"]] {
            let mut command = Command::new(&binary);
            command.args(args).env_clear();
            let mut process = Process::spawn(command, captures.path(), name);
            drop(process.child.stdin.take());
            assert!(!process.wait().await.success());
            assert!(process.stdout().is_empty());
            assert_eq!(
                String::from_utf8(process.stderr()).unwrap().trim(),
                "capability-absent: unproven in this build"
            );
        }
    }
}

async fn bootstrap_boundary(boundary: &str) {
    use std::io::Write;
    let state = tempfile::tempdir().unwrap();
    let binary = support::binary("rtkd", "rtkd").await;
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", "ulimit -c 0; exec \"$0\" \"$@\""])
        .arg(binary)
        .args(["run", "--state-dir"])
        .arg(state.path())
        .arg("--token-stdin")
        .env_clear()
        .env("RTK_FAILPOINTS", format!("{boundary}=crash"));
    let mut process = Process::spawn(command, &state.path().join("captures"), "bootstrap-crash");
    let mut seed = zeroize::Zeroizing::new([0; 32]);
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut *seed);
    process
        .child
        .stdin
        .take()
        .unwrap()
        .write_all(&*seed)
        .unwrap();
    assert!(!process.wait().await.success());
    assert!(
        String::from_utf8_lossy(&process.stderr())
            .contains(&format!("rtk failpoint {boundary}: crash")),
        "requested endpoint boundary was reached"
    );
    drop(process);
    let daemon = Daemon::resume(state).await;
    let up = completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    assert!(up.embedded_broker);
    assert_eq!(up.classes.custodian, rtk_types::CustodianClass::Sc3);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_before_endpoint_commit() {
    bootstrap_boundary("endpoint.before_commit").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_after_endpoint_commit() {
    bootstrap_boundary("endpoint.after_commit").await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_bootstrap_restarts_after_key_persistence() {
    bootstrap_boundary("endpoint.created_keys").await;
}
