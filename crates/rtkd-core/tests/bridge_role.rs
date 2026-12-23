#![cfg(all(any(unix, windows), feature = "notify"))]
//! The bridge process role (PRD §17.5, §17.6): its provisioning names handles and never a
//! secret, and the process refuses a platform this build cannot serve before it starts.
#[path = "../../rtk-testkit/src/bin.rs"]
#[allow(dead_code)]
mod binaries;

use rtk_types::Outcome;
use rtkd_core::bridge_role::BridgeConfig;
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const SPACE: &str = "space:aaaaaaaaaaaaaaaaaaaaaaaaaa";
const HANDLE: &str = "secret:aaaaaaaaaaaaaaaaaaaaaaaaaa";

fn write(directory: &Path, text: &str) -> std::path::PathBuf {
    let path = directory.join("bridge.toml");
    std::fs::write(&path, text).unwrap();
    path
}
fn provisioning(extra: &str) -> String {
    format!(
        "operator = \"Acme Bridges\"\nspaces = [\"{SPACE}\"]\nworkspace = \"team\"\ntarget = \"channel\"\ncredential = \"{HANDLE}\"\n{extra}"
    )
}

#[test]
fn the_operators_provisioning_names_handles_and_never_a_secret() {
    let directory = tempfile::tempdir().unwrap();
    let config = BridgeConfig::load(&write(directory.path(), &provisioning(""))).unwrap();
    assert_eq!(config.workspace, "team");
    assert_eq!(config.target, "channel");
    assert_eq!(config.spaces.len(), 1);
    assert!(!config.private_repository);
    assert_eq!(config.operator_party().unwrap().to_string(), "Acme Bridges");
    // Where the controller keys are is the operator's own statement, never assumed.
    assert!(!config.controllers_off_host);
    // A GitHub operator attests the repository is private.
    assert!(
        BridgeConfig::load(&write(
            directory.path(),
            &provisioning("private_repository = true\n")
        ))
        .unwrap()
        .private_repository
    );
    // Nothing else is accepted: a token has no place in the provisioning.
    for refused in [
        provisioning("token = \"not-a-place-for-a-secret\"\n"),
        provisioning("").replace("workspace = \"team\"", "workspace = \"\""),
        provisioning("").replace("Acme Bridges", ""),
        provisioning("").replace(
            &format!("[\"{SPACE}\"]"),
            &format!("[{}]", vec![format!("\"{SPACE}\""); 65].join(", ")),
        ),
        "not toml at all".to_owned(),
    ] {
        assert!(
            BridgeConfig::load(&write(directory.path(), &refused)).is_err(),
            "{refused}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_process_refuses_voice_and_a_missing_token_before_it_starts() {
    let binary = tokio::task::spawn_blocking(|| binaries::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = write(directory.path(), &provisioning(""));
    let run = |platform: &str, token: bool| {
        let mut command = Command::new(&binary);
        command
            .args(["bridge", platform, "--state-dir"])
            .arg(directory.path().join("state"))
            .arg("--config")
            .arg(&config)
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if token {
            command.arg("--token-stdin");
        }
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(&[7; 32]).ok();
        child.wait_with_output().unwrap()
    };
    // Voice needs call media, which this build does not have (PRD §17.6, §22.8).
    let voice = run("voice", true);
    assert_eq!(
        voice.status.code(),
        Some(i32::from(rtk_api::outcomes::exit_code(
            &Outcome::CapabilityAbsent
        )))
    );
    // A bridge takes its client token through a private pipe, never an argument.
    let open = run("slack", false);
    assert_eq!(
        open.status.code(),
        Some(i32::from(rtk_api::outcomes::exit_code(
            &Outcome::PolicyDenied
        )))
    );
    assert!(
        !directory.path().join("state").exists(),
        "a refused process leaves no state behind"
    );
}
