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

/// A telephone takes part in one space's calls, and an operator who names two is told so instead of
/// finding one of them silent (PRD §17.6).
#[cfg(all(unix, feature = "voice"))]
#[test]
fn a_voice_bridge_serves_one_space() {
    use rtk_types::HasOutcome;
    use rtkd_core::{bridge_role::Role, process::BridgePlatform};
    let directory = tempfile::tempdir().unwrap();
    let inbound = "[inbound]\nurl = \"https://bridge.example.test/telnyx\"\npublic_key = \"key\"\n[inbound.listener]\nlisten = \"127.0.0.1:0\"\ncertificate = \"bridge.pem\"\nkey = \"bridge.key\"\n";
    let served = |text: &str| {
        let config = BridgeConfig::load(&write(directory.path(), text)).unwrap();
        let platform = BridgePlatform::Voice;
        Role { platform, config }.platform()
    };
    let one = provisioning(inbound);
    assert!(served(&one).is_ok());
    let other = "space:baaaaaaaaaaaaaaaaaaaaaaaaa";
    let two = one.replace(
        &format!("[\"{SPACE}\"]"),
        &format!("[\"{SPACE}\", \"{other}\"]"),
    );
    assert_eq!(served(&two).unwrap_err().outcome(), Outcome::Malformed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_process_refuses_poor_provisioning_and_a_missing_token_before_it_starts() {
    // Telephones are not in every build: this one runs the daemon with the features it has itself.
    let voice = cfg!(feature = "voice");
    let binary = tokio::task::spawn_blocking(move || {
        let features: &[&str] = if voice { &["voice"] } else { &[] };
        binaries::bin_path_with_features("rtkd", "rtkd", features)
    })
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
    // The telephony provider calls the bridge, so it has to be told where (PRD §17.3 I-1). A
    // platform the build cannot serve is refused as that, whatever its provisioning (§17.6).
    let telephones = if voice {
        Outcome::Malformed
    } else {
        Outcome::CapabilityAbsent
    };
    for (platform, refusal) in [("sms", Outcome::Malformed), ("voice", telephones)] {
        assert_eq!(
            run(platform, true).status.code(),
            Some(i32::from(rtk_api::outcomes::exit_code(&refusal))),
            "{platform}"
        );
    }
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
