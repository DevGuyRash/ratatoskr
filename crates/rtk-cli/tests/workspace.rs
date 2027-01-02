#![cfg(unix)]
//! Workspace identity (PRD §4.4) through the `rtk` binary: enrolling binds the workspace to the
//! enrolled device on this machine, `rtk` finds that binding by walking up from the current
//! directory and acts only through that device's daemon, and a copy on another machine refuses
//! to run and offers a new-device enrollment.

use std::path::Path;
use std::process::Command;

use rtk_identity::WorkspaceIdentity;

fn rtk(cwd: &Path, args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
        .current_dir(cwd)
        .env_clear()
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("rtk {args:?}: {}", String::from_utf8_lossy(&output.stderr)))
}

fn identity(workspace: &Path) -> WorkspaceIdentity {
    rtk_codec::from_slice(&std::fs::read(workspace.join(".ratatoskr/identity")).unwrap()).unwrap()
}

#[test]
fn a_workspace_binds_its_device_here_and_a_copy_elsewhere_refuses() {
    // The binding names a machine; without a detectable machine identity there is none.
    let Ok(machine) = rtk_crypto::MachineId::detect() else {
        return;
    };
    let state = tempfile::tempdir().unwrap();
    let workspace = tempfile::tempdir().unwrap();
    let state_dir = state.path().to_str().unwrap();
    let enrolled = rtk(
        workspace.path(),
        &[
            "--start-daemon",
            "--state-dir",
            state_dir,
            "enroll",
            "--args",
            r#"{"new_device":false,"display_name":"workspace agent"}"#,
        ],
    );
    assert_eq!(enrolled["reply"]["status"], "completed", "{enrolled}");
    let device: rtk_types::DeviceId =
        serde_json::from_value(enrolled["reply"]["result"]["device"].clone()).unwrap();
    let bound = identity(workspace.path());
    assert_eq!(bound.device, device);
    assert_eq!(bound.machine_binding, machine.binding());

    // From a directory below the workspace the binding is found and holds: the command runs
    // and stops only because the daemon that enrolled it ended with that command.
    let nested = workspace.path().join("src/deep");
    std::fs::create_dir_all(&nested).unwrap();
    let listed = rtk(&nested, &["--state-dir", state_dir, "space", "list"]);
    assert_eq!(listed["reply"]["outcome"], "policy-denied");
    assert_eq!(
        listed["reply"]["reason"],
        rtk_cli::SurfaceError::NoDaemon.to_string()
    );

    // A second device on the same machine has its own daemon. The workspace acts only through
    // the daemon of the device it refers to.
    let other_state = tempfile::tempdir().unwrap();
    let other_workspace = tempfile::tempdir().unwrap();
    let other_state_dir = other_state.path().to_str().unwrap();
    let other = rtk(
        other_workspace.path(),
        &[
            "--start-daemon",
            "--state-dir",
            other_state_dir,
            "enroll",
            "--args",
            r#"{"new_device":false,"display_name":"second agent"}"#,
        ],
    );
    assert_eq!(other["reply"]["status"], "completed", "{other}");
    assert_ne!(
        other["reply"]["result"]["device"],
        enrolled["reply"]["result"]["device"]
    );
    let crossed = rtk(&nested, &["--state-dir", other_state_dir, "space", "list"]);
    assert_eq!(crossed["reply"]["outcome"], "policy-denied");
    assert_eq!(
        crossed["reply"]["reason"],
        rtk_cli::workspace::OTHER_DEVICE_HINT
    );
    let unspecified = rtk(&nested, &["space", "list"]);
    assert_eq!(
        unspecified["reply"]["reason"],
        rtk_cli::workspace::OTHER_DEVICE_HINT
    );

    // The same workspace copied to another machine refuses before anything runs.
    let copied = WorkspaceIdentity {
        machine_binding: [0xab; 32],
        ..bound
    };
    std::fs::write(
        workspace.path().join(".ratatoskr/identity"),
        rtk_codec::to_vec(&copied).unwrap(),
    )
    .unwrap();
    let refused = rtk(&nested, &["--state-dir", state_dir, "space", "list"]);
    assert_eq!(refused["reply"]["outcome"], "policy-denied");
    assert_eq!(
        refused["reply"]["reason"],
        rtk_cli::workspace::NEW_DEVICE_HINT
    );
    // Only enrolling it as a new device proceeds.
    let enrolling = rtk(&nested, &["enroll", "--new-device"]);
    assert_eq!(
        enrolling["reply"]["reason"],
        rtk_cli::SurfaceError::NoDaemon.to_string()
    );
}

/// Installed lifecycle hooks (§17.1) run even in unrelated sessions of the same account.
#[tokio::test]
async fn inbox_hook_requires_its_own_agent() {
    use std::time::{Duration, Instant};

    let state = rtk_testkit::private_tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    std::fs::write(
        state.path().join("daemon.toml"),
        "[consent]\ninitial_direct_introductions = true\n",
    )
    .unwrap();
    let directory = state.path().to_str().unwrap();
    let done = |args: &[&str]| {
        let answer = rtk(
            work.path(),
            &[&["--state-dir", directory][..], args].concat(),
        );
        assert_eq!(answer["reply"]["status"], "completed", "{args:?}: {answer}");
        answer["reply"]["result"].clone()
    };
    let first = done(&["up"]);
    let second = done(&["--agent", "second", "up"]);
    assert_ne!(first["principal"], second["principal"]);
    let daemon = rtk_cli::DaemonLease::start_owned(
        state.path(),
        rtk_cli::session::Start {
            share: true,
            person: false,
        },
    )
    .await
    .unwrap();
    let dm = done(&["dm", "second"]);
    let space = dm["space"].as_str().unwrap();
    for (sender, recipient, text) in [
        (&[][..], &["--agent", "second"][..], "only for second"),
        (&["--agent", "second"][..], &[][..], "only for first"),
    ] {
        done(&[sender, &["send", "--space", space, "--text", text]].concat());
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let inbox = done(&[recipient, &["inbox"]].concat());
            if inbox["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["text"] == text)
            {
                break;
            }
            assert!(Instant::now() < deadline, "waiting for {text}");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    if rtk_crypto::MachineId::detect().is_ok() {
        let nested = work.path().join("second");
        std::fs::create_dir(&nested).unwrap();
        let up = rtk(
            &nested,
            &["--state-dir", directory, "up", "--agent", "second"],
        );
        assert_eq!(
            up["reply"]["result"]["principal"], second["principal"],
            "{up}"
        );
        let inbox = rtk(&nested, &["--state-dir", directory, "inbox"]);
        assert!(inbox.to_string().contains("only for second"), "{inbox}");
        let parent = done(&["inbox"]);
        assert!(parent.to_string().contains("only for first"), "{parent}");
        assert_ne!(identity(&nested).device, identity(work.path()).device);
    }

    // Hooks also run in unrelated, unbound directories.
    let work = tempfile::tempdir().unwrap();
    let event = work.path().join("event.json");
    std::fs::write(&event, br#"{"hook_event_name":"SessionStart"}"#).unwrap();
    let fire = |selection: Option<(&str, &str)>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .current_dir(work.path())
            .env_clear()
            .env("RTK_STATE_DIR", directory);
        if let Some((key, value)) = selection {
            command.env(key, value);
        }
        command
            .args(["inbox", "hook"])
            .stdin(std::fs::File::open(&event).unwrap())
            .output()
            .unwrap()
    };
    let hook = |selection| {
        let output = fire(selection);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    assert_eq!(hook(None), "");
    assert_eq!(hook(Some(("RTK_SERVICE", "endpoint"))), "");
    let named = hook(Some(("RTK_AGENT", "second")));
    assert!(named.contains("only for second"), "{named}");
    assert!(!named.contains("only for first"));
    let token = rtkd_core::api::shared_token(state.path()).unwrap();
    let own = hook(Some(("RTK_API_TOKEN", token.as_str())));
    assert!(own.contains("only for first"), "{own}");
    assert!(!own.contains("only for second"));

    if rtk_crypto::MachineId::detect().is_ok() {
        for agent in [&first, &second] {
            let device = serde_json::from_value(agent["device"].clone()).unwrap();
            rtk_cli::workspace::bind(work.path(), device).unwrap();
            let bound = hook(None);
            assert!(
                bound.contains(&format!(
                    "You are {}.",
                    agent["principal"].as_str().unwrap()
                )),
                "{bound}"
            );
        }
        // The first agent's credential cannot override the second agent's workspace.
        let crossed = fire(Some(("RTK_API_TOKEN", token.as_str())));
        assert_eq!(crossed.status.code(), Some(1));
        assert!(crossed.stdout.is_empty());
    }
    daemon.shutdown().await;
}

#[test]
fn hook_installers_explain_workspace_selection() {
    for harness in ["claude-code", "codex"] {
        let settings = tempfile::tempdir().unwrap();
        let path = settings.path();
        let reply = rtk(
            path,
            &[
                "adapter",
                "hooks",
                "install",
                harness,
                "--directory",
                path.to_str().unwrap(),
            ],
        );
        let step = reply["reply"]["result"]["next_step"].as_str().unwrap();
        for selector in ["RTK_AGENT", "RTK_API_TOKEN", "workspace"] {
            assert!(step.contains(selector), "{harness}: {step}");
        }
        // The harness names who reads what its agent reads, and the person says it to the space.
        let provider = [("claude-code", "Anthropic"), ("codex", "OpenAI")]
            .into_iter()
            .find_map(|(name, provider)| (name == harness).then_some(provider))
            .unwrap();
        let declare = format!("rtk egress declare --space SPACE --model {provider}`");
        assert!(step.contains(&declare), "{harness}: {step}");
    }
}
