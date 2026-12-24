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
