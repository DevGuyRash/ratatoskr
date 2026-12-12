use std::process::Command;

#[test]
fn json_parse_failures_use_the_malformed_envelope() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let output = Command::new(binary)
        .args(["--json", "send", "--reply-to", "not-a-message-ref"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "malformed");
    assert_eq!(value["operation"], "message.send");
}

#[test]
fn json_help_and_version_keep_clap_output() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let help = Command::new(&binary)
        .args(["--json", "--help"])
        .output()
        .unwrap();
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("Usage: rtk"));
    let help_text = String::from_utf8_lossy(&help.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(help_text.contains("watches bound setup and each idle read"));

    let version = Command::new(binary)
        .args(["--json", "--version"])
        .output()
        .unwrap();
    assert_eq!(version.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn clap_failures_name_the_requested_catalogue_operation() {
    for (words, expected) in [
        (vec!["secret", "put", "--unknown"], "secret.put"),
        (vec!["role", "edit", "--unknown"], "role.edit"),
        (vec!["directory", "search", "--unknown"], "directory.search"),
        (vec!["thread", "list", "--unknown"], "thread.list"),
        (vec!["request", "submit", "--unknown"], "request.submit"),
        (vec!["inbox", "watch", "--unknown"], "inbox.watch"),
        (vec!["claim", "renew", "--unknown"], "claim.renew"),
        (vec!["controller", "object", "--unknown"], "identity.veto"),
        (vec!["space", "labels-set", "--unknown"], "space.labels.set"),
        (
            vec!["call", "set-speaking-mode", "--unknown"],
            "call.set_speaking_mode",
        ),
        (
            vec!["consent", "derivative-relax", "--unknown"],
            "consent.derivative-relax",
        ),
        (
            vec!["--socket", "send", "state", "watch", "--unknown"],
            "state.watch",
        ),
        (vec!["link", "open", "--unknown"], "link.open"),
        (vec!["open", "--redeem", "--unknown"], "link.redeem"),
        (vec!["link", "open", "--redeem", "--unknown"], "link.redeem"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .arg("--json")
            .args(words)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["operation"], expected);
        assert_eq!(
            value["schema"],
            rtk_api::operation(expected).unwrap().schema_id().as_str()
        );
    }
}

#[test]
fn completion_uses_clap_commands_and_accepts_powershell_spelling() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let output = Command::new(binary)
        .args(["completion", "powershell"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("Register-ArgumentCompleter"));
    assert!(text.contains("install"));
    assert!(text.contains("watch"));
    assert!(text.contains("--reply-to"));
}

#[test]
fn missing_api_token_matches_mcp_policy_denial() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let output = Command::new(binary)
        .args(["--json", "daemon", "status"])
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "policy-denied");
}

#[test]
fn rehearsal_failure_reports_seed_and_missing_prerequisite() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let output = Command::new(binary)
        .args(["--json", "rehearse", "--scenario", "H-CNT-2", "--seed", "1"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "failed");
    let reason = value["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("H-CNT-2 seed 1"));
    assert!(reason.contains("Federation coordinator"));
}

#[test]
fn bridged_dm_rejects_a_second_target() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .args([
            "--json",
            "dm",
            "another-peer",
            "--from-bridged",
            "space:aaaaaaaaaaaaaaaaaaaaaaaaaa",
        ])
        .env_clear()
        .output()
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(value["reply"]["outcome"], "malformed");
}
