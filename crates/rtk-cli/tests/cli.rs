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
