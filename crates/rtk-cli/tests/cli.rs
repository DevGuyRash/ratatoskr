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

    let expected: String = rtk_crypto::sha256(&std::fs::read(&binary).unwrap())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let version = Command::new(binary)
        .args(["--json", "--version"])
        .output()
        .unwrap();
    assert_eq!(version.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&version.stdout).contains(&expected));
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn clap_failures_name_the_requested_catalogue_operation() {
    for (words, expected) in [
        (vec!["secret", "put", "--unknown"], "secret.put"),
        (vec!["role", "edit", "--unknown"], "role.edit"),
        (vec!["approval", "status", "--unknown"], "approval.status"),
        (vec!["approval", "ask", "--unknown"], "approval.ask"),
        (vec!["approval", "reject", "--unknown"], "approval.reject"),
        (vec!["approval", "decide", "--unknown"], "approval.decide"),
        (
            vec!["space", "policy-set-threshold", "--unknown"],
            "space.policy.set_threshold",
        ),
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

#[cfg(feature = "rehearse")]
#[test]
fn rehearsal_reports_all_102_passes_for_every_requested_seed() {
    let home = tempfile::tempdir().unwrap();
    let run = |scenario: &str, seeds: &str, json: bool| {
        Command::new(env!("CARGO_BIN_EXE_rtk"))
            .arg("--state-dir")
            .arg(home.path())
            .args(json.then_some("--json"))
            .args(["rehearse", "--scenario", scenario, "--seeds", seeds])
            .output()
            .unwrap()
    };
    let output = run("all", "3", true);
    let scope = String::from_utf8_lossy(&output.stderr);
    for limit in [
        "SQLite",
        "takeover and restore",
        "PostgreSQL",
        "live federation",
        "native platform",
        "R0/R1/R2",
        "pseudo-terminal",
        "controller objection windows",
        "secret spend registers",
        "reconciliation",
    ] {
        assert!(scope.contains(limit), "{scope}");
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{value}");
    let result = &value["reply"]["result"];
    assert_eq!(result["passed"], true);
    let rows = result["scenarios"].as_array().unwrap();
    assert_eq!(rows.len(), 306);
    for (seed, rows) in rows.as_chunks::<102>().0.iter().enumerate() {
        assert!(
            rows.iter()
                .all(|r| r["passed"] == true && r["seed"] == seed && r["outcome"].is_null())
        );
        assert!(
            rows.iter()
                .map(|r| r["scenario"].as_str().unwrap())
                .eq(rtk_harness::scenario_registry().iter().copied())
        );
    }
    let human = run("H-RCH-1", "1", false);
    assert!(human.status.success());
    assert!(String::from_utf8_lossy(&human.stdout).contains("selected catalogue checks"));
    let unknown = run("H-UNKNOWN-1", "1", true);
    assert!(!unknown.status.success());
    let value: serde_json::Value = serde_json::from_slice(&unknown.stdout).unwrap();
    assert_eq!(value["reply"]["outcome"], "not-found");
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

#[test]
fn inbox_and_watch_start_with_an_immediate_bounded_page() {
    use clap::Parser;
    use rtk_api::OperationId;
    use rtk_cli::command::{Cli, invocation};

    for (args, operation) in [
        (&["rtk", "inbox"][..], OperationId::Inbox),
        (&["rtk", "inbox", "watch"][..], OperationId::InboxWatch),
    ] {
        let request = invocation(Cli::try_parse_from(args).unwrap().command)
            .unwrap()
            .unwrap();
        assert_eq!(request.operation, operation);
        let body: serde_json::Value = serde_json::from_slice(&request.arguments).unwrap();
        assert_eq!(body["page"]["limit"], 256);
        assert_eq!(body["wait"], 0);
        assert_eq!(body["mentioned"], false);
        assert_eq!(body["replied_to"], false);
    }
}

#[test]
fn guided_link_needs_the_same_server_and_directs_automation_to_enroll() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let empty = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(&binary)
            .env_clear()
            .arg("--state-dir")
            .arg(empty.path())
            .args(args)
            .output()
            .unwrap()
    };
    let refused = run(&["computer", "join"]);
    assert!(!refused.status.success());
    let text = String::from_utf8(refused.stdout).unwrap();
    assert!(
        text.contains("not-admitted") && text.contains("rtk connect"),
        "{text}"
    );
    let automated = run(&["--json", "computer", "add"]);
    let response: serde_json::Value = serde_json::from_slice(&automated.stdout).unwrap();
    assert_eq!(response["operation"], "enroll");
    assert_eq!(response["reply"]["outcome"], "malformed");
    assert!(
        response["reply"]["reason"]
            .as_str()
            .unwrap()
            .contains("approve")
    );
    assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
}

#[test]
fn open_guest_link_warns_about_the_redeemers_server() {
    let help = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
        .args(["invite", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let text = String::from_utf8_lossy(&help.stdout)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("redeemer's server sees the ticket in cleartext"),
        "{text}"
    );
}

#[test]
fn invitation_lifetime_uses_the_ticket_default_and_ceiling() {
    use clap::Parser;
    use rtk_cli::command::{Cli, invocation};
    let space = rtk_types::SpaceId::from_bytes([9; 16]).to_string();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    };
    for (expiry, days) in [
        (None, 1u128),
        (Some("2d"), 2),
        (Some("7d"), 7),
        (Some("604801s"), 0),
    ] {
        let mut args = vec!["rtk", "invite", space.as_str(), "--link"];
        if let Some(value) = expiry {
            args.extend(["--expires", value]);
        }
        let before = now();
        let result = invocation(Cli::try_parse_from(args).unwrap().command);
        if days == 0 {
            assert!(matches!(
                result,
                Err((
                    _,
                    rtk_cli::SurfaceError::BoundViolated(rtk_types::Param::TicketLifetime)
                ))
            ));
        } else {
            let request: rtk_api::dto::LinkCreateRequest =
                serde_json::from_slice(&result.unwrap().unwrap().arguments).unwrap();
            let delta = days * 86_400_000;
            assert!(
                (before + delta..=now() + delta)
                    .contains(&u128::from(request.expiry.unwrap().as_millis()))
            );
        }
    }
}

#[test]
fn notify_add_discloses_each_sealed_content_opt_in_before_contacting_the_daemon() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    let dir = tempfile::tempdir().unwrap();
    for (mentions, replies) in [(true, false), (false, true), (false, false)] {
        let args = serde_json::json!({
            "platform":"email", "destinations":[{"space":"space:aaaaaaaaaaaaaaaaaaaaaaaaaa", "space_alias":"team"}],
            "mentions":mentions, "replies":replies, "sender_alias":false,
            "choice":"every-message", "cadence":"immediate", "credential":null,
            "target":"owner@example.test"
        });
        let output = Command::new(&binary)
            .arg("--state-dir")
            .arg(dir.path())
            .args(["--json", "notify", "add", "--args", &args.to_string()])
            .output()
            .unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply["operation"], "notify.add");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).contains("derived from sealed content"),
            mentions || replies
        );
    }
}
