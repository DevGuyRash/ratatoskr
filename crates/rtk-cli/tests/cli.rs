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

/// Every command without subcommands, as the words somebody types.
fn commands(of: &clap::Command, path: &[String], found: &mut Vec<Vec<String>>) {
    for command in of.get_subcommands() {
        let path = [path, &[command.get_name().to_owned()]].concat();
        if command.has_subcommands() {
            commands(command, &path, found);
        } else {
            found.push(path);
        }
    }
}

/// PRD §17.5: every command tells an agent, as data, what it takes, and says what was wrong with a
/// call and how it is typed. The few that ask no daemon for anything are named here.
#[test]
fn every_command_gives_its_schema_and_explains_a_wrong_call() {
    const LOCAL: [&str; 5] = [
        "completion",
        "connect",
        "daemon run",
        "ext provision",
        "operator ",
    ];
    let mut found = Vec::new();
    let grammar = <rtk_cli::command::Cli as clap::CommandFactory>::command();
    commands(&grammar, &[], &mut found);
    assert!(found.len() > 200, "{}", found.len());
    let rtk = |options: &[&str], words: &[String], rest: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .args(options)
            .args(words)
            .args(rest)
            .output()
            .unwrap()
    };
    for words in found {
        let typed = words.join(" ");
        let wrong = rtk(&["--json"], &words, &["--no-such-option"]);
        assert_eq!(wrong.status.code(), Some(2), "{typed}");
        let wrong: serde_json::Value = serde_json::from_slice(&wrong.stdout).unwrap();
        assert_eq!(wrong["reply"]["outcome"], "malformed", "{typed}");
        let reason = wrong["reply"]["reason"].as_str().unwrap();
        assert!(reason.contains("--no-such-option"), "{typed}: {reason}");
        assert!(
            reason.contains("Usage: ") || reason.contains("--schema"),
            "{typed}: {reason}"
        );

        let schema = rtk(&["--schema"], &words, &[]);
        if LOCAL
            .iter()
            .any(|local| typed == *local || (local.ends_with(' ') && typed.starts_with(local)))
        {
            assert_eq!(schema.status.code(), Some(2), "{typed}");
            assert!(schema.stdout.is_empty(), "{typed}");
            assert!(!schema.stderr.is_empty(), "{typed}");
            continue;
        }
        assert_eq!(schema.status.code(), Some(0), "{typed}");
        let schema: serde_json::Value = serde_json::from_slice(&schema.stdout).unwrap();
        let operation = rtk_api::operation(wrong["operation"].as_str().unwrap()).unwrap();
        assert_eq!(schema, operation.request_schema(), "{typed}");
    }
}

/// PRD §21.5: what a command would do is asked with that command's own words.
#[test]
fn preflight_takes_the_words_of_the_command_it_tries() {
    let rtk = |words: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .args(["--json", "preflight"])
            .args(words)
            .output()
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), value)
    };
    let space = "space:aaaaaaaaaaaaaaaaaaaaaaaaaa";
    // It got as far as asking a daemon, which this process has no access to.
    let (code, asked) = rtk(&["send", "--space", space, "--text", "hello"]);
    assert_eq!((code, &asked["operation"]), (Some(3), &"preflight".into()));
    assert_eq!(asked["reply"]["outcome"], "policy-denied");
    // Arguments that cannot be the action's are refused with what the action takes.
    let (code, wrong) = rtk(&["budget", "--args", r#"{"nonsense":1}"#]);
    assert_eq!((code, &wrong["operation"]), (Some(2), &"preflight".into()));
    let reason = wrong["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("budget.apply"), "{reason}");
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
fn bridge_unlink_passes_the_same_account_to_the_api() {
    use clap::Parser;
    use rtk_cli::command::{Cli, invocation};
    let input = serde_json::json!({
        "registration":rtk_types::RegistrationId::from_bytes([1;16]),
        "principal":rtk_types::PrincipalId::from_bytes([2;16]),
        "platform_account":"team/user"
    });
    let cli =
        Cli::try_parse_from(["rtk", "bridge", "unlink", "--args", &input.to_string()]).unwrap();
    let request = invocation(cli.command).unwrap().unwrap();
    assert_eq!(request.operation, rtk_api::OperationId::BridgeUnlink);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&request.arguments).unwrap(),
        input
    );
}

#[test]
fn open_invitations_are_listed_and_cancelled_by_their_id() {
    use clap::Parser;
    use rtk_cli::command::{Cli, invocation};
    use serde_json::json;

    let id = "0123456789abcdef".repeat(2);
    for (args, link) in [
        (vec!["--tickets"], json!({ "step": "tickets" })),
        (
            vec!["--cancel-ticket", &id],
            json!({ "step": "tickets", "withdraw": id }),
        ),
    ] {
        let args = [vec!["rtk", "enroll"], args].concat();
        let request = invocation(Cli::try_parse_from(args).unwrap().command)
            .unwrap()
            .unwrap();
        assert_eq!(request.operation, rtk_api::OperationId::Enroll);
        let body: serde_json::Value = serde_json::from_slice(&request.arguments).unwrap();
        assert_eq!(body["link"], link);
    }
    let both = ["rtk", "enroll", "--tickets", "--expel", "somebody"];
    assert!(Cli::try_parse_from(both).is_err());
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
fn open_guest_link_names_the_server_that_sees_the_ticket() {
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
        text.contains("ticket is sealed to the issuing server"),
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

/// PC-48: other programs of the machine can read a command's arguments. Nothing is asked of the
/// daemon, and the answer does not repeat what was typed.
#[test]
fn a_secret_value_is_not_taken_as_an_argument() {
    let binary = rtk_testkit::bin_path("rtk-cli", "rtk");
    for value in ["public-marker", "--value=public-marker"] {
        let output = Command::new(&binary)
            .args(["--json", "secret", "put", value])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{value}");
        let answer: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(answer["operation"], "secret.put");
        assert_eq!(answer["reply"]["outcome"], "malformed");
        for stream in [&output.stdout, &output.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("public-marker"));
        }
    }
}
