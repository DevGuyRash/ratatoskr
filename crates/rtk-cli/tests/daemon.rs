#![cfg(any(unix, windows))]

#[doc = "Real daemon fixture for PRD §§6.12 and 21.4 locator opening."]
#[path = "../../rtkd-core/tests/support/ops_daemon.rs"]
mod support;

use rtk_api::{
    Operation,
    dto::{Reply, UpRequest},
    ops,
};
use rtk_cli::DaemonLease;
use std::time::Duration;

#[tokio::test]
async fn owned_daemon_lease_bootstraps_and_calls_up() {
    let state = rtk_testkit::private_tempdir().unwrap();
    let lease = DaemonLease::start_with_binary(state.path(), rtk_testkit::bin_path("rtkd", "rtkd"))
        .await
        .unwrap();
    let response = lease
        .client()
        .call(
            ops::Up::spec(),
            &serde_json::to_vec(&UpRequest {
                broker: None,
                display_name: None,
            })
            .unwrap(),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let response: rtk_api::dto::Response<rtk_api::dto::UpResult> =
        serde_json::from_slice(&response).unwrap();
    let Reply::Completed { result } = response.reply else {
        panic!("local up failed")
    };
    assert!(result.embedded_broker);
    let classes = serde_json::to_value(&result.classes).unwrap();
    assert!(
        classes["x2_unavailable"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty())
    );
    #[cfg(windows)]
    {
        assert_eq!(result.classes.custodian, rtk_types::CustodianClass::Sc3);
        assert_eq!(result.classes.enforcement, rtk_types::EnforcementClass::X1);
        assert!(
            result
                .classes
                .unavailable
                .iter()
                .any(|id| id.as_str() == "secret.s2.bound")
        );
        assert!(
            result
                .classes
                .s2_guidance
                .as_deref()
                .unwrap()
                .contains("SC-1")
        );
    }
    let address = broker_address(state.path());
    lease.shutdown().await;
    wait_for_exit(address).await;

    let status = async || {
        let lease =
            DaemonLease::start_with_binary(state.path(), rtk_testkit::bin_path("rtkd", "rtkd"))
                .await
                .unwrap();
        let body = lease
            .client()
            .call(ops::DaemonStatus::spec(), b"{}", Duration::from_secs(30))
            .await
            .unwrap();
        let response: rtk_api::dto::Response<rtk_api::dto::DaemonStatus> =
            serde_json::from_slice(&body).unwrap();
        lease.shutdown().await;
        support::completed(response)
    };
    assert!(
        status()
            .await
            .running
            .contains(&rtk_api::dto::DaemonRole::Broker)
    );
    let journal = state.path().join("broker/evidence.db");
    std::fs::rename(&journal, state.path().join("offline.db")).unwrap();
    assert!(
        !status()
            .await
            .running
            .contains(&rtk_api::dto::DaemonRole::Broker)
    );
    assert!(
        !journal.exists(),
        "reopening must never silently replace a lost journal"
    );
}

/// A program that reads the answer as JSON is told there why the daemon does not start.
#[tokio::test]
async fn the_reason_a_daemon_does_not_start_is_in_the_answer() {
    use rtkd_core::endpoint::{EndpointRuntime, EnrollAs};
    let state = rtk_testkit::private_tempdir().unwrap();
    let bridge = EnrollAs::Bridge("Acme Bridges".parse().unwrap());
    drop(
        EndpointRuntime::open_as(state.path(), &bridge)
            .await
            .unwrap(),
    );
    let answer = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .args(["--json", "--state-dir"])
        .arg(state.path())
        .arg("up")
        .output()
        .await
        .unwrap();
    let answer = String::from_utf8(answer.stdout).unwrap();
    let answer: serde_json::Value = serde_json::from_str(&answer).expect(&answer);
    assert!(
        answer.to_string().contains("belongs to a bridge"),
        "{answer}"
    );
}

/// PRD §5 and §13.1. A malformed query must not initiate the first direct directory fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_search_validates_before_the_first_direct_fetch() {
    let mut daemon = support::Daemon::start().await;
    daemon.up().await;
    for (args, code, disclosures) in [
        (r#"{"query":"one","query":"two","page":{"limit":5}}"#, 2, 0),
        (r#"{"query":"unlisted","page":{"limit":5}}"#, 0, 1),
    ] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(daemon.state.path())
            .args(["directory", "search", "--args", args])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(code), "{response}");
        assert_eq!(response["operation"], "directory.search");
        assert_eq!(response["schema"], "cli.json.directory.search/4");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr)
                .matches("The host sees the fetch IP.")
                .count(),
            disclosures
        );
        if code == 0 {
            assert_eq!(response["reply"]["result"]["items"], serde_json::json!([]));
        } else {
            assert_eq!(response["reply"]["outcome"], "malformed");
        }
    }
    daemon.stop();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cli_role_wake_requires_a_resolved_role_before_submission() {
    let daemon = support::Daemon::start().await;
    let space = daemon.up().await.solo.space;
    for option in [None, Some("--multicast")] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(daemon.state.path())
            .args([
                "send",
                "--space",
                &space.to_string(),
                "--text",
                "ask @reviewers",
                "--mention-role",
                "reviewers",
                "--wake",
                "normal",
            ])
            .args(option)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["reply"]["outcome"], "mention-unresolved", "{value}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_opens_a_members_locator_against_the_real_daemon() {
    use rtk_api::dto::*;
    use support::{Daemon, completed};
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    assert!(matches!(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space: up.solo.space,
                thread: None,
                text: "native locator content".into(),
                idempotency_key: rtk_types::RequestId::from_bytes([97; 16]),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: vec![],
                role_mentions: Vec::new(),
                audience: Vec::new(),
                refs: vec![],
                attachments: vec![],
                wake: rtk_types::WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let delivered = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let found = completed(
                daemon
                    .call::<ops::MessageSearch>(&SearchRequest {
                        space: Some(up.solo.space),
                        query: "native locator content".into(),
                        page: support::page(Some(up.solo.space), 10),
                    })
                    .await,
            );
            if let Some(message) = found.items.into_iter().next() {
                break message;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("message reaches the local endpoint");
    use rtk_proto::{LocatorKind, LocatorTarget};
    use rtk_types::{HeaderDigest, Seq};
    let space = up.solo.space;
    for kind in [
        LocatorKind::Message,
        LocatorKind::Thread,
        LocatorKind::Space,
    ] {
        let (seq, header_digest) = if kind == LocatorKind::Message {
            (delivered.message.seq, delivered.message.header_digest)
        } else {
            (Seq(0), HeaderDigest::from_bytes([0; 32]))
        };
        let located = completed(
            daemon
                .call::<ops::Locate>(&LocateRequest {
                    target: LocatorTarget {
                        space,
                        kind,
                        seq,
                        header_digest,
                    },
                    web: true,
                })
                .await,
        );
        // Use exactly what a reader receives, without decoding protocol artifacts.
        let query = format!("linkeditem{kind:?}");
        let sent = daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space,
                thread: None,
                text: query.clone(),
                idempotency_key: rtk_types::RequestId::from_bytes(match kind {
                    LocatorKind::Message => [98; 16],
                    LocatorKind::Thread => [99; 16],
                    _ => [100; 16],
                }),
                reply_to: None,
                automatic: None,
                quote: None,
                mentions: vec![],
                role_mentions: vec![],
                audience: vec![],
                refs: vec![located.locator],
                attachments: vec![],
                wake: rtk_types::WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
            })
            .await;
        assert!(matches!(
            sent.reply,
            Reply::Completed { .. }
                | Reply::Reported {
                    outcome: rtk_types::Outcome::DurablyQueued,
                    ..
                }
        ));
        let native = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let found = completed(
                    daemon
                        .call::<ops::MessageSearch>(&SearchRequest {
                            space: Some(space),
                            query: query.clone(),
                            page: support::page(Some(space), 10),
                        })
                        .await,
                );
                if let Some(message) = found.items.first() {
                    break serde_json::to_value(message).unwrap()["links"][0]
                        .as_str()
                        .unwrap()
                        .to_owned();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(native.starts_with("ratatoskr:loc/"));
        for url in [native, located.url.unwrap()] {
            let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
                .env_clear()
                .envs(rtkd_core::process::child_environment())
                .env("RTK_API_TOKEN", daemon.authorization.as_str())
                .args(["--json", "--state-dir"])
                .arg(daemon.state.path())
                .args(["open", &url])
                .kill_on_drop(true)
                .output()
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(0), "{value}");
            assert_eq!(value["operation"], "locator.resolve");
            assert_eq!(value["schema"], "cli.json.locator.resolve/10");
            let result = &value["reply"]["result"];
            match kind {
                LocatorKind::Message => {
                    assert_eq!(result["kind"], "message");
                    assert_eq!(result["message"]["text"], "native locator content");
                    assert_eq!(
                        result["message"]["message"],
                        serde_json::json!(delivered.message)
                    );
                    assert!(result["edited"].is_null());
                }
                LocatorKind::Thread => {
                    assert_eq!(result["kind"], "thread");
                    assert_eq!(
                        result["thread"]["thread"],
                        serde_json::json!(delivered.thread)
                    );
                    assert_eq!(result["thread"]["title"], "main");
                }
                LocatorKind::Space => {
                    assert_eq!(result["kind"], "space");
                    assert_eq!(result["space"]["space"], serde_json::json!(space));
                    assert_eq!(result["space"]["name"], up.solo.name);
                }
                _ => unreachable!(),
            }
        }
    }
    daemon.stop();
}

/// A solo lock cannot supply the linked pair required by §6.11. The endpoint decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridged_dm_uses_the_source_lock_without_a_separate_target() {
    let mut daemon = support::Daemon::start().await;
    let solo = daemon.up().await.solo.space;
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_TOKEN", daemon.authorization.as_str())
        .args(["--json", "--state-dir"])
        .arg(daemon.state.path())
        .args(["dm", "--from-bridged", &solo.to_string()])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "cli.json.dm/10");
    assert_eq!(value["reply"]["outcome"], "not-admitted");
    daemon.stop();
}

/// PRD §7.9: the user's own backup, made, restored and read from the command line alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_backs_up_restores_and_reads_history() {
    use rtk_api::dto::MessageSendRequest;
    use support::Daemon;
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    assert!(matches!(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space: up.solo.space,
                thread: None,
                text: "worth a backup".into(),
                idempotency_key: rtk_types::RequestId::from_bytes([98; 16]),
                reply_to: None,
                quote: None,
                mentions: vec![],
                refs: vec![],
                attachments: vec![],
                wake: rtk_types::WakeLevel::None,
                wake_targets: vec![],
                retention: None,
                burn: None,
                derivative_policy: None,
                automatic: None,
                role_mentions: Vec::new(),
                audience: Vec::new(),
            })
            .await
            .reply,
        Reply::Completed { .. }
            | Reply::Reported {
                outcome: rtk_types::Outcome::DurablyQueued,
                ..
            }
    ));
    let files = rtk_testkit::private_tempdir().unwrap();
    let path = |name: &str| files.path().join(name).to_str().unwrap().to_owned();
    let rtk = async |args: &[&str]| {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(daemon.state.path())
            .args(args)
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.code(), value)
    };
    std::fs::write(path("phrase"), "lantern orbit canyon velvet harbor").unwrap();
    std::fs::write(path("wrong"), [84; 32]).unwrap();
    // Nobody wrote this installation's recovery code down, so it opens no backup, and a passphrase
    // alone is not enough. The refusal says how to get a code for backups.
    let none = path("none");
    let phrase = path("phrase");
    let bare = ["backup", "create", "--output-dir", &none];
    let with_phrase = [&bare[..], &["--passphrase-file", &phrase]].concat();
    let mut principal = None;
    for args in [&bare[..], &with_phrase] {
        let (code, unwritten) = rtk(args).await;
        assert_ne!(code, Some(0));
        assert_eq!(unwritten["reply"]["outcome"], "capability-absent");
        let reason = unwritten["reply"]["reason"].as_str().unwrap();
        principal = rtkd_core::recovery::backup_code_offered(reason);
        assert!(principal.is_some(), "{unwritten}");
    }
    let paper = rtkd_core::recovery::NewBackupCode::make(principal.unwrap());
    let key = paper.recovery_key().unwrap();
    // The message is in the backup once the daemon's own broker sequenced it.
    let file = tokio::time::timeout(Duration::from_secs(60), async {
        for attempt in 0.. {
            let directory = path(&format!("backup-{attempt}"));
            let (code, made) = rtk(&[
                "backup",
                "create",
                "--recovery-key",
                &key,
                "--passphrase-file",
                &path("phrase"),
                "--with-history",
                "--output-dir",
                &directory,
            ])
            .await;
            assert_eq!(code, Some(0), "{made}");
            assert_eq!(made["schema"], "cli.json.backup.create/2");
            assert!(
                made.to_string()
                    .contains(&format!("Your backup code named {}", paper.name().unwrap())),
                "{made}"
            );
            let mut entries = std::fs::read_dir(&directory).unwrap();
            let file = entries.next().unwrap().unwrap().path();
            let file = file.to_str().unwrap().to_owned();
            let (code, restored) = rtk(&[
                "backup",
                "restore",
                "--backup",
                &file,
                "--passphrase-file",
                &path("phrase"),
            ])
            .await;
            assert_eq!(code, Some(0), "{restored}");
            if restored["reply"]["result"]["messages"] != 0 {
                return file;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        unreachable!()
    })
    .await
    .expect("the note reaches a backup");
    let (code, read) = rtk(&["backup", "read", "--args", r#"{"limit":10}"#]).await;
    assert_eq!(code, Some(0), "{read}");
    let messages = read["reply"]["result"]["messages"].as_array().unwrap();
    assert!(
        messages.iter().any(|m| m["text"] == "worth a backup"),
        "{read}"
    );
    let (code, refused) = rtk(&[
        "backup",
        "restore",
        "--backup",
        &file,
        "--key-file",
        &path("wrong"),
    ])
    .await;
    assert_ne!(code, Some(0));
    assert_eq!(refused["reply"]["outcome"], "decrypt-failed");

    // §4.4: a device that was set up without the machine's security chip goes on saying so.
    let (_, status) = rtk(&["daemon", "status"]).await;
    assert!(
        status["reply"]["result"]["chip_unused"].is_null(),
        "{status}"
    );
    let why = "this systemd is older than 256";
    std::fs::write(daemon.state.path().join("endpoint/chip-unused"), why).unwrap();
    let (_, status) = rtk(&["daemon", "status"]).await;
    assert_eq!(status["reply"]["result"]["chip_unused"], why, "{status}");
    daemon.stop();
}

/// PRD §6.10 and P15: reminders are set and listed through the CLI, and the daemon fires them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_sets_a_reminder_the_daemon_fires() {
    use rtk_env::Clock;
    use support::Daemon;
    let mut daemon = Daemon::start().await;
    let rtk = |args: Vec<String>| {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(daemon.state.path())
            .args(args)
            .kill_on_drop(true);
        command
    };
    let at = rtk_env::SystemClock
        .now()
        .saturating_add(rtk_types::DurationMs::from_secs(1));
    let output = rtk(vec![
        "reminder".into(),
        "set".into(),
        "--args".into(),
        serde_json::json!({"at": at, "note": "from the command line"}).to_string(),
    ])
    .output()
    .await
    .unwrap();
    let set: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{set}");
    assert_eq!(set["operation"], "reminder.set");
    let reminder = set["reply"]["result"]["reminder"].clone();
    let listed = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let output = rtk(vec![
                "reminder".into(),
                "list".into(),
                "--args".into(),
                r#"{"limit":10}"#.into(),
            ])
            .output()
            .await
            .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(0), "{value}");
            let item = value["reply"]["result"]["items"][0].clone();
            if !item["fired_at"].is_null() {
                break item;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the daemon fires the reminder");
    assert_eq!(listed["reminder"], reminder);
    assert_eq!(listed["note"], "from the command line");
    assert_eq!(listed["late"], false);
    daemon.stop();
}

fn broker_address(state: &std::path::Path) -> std::net::SocketAddr {
    let config = std::fs::read_to_string(state.join("broker/broker.toml")).unwrap();
    config
        .lines()
        .find_map(|line| line.strip_prefix("listen = "))
        .unwrap()
        .trim_matches('"')
        .parse()
        .unwrap()
}

async fn wait_for_exit(address: std::net::SocketAddr) {
    tokio::time::timeout(Duration::from_secs(15), async {
        while tokio::net::TcpStream::connect(address).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("embedded broker survived its owner");
}

#[tokio::test]
async fn broker_exits_with_abruptly_terminated_daemon_and_same_state_reopens() {
    let mut daemon = support::Daemon::start().await;
    let up = daemon.up().await;
    let address = broker_address(daemon.state.path());
    drop(tokio::net::TcpStream::connect(address).await.unwrap());
    daemon.kill();
    wait_for_exit(address).await;
    daemon.restart().await;
    let reopened = daemon.up().await;
    assert_eq!(reopened.device, up.device);
    assert_eq!(reopened.solo.space, up.solo.space);
    assert!(reopened.embedded_broker);
}

#[tokio::test]
async fn owned_inbox_uses_a_bounded_first_page_and_stops_cleanly() {
    let state = rtk_testkit::private_tempdir().unwrap();
    // Only the ordinary pair promises a quiet stderr. Development
    // executables must announce their private diagnostic logs.
    let binary = rtk_testkit::ordinary_bin("rtkd", "rtkd");
    let cli = rtk_testkit::ordinary_bin("rtk-cli", "rtk");
    let invoke = |args: &[&str]| {
        let mut command = tokio::process::Command::new(&cli);
        command
            .current_dir(state.path())
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTKD_BIN", &binary)
            .arg("--state-dir")
            .arg(state.path())
            .arg("--json")
            .args(args)
            .kill_on_drop(true);
        command
    };
    let up = invoke(&["up"]).output().await.unwrap();
    assert!(up.status.success());
    assert!(
        up.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&up.stderr)
    );
    let page = invoke(&["--start-daemon", "inbox"]).output().await.unwrap();
    assert!(page.status.success());
    assert!(
        page.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&page.stderr)
    );
    let response: rtk_api::dto::Response<rtk_api::dto::InboxPage> =
        serde_json::from_slice(&page.stdout).unwrap();
    assert_eq!(response.operation, rtk_api::OperationId::Inbox);
    let first = support::completed(response);
    assert!(first.messages.is_empty());
    assert!(first.next_cursor.is_none());
    let bad = invoke(&["--start-daemon", "inbox", "--args", "{}"])
        .output()
        .await
        .unwrap();
    assert!(!bad.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bad.stdout).unwrap()["reply"]["outcome"],
        "malformed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ask_and_follow_a_held_request_through_the_cli() {
    use rtk_api::dto::*;
    use rtk_types::{DurationMs, RequestId, WakeLevel};
    use support::{Daemon, completed};
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    let space = up.solo.space;
    let threads = completed(
        daemon
            .call::<ops::ThreadList>(&support::page(Some(space), 10))
            .await,
    );
    let target = RequestRef {
        space,
        request: RequestId::from_bytes([102; 16]),
    };
    completed(
        daemon
            .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                budget_claim: None,
                role: None,
                independently_reproducible_evidence: false,
                space,
                thread: threads.items[0].thread,
                request: target.request,
                operation: "send".into(),
                args: serde_json::json!({"text":"ask first"}),
                capability_ref: None,
                parent_request: None,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(DurationMs::from_mins(5)),
                wake: WakeLevel::None,
                targets: vec![],
                idempotency_key: RequestId::from_bytes([103; 16]),
            })
            .await,
    );
    let cli = async |verb: &str, args: serde_json::Value| {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(daemon.state.path())
            .args(["approval", verb, "--args", &args.to_string()])
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if matches!(
                daemon.call::<ops::ApprovalStatus>(&target).await.reply,
                Reply::Completed { .. }
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let before = cli("status", serde_json::json!(target)).await;
        let ask = &before["reply"]["result"]["ask"];
        assert_eq!(
            ask["audience"]["thread-subscribers"],
            serde_json::json!([up.principal]),
            "{before}"
        );
        let queued = cli("ask", ask.clone()).await;
        assert_eq!(queued["reply"]["outcome"], "durably-queued", "{queued}");
        loop {
            let status = daemon.call::<ops::ApprovalStatus>(&target).await;
            if !completed(status).questions.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let after = cli("status", serde_json::json!(target)).await;
        let result = &after["reply"]["result"];
        assert_eq!(result["questions"].as_array().unwrap().len(), 1);
        assert_eq!(result["answers"], serde_json::json!([]));
    })
    .await
    .unwrap();
    daemon.stop();
}

/// PRD §15.4. Observe the real local API, endpoint transaction and child broker.
/// The number of register resolutions comes from calls made here, including misses.
#[cfg(feature = "rehearse")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_and_child_broker_decisions_replay_without_sealed_register_data() {
    use rtk_api::dto::{RegisterInput, StateReadRequest, StateWriteRequest, ValueView};
    use rtk_harness::{
        secrets::Canary,
        trace::{Acceptance, RuntimeInput, SequencerDecision, check_runtime_trace},
    };
    let mut daemon = support::Daemon::start_traced().await;
    let space = daemon.up().await.solo.space;
    let name = "sealed register identifier";
    let marker = "sealed register payload";
    assert!(matches!(
        daemon
            .call::<ops::StateWrite>(&StateWriteRequest {
                space,
                write: RegisterInput {
                    register: name.into(),
                    value: marker.into(),
                    if_seq: None,
                },
            })
            .await
            .reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::DurablyQueued,
            result: Some(_),
            ..
        }
    ));
    let read = StateReadRequest {
        space,
        register: name.into(),
        after: None,
        limit: 1,
    };
    let mut reads = 0;
    let result = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            reads += 1;
            match daemon.call::<ops::StateRead>(&read).await.reply {
                Reply::Completed { result } => break result,
                Reply::Reported {
                    outcome: rtk_types::Outcome::NotFound,
                    ..
                } => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                other => panic!("unexpected state read: {other:?}"),
            }
        }
    })
    .await
    .unwrap();
    assert!(matches!(result.value, ValueView::Unvalidated { value } if value == marker));
    daemon.stop();
    // The broker's first run only publishes the endpoint's identity; the second one serves. The
    // space's first commit has place 1, and every place after it up to the write's was decided.
    for (path, machine) in [
        ("endpoint-decisions.jsonl", "runtime.register"),
        ("broker/broker-decisions.1.jsonl", "runtime.sequence"),
    ] {
        let records = rtk_env::read_json_lines(daemon.state.path().join(path)).unwrap();
        for private in [name, marker] {
            let canary = Canary::from_bytes(private.as_bytes().to_vec()).unwrap();
            for record in &records {
                canary.scan(&record.input).unwrap();
                canary.scan(&record.decision).unwrap();
            }
        }
        let mut observed: Vec<_> = records
            .into_iter()
            .filter(|r| r.machine == machine)
            .collect();
        if machine == "runtime.sequence" {
            // A proposal is traced before the database transaction commits.
            // Replay every attempt, including retries of the same position.
            let place = |record: &rtk_env::TraceRecord| {
                let RuntimeInput::Sequence {
                    space: target,
                    next,
                    ..
                } = rtk_codec::from_slice(&record.input).unwrap()
                else {
                    unreachable!()
                };
                (target == space).then_some(next.0)
            };
            observed.retain(|record| place(record).is_some());
            let accepted = |record: &rtk_env::TraceRecord| {
                let RuntimeInput::Sequence {
                    next,
                    generation,
                    request,
                    ..
                } = rtk_codec::from_slice(&record.input).unwrap()
                else {
                    unreachable!()
                };
                let fresh = SequencerDecision::Accepted(Acceptance {
                    seq: next,
                    generation,
                    header_digest: request.header_digest,
                    accepted_at: record.at,
                });
                record.decision == rtk_codec::to_vec(&Ok::<_, rtk_types::Outcome>(fresh)).unwrap()
            };
            let covers = |records: &[rtk_env::TraceRecord], through: u64| {
                let mut position = 1;
                for record in records {
                    if check_runtime_trace(std::slice::from_ref(record), &[machine]).is_err() {
                        return false;
                    }
                    let next = place(record).unwrap();
                    if next > through {
                        continue;
                    }
                    if next < 2 || next < position || next > position + 1 {
                        return false;
                    }
                    if accepted(record) {
                        position = next;
                    }
                }
                position == through && through > 1
            };
            assert!(covers(&observed, result.seq.0));
            // Another attempt at the first place, under different backpressure
            // settings, can have made the same decision before rollback.
            let first = &observed[0];
            let mut input: RuntimeInput = rtk_codec::from_slice(&first.input).unwrap();
            let RuntimeInput::Sequence { config, .. } = &mut input else {
                unreachable!()
            };
            config.queue_limit += 1;
            let attempt = rtk_env::TraceRecord::new(
                machine,
                rtk_codec::to_vec(&input).unwrap(),
                first.decision.clone(),
                first.at,
            );
            check_runtime_trace(std::slice::from_ref(&attempt), &[machine]).unwrap();
            observed.insert(0, attempt);
            assert!(covers(&observed, result.seq.0), "a rolled-back attempt");
            observed[0].decision.clear();
            assert!(
                !covers(&observed, result.seq.0),
                "wrong decision at a repeated place"
            );
            observed.remove(0);
            if result.seq.0 > 2 {
                assert!(covers(&observed, result.seq.0 - 1), "later work");
            }
            // A valid refusal can name the final place without assigning it.
            let last = observed
                .iter()
                .position(|record| place(record) == Some(result.seq.0) && accepted(record))
                .unwrap();
            let mut input: RuntimeInput = rtk_codec::from_slice(&observed[last].input).unwrap();
            let RuntimeInput::Sequence { config, rows, .. } = &mut input else {
                unreachable!()
            };
            let queue_depth = rows.iter().filter(|row| row.scheduled).count();
            config.queue_limit = queue_depth;
            let overload = SequencerDecision::Overloaded {
                retry_after: config.retry_after,
                queue_depth,
            };
            let refused = rtk_env::TraceRecord::new(
                machine,
                rtk_codec::to_vec(&input).unwrap(),
                rtk_codec::to_vec(&Ok::<_, rtk_types::Outcome>(overload)).unwrap(),
                observed[last].at,
            );
            check_runtime_trace(std::slice::from_ref(&refused), &[machine]).unwrap();
            observed.insert(last, refused);
            assert!(covers(&observed, result.seq.0));
            observed.retain(|record| place(record) != Some(result.seq.0) || !accepted(record));
            assert!(
                !covers(&observed, result.seq.0),
                "a refusal assigned no place"
            );
            observed.retain(|record| place(record) != Some(result.seq.0));
            assert!(!covers(&observed, result.seq.0), "missing last place");
            continue;
        }
        let expected = vec![machine; reads];
        check_runtime_trace(&observed, &expected).unwrap();
        for (index, record) in observed.iter().enumerate() {
            let RuntimeInput::Register(writes) = rtk_codec::from_slice(&record.input).unwrap()
            else {
                unreachable!()
            };
            if index + 1 == reads {
                assert_eq!(writes, [(result.seq, false)]);
            } else {
                assert!(writes.is_empty());
            }
        }
        observed.push(observed.last().unwrap().clone());
        assert!(matches!(
            check_runtime_trace(&observed, &expected),
            Err(rtk_harness::Error::Trace {
                kind: rtk_harness::TraceFailure::Machine,
                ..
            })
        ));
        observed.pop();
        observed.last_mut().unwrap().decision.clear();
        assert!(matches!(
            check_runtime_trace(&observed, &expected),
            Err(rtk_harness::Error::Trace {
                kind: rtk_harness::TraceFailure::Decision,
                ..
            })
        ));
    }
}

#[test]
fn local_commands_have_no_api_argument_schema() {
    for args in [
        &["completion", "bash"][..],
        &["connect", "connection.json"],
        &["operator", "show", "monitoring"],
        &["ext", "provision", "--template", "error-watcher"],
        &["daemon", "run"],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .args(args)
            .arg("--schema")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains("no API argument schema"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_thread_creation_keeps_retention_space_wide() {
    use rtk_api::dto::ThreadCreateRequest;
    use support::{Daemon, completed, outcome, page};
    let mut daemon = Daemon::start().await;
    daemon.up().await;
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_API_TOKEN", daemon.authorization.as_str())
        .args(["--json", "--state-dir"])
        .arg(daemon.state.path())
        .args([
            "space",
            "create",
            "--name",
            "quiet",
            "--without-separation",
            "--single-thread",
        ])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let created = &value["reply"]["result"];
    assert_eq!(created["template_policy"]["single_thread"], true);
    let space = serde_json::from_value(created["space"].clone()).unwrap();
    for retention in [
        None,
        rtk_types::RetentionClass::new(
            rtk_types::DurationMs::ZERO,
            Some(rtk_types::DurationMs::from_hours(1)),
        ),
    ] {
        outcome(
            daemon
                .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                    space,
                    title: "extra".into(),
                    retention,
                    default_burn: None,
                })
                .await,
            rtk_types::Outcome::PolicyDenied,
        );
    }
    let threads = completed(daemon.call::<ops::ThreadList>(&page(Some(space), 10)).await);
    assert_eq!(threads.items.len(), 1);
    assert_eq!(threads.items[0].title, "main");
    daemon.stop();
}
