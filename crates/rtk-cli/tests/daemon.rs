#![cfg(unix)]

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
    let state = tempfile::tempdir().unwrap();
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
    assert!(matches!(response.reply, Reply::Completed { .. }));
    lease.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_opens_a_members_locator_against_the_real_daemon() {
    use rtk_api::dto::*;
    use support::{Daemon, completed, outcome};
    let mut daemon = Daemon::start().await;
    let up = daemon.up().await;
    outcome(
        daemon
            .call::<ops::MessageSend>(&MessageSendRequest {
                space: up.solo.space,
                thread: None,
                text: "native locator content".into(),
                idempotency_key: rtk_types::RequestId::from_bytes([97; 16]),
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
            })
            .await,
        rtk_types::Outcome::DurablyQueued,
    );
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
    let located = completed(
        daemon
            .call::<ops::Locate>(&LocateRequest {
                target: rtk_proto::LocatorTarget {
                    space: delivered.message.space,
                    kind: rtk_proto::LocatorKind::Message,
                    seq: delivered.message.seq,
                    header_digest: delivered.message.header_digest,
                },
                web: true,
            })
            .await,
    );
    let native = rtk_sdk::native_locator(&located.locator.decode().unwrap());
    for url in [native, located.url.unwrap()] {
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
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
        assert_eq!(value["reply"]["result"]["kind"], "message");
        assert_eq!(
            value["reply"]["result"]["message"]["text"],
            "native locator content"
        );
        assert_eq!(
            value["reply"]["result"]["message"]["message"],
            serde_json::to_value(delivered.message).unwrap()
        );
    }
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
