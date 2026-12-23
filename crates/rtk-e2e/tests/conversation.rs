//! PRD §6.7–§6.13 through the shipped `rtkd` and the `rtk` CLI alone: what a member can do to a
//! conversation beyond sending into it.
#![cfg(unix)]
mod support;

use rtk_types::{MessageRef, Outcome, SpaceId};
use serde_json::{Value, json};
use support::Daemon;

async fn send(daemon: &Daemon, space: SpaceId, text: &str, more: &[&str]) -> Value {
    let space = space.to_string();
    let mut args = vec!["send", "--space", &space, "--text", text];
    args.extend(more);
    daemon.cli(&args, None).await.1["reply"].clone()
}

fn sent(reply: &Value) -> MessageRef {
    assert_eq!(reply["status"], "completed", "{reply}");
    serde_json::from_value(reply["result"]["message"].clone()).unwrap()
}

/// §6.7 rule 6, §25 C1: `rtk up` enrolls an agent, whose replies are automatic unless it says
/// that a person asked for one. They stop at depth 8, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_replies_stop_at_the_depth_cap_until_a_person_directs_one() {
    let mut daemon = Daemon::start().await;
    let (_, up) = daemon.cli(&["up"], None).await;
    let space: SpaceId =
        serde_json::from_value(up["reply"]["result"]["solo"]["space"].clone()).unwrap();
    let mut target = sent(&send(&daemon, space, "ping", &[]).await);
    for depth in 1..=8 {
        let to = serde_json::to_string(&target).unwrap();
        let reply = send(
            &daemon,
            space,
            &format!("pong {depth}"),
            &["--reply-to", &to],
        )
        .await;
        target = sent(&reply);
    }
    let to = serde_json::to_string(&target).unwrap();
    daemon.restart().await;
    daemon.cli(&["up"], None).await;
    for flags in [
        &["--reply-to", &to][..],
        &["--reply-to", &to, "--automatic"][..],
    ] {
        let refused = send(&daemon, space, "pong 9", flags).await;
        assert_eq!(refused["outcome"], Outcome::PolicyDenied.to_string());
        let reason = refused["reason"].as_str().unwrap();
        assert!(reason.contains("Ask your controller"), "{reason}");
    }
    sent(
        &send(
            &daemon,
            space,
            "carry on",
            &["--reply-to", &to, "--directed"],
        )
        .await,
    );
    // A new message is no reply, so nothing stops it.
    sent(&send(&daemon, space, "something else", &[]).await);
}

/// Each operation on a conversation has its command, and the daemon answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_manages_its_conversation_from_the_command_line() {
    let daemon = Daemon::start().await;
    let (_, up) = daemon.cli(&["up"], None).await;
    let me = up["reply"]["result"]["principal"].clone();
    let space: SpaceId =
        serde_json::from_value(up["reply"]["result"]["solo"]["space"].clone()).unwrap();
    let run = async |command: &[&str], args: Value| {
        let args = args.to_string();
        let command = [command, &["--args", &args]].concat();
        daemon.cli(&command, None).await.1["reply"].clone()
    };
    let completed = |reply: Value| {
        assert_eq!(reply["status"], "completed", "{reply}");
        reply["result"].clone()
    };
    let page = json!({"space": space, "cursor": null, "limit": 16});

    // A role mention: the text names what is mentioned, and nobody else holds the role.
    let role = json!({
        "space": space, "role": "keeper", "if_generation": 0, "rights": ["mention:all"],
        "constraints": [], "holders": [me], "parents": [], "expires": null, "reason": "tidying",
    });
    let created = run(&["role", "create"], role).await;
    assert_eq!(created["outcome"], "durably-queued", "{created}");
    let unnamed = send(
        &daemon,
        space,
        "no name here",
        &["--mention-role", "keeper"],
    )
    .await;
    assert_eq!(unnamed["outcome"], "malformed", "{unnamed}");
    let mentions = ["--mention-role", "keeper", "--mention-all"];
    let message = tokio::time::timeout(support::WAIT, async {
        loop {
            // The role holds from its sequenced position on.
            let reply = send(&daemon, space, "@keeper and @all: done", &mentions).await;
            if reply["status"] == "completed" {
                break sent(&reply);
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let results = run(&["mention", "results"], json!({ "message": message })).await;
    assert_eq!(
        completed(results),
        json!([]),
        "a role never reports its sender"
    );
    assert_eq!(
        completed(run(&["subscription", "list"], page.clone()).await)["items"],
        json!([])
    );

    let night =
        json!({"from": "22:00", "until": "07:00", "utc_offset_minutes": -420, "ceiling": "urgent"});
    let set = run(&["wake", "set-quiet-hours"], json!({ "hours": night })).await;
    assert_eq!(
        completed(set),
        json!({"hours": night, "broker": {"state": "applied", "hours": night}})
    );
    assert_eq!(
        completed(run(&["wake", "quiet-hours"], json!({})).await)["hours"],
        night
    );

    let soon = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_secs(1));
    let quorum = json!({"space": space, "quorum": rtk_types::RequestId::from_bytes([3; 16]),
        "target": {"kind": "message", "value": message}, "required": 1, "participants": [me],
        "deadline": soon, "wake": "normal", "wake_targets": [me], "text": "all read"});
    let arranged = completed(run(&["quorum", "arrange"], quorum).await);
    assert_eq!(arranged["outcome"], Value::Null);
    tokio::time::timeout(support::WAIT, async {
        while completed(run(&["quorum", "list"], page.clone()).await)["items"][0]["outcome"]
            != "expired-unmet"
        {}
    })
    .await
    .unwrap();

    let rotated = run(&["locator", "rotate"], json!({ "space": space })).await;
    assert_eq!(rotated["outcome"], "durably-queued", "{rotated}");
    assert_eq!(
        completed(run(&["state", "writers"], json!({ "space": space })).await),
        json!({})
    );

    let expiry = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_hours(1));
    let notice = json!({"text": "pinned", "scope": "space", "expiry": expiry, "supersedes": null});
    run(
        &["notice", "post"],
        json!({"space": space, "notice": notice}),
    )
    .await;
    let pins = async || completed(run(&["notice", "list"], page.clone()).await)["items"].clone();
    tokio::time::timeout(support::WAIT, async {
        let pin = loop {
            if let Some(pin) = pins().await.get(0) {
                break pin["message"].clone();
            }
        };
        let cancelled = run(&["notice", "cancel"], json!({ "message": pin })).await;
        assert_eq!(cancelled["outcome"], "durably-queued", "{cancelled}");
        while pins().await != json!([]) {}
    })
    .await
    .unwrap();
}
