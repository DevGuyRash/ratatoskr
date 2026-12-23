//! PRD §6.7–§6.13 through the shipped `rtkd` and the `rtk` CLI alone: what a member can do to a
//! conversation beyond sending into it.
#![cfg(unix)]
mod support;

use rtk_types::{MessageRef, Outcome, SpaceId};
use serde_json::Value;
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
