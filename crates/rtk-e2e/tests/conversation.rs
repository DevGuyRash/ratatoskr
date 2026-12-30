//! PRD §6.7–§6.13 through the shipped `rtkd` and the `rtk` CLI alone: what a member can do to a
//! conversation beyond sending into it.
#![cfg(unix)]
mod support;

use rtk_api::dto::{PageRequest, SearchRequest};
use rtk_api::ops;
use rtk_types::{MessageRef, Outcome, SpaceId};
use serde_json::{Value, json};
use support::Daemon;

async fn send(daemon: &Daemon, space: SpaceId, text: &str, more: &[&str]) -> Value {
    let space = space.to_string();
    let mut args = vec!["send", "--space", &space, "--text", text];
    args.extend(more);
    daemon.cli(&args, None).await.1["reply"].clone()
}

/// Whether the message is out, or saved and on its way.
fn taken(reply: &Value) -> bool {
    reply["status"] == "completed" || reply["outcome"] == "durably-queued"
}

/// The message that `reply` says was taken, once it is sequenced. Each says something else.
async fn sent(daemon: &Daemon, space: SpaceId, text: &str, reply: &Value) -> MessageRef {
    assert!(taken(reply), "{reply}");
    let search = SearchRequest {
        space: Some(space),
        query: text.into(),
        page: PageRequest {
            space: Some(space),
            cursor: None,
            limit: 64,
        },
    };
    tokio::time::timeout(support::WAIT, async {
        loop {
            let page = support::completed(daemon.call::<ops::MessageSearch>(&search).await);
            let mut found = page.items.into_iter();
            if let Some(item) = found.find(|item| item.text.as_deref() == Some(text)) {
                break item.message;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the message is sequenced")
}

async fn say(daemon: &Daemon, space: SpaceId, text: &str, more: &[&str]) -> MessageRef {
    let reply = send(daemon, space, text, more).await;
    sent(daemon, space, text, &reply).await
}

/// §6.7 rule 6, §25 C1: `rtk up` enrolls an agent, whose replies are automatic unless it says
/// that a person asked for one. They stop at depth 8, also after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_replies_stop_at_the_depth_cap_until_a_person_directs_one() {
    let mut daemon = Daemon::start().await;
    let (_, up) = daemon.cli(&["up"], None).await;
    let space: SpaceId =
        serde_json::from_value(up["reply"]["result"]["solo"]["space"].clone()).unwrap();
    let mut target = say(&daemon, space, "ping", &[]).await;
    for depth in 1..=8 {
        let to = serde_json::to_string(&target).unwrap();
        let text = format!("pong {depth}");
        target = say(&daemon, space, &text, &["--reply-to", &to]).await;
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
    daemon.restart().await;
    daemon.cli(&["up"], None).await;
    let list = ["approval", "list", "--args", r#"{"limit":32}"#];
    let waiting = daemon.cli(&list, None).await.1;
    let items = waiting["reply"]["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["reply_review"], true);
    assert_eq!(items[0]["message"], serde_json::to_value(target).unwrap());
    let directed = ["--reply-to", &to, "--directed"];
    say(&daemon, space, "carry on", &directed).await;
    assert_eq!(
        daemon.cli(&list, None).await.1["reply"]["result"]["items"],
        json!([])
    );
    // A new message is no reply, so nothing stops it.
    say(&daemon, space, "something else", &[]).await;
}

/// Each operation on a conversation has its command, and the daemon answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_manages_its_conversation_from_the_command_line() {
    let daemon = Daemon::start().await;
    let (_, up) = daemon.cli(&["up"], None).await;
    let me = up["reply"]["result"]["principal"].clone();
    // Whoever makes a team space administers it; nobody makes roles in a solo space.
    let create = ["space", "create", "--name", "team", "--without-separation"];
    let (_, team) = daemon.cli(&create, None).await;
    let space: SpaceId =
        serde_json::from_value(team["reply"]["result"]["space"].clone()).expect("a team space");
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
            let text = "@keeper and @all are told";
            let reply = send(&daemon, space, text, &mentions).await;
            if taken(&reply) {
                break sent(&daemon, space, text, &reply).await;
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
        .saturating_add(rtk_types::DurationMs::from_secs(5));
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

/// §6.13. An overwritten winner and a loser are distinguishable even after restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn register_writer_follows_each_write_after_restart() {
    let mut daemon = Daemon::start().await;
    let (_, up) = daemon.cli(&["up"], None).await;
    let space = up["reply"]["result"]["solo"]["space"].clone();
    let write = async |value: &str, expected: Value| {
        let args =
            json!({"space":space, "write":{"register":"plan","value":value,"if_seq":expected}});
        let (_, response) = daemon
            .cli(&["state", "write", "--args", &args.to_string()], None)
            .await;
        let reply = &response["reply"];
        assert_eq!(reply["outcome"], "durably-queued", "{response}");
        assert_eq!(reply["result"]["space"], space);
        assert!(reply["result"]["entry"].is_string());
        reply["result"].clone()
    };
    let result = async |daemon: &Daemon, receipt: &Value| {
        tokio::time::timeout(support::WAIT, async {
            loop {
                let (_, response) = daemon
                    .cli(&["state", "result", "--args", &receipt.to_string()], None)
                    .await;
                if response["reply"]["outcome"] != "durably-queued" {
                    break response["reply"].clone();
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap()
    };
    let base = write("base", Value::Null).await;
    let seq = result(&daemon, &base).await["result"]["seq"].clone();
    assert!(seq.is_number());
    let winner = write("first", seq.clone()).await;
    let won = result(&daemon, &winner).await;
    assert_eq!(won["status"], "completed");
    let loser = write("second", seq).await;
    assert_ne!(winner, loser);
    let args = json!({"space":space,"write":{"register":"plan","value":"last","if_seq":null}});
    let (_, shown) = daemon
        .cli_human(&["state", "write", "--args", &args.to_string()])
        .await;
    let lookup = shown
        .lines()
        .find_map(|line| line.strip_prefix("rtk state result --args '"))
        .unwrap();
    let replacement: Value = serde_json::from_str(lookup.strip_suffix('\'').unwrap()).unwrap();
    assert_eq!(result(&daemon, &replacement).await["status"], "completed");
    daemon.restart().await;
    daemon.cli(&["up"], None).await;
    assert_eq!(result(&daemon, &winner).await, won);
    assert_eq!(result(&daemon, &loser).await["outcome"], "cas-conflict");
}
