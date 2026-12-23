//! A person with two daemons (PRD §4.3) has one view of a view-once message between them (§8.4),
//! with the shipped programs alone: they link the second daemon, confirm it on a device no agent
//! reaches, ask to join a space with it, and read there.
#![cfg(target_os = "linux")]
#[path = "support/org_daemons.rs"]
mod org_daemons;
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use org_daemons::{attach, blank, done, enrolled, phone_of, reply, take_on, text};
use rtk_api::dto::{CryptoProfile, HistoryPolicy, SpaceCreateRequest};
use rtk_types::{Confidentiality, Discoverability};
use second_device::SecondDevice;
use serde_json::{Value, json};
use std::time::Duration;
use support::{Daemon, WAIT};

/// Poll until `check` yields something, or say what the last answer was.
async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Result<T, Value>) -> T {
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    loop {
        match check().await {
            Ok(value) => return value,
            Err(last) if tokio::time::Instant::now() > deadline => panic!("{what}: {last}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(500)).await,
        }
    }
}

/// `rtk ARGUMENTS --args INPUT`, until it completes.
async fn completes(daemon: &Daemon, args: &[&str], input: &Value) -> Value {
    let input = input.to_string();
    let args = [args, &["--args", &input]].concat();
    eventually(&format!("{args:?}"), async || {
        let mut reply = reply(daemon, &args).await;
        match reply["status"] == "completed" {
            true => Ok(reply["result"].take()),
            false => Err(reply),
        }
    })
    .await
}

/// One step of linking a daemon to a person's identity.
fn link(step: Value) -> String {
    json!({"new_device": false, "display_name": "", "link": step}).to_string()
}

/// A second daemon for the person behind `first`, who compares the codes both show and confirms
/// the link on `phone`.
async fn another_daemon(
    issuer: &Daemon,
    first: &Daemon,
    phone: &SecondDevice,
    endpoint: &str,
) -> Daemon {
    let (mut second, _) = blank(issuer).await;
    let invitation = done(
        first,
        &["enroll", "--args", &link(json!({"step": "invite"}))],
    )
    .await;
    let invitation = &invitation["invitation"];
    let offer = link(json!({"step": "offer", "invitation": invitation}));
    let offer = done(&second, &["enroll", "--args", &offer]).await;
    let approve = link(json!({
        "step": "approve", "invitation": invitation, "offer": offer["offer"],
    }));
    let approve = ["enroll", "--args", &approve];
    let asked = reply(first, &approve).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
    let proposal = done(first, &["proposal", "get", "--args", &proposal]).await;
    let (shown, confirmation) = phone.confirm(first.executable(), "confirm", &proposal.to_string());
    assert!(
        text(&shown["rendered"]).contains(text(&offer["code"])),
        "the person compares the code the new daemon shows: {shown}"
    );
    // The org's declaration of the phone may still be on its way.
    eventually("the link is confirmed", async || {
        let reply = reply(first, &["confirm", "--args", &confirmation]).await;
        if reply["outcome"] == "durably-queued" {
            return Ok(());
        }
        attach(first, endpoint).await;
        Err(reply)
    })
    .await;
    let approval = done(first, &approve).await;
    take_on(&mut second, &approval["approval"], endpoint).await;
    second
}

/// `member` asks to join `space` and `owner` lets them in.
async fn joins(member: &Daemon, owner: &Daemon, space: &Value) {
    let ask = json!({"space": space, "note": "it is me", "introduction": null});
    let request = completes(member, &["join"], &ask).await["request"].take();
    let approval = json!({"request": request, "approve": true, "proposal": null}).to_string();
    eventually("the owner has the request", async || {
        let reply = reply(owner, &["join", "approve", "--args", &approval]).await;
        match reply["outcome"] == "durably-queued" {
            true => Ok(()),
            false => Err(reply),
        }
    })
    .await;
    let asked = json!({"space": space, "request": request}).to_string();
    eventually("the member is admitted", async || {
        let view = done(member, &["request", "get", "--args", &asked]).await;
        assert_eq!(view["status"]["outcome"], Value::Null, "{view}");
        match view["status"]["accepted"] == true {
            true => Ok(()),
            false => Err(view),
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_with_two_daemons_views_a_view_once_message_once() {
    let alice = Daemon::start().await;
    done(&alice, &["up"]).await;
    let place = tempfile::tempdir().unwrap();
    // A space for several people needs its creator's controllers out of their agents' reach.
    phone_of(&alice, &place.path().join("alice")).await;
    let (bob, endpoint, _) = enrolled(&alice).await;
    let phone = phone_of(&bob, &place.path().join("bob")).await;
    // The org, which is Alice's, declares where each device is once it has read of it.
    done(&alice, &["up"]).await;
    let laptop = another_daemon(&alice, &bob, &phone, &endpoint).await;

    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let space = SpaceCreateRequest {
        name: "team".into(),
        template: "template.team".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Unlisted,
        required_capabilities: vec![],
        retention: None,
        policy: Some(policy),
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    let space = serde_json::to_value(&space).unwrap();
    let space = completes(&alice, &["space", "create"], &space).await["space"].take();
    joins(&bob, &alice, &space).await;
    joins(&laptop, &alice, &space).await;

    let message = json!({
        "space": space, "thread": null, "text": "for one pair of eyes",
        "idempotency_key": rtk_types::RequestId::from_bytes([1; 16]),
        "reply_to": null, "quote": null, "retention": null, "derivative_policy": null,
        "burn": ["view-once"],
    })
    .to_string();
    let sent = reply(&alice, &["send", "--args", &message]).await;
    assert!(
        sent["status"] == "completed" || sent["outcome"] == "durably-queued",
        "{sent}"
    );
    let mut listed = Vec::new();
    for daemon in [&bob, &laptop] {
        let waiting = eventually("the message waits to be viewed", async || {
            let inbox = done(daemon, &["inbox"]).await;
            let messages = inbox["messages"].as_array().unwrap();
            messages
                .iter()
                .find(|message| message["state"] == "awaiting-view")
                .cloned()
                .ok_or(inbox)
        })
        .await;
        assert!(!waiting.to_string().contains("pair of eyes"), "{waiting}");
        listed.push(waiting["message"].clone());
    }
    assert_eq!(listed[0], listed[1]);
    let read = json!({"message": listed[0]}).to_string();
    let read = ["message", "read", "--args", &read];
    let shown = done(&bob, &read).await;
    assert_eq!(shown["text"], "for one pair of eyes");
    let refused = reply(&laptop, &read).await;
    assert_eq!(refused["outcome"], "target-burned", "{refused}");
    let again = reply(&bob, &read).await;
    assert_eq!(again["outcome"], "view-consumed-unconfirmed", "{again}");
}
