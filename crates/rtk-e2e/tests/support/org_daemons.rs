//! Daemons of one org at its founder's broker, each with an identity it took on with the shipped
//! commands (PRD §4.2, §4.3). As an operator would, a test writes only a new daemon's broker and
//! key-transparency trust.
#![allow(dead_code)]
use crate::second_device::SecondDevice;
use crate::support::{Daemon, WAIT, completed};
use rtk_api::{
    dto::{UpRequest, UpResult},
    ops,
};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};

pub async fn reply(daemon: &Daemon, args: &[&str]) -> Value {
    // Shown when the test fails: which step it had come to.
    eprintln!("rtk {}", args[..args.len().min(2)].join(" "));
    let (_, value) = daemon.cli(args, None).await;
    value["reply"].clone()
}
pub async fn done(daemon: &Daemon, args: &[&str]) -> Value {
    let reply = reply(daemon, args).await;
    assert_eq!(reply["status"], "completed", "{args:?}: {reply}");
    reply["result"].clone()
}
pub fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("text: {value}"))
}

/// A daemon that pins the issuing org and has no identity yet.
pub async fn blank(issuer: &Daemon) -> (Daemon, String) {
    let broker = issuer.state.path().join("broker");
    let config: toml::Table =
        toml::from_str(&std::fs::read_to_string(broker.join("broker.toml")).unwrap()).unwrap();
    let endpoint = format!(
        "wss://{}/v1/ws",
        config["server"]["listen"].as_str().unwrap()
    );
    let state = tempfile::tempdir().unwrap();
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: endpoint.clone(),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor: issuer.public_bootstrap().anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker).unwrap()).unwrap(),
    )
    .unwrap();
    (Daemon::resume(state).await, endpoint)
}

/// Take on the identity `approval` returns and attach to the org's broker.
pub async fn take_on(daemon: &mut Daemon, approval: &Value, endpoint: &str) -> UpResult {
    done(daemon, &["enroll", "--recovered", text(approval)]).await;
    daemon.restart().await;
    attach(daemon, endpoint).await
}
/// Attach to the org's broker, however long it takes until the broker knows this device.
pub async fn attach(daemon: &Daemon, endpoint: &str) -> UpResult {
    let request = UpRequest {
        broker: Some(endpoint.to_owned()),
        display_name: None,
    };
    let deadline = tokio::time::Instant::now() + crate::support::WAIT * 2;
    loop {
        match daemon.call::<ops::Up>(&request).await {
            reply if tokio::time::Instant::now() > deadline => return completed(reply),
            rtk_api::dto::Response {
                reply:
                    rtk_api::dto::Reply::Reported {
                        outcome: rtk_types::Outcome::TargetUnavailable,
                        ..
                    },
                ..
            } => tokio::time::sleep(std::time::Duration::from_millis(500)).await,
            reply => return completed(reply),
        }
    }
}

/// Somebody new, enrolled in the issuer's org with a ticket: their daemon, attached to the org's
/// broker, that broker's address, and who they are.
pub async fn enrolled(issuer: &Daemon) -> (Daemon, String, UpResult) {
    let ticket = done(issuer, &["enroll", "--issue-ticket"]).await;
    let (mut daemon, endpoint) = blank(issuer).await;
    let presented = done(&daemon, &["enroll", "--ticket", text(&ticket["handoff"])]).await;
    let redeem = json!({
        "new_device": false,
        "display_name": "",
        "link": {"step": "redeem-ticket", "claim": presented["claim"]},
    });
    let approval = done(issuer, &["enroll", "--args", &redeem.to_string()]).await;
    let up = take_on(&mut daemon, &approval["approval"], &endpoint).await;
    (daemon, endpoint, up)
}

/// The device of the person behind `daemon` that no agent reaches. It now holds their controller
/// keys and confirms what they decide.
pub async fn phone_of(daemon: &Daemon, state: &Path) -> SecondDevice {
    let phone = SecondDevice::new(state, None);
    let rtkd = daemon.executable();
    let begun = std::time::Instant::now();
    let invitation = done(daemon, &["enroll", "--add-device"]).await;
    let admit = phone.join(rtkd, &invitation);
    let admitted = done(daemon, &admit.each_ref().map(String::as_str)).await;
    phone.finish(rtkd, &admitted);
    under_a_minute(begun);
    phone
}

/// Enrolling and linking a device take a person less than a minute (PRD §20.1). Nobody reads here,
/// so this is the programs' share of it: what it takes, a person waits for.
fn under_a_minute(begun: std::time::Instant) {
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(60), "it took {took:?}");
}

/// Poll until `check` yields something, or say what the last answer was.
pub async fn eventually<T>(what: &str, mut check: impl AsyncFnMut() -> Result<T, Value>) -> T {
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
pub async fn completes(daemon: &Daemon, args: &[&str], input: &Value) -> Value {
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

/// Ask `daemon` for something its person decides, who confirms it on `phone`. Returns what the phone
/// showed them.
pub async fn decided(
    daemon: &Daemon,
    phone: &SecondDevice,
    endpoint: &str,
    args: &[&str],
) -> Value {
    let asked = reply(daemon, args).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
    let proposal = done(daemon, &["proposal", "get", "--args", &proposal]).await;
    let (shown, confirmation) =
        phone.confirm(daemon.executable(), "confirm", &proposal.to_string());
    // The org's declaration of the phone may still be on its way.
    eventually("the decision is confirmed", async || {
        let reply = reply(daemon, &["confirm", "--args", &confirmation]).await;
        if reply["outcome"] == "durably-queued" {
            return Ok(());
        }
        attach(daemon, endpoint).await;
        Err(reply)
    })
    .await;
    shown
}

/// A second daemon for the person behind `first`, who compares the codes both show and confirms
/// the link on `phone`.
pub async fn another_daemon(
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
    let shown = decided(first, phone, endpoint, &approve).await;
    assert!(
        text(&shown["rendered"]).contains(text(&offer["code"])),
        "the person compares the code the new daemon shows: {shown}"
    );
    // Only the issuer can publish this person's device list. The new computer's first
    // connection must work, even when its invitation is still on its way.
    let approval = eventually("the issuer publishes the device", async || {
        done(issuer, &["up"]).await;
        let approved = reply(first, &approve).await;
        if approved["status"] == "completed" {
            Ok(approved["result"]["approval"].clone())
        } else {
            assert_eq!(approved["outcome"], "verification-stale", "{approved}");
            Err(approved)
        }
    })
    .await;
    done(&second, &["enroll", "--accept", text(&approval)]).await;
    second.restart().await;
    let input = json!({"broker": endpoint, "display_name": null});
    let up = input.to_string();
    let first_up = attach(first, endpoint).await;
    let answer = eventually("admission to the shared notes", async || {
        let answer = reply(&second, &["up", "--args", &up]).await;
        if answer["status"] == "completed" || answer["outcome"] == "ceremony-required" {
            Ok(answer)
        } else {
            assert_eq!(answer["outcome"], "not-admitted", "{answer}");
            Err(answer)
        }
    })
    .await;
    let joined = if answer["status"] == "completed" {
        answer["result"].clone()
    } else {
        let proposal = &answer["proposal_id"];
        let ask = json!({"proposal": proposal}).to_string();
        let held = done(&second, &["proposal", "get", "--args", &ask]).await;
        let (_, confirmation) = phone.confirm(second.executable(), "confirm", &held.to_string());
        let confirmed = reply(&second, &["confirm", "--args", &confirmation]).await;
        assert!(
            confirmed["status"] == "completed" || confirmed["outcome"] == "durably-queued",
            "{confirmed}"
        );
        completes(&second, &["up"], &input).await
    };
    assert_eq!(joined["principal"], json!(first_up.principal));
    assert_ne!(joined["device"], json!(first_up.device));
    assert_eq!(joined["solo"]["space"], json!(first_up.solo.space));
    second
}

/// `member` asks to join `space` and `owner` lets them in.
pub async fn joins(member: &Daemon, owner: &Daemon, space: &Value) {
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
