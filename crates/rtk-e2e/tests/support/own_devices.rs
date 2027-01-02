//! One person's second computer beside the desk of [`secret::Fixture`]: the shipped `rtkd` and `rtk`
//! link it to the desk's principal and bring it into the space the desk keeps its secrets in
//! (PRD §4.3), as the person who carries the texts between the two does.
use crate::{
    secret,
    support::{Daemon, completed},
};
use rtk_api::ops;
use rtk_types::SecretHandleId;
use serde_json::{Value, json};
use std::{
    path::Path,
    time::{Duration, Instant},
};

/// For what another device or a maintenance round has to do first.
const PATIENCE: Duration = Duration::from_secs(180);

/// One `rtk` command and its reply.
pub async fn rtk(device: &Daemon, arguments: &[&str]) -> Value {
    let (_, mut answer) = device.cli(arguments, None).await;
    answer["reply"].take()
}
pub async fn done(device: &Daemon, arguments: &[&str]) -> Value {
    let mut reply = rtk(device, arguments).await;
    assert_eq!(reply["status"], "completed", "{arguments:?}: {reply}");
    reply["result"].take()
}
pub async fn eventually<T>(what: &str, mut probe: impl AsyncFnMut() -> Result<T, Value>) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match probe().await {
            Ok(found) => return found,
            Err(last) => assert!(Instant::now() < deadline, "waiting for {what}: {last}"),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// `rtk` with `arguments`, until it completes.
pub async fn completes(what: &str, device: &Daemon, arguments: &[&str]) -> Value {
    eventually(what, async || {
        let mut reply = rtk(device, arguments).await;
        if reply["status"] == "completed" {
            Ok(reply["result"].take())
        } else {
            Err(reply)
        }
    })
    .await
}
/// One step of the device link (§4.3), whose artifacts the person carries between the devices.
async fn link(device: &Daemon, step: Value) -> Value {
    let request = json!({
        "new_device": false, "principal": null, "display_name": "", "org": null, "link": step,
    });
    rtk(device, &["enroll", "--args", &request.to_string()]).await
}

/// The end of what `device`'s daemon logged since its last start.
fn logged(device: &Daemon) -> Vec<String> {
    let bytes = device.process.as_ref().unwrap().stderr();
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<_> = text.lines().map(str::to_owned).collect();
    lines[lines.len().saturating_sub(60)..].to_vec()
}

/// The person reads `proposal` of `device` on their phone and confirms it there.
pub async fn confirmed(desk: &secret::Fixture, device: &Daemon, proposal: &Value) {
    let ask = json!({ "proposal": proposal }).to_string();
    let shown = done(device, &["proposal", "get", "--args", &ask]).await;
    let (_, answer) = desk
        .phone
        .confirm(&desk.binary, "confirm", &shown.to_string());
    let reply = rtk(device, &["confirm", "--args", &answer]).await;
    assert!(
        reply["status"] == "completed" || reply["outcome"] == "durably-queued",
        "{reply}"
    );
}

/// Let a daemon that will run in `state` reach the desk's broker, whose log it pins.
pub fn provision(desk: &secret::Fixture, state: &Path) {
    std::fs::copy(
        desk.daemon.state.path().join("remote-broker.rce"),
        state.join("remote-broker.rce"),
    )
    .unwrap();
    let trust = rtk_sdk::local_broker::kt_trust(&desk.env.path("secret-broker")).unwrap();
    std::fs::write(
        state.join("kt-trust.rce"),
        rtk_codec::to_vec(&trust).unwrap(),
    )
    .unwrap();
}

/// Start `laptop` again and bring it to the desk's broker, which its configuration does not name.
pub async fn restarted(desk: &secret::Fixture, laptop: &mut Daemon) -> Value {
    laptop.restart().await;
    let up = json!({"broker": desk.remote, "display_name": null}).to_string();
    completes("the laptop at the broker", laptop, &["up", "--args", &up]).await
}

/// Make `laptop`, which [`provision`] prepared, a device of the desk's person and a member of the
/// space the desk keeps its secrets in.
pub async fn joins(desk: &secret::Fixture, laptop: &mut Daemon) {
    let invited = link(&desk.daemon, json!({"step": "invite"})).await;
    let invitation = &invited["result"]["invitation"];
    assert!(invitation.is_string(), "{invited}");
    let answered = link(laptop, json!({"step": "offer", "invitation": invitation})).await;
    let offer = &answered["result"]["offer"];
    assert!(offer.is_string(), "{answered}");
    let approve = json!({"step": "approve", "invitation": invitation, "offer": offer});
    let asked = link(&desk.daemon, approve.clone()).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    confirmed(desk, &desk.daemon, &asked["proposal_id"]).await;
    let approval = eventually("the approval", async || {
        let approved = link(&desk.daemon, approve.clone()).await;
        match &approved["result"]["approval"] {
            approval @ Value::String(_) => Ok(approval.clone()),
            _ => Err(approved),
        }
    })
    .await;
    let installed = link(laptop, json!({"step": "install", "approval": approval})).await;
    assert_eq!(installed["status"], "completed", "{installed}");
    laptop.restart().await;
    // The very first attachment is to a server that knows the new device. It can receive
    // invitations but cannot yet write notes, even to a private space of its own.
    let up = json!({"broker": desk.remote, "display_name": null}).to_string();
    let waiting = rtk(laptop, &["up", "--args", &up]).await;
    assert!(
        matches!(
            waiting["outcome"].as_str(),
            Some("not-admitted" | "ceremony-required")
        ),
        "{waiting}"
    );
    assert!(
        waiting["reason"].as_str().unwrap().contains("note-to-self"),
        "{waiting}"
    );
    let list = done(laptop, &["space", "list"]).await;
    assert_eq!(list["items"], json!([]), "{list}");
    let space = json!(desk.up.solo.space);
    let accepted = async || {
        let listed = done(&desk.daemon, &["airlock", "list"]).await;
        listed["sent"][0]["accepted"].clone()
    };
    // A person's device joins no space unasked, not even at the person's own invitation.
    let invitation = eventually("the invitation on the laptop", async || {
        let held = done(laptop, &["airlock", "list"]).await;
        match &held["held"][0]["proposal"] {
            proposal @ Value::String(_) => Ok(proposal.clone()),
            _ => Err(json!([
                held,
                rtk(&desk.daemon, &["airlock", "list"]).await,
                {"laptop": logged(laptop), "desk": logged(&desk.daemon)},
            ])),
        }
    })
    .await;
    assert_eq!(accepted().await, false, "the laptop has not joined yet");
    let asked = rtk(laptop, &["up", "--args", &up]).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    assert_eq!(asked["proposal_id"], invitation);
    confirmed(desk, laptop, &invitation).await;
    let ask = json!({ "space": space }).to_string();
    eventually("the space on the laptop", async || {
        let reply = rtk(laptop, &["space", "get", "--args", &ask]).await;
        if reply["status"] == "completed" {
            Ok(())
        } else {
            Err(json!([
                reply,
                rtk(&desk.daemon, &["airlock", "list"]).await
            ]))
        }
    })
    .await;
    eventually("the desk to hear of it", async || match accepted().await {
        Value::Bool(true) => Ok(()),
        other => Err(other),
    })
    .await;
    // Both computers now name the shared one, so that is where the person's notes land.
    for device in [&desk.daemon, &*laptop] {
        let up = json!({"broker": desk.remote, "display_name": null}).to_string();
        let up = completes("the shared note-to-self", device, &["up", "--args", &up]).await;
        assert_eq!(up["principal"], json!(desk.up.principal), "{up}");
        assert_eq!(up["solo"]["space"], space, "{up}");
    }
}

/// The person puts `value` on the laptop from the desk, under the fixture's policy adjusted by
/// `adjust`, and confirms it on their phone, which shows the custodian it is sealed to.
pub async fn puts_on_the_laptop(
    desk: &secret::Fixture,
    laptop: &Daemon,
    value: &[u8],
    adjust: impl Fn(&mut Value),
) -> (SecretHandleId, rtk_proto::Proposal) {
    let (handle, proposal) = eventually("the laptop's custodian in key transparency", async || {
        let (_, reply) = desk
            .submit(value, |metadata| {
                metadata["origin"] = "import-from-device".into();
                adjust(metadata);
            })
            .await;
        if reply["reply"]["outcome"] == "imported, pending-activation" {
            Ok(desk.proposal(&reply).await)
        } else {
            Err(reply)
        }
    })
    .await;
    let confirmation = desk.confirm(&proposal).await;
    completed(desk.daemon.call::<ops::Confirm>(&confirmation).await);
    let get = json!({ "handle": handle }).to_string();
    completes(
        "the secret on the laptop",
        laptop,
        &["secret", "get", "--args", &get],
    )
    .await;
    (handle, proposal)
}
