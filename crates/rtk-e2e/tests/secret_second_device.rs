//! One person, two devices, the shipped `rtkd` and `rtk` (PRD §7.11 "Import from another device",
//! "Revoke and burn", §4.3): a person links their laptop to the principal of their desk, puts a
//! credential there from the desk, and a tool on the laptop uses it. The person revokes it at the
//! desk while the laptop is off. Once the laptop is on, nothing on it uses the credential again.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_api::ops;
use rtk_testkit::canary::Canary;
use rtk_types::SecretHandleId;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use support::{Daemon, WAIT, completed};

/// One `rtk` command and its reply.
async fn rtk(device: &Daemon, arguments: &[&str]) -> Value {
    let (_, mut answer) = device.cli(arguments, None).await;
    answer["reply"].take()
}
async fn done(device: &Daemon, arguments: &[&str]) -> Value {
    let mut reply = rtk(device, arguments).await;
    assert_eq!(reply["status"], "completed", "{arguments:?}: {reply}");
    reply["result"].take()
}
async fn eventually<T>(what: &str, mut probe: impl AsyncFnMut() -> Result<T, Value>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        match probe().await {
            Ok(found) => return found,
            Err(last) => assert!(Instant::now() < deadline, "waiting for {what}: {last}"),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// One step of the device link (§4.3), whose artifacts the person carries between the devices.
async fn link(device: &Daemon, step: Value) -> Value {
    let request = json!({
        "new_device": false, "principal": null, "display_name": "", "org": null, "link": step,
    });
    rtk(device, &["enroll", "--args", &request.to_string()]).await
}

/// The person reads `proposal` of `device` on their phone and confirms it there.
async fn confirmed(desk: &secret::Fixture, device: &Daemon, proposal: &Value) {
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

/// The tool's one request with the credential, on `device`.
async fn uses(device: &Daemon, handle: SecretHandleId, origin: &str) -> Value {
    let mount = format!("CREDENTIAL={handle}@{origin}");
    let script = "curl --fail --silent --show-error -H \"Authorization: Bearer $CREDENTIAL\" \"$1/resource\"";
    rtk(
        device,
        &[
            "run",
            "--secret",
            &mount,
            "--",
            "/usr/bin/sh",
            "-c",
            script,
            "tool",
            origin,
        ],
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_put_on_a_second_device_is_used_there_and_ends_there_when_revoked() {
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let origin = desk.api.origin();

    // ---- The laptop joins the principal ----
    let state = tempfile::tempdir().unwrap();
    for file in ["remote-broker.rce", "custodian-network.rce"] {
        std::fs::copy(desk.daemon.state.path().join(file), state.path().join(file)).unwrap();
    }
    let trust = rtk_sdk::local_broker::kt_trust(&desk.env.path("secret-broker")).unwrap();
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&trust).unwrap(),
    )
    .unwrap();
    let mut laptop = Daemon::resume_binary_with_failpoints(state, desk.binary.clone(), None).await;
    let invited = link(&desk.daemon, json!({"step": "invite"})).await;
    let invitation = &invited["result"]["invitation"];
    assert!(invitation.is_string(), "{invited}");
    let answered = link(&laptop, json!({"step": "offer", "invitation": invitation})).await;
    let offer = &answered["result"]["offer"];
    assert!(offer.is_string(), "{answered}");
    let approve = json!({"step": "approve", "invitation": invitation, "offer": offer});
    let asked = link(&desk.daemon, approve.clone()).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    confirmed(&desk, &desk.daemon, &asked["proposal_id"]).await;
    let approval = eventually("the approval", async || {
        let approved = link(&desk.daemon, approve.clone()).await;
        match &approved["result"]["approval"] {
            approval @ Value::String(_) => Ok(approval.clone()),
            _ => Err(approved),
        }
    })
    .await;
    let installed = link(&laptop, json!({"step": "install", "approval": approval})).await;
    assert_eq!(installed["status"], "completed", "{installed}");
    laptop.restart().await;
    let up = json!({"broker": desk.remote, "display_name": null}).to_string();
    let up = eventually("the laptop at the broker", async || {
        let reply = rtk(&laptop, &["up", "--args", &up]).await;
        if reply["status"] == "completed" {
            Ok(reply)
        } else {
            Err(reply)
        }
    })
    .await;
    assert_eq!(up["result"]["principal"], json!(desk.up.principal), "{up}");

    // ---- And the space the desk keeps the credential in ----
    let space = json!(desk.up.solo.space);
    let own = json!({
        "space": space, "target": {"kind": "id", "principal": desk.up.principal},
    })
    .to_string();
    done(&desk.daemon, &["space", "invite", "--args", &own]).await;
    // A person's device joins no space unasked, not even at the person's own invitation.
    let invitation = eventually("the invitation on the laptop", async || {
        let held = done(&laptop, &["airlock", "list"]).await;
        match &held["held"][0]["proposal"] {
            proposal @ Value::String(_) => Ok(proposal.clone()),
            _ => Err(json!([held, rtk(&desk.daemon, &["airlock", "list"]).await])),
        }
    })
    .await;
    confirmed(&desk, &laptop, &invitation).await;
    let ask = json!({"space": space}).to_string();
    eventually("the space on the laptop", async || {
        let reply = rtk(&laptop, &["space", "get", "--args", &ask]).await;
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

    // ---- The credential goes to the laptop, and a tool there uses it ----
    let (handle, proposal) = eventually("the laptop's custodian in key transparency", async || {
        let (_, reply) = desk
            .submit(canary.value(), |metadata| {
                metadata["origin"] = "import-from-device".into();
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
    let shows = async |laptop: &Daemon| rtk(laptop, &["secret", "get", "--args", &get]).await;
    eventually("the credential on the laptop", async || {
        let reply = shows(&laptop).await;
        if reply["status"] == "completed" {
            Ok(())
        } else {
            Err(reply)
        }
    })
    .await;
    let ran = uses(&laptop, handle, &origin).await;
    assert_eq!(ran["result"]["exit"], 0, "{ran}");
    assert_eq!(desk.api.authorized(), 1);
    let answer = "{\"authorized\":true}";
    let output = ran["result"]["output"].as_str().unwrap();
    assert!(output.contains(answer), "the tool has its answer: {ran}");

    // ---- Which nobody else in the space reads ----
    // The desk is another member device: what the laptop posts reaches it as it reaches everybody.
    let (runtime, client) = desk.offline().await;
    let space = desk.up.solo.space;
    let posted = async || {
        let endpoint = runtime.endpoint();
        let mut posted = Vec::new();
        for row in endpoint.history(space).await.unwrap() {
            match endpoint.body(row.message).await.map(|body| body.payload) {
                Ok(rtk_proto::Payload::Result(result)) => posted.push(result.output),
                Ok(rtk_proto::Payload::Control(rtk_proto::ControlPayload::OutcomeDetails {
                    details,
                    ..
                })) => posted.push(
                    rtk_codec::from_slice::<rtk_sdk::ExternalResponse>(&details)
                        .unwrap()
                        .body,
                ),
                _ => {}
            }
        }
        posted
    };
    let deadline = Instant::now() + WAIT;
    while posted().await.len() < 2 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let posted = posted().await;
    assert!(
        posted.len() >= 2,
        "the outcome's details and the result: {}",
        posted.len()
    );
    for posted in posted {
        let told: rtk_custodian::protocol::UseAnswer = rtk_codec::from_slice(&posted).unwrap();
        let rtk_proto::UseResult::Done { output, .. } = told.result else {
            panic!("how the call ended: {:?}", told.result);
        };
        assert!(output.is_empty(), "another member reads of the answer");
    }
    desk.online(runtime, client).await;

    // ---- Revoked at the desk while the laptop is off ----
    drop(laptop.process.take());
    let revoked = rtk(&desk.daemon, &["secret", "revoke", "--args", &get]).await;
    assert_eq!(revoked["status"], "completed", "published: {revoked}");
    laptop.restart().await;
    eventually("the end of the credential on the laptop", async || {
        let reply = uses(&laptop, handle, &origin).await;
        if reply["outcome"] == "secret-use-denied" {
            Ok(())
        } else {
            Err(reply)
        }
    })
    .await;
    assert_eq!(desk.api.authorized(), 1, "not one use after the revocation");
    drop(laptop);
    desk.stop().await;
}
