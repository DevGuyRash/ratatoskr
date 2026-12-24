//! DMN-17.5-REMOTE-CUSTODIAN, DEC-F2-CUSTODIAN-FLOOR (PRD §17.5 "Any platform, remote custodian",
//! §7.11 SC-1, §25 F2): the shipped `rtkd` and `rtk` keep a person's signing key with a custodian
//! on another machine. The person's laptop uses that custodian, their desk puts the key there, and
//! the laptop signs with it and never holds it. The other machine is a disposable guest with its
//! own kernel and identity.
//!
//! What this cannot show: a guest is run by this machine, so whoever controls this machine controls
//! it. The product cannot tell such a guest from a separate machine either.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/guest.rs"]
#[allow(dead_code)]
mod guest;
#[path = "../examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
#[path = "support/remote_custodian.rs"]
mod remote;
#[allow(dead_code)]
#[path = "support/secret.rs"]
mod secret;
mod support;
use rtk_api::{dto::*, ops};
use rtk_testkit::canary::{Canary, CanaryScanner};
use rtk_types::CustodianClass;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use support::{Daemon, completed};

const PATIENCE: Duration = Duration::from_secs(180);

/// One `rtk` command and its reply.
async fn rtk(device: &Daemon, arguments: &[&str]) -> Value {
    let (_, mut answer) = device.cli(arguments, None).await;
    answer["reply"].take()
}
async fn eventually<T>(what: &str, mut probe: impl AsyncFnMut() -> Result<T, Value>) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match probe().await {
            Ok(found) => return found,
            Err(last) => assert!(Instant::now() < deadline, "waiting for {what}: {last}"),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
/// `rtk` with `arguments` until it completes.
async fn completes(what: &str, device: &Daemon, arguments: &[&str]) -> Value {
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
/// The classes `device` reports, once its custodian's is `class`.
async fn reports(device: &Daemon, class: CustodianClass) -> ClassReport {
    eventually("the custodian class", async || {
        let classes = completed(device.call::<ops::DaemonStatus>(&Empty {}).await).classes;
        if classes.custodian == class {
            Ok(classes)
        } else {
            Err(json!(classes))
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
/// The person reads `proposal` on their phone and confirms it there.
async fn confirmed(desk: &secret::Fixture, proposal: &Value) {
    let ask = json!({ "proposal": proposal }).to_string();
    let shown = completes(
        "the proposal",
        &desk.daemon,
        &["proposal", "get", "--args", &ask],
    )
    .await;
    let (_, answer) = desk
        .phone
        .confirm(&desk.binary, "confirm", &shown.to_string());
    let reply = rtk(&desk.daemon, &["confirm", "--args", &answer]).await;
    assert!(
        reply["status"] == "completed" || reply["outcome"] == "durably-queued",
        "{reply}"
    );
}
/// A state directory for another device at the desk's broker.
fn beside(desk: &secret::Fixture) -> tempfile::TempDir {
    let state = rtk_testkit::private_tempdir().unwrap();
    std::fs::copy(
        desk.daemon.state.path().join("remote-broker.rce"),
        state.path().join("remote-broker.rce"),
    )
    .unwrap();
    let trust = rtk_sdk::local_broker::kt_trust(&desk.env.path("secret-broker")).unwrap();
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&trust).unwrap(),
    )
    .unwrap();
    state
}
/// Make `laptop` a device of the desk's person, in the space the desk keeps the key in.
async fn joins(desk: &secret::Fixture, laptop: &mut Daemon) {
    let invited = link(&desk.daemon, json!({"step": "invite"})).await;
    let invitation = &invited["result"]["invitation"];
    assert!(invitation.is_string(), "{invited}");
    let answered = link(laptop, json!({"step": "offer", "invitation": invitation})).await;
    let offer = &answered["result"]["offer"];
    assert!(offer.is_string(), "{answered}");
    let approve = json!({"step": "approve", "invitation": invitation, "offer": offer});
    let asked = link(&desk.daemon, approve.clone()).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    confirmed(desk, &asked["proposal_id"]).await;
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
    let up = json!({"broker": desk.remote, "display_name": null}).to_string();
    let up = completes("the laptop at the broker", laptop, &["up", "--args", &up]).await;
    assert_eq!(up["principal"], json!(desk.up.principal), "{up}");
    let space = json!(desk.up.solo.space);
    let own = json!({"space": space, "principal": desk.up.principal}).to_string();
    let proposed = completes(
        "the invitation",
        &desk.daemon,
        &["space", "invite", "--args", &own],
    )
    .await;
    let proposal: Rce<rtk_proto::Proposal> =
        serde_json::from_value(proposed["proposal"].clone()).unwrap();
    confirmed(desk, &json!(proposal.decode().unwrap().id)).await;
    let ask = json!({ "space": space }).to_string();
    completes(
        "the space on the laptop",
        laptop,
        &["space", "get", "--args", &ask],
    )
    .await;
}

/// A custodian the laptop's own machine runs works, and is no separation: SC-3, with the reason.
/// One on another machine is SC-1 once the person's KT entry carries its statement, and only then
/// takes the key and signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_keeps_a_signing_key_on_another_machine() {
    if let Some(reason) = guest::unavailable() {
        assert!(
            std::env::var_os("RTK_ALLOW_SKIP_GUEST").is_some_and(|value| value == "1"),
            "a separate machine needs a guest: {reason}"
        );
        eprintln!("skipped, SC-1 is unproven in this run: {reason}");
        return;
    }
    let canary = Canary::generate(&mut rand_core::OsRng);
    let mut desk = secret::Fixture::new(common::Backend::Sqlite, &canary).await;
    let rtkd = desk.binary.clone();

    // ---- On the laptop's own machine: every key and statement is right, and it is SC-3 ----
    let (home, state) = (
        rtk_testkit::private_tempdir().unwrap(),
        rtk_testkit::private_tempdir().unwrap(),
    );
    let (serving, connected) =
        tokio::task::block_in_place(|| remote::beside(&rtkd, home.path(), state.path()));
    let reason = connected["reason"].as_str().unwrap_or_default();
    assert!(connected["reached"] == true, "{connected}");
    assert!(reason.contains("runs on this machine"), "{connected}");
    let laptop = Daemon::resume_binary_with_failpoints(state, rtkd.clone(), None).await;
    let classes = reports(&laptop, CustodianClass::Sc3).await;
    let guidance = classes.s2_guidance.unwrap_or_default();
    assert!(guidance.contains("runs on this machine"), "{guidance}");
    drop(laptop);
    drop(serving);

    // ---- On another machine ----
    let machine = tokio::task::block_in_place(|| remote::Machine::start(&rtkd));
    assert_eq!(machine.status["states"], "SC-1", "{}", machine.status);
    let state = beside(&desk);
    let connected = tokio::task::block_in_place(|| machine.connect(&rtkd, state.path()));
    assert_eq!(
        connected["custodian_key"], machine.status["custodian_key"],
        "both screens show one custodian"
    );
    let reason = connected["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("key-transparency entry yet"), "{connected}");
    let mut laptop = Daemon::resume_binary_with_failpoints(state, rtkd, None).await;
    joins(&desk, &mut laptop).await;
    let classes = reports(&laptop, CustodianClass::Sc1).await;
    assert_eq!(classes.construction_id.as_deref(), Some("remote-use-api"));
    assert!(!laptop.state.path().join("custodian").exists());

    // ---- The desk puts the key there, and the laptop signs with it ----
    let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let seed = zeroize::Zeroizing::new(key.to_bytes());
    let (handle, proposal) = eventually("the key's import", async || {
        let (_, reply) = desk
            .submit(&seed[..], |metadata| {
                metadata["origin"] = "import-from-device".into();
                metadata["kind"] = "signing-key".into();
                metadata["policy"]["contained_uses"] = json!([]);
                metadata["policy"]["bound_uses"] = json!([{
                    "adapter": "jwt",
                    "operation": "sign_jwt",
                    "parameters": {
                        "iss": {"kind": "enumeration", "values": ["https://issuer.test"]},
                        "aud": {"kind": "enumeration", "values": ["api.test"]},
                        "kid": {"kind": "enumeration", "values": ["k1"]},
                        "sub": {"kind": "text", "max_bytes": 256},
                        "scope": {"kind": "text", "max_bytes": 512},
                        "lifetime_s": {"kind": "integer", "min": 1, "max": 600},
                    },
                    "charged": false,
                    "twin": null,
                    "destination": {
                        "kind": "executable", "digest": "05".repeat(32), "arguments": [],
                    },
                    "rate": {"uses": 10, "per": 60_000},
                }]);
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
        "the key in custody",
        &laptop,
        &["secret", "get", "--args", &get],
    )
    .await;
    let deadline = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_mins(5));
    let ask = json!({
        "space": desk.up.solo.space,
        "request": rtk_types::RequestId::from_bytes([7; 16]),
        "handle": handle,
        "use_name": "bound:jwt:sign_jwt",
        "args": {"parameters": {
            "iss": "https://issuer.test", "aud": "api.test", "kid": "k1", "sub": "laptop",
            "scope": "read", "lifetime_s": 60,
        }},
        "deadline": deadline,
    })
    .to_string();
    let used = rtk(&laptop, &["secret", "use", "--args", &ask]).await;
    assert_eq!(used["status"], "completed", "{used}");
    let token = used["result"]["output"]["token"].as_str().unwrap();
    let (signed, signature) = token.rsplit_once('.').unwrap();
    let signature = data_encoding::BASE64URL_NOPAD
        .decode(signature.as_bytes())
        .unwrap();
    key.verifying_key()
        .verify_strict(
            signed.as_bytes(),
            &ed25519_dalek::Signature::from_slice(&signature).unwrap(),
        )
        .expect("the key on the other machine signed it");

    // ---- And nothing the laptop keeps holds it ----
    let scanner = CanaryScanner::new([Canary::new(seed.to_vec()).unwrap()]).unwrap();
    secret::scan_endpoint(&scanner, laptop.process.as_ref().unwrap().child.id());
    drop(laptop);
    desk.stop().await;
    tokio::task::block_in_place(|| machine.stop());
}
