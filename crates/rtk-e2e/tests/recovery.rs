//! A person loses every device and comes back with a recovery code (PRD §4.6, §4.2, §20.1), with
//! the shipped programs alone: `rtkd recovery` is the only place the code is shown or typed.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/org_daemons.rs"]
mod org_daemons;
#[path = "support/provisioned.rs"]
mod provisioned;
#[path = "support/recovery_client.rs"]
mod recovery_client;
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use org_daemons::{
    attach, blank, decided, done, enrolled, eventually, phone_of, reply, take_on, text,
};
use recovery_client::Client;
use rtk_api::{dto::UpRequest, ops};
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use support::{Daemon, completed};

/// What a person who recovers reads of the people they had blocked (§12.9).
const BLOCKS_GONE: &str =
    "If you have neither, your blocks are gone: people you had blocked can reach you again";

/// The admission of `daemon`'s device with `code`, and the code that replaces it. Nothing signed
/// with the old code is out before the new one was shown.
async fn authorize(
    rtkd: &std::path::Path,
    daemon: &Daemon,
    principal: &str,
    code: &str,
) -> (Value, String) {
    let request = done(daemon, &["enroll", "--recover", principal]).await;
    let mut client = Client::bare(rtkd);
    client.say(text(&request["handover"]));
    let shown = client.next()["rendered"].clone();
    assert!(text(&shown).contains(text(&request["device"])));
    assert!(text(&shown).contains(BLOCKS_GONE), "{shown}");
    let (sheet, proof) = client.spend(code);
    assert_eq!(sheet["principal"], principal);
    let admission = done(
        daemon,
        &["enroll", "--recovery-proof", text(&proof["handover"])],
    )
    .await;
    (admission["admission"].clone(), text(&sheet["code"]).into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_lost_every_device_recovers_with_the_code_they_wrote_down() {
    let issuer = Daemon::start().await;
    let rtkd: PathBuf = issuer.executable().to_owned();
    completed(
        issuer
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    // Somebody new is enrolled with a ticket.
    let (first, endpoint, up) = enrolled(&issuer).await;
    let principal = up.principal.to_string();

    // Their second device takes the controllers over, and shows the recovery code.
    let place = tempfile::tempdir().unwrap();
    let phone = phone_of(&first, &place.path().join("device")).await;
    // The org declares where the devices are once it has read of the second one.
    completed(
        issuer
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
    let note = attach(&first, &endpoint).await.recovery_note.unwrap();

    // The code was made on that device and shown there, and the daemon never had it. It names the
    // key, by which the person finds out whether the code on their paper is the one in force.
    let written = phone.code().to_owned();
    let (_, key) = note.split_once("--key ").expect(&note);
    let key = &key[..64];
    assert_eq!(is_the_code(&phone, &rtkd, key, &written), true);
    let other = rtk_identity::RecoveryCode::generate(&mut rand_core::OsRng).verifying_key();
    let other = data_encoding::HEXLOWER.encode(&other.to_bytes());
    assert_eq!(is_the_code(&phone, &rtkd, &other, &written), false);

    // Every device is gone.
    drop(first);
    drop(place);

    // A slip in the code is found before anything is signed.
    let (mut new, _) = blank(&issuer).await;
    let request = done(&new, &["enroll", "--recover", &principal]).await;
    let mut slip = Client::bare(&rtkd);
    slip.say(text(&request["handover"]));
    slip.next();
    // This symbol holds only check bits. One slip in 256 elsewhere agrees with its check.
    let (rest, last) = written.split_at(written.len() - 2);
    let wrong = if last.starts_with('A') { "B" } else { "A" };
    slip.say(&format!("{rest}{wrong}{}", &last[1..]));
    assert!(slip.refusal().contains("recovery code"));

    let (admission, next_code) = authorize(&rtkd, &new, &principal, &written).await;
    assert_ne!(written, next_code);
    // The new device dies before the org answers, and the org's answer is lost once: the same
    // admission is carried again and gives the same approval.
    new.restart().await;
    let admit = ["enroll", "--admit-recovery", text(&admission)];
    let lost = done(&issuer, &admit).await;
    let approval = done(&issuer, &admit).await;
    assert_eq!(lost["approval"], approval["approval"]);
    assert!(
        text(&approval["note"]).contains("their blocks are gone"),
        "{approval}"
    );
    take_on(&mut new, &approval["approval"], &endpoint).await;
    let devices = done(
        &new,
        &[
            "device",
            "list",
            "--args",
            &json!({ "principal": principal, "limit": 10 }).to_string(),
        ],
    )
    .await;
    assert_eq!(devices["items"].as_array().unwrap().len(), 3, "{devices}");

    // The code that was used admits nobody any more; the one that replaced it does.
    let (another, _) = blank(&issuer).await;
    let (stale, _) = authorize(&rtkd, &another, &principal, &written).await;
    let refused = reply(&issuer, &["enroll", "--admit-recovery", text(&stale)]).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let (fresh, _) = authorize(&rtkd, &another, &principal, &next_code).await;
    done(&issuer, &["enroll", "--admit-recovery", text(&fresh)]).await;
}

/// Put a copy of the directory `from` in the place of `to`.
fn put_back(from: &Path, to: &Path) {
    if to.exists() {
        std::fs::remove_dir_all(to).unwrap();
    }
    let copy = std::process::Command::new("cp")
        .arg("-a")
        .args([from, to])
        .status();
    assert!(copy.unwrap().success());
}

/// PRD §4.6, §20.1: somebody has one computer and puts it back from a copy older than their recovery
/// code. The code that counts was then not made on it. Its shell does not accept that, since an agent
/// could do it there. They link their second device meanwhile, are told of the code on both, and
/// accept it on the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_put_their_only_computer_back_keeps_their_code_and_links_a_device() {
    let env = common::Env::new(common::Backend::Sqlite).await.unwrap();
    let (mut daemon, _broker, endpoint) = provisioned::provisioned_person(&env, false).await;
    let rtkd = daemon.executable().to_owned();
    let place = tempfile::tempdir().unwrap();
    let old = place.path().join("old");
    drop(daemon.process.take());
    put_back(daemon.state.path(), &old);
    daemon.restart().await;
    // The first one makes the code, and the next one has the journal take it.
    let up = attach(&daemon, &endpoint).await;
    assert!(up.recovery_proposal.is_some());
    attach(&daemon, &endpoint).await;

    drop(daemon.process.take());
    put_back(&old, daemon.state.path());
    daemon.restart().await;
    let up = attach(&daemon, &endpoint).await;
    assert_eq!(up.recovery_proposal, None);
    let note = up.recovery_note.unwrap();
    assert!(note.contains("Nobody confirmed it"), "{note}");
    let status = done(&daemon, &["daemon", "status"]).await;
    let alert = text(&status["foreign_codes"][0]["alert"]).to_owned();
    let accept = json!({ "alerts": [alert] }).to_string();
    let accept = ["device", "accept-alerts", "--args", &accept];
    let refused = reply(&daemon, &accept).await;
    assert_eq!(refused["outcome"], "separation-required", "{refused}");
    assert!(refused["proposal_id"].is_null(), "{refused}");

    let phone = second_device::SecondDevice::new(&place.path().join("phone"), None);
    let invitation = done(&daemon, &["enroll", "--add-device"]).await;
    let admit = phone.join(&rtkd, &invitation);
    let admitted = done(&daemon, &admit.each_ref().map(String::as_str)).await;
    assert!(text(&admitted["note"]).contains(&note), "{admitted}");
    let finished = phone.step(&rtkd, "finish", text(&admitted["handover"]));
    assert_eq!(finished["unconfirmed_code"], note, "{finished}");
    assert!(finished["recovery"].is_null(), "{finished}");

    // The person is their own org here. It declares where the phone is once it has read of it.
    eventually("the phone can decide", async || {
        let asked = reply(&daemon, &accept).await;
        match asked["outcome"] == "ceremony-required" {
            true => Ok(()),
            false => Err(asked),
        }
    })
    .await;
    decided(&daemon, &phone, &endpoint, &accept).await;
    let status = done(&daemon, &["daemon", "status"]).await;
    assert!(status["foreign_codes"].is_null(), "{status}");

    // An agent could have linked that device and accepted the code there. So what was accepted, when
    // and on which device stays, and whoever never linked one reads what that means.
    let device = text(&finished["device"]);
    let (_, key) = note.split_once("--key ").expect(&note);
    let accepted = status["accepted_codes"][0]["description"].as_str();
    let refused = reply(&daemon, &["enroll", "--add-device"]).await;
    let refused = refused["reason"].as_str();
    assert!(
        accepted.is_some_and(|line| line.contains(&key[..64]) && line.contains(device))
            && refused.is_some_and(|line| line.contains("If you never linked one")),
        "{accepted:?} {refused:?}"
    );
    let up = attach(&daemon, &endpoint).await;
    let note = up.recovery_note.unwrap();
    assert!(note.contains(accepted.unwrap()), "{note}");
}

/// What `rtkd device check-code` says of `code` on `phone`.
fn is_the_code(phone: &second_device::SecondDevice, rtkd: &Path, key: &str, code: &str) -> Value {
    let mut child = phone
        .command(rtkd, &["device", "check-code", "--key", key])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{code}").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let said: Value = serde_json::from_slice(&output.stdout).unwrap();
    said["same_code"].clone()
}
