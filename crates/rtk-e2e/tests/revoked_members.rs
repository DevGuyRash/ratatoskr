//! A revocation takes its device out of every space (PRD §4.7), with the shipped programs alone. A
//! member that may remove the device does it by itself, whoever revoked it and from where. Only then
//! can somebody join who never met the revoked member (§4.3).
#![cfg(target_os = "linux")]
#[path = "support/org_daemons.rs"]
mod org_daemons;
#[path = "support/second_device.rs"]
mod second_device;
mod support;

use org_daemons::{
    another_daemon, attach, completes, decided, done, enrolled, eventually, joins, phone_of, reply,
};
use rtk_api::{
    dto::{RevokedReason, SecurityQuestion, SpaceRequest, SpaceView},
    ops,
};
use rtk_labels::TypedAnswer;
use rtk_types::{DeviceId, PrincipalId, SpaceId};
use serde_json::{Value, json};
use std::time::Duration;
use support::{Daemon, completed};

/// A space of `owner`'s that takes requests to join, for agents nothing separates from their
/// controllers.
async fn team(owner: &Daemon) -> SpaceId {
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = rtk_types::Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    // A person would confirm each growth of the space before they write there again.
    policy.expansion_hold = false;
    // A host-confidential space takes a request only once both sides compared a code.
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    let space = json!({
        "name": "team", "template": "template.team", "confidentiality": policy.confidentiality,
        "discoverability": policy.discoverability, "required_capabilities": [],
        "retention": null, "policy": policy, "profile": "standard", "history_policy": "none",
        "archive_custodians": [], "witnesses": null, "kt_max_staleness": null,
        "verified_within": null,
    });
    let created = completes(owner, &["space", "create"], &space).await;
    serde_json::from_value(created["space"].clone()).unwrap()
}

/// The MLS epoch of `space` at `daemon` and the devices in it.
async fn roster(daemon: &Daemon, space: SpaceId) -> (u64, Vec<DeviceId>) {
    let question = SecurityQuestion::Readers { space };
    let answer = completed(daemon.call::<ops::SecurityAnswer>(&question).await);
    let TypedAnswer::Confidentiality(answer) = answer.answer() else {
        panic!("who reads the space: {answer:?}");
    };
    let devices = answer.roster.iter().map(|member| member.device).collect();
    (answer.epoch, devices)
}

async fn view(daemon: &Daemon, space: SpaceId) -> SpaceView {
    completed(daemon.call::<ops::SpaceGet>(&SpaceRequest { space }).await)
}

/// Wait until `device` is out of `space` at `daemon`. Returns the epoch that follows.
async fn removed(daemon: &Daemon, space: SpaceId, device: DeviceId) -> u64 {
    eventually("the revoked device is out", async || {
        let (epoch, devices) = roster(daemon, space).await;
        match devices.contains(&device) {
            false => Ok(epoch),
            true => Err(json!(view(daemon, space).await)),
        }
    })
    .await
}

async fn expel(organization: &Daemon, principal: PrincipalId) {
    organization.expel(&principal.to_string()).await;
}

/// Somebody nobody in `space` has met joins it, and the others are who they meet there.
async fn a_stranger_joins(organization: &Daemon, owner: &Daemon, space: SpaceId) {
    let (stranger, _, up) = enrolled(organization).await;
    joins(&stranger, owner, &json!(space)).await;
    let mut met = roster(&stranger, space).await.1;
    let mut there = roster(owner, space).await.1;
    met.sort();
    there.sort();
    assert!(met.contains(&up.device));
    assert_eq!(met, there);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_its_owner_revokes_from_outside_the_space_is_removed_from_it() {
    let alice = Daemon::start().await;
    done(&alice, &["up"]).await;
    let place = tempfile::tempdir().unwrap();
    let (bob, endpoint, _) = enrolled(&alice).await;
    let phone = phone_of(&bob, &place.path().join("bob")).await;
    // The org, which is Alice's, declares where each device is once it has read of it.
    done(&alice, &["up"]).await;
    let laptop = another_daemon(&alice, &bob, &phone, &endpoint).await;
    let device = attach(&laptop, &endpoint).await.device;

    let space = team(&alice).await;
    joins(&laptop, &alice, &json!(space)).await;
    let (before, members) = roster(&alice, space).await;
    assert!(members.contains(&device));
    assert!(view(&alice, space).await.leaving.is_empty());

    let revoke = json!({ "device": device }).to_string();
    let revoke = ["device", "revoke", "--args", &revoke];
    decided(&bob, &phone, &endpoint, &revoke).await;
    // The broker takes nothing from it any more, long before it is out.
    let words = "from the laptop somebody stole";
    let late = json!({
        "space": space, "thread": null, "text": words,
        "idempotency_key": rtk_types::RequestId::from_bytes([1; 16]),
        "reply_to": null, "quote": null, "retention": null, "derivative_policy": null,
        "burn": null,
    });
    reply(&laptop, &["send", "--args", &late.to_string()]).await;

    assert_eq!(removed(&alice, space, device).await, before + 1);
    assert!(view(&alice, space).await.leaving.is_empty());
    let query = json!({"query": words, "page": {"limit": 10}}).to_string();
    let found = done(&alice, &["message", "search", "--args", &query]).await;
    assert_eq!(found["items"], json!([]), "{found}");
    a_stranger_joins(&alice, &alice, space).await;
}

/// The daemon that removes a device is killed once the broker took the revocation. The signed removal
/// went with it, so the others put the device out all the same, and the next start of the daemon
/// finishes what is left there by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_that_was_cut_off_is_finished_by_the_next_start() {
    let alice = Daemon::start().await;
    done(&alice, &["up"]).await;
    let place = tempfile::tempdir().unwrap();
    let (mut bob, endpoint, _) = enrolled(&alice).await;
    let phone = phone_of(&bob, &place.path().join("bob")).await;
    done(&alice, &["up"]).await;
    let laptop = another_daemon(&alice, &bob, &phone, &endpoint).await;
    let device = attach(&laptop, &endpoint).await.device;
    let space = team(&alice).await;
    joins(&laptop, &alice, &json!(space)).await;
    let (before, _) = roster(&alice, space).await;

    bob.restart_with_failpoints("device.removal.revoked=crash")
        .await;
    attach(&bob, &endpoint).await;
    let revoke = json!({ "device": device }).to_string();
    let asked = reply(&bob, &["device", "revoke", "--args", &revoke]).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let proposal = json!({"proposal": asked["proposal_id"]}).to_string();
    let proposal = done(&bob, &["proposal", "get", "--args", &proposal]).await;
    let (_, confirmation) = phone.confirm(bob.executable(), "confirm", &proposal.to_string());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        // The org's declaration of the phone may still be on its way.
        let (_, said) = bob.cli_human(&["confirm", "--args", &confirmation]).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let process = &mut bob.process.as_mut().unwrap();
        if process.child.try_wait().unwrap().is_some() {
            let log = String::from_utf8_lossy(&process.stderr()).into_owned();
            assert!(
                log.contains("rtk failpoint device.removal.revoked: crash"),
                "{log}"
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{said}");
        attach(&bob, &endpoint).await;
    }
    assert_eq!(removed(&alice, space, device).await, before + 1);

    bob.restart().await;
    let own = attach(&bob, &endpoint).await.principal;
    let list = json!({"principal": own, "cursor": null, "limit": 10}).to_string();
    eventually(
        "Bob's own daemon took the laptop off its list",
        async || {
            let listed = done(&bob, &["device", "list", "--args", &list]).await;
            match listed["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["device"] == json!(device))
            {
                false => Ok(()),
                true => Err(listed),
            }
        },
    )
    .await;
    assert_eq!(roster(&alice, space).await.0, before + 1);
}

/// The daemon that expels a member is killed once the broker shut it out, before the other members
/// have the organization's word. Its next start finishes that by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expulsion_that_was_cut_off_is_finished_by_the_next_start() {
    let mut alice = Daemon::start_person().await;
    done(&alice, &["up"]).await;
    let (carol, _, carol_up) = enrolled(&alice).await;
    let space = team(&alice).await;
    joins(&carol, &alice, &json!(space)).await;
    let (before, _) = roster(&alice, space).await;

    alice
        .restart_with_failpoints("member.expulsion.revoked=crash")
        .await;
    done(&alice, &["up"]).await;
    let [proposal, code] = alice.asked_to_expel(&carol_up.principal.to_string()).await;
    alice
        .cli_human(&["confirm", &proposal, "--code", &code])
        .await;
    let mut process = alice.process.take().unwrap();
    assert!(!process.wait().await.success());
    let log = String::from_utf8_lossy(&process.stderr()).into_owned();
    assert!(
        log.contains("rtk failpoint member.expulsion.revoked: crash"),
        "{log}"
    );

    alice.restart().await;
    done(&alice, &["up"]).await;
    assert_eq!(removed(&alice, space, carol_up.device).await, before + 1);
}

/// The only administrator of a space is told what it leaves behind, and leaves all the same where it
/// says so: whoever stays takes it out, although nobody there may remove anybody else (§12.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_only_administrator_leaves_a_space_to_the_others() {
    let alice = Daemon::start().await;
    let up = done(&alice, &["up"]).await;
    let (bob, _, bob_up) = enrolled(&alice).await;
    let (carol, _, carol_up) = enrolled(&alice).await;
    let space = team(&alice).await;
    joins(&bob, &alice, &json!(space)).await;
    joins(&carol, &alice, &json!(space)).await;
    let id = space.to_string();

    let first = reply(&alice, &["space", "leave", &id]).await;
    assert_eq!(first["outcome"], "policy-denied", "{first}");
    let reason = first["reason"].as_str().unwrap();
    assert!(reason.contains("rtk role create"), "{reason}");
    assert!(reason.contains("--unadministered"), "{reason}");
    assert_eq!(roster(&alice, space).await.1.len(), 3);

    let left = reply(&alice, &["space", "leave", &id, "--unadministered"]).await;
    assert_eq!(left["outcome"], "leave-pending", "{left}");
    let device: DeviceId = serde_json::from_value(up["device"].clone()).unwrap();
    removed(&bob, space, device).await;
    removed(&carol, space, device).await;
    let mut stay = roster(&bob, space).await.1;
    let mut expected = vec![bob_up.device, carol_up.device];
    stay.sort();
    expected.sort();
    assert_eq!(stay, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expelled_member_is_removed_once_where_two_may_do_it() {
    let alice = Daemon::start_person().await;
    done(&alice, &["up"]).await;
    let (bob, _, bob_up) = enrolled(&alice).await;
    let (carol, _, carol_up) = enrolled(&alice).await;
    let space = team(&alice).await;
    joins(&bob, &alice, &json!(space)).await;
    joins(&carol, &alice, &json!(space)).await;
    let role = json!({
        "space": space, "role": "deputies", "if_generation": 0, "rights": ["space:admin"],
        "constraints": [], "holders": [bob_up.principal], "parents": [], "expires": null,
        "reason": "somebody else may remove members",
    })
    .to_string();
    let conferred = reply(&alice, &["role", "create", "--args", &role]).await;
    assert_eq!(conferred["outcome"], "durably-queued", "{conferred}");
    let asked = rtk_api::dto::AuthorityRequest {
        space,
        principal: bob_up.principal,
        operation: None,
        thread: None,
    };
    eventually("Bob administers the space", async || {
        let held = completed(bob.call::<ops::AuthorityGet>(&asked).await).rights;
        match held.iter().any(|right| right.as_str() == "space:admin") {
            true => Ok(()),
            false => Err(json!(held)),
        }
    })
    .await;
    let (before, _) = roster(&alice, space).await;

    expel(&alice, carol_up.principal).await;
    for administrator in [&alice, &bob] {
        assert_eq!(
            removed(administrator, space, carol_up.device).await,
            before + 1
        );
    }
    // Whoever came second had its turn by then, and let it go.
    tokio::time::sleep(Duration::from_secs(130)).await;
    for administrator in [&alice, &bob] {
        assert_eq!(roster(administrator, space).await.0, before + 1);
    }
    a_stranger_joins(&alice, &alice, space).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_member_stays_and_is_named_until_somebody_who_may_remove_it_is_back() {
    // Alice runs the organization and its broker and is not in the space.
    let alice = Daemon::start_person().await;
    done(&alice, &["up"]).await;
    let (mut bob, endpoint, _) = enrolled(&alice).await;
    let (carol, _, carol_up) = enrolled(&alice).await;
    let (dave, _, _) = enrolled(&alice).await;
    let space = team(&bob).await;
    joins(&carol, &bob, &json!(space)).await;
    joins(&dave, &bob, &json!(space)).await;
    drop(bob.process.take());

    expel(&alice, carol_up.principal).await;
    let leaving = eventually("Dave's daemon says who has to leave", async || {
        let view = view(&dave, space).await;
        match view.leaving.as_slice() {
            [member] => Ok(*member),
            _ => Err::<_, Value>(json!(view)),
        }
    })
    .await;
    assert_eq!(leaving.principal, carol_up.principal);
    assert_eq!(leaving.device, carol_up.device);
    assert_eq!(leaving.reason, RevokedReason::Expelled);
    // Dave may not remove anybody, so his daemon does not try.
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert!(roster(&dave, space).await.1.contains(&carol_up.device));

    bob.restart().await;
    attach(&bob, &endpoint).await;
    removed(&bob, space, carol_up.device).await;
    removed(&dave, space, carol_up.device).await;
    assert!(view(&dave, space).await.leaving.is_empty());
    a_stranger_joins(&alice, &bob, space).await;
}
