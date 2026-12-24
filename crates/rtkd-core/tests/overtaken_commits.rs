#![cfg(unix)]
//! What the daemon's local API answers when another member's commit ends the epoch in which this
//! device made its own (PRD §7.4), and what becomes of that decision.
//!
//! The delay these tests need holds up every broker of the process, so they have a program of their
//! own.
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/identity.rs"]
mod identity;
#[path = "support/governance.rs"]
mod support;

use identity::{approve_link, confirmation, install, new_device, posture, proposed, reported};
use rtk_api::{dto::*, ops};
use rtk_env::failpoints;
use rtk_types::Outcome;
use support::{Fixture, WAIT, admit, until};

static FAILPOINTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// While it lives, every device hears four seconds late what the broker took.
struct Unheard;
impl Unheard {
    const FANOUT: &str = "broker.before_fanout";
    fn start() -> Self {
        failpoints::set(Self::FANOUT, failpoints::Action::Sleep(4000));
        Self
    }
}
impl Drop for Unheard {
    fn drop(&mut self) {
        failpoints::remove(Self::FANOUT);
    }
}

/// Two devices are lost, and another member's commit ends the epoch in which the first is taken out of
/// a space. Both are revoked and the replacement is announced all the same; the space follows with
/// the next round of maintenance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_lost_device_is_revoked_although_a_space_refuses_the_removal_of_the_first() {
    let _serial = FAILPOINTS.lock().await;
    let f = Fixture::new().await;
    let (alice, bob) = (f.members[0].endpoint(), f.members[1].endpoint());
    let principal = f.members[0].principal();
    let a = api::Api::start(f.dirs[0].path(), f.members[0].clone()).await;
    let right = rtk_policy::Right::new("space:admin").unwrap();
    let client = f.members[0].sequencer().await.unwrap();
    let bobs = f.members[1].principal();
    let given = alice
        .extend_authority(&client, f.space, bobs, [right].into())
        .await
        .unwrap();
    client.wait_accepted(given, WAIT).await.unwrap();

    let (first_dir, first) = new_device(&f).await;
    let first_api = api::Api::start(first_dir.path(), first.clone()).await;
    let approval = approve_link(&f, &a, &first_api).await;
    let (first, first_api) = install(&f, &first_dir, first_api, first, approval).await;
    f.list(&first).await;
    // Alice's device and Bob's hold the linked one's authenticated facts, and each the postures.
    let facts = first.endpoint().identity_facts(principal).await.unwrap();
    for endpoint in [alice, bob] {
        endpoint.record_principal(facts.clone()).await.unwrap();
    }
    let controllers = alice.controller_set().await.unwrap();
    for (endpoint, device) in [
        (first.endpoint(), first.device()),
        (first.endpoint(), f.members[0].device()),
        (alice, first.device()),
        (bob, first.device()),
    ] {
        endpoint
            .record_posture(posture(&f, principal, device, &controllers, endpoint.now()))
            .await
            .unwrap();
    }
    support::synchronize(
        first.endpoint(),
        &f.broker_signer,
        &f.feeds,
        &f.dirs[0].path().join("broker").join("evidence.db"),
    )
    .await;
    // The first device is in two spaces with Alice's, and Bob administers one of them.
    let team = first
        .release_template(rtk_policy::SpaceTemplate::Team)
        .unwrap();
    let apart = first
        .endpoint()
        .create_space(team, rtk_sdk::SpaceKind::Group)
        .await
        .unwrap();
    first.publish_space(apart).await.unwrap();
    admit(&first, &f.members[0], &first, apart).await;
    let consent = alice.consent_manifest(principal).await.unwrap();
    let policy = rtk_policy::AgentConsentPolicy {
        own_org: Some(facts.credential.statement.org),
        ..Default::default()
    };
    first
        .endpoint()
        .configure_consent(consent.map(|signed| signed.statement), Some(policy))
        .await
        .unwrap();
    admit(&f.members[0], &first, &f.members[0], f.space).await;
    let (second_dir, second) = new_device(&f).await;
    let second_api = api::Api::start(second_dir.path(), second.clone()).await;
    approve_link(&f, &a, &second_api).await;
    let (d_dir, d_runtime) = new_device(&f).await;
    let d = api::Api::start(d_dir.path(), d_runtime.clone()).await;
    let approval = approve_link(&f, &a, &d).await;
    let replacement = approval.decode().unwrap().certificate.statement.device;
    let lost = [first.device(), second.device()];
    let is_in = async |space| {
        let info = alice.space_info(space).await.unwrap();
        info.devices.contains(&lost[0])
    };
    assert!(is_in(f.space).await && is_in(apart).await);

    let recover = RecoverRequest {
        principal,
        lost_devices: lost.into(),
    };
    let proposal = proposed(
        a.call::<ops::Recover>(&recover).await,
        Outcome::CeremonyRequired,
    );
    let confirm = ConfirmRequest {
        secret_grants: vec![],
        confirmation: Some(confirmation(&a, alice, &f.devices[0], proposal).await),
        proposal,
    };
    let tip = alice.space_info(f.space).await.unwrap().cursor;
    until(async || {
        let info = bob.space_info(f.space).await.unwrap();
        info.cursor >= tip && info.devices.contains(&lost[0])
    })
    .await;
    // Alice's device hears of Bob's commit only once it has tried the removal.
    let unheard = Unheard::start();
    let mut group = bob.managed_group_policy(f.space).await.unwrap();
    group.required.insert("link.l2".parse().unwrap());
    let change = rtk_sdk::space_management::PolicyChange {
        group: Some(group),
        ..Default::default()
    };
    let base = bob.space_info(f.space).await.unwrap().policy_generation;
    let (commit, _) = bob
        .change_space_policy(f.space, base, change)
        .await
        .unwrap();
    let client = f.members[1].sequencer().await.unwrap();
    client.flush();
    bob.commit_native_change(&client, commit).await.unwrap();
    // Every step of the recovery waits for that delay.
    let confirmed = a.client.call::<ops::Confirm>(&confirm, WAIT * 3).await;
    drop(unheard);

    let devices = alice.identity_devices(principal).await.unwrap();
    let devices: Vec<_> = devices.iter().map(|held| held.statement.device).collect();
    let left: Vec<_> = lost.iter().filter(|lost| devices.contains(lost)).collect();
    assert!(left.is_empty(), "still a device of Alice's: {left:?}");
    reported(confirmed.unwrap(), Outcome::DurablyQueued);
    let state = alice.identity_state().await.unwrap();
    let event = state.recoveries.last().unwrap().event.as_ref().unwrap();
    assert_eq!(event.device, Some(replacement));
    // The refusal in one space did not stop the removal in the other.
    assert!(!is_in(apart).await);
    until(async || {
        rtkd_core::identity::maintain(&f.members[0]).await.unwrap();
        !is_in(f.space).await
    })
    .await;
    for api in [first_api, second_api, d, a] {
        api.close().await;
    }
    drop((first, second, d_runtime));
    f.close().await;
}
