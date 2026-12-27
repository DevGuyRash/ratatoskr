//! A newcomer's consent that runs out while its Add is under way (PRD §4.3). Members judge an Add
//! at the time it was sequenced, and one they reject stops the space, so the sequencer has to
//! refuse it. And a right that runs out by itself, on which an invitation rested (§12.2).

mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_policy::Right;
use rtk_proto::PrincipalKind;
use rtk_sdk::{JoinDecision, OutboxStatus, RoleMutation, RoleWrite, SpaceState};
use rtk_types::{DurationMs, Generation, HasOutcome, Outcome, Timestamp};
use std::collections::BTreeSet;
use world::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_consent_that_runs_out_under_way_admits_nobody_and_stops_nobody() {
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let space = bare_space(&world).await;
    let (bob, bob_client) = second_member(&world, space, 312).await;
    let carol = Member::enroll(&world.pki, 314, PrincipalKind::Human).await;
    let carol_client = session(&world, &carol).await;
    common::introduce(&world.alice, &carol).await;
    common::introduce(&bob, &carol).await;
    let alice = &world.alice.endpoint;
    let invitation = alice.invite(space, carol.principal).await.unwrap();
    let decided = carol.endpoint.consider_invitation(invitation).await;
    let JoinDecision::Offer(offer) = decided.unwrap() else {
        panic!("her manifest allows it");
    };
    // Only queued: a session still ending would send it, and the clock below never reaches the retry.
    common::stopped(&world.client).await;
    let pending = alice.admit(*offer).await.unwrap();
    clock.advance(DurationMs::from_mins(61));

    let client = connect(&world, &world.alice);
    client.connected(WAIT).await.unwrap();
    client.flush();
    eventually(alice, || async {
        matches!(
            alice.outbox_status(pending.commit).await.unwrap(),
            OutboxStatus::Failed(_)
        )
    })
    .await;
    for member in [&world.alice, &bob] {
        let info = member.endpoint.space_info(space).await.unwrap();
        assert_eq!(info.state, SpaceState::Active);
        assert!(!info.members.contains(&carol.principal));
    }
    for client in [client, bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Bob may invite until his role runs out, and does. The role is written anew after that, and
/// nothing else happened in between. What he said before does not come back with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_right_that_ran_out_and_is_given_again_revives_no_invitation() {
    // MLS reads the real clock for a KeyPackage, so this one stays behind it.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let space = bare_space(&world).await;
    let (bob, bob_client) = second_member(&world, space, 312).await;
    let carol = Member::enroll(&world.pki, 314, PrincipalKind::Human).await;
    let carol_client = session(&world, &carol).await;
    common::introduce(&world.alice, &carol).await;
    common::introduce(&bob, &carol).await;
    let alice = &world.alice.endpoint;
    let host = async |expected: Generation, expires: Timestamp, how: RoleMutation| {
        let role = RoleWrite {
            role: "host".into(),
            expected,
            rights: [Right::new("invite").unwrap()].into(),
            constraints: BTreeSet::new(),
            holders: [bob.principal].into(),
            parents: vec![],
            expires: Some(expires),
            reason: "for the evening".into(),
            stop: BTreeSet::new(),
        };
        let id = alice.write_role(space, role, how).await.unwrap();
        let seq = world.client.wait_accepted(id, WAIT).await.unwrap();
        eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
    };
    let evening = DurationMs::from_mins(2);
    host(
        Generation(0),
        clock.now().saturating_add(evening),
        RoleMutation::Create,
    )
    .await;
    let invite = async || {
        let invitation = bob.endpoint.invite(space, carol.principal).await?;
        let decided = carol.endpoint.consider_invitation(invitation).await;
        let JoinDecision::Offer(offer) = decided.unwrap() else {
            panic!("her manifest allows it");
        };
        Ok::<_, rtk_sdk::SdkError>(*offer)
    };
    let held = invite().await.unwrap();
    clock.advance(DurationMs::from_mins(3));
    assert_eq!(invite().await.unwrap_err().outcome(), Outcome::PolicyDenied);
    host(
        Generation(1),
        clock.now().saturating_add(evening),
        RoleMutation::Edit,
    )
    .await;
    let anew = invite().await.unwrap();
    let refused = bob.endpoint.admit(held).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    // What he says now counts.
    bob.endpoint
        .prepare_introductions(&bob_client, None, space, carol.principal)
        .await
        .unwrap();
    bob.endpoint.admit(anew).await.unwrap();
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Bob invites an agent under a role that runs out while the agent is away. It was let in before
/// that, so it takes its Welcome when it is back (§4.3). What decides is the time its server
/// signed: with another one in its place the Welcome counts for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_that_was_away_comes_in_after_its_inviters_right_ran_out() {
    // MLS reads the real clock for a KeyPackage, so this one stays behind it.
    let start = SystemClock.now().as_millis() - DurationMs::from_mins(30).as_millis();
    let clock = ManualClock::new(Timestamp::from_millis(start));
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let world = connect_world(pki, alice).await;
    let space = bare_space(&world).await;
    let (bob, bob_client) = second_member(&world, space, 312).await;
    let carol = Member::enroll(&world.pki, 314, PrincipalKind::Agent).await;
    let carol_client = session(&world, &carol).await;
    common::introduce(&world.alice, &carol).await;
    common::introduce(&bob, &carol).await;
    let alice = &world.alice.endpoint;
    let role = RoleWrite {
        role: "host".into(),
        expected: Generation(0),
        rights: [Right::new("invite").unwrap()].into(),
        constraints: BTreeSet::new(),
        holders: [bob.principal].into(),
        parents: vec![],
        expires: Some(clock.now().saturating_add(DurationMs::from_mins(2))),
        reason: "for the evening".into(),
        stop: BTreeSet::new(),
    };
    let written = alice.write_role(space, role, RoleMutation::Create).await;
    let seq = world.client.wait_accepted(written.unwrap(), WAIT).await;
    let seq = seq.unwrap();
    // As Alice's daemon does: the server lets nobody add a member whose right it does not know.
    alice
        .align_broker_rights(&world.client, space)
        .await
        .unwrap();
    // The server's notice of it follows the role. What Bob signs before he read it is refused, and
    // the commit behind it with it.
    eventually(&bob.endpoint, || async {
        bob.endpoint.space_info(space).await.unwrap().cursor > seq
    })
    .await;
    let invitation = bob.endpoint.invite(space, carol.principal).await.unwrap();
    let decided = carol.endpoint.consider_invitation(invitation).await;
    let JoinDecision::Offer(offer) = decided.unwrap() else {
        panic!("its manifest allows it");
    };
    bob.endpoint
        .prepare_introductions(&bob_client, None, space, carol.principal)
        .await
        .unwrap();
    let pending = bob.endpoint.admit(*offer).await.unwrap();
    bob_client
        .wait_accepted(pending.commit, WAIT)
        .await
        .unwrap();
    let welcome = bob.endpoint.welcome(pending).await.unwrap();
    carol_client.stop().await.unwrap();

    clock.advance(DurationMs::from_mins(3));
    let refused = bob.endpoint.invite(space, carol.principal).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::PolicyDenied);
    let mut redated = welcome.clone();
    let added_at = &mut redated.commit.statement.delivered_at;
    *added_at = Timestamp::from_millis(added_at.as_millis() - 1);
    let refused = carol.endpoint.accept_welcome(redated).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::SignatureInvalid);
    assert!(carol.endpoint.space_info(space).await.is_err());

    carol.endpoint.accept_welcome(welcome).await.unwrap();
    let joined = carol.endpoint.space_info(space).await.unwrap();
    assert_eq!(joined.state, SpaceState::Active);
    assert!(joined.members.contains(&carol.principal));
    bob_client.stop().await.ok();
    shutdown(world).await;
}
