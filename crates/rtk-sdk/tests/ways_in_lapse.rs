//! A newcomer's consent that runs out while its Add is under way (PRD §4.3). Members judge an Add
//! at the time it was sequenced, and one they reject stops the space, so the sequencer has to
//! refuse it.
//!
//! The clock and the held-back Add count for the whole process, so this binary holds this one test.

mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT, eventually};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::PrincipalKind;
use rtk_sdk::{JoinDecision, OutboxStatus, SpaceState};
use rtk_types::DurationMs;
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
    world.client.stop().await.unwrap();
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
