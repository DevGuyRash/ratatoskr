//! A join link that ends while the Add of its guest is under way (PRD §13.8, §4.3). The creator's
//! device made the Add and lost its connection. What it sends when it is back comes after the
//! link's end: every member would void it, and stop. So the sequencer refuses it, the guest is
//! told no, and the space goes on.
//!
//! The failpoint that holds the Add back counts for the whole process, so this binary holds this
//! one test.

mod common;
#[path = "common/join_links.rs"]
mod parties;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT};
use parties::*;
use rtk_env::failpoints::{self, Action};
use rtk_env::{Clock, ManualClock, SystemClock};
use rtk_proto::{CeremonyDecision, PrincipalKind};
use rtk_sdk::{ClientStatus, JoinStatus, SpaceState};
use rtk_types::DurationMs;
use world::*;

const HOLD: &str = "outbox.before_commit";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_ends_while_its_add_is_under_way_admits_nobody_and_stops_nobody() {
    for expires in [false, true] {
        let clock = ManualClock::new(SystemClock.now());
        let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
        let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
        let world = connect_world(pki, alice).await;
        let alice = &world.alice.endpoint;
        let (space, thread, bob, bob_client) = room(&world).await;
        empower(&world, space, &bob, &["link:create:L1"]).await;
        let (carol, carol_client) = stranger(&world, 401).await;
        let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
        let seen = redeem(&world, &carol, &url).await.unwrap();
        let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
        drive(&parties, "the redemption reaches its creator", || async {
            !alice.link_redeemers(link).await.unwrap().is_empty()
        })
        .await;

        failpoints::set(HOLD, Action::Error);
        decide(&world, link, &seen, CeremonyDecision::Confirm).await;
        // The Add is made and cannot leave, which ends Alice's session.
        let mut session = world.client.status();
        let deadline = tokio::time::Instant::now() + WAIT * 2;
        while matches!(*session.borrow_and_update(), ClientStatus::Connected { .. }) {
            assert!(tokio::time::Instant::now() < deadline, "the Add is held");
            for (endpoint, client) in &parties {
                endpoint.drive_pending_joins(client).await.unwrap();
            }
            for held in carol.endpoint.airlock().await.unwrap() {
                common::accept_from_airlock(&carol, held.space).await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        world.client.stop().await.unwrap();
        failpoints::remove(HOLD);
        assert_eq!(status(alice, &seen).await, JoinStatus::Pending);

        if expires {
            clock.advance(DurationMs::from_mins(31));
        } else {
            bob_client.revoke_link(space, link).await.unwrap();
        }

        let client = connect(&world, &world.alice);
        client.connected(WAIT).await.unwrap();
        let parties = [(&carol.endpoint, &carol_client), (alice, &client)];
        drive(&parties, "the guest is turned away", || async {
            status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
        })
        .await;
        // Bob and Alice still are in one space, and Carol is not in it.
        hears(
            &bob,
            &world.alice,
            &client,
            text(space, thread, "all well?"),
        )
        .await;
        hears(
            &world.alice,
            &bob,
            &bob_client,
            text(space, thread, "all well"),
        )
        .await;
        for member in [alice, &bob.endpoint] {
            let info = member.space_info(space).await.unwrap();
            assert_eq!(info.state, SpaceState::Active);
            assert!(!info.members.contains(&carol.principal));
        }
        for client in [client, bob_client, carol_client] {
            client.stop().await.ok();
        }
        shutdown(world).await;
    }
}
