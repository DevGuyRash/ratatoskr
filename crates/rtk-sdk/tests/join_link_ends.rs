//! A join link that ends while the Add of its guest is under way (PRD §13.8, §4.3). The creator's
//! device made the Add and lost its connection. What it sends when it is back comes after the
//! link's end: every member would void it, and stop. So the sequencer refuses it, the guest is
//! told no, and the space goes on.
//!
//! And an enrollment link whose use the broker took while the creator's endpoint lost the answer and
//! stopped: it goes on from what it stored.
//!
//! A failpoint counts for the whole process, so the tests here run one after the other.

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
use rtk_types::{DurationMs, Outcome};
use world::*;

const HOLD: &str = "outbox.before_commit";
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_ends_while_its_add_is_under_way_admits_nobody_and_stops_nobody() {
    let _turn = ONE_AT_A_TIME.lock().await;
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

        // The session that broke off may still stand at the broker for a moment.
        let deadline = tokio::time::Instant::now() + WAIT;
        let client = loop {
            let client = connect(&world, &world.alice);
            let connected = client.connected(WAIT).await;
            if connected.is_ok() {
                break client;
            }
            assert_eq!(refused(connected), Outcome::DeviceDuplicate);
            assert!(tokio::time::Instant::now() < deadline, "the old session");
            client.stop().await.ok();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_goes_on_after_the_brokers_yes_was_lost_and_the_endpoint_stopped() {
    let _turn = ONE_AT_A_TIME.lock().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let space = bare_space(&world).await;
    let mut input = request(&world, space, &[], false);
    input.verb = rtk_links::LinkVerb::Enroll;
    input.join = None;
    input.enroll = Some(rtk_sdk::EnrollSpec {
        kind: PrincipalKind::Agent,
        approve_on_redeem: false,
        org_ticket: None,
    });
    let (link, url) = create(&world, input).await;
    let device = {
        let keystore = std::sync::Arc::new(rtk_crypto::MemoryKeyStore::new());
        let store = rtk_store::EndpointStore::in_memory().unwrap();
        let config = world.pki.config(keystore, 461);
        rtk_sdk::Endpoint::create(store, config).await.unwrap()
    };
    let network = world.holder();
    let opened = device.open_enrollment_link(&url, None, &network).await;
    let ticket = opened.unwrap().1;
    let (principal, issued) = (ticket.principal.unwrap(), ticket.id);
    let controllers = common::controllers(principal);
    let presented = device
        .present_enrollment_ticket(ticket, controllers, None, None, None)
        .await
        .unwrap();
    let rtk_sdk::TicketPresented::Presentation(presentation) = presented else {
        panic!("an agent needs no ceremony of its own")
    };
    device
        .redeem_enrollment_link(link, *presentation)
        .await
        .unwrap();
    let answer = device.enrollment_link_answer(link, &network).await;
    assert!(answer.unwrap().is_none());
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();

    failpoints::set("enrollment.after_use", Action::Error);
    let authority = world.pki.authority.clone();
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert!(taken.is_empty(), "the broker's yes is lost");
    failpoints::remove("enrollment.after_use");
    // The ticket cannot be cancelled any more: the link is used up for it.
    let cancelled = alice.cancel_enrollment_ticket(issued).await;
    assert_eq!(refused(cancelled), Outcome::CasConflict);

    common::stopped(&world.client).await;
    world.alice.reopen(&world.pki).await;
    clock.advance(DurationMs::from_mins(31));
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert_eq!(taken.len(), 1, "it goes on, though the link has expired");
    let approval = alice.enroll_redeemer(&taken[0], authority).await.unwrap();
    world
        .client
        .answer_enrollment(link, approval)
        .await
        .unwrap();
    let answer = device.enrollment_link_answer(link, &network).await.unwrap();
    let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer else {
        panic!("the identity its creator made")
    };
    let identity = device.install_link(*approval).await.unwrap();
    assert_eq!(identity.credential.statement.principal_id, principal);
    shutdown(world).await;
}
