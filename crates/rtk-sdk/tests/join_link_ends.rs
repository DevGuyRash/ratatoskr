//! A join link that ends while the Add of its guest is under way (PRD §13.8, §4.3). The creator's
//! device made the Add and lost its connection. What it sends when it is back comes after the
//! link's end: every member would void it, and stop. So the sequencer refuses it, the guest is
//! told no, and the space goes on.
//!
//! And an enrollment link whose use the broker took while the creator's endpoint lost the answer and
//! stopped: it goes on from what it stored.
//!
//! And a server that is too slow to look a link up, or does not find it (§13.4).
//! No number of such answers ends anything: whoever redeemed the link goes on until its exchange is
//! over or its person cancels, and its creator asks about the use of the ticket until the server says
//! what became of it, also after the link's end.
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
use rtk_types::{DurationMs, HasOutcome, LinkId, Outcome};
use world::*;

const HOLD: &str = "outbox.before_commit";
const YES_LOST: &str = "link.after_use";
const RESERVED: &str = "link.after_redeem";
const LET_GO: &str = "link.after_refusal";
const NO_EXCHANGE_YET: &str = "broker.before_open_exchange";
/// Longer than the broker looks a link up.
const SLOW: (&str, Action) = ("broker.link_facts", Action::Sleep(400));
/// How long the broker does.
const LOOKED_UP: std::time::Duration = std::time::Duration::from_millis(250);
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// This test's turn, with nothing left of one that failed before it.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    let turn = ONE_AT_A_TIME.lock().await;
    for name in [HOLD, SLOW.0, YES_LOST, RESERVED, LET_GO, NO_EXCHANGE_YET] {
        failpoints::remove(name);
    }
    turn
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_ends_while_its_add_is_under_way_admits_nobody_and_stops_nobody() {
    let _turn = turn().await;
    for expires in [false, true] {
        let clock = common::OffClock::default();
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
        if !expires {
            // The creator says no as soon as its Add failed. The guest hears of it all the same.
            let deadline = tokio::time::Instant::now() + WAIT;
            loop {
                alice.drive_pending_joins(&client).await.unwrap();
                match alice.decide_redemption(seen.request, false).await {
                    Ok(said) => break assert!(said),
                    Err(error) => assert_eq!(error.outcome(), Outcome::CasConflict),
                }
                assert!(tokio::time::Instant::now() < deadline, "the Add fails");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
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

/// A link of Alice's, and the new device whose enrollment by it waits for the use of the ticket.
struct Enrolling {
    link: LinkId,
    device: rtk_sdk::Endpoint,
    principal: rtk_types::PrincipalId,
    ticket: rtk_identity::EnrollmentTicketId,
}
/// The server is slow twice for the device before it takes the redemption.
async fn enrolling(world: &World) -> Enrolling {
    enrolling_for_days(world, 0).await
}
/// The same by a link that stands for `days` more.
async fn enrolling_for_days(world: &World, days: u64) -> Enrolling {
    let pending = uncollected_enrollment(world, days).await;
    let (device, link, network) = (&pending.device, pending.link, world.holder());
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..4 {
        let answer = device.enrollment_link_answer(link, &network).await;
        let error = answer.map(drop).unwrap_err();
        assert_eq!(error.outcome(), Outcome::TargetUnavailable);
        assert!(error.explanation().unwrap().contains("too slow"));
        assert!(error.retry_after().is_some());
    }
    failpoints::remove(SLOW.0);
    let answer = device.enrollment_link_answer(link, &network).await;
    assert!(answer.unwrap().is_none());
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();
    pending
}

async fn uncollected_enrollment(world: &World, days: u64) -> Enrolling {
    let space = bare_space(world).await;
    let mut input = request(world, space, &[], false);
    input.expiry = input.expiry.saturating_add(DurationMs::from_days(days));
    input.verb = rtk_links::LinkVerb::Enroll;
    input.join = None;
    input.enroll = Some(rtk_sdk::EnrollSpec {
        kind: PrincipalKind::Agent,
        approve_on_redeem: false,
        org_ticket: None,
    });
    let (link, url) = create(world, input).await;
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
    Enrolling {
        link,
        device,
        principal,
        ticket: issued,
    }
}
/// Alice's program stops and starts again.
async fn restart(world: &mut World) {
    common::stopped(&world.client).await;
    world.alice.reopen(&world.pki).await;
    world.client = connect(world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
}
/// Alice asks for the use of the ticket `times` times, and each time the look-up takes too long.
async fn asks_in_vain(world: &World, link: LinkId, clock: &ManualClock, times: u32) {
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..times {
        let asked = std::time::Instant::now();
        let taken = world.client.approved_enrollments(&world.pki.authority);
        assert!(taken.await.unwrap().is_empty() && asked.elapsed() >= LOOKED_UP);
        // It does not ask again at once, not even when the link is over.
        let asked = std::time::Instant::now();
        let taken = world.client.approved_enrollments(&world.pki.authority);
        assert!(taken.await.unwrap().is_empty() && asked.elapsed() < LOOKED_UP);
        let why = world.alice.endpoint.enrollment_link_problem(link).await;
        assert_eq!(why.unwrap(), Some(Outcome::TargetUnavailable));
        clock.advance(DurationMs::from_mins(1));
    }
    failpoints::remove(SLOW.0);
}

/// The server took the use, and its yes was lost. The enrollment goes on, though the server is slow
/// again and again before and after the link's end, and the creator's program starts again in each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_whose_yes_was_lost_goes_on_after_the_links_end() {
    let _turn = turn().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let enrolling = enrolling(&world).await;
    let link = enrolling.link;

    failpoints::set(YES_LOST, Action::Error);
    let authority = world.pki.authority.clone();
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert!(taken.is_empty(), "the broker's yes is lost");
    failpoints::remove(YES_LOST);
    // The ticket cannot be cancelled any more: the link is used up for it.
    let alice = &world.alice.endpoint;
    let cancelled = alice.cancel_enrollment_ticket(enrolling.ticket).await;
    assert_eq!(refused(cancelled), Outcome::CasConflict);

    restart(&mut world).await;
    asks_in_vain(&world, link, &clock, 4).await;
    clock.advance(DurationMs::from_mins(31));
    asks_in_vain(&world, link, &clock, 4).await;
    restart(&mut world).await;
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert_eq!(taken.len(), 1, "it goes on, though the link has expired");
    install_enrollment(&world, enrolling, &taken[0]).await;
    shutdown(world).await;
}

async fn install_enrollment(world: &World, enrolling: Enrolling, taken: &rtk_sdk::LinkEnrollment) {
    let link = enrolling.link;
    let approval = world
        .alice
        .endpoint
        .enroll_redeemer(taken, world.pki.authority.clone())
        .await
        .unwrap();
    world
        .client
        .answer_enrollment(link, approval)
        .await
        .unwrap();
    let network = world.holder();
    let answer = enrolling
        .device
        .enrollment_link_answer(link, &network)
        .await;
    let Some(rtk_sdk::LinkAnswer::Approval(approval)) = answer.unwrap() else {
        panic!("the identity its creator made")
    };
    let identity = enrolling.device.install_link(*approval).await.unwrap();
    assert_eq!(
        identity.credential.statement.principal_id,
        enrolling.principal
    );
}

/// The server never took the use, and the link ended meanwhile. The creator hears so once, and
/// nobody is enrolled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enrollment_whose_use_was_never_taken_ends_after_the_links_end() {
    let _turn = turn().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let enrolling = enrolling(&world).await;
    let link = enrolling.link;
    asks_in_vain(&world, link, &clock, 1).await;
    clock.advance(DurationMs::from_mins(31));
    asks_in_vain(&world, link, &clock, 3).await;
    restart(&mut world).await;
    for _ in 0..3 {
        let alice = &world.alice.endpoint;
        alice.drive_pending_joins(&world.client).await.unwrap();
        let taken = world.client.approved_enrollments(&world.pki.authority);
        assert!(taken.await.unwrap().is_empty());
        let why = alice.enrollment_link_problem(link).await.unwrap();
        assert_eq!(why, Some(Outcome::NotAdmitted));
        let waiting = alice.enrollment_link_redeemer(link).await.unwrap();
        assert!(waiting.is_none(), "it is settled");
        clock.advance(DurationMs::from_mins(1));
    }
    let alice = &world.alice.endpoint;
    assert!(alice.identity_facts(enrolling.principal).await.is_err());
    let network = world.holder();
    let answer = enrolling
        .device
        .enrollment_link_answer(link, &network)
        .await;
    assert_eq!(refused(answer.map(drop)), Outcome::NotFound);
    shutdown(world).await;
}

/// The server took the use, its yes was lost, and the creator's program was away for weeks. While the
/// server is slow again the creator hears that the outcome is unknown, and nothing ends by that: once
/// the server answers, the enrollment goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_that_was_taken_is_asked_for_however_long_ago() {
    let _turn = turn().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let link = enrolling(&world).await.link;
    let authority = world.pki.authority.clone();
    failpoints::set(YES_LOST, Action::Error);
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    failpoints::remove(YES_LOST);
    assert!(taken.is_empty(), "the broker's yes is lost");
    clock.advance(rtk_links::tickets::SETTLED_FOR);
    clock.advance(DurationMs::from_hours(1));
    for _ in 0..4 {
        restart(&mut world).await;
        failpoints::set(SLOW.0, SLOW.1);
        let taken = world.client.approved_enrollments(&authority).await.unwrap();
        failpoints::remove(SLOW.0);
        assert!(taken.is_empty());
        let alice = &world.alice.endpoint;
        let why = alice.enrollment_link_problem(link).await.unwrap();
        assert_eq!(why, Some(Outcome::OutcomeUnknown { reason: None }));
        alice.drive_pending_joins(&world.client).await.unwrap();
        clock.advance(DurationMs::from_mins(1));
    }
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert_eq!(taken.len(), 1, "the broker took the use weeks ago");
    assert_eq!(taken[0].link, link);
    let alice = &world.alice.endpoint;
    let why = alice.enrollment_link_problem(link).await.unwrap();
    assert_eq!(why, None);
    shutdown(world).await;
}

/// The server took the use, its yes was lost, and long after the link's end the server has no record
/// of the link. Nobody can tell what became of the use. The creator hears that, however often it
/// asks, and nothing ends by it: once the record is back, as after a restore, the enrollment goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_use_the_server_has_no_record_of_stays_unknown() {
    let _turn = turn().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let link = enrolling(&world).await.link;
    let authority = world.pki.authority.clone();
    failpoints::set(YES_LOST, Action::Error);
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    failpoints::remove(YES_LOST);
    assert!(taken.is_empty(), "the broker's yes is lost");
    clock.advance(rtk_links::tickets::SETTLED_FOR);
    clock.advance(DurationMs::from_hours(1));
    let store = rusqlite::Connection::open(world._dir.path().join("primary.db")).unwrap();
    let record = rtk_links::serving::row_key(link).0;
    let kept = "CREATE TEMP TABLE kept AS SELECT * FROM registers WHERE key=?1";
    store.execute(kept, [&record]).unwrap();
    let lost = store.execute("DELETE FROM registers WHERE key=?1", [&record]);
    assert_eq!(lost.unwrap(), 1);
    for _ in 0..3 {
        clock.advance(DurationMs::from_hours(1));
        restart(&mut world).await;
        let taken = world.client.approved_enrollments(&authority).await.unwrap();
        assert!(taken.is_empty());
        let alice = &world.alice.endpoint;
        let why = alice.enrollment_link_problem(link).await.unwrap();
        assert_eq!(why, Some(Outcome::OutcomeUnknown { reason: None }));
    }
    let back = store.execute("INSERT INTO registers SELECT * FROM kept", []);
    assert_eq!(back.unwrap(), 1);
    clock.advance(DurationMs::from_mins(1));
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert_eq!(taken.len(), 1, "the broker took the use");
    shutdown(world).await;
}

/// The creator said no and its program stopped before the server heard it. The server hears it after
/// the reservation was over too, so that the device stays out for as long as the link stands. So it
/// does when the no comes while the server is told that the reservation ran out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_to_an_enrollment_stays_a_no_after_the_reservation() {
    let _turn = turn().await;
    for before in [true, false] {
        let clock = ManualClock::new(SystemClock.now());
        let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
        let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
        let mut world = connect_world(pki, alice).await;
        let Enrolling { link, device, .. } = enrolling_for_days(&world, 3).await;
        let seen = device.enrollment_link_redemption(link).await.unwrap();
        let request = seen.unwrap().request;
        if before {
            let alice = &world.alice.endpoint;
            assert!(alice.decide_redemption(request, false).await.unwrap());
        }
        clock.advance(DurationMs::from_hours(25));
        restart(&mut world).await;
        if !before {
            let alice = &world.alice.endpoint;
            let mut pause = Some(failpoints::pause(LET_GO));
            let no = async {
                assert!(alice.decide_redemption(request, false).await.unwrap());
            };
            assert!(held_pass(alice, &world.client, &mut pause, no));
            restart(&mut world).await;
        }
        let alice = &world.alice.endpoint;
        alice.drive_pending_joins(&world.client).await.unwrap();
        let waiting = alice.enrollment_link_redeemer(link).await.unwrap();
        assert!(waiting.is_none(), "the server heard it");
        assert!(ticket_gone(&device, link, &world.holder()).await);
        shutdown(world).await;
    }
}

/// What the exchange of `seen` waits for at `who`.
async fn waits_for(who: &rtk_sdk::Endpoint, seen: &rtk_sdk::LinkRedemption) -> Option<String> {
    let progress = who.join_progress(seen.request).await.unwrap();
    progress.and_then(|progress| progress.waiting)
}

/// A world whose clock the test moves, with a room of Alice's.
async fn clocked_world(clock: &common::OffClock) -> World {
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    connect_world(pki, alice).await
}

/// The creator says yes to the device that redeemed `link`, and asks for the use of its ticket until
/// it waits because of `what`.
async fn use_asked(
    world: &World,
    (link, seen): (LinkId, &rtk_sdk::LinkRedemption),
    (carol, client): (&Member, &rtk_sdk::BrokerClient),
    what: &str,
) {
    let alice = &world.alice.endpoint;
    let parties = [(&carol.endpoint, client), (alice, &world.client)];
    drive(&parties, "the use is asked for", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(carol, held.space).await;
        }
        if !alice.link_redeemers(link).await.unwrap().is_empty() {
            decide(world, link, seen, CeremonyDecision::Confirm).await;
        }
        let waits = waits_for(alice, seen).await;
        waits.is_some_and(|why| why.contains(what))
    })
    .await;
}

/// The store is slow twice for the redeemer. For the creator the broker's yes to the use of the
/// ticket is lost, its program starts again, and the store is slow more than three times. The guest
/// comes in, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_goes_on_through_slow_answers_to_either_side() {
    let _turn = turn().await;
    let clock = common::OffClock::default();
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 421).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();

    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..2 {
        let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
        driven.unwrap();
        let now = status(&carol.endpoint, &seen).await;
        assert_eq!(now, JoinStatus::Pending);
        let waits = waits_for(&carol.endpoint, &seen).await.expect("why");
        assert!(waits.contains("too slow"), "{waits}");
    }
    failpoints::remove(SLOW.0);

    failpoints::set(YES_LOST, Action::Error);
    use_asked(&world, (link, &seen), (&carol, &carol_client), "failed").await;
    failpoints::remove(YES_LOST);
    common::stopped(&world.client).await;
    world.alice.reopen(&world.pki).await;
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    let alice = &world.alice.endpoint;
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..4 {
        let asked = std::time::Instant::now();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(asked.elapsed() >= LOOKED_UP, "it asked again");
        let waits = waits_for(alice, &seen).await.expect("why");
        assert!(waits.contains("too slow"), "{waits}");
        // It does not ask again at once.
        let asked = std::time::Instant::now();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(asked.elapsed() < LOOKED_UP, "it waits longer each time");
        let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
        driven.unwrap();
        for side in [alice, &carol.endpoint] {
            assert_eq!(status(side, &seen).await, JoinStatus::Pending);
        }
        let waits = waits_for(&carol.endpoint, &seen).await.expect("why");
        assert!(waits.contains("once the server has confirmed"), "{waits}");
        let late = carol.endpoint.cancel_redemption(space, seen.request).await;
        assert_eq!(
            refused(late),
            Outcome::CasConflict,
            "it may be let in already"
        );
        clock.advance(DurationMs::from_mins(1));
    }
    failpoints::remove(SLOW.0);
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "both sides are done", || async {
        status(alice, &seen).await == JoinStatus::Admitted
            && status(&carol.endpoint, &seen).await == JoinStatus::Admitted
    })
    .await;
    assert_eq!(waits_for(&carol.endpoint, &seen).await, None);
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    hears(&bob, &carol, &carol_client, text(space, thread, "here")).await;
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The link is withdrawn while its creator still waits for the use of its ticket: both sides end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withdrawn_link_ends_a_use_that_waits() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 424).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    // The ticket is redeemed before the store gets slow.
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    failpoints::set(SLOW.0, SLOW.1);
    use_asked(&world, (link, &seen), (&carol, &carol_client), "too slow").await;
    failpoints::remove(SLOW.0);
    world.client.revoke_link(space, link).await.unwrap();
    // The server tells the guest, whatever becomes of the creator.
    let answered = [(&carol.endpoint, &carol_client)];
    drive(&answered, "the guest hears of it", || async {
        status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let members = alice.space_info(space).await.unwrap().members;
    assert!(!members.contains(&carol.principal));
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The server does not find the ticket, over and over, also after the device started again. The
/// person hears that the link may be gone, and the device goes on until the person cancels or the
/// link would have expired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_that_is_not_found_is_asked_for_until_the_end_or_a_cancel() {
    let _turn = turn().await;
    for (seed, cancelled) in [(422, true), (423, false)] {
        let clock = common::OffClock::default();
        let world = clocked_world(&clock).await;
        let (space, thread, _bob, bob_client) = room(&world).await;
        let (mut carol, mut client) = stranger(&world, seed).await;
        let mut asked = request(&world, space, &[thread], true);
        asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
        let (link, url) = create(&world, asked).await;
        let seen = redeem(&world, &carol, &url).await.unwrap();
        world.client.revoke_link(space, link).await.unwrap();
        for tries in 1..=5 {
            carol.endpoint.drive_pending_joins(&client).await.unwrap();
            let now = status(&carol.endpoint, &seen).await;
            assert_eq!(now, JoinStatus::Pending, "try {tries}");
            let why = waits_for(&carol.endpoint, &seen).await.expect("why");
            assert!(why.contains("slow"), "{why}");
            assert_eq!(why.contains("ask for a new one"), tries >= 3, "{why}");
            common::stopped(&client).await;
            carol.reopen(&world.pki).await;
            clock.advance(DurationMs::from_mins(1));
            client = connect(&world, &carol);
            client.connected(WAIT).await.unwrap();
        }
        if cancelled {
            let elsewhere = rtk_types::SpaceId::from_bytes([9; 16]);
            let (carol, request) = (&carol.endpoint, seen.request);
            assert!(
                carol
                    .cancel_redemption(elsewhere, request)
                    .await
                    .unwrap()
                    .is_none()
            );
            let ended = carol.cancel_redemption(space, request).await.unwrap();
            assert_eq!(ended.unwrap().status, JoinStatus::NotAdmitted);
        } else {
            // It never heard that its ticket was reserved, so its day has not begun.
            clock.advance(DurationMs::from_hours(24));
            carol.endpoint.drive_pending_joins(&client).await.unwrap();
            let now = status(&carol.endpoint, &seen).await;
            assert_eq!(now, JoinStatus::Pending);
            clock.advance(DurationMs::from_hours(49));
            carol.endpoint.drive_pending_joins(&client).await.unwrap();
        }
        let now = status(&carol.endpoint, &seen).await;
        assert_eq!(now, JoinStatus::NotAdmitted);
        client.stop().await.ok();
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

/// A server that stays slow ends nothing. The person opens the link again, and the same redemption
/// goes on at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_server_keeps_a_device_waiting_and_then_admits_it() {
    let _turn = turn().await;
    let clock = common::OffClock::default();
    let world = clocked_world(&clock).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 424).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..4 {
        let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
        driven.unwrap();
        clock.advance(DurationMs::from_mins(1));
    }
    let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
    driven.unwrap();
    failpoints::remove(SLOW.0);
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_eq!((again.request, &again.code), (first.request, &first.code));
    let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
    driven.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    let waiting = alice.link_redeemers(link).await.unwrap();
    assert_eq!(waiting.len(), 1, "it waited no longer");
    admit(&world, link, &url, &carol, &carol_client).await;
    assert_eq!(status(&carol.endpoint, &first).await, JoinStatus::Admitted);
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The broker reserves the one use of a link, its answer is lost, and then the store is slow again
/// and again. The creator says yes meanwhile, and the guest gets in without opening the link again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approved_guest_gets_in_by_itself_after_slow_answers_and_a_restart() {
    let _turn = turn().await;
    let clock = common::OffClock::default();
    let world = clocked_world(&clock).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (mut carol, mut client) = stranger(&world, 425).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();

    failpoints::set(RESERVED, Action::Error);
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    failpoints::remove(RESERVED);
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(alice.link_redeemers(link).await.unwrap().len(), 1);
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..4 {
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        let now = status(&carol.endpoint, &first).await;
        assert_eq!(now, JoinStatus::Pending);
        clock.advance(DurationMs::from_mins(1));
    }
    failpoints::remove(SLOW.0);
    decide(&world, link, &first, CeremonyDecision::Confirm).await;
    alice.drive_pending_joins(&world.client).await.unwrap();

    common::stopped(&client).await;
    carol.reopen(&world.pki).await;
    client = connect(&world, &carol);
    client.connected(WAIT).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the guest joins", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
        status(alice, &first).await == JoinStatus::Admitted
            && status(&carol.endpoint, &first).await == JoinStatus::Admitted
    })
    .await;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    hears(&world.alice, &carol, &client, text(space, thread, "here")).await;
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The answer to a redemption is lost and both sides are away for a day. The server tells the device
/// that its reservation is over, which it could not know. The one use of the link is free again, so
/// the device that opens the link anew is let in, though its creator had not decided about the first
/// redemption.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reservation_whose_day_is_over_gives_the_place_back() {
    let _turn = turn().await;
    let away = DurationMs::from_hours(25);
    // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
    let clock = common::OffClock::new(-i64::try_from(away.as_millis()).unwrap());
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, mut client) = stranger(&world, 426).await;
    let mut asked = request(&world, space, &[thread], true);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    let (link, url) = create(&world, asked).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(RESERVED, Action::Error);
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    failpoints::remove(RESERVED);
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(alice.link_redeemers(link).await.unwrap().len(), 1);

    away_for(&mut world, &clock, &bob, (&carol, &mut client), away).await;
    let parties = [(&carol.endpoint, &client)];
    drive(&parties, "its reservation is over", || async {
        status(&carol.endpoint, &first).await == JoinStatus::NotAdmitted
    })
    .await;
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_ne!(again.request, first.request);
    // Alice's device first hears of the new redemption, and not that the first one is over.
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    let alice = &world.alice.endpoint;
    drive(&[(alice, &world.client)], "the new redemption", || async {
        let waiting = alice.link_redeemers(link).await.unwrap();
        waiting.iter().any(|seen| seen.request == again.request)
    })
    .await;
    admit(&world, link, &url, &carol, &client).await;
    let now = status(&carol.endpoint, &again).await;
    assert_eq!(now, JoinStatus::Admitted);
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// One pass of the join driver of `who`. When it reaches `pause`, `meanwhile` happens before it goes
/// on. Whether it reached it.
fn held_pass(
    who: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    pause: &mut Option<failpoints::Pause>,
    meanwhile: impl Future<Output = ()>,
) -> bool {
    pass_through(who, client, pause, false, meanwhile)
}

/// The same, where the answer the pass waits for at `pause` is `lost` afterwards.
fn pass_through(
    who: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    pause: &mut Option<failpoints::Pause>,
    lost: bool,
    meanwhile: impl Future<Output = ()>,
) -> bool {
    let runtime = tokio::runtime::Handle::current();
    let pass = || runtime.block_on(who.drive_pending_joins(client));
    let reached =
        |pause: &Option<failpoints::Pause>| pause.as_ref().is_some_and(failpoints::Pause::entered);
    tokio::task::block_in_place(|| {
        std::thread::scope(|scope| {
            let pass = scope.spawn(pass);
            while !pass.is_finished() && !reached(pause) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let held = reached(pause);
            if held {
                // Also a failure in here lets the pass go on, which the scope waits for.
                let pause = pause.take();
                runtime.block_on(meanwhile);
                assert!(!pass.is_finished());
                if lost {
                    pause.into_iter().for_each(failpoints::Pause::fail);
                }
            }
            pass.join().unwrap().unwrap();
            held
        })
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_older_collection_cannot_replace_an_approved_guest() {
    let _turn = turn().await;
    older_collection(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_keeps_an_older_collection_from_asking_again_after_the_guest_was_told() {
    let _turn = turn().await;
    older_collection(true).await;
}

async fn older_collection(declined: bool) {
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (guest, client) = stranger(&world, 453).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &guest, &url).await.unwrap();
    guest.endpoint.drive_pending_joins(&client).await.unwrap();
    let mut pause = Some(failpoints::pause("link.after_collection"));
    let newer = async {
        guest
            .endpoint
            .cancel_redemption(space, first.request)
            .await
            .unwrap()
            .unwrap();
        let second = redeem(&world, &guest, &url).await.unwrap();
        guest.endpoint.drive_pending_joins(&client).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        if declined {
            decide(&world, link, &second, CeremonyDecision::Decline).await;
            let parties = [(alice, &world.client), (&guest.endpoint, &client)];
            drive(&parties, "the newer exchange is over", || async {
                status(alice, &second).await == JoinStatus::NotAdmitted
                    && status(&guest.endpoint, &second).await == JoinStatus::NotAdmitted
            })
            .await;
        } else {
            decide(&world, link, &second, CeremonyDecision::Confirm).await;
        }
    };
    assert!(held_pass(alice, &world.client, &mut pause, newer));
    assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    assert!(alice.join_progress(first.request).await.unwrap().is_none());
    if !declined {
        admit(&world, link, &url, &guest, &client).await;
    }
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_older_collection_cannot_release_a_renewed_enrollment() {
    let _turn = turn().await;
    let clock = ManualClock::new(SystemClock.now());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let mut world = connect_world(pki, alice).await;
    let enrolling = uncollected_enrollment(&world, 3).await;
    let (device, link) = (&enrolling.device, enrolling.link);
    let request = device
        .enrollment_link_redemption(link)
        .await
        .unwrap()
        .unwrap()
        .request;
    let network = world.holder();
    let reserve = async || {
        let answer = device.enrollment_link_answer(link, &network).await.unwrap();
        assert!(answer.is_none());
    };
    reserve().await;
    let alice = &world.alice.endpoint;
    let mut pause = Some(failpoints::pause("link.after_collection"));
    let mut fresh = None;
    let newer = async {
        // As in away_for, make the new collection on a session opened after the clock jump.
        common::stopped(&world.client).await;
        clock.advance(MORE_THAN_A_DAY);
        reserve().await;
        let client = connect(&world, &world.alice);
        client.connected(WAIT).await.unwrap();
        alice.drive_pending_joins(&client).await.unwrap();
        assert!(
            alice.decide_redemption(request, true).await.unwrap(),
            "the renewed reservation reached the creator"
        );
        fresh = Some(client);
    };
    assert!(held_pass(alice, &world.client, &mut pause, newer));
    world.client = fresh.unwrap();
    assert!(
        alice.decide_redemption(request, true).await.unwrap(),
        "the older collection left the approval in place"
    );
    let taken = world
        .client
        .approved_enrollments(&world.pki.authority)
        .await
        .unwrap();
    let problem = alice.enrollment_link_problem(link).await.unwrap();
    assert_eq!(taken.len(), 1, "renewed use: {problem:?}");
    install_enrollment(&world, enrolling, &taken[0]).await;
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_as_the_65th_ends_the_link_after_restart_and_expiry_of_the_reservation() {
    let _turn = turn().await;
    let clock = common::OffClock::new(-90_000_000);
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (guest, client) = stranger(&world, 462).await;
    let alice = &world.alice.endpoint;
    let mut input = request(&world, space, &[thread], true);
    input.expiry = input.expiry.saturating_add(DurationMs::from_days(3));
    let (link, url) = create(&world, input).await;
    made_up_redeemers(&world, link, &url, 64).await;
    let seen = redeem(&world, &guest, &url).await.unwrap();
    guest.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    decide(&world, link, &seen, CeremonyDecision::Decline).await;
    let mut pause = Some(failpoints::pause("link.before_auto_revoke"));
    assert!(pass_through(
        alice,
        &world.client,
        &mut pause,
        true,
        async {}
    ));
    assert!(!alice.link_over(link).await.unwrap());
    common::stopped(&client).await;
    common::stopped(&bob_client).await;
    common::stopped(&world.client).await;
    clock.advance(MORE_THAN_A_DAY);
    world.alice.reopen(&world.pki).await;
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    asks_the_log(&world, &[&world.alice, &bob, &guest], &[&world.alice]).await;
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();
    let served = world
        .client
        .link_get(space, link, world.origin())
        .await
        .unwrap();
    assert_eq!(served.state, rtk_links::machine::State::Revoked);
    assert!(alice.link_leaked(link).await.unwrap());
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_an_earlier_revocation_is_not_an_automatic_ending() {
    use rtk_links::endpoint::{LinkQuery, REVOKE, capability};

    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (guest, client) = stranger(&world, 454).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    made_up_redeemers(&world, link, &url, 64).await;
    let seen = redeem(&world, &guest, &url).await.unwrap();
    guest.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    decide(&world, link, &seen, CeremonyDecision::Decline).await;
    let mut pause = Some(failpoints::pause("link.before_auto_revoke"));
    let revoke = async {
        // A separate revocation reaches the broker first. Its receipt did not reach the
        // creator's local link record, so the automatic request will hear only not-found.
        let cap = capability(rtk_types::LinkLevel::L1).parse().unwrap();
        world
            .client
            .domain_request(cap, REVOKE.into(), LinkQuery { space, link })
            .await
            .unwrap();
        assert!(!alice.link_over(link).await.unwrap());
    };
    assert!(held_pass(alice, &world.client, &mut pause, revoke));
    assert!(alice.link_over(link).await.unwrap());
    assert!(!alice.link_leaked(link).await.unwrap());
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_frees_the_reservation_for_another_guest_without_a_creator_decision() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 429).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    drive(
        &[(&carol.endpoint, &client), (alice, &world.client)],
        "the redemption",
        || async { !alice.link_redeemers(link).await.unwrap().is_empty() },
    )
    .await;
    carol
        .endpoint
        .cancel_redemption(space, first.request)
        .await
        .unwrap()
        .unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    let (dave, waiting) = stranger(&world, 430).await;
    admit(&world, link, &url, &dave, &waiting).await;
    for client in [client, waiting, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The person cancels while the server's answer to the redemption is under way. The cancel holds: the
/// answer does not undo it, nor a restart. The creator hears the cancellation even if an
/// invitation crossed it. Opening the link anew starts a new redemption.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_holds_against_an_answer_that_is_under_way() {
    let _turn = turn().await;
    let clock = common::OffClock::new(-60_000);
    let world = clocked_world(&clock).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (mut carol, client) = stranger(&world, 430).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    clock.set(0);
    let first = redeem(&world, &carol, &url).await.unwrap();

    let mut pause = Some(failpoints::pause(RESERVED));
    let cancel = async {
        let cancelled = carol.endpoint.cancel_redemption(space, first.request).await;
        let cancelled = cancelled.unwrap().expect("a redemption of its own");
        assert_eq!(cancelled.status, JoinStatus::NotAdmitted);
    };
    assert!(held_pass(&carol.endpoint, &client, &mut pause, cancel));
    assert_eq!(
        status(&carol.endpoint, &first).await,
        JoinStatus::NotAdmitted
    );

    alice.drive_pending_joins(&world.client).await.unwrap();
    decide(&world, link, &first, CeremonyDecision::Confirm).await;
    alice.drive_pending_joins(&world.client).await.unwrap();
    common::stopped(&client).await;
    carol.reopen(&world.pki).await;
    let client = connect(&world, &carol);
    client.connected(WAIT).await.unwrap();
    for _ in 0..3 {
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(carol.endpoint.airlock().await.unwrap().is_empty());
        let now = status(&carol.endpoint, &first).await;
        assert_eq!(now, JoinStatus::NotAdmitted);
    }
    drive(
        &[(alice, &world.client)],
        "the cancellation arrives",
        || async { status(alice, &first).await == JoinStatus::NotAdmitted },
    )
    .await;

    // Set back, so that this one would look like the earlier one.
    clock.set(-30_000);
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_ne!(again.request, first.request);
    admit(&world, link, &url, &carol, &client).await;
    let now = status(&carol.endpoint, &again).await;
    assert_eq!(now, JoinStatus::Admitted);
    assert_eq!(status(alice, &first).await, JoinStatus::NotAdmitted);
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The same for the creator: it takes its yes back while the server's answer about the use of the
/// ticket is under way. The next guest can use the same link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_holds_against_a_use_that_is_under_way() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 431).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;

    let mut pause = Some(failpoints::pause(YES_LOST));
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    loop {
        assert!(tokio::time::Instant::now() < deadline, "the use is asked");
        let no = async {
            let declined = alice.decide_redemption(seen.request, false).await;
            assert!(declined.unwrap());
        };
        if held_pass(alice, &world.client, &mut pause, no) {
            break;
        }
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
    }
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let members = alice.space_info(space).await.unwrap().members;
    assert!(!members.contains(&carol.principal));
    let (other, waiting) = stranger(&world, 432).await;
    admit(&world, link, &url, &other, &waiting).await;
    waiting.stop().await.ok();
    for client in [client, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The first request gets through after six hours, and the yes comes six hours later. The server's
/// day counts for all three: both sides end at the same time, and the place is free from then on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_sides_and_the_server_stop_at_the_same_time() {
    let _turn = turn().await;
    let quarter = DurationMs::from_hours(6);
    // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
    let clock = common::OffClock::new(-DurationMs::from_hours(31).as_millis().cast_signed());
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = room(&world).await;
    let (carol, mut client) = stranger(&world, 432).await;
    let mut asked = request(&world, space, &[thread], true);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    let (link, url) = create(&world, asked).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let expires = async |who: &rtk_sdk::Endpoint| {
        let progress = who.join_progress(seen.request).await.unwrap();
        progress.expect("a stored exchange").expires
    };
    failpoints::set(SLOW.0, SLOW.1);
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    failpoints::remove(SLOW.0);

    away_for(&mut world, &clock, &bob, (&carol, &mut client), quarter).await;
    let before = clock.now();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    let day = rtk_links::tickets::PATIENCE;
    let until = expires(&carol.endpoint).await;
    assert!(until >= before.saturating_add(day) && until <= clock.now().saturating_add(day));
    let alice = &world.alice.endpoint;
    alice.drive_pending_joins(&world.client).await.unwrap();

    away_for(&mut world, &clock, &bob, (&carol, &mut client), quarter).await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    assert_eq!(expires(&world.alice.endpoint).await, until);
    // Somebody else waits for the place.
    let (dave, mut waiting) = stranger(&world, 433).await;
    let next = redeem(&world, &dave, &url).await.unwrap();

    let left = until.saturating_since(clock.now());
    let nearly = left.saturating_sub(DurationMs::from_mins(1));
    common::stopped(&waiting).await;
    away_for(&mut world, &clock, &bob, (&carol, &mut client), nearly).await;
    waiting = connect(&world, &dave);
    waiting.connected(WAIT).await.unwrap();
    let alice = &world.alice.endpoint;
    dave.endpoint.drive_pending_joins(&waiting).await.unwrap();
    for (who, seen) in [
        (alice, &seen),
        (&carol.endpoint, &seen),
        (&dave.endpoint, &next),
    ] {
        assert_eq!(status(who, seen).await, JoinStatus::Pending);
    }
    let full = waits_for(&dave.endpoint, &next).await.expect("why");
    assert!(full.contains("too slow"), "{full}");

    clock.advance(DurationMs::from_mins(1));
    let now = status(&carol.endpoint, &seen).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    dave.endpoint.drive_pending_joins(&waiting).await.unwrap();
    let reserved = dave.endpoint.join_progress(next.request).await.unwrap();
    let reserved = reserved.unwrap().expires;
    assert!(reserved >= until.saturating_add(day), "the place was free");
    drive(&[(alice, &world.client)], "the yes is over", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    // Dave's reservation is none of it.
    dave.endpoint.drive_pending_joins(&waiting).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    let seen = alice.link_redeemers(link).await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request, next.request);
    for client in [client, bob_client, waiting] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// Alice and Carol are away for so long, and come back to a log that went on.
async fn away_for(
    world: &mut World,
    clock: &common::OffClock,
    bob: &Member,
    (carol, client): (&Member, &mut rtk_sdk::BrokerClient),
    away: DurationMs,
) {
    common::stopped(client).await;
    common::stopped(&world.client).await;
    clock.advance(away);
    world.client = connect(world, &world.alice);
    *client = connect(world, carol);
    for client in [&world.client, &*client] {
        client.connected(WAIT).await.unwrap();
    }
    asks_the_log(world, &[&world.alice, bob, carol], &[&world.alice, carol]).await;
}

/// A daemon asks the log anew by itself; these passes have none to ask.
async fn asks_the_log(world: &World, subjects: &[&Member], readers: &[&Member]) {
    for subject in subjects {
        let mut facts = subject.facts.clone();
        facts.kt.push(world.pki.kt_current(subject.principal));
        for reader in readers {
            let endpoint = &reader.endpoint;
            endpoint.record_principal(facts.clone()).await.unwrap();
        }
    }
}

/// The creator said yes, and then a side was away until the exchange was over. Nobody decided against
/// the guest, so the link that still stands admits it by a new exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_that_ran_out_bars_nobody() {
    let _turn = turn().await;
    // The guest never hears the broker's answer and is away for a day. Or it answers, and its creator
    // is away until the guest's consent of an hour ran out, or until the invitation did.
    for (seed, answered, away, window) in [
        (427, false, DurationMs::from_hours(25), None),
        (428, true, DurationMs::from_hours(2), None),
        (
            429,
            true,
            DurationMs::from_mins(45),
            Some(DurationMs::from_mins(30)),
        ),
    ] {
        // The MLS library asks the machine's own clock whether a KeyPackage is valid yet, so the time
        // away lies before now.
        let clock = common::OffClock::new(-i64::try_from(away.as_millis()).unwrap());
        let mut world = clocked_world(&clock).await;
        let (space, thread, bob, bob_client) = room(&world).await;
        let (carol, mut client) = stranger(&world, seed).await;
        if let Some(window) = window {
            let alice = &world.alice.endpoint;
            let mut settings = alice.operational_defaults().await.unwrap();
            settings.airlock_window = window;
            alice
                .configure_operational_defaults(settings)
                .await
                .unwrap();
        }
        let mut asked = request(&world, space, &[thread], true);
        asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
        let (link, url) = create(&world, asked).await;
        let first = redeem(&world, &carol, &url).await.unwrap();

        if !answered {
            failpoints::set(RESERVED, Action::Error);
        }
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        failpoints::remove(RESERVED);
        let alice = &world.alice.endpoint;
        alice.drive_pending_joins(&world.client).await.unwrap();
        decide(&world, link, &first, CeremonyDecision::Confirm).await;
        alice.drive_pending_joins(&world.client).await.unwrap();
        if answered {
            drive(
                &[(&carol.endpoint, &client)],
                "the guest answers",
                || async {
                    for held in carol.endpoint.airlock().await.unwrap() {
                        common::accept_from_airlock(&carol, held.space).await;
                    }
                    let waits = waits_for(&carol.endpoint, &first).await;
                    waits.is_some_and(|why| why.contains("once the server has confirmed"))
                },
            )
            .await;
        }

        away_for(&mut world, &clock, &bob, (&carol, &mut client), away).await;
        let alice = &world.alice.endpoint;
        let parties = [(&carol.endpoint, &client), (alice, &world.client)];
        drive(&parties, "the first exchange ends", || async {
            status(alice, &first).await == JoinStatus::NotAdmitted
                && status(&carol.endpoint, &first).await == JoinStatus::NotAdmitted
        })
        .await;
        let again = redeem(&world, &carol, &url).await.unwrap();
        assert_ne!(again.request, first.request);
        admit(&world, link, &url, &carol, &client).await;
        let now = status(&carol.endpoint, &again).await;
        assert_eq!(now, JoinStatus::Admitted);
        let guests = alice.link_guests(space, link).await.unwrap();
        assert_eq!(guests, [carol.principal]);
        client.stop().await.ok();
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

/// The creator looks after its links between the server's reservation of the ticket and the exchange
/// that the guest's next try opens. Its yes waits for that exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_waits_for_the_exchange_of_its_guest() {
    let _turn = turn().await;
    let clock = common::OffClock::default();
    let world = clocked_world(&clock).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 434).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(NO_EXCHANGE_YET, Action::Error);
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    failpoints::remove(NO_EXCHANGE_YET);
    alice.drive_pending_joins(&world.client).await.unwrap();
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    for _ in 0..3 {
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert_eq!(status(alice, &seen).await, JoinStatus::Pending);
    }
    clock.advance(DurationMs::from_mins(1));
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the guest joins", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
        status(&carol.endpoint, &seen).await == JoinStatus::Admitted
    })
    .await;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The creator takes its yes back before the guest has the invitation. The guest hears that it is
/// over at its next look, and nobody asks its person about an invitation that lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_hears_a_no_that_overtook_its_invitation() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 435).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(alice.decide_redemption(seen.request, false).await.unwrap());
    drive(&[(alice, &world.client)], "the no is told", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    let now = status(&carol.endpoint, &seen).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    assert!(carol.endpoint.airlock().await.unwrap().is_empty());
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// What becomes of an invitation while the guest's person thinks it over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Thinking {
    /// They no longer want what they asked for.
    Cancels,
    /// They decline the invitation itself.
    Declines,
    /// They do, and the creator's person says no while the server is told that nobody came.
    DeclinesAndIsRefused,
    /// They do, and the creator's person says no once the server let the device go, before the guest
    /// is told.
    DeclinesAndIsRefusedLast,
    /// The creator takes its yes back.
    IsRefused,
}

/// The guest's person is asked before it joins. Until they accepted, they can cancel, decline or be
/// refused: the exchange is over for the guest, and the question goes with it. The place is free for
/// the same device too, unless the creator said no.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_can_end_until_it_is_accepted() {
    let _turn = turn().await;
    for (seed, thinking) in [
        (436, Thinking::Cancels),
        (437, Thinking::Declines),
        (438, Thinking::DeclinesAndIsRefused),
        (439, Thinking::IsRefused),
        (450, Thinking::DeclinesAndIsRefusedLast),
    ] {
        let world = world().await;
        let (space, thread, _bob, bob_client) = room(&world).await;
        let (carol, client) = stranger(&world, seed).await;
        asks_before_joining(&world, &carol).await;
        let alice = &world.alice.endpoint;
        let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
        let seen = redeem(&world, &carol, &url).await.unwrap();
        let guest = (&carol.endpoint, &client);
        let parties = [guest, (alice, &world.client)];
        drive(&parties, "the redemption", || async {
            !alice.link_redeemers(link).await.unwrap().is_empty()
        })
        .await;
        decide(&world, link, &seen, CeremonyDecision::Confirm).await;
        drive(&parties, "the person is asked", || async {
            !carol.endpoint.airlock().await.unwrap().is_empty()
        })
        .await;
        let refuse = async || {
            let refused = alice.decide_redemption(seen.request, false).await;
            assert!(refused.unwrap());
        };
        match thinking {
            Thinking::Cancels => {
                let cancelled = carol.endpoint.cancel_redemption(space, seen.request).await;
                let cancelled = cancelled.unwrap().expect("a redemption of its own");
                assert_eq!(cancelled.status, JoinStatus::NotAdmitted);
            }
            Thinking::Declines => {
                carol.endpoint.decline_from_airlock(space).await.unwrap();
                drive(&parties, "both sides end it", || async {
                    status(alice, &seen).await == JoinStatus::NotAdmitted
                })
                .await;
            }
            Thinking::DeclinesAndIsRefused | Thinking::DeclinesAndIsRefusedLast => {
                let last = thinking == Thinking::DeclinesAndIsRefusedLast;
                carol.endpoint.decline_from_airlock(space).await.unwrap();
                let mut pause = Some(failpoints::pause(LET_GO));
                let deadline = tokio::time::Instant::now() + WAIT * 2;
                let meanwhile = async || {
                    if !last {
                        refuse().await;
                    }
                };
                while !held_pass(alice, &world.client, &mut pause, meanwhile()) {
                    assert!(tokio::time::Instant::now() < deadline, "it is let go");
                    carol.endpoint.drive_pending_joins(&client).await.unwrap();
                }
                if last {
                    assert_eq!(status(alice, &seen).await, JoinStatus::Pending);
                    refuse().await;
                }
            }
            Thinking::IsRefused => refuse().await,
        }
        drive(&parties, "the guest's side is over", || async {
            status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
        })
        .await;
        let asked = carol.endpoint.airlock().await.unwrap();
        assert!(asked.is_empty(), "{thinking:?}");
        if !matches!(thinking, Thinking::Cancels) {
            drive(&parties, "the creator's side is over", || async {
                status(alice, &seen).await == JoinStatus::NotAdmitted
            })
            .await;
        }

        let again = redeem(&world, &carol, &url).await.unwrap();
        assert_ne!(again.request, seen.request);
        if matches!(thinking, Thinking::Cancels | Thinking::Declines) {
            admit(&world, link, &url, &carol, &client).await;
            let now = status(&carol.endpoint, &again).await;
            assert_eq!(now, JoinStatus::Admitted);
        } else {
            for _ in 0..3 {
                carol.endpoint.drive_pending_joins(&client).await.unwrap();
                alice.drive_pending_joins(&world.client).await.unwrap();
                assert!(alice.link_redeemers(link).await.unwrap().is_empty());
            }
            let why = waits_for(&carol.endpoint, &again).await.expect("why");
            assert!(why.contains("did not find the link"), "{why}");
        }
        client.stop().await.ok();
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

/// The use of the ticket is taken, and then the guest's consent runs out: while the Add waits to be
/// sent, or before it was made. Nobody said no to the guest, so it comes in by the link's other use.
/// From then on a no is too late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_whose_add_came_too_late_may_come_again() {
    let _turn = turn().await;
    let away = DurationMs::from_hours(2);
    for (seed, made) in [(440, true), (441, false)] {
        // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
        let clock = common::OffClock::new(-away.as_millis().cast_signed());
        let mut world = clocked_world(&clock).await;
        let (space, thread, bob, bob_client) = room(&world).await;
        let (carol, mut client) = stranger(&world, seed).await;
        let mut asked = request(&world, space, &[thread], true);
        asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
        asked.mode = rtk_links::RetrievalMode::Repeatable;
        asked.join.as_mut().unwrap().uses = 2;
        let (link, url) = create(&world, asked).await;
        let seen = redeem(&world, &carol, &url).await.unwrap();
        let alice = &world.alice.endpoint;
        let parties = [(&carol.endpoint, &client), (alice, &world.client)];
        drive(&parties, "the redemption", || async {
            !alice.link_redeemers(link).await.unwrap().is_empty()
        })
        .await;
        decide(&world, link, &seen, CeremonyDecision::Confirm).await;
        let accepts = async || {
            for held in carol.endpoint.airlock().await.unwrap() {
                common::accept_from_airlock(&carol, held.space).await;
            }
        };
        if made {
            failpoints::set(HOLD, Action::Error);
            let session = world.client.status();
            drive(&parties, "the Add is held", || async {
                accepts().await;
                !matches!(*session.borrow(), ClientStatus::Connected { .. })
            })
            .await;
            away_for(&mut world, &clock, &bob, (&carol, &mut client), away).await;
            failpoints::remove(HOLD);
        } else {
            alice.drive_pending_joins(&world.client).await.unwrap();
            drive(&[parties[0]], "the guest answers", || async {
                accepts().await;
                let waits = waits_for(&carol.endpoint, &seen).await;
                waits.is_some_and(|why| why.contains("once the server has confirmed"))
            })
            .await;
            // The hour of the consent is over in the moment between the use and the Add. Whatever else
            // the Add needs is still fresh.
            let first = DurationMs::from_mins(58);
            away_for(&mut world, &clock, &bob, (&carol, &mut client), first).await;
            let mut pause = Some(failpoints::pause(YES_LOST));
            let rest = async || {
                clock.advance(DurationMs::from_mins(3));
            };
            let deadline = tokio::time::Instant::now() + WAIT * 2;
            let alice = &world.alice.endpoint;
            while !held_pass(alice, &world.client, &mut pause, rest()) {
                assert!(tokio::time::Instant::now() < deadline, "the use is taken");
                carol.endpoint.drive_pending_joins(&client).await.unwrap();
            }
        }

        let alice = &world.alice.endpoint;
        let parties = [(&carol.endpoint, &client), (alice, &world.client)];
        drive(&parties, "both sides end it", || async {
            status(alice, &seen).await == JoinStatus::NotAdmitted
                && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
        })
        .await;
        let again = redeem(&world, &carol, &url).await.unwrap();
        admit(&world, link, &url, &carol, &client).await;
        let now = status(&carol.endpoint, &again).await;
        assert_eq!(now, JoinStatus::Admitted);
        let late = alice.decide_redemption(again.request, false).await;
        assert_eq!(late.unwrap_err().outcome(), Outcome::CasConflict);
        client.stop().await.ok();
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

/// The space changes its terms after the creator took the guest's answer and before the server gave
/// the use of the ticket. The answer no longer passes, which is a no like any other: the place is free
/// again, and not for the same device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_no_longer_passes_is_refused_before_the_use() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 445).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    failpoints::set(SLOW.0, SLOW.1);
    use_asked(&world, (link, &seen), (&carol, &client), "too slow").await;
    failpoints::remove(SLOW.0);

    let policy = alice.managed_policy(space).await.unwrap();
    let mut lower = policy.policy.clone();
    lower.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
    let change = rtk_sdk::space_management::PolicyChange {
        policy: Some(lower),
        ..Default::default()
    };
    let changed = alice.change_space_policy(space, policy.generation, change);
    let (id, _) = changed.await.unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap();
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await != JoinStatus::Pending
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let info = world.client.link_get(space, link, world.origin()).await;
    let info = info.unwrap();
    assert_eq!(info.redemptions, 0);
    assert_eq!(info.state, rtk_links::machine::State::Live);
    let again = redeem(&world, &carol, &url).await.unwrap();
    for _ in 0..3 {
        for (who, client) in parties {
            who.drive_pending_joins(client).await.unwrap();
        }
    }
    assert_ne!(again.request, seen.request);
    assert!(alice.link_redeemers(link).await.unwrap().is_empty());
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// While somebody can object to a recovery of the creator's identity, no device of the creator's may
/// invite (§4.6). That is nobody's no to the guest, whose answer waits. The guest comes in once the
/// right is back, or by a new exchange if the reservation was over before that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guest_waits_while_its_creator_may_not_invite() {
    use common::recovery;
    let _turn = turn().await;
    let away = DurationMs::from_hours(25);
    // She reads of the recovery before the guest's answer, or once the use of the ticket is taken.
    for (seed, used, outlasts) in [(442, false, false), (443, false, true), (444, true, false)] {
        // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
        let clock = common::OffClock::new(-away.as_millis().cast_signed());
        let mut world = clocked_world(&clock).await;
        let code = recovery::with_code(&mut world.alice).await;
        let (space, thread, bob, bob_client) = room(&world).await;
        let (carol, mut client) = stranger(&world, seed).await;
        let mut asked = request(&world, space, &[thread], true);
        asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
        let (link, url) = create(&world, asked).await;
        let mut seen = redeem(&world, &carol, &url).await.unwrap();
        let alice = world.alice.endpoint.clone();
        let parties = [(&carol.endpoint, &client), (&alice, &world.client)];
        drive(&parties, "the redemption", || async {
            !alice.link_redeemers(link).await.unwrap().is_empty()
        })
        .await;
        decide(&world, link, &seen, CeremonyDecision::Confirm).await;

        // Somebody else recovers her identity.
        let (principal, device) = (world.alice.principal, world.alice.device);
        let other = recovery::Device::new(77);
        let at = world.pki.now();
        let certificate = other.recovered(principal, &code, at);
        let recovered = other.announcement(&certificate, &code);
        let notice = recovery::journaled(&world.pki, 1, at, recovered);
        let accepts = async || {
            for held in carol.endpoint.airlock().await.unwrap() {
                common::accept_from_airlock(&carol, held.space).await;
            }
        };
        let reads = async |notice| alice.take_identity_notices(vec![notice]).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        if used {
            let mut pause = Some(failpoints::pause(YES_LOST));
            let deadline = tokio::time::Instant::now() + WAIT * 2;
            while !held_pass(&alice, &world.client, &mut pause, async {
                reads(notice.clone()).await;
            }) {
                assert!(tokio::time::Instant::now() < deadline, "the use is taken");
                carol.endpoint.drive_pending_joins(&client).await.unwrap();
                accepts().await;
            }
        } else {
            reads(notice).await;
        }
        assert!(alice.high_risk_withheld(principal, device).await.unwrap());
        drive(&parties, "the creator waits", || async {
            accepts().await;
            let waits = waits_for(&alice, &seen).await;
            waits.is_some_and(|why| why.contains("right to invite"))
        })
        .await;
        for _ in 0..3 {
            for (who, client) in parties {
                who.drive_pending_joins(client).await.unwrap();
                assert_eq!(status(who, &seen).await, JoinStatus::Pending);
            }
        }

        if outlasts {
            world.alice.facts = alice.identity_facts(principal).await.unwrap();
            away_for(&mut world, &clock, &bob, (&carol, &mut client), away).await;
            let parties = [(&carol.endpoint, &client), (&alice, &world.client)];
            drive(&parties, "the reservation is over", || async {
                status(&alice, &seen).await == JoinStatus::NotAdmitted
                    && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
            })
            .await;
        }
        let key = rtk_crypto::KeyStore::signing_key(&*world.alice.keystore, rtk_sdk::DEVICE_KEY);
        let objection = recovery::objection(&certificate, at, &key.unwrap().unwrap());
        let notice = recovery::journaled(&world.pki, 2, world.pki.now(), objection);
        reads(notice).await;
        assert!(!alice.high_risk_withheld(principal, device).await.unwrap());
        if outlasts {
            seen = redeem(&world, &carol, &url).await.unwrap();
            admit(&world, link, &url, &carol, &client).await;
        }
        let parties = [(&carol.endpoint, &client), (&alice, &world.client)];
        drive(&parties, "the guest comes in", || async {
            status(&carol.endpoint, &seen).await == JoinStatus::Admitted
        })
        .await;
        client.stop().await.ok();
        bob_client.stop().await.ok();
        shutdown(world).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_withdrawal_survives_a_restart_after_the_day() {
    let _turn = turn().await;
    withdrawn(Withdrawal::HereAfterRestart).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_withdrawal_precedes_collection_of_the_next_redemption() {
    let _turn = turn().await;
    withdrawn(Withdrawal::Here).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_sequenced_before_the_day_reaches_the_creator_after_it() {
    let _turn = turn().await;
    withdrawn(Withdrawal::Elsewhere).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_before_the_deadline_reaches_the_creator_after_it() {
    let _turn = turn().await;
    withdrawn(Withdrawal::Removal).await;
}

/// The host kept the withdrawal from the creator, whose device let the exchange go since. Once a member
/// handed it over, it counts from when it was sequenced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_withheld_withdrawal_bars_the_guest_once_a_member_hands_it_over() {
    let _turn = turn().await;
    withdrawn(Withdrawal::Withheld).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_invitations_bars_a_lapsed_guest_still_being_told() {
    let _turn = turn().await;
    withdrawn(Withdrawal::AfterLapse).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_return_without_the_withdrawal_still_bars_the_guest() {
    let _turn = turn().await;
    withdrawn(Withdrawal::Return).await;
}

enum Withdrawal {
    Return,
    Here,
    HereAfterRestart,
    Elsewhere,
    Withheld,
    Removal,
    AfterLapse,
}

async fn withdrawn(when: Withdrawal) {
    let away = !matches!(when, Withdrawal::Here);
    let withheld = matches!(when, Withdrawal::Withheld | Withdrawal::Return);
    let elsewhere = withheld || matches!(when, Withdrawal::Elsewhere | Withdrawal::Removal);
    let clock = common::OffClock::new(if away { -90_000_000 } else { 0 });
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (guest, mut client) = stranger(&world, 455).await;
    let alice = &world.alice.endpoint;
    let mut input = request(&world, space, &[thread], false);
    input.expiry = input.expiry.saturating_add(DurationMs::from_days(3));
    let (link, url) = create(&world, input).await;
    let first = redeem(&world, &guest, &url).await.unwrap();
    guest.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(status(alice, &first).await, JoinStatus::Pending);
    let after = if matches!(when, Withdrawal::Removal) {
        empower(&world, space, &bob, &["space:admin", "remove"]).await;
        common::introduce(&world.alice, &guest).await;
        common::join(&world.pki, &world.alice, &world.client, &guest, space).await;
        common::eventually(&bob.endpoint, || async {
            bob.endpoint
                .space_info(space)
                .await
                .unwrap()
                .members
                .contains(&guest.principal)
        })
        .await;
        common::stopped(&world.client).await;
        // Read through the creator's last controls after the Add. They can
        // invalidate the authority on which a removal would otherwise rest.
        let marker = bob
            .endpoint
            .send(text(space, thread, "before removal"))
            .await
            .unwrap();
        let seq = bob_client.wait_accepted(marker, WAIT).await.unwrap();
        common::eventually(&bob.endpoint, || async {
            bob.endpoint.space_info(space).await.unwrap().cursor >= seq
        })
        .await;
        let removed = bob
            .endpoint
            .remove_device(space, guest.device)
            .await
            .unwrap();
        Some(bob_client.wait_accepted(removed, WAIT).await.unwrap())
    } else if elsewhere {
        empower(&world, space, &bob, &["space:admin", "invite"]).await;
        common::stopped(&world.client).await;
        let sent = bob
            .endpoint
            .withdraw_invitation(space, guest.principal)
            .await;
        assert_eq!(sent.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
        let after = bob
            .endpoint
            .send(text(space, thread, "after it"))
            .await
            .unwrap();
        Some(bob_client.wait_accepted(after, WAIT).await.unwrap())
    } else {
        if !matches!(when, Withdrawal::AfterLapse) {
            alice.end_invitations(space, guest.principal).await.unwrap();
        }
        None
    };
    guest
        .endpoint
        .cancel_redemption(space, first.request)
        .await
        .unwrap()
        .unwrap();
    if away {
        if !elsewhere {
            common::stopped(&world.client).await;
        }
        common::stopped(&client).await;
        clock.advance(MORE_THAN_A_DAY);
        world.alice.reopen(&world.pki).await;
        let alice = &world.alice.endpoint;
        if elsewhere || matches!(when, Withdrawal::AfterLapse) {
            // A person looks at the expired exchange before the space has caught up.
            alice.join_progress(first.request).await.unwrap();
        }
        if matches!(when, Withdrawal::AfterLapse) {
            alice.end_invitations(space, guest.principal).await.unwrap();
        }
        let of = common::withheld::Withheld::default();
        *of.lock().unwrap() = withheld.then_some(bob.device);
        let inner = connector(&world);
        let connector = common::withheld::Withholding {
            inner,
            of: of.clone(),
        };
        world.client = connect_by(connector, &world.alice);
        client = connect(&world, &guest);
        world.client.connected(WAIT).await.unwrap();
        client.connected(WAIT).await.unwrap();
        asks_the_log(
            &world,
            &[&world.alice, &bob, &guest],
            &[&world.alice, &guest],
        )
        .await;
        if let Some(seq) = after {
            common::eventually(alice, || async {
                alice.space_info(space).await.unwrap().cursor >= seq
            })
            .await;
        }
        drive(
            &[(alice, &world.client)],
            "the old exchange ends",
            || async { status(alice, &first).await == JoinStatus::NotAdmitted },
        )
        .await;
        if withheld {
            let held = async || alice.space_info(space).await.unwrap().agents_held;
            assert!(held().await, "she knows that something is missing");
            // She has read past the end of the invitation, and only the withdrawal is not there.
            let later = bob.endpoint.send(text(space, thread, "a day later"));
            let later = later.await.unwrap();
            let later = bob_client.wait_accepted(later, WAIT).await.unwrap();
            common::eventually(alice, || async {
                alice.space_info(space).await.unwrap().cursor >= later
            })
            .await;
            for _ in 0..3 {
                alice.drive_pending_joins(&world.client).await.unwrap();
            }
            *of.lock().unwrap() = None;
            if matches!(when, Withdrawal::Return) {
                let (other, connection) = stranger(&world, 457).await;
                common::introduce(&bob, &other).await;
                common::introduce(&world.alice, &other).await;
                common::join(&world.pki, &bob, &bob_client, &other, space).await;
                common::eventually(alice, || async {
                    alice.rejoin_request(space, bob.principal).await.is_ok()
                })
                .await;
                let request = alice.rejoin_request(space, bob.principal).await.unwrap();
                let pending = bob.endpoint.readmit(request).await.unwrap();
                bob_client
                    .wait_accepted(pending.commit, WAIT)
                    .await
                    .unwrap();
                let welcome = bob.endpoint.welcome(pending).await.unwrap();
                alice.accept_welcome(welcome).await.unwrap();
                connection.stop().await.ok();
            } else {
                let asked = alice.request_state_confirmations().await.unwrap();
                assert!(!asked.is_empty());
            }
            common::eventually(alice, || async { !held().await }).await;
        }
    }
    if away && !withheld {
        stays_out(&world, link, &url, (&guest, &client)).await;
    } else {
        // Here the server had let the device go already, so its next redemption reaches the creator.
        let alice = &world.alice.endpoint;
        let next = redeem(&world, &guest, &url).await.unwrap();
        assert_ne!(first.request, next.request);
        guest.endpoint.drive_pending_joins(&client).await.unwrap();
        let parties = [(alice, &world.client), (&guest.endpoint, &client)];
        drive(&parties, "the new redemption is refused", || async {
            assert!(guest.endpoint.airlock().await.unwrap().is_empty());
            let status = status(&guest.endpoint, &next).await;
            assert_ne!(status, JoinStatus::Admitted);
            status == JoinStatus::NotAdmitted
        })
        .await;
    }
    assert!(
        world
            .alice
            .endpoint
            .link_guests(space, link)
            .await
            .unwrap()
            .is_empty()
    );
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn link_order_a_withdrawn_grant_frees_the_last_admission() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (guest, client) = stranger(&world, 456).await;
    let (other, waiting) = stranger(&world, 457).await;
    let alice = &world.alice.endpoint;
    alice.hold_admissions(space, 127).await.unwrap();
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &guest, &url).await.unwrap();
    guest.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    failpoints::set(SLOW.0, SLOW.1);
    use_asked(&world, (link, &first), (&guest, &client), "too slow").await;
    failpoints::remove(SLOW.0);
    alice.end_invitations(space, guest.principal).await.unwrap();
    drive(
        &[(alice, &world.client)],
        "the first exchange ends",
        || async { status(alice, &first).await == JoinStatus::NotAdmitted },
    )
    .await;
    admit(&world, link, &url, &other, &waiting).await;
    for client in [client, waiting, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The creator ends its invitations to the guest by name while it still waits for the use of the
/// ticket. The use is not asked for any more: the place is free for anybody but that device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_that_was_taken_back_spends_no_use() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 446).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    failpoints::set(SLOW.0, SLOW.1);
    use_asked(&world, (link, &seen), (&carol, &client), "too slow").await;
    alice.end_invitations(space, carol.principal).await.unwrap();
    failpoints::remove(SLOW.0);
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    let info = world.client.link_get(space, link, world.origin()).await;
    assert_eq!(info.unwrap().redemptions, 0);
    stays_out(&world, link, &url, (&carol, &client)).await;
    let (dave, waiting) = stranger(&world, 447).await;
    admit(&world, link, &url, &dave, &waiting).await;
    for client in [client, waiting, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The same while the server's answer about the use is under way. The use is spent, and the link has
/// another one. It is not for that device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yes_that_was_taken_back_during_the_use_is_a_no() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 448).await;
    let alice = &world.alice.endpoint;
    let mut asked = request(&world, space, &[thread], true);
    asked.mode = rtk_links::RetrievalMode::Repeatable;
    asked.join.as_mut().unwrap().uses = 2;
    let (link, url) = create(&world, asked).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &seen, CeremonyDecision::Confirm).await;
    let mut pause = Some(failpoints::pause(YES_LOST));
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    let ends = async || {
        let ended = alice.end_invitations(space, carol.principal).await;
        ended.unwrap();
    };
    while !held_pass(alice, &world.client, &mut pause, ends()) {
        assert!(tokio::time::Instant::now() < deadline, "the use is asked");
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
    }
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    stays_out(&world, link, &url, (&carol, &client)).await;
    let (dave, waiting) = stranger(&world, 449).await;
    admit(&world, link, &url, &dave, &waiting).await;
    for client in [client, waiting, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The server took the use a moment before the reservation's end, and the creator's Add arrives after
/// it, because the creator's clock is behind. A guest that looked in between may have been told that it
/// is over. The Add says until when the yes in it holds (`rests_on`), and the server's clock decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_add_after_the_reservation_admits_nobody() {
    let _turn = turn().await;
    let away = DurationMs::from_mins(24 * 60 - 5);
    // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
    let clock = common::OffClock::new(-DurationMs::from_hours(25).as_millis().cast_signed());
    let servers = common::OffClock::new(-DurationMs::from_hours(25).as_millis().cast_signed());
    let pki = broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let primary = rtk_store::SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
    let held = std::sync::Arc::new(servers.clone());
    let mut world = with_primary(pki, alice, dir, primary, held).await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (carol, mut client) = stranger(&world, 453).await;
    let mut asked = request(&world, space, &[thread], false);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    let (link, url) = create(&world, asked).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    // The link asks for no approval, which would end with the reservation in the members' eyes.
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();

    servers.advance(away);
    away_for(&mut world, &clock, &bob, (&carol, &mut client), away).await;
    let alice = &world.alice.endpoint;
    let mut pause = Some(failpoints::pause(YES_LOST));
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    // The creator's clock says that some seconds are left, and the server's that it is over.
    let ends = async || {
        let progress = alice.join_progress(seen.request).await.unwrap().unwrap();
        let left = progress.expires.saturating_since(alice.now());
        let margin = DurationMs::from_secs(20);
        clock.advance(left.saturating_sub(margin));
        servers.advance(left.saturating_add(margin));
    };
    while !held_pass(alice, &world.client, &mut pause, ends()) {
        assert!(tokio::time::Instant::now() < deadline, "the use is taken");
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
    }
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    // The creator sends the Add as long as its own clock lets it.
    for _ in 0..40 {
        for (endpoint, client) in parties {
            endpoint.drive_pending_joins(client).await.unwrap();
        }
        assert_ne!(status(&carol.endpoint, &seen).await, JoinStatus::Admitted);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(status(alice, &seen).await, JoinStatus::Pending);
    clock.advance(DurationMs::from_secs(20));
    drive(&parties, "both sides end it", || async {
        let ended = status(&carol.endpoint, &seen).await;
        ended == JoinStatus::NotAdmitted && status(alice, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    assert!(alice.link_guests(space, link).await.unwrap().is_empty());
    for client in [client, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// A no is about the device, whichever of its redemptions the person says it to. The device gave up
/// its first one, whose release the server took and only the answer to that is lost, and its second one
/// was let through. The no to the first comes while the use for the second is under way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_no_to_an_earlier_redemption_ends_the_later_one() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 451).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    let asks = async |seen: &rtk_sdk::LinkRedemption| {
        let waiting = alice.link_redeemers(link).await.unwrap();
        waiting.iter().any(|held| held.request == seen.request)
    };
    drive(&parties, "the first redemption", || asks(&first)).await;
    let cancelled = carol
        .endpoint
        .cancel_redemption(first.space, first.request)
        .await;
    cancelled.unwrap().unwrap();
    let second = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(LET_GO, failpoints::Action::Error);
    drive(&parties, "the second redemption", || asks(&second)).await;
    decide(&world, link, &second, CeremonyDecision::Confirm).await;
    let mut pause = Some(failpoints::pause(YES_LOST));
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    let refuses = async || {
        let refused = alice.decide_redemption(first.request, false).await;
        assert!(refused.unwrap(), "the first one is still there");
    };
    while !held_pass(alice, &world.client, &mut pause, refuses()) {
        assert!(tokio::time::Instant::now() < deadline, "the use is asked");
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
    }
    failpoints::remove(LET_GO);
    drive(&parties, "both sides end it", || async {
        let ended = status(&carol.endpoint, &second).await;
        assert_ne!(ended, JoinStatus::Admitted);
        status(alice, &second).await == JoinStatus::NotAdmitted && ended == JoinStatus::NotAdmitted
    })
    .await;
    assert!(alice.link_guests(space, link).await.unwrap().is_empty());
    for client in [client, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The person said no, and before the server heard it the device came by the link anew. Nobody is
/// asked about it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_comes_again_after_a_no_is_not_asked_about() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 452).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the redemption", || async {
        !alice.link_redeemers(link).await.unwrap().is_empty()
    })
    .await;
    decide(&world, link, &first, CeremonyDecision::Decline).await;
    let cancelled = carol
        .endpoint
        .cancel_redemption(first.space, first.request)
        .await;
    cancelled.unwrap().unwrap();
    let second = redeem(&world, &carol, &url).await.unwrap();
    // The server reserves the use for it.
    for _ in 0..2 {
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
    }
    drive(&parties, "it is told", || async {
        assert!(alice.link_redeemers(link).await.unwrap().is_empty());
        status(&carol.endpoint, &second).await == JoinStatus::NotAdmitted
    })
    .await;
    for client in [client, bob_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// `who` opens the link again, and its creator never hears of it.
async fn stays_out(
    world: &World,
    link: LinkId,
    url: &str,
    (who, client): (&Member, &rtk_sdk::BrokerClient),
) {
    let alice = &world.alice.endpoint;
    let again = redeem(world, who, url).await.unwrap();
    for _ in 0..3 {
        who.endpoint.drive_pending_joins(client).await.unwrap();
        alice.drive_pending_joins(&world.client).await.unwrap();
        assert!(alice.link_redeemers(link).await.unwrap().is_empty());
        assert!(alice.join_progress(again.request).await.unwrap().is_none());
        assert_eq!(status(&who.endpoint, &again).await, JoinStatus::Pending);
    }
    let cancelled = who
        .endpoint
        .cancel_redemption(again.space, again.request)
        .await;
    cancelled.unwrap().expect("a redemption of its own");
}

/// What happens to a join, once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Nothing,
    /// Both programs stop and start again.
    Restart,
    AnswerIsLost,
    GuestCancels,
    CreatorRefuses,
    InvitationsEnd,
    DayPasses,
    LinkIsRevoked,
}

/// When it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Point {
    /// Before this step of the join.
    Before(usize),
    /// While an answer of the server is under way, or before the server opens the exchange.
    At(&'static str),
}

/// What it means, by the table in `docs/notes/join-links.md`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meaning {
    /// The guest comes in.
    None,
    /// The guest is out, and its device is barred.
    No,
    /// The guest is out, and may come again.
    Over,
    /// The guest is out unless it was in, and nobody comes by the link any more.
    LinkEnded,
}

/// One join by a link of its own, one step of one side after the other.
struct Joining<'a> {
    space: rtk_types::SpaceId,
    link: LinkId,
    seen: rtk_sdk::LinkRedemption,
    carol: &'a Member,
    clock: &'a common::OffClock,
    approved: bool,
}

/// Where an answer of the server, or its opening of the exchange, can be held.
const ANSWERS: [&str; 4] = [NO_EXCHANGE_YET, RESERVED, YES_LOST, LET_GO];
const MORE_THAN_A_DAY: DurationMs = DurationMs::from_hours(25);

impl Joining<'_> {
    async fn is_member(&self, world: &World) -> bool {
        let info = world.alice.endpoint.space_info(self.space).await.unwrap();
        info.members.contains(&self.carol.principal)
    }

    async fn uses(&self, world: &World) -> u32 {
        let client = &world.client;
        let info = client.link_get(self.space, self.link, world.origin()).await;
        info.unwrap().redemptions
    }

    /// `event` happens. A cancel, a no and an end of the invitations that come too late are refused
    /// or change nothing.
    async fn happens(
        &self,
        world: &World,
        event: Event,
        collected: bool,
        add_started: bool,
    ) -> Meaning {
        let (space, request) = (self.space, self.seen.request);
        let alice = &world.alice.endpoint;
        let late = |error: rtk_sdk::SdkError| {
            assert_eq!(error.outcome(), Outcome::CasConflict);
            Meaning::None
        };
        match event {
            Event::Nothing | Event::Restart | Event::AnswerIsLost => Meaning::None,
            Event::GuestCancels => {
                match self.carol.endpoint.cancel_redemption(space, request).await {
                    Ok(cancelled) => {
                        let cancelled = cancelled.expect("a redemption of its own");
                        assert_eq!(cancelled.status, JoinStatus::NotAdmitted);
                        Meaning::Over
                    }
                    Err(error) => late(error),
                }
            }
            Event::CreatorRefuses => {
                let refused = alice.decide_redemption(request, false).await;
                if add_started {
                    return late(refused.unwrap_err());
                }
                assert_eq!(refused.unwrap(), collected);
                if collected {
                    Meaning::No
                } else {
                    Meaning::None
                }
            }
            Event::InvitationsEnd => {
                let ended = alice.end_invitations(space, self.carol.principal).await;
                if add_started {
                    return late(ended.unwrap_err());
                }
                ended.unwrap();
                if self.approved {
                    Meaning::No
                } else {
                    Meaning::None
                }
            }
            Event::DayPasses => {
                self.clock.advance(MORE_THAN_A_DAY);
                Meaning::Over
            }
            Event::LinkIsRevoked => {
                world.client.revoke_link(space, self.link).await.unwrap();
                Meaning::LinkEnded
            }
        }
    }
}

/// Carol joins by a link of its own, and `event` happens at `point`. Then both sides go on until they
/// are done. Whether Carol was a member at `point`, if the join got as far as that.
async fn one_join(
    world: &mut World,
    clock: &common::OffClock,
    bob: &Member,
    (space, thread): (rtk_types::SpaceId, rtk_types::ThreadId),
    seed: u64,
    (event, point): (Event, Point),
) -> Option<bool> {
    let case = format!("{event:?} {point:?}");
    println!("{case}");
    asks_the_log(world, &[&world.alice, bob], &[&world.alice, bob]).await;
    let (mut carol, mut client) = stranger(world, seed).await;
    let mut asked = request(world, space, &[thread], true);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    // A use that is spent on nobody leaves one, by which the bar shows.
    let uses = if point == Point::At(YES_LOST) { 2 } else { 1 };
    asked.join.as_mut().unwrap().uses = uses;
    if uses > 1 {
        asked.mode = rtk_links::RetrievalMode::Repeatable;
    }
    let (link, url) = create(world, asked).await;
    let seen = redeem(world, &carol, &url).await.unwrap();

    let mut approved = false;
    let mut refused_first = false;
    // What it meant, and by then: the uses, and whether the guest was a member.
    let mut happened: Option<(Meaning, u32, bool)> = None;
    let deadline = tokio::time::Instant::now() + WAIT * 2;
    for step in 0.. {
        assert!(tokio::time::Instant::now() < deadline, "{case}: no end");
        if happened.is_none() && point == Point::Before(step) {
            let joining = Joining {
                space,
                link,
                seen: seen.clone(),
                carol: &carol,
                clock,
                approved,
            };
            let before = (joining.uses(world).await, joining.is_member(world).await);
            let meaning = if event == Event::DayPasses {
                away_for(world, clock, bob, (&carol, &mut client), MORE_THAN_A_DAY).await;
                // Before the server has the redemption, no reservation runs out.
                if step == 0 {
                    Meaning::None
                } else {
                    Meaning::Over
                }
            } else {
                // The guest submits on step zero and the creator collects on step one.
                // A completed step that spent the use also started the Add.
                joining
                    .happens(world, event, step >= 2, before.0 != 0)
                    .await
            };
            happened = Some((meaning, before.0, before.1));
            if event == Event::Restart {
                restart(world).await;
                common::stopped(&client).await;
                carol.reopen(&world.pki).await;
                client = connect(world, &carol);
                client.connected(WAIT).await.unwrap();
            }
            if (event, step) == (Event::LinkIsRevoked, 0) {
                // The server never had the redemption, so it says the same as of any unknown link.
                for _ in 0..3 {
                    carol.endpoint.drive_pending_joins(&client).await.unwrap();
                }
                assert_eq!(status(&carol.endpoint, &seen).await, JoinStatus::Pending);
                break;
            }
        }

        let alice = &world.alice.endpoint;
        let guests_turn = step % 2 == 0;
        let (who, session) = match guests_turn {
            true => (&carol.endpoint, &client),
            false => (alice, &world.client),
        };
        let asked = carol.endpoint.airlock().await.unwrap();
        let undecided = !approved && !alice.link_redeemers(link).await.unwrap().is_empty();
        let over = happened.is_some_and(|(meaning, ..)| meaning != Meaning::None);
        if guests_turn && !asked.is_empty() {
            common::accept_from_airlock(&carol, space).await;
        } else if !guests_turn && undecided && !over {
            decide(world, link, &seen, CeremonyDecision::Confirm).await;
            approved = true;
        } else if let (Point::At(name), None) = (point, happened) {
            if name == LET_GO && approved && !refused_first {
                assert!(alice.decide_redemption(seen.request, false).await.unwrap());
                refused_first = true;
            }
            let joining = Joining {
                space,
                link,
                seen: seen.clone(),
                carol: &carol,
                clock,
                approved: approved && !refused_first,
            };
            let mut meaning = Meaning::None;
            let mut pause = Some(failpoints::pause(name));
            let lost = event == Event::AnswerIsLost;
            let reached = pass_through(who, session, &mut pause, lost, async {
                // At the use reply the creator still has to make the Add.
                let collected = matches!(name, YES_LOST | LET_GO);
                meaning = joining.happens(world, event, collected, false).await;
            });
            drop(pause);
            if reached {
                if refused_first && meaning != Meaning::LinkEnded {
                    meaning = Meaning::No;
                }
                happened = Some((meaning, u32::from(name == YES_LOST), false));
                if event == Event::DayPasses {
                    let moment = DurationMs::from_mins(1);
                    away_for(world, clock, bob, (&carol, &mut client), moment).await;
                }
            }
        } else {
            who.drive_pending_joins(session).await.unwrap();
        }

        // A side that waits before it asks again does not wait long here.
        clock.advance(DurationMs::from_secs(2));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let alice = &world.alice.endpoint;
        let guest = status(&carol.endpoint, &seen).await;
        let info = alice.space_info(space).await.unwrap();
        let member = info.members.contains(&carol.principal);
        assert!(
            !(member && guest == JoinStatus::NotAdmitted),
            "{case}: a member reads no"
        );
        let creator = alice.join_progress(seen.request).await.unwrap();
        let creator = creator.map(|progress| progress.status);
        let done = guest != JoinStatus::Pending
            && (creator != Some(JoinStatus::Pending) || event == Event::GuestCancels);
        if done {
            break;
        }
    }

    let Some((meaning, used, was_member)) = happened else {
        client.stop().await.ok();
        return None;
    };
    let alice = &world.alice.endpoint;
    let info = alice.space_info(space).await.unwrap();
    let is_in = info.members.contains(&carol.principal);
    let guest = status(&carol.endpoint, &seen).await;
    assert_eq!(guest == JoinStatus::Admitted, is_in, "{case}: {guest:?}");
    match meaning {
        Meaning::None => assert!(is_in, "{case}: {guest:?}"),
        Meaning::No => assert!(!is_in, "{case}"),
        Meaning::Over | Meaning::LinkEnded => {
            assert!(!is_in || used > 0 || was_member, "{case}");
            assert!(is_in || !was_member, "{case}");
        }
    }
    if meaning != Meaning::LinkEnded {
        let info = world.client.link_get(space, link, world.origin()).await;
        let info = info.unwrap();
        assert_eq!(info.redemptions, u32::from(is_in), "{case}");
        // Unless its last use is spent, the link is still there.
        let stands = !is_in;
        if stands && meaning == Meaning::No {
            stays_out(world, link, &url, (&carol, &client)).await;
        }
        // The place is free. Of a device that cancelled the server hears by its next redemption.
        let same = meaning == Meaning::Over
            && (event == Event::GuestCancels || matches!(point, Point::Before(n) if n % 2 == 0));
        if stands && same {
            redeem(world, &carol, &url).await.unwrap();
            admit(world, link, &url, &carol, &client).await;
        } else if stands {
            let (dave, waiting) = stranger(world, seed + 1).await;
            admit(world, link, &url, &dave, &waiting).await;
            waiting.stop().await.ok();
        }
    }
    client.stop().await.ok();
    Some(was_member)
}

/// `event` at every point of an ordinary join. Every case is a join of its own.
async fn at_every_point(event: Event, answers: &[&'static str], seeds: u64) {
    // An answer is lost only where there is one.
    let steps = (0..).map(Point::Before);
    let steps = steps.take_while(|_| event != Event::AnswerIsLost);
    let points = answers.iter().copied().map(Point::At).chain(steps);
    let mut world: Option<(World, common::OffClock, _, Member, rtk_sdk::BrokerClient)> = None;
    // A device that started again makes no link until its program has read all feeds, which nothing
    // here does.
    let once = matches!(event, Event::DayPasses | Event::Restart);
    let mut cases = 0;
    for (seed, point) in (seeds..).step_by(2).zip(points) {
        // What a device knows of the others and of the log grows old over the cases.
        cases += 1;
        if (once || cases % 8 == 0)
            && let Some((world, ..)) = world.take()
        {
            shutdown(world).await;
        }
        if world.is_none() {
            // See `a_yes_that_ran_out_bars_nobody`: the time away lies before now.
            let clock =
                common::OffClock::new(-DurationMs::from_hours(27).as_millis().cast_signed());
            let new = Box::pin(clocked_world(&clock)).await;
            let (space, thread, bob, client) = Box::pin(room(&new)).await;
            world = Some((new, clock, (space, thread), bob, client));
        }
        let (world, clock, place, bob, _) = world.as_mut().unwrap();
        // Boxed: a join and its world together are more than the test's own thread holds.
        let join = one_join(world, clock, bob, *place, seed, (event, point));
        let was_member = Box::pin(join).await;
        let Some(was_member) = was_member else {
            assert!(
                matches!(point, Point::Before(steps) if steps > 6),
                "{point:?}"
            );
            break;
        };
        // Every decision comes too late from then on.
        let decides = !matches!(event, Event::Restart | Event::DayPasses);
        if event == Event::Nothing || decides && was_member {
            break;
        }
    }
    if let Some((world, .., client)) = world {
        client.stop().await.ok();
        shutdown(world).await;
    }
}

/// Every step of an ordinary join, and every answer of the server in it. Nothing that is lost there,
/// and no restart, keeps the guest out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_outlasts_a_restart_and_a_lost_answer_at_every_step() {
    let _turn = turn().await;
    at_every_point(Event::Nothing, &[], 10_000).await;
    at_every_point(Event::Restart, &[], 10_100).await;
    at_every_point(Event::AnswerIsLost, &ANSWERS, 10_200).await;
}

/// The same where somebody ends it: the guest is in or out for both sides alike. If it is out, a use
/// that was not asked for by then is not spent, and its device may come again unless somebody said no.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_ends_alike_for_everybody_at_every_step() {
    let _turn = turn().await;
    at_every_point(Event::GuestCancels, &ANSWERS, 11_000).await;
    at_every_point(Event::CreatorRefuses, &ANSWERS, 11_100).await;
    at_every_point(Event::InvitationsEnd, &ANSWERS, 11_200).await;
    at_every_point(Event::LinkIsRevoked, &ANSWERS, 11_300).await;
}

/// The same where the day of the reservation passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_whose_day_passes_ends_alike_for_everybody_at_every_step() {
    let _turn = turn().await;
    at_every_point(Event::DayPasses, &ANSWERS, 12_000).await;
}

/// `guest` lets its person decide about every invitation.
async fn asks_before_joining(world: &World, guest: &Member) {
    use rtk_proto::{ConsentAction, ConsentDecision, ConsentRule, ConsentScope, ConsentSubject};
    let ask = ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Admission,
        ConsentDecision::Ask,
        None,
        ConsentScope::Global,
        Some(
            guest
                .endpoint
                .now()
                .saturating_add(DurationMs::from_days(29)),
        ),
        false,
        None,
        None,
    );
    let kept = [
        ConsentAction::Contact,
        ConsentAction::Dispatch,
        ConsentAction::Wake,
    ];
    guest
        .narrow_consent(&world.pki, vec![ask.unwrap()], &kept)
        .await;
}

/// A yes is taken back while its Add is refused for something else: by this device's person once the
/// Add failed, or by an administrator whose word is sequenced before the Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_here_after_a_stale_add() {
    let _turn = turn().await;
    taken_back_around_a_failed_add(460, Some(Outcome::EpochStale)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_elsewhere_while_an_add_is_pending() {
    let _turn = turn().await;
    taken_back_around_a_failed_add(461, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recorded_no_here_after_a_definitive_add_refusal() {
    let _turn = turn().await;
    taken_back_around_a_failed_add(463, Some(Outcome::NotAdmitted)).await;
}

async fn taken_back_around_a_failed_add(seed: u64, failure: Option<Outcome>) {
    let mut world = world().await;
    let alice = &world.alice.endpoint;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    empower(&world, space, &bob, &["space:admin"]).await;
    let (carol, carol_client) = stranger(&world, seed).await;
    let mut asked = request(&world, space, &[thread], false);
    asked.mode = rtk_links::RetrievalMode::Repeatable;
    asked.join.as_mut().unwrap().uses = 3;
    let (link, url) = create(&world, asked).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let parties = [(&carol.endpoint, &carol_client), (alice, &world.client)];
    failpoints::set(HOLD, Action::Error);
    let session = world.client.status();
    drive(&parties, "the Add is held", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
        !matches!(*session.borrow(), ClientStatus::Connected { .. })
    })
    .await;
    world.client.stop().await.unwrap();
    failpoints::remove(HOLD);
    assert_eq!(status(alice, &seen).await, JoinStatus::Pending);
    if let Some(outcome) = failure {
        alice.refuse_commit(space, outcome).await.unwrap();
        alice.end_invitations(space, carol.principal).await.unwrap();
    } else {
        let sent = bob.endpoint.withdraw_invitation(space, carol.principal);
        assert_eq!(sent.await.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
        let after = bob.endpoint.send(text(space, thread, "after it")).await;
        bob_client
            .wait_accepted(after.unwrap(), WAIT)
            .await
            .unwrap();
    }
    let deadline = tokio::time::Instant::now() + WAIT;
    let client = loop {
        let client = connect(&world, &world.alice);
        if client.connected(WAIT).await.is_ok() {
            break client;
        }
        assert!(tokio::time::Instant::now() < deadline, "the old session");
        client.stop().await.ok();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let parties = [(&carol.endpoint, &carol_client), (alice, &client)];
    drive(&parties, "both sides end it", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    world.client = client;
    stays_out(&world, link, &url, (&carol, &carol_client)).await;
    assert!(alice.link_guests(space, link).await.unwrap().is_empty());
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The creator made the Add and was away until the day was over. Nobody said no. Whether the guest
/// opens the link again before the creator is back or after, it comes in by the other use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_after_add_creator_back_first() {
    let _turn = turn().await;
    retry_after_add(470, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_after_add_guest_back_first() {
    let _turn = turn().await;
    retry_after_add(471, false).await;
}

async fn retry_after_add(seed: u64, creator_first: bool) {
    let away = MORE_THAN_A_DAY;
    let clock = common::OffClock::new(-90_000_000);
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (carol, mut client) = stranger(&world, seed).await;
    let mut asked = request(&world, space, &[thread], false);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    asked.mode = rtk_links::RetrievalMode::Repeatable;
    asked.join.as_mut().unwrap().uses = 3;
    let (_, url) = create(&world, asked).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    failpoints::set(HOLD, Action::Error);
    let session = world.client.status();
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "the Add is held", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
        !matches!(*session.borrow(), ClientStatus::Connected { .. })
    })
    .await;
    common::stopped(&client).await;
    common::stopped(&world.client).await;
    failpoints::remove(HOLD);
    clock.advance(away);
    asks_the_log(
        &world,
        &[&world.alice, &bob, &carol],
        &[&world.alice, &carol],
    )
    .await;
    client = connect(&world, &carol);
    client.connected(WAIT).await.unwrap();
    let again = if creator_first {
        world.client = connect(&world, &world.alice);
        world.client.connected(WAIT).await.unwrap();
        let alice = &world.alice.endpoint;
        let parties = [(alice, &world.client), (&carol.endpoint, &client)];
        drive(&parties, "both sides end it", || async {
            status(alice, &seen).await == JoinStatus::NotAdmitted
                && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
        })
        .await;
        redeem(&world, &carol, &url).await.unwrap()
    } else {
        drive(
            &[(&carol.endpoint, &client)],
            "the guest hears it is over",
            || async { status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted },
        )
        .await;
        let again = redeem(&world, &carol, &url).await.unwrap();
        for _ in 0..3 {
            carol.endpoint.drive_pending_joins(&client).await.unwrap();
        }
        world.client = connect(&world, &world.alice);
        world.client.connected(WAIT).await.unwrap();
        again
    };
    let alice = &world.alice.endpoint;
    let parties = [(alice, &world.client), (&carol.endpoint, &client)];
    drive(&parties, "the second exchange ends", || async {
        for held in carol.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&carol, held.space).await;
        }
        status(&carol.endpoint, &again).await != JoinStatus::Pending
    })
    .await;
    assert_eq!(
        status(&carol.endpoint, &again).await,
        JoinStatus::Admitted,
        "nobody said no (creator first: {creator_first}); creator sees {:?}",
        alice.join_progress(again.request).await.unwrap()
    );
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// A guest that is in is invited in the ordinary way as well, for another device of theirs. Whoever
/// said that yes can take it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_invitation_to_a_guest_can_be_withdrawn() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (carol, client) = stranger(&world, 472).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
    admit(&world, link, &url, &carol, &client).await;
    // A Welcome awaiting its first word also appears among sent introductions.
    hears(&world.alice, &carol, &client, text(space, thread, "here")).await;
    alice
        .invite_member(space, carol.principal, None)
        .await
        .expect("the invitation is made");
    let open = alice.sent_introductions().await.unwrap();
    assert!(open.iter().any(|sent| sent.recipient == carol.principal));
    let withdrawn = alice.withdraw_invitation(space, carol.principal).await;
    assert!(
        withdrawn.is_ok(),
        "the yes cannot be taken back: {withdrawn:?}"
    );
    let left = alice.sent_introductions().await.unwrap();
    assert!(!left.iter().any(|sent| sent.recipient == carol.principal));
    let again = alice.withdraw_invitation(space, carol.principal).await;
    assert_eq!(again.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
    // Without admin rights or another device, Bob can speak only for this device.
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.link_guests(space, link).await.unwrap() == [carol.principal]
    })
    .await;
    let nothing = bob
        .endpoint
        .withdraw_invitation(space, carol.principal)
        .await;
    assert_eq!(refused(nothing), Outcome::CasConflict);
    assert_eq!(
        alice.link_guests(space, link).await.unwrap(),
        vec![carol.principal]
    );
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ordinary_invitation_from_before_the_guest_joined_can_be_ended() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = open_room(&world).await;
    let (carol, client) = stranger(&world, 473).await;
    common::introduce(&world.alice, &carol).await;
    let alice = &world.alice.endpoint;
    let invitation = alice.invite(space, carol.principal).await.unwrap();
    let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
    admit(&world, link, &url, &carol, &client).await;
    assert!(alice.invitation_is_open(&invitation).await.unwrap());
    alice.end_invitations(space, carol.principal).await.unwrap();
    assert!(!alice.invitation_is_open(&invitation).await.unwrap());
    let late = alice.end_invitations(space, carol.principal).await;
    assert_eq!(refused(late), Outcome::CasConflict);
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_device_can_retry_when_the_first_lapses() {
    let _turn = turn().await;
    let clock = common::OffClock::new(-90_000_000);
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (mut carol, client) = stranger(&world, 474).await;
    let phone = carol.link_device(&world.pki, 475).await;
    let mut mobile = second_session(&world, &carol, &phone).await;
    let mut asked = request(&world, space, &[thread], false);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    asked.mode = rtk_links::RetrievalMode::Repeatable;
    asked.join.as_mut().unwrap().uses = 2;
    let (link, url) = create(&world, asked).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(status(alice, &first).await, JoinStatus::Pending);
    let second = redeem(&world, &phone, &url).await.unwrap();
    let parties = [(&phone.endpoint, &mobile), (alice, &world.client)];
    drive(&parties, "the duplicate is released", || async {
        status(&phone.endpoint, &second).await == JoinStatus::NotAdmitted
    })
    .await;
    assert_eq!(status(alice, &first).await, JoinStatus::Pending);
    common::stopped(&client).await;
    away_for(
        &mut world,
        &clock,
        &bob,
        (&phone, &mut mobile),
        MORE_THAN_A_DAY,
    )
    .await;
    let alice = &world.alice.endpoint;
    drive(&[(alice, &world.client)], "the first lapses", || async {
        status(alice, &first).await == JoinStatus::NotAdmitted
    })
    .await;
    let again = redeem(&world, &phone, &url).await.unwrap();
    phone.endpoint.drive_pending_joins(&mobile).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert!(
        alice.join_progress(again.request).await.unwrap().is_some(),
        "the second device was barred"
    );
    admit(&world, link, &url, &phone, &mobile).await;
    mobile.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_admin_can_decline_the_guests_other_device() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (mut carol, client) = stranger(&world, 476).await;
    let phone = carol.link_device(&world.pki, 477).await;
    let mobile = second_session(&world, &carol, &phone).await;
    common::introduce(&world.alice, &phone).await;
    common::introduce(&bob, &phone).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
    admit(&world, link, &url, &carol, &client).await;
    empower(&world, space, &bob, &["invite", "space:admin"]).await;
    common::eventually(alice, || async {
        let _ = bob.endpoint.maintain_admission_keys(&bob_client).await;
        let _ = alice.maintain_admission_keys(&world.client).await;
        // The first key can be hers alone.
        let Ok(key) = alice.admission_public_key(space).await else {
            return false;
        };
        let package = rtk_proto::KeyPackageRef([47; 32]);
        let probe = phone.endpoint.seal_join_request(key, package, "".into());
        let probe = probe.await.unwrap();
        bob.endpoint.open_join_request(probe).await.is_ok()
    })
    .await;
    let key = alice.admission_public_key(space).await.unwrap();
    let id = rtk_types::RequestId::from_bytes([47; 16]);
    let sealed = phone
        .endpoint
        .prepare_join_request_with_key(space, id, key, "please".into())
        .await
        .unwrap();
    bob.endpoint
        .receive_join_request(sealed.clone())
        .await
        .unwrap();
    alice.receive_join_request(sealed).await.unwrap();
    alice.decide_join(Some(space), id, true).await.unwrap();
    world.client.flush();
    common::eventually(&bob.endpoint, || async {
        bob.endpoint.join_request(id).await.unwrap().approved
    })
    .await;
    bob.endpoint
        .decide_join(Some(space), id, false)
        .await
        .unwrap();
    bob_client.flush();
    common::eventually(alice, || async {
        !alice.join_request(id).await.unwrap().approved
    })
    .await;
    assert_eq!(
        alice.link_guests(space, link).await.unwrap(),
        vec![carol.principal]
    );
    for session in [mobile, client, bob_client] {
        session.stop().await.ok();
    }
    shutdown(world).await;
}

/// §13.9: everybody who can read the requests stays away. Whoever came after the key was shared
/// makes the next one after an hour, and gets the earlier requests once somebody is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_administrator_makes_the_key_when_nobody_answers() {
    let _turn = turn().await;
    let clock = common::OffClock::new(-90_000_000);
    let mut world = clocked_world(&clock).await;
    let (space, _, bob, bob_client) = open_room(&world).await;
    common::eventually(&world.alice.endpoint, || async {
        let alice = &world.alice.endpoint;
        let _ = alice.maintain_admission_keys(&world.client).await;
        alice.space_listing(space).await.unwrap().card.is_some()
    })
    .await;
    let (carol, client) = stranger(&world, 478).await;
    let id = rtk_types::RequestId::from_bytes([48; 16]);
    let key = world.alice.endpoint.admission_public_key(space).await;
    let sealed = carol
        .endpoint
        .prepare_join_request_with_key(space, id, key.unwrap(), "please".into())
        .await
        .unwrap();
    carol.endpoint.queue_join_submission(sealed).await.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    common::eventually(&world.alice.endpoint, || async {
        let listed = world.alice.endpoint.join_requests(space).await.unwrap();
        listed.iter().any(|waiting| waiting.request == id)
    })
    .await;

    let (dave, mut daves) = world::second_member(&world, space, 479).await;
    empower(&world, space, &dave, &["invite"]).await;
    for _ in 0..20 {
        let _ = dave.endpoint.maintain_admission_keys(&daves).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let early = dave.endpoint.admission_public_key(space).await;
    assert_eq!(early.unwrap_err().outcome(), Outcome::PolicyInputStale);
    let away = DurationMs::from_hours(1).saturating_add(DurationMs::from_secs(60));
    away_for(&mut world, &clock, &bob, (&dave, &mut daves), away).await;
    common::eventually(&dave.endpoint, || async {
        let _ = dave.endpoint.maintain_admission_keys(&daves).await;
        dave.endpoint.admission_public_key(space).await.is_ok()
    })
    .await;

    common::eventually(&dave.endpoint, || async {
        let alice = &world.alice.endpoint;
        let _ = alice.maintain_admission_keys(&world.client).await;
        let listed = dave.endpoint.join_requests(space).await.unwrap();
        listed.iter().any(|waiting| waiting.request == id)
    })
    .await;
    for session in [client, daves, bob_client] {
        session.stop().await.ok();
    }
    shutdown(world).await;
}

/// Alice invited a guest in the ordinary way. Bob administers the space and takes that back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_withdraws_anothers_ordinary_invitation_to_a_guest() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (carol, client) = stranger(&world, 480).await;
    let alice = &world.alice.endpoint;
    empower(&world, space, &bob, &["space:admin"]).await;
    let (link, url) = create(&world, request(&world, space, &[thread], false)).await;
    admit(&world, link, &url, &carol, &client).await;
    common::introduce(&world.alice, &carol).await;
    let invitation = alice.invite(space, carol.principal).await.unwrap();
    common::eventually(&bob.endpoint, || async {
        let info = bob.endpoint.space_info(space).await.unwrap();
        info.members.contains(&carol.principal)
    })
    .await;
    assert!(alice.invitation_is_open(&invitation).await.unwrap());
    let withdrawn = bob
        .endpoint
        .withdraw_invitation(space, carol.principal)
        .await;
    bob_client.flush();
    assert_eq!(withdrawn.unwrap(), rtk_sdk::Withdrawn::OnItsWay);
    common::eventually(alice, || async {
        !alice.invitation_is_open(&invitation).await.unwrap()
    })
    .await;
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// The first device's day ran out while the creator was away. Then the second device opens the link,
/// and only then does the creator come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_device_comes_after_the_day_and_before_the_creator() {
    let _turn = turn().await;
    let clock = common::OffClock::new(-90_000_000);
    let mut world = clocked_world(&clock).await;
    let (space, thread, bob, bob_client) = open_room(&world).await;
    let (mut carol, client) = stranger(&world, 481).await;
    let phone = carol.link_device(&world.pki, 482).await;
    let mut mobile = second_session(&world, &carol, &phone).await;
    let mut asked = request(&world, space, &[thread], false);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    asked.mode = rtk_links::RetrievalMode::Repeatable;
    asked.join.as_mut().unwrap().uses = 2;
    let (_, url) = create(&world, asked).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    let alice = &world.alice.endpoint;
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(status(alice, &first).await, JoinStatus::Pending);
    common::stopped(&client).await;
    away_for(
        &mut world,
        &clock,
        &bob,
        (&phone, &mut mobile),
        MORE_THAN_A_DAY,
    )
    .await;
    let alice = &world.alice.endpoint;
    let second = redeem(&world, &phone, &url).await.unwrap();
    phone.endpoint.drive_pending_joins(&mobile).await.unwrap();
    // From here the creator is back.
    let parties = [(alice, &world.client), (&phone.endpoint, &mobile)];
    drive(&parties, "the second device's exchange ends", || async {
        for held in phone.endpoint.airlock().await.unwrap() {
            common::accept_from_airlock(&phone, held.space).await;
        }
        status(&phone.endpoint, &second).await != JoinStatus::Pending
    })
    .await;
    assert_eq!(
        status(&phone.endpoint, &second).await,
        JoinStatus::Admitted,
        "the first was over by its deadline, and nobody said no"
    );
    mobile.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn withdrawing_here_also_ends_the_open_link_invitation() {
    let _turn = turn().await;
    withdraw_here(true).await;
    withdraw_here(false).await;
}

async fn withdraw_here(sent: bool) {
    let world = world().await;
    let space = bare_space_of(&world, rtk_policy::SpaceTemplate::Community).await;
    let alice = &world.alice.endpoint;
    let (carol, client) = stranger(&world, 483).await;
    let main = alice.space_info(space).await.unwrap().main_thread;
    let (link, url) = create(&world, request(&world, space, &[main], false)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    alice.drive_pending_joins(&world.client).await.unwrap();
    assert_eq!(status(alice, &seen).await, JoinStatus::Pending);

    let invitation = if sent {
        alice
            .invite_member(space, carol.principal, None)
            .await
            .unwrap();
        None
    } else {
        let invitation = alice.invite(space, carol.principal).await.unwrap();
        assert!(alice.invitation_is_open(&invitation).await.unwrap());
        Some(invitation)
    };
    let withdrawn = alice
        .withdraw_invitation(space, carol.principal)
        .await
        .unwrap();
    assert_eq!(withdrawn, rtk_sdk::Withdrawn::Here);
    if let Some(invitation) = invitation {
        assert!(!alice.invitation_is_open(&invitation).await.unwrap());
    }
    assert!(
        !alice
            .sent_introductions()
            .await
            .unwrap()
            .iter()
            .any(|sent| sent.recipient == carol.principal)
    );
    let parties = [(&carol.endpoint, &client), (alice, &world.client)];
    drive(&parties, "both sides hear the withdrawal", || async {
        status(alice, &seen).await == JoinStatus::NotAdmitted
            && status(&carol.endpoint, &seen).await == JoinStatus::NotAdmitted
    })
    .await;
    stays_out(&world, link, &url, (&carol, &client)).await;
    client.stop().await.ok();
    shutdown(world).await;
}
