//! A join link that ends while the Add of its guest is under way (PRD §13.8, §4.3). The creator's
//! device made the Add and lost its connection. What it sends when it is back comes after the
//! link's end: every member would void it, and stop. So the sequencer refuses it, the guest is
//! told no, and the space goes on.
//!
//! And an enrollment link whose use the broker took while the creator's endpoint lost the answer and
//! stopped: it goes on from what it stored.
//!
//! And a server that is too slow to look a link up, which it answers like a link that ended (§13.4):
//! whoever redeems a link believes the third such answer. Its creator, whose use of the ticket the
//! server may have taken, asks on until the link has ended by the creator's own records.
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
/// Longer than the broker looks a link up.
const SLOW: (&str, Action) = ("broker.link_facts", Action::Sleep(400));
/// How long the broker does.
const LOOKED_UP: std::time::Duration = std::time::Duration::from_millis(250);
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// This test's turn, with nothing left of one that failed before it.
async fn turn() -> tokio::sync::MutexGuard<'static, ()> {
    let turn = ONE_AT_A_TIME.lock().await;
    for name in [HOLD, SLOW.0, YES_LOST, RESERVED] {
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
    let _turn = turn().await;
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
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..2 {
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

    failpoints::set(YES_LOST, Action::Error);
    let authority = world.pki.authority.clone();
    let taken = world.client.approved_enrollments(&authority).await.unwrap();
    assert!(taken.is_empty(), "the broker's yes is lost");
    failpoints::remove(YES_LOST);
    // The ticket cannot be cancelled any more: the link is used up for it.
    let cancelled = alice.cancel_enrollment_ticket(issued).await;
    assert_eq!(refused(cancelled), Outcome::CasConflict);

    common::stopped(&world.client).await;
    world.alice.reopen(&world.pki).await;
    world.client = connect(&world, &world.alice);
    world.client.connected(WAIT).await.unwrap();
    let alice = &world.alice.endpoint;
    // The server does not find the used ticket in time, again and again. That is not its no.
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..4 {
        let asked = std::time::Instant::now();
        let taken = world.client.approved_enrollments(&authority).await.unwrap();
        assert!(taken.is_empty() && asked.elapsed() >= LOOKED_UP);
        let why = alice.enrollment_link_problem(link).await.unwrap();
        assert_eq!(why, Some(Outcome::TargetUnavailable));
        clock.advance(DurationMs::from_mins(1));
    }
    failpoints::remove(SLOW.0);
    clock.advance(DurationMs::from_mins(31));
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

/// A ticket that is gone ends the redemption with the third answer, also when the device started
/// again in between, and the person reads why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_ticket_ends_the_join_with_the_third_answer() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (mut carol, mut client) = stranger(&world, 422).await;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let seen = redeem(&world, &carol, &url).await.unwrap();
    world.client.revoke_link(space, link).await.unwrap();
    for _ in 0..2 {
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
        let now = status(&carol.endpoint, &seen).await;
        assert_eq!(now, JoinStatus::Pending);
        common::stopped(&client).await;
        carol.reopen(&world.pki).await;
        client = connect(&world, &carol);
        client.connected(WAIT).await.unwrap();
    }
    carol.endpoint.drive_pending_joins(&client).await.unwrap();
    let now = status(&carol.endpoint, &seen).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    let why = waits_for(&carol.endpoint, &seen).await.expect("why");
    assert!(why.contains("too slow") && why.contains("ask for a new one"));
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
}

/// A server that stays slow ends the redemption. Nobody used the link up, so the device comes in by
/// it afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_link_admits_the_device_a_slow_server_turned_away() {
    let _turn = turn().await;
    let world = world().await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, carol_client) = stranger(&world, 423).await;
    let alice = &world.alice.endpoint;
    let (link, url) = create(&world, request(&world, space, &[thread], true)).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..3 {
        let driven = carol.endpoint.drive_pending_joins(&carol_client).await;
        driven.unwrap();
    }
    failpoints::remove(SLOW.0);
    let now = status(&carol.endpoint, &first).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    admit(&world, link, &url, &carol, &carol_client).await;
    let guests = alice.link_guests(space, link).await.unwrap();
    assert_eq!(guests, [carol.principal]);
    for client in [bob_client, carol_client] {
        client.stop().await.ok();
    }
    shutdown(world).await;
}

/// The broker reserves the one use of a link, its answer is lost, and then the store is slow until
/// the redemption ends. The link is reserved for that exchange, so opening it again goes on with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opening_the_link_again_goes_on_with_a_reservation_whose_answer_was_lost() {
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
    for _ in 0..3 {
        let now = status(&carol.endpoint, &first).await;
        assert_eq!(now, JoinStatus::Pending);
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
    }
    failpoints::remove(SLOW.0);
    let now = status(&carol.endpoint, &first).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    // The creator's yes finds nobody waiting for it.
    decide(&world, link, &first, CeremonyDecision::Confirm).await;
    alice.drive_pending_joins(&world.client).await.unwrap();

    common::stopped(&client).await;
    carol.reopen(&world.pki).await;
    client = connect(&world, &carol);
    client.connected(WAIT).await.unwrap();
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_eq!((again.request, &again.code), (first.request, &first.code));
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

/// Once its time is over, an exchange the broker never settled is not gone on with: a link that
/// still stands is redeemed anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsettled_redemption_whose_time_is_over_begins_anew() {
    let _turn = turn().await;
    let clock = common::OffClock::default();
    let world = clocked_world(&clock).await;
    let (space, thread, _bob, bob_client) = room(&world).await;
    let (carol, client) = stranger(&world, 426).await;
    let mut asked = request(&world, space, &[thread], true);
    asked.expiry = asked.expiry.saturating_add(DurationMs::from_days(3));
    let (_, url) = create(&world, asked).await;
    let first = redeem(&world, &carol, &url).await.unwrap();
    failpoints::set(SLOW.0, SLOW.1);
    for _ in 0..3 {
        carol.endpoint.drive_pending_joins(&client).await.unwrap();
    }
    failpoints::remove(SLOW.0);
    let now = status(&carol.endpoint, &first).await;
    assert_eq!(now, JoinStatus::NotAdmitted);
    clock.advance(DurationMs::from_hours(25));
    let again = redeem(&world, &carol, &url).await.unwrap();
    assert_ne!(again.request, first.request);
    client.stop().await.ok();
    bob_client.stop().await.ok();
    shutdown(world).await;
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

        common::stopped(&client).await;
        common::stopped(&world.client).await;
        clock.advance(away);
        world.client = connect(&world, &world.alice);
        client = connect(&world, &carol);
        for client in [&world.client, &client] {
            client.connected(WAIT).await.unwrap();
        }
        // A daemon asks the log anew by itself; these passes have none to ask.
        for subject in [&world.alice, &bob, &carol] {
            let mut facts = subject.facts.clone();
            facts.kt.push(world.pki.kt_current(subject.principal));
            for reader in [&world.alice, &carol] {
                let endpoint = &reader.endpoint;
                endpoint.record_principal(facts.clone()).await.unwrap();
            }
        }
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
