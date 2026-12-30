//! How long a redeemer holds a use of a ticket, and what the ticket's creator hears about one it
//! asks to consume (PRD §13.4, §13.5, §13.8; docs/notes/join-links.md).
mod common;

use common::{redeemers::*, *};
use rtk_crypto::SeededRng;
use rtk_env::Clock as _;
use rtk_links::{LinkVerb, machine::*, ticket, tickets};
use rtk_store::SqliteJournalStore;
use rtk_types::*;

const HOUR: DurationMs = DurationMs::from_hours(1);

/// Run `$body` with a store whose clock it moves.
macro_rules! with_store {
    (|$store:ident, $clock:ident| $body:block) => {
        with_store!(World::in_memory().await, |$store, $clock| $body)
    };
    ($world:expr, |$store:ident, $clock:ident| $body:block) => {
        let world = $world;
        let ($store, $clock) = (world.store(), &world.clock);
        world.within(async $body).await;
    };
}

/// A guest holds the one use of a link for a day. Then somebody else can have it, and the creator's
/// late yes to the first one takes nothing.
#[tokio::test]
async fn a_reservation_nobody_consumed_ends_after_a_day() {
    with_store!(|store, clock| {
        let link = ticket(&store, 70, LinkVerb::JoinGuest).await;
        let [first, second] = [90, 91].map(|n| Guest::new(n).redemption(id(70), Some(n)));
        let me = signer();
        let held = link.reserve(&store, &first).await.unwrap();
        let until = NOW.saturating_add(tickets::PATIENCE);
        assert_eq!(held.until, until);
        assert_eq!(held.answer, tickets::TicketAnswer::Reserved { until });
        let tasks = store.waiting_tickets(device(), None).await.unwrap();
        assert_eq!((tasks[0].until, tasks[0].turn), (until, 0));
        clock.advance(HOUR);
        assert_eq!(link.reserve(&store, &first).await.unwrap(), held);
        assert_eq!(link.reserve(&store, &second).await, Err(Outcome::NotFound));
        let exchange = first.statement.exchange().unwrap();
        let hears =
            |device, now| tickets::reservation_ended(store.primary, space(), exchange, device, now);
        let ended = |now| hears(first.statement.device, now);
        assert!(!ended(clock.now()).await.unwrap());

        clock.set(held.until);
        assert!(ended(held.until).await.unwrap());
        // Nobody but the device that held it.
        let another = hears(second.statement.device, held.until).await;
        assert!(!another.unwrap());
        assert!(
            store
                .waiting_tickets(device(), None)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(link.reserve(&store, &first).await, Err(Outcome::NotFound));
        for _ in 0..2 {
            let late = link.consume(&store, &first, (device(), &me)).await;
            assert_eq!(late, Err(Outcome::NotAdmitted));
        }
        link.reserve(&store, &second).await.unwrap();
        let waiting = store.waiting_tickets(device(), None).await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].redemption, second);
        link.consume(&store, &second, (device(), &me))
            .await
            .unwrap();
    });
}

/// What was consumed in time stays so, for its creator and for the one it was consumed for, also when
/// the exchange and the link are over.
#[tokio::test]
async fn a_consumed_use_is_confirmed_after_the_links_end() {
    with_store!(|store, clock| {
        let link = ticket(&store, 71, LinkVerb::Enroll).await;
        let taken = Guest::new(90).redemption(id(71), None);
        let me = signer();
        link.reserve(&store, &taken).await.unwrap();
        link.consume(&store, &taken, (device(), &me)).await.unwrap();
        clock.set(link.0.expiry.saturating_add(tickets::SETTLED_FOR));
        for _ in 0..2 {
            link.consume(&store, &taken, (device(), &me)).await.unwrap();
        }
        let answer = link.reserve(&store, &taken).await.unwrap().answer;
        assert_eq!(answer, tickets::TicketAnswer::Consumed { reply: None });
    });
}

/// The creator hears that a use was not taken, every time it asks. Nobody else learns that there was
/// one, and neither does the creator's other device.
#[tokio::test]
async fn only_the_creator_hears_that_a_use_was_not_taken() {
    with_store!(|store, clock| {
        let link = ticket(&store, 72, LinkVerb::Enroll).await;
        let [asked, never] = [90, 91].map(|n| Guest::new(n).redemption(id(72), None));
        let (me, other) = (signer(), Guest::new(99).0);
        link.reserve(&store, &asked).await.unwrap();
        clock.set(link.0.expiry);
        for redemption in [&asked, &never, &asked] {
            let mine = link.consume(&store, redemption, (device(), &me)).await;
            assert_eq!(mine, Err(Outcome::NotAdmitted));
            let from = (DeviceId::from_bytes([99; 16]), &other);
            let theirs = link.consume(&store, redemption, from).await;
            assert_eq!(theirs, Err(Outcome::NotFound));
            assert_eq!(
                link.reserve(&store, redemption).await,
                Err(Outcome::NotFound)
            );
        }
        // A link that never was is no different for anybody.
        let mut missing = link.0.clone();
        missing.link = id(73);
        let missing = Ticket(
            missing.clone(),
            ticket::TicketCredential::issue(&missing, &mut SeededRng::from_u64(72)).unwrap(),
        );
        let nowhere = Guest::new(90).redemption(id(73), None);
        let answer = missing.consume(&store, &nowhere, (device(), &me)).await;
        assert_eq!(answer, Err(Outcome::NotFound));
    });
}

/// The creator had lost its right when it asked, and has it again. A late copy of its request does
/// not take the use it was told was not taken, and the place is free.
#[tokio::test]
async fn a_no_to_the_creator_stands_when_its_right_returns() {
    with_store!(|store, clock| {
        let link = ticket(&store, 76, LinkVerb::JoinGuest).await;
        let [first, second] = [90, 91].map(|n| Guest::new(n).redemption(id(76), Some(n)));
        let me = signer();
        link.reserve(&store, &first).await.unwrap();
        let without = ActionFacts {
            creator_authorized: false,
            ..facts()
        };
        let asked = link.consume_while(&store, (&first, 0), (device(), &me), without);
        assert_eq!(asked.await, Err(Outcome::NotAdmitted));
        clock.advance(HOUR);
        let copy = link.consume(&store, &first, (device(), &me)).await;
        assert_eq!(copy, Err(Outcome::NotAdmitted));
        link.reserve(&store, &second).await.unwrap();
        link.consume(&store, &second, (device(), &me))
            .await
            .unwrap();
    });
}

/// An enrollment has one exchange however often its device comes back, so the device that is back
/// after the day holds the link again.
#[tokio::test]
async fn an_enrolling_device_that_comes_back_holds_the_link_again() {
    with_store!(|store, clock| {
        let link = ticket(&store, 74, LinkVerb::Enroll).await;
        let device_back = Guest::new(90).redemption(id(74), None);
        link.reserve(&store, &device_back).await.unwrap();
        clock.advance(DurationMs::from_hours(25));
        let again = link.reserve(&store, &device_back).await.unwrap();
        assert_eq!(again.until, clock.now().saturating_add(tickets::PATIENCE));
        let task = store
            .waiting_tickets(device(), None)
            .await
            .unwrap()
            .remove(0);
        assert_eq!((task.until, task.turn), (again.until, 1));

        // What is late from the first day says nothing about the second.
        let copy = link.use_turn(&store, &device_back, 0).await;
        assert_eq!(copy, Err(Outcome::NotAdmitted));
        let mut let_go = refusal(&device_back, false);
        store.refuse_ticket(&let_go, device()).await.unwrap();
        assert_eq!(link.reserve(&store, &device_back).await.unwrap(), again);
        // The same about the second one does.
        let_go.turn = 1;
        store.refuse_ticket(&let_go, device()).await.unwrap();
        let used = link.use_turn(&store, &device_back, 1).await;
        assert_eq!(used, Err(Outcome::NotAdmitted));

        link.reserve(&store, &device_back).await.unwrap();
        let copy = link.use_turn(&store, &device_back, 1).await;
        assert_eq!(copy, Err(Outcome::NotAdmitted));
        link.use_turn(&store, &device_back, 2).await.unwrap();
        // Used up, it stays used up, and the creator is told so whatever else it asks.
        let_go.turn = 2;
        store.refuse_ticket(&let_go, device()).await.unwrap();
        link.use_turn(&store, &device_back, 2).await.unwrap();
        let answer = link.reserve(&store, &device_back).await.unwrap().answer;
        assert_eq!(answer, tickets::TicketAnswer::Consumed { reply: None });
    });
}

/// A join's reservation that is over stays so, however it ended. A copy of its redemption that comes
/// late gets nothing and takes nothing from the redemption its device made since.
#[tokio::test]
async fn a_late_copy_of_a_redemption_takes_nothing_from_the_next_one() {
    with_store!(|store, clock| {
        for (n, how) in [(77, "anew"), (78, "let go"), (79, "its day")] {
            let link = ticket(&store, n, LinkVerb::JoinGuest).await;
            let guest = Guest::new(n);
            let [a, b] = [1, 2].map(|k| guest.nth(id(n), Some((n - 70) * 10 + k), k));
            link.reserve(&store, &a).await.unwrap();
            match how {
                "let go" => {
                    let let_go = refusal(&a, false);
                    store.refuse_ticket(&let_go, device()).await.unwrap();
                }
                "its day" => drop(clock.advance(tickets::PATIENCE)),
                _ => {}
            }
            if how != "anew" {
                assert_eq!(link.reserve(&store, &a).await, Err(Outcome::NotFound));
            }
            let held = link.reserve(&store, &b).await.unwrap();
            for _ in 0..2 {
                let used = link.use_turn(&store, &a, 0).await;
                assert_eq!(used, Err(Outcome::NotAdmitted), "{how}");
                let copy = link.reserve(&store, &a).await;
                assert_eq!(copy, Err(Outcome::NotFound), "{how}");
                let let_go = refusal(&a, false);
                store.refuse_ticket(&let_go, device()).await.unwrap();
            }
            assert_eq!(link.reserve(&store, &b).await.unwrap(), held, "{how}");
            let tasks = store.waiting_tickets(device(), None).await.unwrap();
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].redemption, b);
            link.use_turn(&store, &b, 0).await.unwrap();
        }
    });
}

/// The same for an enrollment, whose redemption may come again: not after a later one of its device.
#[tokio::test]
async fn an_enrollments_earlier_redemption_displaces_no_later_one() {
    with_store!(|store, _clock| {
        let link = ticket(&store, 80, LinkVerb::Enroll).await;
        let guest = Guest::new(90);
        let [first, second] = [1, 2].map(|k| guest.nth(id(80), None, k));
        link.reserve(&store, &first).await.unwrap();
        let held = link.reserve(&store, &second).await.unwrap();
        assert_eq!(link.reserve(&store, &first).await, Err(Outcome::NotFound));
        assert_eq!(link.reserve(&store, &second).await.unwrap(), held);
        link.use_turn(&store, &second, 0).await.unwrap();
    });
}

/// The later redemption of a device arrives first. The earlier one is refused for good, whatever
/// becomes of the later one, and moves nothing. The broker knows it after a restart too.
#[tokio::test]
async fn an_earlier_redemption_that_arrives_after_a_later_one_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        let primary = rtk_store::SqlitePrimaryStore::open(dir.path().join("primary.db"));
        let journal = SqliteJournalStore::open(dir.path().join("journal.db"));
        (primary.unwrap(), journal.unwrap())
    };
    let made = |n: u8, k: u8| {
        let package = (n != 82).then_some((n - 70) * 10 + k);
        Guest::new(n).nth(id(n), package, k)
    };
    let mut links = Vec::new();
    let (primary, journal) = open();
    with_store!(World::open(primary, journal, 1).await, |store, _clock| {
        for n in [81, 82, 83] {
            let verb = [LinkVerb::JoinGuest, LinkVerb::Enroll][usize::from(n == 82)];
            let link = ticket(&store, n, verb).await;
            let [a, b] = [1, 2].map(|k| made(n, k));
            // The link is full when the later one comes, and that one counts from then on.
            let package = (n != 82).then_some(n);
            let somebody = Guest::new(90).redemption(id(n), package);
            link.reserve(&store, &somebody).await.unwrap();
            assert_eq!(link.reserve(&store, &b).await, Err(Outcome::NotFound));
            let let_go = refusal(&somebody, false);
            store.refuse_ticket(&let_go, device()).await.unwrap();
            assert_eq!(link.reserve(&store, &a).await, Err(Outcome::NotFound));
            let held = link.reserve(&store, &b).await.unwrap();
            links.push((n, link, held));
        }
    });
    let (primary, journal) = open();
    with_store!(World::open(primary, journal, 2).await, |store, clock| {
        for (n, link, held) in &links {
            let [a, b, c] = [1, 2, 3].map(|k| made(*n, k));
            let a_stays_out = async || {
                assert_eq!(link.reserve(&store, &a).await, Err(Outcome::NotFound));
                let used = link.use_turn(&store, &a, 0).await;
                assert_eq!(used, Err(Outcome::NotAdmitted));
            };
            a_stays_out().await;
            if *n == 83 {
                // The place of the later one is free again, but not for the earlier one.
                clock.advance(tickets::PATIENCE);
                a_stays_out().await;
                link.reserve(&store, &c).await.unwrap();
                link.use_turn(&store, &c, 0).await.unwrap();
            } else {
                assert_eq!(link.reserve(&store, &b).await.unwrap(), *held);
                let tasks = store.waiting_tickets(device(), None).await.unwrap();
                assert!(tasks.iter().any(|task| task.redemption == b));
                assert!(tasks.iter().all(|task| task.redemption != a));
                link.use_turn(&store, &b, 0).await.unwrap();
            }
            a_stays_out().await;
        }
    });
}

/// A device that redeems anew gives up what it held, so it never holds two uses. A no of the
/// creator's bars it from all of them, also one that comes after the day.
#[tokio::test]
async fn a_device_holds_one_use_and_a_late_no_bars_it() {
    with_store!(|store, clock| {
        let link = ticket(&store, 75, LinkVerb::JoinGuest).await;
        let guest = Guest::new(90);
        let [first, second, third] = [1, 2, 3].map(|n| guest.nth(id(75), Some(n), n));
        let me = signer();
        link.reserve(&store, &first).await.unwrap();
        link.reserve(&store, &second).await.unwrap();
        let waiting = store.waiting_tickets(device(), None).await.unwrap();
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].redemption, second);
        let given_up = link.consume(&store, &first, (device(), &me)).await;
        assert_eq!(given_up, Err(Outcome::NotAdmitted));

        clock.advance(DurationMs::from_hours(25));
        let refuse = refusal(&first, true);
        store.refuse_ticket(&refuse, device()).await.unwrap();
        assert_eq!(link.reserve(&store, &third).await, Err(Outcome::NotFound));
        let other = Guest::new(91).redemption(id(75), Some(4));
        link.reserve(&store, &other).await.unwrap();
    });
}

/// A link that as many devices redeemed as may wait in its space, and whose creator never looks.
/// Once their time is over, or somebody ended the link, they keep nobody out of another link.
#[tokio::test]
async fn reservations_that_are_over_keep_nobody_out_of_the_space() {
    for revoked in [false, true] {
        let world = World::in_memory().await;
        let (store, clock) = (world.store(), &world.clock);
        world
            .within(async {
                let mut many = spec(84, LinkLevel::L1, LinkVerb::JoinGuest);
                many.mode = Some(rtk_links::RetrievalMode::Repeatable);
                many.uses = Some(256);
                many.expiry = Some(NOW.saturating_add(DurationMs::from_days(3)));
                let full = issue(&store, many).await;
                for n in 0..=u8::MAX {
                    let redemption = Guest::new(n).redemption(id(84), Some(n));
                    full.reserve(&store, &redemption).await.unwrap();
                }
                let other = ticket(&store, 85, LinkVerb::Enroll).await;
                let somebody = Guest::new(90).redemption(id(85), None);
                let answer = other.reserve(&store, &somebody).await;
                assert_eq!(answer, Err(Outcome::Overloaded), "the list is full");
                if revoked {
                    world.revoke(id(84)).await;
                } else {
                    clock.advance(tickets::PATIENCE);
                }
                let answer = other.reserve(&store, &somebody).await;
                assert!(answer.is_ok(), "revoked: {revoked}, {answer:?}");
                let tasks = store.waiting_tickets(device(), None).await.unwrap();
                assert_eq!(tasks.len(), 1);
                assert_eq!(tasks[0].redemption, somebody);
            })
            .await;
    }
}

/// A link bars 64 devices. The next no changes nothing and says so: that device keeps the use, so
/// nobody else gets it, until the creator ended the link.
#[tokio::test]
async fn a_no_that_a_link_cannot_keep_leaves_its_use_taken() {
    let world = World::in_memory().await;
    let store = world.store();
    world
        .within(async {
            let link = ticket(&store, 86, LinkVerb::JoinGuest).await;
            let redemption = |n| Guest::new(n).redemption(id(86), Some(n));
            for n in 0..64 {
                let redemption = redemption(n);
                link.reserve(&store, &redemption).await.unwrap();
                let refuse = refusal(&redemption, true);
                assert!(store.refuse_ticket(&refuse, device()).await.unwrap());
            }
            // One that is barred already needs no room.
            let again = refusal(&redemption(3), true);
            assert!(store.refuse_ticket(&again, device()).await.unwrap());
            let [last, other] = [64, 65].map(redemption);
            let held = link.reserve(&store, &last).await.unwrap();
            for _ in 0..2 {
                let refuse = refusal(&last, true);
                assert!(!store.refuse_ticket(&refuse, device()).await.unwrap());
            }
            assert_eq!(link.reserve(&store, &last).await.unwrap(), held);
            let full = link.reserve(&store, &other).await;
            assert_eq!(full, Err(Outcome::NotFound));
            world.revoke(id(86)).await;
            let gone = link.reserve(&store, &last).await;
            assert_eq!(gone, Err(Outcome::NotFound));
        })
        .await;
}
