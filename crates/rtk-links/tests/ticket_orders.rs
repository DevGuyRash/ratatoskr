//! Every order of what can happen to the uses of one ticket at the broker, and what its redeemers
//! and its creator hear in each (docs/notes/join-links.md, "One reservation, event by event").
//!
//! The walk takes every next step in every situation. What is right comes from [`Situation`], written
//! from that table and not from the broker's code. A redeemer's look whether its reservation is over
//! reads three records one after the other, so each step that changes something also happens while
//! looks are held between their reads.
mod common;
#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod pg_tls;

use common::{redeemers::*, *};
use rtk_env::failpoints::{Pause, pause};
use rtk_links::{
    LinkLevel, LinkVerb, RetrievalMode, machine::ActionFacts, ticket::Redemption, tickets,
};
use rtk_proto::Signed;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::*;
use std::collections::{BTreeMap, VecDeque, btree_map::Entry};

/// Between which reads a look can be held.
const POINTS: [&str; 2] = ["links.after_holder_read", "links.after_row_read"];
/// The clock moves by this much, and the link ends after [`END`] of them. A reservation lasts two.
const HALF_DAY: DurationMs = DurationMs::from_hours(12);
const END: u8 = 3;
/// The redemptions of a walk, by who makes them. A device's later one stands after its earlier one.
const REDEEMERS: [usize; 3] = [0, 0, 1];

/// The failpoints belong to the process, so one test at a time holds looks.
static POINTS_IN_USE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// One look of a redeemer, and what holds it, if anything does.
struct Look {
    pause: Option<Pause>,
    answer: tokio::task::JoinHandle<bool>,
}
impl Look {
    fn held(&self) -> bool {
        self.pause.is_some()
    }
    async fn go_on(mut self) -> bool {
        self.pause = None;
        self.answer.await.unwrap()
    }
}
/// Begin a look of `redemption`'s device, and return when it is held at `point` or has its answer.
async fn hold<P, J>(
    world: &World<P, J>,
    redemption: &Signed<Redemption>,
    point: &'static str,
) -> Look
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore,
{
    let pause = pause(point);
    let primary = world.primary.clone();
    let exchange = redemption.statement.exchange().unwrap();
    let (who, now) = (redemption.statement.device, world.now());
    // A held look blocks its thread.
    let runtime = tokio::runtime::Handle::current();
    let answer = tokio::task::spawn_blocking(move || {
        let look = tickets::reservation_ended(&primary, space(), exchange, who, now);
        runtime.block_on(look).unwrap()
    });
    let settled = async {
        while !pause.entered() && !answer.is_finished() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(20), settled)
        .await
        .expect("a look ends or is held");
    // A pause that this look never came to would stop another one.
    let pause = pause.entered().then_some(pause);
    Look { pause, answer }
}

/// A guest looks whether its reservation is over while the creator takes the last use of the link
/// for it. Before the reservation's end it is not told that it is over, wherever its look is at that
/// moment, and also when the link is revoked before the look goes on.
async fn polling_while_the_last_use_is_taken<P, J>(
    world: World<P, J>,
    point: &'static str,
    then_revoked: bool,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore,
{
    let _alone = POINTS_IN_USE.lock().await;
    let looks = async {
        let store = world.store();
        let link = ticket(&store, 70, LinkVerb::JoinGuest).await;
        assert_eq!(link.0.uses, Some(1));
        let guest = Guest::new(90).redemption(id(70), Some(90));
        link.reserve(&store, &guest).await.unwrap();
        let look = hold(&world, &guest, point).await;
        assert!(look.held());
        link.use_turn(&store, &guest, 0).await.unwrap();
        if then_revoked {
            world.revoke(id(70)).await;
        }
        assert!(!look.go_on().await, "declined while its use was taken");
        let after = hold(&world, &guest, point).await;
        assert!(!after.go_on().await, "declined after its use was taken");
    };
    world.within(looks).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn polling_across_the_last_use_is_not_a_decline() {
    polling_while_the_last_use_is_taken(World::in_memory().await, POINTS[0], false).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn polling_across_the_last_use_after_the_links_row_is_not_a_decline() {
    polling_while_the_last_use_is_taken(World::in_memory().await, POINTS[1], false).await;
}
/// The walk below holds a look across one step. This one is held across two.
#[tokio::test(flavor = "multi_thread")]
async fn polling_across_the_last_use_and_the_links_revocation_is_not_a_decline() {
    for point in POINTS {
        polling_while_the_last_use_is_taken(World::in_memory().await, point, true).await;
    }
}

/// The same orders where every read takes a connection of its own: across the last use, and across the
/// last use and the link's revocation.
#[tokio::test(flavor = "multi_thread")]
async fn polling_across_the_last_use_is_not_a_decline_on_postgresql() {
    let mut cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL is required");
    let tls = pg_tls::TlsPools::configure(&mut cluster).await;
    for point in POINTS {
        for then_revoked in [false, true] {
            let database = cluster.create_database().await;
            let pool = || tls.pool(cluster.config(&database), 4);
            let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool()).await;
            let primary = primary.unwrap();
            let journal = rtk_store_pg::PostgresJournalStore::from_pool(pool(), &primary).await;
            let world = World::open(primary, journal.unwrap(), 1).await;
            polling_while_the_last_use_is_taken(world, point, then_revoked).await;
        }
    }
}

/// What can happen next. The number is a place in [`REDEEMERS`].
#[derive(Clone, Copy, Debug)]
enum Step {
    Redeem(usize),
    Use(usize),
    /// The creator asks for the use while it lacks the right to invite.
    UseWithoutRight(usize),
    /// The creator lets the redeemer go, and nobody decided against it.
    LetGo(usize),
    Bar(usize),
    /// Copies of what the creator said about this redemption's reservation before the present one.
    LateUse(usize),
    LateLetGo(usize),
    HalfDay,
    Revoke,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Reserved until so many half days after the start.
    Reserved(u8),
    Consumed,
    NotFound,
    NotAdmitted,
    Done,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    /// The broker has no record of it.
    Unknown,
    Reserved(u8),
    Consumed,
    Over,
}

/// What the table says about one link.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Situation {
    enrolls: bool,
    uses: usize,
    held: [Use; REDEEMERS.len()],
    /// The number of each redemption's present reservation. Only an enrollment has a second one.
    turn: [u64; REDEEMERS.len()],
    /// By device: whether it is barred, and its latest redemption that counts.
    barred: [bool; 2],
    latest: [Option<usize>; 2],
    revoked: bool,
    /// Half days since the start.
    time: u8,
}
impl Situation {
    fn new(verb: LinkVerb, uses: u32) -> Self {
        Self {
            enrolls: verb == LinkVerb::Enroll,
            uses: uses.try_into().unwrap(),
            held: [Use::Unknown; REDEEMERS.len()],
            turn: [0; REDEEMERS.len()],
            barred: [false; 2],
            latest: [None; 2],
            revoked: false,
            time: 0,
        }
    }
    /// Two situations are one if they differ only in how often something was reserved again.
    fn kind(&self) -> Self {
        let mut kind = self.clone();
        kind.turn = kind.turn.map(|turn| turn.min(1));
        kind
    }
    fn link_stands(&self) -> bool {
        !self.revoked && self.time < END
    }
    fn steps(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for (n, held) in self.held.iter().enumerate() {
            // An enrolling device makes and stores only the one redemption. With a second one this
            // walk takes twice as long as the others together.
            if self.enrolls && n == 1 {
                continue;
            }
            steps.push(Step::Redeem(n));
            // The creator hears of a redemption once the broker reserved a use for it.
            if *held != Use::Unknown {
                steps.extend([
                    Step::Use(n),
                    Step::UseWithoutRight(n),
                    Step::LetGo(n),
                    Step::Bar(n),
                ]);
            }
            if self.turn[n] > 0 {
                steps.extend([Step::LateUse(n), Step::LateLetGo(n)]);
            }
        }
        if self.time < END {
            steps.push(Step::HalfDay);
        }
        if self.link_stands() {
            steps.push(Step::Revoke);
        }
        steps
    }
    /// Every reservation that is `over` ends. A consumed use stays consumed.
    fn end(&mut self, over: impl Fn(usize, u8) -> bool) {
        for (n, held) in self.held.iter_mut().enumerate() {
            if matches!(held, Use::Reserved(until) if over(n, *until)) {
                *held = Use::Over;
            }
        }
    }
    fn take(&mut self, step: Step) -> Answer {
        match step {
            Step::Redeem(n) => return self.redeem(n),
            Step::Use(n) | Step::UseWithoutRight(n) => {
                if let Use::Reserved(_) = self.held[n] {
                    self.held[n] = match step {
                        Step::Use(_) => Use::Consumed,
                        _ => Use::Over,
                    };
                }
                if self.held[n] != Use::Consumed {
                    return Answer::NotAdmitted;
                }
            }
            Step::LetGo(n) => self.end(|other, _| other == n),
            Step::Bar(n) => {
                self.barred[REDEEMERS[n]] = true;
                self.end(|other, _| REDEEMERS[other] == REDEEMERS[n]);
            }
            Step::LateUse(_) => return Answer::NotAdmitted,
            Step::LateLetGo(_) => {}
            Step::HalfDay => {
                self.time += 1;
                let now = self.time;
                self.end(|_, until| until <= now);
            }
            Step::Revoke => {
                self.revoked = true;
                self.end(|_, _| true);
            }
        }
        Answer::Done
    }
    fn redeem(&mut self, n: usize) -> Answer {
        let device = REDEEMERS[n];
        match self.held[n] {
            Use::Reserved(until) => return Answer::Reserved(until),
            // An enrollment's answer outlives the link: a principal may exist by then.
            Use::Consumed if self.enrolls || self.link_stands() => return Answer::Consumed,
            Use::Consumed => return Answer::NotFound,
            Use::Over if !self.enrolls => return Answer::NotFound,
            Use::Over | Use::Unknown => {}
        }
        if !self.link_stands() || self.barred[device] || self.latest[device] > Some(n) {
            return Answer::NotFound;
        }
        self.latest[device] = Some(n);
        self.end(|other, _| REDEEMERS[other] == device);
        let taken = |held: &&Use| matches!(held, Use::Reserved(_) | Use::Consumed);
        if self.held.iter().filter(taken).count() >= self.uses {
            return Answer::NotFound;
        }
        if self.held[n] == Use::Over {
            self.turn[n] += 1;
        }
        let until = END.min(self.time + 2);
        self.held[n] = Use::Reserved(until);
        Answer::Reserved(until)
    }
}

/// A broker with one link, and what was done to it.
struct Broker {
    world: World,
    link: Ticket,
    done: Vec<Step>,
}
impl Broker {
    async fn new(verb: LinkVerb, uses: u32) -> Self {
        let world = World::in_memory().await;
        let mut spec = spec(70, LinkLevel::L1, verb);
        if uses > 1 {
            (spec.mode, spec.uses) = (Some(RetrievalMode::Repeatable), Some(uses));
        }
        spec.expiry = Some(at(END));
        let link = issue(&world.store(), spec).await;
        Self {
            world,
            link,
            done: Vec::new(),
        }
    }
    /// Take `step`, about the reservations that `turn` numbers.
    async fn take(&mut self, step: Step, made: &[Signed<Redemption>], turn: &[u64]) -> Answer {
        self.done.push(step);
        self.world.within(self.act(step, made, turn)).await
    }
    async fn act(&self, step: Step, made: &[Signed<Redemption>], turn: &[u64]) -> Answer {
        let store = self.world.store();
        let asked = match step {
            Step::Redeem(n) => {
                let held = self.link.reserve(&store, &made[n]).await;
                return match held.map(|held| held.answer) {
                    Ok(tickets::TicketAnswer::Reserved { until }) => {
                        let until = (0..=END).find(|half_days| at(*half_days) == until);
                        Answer::Reserved(until.expect("an end on a half day"))
                    }
                    Ok(tickets::TicketAnswer::Consumed { reply: None }) => Answer::Consumed,
                    Err(Outcome::NotFound) => Answer::NotFound,
                    other => panic!("{other:?} after {:?}", self.done),
                };
            }
            Step::Use(n) => self.link.use_turn(&store, &made[n], turn[n]).await,
            Step::LateUse(n) => self.link.use_turn(&store, &made[n], turn[n] - 1).await,
            Step::UseWithoutRight(n) => {
                let without = ActionFacts {
                    creator_authorized: false,
                    ..facts()
                };
                let (from, me) = ((&made[n], turn[n]), signer());
                let asked = self
                    .link
                    .consume_while(&store, from, (device(), &me), without);
                asked.await
            }
            Step::LetGo(n) | Step::Bar(n) | Step::LateLetGo(n) => {
                let mut refuse = refusal(&made[n], matches!(step, Step::Bar(_)));
                refuse.turn = turn[n] - u64::from(matches!(step, Step::LateLetGo(_)));
                let refused = store.refuse_ticket(&refuse, device()).await;
                refused
                    .map(|kept| assert!(kept))
                    .map_err(|error| error.outcome())
            }
            Step::HalfDay => {
                self.world.clock.advance(HALF_DAY);
                Ok(())
            }
            Step::Revoke => {
                self.world.revoke(id(70)).await;
                Ok(())
            }
        };
        match asked {
            Ok(()) => Answer::Done,
            Err(Outcome::NotAdmitted) => Answer::NotAdmitted,
            other => panic!("{other:?} after {:?}", self.done),
        }
    }
    /// Take `step` in the situation `before` and compare what everybody hears with the table. If the
    /// step changes something, looks are held at each point meanwhile. Counts those in `held`.
    async fn check(
        &mut self,
        step: Step,
        made: &[Signed<Redemption>],
        before: &Situation,
        held: &mut [usize; POINTS.len()],
    ) -> Situation {
        let mut after = before.clone();
        let expected = after.take(step);
        let mut looks = Vec::new();
        for (n, redemption) in made.iter().enumerate() {
            // Without a record there is nothing to read twice.
            if after == *before || before.held[n] == Use::Unknown {
                continue;
            }
            for (point, held) in POINTS.into_iter().zip(&mut *held) {
                let look = hold(&self.world, redemption, point).await;
                *held += usize::from(look.held());
                looks.push((n, point, look));
            }
        }
        let answer = self.take(step, made, &before.turn).await;
        let done = &self.done;
        assert_eq!(answer, expected, "the last of {done:?}, to {before:?}");
        for (_, _, look) in &mut looks {
            look.pause = None;
        }
        for (n, point, look) in looks {
            let right = [before, &after].map(|at| at.held[n] == Use::Over);
            let heard = look.go_on().await;
            assert!(
                right.contains(&heard),
                "redemption {n}, held at {point} during the last of {done:?}, heard {heard}"
            );
        }
        let over = after.held.map(|held| held == Use::Over);
        assert_eq!(self.ended(made).await, over, "after {done:?}");
        after
    }
    /// Whether each redemption's reservation is over, as its device hears it.
    async fn ended(&self, made: &[Signed<Redemption>]) -> Vec<bool> {
        let mut ended = Vec::new();
        for redemption in made {
            let exchange = redemption.statement.exchange().unwrap();
            let who = redemption.statement.device;
            let (primary, now) = (&self.world.primary, self.world.now());
            let look = tickets::reservation_ended(primary, space(), exchange, who, now);
            ended.push(look.await.unwrap());
        }
        ended
    }
}
fn at(half_days: u8) -> Timestamp {
    let passed = HALF_DAY.as_millis() * u64::from(half_days);
    NOW.saturating_add(DurationMs::from_millis(passed))
}

/// Try every next step in every situation the link can come to.
async fn walk(verb: LinkVerb, uses: u32) {
    let _alone = POINTS_IN_USE.lock().await;
    let guests = [90, 91].map(Guest::new);
    let made: Vec<_> = (1..)
        .zip(REDEEMERS)
        .map(|(n, device)| {
            let package = (verb == LinkVerb::JoinGuest).then_some(n);
            guests[device].nth(id(70), package, n)
        })
        .collect();
    let start = Situation::new(verb, uses);
    // Every situation the walk came to: how, and the steps nobody took from there yet.
    let mut left = BTreeMap::from([(start.kind(), (Vec::new(), start.steps()))]);
    let mut found = VecDeque::from([start.kind()]);
    let (mut steps, mut held) = (0, [0; POINTS.len()]);
    while let Some(from) = found.pop_front() {
        while !left[&from].1.is_empty() {
            let mut broker = Broker::new(verb, uses).await;
            let mut before = start.clone();
            let mut path = left[&from].0.clone();
            for step in &path {
                broker.take(*step, &made, &before.turn).await;
                before.take(*step);
            }
            // Go on with this broker for as long as it brings something new.
            while let Some(step) = left
                .get_mut(&before.kind())
                .and_then(|(_, left)| left.pop())
            {
                let after = broker.check(step, &made, &before, &mut held).await;
                steps += 1;
                if after == before {
                    continue;
                }
                path.push(step);
                if let Entry::Vacant(new) = left.entry(after.kind()) {
                    new.insert((path.clone(), after.steps()));
                    found.push_back(after.kind());
                }
                before = after;
            }
        }
    }
    println!(
        "{verb:?} with {uses} uses: {} situations, {steps} steps, looks held {held:?}",
        left.len()
    );
    assert!(held.iter().all(|held| *held > 0), "no look was held");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_order_of_a_join_by_a_link_with_one_use() {
    walk(LinkVerb::JoinGuest, 1).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn every_order_of_a_join_by_a_link_with_two_uses() {
    walk(LinkVerb::JoinGuest, 2).await;
}
#[tokio::test(flavor = "multi_thread")]
async fn every_order_of_an_enrollment() {
    walk(LinkVerb::Enroll, 1).await;
}
