//! Controls that the server acts on by their signed header: the close of a space (PRD §8.4) and a
//! raised retention floor (§8.3). A changed client writes what it likes into that header. The server,
//! the sender and the other members hold the same all the same, also after each of them started again.
//! And what is made of a message ends with it, whatever that message's own header says (§6.6, §8.8).
mod common;
#[path = "common/world.rs"]
mod world;

use common::{Member, WAIT};
use rtk_broker::wire::LogRecord;
use rtk_proto::{ControlPayload, Payload, StateChange, TextPayload};
use rtk_sdk::{BrokerClient, Compose, HistoryStatus, SpaceState, space_management::PolicyChange};
use rtk_store::PrimaryStore;
use rtk_types::{
    BurnTrigger, DurationMs, Generation, HasOutcome, MessageRef, Outcome, RetentionClass, Seq,
    SpaceId,
};
use world::World;

const CEILING: DurationMs = DurationMs::from_hours(2);
const FLOOR: DurationMs = DurationMs::from_hours(1);

struct Pair {
    world: World,
    space: SpaceId,
    bob: Member,
    b: BrokerClient,
}

impl Pair {
    async fn new(seed: u64) -> Self {
        Self::of(world::world().await, seed).await
    }
    async fn of(world: World, seed: u64) -> Self {
        let space = world::bare_space(&world).await;
        let (bob, b) = world::second_member(&world, space, seed).await;
        Self {
            world,
            space,
            bob,
            b,
        }
    }
    fn members(&self) -> [&Member; 2] {
        [&self.world.alice, &self.bob]
    }
    async fn compose(&self, payload: Payload) -> Compose {
        let info = self.world.alice.endpoint.space_info(self.space).await;
        Compose::new(self.space, info.unwrap().main_thread, payload)
    }
    async fn control(&self, name: &str, body: Vec<u8>, change: StateChange) -> Compose {
        let name = name.into();
        let payload = Payload::Control(ControlPayload::Domain { name, body });
        let mut compose = self.compose(payload).await;
        compose.state_change = Some((change, Generation(0)));
        compose
    }
    async fn sent(&self, compose: Compose) -> MessageRef {
        let alice = &self.world.alice.endpoint;
        let sent = alice.send(compose).await.unwrap();
        self.world.client.wait_accepted(sent, WAIT).await.unwrap();
        alice.sent_ref(sent).await.unwrap()
    }
    async fn says(&self, text: &str) -> MessageRef {
        self.sent(self.compose(words(text)).await).await
    }
    /// Alice sends `compose` under a header that names a ceiling, and hears what became of it.
    async fn under_a_ceiling(&self, compose: Compose) -> Result<Seq, Outcome> {
        let header = (ending(CEILING), Default::default());
        let sent = self.world.alice.endpoint.send_under(compose, header).await;
        let answer = self.world.client.wait_accepted(sent.unwrap(), WAIT).await;
        answer.map_err(|error| error.outcome())
    }
    async fn changes(&self, retention: RetentionClass) {
        self.changes_for(&self.members(), retention).await;
    }
    /// Alice changes the rules, and `present` read that.
    async fn changes_for(&self, present: &[&Member], retention: RetentionClass) {
        let alice = &self.world.alice.endpoint;
        let queued = std::sync::Mutex::new(None);
        // After a burn her device renews its keys by itself (§8.1), and no change goes out meanwhile.
        common::eventually(alice, || async {
            let base = alice.space_info(self.space).await.unwrap();
            let change = PolicyChange {
                retention: Some(retention),
                ..Default::default()
            };
            let changed = alice.change_space_policy(self.space, base.policy_generation, change);
            match changed.await {
                Ok(change) => *queued.lock().unwrap() = Some(change),
                Err(error) => assert_eq!(error.outcome(), Outcome::CasConflict),
            }
            queued.lock().unwrap().is_some()
        })
        .await;
        let (id, next) = queued.into_inner().unwrap().unwrap();
        self.world.client.wait_accepted(id, WAIT).await.unwrap();
        for member in present {
            common::eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(self.space).await.unwrap();
                info.policy_generation == next
            })
            .await;
        }
    }
    /// Every member has read what the server holds.
    async fn caught_up(&self) {
        let log = self.log().await;
        let last = log.last().unwrap().0;
        for member in self.members() {
            common::eventually(&member.endpoint, || async {
                member.endpoint.space_info(self.space).await.unwrap().cursor >= last
            })
            .await;
        }
    }
    async fn log(&self) -> Vec<(Seq, LogRecord)> {
        let primary = &self.world.primary;
        let items = primary.read_space_from(self.space, Seq(1), 200).await;
        let items = items.unwrap().into_iter();
        items
            .map(|item| (item.seq, LogRecord::decode(&item.ciphertext).unwrap()))
            .collect()
    }
    /// Where the server put a message that states `change`.
    async fn stated(&self, change: StateChange) -> Vec<Seq> {
        let log = self.log().await.into_iter();
        log.filter(|(_, record)| {
            matches!(record, LogRecord::Message(message)
                if message.header.statement.claimed_state_change == Some(change))
        })
        .map(|(seq, _)| seq)
        .collect()
    }
    /// Whether the server takes new rules for the space, which it does while the space is open.
    async fn server_is_open(&self) -> Result<(), Outcome> {
        use rtk_broker::retention_policy::{Change, Current, Read};
        let client = &self.world.client;
        let read = Read { space: self.space };
        let held: Current = client.request(&read, WAIT).await.unwrap();
        let mut policy = held.policy;
        policy.generation = policy.generation.next().unwrap();
        let change = Change {
            through: None,
            policy: rtk_broker::wire::PolicyChange {
                space: self.space,
                policy,
            },
            retention: held.retention.unwrap_or_default(),
        };
        let cap = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
        let answer = client.domain_request(cap, "retention.policy".into(), change);
        let answer = answer.await.map_err(|error| error.outcome())?;
        let taken = answer.open::<rtk_broker::wire::AuthorityAck>();
        taken.map(drop).map_err(|error| error.outcome())
    }
    /// The server and both members end and start again.
    async fn restart(&mut self) {
        self.world.client.stop().await.unwrap();
        self.b.stop().await.unwrap();
        let world = &mut self.world;
        world.broker.shutdown().await;
        let clock = world.pki.clock.clone();
        let primary = world.primary.clone();
        world.broker = world::start(&world.pki, &world._dir, primary, &world.ca, clock).await;
        world.port = world.broker.local_addr().port();
        world.alice.reopen(&world.pki).await;
        self.bob.reopen(&world.pki).await;
        world.client = world::connect(world, &world.alice);
        self.b = world::connect(world, &self.bob);
        for client in [&world.client, &self.b] {
            client.connected(WAIT).await.unwrap();
        }
    }
    async fn close(self) {
        self.b.close().await;
        world::shutdown(self.world).await;
    }
}

/// What `member` made of `message`, once it read that.
async fn standing(member: &Member, message: MessageRef) -> HistoryStatus {
    let found = async || {
        let rows = member.endpoint.history(message.space).await.unwrap();
        rows.into_iter().find(|row| row.message == message)
    };
    common::eventually(&member.endpoint, || async { found().await.is_some() }).await;
    found().await.unwrap().status
}

/// Whether the database of `member` holds `text`.
fn on_disk(member: &Member, text: &str) -> bool {
    let snapshot = member.snapshot();
    snapshot
        .windows(text.len())
        .any(|bytes| bytes == text.as_bytes())
}

/// When `member` says that `message` ends.
async fn named(member: &Member, message: MessageRef) -> Vec<BurnTrigger> {
    let trace = member.endpoint.message_trace(message).await.unwrap();
    trace.burn.triggers.triggers().to_vec()
}

/// The end of `source` under the ceiling that came after it.
async fn end(member: &Member, source: MessageRef) -> Vec<BurnTrigger> {
    let trace = member.endpoint.message_trace(source).await.unwrap();
    let at = trace.entry.at.saturating_add(CEILING);
    vec![BurnTrigger::AtTime { at }]
}

fn ending(ceiling: DurationMs) -> RetentionClass {
    RetentionClass::new(DurationMs::ZERO, Some(ceiling)).unwrap()
}

fn words(text: &str) -> Payload {
    Payload::Text(TextPayload {
        text: text.into(),
        supersedes: None,
    })
}

/// Alice's changed client names a ceiling in the close statement. The space is closed for the server,
/// for Bob and for Alice, whose client hears that the statement was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_counts_by_its_header_for_its_sender_too() {
    let mut pair = Pair::new(15_001).await;
    let body = rtk_codec::to_vec(&()).unwrap();
    let close = pair
        .control("rtk-sdk.space-close", body, StateChange::CloseSpace)
        .await;
    let heard = pair.under_a_ceiling(close).await;
    let taken = pair.stated(StateChange::CloseSpace).await;
    assert_eq!(taken.len(), 1, "the server took the statement");
    assert_eq!(heard, Ok(taken[0]));
    all_closed(&pair, taken[0]).await;
    pair.restart().await;
    all_closed(&pair, taken[0]).await;
    pair.close().await;
}

/// The same when the body beside the statement is void: that Alice's client hears, and the space is
/// closed nevertheless.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_beside_a_void_body_closes_for_its_sender_too() {
    let pair = Pair::new(15_011).await;
    let stop = (
        rtk_sdk::AndonScope::Space,
        rtk_proto::AndonControl::StopExecution,
        true,
    );
    let body = rtk_codec::to_vec(&stop).unwrap();
    let close = pair
        .control("rtk-sdk.andon/2", body, StateChange::CloseSpace)
        .await;
    let heard = pair.under_a_ceiling(close).await;
    assert_eq!(heard, Err(Outcome::HeaderMismatch));
    let taken = pair.stated(StateChange::CloseSpace).await;
    assert_eq!(taken.len(), 1, "the server took the statement");
    all_closed(&pair, taken[0]).await;
    for member in pair.members() {
        let held = member.endpoint.andons(pair.space).await.unwrap();
        assert!(held.iter().all(|(_, held)| !held.stop_execution));
    }
    pair.close().await;
}

async fn all_closed(pair: &Pair, at: Seq) {
    assert_eq!(pair.server_is_open().await, Err(Outcome::PolicyDenied));
    pair.caught_up().await;
    for member in pair.members() {
        let info = member.endpoint.space_info(pair.space).await.unwrap();
        assert_eq!(info.state, SpaceState::Closed);
        let closed = info.closed.unwrap();
        assert_eq!(
            (closed.closer, closed.seq),
            (pair.world.alice.principal, at)
        );
    }
}

/// Alice's changed client names a ceiling where it raises the floor. The server refuses that, so no
/// hold is set that no member shows, and burns go on. A raise without one counts for all three.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_raised_floor_that_names_a_ceiling_holds_nothing() {
    let mut pair = Pair::new(15_021).await;
    let raise = StateChange::RaiseRetentionFloor(FLOOR);
    let control = pair.control("rtk-sdk.space-policy", vec![0], raise).await;
    let heard = pair.under_a_ceiling(control).await;
    assert_eq!(heard, Err(Outcome::HeaderMismatch));
    let burns = async |pair: &Pair| {
        let message = pair.says("short").await;
        let request = pair.world.alice.endpoint.request_burn(message).await;
        let burned = pair.world.client.burn(request.unwrap()).await;
        burned.map(drop).map_err(|error| error.outcome())
    };
    assert_eq!(burns(&pair).await, Ok(()), "the server holds nothing back");
    assert_eq!(pair.stated(raise).await, []);
    pair.restart().await;
    assert_eq!(burns(&pair).await, Ok(()), "nor after it started again");
    pair.caught_up().await;
    for member in pair.members() {
        let info = member.endpoint.space_info(pair.space).await.unwrap();
        assert_eq!(info.state, SpaceState::Active);
        assert_eq!(info.policy_generation, Generation(1), "no rule changed");
    }

    pair.changes(RetentionClass::new(FLOOR, None).unwrap())
        .await;
    assert_eq!(pair.stated(raise).await.len(), 1);
    let message = pair.says("held").await;
    let refused = pair.world.alice.endpoint.request_burn(message).await;
    let refused = refused.unwrap_err().outcome();
    assert_eq!(refused, Outcome::BurnConflictsRetentionFloor);
    pair.close().await;
}

/// A text and a control were sent while the space kept everything, so their headers name no end. Then
/// the ceiling came, and it counts from when they were sent. What is made of them ends with them and
/// not a whole ceiling after it was made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_made_of_a_message_ends_with_it() {
    let world = world::broker_world(
        rtk_proto::PrincipalKind::Agent,
        rtk_types::KeyCustody::PrincipalHeld,
    )
    .await;
    let pair = Pair::of(world, 15_031).await;
    common::declare_summarizer(
        &pair.world.alice,
        &pair.world.client,
        pair.space,
        &pair.world.alice,
    )
    .await;
    let alice = &pair.world.alice.endpoint;
    let text = pair.says("source").await;
    let consent = alice
        .publish_derivative_consent(pair.space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let client = &pair.world.client;
    client.wait_accepted(consent, WAIT).await.unwrap();
    let consent = alice.sent_ref(consent).await.unwrap();
    pair.changes(ending(CEILING)).await;

    let member = &pair.world.alice;
    for source in [text, consent] {
        let mut derived = pair.compose(words("made of it")).await;
        derived.derived_from.insert(source);
        let derived = pair.sent(derived).await;
        assert_eq!(named(member, derived).await, end(member, source).await);
    }
    let info = alice.space_info(pair.space).await.unwrap();
    let summary = alice
        .summarize(
            pair.space,
            info.main_thread,
            vec![consent, text],
            "both".into(),
        )
        .await
        .unwrap();
    client.wait_accepted(summary, WAIT).await.unwrap();
    let summary = alice.sent_ref(summary).await.unwrap();
    let strictest = end(member, text).await;
    assert_eq!(named(member, summary).await, strictest);
    pair.close().await;
}

/// Bob made a text of a message and quoted it while he was away, and the space kept everything. The
/// ceiling came before he was back. Both end with their source, and nobody refuses them: neither Alice,
/// who holds the source, nor Carol, who holds it no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_to_be_sent_ends_with_its_source() {
    let mut pair = Pair::new(15_041).await;
    let (carol, c) = world::second_member(&pair.world, pair.space, 15_051).await;
    common::introduce(&pair.bob, &carol).await;
    let source = pair.says("source").await;
    pair.caught_up().await;
    standing(&carol, source).await;
    carol.endpoint.burn_local(source).await.unwrap();

    common::stopped(&pair.b).await;
    let mut derived = pair.compose(words("made of it")).await;
    derived.derived_from.insert(source);
    let mut quote = pair.compose(words("as you said")).await;
    let excerpt = rtk_proto::Excerpt::Text("source".into());
    quote.reply_to = Some(source);
    quote.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let mut waiting = Vec::new();
    for compose in [derived, quote] {
        waiting.push(pair.bob.endpoint.send(compose).await.unwrap());
    }
    let present = [&pair.world.alice, &carol];
    pair.changes_for(&present, ending(CEILING)).await;

    pair.b = world::connect(&pair.world, &pair.bob);
    for sent in waiting {
        pair.b.wait_accepted(sent, WAIT).await.unwrap();
        let made = pair.bob.endpoint.sent_ref(sent).await.unwrap();
        let ends = end(&pair.bob, source).await;
        assert_eq!(named(&pair.bob, made).await, ends);
        for member in present {
            assert_eq!(standing(member, made).await, HistoryStatus::Validated);
        }
    }
    c.close().await;
    pair.close().await;
}

/// A pair on a clock that the test moves.
async fn clocked(seed: u64) -> (common::OffClock, Pair) {
    let clock = common::OffClock::default();
    let pki = world::broker_pki_at(std::sync::Arc::new(clock.clone()));
    let alice = Member::enroll(&pki, 311, rtk_proto::PrincipalKind::Human).await;
    let world = world::connect_world(pki, alice).await;
    (clock, Pair::of(world, seed).await)
}

/// As before, but the first message is over when Bob is back, and one that Alice made of it is not.
/// Whatever he made of the first is not sent and is gone from his disk: also where it answers that one, and where the second
/// names it too. What he made of the second alone is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_longer_than_its_source_lives_is_not_sent() {
    let (clock, mut pair) = clocked(15_061).await;
    let first = pair.says("first").await;
    clock.advance(DurationMs::from_mins(6));
    let mut second = pair.compose(words("made of it")).await;
    second.derived_from.insert(first);
    let second = pair.sent(second).await;
    pair.caught_up().await;

    common::stopped(&pair.b).await;
    let mut waiting = Vec::new();
    for (text, sources, answers, sent) in [
        ("made of the first alone", vec![first], None, false),
        ("made of it and answers it", vec![first], Some(first), false),
        ("made of both of them", vec![first, second], None, false),
        ("made of the second alone", vec![second], None, true),
    ] {
        let mut made = pair.compose(words(text)).await;
        made.derived_from.extend(sources);
        made.reply_to = answers;
        let id = pair.bob.endpoint.send(made).await.unwrap();
        assert!(on_disk(&pair.bob, text));
        waiting.push((text, id, sent));
    }
    clock.advance(DurationMs::from_mins(6));
    let present = [&pair.world.alice];
    pair.changes_for(&present, ending(DurationMs::from_mins(10)))
        .await;

    pair.b = world::connect(&pair.world, &pair.bob);
    for (text, id, sent) in waiting {
        let heard = pair.b.wait_accepted(id, WAIT).await;
        let heard = heard.map(drop).map_err(|error| error.outcome());
        let expected = if sent {
            Ok(())
        } else {
            Err(Outcome::TargetBurned)
        };
        assert_eq!(heard, expected);
        assert_eq!(on_disk(&pair.bob, text), sent, "{text}");
    }
    pair.close().await;
}

/// Alice burns her message for everybody while Bob is away, and no ceiling is in play. What he made of
/// it is not sent and is gone from his disk, also where he had answered it, and where the rules
/// changed as well, so that he would sign it anew. What he made of another message is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_waited_is_not_sent_when_its_source_burned() {
    for (seed, changed) in [(15_101, false), (15_111, true)] {
        let mut pair = Pair::new(seed).await;
        let burned = pair.says("burned").await;
        let kept = pair.says("kept").await;
        pair.caught_up().await;
        common::stopped(&pair.b).await;
        let mut waiting = Vec::new();
        for (text, source, answers, sent) in [
            ("made of the burned one", burned, None, false),
            ("made of it and answers it", burned, Some(burned), false),
            ("made of the other one", kept, None, true),
        ] {
            let mut made = pair.compose(words(text)).await;
            made.derived_from.insert(source);
            made.reply_to = answers;
            let id = pair.bob.endpoint.send(made).await.unwrap();
            assert!(on_disk(&pair.bob, text));
            waiting.push((text, id, sent));
        }
        let request = pair.world.alice.endpoint.request_burn(burned).await;
        pair.world.client.burn(request.unwrap()).await.unwrap();
        if changed {
            pair.changes_for(&[&pair.world.alice], ending(CEILING))
                .await;
        }

        pair.b = world::connect(&pair.world, &pair.bob);
        for (text, id, sent) in waiting {
            let heard = pair.b.wait_accepted(id, WAIT).await;
            let heard = heard.map(drop).map_err(|error| error.outcome());
            let expected = if sent {
                Ok(())
            } else {
                Err(Outcome::TargetBurned)
            };
            assert_eq!(heard, expected, "{text}");
            assert_eq!(on_disk(&pair.bob, text), sent, "{text}");
        }
        pair.close().await;
    }
}

/// The rules that came keep every message for longer than the source has left. Bob hears that, and no
/// member gets a text that some of them would refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_would_end_before_the_floor_is_not_sent() {
    let (clock, mut pair) = clocked(15_091).await;
    let source = pair.says("source").await;
    pair.caught_up().await;
    common::stopped(&pair.b).await;
    let mut derived = pair.compose(words("made of it")).await;
    derived.derived_from.insert(source);
    let sent = pair.bob.endpoint.send(derived).await.unwrap();
    clock.advance(DurationMs::from_mins(8));
    let (floor, ceiling) = (DurationMs::from_mins(5), DurationMs::from_mins(10));
    let rules = RetentionClass::new(floor, Some(ceiling)).unwrap();
    pair.changes_for(&[&pair.world.alice], rules).await;

    pair.b = world::connect(&pair.world, &pair.bob);
    let refused = pair.b.wait_accepted(sent, WAIT).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::BurnConflictsRetentionFloor);
    let sender = pair.bob.principal;
    let rows = pair.world.alice.endpoint.history(pair.space).await.unwrap();
    let texts = rows.iter().filter(|row| row.kind == rtk_types::Kind::Text);
    assert_eq!(texts.filter(|row| row.sender == sender).count(), 0);
    pair.close().await;
}

/// Alice made a text of a message before the ceiling came. Carol joined between the two and never saw
/// that message. What Carol makes of the text ends with the text. Alice knows that the first message
/// ends sooner, and Bob holds the text no more: neither refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_text_answers_for_the_sources_its_sender_took_it_from() {
    let pair = Pair::new(15_071).await;
    let first = pair.says("first").await;
    pair.caught_up().await;
    let (carol, c) = world::second_member(&pair.world, pair.space, 15_081).await;
    common::introduce(&pair.bob, &carol).await;
    let mut second = pair.compose(words("made of it")).await;
    second.derived_from.insert(first);
    let second = pair.sent(second).await;
    let alice = &pair.world.alice;
    let everybody = [alice, &pair.bob, &carol];
    pair.changes_for(&everybody, ending(CEILING)).await;
    pair.bob.endpoint.burn_local(second).await.unwrap();

    let mut third = pair.compose(words("made of that")).await;
    third.derived_from.insert(second);
    let honest = carol.endpoint.send(third).await.unwrap();
    c.wait_accepted(honest, WAIT).await.unwrap();
    let honest = carol.endpoint.sent_ref(honest).await.unwrap();
    assert_eq!(named(&carol, honest).await, end(&carol, second).await);
    for member in pair.members() {
        assert_eq!(standing(member, honest).await, HistoryStatus::Validated);
    }

    c.close().await;
    pair.close().await;
}

/// Alice's text was taken before the ceiling came, so the server ends it a whole ceiling after it was
/// made. Its source is over sooner, and with it goes the text, at everybody who holds it, whether or
/// not they still held the source. A reply that quotes the source stays without the excerpt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_sent_before_the_ceiling_ends_with_its_source() {
    let (clock, pair) = clocked(15_121).await;
    let source = pair.says("the source").await;
    let other = pair.says("another").await;
    pair.caught_up().await;
    pair.bob.endpoint.burn_local(source).await.unwrap();
    clock.advance(DurationMs::from_mins(6));
    let of = async |text: &str, source| {
        let mut made = pair.compose(words(text)).await;
        made.derived_from.insert(source);
        pair.sent(made).await
    };
    let made = of("made of the source", source).await;
    let again = of("made of what was made", made).await;
    let mut quote = pair.compose(words("as was said")).await;
    let excerpt = rtk_proto::Excerpt::Text("the source".into());
    quote.reply_to = Some(source);
    quote.quote = Some(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&excerpt).unwrap(),
        excerpt,
    });
    let quote = pair.sent(quote).await;
    pair.caught_up().await;
    let ceiling = ending(DurationMs::from_mins(10));
    pair.changes(ceiling).await;
    for member in pair.members() {
        assert_ne!(standing(member, made).await, HistoryStatus::Burned);
    }

    clock.advance(DurationMs::from_mins(5));
    let kept = of("made later", quote).await;
    pair.caught_up().await;
    for member in pair.members() {
        for ended in [made, again] {
            let read = member.endpoint.body(ended).await.unwrap_err();
            assert_eq!(read.outcome(), Outcome::TargetBurned);
            assert_eq!(standing(member, ended).await, HistoryStatus::Burned);
        }
        assert!(!on_disk(member, "made of the source"));
        assert!(!on_disk(member, "made of what was made"));
        for left in [quote, kept] {
            assert_ne!(standing(member, left).await, HistoryStatus::Burned);
        }
    }
    assert_ne!(
        standing(&pair.bob, other).await,
        HistoryStatus::NotAddressed
    );
    pair.close().await;
}

/// An administrator burns a message for everybody. What was made of it goes too, and nobody has to open
/// it for that. What was made of another one stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_sent_goes_when_its_source_is_burned() {
    let pair = Pair::new(15_131).await;
    let (burned, kept) = (pair.says("burned").await, pair.says("kept").await);
    let mut made = Vec::new();
    for source in [burned, kept] {
        let mut compose = pair.compose(words("made of it")).await;
        compose.derived_from.insert(source);
        made.push(pair.sent(compose).await);
    }
    pair.caught_up().await;
    let request = pair.world.alice.endpoint.request_burn(burned).await;
    pair.world.client.burn(request.unwrap()).await.unwrap();
    for member in pair.members() {
        common::eventually(&member.endpoint, || async {
            standing(member, made[0]).await == HistoryStatus::Burned
        })
        .await;
        assert_ne!(standing(member, made[1]).await, HistoryStatus::Burned);
    }
    pair.close().await;
}

/// A header claims a higher floor over a body that no member accepts. The server cannot see that and
/// holds burns back, until an administrator's device has compared what the server keeps with what the
/// members hold. The floor is gone then, also after the server started again, and no rule changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claimed_floor_that_no_member_accepts_ends_at_the_server() {
    let mut pair = Pair::new(15_141).await;
    let message = pair.says("short").await;
    let raise = StateChange::RaiseRetentionFloor(FLOOR);
    let control = pair.control("rtk-sdk.space-policy", vec![0], raise).await;
    let claim = pair.sent(control).await;
    pair.caught_up().await;
    let burn = async |pair: &Pair| {
        let request = pair.world.alice.endpoint.request_burn(message).await;
        let burned = pair.world.client.burn(request.unwrap()).await;
        burned.map(drop).map_err(|error| error.outcome())
    };
    let held = Err(Outcome::BurnConflictsRetentionFloor);
    assert_eq!(burn(&pair).await, held);
    for member in pair.members() {
        assert!(matches!(
            standing(member, claim).await,
            HistoryStatus::Denied(_)
        ));
    }
    // Bob administers nothing, so what his device says changes nothing.
    let bob = &pair.bob.endpoint;
    assert_eq!(bob.publish_finished_changes(&pair.b).await.unwrap(), 0);
    assert_eq!(burn(&pair).await, held);

    let alice = &pair.world.alice.endpoint;
    common::eventually(alice, || async {
        let left = alice.publish_finished_changes(&pair.world.client).await;
        left.unwrap() == 0 && burn(&pair).await.is_ok()
    })
    .await;
    pair.restart().await;
    let later = pair.says("later").await;
    let request = pair.world.alice.endpoint.request_burn(later).await;
    pair.world.client.burn(request.unwrap()).await.unwrap();
    for member in pair.members() {
        let info = member.endpoint.space_info(pair.space).await.unwrap();
        assert_eq!(info.policy_generation, Generation(1), "no rule changed");
    }
    pair.close().await;
}
