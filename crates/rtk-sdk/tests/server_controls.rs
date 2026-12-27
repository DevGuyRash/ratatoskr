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
use rtk_sdk::{BrokerClient, Compose, SpaceState, space_management::PolicyChange};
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
        let world = world::world().await;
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
        let header = (
            RetentionClass::new(DurationMs::ZERO, Some(CEILING)).unwrap(),
            Default::default(),
        );
        let sent = self.world.alice.endpoint.send_under(compose, header).await;
        let answer = self.world.client.wait_accepted(sent.unwrap(), WAIT).await;
        answer.map_err(|error| error.outcome())
    }
    async fn changes(&self, retention: RetentionClass) {
        let alice = &self.world.alice.endpoint;
        let base = alice.space_info(self.space).await.unwrap();
        let change = PolicyChange {
            retention: Some(retention),
            ..Default::default()
        };
        let changed = alice.change_space_policy(self.space, base.policy_generation, change);
        let (id, next) = changed.await.unwrap();
        self.world.client.wait_accepted(id, WAIT).await.unwrap();
        for member in self.members() {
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
    let pair = Pair::new(15_031).await;
    let alice = &pair.world.alice.endpoint;
    let text = pair.says("source").await;
    let consent = alice
        .publish_derivative_consent(pair.space, rtk_proto::DerivativeValue::WithinSpace)
        .await
        .unwrap();
    let client = &pair.world.client;
    client.wait_accepted(consent, WAIT).await.unwrap();
    let consent = alice.sent_ref(consent).await.unwrap();
    pair.changes(RetentionClass::new(DurationMs::ZERO, Some(CEILING)).unwrap())
        .await;

    let end = async |source: MessageRef| {
        let trace = alice.message_trace(source).await.unwrap();
        let at = trace.entry.at.saturating_add(CEILING);
        vec![BurnTrigger::AtTime { at }]
    };
    let named = async |made: MessageRef| {
        let trace = alice.message_trace(made).await.unwrap();
        trace.burn.triggers.triggers().to_vec()
    };
    for source in [text, consent] {
        let mut derived = pair.compose(words("made of it")).await;
        derived.derived_from.insert(source);
        let derived = pair.sent(derived).await;
        assert_eq!(named(derived).await, end(source).await);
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
    assert_eq!(named(summary).await, end(text).await, "the strictest");
    pair.close().await;
}
