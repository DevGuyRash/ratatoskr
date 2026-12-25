//! A server is stopped, as for an update, while it stores somebody's message or commit, and
//! starts again (PRD §10.1, §19). The client every shipped daemon runs then has it once, and so has
//! everybody else. The tests set a failpoint, which counts for the whole process, so they run one at
//! a time in a binary of their own.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

use common::{Backend, Db, Env, SqlParam, Start};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::failpoints::{self, Action};
use rtk_sdk::{BrokerClient, OutboxId, SpaceKind};
use rtk_types::SpaceId;

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Reached when the storage has a group of changes on disk and has not said so yet.
const STORED: &str = "sqlite.after_group_commit";

/// Holds the program at `point` for `millis`, until this is dropped.
struct Held(&'static str);

impl Held {
    fn at(point: &'static str, millis: u64) -> Self {
        failpoints::set(point, Action::Sleep(millis));
        Self(point)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        failpoints::remove(self.0);
    }
}

struct Seat {
    member: sdk::Member,
    client: BrokerClient,
}

/// Alice, Bob and Carol in a group of Alice's, at one server.
struct World {
    env: Env,
    pki: sdk::Pki,
    broker: Option<common::TestBroker>,
    address: std::net::SocketAddr,
    people: Vec<Seat>,
    space: SpaceId,
}

impl World {
    async fn new() -> Self {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let mut pki = sdk::system_pki();
        // The endpoints pin the key that the broker derives from its seed.
        let mut signing = zeroize::Zeroizing::new([0; 32]);
        rtk_crypto::hkdf_sha256(
            b"ratatoskr.broker.keys/1",
            &env.seed,
            b"ratatoskr.broker.signing",
            &mut *signing,
        )
        .unwrap();
        pki.broker = SigningKey::generate(&mut SeededRng::from_seed(*signing), KeyClass::Broker);
        let broker = env.start(trusting(&pki)).await;
        let address = broker.addr;
        let mut people: Vec<Seat> = Vec::new();
        for seed in 9201..9204 {
            let member = sdk::Member::enroll_org_managed(&pki, seed).await;
            for other in &people {
                sdk::introduce(&other.member, &member).await;
            }
            let connector = rtk_sdk::WssConnector::new(
                sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
                rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
                rtk_net::Limits {
                    request_bytes: rtk_proto::MAX_FRAME_LEN,
                    response_bytes: rtk_proto::MAX_FRAME_LEN,
                    ..Default::default()
                },
            );
            let client = BrokerClient::start_bootstrap(member.endpoint.clone(), connector);
            client.connected(sdk::WAIT).await.unwrap();
            people.push(Seat { member, client });
        }
        let alice = &people[0];
        let template = pki.template(rtk_policy::SpaceTemplate::Team);
        let made = alice
            .member
            .endpoint
            .create_space(template, SpaceKind::Group);
        let space = made.await.unwrap();
        let endpoint = &alice.member.endpoint;
        endpoint.publish_space(&alice.client, space).await.unwrap();
        alice.client.flush();
        for other in &people[1..] {
            joins(alice, other, space).await;
        }
        let world = World {
            env,
            pki,
            broker: Some(broker),
            address,
            people,
            space,
        };
        for person in 0..3 {
            world.says(person, &format!("{person} is here")).await;
        }
        world
    }

    async fn send(&self, person: usize, text: &str) -> OutboxId {
        let endpoint = &self.people[person].member.endpoint;
        let thread = endpoint.space_info(self.space).await.unwrap().main_thread;
        let id = endpoint.send_text(self.space, thread, text.into()).await;
        id.unwrap()
    }

    async fn says(&self, person: usize, text: &str) {
        let id = self.send(person, text).await;
        let client = &self.people[person].client;
        client.wait_accepted(id, sdk::WAIT).await.unwrap();
    }

    async fn held(&self) -> i64 {
        self.env
            .query_count(
                Db::Primary,
                "SELECT count(*) FROM space_log WHERE space_id = $1",
                &[SqlParam::Bytes(self.space.as_bytes().to_vec())],
            )
            .await
    }

    /// The server is told to stop when what `act` sends is on its disk and nothing says so yet, and
    /// is started again.
    async fn stopped_in_the_gap(&mut self, act: impl AsyncFnOnce(&Self) -> OutboxId) -> OutboxId {
        let before = self.held().await;
        let gap = Held::at(STORED, 1_500);
        let id = act(self).await;
        let deadline = tokio::time::Instant::now() + sdk::WAIT;
        while self.held().await == before {
            assert!(tokio::time::Instant::now() < deadline, "nothing was stored");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        self.broker.take().unwrap().stop().await;
        drop(gap);
        assert_eq!(self.held().await, before + 1);
        let again = Start {
            listen: Some(self.address),
            ..trusting(&self.pki)
        };
        self.broker = Some(self.env.start(again).await);
        id
    }

    /// `people` hold these texts and no others, in this order.
    async fn all_have(&self, people: &[usize], expected: &[&str]) {
        for person in people {
            let endpoint = &self.people[*person].member.endpoint;
            let found = sdk::eventually(endpoint, async || self.texts(*person).await == expected);
            if tokio::time::timeout(sdk::WAIT, found).await.is_err() {
                panic!("{person} has {:?}", self.texts(*person).await);
            }
        }
    }

    async fn texts(&self, person: usize) -> Vec<String> {
        let endpoint = &self.people[person].member.endpoint;
        let mut texts = Vec::new();
        for entry in endpoint.history(self.space).await.unwrap() {
            if entry.kind == rtk_types::Kind::Text
                && let Ok(body) = endpoint.body(entry.message).await
                && let rtk_proto::Payload::Text(text) = body.payload
            {
                texts.push(text.text);
            }
        }
        texts
    }

    async fn close(self) {
        for person in self.people {
            person.client.close().await;
        }
        self.broker.unwrap().stop().await;
    }
}

/// `owner` admits `newcomer`, as the shipped daemons do it.
async fn joins(owner: &Seat, newcomer: &Seat, space: SpaceId) {
    let (a, b) = (&owner.member.endpoint, &newcomer.member.endpoint);
    let invitation = a.invite(space, newcomer.member.principal).await.unwrap();
    let offer = match b.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => {
            sdk::accept_from_airlock(&newcomer.member, space).await
        }
        rtk_sdk::JoinDecision::Declined => panic!("their manifest allows it"),
    };
    let people = a.prepare_introductions(&owner.client, None, space, newcomer.member.principal);
    people.await.unwrap();
    let pending = a.admit(offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    let committed = a.commit_native_change(&owner.client, pending.commit);
    committed.await.unwrap();
    let welcome = a.welcome(pending).await.unwrap();
    b.accept_welcome(welcome).await.unwrap();
    newcomer.client.flush();
    owner.client.flush();
    // They are in once they hold the key the committer sends right after the commit.
    sdk::eventually(b, || async { b.create_space_locator(space).await.is_ok() }).await;
}

fn trusting(pki: &sdk::Pki) -> Start {
    let anchor = rtk_broker::TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    };
    Start {
        trust: Some(vec![anchor]),
        ..Start::default()
    }
}

/// Everybody has the message once, the sender's next one follows it, and the others go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_stored_while_the_server_stops_is_there_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new().await;
    let id = world
        .stopped_in_the_gap(async |world| world.send(1, "stored, not answered").await)
        .await;
    let sender = &world.people[1].client;
    sender.wait_accepted(id, sdk::WAIT).await.unwrap();
    world.says(1, "the next one").await;
    world.says(0, "and another's").await;
    let expected = [
        "0 is here",
        "1 is here",
        "2 is here",
        "stored, not answered",
        "the next one",
        "and another's",
    ];
    world.all_have(&[0, 1, 2], &expected).await;
    world.close().await;
}

/// Alice's removal of Carol takes effect once. She and Bob are in the same epoch, and both write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_stored_while_the_server_stops_is_made_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new().await;
    let id = world
        .stopped_in_the_gap(async |world| {
            let (alice, carol) = (&world.people[0].member, &world.people[2].member);
            let removal = alice
                .endpoint
                .remove_device(world.space, carol.device)
                .await;
            removal.unwrap()
        })
        .await;
    let alice = &world.people[0].client;
    alice.wait_accepted(id, sdk::WAIT).await.unwrap();
    world.says(0, "without her").await;
    world.says(1, "yes").await;
    let expected = ["0 is here", "1 is here", "2 is here", "without her", "yes"];
    world.all_have(&[0, 1], &expected).await;
    let mut states = Vec::new();
    for person in 0..2 {
        let endpoint = &world.people[person].member.endpoint;
        let info = endpoint.space_info(world.space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        states.push((info.epoch, info.devices));
    }
    assert_eq!(states[0], states[1]);
    world.close().await;
}
