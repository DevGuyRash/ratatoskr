//! A server, or its database, is stopped, as for an update, while it stores somebody's message or
//! commit, and starts again (PRD §10.1, §19). The client every shipped daemon runs then has it once, and so has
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
    fn block(point: &'static str) -> Self {
        failpoints::set(point, Action::Error);
        Self(point)
    }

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

/// The pauses between tries grow, so the one that gets the answer may be some way off.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(90);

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

fn connector(env: &Env, pki: &sdk::Pki, address: std::net::SocketAddr) -> rtk_sdk::WssConnector {
    rtk_sdk::WssConnector::new(
        sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
        rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
}

impl World {
    async fn new(env: Env) -> Self {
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
            let connector = connector(&env, &pki, address);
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

    /// The server's PostgreSQL is restarted, as for an update, when what `act` sends is on its disk
    /// and it has not said so yet. It stays away long enough for the device to send that again.
    async fn database_restarted_in_the_gap(
        &mut self,
        act: impl AsyncFnOnce(&Self) -> OutboxId,
    ) -> OutboxId {
        let before = self.held().await;
        let pg = self.env.pg.as_ref().unwrap();
        let database = pg.cluster.connect(&pg.primary).await;
        // What stores the message waits here before its commit, so that nothing else is held up.
        let gate = "CREATE FUNCTION gate() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_advisory_xact_lock_shared(1); RETURN NULL; END $$; \
             CREATE TRIGGER gate AFTER INSERT ON space_log EXECUTE FUNCTION gate(); \
             SELECT pg_advisory_lock(1)";
        database.batch_execute(gate).await.unwrap();
        let id = act(self).await;
        let gated =
            "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND NOT granted)";
        comes_true(&database, gated).await;
        // A commit that waits for a standby is on the disk, and nobody has heard of it.
        for change in [
            "ALTER SYSTEM SET synchronous_standby_names = 'nobody'",
            "SELECT pg_reload_conf()",
        ] {
            database.batch_execute(change).await.unwrap();
        }
        let expected = "SELECT current_setting('synchronous_standby_names') = 'nobody'";
        comes_true(&database, expected).await;
        // The other connection has the signal too, and reads the change before its next statement.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let open = "SELECT pg_advisory_unlock(1)";
        database.batch_execute(open).await.unwrap();
        let committed = "SELECT EXISTS (SELECT FROM pg_stat_activity a JOIN pg_locks l USING (pid) \
             WHERE a.wait_event = 'SyncRep' AND l.relation = 'space_log'::regclass)";
        comes_true(&database, committed).await;
        let reset = "ALTER SYSTEM RESET synchronous_standby_names";
        database.batch_execute(reset).await.unwrap();
        let cluster = &mut self.env.pg.as_mut().unwrap().cluster;
        cluster.stop("primary").await;
        // The first repeat comes within five seconds.
        tokio::time::sleep(std::time::Duration::from_secs(8)).await;
        cluster.restart("primary").await;
        assert_eq!(self.held().await, before + 1);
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

async fn comes_true(database: &tokio_postgres::Client, question: &str) {
    let deadline = tokio::time::Instant::now() + sdk::WAIT;
    while !database
        .query_one(question, &[])
        .await
        .unwrap()
        .get::<_, bool>(0)
    {
        assert!(tokio::time::Instant::now() < deadline, "never: {question}");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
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

const ONCE: &str = "stored, not answered";

/// Everybody has the message once, the sender's next one follows it, and the others go on.
async fn is_there_once(world: World, id: OutboxId) {
    let sender = &world.people[1].client;
    sender.wait_accepted(id, PATIENCE).await.unwrap();
    world.says(1, "the next one").await;
    world.says(0, "and another's").await;
    let expected = [
        "0 is here",
        "1 is here",
        "2 is here",
        ONCE,
        "the next one",
        "and another's",
    ];
    world.all_have(&[0, 1, 2], &expected).await;
    world.close().await;
}

async fn remove_carol(world: &World) -> OutboxId {
    let (alice, carol) = (&world.people[0].member, &world.people[2].member);
    let removal = alice.endpoint.remove_device(world.space, carol.device);
    removal.await.unwrap()
}

/// Carol's removal took effect once. Alice and Bob are in the same epoch, and both write.
async fn is_made_once(world: World, id: OutboxId) {
    let alice = &world.people[0].client;
    alice.wait_accepted(id, PATIENCE).await.unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_stored_while_the_server_stops_is_there_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let sent = world.stopped_in_the_gap(async |world| world.send(1, ONCE).await);
    let id = sent.await;
    is_there_once(world, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_stored_while_the_server_stops_is_made_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let id = world.stopped_in_the_gap(remove_carol).await;
    is_made_once(world, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_stored_while_the_database_restarts_is_there_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let mut world = World::new(env).await;
    let sent = world.database_restarted_in_the_gap(async |world| world.send(1, ONCE).await);
    let id = sent.await;
    is_there_once(world, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_stored_while_the_database_restarts_is_made_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let Some(env) = Env::new(Backend::Postgres).await else {
        return;
    };
    let mut world = World::new(env).await;
    let id = world.database_restarted_in_the_gap(remove_carol).await;
    is_made_once(world, id).await;
}

/// PRD §5. The sender's answer disappears after storage on HTTPS. Keep upgrades
/// blocked through the retry so the same cursor and outbox contracts must work there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_recovers_the_unanswered_send_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let _blocked = Held::block("broker.block_upgrade");
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let id = world
        .stopped_in_the_gap(async |world| world.send(1, ONCE).await)
        .await;
    is_there_once(world, id).await;
}

/// No forced reconnect. After opening upgrades, refuse new HTTPS handshakes:
/// only WSS can yield a different authenticated session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_returns_to_wss_when_upgrades_work_again() {
    use rtk_sdk::ClientStatus;
    let _alone = ONE_AT_A_TIME.lock().await;
    let blocked = Held::block("broker.block_upgrade");
    let world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let mut status = world.people[0].client.status();
    let before = status.borrow().clone();
    assert!(matches!(before, ClientStatus::Connected { .. }));
    let _no_new_http = Held::block("broker.block_hello");
    drop(blocked);
    let _ = tokio::time::timeout(
        PATIENCE,
        status.wait_for(|now| matches!(now, ClientStatus::Connected { .. }) && now != &before),
    )
    .await
    .unwrap()
    .unwrap();
    world.says(0, "after the upgrade").await;
    world
        .all_have(
            &[0, 1, 2],
            &["0 is here", "1 is here", "2 is here", "after the upgrade"],
        )
        .await;
    world.close().await;
}

/// The last member joined after the other two, so it has no subsequent roster
/// change to acknowledge before dispatch (§6.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_reaches_the_agent_over_each_binding() {
    use rtk_proto::{Payload, TextPayload};
    use rtk_types::WakeLevel;
    let _alone = ONE_AT_A_TIME.lock().await;
    for blocked in [
        None,
        Some("broker.block_upgrade"),
        Some("broker.block_poll"),
    ] {
        let _upgrade = blocked.map(|_| Held::block("broker.block_upgrade"));
        let _poll =
            (blocked == Some("broker.block_poll")).then(|| Held::block("broker.block_poll"));
        let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
        let initial = ["0 is here", "1 is here", "2 is here"];
        world.all_have(&[2], &initial).await;
        let Seat { member, client } = world.people.pop().unwrap();
        client.close().await;
        world.says(0, "while away").await;
        let client = BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            connector(&world.env, &world.pki, world.address),
        );
        client.connected(sdk::WAIT).await.unwrap();
        world.people.push(Seat { member, client });
        world
            .all_have(&[2], &["0 is here", "1 is here", "2 is here", "while away"])
            .await;
        let alice = &world.people[0];
        let carol = &world.people[2].member;
        let endpoint = &alice.member.endpoint;
        let thread = endpoint.space_info(world.space).await.unwrap().main_thread;
        let mut message = rtk_sdk::Compose::new(
            world.space,
            thread,
            Payload::Text(TextPayload {
                text: "your turn".into(),
                supersedes: None,
            }),
        );
        message.wake = WakeLevel::Normal;
        message.wake_targets.insert(carol.principal);
        let id = endpoint.send(message).await.unwrap();
        let seq = alice.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        let dispatch = tokio::time::timeout(sdk::WAIT, async {
            loop {
                if let Some(dispatch) = carol.endpoint.next_dispatch().await.unwrap() {
                    return dispatch;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(dispatch.sender, alice.member.principal);
        assert_eq!(dispatch.message.seq, seq);
        assert_eq!(dispatch.level, WakeLevel::Normal);
        world.close().await;
    }
}
