//! A server, or its database, is stopped, as for an update, while it stores somebody's message or
//! commit, and starts again (PRD §10.1, §19). The client every shipped daemon runs then has it once, and so has
//! everybody else. The tests set a failpoint, which counts for the whole process, so they run one at
//! a time in a binary of their own.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

#[path = "../../rtk-sdk/tests/common/report_probe.rs"]
mod report_probe;

use common::{Backend, Db, Env, SqlParam, Start};
use report_probe::{Probe, Watch};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::failpoints::{self, Action};
use rtk_proto::{Audience, Issuer, Payload, ReceiptKind, ResultStatus};
use rtk_sdk::{BrokerClient, OutboxId, SpaceKind};
use rtk_types::{
    DurationMs, Generation, HasOutcome, Kind, MessageRef, Outcome, RequestId, SpaceId, WakeLevel,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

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
        Self::with_clocks(env, sdk::system_pki(), None).await
    }

    async fn with_clocks(
        env: Env,
        mut pki: sdk::Pki,
        clock: Option<Arc<rtk_env::ManualClock>>,
    ) -> Self {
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
        let mut start = trusting(&pki);
        if let Some(clock) = clock {
            start.clock = Some(clock);
            start.limits.session_ttl_ms = 30_000;
        }
        let broker = env.start(start).await;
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

    async fn alice_epoch(&self) -> u64 {
        self.people[0]
            .member
            .endpoint
            .space_info(self.space)
            .await
            .unwrap()
            .epoch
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
    async fn stopped_in_the_gap<T>(
        &mut self,
        sender: usize,
        act: impl AsyncFnOnce(&Self) -> (OutboxId, T),
    ) -> (OutboxId, T) {
        let before = self.held().await;
        let gap = Held::at(STORED, 1_500);
        let (id, extra) = act(self).await;
        let deadline = tokio::time::Instant::now() + sdk::WAIT;
        while self.held().await == before {
            assert!(tokio::time::Instant::now() < deadline, "nothing was stored");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            self.people[sender]
                .member
                .endpoint
                .outbox_status(id)
                .await
                .unwrap(),
            rtk_sdk::OutboxStatus::Queued
        );
        self.broker.take().unwrap().stop().await;
        drop(gap);
        assert_eq!(self.held().await, before + 1);
        let again = Start {
            listen: Some(self.address),
            ..trusting(&self.pki)
        };
        self.broker = Some(self.env.start(again).await);
        (id, extra)
    }

    /// The server's PostgreSQL is restarted, as for an update, when what `act` sends is on its disk
    /// and it has not said so yet. It stays away long enough for the device to send that again.
    async fn database_restarted_in_the_gap<T>(&mut self, act: impl AsyncFnOnce(&Self) -> T) -> T {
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
async fn is_made_once(world: World, id: OutboxId, starting_epoch: u64) {
    let alice = &world.people[0].client;
    alice.wait_accepted(id, PATIENCE).await.unwrap();
    world.says(0, "without her").await;
    world.says(1, "yes").await;
    let expected = ["0 is here", "1 is here", "2 is here", "without her", "yes"];
    world.all_have(&[0, 1], &expected).await;
    let [a, b] = [&world.people[0].member, &world.people[1].member];
    for person in 0..2 {
        let endpoint = &world.people[person].member.endpoint;
        let info = endpoint.space_info(world.space).await.unwrap();
        assert_eq!(info.state, rtk_sdk::SpaceState::Active);
        assert_eq!(info.epoch, starting_epoch + 1);
        assert_eq!(info.devices, [a.device, b.device].into());
        assert_eq!(info.members, [a.principal, b.principal].into());
    }
    let carol = &world.people[2].member.endpoint;
    sdk::eventually(carol, || async {
        carol.space_info(world.space).await.unwrap().state == rtk_sdk::SpaceState::Removed
    })
    .await;
    let visible = world.texts(2).await;
    assert!(
        !visible
            .iter()
            .any(|text| text == "without her" || text == "yes")
    );
    let thread = carol.space_info(world.space).await.unwrap().main_thread;
    let refused = carol
        .send_text(world.space, thread, "still here?".into())
        .await
        .unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&refused),
        rtk_types::Outcome::PolicyDenied
    );
    world.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_stored_while_the_server_stops_is_there_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let sent = world.stopped_in_the_gap(1, async |world| (world.send(1, ONCE).await, ()));
    let (id, ()) = sent.await;
    is_there_once(world, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_stored_while_the_server_stops_is_made_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let epoch = world.alice_epoch().await;
    let (id, ()) = world
        .stopped_in_the_gap(0, async |world| (remove_carol(world).await, ()))
        .await;
    is_made_once(world, id, epoch).await;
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
    let epoch = world.alice_epoch().await;
    let id = world.database_restarted_in_the_gap(remove_carol).await;
    is_made_once(world, id, epoch).await;
}

struct Answers(AtomicUsize);
impl rtk_sdk::ExternalSystem for Answers {
    fn declaration(&self) -> rtk_sdk::ExternalDeclaration {
        rtk_sdk::ExternalDeclaration {
            durable_external_keys: false,
            external_lookup: false,
            external_retention: DurationMs::ZERO,
            duplicate_tolerant: false,
        }
    }
    fn target(&self) -> &str {
        "https://answers.invalid/"
    }
    async fn call(&self, _: &rtk_sdk::EffectPermit, _: &str, _: &[u8]) -> rtk_sdk::CallResult {
        self.0.fetch_add(1, Ordering::SeqCst);
        rtk_sdk::CallResult::Done(rtk_sdk::ExternalResponse {
            status: Some(200),
            body: b"for Alice".to_vec(),
        })
    }
    async fn lookup(&self, _: &rtk_sdk::EffectPermit) -> rtk_sdk::LookupAnswer {
        rtk_sdk::LookupAnswer::Unknown
    }
}

async fn say(
    member: &sdk::Member,
    client: &BrokerClient,
    space: SpaceId,
    text: &str,
) -> MessageRef {
    let endpoint = &member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let id = endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    client.wait_accepted(id, PATIENCE).await.unwrap();
    endpoint.sent_ref(id).await.unwrap()
}

async fn reads(member: &sdk::Member, message: MessageRef, expected: &str) {
    let endpoint = &member.endpoint;
    sdk::eventually(endpoint, || async {
        endpoint
            .body(message)
            .await
            .is_ok_and(|body| matches!(body.payload, Payload::Text(text) if text.text == expected))
    })
    .await;
}

async fn ask(world: &World, recipient: rtk_types::PrincipalId) -> (OutboxId, RequestId) {
    let space = world.space;
    let alice = &world.people[0].member.endpoint;
    let hour = DurationMs::from_hours(1);
    let rights = [rtk_policy::Right::new(sdk::NOTIFY_E3).unwrap()].into();
    let capability = alice
        .grant_capability(space, alice.device_key(), rights, hour)
        .await
        .unwrap();
    alice
        .request(rtk_sdk::RequestSpec {
            space,
            thread: alice.space_info(space).await.unwrap().main_thread,
            op: sdk::NOTIFY_E3.into(),
            args: Vec::new(),
            capability,
            deadline: alice.now().saturating_add(hour),
            parent: None,
            audience: Audience::Principals([recipient].into()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap()
}

fn resume(member: &sdk::Member, connector: impl rtk_sdk::Connector) -> BrokerClient {
    let client = BrokerClient::start_bootstrap(member.endpoint.clone(), connector);
    client.flush();
    client
}

struct Finished {
    executor: rtk_types::DeviceId,
    progress: [MessageRef; 2],
    result: MessageRef,
    after: MessageRef,
}

async fn execute(
    world: &World,
    mut bob: sdk::Member,
    asked: MessageRef,
    request: RequestId,
    next: MessageRef,
) -> Finished {
    let space = asked.space;
    let dial = |cut| {
        Probe::new(
            connector(&world.env, &world.pki, world.address),
            Watch::Write {
                message: asked,
                denial: false,
                cut,
            },
        )
    };
    let (connector, first_write) = dial(true);
    let first = resume(&bob, connector);
    sdk::eventually(&bob.endpoint, || async {
        first_write.seen.load(Ordering::SeqCst) == 1
    })
    .await;
    first.close().await;
    bob.reopen(&world.pki).await;
    let (connector, replay) = dial(false);
    let client = resume(&bob, connector);
    reads(&bob, next, "after the request").await;
    sdk::eventually(&bob.endpoint, || async {
        replay.accepted.load(Ordering::SeqCst)
    })
    .await;
    let snapshot = bob
        .endpoint
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.message, Some(asked));
    // Reopening compares startup state but still holds effects until feed and
    // execution evidence replay. This deployment supplies its own signed feeds.
    bob.endpoint.apply_feeds(world.pki.feeds(2)).await.unwrap();
    client.synchronize_evidence(space).await.unwrap();
    bob.endpoint.complete_resync().await.unwrap();
    let runner = rtk_sdk::EffectRunner::new(bob.endpoint.clone());
    runner
        .claim(&client, space, request, Generation(1))
        .await
        .unwrap();
    let progress = bob
        .endpoint
        .progress_for_request(space, request, "halfway".into())
        .await
        .unwrap();
    client.wait_accepted(progress, sdk::WAIT).await.unwrap();
    // Identify both reports from the worker while they are still readable.
    let mut reports = Vec::new();
    for entry in bob.endpoint.history(space).await.unwrap() {
        if entry.kind == Kind::Progress && entry.message.seq > asked.seq {
            let body = bob.endpoint.body(entry.message).await.unwrap();
            assert!(matches!(body.payload, Payload::Progress(p) if p.request == request));
            reports.push(entry.message);
        }
    }
    reports.sort_by_key(|message| message.seq);
    let reports: [MessageRef; 2] = reports.try_into().unwrap();
    assert_eq!(reports[1], bob.endpoint.sent_ref(progress).await.unwrap());
    let answers = Answers(AtomicUsize::new(0));
    let outcome = runner.run(&client, space, request, &answers).await.unwrap();
    assert_eq!(answers.0.load(Ordering::SeqCst), 1);
    let rtk_sdk::EffectOutcome::Done { result, .. } = outcome else {
        panic!("request did not complete")
    };
    let after = say(&bob, &client, space, "after the result").await;
    assert!(after.seq > result.seq);
    // Alice is still disconnected. A completed result alone does not establish
    // that catch-up must cross erased progress positions on this backend.
    for report in reports {
        assert_eq!(
            bob.endpoint.body(report).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        let params = [
            SqlParam::Bytes(space.as_bytes().to_vec()),
            SqlParam::Int(report.seq.0.try_into().unwrap()),
        ];
        sdk::eventually(&bob.endpoint, || async {
            world.env.query_count(Db::Primary,
                "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND burned AND length(ciphertext)=0",
                &params).await == 1
        }).await;
    }
    client.close().await;
    Finished {
        executor: bob.device,
        progress: reports,
        result,
        after,
    }
}

async fn check_history(
    alice: &sdk::Member,
    carol: &sdk::Member,
    asked: MessageRef,
    request: RequestId,
    finished: &Finished,
    accepted: bool,
) {
    let space = asked.space;
    let owner = &alice.endpoint;
    let held = owner
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.message, Some(asked));
    assert_eq!(
        held.result,
        Some((ResultStatus::Completed, finished.result))
    );
    assert_eq!(held.accepted, accepted);
    assert_eq!(
        held.state,
        if accepted {
            rtk_delivery::RequestState::Accepted
        } else {
            rtk_delivery::RequestState::OperationallyClosed
        }
    );
    // The renewal is the last evidence of the generation held at completion.
    let renewal = owner
        .history_entry(finished.progress[1])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        held.claim,
        Some((finished.executor, Generation(1), renewal.at))
    );
    assert_eq!(
        held.claim_expires_at,
        Some(renewal.at.saturating_add(rtk_proto::CLAIM_LEASE))
    );
    for report in finished.progress {
        sdk::eventually(owner, || async {
            owner
                .history_entry(report)
                .await
                .unwrap()
                .is_some_and(|row| row.status == rtk_sdk::HistoryStatus::Burned)
        })
        .await;
        assert_eq!(
            owner.body(report).await.unwrap_err().outcome(),
            Outcome::BurnedBeforeDelivery
        );
        assert!(owner.inbox_entry(report).await.unwrap().is_none());
        assert!(carol.endpoint.body(report).await.is_err());
    }
    let history = owner.history(space).await.unwrap();
    for kind in [Kind::Request, Kind::Result] {
        assert_eq!(
            history.iter().filter(|row| row.kind == kind).count(),
            1,
            "{kind:?}"
        );
    }
    let mut counts = (0, 0, 0);
    for entry in history {
        let message = entry.message;
        if message.seq < asked.seq {
            continue;
        }
        let Ok(body) = owner.body(message).await else {
            continue;
        };
        match body.payload {
            Payload::Request(_) => {
                assert_eq!(message, asked);
                counts.0 += 1;
            }
            Payload::Progress(_) => panic!("retired progress is still readable"),
            Payload::Control(rtk_proto::ControlPayload::OutcomeDetails { .. }) => counts.1 += 1,
            Payload::Result(result) => {
                assert_eq!(entry.status, rtk_sdk::HistoryStatus::Validated);
                assert_eq!(message, finished.result);
                assert_eq!(result.request, request);
                assert_eq!(result.status, ResultStatus::Completed);
                assert_eq!(result.output, b"for Alice");
                counts.2 += 1;
            }
            _ => continue,
        }
        let header = carol
            .endpoint
            .history_entry(message)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(header.status, rtk_sdk::HistoryStatus::NotAddressed);
        assert!(carol.endpoint.body(message).await.is_err());
    }
    assert_eq!(counts, (1, 1, 1), "readable request, details, result");
}

async fn late_reports(backend: Backend) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let Some(env) = Env::new(backend).await else {
        eprintln!("Skipped restricted request on {backend:?}: backend unavailable");
        return;
    };
    let mut world = World::new(env).await;
    let space = world.space;
    let owner = &world.people[0];
    let template = world.pki.template(rtk_policy::SpaceTemplate::Team);
    let healthy = owner
        .member
        .endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    owner
        .member
        .endpoint
        .publish_space(&owner.client, healthy)
        .await
        .unwrap();
    owner.client.flush();
    joins(owner, &world.people[2], healthy).await;
    let baseline = say(&owner.member, &owner.client, healthy, "before").await;
    reads(&world.people[2].member, baseline, "before").await;
    for seat in &world.people {
        sdk::confirm_growth(&seat.member, space).await;
        seat.member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    // No recipient can report the request while its author is still online.
    let Seat {
        member: mut carol,
        client,
    } = world.people.pop().unwrap();
    client.close().await;
    let Seat {
        member: bob,
        client,
    } = world.people.pop().unwrap();
    client.close().await;
    let recipient = bob.principal;
    let act = async |world: &World| ask(world, recipient).await;
    let (id, request) = match backend {
        Backend::Sqlite => world.stopped_in_the_gap(0, act).await,
        Backend::Postgres => world.database_restarted_in_the_gap(act).await,
    };
    let Seat {
        member: alice,
        client,
    } = world.people.pop().unwrap();
    let accepted = client.wait_accepted(id, PATIENCE).await.unwrap();
    let asked = alice.endpoint.sent_ref(id).await.unwrap();
    assert_eq!(asked.seq, accepted);
    let next = say(&alice, &client, space, "after the request").await;
    assert_eq!(next.seq.0, accepted.0 + 1);
    client.close().await;

    let issuer = Issuer::Device(bob.device);
    let finished = execute(&world, bob, asked, request, next).await;
    let after = finished.after;
    let dial = || connector(&world.env, &world.pki, world.address);
    carol.reopen(&world.pki).await;
    let c = resume(&carol, dial());
    reads(&carol, next, "after the request").await;
    reads(&carol, after, "after the result").await;

    let blocked = Arc::new(AtomicBool::new(true));
    let (connector, pages) = Probe::new(
        dial(),
        Watch::Read {
            space,
            blocked: blocked.clone(),
        },
    );
    let a = resume(&alice, connector);
    sdk::eventually(&alice.endpoint, || async {
        pages.seen.load(Ordering::SeqCst) > 0
    })
    .await;
    let other = say(&alice, &a, healthy, "while the reports wait").await;
    reads(&carol, other, "while the reports wait").await;
    let delivered = async || {
        alice
            .endpoint
            .receipts(asked)
            .await
            .unwrap()
            .iter()
            .filter(|r| r.issuer() == issuer && r.kind() == ReceiptKind::DeliveredToEndpoint)
            .count()
    };
    assert_eq!(delivered().await, 0);
    blocked.store(false, Ordering::SeqCst);
    sdk::eventually(&alice.endpoint, || async { delivered().await == 1 }).await;
    assert!(pages.seen.load(Ordering::SeqCst) >= 2);
    reads(&alice, after, "after the result").await;
    check_history(&alice, &carol, asked, request, &finished, false).await;
    let evidence = vec![rtk_delivery::AcceptanceEvidence::Message(finished.result)];
    let acceptance = alice
        .endpoint
        .accept_result(space, request, evidence)
        .await
        .unwrap();
    a.wait_accepted(acceptance, PATIENCE).await.unwrap();
    a.close().await;
    let a = resume(&alice, dial());
    let last = say(&alice, &a, space, "back again").await;
    reads(&carol, last, "back again").await;
    check_history(&alice, &carol, asked, request, &finished, true).await;
    assert_eq!(delivered().await, 1);
    a.close().await;
    c.close().await;
    world.close().await;
    eprintln!("Completed restricted request and late reports on {backend:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restricted_request_and_late_reports_on_sqlite() {
    late_reports(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restricted_request_and_late_reports_on_postgres() {
    late_reports(Backend::Postgres).await;
}

/// PRD §5. The sender's answer disappears after storage on HTTPS. Keep upgrades
/// blocked through the retry so the same cursor and outbox contracts must work there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_recovers_the_unanswered_send_once() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let _blocked = Held::block("broker.block_upgrade");
    let mut world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let (id, ()) = world
        .stopped_in_the_gap(1, async |world| (world.send(1, ONCE).await, ()))
        .await;
    is_there_once(world, id).await;
}

/// No forced reconnect. After opening upgrades, refuse new HTTPS handshakes:
/// only WSS can yield a different authenticated session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_returns_to_wss_when_upgrades_work_again() {
    returns_to_wss(false).await;
}

/// PRD §5. The only receive path is SSE. Keep the same authenticated
/// session through several ordinary deadlines and two idle intervals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_survive_quiet_periods_deliver_and_return_to_wss() {
    returns_to_wss(true).await;
}

async fn returns_to_wss(events: bool) {
    use rtk_sdk::ClientStatus;
    let _alone = ONE_AT_A_TIME.lock().await;
    let blocked = Held::block("broker.block_upgrade");
    let _poll = events.then(|| Held::block("broker.block_poll"));
    let world = World::new(Env::new(Backend::Sqlite).await.unwrap()).await;
    let mut status = world.people[0].client.status();
    let before = status.borrow().clone();
    assert!(matches!(before, ClientStatus::Connected { .. }));
    let _no_new_http = Held::block("broker.block_hello");
    let mut expected = vec!["0 is here", "1 is here", "2 is here"];
    if events {
        world.all_have(&[0, 1, 2], &expected).await;
        // No replacement handshake is possible. A disconnect should fail
        // immediately rather than leave the test waiting for the next send.
        let changed = status.wait_for(|now| now != &before);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(75), changed)
                .await
                .is_err()
        );
        world.says(1, "during the stream").await;
        expected.push("during the stream");
        world.all_have(&[0, 1, 2], &expected).await;
        assert_eq!(*status.borrow(), before);
    }
    drop(blocked);
    let _ = tokio::time::timeout(
        PATIENCE,
        status.wait_for(|now| matches!(now, ClientStatus::Connected { .. }) && now != &before),
    )
    .await
    .unwrap()
    .unwrap();
    world.says(0, "after the upgrade").await;
    expected.push("after the upgrade");
    world.all_have(&[0, 1, 2], &expected).await;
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
        // Daemon replacement drops the last handle as soon as stop returns.
        // An unretired HTTPS session would quarantine this device on restart.
        tokio::time::timeout(sdk::WAIT, client.stop())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*client.status().borrow(), rtk_sdk::ClientStatus::Closed);
        drop(client);
        world.says(0, "while away").await;
        let client = resume(&member, connector(&world.env, &world.pki, world.address));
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

/// PRD §5 and §4.4. A missing frames route cannot acknowledge session.close.
/// The device clock reaches expiry first. A premature proof would permanently
/// quarantine the device, while insisting on HTTP cleanup would strand it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wss_returns_after_broker_expiry_when_the_https_route_is_gone() {
    returns_after_expiry(true).await;
}

/// Upgrades stay blocked. The proxy restores live POSTs but never accepts
/// the plain POST that would confirm termination of the old session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn https_returns_after_broker_expiry_when_only_cleanup_is_blocked() {
    returns_after_expiry(false).await;
}

async fn returns_after_expiry(restore_wss: bool) {
    use rtk_sdk::ClientStatus;
    let _alone = ONE_AT_A_TIME.lock().await;
    let blocked = Held::block("broker.block_upgrade");
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let now = common::now();
    let broker = Arc::new(rtk_env::ManualClock::new(now));
    let device = Arc::new(rtk_env::ManualClock::new(now));
    let world = World::with_clocks(env, sdk::Pki::new(device.clone()), Some(broker.clone())).await;
    let mut expected = vec!["0 is here", "1 is here", "2 is here"];
    world.all_have(&[0, 1, 2], &expected).await;
    let mut status = world.people[0].client.status();
    let before = status.borrow_and_update().clone();
    assert!(matches!(before, ClientStatus::Connected { .. }));
    let mut outage = Some(Held::block("broker.block_frames"));
    let _cleanup = Held::block("broker.block_cleanup");
    let _hello = restore_wss.then(|| Held::block("broker.block_hello"));
    device.advance(DurationMs::from_secs(31));
    if restore_wss {
        drop(blocked);
    }

    // A queued send loses its HTTP route. Observe a retry while the old
    // session is live, without forcing the client to reconnect.
    let id = world.send(0, "queued during the outage").await;
    tokio::time::timeout(PATIENCE, async {
        let mut disconnected = 0;
        while disconnected < 3 {
            status.changed().await.unwrap();
            match &*status.borrow_and_update() {
                ClientStatus::Disconnected(_) => {
                    disconnected += 1;
                    if !restore_wss && disconnected == 1 {
                        // Two failed attempts must retain the old expiry.
                        drop(outage.take());
                    }
                }
                ClientStatus::Connecting => {}
                other => panic!("unexpected status before broker expiry: {other:?}"),
            }
        }
    })
    .await
    .unwrap();

    // Move both clocks beyond the first persisted outbox retry as well.
    device.advance(DurationMs::from_secs(10));
    broker.advance(DurationMs::from_secs(41));
    let _ = tokio::time::timeout(
        PATIENCE,
        status.wait_for(|now| matches!(now, ClientStatus::Connected { .. }) && now != &before),
    )
    .await
    .unwrap()
    .unwrap();
    world.people[0]
        .client
        .wait_accepted(id, PATIENCE)
        .await
        .unwrap();
    expected.push("queued during the outage");
    world.all_have(&[0, 1, 2], &expected).await;
    world.says(1, "back online").await;
    expected.push("back online");
    world.all_have(&[0, 1, 2], &expected).await;
    world.close().await;
}

/// The requester comes back between operational closure and the raised floor.
/// The server still holds the progress body but must deliver only its header.
async fn held_progress(backend: Backend, bundle_first: bool) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let Some(env) = Env::new(backend).await else {
        eprintln!("Skipped held progress on {backend:?}: backend unavailable");
        return;
    };
    let mut world = World::new(env).await;
    let space = world.space;
    for seat in &world.people {
        sdk::confirm_growth(&seat.member, space).await;
        seat.member
            .endpoint
            .acknowledge_membership(space, None)
            .await
            .unwrap();
    }
    let Seat {
        member: requester,
        client,
    } = world.people.pop().unwrap();
    let admin = &world.people[0];
    let worker = &world.people[1];
    let owner = &admin.member.endpoint;
    let sender = &requester.endpoint;
    let hour = DurationMs::from_hours(1);
    let capability = owner
        .grant_capability(
            space,
            sender.device_key(),
            [rtk_policy::Right::new(sdk::NOTIFY_E3).unwrap()].into(),
            hour,
        )
        .await
        .unwrap();
    let (id, request) = sender
        .request(rtk_sdk::RequestSpec {
            space,
            thread: sender.space_info(space).await.unwrap().main_thread,
            op: sdk::NOTIFY_E3.into(),
            args: Vec::new(),
            capability,
            deadline: sender.now().saturating_add(hour),
            parent: None,
            audience: Audience::Principals([worker.member.principal].into()),
            wake: WakeLevel::None,
            wake_targets: Default::default(),
        })
        .await
        .unwrap();
    client.wait_accepted(id, PATIENCE).await.unwrap();
    client.close().await;
    let bob = &worker.member.endpoint;
    sdk::eventually(bob, || async {
        bob.request_snapshot(space, request)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let runner = rtk_sdk::EffectRunner::new(bob.clone());
    runner
        .claim(&worker.client, space, request, Generation(1))
        .await
        .unwrap();
    let claim = bob
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .find(|entry| entry.kind == Kind::Progress)
        .unwrap()
        .message;
    sdk::eventually(owner, || async {
        owner.space_info(space).await.unwrap().cursor >= claim.seq
    })
    .await;
    if bundle_first {
        let before = sender.space_info(space).await.unwrap().cursor;
        let files = owner
            .export_bundle_with_options(
                space,
                before,
                rtk_proto::MAX_BUNDLE_LEN,
                rtk_proto::MAX_BUNDLE_ITEMS,
                false,
            )
            .await
            .unwrap();
        let [file] = files.as_slice() else {
            panic!("one small bundle")
        };
        let verified = rtk_proto::UnverifiedBundle::decode(file)
            .unwrap()
            .verify(&owner.device_key())
            .unwrap();
        assert!(verified.items().iter().any(|item| matches!(item,
            rtk_proto::BundleItem::Sequenced(d) if d.annotation.statement.message_ref() == claim && d.mls.is_empty())));
        let imported = sender.import_bundle(file.clone()).await.unwrap();
        assert!(
            imported
                .items
                .iter()
                .any(|item| item.outcome == Some(Outcome::DependencyMissing))
        );
        assert!(sender.space_info(space).await.unwrap().cursor < claim.seq);
        assert!(
            sender
                .request_snapshot(space, request)
                .await
                .unwrap()
                .unwrap()
                .claim
                .is_none()
        );
        assert!(sender.prepare_activation(16).await.unwrap().is_none());
    }
    let base = owner.space_info(space).await.unwrap().policy_generation;
    let (change, _) = owner
        .change_space_policy(
            space,
            base,
            rtk_sdk::space_management::PolicyChange {
                retention: rtk_types::RetentionClass::new(hour, Some(DurationMs::from_days(30))),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = admin.client.wait_accepted(change, PATIENCE).await.unwrap();
    sdk::eventually(bob, || async {
        bob.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
    let answers = Answers(AtomicUsize::new(0));
    let rtk_sdk::EffectOutcome::Done { result, .. } = runner
        .run(&worker.client, space, request, &answers)
        .await
        .unwrap()
    else {
        panic!("request did not complete")
    };
    let next = say(&worker.member, &worker.client, space, "past the held claim").await;
    let client = resume(&requester, connector(&world.env, &world.pki, world.address));
    reads(&requester, next, "past the held claim").await;
    let snapshot = sender
        .request_snapshot(space, request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snapshot.result, Some((ResultStatus::Completed, result)));
    assert_eq!(
        snapshot.claim.map(|(who, generation, _)| (who, generation)),
        Some((worker.member.device, Generation(1)))
    );
    assert_eq!(
        sender.history_entry(claim).await.unwrap().unwrap().status,
        rtk_sdk::HistoryStatus::Withheld
    );
    assert!(sender.body(claim).await.is_err());
    assert!(sender.message_tombstones(claim).await.unwrap().is_empty());
    assert_eq!(world.env.query_count(Db::Primary,
        "SELECT count(*) FROM space_log WHERE space_id=$1 AND seq=$2 AND NOT burned AND length(ciphertext)>0",
        &[SqlParam::Bytes(space.as_bytes().to_vec()), SqlParam::Int(claim.seq.0.try_into().unwrap())]).await, 1);
    client.close().await;
    world.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_progress_on_sqlite() {
    held_progress(Backend::Sqlite, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_progress_on_postgres() {
    held_progress(Backend::Postgres, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_progress_after_a_bundle_on_sqlite() {
    held_progress(Backend::Sqlite, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_progress_after_a_bundle_on_postgres() {
    held_progress(Backend::Postgres, true).await;
}

/// A real broker has burned the target. The reader gets the signed feed
/// over WSS while the corresponding ordered notice is still missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_burn_feed_waits_one_day_for_the_log() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(common::now()));
    let mut world =
        World::with_clocks(env, sdk::Pki::new(clock.clone()), Some(clock.clone())).await;
    let space = world.space;
    let Seat { member, client } = world.people.pop().unwrap();
    let owner = &world.people[0];
    let target = say(&owner.member, &owner.client, space, "one day").await;
    reads(&member, target, "one day").await;
    client.close().await;
    let (mut probe, observed) = Probe::new(
        connector(&world.env, &world.pki, world.address),
        Watch::Read {
            space,
            blocked: Arc::new(AtomicBool::new(false)),
        },
    );
    probe.hold_burn = Some(target);
    let reader = resume(&member, probe);
    reader.connected(sdk::WAIT).await.unwrap();
    let endpoint = &member.endpoint;
    let cursor = endpoint.space_info(space).await.unwrap().cursor;
    clock.advance(DurationMs::from_secs(1));
    let signed = owner.member.endpoint.request_burn(target).await.unwrap();
    owner.client.burn(signed).await.unwrap();
    reader.synchronize_burns().await.unwrap();
    sdk::eventually(endpoint, || async {
        observed.seen.load(Ordering::SeqCst) > 0
    })
    .await;
    reader.close().await;
    assert_eq!(
        endpoint.body(target).await.unwrap_err().outcome(),
        Outcome::NotVisible
    );
    clock.advance(DurationMs::from_millis(86_399_999));
    endpoint.settle_due_burns().await.unwrap();
    assert_eq!(
        endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    clock.advance(DurationMs::from_millis(1));
    endpoint.settle_due_burns().await.unwrap();
    assert_ne!(
        endpoint.erasure(target).await.unwrap(),
        rtk_sdk::Erasure::Held
    );
    assert_eq!(endpoint.space_info(space).await.unwrap().cursor, cursor);
    world.close().await;
}
