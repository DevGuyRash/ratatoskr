//! PRD §15.3 W7 and §19. Three networked broker processes, real synchronous
//! PostgreSQL promotion and a fourth, deliberately duplicated sequencer identity.
//! The cluster is local. This is not a power-loss or multi-site certification.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/duplicate_lease.rs"]
mod duplicate_lease;
mod support;

use common::*;
use futures::{StreamExt, stream};
use rtk_proto::{SendAccepted, SendMessage, StateChange};
use rtk_store::{PrimaryStore, SeqClaim};
use rtk_types::{EffectClass, Generation, Outcome, SpaceId};
use rtk_types::{RequestId, Timestamp};
use std::{collections::BTreeMap, io::Write as _, net::SocketAddr, time::Duration};
use support::{Process as Server, measure};
use tokio::time::{Instant, sleep_until};

const LEASE_MS: u64 = 10_000;
const NODES: [&str; 3] = ["primary", "s1", "s2"];

async fn environment() -> Env {
    let mut env = Env::new(Backend::Sqlite).await.unwrap();
    let cert = env.ca.issue_localhost();
    let mut cluster = rtk_testkit::PgCluster::start_replicated().await.unwrap();
    // The CI cluster trades durability for setup speed. Enable and verify
    // persistence on every node before creating any workload databases.
    for name in NODES.into_iter().rev() {
        cluster.stop(name).await;
        let dir = cluster.node(name).data_dir();
        std::fs::write(dir.join("server.crt"), cert.cert_pem()).unwrap();
        private_file(&dir.join("server.key"), cert.key_pem().as_bytes());
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("postgresql.conf"))
            .unwrap()
            .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\nmax_connections=200\n")
            .unwrap();
    }
    for name in NODES {
        support::start_durable_node(&mut cluster, name).await;
    }
    let admin = cluster.connect("postgres").await;
    tokio::time::timeout(WAIT,async {
        loop {
            let row = admin.query_one("SELECT count(*) FROM pg_stat_replication WHERE state = 'streaming' AND sync_state = 'quorum'",&[]).await.unwrap();
            if row.get::<_,i64>(0)==2 { break; }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }).await.expect("two synchronous replicas");
    admin.batch_execute("CHECKPOINT").await.unwrap();
    env.pg = Some(PgEnv {
        primary: cluster.create_database().await,
        authority: cluster.create_database().await,
        evidence: cluster.create_database().await,
        leases: cluster.create_database().await,
        cluster,
        root: env.ca.cert_der().to_vec(),
    });
    env.backend = Backend::Postgres;
    env
}

async fn node(env: &Env, name: &str, duplicate: bool) -> (Server, SocketAddr) {
    let state = env.path(name);
    let pg = env.pg.as_ref().unwrap();
    let extra = format!(
        "idle_timeout_ms = 1800000\n[rate]\norg_multiplier = 1000\n[lease]\ncoordinator = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\nttl_ms = {LEASE_MS}\n",
        pg.conninfo(&pg.leases)
    );
    let config = write_config(env, &state, &extra);
    if duplicate {
        std::fs::copy(env.path("second/broker.seed"), state.join("broker.seed")).unwrap();
    }
    let (server, address, mode) = Server::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    (server, address)
}

struct Lane {
    address: SocketAddr,
    client: Client,
    space: SpaceId,
    last: u64,
    generation: Generation,
    interrupted: Option<(SendMessage, Option<SendAccepted>)>,
}

impl Lane {
    async fn provision(env: &Env, address: SocketAddr) -> Self {
        let mut client = Client::connect(address, &env.ca, &env.org.identity()).await;
        let space = create_space(&mut client).await;
        let members = (0..10).map(|_| env.org.identity()).collect::<Vec<_>>();
        let last = add_members(&mut client, space, 0, &members.iter().collect::<Vec<_>>()).await;
        Self {
            address,
            client,
            space,
            last,
            generation: Generation(0),
            interrupted: None,
        }
    }

    fn record(&mut self, accepted: &SendAccepted) {
        let statement = &accepted.annotation.statement;
        assert_eq!(statement.space, self.space);
        assert_eq!(statement.seq.0, self.last + 1);
        assert!(statement.generation >= self.generation);
        self.last += 1;
        self.generation = statement.generation;
    }

    async fn submit(&mut self, request: &SendMessage) -> Result<SendAccepted, Outcome> {
        let reply = self
            .client
            .try_call(request)
            .await
            .ok_or(Outcome::TargetUnavailable)?;
        open_or_refusal(&reply)
    }

    async fn reconnect(&mut self, ca: &rtk_testkit::TestCa) -> Result<(), (Outcome, String)> {
        let next =
            Client::establish_with(self.address, ca, &self.client.id, Binding::Exporter, None)
                .await?;
        std::mem::replace(&mut self.client, next).abort();
        Ok(())
    }

    // Retry the identical signed message. A new ID would conceal an ambiguous
    // commit instead of testing recovery of the original submission.
    async fn recover(&mut self, request: &SendMessage, ca: &rtk_testkit::TestCa) -> SendAccepted {
        let started = Instant::now();
        loop {
            let result = match self.client.try_call(request).await {
                Some(reply) => open_or_refusal(&reply).map_err(|outcome| {
                    let detail = outcome.to_string();
                    (outcome, detail)
                }),
                None => match self.reconnect(ca).await {
                    Ok(()) if started.elapsed() < WAIT => continue,
                    Ok(()) => panic!("connection repeatedly closed during recovery"),
                    Err(failure) => Err(failure),
                },
            };
            match result {
                Ok(result) => return result,
                Err((error, _)) if transient(&error) && started.elapsed() < WAIT => {
                    tokio::time::sleep(Duration::from_millis(40)).await
                }
                Err((_, reason)) => panic!("recovery failed: {reason}"),
            }
        }
    }

    async fn reconcile(&mut self, ca: &rtk_testkit::TestCa) {
        if let Some((request, first)) = self.interrupted.take() {
            let recovered = self.recover(&request, ca).await;
            if let Some(ack) = first {
                assert!(
                    recovered.deduplicated,
                    "a previously acknowledged message was applied twice"
                );
                let before = ack.annotation.statement;
                let after = recovered.annotation.statement;
                assert_eq!(before.message_ref(), after.message_ref());
                assert_eq!(before.generation, after.generation);
                assert_eq!(before.delivered_at, after.delivered_at);
            } else {
                self.record(&recovered);
            }
        }
    }
}

fn transient(error: &Outcome) -> bool {
    matches!(
        error,
        Outcome::TargetUnavailable
            | Outcome::Overloaded
            | Outcome::Fenced
            | Outcome::JournalUnavailable
            | Outcome::OutcomeUnknown { .. }
    )
}

// Submit at 500/s on all three routes. Fire the fault as soon as the midpoint
// is written to a socket, before collecting its acknowledgement.
async fn interrupt(lanes: &mut [Lane], phase: u8, fault: impl Future<Output = ()>) -> Instant {
    let start = Instant::now();
    let trigger = tokio::sync::Notify::new();
    let mark = &trigger;
    let traffic = stream::iter(lanes.iter_mut().take(256).enumerate()).for_each_concurrent(
        256,
        |(i, lane)| async move {
            let mut payload = [phase; 4096];
            payload[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let request = message(&lane.client.id, lane.space, 1, &Spec::text(), &payload);
            let frame = lane.client.frame(&request);
            let corr = frame.corr;
            let bytes = lane.client.batch(vec![frame]);
            sleep_until(start + Duration::from_millis(i as u64 * 2)).await;
            let sent = lane.client.try_send_raw(bytes).await;
            if i == 128 {
                assert!(sent);
                mark.notify_one();
            }
            let ack = if sent && let Some(reply) = lane.client.response(corr).await {
                match open_or_refusal::<SendAccepted>(&reply) {
                    Ok(accepted) => {
                        lane.record(&accepted);
                        Some(accepted)
                    }
                    Err(error) if transient(&error) => None,
                    // A backend query interrupted before COMMIT can return the
                    // store's generic failed outcome. Only the primary outage
                    // admits it, and the identical request must still reconcile.
                    Err(Outcome::Failed) if phase == 5 => None,
                    Err(error) => panic!("unexpected refusal during failover: {error}"),
                }
            } else {
                None
            };
            lane.interrupted = Some((request, ack));
        },
    );
    let cut = async {
        trigger.notified().await;
        let at = Instant::now();
        fault.await;
        at
    };
    let ((), killed) = tokio::join!(traffic, cut);
    let acked = lanes
        .iter()
        .filter(|lane| matches!(&lane.interrupted, Some((_, Some(_)))))
        .count();
    eprintln!(
        "W7 phase={phase} 256 submitted across interruption; {acked} acknowledged before retry"
    );
    assert!(acked > 0);
    killed
}

async fn claim(pg: &PgEnv, lane: &Lane, request: RequestId) -> SeqClaim {
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 2))
        .await
        .unwrap();
    let rows = primary
        .claims_since(Timestamp::from_millis(0))
        .await
        .unwrap();
    let mut target = rows
        .into_iter()
        .filter(|(space, record)| *space == lane.space && record.request == request);
    let (_, record) = target.next().expect("E1 completion lost");
    assert!(target.next().is_none());
    assert_eq!(record.effect_class, EffectClass::E1);
    assert_eq!(record.executor, lane.client.id.device);
    assert!(record.closed_at.is_some());
    record
}

async fn closed(pg: &PgEnv, lane: &mut Lane, original: &SeqClaim) {
    assert_eq!(claim(pg, lane, original.request).await, *original);
    let spec = Spec::claim(original.request, StateChange::Claim, Generation(2));
    let attempt = message(&lane.client.id, lane.space, 1, &spec, b"already complete");
    assert_eq!(refused(&lane.client.call(&attempt).await), Outcome::Fenced);
}

async fn steady(lanes: &mut [Lane], phase: u8) -> Duration {
    let start = Instant::now();
    let mut samples = stream::iter(lanes.iter_mut().enumerate())
        .map(|(i, lane)| async move {
            let due = start + Duration::from_millis(i as u64 * 2);
            sleep_until(due).await;
            let mut bytes = [phase; 4096];
            bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let request = message(&lane.client.id, lane.space, 1, &Spec::text(), &bytes);
            let ack = lane.submit(&request).await.unwrap();
            lane.record(&ack);
            // Include any delay caused by exhausting the load generator's in-flight bound.
            due.elapsed()
        })
        .buffer_unordered(64)
        .collect::<Vec<_>>()
        .await;
    assert_eq!(samples.len(), 2000);
    eprintln!(
        "W7 phase={phase} 2000 submissions elapsed={:?}",
        start.elapsed()
    );
    measure("W7 scheduled to accepted", &mut samples)
}

type Log = BTreeMap<(Vec<u8>, i64), (i64, Vec<u8>)>;

async fn log(pg: &PgEnv, lanes: &[Lane]) -> Log {
    let db = pg.cluster.connect(&pg.primary).await;
    let rows = db
        .query(
            "SELECT space_id,seq,generation,sha256(ciphertext) FROM space_log WHERE NOT burned",
            &[],
        )
        .await
        .unwrap();
    let log: Log = rows
        .into_iter()
        .map(|row| ((row.get(0), row.get(1)), (row.get(2), row.get(3))))
        .collect();
    for lane in lanes {
        for index in 1..=lane.last {
            assert!(
                log.contains_key(&(lane.space.as_bytes().to_vec(), index as i64)),
                "missing acknowledged sequence {index}"
            );
        }
    }
    log
}

fn retained(before: &Log, after: &Log) {
    for (key, value) in before {
        assert_eq!(
            after.get(key),
            Some(value),
            "changed or lost acknowledged ciphertext"
        );
    }
}

async fn promote(pg: &mut PgEnv) {
    pg.cluster.stop("primary").await;
    let mut latest = (0_i64, "s1");
    for name in ["s1", "s2"] {
        latest = latest.max((pg.cluster.node(name).wal_reached().await, name));
    }
    pg.cluster.promote(latest.1).await;
    eprintln!("W7 PostgreSQL promoted {}", latest.1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "PRD §15.3 W7 requires a dedicated host, 2000 live agents and three PostgreSQL nodes"]
async fn w7_postgres_cluster() {
    if duplicate_lease::child().await {
        return;
    }
    support::binary("rtk-broker", "rtk-broker").await;
    let mut env = environment().await;
    let (mut first, a) = node(&env, "first", false).await;
    let (_second, b) = node(&env, "second", false).await;
    let (_third, c) = node(&env, "third", false).await;
    let mut lanes = stream::iter(0..2000)
        .map(|index| Lane::provision(&env, [a, b, c][index % 3]))
        .buffered(12)
        .collect::<Vec<_>>()
        .await;
    eprintln!("W7 20000 dormant, 2000 active, 2000 spaces across three brokers");
    let mut p99 = vec![steady(&mut lanes, 1).await];
    let first_space = lanes[0].space;
    let active = &mut lanes[0];
    let request = request_and_claim(&mut active.client, first_space, EffectClass::E1).await;
    let complete = Spec::claim(request, StateChange::Complete, Generation(1));
    let done = message(&active.client.id, first_space, 1, &complete, b"E1 complete");
    let committed: SendAccepted = open_or_refusal(&active.client.call(&done).await).unwrap();
    active.last += 3;
    assert_eq!(committed.annotation.statement.seq.0, active.last);
    let terminal = claim(env.pg.as_ref().unwrap(), active, request).await;
    let before = log(env.pg.as_ref().unwrap(), &lanes).await;
    let killed = interrupt(&mut lanes, 4, async {
        first.child.kill().unwrap();
        assert!(!first.wait().await.success());
    })
    .await;
    // Schedule recovery as each lease expires instead of hammering the coordinator
    // with thousands of requests per second while the old lease is still live.
    let pg = env.pg.as_ref().unwrap();
    let leases = pg.cluster.connect(&pg.leases).await;
    let failed = rtk_broker::BrokerKeys::load_or_create(&env.path("first"), "rtk.broker.kt")
        .unwrap()
        .broker_id();
    let holder = failed.as_bytes().as_slice();
    let rows = leases
        .query(
            "SELECT scope,expires_at FROM broker_leases WHERE holder=$1",
            &[&holder],
        )
        .await
        .unwrap();
    let expiries: BTreeMap<Vec<u8>, u64> = rows
        .iter()
        .map(|row| (row.get(0), u64::try_from(row.get::<_, i64>(1)).unwrap()))
        .collect();
    let spaces: Vec<_> = lanes
        .iter()
        .step_by(3)
        .map(|lane| rtk_codec::to_vec(&rtk_proto::Scope::Space(lane.space)).unwrap())
        .collect();
    let measure_movement = async {
        loop {
            let row = leases
                .query_one(
                    "SELECT count(*) FROM broker_leases WHERE holder<>$1 AND scope=ANY($2)",
                    &[&holder, &spaces],
                )
                .await
                .unwrap();
            if row.get::<_, i64>(0) == spaces.len() as i64 {
                return killed.elapsed();
            }
            assert!(killed.elapsed() < WAIT, "not all leases changed holder");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let move_lanes = stream::iter(lanes.iter_mut().step_by(3).enumerate())
        .map(|(i, lane)| {
            let ca = &env.ca;
            let expires_at = expiries[&spaces[i]];
            async move {
                let old = lane.generation;
                lane.address = if i % 2 == 0 { b } else { c };
                lane.reconnect(ca).await.unwrap();
                let wait = expires_at.saturating_sub(now().as_millis());
                tokio::time::sleep(Duration::from_millis(wait)).await;
                lane.reconcile(ca).await;
                let request = message(
                    &lane.client.id,
                    lane.space,
                    1,
                    &Spec::text(),
                    b"transferred",
                );
                let ack = lane.recover(&request, ca).await;
                lane.record(&ack);
                assert!(lane.generation > old);
                killed.elapsed()
            }
        })
        .buffer_unordered(667)
        .collect::<Vec<_>>();
    let (moved, takeover) = tokio::join!(move_lanes, measure_movement);
    eprintln!(
        "W7 {} leases moved in {takeover:?}, last acceptance in {:?}",
        moved.len(),
        moved.iter().max().unwrap()
    );
    drop(leases);
    stream::iter(lanes.iter_mut())
        .for_each_concurrent(32, |lane| lane.reconcile(&env.ca))
        .await;
    closed(env.pg.as_ref().unwrap(), &mut lanes[0], &terminal).await;
    let after_broker = log(env.pg.as_ref().unwrap(), &lanes).await;
    retained(&before, &after_broker);
    p99.push(steady(&mut lanes, 2).await);
    let before_database = log(env.pg.as_ref().unwrap(), &lanes).await;
    interrupt(&mut lanes, 5, promote(env.pg.as_mut().unwrap())).await;
    let after_database = log(env.pg.as_ref().unwrap(), &lanes).await;
    retained(&before_database, &after_database);
    stream::iter(lanes.iter_mut())
        .for_each_concurrent(32, |lane| lane.reconcile(&env.ca))
        .await;
    closed(env.pg.as_ref().unwrap(), &mut lanes[0], &terminal).await;
    let retry = lanes[0].recover(&done, &env.ca).await;
    assert!(retry.deduplicated);
    // The surviving broker signs a new franking tag with its own key. The
    // original message and all of its sequencing decisions remain unchanged.
    let key = |name| {
        rtk_broker::BrokerKeys::load_or_create(&env.path(name), "rtk.broker.kt")
            .unwrap()
            .verifying_key()
    };
    let origin = committed.annotation.verify(&key("first")).unwrap();
    let replay = retry.annotation.verify(&key("second")).unwrap();
    assert_eq!(origin.message_ref(), replay.message_ref());
    assert_eq!(origin.generation, replay.generation);
    assert_eq!(origin.delivered_at, replay.delivered_at);
    assert_eq!(origin.epoch, replay.epoch);
    assert_eq!(origin.wake_granted, replay.wake_granted);
    p99.push(steady(&mut lanes, 3).await);

    // A new process starts with a copy of a live holder's identity. The old
    // generation must be fenced, or the two writes must have distinct positions.
    let (_copy, copy) = node(&env, "copied", true).await;
    let original = &mut lanes[1];
    let alternate = env.org.identity();
    let seq = add_members(&mut original.client, original.space, 1, &[&alternate]).await;
    assert_eq!(seq, original.last + 1);
    let mut other = Client::connect(copy, &env.ca, &alternate).await;
    let left = message(
        &original.client.id,
        original.space,
        2,
        &Spec::text(),
        b"original",
    );
    let right = message(&other.id, original.space, 2, &Spec::text(), b"duplicated");
    let (one, two) = tokio::join!(original.client.call(&left), other.call(&right));
    let mut seqs = Vec::new();
    for frame in [one, two] {
        match open_or_refusal::<SendAccepted>(&frame) {
            Ok(ack) => seqs.push(ack.annotation.statement.seq.0),
            Err(Outcome::Fenced) => {}
            Err(other) => panic!("duplicate holder: {other}"),
        }
    }
    seqs.sort_unstable();
    assert!(seqs == [seq + 1] || seqs == [seq + 1, seq + 2]);
    original.last = *seqs.last().unwrap();
    retained(
        &after_database,
        &log(env.pg.as_ref().unwrap(), &lanes).await,
    );
    eprintln!("W7 duplicate holder accepted sequences={seqs:?}, E1 duplicate suppressed");
    duplicate_lease::race(env.pg.as_ref().unwrap()).await;
    assert!(
        takeover < Duration::from_millis(LEASE_MS),
        "kill to final takeover exceeded the lease timeout"
    );
    assert!(
        p99.into_iter()
            .all(|time| time < Duration::from_millis(100))
    );
}

/// What a broker logs while its primary replicates without waiting.
const UNSAFE: &str = "the primary may lose acknowledged writes on a failover";
fn says(broker: &support::Process, sentence: &str) -> bool {
    broker
        .logged()
        .iter()
        .any(|row| row["sentence"] == sentence)
}

async fn check_durability(env: &Env, address: SocketAddr, label: &str, e1: bool) {
    let reply = Https::new(address, &env.ca)
        .request("GET", "/v1/status", Vec::new(), &[])
        .await;
    assert_eq!(reply.status, 200);
    let status: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(status["primary_durability"], label);
    assert_eq!(status["e1"], e1);
    let client = Client::connect_offering(
        address,
        &env.ca,
        &env.org.identity(),
        &[
            "store.e1".parse().unwrap(),
            "store.postgres.fenced".parse().unwrap(),
        ],
    )
    .await;
    let offers = |name: &str| client.offered.ids.iter().any(|id| id.as_str() == name);
    assert_eq!(offers("store.e1"), e1);
    assert_eq!(
        offers("store.postgres.fenced"),
        env.backend == Backend::Postgres
    );
    client.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_postgres_needs_no_replication_setting() {
    for (backend, label) in [
        (Backend::Sqlite, "local storage"),
        (
            Backend::Postgres,
            "no replication observed; local durability only",
        ),
    ] {
        let Some(env) = Env::new(backend).await else {
            continue;
        };
        let path = write_config(&env, &env.path("standalone"), "");
        let (_server, address, mode) =
            Server::broker(&path, &env.path("captures"), None, false).await;
        assert_eq!(mode, "Serving");
        check_durability(&env, address, label, true).await;
        let id = env.org.identity();
        let mut client = Client::connect(address, &env.ca, &id).await;
        let space = create_space(&mut client).await;
        let request = message(&id, space, 0, &Spec::request(EffectClass::E1), b"local");
        open_or_refusal::<SendAccepted>(&client.call(&request).await).unwrap();
        client.close().await;
    }
}

/// §19. A live session can send ordinary messages through a downgrade, but
/// cannot demand E1 until synchronous quorum settings return.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e1_requires_a_live_quorum_configuration() {
    use rtk_broker::budget::{BudgetSlice, Settlement};
    use rtk_broker::wire::{AuthorityAck, BudgetSettle, BudgetSettled, PolicyChange};
    let env = environment().await;
    let pg = env.pg.as_ref().unwrap();
    let (server, address) = node(&env, "quorum", false).await;
    check_durability(&env, address, "synchronous quorum", true).await;
    let id = env.org.identity();
    let mut client =
        Client::connect_offering(address, &env.ca, &id, &["store.e1".parse().unwrap()]).await;
    let space = create_space(&mut client).await;
    let mut policy = rtk_broker::SpacePolicy::new_private(id.principal);
    policy.generation = Generation(2);
    policy.budgets.insert(
        "compute".into(),
        BudgetSlice {
            ceiling: 10,
            concurrency: 2,
        },
    );
    open_or_refusal::<AuthorityAck>(&client.call(&PolicyChange { space, policy }).await).unwrap();
    // Every message is signed before the one it follows is known to be accepted.
    let genesis = rtk_proto::ChainLink::GENESIS;
    let reserve = |mut spec: Spec, amount, link| {
        spec.policy_generation = Generation(2);
        let header = altered_header(&id, space, &spec, b"reserve", |h| {
            h.prev_link = link;
            h.budget_claim = Some(rtk_proto::BudgetClaim {
                ledger: "compute".into(),
                amount,
            });
        });
        message_with(header, space, 0, b"reserve")
    };
    let usage = |send: &SendMessage, actual| BudgetSettle {
        approvals: None,
        space,
        ledger: "compute".into(),
        request: send.header.statement.request_id,
        settlement: Settlement::Usage { actual },
        idempotency_key: rtk_proto::IdempotencyKey(random16()),
    };

    // Lose both answers. The space lane processes these before the next
    // reservation, whose acceptance gives us an independent sequence boundary.
    let prior_send = reserve(Spec::request(EffectClass::E1), 3, genesis);
    let prior_settlement = usage(&prior_send, 1);
    let frames = vec![client.frame(&prior_send), client.frame(&prior_settlement)];
    client.send_frames(frames).await;
    let link = genesis.next(1, &prior_send.header).unwrap();
    let outstanding = reserve(Spec::text(), 6, link);
    let barrier = open_or_refusal::<SendAccepted>(&client.call(&outstanding).await).unwrap();
    let boundary = barrier.annotation.statement.seq.0;
    let settle = usage(&outstanding, 2);
    let after = |mut spec: Spec, body: &[u8], link| {
        spec.policy_generation = Generation(2);
        let header = altered_header(&id, space, &spec, body, |h| h.prev_link = link);
        message_with(header, space, 0, body)
    };
    let link = link.next(2, &outstanding.header).unwrap();
    let next = after(Spec::text(), b"next", link);
    let admin = pg.cluster.connect("postgres").await;
    let change = async |sync: bool| {
        admin
            .batch_execute(if sync {
                "ALTER SYSTEM RESET synchronous_standby_names"
            } else {
                "ALTER SYSTEM SET synchronous_standby_names = ''"
            })
            .await
            .unwrap();
        admin
            .batch_execute("SELECT pg_reload_conf()")
            .await
            .unwrap();
        tokio::time::timeout(WAIT, async {
            while admin
                .query_one(
                    "SELECT current_setting('synchronous_standby_names') <> ''",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0)
                != sync
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();
    };
    let link = link.next(3, &next.header).unwrap();
    let required = after(Spec::request(EffectClass::E1), b"needs E1", link);
    let preview = rtk_proto::CursorRead {
        space,
        after: rtk_types::Seq(0),
        max: 0,
    };
    let head: rtk_proto::CursorEnd = open_or_refusal(&client.call(&preview).await).unwrap();
    assert_eq!(head.e1_available, Some(true));
    let warning = "acknowledged writes may be lost on failover";
    change(false).await;
    let head: rtk_proto::CursorEnd = open_or_refusal(&client.call(&preview).await).unwrap();
    assert_eq!(head.e1_available, Some(false));
    check_durability(&env, address, warning, false).await;
    // Read the monitor's announcement before an E1 refusal could log the warning.
    tokio::time::timeout(WAIT, async {
        while !says(&server, UNSAFE) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let accepted = open_or_refusal::<SendAccepted>(&client.call(&prior_send).await).unwrap();
    assert!(accepted.deduplicated);
    assert_eq!(accepted.annotation.statement.seq.0 + 2, boundary);
    let settled = open_or_refusal::<BudgetSettled>(&client.call(&prior_settlement).await).unwrap();
    assert!(settled.deduplicated);
    assert_eq!(settled.seq.0 + 1, boundary);
    // Return the original totals, before the six-unit reservation.
    assert_eq!(
        (settled.reserved, settled.settled, settled.disputed),
        (0, 1, 0)
    );
    let changed = BudgetSettle {
        settlement: Settlement::Usage { actual: 2 },
        ..prior_settlement
    };
    assert_eq!(
        refused(&client.call(&changed).await),
        Outcome::HeaderMismatch
    );
    let ordinary = open_or_refusal::<SendAccepted>(&client.call(&next).await).unwrap();
    assert_eq!(ordinary.annotation.statement.seq.0, boundary + 1);
    assert_eq!(
        refused(&client.call(&required).await),
        Outcome::CapabilityAbsent
    );
    assert_eq!(
        refused(&client.call(&settle).await),
        Outcome::CapabilityAbsent
    );

    let (second, second_address) = node(&env, "asynchronous", false).await;
    tokio::time::timeout(WAIT, async {
        while !says(&second, UNSAFE) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    check_durability(&env, second_address, warning, false).await;
    let mut other = Client::connect(second_address, &env.ca, &env.org.identity()).await;
    let other_space = create_space(&mut other).await;
    send_text(&mut other, other_space, 0, b"still serving").await;
    other.close().await;
    change(true).await;
    let head: rtk_proto::CursorEnd = open_or_refusal(&client.call(&preview).await).unwrap();
    assert_eq!(head.e1_available, Some(true));
    check_durability(&env, address, "synchronous quorum", true).await;
    check_durability(&env, second_address, "synchronous quorum", true).await;
    tokio::time::timeout(WAIT, async {
        while !says(&second, "the primary has a synchronous quorum") {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let result = open_or_refusal::<BudgetSettled>(&client.call(&settle).await).unwrap();
    assert!(!result.deduplicated);
    assert_eq!(result.seq.0, boundary + 2);
    assert_eq!((result.reserved, result.settled), (0, 3));
    let fresh = open_or_refusal::<SendAccepted>(&client.call(&required).await).unwrap();
    assert!(!fresh.deduplicated);
    assert_eq!(fresh.annotation.statement.seq.0, boundary + 3);
    client.close().await;
}

/// PRD §21.4. One live space is enough to check the handoff and promotion.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acknowledged_work_survives_a_new_sequencer_and_primary() {
    support::binary("rtk-broker", "rtk-broker").await;
    tokio::time::timeout(Duration::from_secs(90), async {
        eprintln!("start durable quorum and two brokers");
        let mut env = environment().await;
        let (mut first, a) = node(&env, "first", false).await;
        let (_second, b) = node(&env, "second", false).await;
        let mut lane = Lane::provision(&env, a).await;
        let request = request_and_claim(&mut lane.client, lane.space, EffectClass::E1).await;
        lane.last += 2;
        let completion = Spec::claim(request, StateChange::Complete, Generation(1));
        let done = message(&lane.client.id, lane.space, 1, &completion, b"packed");
        let ack = lane.submit(&done).await.expect("original E1 completion");
        lane.record(&ack);
        let terminal = claim(env.pg.as_ref().unwrap(), &lane, request).await;
        let original = lane.generation;
        let before = log(env.pg.as_ref().unwrap(), std::slice::from_ref(&lane)).await;
        eprintln!("move the space and check the earlier completion");
        first.child.kill().unwrap();
        assert!(!first.wait().await.success());
        lane.address = b;
        lane.reconnect(&env.ca)
            .await
            .expect("second sequencer connection");
        let next = message(&lane.client.id, lane.space, 1, &Spec::text(), b"shipped");
        let accepted = lane.recover(&next, &env.ca).await;
        lane.record(&accepted);
        assert!(lane.generation > original);
        let after = log(env.pg.as_ref().unwrap(), std::slice::from_ref(&lane)).await;
        retained(&before, &after);
        eprintln!("promote the most advanced standby and retry both receipts");
        promote(env.pg.as_mut().unwrap()).await;
        for (message, receipt) in [(&done, ack), (&next, accepted)] {
            let replay = lane.recover(message, &env.ca).await;
            assert!(replay.deduplicated, "repeated an acknowledged write");
            assert_eq!(
                replay.annotation.statement.message_ref(),
                receipt.annotation.statement.message_ref()
            );
            assert_eq!(
                replay.annotation.statement.generation,
                receipt.annotation.statement.generation
            );
        }
        let pg = env.pg.as_ref().unwrap();
        closed(pg, &mut lane, &terminal).await;
        let last = message(&lane.client.id, lane.space, 1, &Spec::text(), b"delivered");
        let accepted = lane.recover(&last, &env.ca).await;
        lane.record(&accepted);
        let restored = log(pg, std::slice::from_ref(&lane)).await;
        retained(&after, &restored);
        assert_eq!(restored.len(), after.len() + 1, "exactly one new message");
        lane.client.close().await;
    })
    .await
    .expect("failover drill exceeded 90 seconds; see last step");
}
