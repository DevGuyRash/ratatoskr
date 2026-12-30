//! CI-sized broker workloads over the shipped standalone executable. These prove broker
//! sequencing/queue/wake behavior; they do not certify native activation or release latency.
use super::{common::*, support};
use rtk_proto::{Cursor, Frame, SendAccepted, SessionResume};
use rtk_types::{Generation, Outcome, Seq, WakeLevel};
use std::time::Duration;

async fn fleet(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let key = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let (process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let mut owner = Client::connect(address, &env.ca, &env.org.identity()).await;
    let mut active = Vec::new();
    for _ in 0..3 {
        active.push(Client::connect(address, &env.ca, &env.org.identity()).await);
    }
    let dormant: Vec<_> = (0..8).map(|_| env.org.identity()).collect();
    for space_index in 0..3u8 {
        let space = create_space(&mut owner).await;
        let mut identities: Vec<_> = active.iter().map(|client| &client.id).collect();
        identities.extend(dormant.iter());
        let added = add_members(&mut owner, space, 0, &identities).await;
        resume(&mut owner, space, added).await;
        for client in &mut active {
            resume(client, space, added).await;
        }
        for index in 0..12u8 {
            let mut payload = vec![space_index; 4096];
            payload[0] = index;
            let accepted = send_text(&mut owner, space, 1, &payload).await;
            accepted.annotation.verify(&key).unwrap();
            assert_eq!(
                accepted.annotation.statement.seq.0,
                added + u64::from(index) + 1
            );
        }
        let expected: Vec<_> = (0..12u8)
            .map(|index| {
                let mut payload = vec![space_index; 4096];
                payload[0] = index;
                payload
            })
            .collect();
        for client in active.iter_mut().chain(std::iter::once(&mut owner)) {
            let got = items_through(client, added + 12, WAIT).await;
            assert_eq!(
                got.iter().filter_map(Item::body).collect::<Vec<_>>(),
                expected
            );
        }
        assert_eq!(
            env.query_count(
                Db::Primary,
                "SELECT count(*) FROM space_log WHERE space_id = $1",
                &[SqlParam::Bytes(space.as_bytes().to_vec())]
            )
            .await,
            (added + 12) as i64,
            "one stored ciphertext per sequence, independent of fleet size"
        );
    }
    for client in active {
        client.close().await;
    }
    owner.close().await;
    drop(process);
}

async fn hot_space(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let config = write_config(
        &env,
        &env.path("broker"),
        "recipient_queue_limit = 8\ncatch_up_page = 8\nsubscription_buffer = 8\n",
    );
    let (process, address, _) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    let mut owner = Client::connect(address, &env.ca, &env.org.identity()).await;
    let laggard = env.org.identity();
    let space = create_space(&mut owner).await;
    let added = add_members(&mut owner, space, 0, &[&laggard]).await;
    resume(&mut owner, space, added).await;
    let quiet = create_space(&mut owner).await;
    resume(&mut owner, quiet, 1).await;
    let mut lag = Https::new(address, &env.ca);
    lag.establish(&laggard).await.unwrap();
    let response = lag
        .frames(vec![
            Frame::wrap(
                1,
                &SessionResume {
                    cursors: vec![Cursor {
                        space,
                        after: Seq(added),
                    }],
                },
            )
            .unwrap(),
        ])
        .await;
    open_or_refusal::<rtk_broker::wire::Accepted>(&response[0]).unwrap();
    let mut quiet_latencies = Vec::new();
    for index in 0..40u64 {
        let mut body = vec![7; 16 * 1024];
        body[..8].copy_from_slice(&index.to_be_bytes());
        let accepted = send_text(&mut owner, space, 1, &body).await;
        assert_eq!(accepted.annotation.statement.seq.0, added + index + 1);
        if index % 8 == 0 {
            let start = tokio::time::Instant::now();
            send_text(&mut owner, quiet, 0, &index.to_be_bytes()).await;
            quiet_latencies.push(start.elapsed());
        }
    }
    super::scale::check_hot_queues(&env, space, &owner.id, &[laggard], 8).await;
    let mut received = Vec::new();
    tokio::time::timeout(WAIT, async {
        while received.len() < 40 {
            received.extend(
                lag.poll(1000)
                    .await
                    .iter()
                    .filter_map(Item::from_frame)
                    .filter_map(|item| item.body()),
            );
        }
    })
    .await
    .expect("lagging HTTPS recipient catches up by cursor");
    assert_eq!(received.len(), 40);
    assert_eq!(
        received
            .iter()
            .map(|body| u64::from_be_bytes(body[..8].try_into().unwrap()))
            .collect::<Vec<_>>(),
        (0..40u64).collect::<Vec<_>>()
    );
    assert!(received.iter().all(|body| body.len() == 16 * 1024));
    eprintln!(
        "W2 CI ({backend:?}): 40 × 16 KiB, bounded queue, quiet-space acceptance samples {quiet_latencies:?}"
    );
    owner.close().await;
    drop(process);
}

async fn churn(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let config = write_config(&env, &env.path("broker"), "");
    let (process, address, _) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    let mut owner = Client::connect(address, &env.ca, &env.org.identity()).await;
    let space = create_space(&mut owner).await;
    let mut epoch = 0;
    for index in 0..6u8 {
        let member = env.org.identity();
        let joined = add_members(&mut owner, space, epoch, &[&member]).await;
        epoch += 1;
        let spec = Spec::text();
        let stale = message(&owner.id, space, epoch - 1, &spec, &[index]);
        assert_eq!(refused(&owner.call(&stale).await), Outcome::EpochStale);
        let resent = message(&owner.id, space, epoch, &spec, &[index]);
        let accepted: SendAccepted = open_or_refusal(&owner.call(&resent).await).unwrap();
        assert_eq!(
            accepted.annotation.statement.seq.0,
            joined + 1,
            "stale rejection consumes no sequence"
        );
        let duplicate: SendAccepted = open_or_refusal(&owner.call(&resent).await).unwrap();
        assert!(duplicate.deduplicated);
        assert_eq!(duplicate.annotation, accepted.annotation);
        let removal = commit(
            &owner.id,
            space,
            epoch,
            Generation(1),
            &[],
            &[member.device],
        );
        let removed: SendAccepted = open_or_refusal(&owner.call(&removal).await).unwrap();
        assert_eq!(removed.annotation.statement.seq.0, joined + 2);
        epoch += 1;
    }
    owner.close().await;
    drop(process);
}

async fn wake_storm(backend: Backend) {
    let env = Env::new(backend).await.expect("PostgreSQL is required");
    let config = write_config(&env, &env.path("broker"), "wake_window_ms = 60000\n");
    let (process, address, _) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    let mut owner = Client::connect(address, &env.ca, &env.org.identity()).await;
    let mut recipients = Vec::new();
    for _ in 0..6 {
        recipients.push(Client::connect(address, &env.ca, &env.org.identity()).await);
    }
    let mut refs: Vec<_> = recipients.iter_mut().collect();
    let (space, added) = space_with(&mut owner, &mut refs).await;
    let targets: Vec<_> = recipients
        .iter()
        .map(|client| client.id.principal)
        .collect();
    for index in 0..4u8 {
        let spec = Spec::text().wake(WakeLevel::Normal, targets.iter().copied());
        let sent = message(&owner.id, space, 1, &spec, &[index]);
        let accepted: SendAccepted = open_or_refusal(&owner.call(&sent).await).unwrap();
        assert_eq!(
            accepted.annotation.statement.seq.0,
            added + u64::from(index) + 1
        );
    }
    for client in &mut recipients {
        let got = items_through(client, added + 4, WAIT).await;
        assert_eq!(
            got.iter().filter_map(Item::body).collect::<Vec<_>>(),
            (0..4u8).map(|index| vec![index]).collect::<Vec<_>>()
        );
        assert_eq!(
            got.iter()
                .filter(|item| item.annotation().statement.wake_granted != WakeLevel::None)
                .count(),
            1,
            "one wake per recipient, all burst messages delivered"
        );
    }
    for client in recipients {
        client.close().await;
    }
    owner.close().await;
    drop(process);
}

async fn journal_environment(backend: Backend) -> Env {
    let mut env = Env::new(backend).await.expect("PostgreSQL is required");
    if let Some(pg) = &mut env.pg {
        pg.cluster.stop("primary").await;
        support::start_durable_node(&mut pg.cluster, "primary").await;
    }
    env
}

/// The broker portion of W5: acknowledged messages and E2/E3 attempt records survive an
/// actual sequencer kill. External execution and the endpoint PB matrix are separate obligations.
async fn journal_workload(backend: Backend) {
    let env = journal_environment(backend).await;
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let key = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt")
        .unwrap()
        .verifying_key();
    let (mut process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let alice = env.org.identity();
    let bob = env.org.identity();
    let mut a = Client::connect(address, &env.ca, &alice).await;
    let mut b = Client::connect(address, &env.ca, &bob).await;
    let (space, added) = space_with(&mut a, &mut [&mut b]).await;
    let expected: Vec<_> = (0..8u64).map(|n| n.to_be_bytes().to_vec()).collect();
    for body in &expected {
        let accepted = send_text(&mut a, space, 1, body).await;
        accepted.annotation.verify(&key).unwrap();
    }
    let mut attempts = Vec::new();
    let mut acknowledgments = Vec::new();
    for index in 0..8u64 {
        let class = if index % 2 == 0 {
            rtk_types::EffectClass::E2
        } else {
            rtk_types::EffectClass::E3
        };
        let request = request_and_claim(&mut b, space, class).await;
        let record = attempt(&bob, space, request, Generation(1), class);
        let started = tokio::time::Instant::now();
        let ack: rtk_proto::AttemptAck = open_or_refusal(&b.call(&record).await).unwrap();
        acknowledgments.push(started.elapsed());
        assert_eq!(ack.position, index + 1);
        assert!(!ack.deduplicated);
        attempts.push(record);
    }
    a.close().await;
    b.close().await;
    process.signal(nix::sys::signal::Signal::SIGKILL);
    assert!(!process.wait().await.success());
    drop(process);
    let (process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let mut b = Client::connect(address, &env.ca, &bob).await;
    for (index, record) in attempts.iter().enumerate() {
        let ack: rtk_proto::AttemptAck = open_or_refusal(&b.call(record).await).unwrap();
        assert!(
            ack.deduplicated,
            "a committed attempt cannot be appended twice"
        );
        assert_eq!(ack.position, index as u64 + 1);
    }
    let scope = SqlParam::Bytes(rtk_codec::to_vec(&rtk_proto::Scope::Space(space)).unwrap());
    assert_eq!(
        env.query_count(
            Db::Evidence,
            "SELECT count(*) FROM journal_entries WHERE scope = $1",
            &[scope]
        )
        .await,
        8
    );
    resume(&mut b, space, added).await;
    let delivered = items_through(&mut b, added + 24, WAIT).await;
    let messages: Vec<_> = delivered.iter().filter_map(Item::body).collect();
    assert_eq!(&messages[..8], expected);
    assert_eq!(
        messages.len(),
        24,
        "no acknowledged log item lost on restart"
    );
    for item in &delivered {
        item.annotation().verify(&key).unwrap();
    }
    eprintln!(
        "W5 broker CI ({backend:?}): eight E1 messages, eight E2/E3 attempts, kill/replay/dedup; journal acknowledgment samples {acknowledgments:?}"
    );
    b.close().await;
    drop(process);
}

macro_rules! cases {
    ($sqlite:ident, $postgres:ident, $scenario:ident) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $sqlite() {
            $scenario(Backend::Sqlite).await;
        }
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $postgres() {
            $scenario(Backend::Postgres).await;
        }
    };
}
cases!(w1_ci_fleet_sqlite, w1_ci_fleet_postgres, fleet);
cases!(w2_ci_hot_space_sqlite, w2_ci_hot_space_postgres, hot_space);
cases!(w3_ci_churn_sqlite, w3_ci_churn_postgres, churn);
cases!(
    w4_ci_wake_coalescing_sqlite,
    w4_ci_wake_coalescing_postgres,
    wake_storm
);
cases!(
    w5_ci_journal_recovery_sqlite,
    w5_ci_journal_recovery_postgres,
    journal_workload
);

/// §15.3 W5. Measure the two journal acknowledgments independently of setup,
/// claim issuance, the external service, and TLS session establishment.
async fn journal_latency(backend: Backend) {
    latency(backend, false).await;
}

#[allow(dead_code)]
#[path = "object_journals.rs"]
mod objects;

async fn latency(backend: Backend, independent: bool) {
    use rtk_broker::wire::{AuthorityAck, RevokeSubmit};
    use rtk_proto::{AttemptAck, RevocationId, RevocationTarget};
    use rtk_types::EffectClass;

    let env = journal_environment(backend).await;
    let state = env.path("broker");
    let config = write_config(&env, &state, "");
    let server = if independent {
        let (endpoint, _, server) = rtk_testkit::s3::serve_s3(
            &env.ca,
            rtk_testkit::s3::Authentication::SigV4(objects::credentials(&state)),
        )
        .await;
        objects::configure(&config, &objects::object_store(&endpoint));
        Some(tokio_util::task::AbortOnDropHandle::new(server))
    } else {
        None
    };
    let (process, address, mode) =
        support::Process::broker(&config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let owner = env.org.identity();
    let mut client = Client::connect(address, &env.ca, &owner).await;
    let mut peer = Client::connect(address, &env.ca, &env.org.identity()).await;
    let (space, _) = space_with(&mut client, &mut [&mut peer]).await;
    peer.close().await;
    let mut messages = Vec::new();
    let mut attempts = Vec::new();
    let mut authority = Vec::new();
    for i in 1_u64..=100 {
        let ordinary = message(&owner, space, 1, &Spec::text(), &i.to_be_bytes());
        let started = std::time::Instant::now();
        let accepted: SendAccepted = open_or_refusal(&client.call(&ordinary).await).unwrap();
        messages.push(started.elapsed());
        assert!(!accepted.deduplicated);
        let class = if i % 2 == 0 {
            EffectClass::E2
        } else {
            EffectClass::E3
        };
        let request = request_and_claim(&mut client, space, class).await;
        let record = attempt(&owner, space, request, Generation(1), class);
        let started = std::time::Instant::now();
        let ack: AttemptAck = open_or_refusal(&client.call(&record).await).unwrap();
        attempts.push(started.elapsed());
        assert!(!ack.deduplicated);
        assert_eq!(ack.position, i);

        let device = env.org.device_of(owner.principal);
        Client::connect(address, &env.ca, &device)
            .await
            .close()
            .await;
        let revoke = RevokeSubmit {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Device {
                principal: owner.principal,
                device: device.device,
            },
            compromised_since: None,
            requested_at: now(),
        };
        let started = std::time::Instant::now();
        let ack: AuthorityAck = open_or_refusal(&client.call(&revoke).await).unwrap();
        authority.push(started.elapsed());
        assert!(!ack.deduplicated);
        assert_eq!(ack.position, i);
    }
    // xtask inherits stderr, while libtest captures eprintln! on passing runs.
    // Write only the timing summaries into the CI log.
    use std::io::Write;
    let journal = if independent {
        "loopback-object-fixture"
    } else {
        "local"
    };
    for (name, mut samples) in [
        ("ordinary", messages),
        ("attempt", attempts),
        ("authority", authority),
    ] {
        assert_eq!(samples.len(), 100);
        if let Some(results) = std::env::var_os("RTK_RESULTS_DIR") {
            let path = std::path::PathBuf::from(results)
                .join(format!("w5-{backend:?}-{journal}-{name}.json"));
            let ns: Vec<_> = samples.iter().map(Duration::as_nanos).collect();
            let record = serde_json::json!({"backend":format!("{backend:?}"),"journal":journal,"operation":name,"samples_ns":ns,
                "scope":"loopback fixture, no release credit"});
            std::fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
        }
        samples.sort_unstable();
        writeln!(
            std::io::stderr().lock(),
            "W5 {backend:?} {journal} {name} n=100 p50={:?} p99={:?} max={:?}",
            samples[49],
            samples[98],
            samples[99]
        )
        .unwrap();
    }
    client.close().await;
    drop(process);
    drop(server);
}

cases!(w5_latency_sqlite, w5_latency_postgres, journal_latency);

/// §15.3, W5. Repeat the same sample schedule through the independent-store protocol.
/// The fake is memory-backed and cannot qualify a deployment.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "W5 object-store sampling is opt-in"]
async fn w5_object_sqlite() {
    object_latency(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "W5 object-store sampling is opt-in"]
async fn w5_object_postgres() {
    object_latency(Backend::Postgres).await;
}
async fn object_latency(backend: Backend) {
    support::binary("rtk-broker", "rtk-broker").await;
    tokio::time::timeout(Duration::from_secs(90), latency(backend, true))
        .await
        .expect("W5 independent journal acknowledgment series exceeded 90 seconds");
}
