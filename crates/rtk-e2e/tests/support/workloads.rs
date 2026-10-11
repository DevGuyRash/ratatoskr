//! CI-sized broker workloads over the shipped standalone executable. These prove broker
//! sequencing/queue/wake behavior; they do not certify native activation or release latency.
use super::{common::*, support};
use rtk_proto::{Cursor, Frame, SendAccepted, SessionResume};
use rtk_types::{Generation, Outcome, Seq, WakeLevel};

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
    let pointers = env
        .query_count(
            Db::Primary,
            "SELECT count(*) FROM queue_pointers WHERE space_id = $1 AND recipient = $2",
            &[
                SqlParam::Bytes(space.as_bytes().to_vec()),
                SqlParam::Bytes(laggard.device.as_bytes().to_vec()),
            ],
        )
        .await;
    assert!(
        pointers <= 8,
        "lag cannot grow queued pointers past the configured bound: {pointers}"
    );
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
