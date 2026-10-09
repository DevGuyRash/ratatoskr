//! Device ownership costs are bounded by the lease period; transient failures retain validity.
#![cfg(feature = "postgres")]
mod common;
#[path = "common/wal.rs"]
mod wal;
use common::*;
use rtk_types::DurationMs;
use std::{sync::Arc, time::Duration};

// This binary owns its failpoint; no parallel scenario observes the injected failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_ownership_is_batched_and_transient_renewals_do_not_disconnect() {
    idle_sweeps_do_not_take_the_deployment_lock().await;
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let start = now();
    let clock = Arc::new(rtk_env::ManualClock::new(start));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let mut clients = Vec::new();
    for _ in 0..10 {
        clients.push(Client::connect(broker.addr, &env.ca, &env.org.identity()).await);
    }
    let commits = wal::Commits::new(&env);
    let initial = commits.count();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        commits.count(),
        initial,
        "idle sweeps never rewrite fresh leases"
    );
    clock.advance(DurationMs::from_millis(2600));
    let deadline = tokio::time::Instant::now() + WAIT;
    while commits.count() == initial {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        commits.count() - initial,
        1,
        "ten due leases share one commit"
    );
    rtk_env::failpoints::set(
        "broker.before_session_renew",
        rtk_env::failpoints::Action::Error,
    );
    clock.advance(DurationMs::from_millis(2600));
    tokio::time::sleep(Duration::from_millis(600)).await;
    rtk_env::failpoints::remove("broker.before_session_renew");
    let deadline = tokio::time::Instant::now() + WAIT;
    while commits.count() == initial + 1 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        commits.count() - initial,
        2,
        "two batches per lease period for ten idle sessions"
    );
    for client in &mut clients {
        create_space(client).await;
    }
    // Every client still has its original authenticated session after a failed due sweep.
    for client in clients {
        client.close().await;
    }
    drop(commits);
    broker.stop().await;
}

async fn idle_sweeps_do_not_take_the_deployment_lock() {
    let env = Env::new(Backend::Postgres).await.unwrap();
    let clock = Arc::new(rtk_env::ManualClock::new(now()));
    let broker = env
        .start(Start {
            clock: Some(clock.clone()),
            ..Start::default()
        })
        .await;
    let mut client = Client::connect(broker.addr, &env.ca, &env.org.identity()).await;
    let pg = env.pg.as_ref().unwrap();
    let mut blocker = pg.cluster.connect(&pg.primary).await;
    let observer = pg.cluster.connect(&pg.primary).await;
    let tx = blocker.transaction().await.unwrap();
    tx.query(
        "SELECT * FROM journal_progress WHERE scope = $1 FOR UPDATE",
        &[&rtk_codec::to_vec(&rtk_proto::Scope::Deployment).unwrap()],
    )
    .await
    .unwrap();
    let blocked = || async {
        observer.query_one("SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%journal_progress%'", &[])
            .await.unwrap().get::<_, i64>(0)
    };
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(
        blocked().await,
        0,
        "fresh sessions never request the deployment lock"
    );
    clock.advance(DurationMs::from_millis(2600));
    let deadline = tokio::time::Instant::now() + WAIT;
    while blocked().await == 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "due renewals request the lock"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tx.commit().await.unwrap();
    create_space(&mut client).await;
    client.close().await;
    broker.stop().await;
}
