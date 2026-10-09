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
