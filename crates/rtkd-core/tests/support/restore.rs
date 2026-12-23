//! Restoring a member daemon's database from a snapshot (PRD §4.6), for the safe-rejoin tests.
#![allow(dead_code)]
use super::governance;
use rtkd_core::endpoint::EndpointRuntime;
use std::{path::Path, sync::Arc, time::Duration};

const DATABASE: [&str; 3] = ["endpoint.db", "endpoint.db-wal", "endpoint.db-shm"];

fn copy_database(from: &Path, to: &Path) {
    for name in DATABASE {
        let source = from.join(name);
        let target = to.join(name);
        if source.exists() {
            std::fs::copy(&source, &target).unwrap();
        } else if target.exists() {
            std::fs::remove_file(&target).unwrap();
        }
    }
}

/// Release a runtime and wait for its broker tasks to let go of the exclusive key store.
pub async fn release(runtime: Arc<EndpointRuntime>, dir: &Path) {
    drop(runtime);
    drop(governance::keys(dir).await);
}

/// The value `probe` yields once it yields one, within 90 seconds.
#[track_caller]
pub fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> impl Future<Output = T> {
    let caller = std::panic::Location::caller();
    async move {
        let found = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                if let Some(value) = probe().await {
                    return value;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        match found {
            Ok(value) => value,
            Err(_) => panic!("the condition at {caller} did not hold within 90 seconds"),
        }
    }
}

/// Snapshot the database of the member daemon in `dir` (released from `runtime`), reopen it and
/// let `after` keep working on it, then bring the disk back from the snapshot (the key store's
/// counter does not go back) and reopen it attached to the broker at `address`.
pub async fn restore(
    runtime: Arc<EndpointRuntime>,
    dir: &Path,
    address: &str,
    after: impl AsyncFnOnce(&Arc<EndpointRuntime>),
) -> Arc<EndpointRuntime> {
    let snapshot = tempfile::tempdir().unwrap();
    release(runtime, dir).await;
    copy_database(dir, snapshot.path());
    let runtime = Arc::new(governance::open_runtime(dir).await);
    runtime.start_remote_broker(address).await.unwrap();
    after(&runtime).await;
    release(runtime, dir).await;
    copy_database(snapshot.path(), dir);
    let runtime = Arc::new(governance::open_runtime(dir).await);
    assert_eq!(
        runtime.endpoint().startup_state(),
        rtk_sdk::StartupState::Restored
    );
    runtime.start_remote_broker(address).await.unwrap();
    runtime
}
