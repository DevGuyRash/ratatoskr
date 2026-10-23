//! Safe rejoin through the daemon (PRD §4.6): a member endpoint whose database came back from a
//! snapshot discards its group state, asks an `invite` holder for readmission with a fresh leaf
//! through the broker, joins through the Welcome it is handed, and reads the space again — all
//! driven by the daemons' upkeep tasks, with no caller stepping the protocol.
#![cfg(unix)]
#[path = "support/ops_l_api.rs"]
mod api;
#[path = "support/governance.rs"]
mod governance;

use rtk_sdk::{SpaceState, StartupState};
use std::{path::Path, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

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
async fn release(runtime: Arc<rtkd_core::endpoint::EndpointRuntime>, dir: &Path) {
    drop(runtime);
    drop(governance::keys(dir).await);
}

async fn eventually<T>(mut probe: impl AsyncFnMut() -> Option<T>) -> T {
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            if let Some(value) = probe().await {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("condition reached")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_member_is_readmitted_with_a_fresh_leaf_by_the_upkeep_tasks() {
    let fixture = governance::Fixture::with_members(2).await;
    let governance::Fixture {
        dirs,
        mut members,
        space,
        broker,
        address,
        ..
    } = fixture;
    let thread = members[0]
        .endpoint()
        .space_info(space)
        .await
        .unwrap()
        .main_thread;

    // A snapshot of Bob's database, after which he keeps working.
    let bob_dir = dirs[1].path().to_owned();
    let snapshot = tempfile::tempdir().unwrap();
    release(members.pop().unwrap(), &bob_dir).await;
    copy_database(&bob_dir, snapshot.path());
    let bob = Arc::new(governance::open_runtime(&bob_dir).await);
    bob.start_remote_broker(&address).await.unwrap();
    let id = bob
        .endpoint()
        .send_text(space, thread, "sent after the snapshot".into())
        .await
        .unwrap();
    bob.sequencer()
        .await
        .unwrap()
        .wait_accepted(id, governance::WAIT)
        .await
        .unwrap();

    // The disk comes back from the snapshot; the key store's counter does not go back.
    release(bob, &bob_dir).await;
    copy_database(snapshot.path(), &bob_dir);
    let bob = Arc::new(governance::open_runtime(&bob_dir).await);
    assert_eq!(bob.endpoint().startup_state(), StartupState::Restored);
    assert_eq!(
        bob.endpoint().space_info(space).await.unwrap().state,
        SpaceState::Rejoining
    );
    bob.start_remote_broker(&address).await.unwrap();
    members.push(bob.clone());

    let owner = api::Api::start(dirs[0].path(), members[0].clone()).await;
    let restored = api::Api::start(&bob_dir, bob.clone()).await;
    let stop = CancellationToken::new();
    let owner_upkeep = tokio::spawn(rtkd_core::maintenance::run(owner.context(), stop.clone()));
    let restored_upkeep = tokio::spawn(rtkd_core::maintenance::run(
        restored.context(),
        stop.clone(),
    ));

    // Bob's daemon asks, Alice's daemon readmits, and Bob joins with a fresh leaf.
    eventually(async || {
        (bob.endpoint().space_info(space).await.ok()?.state == SpaceState::Active).then_some(())
    })
    .await;
    let alice = members[0].clone();
    let id = alice
        .endpoint()
        .send_text(space, thread, "after the readmission".into())
        .await
        .unwrap();
    let seq = alice
        .sequencer()
        .await
        .unwrap()
        .wait_accepted(id, governance::WAIT)
        .await
        .unwrap();
    let message = alice.endpoint().sent_ref(id).await.unwrap();
    eventually(async || (bob.endpoint().space_info(space).await.ok()?.cursor >= seq).then_some(()))
        .await;
    assert!(
        bob.endpoint().body(message).await.is_ok(),
        "the readmitted device reads what is sent after its readmission"
    );
    // With every space rejoined, the feeds and execution evidence resynchronize and the hold on
    // E2/E3 work ends (§4.6 step 5).
    eventually(async || (!bob.endpoint().resync_pending().await.ok()?).then_some(())).await;
    // Its new leaf replaced the old one: Alice's roster holds Bob's device once.
    let info = alice.endpoint().space_info(space).await.unwrap();
    assert_eq!(
        info.devices
            .iter()
            .filter(|device| **device == bob.device())
            .count(),
        1
    );
    stop.cancel();
    owner_upkeep.await.unwrap();
    restored_upkeep.await.unwrap();
    owner.close().await;
    restored.close().await;
    drop((alice, bob, members));
    broker.shutdown().await;
}
