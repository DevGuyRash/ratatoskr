use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, Seq, SpaceId};
use std::{future::Future, task::Poll};
fn lease() -> SequencerLease {
    SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]))
}
#[tokio::test]
async fn group_crash_child() {
    let Ok(path) = std::env::var("RTK_GROUP_CRASH_DB") else {
        return;
    };
    let store = SqlitePrimaryStore::open(path).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let mut blocker = store.sequenced(space, lease()).await.unwrap();
    blocker
        .append_ciphertext(DedupKey([2; 32]), vec![2])
        .await
        .unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    let acknowledged = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    for n in 3..=11u8 {
        let store = store.clone();
        let acknowledged = acknowledged.clone();
        let mut job = Box::pin(async move {
            let mut tx = store.sequenced(space, lease()).await.unwrap();
            acknowledged.acquire().await.unwrap().forget();
            tx.append_ciphertext(DedupKey([n; 32]), vec![n])
                .await
                .unwrap();
            // All these jobs were queued behind the blocker and share the next batch.
            rtk_env::failpoints::set(
                "sqlite.before_group_commit",
                rtk_env::failpoints::Action::Crash,
            );
            tx.commit().await.unwrap();
            panic!("an uncommitted batch must never acknowledge");
        });
        std::future::poll_fn(|cx| {
            assert!(job.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        jobs.spawn(job);
    }
    blocker.commit().await.unwrap();
    eprintln!("child observed durable write 2");
    acknowledged.add_permits(9);
    if let Some(job) = jobs.join_next().await {
        job.unwrap();
    }
}
#[tokio::test]
async fn crash_mid_group_keeps_every_acknowledged_write_and_retries_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let space = SpaceId::from_bytes([1; 16]);
    let store = SqlitePrimaryStore::open(&path).unwrap();
    store
        .advance_generation(space, lease().generation, lease().holder)
        .await
        .unwrap();
    let mut tx = store.sequenced(space, lease()).await.unwrap();
    tx.append_ciphertext(DedupKey([1; 32]), vec![1])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(store);
    let binary = std::env::current_exe().unwrap();
    #[cfg(unix)]
    let mut command = {
        let mut command = tokio::process::Command::new("sh");
        command
            .args(["-c", r#"ulimit -c 0; exec "$@""#, "rtk-group-crash"])
            .arg(binary);
        command
    };
    #[cfg(not(unix))]
    let mut command = tokio::process::Command::new(binary);
    let child = command
        .args(["--exact", "group_crash_child", "--nocapture"])
        .env("RTK_GROUP_CRASH_DB", &path)
        .kill_on_drop(true)
        .output();
    let result = tokio::time::timeout(std::time::Duration::from_secs(20), child)
        .await
        .unwrap()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("sqlite.before_group_commit"));
    assert!(!stderr.contains("an uncommitted batch must never acknowledge"));
    assert!(stderr.contains("child observed durable write 2"));
    let store = SqlitePrimaryStore::open(&path).unwrap();
    let rows = store.read_space_from(space, Seq(0), 100).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].ciphertext, vec![1]);
    assert_eq!(rows[1].ciphertext, vec![2]);
    for n in 1..=11u8 {
        let mut tx = store.sequenced(space, lease()).await.unwrap();
        assert_eq!(
            tx.append_ciphertext(DedupKey([n; 32]), vec![n])
                .await
                .unwrap()
                .seq,
            Seq(n as u64)
        );
        tx.commit().await.unwrap();
    }
    assert_eq!(
        store
            .read_space_from(space, Seq(0), 100)
            .await
            .unwrap()
            .len(),
        11
    );
}
