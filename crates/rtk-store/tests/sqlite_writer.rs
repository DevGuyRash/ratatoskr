use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, SqlitePrimaryStore};
use rtk_types::{Generation, Seq, SpaceId};
use std::future::Future;
use std::num::NonZeroU16;
use std::task::Poll;
use std::time::Duration;

fn commits(path: &std::path::Path) -> usize {
    let bytes = std::fs::read(format!("{}-wal", path.display())).unwrap();
    if bytes.len() < 32 {
        return 0;
    }
    let page = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    bytes[32..]
        .chunks_exact(page + 24)
        .filter(|frame| frame[4..8] != [0, 0, 0, 0])
        .count()
}

#[tokio::test]
async fn wal_readers_remain_responsive_and_queued_spaces_share_fair_group_commits() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("shard.db");
    let store = SqlitePrimaryStore::open(&path).unwrap();
    let a = SpaceId::from_bytes([1; 16]);
    let b = SpaceId::from_bytes([2; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    for s in [a, b] {
        store
            .advance_generation(s, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    store.set_weight(a, NonZeroU16::new(2).unwrap()).unwrap();
    let baseline = commits(&path);
    let mut blocker = store.sequenced(a, lease).await.unwrap();
    blocker
        .append_ciphertext(DedupKey([0; 32]), vec![0])
        .await
        .unwrap();
    let rows = tokio::time::timeout(Duration::from_secs(2), store.read_space_from(a, Seq(0), 10))
        .await
        .unwrap()
        .unwrap();
    assert!(
        rows.is_empty(),
        "WAL reader must see committed state while a writer is paused"
    );
    let (order_tx, mut order_rx) = tokio::sync::mpsc::channel(12);
    let mut jobs = tokio::task::JoinSet::new();
    for (s, n) in (1..=6u8).map(|n| (a, n)).chain((7..=12).map(|n| (b, n))) {
        let store = store.clone();
        let order = order_tx.clone();
        let mut job = Box::pin(async move {
            let mut txn = store.sequenced(s, lease).await.unwrap();
            order.send(s).await.unwrap();
            txn.append_ciphertext(DedupKey([n; 32]), vec![n])
                .await
                .unwrap();
            txn.commit().await.unwrap();
        });
        // Poll admission while the blocker owns the writer. This deterministically queues
        // every transaction before it is allowed to drain the next group.
        std::future::poll_fn(|cx| {
            assert!(job.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        jobs.spawn(job);
    }
    blocker.commit().await.unwrap();
    while let Some(job) = jobs.join_next().await {
        job.unwrap();
    }
    assert_eq!(
        commits(&path) - baseline,
        2,
        "one blocker commit, one shared durable group"
    );
    let mut order = Vec::new();
    for _ in 0..12 {
        order.push(order_rx.recv().await.unwrap());
    }
    assert_eq!(&order[..9], &[a, a, b, a, a, b, a, a, b]);
    assert_eq!(store.read_space_from(a, Seq(0), 20).await.unwrap().len(), 7);
    assert_eq!(store.read_space_from(b, Seq(0), 20).await.unwrap().len(), 6);
}
