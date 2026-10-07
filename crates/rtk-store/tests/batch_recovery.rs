use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, Seq, SpaceId};
use std::future::Future;
use std::task::Poll;
#[tokio::test]
async fn whole_transaction_rollback_does_not_poison_the_next_group() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let primary = SqlitePrimaryStore::open(&path).unwrap();
    let observer = rusqlite::Connection::open(&path).unwrap();
    observer.execute_batch("CREATE TRIGGER force_rollback BEFORE INSERT ON registers BEGIN SELECT RAISE(ROLLBACK,'storage failure'); END").unwrap();
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    let spaces = [1, 2, 3].map(|n| SpaceId::from_bytes([n; 16]));
    for s in spaces {
        primary
            .advance_generation(s, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    let blocker = primary.sequenced(spaces[0], lease).await.unwrap();
    let failed_store = primary.clone();
    let good_store = primary.clone();
    let mut failed = Box::pin(async move {
        let mut tx = failed_store.sequenced(spaces[1], lease).await.unwrap();
        tx.append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap();
        assert!(
            tx.put(StateTable::Registers, DedupKey([1; 32]), vec![1])
                .await
                .is_err()
        );
    });
    let mut good = Box::pin(async move {
        let mut tx = good_store.sequenced(spaces[2], lease).await.unwrap();
        tx.append_ciphertext(DedupKey([2; 32]), vec![2])
            .await
            .unwrap();
        tx.commit().await
    });
    std::future::poll_fn(|cx| {
        assert!(failed.as_mut().poll(cx).is_pending());
        assert!(good.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    blocker.commit().await.unwrap();
    let (_, result) = tokio::join!(failed, good);
    result.expect("a later transaction needs a fresh BEGIN after whole-transaction rollback");
    assert!(
        primary
            .read_space_from(spaces[1], Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        primary
            .read_space_from(spaces[2], Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1
    );
}
