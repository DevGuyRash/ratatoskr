#[path = "../../rtk-store/tests/common/cancellation.rs"]
mod cancellation;
mod support;
#[tokio::test]
async fn postgres_cancelled_operation_cannot_commit_later() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    cancellation::conformance(&primary).await;
    cancellation::apply_conformance(&primary).await;
}

/// A caller that stopped waiting leaves its statement running. Whoever comes next must not get that
/// connection and wait for the statement as well.
#[tokio::test]
async fn a_read_given_up_does_not_hold_up_the_next_one() {
    use rtk_store::PrimaryStore;
    use rtk_types::{DeviceId, SpaceId};
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 1))
        .await
        .unwrap();
    let other = tls.pool(cluster.config(&db), 1);
    let mut holder = other.get().await.unwrap();
    let lock = holder.transaction().await.unwrap();
    lock.batch_execute("LOCK TABLE registers IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let blocked = primary.read_register(space, rtk_proto::DedupKey([2; 32]));
    let waited = tokio::time::timeout(std::time::Duration::from_millis(300), blocked).await;
    assert!(waited.is_err(), "the table is locked");
    let free = primary.read_cursor(space, DeviceId::from_bytes([3; 16]));
    let read = tokio::time::timeout(std::time::Duration::from_secs(5), free).await;
    assert_eq!(read.expect("another table is free").unwrap(), None);
    lock.rollback().await.unwrap();
}

/// §15.2. A second writer queued on the same row must not take the
/// only remaining connection from another space.
#[tokio::test]
async fn waiting_for_one_space_keeps_the_other_writer_free() {
    use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease};
    use rtk_types::{Generation, SpaceId};
    use std::time::Duration;

    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([5; 32]));
    let hot = SpaceId::from_bytes([1; 16]);
    let cold = SpaceId::from_bytes([2; 16]);
    for space in [hot, cold] {
        primary
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    let held = primary.sequenced(hot, lease).await.unwrap();
    let mut queued = Box::pin(primary.sequenced(hot, lease));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut queued)
            .await
            .is_err()
    );
    let free = tokio::time::timeout(Duration::from_secs(3), primary.sequenced(cold, lease))
        .await
        .expect("a free row can use the second connection")
        .unwrap();
    free.commit().await.unwrap();
    drop(queued);
    held.commit().await.unwrap();
    primary
        .sequenced(hot, lease)
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
}

#[tokio::test]
async fn a_busy_pool_serves_backlogged_spaces_in_weighted_order() {
    use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease};
    use rtk_types::{Generation, SpaceId};
    use std::{future::poll_fn, num::NonZeroU16, task::Poll};

    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let [gate, a, b] = [1, 2, 3].map(|id| SpaceId::from_bytes([id; 16]));
    let primary = rtk_store_pg::PostgresPrimaryStore::with_weights(
        tls.pool(cluster.config(&db), 1),
        [(b, NonZeroU16::new(2).unwrap())].into(),
    )
    .await
    .unwrap();
    let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([5; 32]));
    for space in [gate, a, b] {
        primary
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
    }
    let held = primary.sequenced(gate, lease).await.unwrap();
    let mut writes: Vec<_> = [a, a, a, b, b, b, b, b, b]
        .into_iter()
        .map(|space| (space, Box::pin(primary.sequenced(space, lease))))
        .collect();
    poll_fn(|cx| {
        for (_, write) in &mut writes {
            assert!(write.as_mut().poll(cx).is_pending());
        }
        Poll::Ready(())
    })
    .await;
    held.commit().await.unwrap();
    let mut order = Vec::new();
    while !writes.is_empty() {
        let (index, txn) = poll_fn(|cx| {
            for (index, (_, write)) in writes.iter_mut().enumerate() {
                if let Poll::Ready(result) = write.as_mut().poll(cx) {
                    return Poll::Ready((index, result.unwrap()));
                }
            }
            Poll::Pending
        })
        .await;
        order.push(writes.remove(index).0);
        txn.commit().await.unwrap();
    }
    assert_eq!(order, [b, a, b, b, a, b, b, a, b]);
}
