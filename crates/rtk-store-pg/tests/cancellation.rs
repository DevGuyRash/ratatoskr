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
