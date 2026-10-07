mod support;
use std::time::Duration;

use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{PrimaryStore, SequencedTxn, SequencerLease, StateTable};
use rtk_store_pg::PostgresPrimaryStore;
use rtk_testkit::PgCluster;
use rtk_types::{Generation, Seq, SpaceId};

#[tokio::test]
async fn abandoned_and_failed_transactions_release_locks_and_never_commit_later() {
    let mut cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let db = cluster.create_database().await;
    let tls = support::TlsPools::configure(&mut cluster).await;
    let store = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 1))
        .await
        .unwrap();
    let observer = cluster.connect(&db).await;
    let space = SpaceId::from_bytes([1; 16]);
    let old = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    store
        .advance_generation(space, old.generation, old.holder)
        .await
        .unwrap();

    let txn = store.sequenced(space, old).await.unwrap();
    drop(txn);
    tokio::time::timeout(
        Duration::from_secs(2),
        observer.batch_execute(
            "BEGIN; SET LOCAL lock_timeout = '1s'; SELECT * FROM sequencer FOR UPDATE; ROLLBACK",
        ),
    )
    .await
    .unwrap()
    .expect("a dropped transaction must release its fence lock");

    let mut txn = store.sequenced(space, old).await.unwrap();
    txn.append_ciphertext(DedupKey([1; 32]), b"must roll back".to_vec())
        .await
        .unwrap();
    rtk_env::failpoints::set(
        "sequenced.before_commit",
        rtk_env::failpoints::Action::Error,
    );
    let failed = txn.commit().await;
    rtk_env::failpoints::remove("sequenced.before_commit");
    assert!(failed.is_err());
    store
        .advance_generation(space, Generation(2), BrokerId::from_bytes([2; 32]))
        .await
        .unwrap();
    assert!(
        store
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );

    observer
        .batch_execute(
            "ALTER TABLE receipts ADD CONSTRAINT reject_empty CHECK (octet_length(value) > 0)",
        )
        .await
        .unwrap();
    let new = SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
    let mut txn = store.sequenced(space, new).await.unwrap();
    txn.append_ciphertext(DedupKey([2; 32]), b"also roll back".to_vec())
        .await
        .unwrap();
    assert!(
        txn.put(StateTable::Receipts, DedupKey([1; 32]), vec![])
            .await
            .is_err()
    );
    assert!(txn.commit().await.is_err());
    assert!(
        store
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .is_empty()
    );
    store
        .advance_generation(space, Generation(3), BrokerId::from_bytes([3; 32]))
        .await
        .unwrap();
}
