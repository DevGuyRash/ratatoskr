mod support;
use rtk_proto::{BrokerId, DedupKey, EntryHash, Scope};
use rtk_store::{JournalStore, PrimaryStore, SequencedTxn, SequencerLease};
use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
use rtk_testkit::PgCluster;
use rtk_types::{Generation, Seq, SpaceId};

fn space(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}
fn broker(n: u8) -> BrokerId {
    BrokerId::from_bytes([n; 32])
}

#[tokio::test]
async fn postgres_primary_and_journal_share_the_fence_and_cas_contract() {
    let mut cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let database = cluster.create_database().await;
    let tls = support::TlsPools::configure(&mut cluster).await;
    let config = cluster.config(&database);
    let primary = PostgresPrimaryStore::from_pool(tls.pool(config.clone(), 4))
        .await
        .unwrap();
    let journal = PostgresJournalStore::from_pool(tls.pool(config, 4), &primary)
        .await
        .unwrap();
    cas::conformance(journal.clone()).await;
    let s = space(21);
    let lease = SequencerLease::new(Generation(1), broker(21));
    primary.ensure_space(s).await.unwrap();
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut txn = primary.sequenced(s, lease).await.unwrap();
    txn.append_ciphertext(DedupKey([1; 32]), b"cipher".to_vec())
        .await
        .unwrap();
    txn.commit().await.unwrap();
    assert_eq!(
        primary.read_space_from(s, Seq(1), 8).await.unwrap().len(),
        1
    );

    let scope = Scope::Space(s);
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let result = journal
        .append_cas(
            scope,
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([2; 32]),
            b"event".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(result, rtk_store::AppendOutcome::Committed(_)));
    assert!(matches!(
        journal
            .append_cas(
                scope,
                2,
                rtk_store::SequencerLease::new(Generation(0), broker(21)),
                EntryHash::GENESIS,
                DedupKey([3; 32]),
                b"late".to_vec()
            )
            .await,
        Err(rtk_store::StoreError::Fenced)
    ));
}

#[path = "../../rtk-store/tests/common/mod.rs"]
mod common;

#[tokio::test]
async fn shared_primary_conformance() {
    let mut cluster = match PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let db = cluster.create_database().await;
    let tls = support::TlsPools::configure(&mut cluster).await;
    // Each fenced transaction must make progress without a second checkout.
    let store = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 1))
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(45), common::primary(store))
        .await
        .expect("the single primary connection can serve all transaction reads");
}

#[path = "../../rtk-store/tests/common/cas.rs"]
mod cas;
