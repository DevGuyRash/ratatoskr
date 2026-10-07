mod support;
use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::Generation;
#[tokio::test]
async fn an_unheaded_sql_entry_cannot_manufacture_a_deduplicated_commit() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let pd = cluster.create_database().await;
    let jd = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&pd), 2))
        .await
        .unwrap();
    let journal =
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(cluster.config(&jd), 2), &primary)
            .await
            .unwrap();
    let scope = Scope::Deployment;
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([71; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let orphan = JournalEntry::new(
        scope,
        1,
        lease.generation,
        EntryHash::GENESIS,
        DedupKey([71; 32]),
        vec![71],
    )
    .unwrap();
    cluster
        .connect(&jd)
        .await
        .execute(
            "INSERT INTO journal_entries VALUES ($1,1,1,$2,$3,$4,$5)",
            &[
                &rtk_codec::to_vec(&scope).unwrap(),
                &EntryHash::GENESIS.0.as_slice(),
                &orphan.dedup_key().0.as_slice(),
                &orphan.body(),
                &orphan.hash().0.as_slice(),
            ],
        )
        .await
        .unwrap();
    assert!(journal.read_from(scope, 1, 10).await.unwrap().is_empty());
    assert!(matches!(
        journal
            .append_cas(
                scope,
                1,
                lease,
                EntryHash::GENESIS,
                orphan.dedup_key(),
                orphan.body().to_vec()
            )
            .await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
}
