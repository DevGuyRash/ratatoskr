#[path = "../../rtk-store/tests/common/ambiguity.rs"]
mod ambiguity;
mod support;
#[tokio::test]
async fn postgres_primary_commit_ack_loss_is_unknown_and_retry_deduplicates() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 4))
        .await
        .unwrap();
    ambiguity::committed_ack_loss(&primary).await;
}

#[tokio::test]
async fn actual_lost_postgres_commit_response_is_unknown_for_primary_and_journal() {
    use rtk_proto::BrokerId;
    use rtk_store::*;
    use rtk_types::{Generation, HasOutcome, Seq, SpaceId};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let loss = Arc::new(AtomicBool::new(false));
    let pool = tls.pool_with_commit_loss(cluster.config(&database), loss.clone());
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool)
        .await
        .unwrap();
    let space = SpaceId::from_bytes([95; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([96; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([97; 32]), vec![97])
        .await
        .unwrap();
    loss.store(true, Ordering::SeqCst);
    let error = tx.commit().await.unwrap_err();
    assert!(
        !loss.load(Ordering::SeqCst),
        "transport dropped the real COMMIT response"
    );
    assert_eq!(
        primary
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        1,
        "server committed"
    );
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    let journal_db = cluster.create_database().await;
    let journal = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool_with_commit_loss(cluster.config(&journal_db), loss.clone()),
        &primary,
    )
    .await
    .unwrap();
    journal
        .advance_generation(Scope::Space(space), lease.generation, lease.holder)
        .await
        .unwrap();
    loss.store(true, Ordering::SeqCst);
    let error = journal
        .append_cas(
            Scope::Space(space),
            1,
            lease,
            EntryHash::GENESIS,
            DedupKey([98; 32]),
            vec![98],
        )
        .await
        .unwrap_err();
    assert!(!loss.load(Ordering::SeqCst));
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    assert_eq!(journal.head(Scope::Space(space)).await.unwrap().position, 1);
    assert!(matches!(
        journal
            .append_cas(
                Scope::Space(space),
                1,
                lease,
                EntryHash::GENESIS,
                DedupKey([98; 32]),
                vec![98]
            )
            .await
            .unwrap(),
        AppendOutcome::Deduplicated(_)
    ));
}

#[tokio::test]
async fn postgres_distinguishes_explicit_rollback_from_unknown_completion() {
    use rtk_store::*;
    use rtk_types::{Generation, HasOutcome, SpaceId};
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let pool = tls.pool(cluster.config(&db), 4);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool.clone())
        .await
        .unwrap();
    let client = pool.get().await.unwrap();
    let space = SpaceId::from_bytes([13; 16]);
    let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([13; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    client.batch_execute("CREATE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'deferred commit response' USING ERRCODE='23514'; END $$; CREATE CONSTRAINT TRIGGER commit_response AFTER INSERT ON space_log DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_at_commit();").await.unwrap();
    for (code, expected) in [("23514", "failed"), ("40003", "outcome-unknown")] {
        client.batch_execute(&format!("CREATE OR REPLACE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'deferred commit response' USING ERRCODE='{code}'; END $$;")).await.unwrap();
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        tx.append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap();
        assert_eq!(
            tx.commit().await.unwrap_err().outcome().to_string(),
            expected
        );
    }
}
