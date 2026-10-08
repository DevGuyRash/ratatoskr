#[path = "../../rtk-store/tests/common/restore_gate.rs"]
mod gate;
mod support;
#[tokio::test]
async fn postgres_enforces_restore_and_keeps_the_gate_across_restart() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let pool = tls.pool(cluster.config(&database), 4);
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pool.clone())
        .await
        .unwrap();
    let journal_db = cluster.create_database().await;
    let journal = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool(cluster.config(&journal_db), 4),
        &primary,
    )
    .await
    .unwrap();
    use rtk_store::{PrimaryStore, RestoreStore, SequencedTxn};
    let space = rtk_types::SpaceId::from_bytes([99; 16]);
    let lease = rtk_store::SequencerLease::new(
        rtk_types::Generation(1),
        rtk_proto::BrokerId::from_bytes([99; 32]),
    );
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let tx = primary.sequenced(space, lease).await.unwrap();
    assert!(
        pool.get()
            .await
            .unwrap()
            .query_one("SELECT xmax::text = '0' FROM restore_gate", &[])
            .await
            .unwrap()
            .get::<_, bool>(0),
        "live writers must not lock the global gate tuple"
    );
    let decision = rtk_store::RestoreDecision::FailClosed {
        failures: vec![(
            rtk_store::JournalKind::Authority,
            rtk_store::RestoreFailure::Unavailable,
        )],
        evidence_gaps: vec![],
    };
    let mut closing = Box::pin(primary.set_restore_decision(&decision));
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut closing)
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
    closing.await.unwrap();
    assert!(primary.sequenced(space, lease).await.is_err());
    primary
        .set_restore_decision(&rtk_store::RestoreDecision::Serve)
        .await
        .unwrap();
    gate::gate(&primary, &journal).await;
    drop(primary);
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE restore_gate SET refusal='journal-unavailable' WHERE local_only",
            &[],
        )
        .await
        .unwrap();
    pool.close();
    cluster.stop("primary").await;
    cluster.restart("primary").await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 4))
            .await
            .unwrap();
    gate::verify_restart(&primary).await;
}
