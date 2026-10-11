#[path = "../../rtk-store/tests/common/journals.rs"]
mod journals;
mod support;
#[tokio::test]
async fn postgres_allows_e2_to_e3_downgrade_and_refuses_the_reverse() {
    let mut cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL is required for the class-floor regression");
    let tls = support::TlsPools::configure(&mut cluster).await;
    let primary_db = cluster.create_database().await;
    let evidence_db = cluster.create_database().await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&primary_db), 4))
            .await
            .unwrap();
    let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool(cluster.config(&evidence_db), 4),
        &primary,
    )
    .await
    .unwrap();
    journals::effect_class_floor(&primary, &evidence).await;
}
#[tokio::test]
async fn postgres_journal_first_replay_signatures_and_lost_evidence() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let primary_db = cluster.create_database().await;
    let backup_db = cluster.create_database().await;
    let auth_db = cluster.create_database().await;
    let evidence_db = cluster.create_database().await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&primary_db), 4))
            .await
            .unwrap();
    let backup =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&backup_db), 4))
            .await
            .unwrap();
    let auth = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool(cluster.config(&auth_db), 4),
        &primary,
    )
    .await
    .unwrap();
    let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool(cluster.config(&evidence_db), 4),
        &primary,
    )
    .await
    .unwrap();
    journals::protocol(&primary, &backup, &auth, &evidence).await;
}
