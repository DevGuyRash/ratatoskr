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
    gate::gate(&primary, &journal).await;
    drop(primary);
    pool.close();
    cluster.stop("primary").await;
    cluster.restart("primary").await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 4))
            .await
            .unwrap();
    gate::verify_restart(&primary).await;
}
