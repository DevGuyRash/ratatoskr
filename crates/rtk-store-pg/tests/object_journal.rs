#[path = "../../rtk-store/tests/common/qualified_journal.rs"]
mod qualified;
#[path = "../../rtk-store/tests/common/object_server.rs"]
mod server;
mod support;
#[tokio::test]
async fn qualified_object_journal_restores_a_real_postgres_primary() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let database = cluster.create_database().await;
    let restored_db = cluster.create_database().await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 4))
            .await
            .unwrap();
    let restored =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&restored_db), 4))
            .await
            .unwrap();
    let (endpoint, _state, task, client) = server::fake_s3().await;
    let journal = rtk_store::ObjectJournalStore::new_independent(
        &endpoint,
        client,
        server::key(),
        server::deployment(),
        std::sync::Arc::new(rtk_env::SystemClock),
    )
    .await
    .unwrap();
    qualified::restore(&primary, &restored, &journal).await;
    task.abort();
    let _ = task.await;
}
