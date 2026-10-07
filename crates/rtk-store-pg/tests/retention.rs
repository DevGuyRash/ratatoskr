#[path = "../../rtk-store/tests/common/retention.rs"]
mod retention;
mod support;
#[tokio::test]
async fn postgres_ingest_retention() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    retention::conformance(&primary).await;
}
