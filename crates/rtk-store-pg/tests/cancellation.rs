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
