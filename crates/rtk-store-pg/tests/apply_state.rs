#[path = "../../rtk-store/tests/common/apply_state.rs"]
mod apply_state;
#[path = "../../rtk-store/tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
mod support;
#[tokio::test]
async fn postgres_domain_tables_and_burn_commit_with_journal_progress() {
    let mut cluster = match rtk_testkit::PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let jd = cluster.create_database().await;
    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 4))
        .await
        .unwrap();
    let journal =
        rtk_store_pg::PostgresJournalStore::from_pool(tls.pool(cluster.config(&jd), 4), &primary)
            .await
            .unwrap();
    apply_state::conformance(
        &primary,
        &journal,
        common::claim(rtk_types::RequestId::from_bytes([124; 16])),
    )
    .await;
}
