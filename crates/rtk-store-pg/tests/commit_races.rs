#[path = "../../rtk-store/tests/common/mod.rs"]
#[allow(dead_code)]
mod common;
#[path = "../../rtk-store/tests/common/commit_races.rs"]
mod races;
mod support;
#[tokio::test]
async fn journal_retry_and_gap_selection_use_the_locked_state() {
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
    races::retry(&primary, &journal).await;
    races::retry_skips_stale_validator(&primary, &journal).await;
    races::rejected_after_replay(&primary, &journal).await;
    races::gap(
        &primary,
        &journal,
        common::claim(rtk_types::RequestId::from_bytes([122; 16])),
    )
    .await;
}
