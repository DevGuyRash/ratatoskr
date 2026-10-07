#[path = "common/retention.rs"]
mod retention;
#[tokio::test]
async fn sqlite_ingest_retention() {
    retention::conformance(&rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
}
