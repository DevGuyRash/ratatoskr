#[path = "common/cancellation.rs"]
mod cancellation;
#[tokio::test]
async fn sqlite_cancelled_operation_cannot_commit_later() {
    cancellation::conformance(&rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
}

#[tokio::test]
async fn sqlite_cancelled_apply_operation_cannot_commit_later() {
    cancellation::apply_conformance(&rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
}
