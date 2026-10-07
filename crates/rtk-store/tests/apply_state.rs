#[path = "common/apply_state.rs"]
mod apply_state;
#[path = "common/mod.rs"]
#[allow(dead_code)]
mod common;
#[tokio::test]
async fn sqlite_domain_tables_and_burn_commit_with_journal_progress() {
    apply_state::conformance(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
        common::claim(rtk_types::RequestId::from_bytes([124; 16])),
    )
    .await;
}
