#[path = "common/journals.rs"]
mod journals;
#[tokio::test]
async fn sqlite_journal_first_replay_signatures_and_lost_evidence() {
    journals::protocol(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
}
