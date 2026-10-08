#[path = "common/dedup_lookup.rs"]
mod lookup;

#[tokio::test]
async fn fresh_append_after_4000_entries_uses_the_dedup_index() {
    let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
    let journal = rtk_store::SqliteJournalStore::in_memory().unwrap();
    lookup::seed(&primary, &journal).await;
    lookup::fresh_append(&primary, &journal).await;
}
