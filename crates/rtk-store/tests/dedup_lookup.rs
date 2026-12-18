#[path = "common/dedup_lookup.rs"]
mod lookup;

#[tokio::test]
async fn fresh_append_cost_is_independent_of_journal_length() {
    for entries in lookup::LENGTHS {
        let primary = rtk_store::SqlitePrimaryStore::in_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.db");
        let journal = rtk_store::SqliteJournalStore::open(&path).unwrap();
        lookup::seed(&primary, &journal, entries).await;
        // An already-applied, unrelated body is not an input to this append. Poison it so
        // falling back to decoding the historical pages cannot hide behind the wrapper's count.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("UPDATE journal_entries SET body=X'00' WHERE position=1", [])
            .unwrap();
        lookup::fresh_append(&primary, &journal, entries).await;
    }
}
