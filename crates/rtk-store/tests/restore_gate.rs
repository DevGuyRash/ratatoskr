#[path = "common/restore_gate.rs"]
mod gate;
#[tokio::test]
async fn sqlite_enforces_restore_and_keeps_the_gate_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let primary = rtk_store::SqlitePrimaryStore::open(&path).unwrap();
    let journal = rtk_store::SqliteJournalStore::in_memory().unwrap();
    gate::gate(&primary, &journal).await;
    drop(primary);
    gate::verify_restart(&rtk_store::SqlitePrimaryStore::open(&path).unwrap()).await;
}
