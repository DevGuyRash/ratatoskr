#[path = "common/mod.rs"]
#[allow(dead_code)]
mod common;
#[path = "common/commit_races.rs"]
mod races;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
#[tokio::test]
async fn dedup_after_the_head_read_is_applied_before_return() {
    let _serial = SERIAL.lock().await;
    races::retry(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
}
#[tokio::test]
async fn retry_after_unknown_does_not_revalidate_committed_state() {
    let _serial = SERIAL.lock().await;
    races::retry_skips_stale_validator(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
}
#[tokio::test]
async fn gap_selection_re_reads_claims_under_the_write_lock() {
    let _serial = SERIAL.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let primary = rtk_store::SqlitePrimaryStore::open(dir.path().join("primary")).unwrap();
    races::gap(
        &primary,
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
        common::claim(rtk_types::RequestId::from_bytes([122; 16])),
    )
    .await;
}
#[tokio::test]
async fn denied_event_does_not_undo_the_committed_replay() {
    let _serial = SERIAL.lock().await;
    races::rejected_after_replay(
        &rtk_store::SqlitePrimaryStore::in_memory().unwrap(),
        &rtk_store::SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
}
