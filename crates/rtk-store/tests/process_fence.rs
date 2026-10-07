#[path = "common/process_fence.rs"]
mod fencing;
use rtk_store::{JournalStore, PrimaryStore, Scope, SqliteJournalStore, SqlitePrimaryStore};
#[tokio::test]
async fn fence_child() {
    let Ok(mode) = std::env::var("RTK_STORE_TEST_ROLE") else {
        return;
    };
    let primary =
        SqlitePrimaryStore::open(std::env::var("RTK_STORE_TEST_PRIMARY").unwrap()).unwrap();
    let journal =
        SqliteJournalStore::open(std::env::var("RTK_STORE_TEST_JOURNAL").unwrap()).unwrap();
    fencing::child(primary, journal, &mode).await;
}
#[tokio::test]
async fn sqlite_two_processes_pause_commit_then_fence_old_holder() {
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.db");
    let journal_path = dir.path().join("journal.db");
    let primary = SqlitePrimaryStore::open(&primary_path).unwrap();
    let journal = SqliteJournalStore::open(&journal_path).unwrap();
    let lease = fencing::lease(1);
    primary
        .advance_generation(fencing::space(), lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(
            Scope::Space(fencing::space()),
            lease.generation,
            lease.holder,
        )
        .await
        .unwrap();
    fencing::processes(&[
        (
            "RTK_STORE_TEST_PRIMARY",
            primary_path.to_string_lossy().into_owned(),
        ),
        (
            "RTK_STORE_TEST_JOURNAL",
            journal_path.to_string_lossy().into_owned(),
        ),
    ])
    .await;
    let rows = primary
        .read_space_from(fencing::space(), rtk_types::Seq(0), 10)
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].generation, lease.generation);
    assert_eq!(rows[1].generation, fencing::lease(2).generation);
}
