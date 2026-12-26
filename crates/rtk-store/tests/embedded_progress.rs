//! PRD §5.1, §19. An observation follows the commit even when its reply is lost.
use rtk_proto::BrokerId;
use rtk_store::{JournalStore, PrimaryStore, Scope, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{Generation, SpaceId};

#[tokio::test]
async fn embedded_progress_distinguishes_failures_from_rollback() {
    // The failpoint is process-wide. Exercise both writers in order.
    failed_writes_never_look_like_a_restore().await;
    an_older_local_journal_is_detected_on_its_own().await;
}

async fn failed_writes_never_look_like_a_restore() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let path = disk.path().join("primary.db");
    let record = disk.path().join("observations").join("primary");
    let open = || SqlitePrimaryStore::open_observed(&path, &record).unwrap();
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(record.parent().unwrap()).unwrap();
    #[cfg(not(windows))]
    std::fs::create_dir(record.parent().unwrap()).unwrap();
    let (store, restored) = open();
    assert!(!restored);
    let space = SpaceId::from_bytes([1; 16]);
    let holder = BrokerId::from_bytes([1; 32]);
    rtk_env::failpoints::set(
        "sqlite.before_group_commit",
        rtk_env::failpoints::Action::Error,
    );
    let result = store.advance_generation(space, Generation(1), holder).await;
    rtk_env::failpoints::remove("sqlite.before_group_commit");
    assert!(result.is_err());
    drop(store);
    let (store, restored) = open();
    assert!(!restored);
    store
        .advance_generation(space, Generation(1), holder)
        .await
        .unwrap();

    // A full disk during replacement must leave the old observation intact. No
    // acknowledgment, even on an otherwise identical retry, until it can be recorded.
    let previous = std::fs::read(&record).unwrap();
    rtk_env::failpoints::set("sqlite.progress_sync", rtk_env::failpoints::Action::Error);
    for _ in 0..2 {
        let result = store.advance_generation(space, Generation(2), holder).await;
        assert!(matches!(result, Err(rtk_store::StoreError::CommitUnknown)));
        assert_eq!(std::fs::read(&record).unwrap(), previous);
    }
    rtk_env::failpoints::remove("sqlite.progress_sync");
    drop(store);
    let (store, restored) = open();
    assert!(!restored);
    assert_ne!(std::fs::read(&record).unwrap(), previous);
    drop(store);
    assert!(!open().1);
}

async fn an_older_local_journal_is_detected_on_its_own() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let path = disk.path().join("journal.db");
    let record = disk.path().join("journal.version");
    let open = || SqliteJournalStore::open_observed(&path, &record).unwrap();
    let holder = BrokerId::from_bytes([1; 32]);
    let (journal, restored) = open();
    assert!(!restored);
    journal
        .advance_generation(Scope::Deployment, Generation(1), holder)
        .await
        .unwrap();
    drop(journal);
    let old = std::fs::read(&path).unwrap();
    let (journal, restored) = open();
    assert!(!restored);
    journal
        .advance_generation(Scope::Deployment, Generation(2), holder)
        .await
        .unwrap();
    drop(journal);
    std::fs::write(&path, old).unwrap();
    assert!(open().1);
}
