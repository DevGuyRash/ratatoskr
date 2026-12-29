//! PRD §5.1, §19. An observation follows the commit even when its reply is lost.
use rtk_proto::BrokerId;
use rtk_store::{JournalStore, PrimaryStore, Scope, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::{Generation, SpaceId};

#[tokio::test]
async fn embedded_progress_distinguishes_failures_from_rollback() {
    // The failpoint is process-wide. Exercise both writers in order.
    failed_writes_never_look_like_a_restore().await;
    an_older_local_journal_is_detected_on_its_own().await;
    crash_after_primary_commit().await;
    a_start_that_cannot_catch_up_names_the_record().await;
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

    drop(store);
    let backup = disk.path().join("backup");
    std::fs::copy(&path, &backup).unwrap();
    let (store, restored) = open();
    assert!(!restored);
    // A full disk during the observation commit must leave the old observation intact. No
    // acknowledgment, even on an otherwise identical retry, until it can be recorded.
    rtk_env::failpoints::set("sqlite.progress_sync", rtk_env::failpoints::Action::Error);
    {
        let result = store.advance_generation(space, Generation(2), holder).await;
        assert!(matches!(result, Err(rtk_store::StoreError::CommitUnknown)));
    }
    let db = rusqlite::Connection::open(&path).unwrap();
    let version = || {
        db.query_row("SELECT version FROM rtk_local_progress", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    };
    let last = version();
    for generation in 2..=20 {
        assert!(
            store
                .advance_generation(space, Generation(generation), holder)
                .await
                .is_err()
        );
    }
    assert_eq!(version(), last);
    drop(db);
    rtk_env::failpoints::remove("sqlite.progress_sync");
    drop(store);
    // The record still matches the backup. Opening the newer database catches
    // the lagging record up, after which the same backup must be recognized.
    assert!(
        !SqlitePrimaryStore::open_observed(&backup, &record)
            .unwrap()
            .1
    );
    let (store, restored) = open();
    assert!(!restored);
    drop(store);
    assert!(
        SqlitePrimaryStore::open_observed(&backup, &record)
            .unwrap()
            .1
    );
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

#[tokio::test]
async fn progress_crash_child() {
    let Some(root) = std::env::var_os("RTK_PROGRESS_CRASH_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(root);
    let (store, restored) =
        SqlitePrimaryStore::open_observed(&dir.join("primary.db"), &dir.join("primary.record"))
            .unwrap();
    assert!(!restored);
    rtk_env::failpoints::set("sqlite.progress_sync", rtk_env::failpoints::Action::Crash);
    store
        .advance_generation(
            SpaceId::from_bytes([2; 16]),
            Generation(2),
            BrokerId::from_bytes([1; 32]),
        )
        .await
        .unwrap();
    panic!("writer replied before recording the commit");
}

async fn crash_after_primary_commit() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let path = disk.path().join("primary.db");
    let record = disk.path().join("primary.record");
    let space = SpaceId::from_bytes([2; 16]);
    let holder = BrokerId::from_bytes([1; 32]);
    let (store, _) = SqlitePrimaryStore::open_observed(&path, &record).unwrap();
    store
        .advance_generation(space, Generation(1), holder)
        .await
        .unwrap();
    drop(store);
    let backup = disk.path().join("backup");
    std::fs::copy(&path, &backup).unwrap();

    let mut command =
        tokio::process::Command::from(rtk_testkit::crash_command(std::env::current_exe().unwrap()));
    let output = command
        .args(["--exact", "progress_crash_child", "--nocapture"])
        .env("RTK_PROGRESS_CRASH_DIR", disk.path())
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("sqlite.progress_sync"));
    let (store, restored) = SqlitePrimaryStore::open_observed(&path, &record).unwrap();
    assert!(!restored);
    assert!(matches!(
        store.advance_generation(space, Generation(1), holder).await,
        Err(rtk_store::StoreError::Fenced)
    ));
    drop(store);
    assert!(
        SqlitePrimaryStore::open_observed(&backup, &record)
            .unwrap()
            .1
    );
}

async fn a_start_that_cannot_catch_up_names_the_record() {
    let disk = rtk_testkit::private_tempdir().unwrap();
    let path = disk.path().join("primary.db");
    let record = disk.path().join("record");
    let (store, _) = SqlitePrimaryStore::open_observed(&path, &record).unwrap();
    rtk_env::failpoints::set("sqlite.progress_sync", rtk_env::failpoints::Action::Error);
    let result = store
        .advance_generation(
            SpaceId::from_bytes([1; 16]),
            Generation(1),
            BrokerId::from_bytes([1; 32]),
        )
        .await;
    assert!(result.is_err());
    drop(store);
    let said = SqlitePrimaryStore::open_observed(&path, &record)
        .err()
        .unwrap()
        .to_string();
    rtk_env::failpoints::remove("sqlite.progress_sync");
    assert!(
        said.contains(&*record.to_string_lossy()) && said.contains("free space"),
        "{said}"
    );
}
