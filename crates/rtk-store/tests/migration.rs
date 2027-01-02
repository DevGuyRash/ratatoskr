#[test]
fn unmarked_primary_is_refused_without_modifying_the_database() {
    use rtk_types::{HasOutcome, Outcome};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection.execute_batch("CREATE TABLE sequenced_dedup(space_id BLOB NOT NULL,dedup_key BLOB NOT NULL,value BLOB NOT NULL,PRIMARY KEY(space_id,dedup_key));").unwrap();
    connection
        .execute(
            "INSERT INTO sequenced_dedup VALUES (?1,?2,?3)",
            rusqlite::params![[1u8; 16], [1u8; 32], b"prior-result"],
        )
        .unwrap();
    connection.execute_batch("CREATE TABLE space_log(space_id BLOB NOT NULL,seq INTEGER NOT NULL,generation INTEGER NOT NULL,dedup_key BLOB NOT NULL,ciphertext BLOB NOT NULL,PRIMARY KEY(space_id,seq),UNIQUE(space_id,dedup_key))").unwrap();
    connection
        .execute(
            "INSERT INTO space_log VALUES (?1,1,1,?2,?3)",
            rusqlite::params![[1u8; 16], [1u8; 32], b"old-cipher"],
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let error = rtk_store::SqlitePrimaryStore::open(&path).err().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("development build"));
    assert!(error.to_string().contains("Set it up anew"));
    let prior: Vec<u8> = connection
        .query_row(
            "SELECT value FROM sequenced_dedup WHERE space_id=?1",
            [[1u8; 16]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prior, b"prior-result");
}

#[tokio::test]
async fn released_primary_retries_each_step_and_refuses_downgrade() {
    use rtk_store::{PrimaryStore, SqlitePrimaryStore};
    use rtk_types::{HasOutcome, Outcome, Seq, SpaceId};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE rtk_primary_layout(version INTEGER NOT NULL);
        INSERT INTO rtk_primary_layout VALUES (1);
        CREATE TABLE space_log(space_id BLOB,seq INTEGER,generation INTEGER,dedup_key BLOB,ciphertext BLOB,burned INTEGER DEFAULT 0,PRIMARY KEY(space_id,seq),UNIQUE(space_id,dedup_key));
        INSERT INTO space_log VALUES(zeroblob(16),1,1,zeroblob(32),x'010203',0);").unwrap();
    let version = || {
        db.query_row("SELECT version FROM rtk_primary_layout", [], |r| {
            r.get::<_, i32>(0)
        })
        .unwrap()
    };
    for target in [2, 3] {
        db.execute_batch(&format!(
            "CREATE TRIGGER interrupt BEFORE UPDATE ON rtk_primary_layout
            WHEN new.version={target} BEGIN SELECT RAISE(ABORT,'interrupted'); END;"
        ))
        .unwrap();
        assert!(SqlitePrimaryStore::open(&path).is_err());
        assert_eq!(version(), 1);
        let indexes: i32 = db.query_row("SELECT count(*) FROM sqlite_schema WHERE name IN ('dedup_expiry','queue_by_message')", [], |r| r.get(0)).unwrap();
        assert_eq!(indexes, 0);
        db.execute_batch("DROP TRIGGER interrupt").unwrap();
    }
    let store = SqlitePrimaryStore::open(&path).unwrap();
    assert_eq!(version(), 3);
    let items = store
        .read_space_from(SpaceId::from_bytes([0; 16]), Seq(1), 1)
        .await
        .unwrap();
    assert_eq!(items[0].ciphertext, [1, 2, 3]);
    drop(store);
    db.execute_batch("UPDATE rtk_primary_layout SET version=4; DROP INDEX dedup_expiry;")
        .unwrap();
    let error = SqlitePrimaryStore::open(&path).err().unwrap();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    assert!(error.to_string().contains("newer version"));
    assert_eq!(version(), 4);
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name='dedup_expiry'",
            [],
            |r| r.get::<_, i32>(0)
        )
        .unwrap(),
        0
    );
}

#[test]
fn released_journal_retries_without_rewriting_entries() {
    use rtk_store::SqliteJournalStore;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE rtk_journal_layout(version INTEGER NOT NULL);
        INSERT INTO rtk_journal_layout VALUES(1);
        CREATE TABLE journal_entries(scope BLOB,position INTEGER,generation INTEGER,prev_hash BLOB,dedup_key BLOB,body BLOB,hash BLOB,PRIMARY KEY(scope,position),UNIQUE(scope,dedup_key));
        INSERT INTO journal_entries VALUES(x'01',1,1,zeroblob(32),zeroblob(32),x'0102',zeroblob(32));
        CREATE TRIGGER interrupt BEFORE UPDATE ON rtk_journal_layout BEGIN SELECT RAISE(ABORT,'interrupted'); END;").unwrap();
    // A query sees what another connection changed. `table_exists` asks the schema this one kept.
    let beside = || -> bool {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='journal_beside')",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert!(SqliteJournalStore::open(&path).is_err());
    assert!(!beside());
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    drop(SqliteJournalStore::open(&path).unwrap());
    assert!(beside());
    assert_eq!(
        db.query_row("SELECT version FROM rtk_journal_layout", [], |r| r
            .get::<_, i32>(0))
            .unwrap(),
        2
    );
    db.execute_batch("UPDATE rtk_journal_layout SET version=3")
        .unwrap();
    assert!(
        SqliteJournalStore::open(&path)
            .err()
            .unwrap()
            .to_string()
            .contains("newer version")
    );
    assert_eq!(
        db.query_row("SELECT body FROM journal_entries", [], |r| r
            .get::<_, Vec<u8>>(0))
            .unwrap(),
        [1, 2]
    );
}
