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
