#[path = "common/retention.rs"]
mod retention;
#[tokio::test]
async fn pre_retention_database_reopens_with_its_prior_results_preserved() {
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
    let primary = rtk_store::SqlitePrimaryStore::open(&path).unwrap();
    assert_eq!(
        rtk_store::PrimaryStore::read_space_from(
            &primary,
            rtk_types::SpaceId::from_bytes([1; 16]),
            rtk_types::Seq(0),
            10
        )
        .await
        .unwrap()[0]
            .ciphertext,
        b"old-cipher"
    );
    retention::conformance(&primary).await;
    let prior: Vec<u8> = connection
        .query_row(
            "SELECT value FROM sequenced_dedup WHERE space_id=?1",
            [[1u8; 16]],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prior, b"prior-result");
}
