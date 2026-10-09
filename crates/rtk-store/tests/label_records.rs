use rtk_store::SqlitePrimaryStore;

#[tokio::test]
async fn label_history_and_exposure_tables_exist() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let _primary = SqlitePrimaryStore::open(&path).unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    let count: i64 = db.query_row("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('label_history','exposure_marks')", [], |r| r.get(0)).unwrap();
    assert_eq!(
        count, 2,
        "both permanent histories must have dedicated tables"
    );
}

#[path = "common/label_records.rs"]
mod records;
#[tokio::test]
async fn immutable_records_survive_restart_and_sql_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let primary = SqlitePrimaryStore::open(&path).unwrap();
    records::persist(&primary).await;
    let db = rusqlite::Connection::open(&path).unwrap();
    for table in ["label_history", "exposure_marks"] {
        for sql in [
            format!("UPDATE {table} SET value=X'00'"),
            format!("DELETE FROM {table}"),
            format!(
                "INSERT OR REPLACE INTO {table} SELECT space_id,key,X'00',position FROM {table}"
            ),
        ] {
            assert!(db.execute(&sql, []).is_err(), "{sql}");
        }
    }
    drop(db);
    drop(primary);
    records::verify(&SqlitePrimaryStore::open(&path).unwrap()).await;
}
