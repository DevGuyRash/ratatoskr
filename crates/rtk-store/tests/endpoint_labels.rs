//! Endpoint label history shares the existing immutable store contract (PRD §3.5, §7.10).
use rtk_store::{EndpointStore, StoreError};
#[test]
fn endpoint_history_and_exposure_rows_cannot_be_replaced_edited_or_deleted() {
    let store = EndpointStore::in_memory().unwrap();
    for table in ["label_history", "exposure_marks"] {
        store
            .with_txn(|tx| {
                tx.execute(
                    &format!(
                        "INSERT INTO {table}(space_id,key,value,position) VALUES (?1,?2,?3,1)"
                    ),
                    rusqlite::params![&[1u8; 16], &[2u8; 32], &[3u8; 8]],
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
                Ok(())
            })
            .unwrap();
        for sql in [
            format!("UPDATE {table} SET value=x'00'"),
            format!("DELETE FROM {table}"),
            format!(
                "INSERT OR REPLACE INTO {table}(space_id,key,value,position) SELECT space_id,key,x'00',position FROM {table}"
            ),
        ] {
            assert!(
                store
                    .with_txn(|tx| tx
                        .execute(&sql, [])
                        .map_err(|e| StoreError::Backend(e.to_string())))
                    .is_err()
            );
        }
        let bytes = store
            .with_txn(|tx| {
                tx.query_row(&format!("SELECT value FROM {table}"), [], |r| {
                    r.get::<_, Vec<u8>>(0)
                })
                .map_err(|e| StoreError::Backend(e.to_string()))
            })
            .unwrap();
        assert_eq!(bytes, vec![3; 8]);
    }
}
