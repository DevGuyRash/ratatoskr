#[path = "common/ambiguity.rs"]
mod ambiguity;
#[tokio::test]
async fn sqlite_primary_commit_ack_loss_is_unknown_and_retry_deduplicates() {
    ambiguity::committed_ack_loss(&rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
    use rtk_store::*;
    use rtk_types::{Generation, HasOutcome, Seq, SpaceId};
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let lease = SequencerLease::new(Generation(1), rtk_proto::BrokerId::from_bytes([1; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    for (point, expected, count) in [
        ("sqlite.before_group_commit", "failed", 0),
        ("sqlite.after_group_commit", "outcome-unknown", 1),
    ] {
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        tx.append_ciphertext(DedupKey([1; 32]), vec![1])
            .await
            .unwrap();
        rtk_env::failpoints::set(point, rtk_env::failpoints::Action::Error);
        let error = tx.commit().await.unwrap_err();
        rtk_env::failpoints::remove(point);
        assert_eq!(error.outcome().to_string(), expected);
        assert_eq!(
            primary
                .read_space_from(space, Seq(0), 10)
                .await
                .unwrap()
                .len(),
            count
        );
    }
}

#[test]
fn endpoint_unknown_commit_never_reports_a_journal_outage() {
    use rtk_store::*;
    use rtk_types::HasOutcome;
    let store = EndpointStore::in_memory().unwrap();
    rtk_env::failpoints::set("endpoint.after_commit", rtk_env::failpoints::Action::Error);
    let error = store
        .with_txn(|tx| {
            tx.execute(
                "INSERT INTO endpoint_kv VALUES (?1,?2)",
                rusqlite::params![b"local", b"committed"],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
            Ok(())
        })
        .unwrap_err();
    rtk_env::failpoints::remove("endpoint.after_commit");
    assert_eq!(error.outcome().to_string(), "outcome-unknown");
    assert_eq!(
        store
            .with_txn(|tx| tx
                .query_row(
                    "SELECT value FROM endpoint_kv WHERE key=?1",
                    [b"local"],
                    |row| row.get::<_, Vec<u8>>(0)
                )
                .map_err(|e| StoreError::Backend(e.to_string())))
            .unwrap(),
        b"committed"
    );
}
