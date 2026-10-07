use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{DurationMs, Generation, HasOutcome, SpaceId, Timestamp};
pub async fn conformance<P: PrimaryStore>(primary: &P) {
    assert_eq!(
        DedupRetention::new(
            DurationMs::from_days(6),
            Some(DurationMs::from_days(1)),
            DurationMs::from_millis(0)
        )
        .unwrap_err()
        .outcome()
        .to_string(),
        "bound-violated:dedup-retention"
    );
    assert!(
        DedupRetention::new(
            DurationMs::from_days(7),
            Some(DurationMs::from_days(8)),
            DurationMs::from_secs(1)
        )
        .is_err()
    );
    assert!(
        DedupRetention::new(DurationMs::from_days(7), None, DurationMs::from_millis(0)).is_err()
    );
    let s = SpaceId::from_bytes([117; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([117; 32]));
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .await
        .unwrap();
    let start = Timestamp::from_millis(100);
    let expiry = start.saturating_add(DurationMs::from_days(30));
    let key = DedupKey([117; 32]);
    let mut tx = primary.sequenced(s, lease).await.unwrap();
    assert_eq!(
        tx.ingest_once(key, vec![1], start, start, DedupRetention::default())
            .await
            .unwrap(),
        vec![1]
    );
    assert_eq!(
        tx.ingest_once(key, vec![2], start, start, DedupRetention::default())
            .await
            .unwrap(),
        vec![1]
    );
    assert_eq!(
        tx.expire_dedup(expiry.checked_sub(DurationMs::from_millis(1)).unwrap())
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let mut tx = primary.sequenced(s, lease).await.unwrap();
    assert_eq!(tx.get_dedup(key).await.unwrap(), Some(vec![1]));
    assert_eq!(tx.expire_dedup(expiry).await.unwrap(), 1);
    tx.commit().await.unwrap();
    let mut tx = primary.sequenced(s, lease).await.unwrap();
    assert!(tx.get_dedup(key).await.unwrap().is_none());
    assert!(matches!(
        tx.ingest_once(key, vec![3], start, expiry, DedupRetention::default())
            .await,
        Err(StoreError::DedupTooOld)
    ));
}
