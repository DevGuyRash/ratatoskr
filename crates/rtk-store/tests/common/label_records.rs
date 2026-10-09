use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, SpaceId};

pub async fn persist<P: LabelRecordStore + JournalApplier>(primary: &P) {
    let space = SpaceId::from_bytes([71; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([72; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.put(
        StateTable::LabelHistory,
        DedupKey([1; 32]),
        b"epoch 1: host-confidential".to_vec(),
    )
    .await
    .unwrap();
    tx.put(
        StateTable::ExposureMarks,
        DedupKey([2; 32]),
        b"possible disclosure".to_vec(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // The same API is usable by the journal's domain applier. A weakening and a
    // reconciler's later denial append records without replacing prior evidence.
    let mut tx = primary
        .begin_apply(JournalKind::Authority, Scope::Space(space), Some(lease))
        .await
        .unwrap();
    tx.put_sequenced(
        StateTable::LabelHistory,
        DedupKey([3; 32]),
        b"epoch 2: sealed".to_vec(),
    )
    .await
    .unwrap();
    tx.put_sequenced(
        StateTable::ExposureMarks,
        DedupKey([4; 32]),
        b"confirmed-not-occurred".to_vec(),
    )
    .await
    .unwrap();
    tx.put_sequenced(
        StateTable::LabelHistory,
        DedupKey([1; 32]),
        b"epoch 1: host-confidential".to_vec(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    for table in [StateTable::LabelHistory, StateTable::ExposureMarks] {
        let key = if matches!(table, StateTable::LabelHistory) {
            DedupKey([1; 32])
        } else {
            DedupKey([2; 32])
        };
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        assert!(tx.put(table, key, b"rewritten".to_vec()).await.is_err());
    }
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    tx.put(
        StateTable::LabelHistory,
        DedupKey([9; 32]),
        b"uncommitted".to_vec(),
    )
    .await
    .unwrap();
    drop(tx);
    verify(primary).await;
}

pub async fn verify<P: LabelRecordStore>(primary: &P) {
    let space = SpaceId::from_bytes([71; 16]);
    let rows = primary
        .label_records(space, LabelRecordKind::History, 0, 10)
        .await
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.position).collect::<Vec<_>>(), [1, 2]);
    assert_eq!(rows[0].value, b"epoch 1: host-confidential");
    assert_eq!(rows[1].value, b"epoch 2: sealed");
    assert_eq!(
        primary
            .label_records(space, LabelRecordKind::History, 2, 1)
            .await
            .unwrap(),
        rows[1..]
    );
    let marks = primary
        .label_records(space, LabelRecordKind::Exposure, 0, 10)
        .await
        .unwrap();
    assert_eq!(marks.len(), 2);
    assert_eq!(marks[0].value, b"possible disclosure");
    assert_eq!(marks[1].value, b"confirmed-not-occurred");
    assert!(
        primary
            .label_records(
                SpaceId::from_bytes([99; 16]),
                LabelRecordKind::History,
                0,
                10
            )
            .await
            .unwrap()
            .is_empty()
    );
}
