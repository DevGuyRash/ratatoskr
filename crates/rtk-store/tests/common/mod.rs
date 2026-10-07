use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{
    PrimaryStore, QueuePointer, SeqClaim, SequencedTxn, SequencerLease, StateTable, StoreError,
};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};

pub async fn primary<P: PrimaryStore + Clone + 'static>(store: P) {
    let space = SpaceId::from_bytes([9; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([9; 32]));
    store.ensure_space(space).await.unwrap();
    store
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let wrong = SequencerLease::new(lease.generation, BrokerId::from_bytes([8; 32]));
    assert!(matches!(
        store.sequenced(space, wrong).await,
        Err(StoreError::Fenced)
    ));
    let recipient = DeviceId::from_bytes([3; 16]);
    let request = RequestId::from_bytes([4; 16]);
    let mut txn = store.sequenced(space, lease).await.unwrap();
    txn.put_claim(SeqClaim {
        request,
        generation: Generation(2),
        ..claim(request)
    })
    .await
    .unwrap();
    txn.put(StateTable::LedgerSlices, DedupKey([5; 32]), vec![1])
        .await
        .unwrap();
    assert_eq!(
        txn.put_dedup(DedupKey([6; 32]), vec![1]).await.unwrap(),
        vec![1]
    );
    assert_eq!(
        txn.put_dedup(DedupKey([6; 32]), vec![2]).await.unwrap(),
        vec![1]
    );
    txn.commit().await.unwrap();
    let mut jobs = tokio::task::JoinSet::new();
    for n in 1..=2u8 {
        let store = store.clone();
        jobs.spawn(async move {
            let mut txn = store.sequenced(space, lease).await.unwrap();
            let current = txn
                .get(StateTable::LedgerSlices, DedupKey([5; 32]))
                .await
                .unwrap()
                .unwrap()[0];
            txn.put(
                StateTable::LedgerSlices,
                DedupKey([5; 32]),
                vec![current + 1],
            )
            .await
            .unwrap();
            let item = txn
                .append_ciphertext(DedupKey([n; 32]), vec![n])
                .await
                .unwrap();
            txn.queue_pointer(QueuePointer {
                recipient,
                seq: item.seq,
            })
            .await
            .unwrap();
            let returned = txn.commit().await.unwrap();
            assert_eq!(returned[0].seq, item.seq);
        });
    }
    while let Some(job) = jobs.join_next().await {
        job.unwrap();
    }
    let mut txn = store.sequenced(space, lease).await.unwrap();
    assert_eq!(txn.queue(recipient).await.unwrap(), vec![Seq(1), Seq(2)]);
    assert_eq!(
        txn.get(StateTable::LedgerSlices, DedupKey([5; 32]))
            .await
            .unwrap(),
        Some(vec![3])
    );
    assert_eq!(
        txn.get_claim(request).await.unwrap().unwrap().generation,
        Generation(2)
    );
    assert!(matches!(
        txn.put_claim(SeqClaim {
            request,
            generation: Generation(1),
            ..claim(request)
        })
        .await,
        Err(StoreError::Fenced)
    ));
    drop(txn);
    store
        .advance_generation(space, Generation(2), BrokerId::from_bytes([8; 32]))
        .await
        .unwrap();
    assert!(matches!(
        store.sequenced(space, lease).await,
        Err(StoreError::Fenced)
    ));
    assert_eq!(
        store
            .read_space_from(space, Seq(0), 10)
            .await
            .unwrap()
            .len(),
        2
    );
}

pub fn signing_key() -> rtk_crypto::SigningKey {
    use rand_core::SeedableRng;
    rtk_crypto::SigningKey::generate(
        &mut rand_chacha::ChaCha20Rng::from_seed([9; 32]),
        rtk_crypto::KeyClass::Device,
    )
}
pub fn claim(request: RequestId) -> SeqClaim {
    SeqClaim {
        request,
        generation: Generation(2),
        executor: DeviceId::from_bytes([9; 16]),
        executor_key: signing_key().verifying_key(),
        effect_class: rtk_types::EffectClass::E3,
        claimable_at: rtk_types::Timestamp::from_millis(100),
        closed_at: None,
    }
}
