use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{PrimaryStore, SeqClaim, SequencedTxn, SequencerLease, StateTable, StoreError};
use rtk_types::{DeviceId, Generation, RequestId, Seq, SpaceId};

pub async fn primary<P: PrimaryStore + Clone + 'static>(store: P) {
    queue_reclamation(store.clone()).await;
    batch_delivery(store.clone()).await;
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
            txn.queue_recipients(item.seq, vec![recipient], 128)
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

async fn queue_reclamation<P: PrimaryStore>(store: P) {
    let spaces = [SpaceId::from_bytes([40; 16]), SpaceId::from_bytes([41; 16])];
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([40; 32]));
    let recipients = [
        DeviceId::from_bytes([40; 16]),
        DeviceId::from_bytes([41; 16]),
    ];
    for space in spaces {
        store.ensure_space(space).await.unwrap();
        store
            .advance_generation(space, lease.generation, lease.holder)
            .await
            .unwrap();
        let mut tx = store.sequenced(space, lease).await.unwrap();
        for n in 1..=3 {
            let item = tx
                .append_ciphertext(DedupKey([n; 32]), vec![n])
                .await
                .unwrap();
            for recipient in recipients {
                tx.queue_recipients(item.seq, vec![recipient], 128)
                    .await
                    .unwrap();
            }
        }
        tx.commit().await.unwrap();
    }
    let mut tx = store.sequenced(spaces[0], lease).await.unwrap();
    assert_eq!(
        tx.prune_acknowledged(recipients[0]).await.unwrap(),
        0,
        "no cursor, no removal"
    );
    tx.set_cursor(recipients[0], Seq(2)).await.unwrap();
    assert_eq!(tx.prune_acknowledged(recipients[0]).await.unwrap(), 2);
    assert_eq!(tx.queue(recipients[0]).await.unwrap(), vec![Seq(3)]);
    drop(tx); // Cursor and deletion both roll back.
    let mut tx = store.sequenced(spaces[0], lease).await.unwrap();
    assert_eq!(tx.get_cursor(recipients[0]).await.unwrap(), None);
    assert_eq!(
        tx.queue(recipients[0]).await.unwrap(),
        vec![Seq(1), Seq(2), Seq(3)]
    );
    tx.set_cursor(recipients[0], Seq(2)).await.unwrap();
    tx.set_cursor(recipients[0], Seq(1)).await.unwrap();
    assert_eq!(
        tx.prune_acknowledged(recipients[0]).await.unwrap(),
        2,
        "uses monotone stored cursor"
    );
    assert_eq!(
        tx.prune_acknowledged(recipients[0]).await.unwrap(),
        0,
        "retry is idempotent"
    );
    tx.queue_recipients(Seq(1), vec![recipients[0]], 128)
        .await
        .unwrap();
    assert_eq!(
        tx.queue(recipients[0]).await.unwrap(),
        vec![Seq(3)],
        "acknowledged pointers cannot be reintroduced"
    );
    assert_eq!(
        tx.queue(recipients[1]).await.unwrap(),
        vec![Seq(1), Seq(2), Seq(3)]
    );
    tx.commit().await.unwrap();
    let mut tx = store.sequenced(spaces[1], lease).await.unwrap();
    assert_eq!(
        tx.queue(recipients[0]).await.unwrap(),
        vec![Seq(1), Seq(2), Seq(3)],
        "other space survives"
    );
    drop(tx);
    assert_eq!(
        store
            .read_space_from(spaces[0], Seq(1), 8)
            .await
            .unwrap()
            .len(),
        3,
        "ciphertext survives"
    );
    store
        .advance_generation(spaces[0], Generation(2), lease.holder)
        .await
        .unwrap();
    assert!(matches!(
        store.sequenced(spaces[0], lease).await,
        Err(StoreError::Fenced)
    ));
    let mut tx = store
        .sequenced(spaces[0], SequencerLease::new(Generation(2), lease.holder))
        .await
        .unwrap();
    assert_eq!(
        tx.queue(recipients[0]).await.unwrap(),
        vec![Seq(3)],
        "deletion survives fence succession"
    );
    tx.set_cursor(recipients[0], Seq(3)).await.unwrap();
    assert_eq!(tx.prune_acknowledged(recipients[0]).await.unwrap(), 1);
    tx.commit().await.unwrap();
    let cursor = async |space, of| store.read_cursor(space, of).await.unwrap();
    assert_eq!(cursor(spaces[0], recipients[0]).await, Some(Seq(3)));
    assert_eq!(cursor(spaces[0], recipients[1]).await, None);
    assert_eq!(cursor(spaces[1], recipients[0]).await, None);
}

async fn batch_delivery<P: PrimaryStore>(store: P) {
    let space = SpaceId::from_bytes([42; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([42; 32]));
    store.ensure_space(space).await.unwrap();
    store
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let first = DeviceId::from_bytes([1; 16]);
    let second = DeviceId::from_bytes([2; 16]);
    let third = DeviceId::from_bytes([3; 16]);
    let mut tx = store.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([7; 32]), vec![1])
        .await
        .unwrap();
    tx.set_cursor(first, Seq(1)).await.unwrap();
    let mut added = tx
        .queue_recipients(Seq(1), vec![second, first, third, second], 128)
        .await
        .unwrap();
    added.sort_unstable();
    assert_eq!(added, [second, third]);
    assert!(
        tx.queue_recipients(Seq(1), vec![first, second, third], 128)
            .await
            .unwrap()
            .is_empty()
    );
    tx.commit().await.unwrap();

    let mut tx = store.sequenced(space, lease).await.unwrap();
    assert_eq!(tx.queue(first).await.unwrap(), []);
    assert_eq!(tx.queue(second).await.unwrap(), [Seq(1)]);
    assert_eq!(tx.queue(third).await.unwrap(), [Seq(1)]);
    assert_eq!(tx.ciphertext(Seq(1)).await.unwrap(), Some(vec![1]));
    assert_eq!(tx.ciphertext(Seq(2)).await.unwrap(), None);
    drop(tx);
    // A second holder of the same lease must observe the first holder's
    // committed queue depth, even when a cursor advance was rolled back.
    let mut abandoned = store.sequenced(space, lease).await.unwrap();
    abandoned.set_cursor(third, Seq(1)).await.unwrap();
    abandoned.prune_acknowledged(third).await.unwrap();
    drop(abandoned);
    let mut tx = store.sequenced(space, lease).await.unwrap();
    tx.append_ciphertext(DedupKey([8; 32]), vec![2])
        .await
        .unwrap();
    tx.set_cursor(second, Seq(1)).await.unwrap();
    let mut added = tx
        .queue_recipients(Seq(2), vec![first, second, third], 1)
        .await
        .unwrap();
    added.sort_unstable();
    assert_eq!(added, [first, second]);
    tx.commit().await.unwrap();
    let mut tx = store.sequenced(space, lease).await.unwrap();
    assert_eq!(tx.queue(third).await.unwrap(), [Seq(1)]);
    assert_eq!(tx.queue(first).await.unwrap(), [Seq(2)]);
    let replay = DeviceId::from_bytes([4; 16]);
    assert_eq!(
        tx.queue_recipients(Seq(2), vec![replay], 1).await.unwrap(),
        [replay]
    );
    assert!(
        tx.queue_recipients(Seq(1), vec![replay], 1)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(tx.queue(replay).await.unwrap(), [Seq(2)]);
    tx.clear_pointer(replay, Seq(2)).await.unwrap();
    tx.clear_pointer(replay, Seq(2)).await.unwrap();
    tx.commit().await.unwrap();
    let mut tx = store.sequenced(space, lease).await.unwrap();
    assert!(tx.queue(replay).await.unwrap().is_empty());
    assert_eq!(tx.get_cursor(replay).await.unwrap(), None);
    assert_eq!(tx.queue(first).await.unwrap(), [Seq(2)]);
    assert_eq!(tx.ciphertext(Seq(2)).await.unwrap(), Some(vec![2]));
    assert!(
        tx.queue_recipients(Seq(3), vec![first, third], 128)
            .await
            .is_err()
    );
}
