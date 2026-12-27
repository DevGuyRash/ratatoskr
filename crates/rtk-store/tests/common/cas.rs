use rtk_proto::BrokerId;
use rtk_store::{
    AppendOutcome, DedupKey, EntryHash, JournalStore, Scope, SequencerLease, StoreError,
};
use rtk_types::{Generation, SpaceId};
pub async fn conformance<J: JournalStore + Clone + 'static>(journal: J) {
    let scope = Scope::Space(SpaceId::from_bytes([91; 16]));
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([91; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    assert!(matches!(
        journal
            .advance_generation(scope, lease.generation, BrokerId::from_bytes([92; 32]))
            .await,
        Err(StoreError::Fenced)
    ));
    let wrong = SequencerLease::new(lease.generation, BrokerId::from_bytes([92; 32]));
    assert!(matches!(
        journal
            .append_cas(
                scope,
                1,
                wrong,
                EntryHash::GENESIS,
                DedupKey([91; 32]),
                vec![1]
            )
            .await,
        Err(StoreError::Fenced)
    ));
    let mut jobs = tokio::task::JoinSet::new();
    for n in 91..=92u8 {
        let j = journal.clone();
        jobs.spawn(async move {
            j.append_cas(
                scope,
                1,
                lease,
                EntryHash::GENESIS,
                DedupKey([n; 32]),
                vec![n],
            )
            .await
        });
    }
    let mut wins = 0;
    while let Some(result) = jobs.join_next().await {
        match result.unwrap() {
            Ok(AppendOutcome::Committed(_)) => wins += 1,
            Err(StoreError::Fenced) => {}
            other => panic!("unexpected CAS result {other:?}"),
        }
    }
    assert_eq!(wins, 1);
    let first = journal.read_from(scope, 0, 10).await.unwrap().remove(0);
    assert!(
        matches!(journal.append_cas(scope,2,lease,first.hash(),first.dedup_key(),vec![0]).await.unwrap(),AppendOutcome::Deduplicated(e) if e==first)
    );
    assert!(journal.read_from(scope, 0, 0).await.unwrap().is_empty());
    assert_eq!(
        journal.read_page(scope, 0, 10, 0).await.unwrap(),
        std::slice::from_ref(&first)
    );
    assert!(journal.read_page(scope, 0, 0, 0).await.unwrap().is_empty());
    journal
        .advance_generation(scope, Generation(2), BrokerId::from_bytes([92; 32]))
        .await
        .unwrap();
    assert!(matches!(
        journal
            .append_cas(scope, 2, lease, first.hash(), first.dedup_key(), vec![0])
            .await,
        Err(StoreError::Fenced)
    ));
    assert!(journal.scopes().await.unwrap().contains(&scope));
    // No head exists yet: the first-append race must still have a real serialization point.
    let initial = Scope::Space(SpaceId::from_bytes([93; 16]));
    let zero = SequencerLease::new(Generation(0), BrokerId::from_bytes([0; 32]));
    for n in 93..=94u8 {
        let j = journal.clone();
        jobs.spawn(async move {
            j.append_cas(
                initial,
                1,
                zero,
                EntryHash::GENESIS,
                DedupKey([n; 32]),
                vec![n],
            )
            .await
        });
    }
    let mut wins = 0;
    while let Some(result) = jobs.join_next().await {
        match result.unwrap() {
            Ok(AppendOutcome::Committed(_)) => wins += 1,
            Err(StoreError::Fenced) => {}
            other => panic!("unexpected first CAS result {other:?}"),
        }
    }
    assert_eq!(wins, 1);
    assert!(journal.scopes().await.unwrap().contains(&initial));
}
