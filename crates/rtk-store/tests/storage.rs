use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalHead, Scope};
use rtk_store::{
    AppendOutcome, EndpointStore, EvidenceGap, IndependentKind, JournalApplier, JournalHealth,
    JournalStore, PrimaryStore, Qualification, RestoreDecision, SequencedTxn, SequencerLease,
    SqliteJournalStore, SqlitePrimaryStore, StoreError, WeightedFairQueue, decide_restore,
};
use rtk_types::{Generation, RequestId, Seq, SpaceId};

fn space(n: u8) -> SpaceId {
    SpaceId::from_bytes([n; 16])
}
fn broker(n: u8) -> BrokerId {
    BrokerId::from_bytes([n; 32])
}
fn dedup(n: u8) -> DedupKey {
    DedupKey([n; 32])
}

#[tokio::test]
async fn sqlite_journal_cas_dedup_and_fence() {
    let journal = SqliteJournalStore::in_memory().unwrap();
    let scope = Scope::Space(space(1));
    let holder = broker(1);
    journal
        .advance_generation(scope, Generation(1), holder)
        .await
        .unwrap();
    let first = journal
        .append_cas(
            scope,
            1,
            Generation(1),
            EntryHash::GENESIS,
            dedup(1),
            b"one".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(first, AppendOutcome::Committed(_)));
    let retry = journal
        .append_cas(
            scope,
            2,
            Generation(1),
            EntryHash([9; 32]),
            dedup(1),
            b"different".to_vec(),
        )
        .await
        .unwrap();
    assert!(matches!(retry, AppendOutcome::Deduplicated(_)));
    assert!(matches!(
        journal
            .append_cas(
                scope,
                2,
                Generation(0),
                EntryHash([0; 32]),
                dedup(2),
                b"old".to_vec()
            )
            .await,
        Err(StoreError::Fenced)
    ));
    journal
        .advance_generation(scope, Generation(2), broker(2))
        .await
        .unwrap();
    assert!(matches!(
        journal
            .append_cas(
                scope,
                2,
                Generation(1),
                EntryHash([0; 32]),
                dedup(3),
                b"late".to_vec()
            )
            .await,
        Err(StoreError::Fenced)
    ));
}

#[tokio::test]
async fn sqlite_primary_fences_stale_holder_and_deduplicates_space_log() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let s = space(2);
    let old = SequencerLease::new(Generation(1), broker(1));
    let new = SequencerLease::new(Generation(2), broker(2));
    primary
        .advance_generation(s, old.generation, old.holder)
        .unwrap();
    let mut txn = primary.sequenced(s, old).await.unwrap();
    let item = txn
        .append_ciphertext(dedup(4), b"cipher".to_vec())
        .await
        .unwrap();
    assert_eq!(item.seq, Seq(1));
    primary
        .advance_generation(s, new.generation, new.holder)
        .unwrap();
    assert!(matches!(txn.commit().await, Err(StoreError::Fenced)));
    let mut txn = primary.sequenced(s, new).await.unwrap();
    let item = txn
        .append_ciphertext(dedup(4), b"cipher".to_vec())
        .await
        .unwrap();
    txn.commit().await.unwrap();
    assert_eq!(item.seq, Seq(1));
    assert_eq!(primary.read_space_from(s, Seq(1), 8).unwrap().len(), 1);
}

#[tokio::test]
async fn duplicated_sequencers_same_generation_serialize_at_commit() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let s = space(8);
    let lease = SequencerLease::new(Generation(1), broker(8));
    primary
        .advance_generation(s, lease.generation, lease.holder)
        .unwrap();
    let mut first = primary.sequenced(s, lease).await.unwrap();
    let mut second = primary.sequenced(s, lease).await.unwrap();
    first
        .append_ciphertext(dedup(8), b"a".to_vec())
        .await
        .unwrap();
    second
        .append_ciphertext(dedup(9), b"b".to_vec())
        .await
        .unwrap();
    first.commit().await.unwrap();
    second.commit().await.unwrap();
    let items = primary.read_space_from(s, Seq(1), 8).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].seq, Seq(1));
    assert_eq!(items[1].seq, Seq(2));
}

#[tokio::test]
async fn journal_first_append_before_apply_is_repaired_on_restart() {
    let primary = SqlitePrimaryStore::in_memory().unwrap();
    let journal = rtk_store::SqliteJournalStoreBuilder::in_memory()
        .independent()
        .build()
        .unwrap();
    let scope = Scope::Deployment;
    let lease = SequencerLease::new(Generation(1), broker(30));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    rtk_env::failpoints::set("journal.after_append", rtk_env::failpoints::Action::Error);
    let result = rtk_store::commit_journal_first(
        &primary,
        &journal,
        scope,
        lease,
        dedup(30),
        b"authority".to_vec(),
    )
    .await;
    rtk_env::failpoints::remove("journal.after_append");
    assert!(matches!(result, Err(StoreError::Unavailable)));
    assert_eq!(primary.applied_through(scope).await.unwrap(), 0);
    rtk_store::replay_journal(&primary, &journal, scope)
        .await
        .unwrap();
    assert_eq!(primary.applied_through(scope).await.unwrap(), 1);
}

#[tokio::test]
async fn endpoint_kv_and_outbox_commit_atomically() {
    let endpoint = EndpointStore::in_memory().unwrap();
    let mut txn = endpoint.transaction().unwrap();
    txn.put(b"mls", b"state").unwrap();
    txn.enqueue(rtk_store::OutboxRecord {
        dedup_key: vec![1],
        frame: vec![2],
    })
    .unwrap();
    txn.set_import_progress(rtk_store::BundleImportProgress {
        bundle_id: vec![3],
        item_index: 4,
    })
    .unwrap();
    txn.commit().unwrap();
    assert_eq!(endpoint.get(b"mls").unwrap(), Some(b"state".to_vec()));
    assert_eq!(endpoint.outbox(8).unwrap().len(), 1);
    assert_eq!(
        endpoint.import_progress(&[3]).unwrap().unwrap().item_index,
        4
    );
}

#[test]
fn restore_is_fail_closed_for_local_only_or_incomplete_evidence() {
    let authority = JournalHealth {
        available: true,
        chain_complete: true,
        head: Some(JournalHead::genesis(Scope::Deployment)),
        witnessed_head: None,
    };
    let evidence = JournalHealth::unavailable();
    let gaps = vec![EvidenceGap::new(RequestId::from_bytes([7; 16]))];
    let decision = decide_restore(
        &authority,
        &evidence,
        Qualification::Independent {
            kind: IndependentKind::SqliteFile,
        },
        Qualification::Independent {
            kind: IndependentKind::SqliteFile,
        },
        gaps.clone(),
    );
    assert!(matches!(decision, RestoreDecision::FailClosed { .. }));
    let local = decide_restore(
        &authority,
        &authority,
        Qualification::LocalOnly,
        Qualification::LocalOnly,
        gaps,
    );
    assert!(matches!(local, RestoreDecision::FailClosed { .. }));
}

#[test]
fn weighted_fair_queue_keeps_quiet_space_visible() {
    let mut queue = WeightedFairQueue::new();
    queue.set_weight(1_u8, 1);
    queue.set_weight(2_u8, 1);
    for _ in 0..8 {
        queue.push(&1);
    }
    queue.push(&2);
    assert_eq!(queue.pop_next(), Some(1));
    assert_eq!(queue.pop_next(), Some(2));
}
