use rtk_proto::{BrokerId, DedupKey, EntryHash, Scope};
use rtk_store::{AppendOutcome, JournalStore, SqliteJournalStore, StoreError};
use rtk_types::{Generation, SpaceId};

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
            rtk_store::SequencerLease::new(Generation(1), broker(1)),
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
            rtk_store::SequencerLease::new(Generation(1), broker(1)),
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
                rtk_store::SequencerLease::new(Generation(0), broker(1)),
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
                rtk_store::SequencerLease::new(Generation(1), broker(1)),
                EntryHash([0; 32]),
                dedup(3),
                b"late".to_vec()
            )
            .await,
        Err(StoreError::Fenced)
    ));
}

#[tokio::test]
async fn sqlite_primary_conformance() {
    common::primary(rtk_store::SqlitePrimaryStore::in_memory().unwrap()).await;
}

mod common;

#[path = "common/cas.rs"]
mod cas;
#[tokio::test]
async fn sqlite_shared_journal_conformance() {
    cas::conformance(SqliteJournalStore::in_memory().unwrap()).await;
}
