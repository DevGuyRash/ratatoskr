use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::Generation;
#[tokio::test]
async fn restore_reports_truncation_forks_behind_witness_and_both_failures() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.db");
    let journal = SqliteJournalStore::open(&path).unwrap();
    let scope = Scope::Deployment;
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut witness = None;
    for n in 1..=130u64 {
        let head = journal.head(scope).await.unwrap();
        journal
            .append_cas(
                scope,
                n,
                lease,
                head.hash,
                DedupKey([n as u8; 32]),
                vec![n as u8],
            )
            .await
            .unwrap();
        if n == 1 {
            witness = Some(journal.head(scope).await.unwrap());
        }
    }
    let healthy = inspect_journal(&journal, scope, 1, witness).await;
    assert!(healthy.complete());
    let independent = Qualification::Independent {
        kind: IndependentKind::PostgresSynchronous,
    };
    assert_eq!(
        decide_restore(&healthy, &healthy, independent, independent, vec![]),
        RestoreDecision::Serve
    );
    // The latest fence covers generation two, but the second entry was
    // committed at one. A witness cannot have seen two before that entry.
    journal
        .advance_generation(scope, Generation(2), lease.holder)
        .await
        .unwrap();
    let mut premature = witness.unwrap();
    premature.generation = Generation(2);
    let impossible = inspect_journal(&journal, scope, 1, Some(premature)).await;
    assert_eq!(impossible.failures(), &[RestoreFailure::HashChainGap]);
    assert_eq!(impossible.verified_witness(), None);
    assert!(
        inspect_journal(&journal, scope, 1, witness)
            .await
            .complete()
    );
    let mut fork = witness.unwrap();
    fork.hash = EntryHash([99; 32]);
    assert_eq!(
        inspect_journal(&journal, scope, 1, Some(fork))
            .await
            .failures(),
        &[RestoreFailure::HashChainGap]
    );
    let mut future = witness.unwrap();
    future.position = 140;
    let behind = inspect_journal(&journal, scope, 1, Some(future)).await;
    assert_eq!(behind.failures(), &[RestoreFailure::BehindWitness]);
    let decision = decide_restore(
        &JournalHealth::unavailable(),
        &behind,
        independent,
        independent,
        vec![],
    );
    assert!(
        matches!(decision,RestoreDecision::FailClosed {failures,..} if failures==vec![(JournalKind::Authority,RestoreFailure::Unavailable),(JournalKind::Evidence,RestoreFailure::BehindWitness)])
    );
    let connection = rusqlite::Connection::open(&path).unwrap();
    connection
        .execute("DELETE FROM journal_entries WHERE position>1", [])
        .unwrap();
    assert_eq!(
        inspect_journal(&journal, scope, 1, witness)
            .await
            .failures(),
        &[RestoreFailure::HashChainGap]
    );
    connection
        .execute("DELETE FROM journal_entries", [])
        .unwrap();
    assert!(
        !inspect_journal(&journal, scope, 0, witness)
            .await
            .complete()
    );
    let local = decide_restore(
        &healthy,
        &healthy,
        Qualification::LocalOnly,
        Qualification::LocalOnly,
        vec![],
    );
    assert!(
        matches!(&local,RestoreDecision::FailClosed {failures,..} if *failures==vec![(JournalKind::Authority,RestoreFailure::LocalOnly),(JournalKind::Evidence,RestoreFailure::LocalOnly)])
    );
    // Messages flow only where the authority journal is complete and nothing contradicts the
    // evidence journal (§19 steps 3 and 4).
    let gap = |authority, evidence, kept| {
        decide_restore(authority, evidence, kept, Qualification::LocalOnly, vec![])
            .evidence_gap_only()
    };
    assert!(gap(&healthy, &healthy, independent));
    assert!(!local.evidence_gap_only());
    assert!(!gap(&healthy, &healthy, Qualification::LocalOnly));
    assert!(!gap(&behind, &healthy, independent));
    assert!(!gap(&healthy, &behind, independent));
    assert!(!gap(&healthy, &JournalHealth::unavailable(), independent));
}

#[path = "common/mod.rs"]
#[allow(dead_code)]
mod common;
#[test]
fn old_open_claims_are_gaps_even_when_their_acceptance_predates_the_witness() {
    let request = rtk_types::RequestId::from_bytes([7; 16]);
    let since = rtk_types::Timestamp::from_millis(1000);
    let mut claim = common::claim(request);
    claim.claimable_at = rtk_types::Timestamp::from_millis(10);
    assert!(evidence_gap_requests(&[claim.clone()], since).contains(&request));
    claim.closed_at = Some(rtk_types::Timestamp::from_millis(500));
    assert!(evidence_gap_requests(&[claim.clone()], since).is_empty());
    claim.closed_at = Some(rtk_types::Timestamp::from_millis(1500));
    assert!(evidence_gap_requests(&[claim], since).contains(&request));
}
#[tokio::test]
async fn corrupt_negative_applied_position_is_not_silently_reset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("primary.db");
    let primary = SqlitePrimaryStore::open(&path).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO journal_progress VALUES ('authority',?1,-1,0,?2)",
        rusqlite::params![
            rtk_codec::to_vec(&Scope::Deployment).unwrap(),
            EntryHash::GENESIS.0
        ],
    )
    .unwrap();
    assert!(matches!(
        primary
            .applied_head(JournalKind::Authority, Scope::Deployment)
            .await,
        Err(StoreError::Invalid(_))
    ));
}

#[tokio::test]
async fn an_unheaded_sql_entry_cannot_manufacture_a_deduplicated_commit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal");
    let journal = SqliteJournalStore::open(&path).unwrap();
    let scope = Scope::Deployment;
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([71; 32]));
    journal
        .advance_generation(scope, lease.generation, lease.holder)
        .await
        .unwrap();
    let orphan = JournalEntry::new(
        scope,
        1,
        lease.generation,
        EntryHash::GENESIS,
        DedupKey([71; 32]),
        vec![71],
    )
    .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO journal_entries VALUES (?1,1,1,?2,?3,?4,?5)",
        rusqlite::params![
            rtk_codec::to_vec(&scope).unwrap(),
            EntryHash::GENESIS.0,
            orphan.dedup_key().0,
            orphan.body(),
            orphan.hash().0
        ],
    )
    .unwrap();
    assert!(journal.read_from(scope, 1, 10).await.unwrap().is_empty());
    assert!(matches!(
        journal
            .append_cas(
                scope,
                1,
                lease,
                EntryHash::GENESIS,
                orphan.dedup_key(),
                orphan.body().to_vec()
            )
            .await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(journal.head(scope).await.unwrap().position, 0);
}
