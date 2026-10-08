use rtk_proto::BrokerId;
use rtk_store::*;
use rtk_types::{Generation, HasOutcome, Outcome};

fn apply<'a, T: ApplyTxn>(tx: &'a mut T, entry: &'a JournalEntry) -> ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

#[tokio::test]
async fn failed_catchup_distinguishes_a_new_event_from_a_committed_retry() {
    for retry in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let primary = SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
        let journal = SqliteJournalStore::open(dir.path().join("journal.db")).unwrap();
        let scope = Scope::Deployment;
        let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
        journal
            .advance_generation(scope, lease.generation, lease.holder)
            .await
            .unwrap();
        journal
            .append_cas(
                scope,
                1,
                lease,
                EntryHash::GENESIS,
                DedupKey([1; 32]),
                vec![1],
            )
            .await
            .unwrap();
        rtk_env::failpoints::set(
            "sqlite.after_group_commit",
            rtk_env::failpoints::Action::Error,
        );
        let result = commit_journal_first(
            &primary,
            &journal,
            JournalKind::Authority,
            lease,
            (scope, DedupKey([if retry { 1 } else { 2 }; 32]), vec![2]),
            |_| Box::pin(async { panic!("catch-up did not acknowledge") }),
            &apply,
        )
        .await;
        rtk_env::failpoints::remove("sqlite.after_group_commit");
        assert_eq!(
            result.unwrap_err().outcome(),
            if retry {
                Outcome::OutcomeUnknown { reason: None }
            } else {
                Outcome::JournalUnavailable
            }
        );
        assert_eq!(journal.head(scope).await.unwrap().position, 1);
        assert_eq!(
            primary
                .applied_head(JournalKind::Authority, scope)
                .await
                .unwrap()
                .position,
            1
        );
    }
    // Neither write begins while another process holds BEGIN IMMEDIATE.
    let dir = tempfile::tempdir().unwrap();
    let primary_path = dir.path().join("primary.db");
    let journal_path = dir.path().join("journal.db");
    let primary = SqlitePrimaryStore::open(&primary_path).unwrap();
    let journal = SqliteJournalStore::open(&journal_path).unwrap();
    let primary_lock = rusqlite::Connection::open(&primary_path).unwrap();
    let journal_lock = rusqlite::Connection::open(&journal_path).unwrap();
    primary_lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    journal_lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    let (primary_result, journal_result) = tokio::join!(
        primary.ensure_space(rtk_types::SpaceId::from_bytes([1; 16])),
        journal.append_cas(
            Scope::Deployment,
            1,
            SequencerLease::new(Generation(0), BrokerId::from_bytes([0; 32])),
            EntryHash::GENESIS,
            DedupKey([1; 32]),
            vec![1]
        ),
    );
    assert_eq!(primary_result.unwrap_err().outcome(), Outcome::Failed);
    assert_eq!(
        journal_result.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
    primary_lock.execute_batch("ROLLBACK").unwrap();
    journal_lock.execute_batch("ROLLBACK").unwrap();
    assert_eq!(journal.head(Scope::Deployment).await.unwrap().position, 0);
}
