//! §23.3 NG-19. Exercise a real standby promotion and an independent replicated journal.
use super::TlsPools;
use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{JournalStore, PrimaryStore, Qualification, SequencerLease, StoreError};
use rtk_store_pg::{PostgresJournalStore, PostgresPrimaryStore};
use rtk_testkit::PgCluster;
use rtk_types::{Generation, SpaceId};

pub(crate) fn apply<'a, T: rtk_store::ApplyTxn>(
    tx: &'a mut T,
    entry: &'a rtk_store::JournalEntry,
) -> rtk_store::ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

pub async fn run() -> Result<(), rtk_testkit::Skip> {
    use rtk_store::{AppendOutcome, JournalApplier, JournalKind, Scope, commit_journal_first};
    let mut cluster = PgCluster::start_replicated().await?;
    // Independent qualification requires both a separate cluster and synchronous quorum.
    let mut independent = PgCluster::start_replicated().await?;
    cluster.stop("s2").await;
    let db = cluster.create_database().await;
    let tls = TlsPools::configure_primary(&mut cluster, false).await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    let journal_tls = TlsPools::configure(&mut independent).await;
    let log_db = independent.create_database().await;
    let journal =
        PostgresJournalStore::from_pool(journal_tls.pool(independent.config(&log_db), 2), &primary)
            .await
            .unwrap();
    assert!(matches!(
        journal.qualification(),
        Qualification::Independent { .. }
    ));
    let space = SpaceId::from_bytes([51; 16]);
    let scope = Scope::Space(space);
    let kind = JournalKind::Evidence;
    let first = SequencerLease::new(Generation(1), BrokerId::from_bytes([1; 32]));
    let next = SequencerLease::new(Generation(2), BrokerId::from_bytes([2; 32]));
    let initial = DedupKey([1; 32]);
    let retry = DedupKey([2; 32]);
    journal
        .advance_generation(scope, first.generation, first.holder)
        .await
        .unwrap();
    primary
        .advance_generation(space, first.generation, first.holder)
        .await
        .unwrap();
    let recorded = commit_journal_first(
        &primary,
        &journal,
        kind,
        first,
        (scope, initial, vec![1]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap();
    assert!(matches!(recorded,AppendOutcome::Committed(head) if head.position == 1));
    let previous = journal.head(scope).await.unwrap();
    cluster.stop("primary").await;
    drop(primary);
    cluster.promote("s1").await;
    cluster.restart("s2").await;
    let tls = TlsPools::configure_primary(&mut cluster, false).await;
    let promoted = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_eq!(
        promoted.state(kind, scope, initial).await.unwrap(),
        Some(vec![1])
    );
    journal
        .advance_generation(scope, next.generation, next.holder)
        .await
        .unwrap();
    promoted
        .advance_generation(space, next.generation, next.holder)
        .await
        .unwrap();
    assert!(matches!(
        promoted.sequenced(space, first).await,
        Err(StoreError::Fenced)
    ));
    assert!(matches!(
        journal
            .append_cas(scope, 2, first, previous.hash, retry, vec![99])
            .await,
        Err(StoreError::Fenced)
    ));
    let submit = || {
        commit_journal_first(
            &promoted,
            &journal,
            kind,
            next,
            (scope, retry, vec![2]),
            |_| Box::pin(async { Ok(()) }),
            &apply,
        )
    };
    let (left, right) = tokio::join!(submit(), submit());
    let results = [left.unwrap(), right.unwrap()];
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r,AppendOutcome::Committed(h) if h.position == 2))
            .count(),
        1
    );
    assert_eq!(results.iter().filter(|r| matches!(r,AppendOutcome::Deduplicated(e) if e.position() == 2 && e.body() == [2])).count(),1);
    let head = journal.head(scope).await.unwrap();
    assert_eq!(head.position, 2);
    assert_eq!(head.generation, next.generation);
    assert_eq!(promoted.applied_head(kind, scope).await.unwrap(), head);
    assert_eq!(
        promoted.state(kind, scope, retry).await.unwrap(),
        Some(vec![2])
    );
    Ok(())
}
