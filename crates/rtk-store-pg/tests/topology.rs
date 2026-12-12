mod support;
use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{
    JournalStore, PrimaryStore, Qualification, SequencedTxn, SequencerLease, StoreError,
};
use rtk_store_pg::{Durability, PostgresJournalStore, PostgresPrimaryStore, Topology};
use rtk_testkit::PgCluster;
use rtk_types::{Generation, HasOutcome, Outcome, SpaceId};
use std::time::Duration;

#[tokio::test]
async fn startup_observes_durability_and_refuses_cleartext_or_same_cluster_independence() {
    let mut cluster = match PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let db = cluster.create_database().await;
    let plain = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        cluster.config(&db),
        tokio_postgres::NoTls,
    ))
    .max_size(1)
    .build()
    .unwrap();
    assert!(matches!(
        PostgresPrimaryStore::from_pool(plain).await,
        Err(StoreError::Invalid(_))
    ));
    let tls = support::TlsPools::configure(&mut cluster).await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_eq!(primary.durability(), Durability::AsyncOnly);
    assert_eq!(
        primary.durability().label(),
        "acknowledged writes may be lost on failover"
    );
    assert_eq!(
        primary.ensure_e1_available().await.unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    let another_db = cluster.create_database().await;
    let journal =
        PostgresJournalStore::from_pool(tls.pool(cluster.config(&another_db), 2), &primary)
            .await
            .unwrap();
    assert_eq!(journal.qualification(), Qualification::LocalOnly);
    let count: i64 = cluster
        .connect(&db)
        .await
        .query_one(
            "SELECT count(*) FROM pg_tables WHERE tablename IN ('journal_heads','journal_entries')",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    let mut observed = primary.inspect_topology().await.unwrap();
    observed.synchronous_standby_names = "ANY 1 (s1,s2)".into();
    observed.synchronous_commit = "remote_write".into();
    assert_eq!(observed.durability(), Durability::AsyncOnly);
    assert_eq!(
        Topology {
            server_major: 16,
            synchronous_commit: "on".into(),
            synchronous_standby_names: "ANY 1 (s1,s2)".into()
        }
        .durability(),
        Durability::AsyncOnly
    );
}

#[tokio::test]
async fn synchronous_ack_waits_for_a_standby_and_independent_journal_is_observed() {
    let mut cluster = match PgCluster::start_replicated().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_eq!(primary.durability(), Durability::SynchronousQuorum);
    primary.ensure_e1_available().await.unwrap();
    let mut other = match PgCluster::start_replicated().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let other_tls = support::TlsPools::configure(&mut other).await;
    let other_db = other.create_database().await;
    let journal =
        PostgresJournalStore::from_pool(other_tls.pool(other.config(&other_db), 2), &primary)
            .await
            .unwrap();
    assert!(matches!(
        journal.qualification(),
        Qualification::Independent { .. }
    ));
    let space = SpaceId::from_bytes([31; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([31; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut txn = primary.sequenced(space, lease).await.unwrap();
    txn.append_ciphertext(DedupKey([31; 32]), vec![31])
        .await
        .unwrap();
    cluster.stop("s1").await;
    cluster.stop("s2").await;
    let mut commit = Box::pin(txn.commit());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), commit.as_mut())
            .await
            .is_err(),
        "no durable ack without a synchronous standby"
    );
    cluster.restart("s1").await;
    tokio::time::timeout(Duration::from_secs(10), commit)
        .await
        .unwrap()
        .unwrap();
    journal
        .advance_generation(
            rtk_store::Scope::Space(space),
            lease.generation,
            lease.holder,
        )
        .await
        .unwrap();
    other.stop("primary").await;
    let error = rtk_store::commit_journal_first(
        &primary,
        &journal,
        rtk_store::JournalKind::Authority,
        lease,
        (rtk_store::Scope::Space(space), DedupKey([32; 32]), vec![32]),
        |_| Box::pin(async { Ok(()) }),
        &apply,
    )
    .await
    .unwrap_err();
    assert_eq!(error.outcome(), Outcome::JournalUnavailable);
    primary.ensure_e1_available().await.unwrap();
    let mut txn = primary.sequenced(space, lease).await.unwrap();
    txn.append_ciphertext(DedupKey([33; 32]), vec![33])
        .await
        .unwrap();
    txn.commit().await.unwrap();
}

fn apply<'a, T: rtk_store::ApplyTxn>(
    tx: &'a mut T,
    entry: &'a rtk_store::JournalEntry,
) -> rtk_store::ApplyFuture<'a> {
    Box::pin(async move { tx.put(entry.dedup_key(), entry.body().to_vec()).await })
}

// PRD §19, H-REST-6. Only s1 can acknowledge this workload. Leave one more
// transaction in flight when the primary stops, then serve from the promoted node.
#[tokio::test]
async fn promotion_preserves_synchronous_messages_and_register_effects() {
    failover(false).await;
}

#[tokio::test]
async fn asynchronous_standby_never_advertises_e1_across_promotion() {
    failover(true).await;
}

async fn failover(asynchronous: bool) {
    use rtk_store::StateTable;
    use rtk_types::Seq;
    let mut cluster = match PgCluster::start_replicated().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    cluster.stop("s2").await;
    let db = cluster.create_database().await;
    let tls = support::TlsPools::configure_primary(&mut cluster, asynchronous).await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_mode(&primary, asynchronous).await;
    let space = SpaceId::from_bytes([41; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([41; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();

    for n in 1u8..=16 {
        let mut tx = primary.sequenced(space, lease).await.unwrap();
        let key = DedupKey([n; 32]);
        tx.append_ciphertext(key, vec![n]).await.unwrap();
        if !asynchronous {
            tx.put(StateTable::Registers, key, vec![n, 1])
                .await
                .unwrap();
        }
        let ack = tx.commit().await.unwrap();
        assert_eq!(ack.len(), 1);
        assert_eq!(ack[0].seq, Seq(u64::from(n)));
    }
    let mut pending = primary.sequenced(space, lease).await.unwrap();
    pending
        .append_ciphertext(DedupKey([17; 32]), vec![17])
        .await
        .unwrap();
    cluster.stop("primary").await;
    assert!(pending.commit().await.is_err());
    drop(primary);
    cluster.promote("s1").await;
    cluster.restart("s2").await;
    let tls = support::TlsPools::configure_primary(&mut cluster, asynchronous).await;
    let promoted = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_mode(&promoted, asynchronous).await;
    let log = promoted.read_space_from(space, Seq(1), 32).await.unwrap();
    if !asynchronous {
        assert_eq!(log.len(), 16);
    }
    assert!(log.len() <= 16);
    for (index, item) in log.iter().enumerate() {
        let n = u8::try_from(index + 1).unwrap();
        assert_eq!(item.seq, Seq(u64::from(n)));
        assert_eq!(item.dedup_key, DedupKey([n; 32]));
        assert_eq!(item.ciphertext, [n]);
        if !asynchronous {
            assert_eq!(
                promoted.read_register(space, item.dedup_key).await.unwrap(),
                Some(vec![n, 1])
            );
        }
    }
}

async fn assert_mode(store: &PostgresPrimaryStore, asynchronous: bool) {
    if asynchronous {
        assert_eq!(
            store.durability().label(),
            "acknowledged writes may be lost on failover"
        );
        assert_eq!(
            store.ensure_e1_available().await.unwrap_err().outcome(),
            Outcome::CapabilityAbsent
        );
    } else {
        assert_eq!(store.durability(), Durability::SynchronousQuorum);
        store.ensure_e1_available().await.unwrap();
    }
}

/// §23.3 NG-19. A promoted primary must still serialize two writers holding
/// the same lease and fence the predecessor against the independent journal.
#[tokio::test]
async fn promotion_fences_predecessor_and_serializes_duplicate_evidence_writers() {
    use rtk_store::{AppendOutcome, JournalApplier, JournalKind, Scope, commit_journal_first};
    let mut cluster = match PgCluster::start_replicated().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    // Independent qualification requires both a separate cluster and synchronous quorum.
    let mut independent = match PgCluster::start_replicated().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    cluster.stop("s2").await;
    let db = cluster.create_database().await;
    let tls = support::TlsPools::configure_primary(&mut cluster, false).await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    let journal_tls = support::TlsPools::configure(&mut independent).await;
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
    let tls = support::TlsPools::configure_primary(&mut cluster, false).await;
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
}
