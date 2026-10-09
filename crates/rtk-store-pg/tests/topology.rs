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
    let other_pool = other_tls.pool(other.config(&other_db), 2);
    let journal = PostgresJournalStore::from_pool(other_pool.clone(), &primary)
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
    // The journal pool otherwise keeps an established socket to the stopped primary. Closing
    // it before the simulated outage makes the expected journal-unavailable outcome immediate
    // instead of waiting on an orphaned connection.
    other_pool.close();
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
