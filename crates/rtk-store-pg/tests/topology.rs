mod support;
use rtk_proto::{BrokerId, DedupKey};
use rtk_store::{
    JournalApplier, JournalStore, PrimaryStore, Qualification, SequencedTxn, SequencerLease,
    StoreError,
};
use rtk_store_pg::{Durability, PostgresJournalStore, PostgresPrimaryStore, Topology};
use rtk_testkit::PgCluster;
use rtk_types::{Generation, HasOutcome, Outcome, SpaceId};
use std::time::Duration;
use support::promotion::apply;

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
    assert_eq!(primary.durability(), Durability::Standalone);
    primary.ensure_e1_available().await.unwrap();
    assert!(primary.inspect_topology().await.unwrap().flushes);
    // An offline physical standby still counts. Removing the slot afterwards
    // must not make a restart silently advertise a standalone deployment.
    let admin = cluster.connect(&db).await;
    admin
        .batch_execute("SELECT pg_create_physical_replication_slot('standby')")
        .await
        .unwrap();
    let space = SpaceId::from_bytes([12; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([12; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    let mut tx = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        tx.require_e1().await.unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(tx.commit().await.is_err());
    admin
        .batch_execute("SELECT pg_drop_replication_slot('standby')")
        .await
        .unwrap();
    let reopened = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    assert_mode(&reopened, true).await;
    // §25 C3: every transaction has a limit, the broker's where the database states none. The
    // server itself notes the one that each succession ran under.
    admin
        .batch_execute(
            "CREATE TABLE seen(at BIGSERIAL, value TEXT);
             CREATE FUNCTION see() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 INSERT INTO seen(value) VALUES (current_setting('transaction_timeout'));
                 RETURN NULL;
             END $$;
             CREATE TRIGGER see AFTER INSERT OR UPDATE ON sequencer
                 FOR EACH ROW EXECUTE FUNCTION see();",
        )
        .await
        .unwrap();
    for (generation, stated) in [(2, "0"), (3, "'3min'")] {
        admin
            .batch_execute(&format!(
                "ALTER DATABASE \"{db}\" SET transaction_timeout = {stated}"
            ))
            .await
            .unwrap();
        PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
            .await
            .unwrap()
            .advance_generation(space, Generation(generation), lease.holder)
            .await
            .unwrap();
    }
    let seen = admin
        .query("SELECT value FROM seen ORDER BY at", &[])
        .await
        .unwrap();
    let seen: Vec<String> = seen.iter().map(|row| row.get(0)).collect();
    assert_eq!(seen, ["10min", "3min"]);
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
            synchronous_standby_names: "ANY 1 (s1,s2)".into(),
            flushes: true,
        }
        .durability(),
        Durability::AsyncOnly
    );
}

#[tokio::test]
async fn a_crash_can_lose_acknowledged_writes_even_without_failover() {
    let mut cluster = match PgCluster::start().await {
        Ok(c) => c,
        Err(skip) => return skip.report(),
    };
    let tls = support::TlsPools::configure(&mut cluster).await;
    let db = cluster.create_database().await;
    let primary = PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&db), 2))
        .await
        .unwrap();
    let admin = cluster.connect(&db).await;
    let space = SpaceId::from_bytes([15; 16]);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([15; 32]));
    primary
        .advance_generation(space, lease.generation, lease.holder)
        .await
        .unwrap();
    for setting in ["fsync", "full_page_writes"] {
        for enabled in [false, true] {
            let value = if enabled { "on" } else { "off" };
            admin
                .batch_execute(&format!("ALTER SYSTEM SET {setting} = {value}"))
                .await
                .unwrap();
            admin
                .batch_execute("SELECT pg_reload_conf()")
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                while primary.inspect_topology().await.unwrap().flushes != enabled {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            let mut tx = primary.sequenced(space, lease).await.unwrap();
            if enabled {
                tx.require_e1().await.unwrap();
                tx.commit().await.unwrap();
            } else {
                let mode = primary.primary_durability().await.unwrap();
                assert_eq!(mode.label(), "acknowledged writes may be lost on a crash");
                assert_eq!(
                    tx.require_e1().await.unwrap_err().outcome(),
                    Outcome::CapabilityAbsent
                );
                assert!(tx.commit().await.is_err());
                let mut observed = primary.inspect_topology().await.unwrap();
                observed.synchronous_standby_names = "ANY 1 (s1,s2)".into();
                assert_eq!(observed.durability(), Durability::Unflushed);
            }
        }
    }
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
    txn.require_e1().await.unwrap();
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
    // A running journal must stop serving as independent if the operator
    // disables durable writes, even with the same synchronous standbys.
    let scope = rtk_store::Scope::Space(space);
    let before = journal.head(scope).await.unwrap();
    let operator = other.connect(&other_db).await;
    operator
        .batch_execute("ALTER SYSTEM SET fsync = off")
        .await
        .unwrap();
    operator
        .batch_execute("SELECT pg_reload_conf()")
        .await
        .unwrap();
    let refused = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Err(error) = journal.head(scope).await {
                break error.outcome();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(refused, Outcome::JournalUnavailable);
    let reopened =
        PostgresJournalStore::from_pool(other_tls.pool(other.config(&other_db), 2), &primary)
            .await
            .unwrap();
    assert_eq!(reopened.qualification(), Qualification::LocalOnly);
    assert_eq!(reopened.head(scope).await.unwrap(), before);
    drop(reopened);
    operator
        .batch_execute("ALTER SYSTEM RESET fsync")
        .await
        .unwrap();
    operator
        .batch_execute("SELECT pg_reload_conf()")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while journal.head(scope).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(journal.head(scope).await.unwrap(), before);
    drop(operator);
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

    // The holder changed but the process died before the journal append.
    let moved = SpaceId::from_bytes([40; 16]);
    let replacement = BrokerId::from_bytes([41; 32]);
    let new = SequencerLease::new(Generation(2), replacement);
    primary
        .advance_generation(moved, lease.generation, lease.holder)
        .await
        .unwrap();
    primary
        .sequenced(moved, lease)
        .await
        .unwrap()
        .transfer_space(replacement, rtk_types::Seq(1), vec![42])
        .await
        .unwrap();
    assert_eq!(
        primary
            .confirm_transfer(moved, new, vec![43])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::Fenced
    );
    primary
        .confirm_transfer(moved, new, vec![42])
        .await
        .unwrap();

    // Topology can change after an E1 transaction has already passed admission.
    let mut pending = primary.sequenced(space, lease).await.unwrap();
    pending.require_e1().await.unwrap();
    pending
        .append_ciphertext(DedupKey([34; 32]), vec![34])
        .await
        .unwrap();
    let admin = cluster.connect(&db).await;
    admin
        .batch_execute("ALTER SYSTEM SET synchronous_standby_names = ''")
        .await
        .unwrap();
    admin
        .batch_execute("SELECT pg_reload_conf()")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while primary.primary_durability().await.unwrap() != Durability::AsyncOnly {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        pending.commit().await.unwrap_err().outcome(),
        Outcome::CapabilityAbsent
    );
    assert!(
        primary
            .read_space_from(space, rtk_types::Seq(3), 1)
            .await
            .unwrap()
            .is_empty()
    );
    // The same live E1 gate applies even when the move appends no ciphertext.
    assert_eq!(
        primary
            .confirm_transfer(moved, new, vec![42])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    assert_eq!(
        primary
            .read_register(moved, rtk_store::pending_transfer())
            .await
            .unwrap(),
        Some(vec![42])
    );
    let transfer = primary.sequenced(space, lease).await.unwrap();
    assert_eq!(
        transfer
            .transfer_space(replacement, rtk_types::Seq(3), vec![42])
            .await
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    for key in [
        rtk_store::pending_transfer(),
        rtk_store::designated_broker(),
    ] {
        assert_eq!(primary.read_register(space, key).await.unwrap(), None);
    }
    drop(primary.sequenced(space, lease).await.unwrap());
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
    // The TLS fixture restarted the primary. Wait until its slotless
    // asynchronous standby is observable before inspecting this new database.
    if asynchronous {
        let admin = cluster.connect(&db).await;
        tokio::time::timeout(Duration::from_secs(30), async {
            while !admin
                .query_one("SELECT EXISTS (SELECT FROM pg_stat_replication)", &[])
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
    }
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
    if let Err(skip) = support::promotion::run().await {
        skip.report();
    }
}
