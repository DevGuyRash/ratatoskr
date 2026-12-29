//! The custodian's anchored state on PostgreSQL (feature `postgres`): the same commit protocol
//! as SQLite, with the head row locked `FOR UPDATE` and compare-and-set on its sequence and
//! fencing token.
mod common;

use common::*;
use deadpool_postgres::{Manager, Pool, Runtime};
use rtk_custodian::{Custodian, StoreConfig};
use rtk_testkit::PgCluster;
use rtk_types::{EffectClass, MraClass, Outcome, SecretKind};

async fn pool(cluster: &PgCluster) -> Pool {
    let db = cluster.create_database().await;
    Pool::builder(Manager::new(cluster.config(&db), tokio_postgres::NoTls))
        .max_size(4)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap()
}

async fn open(env: &Env, pool: &Pool) -> Custodian {
    let mut config = env.config();
    config.store = StoreConfig::Postgres(pool.clone());
    Custodian::open(config).await.unwrap()
}

fn token_policy(
    creator: &Creator,
    custodian: &Custodian,
    now: rtk_types::Timestamp,
) -> rtk_secrets::policy::UsePolicy {
    policy(
        creator,
        custodian.identity().custodian_key,
        SecretKind::Token,
        vec![bound(
            "acme-http",
            "create_order",
            "acme",
            executable(),
            MraClass::Mra3,
            EffectClass::E3,
        )],
        Some(5),
        now,
    )
}

#[tokio::test]
async fn a_busy_head_or_exhausted_pool_does_not_block_the_running_custodian() {
    use std::time::Duration;
    use tokio::time::timeout;
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let service = open(&env, &pool).await;
    let creator = Creator::new(1);
    let first = token_policy(&creator, &service, env.now());
    let other = token_policy(&creator, &service, env.now());
    for policy in [&first, &other] {
        let mut value = Vec::from(*b"acme_");
        value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes());
        import(&service, &creator, policy, &value, env.now()).await;
    }
    let mut blocker = pool.get().await.unwrap();
    let tx = blocker.transaction().await.unwrap();
    tx.query_one(
        "SELECT sequence FROM custodian_head WHERE id=1 FOR UPDATE",
        &[],
    )
    .await
    .unwrap();
    let blocked = async {
        let error = timeout(Duration::from_secs(5), service.revoke(first.handle))
            .await
            .expect("bounded write")
            .unwrap_err();
        assert_ne!(error.outcome, Outcome::Fenced);
        let view = timeout(Duration::from_secs(1), service.explain(other.handle))
            .await
            .expect("independent read while held")
            .unwrap();
        assert!(!view.revoked);
    };
    blocked.await;
    tx.rollback().await.unwrap();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(pool.get().await.unwrap());
    }
    assert!(
        timeout(Duration::from_secs(5), service.revoke(first.handle))
            .await
            .expect("bounded checkout")
            .is_err()
    );
    drop(held);
    drop(blocker);
    service.revoke(first.handle).await.unwrap();
    drop(service);
    let reopened = open(&env, &pool).await;
    let view = reopened.explain(first.handle).await.unwrap();
    assert!(view.revoked);
    assert_eq!(
        view.ledger
            .iter()
            .filter(|event| event.statement.event == rtk_custodian::LedgerEvent::Revocation)
            .count(),
        1
    );
}

/// SEC-7.11-FENCING (PostgreSQL): two custodians on one database race; the one whose view of
/// the anchored head is stale fails its compare-and-set and stops, and a takeover fences the
/// previous holder.
#[tokio::test]
async fn racing_custodians_and_takeovers_are_fenced_on_postgres() {
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let first = open(&env, &pool).await;
    let creator = Creator::new(1);
    let policy = token_policy(&creator, &first, env.now());
    let mut value = b"acme_".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes());
    import(&first, &creator, &policy, &value, env.now()).await;

    // Both custodians load the same head; the first to commit wins.
    let second = open(&env, &pool).await;
    first.revoke(policy.handle).await.unwrap();
    assert_eq!(
        second.burn(policy.handle).await.unwrap_err().outcome,
        Outcome::Fenced
    );
    assert_eq!(second.halted().await, Some(Outcome::Fenced));

    // A third custodian takes the head over; the first is fenced from then on.
    let third = open(&env, &pool).await;
    let fencing = third.take_over().await.unwrap();
    assert!(fencing >= 2);
    assert_eq!(
        first.burn(policy.handle).await.unwrap_err().outcome,
        Outcome::Fenced
    );
    third.burn(policy.handle).await.unwrap();
    let explanation = third.explain(policy.handle).await.unwrap();
    assert!(explanation.revoked && explanation.burned);

    // The state survives a restart and verifies against its anchored head.
    drop((first, second, third));
    let reopened = open(&env, &pool).await;
    assert!(reopened.halted().await.is_none());
    assert!(reopened.explain(policy.handle).await.unwrap().burned);
}

#[tokio::test]
async fn takeover_rejects_a_consistent_postgres_rollback() {
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let custodian = open(&env, &pool).await;
    let creator = Creator::new(1);
    let policy = token_policy(&creator, &custodian, env.now());
    import(&custodian, &creator, &policy, &random32(), env.now()).await;
    let conn = pool.get().await.unwrap();
    for table in ["custodian_head", "custodian_records", "custodian_verifier"] {
        conn.batch_execute(&format!(
            "CREATE TEMP TABLE saved_{table} AS SELECT * FROM {table}"
        ))
        .await
        .unwrap();
    }
    custodian.revoke(policy.handle).await.unwrap();
    conn.batch_execute("BEGIN").await.unwrap();
    for table in ["custodian_head", "custodian_records", "custodian_verifier"] {
        conn.batch_execute(&format!(
            "DELETE FROM {table}; INSERT INTO {table} SELECT * FROM saved_{table}"
        ))
        .await
        .unwrap();
    }
    conn.batch_execute("COMMIT").await.unwrap();
    assert_eq!(
        custodian.take_over().await.unwrap_err().outcome,
        Outcome::PolicyDenied
    );
    assert_eq!(custodian.halted().await, Some(Outcome::PolicyDenied));
}

/// SEC-7.11-BACKUP (PostgreSQL): replacing the store for a restore keeps the original until the
/// restore succeeds, wherever a crash falls. An original set aside comes back whole over a
/// partial restore; setting aside again never puts the partial one in its place; and once the
/// restore is kept, no original waits.
#[tokio::test]
async fn a_store_replaced_for_a_restore_is_never_lost_to_a_crash_on_postgres() {
    use rtk_custodian::replaced_store::{discard_aside, put_back, set_aside};
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let original = open(&env, &pool).await;
    let creator = Creator::new(1);
    let policy = token_policy(&creator, &original, env.now());
    let mut value = b"acme_".to_vec();
    value.extend(data_encoding::HEXLOWER.encode(&random16()).bytes());
    import(&original, &creator, &policy, &value, env.now()).await;
    let identity = original.identity();
    drop(original);
    // An ordinary start puts nothing back.
    put_back(&pool).await.unwrap();
    assert_eq!(open(&env, &pool).await.identity(), identity);

    // A restore begins in the empty place, crashes, and begins again.
    for _ in 0..2 {
        set_aside(&pool).await.unwrap();
        let partial = open(&Env::new(), &pool).await;
        assert_ne!(partial.identity(), identity);
    }
    put_back(&pool).await.unwrap();
    let back = open(&env, &pool).await;
    assert_eq!(back.identity(), identity);
    assert!(back.explain(policy.handle).await.is_ok());
    drop(back);

    // A restore that is kept leaves no original for a later start to put back.
    set_aside(&pool).await.unwrap();
    let kept_env = Env::new();
    let kept = open(&kept_env, &pool).await.identity();
    discard_aside(&pool).await.unwrap();
    put_back(&pool).await.unwrap();
    assert_eq!(open(&kept_env, &pool).await.identity(), kept);
}

/// The deferred trigger runs only at COMMIT. Hold up that statement until its
/// lock timeout, then keep the head unreadable for the confirmation query too.
#[tokio::test]
async fn a_lost_commit_answer_does_not_poison_the_next_request() {
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let service = open(&env, &pool).await;
    let creator = Creator::new(1);
    let policy = token_policy(&creator, &service, env.now());
    import(&service, &creator, &policy, &random32(), env.now()).await;
    let blocker = pool.get().await.unwrap();
    blocker
        .batch_execute(
            "
        CREATE FUNCTION delay_commit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN PERFORM pg_advisory_xact_lock(711); RETURN NEW; END $$;
        CREATE CONSTRAINT TRIGGER delayed AFTER UPDATE ON custodian_head
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION delay_commit();
    ",
        )
        .await
        .unwrap();
    // Commit the DDL before taking the advisory lock. Otherwise BEGIN
    // extends the implicit batch transaction and holds the schema lock too.
    blocker
        .batch_execute("BEGIN; SELECT pg_advisory_xact_lock(711)")
        .await
        .unwrap();
    let reader = pool.get().await.unwrap();
    let block_confirmation = async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let waiting = "SELECT EXISTS (SELECT FROM pg_locks
                WHERE locktype='advisory' AND objid=711 AND NOT granted)";
            while !blocker
                .query_one(waiting, &[])
                .await
                .unwrap()
                .get::<_, bool>(0)
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the deferred trigger is waiting at COMMIT");
        reader
            .batch_execute("BEGIN; LOCK TABLE custodian_head IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(service.revoke(policy.handle), block_confirmation);
    assert!(matches!(
        result.unwrap_err().outcome,
        Outcome::OutcomeUnknown { .. }
    ));
    let unavailable = service.explain(policy.handle).await.unwrap_err();
    assert!(!matches!(
        unavailable.outcome,
        Outcome::OutcomeUnknown { .. }
    ));
    reader.batch_execute("ROLLBACK").await.unwrap();
    blocker
        .batch_execute("ROLLBACK; DROP TRIGGER delayed ON custodian_head")
        .await
        .unwrap();
    assert!(!service.explain(policy.handle).await.unwrap().revoked);
    service.revoke(policy.handle).await.unwrap();
    assert!(service.explain(policy.handle).await.unwrap().revoked);
    assert!(service.halted().await.is_none());
}

/// A real, growing set of sealed cells. Make the scan predictably slow even
/// on a fast runner, without needing millions of commits to get there.
#[tokio::test]
async fn a_grown_store_reopens_when_the_scan_takes_over_three_seconds() {
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let service = open(&env, &pool).await;
    let first = Cell::register(&service, env.now()).await;
    for _ in 0..128 {
        Cell::register(&service, env.now()).await;
    }
    let last = Cell::register(&service, env.now()).await;
    drop(service);
    let db = pool.get().await.unwrap();
    db.batch_execute(
        "
        ALTER TABLE custodian_records RENAME TO saved_records;
        CREATE VIEW custodian_records AS
        SELECT key, sealed FROM saved_records
        CROSS JOIN LATERAL pg_sleep(0.05 + 0 * length(key));
    ",
    )
    .await
    .unwrap();
    let started = std::time::Instant::now();
    let service = open(&env, &pool).await;
    assert!(started.elapsed() > std::time::Duration::from_secs(5));
    db.batch_execute(
        "
        DROP VIEW custodian_records;
        ALTER TABLE saved_records RENAME TO custodian_records;
    ",
    )
    .await
    .unwrap();
    service.destroy_cell(first.id).await.unwrap();
    service.destroy_cell(last.id).await.unwrap();
}

#[tokio::test]
async fn a_silent_record_scan_releases_the_running_custodian() {
    let cluster = match PgCluster::start().await {
        Ok(cluster) => cluster,
        Err(skip) => return skip.report(),
    };
    let pool = pool(&cluster).await;
    let env = Env::new();
    let service = open(&env, &pool).await;
    let cell = Cell::register(&service, env.now()).await;
    let db = pool.get().await.unwrap();
    db.batch_execute(
        "
        ALTER TABLE custodian_records RENAME TO saved_records;
        CREATE VIEW custodian_records AS
        SELECT key, sealed FROM saved_records CROSS JOIN pg_sleep(10);
    ",
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(std::time::Duration::from_secs(8), service.take_over())
        .await
        .expect("a silent database held custody");
    assert!(matches!(reply, Err(e) if e.outcome == Outcome::Overloaded));
    db.batch_execute(
        "
        DROP VIEW custodian_records;
        ALTER TABLE saved_records RENAME TO custodian_records;
    ",
    )
    .await
    .unwrap();
    service.destroy_cell(cell.id).await.unwrap();
}
