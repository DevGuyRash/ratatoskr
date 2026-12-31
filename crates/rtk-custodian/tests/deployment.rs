//! CI-3′ and R-CONT through distinct custodian identities sharing one deployment store.
#![cfg(all(feature = "adapter-reference", feature = "postgres"))]
mod common;
use common::*;
use rtk_custodian::protocol::IngestAnswer;
use rtk_custodian::{Custodian, StoreConfig};
use rtk_proto::{CustodianRecipient, IngestOrigin, UseEffect};
use rtk_secrets::policy::{ParameterRule, Recipient};
use rtk_types::{DeviceId, EffectClass, MraClass, SecretKind};
use std::sync::Arc;

async fn shared_register(store: Option<StoreConfig>) {
    let first_env = Env::new();
    let second_env = Env::new();
    let store = store.unwrap_or_else(|| StoreConfig::Sqlite(first_env.db()));
    let deployment = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |seen| {
        assert!(seen.authorization.is_some());
        Reply::Json(200, serde_json::json!({"match":true}))
    })
    .await;
    let config = |env: &Env| {
        let mut config = env.config();
        config.store = store.clone();
        config.deployment_keys = Some(deployment.clone());
        config.reviewed_adapters.insert(reviewed("acme-http"));
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config
    };
    let first = Custodian::open(config(&first_env)).await.unwrap();
    let second = Custodian::open(config(&second_env)).await.unwrap();
    assert_ne!(
        first.identity().custodian_key,
        second.identity().custodian_key
    );
    let creator = Creator::new(1);
    let source_env = Env::new();
    let source = source_env.open().await;
    source.vouch_for_recipients();
    let mut clause = bound(
        "acme-http",
        "verify_key_prefix",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.charged = true;
    clause
        .parameters
        .insert("prefix".into(), ParameterRule::Text { max_bytes: 32 });
    let mut p = policy(
        &creator,
        first.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        first_env.now(),
    );
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: second.identity().custodian_key.into(),
    });
    let value = data_encoding::HEXLOWER.encode(&random32());
    let mut request = creator.request(
        &p,
        IngestOrigin::Import,
        first.identity().custodian_key,
        value.len(),
        first_env.now(),
    );
    request.declared_entropy_bits = Some(96);
    request.recipients.push(CustodianRecipient {
        principal: principal(3),
        device: DeviceId::from_bytes([3; 16]),
        custodian_key: second.identity().custodian_key,
    });
    assert!(matches!(
        source
            .put(
                &creator.context(),
                request,
                zeroize::Zeroizing::new(value.as_bytes().to_vec())
            )
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let confirmation = creator.confirm(&device, p.handle, p.generation, first_env.now());
    let payload = sealed(
        source
            .activate(
                &creator.context(),
                p.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    first
        .accept(payload.clone(), creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    second
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    // Both names are public in the same policy. Each inventory shows only the
    // recipient whose envelope this custodian actually holds.
    for (local, here, elsewhere) in [(&first, AGENT, 3), (&second, 3, AGENT)] {
        assert_eq!(
            local.inventory(principal(here), None).await.unwrap()[0]
                .0
                .id(),
            p.handle
        );
        assert!(
            local
                .inventory(principal(elsewhere), None)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            local.explain(p.handle).await.unwrap().held_for,
            principal(here)
        );
    }
    // An unchanged anchor is a cache hit. Temporarily make the records table
    // unavailable; public reads must need only the head row, on both backends.
    first.explain(p.handle).await.unwrap();
    match &store {
        StoreConfig::Sqlite(path) => {
            let db = rusqlite::Connection::open(path).unwrap();
            db.execute_batch("ALTER TABLE custodian_records RENAME TO cached_records_probe")
                .unwrap();
            first.explain(p.handle).await.unwrap();
            db.execute_batch("ALTER TABLE cached_records_probe RENAME TO custodian_records")
                .unwrap();
        }
        StoreConfig::Postgres(pool) => {
            let db = pool.get().await.unwrap();
            db.batch_execute("ALTER TABLE custodian_records RENAME TO cached_records_probe")
                .await
                .unwrap();
            first.explain(p.handle).await.unwrap();
            db.batch_execute("ALTER TABLE cached_records_probe RENAME TO custodian_records")
                .await
                .unwrap();
        }
    }
    for (index, custodian) in [&first, &second].into_iter().enumerate() {
        let key =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session);
        let (id, attestation) = custodian
            .register_cell(
                rtk_custodian::CellKind::Execution,
                principal(if index == 0 { AGENT } else { 3 }),
                key.verifying_key(),
                first_env
                    .now()
                    .saturating_add(rtk_types::DurationMs::from_mins(60)),
                0,
            )
            .await
            .unwrap();
        let cell = Cell {
            key,
            id,
            attestation,
            rest: Vec::new(),
            calls: Default::default(),
        };
        done(
            &custodian
                .use_secret(cell.call(
                    &creator,
                    &p,
                    &clause.name,
                    &params(&[("prefix", text("a"))]),
                    UseEffect::Internal,
                    None,
                    first_env.now(),
                ))
                .await,
        );
    }
    assert_eq!(fake.seen().len(), 2);
    for custodian in [&first, &second] {
        assert_eq!(custodian.explain(p.handle).await.unwrap().spent_bits, 2.0);
    }
    // Another import at a different custodian joins the same lineage and spending.
    let again = policy(
        &creator,
        second.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        first_env.now(),
    );
    let request = creator.request(
        &again,
        IngestOrigin::Import,
        second.identity().custodian_key,
        value.len(),
        first_env.now(),
    );
    assert!(matches!(
        second
            .put(
                &creator.context(),
                request,
                zeroize::Zeroizing::new(value.as_bytes().to_vec())
            )
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let confirmation = creator.confirm(&device, again.handle, again.generation, first_env.now());
    let payload = sealed(
        second
            .activate(
                &creator.context(),
                again.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    second
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    let panel = second.explain(again.handle).await.unwrap();
    assert_eq!(panel.spent_bits, 2.0);
    assert_eq!(
        panel.cap, 16,
        "receipt preserves the creator's lower entropy declaration"
    );
    // It is used under its own policy, and what that discloses counts for the value.
    let cell = Cell::each_use(&second, first_env.now()).await;
    done(
        &second
            .use_secret(cell.call(
                &creator,
                &again,
                &clause.name,
                &params(&[("prefix", text("a"))]),
                UseEffect::Internal,
                None,
                first_env.now(),
            ))
            .await,
    );
    for handle in [p.handle, again.handle] {
        assert_eq!(second.explain(handle).await.unwrap().spent_bits, 3.0);
    }
    drop(first);
    drop(second);
    let reopened = Custodian::open(config(&second_env)).await.unwrap();
    assert_eq!(
        reopened.explain(again.handle).await.unwrap().spent_bits,
        3.0
    );
}
#[tokio::test]
async fn sqlite_deployment_members_share_fingerprints_and_lifetime_spending() {
    shared_register(None).await;
}
#[tokio::test]
async fn postgres_deployment_members_share_fingerprints_and_lifetime_spending() {
    let cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL available");
    let db = cluster.create_database().await;
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        cluster.config(&db),
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .runtime(deadpool_postgres::Runtime::Tokio1)
    .build()
    .unwrap();
    shared_register(Some(StoreConfig::Postgres(pool))).await;
}

#[tokio::test]
async fn deployment_crash_child() {
    run_child().await;
}

#[tokio::test]
async fn a_registration_committed_before_a_child_crash_cannot_mint_again() {
    registration_crash(None).await;
}
async fn registration_crash(connection: Option<String>) {
    let env = Env::new();
    if let Some(connection) = connection {
        std::fs::write(env.dir.path().join("postgres-connection"), connection).unwrap();
    }
    std::fs::create_dir(env.dir.path().join("deployment")).unwrap();
    let ca = rtk_testkit::TestCa::new();
    std::fs::write(env.dir.path().join("ca.der"), ca.cert_der().as_ref()).unwrap();
    std::fs::write(env.dir.path().join("origin"), "https://127.0.0.1:443").unwrap();
    let creator = Creator::new(1);
    let custodian = Custodian::open(child_config(env.dir.path(), env.clock.clone()))
        .await
        .unwrap();
    let p = policy(
        &creator,
        custodian.identity().custodian_key,
        SecretKind::SigningKey,
        vec![bound(
            "jwt",
            "sign_jwt",
            "jwt",
            executable(),
            MraClass::Mra1,
            EffectClass::E1,
        )],
        None,
        env.now(),
    );
    let request = creator.request(
        &p,
        IngestOrigin::Generate,
        custodian.identity().custodian_key,
        0,
        env.now(),
    );
    drop(custodian);
    crash_in_child(
        env.dir.path(),
        "deployment_crash_child",
        &ChildCall::Generate(Box::new((
            creator.context(),
            request.clone(),
            rtk_custodian::protocol::GenerateSpec::Ed25519SigningKey,
        ))),
        "custodian.ingest.after_register",
    )
    .await;
    let custodian = Custodian::open(child_config(env.dir.path(), env.clock.clone()))
        .await
        .unwrap();
    let answer = custodian
        .generate(
            &creator.context(),
            request,
            rtk_custodian::protocol::GenerateSpec::Ed25519SigningKey,
        )
        .await;
    assert!(
        matches!(answer, IngestAnswer::Refused(_)),
        "the persisted version cannot be minted again"
    );
}

#[tokio::test]
async fn a_postgres_registration_committed_before_a_child_crash_cannot_mint_again() {
    let cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL available");
    let db = cluster.create_database().await;
    registration_crash(Some(format!(
        "host=127.0.0.1 port={} user=postgres dbname={db}",
        cluster.config(&db).get_ports()[0]
    )))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_deployment_bootstraps_leave_one_readable_authority() {
    let a = Env::new();
    let b = Env::new();
    let deployment = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let config = |env: &Env| {
        let mut config = env.config();
        config.store = StoreConfig::Sqlite(a.db());
        config.deployment_keys = Some(deployment.clone());
        config
    };
    let (first, second) = tokio::join!(Custodian::open(config(&a)), Custodian::open(config(&b)));
    assert!(first.is_ok() || second.is_ok());
    drop(first);
    drop(second);
    let first = Custodian::open(config(&a)).await.unwrap();
    let second = Custodian::open(config(&b)).await.unwrap();
    assert_ne!(
        first.identity().custodian_key,
        second.identity().custodian_key
    );
    assert_eq!(first.halted().await, None);
    assert_eq!(second.halted().await, None);
}

async fn concurrent_uses(store: Option<StoreConfig>) {
    let first_env = Env::new();
    let second_env = Env::new();
    let store = store.unwrap_or_else(|| StoreConfig::Sqlite(first_env.db()));
    let deployment = Arc::new(rtk_crypto::MemoryKeyStore::new());
    let ca = rtk_testkit::TestCa::new();
    let fake = Fake::start(&ca, |seen| {
        assert!(seen.authorization.is_some());
        Reply::Json(200, serde_json::json!({"match":true}))
    })
    .await;
    let config = |env: &Env| {
        let mut config = env.config();
        config.store = store.clone();
        config.deployment_keys = Some(deployment.clone());
        config.reviewed_adapters.insert(reviewed("acme-http"));
        config.network = Some(network(&ca, &[&fake.origin], env.clock.clone()));
        config
    };
    let first = Custodian::open(config(&first_env)).await.unwrap();
    let second = Custodian::open(config(&second_env)).await.unwrap();
    assert_ne!(
        first.identity().custodian_key,
        second.identity().custodian_key
    );
    let creator = Creator::new(1);
    let source_env = Env::new();
    let source = source_env.open().await;
    source.vouch_for_recipients();
    let mut clause = bound(
        "acme-http",
        "verify_key_prefix",
        "acme",
        fake.destination(),
        MraClass::Mra3,
        EffectClass::E1,
    );
    clause.charged = true;
    clause
        .parameters
        .insert("prefix".into(), ParameterRule::Text { max_bytes: 32 });
    let mut p = policy(
        &creator,
        first.identity().custodian_key,
        SecretKind::Token,
        vec![clause.clone()],
        None,
        first_env.now(),
    );
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: second.identity().custodian_key.into(),
    });
    let value = data_encoding::HEXLOWER.encode(&random32());
    let mut request = creator.request(
        &p,
        IngestOrigin::Import,
        first.identity().custodian_key,
        value.len(),
        first_env.now(),
    );
    request.declared_entropy_bits = Some(128);
    request.recipients.push(CustodianRecipient {
        principal: principal(3),
        device: DeviceId::from_bytes([3; 16]),
        custodian_key: second.identity().custodian_key,
    });
    assert!(matches!(
        source
            .put(
                &creator.context(),
                request,
                zeroize::Zeroizing::new(value.as_bytes().to_vec())
            )
            .await,
        IngestAnswer::PendingActivation { .. }
    ));
    let device = device_key();
    let confirmation = creator.confirm(&device, p.handle, p.generation, first_env.now());
    let payload = sealed(
        source
            .activate(
                &creator.context(),
                p.handle,
                &confirmation,
                &device.verifying_key(),
                &[],
            )
            .await,
    );
    first
        .accept(payload.clone(), creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    second
        .accept(payload, creator.facts(IngestOrigin::Import))
        .await
        .unwrap();
    let mut cells = Vec::new();
    for (index, custodian) in [&first, &second].into_iter().enumerate() {
        let key =
            rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session);
        let (id, attestation) = custodian
            .register_cell(
                rtk_custodian::CellKind::Execution,
                principal(if index == 0 { AGENT } else { 3 }),
                key.verifying_key(),
                first_env
                    .now()
                    .saturating_add(rtk_types::DurationMs::from_mins(60)),
                0,
            )
            .await
            .unwrap();
        let cell = Cell {
            key,
            id,
            attestation,
            rest: Vec::new(),
            calls: Default::default(),
        };
        cells.push(cell);
    }
    let start = Arc::new(tokio::sync::Barrier::new(13));
    let mut tasks = tokio::task::JoinSet::new();
    for (member, custodian) in [&first, &second].into_iter().enumerate() {
        for i in 0..6 {
            let prefix = format!("{member}-{i}");
            let call = cells[member].call(
                &creator,
                &p,
                &clause.name,
                &params(&[("prefix", text(&prefix))]),
                UseEffect::Internal,
                None,
                first_env.now(),
            );
            let custodian = custodian.clone();
            let start = start.clone();
            tasks.spawn(async move {
                start.wait().await;
                custodian.use_secret(call).await
            });
        }
    }
    start.wait().await;
    let mut successes = 0;
    while let Some(answer) = tasks.join_next().await {
        match answer.unwrap().result {
            rtk_proto::UseResult::Done { .. } => successes += 1,

            result => panic!("ordinary shared-head contention must not fence: {result:?}"),
        }
    }
    assert_eq!(successes, 12);
    assert_eq!(fake.seen().len(), successes);
    let mut prefixes = std::collections::BTreeSet::new();
    for seen in fake.seen() {
        assert!(
            prefixes.insert((seen.path, seen.body)),
            "a request was re-executed"
        );
    }
    for (member, custodian) in [&first, &second].into_iter().enumerate() {
        assert_eq!(custodian.halted().await, None);
        // No open barrier may survive the calls: the next sequential use succeeds.
        done(
            &custodian
                .use_secret(cells[member].call(
                    &creator,
                    &p,
                    &clause.name,
                    &params(&[("prefix", text("followup"))]),
                    UseEffect::Internal,
                    None,
                    first_env.now(),
                ))
                .await,
        );
        assert!(
            custodian.explain(p.handle).await.unwrap().spent_bits
                >= (successes + member + 1) as f64
        );
    }
    assert_eq!(fake.seen().len(), successes + 2);
    second.take_over().await.unwrap();
    assert_eq!(
        first.explain(p.handle).await.unwrap_err().outcome,
        rtk_types::Outcome::Fenced
    );
    assert_eq!(first.halted().await, Some(rtk_types::Outcome::Fenced));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_members_serve_twelve_concurrent_uses_without_fencing_or_stale_barriers() {
    concurrent_uses(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_members_serve_twelve_concurrent_uses_without_fencing_or_stale_barriers() {
    let cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL available");
    let db = cluster.create_database().await;
    let pool = deadpool_postgres::Pool::builder(deadpool_postgres::Manager::new(
        cluster.config(&db),
        tokio_postgres::NoTls,
    ))
    .max_size(4)
    .runtime(deadpool_postgres::Runtime::Tokio1)
    .build()
    .unwrap();
    concurrent_uses(Some(StoreConfig::Postgres(pool))).await;
}
