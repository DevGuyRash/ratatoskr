//! Durable bounded polling, legacy watches and item isolation (PRD §4.11; spec 02 §3.6).
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::*;
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn register<P: JournalApplier, J: JournalStore>(
    fixture: &mut Fixture,
    authority: &Authority<P, J, MemoryKeyStore>,
    principal: PrincipalId,
) -> ControllerKeyId {
    let controllers = &fixture.controllers[&principal];
    let external = SigningKey::generate(&mut fixture.rng, KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let id = key.id().unwrap();
    let now = fixture.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let source = "https://keys.example.org/status".to_owned();
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        principal,
        key.clone(),
        now,
        expiry,
        &controllers[0],
        &external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![source.clone()],
            }),
            signed_at: now,
        },
        &controllers.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let binding = rtk_identity::ExternalRoleBinding::new_verified_ed25519(
        principal,
        BindingRole::Controller,
        attestation,
        &authority
            .principal(principal)
            .await
            .unwrap()
            .enrollment
            .credential
            .statement
            .controller_set
            .unwrap(),
        &[],
        &authorization,
        &external.verifying_key(),
        now,
        now,
        rtk_types::defaults::KT_MAX_STALENESS,
        None,
        None,
    )
    .unwrap();
    let registration = MonitorRegistration::new(
        principal,
        key,
        vec![StatusSource::PublishedDocument { url: source }],
    );
    authority
        .monitor_binding(
            fixture.command(registration),
            binding,
            BindingAuthorization::Controllers(authorization),
        )
        .await
        .unwrap();
    id
}

async fn scheduler<P: JournalApplier, J: JournalStore>(primary: Arc<P>, journal: Arc<J>) {
    let mut fixture = Fixture::new();
    let authority = fixture.open(primary.clone(), journal.clone()).await;
    let (human, _) = fixture.enroll(&authority, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let first = register(&mut fixture, &authority, principal).await;
    let second = register(&mut fixture, &authority, principal).await;
    assert_eq!(
        authority.monitor_page(0, 1).await.unwrap().due,
        vec![(principal, first)]
    );
    let page = authority.monitor_page(1, 1).await.unwrap();
    assert_eq!(page.due, vec![(principal, second)]);
    assert_eq!(page.next_cursor, 0);
    assert_eq!(
        authority.monitor_page(u64::MAX, 1).await.unwrap().due,
        vec![(principal, first)]
    );
    for max in [0, 129] {
        assert_eq!(
            authority
                .monitor_page(0, max)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::Malformed
        );
    }
    authority
        .record_monitor_poll(principal, first, Some(Outcome::PolicyInputStale))
        .await
        .unwrap();
    let held = authority
        .monitor_poll_status(principal, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.failures, 1);
    assert_eq!(
        held.retry_at,
        fixture
            .clock
            .now()
            .saturating_add(DurationMs::from_secs(60))
    );
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, second)]
    );
    drop(authority);
    let authority = fixture.open(primary.clone(), journal.clone()).await;
    assert_eq!(
        authority
            .monitor_poll_status(principal, first)
            .await
            .unwrap(),
        Some(held)
    );
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, second)]
    );
    fixture.clock.advance(DurationMs::from_secs(60));
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, first), (principal, second)]
    );
    authority
        .record_monitor_poll(principal, first, Some(Outcome::Malformed))
        .await
        .unwrap();
    let held = authority
        .monitor_poll_status(principal, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.failures, 2);
    assert_eq!(
        held.retry_at,
        fixture
            .clock
            .now()
            .saturating_add(DurationMs::from_secs(120))
    );
    authority
        .record_monitor_poll(principal, first, None)
        .await
        .unwrap();
    assert_eq!(
        authority
            .monitor_poll_status(principal, first)
            .await
            .unwrap(),
        None
    );
    assert_eq!(authority.monitor_page(0, 128).await.unwrap().due.len(), 2);
    // No per-poll traffic row survives a successful retry.
    let storage = DedupKey(
        tagged_digest(
            "ratatoskr.authority.monitor-poll-status",
            &(principal, first),
        )
        .unwrap(),
    );
    assert!(
        primary
            .state(
                JournalKind::Authority,
                Scope::Org(fixture.config.statement.org),
                storage
            )
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn scheduler_pages_and_retry_health_survive_sqlite_restart() {
    scheduler(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}

#[tokio::test]
async fn scheduler_pages_and_retry_health_survive_postgres_restart() {
    let mut pg = rtk_testkit::PgCluster::start().await.unwrap();
    let database = pg.create_database().await;
    let tls = support::pg_tls::TlsPools::configure(&mut pg).await;
    let primary = Arc::new(
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(pg.config(&database), 4))
            .await
            .unwrap(),
    );
    let journal = Arc::new(
        rtk_store_pg::PostgresJournalStore::from_pool(
            tls.pool(pg.config(&database), 4),
            primary.as_ref(),
        )
        .await
        .unwrap(),
    );
    scheduler(primary, journal).await;
}

#[tokio::test]
async fn legacy_watches_are_backfilled_and_a_corrupt_item_is_held_without_stopping_the_page() {
    let mut fixture = Fixture::new();
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let authority = fixture.open(primary.clone(), journal.clone()).await;
    let (human, _) = fixture.enroll(&authority, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let first = register(&mut fixture, &authority, principal).await;
    let second = register(&mut fixture, &authority, principal).await;
    let scope = Scope::Org(fixture.config.statement.org);
    // Represent an old primary: original Watch bytes and journal entries remain intact;
    // the additive scheduler index did not exist at that ancestor.
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await
        .unwrap();
    for key in [
        tagged_digest("ratatoskr.authority.monitor-index-count", &()).unwrap(),
        tagged_digest("ratatoskr.authority.monitor-index-migrated", &()).unwrap(),
        tagged_digest("ratatoskr.authority.monitor-index-migration-cursor", &()).unwrap(),
        tagged_digest(
            "ratatoskr.authority.monitor-index-position",
            &(principal, first),
        )
        .unwrap(),
        tagged_digest(
            "ratatoskr.authority.monitor-index-position",
            &(principal, second),
        )
        .unwrap(),
        tagged_digest("ratatoskr.authority.monitor-index", &0u64).unwrap(),
        tagged_digest("ratatoskr.authority.monitor-index", &1u64).unwrap(),
    ] {
        tx.delete(DedupKey(key)).await.unwrap();
    }
    tx.commit().await.unwrap();
    drop(authority);
    let authority = fixture.open(primary.clone(), journal).await;
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, first), (principal, second)]
    );
    let mut tx = primary
        .begin_apply(JournalKind::Authority, scope, None)
        .await
        .unwrap();
    tx.put(
        DedupKey(tagged_digest("ratatoskr.authority.monitor", &(principal, first)).unwrap()),
        vec![255],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, second)]
    );
    let held = authority
        .monitor_poll_status(principal, first)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.held, Outcome::Malformed);
    assert_eq!(held.failures, 1);
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, second)]
    );
    assert_eq!(
        authority
            .monitor_poll_status(principal, first)
            .await
            .unwrap()
            .unwrap()
            .failures,
        1,
        "backoff also isolates malformed stored items"
    );
}
