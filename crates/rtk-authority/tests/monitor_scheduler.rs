//! Durable bounded polling pages and item isolation (PRD §4.11; spec 02 §3.6).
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
) -> (ControllerKeyId, SigningKey) {
    let external = SigningKey::generate(&mut fixture.rng, KeyClass::Controller);
    (
        bind(fixture, authority, principal, &external).await,
        external,
    )
}

/// Registers, or renews, the binding of `external`.
async fn bind<P: JournalApplier, J: JournalStore>(
    fixture: &mut Fixture,
    authority: &Authority<P, J, MemoryKeyStore>,
    principal: PrincipalId,
    external: &SigningKey,
) -> ControllerKeyId {
    let controllers = &fixture.controllers[&principal];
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
        external,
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
        None,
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
    let (first, first_key) = register(&mut fixture, &authority, principal).await;
    let (second, _) = register(&mut fixture, &authority, principal).await;
    let page = authority.monitor_page(0, 1).await.unwrap();
    assert_eq!((page.due, page.next_cursor), (vec![(principal, first)], 1));
    let page = authority.monitor_page(1, 1).await.unwrap();
    assert_eq!((page.due, page.next_cursor), (vec![(principal, second)], 0));
    // A stale cursor restarts at the first entry rather than looping on nothing.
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
    // Renewing a registration keeps its single index position.
    assert_eq!(
        bind(&mut fixture, &authority, principal, &first_key).await,
        first
    );
    assert_eq!(authority.monitor_page(0, 128).await.unwrap().due.len(), 2);
    drop(authority);
    // The index is journaled state: a reopened authority enumerates the same watches.
    let authority = fixture.open(primary, journal).await;
    let page = authority.monitor_page(0, 128).await.unwrap();
    assert_eq!(page.due, vec![(principal, first), (principal, second)]);
    // Past its expiry a binding is no longer polled.
    fixture.clock.advance(DurationMs::from_days(2));
    let page = authority.monitor_page(0, 128).await.unwrap();
    assert!(page.due.is_empty() && page.skipped == 0);
}

#[tokio::test]
async fn scheduler_pages_survive_sqlite_restart() {
    scheduler(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
    )
    .await;
}

#[tokio::test]
async fn scheduler_pages_survive_postgres_restart() {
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
async fn a_damaged_item_is_skipped_without_stopping_the_page() {
    let mut fixture = Fixture::new();
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let authority = fixture.open(primary.clone(), journal.clone()).await;
    let (human, _) = fixture.enroll(&authority, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let (first, _) = register(&mut fixture, &authority, principal).await;
    register(&mut fixture, &authority, principal).await;
    let (third, _) = register(&mut fixture, &authority, principal).await;
    let scope = Scope::Org(fixture.config.statement.org);
    // Damage the first watch record and the second index entry in the primary store.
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
    tx.put(
        DedupKey(tagged_digest("ratatoskr.authority.monitor-index", &1u64).unwrap()),
        vec![255],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let page = authority.monitor_page(0, 128).await.unwrap();
    assert_eq!(page.due, vec![(principal, third)]);
    assert_eq!(page.skipped, 2);
}

#[tokio::test]
async fn a_watch_stored_before_the_index_existed_still_decodes_and_is_armed_by_renewal() {
    let mut fixture = Fixture::new();
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let authority = fixture.open(primary.clone(), journal.clone()).await;
    let (human, _) = fixture.enroll(&authority, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let (id, key) = register(&mut fixture, &authority, principal).await;
    // The state an earlier build left: the watch and its journal entries, with no index.
    let mut tx = primary
        .begin_apply(
            JournalKind::Authority,
            Scope::Org(fixture.config.statement.org),
            None,
        )
        .await
        .unwrap();
    for storage in [
        tagged_digest("ratatoskr.authority.monitor-index-count", &()).unwrap(),
        tagged_digest("ratatoskr.authority.monitor-index", &0u64).unwrap(),
        tagged_digest(
            "ratatoskr.authority.monitor-index-position",
            &(principal, id),
        )
        .unwrap(),
    ] {
        tx.delete(DedupKey(storage)).await.unwrap();
    }
    tx.commit().await.unwrap();
    let page = authority.monitor_page(0, 128).await.unwrap();
    assert!(page.due.is_empty() && page.skipped == 0);
    // The watch itself reads as before, and explicit polling is unaffected.
    assert!(
        authority
            .external_status(principal, id)
            .await
            .unwrap()
            .stale
    );
    // Renewing the binding, as every binding must be before its expiry, arms it.
    assert_eq!(bind(&mut fixture, &authority, principal, &key).await, id);
    assert_eq!(
        authority.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, id)]
    );
}
