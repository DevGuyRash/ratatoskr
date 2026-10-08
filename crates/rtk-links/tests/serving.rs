mod common;
#[path = "../../rtk-store-pg/tests/support/mod.rs"]
mod pg_tls;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::{machine::*, serving::*, *};
use rtk_proto::{BrokerId, LedgerId, Scope};
use rtk_store::*;
use rtk_types::*;
use zeroize::Zeroizing;

fn request(n: u8, method: Method, key: u8) -> ServeRequest<'static> {
    ServeRequest {
        link: id(n),
        method,
        fresh_key: Some([key; 32]),
        authorization: None,
        gateway: None,
        reader: ReachClass::R3,
        ip: IpClass::Public,
    }
}
async fn exercise<P: JournalApplier, J: JournalStore>(primary: &P, journal: &J) {
    let clock = rtk_env::ManualClock::new(NOW);
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([3; 32]));
    primary
        .advance_generation(space(), lease.generation, lease.holder)
        .await
        .unwrap();
    journal
        .advance_generation(Scope::Space(space()), lease.generation, lease.holder)
        .await
        .unwrap();
    let store = LinkStore {
        primary,
        authority: journal,
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        clock: &clock,
        apply: apply_authority::<P::ApplyTxn>,
    };
    let key = SigningKey::generate(&mut SeededRng::from_u64(3), KeyClass::Broker);
    let broker = BrokerSigner {
        id: lease.holder,
        key: &key,
        compute: pool(),
    };
    let f = facts();
    let (live, _) = activate(spec(18, LinkLevel::L1, LinkVerb::View));
    let identity = age::x25519::Identity::generate();
    let large = age::encrypt(&identity.to_public(), &vec![42u8; 2 * 1024 * 1024]).unwrap();
    let size = large.len();
    store
        .create(LinkRecord::new(live, Some(large), None).unwrap(), vec![1])
        .await
        .unwrap();
    assert_eq!(
        store
            .serve(request(18, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap()
            .body()
            .len(),
        size
    );
    // L0 grants instructions only, regardless of POST or reader class.
    store
        .create(row(1, LinkLevel::L0, RetrievalMode::Repeatable).0, vec![1])
        .await
        .unwrap();
    for method in [Method::Get, Method::Post] {
        let response = store
            .serve(request(1, method, 1), &f, &broker, None)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(String::from_utf8_lossy(response.body()).contains("L0 grants no content"));
    }
    for (n, level) in [(2, LinkLevel::L1), (3, LinkLevel::L2)] {
        let r = row(n, level, RetrievalMode::Repeatable).0;
        store.create(r, vec![1]).await.unwrap();
        let before = primary
            .begin_apply(JournalKind::Authority, Scope::Space(space()), Some(lease))
            .await
            .unwrap();
        drop(before);
        for _ in 0..2 {
            let response = store
                .serve(request(n, Method::Get, 1), &f, &broker, None)
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert!(response.body().starts_with(b"age-encryption.org/v1\n"));
        }
        let r = store.inspect(id(n)).await.unwrap();
        assert_eq!(r.fetches(), 2);
        assert_eq!(r.redemptions(), 0);
        store.revoke(id(n), true, false).await.unwrap();
        let missing = store
            .serve(request(250, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap();
        let revoked = store
            .serve(request(n, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap();
        assert_eq!(missing.status(), revoked.status());
        assert_eq!(missing.headers(), revoked.headers());
        assert_eq!(missing.body(), revoked.body());
    }
    store
        .create(row(4, LinkLevel::L1, RetrievalMode::Once).0, vec![1])
        .await
        .unwrap();
    for _ in 0..3 {
        let response = store
            .serve(request(4, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!response.body().starts_with(b"age-encryption.org"));
    }
    let (a, b) = tokio::join!(
        store.serve(request(4, Method::Post, 1), &f, &broker, None),
        store.serve(request(4, Method::Post, 2), &f, &broker, None)
    );
    let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 404]);
    assert!(!store.inspect(id(4)).await.unwrap().ciphertext_present());
    assert_eq!(store.inspect(id(4)).await.unwrap().redemptions(), 1);
    // Action-time loss of authority, author consent, burn, visibility and expiry.
    store
        .create(row(5, LinkLevel::L1, RetrievalMode::Repeatable).0, vec![1])
        .await
        .unwrap();
    for failure in 0..4 {
        let mut bad = facts();
        match failure {
            0 => bad.creator_authorized = false,
            1 => bad.author_allows = false,
            2 => bad.burned = true,
            _ => bad.visible = false,
        };
        assert_eq!(
            store
                .serve(request(5, Method::Get, 1), &bad, &broker, None)
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let mut limited = facts();
    limited.rate_allowed = false;
    for n in [5, 250] {
        assert_eq!(
            store
                .serve(request(n, Method::Get, 1), &limited, &broker, None)
                .await
                .err()
                .unwrap()
                .outcome(),
            Outcome::Overloaded
        );
    }
    for n in [12, 13] {
        store
            .create(row(n, LinkLevel::L1, RetrievalMode::Repeatable).0, vec![1])
            .await
            .unwrap();
        let mut invalid = facts();
        if n == 12 {
            invalid.revoked_capabilities.insert(vec![1; 64]);
        } else {
            invalid.burned = true;
            assert_eq!(
                store
                    .inspect(id(n))
                    .await
                    .unwrap()
                    .effective_state(&invalid, NOW),
                State::Burned
            );
        }
        assert_eq!(
            store
                .serve(request(n, Method::Get, 1), &invalid, &broker, None)
                .await
                .unwrap()
                .status(),
            404
        );
        assert!(store.revoke_invalidated(id(n), &invalid).await.unwrap());
        assert_eq!(
            store
                .serve(request(n, Method::Get, 1), &f, &broker, None)
                .await
                .unwrap()
                .status(),
            404
        );
    }
    // L3 is header-only and requires a separate ledgered disclosure for every response.
    let (r, credential) = row(6, LinkLevel::L3, RetrievalMode::Once);
    let declaration = r.declaration().clone();
    store.create(r, vec![1]).await.unwrap();
    let mut r0 = request(6, Method::Get, 1);
    r0.reader = ReachClass::R0;
    assert_eq!(
        store.serve(r0, &f, &broker, None).await.unwrap().status(),
        200
    );
    assert_eq!(
        store
            .serve(request(6, Method::Post, 1), &f, &broker, None)
            .await
            .unwrap()
            .status(),
        404
    );
    let authorization = credential.unwrap().authorization();
    let body = b"gateway plaintext";
    let lid = LedgerId::from_bytes([7; 16]);
    let event = GatewayRead::disclosure_event(
        &declaration,
        body,
        lid,
        attempt(7),
        &effect_key(),
        &signer(),
    )
    .unwrap();
    let mut h = history();
    let mut ledger = rtk_labels::DisclosureLedger::new(space());
    let auth = ledger
        .authorize_intent(
            event,
            &signer().verifying_key(),
            &h,
            Generation(1),
            NOW,
            None,
        )
        .unwrap();
    ledger
        .apply(
            auth,
            rtk_labels::ledger::JournalAppend::Durable {
                position: Seq(2),
                independent: true,
            },
        )
        .unwrap();
    ledger.start(lid, &mut h, Generation(1), NOW).unwrap();
    assert!(
        GatewayRead::authorized(
            &declaration,
            &ledger,
            lid,
            Zeroizing::new(b"substituted".to_vec()),
            &effect_key(),
            NOW
        )
        .is_err()
    );
    let read = GatewayRead::authorized(
        &declaration,
        &ledger,
        lid,
        Zeroizing::new(body.to_vec()),
        &effect_key(),
        NOW,
    )
    .unwrap();
    let mut rq = request(6, Method::Post, 1);
    rq.authorization = Some(&authorization);
    rq.gateway = declaration.gateway.as_ref().map(|g| g.principal);
    assert_eq!(
        store
            .serve(rq, &f, &broker, Some(&read))
            .await
            .unwrap()
            .body()
            .as_slice(),
        body
    );
    // Journal commit precedes a crash, replay closes serving before the next request.
    store
        .create(row(8, LinkLevel::L1, RetrievalMode::Repeatable).0, vec![1])
        .await
        .unwrap();
    let prior = journal.head(Scope::Space(space())).await.unwrap();
    rtk_env::failpoints::set("journal.after_append", rtk_env::failpoints::Action::Error);
    let revoked = store.revoke(id(8), true, false).await;
    rtk_env::failpoints::remove("journal.after_append");
    assert!(revoked.is_err());
    assert_eq!(
        journal.head(Scope::Space(space())).await.unwrap().position,
        prior.position + 1
    );
    assert_eq!(
        store
            .serve(request(8, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        store.inspect(id(8)).await.unwrap().state(NOW),
        State::Revoked
    );
    // A revocation racing a POST has exactly one fenced history; afterward nothing serves.
    store
        .create(row(9, LinkLevel::L1, RetrievalMode::Once).0, vec![1])
        .await
        .unwrap();
    let (rev, post) = tokio::join!(
        store.revoke(id(9), true, false),
        store.serve(request(9, Method::Post, 1), &f, &broker, None)
    );
    rev.unwrap();
    assert!([200, 404].contains(&post.unwrap().status().as_u16()));
    assert_eq!(
        store
            .serve(request(9, Method::Post, 2), &f, &broker, None)
            .await
            .unwrap()
            .status(),
        404
    );
    // Expired and consumed use precisely the same response as unknown.
    clock.set(NOW.saturating_add(DurationMs::from_days(8)));
    for n in [4, 5, 250] {
        let response = store
            .serve(request(n, Method::Get, 1), &f, &broker, None)
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
        assert_eq!(response.body().as_slice(), pages::NOT_FOUND);
    }
    assert!(store.declaration_outbox(id(5)).await.unwrap().is_some());
    let closed = RestoreDecision::FailClosed {
        failures: vec![],
        evidence_gaps: vec![],
    };
    let closed_store = LinkStore {
        restore: &closed,
        ..store
    };
    assert_eq!(
        closed_store.inspect(id(5)).await.err().unwrap().outcome(),
        Outcome::JournalUnavailable
    );
}

#[tokio::test]
async fn sqlite_and_postgres_serve_consume_revoke_and_replay() {
    exercise(
        &SqlitePrimaryStore::in_memory().unwrap(),
        &SqliteJournalStore::in_memory().unwrap(),
    )
    .await;
    let mut cluster = rtk_testkit::PgCluster::start()
        .await
        .expect("PostgreSQL is required");
    let database = cluster.create_database().await;
    let tls = pg_tls::TlsPools::configure(&mut cluster).await;
    let primary =
        rtk_store_pg::PostgresPrimaryStore::from_pool(tls.pool(cluster.config(&database), 4))
            .await
            .unwrap();
    let journal = rtk_store_pg::PostgresJournalStore::from_pool(
        tls.pool(cluster.config(&database), 4),
        &primary,
    )
    .await
    .unwrap();
    exercise(&primary, &journal).await;
}
