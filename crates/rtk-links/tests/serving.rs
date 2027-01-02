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

fn request(n: u8, method: Method, _key: u8) -> ServeRequest<'static> {
    ServeRequest {
        link: id(n),
        method,

        authorization: None,
        gateway: None,

        ip: IpClass::Public,
    }
}
async fn candidates<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
) -> std::collections::BTreeMap<LinkId, LinkLevel> {
    let mut scan = store.inventory_rows().await.unwrap();
    let mut found = std::collections::BTreeMap::new();
    while let Some(row) = scan.next_candidate().await.unwrap() {
        let d = row.declaration();
        found.insert(d.link, d.level);
    }
    found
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
    // Only RCE bytes cross from the separate creator process; the broker never receives its EffectKey.
    let directory = tempfile::tempdir().unwrap();
    let frame_path = directory.path().join("create.rce");
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "creator_exports_signed_frame"])
        .env("RTK_LINKS_CREATION_FRAME", &frame_path)
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let creation_request: rtk_proto::Signed<wire::CreateRequest> =
        rtk_codec::from_slice(&std::fs::read(frame_path).unwrap()).unwrap();
    assert!(
        store
            .create_request(
                creation_request.clone(),
                certificate(),
                rtk_labels::DisclosureLedger::new(space()),
                &pool()
            )
            .await
            .is_err()
    );
    let projection = ledger_from_event(
        creation_request.statement.attempt.clone(),
        Some(creation_request.statement.record.declaration().link),
    );
    let mut forged = creation_request.clone();
    forged.statement.sealed_declaration.push(9);
    assert!(
        store
            .create_request(forged, certificate(), projection.clone(), &pool())
            .await
            .is_err()
    );
    store
        .create_request(
            creation_request.clone(),
            certificate(),
            projection.clone(),
            &pool(),
        )
        .await
        .unwrap();
    // The same link can be retried, but an acknowledged exposure cannot create two links.
    store
        .create_request(
            creation_request.clone(),
            certificate(),
            projection.clone(),
            &pool(),
        )
        .await
        .unwrap();
    let mut second = serde_json::to_value(&creation_request.statement).unwrap();
    second["record"]["declaration"]["link"] = serde_json::to_value(id(83)).unwrap();
    let second: wire::CreateRequest = serde_json::from_value(second).unwrap();
    // Rebuild the projection from the second request, as the broker does. It
    // must reach the persistent one-link-per-ledger guard even with a matching ID.
    let projection = ledger_from_event(second.attempt.clone(), Some(id(83)));
    let second = rtk_proto::Signed::sign(second, &signer()).unwrap();
    wire::CreateRequest::verify(second.clone(), &certificate(), &projection, NOW).unwrap();
    assert!(
        store
            .create_request(second, certificate(), projection, &pool())
            .await
            .is_err()
    );
    assert!(store.declaration_outbox(id(83)).await.unwrap().is_none());
    assert_eq!(
        store.declaration_outbox(id(82)).await.unwrap().unwrap(),
        vec![82]
    );
    assert!(
        store
            .serve(request_for_child(), ready_facts(&f), &broker)
            .await
            .unwrap()
            .body()
            .starts_with(b"age-encryption.org")
    );
    let invalidation = rtk_proto::Signed::sign(
        wire::InvalidateLink {
            link: id(82),
            space: space(),
            device: device(),
            cause: wire::InvalidationCause::AuthorTightening,
        },
        &signer(),
    )
    .unwrap();
    let foreign_key = SigningKey::generate(&mut SeededRng::from_u64(700), KeyClass::Device);
    let foreign_cert = rtk_proto::DeviceCertificate {
        principal: PrincipalId::from_bytes([70; 16]),
        device: DeviceId::from_bytes([70; 16]),
        device_key: foreign_key.verifying_key(),
        ..certificate()
    };
    let mut foreign_invalidation = invalidation.statement.clone();
    foreign_invalidation.device = foreign_cert.device;
    assert!(
        store
            .invalidate(
                rtk_proto::Signed::sign(foreign_invalidation, &foreign_key).unwrap(),
                foreign_cert.clone(),
                &pool()
            )
            .await
            .is_err()
    );
    // A different device of the same principal cannot sign as the declared creator device.
    let same_principal = rtk_proto::DeviceCertificate {
        principal: creator(),
        ..foreign_cert
    };
    assert!(
        store
            .invalidate(
                rtk_proto::Signed::sign(invalidation.statement.clone(), &foreign_key).unwrap(),
                same_principal,
                &pool()
            )
            .await
            .is_err()
    );
    let bytes = rtk_codec::to_vec(&invalidation).unwrap();
    store
        .invalidate(
            rtk_codec::from_slice(&bytes).unwrap(),
            certificate(),
            &pool(),
        )
        .await
        .unwrap();
    assert_eq!(
        store.inspect(id(82)).await.unwrap().state(NOW),
        State::ServingRevoked
    );
    let events = journal
        .read_from(Scope::Space(space()), 0, 1)
        .await
        .unwrap();
    let core = rtk_proto::AuthorityEvent::from_body(events[0].body()).unwrap();
    assert_eq!(core.category(), rtk_proto::AuthorityCategory::LinkEnd);
    assert_eq!(
        serde_json::to_value(&core).unwrap()["link-ended"]["end"],
        "serving-revoked"
    );

    assert_eq!(
        store
            .serve(request_for_child(), ready_facts(&f), &broker)
            .await
            .unwrap()
            .status(),
        404
    );

    // A crash after the disclosure gate but before row creation cannot expose a live link
    // or a declaration. The same fence and rollback behavior applies on both backends.
    rtk_env::failpoints::set("links.before_create", rtk_env::failpoints::Action::Error);
    let interrupted = store
        .create(row(25, LinkLevel::L1, RetrievalMode::Repeatable).0, vec![1])
        .await;
    rtk_env::failpoints::remove("links.before_create");
    assert_eq!(
        interrupted.unwrap_err().outcome(),
        Outcome::JournalUnavailable
    );
    assert_eq!(
        store.inspect(id(25)).await.err().unwrap().outcome(),
        Outcome::NotFound
    );
    assert!(store.declaration_outbox(id(25)).await.unwrap().is_none());
    let (live, _) = activate(spec(18, LinkLevel::L1, LinkVerb::View));
    let identity = rtk_crypto::classic_age_identity();
    let large = age::encrypt(&identity.to_public(), &vec![42u8; 2 * 1024 * 1024]).unwrap();
    let size = large.len();
    store
        .create(NewLink::new(live, Some(large), None).unwrap(), vec![1])
        .await
        .unwrap();
    assert_eq!(
        store
            .serve(request(18, Method::Get, 1), ready_facts(&f), &broker)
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
            .serve(request(1, method, 1), ready_facts(&f), &broker)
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
            let get = request(n, Method::Get, 1);
            let response = store.serve(get, ready_facts(&f), &broker).await.unwrap();
            assert_eq!(response.status(), 200);
            assert!(response.body().starts_with(b"age-encryption.org/v1\n"));
        }
        let r = store.inspect(id(n)).await.unwrap();
        assert_eq!(r.fetches(), 2);
        assert_eq!(r.redemptions(), 0);
        store.revoke(id(n), true, false).await.unwrap();
        let missing = store
            .serve(request(250, Method::Get, 1), ready_facts(&f), &broker)
            .await
            .unwrap();
        let revoked = store
            .serve(request(n, Method::Get, 1), ready_facts(&f), &broker)
            .await
            .unwrap();
        assert_eq!(missing.status(), revoked.status());
        assert_eq!(missing.headers(), revoked.headers());
        assert_eq!(missing.body(), revoked.body());
    }
    let mut paste = spec(4, LinkLevel::L1, LinkVerb::View);
    paste.mode = Some(RetrievalMode::Once);
    let (live, _) = activate(paste);
    let paste = NewLink::view(live, cipher(), linkbox::ViewKind::Paste).unwrap();
    store.create(paste, vec![1]).await.unwrap();
    for _ in 0..3 {
        let response = store
            .serve(request(4, Method::Get, 1), ready_facts(&f), &broker)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!response.body().starts_with(b"age-encryption.org"));
    }
    for method in [Method::Get, Method::Post] {
        let response = store
            .serve_matching(
                request(4, method, 1),
                ready_facts(&f),
                &broker,
                Some(linkbox::ViewKind::Snapshot),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 406);
        assert!(response.body().is_empty());
    }
    let untouched = store.inspect(id(4)).await.unwrap();
    assert_eq!(untouched.redemptions(), 0);
    assert_eq!(untouched.fetches(), 0);
    assert!(untouched.ciphertext_present());
    assert!(store.redemption_receipt(id(4), 1).await.unwrap().is_none());
    let bare_post = request(4, Method::Post, 1);
    let (a, b) = tokio::join!(
        store.serve(bare_post, ready_facts(&f), &broker),
        store.serve(request(4, Method::Post, 2), ready_facts(&f), &broker)
    );
    let mut statuses = [a.unwrap().status().as_u16(), b.unwrap().status().as_u16()];
    statuses.sort();
    assert_eq!(statuses, [200, 404]);
    assert!(!store.inspect(id(4)).await.unwrap().ciphertext_present());
    assert_eq!(store.inspect(id(4)).await.unwrap().redemptions(), 1);
    let prior = journal.head(Scope::Space(space())).await.unwrap();
    let late = rtk_proto::Signed::sign(
        wire::InvalidateLink {
            link: id(4),
            space: space(),
            device: device(),
            cause: wire::InvalidationCause::Burn,
        },
        &signer(),
    )
    .unwrap();
    assert!(
        store
            .invalidate(late, certificate(), &pool())
            .await
            .is_err()
    );
    assert!(store.revoke(id(4), true, false).await.is_err());
    assert!(store.revoke(id(4), true, true).await.is_err());
    assert_eq!(
        store.inspect(id(4)).await.unwrap().state(NOW),
        State::Consumed
    );
    assert_eq!(journal.head(Scope::Space(space())).await.unwrap(), prior);
    // Only the handle and the large sealed box remain. Exclude the failed creation,
    // both revoked links, the invalidated link and the consumed one.
    let inventory = candidates(&store).await;
    assert_eq!(
        inventory.keys().copied().collect::<Vec<_>>(),
        [id(1), id(18)]
    );
    assert_eq!(inventory[&id(1)], LinkLevel::L0);
    assert_eq!(inventory[&id(18)], LinkLevel::L1);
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
                .serve(request(5, Method::Get, 1), ready_facts(&bad), &broker)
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
                .serve(request(n, Method::Get, 1), ready_facts(&limited), &broker)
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
                State::ServingRevoked
            );
        }
        assert_eq!(
            store
                .serve(request(n, Method::Get, 1), ready_facts(&invalid), &broker)
                .await
                .unwrap()
                .status(),
            404
        );
        assert!(store.revoke_invalidated(id(n), &invalid).await.unwrap());
        assert_eq!(
            store
                .serve(request(n, Method::Get, 1), ready_facts(&f), &broker)
                .await
                .unwrap()
                .status(),
            404
        );
    }
    // L3 is header-only and requires a separate ledgered disclosure for every response.
    let (r, credential) = row(6, LinkLevel::L3, RetrievalMode::Once);
    let declaration = r.declaration().clone();
    let gateway = gateway::GatewayStore::new(
        EndpointStore::in_memory().unwrap(),
        row(6, LinkLevel::L3, RetrievalMode::Once).0,
        PrincipalId::from_bytes([4; 16]),
        broker.key.verifying_key(),
    )
    .unwrap();
    let gateway_certificate = rtk_proto::DeviceCertificate {
        principal: PrincipalId::from_bytes([4; 16]),
        ..certificate()
    };
    let authorize = |claim| {
        store.authorize_gateway(
            rtk_proto::Signed::sign(claim, &signer()).unwrap(),
            gateway_certificate.clone(),
            ready_facts(&f),
            &broker,
        )
    };
    store.create(r, vec![1]).await.unwrap();
    let r0 = request(6, Method::Get, 1);
    assert_eq!(
        store
            .serve(r0, ready_facts(&f), &broker)
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        store
            .serve(request(6, Method::Post, 1), ready_facts(&f), &broker)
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
    let read = || async {
        GatewayRead::authorized(
            &declaration,
            &ledger,
            lid,
            Zeroizing::new(body.to_vec()),
            &effect_key(),
            NOW,
        )
    };
    for denied in [0, 1, 2, 3] {
        let mut stale = facts();
        match denied {
            0 => stale.burned = true,
            1 => stale.delegate_authorized = false,
            2 => stale.author_allows = false,
            _ => stale.burn_synchronized = false,
        }
        let mut rq = request(6, Method::Post, 1);
        rq.authorization = Some(&authorization);
        rq.gateway = declaration.gateway.as_ref().map(|g| g.principal);
        assert_eq!(
            gateway
                .serve(
                    rq,
                    ready_facts(&stale),
                    &read,
                    &clock,
                    &broker.compute,
                    &authorize
                )
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let foreign_claim = gateway::ReadRequest {
        link: id(6),
        space: space(),
        scope_digest: declaration.scope.digest().unwrap(),
        ledger: lid,
        expiry: declaration.expiry,
        method: Method::Post,
        ip: IpClass::Public,
    };
    assert!(
        store
            .authorize_gateway(
                rtk_proto::Signed::sign(foreign_claim.clone(), &signer()).unwrap(),
                certificate(),
                ready_facts(&f),
                &broker
            )
            .await
            .is_err()
    );
    let mut wrong_scope = foreign_claim.clone();
    wrong_scope.scope_digest = [99; 32];
    let mut consuming_get = foreign_claim.clone();
    consuming_get.method = Method::Get;
    for claim in [wrong_scope, consuming_get] {
        assert!(
            store
                .authorize_gateway(
                    rtk_proto::Signed::sign(claim, &signer()).unwrap(),
                    gateway_certificate.clone(),
                    ready_facts(&f),
                    &broker
                )
                .await
                .is_err()
        );
    }
    store
        .create(row(84, LinkLevel::L3, RetrievalMode::Repeatable).0, vec![1])
        .await
        .unwrap();
    let repeat = gateway::ReadRequest {
        link: id(84),
        ledger: LedgerId::from_bytes([84; 16]),
        method: Method::Get,
        ..foreign_claim
    };
    let wrong_signer = SigningKey::generate(&mut SeededRng::from_u64(932), KeyClass::Device);
    assert!(
        store
            .authorize_gateway(
                rtk_proto::Signed::sign(repeat.clone(), &wrong_signer).unwrap(),
                gateway_certificate.clone(),
                ready_facts(&f),
                &broker
            )
            .await
            .is_err()
    );
    assert_eq!(store.inspect(id(84)).await.unwrap().fetches(), 0);
    for accepted in [true, false] {
        assert_eq!(
            store
                .authorize_gateway(
                    rtk_proto::Signed::sign(repeat.clone(), &signer()).unwrap(),
                    gateway_certificate.clone(),
                    ready_facts(&f),
                    &broker
                )
                .await
                .is_ok(),
            accepted
        );
    }
    let mut rq = request(6, Method::Post, 1);
    rq.authorization = Some(&authorization);
    rq.gateway = declaration.gateway.as_ref().map(|g| g.principal);
    assert_eq!(
        gateway
            .serve(
                rq,
                ready_facts(&f),
                &read,
                &clock,
                &broker.compute,
                &authorize
            )
            .await
            .unwrap()
            .body()
            .as_slice(),
        body
    );
    let mut again = request(6, Method::Post, 2);
    again.authorization = Some(&authorization);
    again.gateway = declaration.gateway.as_ref().map(|g| g.principal);
    assert_eq!(
        gateway
            .serve(
                again,
                ready_facts(&f),
                &read,
                &clock,
                &broker.compute,
                &authorize
            )
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        store.inspect(id(6)).await.unwrap().state(NOW),
        State::Consumed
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
    assert_eq!(
        revoked.unwrap_err().outcome(),
        Outcome::OutcomeUnknown { reason: None }
    );
    assert_eq!(
        journal.head(Scope::Space(space())).await.unwrap().position,
        prior.position + 1
    );
    assert_eq!(
        store
            .serve(request(8, Method::Get, 1), ready_facts(&f), &broker)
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
        store.serve(request(9, Method::Post, 1), ready_facts(&f), &broker)
    );
    if let Err(error) = rev {
        assert_eq!(error.outcome(), Outcome::NotFound);
        assert_eq!(
            store.inspect(id(9)).await.unwrap().state(NOW),
            State::Consumed
        );
    }
    assert!([200, 404].contains(&post.unwrap().status().as_u16()));
    assert_eq!(
        store
            .serve(request(9, Method::Post, 2), ready_facts(&f), &broker)
            .await
            .unwrap()
            .status(),
        404
    );
    // Expired and consumed use precisely the same response as unknown.
    let expiry = store.inspect(id(5)).await.unwrap().declaration().expiry;
    assert!(candidates(&store).await.contains_key(&id(5)));
    clock.set(expiry);
    assert!(!candidates(&store).await.contains_key(&id(5)));
    let prior = journal.head(Scope::Space(space())).await.unwrap();
    assert_eq!(
        store
            .revoke(id(5), true, false)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert_eq!(journal.head(Scope::Space(space())).await.unwrap(), prior);
    store.revoke(id(5), true, true).await.unwrap();
    assert_eq!(
        store.inspect(id(5)).await.unwrap().state(expiry),
        State::Expired
    );
    clock.set(NOW.saturating_add(DurationMs::from_days(8)));
    for n in [4, 5, 250] {
        let response = store
            .serve(request(n, Method::Get, 1), ready_facts(&f), &broker)
            .await
            .unwrap();
        assert_eq!(response.status(), 404);
        assert_eq!(response.body().as_slice(), pages::NOT_FOUND);
    }
    assert!(store.declaration_outbox(id(5)).await.unwrap().is_some());
    // Cross the list page boundary on both backends, with an older revoked row still indexed.
    let handles = (1_u128..=257).map(|i| LinkId::from_bytes(i.to_be_bytes()));
    let operations = registry();
    for link in handles.clone() {
        let mut input = spec(1, LinkLevel::L0, LinkVerb::View);
        input.id = link;
        input.ledger = handle_ledger(link);
        let plan = prepare(input, &authority(), NOW, &operations).unwrap();
        let handle = NewLink::new(plan.activate_handle().unwrap(), None, None).unwrap();
        store.create(handle, vec![1]).await.unwrap();
    }
    let inventory = candidates(&store).await;
    for link in handles {
        assert_eq!(inventory[&link], LinkLevel::L0);
    }
    assert!(!inventory.contains_key(&id(2)));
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

#[test]
fn sqlite_and_postgres_serve_consume_revoke_and_replay() {
    // The full backend exercise plus PostgreSQL's TLS constructor exceeds libtest's
    // 2 MiB stack in debug builds (confirmed at TlsConnector::connect_impl in gdb).
    std::thread::Builder::new()
        .name("links-backends".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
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
                    let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(
                        tls.pool(cluster.config(&database), 4),
                    )
                    .await
                    .unwrap();
                    let journal = rtk_store_pg::PostgresJournalStore::from_pool(
                        tls.pool(cluster.config(&database), 4),
                        &primary,
                    )
                    .await
                    .unwrap();
                    exercise(&primary, &journal).await;
                })
        })
        .unwrap()
        .join()
        .unwrap();
}

fn request_for_child() -> ServeRequest<'static> {
    request(82, Method::Get, 0)
}

#[test]
fn creator_exports_signed_frame() {
    let Some(path) = std::env::var_os("RTK_LINKS_CREATION_FRAME") else {
        return;
    };
    let plan = prepare(
        spec(82, LinkLevel::L1, LinkVerb::View),
        &authority(),
        NOW,
        &registry(),
    )
    .unwrap();
    let event = plan
        .disclosure_event(attempt(82), &effect_key(), &signer())
        .unwrap();
    let ledger = ledger_from_event(event.clone(), Some(plan.declaration().link));
    let row = NewLink::new(
        plan.activate(&ledger, &effect_key(), NOW).unwrap(),
        Some(cipher()),
        None,
    )
    .unwrap();
    let signed = row.into_request(vec![82], event, &signer()).unwrap();
    std::fs::write(path, rtk_codec::to_vec(&signed).unwrap()).unwrap();
}

#[test]
fn a_full_signed_inventory_fits_one_default_broker_frame() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(34), KeyClass::Broker);
    let item = endpoint::LiveLink {
        creator: creator(),
        level: LinkLevel::L2,
        verb: LinkVerb::JoinGuest,
        mode: RetrievalMode::Repeatable,
        expiry: Timestamp::from_millis(u64::MAX),
        uses: Some(u32::MAX),
        approve_on_redeem: true,
    };
    let inventory = endpoint::LinkInventory {
        space: space(),
        nonce: [31; 32],
        live: (0..MAX_SPACE_LINKS)
            .map(|i| (LinkId::from_bytes((i as u128).to_be_bytes()), item.clone()))
            .collect(),
    };
    let signed = rtk_proto::Signed::sign(inventory, &key).unwrap();
    let frame = rtk_proto::Frame {
        cap: "link.l1".parse().unwrap(),
        op: endpoint::INVENTORY.into(),
        corr: u64::MAX,
        body: rtk_codec::to_vec(&signed).unwrap(),
    };
    assert!(rtk_codec::to_vec(&frame).unwrap().len() < 1 << 20);
    let mut decoded: rtk_proto::Signed<endpoint::LinkInventory> =
        rtk_codec::from_slice(&frame.body).unwrap();
    assert_eq!(
        decoded.verify(&key.verifying_key()).unwrap().live.len(),
        MAX_SPACE_LINKS
    );
    decoded.statement.live.pop_first();
    assert!(decoded.verify(&key.verifying_key()).is_err());
}
