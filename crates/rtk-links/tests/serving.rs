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
        pending_deposits: &Default::default(),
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
            .create_request(
                second,
                certificate(),
                projection,
                &pool()
            )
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
    exercise_deposits(&store, &broker).await;
    exercise_screening_concurrency(&store, &broker, &clock).await;
    let (live, _) = activate(spec(18, LinkLevel::L1, LinkVerb::View));
    let identity = age::x25519::Identity::generate();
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
    store
        .create(row(4, LinkLevel::L1, RetrievalMode::Once).0, vec![1])
        .await
        .unwrap();
    for _ in 0..3 {
        let response = store
            .serve(request(4, Method::Get, 1), ready_facts(&f), &broker)
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert!(!response.body().starts_with(b"age-encryption.org"));
    }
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
    clock.set(expiry);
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

async fn exercise_screening_concurrency<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
    clock: &rtk_env::ManualClock,
) {
    use rtk_links::dropbox;
    use std::time::Duration;
    let other_space = SpaceId::from_bytes([91; 16]);
    store
        .primary
        .advance_generation(other_space, store.lease.generation, store.lease.holder)
        .await
        .unwrap();
    store
        .authority
        .advance_generation(
            Scope::Space(other_space),
            store.lease.generation,
            store.lease.holder,
        )
        .await
        .unwrap();
    let other = LinkStore {
        space: other_space,
        ..*store
    };
    store
        .create(row(85, LinkLevel::L1, RetrievalMode::Repeatable).0, vec![1])
        .await
        .unwrap();
    for n in 86..=89 {
        let mut s = spec(n, LinkLevel::L1, LinkVerb::Post);
        s.uses = Some(if n == 89 { 2 } else { 1 });
        let live = activate(s).0;
        let d = live.declaration().clone();
        let declaration = d.clone();
        let (fragment, descriptor) = broker
            .compute
            .submit(move || {
                let fragment = urls::Fragment::generate(
                    rtk_net::Origin::parse("https://broker.example").unwrap(),
                );
                let descriptor = dropbox::seal_box(
                    &declaration,
                    &fragment,
                    None,
                    &signer(),
                    &mut SeededRng::from_u64(90),
                )
                .unwrap();
                (fragment, descriptor)
            })
            .unwrap()
            .await
            .unwrap();
        store
            .create(NewLink::dropbox(live, descriptor).unwrap(), vec![1])
            .await
            .unwrap();
        let ciphertext = store
            .serve(request(n, Method::Get, 0), ready_facts(&facts()), broker)
            .await
            .unwrap()
            .into_body();
        let opened = broker
            .compute
            .submit(move || {
                dropbox::open_box(&ciphertext, &fragment, None, &certificate(), id(n)).unwrap()
            })
            .unwrap()
            .await
            .unwrap();
        let deposit = opened
            .seal_external(b"screened without a primary transaction")
            .unwrap();
        let screened = screened_deposit(&d, &deposit);
        if n == 86 || n == 89 {
            let (started, waiting) = tokio::sync::oneshot::channel();
            let (release, released) = tokio::sync::oneshot::channel();
            let pending = store.deposit(
                request(n, Method::Post, 0),
                &deposit,
                |_, _| async {
                    started.send(()).unwrap();
                    released.await.unwrap();
                    Ok(screened.clone())
                },
                Some(&opened.credential),
                ready_facts(&facts()),
                broker,
            );
            let exercise = async {
                waiting.await.unwrap();
                // These must complete while screening is still waiting for release.
                tokio::time::timeout(Duration::from_secs(2), async {
                    assert_eq!(
                        store
                            .serve(request(85, Method::Get, 0), ready_facts(&facts()), broker)
                            .await
                            .unwrap()
                            .status(),
                        200
                    );
                    assert_eq!(
                        other.inspect(id(85)).await.err().unwrap().outcome(),
                        Outcome::NotFound
                    );
                    if n == 86 {
                        assert_eq!(
                            store
                                .deposit(
                                    request(n, Method::Post, 1),
                                    &deposit,
                                    |_, _| async { panic!("reserved quota reached screen") },
                                    Some(&opened.credential),
                                    ready_facts(&facts()),
                                    broker
                                )
                                .await
                                .unwrap_err()
                                .outcome(),
                            Outcome::NotFound
                        );
                        store.revoke(d.link, true, false).await.unwrap();
                    } else {
                        // Another accepted deposit must be reflected by the delayed commit.
                        assert_eq!(
                            store
                                .deposit(
                                    request(n, Method::Post, 1),
                                    &deposit,
                                    |_, _| async { Ok(screened.clone()) },
                                    Some(&opened.credential),
                                    ready_facts(&facts()),
                                    broker
                                )
                                .await
                                .unwrap(),
                            1
                        );
                    }
                })
                .await
                .expect("a pending screen must not hold any primary fence");
                release.send(()).unwrap();
            };
            let (result, ()) = tokio::join!(pending, exercise);
            if n == 86 {
                assert_eq!(result.unwrap_err().outcome(), Outcome::NotFound);
                assert_eq!(
                    store.inspect(d.link).await.unwrap().state(NOW),
                    State::Revoked
                );
                assert!(store.deposit_outbox(d.link, 1).await.unwrap().is_none());
            } else {
                assert_eq!(result.unwrap(), 2);
                assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 2);
            }
        } else if n == 87 {
            let started = tokio::sync::Notify::new();
            let mut pending = Box::pin(store.deposit(
                request(n, Method::Post, 0),
                &deposit,
                |_, _| async {
                    started.notify_one();
                    std::future::pending().await
                },
                Some(&opened.credential),
                ready_facts(&facts()),
                broker,
            ));
            tokio::select! {
                _ = started.notified() => {},
                result = &mut pending => panic!("screen did not suspend: {result:?}"),
            }
            drop(pending);
            assert!(
                store
                    .deposit(
                        request(n, Method::Post, 0),
                        &deposit,
                        |_, _| async { Err(Error::new(Outcome::PolicyDenied, "receiver refusal")) },
                        Some(&opened.credential),
                        ready_facts(&facts()),
                        broker
                    )
                    .await
                    .is_err()
            );
            // Cancellation and receiver refusal both release quota. A receiver may re-enter
            // the same primary store, including a different space on SQLite's writer.
            let accepted = tokio::time::timeout(
                Duration::from_secs(2),
                store.deposit(
                    request(n, Method::Post, 0),
                    &deposit,
                    |_, _| async {
                        assert_eq!(
                            store
                                .serve(request(85, Method::Get, 0), ready_facts(&facts()), broker)
                                .await
                                .unwrap()
                                .status(),
                            200
                        );
                        assert_eq!(
                            other.inspect(id(85)).await.err().unwrap().outcome(),
                            Outcome::NotFound
                        );
                        Ok(screened)
                    },
                    Some(&opened.credential),
                    ready_facts(&facts()),
                    broker,
                ),
            )
            .await
            .expect("screening may touch the primary store")
            .unwrap();
            assert_eq!(accepted, 1);
        } else {
            let result = store
                .deposit(
                    request(n, Method::Post, 0),
                    &deposit,
                    |_, _| async {
                        clock.set(d.expiry);
                        Ok(screened)
                    },
                    Some(&opened.credential),
                    ready_facts(&facts()),
                    broker,
                )
                .await;
            assert_eq!(result.unwrap_err().outcome(), Outcome::NotFound);
            assert_eq!(store.inspect(d.link).await.unwrap().redemptions(), 0);
            assert!(store.deposit_outbox(d.link, 1).await.unwrap().is_none());
            clock.set(NOW);
        }
    }
}

async fn exercise_deposits<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
) {
    use rtk_links::dropbox::{self, Deposit, DepositCredential};
    let certificate = rtk_proto::DeviceCertificate {
        principal: creator(),
        device: device(),
        device_key: signer().verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::Device(device()),
        issued_at: NOW,
    };
    for (n, level, mode) in [
        (20, LinkLevel::L1, RetrievalMode::Repeatable),
        (21, LinkLevel::L2, RetrievalMode::Once),
        (22, LinkLevel::L3, RetrievalMode::Repeatable),
    ] {
        let mut spec = spec(n, level, LinkVerb::Post);
        spec.receiver.as_mut().unwrap().secret = level == LinkLevel::L2;
        spec.mode = Some(mode);
        spec.uses = Some(if mode == RetrievalMode::Once { 1 } else { 2 });
        let (live, _) = activate(spec.clone());
        let d = live.declaration().clone();
        let credential = (level == LinkLevel::L3)
            .then(|| GatewayCredential::generate(&mut SeededRng::from_u64(77)));
        let authorization = credential.as_ref().map(GatewayCredential::authorization);
        let fragment = rtk_links::urls::Fragment::generate(
            rtk_net::Origin::parse("https://broker.example").unwrap(),
        );
        let new = if let Some(credential) = &credential {
            NewLink::new(live, None, Some(credential.verifier())).unwrap()
        } else {
            let sealing_declaration = d.clone();
            let (fragment, descriptor) = pool()
                .submit(move || {
                    let pass = rtk_crypto::Passphrase::new("local dropbox factor".into());
                    let params = rtk_crypto::Argon2Params {
                        memory_kib: 65536,
                        ..Default::default()
                    };
                    let descriptor = dropbox::seal_box(
                        &sealing_declaration,
                        &fragment,
                        (level == LinkLevel::L2).then_some((&pass, params)),
                        &signer(),
                        &mut SeededRng::from_u64(33),
                    )
                    .unwrap();
                    (fragment, descriptor)
                })
                .unwrap()
                .await
                .unwrap();
            let row = NewLink::dropbox(live, descriptor).unwrap();
            // Retain the client's fragment for opening below, never send it to storage.
            store.create(row, vec![1]).await.unwrap();
            let acquisition = if mode == RetrievalMode::Once {
                Method::Post
            } else {
                Method::Get
            };
            let ciphertext = store
                .serve(request(n, acquisition, 1), ready_facts(&facts()), broker)
                .await
                .unwrap()
                .into_body();
            assert_eq!(store.inspect(id(n)).await.unwrap().redemptions(), 0);
            let cert = certificate.clone();
            let opened = pool()
                .submit(move || {
                    let pass = rtk_crypto::Passphrase::new("local dropbox factor".into());
                    if level == LinkLevel::L2 {
                        assert!(
                            dropbox::open_box(&ciphertext, &fragment, None, &cert, id(n)).is_err()
                        );
                    }
                    dropbox::open_box(
                        &ciphertext,
                        &fragment,
                        (level == LinkLevel::L2).then_some(&pass),
                        &cert,
                        id(n),
                    )
                    .unwrap()
                })
                .unwrap()
                .await
                .unwrap();
            let deposit = if opened.receiver.secret {
                // The posting/receiving custodian owns this value; the endpoint-facing API
                // receives only age ciphertext and later a handle.
                let ciphertext =
                    age::encrypt(&drop_identity().to_public(), b"custodian input").unwrap();
                Deposit::from_custodian(&d, creator(), ciphertext).unwrap()
            } else {
                opened.seal_external(b"untrusted deposit data").unwrap()
            };
            let bogus = DepositCredential::generate(&mut SeededRng::from_u64(101));
            for factor in [None, Some(&bogus)] {
                assert_eq!(
                    store
                        .deposit(
                            request(n, Method::Post, 1),
                            &deposit,
                            |_, _| async { panic!("unauthenticated deposit reached receiver") },
                            factor,
                            ready_facts(&facts()),
                            broker
                        )
                        .await
                        .unwrap_err()
                        .outcome(),
                    Outcome::NotFound
                );
            }
            deposit_checks(
                store,
                broker,
                n,
                &d,
                &deposit,
                Some(&opened.credential),
                None,
            )
            .await;
            continue;
        };
        store.create(new, vec![1]).await.unwrap();
        let deposit = Deposit::seal_external(&d, b"gateway deposit").unwrap();
        let credential = credential.unwrap();
        let authorization = authorization.unwrap();
        let gateway = gateway::GatewayStore::new(
            EndpointStore::in_memory().unwrap(),
            NewLink::new(activate(spec).0, None, Some(credential.verifier())).unwrap(),
            d.gateway.as_ref().unwrap().principal,
            broker.key.verifying_key(),
        )
        .unwrap();
        let gateway_cert = rtk_proto::DeviceCertificate {
            principal: d.gateway.as_ref().unwrap().principal,
            ..certificate.clone()
        };
        let rq = |authorization| ServeRequest {
            link: d.link,
            method: Method::Post,
            authorization,
            gateway: None,
            ip: IpClass::Public,
        };
        assert!(
            store
                .deposit(
                    rq(Some(&authorization)),
                    &deposit,
                    |_, _| async { panic!("L3 bearer reached broker receiver") },
                    None,
                    ready_facts(&facts()),
                    broker
                )
                .await
                .is_err()
        );
        let screens = std::cell::Cell::new(0);
        let screen = |declaration, deposit| {
            screens.set(screens.get() + 1);
            std::future::ready(Ok(screened_deposit(&declaration, &deposit)))
        };
        let authorize = |claim| {
            let bytes =
                rtk_codec::to_vec(&rtk_proto::Signed::sign(claim, &signer()).unwrap()).unwrap();
            for private in [authorization.as_bytes(), &b"gateway deposit"[..]] {
                assert!(!bytes.windows(private.len()).any(|w| w == private));
            }
            store.deposit_gateway(
                rtk_codec::from_slice(&bytes).unwrap(),
                gateway_cert.clone(),
                &deposit,
                &screen,
                ready_facts(&facts()),
                broker,
            )
        };
        let request_id = RequestId::from_bytes([n; 16]);
        let wrong = GatewayCredential::generate(&mut SeededRng::from_u64(999)).authorization();
        for header in [None, Some(wrong.as_str())] {
            assert_eq!(
                gateway
                    .deposit(
                        rq(header),
                        request_id,
                        &deposit,
                        ready_facts(&facts()),
                        store.clock,
                        &broker.compute,
                        &authorize
                    )
                    .await
                    .unwrap_err()
                    .outcome(),
                Outcome::NotFound
            );
        }
        assert_eq!(screens.get(), 0);
        let claim = gateway::PostRequest {
            request: request_id,
            link: d.link,
            space: d.space,
            deposit_digest: deposit.digest().unwrap(),
            expiry: d.expiry,
            ip: IpClass::Public,
        };
        assert!(
            store
                .deposit_gateway(
                    rtk_proto::Signed::sign(claim.clone(), &signer()).unwrap(),
                    certificate.clone(),
                    &deposit,
                    &screen,
                    ready_facts(&facts()),
                    broker
                )
                .await
                .is_err()
        );
        let mut wrong_digest = claim.clone();
        wrong_digest.deposit_digest[0] ^= 1;
        assert!(authorize(wrong_digest).await.is_err());
        let wrong_signer = SigningKey::generate(&mut SeededRng::from_u64(933), KeyClass::Device);
        assert!(
            store
                .deposit_gateway(
                    rtk_proto::Signed::sign(claim.clone(), &wrong_signer).unwrap(),
                    gateway_cert.clone(),
                    &deposit,
                    &screen,
                    ready_facts(&facts()),
                    broker
                )
                .await
                .is_err()
        );
        let mut wrong_space = claim.clone();
        wrong_space.space = SpaceId::from_bytes([93; 16]);
        assert!(authorize(wrong_space).await.is_err());
        let mut late_expiry = claim.clone();
        late_expiry.expiry = d.expiry.saturating_add(DurationMs::from_millis(1));
        assert!(authorize(late_expiry).await.is_err());
        assert_eq!(screens.get(), 0);
        assert_eq!(
            gateway
                .deposit(
                    rq(Some(&authorization)),
                    request_id,
                    &deposit,
                    ready_facts(&facts()),
                    store.clock,
                    &broker.compute,
                    &authorize
                )
                .await
                .unwrap(),
            1
        );
        assert!(authorize(claim).await.is_err());
        assert_eq!(screens.get(), 1);
        let saved: dropbox::ScreenedDeposit =
            rtk_codec::from_slice(&store.deposit_outbox(d.link, 1).await.unwrap().unwrap())
                .unwrap();
        assert_eq!(
            saved.receipt.statement.deposit_digest,
            deposit.digest().unwrap()
        );
        store.revoke(d.link, true, false).await.unwrap();
        assert!(
            gateway
                .deposit(
                    rq(Some(&authorization)),
                    RequestId::from_bytes([n + 1; 16]),
                    &deposit,
                    ready_facts(&facts()),
                    store.clock,
                    &broker.compute,
                    &authorize
                )
                .await
                .is_err()
        );
        assert_eq!(screens.get(), 1);
    }
}

#[allow(clippy::too_many_arguments)]
async fn deposit_checks<P: JournalApplier, J: JournalStore>(
    store: &LinkStore<'_, P, J>,
    broker: &BrokerSigner<'_>,
    n: u8,
    d: &Declaration,
    deposit: &rtk_links::dropbox::Deposit,
    credential: Option<&rtk_links::dropbox::DepositCredential>,
    authorization: Option<&str>,
) {
    let request = |_key: u8| ServeRequest {
        link: id(n),
        method: Method::Post,

        authorization,
        gateway: d.gateway.as_ref().map(|g| g.principal),
        ip: IpClass::Public,
    };
    let (screened, receiver) = screened_deposit(d, deposit);
    let screen = || screened.clone();
    let screening = tokio::sync::Notify::new();
    let mut cancelled = Box::pin(store.deposit(
        request(1),
        deposit,
        |_, _| async {
            screening.notify_one();
            std::future::pending().await
        },
        credential,
        ready_facts(&facts()),
        broker,
    ));
    tokio::select! {
        _ = screening.notified() => {},
        result = &mut cancelled => panic!("screening did not suspend: {result:?}"),
    }
    drop(cancelled);
    assert_eq!(store.inspect(id(n)).await.unwrap().redemptions(), 0);
    let mut substituted = deposit.clone();
    *substituted.ciphertext.last_mut().unwrap() ^= 1;
    assert!(
        store
            .deposit(
                request(1),
                &substituted,
                |_, _| async { Ok((screen(), receiver.clone())) },
                credential,
                ready_facts(&facts()),
                broker
            )
            .await
            .is_err()
    );
    assert!(store.deposit_outbox(id(n), 1).await.unwrap().is_none());

    for denied in [0, 1, 2, 3] {
        let mut f = facts();
        match denied {
            0 => f.burned = true,
            1 => f.author_allows = false,
            2 => f.creator_authorized = false,
            _ => f.rate_allowed = false,
        };
        assert_eq!(
            store
                .deposit(
                    request(1),
                    deposit,
                    |_, _| async { panic!("inadmissible deposit reached receiver") },
                    credential,
                    ready_facts(&f),
                    broker
                )
                .await
                .unwrap_err()
                .outcome(),
            if denied == 3 {
                Outcome::Overloaded
            } else {
                Outcome::NotFound
            }
        );
    }
    assert!(store.deposit_outbox(id(n), 1).await.unwrap().is_none());
    for key in 1..=d.uses.unwrap() as u8 {
        assert_eq!(
            store
                .deposit(
                    request(key),
                    deposit,
                    |_, _| async { Ok((screen(), receiver.clone())) },
                    credential,
                    ready_facts(&facts()),
                    broker
                )
                .await
                .unwrap(),
            u32::from(key)
        );
        let outbox = store
            .deposit_outbox(id(n), key.into())
            .await
            .unwrap()
            .unwrap();
        let saved: dropbox::ScreenedDeposit = rtk_codec::from_slice(&outbox).unwrap();
        saved.verify(d, deposit, &receiver).unwrap();
        assert_eq!(saved, screened);
        let receipt = store
            .redemption_receipt(id(n), key.into())
            .await
            .unwrap()
            .unwrap();
        receipt.verify(&broker.key.verifying_key()).unwrap();
        assert_eq!(
            receipt.statement.kind(),
            rtk_proto::ReceiptKind::LinkRedeemed
        );
    }
    assert_eq!(
        store
            .deposit(
                request(9),
                deposit,
                |_, _| async { panic!("exhausted quota reached receiver") },
                credential,
                ready_facts(&facts()),
                broker
            )
            .await
            .unwrap_err()
            .outcome(),
        Outcome::NotFound
    );
    assert_eq!(
        store.inspect(id(n)).await.unwrap().state(NOW),
        State::Consumed
    );
    assert!(!store.inspect(id(n)).await.unwrap().ciphertext_present());
    assert!(
        store
            .deposit_outbox(id(n), d.uses.unwrap() + 1)
            .await
            .unwrap()
            .is_none()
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
