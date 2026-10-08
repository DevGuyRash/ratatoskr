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
            store
                .serve(rq, &stale, &broker, Some(&read))
                .await
                .unwrap()
                .status(),
            404
        );
    }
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
    let mut again = request(6, Method::Post, 2);
    again.authorization = Some(&authorization);
    again.gateway = declaration.gateway.as_ref().map(|g| g.principal);
    assert_eq!(
        store
            .serve(again, &f, &broker, Some(&read))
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
        let (live, _) = activate(spec);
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
            let mut metadata = request(n, Method::Get, 1);
            metadata.reader = ReachClass::R0;
            assert!(
                String::from_utf8_lossy(
                    store
                        .serve(metadata, &facts(), broker, None)
                        .await
                        .unwrap()
                        .body()
                )
                .contains("R0 gets discovery")
            );
            let acquisition = if mode == RetrievalMode::Once {
                Method::Post
            } else {
                Method::Get
            };
            let ciphertext = store
                .serve(request(n, acquisition, 1), &facts(), broker, None)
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
                // receives only HPKE ciphertext and later a handle.
                let envelope = rtk_crypto::hpke_seal(
                    &opened.receiver.encryption_key,
                    Deposit::hpke_info(),
                    &opened.associated_data(creator()).unwrap(),
                    b"custodian input",
                )
                .unwrap();
                opened.from_custodian(creator(), envelope).unwrap()
            } else {
                opened
                    .seal_external(creator(), b"untrusted deposit data")
                    .unwrap()
            };
            let bogus = DepositCredential::generate(&mut SeededRng::from_u64(101));
            for factor in [None, Some(&bogus)] {
                let screen = screen_deposit(&d, &deposit, vec![1]);
                assert_eq!(
                    store
                        .deposit(
                            request(n, Method::Post, 1),
                            &deposit,
                            screen,
                            factor,
                            &facts(),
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
        let deposit = Deposit::seal_external(&d, creator(), b"gateway deposit").unwrap();
        deposit_checks(
            store,
            broker,
            n,
            &d,
            &deposit,
            None,
            authorization.as_ref().map(|a| a.as_str()),
        )
        .await;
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
    let request = |key| ServeRequest {
        link: id(n),
        method: Method::Post,
        fresh_key: Some([key; 32]),
        authorization,
        gateway: d.gateway.as_ref().map(|g| g.principal),
        reader: if d.level == LinkLevel::L3 {
            ReachClass::R1
        } else {
            ReachClass::R2
        },
        ip: IpClass::Public,
    };
    let screen = || screen_deposit(d, deposit, vec![n; 10]);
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
                .deposit(request(1), deposit, screen(), credential, &f, broker)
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
                    screen(),
                    credential,
                    &facts(),
                    broker
                )
                .await
                .unwrap(),
            u32::from(key)
        );
        assert_eq!(
            store
                .deposit_outbox(id(n), key.into())
                .await
                .unwrap()
                .unwrap(),
            vec![n; 10]
        );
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
        assert_eq!(
            store
                .deposit(
                    request(key),
                    deposit,
                    screen(),
                    credential,
                    &facts(),
                    broker
                )
                .await
                .unwrap_err()
                .outcome(),
            Outcome::NotFound
        );
    }
    assert_eq!(
        store
            .deposit(request(9), deposit, screen(), credential, &facts(), broker)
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

fn screen_deposit(
    d: &Declaration,
    deposit: &rtk_links::dropbox::Deposit,
    message: Vec<u8>,
) -> rtk_links::dropbox::ScreenedDeposit {
    let handle = deposit.secret.then(|| {
        SecretHandle::new(
            SecretHandleId::from_bytes([61; 16]),
            "custodian import".into(),
            SecretKind::Token,
            vec![],
            None,
            d.expiry,
            vec![],
        )
    });
    let screen = rtk_links::dropbox::ScreenedDeposit::accept(
        d,
        deposit,
        true,
        Some(creator()),
        message,
        handle,
    )
    .unwrap();
    if deposit.secret {
        assert_eq!(screen.kind, Kind::Secret);
        assert_eq!(screen.importer, Some(creator()));
        assert_eq!(screen.origin, Some(rtk_proto::IngestOrigin::Import));
    }
    screen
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
