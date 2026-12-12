mod common;
#[path = "../../rtk-net/tests/common/mod.rs"]
mod net;
use common::*;
use rtk_crypto::{Argon2Params, KeyClass, Passphrase, SeededRng, SigningKey};
use rtk_links::{client, linkbox, machine::*, pages, serving::*, urls::*, *};
use rtk_net::{Destination, HttpRequest, Limits, SendProgress};
use rtk_proto::{Admitter, BrokerId, DeviceCertificate, LedgerId, Scope};
use rtk_store::*;
use rtk_types::*;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

#[tokio::test]
async fn real_boxes_round_trip_over_tls_and_fenced_storage_for_every_level() {
    let ca = net::Ca::new();
    let listener = net::listener().await;
    let origin = net::destination(&listener, "https", "/").origin().clone();
    let network = net::network(&ca, std::slice::from_ref(&origin), net::FakeDns::loopback());
    let primary = Arc::new(SqlitePrimaryStore::in_memory().unwrap());
    let journal = Arc::new(SqliteJournalStore::in_memory().unwrap());
    let clock = Arc::new(rtk_env::ManualClock::new(NOW));
    let lease = SequencerLease::new(Generation(1), BrokerId::from_bytes([11; 32]));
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
        primary: primary.as_ref(),
        authority: journal.as_ref(),
        space: space(),
        lease,
        restore: &RestoreDecision::Serve,
        clock: clock.as_ref(),
        apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
    };
    let cert = DeviceCertificate {
        principal: creator(),
        device: device(),
        device_key: signer().verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: Admitter::Device(device()),
        issued_at: NOW,
    };
    let plaintext = b"the exact creation-time snapshot";
    let mut urls = Vec::new();
    let mut once_creation = None;
    let mut gateway_read = None;
    let mut gateway_store = None;
    let mut authorization = None;
    for (n, level) in [
        (101, LinkLevel::L0),
        (102, LinkLevel::L1),
        (103, LinkLevel::L2),
        (104, LinkLevel::L3),
    ] {
        let mut s = spec(n, level, LinkVerb::View);
        if level != LinkLevel::L0 {
            s.sources.push(source(1));
        }
        s.mode = Some(if matches!(level, LinkLevel::L1 | LinkLevel::L3) {
            RetrievalMode::Once
        } else {
            RetrievalMode::Repeatable
        });
        let plan = prepare(s.clone(), &authority_for(&s), NOW, &registry()).unwrap();
        let declaration = plan.declaration().clone();
        let ledger = ledger_for(&plan, n);
        let event = plan
            .disclosure_event(attempt(n), &effect_key(), &signer())
            .unwrap();
        if level == LinkLevel::L1 {
            once_creation = Some((ledger.clone(), event.clone()));
        }
        let live = plan.activate(&ledger, &effect_key(), NOW).unwrap();
        let fragment = Fragment::generate(origin.clone());
        let public = PublicLinkUrl::new(origin.clone(), id(n)).unwrap();
        let url = fragment.share(public.as_str()).unwrap();
        let boxed = if matches!(level, LinkLevel::L1 | LinkLevel::L2) {
            let provenance = linkbox::Provenance {
                link: id(n),
                creator: creator(),
                device: device(),
                created_at: NOW,
                source_label: ConfidentialityLabel::Sealed,
                level,
                content_digest: [0; 32],
            };
            Some(
                pool()
                    .submit(move || {
                        let pass = Passphrase::new("reader's local factor".into());
                        linkbox::seal(
                            &fragment,
                            (level == LinkLevel::L2).then_some((
                                &pass,
                                Argon2Params {
                                    memory_kib: 65536,
                                    ..Default::default()
                                },
                            )),
                            provenance,
                            plaintext,
                            &signer(),
                            &mut SeededRng::from_u64(n.into()),
                        )
                    })
                    .unwrap()
                    .await
                    .unwrap()
                    .unwrap(),
            )
        } else {
            None
        };
        let credential = (level == LinkLevel::L3)
            .then(|| GatewayCredential::generate(&mut SeededRng::from_u64(99)));
        let frame = NewLink::new(
            live,
            boxed,
            credential.as_ref().map(GatewayCredential::verifier),
        )
        .unwrap()
        .into_request(vec![1], event, &signer())
        .unwrap();
        if level == LinkLevel::L3 {
            let (copy, _) =
                wire::CreateRequest::verify(frame.clone(), &cert, &ledger, NOW).unwrap();
            let broker_key = SigningKey::generate(&mut SeededRng::from_u64(90), KeyClass::Broker);
            gateway_store = Some(
                gateway::GatewayStore::new(
                    EndpointStore::in_memory().unwrap(),
                    copy,
                    PrincipalId::from_bytes([4; 16]),
                    broker_key.verifying_key(),
                )
                .unwrap(),
            );
        }
        store
            .create_request(frame, cert.clone(), ledger.clone(), &pool())
            .await
            .unwrap();
        if let Some(credential) = credential {
            authorization = Some(credential.authorization());
            let lid = LedgerId::from_bytes([110; 16]);
            let event = GatewayRead::disclosure_event(
                &declaration,
                plaintext,
                lid,
                attempt(110),
                &effect_key(),
                &signer(),
            )
            .unwrap();
            let mut h = history();
            let mut ledger = rtk_labels::DisclosureLedger::new(space());
            let authorized = ledger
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
                    authorized,
                    rtk_labels::ledger::JournalAppend::Durable {
                        position: Seq(2),
                        independent: true,
                    },
                )
                .unwrap();
            ledger.start(lid, &mut h, Generation(1), NOW).unwrap();
            gateway_read = Some(
                GatewayRead::authorized(
                    &declaration,
                    &ledger,
                    lid,
                    Zeroizing::new(plaintext.to_vec()),
                    &effect_key(),
                    NOW,
                )
                .unwrap(),
            );
        }
        urls.push(url);
    }
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let server_primary = primary.clone();
    let server_journal = journal.clone();
    let server_clock = clock.clone();
    let server_origin = origin.clone();
    let server_logs = logs.clone();
    // The signed declaration survives a key rotation. Only the current key
    // from the sequenced policy may be served on the existing handle (§13.9).
    let initial_key = spec(101, LinkLevel::L0, LinkVerb::View)
        .admission_key
        .unwrap();
    let current_key =
        rtk_crypto::X25519Secret::generate(&mut SeededRng::from_u64(202)).public_key();
    assert_ne!(initial_key, current_key);
    let acceptor = tokio_rustls::TlsAcceptor::from(ca.server());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        tokio::pin!(stopped);
        let key = SigningKey::generate(&mut SeededRng::from_u64(90), KeyClass::Broker);
        let broker = BrokerSigner {
            id: lease.holder,
            key: &key,
            compute: pool(),
        };
        let store = LinkStore {
            pending_deposits: &Default::default(),
            primary: server_primary.as_ref(),
            authority: server_journal.as_ref(),
            space: space(),
            lease,
            restore: &RestoreDecision::Serve,
            clock: server_clock.as_ref(),
            apply: apply_authority::<<SqlitePrimaryStore as JournalApplier>::ApplyTxn>,
        };
        loop {
            let (tcp, _) = tokio::select! { _ = &mut stopped => break, accepted = listener.accept() => accepted.unwrap() };
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let (headers, _body) = net::read_http(&mut stream).await;
            let mut line = headers.lines().next().unwrap().split_whitespace();
            let method = if line.next().unwrap() == "POST" {
                Method::Post
            } else {
                Method::Get
            };
            let path = line.next().unwrap();
            server_logs.lock().unwrap().push(path.into());
            let parsed =
                PublicLinkUrl::parse(&format!("{}{path}", server_origin.as_str())).unwrap();
            let header = |name: &str| {
                headers.lines().find_map(|line| {
                    line.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim())
                })
            };
            let request = ServeRequest {
                link: parsed.id(),
                method,
                authorization: header("authorization"),
                gateway: Some(PrincipalId::from_bytes([4; 16])),
                ip: IpClass::Public,
            };
            let response = if parsed.id() == id(104) {
                let cert = rtk_proto::DeviceCertificate {
                    principal: PrincipalId::from_bytes([4; 16]),
                    ..certificate()
                };
                gateway_store
                    .as_ref()
                    .unwrap()
                    .serve(
                        request,
                        ready_facts(&facts()),
                        || async {
                            Ok(gateway_read
                                .take()
                                .expect("one successful gateway retrieval"))
                        },
                        server_clock.as_ref(),
                        &broker.compute,
                        |claim| async {
                            let encoded = rtk_codec::to_vec(
                                &rtk_proto::Signed::sign(claim, &signer()).unwrap(),
                            )
                            .unwrap();
                            store
                                .authorize_gateway(
                                    rtk_codec::from_slice(&encoded).unwrap(),
                                    cert,
                                    ready_facts(&facts()),
                                    &broker,
                                )
                                .await
                        },
                    )
                    .await
                    .unwrap()
            } else {
                let mut current = facts();
                if request.link == id(101) {
                    current.admission_key = Some(current_key);
                }
                store
                    .serve(request, ready_facts(&current), &broker)
                    .await
                    .unwrap()
            };
            let hs: Vec<_> = response
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str(), v.to_str().unwrap()))
                .collect();
            net::write_http(
                &mut stream,
                response.status().as_u16(),
                &hs,
                response.body(),
            )
            .await;
        }
    });
    let public = PublicLinkUrl::new(origin.clone(), id(101)).unwrap();
    let response = network
        .send(
            HttpRequest::new(
                http::Method::GET,
                public.destination().unwrap(),
                Zeroizing::new(vec![]),
            ),
            Limits::default(),
            SendProgress::default(),
        )
        .await
        .unwrap();
    assert_eq!(response.status, http::StatusCode::OK);
    let body = String::from_utf8_lossy(&response.body);
    assert!(body.contains("Admission HPKE key"));
    assert!(body.contains(&data_encoding::BASE64URL_NOPAD.encode(&current_key.to_bytes())));
    assert!(!body.contains(&data_encoding::BASE64URL_NOPAD.encode(&initial_key.to_bytes())));
    assert_eq!(response.headers["referrer-policy"], "no-referrer");
    assert!(response.headers.get("set-cookie").is_none());
    for index in [1, 2] {
        let mut url = OpenUrl::parse(&urls[index]).unwrap();
        let fresh = index == 1;
        let ciphertext = client::fetch_box(&network, &mut url, fresh).await.unwrap();
        let cert = cert.clone();
        let opened = pool()
            .submit(move || {
                let pass = Passphrase::new("reader's local factor".into());
                linkbox::open(
                    &ciphertext,
                    &url.fragment,
                    (index == 2).then_some(&pass),
                    &cert,
                    id(101 + index as u8),
                )
            })
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(opened.content.as_slice(), plaintext);
    }
    let mut once = OpenUrl::parse(&urls[1]).unwrap();
    assert_eq!(
        client::fetch_box(&network, &mut once, true)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotFound
    );
    let destination = Destination::parse(
        PublicLinkUrl::new(origin.clone(), id(104))
            .unwrap()
            .as_str(),
    )
    .unwrap();
    let mut request = HttpRequest::new(
        http::Method::POST,
        destination,
        Zeroizing::new(rtk_codec::to_vec(&[17u8; 32]).unwrap()),
    );
    request.headers.insert(
        "authorization",
        http::HeaderValue::from_str(authorization.as_ref().unwrap()).unwrap(),
    );
    let response = network
        .send(request, Limits::default(), SendProgress::default())
        .await
        .unwrap();
    assert_eq!(response.body.as_slice(), plaintext);
    assert_eq!(response.headers["cache-control"], "no-store");
    store.revoke(id(103), true, false).await.unwrap();
    let mut repeated = OpenUrl::parse(&urls[2]).unwrap();
    assert_eq!(
        client::fetch_box(&network, &mut repeated, false)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::NotFound
    );
    assert!(
        logs.lock()
            .unwrap()
            .iter()
            .all(|target| !target.contains('#') && !target.contains('?'))
    );
    assert!(!store.inspect(id(102)).await.unwrap().ciphertext_present());
    let receipt = store.redemption_receipt(id(102), 1).await.unwrap().unwrap();
    assert_eq!(
        receipt.statement.kind(),
        rtk_proto::ReceiptKind::LinkRedeemed
    );
    let (live, event) = once_creation.unwrap();
    let mut restored = rtk_labels::DisclosureLedger::new(space());
    restored
        .replay_for_exported_object(
            event,
            rtk_labels::ledger::ExportedObjectId::Link(id(102)),
            Seq(2),
            &mut history(),
        )
        .unwrap();
    let broker_key =
        SigningKey::generate(&mut SeededRng::from_u64(90), KeyClass::Broker).verifying_key();
    for mut ledger in [live, restored] {
        let before = ledger.entries().next().unwrap().state();
        ledger.observe(receipt.clone(), &broker_key).unwrap();
        assert_eq!(ledger.broker_observations().collect::<Vec<_>>(), [&receipt]);
        assert_eq!(ledger.entries().next().unwrap().state(), before);
        assert_eq!(
            ledger
                .observe(receipt.clone(), &broker_key)
                .unwrap_err()
                .outcome(),
            Outcome::CasConflict
        );
    }
    assert_eq!(pages::not_found().body().as_slice(), pages::NOT_FOUND);
    stop.send(()).unwrap();
    server.await.unwrap();
}
