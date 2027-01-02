//! The SDK's WSS binding against the real broker: TLS-bound proof of possession,
//! an authenticated broker operation, and rejection of a replayed signed batch (§4.9).

mod common;

use std::sync::Arc;

use common::{Member, WAIT, loopback_network};
use rtk_broker::config::OperatorConfig;
use rtk_broker::wire::{SpaceCreate, SpaceCreated};
use rtk_broker::{BrokerBuilder, BrokerKeys, Leases, ProviderPush, SpacePolicy, TrustAnchor};
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_net::{Destination, Limits};
use rtk_proto::{
    BrokerChallenge, CapabilityOffer, ClientHello, Frame, FrameBatch, FrameTransport,
    PrincipalKind, Refused, SessionProof, SessionProve, SessionReady, Signed,
};
use rtk_sdk::{Connector, SessionBatch, WssConnector};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::{DurationMs, Generation, Outcome, SpaceId};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_wss_batches_interoperate_with_the_real_broker_and_replays_are_refused() {
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 191, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let keys = BrokerKeys::from_seed(&[19; 32], "sdk-wss-test").unwrap();
    let broker_key = keys.verifying_key();
    let broker = start_broker(&pki, &dir, &ca, keys).await;
    let identity = publish_device(&broker, &alice, pki.now()).await;
    let port = broker.local_addr().port();
    let mut connector = WssConnector::new(
        loopback_network(&ca, pki.clock.clone(), &[port]),
        Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
        Limits::default(),
    );
    let (mut transport, exporter) = connector.connect().await.unwrap();
    assert!(exporter.is_some(), "native WSS binds the TLS exporter");
    let session_key = SigningKey::generate(&mut SeededRng::from_u64(192), KeyClass::Session);
    let hello = ClientHello {
        device: alice.device,
        session_key: session_key.verifying_key(),
        nonce: [20; 32],
        offer: CapabilityOffer::local(rtk_proto::mandatory().map(|d| d.capability_id())).unwrap(),
    };
    transport
        .send(Frame::wrap(1, &hello).unwrap())
        .await
        .unwrap();
    let challenge: Signed<BrokerChallenge> = tokio::time::timeout(WAIT, transport.recv())
        .await
        .unwrap()
        .unwrap()
        .open()
        .unwrap();
    challenge
        .verify(&broker_key)
        .unwrap()
        .check(&hello)
        .unwrap();
    let session = challenge.statement.session;
    let device_key = alice
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    transport
        .send(
            Frame::wrap(
                2,
                &SessionProve {
                    proof: Signed::sign(
                        SessionProof {
                            device: alice.device,
                            session,
                            session_key: session_key.verifying_key(),
                            transcript: rtk_proto::transcript(&hello, &challenge).unwrap(),
                            tls_exporter: exporter,
                            expires: pki.now().saturating_add(DurationMs::from_hours(1)),
                        },
                        &device_key,
                    )
                    .unwrap(),
                    certificate: identity.certificate,
                    credential: identity.credential,
                    authority: None,
                    home: None,
                },
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let frame = tokio::time::timeout(WAIT, transport.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !frame.is::<Refused>(),
        "session proof refused: {:?}",
        frame.open::<Refused>(),
    );
    let ready: SessionReady = frame.open().unwrap();
    assert_eq!(ready.session, session);

    let space = SpaceId::from_bytes([21; 16]);
    let batch = Signed::sign(
        FrameBatch {
            session,
            batch: 1,
            frames: vec![
                Frame::wrap(
                    71,
                    &SpaceCreate {
                        space,
                        epoch: 0,
                        policy: SpacePolicy::new_private(alice.principal),
                        retention: None,
                    },
                )
                .unwrap(),
            ],
        },
        &session_key,
    )
    .unwrap();
    transport
        .send(SessionBatch::wrap(&batch).unwrap())
        .await
        .unwrap();
    let frame = tokio::time::timeout(WAIT, transport.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.corr, 71);
    assert_eq!(
        frame.open::<SpaceCreated>().unwrap(),
        SpaceCreated {
            space,
            generation: Generation(1)
        },
    );

    // §4.9 and the broker's session contract reject a repeated batch counter even with
    // an otherwise valid signature; stripping the transport envelope must preserve it.
    transport
        .send(SessionBatch::wrap(&batch).unwrap())
        .await
        .unwrap();
    let refusal: Refused = tokio::time::timeout(WAIT, transport.recv())
        .await
        .unwrap()
        .unwrap()
        .open()
        .unwrap();
    assert_eq!(refusal.outcome, Outcome::SignatureInvalid);
    drop(transport);
    broker.shutdown().await;
    assert_eq!(broker.task_count(), 0, "broker tasks outlived shutdown");
}

async fn start_broker(
    pki: &common::Pki,
    dir: &tempfile::TempDir,
    ca: &TestCa,
    keys: BrokerKeys,
) -> rtk_broker::Broker<SqlitePrimaryStore, SqliteJournalStore> {
    let tls = Arc::new(ca.issue_localhost().server_config());
    builder(pki, dir, tls, keys).start().await.unwrap()
}

fn builder(
    pki: &common::Pki,
    dir: &tempfile::TempDir,
    tls: Arc<rustls::ServerConfig>,
    keys: BrokerKeys,
) -> BrokerBuilder<SqlitePrimaryStore, SqliteJournalStore> {
    let leases = Leases::single(keys.broker_id());
    BrokerBuilder::new(
        SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("authority.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap(),
        keys,
        leases,
        pki.clock.clone(),
        tls,
        "127.0.0.1:0".parse().unwrap(),
        rtk_broker::operator_statement(&OperatorConfig {
            independence: Default::default(),
            gateway_configs: Vec::new(),
            operator: "SDK integration fixture".into(),
            jurisdiction: "test".into(),
            client_ip_retention: "test lifetime".into(),
            session_log_retention: "test lifetime".into(),
            audit_log_retention: "test lifetime".into(),
            delivery_record_retention: "test lifetime".into(),
            link_webhook_log_retention: "test lifetime".into(),
            join_request_retention: "test lifetime".into(),
            call_metadata_retention: "test lifetime".into(),
            encryption_layer: None,
            at_rest_encryption: "test fixture only".into(),
            backup_retention_days: None,
            legal_demand_policy: "test fixture only".into(),
            transparency_report_cadence: "test fixture only".into(),
            roles: Vec::new(),
            inclusion: None,
            moderators: Vec::new(),
        }),
        Arc::new(ProviderPush::new(None, None)),
        dir.path().join("state"),
    )
    .trust(vec![TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    }])
}

/// PRD §4.9: behind a reverse proxy that ends TLS, a native client proves its device key without an
/// exporter once its provisioning says so. One that was told nothing signs the proxy's exporter,
/// and the broker refuses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_native_client_connects_through_a_proxy_that_ends_tls() {
    use rtk_sdk::BrokerClient;
    use rtk_types::HasOutcome;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 193, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let (outside, inside) = (TestCa::new(), TestCa::new());
    let own = inside.issue_localhost();
    let identity =
        rtk_net::tls::TlsIdentity::from_pem(own.cert_pem().as_bytes(), own.key_pem().as_bytes())
            .unwrap();
    // The broker takes the proxy's client certificate and nobody else's.
    let clients = rtk_net::tls::TrustRoots::Private(vec![inside.cert_der()]);
    let tls = rtk_net::tls::server_config(&identity, Some(clients), pki.clock.clone()).unwrap();
    let keys = BrokerKeys::from_seed(&[18; 32], "sdk-proxied").unwrap();
    let broker = builder(&pki, &dir, tls, keys)
        .behind_proxy(true)
        .start()
        .await
        .unwrap();
    publish_device(&broker, &alice, pki.now()).await;
    let port = proxy(&outside, &inside, broker.local_addr()).await;
    let connector = || {
        WssConnector::new(
            loopback_network(&outside, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            Limits::default(),
        )
    };
    let untold = BrokerClient::start(alice.endpoint.clone(), connector());
    assert_eq!(
        untold.connected(WAIT).await.unwrap_err().outcome(),
        Outcome::SignatureInvalid
    );
    untold.close().await;
    let told = BrokerClient::start(alice.endpoint.clone(), connector().behind_proxy(true));
    told.connected(WAIT).await.unwrap();
    told.close().await;
    broker.shutdown().await;
}

/// End TLS for members with a certificate of `outside`, and pass everything on to `broker` over a
/// connection of its own that shows a client certificate of `inside`.
async fn proxy(outside: &TestCa, inside: &TestCa, broker: std::net::SocketAddr) -> u16 {
    let acceptor =
        tokio_rustls::TlsAcceptor::from(Arc::new(outside.issue_localhost().server_config()));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(inside.cert_der()).unwrap();
    let shown = inside.issue_client("proxy");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(shown.chain(), shown.key_der())
        .unwrap();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((member, _)) = listener.accept().await {
            let (acceptor, connector) = (acceptor.clone(), connector.clone());
            tokio::spawn(async move {
                let mut member = acceptor.accept(member).await.ok()?;
                let tcp = tokio::net::TcpStream::connect(broker).await.ok()?;
                let name = rustls::pki_types::ServerName::from(broker.ip());
                let mut inner = connector.connect(name, tcp).await.ok()?;
                tokio::io::copy_bidirectional(&mut member, &mut inner)
                    .await
                    .ok()
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authenticated_control_requests_correlate_concurrent_replies_and_preserve_refusals() {
    use rtk_crypto::MemoryKeyStore;
    use rtk_proto::{Admitter, DeviceCertificate, PrincipalCredential};
    use rtk_sdk::{BrokerClient, Endpoint, Identity};
    use rtk_types::{ClientClass, HasOutcome, KeyCustody, PrincipalId};
    let pki = common::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let keys = BrokerKeys::from_seed(&[49; 32], "sdk-control-test").unwrap();
    let key = keys.verifying_key();
    let broker = start_broker(&pki, &dir, &ca, keys).await;
    let mut config = pki.config(Arc::new(MemoryKeyStore::new()), 49);
    config.trust.broker = key;
    let endpoint = Endpoint::create(
        rtk_store::EndpointStore::open(dir.path().join("endpoint.db")).unwrap(),
        config,
    )
    .await
    .unwrap();
    let principal = PrincipalId::from_bytes([49; 16]);
    let certificate = endpoint
        .certify_device(DeviceCertificate {
            device: endpoint.device(),
            principal,
            device_key: endpoint.device_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::Device(endpoint.device()),
            issued_at: pki.now(),
        })
        .await
        .unwrap();
    let credential = Signed::sign(
        PrincipalCredential {
            agent_of: None,
            may_add_agents: false,
            recovery_receipts: Vec::new(),
            external_roles: Vec::new(),
            enrollment_passkey: None,
            reissued: false,
            home_nonce: None,
            principal_id: principal,
            kind: PrincipalKind::Agent,
            org: pki.org,
            handle: None,
            controller_set: None,
            objection_windows: Default::default(),
            issued_at: pki.now(),
            expiry: pki.now().saturating_add(DurationMs::from_days(1)),
        },
        &pki.authority,
    )
    .unwrap();
    endpoint
        .install_identity(Identity {
            certificate: certificate.clone(),
            certificate_signer: endpoint.device_key(),
            credential: credential.clone(),
            authority: pki.authority_cert.clone(),
        })
        .await
        .unwrap();
    broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(principal),
            rtk_kt::KtEntry {
                principal,
                devices: vec![certificate.statement],
                custodian_keys: Vec::new(),
                credentials: vec![credential.statement],
                controller_set: None,
                attributes: Vec::new(),
            },
            pki.now(),
        )
        .await
        .unwrap();
    let port = broker.local_addr().port();
    let connect = || {
        WssConnector::new(
            common::loopback_network(&ca, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            Limits::default(),
        )
    };
    // Even a mandatory capability selected under the pinned broker key lacks
    // independent evidence for the executable behind this TLS connection.
    let id = rtk_proto::mandatory().next().unwrap().capability_id();
    let strict = BrokerClient::start(endpoint.clone(), connect().require_proven(id.clone()));
    assert_eq!(
        strict.connected(WAIT).await.unwrap_err().outcome(),
        Outcome::UnsupportedRequirement { id }
    );
    strict.close().await;
    let withdrawn: rtk_types::CapabilityId = "secret.s2".parse().unwrap();
    let strict = BrokerClient::start(
        endpoint.clone(),
        connect().require_proven(withdrawn.clone()),
    );
    assert_eq!(
        strict.connected(WAIT).await.unwrap_err().outcome(),
        Outcome::CapabilityWithdrawn { id: withdrawn }
    );
    strict.close().await;
    let client = BrokerClient::start(endpoint, connect());
    client.connected(WAIT).await.unwrap();
    let left = SpaceCreate {
        space: SpaceId::from_bytes([50; 16]),
        epoch: 0,
        policy: SpacePolicy::new_private(principal),
        retention: None,
    };
    let right = SpaceCreate {
        space: SpaceId::from_bytes([51; 16]),
        epoch: 0,
        policy: SpacePolicy::new_private(principal),
        retention: None,
    };
    let (a, b) = tokio::join!(
        client.request::<_, SpaceCreated>(&left, WAIT),
        client.request::<_, SpaceCreated>(&right, WAIT)
    );
    assert_eq!(
        a.unwrap(),
        SpaceCreated {
            space: left.space,
            generation: Generation(1)
        }
    );
    assert_eq!(
        b.unwrap(),
        SpaceCreated {
            space: right.space,
            generation: Generation(1)
        }
    );
    let invalid = SpaceCreate {
        space: SpaceId::from_bytes([52; 16]),
        epoch: 0,
        policy: SpacePolicy::new_private(PrincipalId::from_bytes([53; 16])),
        retention: None,
    };
    assert_eq!(
        client
            .request::<_, SpaceCreated>(&invalid, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        client
            .request::<_, rtk_proto::SessionReady>(&rtk_proto::SessionClose { reason: None }, WAIT)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    // The rejected control cannot close or change the driver's session.
    let another = SpaceCreate {
        space: SpaceId::from_bytes([54; 16]),
        ..left
    };
    assert_eq!(
        client
            .request::<_, SpaceCreated>(&another, WAIT)
            .await
            .unwrap()
            .space,
        another.space
    );
    client.close().await;
    broker.shutdown().await;
    assert_eq!(broker.task_count(), 0);
}

async fn publish_device(
    broker: &rtk_broker::Broker<SqlitePrimaryStore, SqliteJournalStore>,
    alice: &Member,
    now: rtk_types::Timestamp,
) -> rtk_sdk::Identity {
    let identity = alice.endpoint.identity().await.unwrap();
    // A human's self-signed first-device certificate must be in the authority-published
    // KT device set before the broker can authenticate it (§4.1, §4.3).
    broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice.principal),
            rtk_kt::KtEntry {
                principal: alice.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            now,
        )
        .await
        .unwrap();
    identity
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_live_devices_stop_both_clients_and_remain_held_offline() {
    use rtk_sdk::{BrokerClient, ClientStatus, Endpoint};
    use rtk_types::HasOutcome;
    let pki = common::system_pki();
    let alice = Member::enroll(&pki, 192, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let keys = BrokerKeys::from_seed(&[18; 32], "sdk-duplicate").unwrap();
    let key = keys.verifying_key();
    let broker = start_broker(&pki, &dir, &ca, keys).await;
    publish_device(&broker, &alice, pki.now()).await;
    let port = broker.local_addr().port();
    let connect = || {
        WssConnector::new(
            loopback_network(&ca, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            Limits::default(),
        )
    };
    let copy = dir.path().join("copy.db");
    rusqlite::Connection::open(&alice.db)
        .unwrap()
        .execute("VACUUM INTO ?1", [copy.to_str().unwrap()])
        .unwrap();
    let open = |path: &std::path::Path, seed| {
        let mut config = pki.config(alice.keystore.clone(), seed);
        config.trust.broker = key;
        Endpoint::open(rtk_store::EndpointStore::open(path).unwrap(), config)
    };
    let first = open(&alice.db, 291).await.unwrap();
    let second = open(&copy, 292).await.unwrap();
    let one = BrokerClient::start(first.clone(), connect());
    one.connected(WAIT).await.unwrap();
    let two = BrokerClient::start(second.clone(), connect());
    for (client, endpoint) in [(&one, &first), (&two, &second)] {
        let mut status = client.status();
        tokio::time::timeout(
            WAIT,
            status.wait_for(|s| {
                matches!(
                    s,
                    ClientStatus::SessionHeld {
                        outcome: Outcome::DeviceDuplicate,
                        ..
                    }
                )
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            client.connected(WAIT).await.unwrap_err().outcome(),
            Outcome::DeviceDuplicate
        );
        assert_eq!(
            endpoint.spaces().await.unwrap_err().outcome(),
            Outcome::DeviceDuplicate
        );
    }
    // An independent endpoint handle opened before the hold shares the same database.
    assert_eq!(
        alice.endpoint.spaces().await.unwrap_err().outcome(),
        Outcome::DeviceDuplicate
    );
    one.close().await;
    two.close().await;
    broker.shutdown().await;
    let held = BrokerClient::start(alice.endpoint.clone(), connect());
    assert_eq!(
        held.connected(WAIT).await.unwrap_err().outcome(),
        Outcome::DeviceDuplicate
    );
    held.close().await;
    for path in [&alice.db, &copy] {
        assert!(matches!(open(path, 293).await,Err(e) if e.outcome()==Outcome::DeviceDuplicate));
    }
}

/// Alice, and Bob's two devices, in one space at the real broker, and a message of Alice's whose
/// views `trigger` counts, which both of Bob's devices hold.
struct SharedView {
    _dir: tempfile::TempDir,
    broker: rtk_broker::Broker<SqlitePrimaryStore, SqliteJournalStore>,
    alice: Member,
    id: rtk_sdk::OutboxId,
    bob: Member,
    phone: Member,
    clients: [rtk_sdk::BrokerClient; 3],
    message: rtk_types::MessageRef,
}
async fn shared_view(trigger: rtk_types::BurnTrigger) -> SharedView {
    use rtk_sdk::BrokerClient;
    use rtk_types::BurnClass;
    let seed = [23; 32];
    let mut pki = common::system_pki();
    // The endpoints pin the key this broker derives from its seed.
    let mut signing = [0; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &seed,
        b"ratatoskr.broker.signing",
        &mut signing,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(signing), KeyClass::Broker);
    let keys = BrokerKeys::from_seed(&seed, "sdk-views").unwrap();
    assert_eq!(keys.verifying_key(), pki.broker.verifying_key());
    let alice = Member::enroll(&pki, 7101, PrincipalKind::Human).await;
    let mut bob = Member::enroll(&pki, 7102, PrincipalKind::Human).await;
    common::introduce(&alice, &bob).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let broker = start_broker(&pki, &dir, &ca, keys).await;
    publish_device(&broker, &alice, pki.now()).await;
    publish_device(&broker, &bob, pki.now()).await;
    let phone = bob.link_device(&pki, 7103).await;
    let identity = phone.endpoint.identity().await.unwrap();
    broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            rtk_kt::KtEntry {
                principal: bob.principal,
                devices: bob
                    .facts
                    .chain
                    .iter()
                    .map(|entry| entry.certificate.statement.clone())
                    .collect(),
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            pki.now(),
        )
        .await
        .unwrap();
    alice
        .endpoint
        .record_principal(bob.facts.clone())
        .await
        .unwrap();
    phone
        .endpoint
        .record_principal(alice.facts.clone())
        .await
        .unwrap();
    let port = broker.local_addr().port();
    let connect = || {
        WssConnector::new(
            loopback_network(&ca, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            Limits::default(),
        )
    };
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Direct),
            rtk_sdk::SpaceKind::Direct {
                peer: bob.principal,
            },
        )
        .await
        .unwrap();
    let a = BrokerClient::start_bootstrap(alice.endpoint.clone(), connect());
    let b = BrokerClient::start_bootstrap(bob.endpoint.clone(), connect());
    let c = BrokerClient::start_bootstrap(phone.endpoint.clone(), connect());
    for client in [&a, &b, &c] {
        client.connected(WAIT).await.unwrap();
    }
    alice.endpoint.publish_space(&a, space).await.unwrap();
    for client in [&a, &b, &c] {
        client.flush();
    }
    common::join(&pki, &alice, &a, &bob, space).await;
    common::join(&pki, &alice, &a, &phone, space).await;
    let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
    let mut compose = rtk_sdk::Compose::new(
        space,
        thread,
        rtk_proto::Payload::Text(rtk_proto::TextPayload {
            text: "one view between them".into(),
            supersedes: None,
        }),
    );
    compose.wake = rtk_types::WakeLevel::Normal;
    compose.wake_targets = [bob.principal].into();
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: BurnClass::new([trigger]),
        hide_until_floor: false,
    });
    let id = alice.endpoint.send(compose).await.unwrap();
    a.wait_accepted(id, WAIT).await.unwrap();
    let message = alice.endpoint.sent_ref(id).await.unwrap();
    for endpoint in [&bob.endpoint, &phone.endpoint] {
        common::eventually(endpoint, || async {
            endpoint.inbox_entry(message).await.unwrap().is_some()
        })
        .await;
        assert!(endpoint.view_shared(message).await.unwrap());
    }
    SharedView {
        _dir: dir,
        broker,
        alice,
        id,
        bob,
        phone,
        clients: [a, b, c],
        message,
    }
}

/// PRD §8.4: a recipient's two devices take one `view-once` view between them through the real
/// broker's claim. The device the broker refuses shows nothing and keeps no copy; the one it
/// grants shows the message once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_take_one_view_through_the_real_broker() {
    use rtk_types::{BurnTrigger, HasOutcome};
    let shared = shared_view(BurnTrigger::ViewOnce).await;
    let (bob, phone, message) = (&shared.bob, &shared.phone, shared.message);
    let [_, b, c] = &shared.clients;
    let (left, right) = tokio::join!(b.claim_view(message), c.claim_view(message));
    let (winner, loser, refusal) = match (left, right) {
        (Ok(()), Err(refusal)) => (&bob.endpoint, &phone.endpoint, refusal),
        (Err(refusal), Ok(())) => (&phone.endpoint, &bob.endpoint, refusal),
        other => panic!("exactly one device may show it: {other:?}"),
    };
    assert_eq!(refusal.outcome(), Outcome::TargetBurned);
    let shown = winner.dispatch(message).await.unwrap();
    assert!(matches!(
        shown.message_value.payload(),
        rtk_proto::DispatchPayload::Content(rtk_proto::Payload::Text(text))
            if text.text == "one view between them"
    ));
    assert!(winner.dispatch(message).await.is_err());
    assert!(loser.dispatch(message).await.is_err());
    assert_eq!(
        loser.body(message).await.unwrap_err().outcome(),
        Outcome::TargetBurned
    );
    let proof = loser.view_tombstone(message).await.unwrap().unwrap();
    assert_eq!(proof.views.len(), 1);
    assert_ne!(
        proof.views[0].statement.issuer(),
        proof.deletion.statement.issuer()
    );
    for client in shared.clients {
        client.close().await;
    }
    shared.broker.shutdown().await;
}

/// PRD §8.4 counts per attempt: a device whose request never reached the broker before another
/// device's view still takes the view that is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_view_on_another_device_leaves_this_one_the_rest() {
    let shared = shared_view(rtk_types::BurnTrigger::AfterNReads { n: 2 }).await;
    let message = shared.message;
    shared
        .bob
        .endpoint
        .request_read_claim(message)
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    shared.clients[2].claim_view(message).await.unwrap();
    shared.phone.endpoint.dispatch(message).await.unwrap();
    shared.clients[1].claim_view(message).await.unwrap();
    shared.bob.endpoint.dispatch(message).await.unwrap();
    assert!(shared.bob.endpoint.dispatch(message).await.is_err());
    for client in shared.clients {
        client.close().await;
    }
    shared.broker.shutdown().await;
}

/// The check before a shared claim rehearses the gates inside a rolled back savepoint.
/// Only the real dispatch consumes this wake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_shared_view_rehearsal_is_not_a_payment() {
    let shared = shared_view(rtk_types::BurnTrigger::ViewOnce).await;
    shared.clients[1].claim_view(shared.message).await.unwrap();
    let shown = shared.bob.endpoint.dispatch(shared.message).await.unwrap();
    assert_eq!(shown.level, rtk_types::WakeLevel::Normal);
    for client in shared.clients {
        client.close().await;
    }
    shared.broker.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_a_second_device_cannot_hide_a_wake() {
    use rtk_types::WakeLevel;
    let shared = shared_view(rtk_types::BurnTrigger::ViewOnce).await;
    let sender = &shared.alice.endpoint;
    // Adding the phone pauses automation on the first device until it has
    // acknowledged the change, independently of the wake decision.
    let space = shared.message.space;
    let bob = &shared.bob.endpoint;
    if bob
        .membership_changes(space)
        .await
        .unwrap()
        .proposal
        .is_some()
    {
        common::confirm_growth(&shared.bob, space).await;
    } else {
        bob.acknowledge_membership(space, None).await.unwrap();
    }
    shared.phone.endpoint.set_wake_ceiling(WakeLevel::None);
    assert!(
        shared
            .phone
            .endpoint
            .take_wakes(1)
            .await
            .unwrap()
            .is_empty()
    );
    common::eventually(sender, || async {
        sender
            .receipts(shared.message)
            .await
            .unwrap()
            .iter()
            .any(|r| r.reduced_wake() == Some(WakeLevel::None))
    })
    .await;
    let wakes = bob.take_wakes(1).await.unwrap();
    assert_eq!(wakes.len(), 1);
    shared.clients[1].flush();
    common::eventually(sender, || async {
        sender.wake_granted(shared.id).await.unwrap() == WakeLevel::Normal
    })
    .await;
    assert_eq!(
        sender.wake_outcome(shared.id).await.unwrap(),
        Some(Outcome::WakeDowngraded {
            reason: Some(rtk_types::WakeReason::RecipientPolicy)
        })
    );
    for client in shared.clients {
        client.close().await;
    }
    shared.broker.shutdown().await;
}

/// PRD §4.9: the clients of a server that runs beside them pin its TLS key and the one that comes
/// after it, so the first can be replaced without any of them being told, and no third passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_of_the_local_broker_follow_it_to_its_next_tls_key() {
    let pki = common::system_pki();
    let dir = tempfile::tempdir().unwrap();
    let port = rtk_testkit::free_port();
    let anchor = TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    };
    rtk_env::failpoints::set(
        "local_broker.before_tls_publish",
        rtk_env::failpoints::Action::Error,
    );
    let interrupted = rtk_sdk::local_broker::prepare(dir.path(), anchor.clone(), port);
    rtk_env::failpoints::remove("local_broker.before_tls_publish");
    assert!(interrupted.is_err());
    assert!(dir.path().join("tls-key.der").is_file());
    assert!(!dir.path().join("tls-key.pem").try_exists().unwrap());
    let start = async || {
        rtk_sdk::local_broker::prepare(dir.path(), anchor.clone(), port).unwrap();
        let config = rtk_broker::BrokerConfig::load(&dir.path().join("broker.toml")).unwrap();
        rtk_broker::launch(&config, false).await.unwrap()
    };
    let certificate = || std::fs::read(dir.path().join("tls.der")).unwrap();

    let broker = start().await;
    let mut client = rtk_sdk::local_broker::connector(dir.path(), port, pki.clock.clone()).unwrap();
    client.connect().await.unwrap();
    broker.shutdown().await;
    let first = certificate();

    std::fs::remove_file(dir.path().join("tls-key.pem")).unwrap();
    let broker = start().await;
    assert_ne!(certificate(), first, "the retired key is not served again");
    client
        .connect()
        .await
        .expect("a client from before accepts the key that follows");
    broker.shutdown().await;

    std::fs::remove_file(dir.path().join("tls-key.pem")).unwrap();
    let broker = start().await;
    assert!(
        client.connect().await.is_err(),
        "a key it never heard of is not accepted"
    );
    broker.shutdown().await;
}
