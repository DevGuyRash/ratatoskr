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
    let leases = Leases::single(keys.broker_id());
    let broker = BrokerBuilder::new(
        SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("authority.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap(),
        keys,
        leases,
        pki.clock.clone(),
        Arc::new(ca.issue_localhost().server_config()),
        "127.0.0.1:0".parse().unwrap(),
        rtk_broker::operator_statement(&OperatorConfig {
            operator: "SDK integration fixture".into(),
            jurisdiction: "test".into(),
            client_ip_retention: "test lifetime".into(),
            session_log_retention: "test lifetime".into(),
            audit_log_retention: "test lifetime".into(),
            delivery_record_retention: "test lifetime".into(),
            link_webhook_log_retention: "test lifetime".into(),
            join_request_retention: "test lifetime".into(),
            call_metadata_retention: "test lifetime".into(),
            at_rest_encryption: "test fixture only".into(),
            backup_retention_days: None,
            legal_demand_policy: "test fixture only".into(),
            transparency_report_cadence: "test fixture only".into(),
            roles: Vec::new(),
            inclusion: None,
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
    }])
    .start()
    .await
    .unwrap();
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
            pki.now(),
        )
        .unwrap();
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
