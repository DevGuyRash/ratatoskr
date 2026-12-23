//! Public domain requests travel over the real broker's TLS/PoP session.
mod common;
#[path = "common/damage.rs"]
mod damage;
use common::{Member, WAIT, loopback_network};
use rtk_broker::config::OperatorConfig;
use rtk_broker::{BrokerBuilder, BrokerKeys, Leases, ProviderPush, TrustAnchor};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_net::{Destination, Limits};
use rtk_proto::{Frame, PrincipalKind, Signed};
#[cfg(feature = "gateway")]
use rtk_proto::{FrameTransport, TransportError};
#[cfg(feature = "gateway")]
use rtk_sdk::Connector;
use rtk_sdk::{BrokerClient, WssConnector};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::{HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// Keep one policy notice at the transport boundary while acknowledgments and unrelated
// replies continue over the real TLS session.
#[cfg(feature = "gateway")]
struct PolicyNoticeConnector {
    inner: WssConnector,
    release: tokio::sync::watch::Receiver<bool>,
    blocked: Arc<tokio::sync::Notify>,
}
#[cfg(feature = "gateway")]
struct PolicyNoticeTransport {
    inner: rtk_sdk::WssTransport,
    release: tokio::sync::watch::Receiver<bool>,
    blocked: Arc<tokio::sync::Notify>,
    pending: Option<Frame>,
}
#[cfg(feature = "gateway")]
impl Connector for PolicyNoticeConnector {
    type Transport = PolicyNoticeTransport;

    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        Ok((
            PolicyNoticeTransport {
                inner,
                release: self.release.clone(),
                blocked: self.blocked.clone(),
                pending: None,
            },
            exporter,
        ))
    }
}
#[cfg(feature = "gateway")]
impl FrameTransport for PolicyNoticeTransport {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }

    async fn send(&mut self, frame: Frame) -> Result<(), TransportError> {
        self.inner.send(frame).await
    }

    async fn recv(&mut self) -> Result<Frame, TransportError> {
        loop {
            let released = *self.release.borrow();
            if released && let Some(frame) = self.pending.take() {
                return Ok(frame);
            }
            let frame = tokio::select! {
                released = self.release.changed(), if self.pending.is_some() => {
                    released.map_err(|_| TransportError::Closed)?;
                    continue;
                }
                frame = self.inner.recv() => frame?,
            };
            let hold = frame
                .open::<rtk_broker::wire::NoticeDeliver>()
                .ok()
                .is_some_and(|delivery| {
                    matches!(delivery.notice,
                    rtk_broker::wire::Notice::Policy(policy)
                        if policy.generation == rtk_types::Generation(2))
                });
            if hold && !*self.release.borrow() {
                if self.pending.is_none() {
                    self.pending = Some(frame);
                    self.blocked.notify_one();
                }
                continue;
            }
            return Ok(frame);
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
struct Probe(u64);
impl rtk_proto::Statement for Probe {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new("ratatoskr.test.domain/1", KeyClass::Device)
    }
}
struct Echo;
impl rtk_broker::FrameService for Echo {
    fn handle(&self, request: rtk_broker::ServiceRequest) -> rtk_broker::Pending<'_, Vec<Frame>> {
        Box::pin(async move {
            let signed: Signed<Probe> = rtk_codec::from_slice(&request.frame.body).unwrap();
            signed.verify(&request.caller.key).unwrap();
            vec![request.frame]
        })
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_domain_request_round_trips_and_preserves_broker_refusals() {
    let mut pki = common::system_pki();
    let mut seed = [0u8; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &[19; 32],
        b"ratatoskr.broker.signing",
        &mut seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(seed), KeyClass::Broker);
    let alice = Member::enroll(&pki, 191, PrincipalKind::Human).await;
    let dir = tempfile::tempdir().unwrap();
    let ca = TestCa::new();
    let keys = BrokerKeys::from_seed(&[19; 32], "sdk-wss-test").unwrap();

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
    .service(
        rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        "test.domain",
        Arc::new(Echo),
    )
    .unwrap()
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
        .await
        .unwrap();

    let port = broker.local_addr().port();
    let connector = WssConnector::new(
        loopback_network(&ca, pki.clock.clone(), &[port]),
        Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
        Limits::default(),
    );
    #[cfg(feature = "gateway")]
    let (release_policy, policy_release) = tokio::sync::watch::channel(false);
    #[cfg(feature = "gateway")]
    let policy_blocked = Arc::new(tokio::sync::Notify::new());
    #[cfg(feature = "gateway")]
    let connector = PolicyNoticeConnector {
        inner: connector,
        release: policy_release,
        blocked: policy_blocked.clone(),
    };
    #[cfg(feature = "gateway")]
    let client = BrokerClient::start_gateway(alice.endpoint.clone(), connector);
    #[cfg(not(feature = "gateway"))]
    let client = BrokerClient::start(alice.endpoint.clone(), connector);
    client.connected(WAIT).await.unwrap();
    let named = |name: &str| rtk_sdk::CardEdit {
        name: Some(name.into()),
        ..Default::default()
    };
    let version = |listing: rtk_sdk::Listing| listing.card.unwrap().version;
    let listing = client.list_principal(named("SDK fixture")).await.unwrap();
    assert_eq!(listing.visibility, rtk_types::Discoverability::Listed);
    assert_eq!(version(listing), 1);
    let damage = damage::DamagedBody::record_changed(
        &alice,
        "singleton",
        b"principal-card".to_vec(),
        damage::alter_signature::<rtk_proto::Card>,
    );
    let error = client
        .list_principal(named("Renamed SDK fixture"))
        .await
        .unwrap_err();
    assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
    damage.lift();
    let repeated = client.list_principal(named("SDK fixture")).await.unwrap();
    assert_eq!(
        version(repeated),
        1,
        "nothing changed, so nothing is published"
    );
    let renamed = client
        .edit_listing(named("Renamed SDK fixture"))
        .await
        .unwrap();
    assert_eq!(version(renamed), 2);
    client.register_endpoint_state().await.unwrap();
    assert_eq!(
        client.synchronize_endpoint().await.unwrap(),
        rtk_sdk::StartupState::Normal
    );
    #[cfg(feature = "gateway")]
    {
        client.register_gateway_state().await.unwrap();
        assert_eq!(
            client.synchronize_gateway().await.unwrap(),
            rtk_sdk::StartupState::Normal
        );
    }

    let cap = rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap();
    let reply = client
        .domain_request(cap, "test.domain".into(), Probe(73))
        .await
        .unwrap();
    let signed: Signed<Probe> = rtk_codec::from_slice(&reply.body).unwrap();
    assert_eq!(
        signed.verify(&alice.endpoint.device_key()).unwrap(),
        &Probe(73)
    );
    // Callers waiting on the outbox ask the session to send again and again. However many ask,
    // a request that needs an answer still gets its place.
    let asking = async {
        loop {
            client.flush();
            tokio::task::yield_now().await;
        }
    };
    let requests = async {
        for value in 0..8 {
            client
                .domain_request(
                    rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                    "test.domain".into(),
                    Probe(value),
                )
                .await
                .expect("a request is not refused for the outbox's sake");
        }
    };
    tokio::select! {
        () = asking => unreachable!(),
        () = requests => {}
    }
    let error = client
        .domain_request(
            rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
            "test.absent".into(),
            Probe(74),
        )
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
    #[cfg(feature = "gateway")]
    {
        let space = alice
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Solo),
                rtk_sdk::SpaceKind::Solo,
            )
            .await
            .unwrap();
        alice.endpoint.publish_space(&client, space).await.unwrap();
        client.register_endpoint_state().await.unwrap();
        let thread = alice.endpoint.space_info(space).await.unwrap().main_thread;
        let message = alice
            .endpoint
            .send(rtk_sdk::Compose::new(
                space,
                thread,
                rtk_proto::Payload::Text(rtk_proto::TextPayload {
                    text: "native burn receipt".into(),
                    supersedes: None,
                }),
            ))
            .await
            .unwrap();
        client.wait_accepted(message, WAIT).await.unwrap();
        let target = alice.endpoint.sent_ref(message).await.unwrap();
        let request = alice.endpoint.request_burn(target).await.unwrap();
        let annotation = client.burn(request.clone()).await.unwrap();
        annotation.verify(&pki.broker.verifying_key()).unwrap();
        assert_eq!(annotation.statement.space, target.space);
        assert!(annotation.statement.seq > target.seq);
        assert_eq!(
            alice.endpoint.body(target).await.unwrap_err().outcome(),
            Outcome::TargetBurned
        );
        for signature in [true, false] {
            let damage = damage::DamagedBody::record_changed(
                &alice,
                "native-burn-notice",
                damage::DamagedBody::message_key(target),
                |bytes| {
                    let mut notice: rtk_broker::wire::NoticeDeliver =
                        rtk_codec::from_slice(bytes).unwrap();
                    if signature {
                        let mut annotation = rtk_codec::to_vec(&notice.annotation).unwrap();
                        damage::alter_signature::<rtk_proto::DeliveryAnnotation>(&mut annotation);
                        notice.annotation = rtk_codec::from_slice(&annotation).unwrap();
                    } else {
                        let rtk_broker::wire::Notice::Burn(burn) = &mut notice.notice else {
                            panic!("burn fixture")
                        };
                        burn.authorization_ref[0] ^= 1;
                    }
                    *bytes = rtk_codec::to_vec(&notice).unwrap();
                },
            );
            let error = client.burn(request.clone()).await.unwrap_err();
            assert!(matches!(error, rtk_sdk::SdkError::Store(_)), "{error:?}");
            damage.lift();
        }
        let repeated = client.burn(request).await.unwrap();
        assert_eq!(
            repeated, annotation,
            "journal deduplication preserves the original burn sequence"
        );

        let (outbox, generation) = alice
            .endpoint
            .change_space_policy(
                space,
                rtk_types::Generation(1),
                rtk_sdk::space_management::PolicyChange {
                    retention: rtk_types::RetentionClass::new(
                        rtk_types::DurationMs::from_millis(1),
                        None,
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        client.wait_accepted(outbox, WAIT).await.unwrap();
        common::eventually(&alice.endpoint, || async {
            alice
                .endpoint
                .space_info(space)
                .await
                .unwrap()
                .policy_generation
                == generation
        })
        .await;
        let publication = alice.endpoint.publish_managed_policy(&client, space);
        tokio::pin!(publication);
        tokio::time::timeout(WAIT, async {
            tokio::select! {
                result = &mut publication => panic!("publication finished before notice release: {result:?}"),
                _ = policy_blocked.notified() => {}
            }
        })
        .await
        .unwrap();
        // This later reply proves the driver processed the preceding policy acknowledgment.
        client
            .domain_request(
                rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
                "test.domain".into(),
                Probe(75),
            )
            .await
            .unwrap();
        rtk_testkit::assert_pending(publication.as_mut()).await;
        release_policy.send(true).unwrap();
        tokio::time::timeout(WAIT, &mut publication)
            .await
            .unwrap()
            .unwrap();
        let (next, next_generation) = alice
            .endpoint
            .change_space_policy(
                space,
                generation,
                rtk_sdk::space_management::PolicyChange {
                    retention: rtk_types::RetentionClass::new(
                        rtk_types::DurationMs::from_millis(2),
                        None,
                    ),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(next_generation, rtk_types::Generation(3));
        client.wait_accepted(next, WAIT).await.unwrap();
    }
    client.close().await;
    broker.shutdown().await;
}
