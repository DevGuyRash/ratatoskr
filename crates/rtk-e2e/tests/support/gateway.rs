//! Trusted provisioning followed by an actual daemon-managed gateway and naive TLS client.
use super::{
    common::*,
    sdk,
    support::{self, Daemon, completed},
};
use rtk_api::{dto::Reply, dto::*, ops};
use rtk_crypto::{KeyClass, KeyStore, SeededRng, SigningKey};
use rtk_gateway::{
    Declaration,
    launch::{GatewayConfig, TrustConfig},
};
use rtk_proto::{Payload, PrincipalKind, Signed, TextPayload};
use rtk_sdk::{BrokerClient, Compose, SpaceKind};
use rtk_types::{DelegateClass, DeviceId, DurationMs, KeyCustody, PrincipalId};
use std::os::unix::fs::PermissionsExt;

async fn gateway_management(backend: Backend) {
    support::binary("rtk-gateway", "rtk-gateway").await;
    let mut env = Env::new(backend).await.expect("PostgreSQL is required");
    let mut pki = sdk::system_pki();
    let mut signing_seed = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &env.seed,
        b"ratatoskr.broker.signing",
        &mut *signing_seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker);
    let anchor = rtk_broker::TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
    };
    let operator: rtk_types::OperatingParty = "staging gateway operator".parse().unwrap();
    let member = sdk::Member::enroll_with_custody(
        &pki,
        815,
        PrincipalKind::Human,
        pki.feeds(1),
        KeyCustody::OperatedBy(operator.clone()),
    )
    .await;
    let identity = member.endpoint.identity().await.unwrap();
    // Trusted authority bootstrap uses the public KT store with the executable's log origin.
    let broker_state = env.path("state");
    std::fs::create_dir_all(&broker_state).unwrap();
    support::private(&broker_state.join("broker.seed"), &env.seed);
    let mut vrf_seed = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &env.seed,
        b"ratatoskr.broker.kt-vrf",
        &mut *vrf_seed,
    )
    .unwrap();
    let mut kt = rtk_kt::TransparencyLog::open(
        "rtk.broker/kt/1",
        rtk_kt::VrfKey::from_secret(&vrf_seed),
        rtk_kt::SqliteStore::open(broker_state.join("kt.db")).unwrap(),
    )
    .unwrap();
    kt.append(
        rtk_kt::LookupIdentifier::Principal(member.principal),
        rtk_kt::KtEntry {
            principal: member.principal,
            devices: vec![identity.certificate.statement.clone()],
            custodian_keys: Vec::new(),
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set.clone(),
            attributes: Vec::new(),
        },
        pki.now(),
    )
    .unwrap();
    drop(kt);
    let broker_config = write_config_for(&env, &broker_state, &Stores::main(&env), &[&anchor], "");
    let (broker, address, mode) =
        support::Process::broker(&broker_config, &env.path("captures"), None, false).await;
    assert_eq!(mode, "Serving");
    let space = member
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Team),
            SpaceKind::Group,
        )
        .await
        .unwrap();
    let core_identity = Identity {
        principal: member.principal,
        device: member.device,
        key: member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
        certificate: identity.certificate.clone(),
        credential: identity.credential.clone(),
    };
    rtk_identity::verify_principal_credential(
        &identity.credential,
        &pki.authority_cert,
        &rtk_identity::OrgRoot::new(pki.org, pki.root.verifying_key()),
        pki.now(),
    )
    .expect("fixture credential is valid");
    let kt = Https::new(address, &env.ca)
        .request(
            "POST",
            "/v1/kt/lookup",
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Principal(member.principal)).unwrap(),
            &[],
        )
        .await;
    assert_eq!(kt.status, 200);
    let entry: rtk_kt::LookupResponse = rtk_codec::from_slice(&kt.body).unwrap();
    assert_eq!(entry.entry.principal, member.principal);
    assert_eq!(
        entry.entry.devices,
        vec![identity.certificate.statement.clone()]
    );
    let mut raw = Client::connect(address, &env.ca, &core_identity).await;
    let frame = raw
        .call(&rtk_broker::wire::SpaceCreate {
            space,
            epoch: 0,
            policy: rtk_broker::SpacePolicy::new_private(member.principal),
        })
        .await;
    assert!(
        !frame.is::<rtk_proto::Refused>(),
        "{:?}",
        frame.open::<rtk_proto::Refused>()
    );
    raw.close().await;
    let client = BrokerClient::start_gateway(
        member.endpoint.clone(),
        rtk_sdk::WssConnector::new(
            sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
            rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
            rtk_net::Limits::default(),
        ),
    );
    client.connected(WAIT).await.unwrap();
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let consent = member
        .endpoint
        .publish_derivative_consent(space, rtk_proto::DerivativeValue::Allow)
        .await
        .unwrap();
    client.wait_accepted(consent, WAIT).await.unwrap();
    let canary = rtk_testkit::canary::Canary::generate(&mut rtk_crypto::OsRng);
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Text(TextPayload {
            text: String::from_utf8(canary.value().to_vec()).unwrap(),
            supersedes: None,
        }),
    );
    compose.derivative_policy.snapshot = rtk_proto::DerivativeValue::Allow;
    let source = member.endpoint.send(compose).await.unwrap();
    client.wait_accepted(source, WAIT).await.unwrap();
    let source = member.endpoint.sent_ref(source).await.unwrap();
    let scanner = rtk_testkit::canary::CanaryScanner::new([canary]).unwrap();
    member
        .endpoint
        .apply_burn_feed(space, Vec::new(), pki.burn_head(space, source.seq))
        .await
        .unwrap();
    client.register_gateway_state().await.unwrap();
    client.close().await;
    let state = sdk::process::snapshot(&member, pki.now());
    std::fs::set_permissions(state.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir(state.path().join("endpoint-keys")).unwrap();
    std::fs::set_permissions(
        state.path().join("endpoint-keys"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    for (from, to) in [
        ("machine-key", "machine.key"),
        ("keys", "keys"),
        ("keys.params", "keys.params"),
    ] {
        std::fs::rename(
            state.path().join(from),
            state.path().join("endpoint-keys").join(to),
        )
        .unwrap();
    }
    let path = |name: &str| state.path().join(name);
    support::write_json(&path("identity.json"), &identity);
    support::write_json(&path("principal.json"), &member.facts);
    support::write_json(&path("feeds.json"), &pki.feeds(1));
    support::write_json(&path("burn.json"), &pki.burn_head(space, source.seq));
    std::fs::write(path("ca.pem"), env.ca.cert_pem()).unwrap();
    let cert = env.ca.issue_localhost();
    std::fs::write(path("server.crt"), cert.cert_pem()).unwrap();
    support::private(&path("server.key"), cert.key_pem().as_bytes());
    let port = rtk_testkit::free_port();
    let origin = format!("https://127.0.0.1:{port}");
    let controller = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::Controller);
    let trust = pki.trust();
    let custodian = DeviceId::from_bytes(random16());
    let config = GatewayConfig {
        acme: None,
        state: state.path().to_owned(),
        custodian_device: Some(custodian),
        listen: format!("127.0.0.1:{port}").parse().unwrap(),
        origin: origin.clone(),
        operator_key: controller.verifying_key(),
        declaration: Some(
            Signed::sign(
                Declaration {
                    principal: member.principal,
                    operator: operator.clone(),
                    infrastructure: "gateway account".into(),
                    host_operator: "broker operator".parse().unwrap(),
                    host_infrastructure: "broker account".into(),
                    custodian_operator: operator.clone(),
                    at: pki.now(),
                },
                &controller,
            )
            .unwrap(),
        ),
        tls_certificate: path("server.crt"),
        tls_key: path("server.key"),
        broker_url: format!("wss://{address}/v1/ws"),
        broker_ca: Some(path("ca.pem")),
        broker_internal_addresses: [address.ip()].into(),
        trust: TrustConfig {
            kt_origin: trust.kt.origin,
            kt_key: trust.kt.log_key,
            kt_vrf: trust.kt.vrf,
            witnesses: trust.kt.witnesses,
            org_roots: vec![(pki.org, pki.root.verifying_key())],
            broker_key: pki.broker.verifying_key(),
            release_signers: vec![pki.release.verifying_key()],
            profiles: vec![pki.profiles.clone()],
            profile_threshold: 1,
        },
        identity: path("identity.json"),
        principals: vec![path("principal.json")],
        feeds: path("feeds.json"),
        burn_heads: vec![path("burn.json")],
        posture: None,
        delegates: Vec::new(),
        links: Vec::new(),
    };
    let daemon = Daemon::start().await;
    support::write_json(&daemon.state.path().join("gateway.json"), &config);
    let request = GatewayRequest {
        operator: operator.to_string(),
        infrastructure: "gateway account".into(),
        custodian,
        listen: config.listen,
    };
    let started = completed(daemon.call::<ops::GatewayStart>(&request).await);
    assert_eq!(started.principal, member.principal);
    assert!(started.delegates.is_empty());
    assert_eq!(
        completed(daemon.call::<ops::GatewayStatus>(&Empty {}).await),
        started
    );
    assert_eq!(
        completed(daemon.call::<ops::GatewayStart>(&request).await),
        started
    );
    let mut wrong = request.clone();
    wrong.custodian = DeviceId::from_bytes(random16());
    assert!(matches!(
        daemon.call::<ops::GatewayStart>(&wrong).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::PolicyDenied,
            ..
        }
    ));
    let delegate = PrincipalId::from_bytes(random16());
    let created = completed(
        daemon
            .call::<ops::DelegateCreate>(&DelegateCreateRequest {
                principal: delegate,
                class: DelegateClass::Gd,
                space,
                rights: vec![
                    rtk_policy::Right::new("read").unwrap(),
                    rtk_policy::Right::new("send").unwrap(),
                ],
                expiry: pki.now().saturating_add(DurationMs::from_mins(10)),
            })
            .await,
    );
    assert_eq!(created.principal, delegate);
    let handoff = path("delegate-handoffs").join(created.credential_proposal.to_string());
    assert_eq!(
        std::fs::metadata(&handoff).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let token = zeroize::Zeroizing::new(std::fs::read(&handoff).unwrap());
    let authorization = zeroize::Zeroizing::new(format!(
        "Bearer {}",
        data_encoding::BASE64URL_NOPAD.encode(&token)
    ));
    let network = sdk::loopback_network(&env.ca, pki.clock.clone(), &[port]);
    let root = http_request(&network, &format!("{origin}/"), None, None).await;
    assert_eq!(root.status, 200);
    assert_eq!(root.headers["cache-control"], "no-store");
    let read_url = format!("{origin}/v1/operations/message.read");
    let read_body = serde_json::json!({"message": source});
    let response = http_request(
        &network,
        &read_url,
        Some(&authorization),
        Some(read_body.clone()),
    )
    .await;
    assert_eq!(response.status, 200, "authenticated R1 read");
    let read_response: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(
        read_response["reply"]["status"], "completed",
        "R1 read: outcome={}, reason={}",
        read_response["reply"]["outcome"], read_response["reply"]["reason"]
    );
    assert!(!scanner.scan(&response.body).is_empty());
    assert_eq!(
        completed(daemon.call::<ops::GatewayStatus>(&Empty {}).await).delegates,
        vec![delegate]
    );
    let revoked = daemon
        .call::<ops::DelegateRevoke>(&PrincipalRequest {
            principal: delegate,
        })
        .await;
    assert!(matches!(
        revoked.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::OutcomeUnknown { reason: None },
            reason: Some(reason),
            ..
        } if reason == "delegate revoked locally; sequenced revocation receipt unavailable"
    ));
    let response = http_request(
        &network,
        &read_url,
        Some(&authorization),
        Some(read_body.clone()),
    )
    .await;
    assert_ne!(response.status, 200);
    assert!(scanner.scan(&response.body).is_empty());
    completed(daemon.call::<ops::GatewayStop>(&Empty {}).await);
    assert!(tokio::net::TcpStream::connect(config.listen).await.is_err());
    assert!(matches!(
        daemon.call::<ops::GatewayStatus>(&Empty {}).await.reply,
        Reply::Reported {
            outcome: rtk_types::Outcome::TargetUnavailable,
            ..
        }
    ));
    completed(daemon.call::<ops::GatewayStart>(&request).await);
    let response = http_request(
        &network,
        &read_url,
        Some(&authorization),
        Some(read_body.clone()),
    )
    .await;
    assert_ne!(response.status, 200, "revocation survives gateway restart");
    completed(daemon.call::<ops::GatewayStop>(&Empty {}).await);
    drop(daemon);
    drop(broker);
    assert!(
        scanner.scan_dir(env.dir.path()).unwrap().is_empty(),
        "broker databases, journals, WAL, blobs and all captured output contain no message plaintext"
    );
    if let Some(pg) = env.pg.as_mut() {
        pg.cluster.stop("primary").await;
        assert!(
            scanner
                .scan_dir(pg.cluster.primary().data_dir())
                .unwrap()
                .is_empty(),
            "PostgreSQL stored pages and WAL contain no message plaintext"
        );
    }
}
async fn http_request(
    network: &rtk_net::Network,
    url: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> rtk_net::HttpResponse {
    let mut request = rtk_net::HttpRequest::new(
        if body.is_some() {
            http::Method::POST
        } else {
            http::Method::GET
        },
        rtk_net::Destination::parse(url).unwrap(),
        zeroize::Zeroizing::new(
            body.map(|v| serde_json::to_vec(&v).unwrap())
                .unwrap_or_default(),
        ),
    );
    if let Some(token) = token {
        request
            .headers
            .insert("authorization", token.parse().unwrap());
    }
    network
        .send(
            request,
            rtk_net::Limits {
                response_bytes: 1024 * 1024,
                absolute: DurationMs::from_secs(30),
                ..Default::default()
            },
            Default::default(),
        )
        .await
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_manages_gateway_and_r1_delegate_sqlite() {
    gateway_management(Backend::Sqlite).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_manages_gateway_and_r1_delegate_postgres() {
    gateway_management(Backend::Postgres).await;
}
