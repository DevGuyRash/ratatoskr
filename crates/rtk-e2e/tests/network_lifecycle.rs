//! PRD §4.9/§5: certificate renewal failure, live replacement and restart through
//! the actual standalone broker and daemon broker role, with a real ACME/TLS CA.
//! PRD §5/§25 A4: native CLI and daemon API reads use the registered oblivious relay.
#![cfg(unix)]
#[path = "../../rtk-net/tests/common/acme_ca.rs"]
mod acme_ca;
#[path = "../../rtk-net/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/public_fetch.rs"]
mod fetch_inputs;
mod support;

use rtk_env::Clock;
use std::{
    path::Path,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::io::AsyncWriteExt;

fn broker_config(
    state: &Path,
    pki: &common::Ca,
    acme: Option<&rtk_net::renewal::AcmeConfig>,
) -> std::path::PathBuf {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params =
        rcgen::CertificateParams::new(vec!["sink.test".into(), "127.0.0.1".into()]).unwrap();
    let at = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_millis(pki.clock.now().as_millis());
    params.not_before = at - Duration::from_secs(61 * 86_400);
    params.not_after = at + Duration::from_secs(29 * 86_400);
    let cert = params.signed_by(&key, &pki.issuer).unwrap();
    std::fs::write(state.join("cert.pem"), cert.pem()).unwrap();
    support::private(&state.join("key.pem"), key.serialize_pem().as_bytes());
    let text = format!(
        r#"
[server]
listen = "127.0.0.1:0"
tls_cert = "cert.pem"
tls_key = "key.pem"
[state]
dir = {:?}
[store]
backend = "sqlite"
path = "primary.db"
[journal.authority]
backend = "sqlite"
path = "authority.db"
[journal.evidence]
backend = "sqlite"
path = "evidence.db"
[operator]
operator = "network test operator"
jurisdiction = "US"
client_ip_retention = "none"
session_log_retention = "none"
audit_log_retention = "none"
delivery_record_retention = "none"
link_webhook_log_retention = "none"
join_request_retention = "none"
call_metadata_retention = "none"
at_rest_encryption = "test volume"
legal_demand_policy = "published"
transparency_report_cadence = "yearly"
[limits]
compute_threads = 1
handshake_timeout_ms = 120000
"#,
        state.to_str().unwrap(),
    );
    let text = match acme {
        Some(acme) => format!("{text}\n[acme]\n{}", toml::to_string(acme).unwrap()),
        None => text,
    };
    let path = state.join("broker.toml");
    std::fs::write(&path, text).unwrap();
    rtk_broker::BrokerConfig::load(&path).unwrap();
    path
}

async fn try_connect(
    pki: &common::Ca,
    address: std::net::SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.root.clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            "sink.test".try_into().unwrap(),
            tokio::net::TcpStream::connect(address).await.unwrap(),
        )
        .await
}

async fn connect(
    pki: &common::Ca,
    address: std::net::SocketAddr,
) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    try_connect(pki, address).await.unwrap()
}

async fn page(stream: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) {
    stream
        .write_all(b"GET /r HTTP/1.1\r\nHost: sink.test\r\n\r\n")
        .await
        .unwrap();
    let (headers, body) = common::try_read_http(stream).await.unwrap();
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("Open this locator with Ratatoskr")
    );
}

async fn spawn(
    config: &Path,
    captures: &Path,
    daemon_role: bool,
) -> (support::Process, std::net::SocketAddr) {
    if !daemon_role {
        let (process, address, _) = support::Process::broker(config, captures, None, false).await;
        return (process, address);
    }
    let binary = support::binary("rtkd", "rtkd").await;
    let mut command = std::process::Command::new(binary);
    command.args(["broker", "--config"]).arg(config).env_clear();
    let mut process = support::Process::spawn(command, captures, "daemon-broker");
    let address = rtk_broker::BrokerConfig::load(config)
        .unwrap()
        .server
        .listen;
    assert_ne!(address.port(), 0);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "daemon broker startup: {}",
                String::from_utf8_lossy(&process.stderr())
            );
            if tokio::net::TcpStream::connect(address).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    (process, address)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_servers_keep_valid_tls_after_a_renewal_alert_then_swap_and_restore() {
    for daemon_role in [false, true] {
        let state = tempfile::tempdir().unwrap();
        let pki = common::Ca::at(rtk_env::SystemClock.now());
        let challenge = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let challenge_address = challenge.local_addr().unwrap();
        drop(challenge);
        let mut ca = acme_ca::AcmeCa::start(
            &pki,
            challenge_address,
            if daemon_role {
                acme_ca::HOLD
            } else {
                acme_ca::FAIL
            },
        )
        .await;
        let acme = acme_ca::config(&ca, state.path(), challenge_address, &pki);
        let config = broker_config(state.path(), &pki, Some(&acme));
        if daemon_role {
            let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = reserved.local_addr().unwrap();
            let text = std::fs::read_to_string(&config).unwrap().replace(
                "listen = \"127.0.0.1:0\"",
                &format!("listen = \"{address}\""),
            );
            std::fs::write(&config, text).unwrap();
            drop(reserved);
        }
        let (mut process, mut address) = spawn(&config, state.path(), daemon_role).await;
        let mut existing = connect(&pki, address).await;
        let original = existing.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        page(&mut existing).await;
        if !daemon_role {
            ca.event("failed").await;
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if String::from_utf8_lossy(&process.stderr())
                        .contains("certificate renewal failed")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&process.stderr())
                    .matches("certificate renewal failed")
                    .count(),
                1,
                "each failed attempt emits exactly one operator alert"
            );
            let current = connect(&pki, address).await;
            assert_eq!(
                current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
                original
            );
            assert_eq!(
                ca.orders.load(Ordering::SeqCst),
                1,
                "renewals have one bounded owner and a retry delay"
            );
            ca.mode.store(acme_ca::WRONG_NAME, Ordering::SeqCst);
            ca.event("issued").await;
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if String::from_utf8_lossy(&process.stderr())
                        .contains("InvalidTlsConfiguration")
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            let current = connect(&pki, address).await;
            assert_eq!(
                current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
                original,
                "an unusable issued identity must not replace the valid certificate"
            );
            ca.mode.store(acme_ca::HOLD, Ordering::SeqCst);
            process.signal(nix::sys::signal::Signal::SIGINT);
            assert!(process.wait().await.success());
            drop(process);
            drop(existing);
            (process, address) = spawn(&config, state.path(), daemon_role).await;
            existing = connect(&pki, address).await;
            ca.event("challenged").await;
            ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
            assert_eq!(
                ca.orders.load(Ordering::SeqCst),
                3,
                "a terminal bad certificate is retried with a fresh order after restart"
            );
        }
        if daemon_role {
            ca.event("challenged").await;
            ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
        }
        ca.event("issued").await;
        let replacement = ca.issued.lock().unwrap().clone();
        assert_ne!(replacement, original);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let current = connect(&pki, address).await;
                if current.get_ref().1.peer_certificates().unwrap()[0].as_ref() == replacement {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A pre-renewal TLS session still serves through the same HTTP handler.
        page(&mut existing).await;
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        drop(process);
        drop(existing);
        let bound = tokio::net::TcpListener::bind(challenge_address)
            .await
            .unwrap();
        drop(bound);
        let orders = ca.orders.load(Ordering::SeqCst);
        let (mut process, address) = spawn(&config, state.path(), daemon_role).await;
        let current = connect(&pki, address).await;
        assert_eq!(
            current.get_ref().1.peer_certificates().unwrap()[0].as_ref(),
            replacement
        );
        assert_eq!(
            ca.orders.load(Ordering::SeqCst),
            orders,
            "restart restores the installed identity before serving"
        );
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        ca.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_fetches_use_the_registered_relay_and_never_retry_a_failed_relay_directly() {
    use rtk_net::{
        Destination, HttpRequest, Limits, SendProgress,
        oblivious::{Gateway, GatewaySeed, RelayForwarder, UtcDay},
    };
    use rtk_types::{HasOutcome, Outcome};
    use zeroize::Zeroizing;
    let state = tempfile::tempdir().unwrap();
    let client_state = tempfile::tempdir().unwrap();
    let mut daemon = support::Daemon::start().await;
    let bootstrap = daemon.public_bootstrap();
    let now = rtk_env::SystemClock.now();
    let pki = common::Ca::at(now);
    let reserved = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = reserved.local_addr().unwrap();
    let origin = rtk_net::Origin::parse(&format!("https://{address}")).unwrap();
    let gateway_url = format!("{}/v1/ohttp", origin.as_str());
    let seed = Zeroizing::new([31; 32]);
    let gateway = Gateway::new(
        UtcDay::at(now),
        origin.clone(),
        GatewaySeed::from_storage(seed.clone()),
    )
    .unwrap();
    support::private(&state.path().join("gateway.seed"), &seed[..]);
    let keys = rtk_broker::BrokerKeys::load_or_create(state.path(), "rtk.broker.kt").unwrap();
    let broker_id = *keys.broker_id().as_bytes();
    std::fs::write(
        state.path().join("directory-trust.rce"),
        rtk_codec::to_vec(&bootstrap.anchor).unwrap(),
    )
    .unwrap();
    let identity = &bootstrap.identity;
    let entry = rtk_kt::KtEntry {
        principal: identity.credential.statement.principal_id,
        devices: vec![identity.certificate.statement.clone()],
        custodian_keys: Vec::new(),
        credentials: vec![identity.credential.statement.clone()],
        controller_set: identity.credential.statement.controller_set.clone(),
        attributes: Vec::new(),
    };
    std::fs::write(
        state.path().join("directory-identity.rce"),
        rtk_codec::to_vec(&entry).unwrap(),
    )
    .unwrap();
    let config_file = broker_config(state.path(), &pki, None);
    let mut config: toml::Value =
        toml::from_str(&std::fs::read_to_string(&config_file).unwrap()).unwrap();
    config["server"]["listen"] = toml::Value::String(address.to_string());
    config["state"].as_table_mut().unwrap().insert(
        "bootstrap_kt".into(),
        toml::Value::try_from(["directory-identity.rce"]).unwrap(),
    );
    config.as_table_mut().unwrap().insert(
        "trust".into(),
        toml::Value::try_from(serde_json::json!({"anchors":["directory-trust.rce"]})).unwrap(),
    );
    let operator = config["operator"].as_table_mut().unwrap();
    operator.insert(
        "roles".into(),
        toml::Value::try_from(vec![rtk_kt::OperatorRole::Gateway]).unwrap(),
    );
    operator.insert(
        "independence".into(),
        toml::Value::try_from(fetch_inputs::independence("target")).unwrap(),
    );
    operator.insert(
        "gateway_configs".into(),
        toml::Value::try_from(vec![rtk_kt::GatewayKeyConfig {
            broker: broker_id,
            utc_day: now.as_millis() / 86_400_000,
            gateway: gateway_url.clone(),
            key_config_digest: rtk_crypto::sha256(gateway.configuration()),
            revoked: false,
        }])
        .unwrap(),
    );
    let gateway_config: toml::Value = toml::from_str(&format!(
        "broker_origin = {:?}\n[[seeds]]\nutc_day = {}\nseed_file = \"gateway.seed\"\n",
        origin.as_str(),
        now.as_millis() / 86_400_000
    ))
    .unwrap();
    config
        .as_table_mut()
        .unwrap()
        .insert("oblivious_gateway".into(), gateway_config);
    std::fs::write(&config_file, toml::to_string(&config).unwrap()).unwrap();
    drop(reserved);
    let (mut process, address) = spawn(&config_file, state.path(), false).await;
    let target_network = common::network(
        &pki,
        std::slice::from_ref(&origin),
        common::FakeDns::loopback(),
    );
    let response = target_network
        .send(
            HttpRequest::new(
                http::Method::GET,
                Destination::parse(&format!("{}/v1/operator-statement", origin.as_str())).unwrap(),
                Zeroizing::new(Vec::new()),
            ),
            Limits::default(),
            SendProgress::default(),
        )
        .await
        .unwrap();
    let operator: rtk_kt::SignedOperatorStatement = rtk_codec::from_slice(&response.body).unwrap();
    operator.verify(&keys.verifying_key()).unwrap();

    let relay_listener = common::listener().await;
    let relay_url = format!("https://{}/relay", relay_listener.local_addr().unwrap());
    let proof = fetch_inputs::proof(operator, gateway.configuration(), &relay_url, now);
    let mut settings = fetch_inputs::install(
        client_state.path(),
        origin.as_str(),
        keys.verifying_key(),
        &proof,
        &pki.issuer.pem(),
    );
    fetch_inputs::install(
        daemon.state.path(),
        origin.as_str(),
        keys.verifying_key(),
        &proof,
        &pki.issuer.pem(),
    );
    let stopped = tokio_util::sync::CancellationToken::new();
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let offline = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let relay = {
        let forwarder = RelayForwarder::new(
            target_network.clone(),
            Destination::parse(&gateway_url).unwrap(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(pki.server());
        let stop = stopped.clone();
        let captures = captured.clone();
        let offline = offline.clone();
        tokio::spawn(async move {
            loop {
                let socket = tokio::select! { () = stop.cancelled() => break, value = relay_listener.accept() => value.unwrap().0 };
                let operation = async {
                    let Ok(mut tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let (headers, body) = common::try_read_http(&mut tls).await.unwrap();
                    assert!(headers.starts_with("POST /relay "));
                    for forbidden in [
                        "authorization:",
                        "cookie:",
                        "forwarded:",
                        "x-forwarded-for:",
                    ] {
                        assert!(!headers.to_ascii_lowercase().contains(forbidden));
                    }
                    captures.lock().unwrap().push(body.clone());
                    let (status, response) = if offline.load(Ordering::SeqCst) {
                        (503, Zeroizing::new(Vec::new()))
                    } else {
                        (
                            200,
                            forwarder.forward(&body, Limits::default()).await.unwrap(),
                        )
                    };
                    let _ = common::try_write_http(
                        &mut tls,
                        status,
                        &[("content-type", "message/ohttp-res")],
                        &response,
                    )
                    .await;
                };
                tokio::select! { () = stop.cancelled() => break, () = operation => {} }
            }
        })
    };
    let fetcher = rtk_sdk::public_fetch::PublicFetcher::new(
        target_network.clone(),
        client_state.path().to_owned(),
        Arc::new(rtk_env::SystemClock),
    )
    .unwrap();
    let link =
        rtk_links::urls::PublicLinkUrl::new(origin.clone(), rtk_types::LinkId::from_bytes([8; 16]))
            .unwrap();
    let requests = vec![
        (
            http::Method::GET,
            link.as_str().to_owned(),
            Vec::new(),
            http::StatusCode::NOT_FOUND,
        ),
        (
            http::Method::GET,
            format!("{}/r", origin.as_str()),
            Vec::new(),
            http::StatusCode::OK,
        ),
        (
            http::Method::GET,
            format!("{}/v1/directory?q=private-query-marker", origin.as_str()),
            Vec::new(),
            http::StatusCode::OK,
        ),
        (
            http::Method::POST,
            format!("{}/v1/kt/lookup", origin.as_str()),
            rtk_codec::to_vec(&rtk_kt::LookupIdentifier::Handle(
                "private-handle@example.test".into(),
            ))
            .unwrap(),
            http::StatusCode::NOT_FOUND,
        ),
        (
            http::Method::GET,
            format!("{}/v1/kt/checkpoint", origin.as_str()),
            Vec::new(),
            http::StatusCode::OK,
        ),
    ];
    for (method, url, body, status) in requests {
        let result = fetcher
            .send(
                HttpRequest::new(
                    method,
                    Destination::parse(&url).unwrap(),
                    Zeroizing::new(body),
                ),
                Limits::default(),
                |_| panic!("a registered independent relay requires no direct-fetch notice"),
            )
            .await
            .unwrap();
        assert_eq!(
            result.protection,
            rtk_net::fetch::FetchProtection::ObliviousConditional
        );
        assert_eq!(result.response.status, status);
    }
    let root = fetch_inputs::signer(91, rtk_crypto::KeyClass::OrgRoot);
    let provision = rtkd_core::endpoint::RemoteBrokerProvision { server_rotations: Vec::new(), endpoint: format!("wss://{address}/v1/ws"), ca: pki.root.to_vec(), broker: keys.verifying_key(), anchor: serde_json::from_value(serde_json::json!({"org":rtk_types::OrgId::from_bytes([3;16]),"root":root.verifying_key(),"authorities":[],"namespace":null,"probationary":false})).unwrap(),addresses:vec!["127.0.0.1".parse().unwrap()],
behind_proxy: false,
};
    std::fs::write(
        client_state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&provision).unwrap(),
    )
    .unwrap();
    let executable = support::binary("rtk-cli", "rtk").await;
    let output = tokio::process::Command::new(&executable)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(client_state.path())
        .args(["open", &format!("{}/r", origin.as_str())])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(rtk_net::fetch::DIRECT_FETCH_DISCLOSURE)
    );
    assert_eq!(
        captured.lock().unwrap().len(),
        6,
        "native page opening uses the actual relay"
    );

    daemon.provision_remote(&rtkd_core::endpoint::RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{address}/v1/ws"),
        ca: pki.root.to_vec(),
        broker: keys.verifying_key(),
        anchor: bootstrap.anchor,
        addresses: vec![address.ip()],
        behind_proxy: false,
    });
    daemon.restart().await;
    support::completed(
        daemon
            .call::<rtk_api::ops::Up>(&rtk_api::dto::UpRequest {
                broker: Some(format!("wss://{address}/v1/ws")),
                display_name: None,
            })
            .await,
    );
    let mut search = rtk_api::dto::DirectorySearchRequest {
        direct_fetch_disclosed: false,
        query: "local-api-private-query".into(),
        page: rtk_api::dto::PageRequest {
            space: None,
            cursor: None,
            limit: 10,
        },
    };
    assert!(
        support::completed(daemon.call::<rtk_api::ops::DirectorySearch>(&search).await)
            .items
            .is_empty()
    );
    assert_eq!(
        captured.lock().unwrap().len(),
        7,
        "the shipped daemon's directory API uses the relay without direct-fetch acknowledgement"
    );

    let unknown = rtk_api::dto::HandleRequest {
        handle: "private-handle@example.test".into(),
    };
    let answer = daemon.call::<rtk_api::ops::HandleResolve>(&unknown).await;
    assert_eq!(answer.reply.outcome(), Some(&Outcome::TargetUnavailable));
    assert_eq!(
        captured.lock().unwrap().len(),
        8,
        "the daemon looked up the exact name through the relay"
    );

    offline.store(true, Ordering::SeqCst);
    let error = fetcher
        .send(
            HttpRequest::new(
                http::Method::GET,
                Destination::parse(&format!("{}/r", origin.as_str())).unwrap(),
                Zeroizing::new(Vec::new()),
            ),
            Limits::default(),
            |_| panic!("relay failure must not invoke a direct fallback"),
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.outcome(), Outcome::TargetUnavailable);
    offline.store(false, Ordering::SeqCst);
    settings.preference = rtk_sdk::public_fetch::RelayPreference::UserSet(relay_url);
    std::fs::write(
        client_state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let mut notices = 0;
    let result = fetcher
        .send(
            HttpRequest::new(
                http::Method::GET,
                Destination::parse(&format!("{}/r", origin.as_str())).unwrap(),
                Zeroizing::new(Vec::new()),
            ),
            Limits::default(),
            |notice| {
                assert!(notice.text().starts_with("The host sees the fetch IP."));
                assert!(notice.text().contains("user-set"));
                notices += 1;
                Ok(notice.displayed())
            },
        )
        .await
        .unwrap();
    assert_eq!(notices, 1);
    assert_eq!(result.protection, rtk_net::fetch::FetchProtection::UserSet);
    // §25 A4: each card says how the directory was read, also where the relay was entered by hand.
    for arguments in [
        vec![
            "enroll",
            "--args",
            r#"{"new_device":false,"principal":null,"display_name":"Relay reader","org":null}"#,
        ],
        vec![
            "directory",
            "list",
            "--args",
            r#"{"card":{"name":"Relay reader","description":"relay-listing"}}"#,
        ],
    ] {
        let (status, reply) = daemon.cli(&arguments, None).await;
        assert!(status.success(), "{arguments:?}: {reply}");
    }
    let mut listed = search.clone();
    listed.query = "relay-listing".into();
    let found = support::completed(daemon.call::<rtk_api::ops::DirectorySearch>(&listed).await);
    assert_eq!(found.items.len(), 1);
    assert_eq!(
        found.items[0].fetch_protection,
        "enforced-conditional on the relay and the broker not colluding"
    );
    std::fs::write(
        daemon.state.path().join("public-fetch.rce"),
        rtk_codec::to_vec(&settings).unwrap(),
    )
    .unwrap();
    let response = daemon.call::<rtk_api::ops::DirectorySearch>(&listed).await;
    assert!(matches!(
        response.reply,
        rtk_api::dto::Reply::Reported {
            outcome: Outcome::PolicyDenied,
            reason: Some(reason),
            ..
        } if reason == rtk_net::fetch::USER_SET_DISCLOSURE
    ));
    listed.direct_fetch_disclosed = true;
    let found = support::completed(daemon.call::<rtk_api::ops::DirectorySearch>(&listed).await);
    assert_eq!(found.items.len(), 1);
    assert_eq!(found.items[0].fetch_protection, "user-set");
    for body in captured.lock().unwrap().iter() {
        for private in [
            b"private-query-marker".as_slice(),
            b"local-api-private-query".as_slice(),
            b"private-handle@example.test".as_slice(),
            b"/v1/kt/lookup".as_slice(),
        ] {
            assert!(!body.windows(private.len()).any(|w| w == private));
        }
    }
    std::fs::remove_file(client_state.path().join("public-fetch.rce")).unwrap();
    let output = tokio::process::Command::new(executable)
        .env_clear()
        .args(["--json", "--state-dir"])
        .arg(client_state.path())
        .args(["open", &format!("{}/r", origin.as_str())])
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("The host sees the fetch IP."));
    std::fs::remove_file(daemon.state.path().join("public-fetch.rce")).unwrap();
    let before = captured.lock().unwrap().len();
    let response = daemon.call::<rtk_api::ops::DirectorySearch>(&search).await;
    assert!(matches!(
        response.reply,
        rtk_api::dto::Reply::Reported {
            outcome: Outcome::PolicyDenied,
            reason: Some(reason),
            ..
        } if reason == "The host sees the fetch IP."
    ));
    search.direct_fetch_disclosed = true;
    assert!(
        support::completed(daemon.call::<rtk_api::ops::DirectorySearch>(&search).await)
            .items
            .is_empty()
    );
    assert_eq!(captured.lock().unwrap().len(), before);
    drop(daemon);
    process.signal(nix::sys::signal::Signal::SIGINT);
    assert!(process.wait().await.success());
    stopped.cancel();
    relay.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shipped_brokers_issue_after_an_outage_with_absent_or_expired_bootstrap() {
    for daemon_role in [false, true] {
        let state = tempfile::tempdir().unwrap();
        let pki = common::Ca::at(rtk_env::SystemClock.now());
        let reserved = common::listener().await;
        let challenge_address = reserved.local_addr().unwrap();
        drop(reserved);
        let mut ca = acme_ca::AcmeCa::start(&pki, challenge_address, acme_ca::FAIL).await;
        let acme = acme_ca::config(&ca, state.path(), challenge_address, &pki);
        let config = broker_config(state.path(), &pki, Some(&acme));
        if daemon_role {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["sink.test".into()]).unwrap();
            let at = rcgen::date_time_ymd(1970, 1, 1)
                + Duration::from_millis(pki.clock.now().as_millis());
            params.not_before = at - Duration::from_secs(90 * 86_400);
            params.not_after = at - Duration::from_secs(86_400);
            std::fs::write(
                state.path().join("cert.pem"),
                params.signed_by(&key, &pki.issuer).unwrap().pem(),
            )
            .unwrap();
            std::fs::write(state.path().join("key.pem"), key.serialize_pem()).unwrap();
            let address = format!("127.0.0.1:{}", rtk_testkit::free_port());
            let text = std::fs::read_to_string(&config)
                .unwrap()
                .replace("listen = \"127.0.0.1:0\"", &format!("listen = {address:?}"));
            std::fs::write(&config, text).unwrap();
        } else {
            std::fs::remove_file(state.path().join("cert.pem")).unwrap();
            std::fs::remove_file(state.path().join("key.pem")).unwrap();
        }
        let (mut process, address) = spawn(&config, state.path(), daemon_role).await;
        ca.event("failed").await;
        assert!(
            try_connect(&pki, address).await.is_err(),
            "no handshake during total expiry or first issuance"
        );
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        drop(process);
        ca.mode.store(acme_ca::ISSUE, Ordering::SeqCst);
        let (mut process, address) = spawn(&config, state.path(), daemon_role).await;
        ca.event("issued").await;
        let mut tls = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok(tls) = try_connect(&pki, address).await {
                    break tls;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        page(&mut tls).await;
        process.signal(nix::sys::signal::Signal::SIGINT);
        assert!(process.wait().await.success());
        drop(process);
        ca.shutdown().await;
    }
}
