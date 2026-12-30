#![cfg(feature = "ohttp")]
mod common;
use common::*;
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_net::{oblivious::*, *};
use rtk_types::{DurationMs, HasOutcome, Timestamp};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn origin() -> Origin {
    Origin::parse("https://sink.test").unwrap()
}
fn gateway(seed: u8, now: Timestamp) -> Gateway {
    Gateway::new(
        UtcDay::at(now),
        origin(),
        GatewaySeed::from_storage(Zeroizing::new([seed; 32])),
    )
    .unwrap()
}
fn statement(gateway: &Gateway, now: Timestamp) -> WitnessedGatewayStatement {
    WitnessedGatewayStatement {
        broker: origin(),
        day: UtcDay::at(now),
        published_at: UtcDay::at(now)
            .start()
            .checked_sub(DurationMs::from_millis(1))
            .unwrap(),
        witnessed_head_at: now,
        configurations: vec![(
            Destination::parse("https://gateway.test/ohttp").unwrap(),
            gateway.configuration().to_vec(),
        )],
        revoked: false,
    }
}
fn configured(gateway: &Gateway, now: Timestamp) -> AcceptedGatewayConfig {
    GatewayKeyState::new(origin())
        .observe(statement(gateway, now), now, DurationMs::from_hours(1))
        .unwrap()
}
fn verified_list(
    relay: &str,
    gateway: &str,
    operator: Option<&str>,
    infrastructure: Option<&str>,
) -> VerifiedRelayList {
    VerifiedRelayList::from_verified_statement(
        RelaySource::ReleaseChannel,
        NOW.saturating_add(DurationMs::from_days(1)),
        vec![RelayRecord {
            destination: Destination::parse(relay).unwrap(),
            identity: OperatorIdentity {
                operator: operator.map(|name| name.parse().unwrap()),
                infrastructure: infrastructure.map(|name| name.parse().unwrap()),
            },
            registered_gateway: Origin::parse(gateway).unwrap(),
        }],
    )
    .unwrap()
}
fn host_identity() -> OperatorIdentity {
    OperatorIdentity {
        operator: Some("host operator".parse().unwrap()),
        infrastructure: Some("host infrastructure".parse().unwrap()),
    }
}

#[test]
fn unsupported_gateway_suites_are_rejected_without_panicking() {
    let gateway = gateway(1, NOW);
    let mut record = statement(&gateway, NOW);
    // Valid X25519 key with HKDF-SHA384/AES-256-GCM, unsupported by ohttp.
    let encoded = &mut record.configurations[0].1;
    encoded.truncate(35);
    encoded.extend_from_slice(&[0, 4, 0, 2, 0, 2]);
    let error = GatewayKeyState::new(origin())
        .observe(record, NOW, DurationMs::from_hours(1))
        .err()
        .unwrap();
    assert_eq!(error.kind, ErrorKind::InvalidOhttp);
}

#[test]
fn empty_gateway_reads_do_not_suspend_later_fresh_configuration() {
    let gateway = gateway(1, NOW);
    for stale in [false, true] {
        let mut state = GatewayKeyState::new(origin());
        let mut record = statement(&gateway, NOW);
        record.configurations.clear();
        if stale {
            record.witnessed_head_at = NOW.checked_sub(DurationMs::from_hours(2)).unwrap();
        }
        assert_eq!(
            state
                .observe(record, NOW, DurationMs::from_hours(1))
                .err()
                .unwrap()
                .kind,
            ErrorKind::GatewayConfigStale
        );
        let mut state = GatewayKeyState::restore(origin(), &state.checkpoint().unwrap()).unwrap();
        assert!(
            state
                .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
                .is_ok()
        );
    }
}

#[test]
fn a4_keys_advance_publication_freshness_conflict_revocation_and_midnight() {
    let gateway = gateway(1, NOW);
    let mut state = GatewayKeyState::new(origin());
    let config = state
        .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
        .unwrap();
    let destination = Destination::parse("https://sink.test/kt?q=principal").unwrap();
    assert!(EncapsulatedRequest::create(&config, &destination, NOW).is_ok());
    let mut revoked = statement(&gateway, NOW);
    revoked.revoked = true;
    assert_eq!(
        state
            .observe(revoked, NOW, DurationMs::from_hours(1))
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    assert_eq!(
        EncapsulatedRequest::create(&config, &destination, NOW)
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    assert!(
        state
            .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
            .is_err()
    );
    let tomorrow = NOW.saturating_add(DurationMs::from_days(1));
    let next = Gateway::new(
        UtcDay::at(tomorrow),
        origin(),
        GatewaySeed::from_storage(Zeroizing::new([2; 32])),
    )
    .unwrap();
    assert!(
        state
            .observe(
                statement(&next, tomorrow),
                tomorrow,
                DurationMs::from_hours(1)
            )
            .is_ok()
    );
    assert!(
        state
            .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
            .is_err()
    );
    for failure in [
        "late",
        "stale",
        "future-head",
        "wrong-day",
        "two-configs",
        "revoked",
    ] {
        let mut record = statement(&gateway, NOW);
        let mut state = GatewayKeyState::new(origin());
        match failure {
            "late" => record.published_at = UtcDay::at(NOW).start(),
            "stale" => {
                record.witnessed_head_at = NOW.checked_sub(DurationMs::from_hours(2)).unwrap()
            }
            "future-head" => {
                record.witnessed_head_at = NOW.saturating_add(DurationMs::from_secs(1))
            }
            "wrong-day" => record.day = UtcDay::at(tomorrow),
            "two-configs" => record.configurations.push((
                Destination::parse("https://gateway.test/ohttp").unwrap(),
                gateway.configuration().to_vec(),
            )),
            _ => record.revoked = true,
        }
        assert!(
            state
                .observe(record, NOW, DurationMs::from_hours(1))
                .is_err(),
            "{failure}"
        );
    }
    let mut state = GatewayKeyState::new(origin());
    let accepted = state
        .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
        .unwrap();
    let other = Gateway::new(
        UtcDay::at(NOW),
        origin(),
        GatewaySeed::from_storage(Zeroizing::new([3; 32])),
    )
    .unwrap();
    assert_eq!(
        state
            .observe(statement(&other, NOW), NOW, DurationMs::from_hours(1))
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    assert!(EncapsulatedRequest::create(&accepted, &destination, NOW).is_err());
}

#[test]
fn verified_relay_list_requires_registration_fetcher_selection_and_honest_labels() {
    let list = verified_list(
        "https://relay.test/fetch",
        origin().as_str(),
        Some("relay operator"),
        Some("relay infrastructure"),
    );
    let empty = VerifiedRelayList::from_verified_statement(
        RelaySource::Organization,
        NOW.saturating_add(DurationMs::from_days(1)),
        Vec::new(),
    )
    .unwrap();
    assert!(empty.select(0, &origin(), &host_identity(), NOW).is_err());
    let selected = list.select(0, &origin(), &host_identity(), NOW).unwrap();
    assert_eq!(selected.protection(), RelayProtection::ObliviousConditional);
    assert!(list.select(1, &origin(), &host_identity(), NOW).is_err());
    assert!(
        list.select(
            0,
            &Origin::parse("https://other.test").unwrap(),
            &host_identity(),
            NOW
        )
        .is_err()
    );
    assert!(
        list.select(
            0,
            &origin(),
            &host_identity(),
            NOW.saturating_add(DurationMs::from_days(1))
        )
        .is_err()
    );
    for (operator, infrastructure) in [
        (Some("host operator"), Some("relay infrastructure")),
        (Some("relay operator"), Some("host infrastructure")),
        (None, None),
    ] {
        let list = verified_list(
            "https://relay.test/fetch",
            origin().as_str(),
            operator,
            infrastructure,
        );
        assert_eq!(
            list.select(0, &origin(), &host_identity(), NOW)
                .unwrap()
                .protection(),
            RelayProtection::DirectFetchEquivalent
        );
    }
    assert_eq!(
        SelectedRelay::user_set(
            Destination::parse("https://relay.test/fetch").unwrap(),
            origin()
        )
        .unwrap()
        .protection(),
        RelayProtection::UserSet
    );
}

#[test]
fn ohttp_round_trip_tampering_wrong_key_and_only_unauthenticated_gets() {
    let gateway = gateway(1, NOW);
    let config = configured(&gateway, NOW);
    let target = Destination::parse("https://sink.test/link/secret-id").unwrap();
    let request = EncapsulatedRequest::create(&config, &target, NOW).unwrap();
    assert!(
        !request
            .body
            .windows(b"secret-id".len())
            .any(|part| part == b"secret-id")
    );
    let (received, response) = gateway.decapsulate(&request.body, NOW).unwrap();
    assert_eq!(received.url(), target.url());
    let guide = http::HeaderValue::from_static("L1 view repeatable");
    let encrypted = response
        .encapsulate_with_link_guide(http::StatusCode::OK, b"link box", Some(&guide))
        .unwrap();
    assert!(
        !encrypted
            .windows(guide.as_bytes().len())
            .any(|part| part == guide.as_bytes())
    );
    let reply = request.decapsulate(&encrypted, Limits::default()).unwrap();
    assert_eq!(reply.headers["ratatoskr-link"], guide);
    assert_eq!(&*reply.body, b"link box");
    let target = Destination::parse("https://sink.test/kt").unwrap();
    let mut request = EncapsulatedRequest::create(&config, &target, NOW).unwrap();
    let last = request.body.len() - 1;
    request.body[last] ^= 1;
    assert!(gateway.decapsulate(&request.body, NOW).is_err());
    let wrong = Gateway::new(
        UtcDay::at(NOW),
        origin(),
        GatewaySeed::from_storage(Zeroizing::new([4; 32])),
    )
    .unwrap();
    let request = EncapsulatedRequest::create(&config, &target, NOW).unwrap();
    assert!(wrong.decapsulate(&request.body, NOW).is_err());
    for auth in [true, false] {
        let mut message = bhttp::Message::request(
            if auth {
                b"GET".to_vec()
            } else {
                b"POST".to_vec()
            },
            b"https".to_vec(),
            b"sink.test".to_vec(),
            b"/kt".to_vec(),
        );
        if auth {
            message.put_header(b"authorization".to_vec(), b"Bearer token".to_vec());
        }
        let mut plain = Vec::new();
        message
            .write_bhttp(bhttp::Mode::KnownLength, &mut plain)
            .unwrap();
        let (encrypted, _) = ohttp::ClientRequest::from_encoded_config(gateway.configuration())
            .unwrap()
            .encapsulate(&plain)
            .unwrap();
        assert!(gateway.decapsulate(&encrypted, NOW).is_err());
    }
    let mut rng = ChaCha20Rng::from_seed([0; 32]);
    assert_ne!(
        *Gateway::generate_seed(&mut rng)
            .unwrap()
            .as_bytes_for_storage(),
        [0; 32]
    );
}

#[tokio::test]
async fn real_tls_relay_and_gateway_forward_ciphertext_without_client_identity() {
    for manual in [false, true] {
        let ca = Ca::new();
        let gateway_listener = listener().await;
        let gateway_url = destination(&gateway_listener, "https", "/ohttp");
        let target_origin = gateway_url.origin().clone();
        let gateway = Gateway::new(
            UtcDay::at(NOW),
            target_origin.clone(),
            GatewaySeed::from_storage(Zeroizing::new([1; 32])),
        )
        .unwrap();
        let mut key_state = GatewayKeyState::new(target_origin.clone());
        let mut record = statement(&gateway, NOW);
        record.broker = target_origin.clone();
        record.configurations[0].0 = gateway_url.clone();
        let accepted = key_state
            .observe(record, NOW, DurationMs::from_hours(1))
            .unwrap();
        let target =
            Destination::parse(&format!("{}/r/private-id", target_origin.as_str())).unwrap();
        let relay_listener = listener().await;
        let relay_url = destination(&relay_listener, "https", "/forward");
        let client_net = network(&ca, &[relay_url.origin().clone()], FakeDns::loopback());
        let relay_net = network(&ca, &[gateway_url.origin().clone()], FakeDns::loopback());
        let list = verified_list(
            relay_url.url(),
            target_origin.as_str(),
            Some("relay operator"),
            Some("relay infrastructure"),
        );
        let selected = list
            .select(0, &target_origin, &host_identity(), NOW)
            .unwrap();
        let selected = if manual {
            SelectedRelay::user_set(relay_url.clone(), accepted.gateway().origin().clone()).unwrap()
        } else {
            selected
        };
        let acceptor = TlsAcceptor::from(ca.server());
        let gateway_acceptor = acceptor.clone();
        let gateway_task = tokio::spawn(async move {
            let (tcp, _) = gateway_listener.accept().await.unwrap();
            let mut tls = gateway_acceptor.accept(tcp).await.unwrap();
            let (headers, body) = read_http(&mut tls).await;
            for header in ["forwarded", "x-real-ip", "authorization", "cookie"] {
                assert!(!headers.to_lowercase().contains(header));
            }
            let (request, response) = gateway.decapsulate(&body, NOW).unwrap();
            assert!(request.url().ends_with("/r/private-id"));
            let encrypted = response
                .encapsulate(http::StatusCode::OK, b"KT answer")
                .unwrap();
            write_http(
                &mut tls,
                200,
                &[("content-type", "message/ohttp-res")],
                &encrypted,
            )
            .await;
        });
        let relay_task = tokio::spawn(async move {
            let (tcp, _) = relay_listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let (headers, body) = read_http(&mut tls).await;
            assert!(!headers.contains("private-id"));
            assert!(!body.windows(10).any(|part| part == b"private-id"));
            let relay = RelayForwarder::new(relay_net, gateway_url).unwrap();
            let body = relay.forward(&body, Limits::default()).await.unwrap();
            write_http(
                &mut tls,
                200,
                &[("content-type", "message/ohttp-res")],
                &body,
            )
            .await;
        });
        let pool = std::sync::Arc::new(
            rtk_crypto::ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)
                .unwrap(),
        );
        let client =
            rtk_net::fetch::UnauthenticatedClient::new(client_net.clone(), ca.clock.clone())
                .with_oblivious(selected, accepted, client_net, pool);
        let mut notices = 0;
        let response = client
            .get(target, Limits::default(), |notice| {
                notices += 1;
                Ok(notice.displayed())
            })
            .await
            .unwrap();
        assert_eq!(notices, usize::from(manual));
        assert_eq!(&*response.response.body, b"KT answer");
        joined(relay_task).await;
        joined(gateway_task).await;
        let notice = DirectFetchNotice::new(target_origin);
        assert_eq!(notice.text(), "The host sees the fetch IP.");
        let _permit = notice.displayed();
    }
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn hostile_ohttp_and_decrypted_bhttp_parsers_are_total(input in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
        let gateway = gateway(1,NOW); let _ = gateway.decapsulate(&input,NOW);
        let _ = gateway.decapsulate_public_request(&input,NOW);
        let (encrypted,_) = ohttp::ClientRequest::from_encoded_config(gateway.configuration()).unwrap().encapsulate(&input).unwrap();
        let _ = gateway.decapsulate(&encrypted,NOW);
        let _ = gateway.decapsulate_public_request(&encrypted,NOW);
        let mut state = GatewayKeyState::new(origin()); let mut record = statement(&gateway,NOW); record.configurations[0].1 = input;
        if let Err(error) = state.observe(record,NOW,DurationMs::from_hours(1)) { let _ = error.outcome(); }
    }
}

#[test]
fn a4_checkpoint_preserves_suspension_and_detects_conflict_after_restart() {
    let gateway = gateway(1, NOW);
    let mut state = GatewayKeyState::new(origin());
    state
        .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
        .unwrap();
    let checkpoint = state.checkpoint().unwrap();
    let mut restored = GatewayKeyState::restore(origin(), &checkpoint).unwrap();
    let different = Gateway::new(
        UtcDay::at(NOW),
        origin(),
        GatewaySeed::from_storage(Zeroizing::new([2; 32])),
    )
    .unwrap();
    assert_eq!(
        restored
            .observe(statement(&different, NOW), NOW, DurationMs::from_hours(1))
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    let mut restored_again =
        GatewayKeyState::restore(origin(), &restored.checkpoint().unwrap()).unwrap();
    assert_eq!(
        restored_again
            .observe(statement(&gateway, NOW), NOW, DurationMs::from_hours(1))
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    assert!(
        GatewayKeyState::restore(Origin::parse("https://other.test").unwrap(), &checkpoint)
            .is_err()
    );
    assert!(GatewayKeyState::restore(origin(), b"{broken").is_err());
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn checkpoint_parser_is_total(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)) {
        let _ = GatewayKeyState::restore(origin(), &bytes);
    }
}

#[test]
fn failed_injected_entropy_is_a_typed_failure_without_a_gateway_key() {
    struct FailedEntropy;
    impl rand_core::CryptoRng for FailedEntropy {}
    impl rand_core::RngCore for FailedEntropy {
        fn next_u32(&mut self) -> u32 {
            0
        }
        fn next_u64(&mut self) -> u64 {
            0
        }
        fn fill_bytes(&mut self, bytes: &mut [u8]) {
            bytes.fill(0);
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), rand_core::Error> {
            Err(std::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                .unwrap()
                .into())
        }
    }
    let error = Gateway::generate_seed(&mut FailedEntropy).err().unwrap();
    assert_eq!(error.kind, ErrorKind::EntropyUnavailable);
    assert_eq!(error.outcome().to_string(), "failed");
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(128))]
    #[test]
    fn structured_gateway_configs_reject_unsupported_suites_without_panicking(
        suites in proptest::collection::vec((0u16..5, 0u16..5), 0..16)
    ) {
        let gateway = gateway(1, NOW);
        let mut record = statement(&gateway, NOW);
        let encoded = &mut record.configurations[0].1;
        encoded.truncate(35);
        encoded.extend_from_slice(&((suites.len() * 4) as u16).to_be_bytes());
        for (kdf, aead) in suites {
            encoded.extend_from_slice(&kdf.to_be_bytes());
            encoded.extend_from_slice(&aead.to_be_bytes());
        }
        let supported = ohttp::KeyConfig::decode(encoded)
            .and_then(|config| config.encode()).ok().as_deref() == Some(&encoded[..]);
        let result = GatewayKeyState::new(origin()).observe(record, NOW, DurationMs::from_hours(1));
        proptest::prop_assert_eq!(result.is_ok(), supported);
        if let Ok(config) = result {
            let target = Destination::parse("https://sink.test/kt").unwrap();
            let request = EncapsulatedRequest::create(&config, &target, NOW).unwrap();
            // Decoding may fail when the suite is supported by the client but not this gateway.
            let _ = gateway.decapsulate(&request.body, NOW);
        }
    }
}

#[tokio::test]
async fn relay_registration_must_match_the_accepted_gateway_and_host_relays_need_disclosure() {
    let gateway = gateway(1, NOW);
    let config = configured(&gateway, NOW);
    let target = Destination::parse("https://sink.test/r").unwrap();
    let ca = Ca::new();
    let net = network(&ca, &[], FakeDns::loopback());
    let wrong = SelectedRelay::user_set(
        Destination::parse("https://relay.test/fetch").unwrap(),
        origin(),
    )
    .unwrap();
    let list = verified_list(
        "https://relay.test/fetch",
        config.gateway().origin().as_str(),
        None,
        None,
    );
    let host = list
        .select(0, config.gateway().origin(), &host_identity(), NOW)
        .unwrap();
    for (relay, expected) in [
        (wrong, ErrorKind::RelayNotAllowed),
        (host, ErrorKind::DirectFetchDisclosureRequired),
    ] {
        let pool = std::sync::Arc::new(
            rtk_crypto::ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)
                .unwrap(),
        );
        let client = rtk_net::fetch::UnauthenticatedClient::new(net.clone(), ca.clock.clone())
            .with_oblivious(relay, configured(&gateway, NOW), net.clone(), pool);
        let error = client
            .get(target.clone(), Limits::default(), |notice| {
                if expected == ErrorKind::RelayNotAllowed {
                    Ok(notice.displayed())
                } else {
                    Err(Error::new(ErrorKind::DirectFetchDisclosureRequired))
                }
            })
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind, expected);
    }
}

#[tokio::test]
async fn relay_http_failures_are_unavailable_and_invalid_content_is_malformed() {
    let ca = Ca::new();
    for (status, content_type, expected) in [
        (429, "text/plain", "target-unavailable"),
        (503, "text/plain", "target-unavailable"),
        (200, "text/plain", "malformed"),
    ] {
        let listener = listener().await;
        let url = destination(&listener, "https", "/ohttp");
        let net = network(&ca, &[url.origin().clone()], FakeDns::loopback());
        let acceptor = TlsAcceptor::from(ca.server());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            read_http(&mut stream).await;
            write_http(&mut stream, status, &[("content-type", content_type)], b"").await;
        });
        let relay = RelayForwarder::new(net, url).unwrap();
        let error = relay
            .forward(b"opaque", Limits::default())
            .await
            .err()
            .unwrap();
        assert_eq!(error.outcome().to_string(), expected);
        if status != 200 {
            assert_eq!(error.response_status, Some(status));
        }
        joined(server).await;
    }
}

#[test]
fn oversized_ohttp_responses_name_the_response_bound() {
    let gateway = gateway(1, NOW);
    let config = configured(&gateway, NOW);
    let target = Destination::parse("https://sink.test/kt").unwrap();
    let request = EncapsulatedRequest::create(&config, &target, NOW).unwrap();
    let (_, reply) = gateway.decapsulate(&request.body, NOW).unwrap();
    let response = reply.encapsulate(http::StatusCode::OK, b"12345").unwrap();
    let error = request
        .decapsulate(
            &response,
            Limits {
                response_bytes: 4,
                ..Limits::default()
            },
        )
        .err()
        .unwrap();
    assert_eq!(
        error.outcome().to_string(),
        "bound-violated:response-body-read-max"
    );
}

#[test]
fn public_gateway_rejects_session_paths_headers_methods_and_get_bodies() {
    let gateway = gateway(1, NOW);
    for (method, path, header, body) in [
        ("GET", "/r", true, false),
        ("GET", "/v1/ws", false, false),
        ("GET", "/v1/feeds/x", false, false),
        ("POST", "/r", false, false),
        ("GET", "/r", false, true),
    ] {
        let mut message = bhttp::Message::request(
            method.as_bytes().to_vec(),
            b"https".to_vec(),
            b"sink.test".to_vec(),
            path.as_bytes().to_vec(),
        );
        if header {
            message.put_header(b"x-client".to_vec(), b"identity".to_vec());
        }
        if body {
            message.write_content(b"body");
        }
        let mut plain = Vec::new();
        message
            .write_bhttp(bhttp::Mode::KnownLength, &mut plain)
            .unwrap();
        let (encrypted, _) = ohttp::ClientRequest::from_encoded_config(gateway.configuration())
            .unwrap()
            .encapsulate(&plain)
            .unwrap();
        assert!(
            gateway.decapsulate_public_request(&encrypted, NOW).is_err(),
            "{method} {path} header={header} body={body}"
        );
    }
}
