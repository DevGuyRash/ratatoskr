#![cfg(feature = "ohttp")]
mod common;
use common::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use rtk_net::{oblivious::*, *};
use rtk_types::{DurationMs, HasOutcome, Timestamp};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

fn origin() -> Origin {
    Origin::parse("https://sink.test").unwrap()
}
fn gateway(seed: u8, now: Timestamp) -> Gateway {
    Gateway::new(UtcDay::at(now), origin(), Zeroizing::new([seed; 32])).unwrap()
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
fn signed_list(bytes: &[u8]) -> SignedRelayList {
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut message = RELAY_LIST_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(bytes);
    SignedRelayList::verify(
        bytes,
        &key.sign(&message).to_bytes(),
        &key.verifying_key(),
        RelaySource::ReleaseChannel,
    )
    .unwrap()
}
fn list_bytes(
    relay: &str,
    gateway: &str,
    operator: Option<&str>,
    infrastructure: Option<&str>,
) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"expires":NOW.saturating_add(DurationMs::from_days(1)),"relays":[{"url":relay,"identity":{"operator":operator,"infrastructure":infrastructure},"registered_gateways":[gateway]}]})).unwrap()
}
fn host_identity() -> OperatorIdentity {
    OperatorIdentity {
        operator: Some("host operator".parse().unwrap()),
        infrastructure: Some("host infrastructure".parse().unwrap()),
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
    assert!(
        EncapsulatedRequest::create(
            &config,
            &destination,
            UnauthenticatedRead::KeyTransparency,
            NOW
        )
        .is_ok()
    );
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
        EncapsulatedRequest::create(
            &config,
            &destination,
            UnauthenticatedRead::KeyTransparency,
            NOW
        )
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
    let next = Gateway::new(UtcDay::at(tomorrow), origin(), Zeroizing::new([2; 32])).unwrap();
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
    let other = Gateway::new(UtcDay::at(NOW), origin(), Zeroizing::new([3; 32])).unwrap();
    assert_eq!(
        state
            .observe(statement(&other, NOW), NOW, DurationMs::from_hours(1))
            .err()
            .unwrap()
            .kind,
        ErrorKind::GatewaySuspended
    );
    assert!(
        EncapsulatedRequest::create(
            &accepted,
            &destination,
            UnauthenticatedRead::KeyTransparency,
            NOW
        )
        .is_err()
    );
}

#[test]
fn relay_must_be_signed_registered_selected_by_fetcher_and_honestly_labeled() {
    let bytes = list_bytes(
        "https://relay.test/fetch",
        origin().as_str(),
        Some("relay operator"),
        Some("relay infrastructure"),
    );
    let key = SigningKey::from_bytes(&[7; 32]);
    assert!(
        SignedRelayList::verify(
            &bytes,
            &[0; 64],
            &key.verifying_key(),
            RelaySource::ReleaseChannel
        )
        .is_err()
    );
    let list = signed_list(&bytes);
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
        let list = signed_list(&list_bytes(
            "https://relay.test/fetch",
            origin().as_str(),
            operator,
            infrastructure,
        ));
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
    for purpose in [
        UnauthenticatedRead::LinkBox,
        UnauthenticatedRead::L0Handle,
        UnauthenticatedRead::LocatorPage,
        UnauthenticatedRead::DirectorySearch,
        UnauthenticatedRead::KeyTransparency,
    ] {
        let target = Destination::parse("https://sink.test/link/secret-id").unwrap();
        let request = EncapsulatedRequest::create(&config, &target, purpose, NOW).unwrap();
        assert!(
            !request
                .body
                .windows(b"secret-id".len())
                .any(|part| part == b"secret-id")
        );
        let (received, response) = gateway.decapsulate(&request.body, NOW).unwrap();
        assert_eq!(received.url(), target.url());
        let encrypted = response
            .encapsulate(http::StatusCode::OK, b"link box")
            .unwrap();
        assert_eq!(
            &*request
                .decapsulate(&encrypted, Limits::default())
                .unwrap()
                .body,
            b"link box"
        );
    }
    let target = Destination::parse("https://sink.test/kt").unwrap();
    let mut request =
        EncapsulatedRequest::create(&config, &target, UnauthenticatedRead::KeyTransparency, NOW)
            .unwrap();
    let last = request.body.len() - 1;
    request.body[last] ^= 1;
    assert!(gateway.decapsulate(&request.body, NOW).is_err());
    let wrong = Gateway::new(UtcDay::at(NOW), origin(), Zeroizing::new([4; 32])).unwrap();
    let request =
        EncapsulatedRequest::create(&config, &target, UnauthenticatedRead::KeyTransparency, NOW)
            .unwrap();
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
    assert_ne!(*Gateway::generate_seed(&mut rng).unwrap(), [0; 32]);
}

#[tokio::test]
async fn real_tls_relay_and_gateway_forward_ciphertext_without_client_identity() {
    let ca = Ca::new();
    let gateway_listener = listener().await;
    let gateway_url = destination(&gateway_listener, "https", "/ohttp");
    let target_origin = gateway_url.origin().clone();
    let gateway = Gateway::new(
        UtcDay::at(NOW),
        target_origin.clone(),
        Zeroizing::new([1; 32]),
    )
    .unwrap();
    let mut key_state = GatewayKeyState::new(target_origin.clone());
    let mut record = statement(&gateway, NOW);
    record.broker = target_origin.clone();
    record.configurations[0].0 = gateway_url.clone();
    let accepted = key_state
        .observe(record, NOW, DurationMs::from_hours(1))
        .unwrap();
    let target = Destination::parse(&format!("{}/kt/private-id", target_origin.as_str())).unwrap();
    let relay_listener = listener().await;
    let relay_url = destination(&relay_listener, "https", "/forward");
    let client_net = network(&ca, &[relay_url.origin().clone()], FakeDns::loopback());
    let relay_net = network(&ca, &[gateway_url.origin().clone()], FakeDns::loopback());
    let list = signed_list(&list_bytes(
        relay_url.url(),
        target_origin.as_str(),
        Some("relay operator"),
        Some("relay infrastructure"),
    ));
    let selected = list
        .select(0, &target_origin, &host_identity(), NOW)
        .unwrap();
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
        assert!(request.url().ends_with("/kt/private-id"));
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
    let response = client_net
        .oblivious_fetch(ObliviousFetch {
            relay: &selected,
            config: &accepted,
            destination: &target,
            purpose: UnauthenticatedRead::KeyTransparency,
            now: NOW,
            limits: Limits::default(),
            disclosure: None,
        })
        .await
        .unwrap();
    assert_eq!(&*response.body, b"KT answer");
    joined(relay_task).await;
    joined(gateway_task).await;
    assert_eq!(
        client_net
            .direct_fetch(target.clone(), Limits::default(), None)
            .await
            .err()
            .unwrap()
            .kind,
        ErrorKind::DirectFetchDisclosureRequired
    );
    let notice = DirectFetchNotice::new(target_origin);
    assert_eq!(notice.text(), "The host sees the fetch IP.");
    let _permit = notice.displayed();
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(64))]
    #[test]
    fn hostile_ohttp_and_decrypted_bhttp_parsers_are_total(input in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
        let gateway = gateway(1,NOW); let _ = gateway.decapsulate(&input,NOW);
        let (encrypted,_) = ohttp::ClientRequest::from_encoded_config(gateway.configuration()).unwrap().encapsulate(&input).unwrap();
        let _ = gateway.decapsulate(&encrypted,NOW);
        let mut state = GatewayKeyState::new(origin()); let mut record = statement(&gateway,NOW); record.configurations[0].1 = input;
        if let Err(error) = state.observe(record,NOW,DurationMs::from_hours(1)) { let _ = error.outcome(); }
    }
}
