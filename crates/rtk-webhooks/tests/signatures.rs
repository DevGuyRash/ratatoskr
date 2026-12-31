mod common;
use common::*;
use rtk_types::{DurationMs, SecretHandleId, Timestamp};
use rtk_webhooks::{http_signatures as hs, signing::*};

#[tokio::test]
async fn published_standard_webhooks_vectors_and_custodial_hmac() {
    for (secret, id, ts, body, expected) in [
        (
            "C2FVsBQIhrscChlQIMV+b5sSYspob7oD",
            "msg_27UH4WbU6Z5A5EzD8u03UvzRbpk",
            "1649367553",
            br#"{"email":"test@example.com","username":"test_user"}"#.as_slice(),
            "v1,tZ1I4/hDygAJgO5TYxiSd6Sd0kDW6hPenDe+bTa3Kkw=",
        ),
        (
            "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            "1614265330",
            br#"{"test": 2432232314}"#.as_slice(),
            "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
        ),
    ] {
        let mac = Custodian::vector(secret);
        let handle = SecretHandleId::from_bytes([1; 16]);
        let signer = WebhookSigner::CompatHmac(handle);
        let now = Timestamp::from_millis(ts.parse::<u64>().unwrap() * 1000);
        assert_eq!(
            signer
                .sign(id, ts, body, &mac, &common::compute(),)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(
            verify(
                id,
                ts,
                expected,
                body,
                &[TrustedKey::CompatHmac(handle)],
                now,
                &mac,
                &common::compute(),
            )
            .await
            .unwrap()
            .mode,
            SigningMode::CompatHmac
        );
        assert_eq!(
            signer.mode().label(),
            "compat-hmac: both sides can forge it"
        );
    }
    let pk = Ed25519VerifyingKey::from_prefixed(
        &["whpk_", "1SiA4o9hyqTCpIqC5V9HUakiiaeACeqfZTInDBbOir4="].concat(),
    )
    .unwrap();
    let sig = "v1a,hnO3f9T8Ytu9HwrXslvumlUpqtNVqkhqw/enGzPCXe5BdqzCInXqYXFymVJaA7AZdpXwVLPo3mNl8EM+m7TBAg==";
    verify(
        "msg_p5jXN8AQM9LWM0D4loKWxJek",
        "1614265330",
        sig,
        br#"{"test": 2432232314}"#,
        &[TrustedKey::Ed25519(pk)],
        now(),
        &NoMac,
        &common::compute(),
    )
    .await
    .unwrap();
}

/// The sink that the documents describe (PRD §17.3 "Replay inside the window"): it pins a key and
/// acts once per event ID, for as long as it must keep the IDs.
struct Sink {
    pinned: TrustedKey,
    seen: std::collections::BTreeMap<String, Timestamp>,
    effects: usize,
}
impl Sink {
    async fn receive(&mut self, sent: &SignedWebhookHeaders, body: &[u8], now: Timestamp) -> bool {
        let verified = verify(
            &sent.webhook_id,
            &sent.webhook_timestamp,
            &sent.webhook_signature,
            body,
            std::slice::from_ref(&self.pinned),
            now,
            &NoMac,
            &common::compute(),
        )
        .await;
        let Ok(verified) = verified else {
            return false;
        };
        let keep = rtk_webhooks::registration::SINK_KEEPS_IDS;
        self.seen.retain(|_, at| at.saturating_add(keep) > now);
        if self.seen.insert(verified.webhook_id, now).is_none() {
            self.effects += 1;
        }
        true
    }
}

/// Every retry carries a fresh time under the same ID, and somebody can send a captured request
/// again. A sink that keeps the IDs as long as it is told acts once. A signature by another key
/// neither acts nor takes the ID from the event that is real.
#[tokio::test]
async fn a_sink_acts_once_on_every_valid_attempt_of_one_event() {
    let body = br#"{"specversion":"1.0"}"#;
    let member = WebhookSigner::Ed25519(key());
    let broker = Ed25519SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(7));
    let broker = WebhookSigner::Ed25519(broker);
    let mut sink = Sink {
        pinned: TrustedKey::Ed25519(key().verifying_key()),
        seen: Default::default(),
        effects: 0,
    };
    let attempt = async |signer: &WebhookSigner, at| {
        SignedWebhookHeaders::sign(&[signer], "evt_1", at, body, &NoMac, &common::compute())
            .await
            .unwrap()
    };
    let first = now();
    let forged = attempt(&broker, first).await;
    assert!(!sink.receive(&forged, body, first).await);
    assert_eq!(sink.effects, 0);
    let sent = attempt(&member, first).await;
    assert!(sink.receive(&sent, body, first).await);
    // The captured request, sent again as late as it still verifies.
    let late = first.saturating_add(DurationMs::from_mins(5));
    assert!(sink.receive(&sent, body, late).await);
    // The sender's last retry, a whole horizon after the first attempt.
    let last = first.saturating_add(rtk_types::defaults::RETRY_HORIZON);
    let retried = attempt(&member, last).await;
    assert_ne!(retried.webhook_timestamp, sent.webhook_timestamp);
    assert!(sink.receive(&retried, body, last).await);
    assert_eq!(sink.effects, 1);
}

#[tokio::test]
async fn raw_binary_rotation_and_freshness_are_strict() {
    let first = key();
    let pk = first.verifying_key();
    let second = Ed25519SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(2));
    let pk2 = second.verifying_key();
    let one = WebhookSigner::Ed25519(first);
    let two = WebhookSigner::Ed25519(second);
    let headers = SignedWebhookHeaders::sign(
        &[&one, &two],
        "evt_1",
        now(),
        &[0, 255, 1],
        &NoMac,
        &common::compute(),
    )
    .await
    .unwrap();
    let sig = format!("v9,invalid v1a,bad {}", headers.webhook_signature);
    for pk in [pk, pk2] {
        verify(
            "evt_1",
            &headers.webhook_timestamp,
            &sig,
            &[0, 255, 1],
            &[TrustedKey::Ed25519(pk)],
            now(),
            &NoMac,
            &common::compute(),
        )
        .await
        .unwrap();
    }
    for delta in [301, -301] {
        let ts = (1_614_265_330_i64 + delta).to_string();
        let signature = one
            .sign("evt_1", &ts, b"body", &NoMac, &common::compute())
            .await
            .unwrap();
        assert!(
            verify(
                "evt_1",
                &ts,
                &signature,
                b"body",
                &[TrustedKey::Ed25519(pk)],
                now(),
                &NoMac,
                &common::compute(),
            )
            .await
            .is_err()
        );
    }
    assert!(
        verify(
            "evt_2",
            &headers.webhook_timestamp,
            &sig,
            &[0, 255, 1],
            &[TrustedKey::Ed25519(pk)],
            now(),
            &NoMac,
            &common::compute(),
        )
        .await
        .is_err()
    );
    assert!(
        verify(
            "evt_1",
            &headers.webhook_timestamp,
            &sig,
            b"changed",
            &[TrustedKey::Ed25519(pk)],
            now(),
            &NoMac,
            &common::compute(),
        )
        .await
        .is_err()
    );
}

#[test]
fn holder_signature_binds_all_request_parts_and_rejects_replay() {
    let key = hs::HolderKey::generate(&mut rtk_crypto::SeededRng::from_u64(3));
    let method = http::Method::POST;
    let uri = "https://example.com/foo?a=1".parse().unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", "Bearer scoped".parse().unwrap());
    let proof = hs::sign(
        &hs::Request {
            method: &method,
            uri: &uri,
            headers: &headers,
            body: b"payload",
        },
        &key,
        "holder",
        "nonce-1",
        now(),
        now().saturating_add(DurationMs::from_mins(5)),
    )
    .unwrap();
    proof.insert_into(&mut headers).unwrap();
    let mut replay = hs::ReplayCache::new(1).unwrap();
    let req = hs::Request {
        method: &method,
        uri: &uri,
        headers: &headers,
        body: b"payload",
    };
    hs::verify(
        &req,
        "holder",
        key.public_key(),
        hs::Policy::default(),
        &mut replay,
        now(),
    )
    .unwrap();
    let snapshot = replay.snapshot().unwrap();
    replay = hs::ReplayCache::restore(&snapshot, 1, now()).unwrap();
    assert!(
        hs::verify(
            &req,
            "holder",
            key.public_key(),
            hs::Policy::default(),
            &mut replay,
            now()
        )
        .is_err()
    );
    for body in [b"changed".as_slice(), b""] {
        let mut cache = hs::ReplayCache::new(1).unwrap();
        assert!(
            hs::verify(
                &hs::Request { body, ..req },
                "holder",
                key.public_key(),
                hs::Policy::default(),
                &mut cache,
                now()
            )
            .is_err()
        );
    }
    let mut changed = headers.clone();
    changed.insert("authorization", "Bearer different".parse().unwrap());
    assert!(
        hs::verify(
            &hs::Request {
                headers: &changed,
                ..req
            },
            "holder",
            key.public_key(),
            hs::Policy::default(),
            &mut hs::ReplayCache::new(1).unwrap(),
            now()
        )
        .is_err()
    );
}

#[test]
fn rfc9421_b26_signature_base_matches_independent_vector() {
    use ed25519_dalek::Signer;
    let seed: [u8; 32] = data_encoding::BASE64URL_NOPAD
        .decode(b"n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU")
        .unwrap()
        .try_into()
        .unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut headers = http::HeaderMap::new();
    for (name, value) in [
        ("date", "Tue, 20 Apr 2021 02:07:55 GMT"),
        ("content-type", "application/json"),
        ("content-length", "18"),
    ] {
        headers.insert(name, value.parse().unwrap());
    }
    let input = "sig-b26=(\"date\" \"@method\" \"@path\" \"@authority\" \"content-type\" \"content-length\");created=1618884473;keyid=\"test-key-ed25519\"";
    let base = hs::signature_base(
        &hs::Request {
            method: &http::Method::POST,
            uri: &"http://example.com/foo?param=Value&Pet=dog"
                .parse()
                .unwrap(),
            headers: &headers,
            body: b"",
        },
        input,
        "sig-b26",
    )
    .unwrap();
    assert_eq!(
        data_encoding::BASE64.encode(&key.sign(base.as_bytes()).to_bytes()),
        "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw=="
    );
    headers.insert("signature-input", input.parse().unwrap());
    headers.insert("signature", "sig-b26=:wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==:".parse().unwrap());
    assert!(
        hs::verify(
            &hs::Request {
                method: &http::Method::POST,
                uri: &"http://example.com/foo?param=Value&Pet=dog"
                    .parse()
                    .unwrap(),
                headers: &headers,
                body: b""
            },
            "test-key-ed25519",
            Ed25519VerifyingKey::from_bytes(&key.verifying_key().to_bytes()).unwrap(),
            hs::Policy::default(),
            &mut hs::ReplayCache::new(8).unwrap(),
            Timestamp::from_millis(1_618_884_473_000)
        )
        .is_err(),
        "an interoperable RFC example is not a holder proof under the stricter Ratatoskr profile"
    );
}

proptest::proptest! {
    #[test]
    fn hostile_header_parsers_are_bounded_and_never_panic(text in ".{0,20000}") {
        let _ = parse_signature_header(&text);
        let _ = parse_timestamp(&text);
        let _ = Ed25519VerifyingKey::from_prefixed(&text);
        let _ = hs::ReplayCache::restore(text.as_bytes(), 8, now());
        let _ = hs::signature_base(&hs::Request { method: &http::Method::POST, uri: &"https://example.com/".parse().unwrap(), headers: &http::HeaderMap::new(), body: b"" }, &text, "rtk");
    }
}

#[tokio::test]
async fn signing_size_limit_precedes_the_custodian_call() {
    let signer = WebhookSigner::CompatHmac(SecretHandleId::from_bytes([1; 16]));
    let body = vec![0; rtk_types::defaults::INGEST_BODY_DECLARED_MAX as usize + 1];
    let error = signer
        .sign("event", "1614265330", &body, &NoMac, &common::compute())
        .await
        .unwrap_err();
    assert_eq!(
        error.outcome(),
        rtk_types::Outcome::BoundViolated {
            parameter: rtk_types::Param::IngestBodyMaxSize
        }
    );
}

#[tokio::test]
async fn signature_entry_limit_precedes_crypto() {
    let forged = format!("v1,{}", data_encoding::BASE64.encode(&[0; 32]));
    let error = verify(
        "event",
        "1614265330",
        &vec![forged; 9].join(" "),
        b"body",
        &[TrustedKey::CompatHmac(SecretHandleId::from_bytes([1; 16]))],
        now(),
        &NoMac,
        &common::compute(),
    )
    .await
    .unwrap_err();
    assert_eq!(error.outcome(), rtk_types::Outcome::Malformed);
}
