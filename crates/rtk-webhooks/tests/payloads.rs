mod common;
use common::driver::*;
use rtk_env::Clock;
use rtk_types::{
    BurnClass, BurnTrigger, DurationMs, Generation, HeaderDigest, MessageRef, Outcome, Param,
    RegistrationId, SecretHandleId, Seq,
};
use rtk_webhooks::{cloudevents::PingData, event::*, registration::*, rotation::SigningKeys, *};
use std::io::Read;

#[test]
fn egress_handles_secrets_burns_sizes_and_age_without_truncating() {
    fn make<'a>(content: Content<'a>, burn: &'a BurnClass) -> Egress<'a> {
        let message = MessageRef {
            space: space(),
            seq: Seq(1),
            header_digest: HeaderDigest::from_bytes([1; 32]),
        };
        Egress {
            id: EventId::egress(RegistrationId::from_bytes([1; 16]), message, Generation(1))
                .unwrap(),
            source: "https://source.example/",
            created: common::now(),
            message,
            ledger: rtk_proto::LedgerId([1; 16]),
            provenance: "member",
            kind: &rtk_types::Kind::Text,
            content,
            attachment_handles: &[],
            burn,
            burn_by: Some(common::now().saturating_add(DurationMs::from_hours(1))),
        }
    }
    let no_burn = BurnClass::none();
    let duration_burn = BurnClass::new([BurnTrigger::AfterDuration {
        after: DurationMs::from_hours(1),
    }]);
    let mut missing_hint = make(Content::Text("burn-classed"), &duration_burn);
    missing_hint.burn_by = None;
    assert!(FrozenEvent::egress(missing_hint, None).is_err());
    let event = FrozenEvent::egress(
        make(
            Content::Secret(SecretHandleId::from_bytes([1; 16])),
            &no_burn,
        ),
        None,
    )
    .unwrap();
    let json: serde_json::Value = serde_json::from_slice(event.bytes()).unwrap();
    assert_eq!(
        json["data"]["text"],
        SecretHandleId::from_bytes([1; 16]).to_string()
    );
    assert!(json["data"]["burn-by"].as_str().unwrap().ends_with('Z'));
    for trigger in [BurnTrigger::ViewOnce, BurnTrigger::AfterNReads { n: 2 }] {
        assert_eq!(
            FrozenEvent::egress(
                make(Content::Text("no export"), &BurnClass::new([trigger])),
                None
            )
            .err()
            .unwrap()
            .outcome(),
            Outcome::ProhibitedCombination {
                rule: "PC-65".parse().unwrap()
            }
        );
    }
    let huge = "x".repeat(rtk_types::defaults::EGRESS_EVENT_MAX_SIZE as usize);
    let error = FrozenEvent::egress(make(Content::Text(&huge), &no_burn), None)
        .err()
        .unwrap();
    assert_eq!(
        error.outcome(),
        Outcome::BoundViolated {
            parameter: Param::EgressEventMaxSize
        }
    );
    let rtk_proto::ControlPayload::Domain { name, body } =
        error.skipped().unwrap().control().unwrap()
    else {
        panic!("missing skip report")
    };
    assert_eq!(name, "webhook-skipped");
    let report: records::Skipped = rtk_codec::from_slice(&body).unwrap();
    assert_eq!(report.reason, error.outcome());
    assert_eq!(
        huge.len(),
        rtk_types::defaults::EGRESS_EVENT_MAX_SIZE as usize
    );
    let identity = rtk_crypto::classic_age_identity();
    let sealed = FrozenEvent::egress(
        make(Content::Text("private message"), &no_burn),
        Some(&identity.to_public()),
    )
    .unwrap();
    assert_eq!(sealed.content_type(), "application/octet-stream");
    let snapshot = sealed.snapshot().unwrap();
    let restored = FrozenEvent::restore(&snapshot, sealed.digest()).unwrap();
    assert_eq!(restored.bytes(), sealed.bytes());
    assert!(FrozenEvent::restore(&snapshot, [0; 32]).is_err());
    assert!(!sealed.bytes().windows(15).any(|s| s == b"private message"));
    let decryptor = age::Decryptor::new(sealed.bytes()).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .unwrap();
    let mut clear = Vec::new();
    reader.read_to_end(&mut clear).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&clear).unwrap();
    assert_eq!(json["data"]["text"], "private message");
}

#[test]
fn ping_coalescing_is_bounded_and_burn_metadata_stays_out() {
    let mut queue = PingCoalescer::new(1).unwrap();
    let id = RegistrationId::from_bytes([1; 16]);
    let data = PingData {
        subscription: "sub".into(),
        space: "opaque".into(),
        cursor: Some(1),
        kind: Some("text".into()),
        wake_granted: Some(rtk_types::WakeLevel::Normal),
    };
    queue.push(id, data.clone(), false).unwrap();
    queue
        .push(
            id,
            PingData {
                cursor: Some(2),
                ..data.clone()
            },
            true,
        )
        .unwrap();
    queue
        .push(
            id,
            PingData {
                cursor: Some(3),
                ..data.clone()
            },
            false,
        )
        .unwrap();
    assert_eq!(
        queue
            .push(RegistrationId::from_bytes([2; 16]), data.clone(), false)
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    let event = queue
        .take(
            id,
            EventId::new("ping_1").unwrap(),
            "https://broker.example/",
            common::now(),
        )
        .unwrap()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(event.bytes()).unwrap();
    assert!(json["data"]["cursor"].is_null());
    assert!(json["data"]["kind"].is_null());
    assert_eq!(json["data"].as_object().unwrap().len(), 3);
    assert!(event.bytes().len() <= 4096);
    assert!(
        FrozenEvent::ping(
            EventId::new("p").unwrap(),
            "https://broker.example/",
            common::now(),
            PingData {
                subscription: "x".repeat(4096),
                ..data
            },
            false
        )
        .is_err()
    );
}

#[test]
fn oversized_coalesced_ping_does_not_poison_the_next_slot() {
    let id = RegistrationId::from_bytes([1; 16]);
    let mut queue = PingCoalescer::new(1).unwrap();
    let data = PingData {
        subscription: "x".repeat(4000),
        space: "s".into(),
        cursor: Some(1),
        kind: None,
        wake_granted: None,
    };
    queue.push(id, data, false).unwrap();
    assert!(
        queue
            .take(
                id,
                EventId::new("p").unwrap(),
                "https://broker.example/",
                common::now()
            )
            .is_err()
    );
    queue
        .push(
            id,
            PingData {
                subscription: "small".into(),
                space: "s".into(),
                cursor: Some(2),
                kind: None,
                wake_granted: None,
            },
            false,
        )
        .unwrap();
    assert!(
        queue
            .take(
                id,
                EventId::new("p2").unwrap(),
                "https://broker.example/",
                common::now()
            )
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn rotation_keeps_pins_and_queued_keys_until_both_conditions_hold() {
    let f = Fixture::new().await;
    let mut reg = f.registration(Kind::Egress, 1).await;
    let mut keys =
        SigningKeys::new(Generation(1), WebhookSigner::Ed25519(common::key()), 10).unwrap();
    let first = EventId::new("old_event").unwrap();
    keys.queue(first.clone()).unwrap();
    keys.rotate(
        Generation(2),
        WebhookSigner::Ed25519(Ed25519SigningKey::generate(
            &mut rtk_crypto::SeededRng::from_u64(2),
        )),
        &mut reg,
        f.clock.now(),
    )
    .unwrap();
    assert!(reg.challenge_due(f.clock.now()));
    reg.may_deliver(f.clock.now()).unwrap();
    let new = EventId::new("new_event").unwrap();
    keys.queue(new.clone()).unwrap();
    assert_eq!(
        keys.signers(&new, Generation(2)).unwrap().len(),
        2,
        "new events retain the old pinned signature during overlap"
    );
    assert!(
        keys.retire_ready(f.clock.now().saturating_add(DurationMs::from_days(2)))
            .is_empty()
    );
    keys.sink_pinned(Generation(2)).unwrap();
    assert!(
        keys.retire_ready(f.clock.now().saturating_add(DurationMs::from_days(2)))
            .is_empty(),
        "queued old event still holds key"
    );
    keys.finalized(&first);
    assert!(
        keys.retire_ready(f.clock.now()).is_empty(),
        "horizon has not elapsed"
    );
    assert_eq!(
        keys.retire_ready(f.clock.now().saturating_add(DurationMs::from_days(1))),
        vec![Generation(1)]
    );
}

proptest::proptest! {
    #[test]
    fn stored_event_and_profile_parsers_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..10000)) {
        let _ = FrozenEvent::restore(&bytes, [0; 32]);
        let key = rtk_crypto::SigningKey::generate(&mut rtk_crypto::SeededRng::from_u64(6), rtk_crypto::KeyClass::Device);
        let _ = ingest::VerifiedProfile::decode_signed(&bytes, &key.verifying_key());
    }
}

/// What a custodian may sign whole with a shared secret (§7.11 "The object"): this event's exact
/// envelope or a file encrypted to a key, and nothing a caller composed.
#[test]
fn only_an_exact_egress_payload_is_fit_to_sign() {
    let message = MessageRef {
        space: space(),
        seq: Seq(1),
        header_digest: HeaderDigest::from_bytes([1; 32]),
    };
    let none = BurnClass::none();
    let freeze = |recipient: Option<&rtk_crypto::ClassicAgeRecipient>| {
        FrozenEvent::egress(
            Egress {
                id: EventId::new("event-1").unwrap(),
                source: "ratatoskr:principal/one",
                created: common::now(),
                message,
                ledger: rtk_proto::LedgerId([1; 16]),
                provenance: "member",
                kind: &rtk_types::Kind::Text,
                content: Content::Text("deploy finished"),
                attachment_handles: &[],
                burn: &none,
                burn_by: None,
            },
            recipient,
        )
        .unwrap()
    };
    let event = freeze(None);
    assert_eq!(
        check_egress("event-1", event.bytes()).unwrap(),
        event.content_type()
    );
    let text = std::str::from_utf8(event.bytes()).unwrap();
    for (id, altered) in [
        ("event-2", text.to_owned()),
        ("event-1", text.replace("untrusted", "trusted")),
        (
            "event-1",
            text.replace("ratatoskr.message", "ratatoskr.activity"),
        ),
        (
            "event-1",
            text.replace("{\"specversion", "{\"admin\":true,\"specversion"),
        ),
        (
            "event-1",
            text.replace("\"text\":", "\"role\":\"root\",\"text\":"),
        ),
        ("event-1", format!("{text} ")),
        ("event-1", r#"{"transfer":"everything"}"#.to_owned()),
    ] {
        assert!(check_egress(id, altered.as_bytes()).is_err(), "{altered}");
    }
    let sealed = freeze(Some(&rtk_crypto::classic_age_identity().to_public()));
    assert_eq!(
        check_egress("event-1", sealed.bytes()).unwrap(),
        sealed.content_type()
    );
    // A passphrase-encrypted file is not for a sink's key.
    let mut locked = Vec::new();
    let mut writer = age::Encryptor::with_user_passphrase("guess".to_owned().into())
        .wrap_output(&mut locked)
        .unwrap();
    std::io::Write::write_all(&mut writer, b"anything").unwrap();
    writer.finish().unwrap();
    assert!(check_egress("event-1", &locked).is_err());
}
