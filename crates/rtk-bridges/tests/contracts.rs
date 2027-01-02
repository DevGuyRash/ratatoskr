use rtk_bridges::{Platform, identity::*, notice::*, platform::*, store::BridgeStore};
use rtk_crypto::{ComputePool, KeyClass, SeededRng, SigningKey};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, SpaceId, Timestamp};
use std::collections::BTreeSet;
use std::sync::Arc;

fn pool() -> Arc<ComputePool> {
    Arc::new(ComputePool::new(2.try_into().unwrap(), 32.try_into().unwrap()).unwrap())
}
fn store() -> (tempfile::TempDir, BridgeStore) {
    let dir = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(dir.path().join("bridge.db")).unwrap(),
        pool(),
    );
    (dir, store)
}
fn locator() -> Locator {
    Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 48],
    }))
    .unwrap()
}

#[test]
fn frozen_notice_honors_current_mention_reply_and_sender_alias_preferences() {
    let mut aliases = LocalAliases::default();
    let space = SpaceId::from_bytes([1; 16]);
    let sender = PrincipalId::from_bytes([2; 16]);
    aliases.set_space(space, "room".into()).unwrap();
    aliases.set_contact(sender, "contact".into()).unwrap();
    let all = OptIns {
        mention: true,
        reply: true,
        sender_alias: true,
    };
    for (event, contact) in [
        (Event::Mention, None),
        (Event::Reply, None),
        (Event::Digest, Some(sender)),
    ] {
        let bytes = Notice::build(&aliases, space, event, 3, locator(), contact, all)
            .unwrap()
            .bytes()
            .unwrap();
        assert_eq!(all.check_frozen(&bytes).unwrap(), event);
        let current = OptIns {
            mention: event != Event::Mention,
            reply: event != Event::Reply,
            sender_alias: contact.is_none(),
        };
        assert_eq!(
            current.check_frozen(&bytes).unwrap_err().outcome(),
            Outcome::DeclinedByRecipientPolicy
        );
    }
}

#[test]
fn fixed_schema_uses_only_local_names_and_four_count_buckets() {
    let space = SpaceId::from_bytes([1; 16]);
    let principal = PrincipalId::from_bytes([2; 16]);
    let mut aliases = LocalAliases::default();
    aliases.set_space(space, "own alias".into()).unwrap();
    aliases
        .set_contact(principal, "own contact".into())
        .unwrap();
    for (n, bucket) in [(1, "1"), (3, "2–5"), (10, "6–20"), (50, "more")] {
        let notice = Notice::build(
            &aliases,
            space,
            Event::NewMessage,
            n,
            locator(),
            Some(principal),
            OptIns::default(),
        )
        .unwrap();
        let bytes = notice.bytes().unwrap();
        assert!(bytes.len() <= 512);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"event":"new-message","space_alias":"own alias","count":bucket,"locator":locator().as_str()})
        );
    }
    assert_eq!(
        Notice::build(
            &aliases,
            space,
            Event::Mention,
            1,
            locator(),
            None,
            OptIns::default()
        )
        .unwrap_err()
        .outcome(),
        Outcome::DeclinedByRecipientPolicy
    );
    assert!(aliases.set_space(space, "x".repeat(33)).is_err());
    let mut opt = OptIns {
        sender_alias: true,
        ..OptIns::default()
    };
    opt.mention = true;
    let notice = Notice::build(
        &aliases,
        space,
        Event::Mention,
        1,
        locator(),
        Some(principal),
        opt,
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&notice.bytes().unwrap()).unwrap()["sender_alias"],
        "own contact"
    );
    // Unicode aliases fit the character cap but cannot bypass the total encoded byte cap.
    aliases.set_space(space, "🦀".repeat(32)).unwrap();
    aliases.set_contact(principal, "🦀".repeat(32)).unwrap();
    let long = Locator::parse(rtk_links::locator::native(&rtk_proto::Locator {
        key_id: rtk_proto::LocatorKeyId([1; 16]),
        sealed: vec![2; 250],
    }))
    .unwrap();
    assert!(
        Notice::build(
            &aliases,
            space,
            Event::NewMessage,
            1,
            long,
            Some(principal),
            opt
        )
        .is_err()
    );
}

#[test]
fn absent_credentials_and_deferred_platforms_are_exact_refusals() {
    for p in Platform::ORDER {
        assert_eq!(
            p.require(None).unwrap_err().outcome(),
            Outcome::CapabilityAbsent
        );
    }
    for p in [Platform::Voice, Platform::Matrix, Platform::Telegram] {
        assert_eq!(
            p.require(Some(rtk_types::SecretHandleId::from_bytes([7; 16])))
                .is_ok(),
            p.compiled()
        );
    }
}
#[test]
fn every_platform_declares_the_prd_e3_stance() {
    for platform in Platform::ORDER {
        let descriptors = rtk_bridges::outbound::operation_descriptors(platform).unwrap();
        for d in descriptors {
            assert_eq!(d.effect_class, rtk_types::EffectClass::E3);
            let once = d.op_name.ends_with(".post")
                && matches!(platform, Platform::Email | Platform::Sms | Platform::Voice);
            assert_eq!(
                d.e3_stance,
                if once {
                    rtk_types::E3Stance::AtMostOnce
                } else {
                    rtk_types::E3Stance::AtLeastOnce
                }
            );
        }
    }
}

#[test]
fn milestone_streams_follow_e3_order_without_notify_waiting_for_ingest() {
    let now = Timestamp::from_millis(1000);
    let mut m = Milestones::default();
    let record = |platform, stage| Milestone {
        platform,
        stage,
        test_record: "conformance-record".into(),
        at: now,
    };
    assert!(
        m.record(record(Platform::Slack, Stage::NotifyEgress))
            .is_err()
    );
    for p in Platform::ORDER {
        m.record(record(p, Stage::NotifyEgress)).unwrap();
    }
    assert!(!m.has(Platform::Email, Stage::IngestMirror));
    assert!(
        m.record(record(Platform::Slack, Stage::IngestMirror))
            .is_err()
    );
    for p in Platform::ORDER {
        m.record(record(p, Stage::IngestMirror)).unwrap();
    }
    assert_eq!(m.records().len(), 18);

    // The notify stream ships first: no ingest/mirror record is accepted while any first-wave
    // platform still lacks its notify record, even for a platform whose own notify shipped.
    let mut interleaved = Milestones::default();
    interleaved
        .record(record(Platform::Email, Stage::NotifyEgress))
        .unwrap();
    assert_eq!(
        interleaved
            .record(record(Platform::Email, Stage::IngestMirror))
            .unwrap_err()
            .outcome(),
        Outcome::CapabilityAbsent
    );
    let mut without_voice = Milestones::default();
    for p in Platform::FIRST_WAVE {
        without_voice
            .record(record(p, Stage::NotifyEgress))
            .unwrap();
    }
    assert!(
        without_voice
            .record(record(Platform::Telegram, Stage::NotifyEgress))
            .is_err()
    );
    for p in Platform::FIRST_WAVE {
        without_voice
            .record(record(p, Stage::IngestMirror))
            .unwrap();
    }
    let mut calls = without_voice.clone();
    assert!(
        calls
            .record(record(Platform::Voice, Stage::IngestMirror))
            .is_err()
    );
    calls
        .record(record(Platform::Voice, Stage::NotifyEgress))
        .unwrap();
    calls
        .record(record(Platform::Voice, Stage::IngestMirror))
        .unwrap();
    for p in [Platform::Matrix, Platform::Telegram] {
        without_voice
            .record(record(p, Stage::NotifyEgress))
            .unwrap();
        without_voice
            .record(record(p, Stage::IngestMirror))
            .unwrap();
    }
}

fn confirmation(
    p: &rtk_proto::Proposal,
    key: &SigningKey,
    device: DeviceId,
    now: Timestamp,
) -> rtk_proto::Signed<rtk_proto::CeremonyConfirmation> {
    rtk_proto::Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: p.id,
            class: p.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(p, &render(p).unwrap()).unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device,
            confirmed_at: now,
        },
        key,
    )
    .unwrap()
}
#[tokio::test]
async fn links_and_operations_require_a_signed_single_use_device_ceremony() {
    let (_dir, store) = store();
    let ids = Identities::new(store.clone());
    let mut rng = SeededRng::from_u64(5);
    let now = Timestamp::from_millis(10000);
    let principal = PrincipalId::from_bytes([1; 16]);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = EnrolledDevice {
        principal,
        device: DeviceId::from_bytes([2; 16]),
        key: key.verifying_key(),
        valid_until: now.saturating_add(DurationMs::from_hours(1)),
    };
    let account = Account {
        platform: Platform::Slack,
        workspace: "team".into(),
        user: "human".into(),
    };
    assert!(matches!(start_offer(None, false), StartOffer::BridgedOnly));
    let (p, code) = ids
        .challenge(
            account.clone(),
            Default::default(),
            principal,
            now,
            &mut rng,
        )
        .await
        .unwrap();
    let c = confirmation(&p, &key, device.device, now);
    assert_eq!(
        ids.confirm_link(p.id, code.as_str(), None, &device, now)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CeremonyRequired
    );
    assert!(
        ids.confirm_link(p.id, "incorrect", Some(&c), &device, now)
            .await
            .is_err()
    );
    let link = ids
        .confirm_link(p.id, code.as_str(), Some(&c), &device, now)
        .await
        .unwrap();
    let mentions = ids
        .slack_mentions("team", "hi <@human> <@unknown> <!channel>")
        .await
        .unwrap();
    assert_eq!(mentions.len(), 1);
    assert_eq!(
        mentions[0].target,
        rtk_proto::MentionTarget::Principal(principal)
    );
    assert!(
        ids.slack_mentions("other-team", "<@human>")
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        ids.confirm_link(p.id, code.as_str(), Some(&c), &device, now)
            .await
            .is_err()
    );
    assert_eq!(
        Identities::new(store).linked(&account).await.unwrap(),
        Some(link.clone())
    );
    // In an encrypted room the ceremony binds the devices that could read the code, and no other.
    let matrix = Account {
        platform: Platform::Matrix,
        workspace: "https://matrix.example".into(),
        user: "@human:matrix.example".into(),
    };
    let keys: BTreeSet<String> = ["cGlubmVk".to_owned()].into();
    let (p, code) = ids
        .challenge(matrix, keys, principal, now, &mut rng)
        .await
        .unwrap();
    assert!(
        rtk_bridges::identity::render(&p)
            .unwrap()
            .contains("\"cGlubmVk\"")
    );
    let c = confirmation(&p, &key, device.device, now);
    let bound = ids
        .confirm_link(p.id, code.as_str(), Some(&c), &device, now)
        .await
        .unwrap();
    assert!(bound.holds(Some("cGlubmVk".into())));
    assert!(!bound.holds(Some("YW5vdGhlcg".into())));
    assert!(!bound.holds(None) && !link.holds(Some("cGlubmVk".into())));
    assert!(
        matches!(start_offer(Some(&link),true),StartOffer::NativeOrBridged{principal:p}if p==principal)
    );
    let p = ids
        .propose_operation(
            Some(principal),
            Operation {
                name: "message.burn".into(),
                args: serde_json::json!({"message":42}),
            },
            TypedBy::Linked(account.clone()),
            now,
            &mut rng,
        )
        .await
        .unwrap();
    assert_eq!(
        ids.confirm_operation(p.id, None, &device, now)
            .await
            .err()
            .unwrap()
            .outcome(),
        Outcome::CeremonyRequired
    );
    let c = confirmation(&p, &key, device.device, now);
    let op = ids
        .confirm_operation(p.id, Some(&c), &device, now)
        .await
        .unwrap();
    assert_eq!(op.principal(), principal);
    assert_eq!(op.operation().name, "message.burn");
    assert!(
        ids.confirm_operation(p.id, Some(&c), &device, now)
            .await
            .is_err()
    );
    let (p, code) = ids
        .challenge(account, Default::default(), principal, now, &mut rng)
        .await
        .unwrap();
    let c = confirmation(&p, &key, device.device, now);
    assert!(
        ids.confirm_link(
            p.id,
            code.as_str(),
            Some(&c),
            &device,
            now.saturating_add(DurationMs::from_mins(6))
        )
        .await
        .is_err()
    );
}

proptest::proptest! {
    #[test]
    fn notice_validation_accepts_only_bounded_closed_json(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..1024)) {
        if let Ok((event,has_sender))=rtk_bridges::notice::validate(&bytes){
            proptest::prop_assert!(bytes.len()<=512);
            let data:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
            if event.as_str() == "secret" {
                proptest::prop_assert_eq!(data.as_object().unwrap().len(),2);
                proptest::prop_assert_eq!(&data["placeholder"], rtk_bridges::outbound::SECRET_PLACEHOLDER);
            } else {
                proptest::prop_assert_eq!(data.as_object().unwrap().len(),4+usize::from(has_sender));
                proptest::prop_assert_eq!(&data["event"],event.as_str());
            }
        }
    }
}

proptest::proptest! {
    #[test]
    fn untrusted_locators_are_bounded_and_round_trip(value in ".{0,600}"){
        if let Ok(locator)=Locator::parse(value){let encoded=serde_json::to_vec(&locator).unwrap();let decoded:Locator=serde_json::from_slice(&encoded).unwrap();proptest::prop_assert_eq!(locator,decoded);}
    }
    #[test]
    fn provider_response_parsers_are_total(body in proptest::collection::vec(proptest::num::u8::ANY,0..8192)){
        for p in Platform::ORDER{let _=rtk_bridges::outbound::post_id(p,&body);}
    }
}

#[test]
fn slack_refusals_are_definitive_except_for_transient_provider_errors() {
    for error in [
        "channel_not_found",
        "msg_too_long",
        "ratelimited",
        "fatal_error",
        "internal_error",
        "service_unavailable",
    ] {
        let body = serde_json::to_vec(&serde_json::json!({"ok":false,"error":error})).unwrap();
        assert_eq!(
            rtk_bridges::outbound::post_id(Platform::Slack, &body)
                .unwrap_err()
                .outcome(),
            if matches!(
                error,
                "ratelimited" | "fatal_error" | "internal_error" | "service_unavailable"
            ) {
                Outcome::TargetUnavailable
            } else {
                Outcome::PolicyDenied
            }
        );
    }
}

#[tokio::test]
async fn child_reads_persisted_loop_record() {
    let Some(path) = std::env::var_os("RTK_BRIDGE_PROCESS_DB") else {
        return;
    };
    let store = BridgeStore::new(rtk_store::EndpointStore::open(path).unwrap(), pool());
    assert!(
        store
            .is_own_post(Platform::Slack, "team", "own-post")
            .await
            .unwrap()
    );
}
#[tokio::test]
async fn loop_tombstone_survives_a_real_process_restart() {
    let (dir, store) = store();
    store
        .remember_post(
            Platform::Slack,
            "team".into(),
            "own-post F1".into(),
            1,
            rtk_types::RegistrationId::from_bytes([8; 16]),
            rtk_types::MessageRef {
                space: SpaceId::from_bytes([1; 16]),
                seq: rtk_types::Seq(9),
                header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
            },
            Timestamp::from_millis(10),
        )
        .await
        .unwrap();
    drop(store);
    let output = tokio::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_reads_persisted_loop_record",
            "--nocapture",
        ])
        .env("RTK_BRIDGE_PROCESS_DB", dir.path().join("bridge.db"))
        .kill_on_drop(true)
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
