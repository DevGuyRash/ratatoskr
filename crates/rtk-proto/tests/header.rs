//! The public header and sealed body contract (§6.3, §6.7, §5 padding, §9.4, §14.8).

mod common;

use std::collections::BTreeSet;

use common::*;
use rtk_crypto::{CryptoError, verify_opening};
use rtk_proto::sign::classes;
use rtk_proto::*;
use rtk_types::{HasOutcome, Kind, OpClass, Outcome, PrincipalId, WakeLevel};

/// The PRD's 24 header fields (§6.3), in its order.
const PRD_HEADER_FIELDS: [&str; 24] = [
    "space",
    "thread",
    "sender_device",
    "kind",
    "op_class",
    "request_id",
    "parent_request",
    "ancestry_digest",
    "hop_count",
    "claimed_state_change",
    "claim_generation",
    "size_bucket",
    "audience",
    "wake_requested",
    "wake_targets",
    "budget_claim",
    "burn_class",
    "retention_class",
    "effect_class",
    "idempotency_key",
    "content_commitment",
    "policy_generation",
    "capability_ref",
    "prev_link",
];

/// The sealed content fields (§6.3) and authenticated lineage (§14.8).
const PRD_BODY_FIELDS: [&str; 11] = [
    "payload",
    "reply_to",
    "quote",
    "reply_depth",
    "mentions",
    "refs",
    "attachments",
    "franking_key",
    "derivative_policy",
    "effect_key",
    "lineage",
];

fn field_names(value: &serde_json::Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("a struct")
        .keys()
        .cloned()
        .collect()
}

#[test]
fn the_header_has_exactly_the_prd_fields_and_no_sealed_structure() {
    let header = header(Kind::Text, OpClass::Inform);
    let fields = field_names(&serde_json::to_value(&header).unwrap());
    let expected: BTreeSet<String> = PRD_HEADER_FIELDS.iter().map(|f| f.to_string()).collect();
    assert_eq!(fields, expected);
    for forbidden in [
        "reply", "quote", "mention", "locator", "refs", "register", "secret",
    ] {
        assert!(
            !fields.iter().any(|f| f.contains(forbidden)),
            "header carries a {forbidden} field"
        );
    }
    // RCE encodes a struct as a map: the first byte is the field count.
    assert_eq!(rtk_codec::to_vec(&header).unwrap()[0], 24);
}

#[test]
fn the_sealed_body_has_exactly_the_prd_fields() {
    let body = full_body();
    let plaintext = body.encode().unwrap();
    assert_eq!(plaintext[0], 11, "content and lineage remain sealed");
    // Every field name appears as a length-prefixed key in the encoding.
    for field in PRD_BODY_FIELDS {
        let mut key = Vec::new();
        rtk_codec::write_bytes(&mut key, field.as_bytes());
        assert!(
            plaintext.windows(key.len()).any(|w| w == key.as_slice()),
            "{field} missing"
        );
    }
}

#[test]
fn reply_mention_locator_and_register_data_never_reach_the_header() {
    let keys = keys();
    let canary = "canary-7f3a";
    let mut body = full_body();
    body.payload = Payload::State(RegisterWrite {
        register: format!("{canary}-register"),
        value: canary.as_bytes().to_vec(),
        if_seq: None,
    });
    body.quote = Some(Quote {
        excerpt: Excerpt::Text(format!("{canary}-quote")),
        excerpt_digest: [0; 32],
    });
    let sent = send(&keys, header(Kind::State, OpClass::Inform), &body, &[1024]);
    // Everything the broker sees: the signed header and the annotation.
    let mut visible = rtk_codec::to_vec(&sent.deliver.header).unwrap();
    visible.extend(rtk_codec::to_vec(&sent.deliver.annotation).unwrap());
    assert!(
        !visible
            .windows(canary.len())
            .any(|w| w == canary.as_bytes())
    );
    // The reply target's digest is sealed too.
    let reply_digest = message_ref().header_digest;
    assert!(
        !visible
            .windows(32)
            .any(|w| w == reply_digest.as_bytes().as_slice())
    );
}

#[test]
fn wake_targets_need_a_wake_and_must_lie_within_an_explicit_audience() {
    let mut header = header(Kind::Text, OpClass::Inform);
    header.wake_requested = WakeLevel::None;
    assert_eq!(
        header.validate(),
        Err(ProtoError::Invalid("header: wake targets without a wake"))
    );
    // Decoding refuses it too.
    let bytes = rtk_codec::to_vec(&header).unwrap();
    assert!(rtk_codec::from_slice::<PublicHeader>(&bytes).is_err());

    let mut header = common::header(Kind::Text, OpClass::Inform);
    header.audience = Audience::Principals(BTreeSet::from([PrincipalId::from_bytes([77; 16])]));
    assert_eq!(
        header.validate(),
        Err(ProtoError::Invalid(
            "header: wake targets outside the audience"
        ))
    );
    header.audience = Audience::Principals(BTreeSet::from([other_principal()]));
    assert_eq!(header.validate(), Ok(()));
}

#[test]
fn hop_counts_follow_the_parent() {
    let mut header = header(Kind::Request, OpClass::Act);
    header.hop_count = 1;
    assert!(header.validate().is_err(), "a root request has hop count 0");
    header.parent_request = Some(rtk_types::RequestId::from_bytes([99; 16]));
    assert_eq!(header.validate(), Ok(()));
    header.hop_count = 0;
    assert!(header.validate().is_err(), "a child is at least one hop");
}

#[test]
fn a_request_header_names_its_effect_class() {
    let mut header = header(Kind::Request, OpClass::Act);
    header.effect_class = None;
    assert_eq!(
        header.validate(),
        Err(ProtoError::Invalid(
            "header: request without an effect class"
        ))
    );
}

#[test]
fn the_franking_commitment_covers_every_header_field_but_itself() {
    let keys = keys();
    let body = full_body();
    let sent = send(&keys, header(Kind::Text, OpClass::Inform), &body, &[]);
    let header = &sent.deliver.header.statement;
    let input = header.commitment_input().unwrap();
    assert_eq!(
        verify_opening(
            &header.content_commitment,
            &body.franking_key,
            &input,
            &body.encode().unwrap()
        ),
        Ok(())
    );

    let mut other = header.clone();
    other.content_commitment = rtk_crypto::ContentCommitment([0xff; 32]);
    assert_eq!(other.commitment_input().unwrap(), input);
    other.hop_count += 1;
    assert_ne!(other.commitment_input().unwrap(), input);
}

#[test]
fn a_header_is_signed_only_by_a_device_and_only_as_a_header() {
    let keys = keys();
    let header = header(Kind::Text, OpClass::Inform);
    let refused = Signed::sign(header.clone(), &keys.broker).unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);

    let signed = Signed::sign(header.clone(), &keys.device).unwrap();
    assert_eq!(signed.verify(&keys.device.verifying_key()), Ok(&header));
    assert_eq!(
        signed.verify(&keys.other_device.verifying_key()),
        Err(ProtoError::Crypto(CryptoError::VerificationFailed))
    );
    // The same signature presented as an approval does not verify.
    assert!(
        keys.device
            .verifying_key()
            .verify(classes::APPROVAL, &header, &signed.signature)
            .is_err()
    );
}

#[test]
fn the_aad_is_the_signed_header_and_the_digest_tracks_every_byte() {
    let keys = keys();
    let sent = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[],
    );
    assert_eq!(sent.aad, rtk_codec::to_vec(&sent.deliver.header).unwrap());
    let digest = sent.deliver.header.digest().unwrap();
    assert_eq!(sent.deliver.annotation.statement.header_digest, digest);
    let mut altered = sent.deliver.header.clone();
    altered.statement.policy_generation = rtk_types::Generation(4);
    assert_ne!(altered.digest().unwrap(), digest);
}

#[test]
fn chain_links_commit_to_position_and_signed_header() {
    let keys = keys();
    let a = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("a"),
        &[],
    )
    .deliver
    .header;
    let b = send(
        &keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("b"),
        &[],
    )
    .deliver
    .header;
    let l1 = ChainLink::GENESIS.next(1, &a).unwrap();
    assert_ne!(l1, ChainLink::GENESIS);
    assert_ne!(l1, ChainLink::GENESIS.next(2, &a).unwrap());
    assert_ne!(l1, ChainLink::GENESIS.next(1, &b).unwrap());
    assert_eq!(l1, ChainLink::GENESIS.next(1, &a).unwrap());
}

#[test]
fn ancestry_digests_chain_from_the_root() {
    let root = AncestryDigest::root(&space(), &request());
    let child_id = rtk_types::RequestId::from_bytes([99; 16]);
    let child = AncestryDigest::child(&root, &child_id);
    assert_ne!(root, child);
    assert_ne!(
        child,
        AncestryDigest::child(&AncestryDigest::root(&space(), &child_id), &child_id)
    );
}

#[test]
fn padded_sizes_fall_only_on_the_configured_buckets() {
    let buckets = [256u32, 1024, 4096];
    assert_eq!(SizeBucket::choose(10, &[]), Some(SizeBucket(10)));
    assert_eq!(SizeBucket::choose(10, &buckets), Some(SizeBucket(256)));
    assert_eq!(SizeBucket::choose(257, &buckets), Some(SizeBucket(1024)));
    // Past the largest bucket, sizes fall on its multiples.
    assert_eq!(SizeBucket::choose(4097, &buckets), Some(SizeBucket(8192)));
    assert_eq!(SizeBucket::choose(8192, &buckets), Some(SizeBucket(8192)));
    assert_eq!(SizeBucket::choose(usize::MAX, &buckets), None);
    for len in [0usize, 1, 100, 300, 2000] {
        let body = text_body(&"x".repeat(len));
        let (bucket, plaintext) = body.to_plaintext(&buckets).unwrap();
        assert!(buckets.contains(&bucket.0));
        assert_eq!(plaintext.len(), bucket.0 as usize);
        let back = SealedBody::from_plaintext(&plaintext).unwrap();
        assert_eq!(
            back.encode().unwrap().as_slice(),
            body.encode().unwrap().as_slice()
        );
    }
    let huge = text_body(&"x".repeat(5000));
    assert_eq!(huge.to_plaintext(&buckets).unwrap().0, SizeBucket(8192));
}

#[test]
fn a_space_chooses_ascending_powers_of_two() {
    assert!(SizeBucket::valid(&rtk_proto::DEFAULT_SIZE_BUCKETS));
    assert!(SizeBucket::valid(&[65_536]));
    for buckets in [
        &[][..],
        &[1],
        &[128],
        &[300],
        &[1024, 256],
        &[256, 256],
        &[131_072],
    ] {
        assert!(!SizeBucket::valid(buckets), "{buckets:?}");
    }
}

#[test]
fn padding_must_be_zero() {
    let (_, plaintext) = text_body("x").to_plaintext(&[1024]).unwrap();
    let mut tampered = plaintext.to_vec();
    *tampered.last_mut().unwrap() = 1;
    assert_eq!(
        SealedBody::from_plaintext(&tampered).unwrap_err(),
        ProtoError::Invalid("sealed body: non-zero padding")
    );
}

#[test]
fn the_body_debug_output_shows_no_content_and_no_keys() {
    let mut body = request_body();
    body.payload = Payload::Text(TextPayload {
        text: "top secret plan".to_owned(),
        supersedes: None,
    });
    let shown = format!("{body:?}");
    assert!(!shown.contains("top secret"));
    assert!(!shown.contains("15, 15"));
    assert!(!shown.contains("0f0f"));
    assert!(shown.contains("effect_key: true"));
}

#[test]
fn the_mention_feedback_key_survives_outbox_framing() {
    let mut body = full_body();
    for key in [None, Some(rtk_crypto::X25519Public::from_bytes([42; 32]))] {
        body.mention_feedback = key;
        let (_, plaintext) = body.to_plaintext(&[]).unwrap();
        let opened = SealedBody::from_plaintext(&plaintext).unwrap();
        assert_eq!(opened.mentions, body.mentions);
        assert_eq!(opened.mention_feedback, key);
    }
}

#[test]
fn a_reply_is_one_reference_into_the_same_space() {
    let body = full_body();
    let plaintext = body.encode().unwrap();
    let back = SealedBody::from_plaintext(&{
        let mut framed = Vec::new();
        rtk_codec::write_bytes(&mut framed, &plaintext);
        framed
    })
    .unwrap();
    assert_eq!(back.reply_to, Some(message_ref()));
    assert_eq!(back.reply_to.unwrap().space, space());
    assert_eq!(back.mentions, body.mentions);
    assert_eq!(back.refs, body.refs);
    assert_eq!(
        back.franking_key.expose_secret(),
        body.franking_key.expose_secret()
    );
    assert_eq!(back.attachments[0].sealed.key.expose_secret(), &[22; 32]);
}

#[test]
fn secret_names_policies_and_uses_never_reach_broker_visible_records() {
    let keys = keys();
    let canary = "canary-secret-9c1";
    let mut secret = secret_payload();
    secret.handle = rtk_types::SecretHandle::new(
        handle_id(),
        format!("{canary}-name"),
        rtk_types::SecretKind::Token,
        vec![rtk_types::HandleUse {
            name: format!("bound:{canary}:get"),
            class: rtk_types::UseClass::Mediated(rtk_types::MraClass::Mra1),
            enforcement: rtk_types::EnforcementClass::X2,
        }],
        None,
        at(1),
        Vec::new(),
    );
    secret.policy = canary.as_bytes().to_vec();
    let body = SealedBody::new(Payload::Secret(secret), franking_key());
    let sent = send(&keys, header(Kind::Secret, OpClass::Inform), &body, &[2048]);

    // What the host sees: the header (`kind: secret`), the annotation, and attempt metadata.
    let mut visible = rtk_codec::to_vec(&sent.deliver.header).unwrap();
    visible.extend(rtk_codec::to_vec(&sent.deliver.annotation).unwrap());
    for (_, event) in evidence_events(&keys) {
        visible.extend(event.to_body().unwrap());
    }
    assert!(
        !visible
            .windows(canary.len())
            .any(|w| w == canary.as_bytes())
    );
    assert_eq!(sent.deliver.header.statement.kind, Kind::Secret);
}

proptest::proptest! {
    #[test]
    fn presentation_proves_the_session_and_device(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(), 1..256)) {
        let key = rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Session);
        let device = rtk_types::DeviceId::from_bytes([1;16]);
        let other = rtk_types::DeviceId::from_bytes([2;16]);
        let token = CapabilityRef(bytes);
        let mut proof = token.clone().present(device, &key).unwrap();
        assert_eq!(proof.presentation(device).unwrap(), Some((key.verifying_key(), token)));
        assert!(proof.presentation(other).is_err());
        *proof.0.last_mut().unwrap() ^= 1;
        assert!(proof.presentation(device).is_err());
    }
}

#[test]
fn a_control_binds_the_exact_encrypted_frame_and_its_header() {
    let keys = keys();
    let key = keys.device.verifying_key();
    let sent = Signed::sign(header(Kind::Control, OpClass::Control), &keys.device).unwrap();
    let mut frame = vec![9; 80];
    sent.bind_frame(&keys.device, &mut frame).unwrap();
    assert_eq!(sent.verify_frame(&key, &frame).unwrap(), &[9; 80]);
    let mut different = sent.clone();
    different.statement.thread = rtk_types::ThreadId::from_bytes([99; 16]);
    assert!(different.verify_frame(&key, &frame).is_err());
    for cut in 0..frame.len() {
        assert!(sent.verify_frame(&key, &frame[..cut]).is_err());
    }
    frame[1] ^= 1;
    assert!(sent.verify_frame(&key, &frame).is_err());
}
