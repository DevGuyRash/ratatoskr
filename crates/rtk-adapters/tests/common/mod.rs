#![allow(dead_code)]
use std::collections::BTreeSet;

use rtk_crypto::{ContentCommitment, FrankingKey, FrankingTag, KeyClass, SeededRng, SigningKey};
use rtk_proto::*;
use rtk_types::*;

pub fn dispatch(payload: Payload, level: WakeLevel) -> DispatchableMessage {
    dispatch_at(payload, level, 42)
}

pub fn dispatch_at(payload: Payload, level: WakeLevel, seq: u64) -> DispatchableMessage {
    dispatch_for(
        payload,
        level,
        seq,
        BTreeSet::from([
            PrincipalId::from_bytes([5; 16]),
            PrincipalId::from_bytes([6; 16]),
        ]),
    )
}

pub fn dispatch_for(
    payload: Payload,
    level: WakeLevel,
    seq: u64,
    targets: BTreeSet<PrincipalId>,
) -> DispatchableMessage {
    dispatch_trusted(payload, level, seq, targets, TrustFloor::MemberVerified)
}

/// A message whose sender's device says its origin is only as good as `trust`.
pub fn dispatch_trusted(
    payload: Payload,
    level: WakeLevel,
    seq: u64,
    targets: BTreeSet<PrincipalId>,
    trust: TrustFloor,
) -> DispatchableMessage {
    let mut rng = SeededRng::from_u64(42);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
    let handle = match &payload {
        Payload::Secret(secret) => Some(secret.handle.clone()),
        _ => None,
    };
    let kind = payload.kind();
    let mut body = SealedBody::new(payload, FrankingKey::from_bytes([14; 32]));
    body.lineage.trust_floor = trust;
    let (size_bucket, plaintext) = body.to_plaintext(&[]).unwrap();
    let space = SpaceId::from_bytes([1; 16]);
    let request_id = match &body.payload {
        Payload::Progress(progress) => progress.request,
        _ => RequestId::from_bytes([3; 16]),
    };
    let mut header = PublicHeader {
        space,
        thread: ThreadId::from_bytes([2; 16]),
        sender_device: DeviceId::from_bytes([4; 16]),
        kind,
        op_class: OpClass::Inform,
        request_id,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space, &request_id),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket,
        audience: Audience::ThreadSubscribers,
        wake_requested: level,
        wake_targets: if level == WakeLevel::None {
            BTreeSet::new()
        } else {
            targets
        },
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: None,
        idempotency_key: IdempotencyKey([13; 16]),
        file_commitment: None,
        content_commitment: ContentCommitment([0; 32]),
        policy_generation: Generation(0),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    };
    header.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    let signed = Signed::sign(header, &device).unwrap();
    let aad = signed.aad().unwrap();
    let annotation = Signed::sign(
        DeliveryAnnotation {
            wake_window: None,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            claim_exhausted: false,
            space,
            seq: Seq(seq),
            generation: Generation(0),
            delivered_at: Timestamp::from_millis(1),
            wake_granted: level,
            header_digest: signed.digest().unwrap(),
            epoch: 9,
            franking_tag: FrankingTag([0; 32]),
        },
        &broker,
    )
    .unwrap();
    let opened = UnvalidatedMessage::new(annotation, signed, Vec::new())
        .open(
            &broker.verifying_key(),
            &device.verifying_key(),
            &aad,
            &plaintext,
        )
        .unwrap();
    let admission = AdmissionChecked::attest(&opened);
    let honesty = HeaderHonest::check(&opened, None, false).unwrap();
    let request = RequestChecked::not_a_request(&opened).unwrap();
    let consent = ConsentApplied::attest(&opened);
    let validated = ValidatedMessage::new(opened, admission, honesty, request, consent).unwrap();
    let gates = GatesPassed::attest(&validated, level);
    DispatchableMessage::new(validated, gates, handle, None).unwrap()
}

pub fn text(text: &str, level: WakeLevel) -> DispatchableMessage {
    dispatch(
        Payload::Text(TextPayload {
            text: text.to_owned(),
            supersedes: None,
        }),
        level,
    )
}
