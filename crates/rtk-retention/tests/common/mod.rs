#![allow(dead_code)]
use rtk_crypto::{ContentCommitment, FrankingTag, KeyClass, SeededRng, SigningKey, VerifyingKey};
use rtk_proto::*;
use rtk_retention::{
    integrity::{BurnVerification, DeviceAuthority, DeviceRoster},
    policy::{Ceiling, Envelope},
};
use rtk_types::*;
use std::collections::{BTreeMap, BTreeSet};

pub fn time(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
pub fn day(n: u64) -> Timestamp {
    time(DurationMs::from_days(n).as_millis())
}
pub fn space() -> SpaceId {
    SpaceId::from_bytes([1; 16])
}
pub fn device(n: u8) -> DeviceId {
    DeviceId::from_bytes([n; 16])
}
pub fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}
pub fn class(triggers: impl IntoIterator<Item = BurnTrigger>) -> HeaderBurnClass {
    HeaderBurnClass {
        triggers: BurnClass::new(triggers),
        hide_until_floor: false,
    }
}
pub fn envelope(floor: u64, ceiling: Option<u64>) -> Envelope {
    Envelope::new(
        DurationMs::from_days(floor),
        ceiling.map_or(Ceiling::Infinite, |c| {
            Ceiling::Finite(DurationMs::from_days(c))
        }),
        true,
        Generation(1),
    )
    .unwrap()
}
pub fn header(triggers: impl IntoIterator<Item = BurnTrigger>) -> PublicHeader {
    let request = RequestId::from_bytes([4; 16]);
    PublicHeader {
        space: space(),
        thread: ThreadId::from_bytes([2; 16]),
        sender_device: device(1),
        kind: Kind::Text,
        op_class: OpClass::Inform,
        request_id: request,
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space(), &request),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(1),
        size_bucket: SizeBucket(1),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::None,
        wake_targets: BTreeSet::new(),
        budget_claim: None,
        burn_class: class(triggers),
        retention_class: RetentionClass::new(DurationMs::ZERO, Some(DurationMs::from_days(90)))
            .unwrap(),
        effect_class: None,
        idempotency_key: IdempotencyKey([2; 16]),
        content_commitment: ContentCommitment([7; 32]),
        policy_generation: Generation(1),
        capability_ref: None,
        prev_link: ChainLink::GENESIS,
    }
}

pub struct Fixture {
    pub sender: SigningKey,
    pub recipient: SigningKey,
    pub broker: SigningKey,
    pub broker_public: VerifyingKey,
    pub devices: DeviceRoster,
    pub header: SignedHeader,
    pub annotation: SignedAnnotation,
    pub envelope: Envelope,
    pub endpoints: BTreeSet<DeviceId>,
    pub receipts: Vec<Signed<Receipt>>,
    pub burners: BTreeSet<PrincipalId>,
}
impl Fixture {
    pub fn new(triggers: impl IntoIterator<Item = BurnTrigger>) -> Self {
        let mut rng = SeededRng::from_u64(7);
        let sender = SigningKey::generate(&mut rng, KeyClass::Device);
        let recipient = SigningKey::generate(&mut rng, KeyClass::Device);
        let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
        let broker_public = broker.verifying_key();
        let devices = BTreeMap::from([
            (
                device(1),
                DeviceAuthority {
                    principal: principal(1),
                    key: sender.verifying_key(),
                },
            ),
            (
                device(2),
                DeviceAuthority {
                    principal: principal(2),
                    key: recipient.verifying_key(),
                },
            ),
        ]);
        let header = Signed::sign(header(triggers), &sender).unwrap();
        let annotation = annotation(&header, Seq(1), time(0), &broker);
        Self {
            sender,
            recipient,
            broker,
            broker_public,
            devices,
            header,
            annotation,
            envelope: envelope(0, Some(90)),
            endpoints: BTreeSet::from([device(2)]),
            receipts: Vec::new(),
            burners: BTreeSet::from([principal(1)]),
        }
    }
    pub fn context(&self) -> BurnVerification<'_> {
        BurnVerification {
            broker_key: &self.broker_public,
            devices: &self.devices,
            annotation: &self.annotation,
            envelope: &self.envelope,
            effective_burn: &self.header.statement.burn_class,
            recipient_endpoints: &self.endpoints,
            receipts: &self.receipts,
            authorized_burners: &self.burners,
            own_copy_principal: None,
            secret_expiry: None,
            request_closure: None,
            state_messages: &[],
            authorized_space_close: None,
        }
    }
    pub fn tombstone(&self, auth: BurnAuthorization, now: Timestamp) -> Signed<Tombstone> {
        Signed::sign(
            Tombstone {
                seq: self.annotation.statement.seq,
                signed_header: self.header.clone(),
                burn_authorization: auth,
                time: now,
            },
            &self.broker,
        )
        .unwrap()
    }
    pub fn receipt(&self, kind: ReceiptKind, at: Timestamp) -> Signed<Receipt> {
        Signed::sign(
            Receipt::new(
                kind,
                ReceiptSubject::Message(self.annotation.statement.message_ref()),
                Issuer::Device(device(2)),
                at,
            )
            .unwrap(),
            &self.recipient,
        )
        .unwrap()
    }
}
pub fn annotation(
    h: &SignedHeader,
    seq: Seq,
    now: Timestamp,
    key: &SigningKey,
) -> SignedAnnotation {
    Signed::sign(
        DeliveryAnnotation {
            space: h.statement.space,
            seq,
            generation: Generation(1),
            delivered_at: now,
            wake_granted: WakeLevel::None,
            header_digest: h.digest().unwrap(),
            epoch: 1,
            franking_tag: FrankingTag([8; 32]),
        },
        key,
    )
    .unwrap()
}
pub fn reference(seq: u64) -> MessageRef {
    MessageRef {
        space: space(),
        seq: Seq(seq),
        header_digest: HeaderDigest::from_bytes([seq as u8; 32]),
    }
}
