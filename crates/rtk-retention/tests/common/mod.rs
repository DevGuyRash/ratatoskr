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
        file_commitment: None,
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
            prior_sequencers: &[],
            broker_key: &self.broker_public,
            devices: &self.devices,
            annotation: &self.annotation,
            envelope: &self.envelope,
            applied_generation: self.envelope.generation,
            effective_burn: &self.header.statement.burn_class,
            recipient_endpoints: &self.endpoints,
            receipts: &self.receipts,
            authorized_burners: &self.burners,
            own_copy_principal: None,
            secret_body: None,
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
            wake_window: None,
            readmitted: None,
            proven_parent: None,
            request_hop_limit: None,
            claim_exhausted: false,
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

pub fn attempt(
    reads: &mut rtk_retention::copy::ReadClaims,
    owner: DeviceId,
) -> Result<rtk_retention::copy::DispatchPermit, rtk_retention::Error> {
    let f = Fixture::new([]);
    let key = if owner == device(1) {
        &f.sender
    } else {
        &f.recipient
    };
    let devices = BTreeMap::from([(
        owner,
        DeviceAuthority {
            principal: reads.principal(),
            key: key.verifying_key(),
        },
    )]);
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::DispatchAttempted,
            ReceiptSubject::Message(reads.target()),
            Issuer::Device(owner),
            time(reads.attempts() as u64),
        )
        .unwrap(),
        key,
    )
    .unwrap();
    reads.record_attempt(&receipt, &devices)
}

// Test the pure precedence rules through the public, message-bound copy boundary.
pub fn evaluate(
    e: &Envelope,
    class: &HeaderBurnClass,
    sequenced: Timestamp,
    now: Timestamp,
    facts: rtk_retention::policy::TriggerFacts,
    pending: Option<rtk_retention::policy::BurnCause>,
) -> Result<rtk_retention::policy::BurnDecision, rtk_retention::Error> {
    assert!(pending.is_none());
    let mut copy = rtk_retention::copy::RecipientCopy::new(
        facts.target().unwrap_or(reference(1)),
        facts.principal().unwrap_or(principal(1)),
        sequenced,
    );
    Ok(copy.evaluate(e, class, now, facts)?.burn)
}

pub fn read_facts(n: u32) -> rtk_retention::policy::TriggerFacts {
    let mut reads = rtk_retention::copy::ReadClaims::new(
        reference(1),
        principal(1),
        &class([BurnTrigger::AfterNReads { n }]),
    )
    .unwrap();
    for _ in 0..n {
        reads.claim(device(1)).unwrap();
        let _permit = attempt(&mut reads, device(1)).unwrap();
        ack_reads(&mut reads, device(1)).unwrap();
    }
    reads.facts()
}

pub fn event_facts(trigger: BurnTrigger) -> rtk_retention::policy::TriggerFacts {
    use rtk_retention::integrity::*;
    let mut f = Fixture::new([trigger]);
    let now = day(1);
    match trigger {
        BurnTrigger::AfterAck => {
            f.receipts
                .push(f.receipt(ReceiptKind::AcknowledgedByAgent, now));
            verify_trigger_authorization(
                &f.header,
                &BurnAuthorization::AcknowledgmentBased {
                    acknowledgments: vec![receipt_digest(&f.receipts[0]).unwrap()],
                },
                &f.context(),
                now,
            )
            .unwrap()
        }
        BurnTrigger::OnOperationalClose | BurnTrigger::OnDisputeClose => {
            let mut close = header([]);
            close.claimed_state_change = Some(StateChange::Cancel);
            let close = Signed::sign(close, &f.sender).unwrap();
            let close_a = annotation(&close, Seq(2), time(1), &f.broker);
            let mut accept = header([]);
            accept.claimed_state_change = Some(StateChange::Accept);
            let accept = Signed::sign(accept, &f.sender).unwrap();
            let accept_a = annotation(&accept, Seq(3), time(2), &f.broker);
            let dispute = trigger == BurnTrigger::OnDisputeClose;
            let state = RequestClosure {
                authenticated: Default::default(),
                request: f.header.statement.request_id,
                transitions: vec![close.digest().unwrap()],
                acceptance_or_lapse: dispute.then(|| accept.digest().unwrap()),
                window_end: dispute.then_some(now),
                operational_closed_at: time(1),
                dispute_closed_at: dispute.then_some(now),
            };
            let records = [
                SequencedHeader {
                    header: &close,
                    annotation: &close_a,
                },
                SequencedHeader {
                    header: &accept,
                    annotation: &accept_a,
                },
            ];
            let mut c = f.context();
            c.state_messages = &records;
            c.request_closure = Some(&state);
            verify_trigger_authorization(
                &f.header,
                &BurnAuthorization::RequestClose {
                    transitions: state.transitions.clone(),
                    acceptance_or_lapse: state.acceptance_or_lapse,
                    window_end: state.window_end,
                },
                &c,
                now,
            )
            .unwrap()
        }
        BurnTrigger::OnSpaceClose => {
            let close = Signed::sign(header([]), &f.sender).unwrap();
            let a = annotation(&close, Seq(2), time(1), &f.broker);
            let records = [SequencedHeader {
                header: &close,
                annotation: &a,
            }];
            let mut c = f.context();
            c.state_messages = &records;
            c.authorized_space_close = Some(close.digest().unwrap());
            verify_trigger_authorization(
                &f.header,
                &BurnAuthorization::SpaceClose {
                    close_statement: *close.digest().unwrap().as_bytes(),
                },
                &c,
                now,
            )
            .unwrap()
        }
        _ => panic!("event helper only for lifecycle/ack triggers"),
    }
}

pub fn explicit_facts(own: bool) -> rtk_retention::policy::TriggerFacts {
    let f = Fixture::new([]);
    let mut c = f.context();
    if own {
        c.own_copy_principal = Some(principal(2));
    }
    let request = Signed::sign(
        BurnRequest {
            target: f.annotation.statement.message_ref(),
            requester: device(if own { 2 } else { 1 }),
            requested_at: time(0),
        },
        if own { &f.recipient } else { &f.sender },
    )
    .unwrap();
    rtk_retention::integrity::verify_trigger_authorization(
        &f.header,
        &BurnAuthorization::Explicit(request),
        &c,
        time(0),
    )
    .unwrap()
}

pub fn secret_body(f: &mut Fixture, expiry: Timestamp) -> SealedBody {
    let body = SealedBody::new(
        Payload::Secret(SecretPayload {
            handle: SecretHandle::new(
                SecretHandleId::from_bytes([5; 16]),
                "secret input".into(),
                SecretKind::Token,
                vec![],
                None,
                expiry,
                vec![],
            ),
            envelopes: vec![],
            policy: vec![],
            authority: None,
        }),
        rtk_crypto::FrankingKey::generate(&mut SeededRng::from_u64(99)),
    );
    let mut h = header([]);
    h.kind = Kind::Secret;
    h.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &h.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    f.header = Signed::sign(h, &f.sender).unwrap();
    f.annotation = annotation(&f.header, Seq(1), time(0), &f.broker);
    body
}

pub fn secret_facts() -> rtk_retention::policy::TriggerFacts {
    let mut f = Fixture::new([]);
    let body = secret_body(&mut f, day(1));
    let mut c = f.context();
    c.secret_body = Some(&body);
    rtk_retention::integrity::verify_trigger_authorization(
        &f.header,
        &BurnAuthorization::TimeBased {
            sequenced_at: time(0),
            fired_at: day(1),
        },
        &c,
        day(1),
    )
    .unwrap()
}

fn acknowledgment(
    target: MessageRef,
    principal: PrincipalId,
    owner: DeviceId,
) -> (Signed<Receipt>, DeviceRoster) {
    let f = Fixture::new([]);
    let key = if owner == device(1) {
        &f.sender
    } else {
        &f.recipient
    };
    let devices = BTreeMap::from([(
        owner,
        DeviceAuthority {
            principal,
            key: key.verifying_key(),
        },
    )]);
    (
        Signed::sign(
            Receipt::new(
                ReceiptKind::AcknowledgedByAgent,
                ReceiptSubject::Message(target),
                Issuer::Device(owner),
                day(1),
            )
            .unwrap(),
            key,
        )
        .unwrap(),
        devices,
    )
}
pub fn ack_copy(copy: &mut rtk_retention::copy::RecipientCopy) -> Result<(), rtk_retention::Error> {
    let (receipt, devices) = acknowledgment(copy.target(), copy.principal(), device(1));
    copy.acknowledge(&receipt, &devices)
}
pub fn ack_reads(
    reads: &mut rtk_retention::copy::ReadClaims,
    owner: DeviceId,
) -> Result<bool, rtk_retention::Error> {
    let (receipt, devices) = acknowledgment(reads.target(), reads.principal(), owner);
    reads.acknowledge(&receipt, &devices)
}

pub fn bind_body(f: &mut Fixture, body: &SealedBody) {
    let mut h = f.header.statement.clone();
    h.kind = body.payload.kind();
    h.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &h.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    f.header = Signed::sign(h, &f.sender).unwrap();
    f.annotation = annotation(
        &f.header,
        f.annotation.statement.seq,
        f.annotation.statement.delivered_at,
        &f.broker,
    );
}
pub fn text_body(text: &str, policy: DerivativePolicy) -> SealedBody {
    let mut body = SealedBody::new(
        Payload::Text(TextPayload {
            text: text.into(),
            supersedes: None,
        }),
        rtk_crypto::FrankingKey::generate(&mut SeededRng::from_u64(91)),
    );
    body.derivative_policy = policy;
    body
}

pub fn append_chain(
    chain: &mut rtk_retention::integrity::SenderChain,
    seq: Seq,
    header: &SignedHeader,
    f: &Fixture,
) -> Result<(), rtk_retention::Error> {
    let annotation = annotation(header, seq, time(0), &f.broker);
    chain.append(
        rtk_retention::integrity::SequencedHeader {
            header,
            annotation: &annotation,
        },
        &f.devices,
        &f.broker_public,
    )
}
