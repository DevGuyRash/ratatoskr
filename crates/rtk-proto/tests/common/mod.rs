//! Deterministic fixtures shared by the integration tests: seeded keys, identifiers, and one
//! sample of every wire structure. Ed25519 signatures are deterministic, so every sample encodes
//! to the same bytes on every run.
#![allow(dead_code)]

use std::collections::BTreeSet;

use rtk_crypto::{
    AttachmentKey, BrokerFrankingKey, ContentCommitment, EffectKey, FrankingContext, FrankingKey,
    FrankingTag, HpkeEnvelope, KeyClass, SealedAttachment, SeededRng, SigningKey, X25519Public,
    broker_tag, commit,
};
use rtk_proto::*;
use rtk_types::{
    AttemptId, BurnClass, BurnTrigger, ClientClass, ConfidentialityLabel, CustodianClass, DeviceId,
    Discoverability, DurationMs, EffectClass, EffectId, Generation, HandleUse, HeaderDigest,
    KeyCustody, Kind, LinkId, LinkLevel, MessageRef, MraClass, OpClass, OrgId, Outcome,
    PrincipalId, ProposalId, RegistrationId, RequestId, RetentionClass, SecretHandle,
    SecretHandleId, SecretKind, Seq, SpaceId, ThreadId, Timestamp, UseClass, WakeLevel, WakeTier,
};
use zeroize::Zeroizing;

/// A fixed point in time for every sample.
pub const T0: Timestamp = Timestamp::from_millis(1_790_000_000_000);

pub fn at(offset_ms: u64) -> Timestamp {
    T0.saturating_add(DurationMs::from_millis(offset_ms))
}

/// Every key the fixtures sign with.
pub struct Keys {
    pub device: SigningKey,
    pub other_device: SigningKey,
    pub broker: SigningKey,
    pub controller: SigningKey,
    pub second_controller: SigningKey,
    pub authority: SigningKey,
    pub recovery: SigningKey,
    pub session: SigningKey,
    pub broker_franking: BrokerFrankingKey,
}

pub fn keys() -> Keys {
    let mut rng = SeededRng::from_u64(7);
    Keys {
        device: SigningKey::generate(&mut rng, KeyClass::Device),
        other_device: SigningKey::generate(&mut rng, KeyClass::Device),
        broker: SigningKey::generate(&mut rng, KeyClass::Broker),
        controller: SigningKey::generate(&mut rng, KeyClass::Controller),
        second_controller: SigningKey::generate(&mut rng, KeyClass::Controller),
        authority: SigningKey::generate(&mut rng, KeyClass::IdentityAuthority),
        recovery: SigningKey::generate(&mut rng, KeyClass::RecoverySigner),
        session: SigningKey::generate(&mut rng, KeyClass::Session),
        broker_franking: BrokerFrankingKey::from_bytes([0x5a; 32]),
    }
}

pub fn space() -> SpaceId {
    SpaceId::from_bytes([1; 16])
}
pub fn thread() -> ThreadId {
    ThreadId::from_bytes([2; 16])
}
pub fn device() -> DeviceId {
    DeviceId::from_bytes([3; 16])
}
pub fn other_device() -> DeviceId {
    DeviceId::from_bytes([4; 16])
}
pub fn principal() -> PrincipalId {
    PrincipalId::from_bytes([5; 16])
}
pub fn other_principal() -> PrincipalId {
    PrincipalId::from_bytes([6; 16])
}
pub fn request() -> RequestId {
    RequestId::from_bytes([7; 16])
}
pub fn org() -> OrgId {
    OrgId::from_bytes([8; 16])
}
pub fn attempt() -> AttemptId {
    AttemptId::from_bytes([9; 16])
}
pub fn effect() -> EffectId {
    EffectId::from_bytes([10; 32])
}
pub fn handle_id() -> SecretHandleId {
    SecretHandleId::from_bytes([11; 16])
}
pub fn message_ref() -> MessageRef {
    MessageRef {
        space: space(),
        seq: Seq(41),
        header_digest: HeaderDigest::from_bytes([12; 32]),
    }
}
pub fn broker_id(keys: &Keys) -> BrokerId {
    BrokerId::from_key(&keys.broker.verifying_key())
}

/// A header for `kind` before its bucket, commitment, and signature are filled in.
pub fn header(kind: Kind, op_class: OpClass) -> PublicHeader {
    let effect_class = (kind == Kind::Request).then_some(EffectClass::E3);
    PublicHeader {
        space: space(),
        thread: thread(),
        sender_device: device(),
        kind,
        op_class,
        request_id: request(),
        parent_request: None,
        ancestry_digest: AncestryDigest::root(&space(), &request()),
        hop_count: 0,
        claimed_state_change: None,
        claim_generation: Generation(0),
        size_bucket: SizeBucket(0),
        audience: Audience::ThreadSubscribers,
        wake_requested: WakeLevel::Normal,
        wake_targets: BTreeSet::from([other_principal()]),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class,
        idempotency_key: IdempotencyKey([13; 16]),
        file_commitment: None,
        content_commitment: ContentCommitment([0; 32]),
        policy_generation: Generation(3),
        capability_ref: Some(CapabilityRef(vec![0xca, 0xfe])),
        prev_link: ChainLink::GENESIS,
    }
}

pub fn franking_key() -> FrankingKey {
    FrankingKey::from_bytes([14; 32])
}

pub fn text_body(text: &str) -> SealedBody {
    SealedBody::new(
        Payload::Text(TextPayload {
            text: text.to_owned(),
            supersedes: None,
        }),
        franking_key(),
    )
}

pub fn request_body() -> SealedBody {
    let mut body = SealedBody::new(
        Payload::Request(RequestPayload {
            feedback_key: None,
            independently_reproducible_evidence: false,
            op: "webhook.deliver".to_owned(),
            args: vec![1, 2, 3],
            deadline: at(60_000),
        }),
        franking_key(),
    );
    body.effect_key = Some(EffectKey::from_bytes([15; 32]));
    body
}

pub fn secret_handle() -> SecretHandle {
    SecretHandle::new(
        handle_id(),
        "deploy token".to_owned(),
        SecretKind::Token,
        vec![HandleUse {
            name: "bound:github:get_repo".to_owned(),
            class: UseClass::Mediated(MraClass::Mra1),
            enforcement: rtk_types::EnforcementClass::X2,
        }],
        Some(5),
        at(86_400_000),
        Vec::new(),
    )
}

pub fn secret_payload() -> SecretPayload {
    SecretPayload {
        handle: secret_handle(),
        envelopes: vec![SecretEnvelope {
            device: other_device(),
            custodian_key: X25519Public::from_bytes([16; 32]),
            envelope: HpkeEnvelope {
                enc: [17; 32],
                ciphertext: vec![18; 24],
            },
        }],
        policy: vec![0xb1, 0x5c],
        authority: None,
    }
}

/// A body with every sealed field filled in.
pub fn full_body() -> SealedBody {
    let mut body = text_body("see the plan, @planner");
    body.reply_to = Some(message_ref());
    body.quote = Some(Quote {
        excerpt: Excerpt::Text("the plan".to_owned()),
        excerpt_digest: [19; 32],
    });
    body.reply_depth = 2;
    body.mentions = vec![
        Mention {
            target: MentionTarget::Role {
                role: "role:planner".to_owned(),
                membership_epoch: 4,
            },
            start: 13,
            end: 21,
        },
        Mention {
            target: MentionTarget::Principal(other_principal()),
            start: 0,
            end: 3,
        },
    ];
    body.refs = vec![Locator {
        key_id: LocatorKeyId([20; 16]),
        sealed: vec![21; 40],
    }];
    body.attachments = vec![Attachment {
        expires_after: None,
        expires_at: None,
        sealed: SealedAttachment {
            key: AttachmentKey::from_bytes([22; 32]),
            ciphertext_hash: [23; 32],
        },
        size: 1024,
        name: "plan.md".to_owned(),
        media_type: "text/markdown".to_owned(),
    }];
    body.derivative_policy = DerivativePolicy {
        quote: DerivativeValue::Allow,
        bridge_platforms: BTreeSet::from(["slack".to_owned()]),
        ..DerivativePolicy::default()
    };
    body
}

/// One payload of every kind.
pub fn payloads(keys: &Keys) -> Vec<(&'static str, Payload)> {
    vec![
        (
            "text",
            Payload::Text(TextPayload {
                text: "hello".to_owned(),
                supersedes: Some(message_ref()),
            }),
        ),
        (
            "request",
            Payload::Request(RequestPayload {
                feedback_key: None,
                independently_reproducible_evidence: false,
                op: "webhook.deliver".to_owned(),
                args: vec![1, 2, 3],
                deadline: at(60_000),
            }),
        ),
        (
            "result",
            Payload::Result(ResultPayload {
                possible_duplicates: 0,
                output_unavailable: false,
                request: request(),
                status: ResultStatus::Failed(Outcome::BudgetDenied),
                output: vec![4],
            }),
        ),
        (
            "progress",
            Payload::Progress(ProgressPayload {
                request: request(),
                note: "halfway".to_owned(),
            }),
        ),
        (
            "notice",
            Payload::Notice(NoticePayload {
                safety: false,
                text: "maintenance".to_owned(),
                scope: "space".to_owned(),
                expiry: at(3_600_000),
                supersedes: None,
            }),
        ),
        (
            "defect-report",
            Payload::DefectReport(DefectReport {
                target: "builder".to_owned(),
                steps: vec!["run".to_owned()],
                observed: "crash".to_owned(),
                expected: "build".to_owned(),
                severity: Severity::High,
                fingerprint: "e42".to_owned(),
            }),
        ),
        (
            "interrupt",
            Payload::Interrupt(InterruptPayload {
                request: Some(request()),
                reason: "andon".to_owned(),
                deadline: at(5_000),
            }),
        ),
        (
            "control-cancel",
            Payload::Control(ControlPayload::Cancel { request: request() }),
        ),
        (
            "control-andon",
            Payload::Control(ControlPayload::Andon {
                scope: AndonScope::Thread(thread()),
                control: AndonControl::PauseDispatch,
                raised: true,
            }),
        ),
        (
            "control-attempt",
            Payload::Control(ControlPayload::Attempt(
                Signed::sign(attempt_record(), &keys.device).unwrap(),
            )),
        ),
        (
            "control-outcome-details",
            Payload::Control(ControlPayload::OutcomeDetails {
                attempt_id: attempt(),
                details: vec![5, 6],
            }),
        ),
        (
            "control-domain",
            Payload::Control(ControlPayload::Domain {
                name: "locator-key".to_owned(),
                body: vec![7],
            }),
        ),
        (
            "checkpoint",
            Payload::Checkpoint(Signed::sign(checkpoint(), &keys.device).unwrap()),
        ),
        (
            "receipt",
            Payload::Receipt(Signed::sign(device_receipt(), &keys.device).unwrap()),
        ),
        ("report", Payload::Report(vec![8, 9])),
        (
            "reaction",
            Payload::Reaction(Reaction {
                target: message_ref(),
                token: ReactionToken::Agree,
            }),
        ),
        (
            "approval-request",
            Payload::ApprovalRequest(ApprovalRequestPayload {
                op: "bridge.attach".to_owned(),
                args: vec![10],
                scope: ApprovalScope::Resolved(vec![(Seq(1), HeaderDigest::from_bytes([24; 32]))]),
                request_id: request(),
                request_generation: Generation(1),
            }),
        ),
        (
            "approval",
            Payload::Approval(Signed::sign(approval(), &keys.device).unwrap()),
        ),
        ("introduction", Payload::Introduction(vec![11])),
        ("join-request", Payload::JoinRequest(vec![12])),
        ("secret", Payload::Secret(secret_payload())),
        (
            "state",
            Payload::State(RegisterWrite {
                register: "plan".to_owned(),
                value: b"ship it".to_vec(),
                if_seq: Some(Seq(40)),
            }),
        ),
        (
            "external",
            Payload::External(ExternalPayload {
                source: "github".to_owned(),
                event_id: "evt-1".to_owned(),
                content: b"{}".to_vec(),
                received_at: T0,
            }),
        ),
        (
            "extension",
            Payload::Extension {
                kind: "acme.poll".parse().unwrap(),
                body: vec![13],
            },
        ),
    ]
}

/// A message as a sender produces it and an endpoint receives it, with what MLS would hand back.
pub struct Sent {
    pub deliver: Deliver,
    pub aad: Vec<u8>,
    pub plaintext: Zeroizing<Vec<u8>>,
}

/// Fill in the header's bucket and commitment for `body`, sign it with the device key, and
/// annotate it with the broker key. MLS is simulated: the AAD is the signed header and the
/// plaintext is the padded body.
pub fn send(keys: &Keys, mut header: PublicHeader, body: &SealedBody, buckets: &[u32]) -> Sent {
    let (bucket, plaintext) = body.to_plaintext(buckets).unwrap();
    header.size_bucket = bucket;
    if body.file_opening.is_some() {
        header.file_commitment = body.file_commitment().unwrap();
    }
    let commitment = commit(
        &body.franking_key,
        &header.commitment_input().unwrap(),
        &body.encode().unwrap(),
    );
    header.content_commitment = commitment;
    let signed = Signed::sign(header, &keys.device).unwrap();
    let digest = signed.digest().unwrap();
    let annotation = DeliveryAnnotation {
        wake_window: None,
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        claim_exhausted: false,
        space: space(),
        seq: Seq(42),
        generation: Generation(2),
        delivered_at: at(1_000),
        wake_granted: WakeLevel::Normal,
        header_digest: digest,
        epoch: 9,
        franking_tag: broker_tag(
            &keys.broker_franking,
            &commitment,
            &FrankingContext {
                sender: device(),
                space: space(),
                epoch: 9,
                seq: Seq(42),
            },
        ),
    };
    let aad = signed.aad().unwrap();
    Sent {
        deliver: Deliver {
            annotation: Signed::sign(annotation, &keys.broker).unwrap(),
            header: signed,
            mls: vec![0xee; 64],
        },
        aad,
        plaintext,
    }
}

pub fn attempt_record() -> AttemptRecord {
    AttemptRecord {
        attempt_id: attempt(),
        effect_id: effect(),
        request_id: request(),
        claim_generation: Generation(1),
        effect_class: EffectClass::E3,
        executor: device(),
        time: at(2_000),
        disclosure_ref: None,
        args_commitment: ArgsCommitment([25; 32]),
    }
}

pub fn disclosing_attempt_record() -> AttemptRecord {
    AttemptRecord {
        disclosure_ref: Some(LedgerId([26; 16])),
        ..attempt_record()
    }
}

pub fn disclosure_intent() -> DisclosureIntent {
    DisclosureIntent {
        webhook: None,
        ledger_id: LedgerId([26; 16]),
        attempt_id: attempt(),
        space: space(),
        object: DisclosedObject::Message(message_ref()),
        path: DisclosurePath::Webhook,
        recipient_class: RecipientClass::NamedSink,
        host_operated: false,
        actor: device(),
        time: at(2_000),
        expiry: None,
    }
}

pub fn outcome_record() -> OutcomeRecord {
    OutcomeRecord {
        attempt_id: attempt(),
        effect_id: effect(),
        request_id: request(),
        claim_generation: Generation(1),
        executor: device(),
        time: at(3_000),
        status: OutcomeStatus::Done,
        details_seq: Some(Seq(43)),
        disclosure_state: Some(DisclosureState::EndpointClaimed),
    }
}

pub fn reconciliation_record() -> ReconciliationRecord {
    ReconciliationRecord {
        attempt_id: attempt(),
        effect_id: effect(),
        request_id: request(),
        resolution: Resolution::ConfirmedNotDone,
        reconciler: other_device(),
        time: at(4_000),
        ceremony: None,
        next_attempt_epoch: Some(1),
    }
}

pub fn approval() -> Approval {
    Approval {
        space_id: space(),
        policy_generation: Generation(3),
        op_id: "bridge.attach".to_owned(),
        op_digest: operation_digest("bridge.attach", &[10]).unwrap(),
        args_digest: args_digest(&[10]).unwrap(),
        scope_digest: ApprovalScope::Standing {
            selector: "thread:ops".to_owned(),
            reach_bound: 100,
            expiry: at(86_400_000),
        }
        .digest()
        .unwrap(),
        request_id: request(),
        request_generation: Generation(1),
        approver_principal: other_principal(),
        decision: ApprovalDecision::Approve,
        not_before: T0,
        expiry: at(3_600_000),
    }
}

pub fn device_receipt() -> Receipt {
    Receipt::new(
        ReceiptKind::Validated,
        ReceiptSubject::Message(message_ref()),
        Issuer::Device(device()),
        at(1_500),
    )
    .unwrap()
}

pub fn broker_receipt(keys: &Keys) -> Receipt {
    Receipt::new(
        ReceiptKind::AcceptedByBroker,
        ReceiptSubject::Message(message_ref()),
        Issuer::Broker(broker_id(keys)),
        at(1_000),
    )
    .unwrap()
}

pub fn checkpoint() -> Checkpoint {
    Checkpoint {
        readmission: None,
        burns: None,
        later_holders: Vec::new(),
        space: space(),
        position: Seq(42),
        chain_heads: vec![ChainHead {
            sender: device(),
            position: 7,
            link: ChainLink([27; 32]),
        }],
        epoch: 9,
        epoch_authenticator: [28; 32],
        signer: device(),
    }
}

pub fn burn_authorizations(keys: &Keys) -> Vec<BurnAuthorization> {
    vec![
        BurnAuthorization::TimeBased {
            sequenced_at: T0,
            fired_at: at(10_000),
        },
        BurnAuthorization::AcknowledgmentBased {
            acknowledgments: vec![[29; 32]],
        },
        BurnAuthorization::PerPrincipal {
            view_claims: vec![[30; 32]],
        },
        BurnAuthorization::Explicit(
            Signed::sign(
                BurnRequest {
                    target: message_ref(),
                    requester: device(),
                    requested_at: at(9_000),
                },
                &keys.device,
            )
            .unwrap(),
        ),
        BurnAuthorization::Ceiling {
            policy_generation: Generation(3),
        },
        BurnAuthorization::RequestClose {
            transitions: vec![HeaderDigest::from_bytes([31; 32])],
            acceptance_or_lapse: Some(HeaderDigest::from_bytes([32; 32])),
            window_end: Some(at(20_000)),
        },
        BurnAuthorization::SpaceClose {
            close_statement: [33; 32],
        },
    ]
}

pub fn tombstone(keys: &Keys) -> Tombstone {
    let sent = send(
        keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("x"),
        &[],
    );
    Tombstone {
        seq: Seq(42),
        signed_header: sent.deliver.header,
        burn_authorization: burn_authorizations(keys).remove(0),
        time: at(10_000),
    }
}

pub fn evidence_events(keys: &Keys) -> Vec<(&'static str, EvidenceEvent)> {
    vec![
        (
            "attempt",
            EvidenceEvent::Attempt(Box::new(
                AttemptEvent::new(
                    Signed::sign(attempt_record(), &keys.device).unwrap(),
                    None,
                    BTreeSet::new(),
                )
                .unwrap(),
            )),
        ),
        (
            "attempt-with-disclosure",
            EvidenceEvent::Attempt(Box::new(
                AttemptEvent::new(
                    Signed::sign(disclosing_attempt_record(), &keys.device).unwrap(),
                    Some(Signed::sign(disclosure_intent(), &keys.device).unwrap()),
                    BTreeSet::from([Signed::sign(approval(), &keys.device)
                        .unwrap()
                        .digest()
                        .unwrap()]),
                )
                .unwrap(),
            )),
        ),
        (
            "outcome",
            EvidenceEvent::Outcome(Signed::sign(outcome_record(), &keys.device).unwrap()),
        ),
        (
            "reconciliation",
            EvidenceEvent::Reconciliation(
                Signed::sign(reconciliation_record(), &keys.other_device).unwrap(),
            ),
        ),
        (
            "approval-consumption",
            EvidenceEvent::ApprovalConsumption(ApprovalConsumption {
                approval: ApprovalDigest([34; 32]),
                request_id: request(),
                consumer: device(),
                time: at(5_000),
            }),
        ),
    ]
}

pub fn controller_statement(body: ControllerStatementBody) -> ControllerStatement {
    ControllerStatement {
        principal: principal(),
        body,
        signed_at: at(6_000),
    }
}

pub fn consent_manifest() -> ConsentManifest {
    ConsentManifest {
        principal: principal(),
        version: 4,
        base_version: Some(3),
        rules: vec![
            ConsentRule::new(
                ConsentSubject::Anyone,
                ConsentAction::Wake,
                ConsentDecision::Allow,
                Some(WakeLevel::Normal),
                ConsentScope::Space(space()),
                Some(at(86_400_000)),
                false,
                None,
                None,
            )
            .unwrap(),
            ConsentRule::new(
                ConsentSubject::ViaBridge,
                ConsentAction::Contact,
                ConsentDecision::Deny,
                None,
                ConsentScope::Global,
                None,
                true,
                Some(BridgeTarget::Platform {
                    platform: "slack".to_owned(),
                    operator: "acme".to_owned(),
                }),
                None,
            )
            .unwrap(),
        ],
        issued_at: at(6_000),
    }
}

pub fn controller_bodies() -> Vec<(&'static str, ControllerStatementBody)> {
    vec![
        (
            "consent-narrow",
            ControllerStatementBody::ConsentNarrow(consent_manifest()),
        ),
        (
            "consent-loosen",
            ControllerStatementBody::ConsentLoosen(consent_manifest()),
        ),
        (
            "consent-replace",
            ControllerStatementBody::ConsentReplace(consent_manifest()),
        ),
        (
            "controller-change",
            ControllerStatementBody::ControllerChange {
                base_version: 1,
                change: ControllerSetChange::SetThresholds {
                    use_threshold: 1,
                    change_threshold: 2,
                },
                proposed_at: at(6_000),
            },
        ),
        ("veto", ControllerStatementBody::Veto { change: [35; 32] }),
        (
            "derivative-relax",
            ControllerStatementBody::DerivativeRelax {
                target: message_ref(),
                policy: DerivativePolicy::default(),
            },
        ),
        (
            "derivative-loosen",
            ControllerStatementBody::DerivativeLoosen {
                space: space(),
                base: 7,
                value: DerivativeValue::Allow,
            },
        ),
        (
            "mention-pull",
            ControllerStatementBody::MentionPull {
                space: space(),
                sender: principal(),
                device: device(),
                base: 2,
                expiry: at(86_400_000),
            },
        ),
        (
            "bridge-opt-in",
            ControllerStatementBody::BridgeOptIn {
                target: BridgeTarget::Attachment(RegistrationId::from_bytes([36; 16])),
                space: Some(space()),
                expiry: at(86_400_000),
            },
        ),
        (
            "ask-answer",
            ControllerStatementBody::AskAnswer {
                proposal: ProposalId::from_bytes([37; 16]),
                answer: AskAnswer::Allow,
            },
        ),
        (
            "reveal",
            ControllerStatementBody::Reveal {
                secret: handle_id(),
            },
        ),
        (
            "role-binding",
            ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: KeyMaterial::Ssh("ssh-ed25519 AAAA test".to_owned()),
                validity_start: T0,
                expiry: at(86_400_000),
                status_sources: vec!["wkd".to_owned()],
            }),
        ),
        ("consent-reset", consent_reset()),
        ("consent-sealed", sealed(consent_reset(), 41)),
    ]
}

pub fn consent_reset() -> ControllerStatementBody {
    ControllerStatementBody::ConsentReset {
        follows: Some([40; 32]),
        manifest: ConsentManifest {
            base_version: None,
            ..consent_manifest()
        },
    }
}

/// `body` as it is signed for the journal, with what it says beside it.
pub fn sealed(body: ControllerStatementBody, seed: u64) -> ControllerStatementBody {
    body.sealed(&mut SeededRng::from_u64(seed)).unwrap()
}

pub fn authority_events(keys: &Keys) -> Vec<(&'static str, AuthorityEvent)> {
    let change = SignedControllerStatement::sign_ed25519(
        controller_statement(controller_bodies().remove(3).1),
        &[&keys.controller, &keys.second_controller],
    )
    .unwrap();
    let consent = SignedControllerStatement::sign_ed25519(
        controller_statement(sealed(consent_reset(), 41)),
        &[&keys.controller, &keys.second_controller],
    )
    .unwrap();
    let veto = SignedControllerStatement::sign_ed25519(
        controller_statement(ControllerStatementBody::Veto {
            change: change.digest().unwrap(),
        }),
        &[&keys.second_controller],
    )
    .unwrap();
    vec![
        (
            "revocation",
            AuthorityEvent::Revocation {
                id: RevocationId([38; 16]),
                target: RevocationTarget::Device {
                    principal: principal(),
                    device: device(),
                },
                compromised_since: Some(T0),
                at: at(7_000),
            },
        ),
        (
            "role-downgrade",
            AuthorityEvent::RoleDowngrade {
                space: space(),
                role: "role:planner".to_owned(),
                version: 2,
                document: vec![39],
            },
        ),
        (
            "controller-set-change",
            AuthorityEvent::ControllerSetChange(change),
        ),
        (
            "consent-change",
            AuthorityEvent::ControllerSetChange(consent.closed()),
        ),
        ("controller-veto", AuthorityEvent::ControllerVeto(veto)),
        (
            "burn",
            AuthorityEvent::Burn(tombstone(keys).notice().unwrap()),
        ),
        (
            "device-removal",
            AuthorityEvent::DeviceRemoval {
                principal: principal(),
                device: device(),
            },
        ),
        (
            "custodian-key-revocation",
            AuthorityEvent::CustodianKeyRevocation {
                principal: principal(),
                device: device(),
                custodian_key: X25519Public::from_bytes([40; 32]),
            },
        ),
        (
            "policy-generation",
            AuthorityEvent::PolicyGeneration {
                space: space(),
                generation: Generation(4),
                policy: vec![41],
            },
        ),
        (
            "consent-generation",
            AuthorityEvent::ConsentGeneration {
                space: space(),
                principal: principal(),
                generation: 5,
            },
        ),
        (
            "visibility-change",
            AuthorityEvent::VisibilityChange {
                target: VisibilityTarget::Space(space()),
                visibility: Discoverability::Listed,
            },
        ),
        (
            "sequencer-generation",
            AuthorityEvent::SequencerGeneration {
                space: space(),
                generation: Generation(3),
                broker: broker_id(keys),
                succession: Some([42; 32]),
            },
        ),
        (
            "kt-head",
            AuthorityEvent::KtHead {
                org: org(),
                tree_size: 1_000,
                root_hash: [43; 32],
            },
        ),
        (
            "link-ended",
            AuthorityEvent::LinkEnded {
                space: space(),
                link: LinkId::from_bytes([44; 16]),
                end: LinkEnd::Revoked,
            },
        ),
        (
            "registration-declared",
            AuthorityEvent::RegistrationDeclared {
                device: None,
                space: space(),
                registration: RegistrationId::from_bytes([45; 16]),
                kind: RegistrationKind::Notify,
                registrant: principal(),
            },
        ),
        (
            "registration-removed",
            AuthorityEvent::RegistrationRemoved {
                space: space(),
                registration: RegistrationId::from_bytes([45; 16]),
                kind: RegistrationKind::Bridge,
            },
        ),
        (
            "consent-filter-change",
            AuthorityEvent::ConsentFilterChange {
                principal: principal(),
                version: 2,
                filter: vec![46],
            },
        ),
        (
            "quiet-hours-change",
            AuthorityEvent::QuietHoursChange {
                principal: principal(),
                at: T0,
                hours: Some(rtk_types::QuietHours {
                    from_minute: 22 * 60,
                    until_minute: 7 * 60,
                    utc_offset_minutes: -420,
                    ceiling: rtk_types::WakeLevel::Urgent,
                }),
            },
        ),
        ("tombstones-compacted", tombstones_compacted(keys)),
    ]
}

/// A device that joined at position 40 agreed to reduce one deletion before that and one after.
pub fn tombstones_compacted(keys: &Keys) -> AuthorityEvent {
    let certificate = device_certificate(keys, Admitter::RecoverySigner(principal()));
    let compaction = Compaction {
        space: space(),
        through: Seq(43),
        chain_heads: checkpoint().chain_heads,
        records: [(39, 45), (42, 46)]
            .map(|(seq, link)| CompactTombstone {
                seq: Seq(seq),
                link: ChainLink([link; 32]),
            })
            .into(),
    };
    let agreed = compaction.statement(Seq(40), device()).unwrap();
    AuthorityEvent::TombstonesCompacted {
        compaction: Box::new(compaction),
        signers: vec![CompactSigner {
            certificate: Signed::sign(certificate, &keys.recovery).unwrap(),
            statement: Signed::sign(agreed, &keys.device).unwrap(),
        }],
    }
}

pub fn device_certificate(keys: &Keys, admitted_by: Admitter) -> DeviceCertificate {
    DeviceCertificate {
        device: device(),
        principal: principal(),
        device_key: keys.device.verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by,
        issued_at: T0,
    }
}

pub fn principal_credential(keys: &Keys) -> PrincipalCredential {
    PrincipalCredential {
        agent_of: None,
        may_add_agents: false,
        recovery_receipts: Vec::new(),
        external_roles: Vec::new(),
        enrollment_passkey: None,
        reissued: false,
        home_nonce: None,
        principal_id: principal(),
        kind: PrincipalKind::Agent,
        org: org(),
        handle: Some("builder@example.org".to_owned()),
        controller_set: Some(
            ControllerSet::new(
                1,
                vec![
                    KeyMaterial::Ed25519(keys.controller.verifying_key()),
                    KeyMaterial::Ed25519(keys.second_controller.verifying_key()),
                ],
                1,
                2,
            )
            .unwrap(),
        ),
        objection_windows: Default::default(),
        issued_at: T0,
        expiry: at(86_400_000),
    }
}

pub fn custodian_key_certificate() -> CustodianKeyCertificate {
    CustodianKeyCertificate {
        device: device(),
        custodian_key: X25519Public::from_bytes([47; 32]),
        custodian_class: CustodianClass::Sc2,
        issued_at: T0,
    }
}

pub fn join_consent() -> JoinConsent {
    JoinConsent {
        space: space(),
        key_package_ref: KeyPackageRef([48; 32]),
        inviter_principal: other_principal(),
        expiry: at(600_000),
        redemption: None,
    }
}

/// The capability identifiers this test endpoint and broker offer: every active mandatory one
/// plus `register`.
pub fn offer_ids() -> Vec<rtk_types::CapabilityId> {
    let mut ids: Vec<_> = mandatory().map(|def| def.capability_id()).collect();
    ids.push("register".parse().unwrap());
    ids
}

/// A complete, valid session handshake between the fixture device and broker.
pub struct Handshake {
    pub hello: ClientHello,
    pub challenge: Signed<BrokerChallenge>,
    pub prove: SessionProve,
}

pub fn handshake(keys: &Keys, exporter: Option<[u8; 32]>) -> Handshake {
    let hello = ClientHello {
        device: device(),
        session_key: keys.session.verifying_key(),
        nonce: [49; 32],
        offer: CapabilityOffer::local(offer_ids()).unwrap(),
    };
    let broker_offer = CapabilityOffer::local(offer_ids()).unwrap();
    let selection = negotiate(&broker_offer, &hello.offer).unwrap();
    let challenge = Signed::sign(
        BrokerChallenge {
            broker: broker_id(keys),
            session: SessionId([50; 16]),
            hello: hello.digest().unwrap(),
            nonce: [51; 32],
            offer: broker_offer,
            selection,
            issued_at: T0,
            key_changes: Vec::new(),
        },
        &keys.broker,
    )
    .unwrap();
    let proof = SessionProof {
        device: device(),
        session: SessionId([50; 16]),
        session_key: keys.session.verifying_key(),
        transcript: transcript(&hello, &challenge).unwrap(),
        tls_exporter: exporter,
        expires: at(3_600_000),
    };
    let prove = SessionProve {
        proof: Signed::sign(proof, &keys.device).unwrap(),
        certificate: Signed::sign(
            device_certificate(keys, Admitter::Device(other_device())),
            &keys.other_device,
        )
        .unwrap(),
        credential: Signed::sign(principal_credential(keys), &keys.authority).unwrap(),
        authority: None,
        home: None,
    };
    Handshake {
        hello,
        challenge,
        prove,
    }
}

pub fn stamp() -> FreshnessStamp {
    FreshnessStamp {
        sequencer_generation: Generation(2),
        policy_generation: Generation(3),
        burn_feed_head: FeedHead {
            position: 10,
            hash: [52; 32],
        },
        revocation_feed_head: FeedHead {
            position: 20,
            hash: [53; 32],
        },
        kt_head: KtTreeHead {
            tree_size: 1_000,
            root_hash: [54; 32],
        },
        exported_at: at(8_000),
    }
}

pub fn bundle_items(keys: &Keys) -> Vec<BundleItem> {
    let sent = send(
        keys,
        header(Kind::Text, OpClass::Inform),
        &text_body("offline"),
        &[],
    );
    vec![
        BundleItem::Sequenced(sent.deliver.clone()),
        BundleItem::Welcome {
            space: space(),
            invitee: other_device(),
            mls: vec![55; 16],
        },
        BundleItem::Secret(secret_payload()),
        BundleItem::Outbound(SendMessage {
            file_instruction: None,
            audit: None,
            parent_proof: None,
            header: sent.deliver.header,
            mls: vec![56; 16],
            device_generation: 12,
        }),
    ]
}

pub fn bundle(keys: &Keys) -> Bundle {
    Bundle::seal(
        &keys.device,
        device(),
        space(),
        stamp(),
        1,
        1,
        bundle_items(keys),
    )
    .unwrap()
}

pub fn card() -> Card {
    Card {
        subject: CardSubject::Space(space()),
        version: 1,
        name: "Builders".to_owned(),
        description: "We build things.".to_owned(),
        capabilities: vec!["register".parse().unwrap()],
        accepted_operations: vec!["build.run".to_owned()],
        join_mode: Some(JoinMode::RequestToJoin),
        admission_key: Some(X25519Public::from_bytes([57; 32])),
        label: Some(ConfidentialityLabel::Sealed),
        label_history: "sealed since creation".to_owned(),
        owner: principal(),
        egress: Some(EgressSummary {
            bridges: vec![CardBridge {
                platform: "slack".to_owned(),
                mode: BridgeMode::Mirror,
            }],
            webhooks: 1,
            notify_registrations: 0,
        }),
        availability: Some(CardAvailability {
            wake_tier: Some(WakeTier::B),
            declared_enforcement: None,
            declared_reach: None,
        }),
        gateway: None,
        handle: None,
        issued_at: T0,
    }
}

pub fn proposal() -> Proposal {
    Proposal {
        id: ProposalId::from_bytes([58; 16]),
        class: CeremonyClass::HumanApproval,
        principal: principal(),
        decision: rtk_codec::to_vec(&approval()).unwrap(),
        created_at: T0,
        expiry: at(600_000),
    }
}

pub fn use_request(keys: &Keys) -> UseRequest {
    UseRequest {
        handle: handle_id(),
        use_name: "bound:github:get_repo".to_owned(),
        parameters: vec![59],
        space: space(),
        request_id: request(),
        effect: UseEffect::Journaled {
            class: ExternalClass::E3,
            attempt_id: attempt(),
            ext_key: ExtKey([60; 32]),
            claim_generation: None,
        },
        clause: "bound:github:get_repo".to_owned(),
        nonce: [61; 32],
        cell_key: keys.session.verifying_key(),
        attestation: vec![62],
        on_behalf_of: None,
    }
}

pub fn burn_class_view_once() -> HeaderBurnClass {
    HeaderBurnClass {
        triggers: BurnClass::new([BurnTrigger::ViewOnce]),
        hide_until_floor: false,
    }
}

pub fn link_level() -> LinkLevel {
    LinkLevel::L1
}

pub fn franking_tag() -> FrankingTag {
    FrankingTag([63; 32])
}
