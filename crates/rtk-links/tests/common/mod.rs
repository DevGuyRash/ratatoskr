#![allow(dead_code)]
pub mod mls;
use rtk_crypto::{EffectKey, KeyClass, SeededRng, SigningKey};
use rtk_labels::{
    DisclosureLedger, Epoch,
    labels::{
        AdmissionPolicy, KtStatus, LabelHistory, LabelInputs, OperatorStatementEffects, Position,
    },
    ledger::JournalAppend,
};
use rtk_links::{machine::*, *};
use rtk_policy::{OperationRegistry, Right};
use rtk_proto::{ArgsCommitment, AttemptRecord, LedgerId};
use rtk_types::*;
use std::{collections::BTreeSet, sync::Arc};

pub const NOW: Timestamp = Timestamp::from_millis(1_791_000_000_000);
pub fn creator() -> PrincipalId {
    PrincipalId::from_bytes([1; 16])
}
pub fn device() -> DeviceId {
    DeviceId::from_bytes([2; 16])
}
pub fn space() -> SpaceId {
    SpaceId::from_bytes([3; 16])
}
pub fn id(n: u8) -> LinkId {
    LinkId::from_bytes([n; 16])
}
pub fn signer() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(8), KeyClass::Device)
}
pub fn effect_key() -> EffectKey {
    EffectKey::from_bytes([9; 32])
}
pub fn registry() -> OperationRegistry {
    OperationRegistry::core()
}
pub fn pool() -> Arc<rtk_crypto::ComputePool> {
    Arc::new(rtk_crypto::ComputePool::new(2.try_into().unwrap(), 32.try_into().unwrap()).unwrap())
}
pub fn spec(n: u8, level: LinkLevel, verb: LinkVerb) -> CreateSpec {
    CreateSpec {
        id: id(n),
        creator: creator(),
        device: device(),
        space: space(),
        ledger: LedgerId::from_bytes([n; 16]),
        level,
        verb,
        mode: None,
        expiry: None,
        uses: None,
        sources: vec![],
        gateway: (level == LinkLevel::L3).then(|| NamedGateway {
            principal: PrincipalId::from_bytes([4; 16]),
            origin: "https://gateway.example".into(),
            declaration: GatewayDeclaration {
                operator: Some("operator".into()),
                infrastructure: Some("operator infra".into()),
                host_independent: false,
            },
        }),
        shortener: None,
        approve_on_redeem: false,
        join_target: (verb == LinkVerb::JoinGuest).then_some(JoinTarget::Space),
        receiver: (verb == LinkVerb::Post).then(|| DropReceiver {
            principal: creator(),
            age_recipient: drop_identity().to_public().to_string(),
            secret: false,
        }),
        guest_threads: if verb == LinkVerb::JoinGuest {
            [ThreadId::from_bytes([7; 16])].into_iter().collect()
        } else {
            Default::default()
        },
        enrollment_org: (verb == LinkVerb::Enroll).then_some(OrgId::from_bytes([8; 16])),
        reader: ReachClass::R3,
        admission_key: (level == LinkLevel::L0)
            .then(|| rtk_crypto::X25519Secret::generate(&mut SeededRng::from_u64(19)).public_key()),
    }
}
pub fn authority() -> CreationAuthority {
    CreationAuthority {
        rights: ["link:create:*", "declassify", "invite"]
            .into_iter()
            .map(|s| Right::new(s).unwrap())
            .collect(),
        level_enabled: true,
        creator_active: true,
        creator_revocation_ids: vec![vec![1; 64]],
        source_label: ConfidentialityLabel::Sealed,
        ceiling_at: None,
        locked: false,
        gateway_accepted: true,
        approval_required: false,
        approved_scope: Some(rtk_proto::ApprovalScope::Resolved(vec![]).digest().unwrap()),
        confirmed_scope: Some(rtk_proto::ApprovalScope::Resolved(vec![]).digest().unwrap()),
    }
}
pub fn facts() -> ActionFacts {
    ActionFacts {
        admission_key: None,
        creator_authorized: true,
        revoked_capabilities: Default::default(),
        visible: true,
        rate_allowed: true,
        burned: false,
        author_allows: true,
        delegate_authorized: true,
        burn_synchronized: true,
    }
}
pub fn attempt(n: u8) -> AttemptRecord {
    AttemptRecord {
        attempt_id: AttemptId::from_bytes([n; 16]),
        effect_id: EffectId::from_bytes([n; 32]),
        request_id: RequestId::from_bytes([n; 16]),
        claim_generation: Generation(1),
        effect_class: EffectClass::E1,
        executor: device(),
        time: NOW,
        disclosure_ref: None,
        args_commitment: ArgsCommitment([0; 32]),
    }
}
pub fn history() -> LabelHistory {
    let input = LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::Open,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: BTreeSet::new(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: true,
        kt: KtStatus {
            head_at: Some(NOW),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: OperatorStatementEffects::default(),
        violated_bounds: BTreeSet::new(),
    };
    let mut h = LabelHistory::new();
    h.advance(
        Position {
            epoch: Epoch(1),
            seq: Seq(1),
        },
        Generation(1),
        &input,
        NOW,
    )
    .unwrap();
    h
}
pub fn ledger_for(plan: &CreationPlan, n: u8) -> DisclosureLedger {
    let event = plan
        .disclosure_event(attempt(n), &effect_key(), &signer())
        .unwrap();
    ledger_from_event(event, Some(plan.declaration().link))
}
pub fn certificate() -> rtk_proto::DeviceCertificate {
    rtk_proto::DeviceCertificate {
        principal: creator(),
        device: device(),
        device_key: signer().verifying_key(),
        client_class: ClientClass::Native,
        key_custody: KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::Device(device()),
        issued_at: NOW,
    }
}
pub fn ledger_from_event(event: rtk_proto::AttemptEvent, link: Option<LinkId>) -> DisclosureLedger {
    let mut ledger = DisclosureLedger::new(space());
    let mut h = history();
    let auth = ledger
        .authorize_intent(
            event,
            &signer().verifying_key(),
            &h,
            Generation(1),
            NOW,
            None,
        )
        .unwrap();
    let auth = match link {
        Some(id) => auth
            .for_exported_object(rtk_labels::ledger::ExportedObjectId::Link(id))
            .unwrap(),
        None => auth,
    };
    let lid = ledger
        .apply(
            auth,
            JournalAppend::Durable {
                position: Seq(2),
                independent: true,
            },
        )
        .unwrap();
    ledger.start(lid, &mut h, Generation(1), NOW).unwrap();
    ledger
}
pub fn activate(spec: CreateSpec) -> (LedgeredLink, DisclosureLedger) {
    let n = spec.id.as_bytes()[0];
    let auth = authority_for(&spec);
    let plan = prepare(spec, &auth, NOW, &registry()).unwrap();
    let ledger = ledger_for(&plan, n);
    (plan.activate(&ledger, &effect_key(), NOW).unwrap(), ledger)
}
pub fn source(n: u64) -> SnapshotSource {
    SnapshotSource {
        message: MessageRef {
            space: space(),
            seq: Seq(n),
            header_digest: HeaderDigest::from_bytes([n as u8; 32]),
        },
        kind: Kind::Text,
        derivative_allowed: true,
        per_principal_burn: false,
        burn_at: None,
        ceiling_at: None,
    }
}
pub fn cipher() -> Vec<u8> {
    let identity = age::x25519::Identity::generate();
    age::encrypt(&identity.to_public(), b"ciphertext fixture").unwrap()
}
pub fn row(n: u8, level: LinkLevel, mode: RetrievalMode) -> (NewLink, Option<GatewayCredential>) {
    let mut s = spec(n, level, LinkVerb::View);
    s.mode = Some(mode);
    let (live, _) = activate(s);
    let cred = (level == LinkLevel::L3)
        .then(|| GatewayCredential::generate(&mut SeededRng::from_u64(n.into())));
    let box_ = matches!(level, LinkLevel::L1 | LinkLevel::L2).then(cipher);
    (
        NewLink::new(live, box_, cred.as_ref().map(|c| c.verifier())).unwrap(),
        cred,
    )
}

pub fn authority_for(spec: &CreateSpec) -> CreationAuthority {
    let mut scope: Vec<_> = spec
        .sources
        .iter()
        .filter(|s| s.derivative_allowed)
        .map(|s| (s.message.seq, s.message.header_digest))
        .collect();
    scope.sort();
    let digest = rtk_proto::ApprovalScope::Resolved(scope).digest().unwrap();
    CreationAuthority {
        approved_scope: Some(digest),
        confirmed_scope: Some(digest),
        ..authority()
    }
}

pub fn ready_facts(facts: &ActionFacts) -> std::future::Ready<rtk_links::Result<ActionFacts>> {
    std::future::ready(Ok(facts.clone()))
}

pub fn drop_identity() -> age::x25519::Identity {
    use bech32::ToBase32;
    let text = zeroize::Zeroizing::new(
        bech32::encode(
            "age-secret-key-",
            [81u8; 32].to_base32(),
            bech32::Variant::Bech32,
        )
        .unwrap()
        .to_uppercase(),
    );
    text.parse().unwrap()
}
pub fn imported_payload(expiry: Timestamp) -> rtk_proto::SecretPayload {
    rtk_proto::SecretPayload {
        handle: SecretHandle::new(
            SecretHandleId::from_bytes([61; 16]),
            "custodian import".into(),
            SecretKind::Token,
            vec![],
            None,
            expiry,
            vec![],
        ),
        envelopes: vec![],
        policy: vec![],
        authority: None,
    }
}
pub fn prepared_deposit(
    d: &Declaration,
    deposit: &rtk_links::dropbox::Deposit,
) -> rtk_links::dropbox::PreparedDeposit {
    let franking = rtk_crypto::FrankingKey::from_bytes([19; 32]);
    if deposit.secret {
        let cert = rtk_proto::DeviceCertificate {
            principal: deposit.depositor.unwrap(),
            ..certificate()
        };
        let auth = deposit.authorize(&cert, &signer()).unwrap();
        rtk_links::dropbox::PreparedDeposit::secret(
            d,
            deposit,
            &auth,
            &cert,
            imported_payload(d.expiry),
            franking,
            |_| Ok(()),
        )
        .unwrap()
    } else {
        rtk_links::dropbox::PreparedDeposit::external(
            d,
            deposit,
            &drop_identity(),
            franking,
            NOW,
            |_| Ok(()),
        )
        .unwrap()
    }
}
pub fn screened_deposit(
    d: &Declaration,
    deposit: &rtk_links::dropbox::Deposit,
) -> (
    rtk_links::dropbox::ScreenedDeposit,
    rtk_proto::DeviceCertificate,
) {
    let prepared = prepared_deposit(d, deposit);
    let world = mls::World::new();
    let mut receiver = world.device_for(
        201,
        d.receiver.as_ref().unwrap().principal,
        KeyCustody::PrincipalHeld,
    );
    let group = receiver.create(&world, d.space, rtk_mls::GroupPolicy::default());
    let header = receiver.header(d.space).statement;
    let tx = receiver.store.transaction();
    let provider = rtk_mls::Provider::new(&world.crypto, &mut receiver.rng, &tx);
    let result = prepared
        .seal(
            header,
            &receiver.certificate,
            &group,
            &provider,
            &receiver.signer,
            &world.validation(),
        )
        .unwrap();
    tx.commit();
    (result, receiver.certificate)
}
