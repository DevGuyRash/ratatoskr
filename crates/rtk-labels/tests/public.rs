use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_labels::{
    Epoch,
    combinations::{self, ConfigFacts},
    evidence::{CapabilityEvidence, EvidenceManifest, EvidenceRequirement},
    guarantees::{self, Bounds},
    inventory::{
        self, AdmissionProvenance, Destination, DestinationId, DestinationKind, EgressDeclaration,
        Placement,
    },
    labels::{
        self, AdmissionPolicy, KtStatus, LabelHistory, LabelInputs, OperatorStatementEffects,
        Position,
    },
    ledger::{
        self, CohortId, DetailView, DisclosureLedger, JournalAppend, RetentionEntry, SinkDetail,
        detail_view,
    },
    ux::{ConversationAnswer, MembershipEvent, VerificationAnswer},
};
use rtk_proto::{
    AttemptEvent, AttemptRecord, DisclosedObject, DisclosureIntent, DisclosurePath,
    DisclosureState, OutcomeRecord, OutcomeStatus, RecipientClass, ReconciliationRecord,
    Resolution, Signed,
};
use rtk_types::{
    AttemptId, ConfidentialityLabel, DeviceId, EffectClass, EffectId, EvidenceStatus, Generation,
    HasOutcome, Param, RequestId, Seq, SpaceId, Timestamp,
};
use std::collections::{BTreeMap, BTreeSet};

fn id16(n: u8) -> [u8; 16] {
    [n; 16]
}
fn base_input() -> LabelInputs {
    LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster: vec![],
        plaintext_services: vec![],
        host_parties: BTreeSet::new(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(Timestamp::UNIX_EPOCH),
            max_staleness: rtk_types::DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: OperatorStatementEffects::default(),
        violated_bounds: BTreeSet::new(),
    }
}

#[test]
fn label_order_and_embedded_wording_are_exact() {
    let now = Timestamp::from_millis(1_000);
    let mut input = base_input();
    assert_eq!(
        labels::evaluate(&input, now).label,
        ConfidentialityLabel::HostConfidential
    );
    input.broker_readable = true;
    assert_eq!(
        labels::evaluate(&input, now).label,
        ConfidentialityLabel::Transparent
    );
    input.broker_readable = false;
    input.admission = AdmissionPolicy::Open;
    assert_eq!(
        labels::evaluate(&input, now).label,
        ConfidentialityLabel::OpenSealed
    );
    input.admission = AdmissionPolicy::HostIndependent;
    input.member_embedded_sequencer = true;
    input.kt.independent_witnesses = 0;
    assert_eq!(
        labels::evaluate(&input, now).render(),
        "sealed. Sequencer: member-embedded. No remote operator. No independent witnesses."
    );
}

#[test]
fn history_is_append_only_and_host_disclosure_is_check_then_disclose() {
    let now = Timestamp::from_millis(1000);
    let mut input = base_input();
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    assert!(history.check_disclosure(true, Generation(1)).is_err());
    input.host_readable_exports_enabled = true;
    assert!(
        history
            .advance(
                Position {
                    epoch: Epoch(1),
                    seq: Seq(2)
                },
                Generation(1),
                &input,
                now
            )
            .is_err()
    );
    history
        .advance(
            Position {
                epoch: Epoch(2),
                seq: Seq(2),
            },
            Generation(2),
            &input,
            now,
        )
        .unwrap();
    assert!(history.check_disclosure(true, Generation(2)).is_ok());
    assert!(history.check_disclosure(true, Generation(1)).is_err());
    assert!(history.render().contains("Epochs"));
}

#[test]
fn inventories_keep_roster_and_plaintext_declarations_separate() {
    let d = Destination {
        id: DestinationId([1; 16]),
        name: "acme".into(),
        kind: DestinationKind::ModelProvider {
            fallback: false,
            speech_or_realtime: false,
        },
        placement: Placement::Service {
            operator: None,
            infrastructure: None,
        },
    };
    let member = inventory::Member {
        certificate: unsafe_cert(),
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "invite".into(), true, false),
    };
    let mut rng = SeededRng::from_u64(7);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let decl = EgressDeclaration {
        space: SpaceId::from_bytes([2; 16]),
        member: member.certificate.principal,
        device: member.certificate.device,
        policy_generation: Generation(1),
        issued_at: Timestamp::UNIX_EPOCH,
        refresh_interval: rtk_types::DurationMs::from_hours(1),
        destinations: vec![d],
        persists_plaintext_to_disk: false,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec![],
        unknown_paths: vec![],
    };
    let signed = Signed::sign(decl, &key).unwrap();
    let seq = inventory::SequencedDeclaration::verify(signed, &key.verifying_key(), Seq(1), None)
        .unwrap();
    let roster = vec![member];
    let views = inventory::plaintext_inventory(
        &roster,
        &[seq],
        &BTreeMap::from([(roster[0].certificate.principal, Generation(1))]),
        Timestamp::from_millis(500),
    );
    assert_eq!(roster.len(), 1);
    assert!(views.render().contains("Members declare"));
    assert_eq!(views.destinations.len(), 1);
}

// The helper creates a valid certificate without exposing a secret key; the test key is only
// used to sign the declaration and the certificate's public key is the corresponding verifier.
fn unsafe_cert() -> rtk_proto::DeviceCertificate {
    let mut rng = SeededRng::from_u64(8);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    rtk_proto::DeviceCertificate {
        device: DeviceId::from_bytes([3; 16]),
        principal: rtk_types::PrincipalId::from_bytes([4; 16]),
        device_key: key.verifying_key(),
        client_class: rtk_types::ClientClass::Native,
        key_custody: rtk_types::KeyCustody::PrincipalHeld,
        admitted_by: rtk_proto::Admitter::RecoverySigner(rtk_types::PrincipalId::from_bytes(
            [4; 16],
        )),
        issued_at: Timestamp::UNIX_EPOCH,
    }
}

#[test]
fn combination_predicates_use_snapshot_facts_and_delegate_unknown_rules() {
    assert_eq!(combinations::PROHIBITED.len(), 83);
    assert_eq!(combinations::LABEL_REDUCING.len(), 23);
    assert!(
        combinations::validate(&ConfigFacts::default())
            .prohibited
            .is_empty()
    );
    let mut facts = ConfigFacts {
        host_confidential: true,
        admission_host_independent: false,
        ..ConfigFacts::default()
    };
    let report = combinations::validate(&facts);
    assert!(report.prohibited.iter().any(|v| v.id.as_str() == "PC-01"));
    assert!(combinations::reject(&facts).is_err());
    facts.host_confidential = false;
    facts.direct_space_bridge = true;
    assert!(
        combinations::validate(&facts)
            .prohibited
            .iter()
            .any(|v| v.id.as_str() == "PC-27")
    );
    facts.direct_space_bridge = false;
    facts.live_join_link_without_approval = true;
    let reductions = combinations::validate(&facts).reductions;
    assert!(reductions.iter().any(|r| r.id.as_str() == "LR-07"));
    assert!(combinations::DELEGATED_PROHIBITED.contains(&"PC-23"));
    assert!(combinations::DELEGATED_PROHIBITED.contains(&"PC-73"));
}

#[test]
fn evidence_requires_real_status_set_and_bound_unavailable_wins() {
    let id = rtk_types::capabilities::all()
        .next()
        .unwrap()
        .capability_id();
    let mut e =
        CapabilityEvidence::new(id.clone(), EvidenceRequirement::SecurityGuarantee, "sqlite");
    assert!(!e.meets_requirement());
    for s in [
        EvidenceStatus::Rehearsed,
        EvidenceStatus::ImplementationTested,
        EvidenceStatus::Reviewed,
    ] {
        e.statuses.insert(s);
    }
    assert!(e.meets_requirement());
    let mut manifest = EvidenceManifest::new([9; 32], "sqlite");
    manifest.add_capability(e);
    let mut evidence_rng = SeededRng::from_u64(12);
    let release_key = SigningKey::generate(&mut evidence_rng, KeyClass::ReleaseSigner);
    manifest.sign(&release_key).unwrap();
    let verified = manifest
        .verify(&release_key.verifying_key(), &[9; 32], "sqlite")
        .unwrap();
    let view = guarantees::evaluate(
        "host-confidentiality",
        &Bounds::violated([Param::KtMaxStaleness]),
        Some(&verified),
    )
    .unwrap();
    assert!(view.is_unavailable());
    assert!(view.assurance.is_none());
    assert!(view.unavailable.unwrap().reason.contains("bound-violated"));
}

#[test]
fn evidence_claims_require_signature_and_running_build_context() {
    let mut manifest = EvidenceManifest::new([4; 32], "sqlite");
    let mut rng = SeededRng::from_u64(44);
    let release_key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    manifest.sign(&release_key).unwrap();
    let capability = manifest.capabilities.keys().next().cloned().unwrap();
    assert!(
        manifest
            .verify(&release_key.verifying_key(), &[5; 32], "sqlite")
            .is_err()
    );
    assert!(
        manifest
            .verify(&release_key.verifying_key(), &[4; 32], "postgres")
            .is_err()
    );
    manifest
        .set_status(&capability, EvidenceStatus::Reviewed)
        .unwrap();
    assert!(
        manifest
            .verify(&release_key.verifying_key(), &[4; 32], "sqlite")
            .is_err()
    );
    assert!(manifest.claim(&capability, "enforced").is_err());
}

#[test]
fn guarantee_evidence_uses_registered_capabilities() {
    let mut manifest = EvidenceManifest::new([6; 32], "sqlite");
    let ids: Vec<_> = manifest.capabilities.keys().cloned().collect();
    for id in ids {
        manifest.set_status(&id, EvidenceStatus::Rehearsed).unwrap();
        manifest
            .set_status(&id, EvidenceStatus::ImplementationTested)
            .unwrap();
        manifest.set_status(&id, EvidenceStatus::Reviewed).unwrap();
    }
    let mut rng = SeededRng::from_u64(46);
    let release_key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    manifest.sign(&release_key).unwrap();
    let verified = manifest
        .verify(&release_key.verifying_key(), &[6; 32], "sqlite")
        .unwrap();
    let view = guarantees::evaluate("authenticity", &Bounds::ok(), Some(&verified)).unwrap();
    assert_eq!(view.assurance, Some(guarantees::AssuranceLevel::Enforced));
    assert!(
        guarantees::evaluate("authenticity", &Bounds::ok(), None)
            .unwrap()
            .is_unavailable()
    );
}

#[test]
fn disclosure_ledger_follows_intent_possible_outcome_reconciliation_and_shred_plan() {
    let mut rng = SeededRng::from_u64(9);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = DeviceId::from_bytes([5; 16]);
    let attempt = AttemptId::from_bytes(id16(6));
    let effect = EffectId::from_bytes([7; 32]);
    let request = RequestId::from_bytes(id16(8));
    let space = SpaceId::from_bytes(id16(9));
    let ledger_id = rtk_proto::LedgerId::from_bytes(id16(10));
    let now = Timestamp::from_millis(10_000);
    let ar = AttemptRecord {
        attempt_id: attempt,
        effect_id: effect,
        request_id: request,
        claim_generation: Generation(1),
        effect_class: EffectClass::E3,
        executor: device,
        time: now,
        disclosure_ref: Some(ledger_id),
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let di = DisclosureIntent {
        ledger_id,
        attempt_id: attempt,
        space,
        object: DisclosedObject::Space,
        path: DisclosurePath::Webhook,
        recipient_class: RecipientClass::NamedSink,
        host_operated: false,
        actor: device,
        time: now,
        expiry: None,
    };
    let event = AttemptEvent::new(
        Signed::sign(ar, &key).unwrap(),
        Some(Signed::sign(di, &key).unwrap()),
        BTreeSet::new(),
    )
    .unwrap();
    let mut hist = LabelHistory::new();
    let input = base_input();
    hist.advance(
        Position {
            epoch: Epoch(1),
            seq: Seq(1),
        },
        Generation(1),
        &input,
        now,
    )
    .unwrap();
    let mut log = DisclosureLedger::new();
    assert_eq!(
        log.record_intent(
            event,
            &key.verifying_key(),
            JournalAppend::Unavailable,
            &hist,
            Generation(1),
            now
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::JournalUnavailable
    );
    // Recreate the one-shot event after the refused append.
    let ar = AttemptRecord {
        attempt_id: attempt,
        effect_id: effect,
        request_id: request,
        claim_generation: Generation(1),
        effect_class: EffectClass::E3,
        executor: device,
        time: now,
        disclosure_ref: Some(ledger_id),
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let di = DisclosureIntent {
        ledger_id,
        attempt_id: attempt,
        space,
        object: DisclosedObject::Space,
        path: DisclosurePath::Webhook,
        recipient_class: RecipientClass::NamedSink,
        host_operated: false,
        actor: device,
        time: now,
        expiry: None,
    };
    let event = AttemptEvent::new(
        Signed::sign(ar, &key).unwrap(),
        Some(Signed::sign(di, &key).unwrap()),
        BTreeSet::new(),
    )
    .unwrap();
    log.record_intent(
        event,
        &key.verifying_key(),
        JournalAppend::Durable {
            position: Seq(1),
            generation: Generation(1),
            independent: true,
        },
        &hist,
        Generation(1),
        now,
    )
    .unwrap();
    assert_eq!(
        log.entry(ledger_id).unwrap().state(),
        DisclosureState::Authorized
    );
    log.start(ledger_id, &mut hist, Generation(1), now).unwrap();
    assert!(log.entry(ledger_id).unwrap().counts_as_exposure());
    let out = OutcomeRecord {
        attempt_id: attempt,
        effect_id: effect,
        request_id: request,
        claim_generation: Generation(1),
        executor: device,
        time: Timestamp::from_millis(11_000),
        status: OutcomeStatus::Unknown,
        details_seq: None,
        disclosure_state: Some(DisclosureState::Possible),
    };
    log.record_outcome(
        Signed::sign(out, &key).unwrap(),
        &key.verifying_key(),
        JournalAppend::Durable {
            position: Seq(2),
            generation: Generation(1),
            independent: true,
        },
        Generation(1),
    )
    .unwrap();
    let rec = ReconciliationRecord {
        attempt_id: attempt,
        effect_id: effect,
        request_id: request,
        resolution: Resolution::ConfirmedNotDone,
        reconciler: device,
        time: Timestamp::from_millis(12_000),
        next_attempt_epoch: Some(1),
    };
    log.reconcile(
        Signed::sign(rec, &key).unwrap(),
        &key.verifying_key(),
        JournalAppend::Durable {
            position: Seq(3),
            generation: Generation(1),
            independent: true,
        },
        Generation(1),
        &mut hist,
    )
    .unwrap();
    assert_eq!(
        log.entry(ledger_id).unwrap().state(),
        DisclosureState::NotOccurred
    );
    let plan = ledger::plan_retention(
        &[RetentionEntry {
            ledger: ledger_id,
            final_at: Some(Timestamp::from_millis(1)),
            exposure_end: Some(Timestamp::from_millis(2)),
            cohort: None,
        }],
        &BTreeSet::new(),
        rtk_types::DurationMs::from_days(90),
        Timestamp::from_millis(100 * 86_400_000),
    )
    .unwrap();
    assert_eq!(plan.rewrap.len(), 1);
    assert!(plan.destroy.contains(&CohortId(90)));
    assert!(matches!(
        detail_view(
            SinkDetail {
                identity: "sink".into(),
                url: "https://sink".into()
            },
            Some(Timestamp::from_millis(1)),
            Some(Timestamp::from_millis(2)),
            Timestamp::from_millis(90 * 86_400_000 + 3),
            rtk_types::DurationMs::from_days(90)
        )
        .unwrap(),
        DetailView::Reduced
    ));
}

#[test]
fn security_answers_have_normative_wording_and_distinct_verification() {
    assert_eq!(
        MembershipEvent::NewDeviceApprovedByD2.render(None),
        "new device (approved by D2)"
    );
    assert_eq!(
        MembershipEvent::IdentityReissuedNoContinuity.render(Some("Acme")),
        "identity re-issued by Acme, no continuity"
    );
    assert!(
        matches!(ConversationAnswer::direct("Q"),ConversationAnswer::Direct{text,..} if text=="locked to you and Q")
    );
    assert!(
        matches!(ConversationAnswer::bridged("U","B","Slack"),ConversationAnswer::BridgedPair{text,..} if !text.contains("never") && text.contains("read everything"))
    );
    assert!(VerificationAnswer::Contradicted.automation_paused());
}

#[test]
fn normative_catalogs_and_status_registries_are_complete() {
    assert_eq!(rtk_labels::catalog::EXPOSURE_PATHS.len(), 21);
    assert_eq!(rtk_labels::catalog::TENSIONS.len(), 42);
    assert_eq!(rtk_labels::guarantees::GUARANTEES.len(), 28);
    assert_eq!(rtk_labels::evidence::EVIDENCE_STATUSES.len(), 8);
    assert_eq!(rtk_labels::ux::QuestionId::all().len(), 18);
    assert!(
        rtk_labels::catalog::EXPOSURE_PATHS
            .iter()
            .all(|entry| !entry.default.is_empty())
    );
}
