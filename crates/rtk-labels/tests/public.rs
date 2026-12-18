use proptest::prelude::*;
use rtk_crypto::{KeyClass, SeededRng, Signature, SigningKey, StatementClass};
use rtk_labels::{
    Epoch,
    combinations::{self, ConfigFacts},
    evidence::{CapabilityEvidence, EvidenceManifest, EvidenceRequirement},
    guarantees::{self, Bounds},
    inventory::{
        self, AdmissionProvenance, Destination, DestinationId, DestinationKind, EgressDeclaration,
        Placement, Reattestation,
    },
    labels::{
        self, AdmissionPolicy, KtStatus, LabelHistory, LabelInputs, OperatorStatementEffects,
        Position,
    },
    ledger::{
        self, BrokerObservationView, CohortId, DetailView, DisclosureEntryView, DisclosureLedger,
        JournalAppend, RetentionEntry, SinkDetail, detail_view,
    },
    ux::{
        ControllerAnswer, ControllerSeparation, ConversationAnswer, MembershipEvent, PreSendInput,
        ProbabilityBound, SecretUseWording, VerificationAnswer,
    },
};
use rtk_proto::{
    AttemptEvent, AttemptRecord, BrokerId, DisclosedObject, DisclosureIntent, DisclosurePath,
    DisclosureState, Issuer, OutcomeRecord, OutcomeStatus, Receipt, ReceiptKind, ReceiptSubject,
    RecipientClass, ReconciliationRecord, Resolution, Signed,
};
use rtk_types::{
    AttemptId, ConfidentialityLabel, DeviceId, EffectClass, EffectId, EvidenceStatus, Generation,
    HasOutcome, LinkId, Param, RequestId, Seq, SpaceId, Timestamp,
};
use std::collections::{BTreeMap, BTreeSet};

fn id16(n: u8) -> [u8; 16] {
    [n; 16]
}

fn sign_manifest(manifest: &mut EvidenceManifest, key: &SigningKey) {
    // Test collector fixtures, not evidence about this checkout's real-runtime build.
    use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget, RunOutcome};
    let mut records = Vec::new();
    for evidence in manifest.capabilities.values() {
        for status in &evidence.statuses {
            let kind = match status {
                EvidenceStatus::Unimplemented | EvidenceStatus::Unreviewed => continue,
                EvidenceStatus::ImplementedUnproven => EvidenceKind::Implementation,
                EvidenceStatus::Rehearsed => EvidenceKind::Rehearsal,
                EvidenceStatus::ImplementationTested => EvidenceKind::RuntimeFaultInjectionAndTrace,
                EvidenceStatus::Reviewed => EvidenceKind::IndependentReview {
                    reviewer: "independent fixture reviewer".into(),
                    scope: "fixture protocol".into(),
                    usability_record: Some("fixture usability evaluation".into()),
                },
                EvidenceStatus::InteropTested => EvidenceKind::Interoperability {
                    implementations: BTreeSet::from(["fixture peer".into()]),
                    required_implementations: BTreeSet::from(["fixture peer".into()]),
                },
                EvidenceStatus::OperationallyTested => EvidenceKind::OperationalDrill,
            };
            let run = EvidenceRun {
                build_hash: manifest.build_hash,
                configuration: manifest.configuration.clone(),
                case: format!("{}-{status}", evidence.capability),
                completed_at: Timestamp::UNIX_EPOCH,
                target: ResultTarget::Capability(evidence.capability.clone()),
                kind,
                outcome: RunOutcome::Passed,
            };
            records.push(
                ResultRecord::from_artifact(
                    format!("fixture/{}-{status}", evidence.capability),
                    &rtk_codec::to_vec(&run).unwrap(),
                )
                .unwrap(),
            );
        }
    }
    *manifest = EvidenceManifest::from_results(
        manifest.build_hash,
        manifest.configuration.clone(),
        records,
    )
    .unwrap();
    let mut unsigned = manifest.clone();
    unsigned.signature = None;
    manifest.signature = Some(
        key.sign(
            StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
            &unsigned,
        )
        .unwrap(),
    );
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

/// PRD §3.5 inputs 1/3: clock correction restores live paths and fresh KT immediately,
/// while the observer's append-only history timestamps remain monotone.
#[test]
fn a_clock_correction_evaluates_expiry_and_kt_at_the_actual_time() {
    for with_join in [false, true] {
        let mut input = base_input();
        input.kt.max_staleness = rtk_types::DurationMs::from_secs(if with_join { 10 } else { 2 });
        if with_join {
            input.join_links.push(labels::JoinPath {
                approve_on_redeem: false,
                expires_at: Timestamp::from_millis(2_000),
            });
        }
        let mut history = LabelHistory::new();
        history
            .advance(
                Position {
                    epoch: Epoch(1),
                    seq: Seq(1),
                },
                Generation(1),
                &input,
                Timestamp::from_millis(5_000),
            )
            .unwrap();
        let corrected = history
            .advance(
                Position {
                    epoch: Epoch(2),
                    seq: Seq(2),
                },
                Generation(1),
                &input,
                Timestamp::from_millis(1_000),
            )
            .unwrap();
        assert_eq!(
            corrected.decision.label,
            if with_join {
                ConfidentialityLabel::OpenSealed
            } else {
                ConfidentialityLabel::HostConfidential
            }
        );
        assert_eq!(corrected.at, Timestamp::from_millis(5_000));
        assert_eq!(history.ranges().len(), 2);
        assert!(
            history
                .ranges()
                .windows(2)
                .all(|pair| pair[0].at <= pair[1].at)
        );
    }
}

#[test]
fn a_single_current_sealed_range_has_a_visible_history_line() {
    let mut input = base_input();
    input.release_trust_independent = false;
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(0),
                seq: Seq(0),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    let rendered = history.render();
    assert!(rendered.contains("sealed"));
    assert!(rendered.contains("epoch 0"));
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
fn host_trusting_members_are_named_as_open_paths() {
    let mut input = base_input();
    let mut certificate = unsafe_cert();
    certificate.client_class = rtk_types::ClientClass::HostTrusting;
    input.roster = vec![inventory::Member {
        certificate,
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "invite".into(), true, false),
    }];
    let decision = labels::evaluate(&input, Timestamp::from_millis(1_000));
    assert_eq!(decision.label, ConfidentialityLabel::Sealed);
    assert!(
        decision
            .open_paths
            .iter()
            .any(|path| path.description.contains("host-trusting device"))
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
fn host_confidentiality_regains_after_non_roster_cause_clears_in_same_epoch() {
    let now = Timestamp::from_millis(1_000);
    let mut input = base_input();
    input.kt.head_at = None;
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    input.kt.head_at = Some(now);
    history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(2),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    assert_eq!(
        history.current().unwrap().decision.label,
        ConfidentialityLabel::HostConfidential
    );
    let range_count = history.ranges().len();
    history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(3),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    assert_eq!(history.ranges().len(), range_count);
}

#[test]
fn reattestation_clears_provenance_without_an_epoch_advance_but_removal_does_not() {
    let now = Timestamp::from_millis(1_000);
    let space = SpaceId::from_bytes([21; 16]);
    let device = DeviceId::from_bytes([3; 16]);
    let inviter = DeviceId::from_bytes([9; 16]);
    let mut rng = SeededRng::from_u64(101);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let mut member = inventory::Member {
        certificate: unsafe_cert(),
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "join-link".into(), false, false),
    };
    assert_eq!(member.certificate.device, device);
    let original_member = member.clone();

    let mut reattested_input = base_input();
    reattested_input.roster = vec![member.clone()];
    let mut reattested_history = LabelHistory::new();
    reattested_history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(1),
            },
            Generation(1),
            &reattested_input,
            now,
        )
        .unwrap();
    assert_eq!(
        reattested_history.current().unwrap().decision.label,
        ConfidentialityLabel::OpenSealed
    );
    member
        .admission
        .reattest(
            Signed::sign(
                Reattestation {
                    space,
                    device,
                    inviter,
                    epoch: Epoch(4),
                    out_of_band_verified: true,
                },
                &key,
            )
            .unwrap(),
            &key.verifying_key(),
            true,
            space,
            device,
        )
        .unwrap();
    reattested_input.roster = vec![member];
    reattested_history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(2),
            },
            Generation(1),
            &reattested_input,
            now,
        )
        .unwrap();
    assert_eq!(
        reattested_history.current().unwrap().decision.label,
        ConfidentialityLabel::HostConfidential
    );

    let mut removed_input = base_input();
    removed_input.roster = vec![original_member];
    let mut removed_history = LabelHistory::new();
    removed_history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(1),
            },
            Generation(1),
            &removed_input,
            now,
        )
        .unwrap();
    removed_input.roster.clear();
    removed_history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(2),
            },
            Generation(1),
            &removed_input,
            now,
        )
        .unwrap();
    assert_eq!(
        removed_history.current().unwrap().decision.label,
        ConfidentialityLabel::Sealed
    );
    for seq in [3, 4] {
        removed_history
            .advance(
                Position {
                    epoch: Epoch(4),
                    seq: Seq(seq),
                },
                Generation(1),
                &removed_input,
                now,
            )
            .unwrap();
        assert_eq!(
            removed_history.current().unwrap().decision.label,
            ConfidentialityLabel::Sealed
        );
    }
    removed_history
        .advance(
            Position {
                epoch: Epoch(5),
                seq: Seq(5),
            },
            Generation(1),
            &removed_input,
            now,
        )
        .unwrap();
    assert_eq!(
        removed_history.current().unwrap().decision.label,
        ConfidentialityLabel::HostConfidential
    );
}

#[test]
fn enrollment_stays_visible_on_short_labels_without_repeating_the_sealed_path() {
    let org = rtk_types::OrgId::from_bytes([29; 16]);
    let mut input = base_input();
    let mut certificate = unsafe_cert();
    certificate.admitted_by = rtk_proto::Admitter::OrgEnrollment(org);
    input.roster.push(inventory::Member {
        certificate,
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "org enrollment".into(), true, true),
    });
    let note = format!("admitted by {org} enrollment");
    let assert_note = |input: &LabelInputs, expected| {
        let decision = labels::evaluate(input, Timestamp::UNIX_EPOCH);
        assert_eq!(decision.label, expected);
        let lines = decision.render_lines(
            &LabelHistory::new(),
            &inventory::PlaintextInventory {
                destinations: vec![],
                notify: vec![],
                members: vec![],
            },
            &ledger::ExportedObjects {
                live: BTreeMap::new(),
                historical: BTreeMap::new(),
                revoked: BTreeMap::new(),
                host_readable_disclosures: 0,
            },
        );
        assert_eq!(lines.label.matches(&note).count(), 1);
    };
    assert_note(&input, ConfidentialityLabel::Sealed);
    input.member_embedded_sequencer = true;
    input.kt.independent_witnesses = 0;
    assert_note(&input, ConfidentialityLabel::Sealed);
    input.violated_bounds.insert(Param::KtWitnessK);
    assert_note(&input, ConfidentialityLabel::Sealed);
    input.admission = AdmissionPolicy::Open;
    assert_note(&input, ConfidentialityLabel::OpenSealed);
    input.broker_readable = true;
    assert_note(&input, ConfidentialityLabel::Transparent);
}

#[test]
fn removing_a_host_operated_enrollment_service_requires_a_new_epoch() {
    let mut input = base_input();
    input.roster = vec![inventory::Member {
        certificate: unsafe_cert(),
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "org enrollment".into(), true, true),
    }];
    let now = Timestamp::from_millis(1_000);
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    input.roster.clear();
    let same_epoch = history
        .advance(
            Position {
                epoch: Epoch(4),
                seq: Seq(2),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    assert_eq!(same_epoch.decision.label, ConfidentialityLabel::Sealed);
    let next_epoch = history
        .advance(
            Position {
                epoch: Epoch(5),
                seq: Seq(3),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    assert_eq!(
        next_epoch.decision.label,
        ConfidentialityLabel::HostConfidential
    );
}

#[test]
fn an_exposure_mark_qualifies_host_confidential_history() {
    let mut rng = SeededRng::from_u64(131);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([131; 16]);
    let now = Timestamp::from_millis(1_000);
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &base_input(),
            now,
        )
        .unwrap();
    let mut ledger = DisclosureLedger::new(space);
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(disclosure_event(
                &key,
                132,
                space,
                DisclosurePath::Webhook,
                true,
            ))),
            Seq(1),
            &mut history,
        )
        .unwrap();
    assert!(
        history
            .render()
            .starts_with("Host-confidential since epoch 1.")
    );
}

#[test]
fn host_confidentiality_bounds_hide_the_claim_per_pc04() {
    for parameter in [Param::KtMaxStaleness, Param::KtWitnessK] {
        let mut input = base_input();
        input.violated_bounds.insert(parameter);
        let decision = labels::evaluate(&input, Timestamp::from_millis(1_000));
        assert_eq!(decision.presentable_label(), None, "{parameter}");
        assert!(
            decision
                .render()
                .contains(&format!("bound-violated:{parameter}"))
        );
        let view = guarantees::evaluate(
            "host-confidentiality",
            &Bounds::violated([parameter]),
            &BTreeSet::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            view.unavailable.unwrap().outcome,
            Some(rtk_types::Outcome::BoundViolated { parameter })
        );
    }
}

#[test]
fn unrelated_security_bound_does_not_hide_space_label() {
    let mut input = base_input();
    input.violated_bounds.insert(Param::Argon2idMemory);
    let decision = labels::evaluate(&input, Timestamp::from_millis(1_000));
    assert_eq!(decision.label, ConfidentialityLabel::HostConfidential);
    assert_eq!(
        decision.presentable_label(),
        Some(ConfidentialityLabel::HostConfidential)
    );
    assert!(
        decision
            .render()
            .starts_with("The host operator cannot read")
    );
    let view = guarantees::evaluate(
        "host-confidentiality",
        &Bounds::violated([Param::Argon2idMemory]),
        &BTreeSet::new(),
        None,
    )
    .unwrap();
    assert!(
        !view
            .unavailable
            .as_ref()
            .is_some_and(|reason| reason.reason.starts_with("bound-violated:"))
    );
    assert_eq!(
        view.record.bounds,
        BTreeSet::from([Param::KtMaxStaleness, Param::KtWitnessK])
    );
}

#[test]
fn v_quorum_bootstrap_default_keeps_host_confidential_label() {
    let mut input = base_input();
    input.violated_bounds.insert(Param::VQuorum);
    let decision = labels::evaluate(&input, Timestamp::from_millis(1_000));
    assert_eq!(
        decision.presentable_label(),
        Some(ConfidentialityLabel::HostConfidential)
    );
    assert!(
        decision
            .render()
            .starts_with("The host operator cannot read")
    );
}

#[test]
fn security_bound_text_does_not_rewrite_transparent_or_open_sealed_labels() {
    let now = Timestamp::from_millis(1_000);
    let mut transparent = base_input();
    transparent.broker_readable = true;
    transparent.violated_bounds.insert(Param::KtMaxStaleness);
    let transparent_decision = labels::evaluate(&transparent, now);
    assert_eq!(
        transparent_decision.presentable_label(),
        Some(ConfidentialityLabel::Transparent)
    );
    assert_eq!(
        transparent_decision.render(),
        "The host and its moderators can read this space."
    );

    let mut open = base_input();
    open.admission = AdmissionPolicy::Open;
    open.violated_bounds.insert(Param::KtMaxStaleness);
    let open_decision = labels::evaluate(&open, now);
    assert_eq!(
        open_decision.presentable_label(),
        Some(ConfidentialityLabel::OpenSealed)
    );
    assert!(
        open_decision
            .render()
            .starts_with("Encrypted between participants")
    );
}

#[test]
fn host_readable_disclosure_from_non_host_confidential_space_uses_policy_denial() {
    let now = Timestamp::from_millis(1_000);
    let mut input = base_input();
    input.admission = AdmissionPolicy::Open;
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
    assert_eq!(
        history
            .check_disclosure(true, Generation(1))
            .unwrap_err()
            .outcome,
        rtk_types::Outcome::PolicyDenied
    );
}

#[test]
fn inventories_keep_roster_and_plaintext_declarations_separate() {
    let mut d = Destination {
        id: DestinationId([0; 16]),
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
    d.id = d.expected_id().unwrap();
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
        destinations: vec![d.clone()],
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
        SpaceId::from_bytes([2; 16]),
        &roster,
        std::slice::from_ref(&seq),
        &BTreeMap::from([(
            (
                roster[0].certificate.principal,
                roster[0].certificate.device,
            ),
            Generation(1),
        )]),
        Timestamp::from_millis(500),
    );
    assert_eq!(roster.len(), 1);
    assert!(views.render().contains("Members declare"));
    assert!(views.render().contains("current ("));
    assert!(views.render().contains("0 hours old"));
    assert!(
        views
            .render()
            .contains("Declarations are statements by members, not verified facts.")
    );
    assert_eq!(views.destinations.len(), 1);
    assert!(
        seq.authorize_destination(
            d.id,
            Generation(1),
            Timestamp::from_millis(500),
            Some(&BTreeSet::from([d.id])),
        )
        .is_ok()
    );
    assert!(seq.check_admission(&BTreeSet::from([d.id])).is_ok());
    let expansion = inventory::expansion(
        &BTreeSet::from([d.id]),
        &BTreeSet::from([d.id, DestinationId([7; 16])]),
        inventory::ExpansionPolicy::Hold,
        false,
    );
    assert!(expansion.sends_paused);
    assert_eq!(
        expansion.outcome,
        Some(rtk_types::Outcome::CeremonyRequired)
    );

    let mut invalid = d;
    invalid.name = "spoof\u{202e}label".into();
    invalid.id = invalid.expected_id().unwrap();
    let invalid_decl = EgressDeclaration {
        space: SpaceId::from_bytes([2; 16]),
        member: roster[0].certificate.principal,
        device: roster[0].certificate.device,
        policy_generation: Generation(1),
        issued_at: Timestamp::UNIX_EPOCH,
        refresh_interval: rtk_types::DurationMs::from_hours(1),
        destinations: vec![invalid],
        persists_plaintext_to_disk: false,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec![],
        unknown_paths: vec![],
    };
    assert!(
        inventory::SequencedDeclaration::verify(
            Signed::sign(invalid_decl, &key).unwrap(),
            &key.verifying_key(),
            Seq(2),
            None,
        )
        .is_err()
    );

    let bridge = Destination {
        id: DestinationId([0; 16]),
        name: "acme".into(),
        kind: DestinationKind::Bridge {
            mode: rtk_proto::BridgeMode::Mirror,
            platform: "Slack".into(),
        },
        placement: Placement::EndpointLocal,
    };
    assert_eq!(
        bridge.display_name(),
        "Slack workspace \"acme\" via mirror bridge"
    );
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

fn disclosure_event(
    key: &SigningKey,
    number: u8,
    space: SpaceId,
    path: DisclosurePath,
    host_operated: bool,
) -> AttemptEvent {
    let now = Timestamp::from_millis(1_000);
    let device = DeviceId::from_bytes([number; 16]);
    let attempt = AttemptId::from_bytes([number; 16]);
    let ledger = rtk_proto::LedgerId::from_bytes([number; 16]);
    let attempt_record = AttemptRecord {
        attempt_id: attempt,
        effect_id: EffectId::from_bytes([number; 32]),
        request_id: RequestId::from_bytes([number; 16]),
        claim_generation: Generation(1),
        effect_class: EffectClass::E3,
        executor: device,
        time: now,
        disclosure_ref: Some(ledger),
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let intent = DisclosureIntent {
        ledger_id: ledger,
        attempt_id: attempt,
        space,
        object: DisclosedObject::Space,
        path,
        recipient_class: RecipientClass::NamedSink,
        host_operated,
        actor: device,
        time: now,
        expiry: None,
    };
    AttemptEvent::new(
        Signed::sign(attempt_record, key).unwrap(),
        Some(Signed::sign(intent, key).unwrap()),
        BTreeSet::new(),
    )
    .unwrap()
}

#[test]
fn undeclared_gateway_and_mirror_paths_fail_closed_in_host_confidential_spaces() {
    let mut rng = SeededRng::from_u64(120);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([121; 16]);
    let now = Timestamp::from_millis(1_000);
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &base_input(),
            now,
        )
        .unwrap();
    let ledger = DisclosureLedger::new(space);
    for (number, path) in [
        (122, DisclosurePath::Link(rtk_types::LinkLevel::L3)),
        (123, DisclosurePath::Bridge("mirror".into())),
    ] {
        assert_eq!(
            ledger
                .authorize_intent(
                    disclosure_event(&key, number, space, path, false),
                    &key.verifying_key(),
                    &history,
                    Generation(1),
                    now,
                    None,
                )
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::PolicyDenied
        );
    }
}

#[test]
fn an_exported_object_kind_must_match_its_disclosure_path() {
    use ledger::ExportedObjectId;
    let mut rng = SeededRng::from_u64(130);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([130; 16]);
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &base_input(),
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let local = Destination {
        id: DestinationId([130; 16]),
        name: "local webhook".into(),
        kind: DestinationKind::EgressWebhook,
        placement: Placement::EndpointLocal,
    };
    let ledger = DisclosureLedger::new(space);
    let authorized = ledger
        .authorize_intent(
            disclosure_event(&key, 131, space, DisclosurePath::Webhook, false),
            &key.verifying_key(),
            &history,
            Generation(1),
            Timestamp::from_millis(1_000),
            Some((&local, &BTreeSet::new())),
        )
        .unwrap();
    assert_eq!(
        authorized
            .for_exported_object(ExportedObjectId::Link(LinkId::from_bytes([131; 16])))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Malformed
    );
}

#[test]
fn host_operated_effects_append_an_exposure_mark_before_effect_execution() {
    let mut rng = SeededRng::from_u64(124);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([125; 16]);
    let now = Timestamp::from_millis(1_000);
    let mut input = base_input();
    input.admission = AdmissionPolicy::Open;
    input.host_readable_exports_enabled = true;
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
    let mut ledger = DisclosureLedger::new(space);
    let event = disclosure_event(&key, 126, space, DisclosurePath::Webhook, true);
    let authorized = ledger
        .authorize_intent(
            event,
            &key.verifying_key(),
            &history,
            Generation(1),
            now,
            None,
        )
        .unwrap();
    let ledger_id = rtk_proto::LedgerId::from_bytes([126; 16]);
    ledger
        .apply(
            authorized,
            JournalAppend::Durable {
                position: Seq(2),
                independent: true,
            },
        )
        .unwrap();
    ledger
        .start(ledger_id, &mut history, Generation(1), now)
        .unwrap();
    assert_eq!(history.exposures().len(), 1);
    assert!(
        history
            .render()
            .contains("delivered to a host-operated sink")
    );
}

#[test]
fn combination_predicates_use_snapshot_facts_and_evaluate_every_rule() {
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
    assert!(report.not_evaluated.is_empty());
    assert_eq!(
        combinations::reject(&ConfigFacts {
            broker_extension_reads_sealed: true,
            ..ConfigFacts::default()
        })
        .unwrap_err()
        .outcome()
        .to_string(),
        "prohibited-combination:PC-23"
    );
    assert!(
        combinations::validate(&ConfigFacts::default())
            .not_evaluated
            .is_empty()
    );
}

proptest! {
    #[test]
    fn history_tracks_roster_epoch_and_generation_sequences(steps in prop::collection::vec((0u8..3, any::<bool>(), any::<bool>()), 1..40)) {
        let mut history = LabelHistory::new();
        let mut epoch = 1;
        let mut generation = 1;
        let mut previous_roster = 0;
        let mut pending_removal = false;
        for (index, (roster, epoch_step, generation_step)) in steps.into_iter().enumerate() {
            if epoch_step { epoch += 1; pending_removal = false; }
            if previous_roster == 1 && roster == 0 && !epoch_step { pending_removal = true; }
            if generation_step { generation += 1; }
            let mut input = base_input();
            if roster != 0 {
                input.roster.push(inventory::Member {
                    certificate: unsafe_cert(), custodian_class: rtk_types::CustodianClass::Sc1,
                    admission: AdmissionProvenance::new(Epoch(epoch), "invite".into(), roster == 2, false),
                });
            }
            let position = Position { epoch: Epoch(epoch), seq: Seq(index as u64 + 1) };
            let now = Timestamp::from_millis(index as u64);
            history.advance(position, Generation(generation), &input, now).unwrap();
            let expected = if roster == 1 { ConfidentialityLabel::OpenSealed } else if pending_removal { ConfidentialityLabel::Sealed } else { ConfidentialityLabel::HostConfidential };
            prop_assert_eq!(history.current().unwrap().decision.label, expected);
            prop_assert!(history.check_disclosure(false, Generation(generation)).is_ok());
            prop_assert!(history.check_disclosure(false, Generation(generation - 1)).is_err());
            prop_assert!(history.advance(position, Generation(generation), &input, now).is_err());
            previous_roster = roster;
        }
    }

    #[test]
    fn retention_planning_is_idempotent(
        final_at in 0u64..10_000,
        exposure_end in 0u64..10_000,
        retention_days in 1u64..30,
    ) {
        let now = Timestamp::from_millis(20_000);
        let mut entries = [RetentionEntry {
            ledger: rtk_proto::LedgerId::from_bytes([90; 16]),
            final_at: Some(Timestamp::from_millis(final_at)),
            exposure_end: Some(Timestamp::from_millis(exposure_end)),
            cohort: None,
        }];
        let retention = rtk_types::DurationMs::from_days(retention_days);
        let plan = ledger::plan_retention(&entries, &BTreeSet::new(), retention, now).unwrap();
        prop_assert_eq!(plan.rewrap.len(), 1);
        entries[0].cohort = Some(plan.rewrap[0].cohort);
        let cohorts = BTreeSet::from([plan.rewrap[0].cohort]);
        let after = ledger::plan_retention(&entries, &cohorts, retention, now).unwrap();
        prop_assert!(after.rewrap.is_empty());
        prop_assert_eq!(after.destroy, plan.destroy);
    }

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
    sign_manifest(&mut manifest, &release_key);
    let verified = manifest
        .verify(&release_key.verifying_key(), &[9; 32], "sqlite")
        .unwrap();
    let view = guarantees::evaluate(
        "host-confidentiality",
        &Bounds::violated([Param::KtMaxStaleness]),
        &BTreeSet::new(),
        Some(&verified),
    )
    .unwrap();
    assert!(view.is_unavailable());
    assert!(view.assurance.is_none());
    assert!(view.unavailable.unwrap().reason.contains("bound-violated"));

    let mut no_requirement = CapabilityEvidence::new(
        "template.team".parse().unwrap(),
        EvidenceRequirement::None,
        "sqlite",
    );
    assert!(!no_requirement.meets_requirement());
    no_requirement
        .statuses
        .insert(EvidenceStatus::ImplementedUnproven);
    assert!(no_requirement.meets_requirement());
}

#[test]
fn evidence_claims_require_signature_and_running_build_context() {
    let mut manifest = EvidenceManifest::new([4; 32], "sqlite");
    assert!(
        manifest
            .outside_security_relevant_set
            .iter()
            .any(|id| id.as_str() == "template.team")
    );
    assert!(
        manifest
            .parameter_partitions
            .values()
            .all(|classes| !classes.is_empty())
    );
    assert!(
        manifest
            .pairs
            .iter()
            .all(|pair| !pair.first_class.is_empty() && !pair.second_class.is_empty())
    );
    let mut rng = SeededRng::from_u64(44);
    let release_key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    sign_manifest(&mut manifest, &release_key);
    let mut forged = manifest.clone();
    let mut forged_bytes = forged.signature.unwrap().to_bytes();
    forged_bytes[0] ^= 0x80;
    forged.signature = Some(Signature::from_bytes(&forged_bytes));
    assert!(
        forged
            .verify(&release_key.verifying_key(), &[4; 32], "sqlite")
            .is_err()
    );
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
}

#[test]
fn guarantee_rejects_unknown_unmet_conditions() {
    use guarantees::ConditionId;

    let ceremony = ConditionId::named("the confirmation channel is outside the agent's control");
    for unmet in [
        BTreeSet::from([ConditionId::named(
            "the confirmation channel is outside the agents control",
        )]),
        BTreeSet::from([ConditionId::Parameter(Param::KtWitnessK)]),
        BTreeSet::from([ceremony.clone(), ConditionId::named("unknown condition")]),
    ] {
        let error =
            guarantees::evaluate("human-ceremonies", &Bounds::ok(), &unmet, None).unwrap_err();
        assert_eq!(error.outcome(), rtk_types::Outcome::Malformed);
        assert_eq!(error.reason, "unknown condition");
    }

    for (id, condition) in [
        ("human-ceremonies", ceremony),
        (
            "host-confidentiality",
            ConditionId::Parameter(Param::KtWitnessK),
        ),
        (
            "authority",
            ConditionId::Parameter(Param::CapabilityTokenLifetime),
        ),
    ] {
        let view =
            guarantees::evaluate(id, &Bounds::ok(), &BTreeSet::from([condition]), None).unwrap();
        assert!(view.is_unavailable(), "{id}");
        assert!(
            view.unavailable
                .unwrap()
                .reason
                .starts_with("condition unmet:")
        );
    }
}

#[test]
fn guarantee_evidence_uses_registered_capabilities() {
    let mut manifest = EvidenceManifest::new([6; 32], "sqlite");
    let claim_capability = manifest.capabilities.keys().next().cloned().unwrap();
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
    sign_manifest(&mut manifest, &release_key);
    let verified = manifest
        .verify(&release_key.verifying_key(), &[6; 32], "sqlite")
        .unwrap();
    let view = guarantees::evaluate(
        "authenticity",
        &Bounds::ok(),
        &BTreeSet::new(),
        Some(&verified),
    )
    .unwrap();
    assert_eq!(view.assurance, Some(guarantees::AssuranceLevel::Enforced));
    let claim = verified.claim(&claim_capability, "enforced").unwrap();
    assert_eq!(claim.capability, claim_capability);
    assert!(
        guarantees::evaluate("authenticity", &Bounds::ok(), &BTreeSet::new(), None)
            .unwrap()
            .is_unavailable()
    );

    let unmet = BTreeSet::from([guarantees::ConditionId::Parameter(Param::KtWitnessK)]);
    let host_view = guarantees::evaluate(
        "host-confidentiality",
        &Bounds::ok(),
        &unmet,
        Some(&verified),
    )
    .unwrap();
    let conditions = &host_view.record.conditions;
    assert!(host_view.is_unavailable());
    assert!(host_view.assurance.is_none());
    assert_eq!(
        host_view.unavailable.as_ref().unwrap().reason,
        "condition unmet: k independent witnesses"
    );
    for (id, condition, outcome) in [
        (
            "secrets-opacity-veiled",
            guarantees::ConditionId::Parameter(Param::VQuorum),
            None,
        ),
        (
            "secrets-budgets",
            guarantees::ConditionId::named(
                "the independent V quorum or hardware counter is available",
            ),
            None,
        ),
        (
            "human-ceremonies",
            guarantees::ConditionId::named(
                "the confirmation channel is outside the agent's control",
            ),
            Some(rtk_types::Outcome::CeremonyRequired),
        ),
    ] {
        let view = guarantees::evaluate(
            id,
            &Bounds::ok(),
            &BTreeSet::from([condition]),
            Some(&verified),
        )
        .unwrap();
        assert!(view.is_unavailable(), "{id}");
        assert!(view.assurance.is_none(), "{id}");
        assert_eq!(view.unavailable.unwrap().outcome, outcome);
    }
    for (id, parameter) in [
        ("authority", Param::CapabilityTokenLifetime),
        ("authority", Param::CapabilityTokenLifetimeSensitive),
        ("consent", Param::ControllerObjectionWindow),
        ("effects", Param::DedupRetention),
    ] {
        let view = guarantees::evaluate(
            id,
            &Bounds::violated([parameter]),
            &BTreeSet::new(),
            Some(&verified),
        )
        .unwrap();
        assert!(view.assurance.is_none(), "{id}: {parameter}");
        assert_eq!(
            view.unavailable.unwrap().outcome,
            Some(rtk_types::Outcome::BoundViolated { parameter })
        );
    }
    assert_eq!(
        guarantees::lookup("receipts").unwrap().maximum_overshoot,
        "no bound"
    );
    assert!(
        conditions
            .iter()
            .find(|condition| condition.name == "fresh KT head")
            .is_some_and(|condition| condition.holds)
    );
    assert!(
        conditions
            .iter()
            .find(|condition| condition.name == "k independent witnesses")
            .is_some_and(|condition| !condition.holds)
    );
    assert!(
        conditions
            .iter()
            .find(|condition| condition.name == "independent release trust")
            .is_some_and(|condition| condition.holds)
    );

    for definition in guarantees::catalog() {
        let view = guarantees::evaluate(
            definition.id,
            &Bounds::ok(),
            &BTreeSet::new(),
            Some(&verified),
        )
        .unwrap();
        assert_eq!(
            view.assurance,
            Some(definition.assurance),
            "{}",
            definition.id
        );
    }
}

#[test]
fn pass_through_opacity_is_not_provided_in_ux18() {
    let view = guarantees::evaluate(
        "secrets-opacity-pass-through",
        &Bounds::ok(),
        &BTreeSet::new(),
        None,
    )
    .unwrap();
    assert_eq!(
        view.assurance,
        Some(guarantees::AssuranceLevel::NotProvided)
    );
    assert!(!view.is_unavailable());
    assert_eq!(view.evidence_label, "not-provided");
    assert_eq!(
        view.record.statement,
        "Reveal-equivalent, acknowledged by the creator, and labeled."
    );
    let answer = rtk_labels::SecurityAnswer::guarantee(&view);
    let rtk_labels::TypedAnswer::Guarantee(answer) = answer.answer() else {
        panic!("UX-18 answer kind")
    };
    assert!(answer.available);
    assert_eq!(answer.assurance.as_deref(), Some("not-provided"));
    assert_eq!(answer.reason, None);

    let unmet = BTreeSet::from([guarantees::ConditionId::named(
        "creator acknowledged reveal-equivalence",
    )]);
    let view =
        guarantees::evaluate("secrets-opacity-pass-through", &Bounds::ok(), &unmet, None).unwrap();
    assert!(view.is_unavailable());
    assert_eq!(view.assurance, None);
    assert_eq!(
        view.unavailable.unwrap().reason,
        "condition unmet: creator acknowledged reveal-equivalence"
    );
}

#[test]
fn evidence_gates_interpreter_replacement_and_vetting() {
    let gate = rtk_labels::InterpreterSwapGate {
        spec_suite_passed: true,
        differential_fuzzing_completed: true,
        independent_review_recorded: true,
        owner_accepted_obligations: false,
    };
    assert!(gate.authorize().is_err());
    assert_eq!(gate.properties().len(), 4);
    let record = rtk_labels::VettingRecord {
        component: "wasmi".into(),
        release: "1".into(),
        enabled_features: vec![],
        review_scope: "sandbox".into(),
        reviewer: "Independent runtime review".into(),
        reviewed_at: Timestamp::UNIX_EPOCH,
        open_findings: vec![],
        update_policy: "patch window".into(),
    };
    rtk_labels::VettingRecord::require(
        "wasmi",
        "1",
        &Default::default(),
        Timestamp::UNIX_EPOCH,
        Some(&record),
    )
    .unwrap();
    assert!(
        rtk_labels::VettingRecord::require(
            "wasmtime",
            "1",
            &Default::default(),
            Timestamp::UNIX_EPOCH,
            Some(&record)
        )
        .is_err()
    );
    assert!(rtk_labels::require_capability("call.sframe", None).is_err());
    assert!(rtk_labels::require_capability("unlisted-capability", None).is_err());
    let mut manifest = EvidenceManifest::new([8; 32], "sqlite");
    let id = "reach.r0".parse().unwrap();
    manifest.replace_security_provider(std::slice::from_ref(&id));
    assert_eq!(
        manifest.capabilities[&id].best_status(),
        EvidenceStatus::Unreviewed
    );
}

#[test]
fn assurance_gates_cover_x0_external_keys_bridges_and_reporting() {
    assert_eq!(
        rtk_labels::authority_presentation(rtk_types::EnforcementClass::X0),
        (rtk_labels::AssuranceLevel::Advisory, "advisory, no bound")
    );
    let key = rtk_labels::ExternalKeyAssurance {
        signature_valid: true,
        algorithm_allowed: true,
        openpgp_binding_signature_valid: true,
        openpgp_back_signature_valid: true,
        webauthn_user_presence_or_verification: true,
        role_binding_live_at_fresh_kt_head: true,
        hardware_provenance_claimed: false,
        external_revocation_verified: true,
        people_statements_advisory: true,
    };
    assert!(!key.all_currently_hold());
    assert_eq!(
        key.properties()
            .iter()
            .find(|property| property.name == "hardware provenance")
            .unwrap()
            .assurance,
        rtk_labels::AssuranceLevel::NotProvided
    );
    let bridge = rtk_labels::bridge_assurance(rtk_proto::BridgeMode::Mirror, true, "Slack");
    assert!(bridge.host_operated && bridge.statement.contains("plaintext"));
    assert_eq!(
        rtk_labels::reporting_label(rtk_labels::ReportingMode::DeniabilityKept),
        "reporting disabled; deniability kept, accountability given up"
    );
}

#[test]
fn exposure_path_registry_distinguishes_l3_and_notify() {
    let l3 = rtk_proto::DisclosurePath::Link(rtk_types::LinkLevel::L3);
    assert_eq!(
        rtk_labels::catalog::path_for(&l3).unwrap().kind,
        rtk_labels::catalog::ExposureKind::GatewayLink
    );
    let notify = rtk_proto::DisclosurePath::Bridge("notify".into());
    assert_eq!(
        rtk_labels::catalog::path_for(&notify).unwrap().kind,
        rtk_labels::catalog::ExposureKind::Notify
    );
    assert_eq!(
        rtk_labels::catalog::path_for(&rtk_proto::DisclosurePath::Report)
            .unwrap()
            .kind,
        rtk_labels::catalog::ExposureKind::Report
    );
    assert_eq!(
        rtk_labels::catalog::path_for(&rtk_proto::DisclosurePath::Archive)
            .unwrap()
            .kind,
        rtk_labels::catalog::ExposureKind::Archive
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
    let mut log = DisclosureLedger::new(space);
    assert_eq!(
        log.authorize_intent(
            event.clone(),
            &key.verifying_key(),
            &hist,
            Generation(1),
            now,
            None,
        )
        .unwrap_err()
        .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    let local_sink = Destination {
        id: DestinationId([31; 16]),
        name: "local sink".into(),
        kind: DestinationKind::EgressWebhook,
        placement: Placement::EndpointLocal,
    };
    let authorized = log
        .authorize_intent(
            event,
            &key.verifying_key(),
            &hist,
            Generation(1),
            now,
            Some((&local_sink, &BTreeSet::new())),
        )
        .unwrap();
    assert_eq!(
        log.apply(authorized, JournalAppend::Unavailable)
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
    let authorized = log
        .authorize_intent(
            event.clone(),
            &key.verifying_key(),
            &hist,
            Generation(1),
            now,
            Some((&local_sink, &BTreeSet::new())),
        )
        .unwrap();
    let mut replayed = DisclosureLedger::new(space);
    let mut replayed_history = hist.clone();
    replayed
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(event.clone())),
            Seq(7),
            &mut replayed_history,
        )
        .unwrap();
    assert_eq!(replayed_history, hist);
    assert_eq!(
        replayed.entry(ledger_id).unwrap().state(),
        DisclosureState::Possible
    );
    log.apply(
        authorized,
        JournalAppend::Durable {
            position: Seq(1),
            independent: true,
        },
    )
    .unwrap();
    assert_eq!(
        log.entry(ledger_id).unwrap().state(),
        DisclosureState::Authorized
    );
    log.start(ledger_id, &mut hist, Generation(1), now).unwrap();
    assert!(log.entry(ledger_id).unwrap().counts_as_exposure());
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let receipt = Receipt::new(
        ReceiptKind::WebhookDelivered,
        ReceiptSubject::Effect {
            effect_id: effect,
            attempt_id: attempt,
        },
        Issuer::Broker(BrokerId::from_bytes([77; 32])),
        Timestamp::from_millis(10_500),
    )
    .unwrap();
    log.observe(
        Signed::sign(receipt, &broker_key).unwrap(),
        &broker_key.verifying_key(),
    )
    .unwrap();
    assert_eq!(log.broker_observations().count(), 1);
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
            independent: true,
        },
        &mut hist,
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
            independent: true,
        },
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
fn retention_waits_for_live_exposure_end_without_blocking_other_entries() {
    let now = Timestamp::from_millis(100 * 86_400_000);
    let retention = rtk_types::DurationMs::from_days(90);
    let plan = ledger::plan_retention(
        &[
            RetentionEntry {
                ledger: rtk_proto::LedgerId::from_bytes([11; 16]),
                final_at: Some(Timestamp::from_millis(1)),
                exposure_end: Some(now.saturating_add(rtk_types::DurationMs::from_days(1))),
                cohort: None,
            },
            RetentionEntry {
                ledger: rtk_proto::LedgerId::from_bytes([12; 16]),
                final_at: Some(Timestamp::from_millis(1)),
                exposure_end: Some(Timestamp::from_millis(2)),
                cohort: None,
            },
        ],
        &BTreeSet::new(),
        retention,
        now,
    )
    .unwrap();
    assert_eq!(plan.rewrap.len(), 1);
    assert!(matches!(
        detail_view(
            SinkDetail {
                identity: "sink".into(),
                url: "https://sink".into(),
            },
            Some(Timestamp::from_millis(1)),
            None,
            now,
            retention,
        )
        .unwrap(),
        DetailView::Full(_)
    ));
}

#[test]
fn link_retention_uses_the_earliest_expiry_or_revocation() {
    let mut rng = SeededRng::from_u64(112);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let device = DeviceId::from_bytes([41; 16]);
    let attempt = AttemptId::from_bytes(id16(42));
    let space = SpaceId::from_bytes(id16(43));
    let ledger_id = rtk_proto::LedgerId::from_bytes(id16(44));
    let issued = Timestamp::from_millis(100);
    let ar = AttemptRecord {
        attempt_id: attempt,
        effect_id: EffectId::from_bytes([45; 32]),
        request_id: RequestId::from_bytes(id16(46)),
        claim_generation: Generation(1),
        effect_class: EffectClass::E2,
        executor: device,
        time: issued,
        disclosure_ref: Some(ledger_id),
        args_commitment: rtk_proto::ArgsCommitment([0; 32]),
    };
    let di = DisclosureIntent {
        ledger_id,
        attempt_id: attempt,
        space,
        object: DisclosedObject::Space,
        path: DisclosurePath::Link(rtk_types::LinkLevel::L1),
        recipient_class: RecipientClass::LinkHolders,
        host_operated: false,
        actor: device,
        time: issued,
        expiry: Some(Timestamp::from_millis(500)),
    };
    let event = AttemptEvent::new(
        Signed::sign(ar, &key).unwrap(),
        Some(Signed::sign(di, &key).unwrap()),
        BTreeSet::new(),
    )
    .unwrap();
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &base_input(),
            issued,
        )
        .unwrap();
    let mut ledger = DisclosureLedger::new(space);
    let authorized = ledger
        .authorize_intent(
            event,
            &key.verifying_key(),
            &history,
            Generation(1),
            issued,
            None,
        )
        .unwrap();
    ledger
        .apply(
            authorized,
            JournalAppend::Durable {
                position: Seq(1),
                independent: true,
            },
        )
        .unwrap();
    assert!(
        ledger
            .entry(ledger_id)
            .unwrap()
            .live(Timestamp::from_millis(200))
    );
    ledger
        .revoke(ledger_id, Timestamp::from_millis(1_000))
        .unwrap();
    assert!(
        !ledger
            .entry(ledger_id)
            .unwrap()
            .live(Timestamp::from_millis(1_000))
    );
    assert_eq!(
        ledger
            .entry(ledger_id)
            .unwrap()
            .retention(Timestamp::from_millis(1_000), None)
            .exposure_end,
        Some(Timestamp::from_millis(500))
    );
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let receipt = Receipt::new(
        ReceiptKind::LinkRedeemed,
        ReceiptSubject::Link {
            link: LinkId::from_bytes([47; 16]),
            ip_class: "coarse".into(),
        },
        Issuer::Broker(BrokerId::from_bytes([48; 32])),
        Timestamp::from_millis(1_000),
    )
    .unwrap();
    assert_eq!(
        ledger
            .observe(
                Signed::sign(receipt, &broker_key).unwrap(),
                &broker_key.verifying_key(),
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound
    );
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
fn security_answer_constructors_bind_questions_and_normative_text() {
    let secret = SecretUseWording::TwinGatedBearerRead {
        m: 8,
        p_f: ProbabilityBound::new(1, 256).unwrap(),
    };
    assert!(secret.render().contains("The destination holds the value."));
    assert_eq!(
        rtk_labels::SecurityAnswer::secret(rtk_labels::ux::SecretAnswer::from_input(
            rtk_labels::SecretAnswerInput {
                mode: "S2".into(),
                use_class: "mediated".into(),
                custodian_class: "SC-1".into(),
                attestation: "fresh".into(),
                enforcement_paths: vec![],
                bits_spent: 0,
                bits_remaining: Some(48),
                lifetime_cap: 48,
                use_ledger: vec![],
                recorded_echoes: vec![],
                wording: secret,
            },
        ))
        .question(),
        rtk_labels::QuestionId::Ux8
    );
    let controller = rtk_labels::SecurityAnswer::controller(ControllerAnswer {
        controllers: vec!["one".into()],
        threshold: 1,
        pending_objection_until: None,
        text: String::new(),
    });
    assert!(matches!(
        controller.answer(),
        rtk_labels::TypedAnswer::Controller(answer) if answer.text == "Controller takeover: one key."
    ));
    let consent =
        rtk_labels::SecurityAnswer::consent_self_loosening(ControllerSeparation::Cc3, false);
    assert!(matches!(
        consent.answer(),
        rtk_labels::TypedAnswer::ConsentSelfLoosening {
            separation: ControllerSeparation::Cc3,
            allowed: false
        }
    ));
    let pre_send = rtk_labels::ux::pre_send(PreSendInput {
        changes: vec!["bridge added".into()],
        hold: true,
        confirmed: false,
        bridge: true,
    });
    assert_eq!(pre_send.question(), rtk_labels::QuestionId::Ux2);
}

#[test]
fn normative_catalogs_and_status_registries_are_complete() {
    assert_eq!(rtk_labels::catalog::EXPOSURE_PATHS.len(), 26);
    assert_eq!(rtk_labels::guarantees::GUARANTEES.len(), 28);
    assert!(!rtk_labels::HOST_INVISIBLE.is_empty());
    assert!(!rtk_labels::HOST_CAPABILITIES.is_empty());
    assert!(
        rtk_labels::SECRET_LIMITS
            .iter()
            .any(|limit| limit.applicability == rtk_labels::SecretApplicability::PassThrough)
    );
    assert!(
        rtk_labels::SECRET_RESIDUALS
            .iter()
            .any(|residual| residual.applicability() == rtk_labels::SecretApplicability::TwinGated)
    );
    let expected_ids = [
        "confidentiality",
        "host-confidentiality",
        "admission",
        "direct-space-lock",
        "authenticity",
        "completeness",
        "authority",
        "consent",
        "secrets-containment",
        "secrets-opacity-veiled",
        "secrets-opacity-mediated-key-bound",
        "secrets-opacity-mediated-bearer-read-twin-gated",
        "secrets-opacity-mediated-bearer-write-or-twinless-read",
        "secrets-opacity-pass-through",
        "secrets-shared-basis",
        "secrets-use-policy-and-destination-pinning",
        "secrets-budgets",
        "locators",
        "non-discoverability",
        "effects",
        "authority-journal",
        "receipts",
        "budgets-cost-14-3",
        "burn-and-expiry",
        "exposure",
        "human-ceremonies",
        "wake",
        "metadata",
    ];
    assert_eq!(
        rtk_labels::guarantees::GUARANTEES
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        expected_ids
    );
}

#[test]
fn all_eighteen_security_answers_are_constructible() {
    use rtk_labels::{QuestionId::*, SecurityAnswer as Answer, TypedAnswer, ux::*};
    let label = labels::evaluate(&base_input(), Timestamp::UNIX_EPOCH);
    let history = LabelHistory::new();
    let objects =
        DisclosureLedger::new(SpaceId::from_bytes([1; 16])).exported_objects(Timestamp::UNIX_EPOCH);
    let view = guarantees::evaluate("receipts", &Bounds::ok(), &BTreeSet::new(), None).unwrap();
    let answers = [
        (Ux1, Answer::membership(MembershipEvent::NewPrincipal)),
        (
            Ux2,
            pre_send(PreSendInput {
                changes: vec![],
                hold: false,
                confirmed: false,
                bridge: false,
            }),
        ),
        (
            Ux3,
            Answer::confidentiality(
                &label,
                &history,
                "declared".into(),
                &objects,
                &rtk_labels::CryptographicMembershipInventory::new(Epoch(0), vec![]),
            ),
        ),
        (
            Ux4,
            Answer::conversation(ConversationAnswer::direct("peer")),
        ),
        (Ux5, visibility(Visibility::Private)),
        (Ux6, disclosure(DisclosureAnswer::new(vec![], vec![]))),
        (
            Ux7,
            Answer::link(LinkAnswer {
                level: "L1".into(),
                verb: "view".into(),
                retrieval_mode: "once".into(),
                expiry: Timestamp::from_millis(10),
                uses: "one".into(),
                shortener_sees_clicks: false,
                readers: "key holders".into(),
                host_proof_paths: vec!["native".into()],
            }),
        ),
        (
            Ux8,
            Answer::secret(SecretAnswer::from_input(SecretAnswerInput {
                mode: "S2".into(),
                use_class: "MRA-1".into(),
                custodian_class: "SC-1".into(),
                attestation: "fresh".into(),
                enforcement_paths: vec![],
                bits_spent: 0,
                bits_remaining: Some(48),
                lifetime_cap: 48,
                use_ledger: vec![],
                recorded_echoes: vec![],
                wording: SecretUseWording::KeyBound,
            })),
        ),
        (
            Ux9,
            Answer::consent(ConsentAnswer {
                rules: vec![],
                disclosed_to_host: vec![],
                role_growth: vec![],
                bridge_opt_ins: vec![],
                controller_separation: ControllerSeparation::Cc1,
            }),
        ),
        (
            Ux10,
            Answer::consent_self_loosening(ControllerSeparation::Cc1, false),
        ),
        (
            Ux11,
            Answer::controller(ControllerAnswer {
                controllers: vec!["controller".into()],
                threshold: 1,
                pending_objection_until: None,
                text: String::new(),
            }),
        ),
        (Ux12, Answer::keys(KeyAnswer { keys: vec![] })),
        (Ux13, verification(VerificationAnswer::Stale)),
        (
            Ux14,
            Answer::burn(BurnAnswer {
                accepted: true,
                warning: Some("not guaranteed".into()),
                outcome: None,
            }),
        ),
        (
            Ux15,
            Answer::revocation(RevocationAnswer {
                stopped_now: false,
                stops_at: Some(Timestamp::from_millis(10)),
                already_escaped: vec![],
                rotate_at_source: true,
            }),
        ),
        (
            Ux16,
            Answer::loss(LossAnswer {
                statement: "content is unrecoverable".into(),
                requires_acknowledgment: true,
            }),
        ),
        (
            Ux17,
            Answer::outcome_unknown(UnknownAnswer {
                attempts: vec!["attempt".into()],
                evidence_gap: true,
            }),
        ),
        (Ux18, Answer::guarantee(&view)),
    ];
    for (question, answer) in answers {
        assert_eq!(answer.question(), question);
        let encoded = rtk_codec::to_vec(&answer).unwrap();
        assert_eq!(rtk_codec::from_slice::<Answer>(&encoded).unwrap(), answer);
    }
    for view in [
        view,
        guarantees::evaluate(
            "host-confidentiality",
            &Bounds::ok(),
            &BTreeSet::from([guarantees::ConditionId::Parameter(Param::KtWitnessK)]),
            None,
        )
        .unwrap(),
    ] {
        let answer = Answer::guarantee(&view);
        let TypedAnswer::Guarantee(answer) = answer.answer() else {
            panic!("UX-18 answer kind")
        };
        assert_eq!(answer.available, !view.is_unavailable());
        assert_eq!(
            answer.assurance,
            view.assurance.map(|level| level.to_string())
        );
        assert_eq!(answer.reason, view.unavailable.map(|reason| reason.reason));
        assert_eq!(answer.evidence, view.evidence);
    }
}

#[test]
fn coalesced_ranges_keep_the_latest_sequence_generation_and_time() {
    let mut history = LabelHistory::new();
    let input = base_input();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    let original = history.ranges().to_vec();
    history
        .advance(
            Position {
                epoch: Epoch(2),
                seq: Seq(3),
            },
            Generation(2),
            &input,
            Timestamp::from_millis(3),
        )
        .unwrap();
    assert_eq!(history.ranges(), original);
    assert!(history.check_disclosure(false, Generation(2)).is_ok());
    assert_eq!(
        history
            .check_disclosure(false, Generation(1))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Fenced
    );
    for (epoch, seq, generation, time) in [(2, 2, 2, 4), (1, 4, 2, 4), (2, 4, 1, 4)] {
        assert_eq!(
            history
                .advance(
                    Position {
                        epoch: Epoch(epoch),
                        seq: Seq(seq)
                    },
                    Generation(generation),
                    &input,
                    Timestamp::from_millis(time)
                )
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::Fenced
        );
    }
    // PRD §17.3: observation time can regress while the authenticated position advances.
    // The new range keeps the last observed time instead of fencing sequenced content.
    let mut changed = input;
    changed.admission = AdmissionPolicy::Open;
    let next = history
        .advance(
            Position {
                epoch: Epoch(2),
                seq: Seq(4),
            },
            Generation(2),
            &changed,
            Timestamp::from_millis(2),
        )
        .unwrap();
    assert_eq!(next.at, Timestamp::from_millis(3));
    assert_eq!(next.decision.label, ConfidentialityLabel::OpenSealed);
}

#[test]
fn rejected_disclosures_never_claim_delivery() {
    let mut rng = SeededRng::from_u64(201);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([201; 16]);
    for started in [false, true] {
        let mut input = base_input();
        input.host_readable_exports_enabled = true;
        let mut history = LabelHistory::new();
        history
            .advance(
                Position {
                    epoch: Epoch(1),
                    seq: Seq(1),
                },
                Generation(1),
                &input,
                Timestamp::from_millis(1_000),
            )
            .unwrap();
        let mut ledger = DisclosureLedger::new(space);
        let event = disclosure_event(&key, 202, space, DisclosurePath::Webhook, true);
        let attempt = event.record().statement.clone();
        let id = event.disclosure().unwrap().statement.ledger_id;
        let authorized = ledger
            .authorize_intent(
                event.clone(),
                &key.verifying_key(),
                &history,
                Generation(1),
                Timestamp::from_millis(1_000),
                None,
            )
            .unwrap();
        ledger
            .apply(
                authorized,
                JournalAppend::Durable {
                    position: Seq(1),
                    independent: true,
                },
            )
            .unwrap();
        if started {
            ledger
                .start(
                    id,
                    &mut history,
                    Generation(1),
                    Timestamp::from_millis(1_000),
                )
                .unwrap();
        }
        let outcome = Signed::sign(
            OutcomeRecord {
                attempt_id: attempt.attempt_id,
                effect_id: attempt.effect_id,
                request_id: attempt.request_id,
                claim_generation: attempt.claim_generation,
                executor: attempt.executor,
                time: Timestamp::from_millis(2_000),
                status: OutcomeStatus::FailedDefinite,
                details_seq: None,
                disclosure_state: Some(DisclosureState::Rejected),
            },
            &key,
        )
        .unwrap();
        ledger
            .record_outcome(
                outcome.clone(),
                &key.verifying_key(),
                JournalAppend::Durable {
                    position: Seq(2),
                    independent: true,
                },
                &mut history,
            )
            .unwrap();
        let mut replayed = DisclosureLedger::new(space);
        let mut replayed_history = history.clone();
        replayed
            .replay(
                rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
                Seq(1),
                &mut replayed_history,
            )
            .unwrap();
        replayed
            .replay(
                rtk_proto::EvidenceEvent::Outcome(outcome),
                Seq(2),
                &mut replayed_history,
            )
            .unwrap();
        // D8: restore cannot know the attempt never started; its conservative mark survives.
        assert_eq!(replayed_history.exposures().len(), 1);
        assert_eq!(history.exposures().is_empty(), !started);
        assert!(replayed_history.render().contains("possibly delivered"));
        assert!(!history.render().contains("was delivered"));
        assert_eq!(history.render().contains("possibly delivered"), started);
        assert_eq!(history.exposures().len(), usize::from(started));
        assert!(!ledger.entry(id).unwrap().counts_as_exposure());
        assert_eq!(
            ledger
                .exported_objects(Timestamp::from_millis(2_000))
                .host_readable_disclosures,
            0
        );
    }
}

#[test]
fn replay_rejects_mismatched_outcomes_and_terminal_transitions() {
    use rtk_proto::EvidenceEvent;
    let mut rng = SeededRng::from_u64(203);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([203; 16]);
    let event = disclosure_event(&key, 204, space, DisclosurePath::Webhook, true);
    let attempt = event.record().statement.clone();
    let id = event.disclosure().unwrap().statement.ledger_id;
    let mut replayed = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    replayed
        .replay(
            EvidenceEvent::Attempt(Box::new(event)),
            Seq(1),
            &mut history,
        )
        .unwrap();
    let outcome = OutcomeRecord {
        attempt_id: attempt.attempt_id,
        effect_id: EffectId::from_bytes([99; 32]),
        request_id: attempt.request_id,
        claim_generation: attempt.claim_generation,
        executor: attempt.executor,
        time: Timestamp::from_millis(2_000),
        status: OutcomeStatus::Done,
        details_seq: None,
        disclosure_state: Some(DisclosureState::Acknowledged),
    };
    let before = replayed.clone();
    let history_before = history.clone();
    assert!(
        replayed
            .replay(
                EvidenceEvent::Outcome(Signed::sign(outcome.clone(), &key).unwrap()),
                Seq(2),
                &mut history,
            )
            .is_err()
    );
    assert_eq!(replayed, before);
    assert_eq!(history, history_before);
    let good = OutcomeRecord {
        effect_id: attempt.effect_id,
        ..outcome
    };
    replayed
        .replay(
            EvidenceEvent::Outcome(Signed::sign(good.clone(), &key).unwrap()),
            Seq(2),
            &mut history,
        )
        .unwrap();
    assert_eq!(
        replayed.entry(id).unwrap().state(),
        DisclosureState::Acknowledged
    );
    let rejected = OutcomeRecord {
        status: OutcomeStatus::FailedDefinite,
        disclosure_state: Some(DisclosureState::Rejected),
        ..good
    };
    let before = replayed.clone();
    let history_before = history.clone();
    assert!(
        replayed
            .replay(
                EvidenceEvent::Outcome(Signed::sign(rejected, &key).unwrap()),
                Seq(3),
                &mut history,
            )
            .is_err()
    );
    assert_eq!(replayed, before);
    assert_eq!(history, history_before);
}

#[test]
fn live_and_replayed_outcomes_and_reconciliations_agree() {
    use rtk_proto::EvidenceEvent;
    let mut rng = SeededRng::from_u64(205);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([205; 16]);
    let event = disclosure_event(&key, 206, space, DisclosurePath::Webhook, true);
    let a = event.record().statement.clone();
    let id = event.disclosure().unwrap().statement.ledger_id;
    let policy_generation = Generation(a.claim_generation.0 + 1);
    let mut input = base_input();
    input.host_readable_exports_enabled = true;
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            policy_generation,
            &input,
            a.time,
        )
        .unwrap();
    let mut live = DisclosureLedger::new(space);
    let authorized = live
        .authorize_intent(
            event.clone(),
            &key.verifying_key(),
            &history,
            policy_generation,
            a.time,
            None,
        )
        .unwrap();
    live.apply(
        authorized,
        JournalAppend::Durable {
            position: Seq(1),
            independent: true,
        },
    )
    .unwrap();
    let before = live.clone();
    assert_eq!(
        live.start(id, &mut history, a.claim_generation, a.time)
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Fenced
    );
    assert_eq!(live, before);
    let mut replayed_history = history.clone();
    live.start(id, &mut history, policy_generation, a.time)
        .unwrap();
    let mut replayed = DisclosureLedger::new(space);
    replayed
        .replay(
            EvidenceEvent::Attempt(Box::new(event)),
            Seq(1),
            &mut replayed_history,
        )
        .unwrap();
    assert_eq!(live, replayed);
    assert_eq!(history, replayed_history);
    assert!(replayed_history.render().contains("possibly delivered"));
    for (status, state) in [
        (OutcomeStatus::Done, DisclosureState::Acknowledged),
        (OutcomeStatus::Done, DisclosureState::EndpointClaimed),
        (OutcomeStatus::FailedDefinite, DisclosureState::Rejected),
        (OutcomeStatus::Unknown, DisclosureState::Possible),
    ] {
        let mut live = live.clone();
        let mut replayed = replayed.clone();
        let mut history = history.clone();
        let mut replayed_history = replayed_history.clone();
        let record = Signed::sign(
            OutcomeRecord {
                attempt_id: a.attempt_id,
                effect_id: a.effect_id,
                request_id: a.request_id,
                claim_generation: a.claim_generation,
                executor: a.executor,
                time: Timestamp::from_millis(2_000),
                status,
                details_seq: None,
                disclosure_state: Some(state),
            },
            &key,
        )
        .unwrap();
        let before = live.clone();
        live.check_outcome(&record, &key.verifying_key()).unwrap();
        assert_eq!(live, before);
        live.record_outcome(
            record.clone(),
            &key.verifying_key(),
            JournalAppend::Durable {
                position: Seq(2),
                independent: true,
            },
            &mut history,
        )
        .unwrap();
        replayed
            .replay(
                EvidenceEvent::Outcome(record),
                Seq(2),
                &mut replayed_history,
            )
            .unwrap();
        assert_eq!(live, replayed);
        assert_eq!(history, replayed_history);
        for resolution in [
            Resolution::ConfirmedDone,
            Resolution::ConfirmedNotDone,
            Resolution::Abandoned,
        ] {
            let mut live = live.clone();
            let mut replayed = replayed.clone();
            let rec = Signed::sign(
                ReconciliationRecord {
                    attempt_id: a.attempt_id,
                    effect_id: a.effect_id,
                    request_id: a.request_id,
                    resolution,
                    reconciler: a.executor,
                    time: Timestamp::from_millis(3 * 86_400_000),
                    next_attempt_epoch: None,
                },
                &key,
            )
            .unwrap();
            let before = live.clone();
            let check = live.check_reconciliation(&rec, &key.verifying_key());
            assert_eq!(live, before);
            assert_eq!(check.is_ok(), state == DisclosureState::Possible);
            let mut reconciled_history = history.clone();
            let mut restored_history = replayed_history.clone();
            let applied = live.reconcile(
                rec.clone(),
                &key.verifying_key(),
                JournalAppend::Durable {
                    position: Seq(3),
                    independent: true,
                },
                &mut reconciled_history,
            );
            let restored = replayed.replay(
                EvidenceEvent::Reconciliation(rec.clone()),
                Seq(3),
                &mut restored_history,
            );
            assert_eq!(applied, restored);
            assert_eq!(live, replayed);
            assert_eq!(reconciled_history, restored_history);
            if state == DisclosureState::Possible {
                let rendered = reconciled_history.render();
                match resolution {
                    Resolution::ConfirmedDone => {
                        assert!(rendered.contains("was delivered to a host-operated sink"));
                        assert!(!rendered.contains("possibly delivered"));
                        assert!(rendered.contains("on 1 Jan."), "{rendered}");
                        assert!(!rendered.contains("on 4 Jan."));
                        assert_eq!(reconciled_history.exposures().len(), 2);
                        assert_eq!(reconciled_history.exposures()[0], history.exposures()[0]);
                        assert!(matches!(
                            reconciled_history.exposures().last(),
                            Some(labels::ExposureRecord::Mark(mark))
                                if !mark.possible && mark.time == Timestamp::from_millis(3 * 86_400_000)
                        ));
                    }
                    Resolution::ConfirmedNotDone => {
                        assert!(rendered.contains("did not occur"));
                    }
                    Resolution::Abandoned => assert_eq!(reconciled_history, history),
                }
                assert!(
                    live.check_reconciliation(&rec, &key.verifying_key())
                        .is_err()
                );
                assert!(
                    replayed
                        .replay(
                            EvidenceEvent::Reconciliation(rec),
                            Seq(4),
                            &mut restored_history
                        )
                        .is_err()
                );
                assert_eq!(live, replayed);
                assert_eq!(reconciled_history, restored_history);
            } else {
                assert_eq!(reconciled_history, history);
            }
        }
    }
    let invalid = Signed::sign(
        OutcomeRecord {
            attempt_id: a.attempt_id,
            effect_id: a.effect_id,
            request_id: a.request_id,
            claim_generation: Generation(99),
            executor: a.executor,
            time: Timestamp::from_millis(2_000),
            status: OutcomeStatus::Done,
            details_seq: None,
            disclosure_state: Some(DisclosureState::Acknowledged),
        },
        &key,
    )
    .unwrap();
    assert_eq!(
        live.check_outcome(&invalid, &key.verifying_key())
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Fenced
    );
    let mismatched = Signed::sign(
        ReconciliationRecord {
            attempt_id: a.attempt_id,
            effect_id: EffectId::from_bytes([99; 32]),
            request_id: a.request_id,
            resolution: Resolution::ConfirmedDone,
            reconciler: a.executor,
            time: Timestamp::from_millis(3 * 86_400_000),
            next_attempt_epoch: None,
        },
        &key,
    )
    .unwrap();
    assert!(
        live.check_reconciliation(&mismatched, &key.verifying_key())
            .is_err()
    );
    assert!(
        replayed
            .replay(
                EvidenceEvent::Reconciliation(mismatched),
                Seq(2),
                &mut replayed_history
            )
            .is_err()
    );
    assert_eq!(live, replayed);
    assert_eq!(history, replayed_history);
}

#[test]
fn recording_and_backup_exposures_describe_the_recorded_content() {
    let recording = rtk_labels::catalog::path_for(&DisclosurePath::CallRecording).unwrap();
    assert!(recording.exposed.contains("recorded media"));
    assert_eq!(
        recording.relation,
        rtk_labels::catalog::ExposureRelation::DeclaredRecipient
    );
    let backup = rtk_labels::catalog::path_for(&DisclosurePath::Backup).unwrap();
    assert!(backup.exposed.contains("backup contents"));
    assert_eq!(
        backup.relation,
        rtk_labels::catalog::ExposureRelation::DeclaredRecipient
    );
}

#[test]
fn bridge_assurance_names_each_property_for_each_mode() {
    use rtk_labels::AssuranceLevel;
    use rtk_proto::BridgeMode;
    for mode in [
        BridgeMode::Notify,
        BridgeMode::RelaySealed,
        BridgeMode::Mirror,
    ] {
        let bridge = rtk_labels::bridge_assurance(mode, true, "mail.example");
        assert!(bridge.host_operated);
        let received = &bridge.properties[0];
        assert_eq!(
            received.assurance,
            if mode == BridgeMode::Mirror {
                AssuranceLevel::NotProvided
            } else {
                AssuranceLevel::Enforced
            }
        );
        assert!(bridge.properties.iter().any(|p| {
            p.name
                .contains("opt-in, identity ceilings, and command confirmation")
                && p.assurance == AssuranceLevel::Enforced
        }));
        assert!(bridge.properties.iter().any(|p| p.name.contains("Deletion")
            && p.name.contains("no bound")
            && p.assurance == AssuranceLevel::Advisory));
        if mode != BridgeMode::Notify {
            assert!(bridge.properties.iter().any(|p| {
                p.name
                    .contains("Confidentiality from the bridge operator: none")
                    && p.assurance == AssuranceLevel::NotProvided
                    && !p.holds
            }));
        }
        match mode {
            BridgeMode::Notify => assert!(bridge.plaintext_recipients.is_empty()),
            BridgeMode::RelaySealed => {
                assert_eq!(bridge.plaintext_recipients, ["bridge operator"]);
                assert!(
                    bridge
                        .statement
                        .contains("encrypted from the bridge to your key")
                );
                assert!(bridge.statement.contains("unprotected addresses, dates, sizes, message and threading IDs, and MIME outer structure"));
            }
            BridgeMode::Mirror => assert_eq!(
                bridge.plaintext_recipients,
                ["bridge operator", "mail.example"]
            ),
        }
    }
}

#[test]
fn capability_gate_rejects_unknown_identifiers() {
    assert_eq!(
        rtk_labels::require_capability("unlisted-capability", None)
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::CapabilityAbsent
    );
}

#[test]
fn capability_gates_use_verified_build_evidence() {
    let mut rng = SeededRng::from_u64(207);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    let mut manifest = EvidenceManifest::new([7; 32], "sqlite");
    let ids = [
        "reach.r0",
        "reach.r1",
        "reach.r2",
        "call.sframe",
        "secret.s2.bound",
        "bridge.email.relay-sealed.hp",
    ];
    sign_manifest(&mut manifest, &key);
    let unproven = manifest
        .verify(&key.verifying_key(), &[7; 32], "sqlite")
        .unwrap();
    for id in ids {
        assert!(rtk_labels::require_capability(id, Some(&unproven)).is_err());
        for status in [
            EvidenceStatus::Rehearsed,
            EvidenceStatus::ImplementationTested,
            EvidenceStatus::Reviewed,
        ] {
            manifest.set_status(&id.parse().unwrap(), status).unwrap();
        }
    }
    sign_manifest(&mut manifest, &key);
    let proven = manifest
        .verify(&key.verifying_key(), &[7; 32], "sqlite")
        .unwrap();
    for id in ids {
        rtk_labels::require_capability(id, Some(&proven)).unwrap();
    }
    for id in ["pairing", "long-term-confidential", "unknown"] {
        assert!(rtk_types::capabilities::lookup(id).is_none());
        assert_eq!(
            rtk_labels::require_capability(id, Some(&proven))
                .unwrap_err()
                .outcome(),
            rtk_types::Outcome::CapabilityAbsent
        );
    }
    assert_eq!(
        rtk_labels::require_capability("bridge.notify", Some(&proven))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::CapabilityWithdrawn {
            id: "bridge.notify".parse().unwrap()
        }
    );
    manifest.replace_security_provider(&["reach.r0".parse().unwrap()]);
    sign_manifest(&mut manifest, &key);
    let changed = manifest
        .verify(&key.verifying_key(), &[7; 32], "sqlite")
        .unwrap();
    assert!(rtk_labels::require_capability("reach.r0", Some(&changed)).is_err());
}

#[test]
fn exported_objects_count_actual_live_expired_revoked_and_rejected_entries() {
    let mut rng = SeededRng::from_u64(904);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([11; 16]);
    let mut input = base_input();
    input.host_readable_exports_enabled = true;
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let local = Destination {
        id: DestinationId([1; 16]),
        name: "local".into(),
        kind: DestinationKind::EgressWebhook,
        placement: Placement::EndpointLocal,
    };
    let mut ledger = DisclosureLedger::new(space);
    for (number, path, host, expiry, status, state) in [
        (
            1,
            DisclosurePath::Link(rtk_types::LinkLevel::L1),
            false,
            None,
            OutcomeStatus::Done,
            DisclosureState::EndpointClaimed,
        ),
        (
            2,
            DisclosurePath::Link(rtk_types::LinkLevel::L2),
            false,
            Some(Timestamp::from_millis(5_000)),
            OutcomeStatus::Done,
            DisclosureState::EndpointClaimed,
        ),
        (
            3,
            DisclosurePath::Webhook,
            true,
            None,
            OutcomeStatus::Done,
            DisclosureState::Acknowledged,
        ),
        (
            4,
            DisclosurePath::Webhook,
            true,
            None,
            OutcomeStatus::FailedDefinite,
            DisclosureState::Rejected,
        ),
        (
            5,
            DisclosurePath::Notify("digest".into()),
            false,
            None,
            OutcomeStatus::Unknown,
            DisclosureState::Possible,
        ),
    ] {
        let object = match &path {
            DisclosurePath::Link(_) => {
                ledger::ExportedObjectId::Link(LinkId::from_bytes([number; 16]))
            }
            _ => ledger::ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes(
                [number; 16],
            )),
        };
        let event = disclosure_event(&key, number, space, path, host);
        let a = event.record().statement.clone();
        let mut intent = event.disclosure().unwrap().statement.clone();
        intent.expiry = expiry;
        let id = intent.ledger_id;
        let event = AttemptEvent::new(
            event.record().clone(),
            Some(Signed::sign(intent, &key).unwrap()),
            BTreeSet::new(),
        )
        .unwrap();
        let parties = BTreeSet::new();
        let destination = (!host).then_some((&local, &parties));
        let authorized = ledger
            .authorize_intent(
                event,
                &key.verifying_key(),
                &history,
                Generation(1),
                a.time,
                destination,
            )
            .unwrap();
        ledger
            .apply(
                authorized.for_exported_object(object).unwrap(),
                JournalAppend::Durable {
                    position: Seq(u64::from(number) * 2 - 1),
                    independent: true,
                },
            )
            .unwrap();
        ledger
            .start(id, &mut history, Generation(1), a.time)
            .unwrap();
        let outcome = Signed::sign(
            OutcomeRecord {
                attempt_id: a.attempt_id,
                effect_id: a.effect_id,
                request_id: a.request_id,
                claim_generation: a.claim_generation,
                executor: a.executor,
                time: Timestamp::from_millis(2_000),
                status,
                details_seq: None,
                disclosure_state: Some(state),
            },
            &key,
        )
        .unwrap();
        ledger
            .record_outcome(
                outcome,
                &key.verifying_key(),
                JournalAppend::Durable {
                    position: Seq(u64::from(number) * 2),
                    independent: true,
                },
                &mut history,
            )
            .unwrap();
    }
    let now = Timestamp::from_millis(6_000);
    let objects = ledger.exported_objects(now);
    assert_eq!(
        objects.live,
        BTreeMap::from([
            ("sealed link".into(), 1),
            ("egress webhook".into(), 1),
            ("notify registration".into(), 1)
        ])
    );
    assert_eq!(
        objects.historical,
        BTreeMap::from([("sealed link".into(), 1)])
    );
    assert_eq!(objects.host_readable_disclosures, 1);
    assert!(objects.render().contains("1 live egress webhook"));
    assert!(objects.render().ends_with("1 host-readable disclosure."));
    ledger
        .revoke(rtk_proto::LedgerId::from_bytes([1; 16]), now)
        .unwrap();
    let objects = ledger.exported_objects(now);
    assert!(!objects.live.contains_key("sealed link"));
    assert_eq!(objects.historical["sealed link"], 2);
    assert!(objects.render().contains("1 expired link, 1 revoked link"));
}

#[test]
fn notify_ledger_paths_accept_the_closed_notice_event_set() {
    for event in [
        "new-message",
        "new-member",
        "request",
        "decision-pending",
        "digest",
        "mention",
        "reply",
    ] {
        assert_eq!(
            rtk_labels::catalog::path_for(&DisclosurePath::Notify(event.into()))
                .unwrap()
                .kind,
            rtk_labels::catalog::ExposureKind::Notify
        );
    }
    assert!(rtk_labels::catalog::path_for(&DisclosurePath::Notify("activity".into())).is_err());
}

#[test]
fn independent_destinations_gain_no_mark_when_attempt_outcome_and_reconciliation_replay() {
    let mut rng = SeededRng::from_u64(309);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([93; 16]);
    for path in [
        DisclosurePath::Webhook,
        DisclosurePath::Link(rtk_types::LinkLevel::L1),
    ] {
        let event = disclosure_event(&key, 94, space, path, false);
        let a = event.record().statement.clone();
        let mut history = LabelHistory::new();
        let mut ledger = DisclosureLedger::new(space);
        ledger
            .replay(
                rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
                Seq(1),
                &mut history,
            )
            .unwrap();
        assert!(history.exposures().is_empty());
        ledger
            .replay(
                rtk_proto::EvidenceEvent::Outcome(
                    Signed::sign(
                        OutcomeRecord {
                            attempt_id: a.attempt_id,
                            effect_id: a.effect_id,
                            request_id: a.request_id,
                            claim_generation: a.claim_generation,
                            executor: a.executor,
                            time: Timestamp::from_millis(2_000),
                            status: OutcomeStatus::Unknown,
                            details_seq: None,
                            disclosure_state: Some(DisclosureState::Possible),
                        },
                        &key,
                    )
                    .unwrap(),
                ),
                Seq(2),
                &mut history,
            )
            .unwrap();
        assert!(history.exposures().is_empty());
        ledger
            .replay(
                rtk_proto::EvidenceEvent::Reconciliation(
                    Signed::sign(
                        ReconciliationRecord {
                            attempt_id: a.attempt_id,
                            effect_id: a.effect_id,
                            request_id: a.request_id,
                            resolution: Resolution::ConfirmedDone,
                            reconciler: a.executor,
                            time: Timestamp::from_millis(3 * 86_400_000),
                            next_attempt_epoch: None,
                        },
                        &key,
                    )
                    .unwrap(),
                ),
                Seq(3),
                &mut history,
            )
            .unwrap();
        assert!(history.exposures().is_empty());
        assert_eq!(
            ledger
                .exported_objects(Timestamp::from_millis(3 * 86_400_000))
                .host_readable_disclosures,
            0
        );
    }
}

#[test]
fn broker_observations_cannot_be_endpoint_claims() {
    let mut rng = SeededRng::from_u64(401);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([1; 16]);
    let event = disclosure_event(&key, 2, space, DisclosurePath::Webhook, true);
    let a = event.record().statement.clone();
    let mut ledger = DisclosureLedger::new(space);
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
            Seq(1),
            &mut LabelHistory::new(),
        )
        .unwrap();
    let receipt = Signed::sign(
        Receipt::new(
            ReceiptKind::WebhookDelivered,
            ReceiptSubject::Effect {
                effect_id: a.effect_id,
                attempt_id: a.attempt_id,
            },
            Issuer::Device(a.executor),
            Timestamp::from_millis(2_000),
        )
        .unwrap(),
        &key,
    )
    .unwrap();
    assert_eq!(
        ledger
            .observe(receipt, &key.verifying_key())
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    assert_eq!(ledger.broker_observations().count(), 0);
}

#[test]
fn broker_observations_require_matching_kind_and_path() {
    let mut rng = SeededRng::from_u64(409);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let space = SpaceId::from_bytes([9; 16]);
    let webhook = disclosure_event(&device_key, 9, space, DisclosurePath::Webhook, false);
    let webhook_attempt = webhook.record().statement.clone();
    let link = disclosure_event(
        &device_key,
        10,
        space,
        DisclosurePath::Link(rtk_types::LinkLevel::L3),
        false,
    );
    let link_attempt = link.record().statement.clone();
    let link_id = LinkId::from_bytes([13; 16]);
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(webhook)),
            Seq(1),
            &mut history,
        )
        .unwrap();
    ledger
        .replay_for_exported_object(
            link,
            ledger::ExportedObjectId::Link(link_id),
            Seq(2),
            &mut history,
        )
        .unwrap();
    let receipt = |kind, subject| {
        Signed::sign(
            Receipt::new(
                kind,
                subject,
                Issuer::Broker(BrokerId::from_bytes([9; 32])),
                Timestamp::from_millis(2_000),
            )
            .unwrap(),
            &broker_key,
        )
        .unwrap()
    };
    assert_eq!(
        ledger
            .observe(
                receipt(
                    ReceiptKind::LinkRedeemed,
                    ReceiptSubject::Effect {
                        effect_id: webhook_attempt.effect_id,
                        attempt_id: webhook_attempt.attempt_id,
                    },
                ),
                &broker_key.verifying_key(),
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound
    );
    assert_eq!(
        ledger
            .observe(
                receipt(
                    ReceiptKind::WebhookDelivered,
                    ReceiptSubject::Link {
                        link: link_id,
                        ip_class: "public".into(),
                    },
                ),
                &broker_key.verifying_key(),
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound
    );
    assert_eq!(
        ledger
            .observe(
                receipt(
                    ReceiptKind::WebhookDelivered,
                    ReceiptSubject::Effect {
                        effect_id: link_attempt.effect_id,
                        attempt_id: link_attempt.attempt_id,
                    },
                ),
                &broker_key.verifying_key(),
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound
    );
}

#[test]
fn exported_object_identity_correlates_receipts_counts_and_visibility() {
    use ledger::{DisclosureAccess, ExportedObjectId};
    let mut rng = SeededRng::from_u64(402);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let space = SpaceId::from_bytes([1; 16]);
    let object = ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([3; 16]));
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    let mut input = base_input();
    input.host_readable_exports_enabled = true;
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    let mut restored = DisclosureLedger::new(space);
    let mut restored_history = history.clone();
    for number in 1..=14 {
        let event = disclosure_event(&key, number, space, DisclosurePath::Webhook, true);
        let id = event.disclosure().unwrap().statement.ledger_id;
        let authorized = ledger
            .authorize_intent(
                event.clone(),
                &key.verifying_key(),
                &history,
                Generation(1),
                Timestamp::from_millis(1_000),
                None,
            )
            .unwrap()
            .for_exported_object(object)
            .unwrap();
        ledger
            .apply(
                authorized,
                JournalAppend::Durable {
                    position: Seq(u64::from(number)),
                    independent: true,
                },
            )
            .unwrap();
        assert_eq!(
            ledger
                .exported_objects(Timestamp::from_millis(1_000))
                .host_readable_disclosures,
            usize::from(number - 1)
        );
        ledger
            .start(
                id,
                &mut history,
                Generation(1),
                Timestamp::from_millis(1_000),
            )
            .unwrap();
        restored
            .replay_for_exported_object(
                event,
                object,
                Seq(u64::from(number)),
                &mut restored_history,
            )
            .unwrap();
    }
    assert_eq!(ledger, restored);
    assert_eq!(
        ledger.exported_objects(Timestamp::from_millis(1_000)).live["egress webhook"],
        1
    );
    let first = rtk_proto::LedgerId::from_bytes([1; 16]);
    for access in [
        DisclosureAccess::default(),
        DisclosureAccess {
            member: false,
            object_visible: true,
            inspect_disclosure: false,
        },
        DisclosureAccess {
            member: true,
            ..DisclosureAccess::default()
        },
    ] {
        assert_eq!(
            ledger.visible_entry(first, access).unwrap_err().outcome(),
            rtk_types::Outcome::NotFound
        );
    }
    for access in [
        DisclosureAccess {
            member: true,
            object_visible: true,
            inspect_disclosure: false,
        },
        DisclosureAccess {
            inspect_disclosure: true,
            ..DisclosureAccess::default()
        },
    ] {
        let view = ledger.visible_entry(first, access).unwrap();
        assert_eq!(view.state, DisclosureState::Possible);
        assert_eq!(view.exported_object, Some(object));
    }
    ledger
        .revoke_exported_object(object, Timestamp::from_millis(2_000))
        .unwrap();
    let counts = ledger.exported_objects(Timestamp::from_millis(2_000));
    assert!(counts.live.is_empty());
    assert_eq!(counts.historical["egress webhook"], 1);
    assert_eq!(counts.host_readable_disclosures, 14);
    assert_eq!(history.exposures().len(), 14);

    let link = LinkId::from_bytes([8; 16]);
    let event = disclosure_event(
        &key,
        15,
        space,
        DisclosurePath::Link(rtk_types::LinkLevel::L3),
        true,
    );
    let id = event.disclosure().unwrap().statement.ledger_id;
    ledger
        .replay_for_exported_object(event, ExportedObjectId::Link(link), Seq(15), &mut history)
        .unwrap();
    let receipt = |link| {
        Signed::sign(
            Receipt::new(
                ReceiptKind::LinkRedeemed,
                ReceiptSubject::Link {
                    link,
                    ip_class: "public".into(),
                },
                Issuer::Broker(BrokerId::from_bytes([9; 32])),
                Timestamp::from_millis(3_000),
            )
            .unwrap(),
            &broker_key,
        )
        .unwrap()
    };
    assert_eq!(
        ledger
            .observe(
                receipt(LinkId::from_bytes([99; 16])),
                &broker_key.verifying_key()
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::NotFound
    );
    let r = receipt(link);
    ledger
        .observe(r.clone(), &broker_key.verifying_key())
        .unwrap();
    assert_eq!(ledger.entry(id).unwrap().state(), DisclosureState::Possible);
    assert_eq!(ledger.broker_observations().count(), 1);
    assert_eq!(
        ledger
            .observe(r, &broker_key.verifying_key())
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::CasConflict
    );
}

#[test]
fn a_replayed_disclosure_cannot_reopen_a_revoked_link() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(410), KeyClass::Device);
    let space = SpaceId::from_bytes([1; 16]);
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    let object = ledger::ExportedObjectId::Link(LinkId::from_bytes([3; 16]));
    let revoked = Timestamp::from_millis(2_000);
    let now = Timestamp::from_millis(3_000);
    let path = DisclosurePath::Link(rtk_types::LinkLevel::L1);
    for number in [1, 2] {
        let attempt = disclosure_event(&key, number, space, path.clone(), false);
        let id = attempt.disclosure().unwrap().statement.ledger_id;
        ledger
            .replay_for_exported_object(attempt, object, Seq(number.into()), &mut history)
            .unwrap();
        if number == 1 {
            ledger.revoke_exported_object(object, revoked).unwrap();
        }
        let entry = ledger.entry(id).unwrap();
        assert!(!entry.live(now));
        assert_eq!(entry.retention(now, None).exposure_end, Some(revoked));
        let access = ledger::DisclosureAccess {
            inspect_disclosure: true,
            ..Default::default()
        };
        let view = ledger.visible_entry(id, access).unwrap();
        assert_eq!(view.revoked_at, Some(revoked));
        assert_eq!(view.state, DisclosureState::Possible);
    }
    let counts = ledger.exported_objects(now);
    assert!(counts.live.is_empty());
    assert_eq!(counts.historical["sealed link"], 1);
    assert_eq!(counts.revoked["sealed link"], 1);
}

#[test]
fn revoked_exported_objects_stay_historical_and_reject_later_intents() {
    use ledger::ExportedObjectId;
    let mut rng = SeededRng::from_u64(408);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([8; 16]);
    let object = ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([8; 16]));
    let now = Timestamp::from_millis(1_000);
    let mut input = base_input();
    input.host_readable_exports_enabled = true;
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
    let mut ledger = DisclosureLedger::new(space);
    let first = disclosure_event(&key, 8, space, DisclosurePath::Webhook, true);
    let first_id = first.disclosure().unwrap().statement.ledger_id;
    let first = ledger
        .authorize_intent(
            first,
            &key.verifying_key(),
            &history,
            Generation(1),
            now,
            None,
        )
        .unwrap()
        .for_exported_object(object)
        .unwrap();
    ledger
        .apply(
            first,
            JournalAppend::Durable {
                position: Seq(2),
                independent: true,
            },
        )
        .unwrap();
    ledger
        .start(first_id, &mut history, Generation(1), now)
        .unwrap();
    let revoked_at = Timestamp::from_millis(2_000);
    ledger.revoke_exported_object(object, revoked_at).unwrap();
    let after_revoke = ledger.exported_objects(revoked_at);
    assert!(after_revoke.live.is_empty());
    assert_eq!(after_revoke.historical["egress webhook"], 1);
    assert!(after_revoke.render().contains("1 revoked egress webhook"));

    assert_eq!(
        ledger
            .start(first_id, &mut history, Generation(1), revoked_at)
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    let later = ledger
        .authorize_intent(
            disclosure_event(&key, 9, space, DisclosurePath::Webhook, true),
            &key.verifying_key(),
            &history,
            Generation(1),
            revoked_at,
            None,
        )
        .unwrap()
        .for_exported_object(object)
        .unwrap();
    assert_eq!(
        ledger
            .apply(
                later,
                JournalAppend::Durable {
                    position: Seq(3),
                    independent: true,
                },
            )
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::PolicyDenied
    );
    assert_eq!(ledger.entries().count(), 1);
}

#[test]
fn cross_post_and_host_ingest_require_a_sequenced_downgrade() {
    use labels::HostDisclosurePath;
    let mut history = LabelHistory::new();
    let mut input = base_input();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    let paths = [
        HostDisclosurePath::TransparentCrossPost,
        HostDisclosurePath::HostTerminatedIngest,
    ];
    for path in paths {
        assert_eq!(
            history
                .check_host_disclosure(path, Generation(1))
                .unwrap_err()
                .outcome()
                .to_string(),
            "prohibited-combination:PC-05"
        );
    }
    input.host_readable_exports_enabled = true;
    assert!(
        history
            .advance(
                Position {
                    epoch: Epoch(2),
                    seq: Seq(2)
                },
                Generation(1),
                &input,
                Timestamp::from_millis(2)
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
            Timestamp::from_millis(2),
        )
        .unwrap();
    for path in paths {
        history.check_host_disclosure(path, Generation(2)).unwrap();
    }
}

#[test]
fn host_ingest_is_gated_by_the_label_without_the_exports_policy_flag() {
    use labels::HostDisclosurePath;
    let mut input = base_input();
    input.admission = AdmissionPolicy::Open;
    let mut history = LabelHistory::new();
    let path = HostDisclosurePath::HostTerminatedIngest;
    assert_eq!(
        history
            .check_host_disclosure(path, Generation(1))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::PolicyInputStale
    );
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    assert_eq!(
        history.current().unwrap().decision.label,
        ConfidentialityLabel::OpenSealed
    );
    assert_eq!(
        history
            .check_host_disclosure(path, Generation(0))
            .unwrap_err()
            .outcome(),
        rtk_types::Outcome::Fenced
    );
    history.check_host_disclosure(path, Generation(1)).unwrap();
}

#[test]
fn exported_objects_use_the_prd_example_wording() {
    let objects = ledger::ExportedObjects {
        live: BTreeMap::from([
            ("sealed link".into(), 2),
            ("egress webhook".into(), 1),
            ("notify registration".into(), 1),
        ]),
        historical: BTreeMap::from([("sealed link".into(), 4)]),
        revoked: BTreeMap::new(),
        host_readable_disclosures: 1,
    };
    assert_eq!(
        objects.render(),
        "Objects shared outside this space: 2 live sealed links, 1 live egress webhook, 1 notify registration. Historical: 4 expired links, 1 host-readable disclosure."
    );
}

#[test]
fn exported_objects_pluralize_unbound_deliveries_and_keep_bound_objects_distinct() {
    let mut rng = SeededRng::from_u64(407);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([7; 16]);
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    for (number, path) in [
        (1, DisclosurePath::Bridge("slack".into())),
        (2, DisclosurePath::Bridge("slack".into())),
        (3, DisclosurePath::Webhook),
        (4, DisclosurePath::Webhook),
    ] {
        ledger
            .replay(
                rtk_proto::EvidenceEvent::Attempt(Box::new(disclosure_event(
                    &key, number, space, path, false,
                ))),
                Seq(u64::from(number)),
                &mut history,
            )
            .unwrap();
    }
    for (number, path, object) in [
        (
            5,
            DisclosurePath::Bridge("slack".into()),
            ledger::ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([5; 16])),
        ),
        (
            6,
            DisclosurePath::Webhook,
            ledger::ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([6; 16])),
        ),
    ] {
        ledger
            .replay_for_exported_object(
                disclosure_event(&key, number, space, path, false),
                object,
                Seq(u64::from(number)),
                &mut history,
            )
            .unwrap();
    }
    let rendered = ledger
        .exported_objects(Timestamp::from_millis(2_000))
        .render();
    assert!(rendered.contains("2 bridge deliveries"), "{rendered}");
    assert!(rendered.contains("2 webhook deliveries"), "{rendered}");
    assert!(rendered.contains("1 bridge registration"), "{rendered}");
    assert!(rendered.contains("1 live egress webhook"), "{rendered}");
}

#[test]
fn removing_a_host_service_requires_a_new_epoch_to_regain_host_confidential() {
    let mut input = base_input();
    input.plaintext_services.push(Destination {
        id: DestinationId([1; 16]),
        name: "org proxy".into(),
        kind: DestinationKind::CredentialProxy,
        placement: Placement::Service {
            operator: None,
            infrastructure: None,
        },
    });
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    input.plaintext_services.clear();
    let current = history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(2),
            },
            Generation(2),
            &input,
            Timestamp::from_millis(2),
        )
        .unwrap();
    assert_eq!(current.decision.label, ConfidentialityLabel::Sealed);
    history
        .advance(
            Position {
                epoch: Epoch(2),
                seq: Seq(3),
            },
            Generation(2),
            &input,
            Timestamp::from_millis(3),
        )
        .unwrap();
    assert!(
        history
            .render()
            .starts_with("Host-confidential since epoch 2.")
    );
}

#[test]
fn host_confidential_render_keeps_label_reduction_notes() {
    let mut label = labels::evaluate(&base_input(), Timestamp::UNIX_EPOCH);
    combinations::apply_reductions(
        &mut label,
        &ConfigFacts {
            member_declaration_missing: true,
            ..ConfigFacts::default()
        },
    );
    assert_eq!(label.label, ConfidentialityLabel::HostConfidential);
    assert!(
        label
            .render()
            .contains("LR-06: a member's declaration is missing")
    );
}

#[test]
fn all_current_label_inputs_name_the_path_that_prevents_host_confidentiality() {
    use labels::JoinPath;
    let now = Timestamp::from_millis(1_000);
    let host: rtk_types::OperatingParty = "host".parse().unwrap();
    let independent: rtk_types::OperatingParty = "independent".parse().unwrap();
    for (placement, expected) in [
        (
            Placement::Service {
                operator: None,
                infrastructure: None,
            },
            ConfidentialityLabel::Sealed,
        ),
        (
            Placement::Service {
                operator: Some(host.clone()),
                infrastructure: None,
            },
            ConfidentialityLabel::Sealed,
        ),
        (
            Placement::Service {
                operator: Some(independent.clone()),
                infrastructure: Some(host.clone()),
            },
            ConfidentialityLabel::Sealed,
        ),
        (
            Placement::Service {
                operator: Some(independent),
                infrastructure: None,
            },
            ConfidentialityLabel::HostConfidential,
        ),
        (
            Placement::EndpointLocal,
            ConfidentialityLabel::HostConfidential,
        ),
    ] {
        let mut input = base_input();
        input.host_parties.insert(host.clone());
        input.plaintext_services.push(Destination {
            id: DestinationId([1; 16]),
            name: "credential proxy".into(),
            kind: DestinationKind::CredentialProxy,
            placement,
        });
        let decision = labels::evaluate(&input, now);
        assert_eq!(decision.label, expected);
        assert_eq!(
            decision.render().contains("host-operated credential proxy"),
            expected == ConfidentialityLabel::Sealed
        );
    }
    for (approve, expiry, expected) in [
        (false, 2_000, ConfidentialityLabel::OpenSealed),
        (true, 2_000, ConfidentialityLabel::HostConfidential),
        (false, 1_000, ConfidentialityLabel::HostConfidential),
    ] {
        let mut input = base_input();
        input.join_links.push(JoinPath {
            approve_on_redeem: approve,
            expires_at: Timestamp::from_millis(expiry),
        });
        assert_eq!(labels::evaluate(&input, now).label, expected);
    }
    let mut cases = Vec::new();
    let mut input = base_input();
    input
        .standing_host_readable_paths
        .push("host webhook".into());
    cases.push((input, "host webhook"));
    let mut input = base_input();
    input.host_readable_exports_enabled = true;
    cases.push((input, "policy enables host-readable exports"));
    let mut input = base_input();
    input.release_trust_independent = false;
    cases.push((input, "release trust: same party as host"));
    let mut input = base_input();
    input.operator.declares_release_signer = true;
    cases.push((input, "release trust: same party as host"));
    let mut input = base_input();
    input.operator.declares_enrollment_service = true;
    cases.push((input, "host operates enrollment service"));
    let mut input = base_input();
    input
        .operator
        .declares_plaintext_services
        .push("archive".into());
    cases.push((input, "host operates archive"));
    let mut input = base_input();
    input.kt.independent_witnesses = 1;
    cases.push((input, "fewer than k independent witnesses"));
    for (input, path) in cases {
        let decision = labels::evaluate(&input, now);
        assert_eq!(decision.label, ConfidentialityLabel::Sealed);
        assert!(decision.render().contains(path));
        assert!(!decision.member_embedded_without_witnesses);
    }
}

#[test]
fn history_uses_prd_epoch_range_thread_and_date_wording() {
    let mut rng = SeededRng::from_u64(403);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([1; 16]);
    let thread = rtk_types::ThreadId::from_bytes([2; 16]);
    let mut history = LabelHistory::new();
    let mut input = base_input();
    input.admission = AdmissionPolicy::Open;
    input.host_readable_exports_enabled = true;
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
    let event = disclosure_event(&key, 3, space, DisclosurePath::Webhook, true);
    let mut attempt = event.record().statement.clone();
    attempt.time = Timestamp::from_millis(61 * 86_400_000);
    let mut intent = event.disclosure().unwrap().statement.clone();
    intent.time = attempt.time;
    intent.object = DisclosedObject::ThreadRange {
        thread,
        from: Seq(120),
        to: Seq(188),
    };
    let event = AttemptEvent::new(
        Signed::sign(attempt.clone(), &key).unwrap(),
        Some(Signed::sign(intent, &key).unwrap()),
        BTreeSet::new(),
    )
    .unwrap();
    let mut ledger = DisclosureLedger::new(space);
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
            Seq(1),
            &mut history,
        )
        .unwrap();
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Outcome(
                Signed::sign(
                    OutcomeRecord {
                        attempt_id: attempt.attempt_id,
                        effect_id: attempt.effect_id,
                        request_id: attempt.request_id,
                        claim_generation: attempt.claim_generation,
                        executor: attempt.executor,
                        time: attempt.time,
                        status: OutcomeStatus::Done,
                        details_seq: None,
                        disclosure_state: Some(DisclosureState::Acknowledged),
                    },
                    &key,
                )
                .unwrap(),
            ),
            Seq(2),
            &mut history,
        )
        .unwrap();
    input.admission = AdmissionPolicy::HostIndependent;
    input.host_readable_exports_enabled = false;
    input.kt.head_at = Some(attempt.time);
    history
        .advance(
            Position {
                epoch: Epoch(41),
                seq: Seq(189),
            },
            Generation(2),
            &input,
            attempt.time,
        )
        .unwrap();
    let text = history.render();
    assert!(
        text.starts_with("Host-confidential since epoch 41. Epochs 1 to 40: open-sealed."),
        "{text}"
    );
    assert!(
        text.ends_with(&format!(
            "Thread {thread} (seq 120 to 188) was delivered to a host-operated sink on 3 Mar."
        )),
        "{text}"
    );
}

#[test]
fn security_answers_preserve_roster_disclosures_uses_echoes_and_key_bindings() {
    use rtk_labels::ux::*;
    let member = inventory::Member {
        certificate: unsafe_cert(),
        custodian_class: rtk_types::CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(3), "out-of-band invite".into(), true, false),
    };
    let roster = rtk_labels::CryptographicMembershipInventory::new(Epoch(3), vec![member.clone()]);
    let input = base_input();
    let label = labels::evaluate(&input, Timestamp::UNIX_EPOCH);
    let mut rng = SeededRng::from_u64(405);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([1; 16]);
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    let event = disclosure_event(&key, 2, space, DisclosurePath::Webhook, false);
    let id = event.disclosure().unwrap().statement.ledger_id;
    ledger
        .replay(
            rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
            Seq(1),
            &mut history,
        )
        .unwrap();
    let confidentiality = rtk_labels::SecurityAnswer::confidentiality(
        &label,
        &history,
        "declared".into(),
        &ledger.exported_objects(Timestamp::from_millis(1_000)),
        &roster,
    );
    let rtk_labels::TypedAnswer::Confidentiality(c) = confidentiality.answer() else {
        panic!("UX-3")
    };
    assert_eq!(c.roster.members[0], member);
    assert_eq!(c.roster.epoch, Epoch(3));
    let entry = ledger
        .visible_entry(
            id,
            ledger::DisclosureAccess {
                member: true,
                object_visible: true,
                inspect_disclosure: false,
            },
        )
        .unwrap();
    let disclosure = disclosure(DisclosureAnswer::new(
        vec![entry],
        ledger.broker_observation_views(),
    ));
    let rtk_labels::TypedAnswer::Disclosure(d) = disclosure.answer() else {
        panic!("UX-6")
    };
    assert_eq!(d.endpoint_declarations[0].state, DisclosureState::Possible);
    assert_eq!(
        d.endpoint_declarations[0].intent.path,
        DisclosurePath::Webhook
    );
    assert!(
        d.limits
            .contains("An empty ledger does not mean nothing was disclosed.")
    );
    let use_entry = SecretUseEntry {
        attempt: Some(AttemptId::from_bytes([2; 16])),
        at: Timestamp::from_millis(3_000),
        use_name: "provider-read".into(),
        destination: "provider".into(),
        use_class: rtk_types::UseClass::Veiled,
        enforcement: rtk_types::EnforcementClass::X2,
        outcome: rtk_types::Outcome::PolicyDenied,
        reveal_equivalent: false,
        wording: SecretUseWording::Veiled { q_l: 48 },
    };
    let echo = SecretEcho {
        attempt: use_entry.attempt,
        at: use_entry.at,
        adapter: "provider-read".into(),
        destination: "provider".into(),
        detection: EchoDetection::ReflectedFunction,
    };
    let secret = rtk_labels::SecurityAnswer::secret(SecretAnswer::from_input(SecretAnswerInput {
        mode: "S2".into(),
        use_class: "veiled".into(),
        custodian_class: "SC-1".into(),
        attestation: "attested".into(),
        enforcement_paths: vec!["X2".into()],
        bits_spent: 8,
        bits_remaining: Some(40),
        lifetime_cap: 48,
        wording: SecretUseWording::Veiled { q_l: 48 },
        use_ledger: vec![use_entry.clone()],
        recorded_echoes: vec![echo.clone()],
    }));
    let rtk_labels::TypedAnswer::Secret(s) = secret.answer() else {
        panic!("UX-8")
    };
    assert_eq!(s.use_ledger, [use_entry]);
    assert_eq!(s.recorded_echoes, [echo]);
    let mut attestation = IdentityAttestationView {
        principal: member.certificate.principal,
        principal_to_key: Some(AttestationDirection {
            statement_digest: [1; 32],
            verified: true,
        }),
        key_to_principal: None,
    };
    assert!(!attestation.two_way_verified());
    attestation.key_to_principal = Some(AttestationDirection {
        statement_digest: [2; 32],
        verified: true,
    });
    assert!(attestation.two_way_verified());
    let key_view = KeyMaterialView {
        material: rtk_proto::KeyMaterial::Ed25519(key.verifying_key()),
        roles: vec![
            KeyRoleView {
                role: KeyRole::Controller,
                binding_expiry: Some(Timestamp::from_millis(10_000)),
            },
            KeyRoleView {
                role: KeyRole::RecoverySigner,
                binding_expiry: Some(Timestamp::from_millis(20_000)),
            },
        ],
        external_status: ExternalKeyStatus::Stale {
            last_checked_at: Timestamp::from_millis(100),
        },
        revocation: KeyRevocation::Revoked {
            at: Timestamp::from_millis(500),
            compromised_since: Some(Timestamp::from_millis(200)),
        },
        identity_attestations: vec![attestation],
    };
    let keys = rtk_labels::SecurityAnswer::keys(KeyAnswer {
        keys: vec![key_view.clone()],
    });
    let rtk_labels::TypedAnswer::Keys(k) = keys.answer() else {
        panic!("UX-12")
    };
    assert_eq!(k.keys[0], key_view);
    for answer in [confidentiality, disclosure, secret, keys] {
        let bytes = rtk_codec::to_vec(&answer).unwrap();
        assert_eq!(
            rtk_codec::from_slice::<rtk_labels::SecurityAnswer>(&bytes).unwrap(),
            answer
        );
    }
}

#[test]
fn disclosure_answer_filters_attempt_and_link_observations_by_entry() {
    let mut rng = SeededRng::from_u64(410);
    let device_key = SigningKey::generate(&mut rng, KeyClass::Device);
    let broker_key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let space = SpaceId::from_bytes([10; 16]);
    let webhook = disclosure_event(&device_key, 10, space, DisclosurePath::Webhook, false);
    let webhook_intent = webhook.disclosure().unwrap().statement.clone();
    let webhook_attempt = webhook.record().statement.clone();
    let link = disclosure_event(
        &device_key,
        11,
        space,
        DisclosurePath::Link(rtk_types::LinkLevel::L3),
        false,
    );
    let link_intent = link.disclosure().unwrap().statement.clone();
    let link_attempt = link.record().statement.clone();
    let unrelated = disclosure_event(&device_key, 12, space, DisclosurePath::Webhook, false);
    let unrelated_attempt = unrelated.record().statement.clone();
    let link_id = LinkId::from_bytes([11; 16]);
    let entries = vec![
        DisclosureEntryView {
            intent: webhook_intent,
            exported_object: Some(ledger::ExportedObjectId::Registration(
                rtk_types::RegistrationId::from_bytes([10; 16]),
            )),
            state: DisclosureState::Possible,
            revoked_at: None,
            resolution: None,
        },
        DisclosureEntryView {
            intent: link_intent,
            exported_object: Some(ledger::ExportedObjectId::Link(link_id)),
            state: DisclosureState::Possible,
            revoked_at: None,
            resolution: None,
        },
    ];
    let observation = |kind, subject| BrokerObservationView {
        receipt: Signed::sign(
            Receipt::new(
                kind,
                subject,
                Issuer::Broker(BrokerId::from_bytes([10; 32])),
                Timestamp::from_millis(2_000),
            )
            .unwrap(),
            &broker_key,
        )
        .unwrap(),
        statement: "test observation".into(),
    };
    let answer = rtk_labels::ux::DisclosureAnswer::new(
        entries,
        vec![
            observation(
                ReceiptKind::WebhookDelivered,
                ReceiptSubject::Effect {
                    effect_id: webhook_attempt.effect_id,
                    attempt_id: webhook_attempt.attempt_id,
                },
            ),
            observation(
                ReceiptKind::WebhookDelivered,
                ReceiptSubject::Effect {
                    effect_id: unrelated_attempt.effect_id,
                    attempt_id: unrelated_attempt.attempt_id,
                },
            ),
            observation(
                ReceiptKind::LinkRedeemed,
                ReceiptSubject::Link {
                    link: link_id,
                    ip_class: "public".into(),
                },
            ),
            observation(
                ReceiptKind::LinkRedeemed,
                ReceiptSubject::Link {
                    link: LinkId::from_bytes([12; 16]),
                    ip_class: "public".into(),
                },
            ),
        ],
    );
    assert_eq!(answer.broker_observations.len(), 2);
    assert!(answer.broker_observations.iter().any(|observation| {
        matches!(
            observation.receipt.statement.subject(),
            ReceiptSubject::Effect { attempt_id, .. } if *attempt_id == webhook_attempt.attempt_id
        )
    }));
    assert!(answer.broker_observations.iter().any(|observation| {
        matches!(
            observation.receipt.statement.subject(),
            ReceiptSubject::Link { link, .. } if *link == link_id
        )
    }));
    assert_ne!(link_attempt.attempt_id, unrelated_attempt.attempt_id);
}

proptest! {
    #[test]
    fn untrusted_security_answer_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = rtk_codec::from_slice::<rtk_labels::SecurityAnswer>(&bytes);
    }
}

#[test]
fn secret_explanations_select_catalog_limits_and_residuals_by_configured_use_classes() {
    use rtk_labels::catalog::{secret_limits_for, secret_residuals_for};
    use rtk_types::{MraClass, UseClass};
    for (class, expected) in [
        (UseClass::Veiled, vec!["L2", "L3", "L6", "L7", "L8"]),
        (
            UseClass::Mediated(MraClass::Mra2),
            vec!["L1", "L3", "L4", "L6", "L7", "L8"],
        ),
        (
            UseClass::Mediated(MraClass::Mra4),
            vec!["L1", "L3", "L5", "L6", "L7", "L8"],
        ),
    ] {
        assert_eq!(
            secret_limits_for(&[class])
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            expected
        );
        let residuals = secret_residuals_for(&[class]).collect::<Vec<_>>();
        assert_eq!(
            residuals.iter().any(|r| r.id == "T-TWIN-DOS"),
            class == UseClass::Mediated(MraClass::Mra2)
        );
        assert!(residuals.iter().all(|r| !r.assumption.is_empty()
            && !r.breach.is_empty()
            && !r.narrowed_by.is_empty()));
    }
    let mixed = [
        UseClass::Veiled,
        UseClass::Mediated(MraClass::Mra2),
        UseClass::Mediated(MraClass::Mra4),
    ];
    assert_eq!(secret_limits_for(&mixed).count(), 8);
}

#[test]
fn object_counts_follow_identity_even_when_a_registration_path_changes() {
    let mut rng = SeededRng::from_u64(406);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let space = SpaceId::from_bytes([1; 16]);
    let mut ledger = DisclosureLedger::new(space);
    let mut history = LabelHistory::new();
    let registration =
        ledger::ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([2; 16]));
    for (number, path, object) in [
        (1, DisclosurePath::Webhook, registration),
        (2, DisclosurePath::Notify("digest".into()), registration),
        (
            3,
            DisclosurePath::Webhook,
            ledger::ExportedObjectId::Registration(rtk_types::RegistrationId::from_bytes([3; 16])),
        ),
    ] {
        ledger
            .replay_for_exported_object(
                disclosure_event(&key, number, space, path, false),
                object,
                Seq(u64::from(number)),
                &mut history,
            )
            .unwrap();
    }
    assert_eq!(
        ledger.exported_objects(Timestamp::from_millis(1_000)).live,
        BTreeMap::from([("egress webhook".into(), 1), ("registration".into(), 1),])
    );
}

#[test]
fn unavailable_confidentiality_answer_emits_no_weaker_assurance_label() {
    let mut input = base_input();
    input.violated_bounds.insert(Param::KtMaxStaleness);
    let label = labels::evaluate(&input, Timestamp::UNIX_EPOCH);
    let ledger = DisclosureLedger::new(SpaceId::from_bytes([1; 16]));
    let answer = rtk_labels::SecurityAnswer::confidentiality(
        &label,
        &LabelHistory::new(),
        "declared".into(),
        &ledger.exported_objects(Timestamp::UNIX_EPOCH),
        &rtk_labels::CryptographicMembershipInventory::new(Epoch(1), vec![]),
    );
    let rtk_labels::TypedAnswer::Confidentiality(answer) = answer.answer() else {
        panic!("UX-3")
    };
    assert_eq!(answer.label, None);
    assert!(
        answer
            .label_text
            .starts_with("Host-confidential unavailable: bound-violated:")
    );
}

#[test]
fn sealed_render_names_the_encryption_endpoints() {
    let decision = labels::LabelDecision {
        label: ConfidentialityLabel::Sealed,
        open_paths: Vec::new(),
        unavailable_bounds: BTreeSet::new(),
        operator_statements: Vec::new(),
        member_embedded_without_witnesses: false,
    };
    let rendered = decision.render();
    assert!(rendered.contains("sender's and recipients' devices"));
    assert!(!rendered.contains("Encrypted end to end"));
}

#[test]
fn current_presentation_keeps_the_same_epoch_barrier_as_sequenced_history() {
    let mut input = base_input();
    input
        .standing_host_readable_paths
        .push("host-operated proxy".into());
    let mut history = LabelHistory::new();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: rtk_types::Seq(1),
            },
            rtk_types::Generation(1),
            &input,
            Timestamp::from_millis(1),
        )
        .unwrap();
    input.standing_host_readable_paths.clear();
    history
        .advance(
            Position {
                epoch: Epoch(1),
                seq: rtk_types::Seq(2),
            },
            rtk_types::Generation(1),
            &input,
            Timestamp::from_millis(2),
        )
        .unwrap();
    let mut shown = labels::evaluate(&input, Timestamp::from_millis(2));
    history.qualify_current(&input, Epoch(1), &mut shown);
    assert_eq!(shown.label, rtk_types::ConfidentialityLabel::Sealed);
    assert!(history.awaiting_epoch(Epoch(1)));
    history
        .advance(
            Position {
                epoch: Epoch(2),
                seq: rtk_types::Seq(3),
            },
            rtk_types::Generation(1),
            &input,
            Timestamp::from_millis(3),
        )
        .unwrap();
    let mut shown = labels::evaluate(&input, Timestamp::from_millis(3));
    history.qualify_current(&input, Epoch(2), &mut shown);
    assert_eq!(
        shown.label,
        rtk_types::ConfidentialityLabel::HostConfidential
    );
    assert_eq!(
        history.ranges()[0].decision.label,
        rtk_types::ConfidentialityLabel::Sealed
    );
}
