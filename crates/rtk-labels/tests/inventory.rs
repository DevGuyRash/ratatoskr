use proptest::prelude::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_labels::{
    Epoch,
    inventory::*,
    labels::{AdmissionPolicy, KtStatus, LabelHistory, LabelInputs, OperatorStatementEffects},
    ledger::DisclosureLedger,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{
    ClientClass, CustodianClass, DeviceId, DurationMs, EnforcementClass, Generation, HasOutcome,
    KeyCustody, OrgId, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use std::collections::{BTreeMap, BTreeSet};

fn member(key: &SigningKey) -> Member {
    Member {
        certificate: DeviceCertificate {
            device: DeviceId::from_bytes([1; 16]),
            principal: PrincipalId::from_bytes([2; 16]),
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by: Admitter::RecoverySigner(PrincipalId::from_bytes([2; 16])),
            issued_at: Timestamp::UNIX_EPOCH,
        },
        custodian_class: CustodianClass::Sc1,
        admission: AdmissionProvenance::new(Epoch(1), "invite".into(), true, false),
    }
}
fn declaration(
    member: &Member,
    name: String,
    platform: String,
    unknown: String,
) -> EgressDeclaration {
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name,
        kind: DestinationKind::Bridge {
            mode: rtk_proto::BridgeMode::Mirror,
            platform,
        },
        placement: Placement::EndpointLocal,
    };
    destination.id = destination.expected_id().unwrap();
    EgressDeclaration {
        space: SpaceId::from_bytes([3; 16]),
        member: member.certificate.principal,
        device: member.certificate.device,
        policy_generation: Generation(1),
        issued_at: Timestamp::UNIX_EPOCH,
        refresh_interval: DurationMs::from_hours(1),
        destinations: vec![destination],
        persists_plaintext_to_disk: false,
        user_backup: false,
        backup_includes_custodian_keys: false,
        unmediated_paths: vec![],
        unknown_paths: vec![unknown],
    }
}

#[test]
fn locally_enforced_declarations_require_org_binding_and_show_stale_and_missing_members() {
    let mut rng = SeededRng::from_u64(901);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let org_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let first = member(&key);
    let mut second = first.clone();
    second.certificate.device = DeviceId::from_bytes([4; 16]);
    let d = declaration(&first, "acme".into(), "Slack".into(), "plugin".into());
    let org = OrgId::from_bytes([5; 16]);
    let attestation = Signed::sign(
        OrgEgressAttestation {
            org_managed_policy: true,
            org,
            declaration_digest: rtk_proto::tagged_digest("ratatoskr.egress-declaration", &d)
                .unwrap(),
        },
        &org_key,
    )
    .unwrap();
    let signed = Signed::sign(d.clone(), &key).unwrap();
    let verified = SequencedDeclaration::verify(
        signed.clone(),
        &key.verifying_key(),
        Seq(1),
        Some((
            &attestation,
            &org_key.verifying_key(),
            EnforcementClass::X2,
            true,
            &org,
        )),
    )
    .unwrap();
    assert_eq!(verified.assurance(), EgressAssurance::LocallyEnforced);
    let unmanaged = Signed::sign(
        OrgEgressAttestation {
            org_managed_policy: false,
            ..attestation.statement.clone()
        },
        &org_key,
    )
    .unwrap();
    assert_eq!(
        SequencedDeclaration::verify(
            signed.clone(),
            &key.verifying_key(),
            Seq(1),
            Some((
                &unmanaged,
                &org_key.verifying_key(),
                EnforcementClass::X2,
                true,
                &org
            ))
        )
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    for (class, managed, managing_org) in [
        (EnforcementClass::X1, true, org),
        (EnforcementClass::X2, false, org),
        (EnforcementClass::X2, true, OrgId::from_bytes([6; 16])),
    ] {
        assert_eq!(
            SequencedDeclaration::verify(
                signed.clone(),
                &key.verifying_key(),
                Seq(1),
                Some((
                    &attestation,
                    &org_key.verifying_key(),
                    class,
                    managed,
                    &managing_org
                ))
            )
            .unwrap_err()
            .outcome(),
            Outcome::PolicyDenied
        );
    }
    let mut altered = d.clone();
    altered.user_backup = true;
    assert!(
        SequencedDeclaration::verify(
            Signed::sign(altered, &key).unwrap(),
            &key.verifying_key(),
            Seq(1),
            Some((
                &attestation,
                &org_key.verifying_key(),
                EnforcementClass::X2,
                true,
                &org
            ))
        )
        .is_err()
    );
    let generations = BTreeMap::from([((d.member, d.device), Generation(1))]);
    for (now, generation, expected) in [
        (
            Timestamp::from_millis(3_600_000),
            Generation(1),
            DeclarationFreshness::Current,
        ),
        (
            Timestamp::from_millis(3_600_001),
            Generation(1),
            DeclarationFreshness::Stale,
        ),
        (
            Timestamp::UNIX_EPOCH,
            Generation(2),
            DeclarationFreshness::Stale,
        ),
    ] {
        assert_eq!(verified.freshness(generation, now), expected);
        if expected == DeclarationFreshness::Stale {
            assert_eq!(
                verified
                    .authorize_destination(d.destinations[0].id, generation, now, None)
                    .unwrap_err()
                    .outcome(),
                Outcome::PolicyInputStale
            );
        }
    }
    let now = Timestamp::from_millis(3_600_001);
    // These two devices belong to one principal; room indicators count members (§7.5).
    let roster = vec![first, second];
    let inventory = plaintext_inventory(d.space, &roster, &[verified], &generations, now);
    assert_eq!(inventory.members[0].freshness, DeclarationFreshness::Stale);
    assert_eq!(
        inventory.members[1].freshness,
        DeclarationFreshness::Missing
    );
    assert!(
        inventory
            .render()
            .contains("1 member has no current declaration")
    );
    assert!(inventory.render().contains("Slack workspace"));
    assert!(inventory.render().contains("no declared destinations"));
    assert!(inventory.render().contains("Last reported (stale)"));
    assert!(
        inventory
            .render()
            .contains("Hosted models process the plaintext")
    );
    let input = LabelInputs {
        broker_readable: false,
        admission: AdmissionPolicy::HostIndependent,
        join_links: vec![],
        roster,
        plaintext_services: vec![],
        host_parties: BTreeSet::new(),
        standing_host_readable_paths: vec![],
        host_readable_exports_enabled: false,
        kt: KtStatus {
            head_at: Some(now),
            max_staleness: DurationMs::from_hours(1),
            required_witnesses: 2,
            independent_witnesses: 2,
        },
        release_trust_independent: true,
        member_embedded_sequencer: false,
        operator: OperatorStatementEffects::default(),
        violated_bounds: BTreeSet::new(),
        profile: Default::default(),
    };
    let decision = rtk_labels::labels::evaluate(&input, now);
    let mut history = LabelHistory::new();
    history
        .advance(
            rtk_labels::labels::Position {
                epoch: Epoch(1),
                seq: Seq(1),
            },
            Generation(1),
            &input,
            now,
        )
        .unwrap();
    let objects = DisclosureLedger::new(d.space).exported_objects(now);
    let rendered = decision.render_lines(&history, &inventory, &objects);
    assert_eq!(rendered.label, decision.render());
    assert_eq!(rendered.history, "Host-confidential.");
    assert!(rendered.declared_destinations.contains("stale"));
    assert!(rendered.declared_destinations.contains("missing"));
    assert_eq!(
        rendered.exported_objects,
        "Objects shared outside this space: none. Historical: none."
    );
}

#[test]
fn declarations_reject_arabic_direction_marks() {
    let mut rng = SeededRng::from_u64(902);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let d = declaration(
        &member(&key),
        "misleading\u{061c}name".into(),
        "platform".into(),
        "unknown".into(),
    );
    assert!(
        SequencedDeclaration::verify(
            Signed::sign(d, &key).unwrap(),
            &key.verifying_key(),
            Seq(1),
            None
        )
        .is_err()
    );
}

proptest! {
    #[test]
    fn any_accepted_declaration_renders_without_control_or_direction_characters(
        name in prop_oneof!["[a-zA-Z0-9 '-]{1,64}", any::<String>()],
        platform in prop_oneof!["[a-zA-Z0-9]{1,32}", any::<String>()],
        unknown in prop_oneof!["[a-zA-Z0-9]{1,32}", any::<String>()],
    ) {
        let mut rng = SeededRng::from_u64(903); let key = SigningKey::generate(&mut rng, KeyClass::Device);
        let member = member(&key); let d = declaration(&member, name, platform, unknown);
        let verified = SequencedDeclaration::verify(Signed::sign(d.clone(), &key).unwrap(), &key.verifying_key(), Seq(1), None);
        if let Ok(verified) = verified {
            let view = plaintext_inventory(d.space, &[member], &[verified], &BTreeMap::from([((d.member, d.device), Generation(1))]), Timestamp::UNIX_EPOCH);
            let rendered = view.render();
            prop_assert!(rendered.chars().all(|c| !c.is_control() && !matches!(c, '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')), "rendered declaration contains control or direction characters");
            prop_assert!(rendered.contains("Declarations are statements by members, not verified facts."));
        }
    }
}

#[test]
fn declaration_assurance_is_rendered_and_unapproved_destinations_are_refused() {
    let mut rng = SeededRng::from_u64(905);
    let key = SigningKey::generate(&mut rng, KeyClass::Device);
    let org_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let member = member(&key);
    let d = declaration(&member, "acme".into(), "Slack".into(), "plugin".into());
    let org = OrgId::from_bytes([5; 16]);
    let signed = Signed::sign(d.clone(), &key).unwrap();
    let attestation = Signed::sign(
        OrgEgressAttestation {
            org_managed_policy: true,
            org,
            declaration_digest: rtk_proto::tagged_digest("ratatoskr.egress-declaration", &d)
                .unwrap(),
        },
        &org_key,
    )
    .unwrap();
    let org_verifier = org_key.verifying_key();
    for local in [false, true] {
        let att = local.then_some((
            &attestation,
            &org_verifier,
            EnforcementClass::X2,
            true,
            &org,
        ));
        let sequenced =
            SequencedDeclaration::verify(signed.clone(), &key.verifying_key(), Seq(1), att)
                .unwrap();
        assert_eq!(
            sequenced
                .check_admission(&BTreeSet::new())
                .unwrap_err()
                .outcome(),
            Outcome::NotAdmitted
        );
        let approved = d.destinations.iter().map(|d| d.id).collect();
        sequenced.check_admission(&approved).unwrap();
        assert_eq!(
            sequenced
                .authorize_destination(
                    d.destinations[0].id,
                    d.policy_generation,
                    d.issued_at,
                    Some(&BTreeSet::new())
                )
                .unwrap_err()
                .outcome(),
            Outcome::PolicyDenied
        );
        let inventory = plaintext_inventory(
            d.space,
            std::slice::from_ref(&member),
            &[sequenced],
            &BTreeMap::from([((d.member, d.device), d.policy_generation)]),
            d.issued_at,
        );
        assert!(inventory.render().contains(if local {
            "; locally-enforced."
        } else {
            "; declared."
        }));
    }
}
