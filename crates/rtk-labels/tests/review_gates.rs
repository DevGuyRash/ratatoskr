use rtk_labels::{ReportingMode, evidence::*, guarantees::*};
use rtk_types::EvidenceStatus;
use std::collections::BTreeSet;

#[test]
fn designed_controller_and_budget_protocols_carry_unreviewed() {
    let manifest = EvidenceManifest::new([1; 32], "linux-sqlite");
    for id in [
        "controller.set",
        "secret.budget.partitioned",
        "secret.budget.sequenced",
    ] {
        let id = id.parse().unwrap();
        assert!(manifest.capabilities[&id].records(EvidenceStatus::Unreviewed));
        let mut e = CapabilityEvidence::new(id, EvidenceRequirement::None, "linux-sqlite");
        e.statuses.insert(EvidenceStatus::ImplementationTested);
        assert!(!e.meets_requirement());
        assert_eq!(e.best_status(), EvidenceStatus::Unreviewed);
        assert_eq!(e.claim_label("enforced"), "unproven in this build");
    }
}

#[test]
fn reporting_cannot_make_an_ungated_verifiability_claim() {
    assert_eq!(
        rtk_labels::reporting_label(ReportingMode::Enabled),
        "reporting enabled; unreviewed; unproven in this build. A reported message is non-deniable to the moderator. Reporting cannot reverse a spend, retract a leak, or refund a wake"
    );
    assert_eq!(
        rtk_labels::reporting_label(ReportingMode::DeniabilityKept),
        "reporting disabled; deniability kept, accountability given up"
    );
}

#[test]
fn admission_without_a_review_record_has_no_assurance_label() {
    let view = evaluate("admission", &Bounds::ok(), &BTreeSet::new(), None).unwrap();
    assert_eq!(view.evidence, EvidenceStatus::Unreviewed);
    assert_eq!(view.evidence_label, "unproven in this build");
    assert_eq!(view.assurance, None);
}

#[test]
fn openpgp_binding_and_back_signatures_are_enforced_properties() {
    let input = ExternalKeyAssurance {
        signature_valid: true,
        algorithm_allowed: true,
        openpgp_binding_signature_valid: true,
        openpgp_back_signature_valid: true,
        webauthn_user_presence_or_verification: false,
        role_binding_live_at_fresh_kt_head: true,
        hardware_provenance_claimed: true,
        external_revocation_verified: true,
        people_statements_advisory: true,
    };
    let properties = input.properties();
    assert_eq!(
        properties
            .iter()
            .find(|p| p.name.contains("OpenPGP"))
            .unwrap()
            .assurance,
        AssuranceLevel::Enforced
    );
    let hardware = properties
        .iter()
        .find(|p| p.name == "hardware provenance")
        .unwrap();
    assert_eq!(hardware.assurance, AssuranceLevel::NotProvided);
    assert!(!hardware.holds);
    let invalid_binding = ExternalKeyAssurance {
        openpgp_binding_signature_valid: false,
        ..input
    };
    assert!(
        !invalid_binding
            .properties()
            .iter()
            .find(|p| p.name.contains("OpenPGP"))
            .unwrap()
            .holds
    );
}

#[test]
fn reporting_and_runtime_gates_stay_unproven_without_records() {
    let claim = reporting_claim(ReportingMode::Enabled, None);
    assert_eq!(claim.evidence, EvidenceStatus::Unreviewed);
    assert_eq!(claim.assurance, None);
    assert!(!claim.text.contains("are verifiable"));
    for missing in 0..4 {
        let gate = InterpreterSwapGate {
            spec_suite_passed: missing != 0,
            differential_fuzzing_completed: missing != 1,
            independent_review_recorded: missing != 2,
            owner_accepted_obligations: missing != 3,
        };
        assert!(gate.authorize().is_err());
        assert_eq!(gate.evidence_label(), "unproven in this build");
    }
    for id in [
        "reporting.franking",
        "identity.recovery",
        "identity.key-material-binding",
        "extension.endpoint",
        "extension.broker",
        rtk_types::capabilities::FILE_USE,
    ] {
        assert!(REVIEW_GATED.contains(&id));
        assert!(require_capability(id, None).is_err());
    }
}

#[test]
fn hardware_provenance_needs_a_verified_chain_to_a_pinned_vendor_root() {
    let mut input = ExternalKeyAssurance {
        signature_valid: true,
        algorithm_allowed: true,
        openpgp_binding_signature_valid: true,
        openpgp_back_signature_valid: false,
        webauthn_user_presence_or_verification: true,
        role_binding_live_at_fresh_kt_head: true,
        hardware_provenance_claimed: true,
        external_revocation_verified: true,
        people_statements_advisory: true,
    };
    let property = |input: &ExternalKeyAssurance, verified| {
        input
            .properties_with_hardware_attestation(verified)
            .into_iter()
            .find(|p| p.name == "hardware provenance")
            .unwrap()
    };
    assert!(!property(&input, false).holds);
    assert!(property(&input, true).holds);
    assert_eq!(
        property(&input, true).assurance,
        AssuranceLevel::EnforcedConditional
    );
    input.hardware_provenance_claimed = false;
    assert_eq!(
        property(&input, true).assurance,
        AssuranceLevel::NotProvided
    );
}
