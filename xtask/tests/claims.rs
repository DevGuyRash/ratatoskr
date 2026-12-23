//! SEC-23.5-DOD: a claimed capability without one of the seven parts fails the release.
use rtk_labels::evidence::{
    EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, ResultTarget, RunOutcome,
};
use rtk_types::{CapabilityId, EvidenceStatus, Timestamp};
use xtask::{claims, workspace};

const CAPABILITY: &str = "locator";
const COMPLETE: &str = r#"
[[claim]]
capability = "locator"
label = "enforced-conditional"
scope = "members of the space"
issuer = "the space's MLS group"
failure_mode = "the locator does not resolve"
bounds = []
states = "crates/rtk-links/src/lib.rs"
refusals = ["not-found"]
canonical_case = "canonical scenario"
explain = "locator"
operations = ["ack"]
components = ["SRC-01"]
"#;

/// A manifest in which one capability has everything a build can prove about it.
fn proven() -> EvidenceManifest {
    let id: CapabilityId = CAPABILITY.parse().unwrap();
    let mut manifest = EvidenceManifest::new([1; 32], "fixture");
    manifest.capabilities.get_mut(&id).unwrap().statuses = [
        EvidenceStatus::Rehearsed,
        EvidenceStatus::ImplementationTested,
        EvidenceStatus::Reviewed,
    ]
    .into();
    for pair in &mut manifest.pairs {
        pair.covered |= pair.first == id || pair.second == id;
    }
    let run = EvidenceRun {
        build_hash: [1; 32],
        configuration: "fixture".into(),
        case: "canonical scenario".into(),
        completed_at: Timestamp::from_millis(1),
        target: ResultTarget::Capability(id),
        kind: EvidenceKind::Rehearsal,
        outcome: RunOutcome::Passed,
    };
    manifest
        .results
        .push(ResultRecord::from_artifact("canonical", &rtk_codec::to_vec(&run).unwrap()).unwrap());
    manifest
}

fn check(claims: &str, manifest: &EvidenceManifest) -> Vec<String> {
    claims::check(&workspace::root(), claims, manifest).unwrap()
}

#[test]
fn a_claim_needs_all_seven_parts() {
    let manifest = proven();
    assert_eq!(check(COMPLETE, &manifest), Vec::<String>::new());
    for (part, from, to) in [
        (
            1,
            "failure_mode = \"the locator does not resolve\"",
            "failure_mode = \" \"",
        ),
        (1, "bounds = []", "bounds = [\"made-up\"]"),
        (
            2,
            "crates/rtk-links/src/lib.rs",
            "crates/rtk-links/src/absent.rs",
        ),
        (2, "refusals = [\"not-found\"]", "refusals = []"),
        (
            4,
            "canonical_case = \"canonical scenario\"",
            "canonical_case = \"another case\"",
        ),
        (5, "explain = \"locator\"", "explain = \"weather\""),
        (6, "operations = [\"ack\"]", "operations = []"),
        (
            6,
            "operations = [\"ack\"]",
            "operations = [\"no-such-operation\"]",
        ),
        (7, "components = [\"SRC-01\"]", "components = [\"SRC-07\"]"),
        (7, "components = [\"SRC-01\"]", "components = [\"SRC-99\"]"),
    ] {
        let broken = COMPLETE.replacen(from, to, 1);
        assert_ne!(broken, COMPLETE, "{from}");
        let problems = check(&broken, &manifest);
        assert_eq!(problems.len(), 1, "{to}: {problems:?}");
        assert!(
            problems[0].starts_with(&format!("locator: part {part}: ")),
            "{to}: {problems:?}"
        );
    }
}

#[test]
fn the_manifest_and_the_register_must_agree() {
    // Proven but not defined as done.
    let problems = check("", &proven());
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("locator: this build would claim it"));

    // Defined as done but not proven, or not with every combination.
    let unproven = EvidenceManifest::new([1; 32], "fixture");
    let problems = check(COMPLETE, &unproven);
    assert!(problems.iter().any(|p| p.starts_with("locator: part 3: ")));
    assert!(
        problems
            .iter()
            .any(|p| p.contains("combinations are not covered"))
    );

    // The committed register, against a build that proved nothing.
    let committed = std::fs::read_to_string(workspace::root().join("xtask/claims.toml")).unwrap();
    assert_eq!(check(&committed, &unproven), Vec::<String>::new());
}
