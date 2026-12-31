//! SEC-23.5-DOD: a claimed capability without one of the seven parts fails the release.
use rtk_labels::evidence::{
    EvidenceKind, EvidenceManifest, EvidenceRun, ResultRecord, ResultTarget, RunOutcome,
};
use rtk_types::{CapabilityId, Timestamp};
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
operations = ["locator.resolve"]
components = ["SRC-01"]
"#;

/// A manifest in which one capability has everything a build can prove about it.
fn proven() -> EvidenceManifest {
    let id: CapabilityId = CAPABILITY.parse().unwrap();
    let manifest = EvidenceManifest::new([1; 32], "fixture");
    let mut records = Vec::new();
    let mut add = |target, case: &str, kind| {
        let run = EvidenceRun {
            build_hash: [1; 32],
            configuration: "fixture".into(),
            case: case.into(),
            completed_at: Timestamp::from_millis(1),
            target,
            kind,
            outcome: RunOutcome::Passed,
        };
        records.push(
            ResultRecord::from_artifact(
                format!("case-{:08}", records.len()),
                &rtk_codec::to_vec(&run).unwrap(),
            )
            .unwrap(),
        );
    };
    for (case, kind) in [
        ("canonical scenario", EvidenceKind::Rehearsal),
        (
            "canonical scenario",
            EvidenceKind::RuntimeFaultInjectionAndTrace,
        ),
        ("explain/locator", EvidenceKind::Implementation),
        ("parity/locator.resolve", EvidenceKind::Implementation),
        (
            "review",
            EvidenceKind::IndependentReview {
                reviewer: "independent".into(),
                scope: format!(
                    "claims.toml:sha256:{}",
                    xtask::supply::digest(COMPLETE.as_bytes())
                ),
                usability_record: None,
            },
        ),
    ] {
        add(ResultTarget::Capability(id.clone()), case, kind);
    }
    for pair in manifest.pairs {
        add(
            ResultTarget::Pair {
                first: pair.first,
                second: pair.second,
                first_class: pair.first_class,
                second_class: pair.second_class,
            },
            "pair",
            EvidenceKind::Implementation,
        );
    }
    for group in manifest.groups {
        if group.id == "NG-21" {
            for cell in rtk_labels::evidence::results::platform_cases() {
                add(
                    ResultTarget::Group(group.id.clone()),
                    &format!("combination/NG-21/seed/17/simulated/{cell}"),
                    EvidenceKind::Rehearsal,
                );
            }
            continue;
        }
        add(
            ResultTarget::Group(group.id),
            "group",
            EvidenceKind::Implementation,
        );
    }
    EvidenceManifest::from_results([1; 32], "fixture", records).unwrap()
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
        (1, "bounds = []", "bounds = [\"airlock-window\"]"),
        (
            1,
            "capability = \"locator\"",
            "capability = \"secret.s2.bound\"",
        ),
        (3, "enforced-conditional", "verified"),
        (2, "refusals = [\"not-found\"]", "refusals = []"),
        (
            4,
            "canonical_case = \"canonical scenario\"",
            "canonical_case = \"another case\"",
        ),
        (5, "explain = \"locator\"", "explain = \"weather\""),
        (6, "operations = [\"locator.resolve\"]", "operations = []"),
        (
            6,
            "operations = [\"locator.resolve\"]",
            "operations = [\"no-such-operation\"]",
        ),
        (7, "components = [\"SRC-01\"]", "components = [\"SRC-07\"]"),
        (7, "components = [\"SRC-01\"]", "components = [\"SRC-99\"]"),
    ] {
        let broken = COMPLETE.replacen(from, to, 1);
        assert_ne!(broken, COMPLETE, "{from}");
        let problems = check(&broken, &manifest);

        assert!(
            problems
                .iter()
                .any(|p| p.starts_with(&format!("locator: part {part}: "))),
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

#[test]
fn unrelated_proof_does_not_complete_a_claim() {
    let manifest = proven();
    let unrelated = COMPLETE.replace("locator.resolve", "ack");
    assert!(
        check(&unrelated, &manifest)
            .iter()
            .any(|p| p.contains("part 6"))
    );
    assert!(
        !check(
            &COMPLETE.replace("members of the space", "everyone"),
            &manifest
        )
        .is_empty()
    );
    for index in [
        0,
        1,
        2,
        3,
        manifest
            .results
            .iter()
            .position(|r| r.run().case.ends_with("Windows/AArch64/User/SC-3/X2/CC-1"))
            .unwrap(),
        manifest
            .results
            .iter()
            .position(|r| matches!(r.run().target, ResultTarget::Group(_)))
            .unwrap(),
    ] {
        let mut records = manifest.results.clone();
        let removed = records.remove(index);
        let partial = EvidenceManifest::from_results([1; 32], "fixture", records).unwrap();
        assert!(!check(COMPLETE, &partial).is_empty(), "{removed:?}");
    }
}
