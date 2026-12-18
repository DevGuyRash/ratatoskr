use rtk_crypto::{KeyClass, SeededRng, SigningKey, StatementClass};
use rtk_labels::evidence::EvidenceManifest;
use rtk_types::EvidenceStatus;

fn sign(manifest: &mut EvidenceManifest, key: &SigningKey) {
    manifest.signature = None;
    manifest.signature = Some(
        key.sign(
            StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
            manifest,
        )
        .unwrap(),
    );
}

#[test]
fn a_release_signature_does_not_turn_hand_written_statuses_into_test_results() {
    let mut manifest = EvidenceManifest::new([1; 32], "sqlite");
    manifest
        .set_status(
            &"core.admission-validation".parse().unwrap(),
            EvidenceStatus::ImplementationTested,
        )
        .unwrap();
    let mut rng = SeededRng::from_u64(500);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    sign(&mut manifest, &key);
    assert!(
        manifest
            .verify(&key.verifying_key(), &[1; 32], "sqlite")
            .is_err()
    );
}

use proptest::prelude::*;
use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultRecord, ResultTarget, RunOutcome};
use rtk_types::{HasOutcome, Outcome, Timestamp};
use std::collections::BTreeSet;

fn artifact(
    configuration: &str,
    source: &str,
    target: ResultTarget,
    kind: EvidenceKind,
    outcome: RunOutcome,
) -> ResultRecord {
    let run = EvidenceRun {
        build_hash: [1; 32],
        configuration: configuration.into(),
        case: source.into(),
        completed_at: Timestamp::from_millis(10),
        target,
        kind,
        outcome,
    };
    let bytes = rtk_codec::to_vec(&run).unwrap();
    let record = ResultRecord::from_artifact(source, &bytes).unwrap();
    assert_eq!(record.artifact_hash(), &rtk_crypto::sha256(&bytes));
    record
}
fn cap() -> ResultTarget {
    ResultTarget::Capability("core.admission-validation".parse().unwrap())
}

#[test]
fn generated_manifest_is_bound_to_results_build_configuration_and_release_signature() {
    let initial = EvidenceManifest::new([1; 32], "sqlite");
    let pair = &initial.pairs[0];
    let pair_target = ResultTarget::Pair {
        first: pair.first.clone(),
        first_class: pair.first_class.clone(),
        second: pair.second.clone(),
        second_class: pair.second_class.clone(),
    };
    let records = vec![
        artifact(
            "sqlite",
            "build",
            cap(),
            EvidenceKind::Implementation,
            RunOutcome::Passed,
        ),
        artifact(
            "sqlite",
            "harness",
            cap(),
            EvidenceKind::Rehearsal,
            RunOutcome::Passed,
        ),
        artifact(
            "sqlite",
            "runtime",
            cap(),
            EvidenceKind::RuntimeFaultInjectionAndTrace,
            RunOutcome::Passed,
        ),
        artifact(
            "sqlite",
            "review",
            cap(),
            EvidenceKind::IndependentReview {
                reviewer: "independent assessor".into(),
                scope: "admission validation".into(),
                usability_record: None,
            },
            RunOutcome::Passed,
        ),
        artifact(
            "sqlite",
            "pair",
            pair_target,
            EvidenceKind::Rehearsal,
            RunOutcome::Passed,
        ),
        artifact(
            "sqlite",
            "group",
            ResultTarget::Group("NG-01".into()),
            EvidenceKind::Rehearsal,
            RunOutcome::Passed,
        ),
    ];
    let mut manifest = EvidenceManifest::from_results([1; 32], "sqlite", records.clone()).unwrap();
    let mut reversed = records.clone();
    reversed.reverse();
    assert_eq!(
        manifest,
        EvidenceManifest::from_results([1; 32], "sqlite", reversed).unwrap()
    );
    assert_eq!(manifest.capabilities.len(), initial.capabilities.len());
    assert_eq!(manifest.bound_parameters, initial.bound_parameters);
    assert_eq!(manifest.pairs.iter().filter(|p| p.covered).count(), 1);
    assert_eq!(manifest.groups.iter().filter(|g| g.covered).count(), 1);
    assert_eq!(manifest.results.len(), 6);
    let mut rng = SeededRng::from_u64(501);
    let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
    sign(&mut manifest, &key);
    let verified = manifest
        .verify(&key.verifying_key(), &[1; 32], "sqlite")
        .unwrap();
    assert_eq!(
        verified
            .claim(&"core.admission-validation".parse().unwrap(), "enforced")
            .unwrap()
            .label,
        "enforced"
    );
    assert!(
        manifest
            .verify(&key.verifying_key(), &[2; 32], "sqlite")
            .is_err()
    );
    assert!(
        manifest
            .verify(&key.verifying_key(), &[1; 32], "postgres")
            .is_err()
    );
    // Even re-signing cannot make unsupported statuses or coverage into result evidence.
    manifest.groups[1].covered = true;
    sign(&mut manifest, &key);
    assert_eq!(
        manifest
            .verify(&key.verifying_key(), &[1; 32], "sqlite")
            .unwrap_err()
            .outcome(),
        Outcome::Malformed
    );
    assert_eq!(
        EvidenceManifest::from_results([2; 32], "sqlite", records.clone())
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
    assert_eq!(
        EvidenceManifest::from_results([1; 32], "postgres", records)
            .unwrap_err()
            .outcome(),
        Outcome::PolicyDenied
    );
}

#[test]
fn failed_or_skipped_cases_do_not_inherit_a_passing_subset_or_another_configuration() {
    let id = "core.admission-validation".parse().unwrap();
    let sqlite = EvidenceManifest::from_results(
        [1; 32],
        "sqlite",
        vec![artifact(
            "sqlite",
            "runtime",
            cap(),
            EvidenceKind::RuntimeFaultInjectionAndTrace,
            RunOutcome::Passed,
        )],
    )
    .unwrap();
    assert!(sqlite.capabilities[&id].records(EvidenceStatus::ImplementationTested));
    for outcome in [RunOutcome::Skipped, RunOutcome::Failed] {
        let mut postgres = EvidenceManifest::from_results(
            [1; 32],
            "postgres",
            vec![
                artifact(
                    "postgres",
                    "build",
                    cap(),
                    EvidenceKind::Implementation,
                    RunOutcome::Passed,
                ),
                artifact(
                    "postgres",
                    "runtime-1",
                    cap(),
                    EvidenceKind::RuntimeFaultInjectionAndTrace,
                    RunOutcome::Passed,
                ),
                artifact(
                    "postgres",
                    "runtime-2",
                    cap(),
                    EvidenceKind::RuntimeFaultInjectionAndTrace,
                    outcome,
                ),
                artifact(
                    "postgres",
                    "group-pass",
                    ResultTarget::Group("NG-01".into()),
                    EvidenceKind::Rehearsal,
                    RunOutcome::Passed,
                ),
                artifact(
                    "postgres",
                    "group-incomplete",
                    ResultTarget::Group("NG-01".into()),
                    EvidenceKind::Rehearsal,
                    outcome,
                ),
            ],
        )
        .unwrap();
        assert!(!postgres.capabilities[&id].records(EvidenceStatus::ImplementationTested));
        assert_eq!(
            postgres.capabilities[&id].best_status(),
            EvidenceStatus::Unreviewed
        );
        assert!(!postgres.groups[0].covered);
        assert!(postgres.results.iter().any(|r| r.run().outcome == outcome));
        let mut rng = SeededRng::from_u64(502);
        let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
        sign(&mut postgres, &key);
        let verified = postgres
            .verify(&key.verifying_key(), &[1; 32], "postgres")
            .unwrap();
        assert_eq!(
            verified.claim(&id, "enforced").unwrap().label,
            "unproven in this build"
        );
    }
}

#[test]
fn incomplete_reviews_interop_and_unknown_coverage_cannot_produce_proof() {
    let ceremony: rtk_types::CapabilityId = "ceremony.cli".parse().unwrap();
    let record = artifact(
        "sqlite",
        "review",
        ResultTarget::Capability(ceremony.clone()),
        EvidenceKind::IndependentReview {
            reviewer: "reviewer".into(),
            scope: "ceremony".into(),
            usability_record: None,
        },
        RunOutcome::Passed,
    );
    let manifest = EvidenceManifest::from_results([1; 32], "sqlite", vec![record.clone()]).unwrap();
    assert!(!manifest.capabilities[&ceremony].records(EvidenceStatus::Reviewed));
    assert!(
        EvidenceManifest::from_results([1; 32], "sqlite", vec![record.clone(), record]).is_err()
    );
    let record = artifact(
        "sqlite",
        "interop",
        cap(),
        EvidenceKind::Interoperability {
            implementations: BTreeSet::from(["a".into()]),
            required_implementations: BTreeSet::from(["a".into(), "b".into()]),
        },
        RunOutcome::Passed,
    );
    let manifest = EvidenceManifest::from_results([1; 32], "sqlite", vec![record]).unwrap();
    assert!(
        !manifest.capabilities[&"core.admission-validation".parse().unwrap()]
            .records(EvidenceStatus::InteropTested)
    );
    let unknown = artifact(
        "sqlite",
        "unknown",
        ResultTarget::Group("NG-99".into()),
        EvidenceKind::Rehearsal,
        RunOutcome::Passed,
    );
    assert!(EvidenceManifest::from_results([1; 32], "sqlite", vec![unknown]).is_err());
}

proptest! {
    #[test]
    fn result_artifact_parser_is_bounded_and_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = ResultRecord::from_artifact("test-result", &bytes);
    }
    #[test]
    fn valid_artifact_mutations_are_rejected_or_bound_to_the_changed_bytes(index in 0usize..4096, change in 1u8..=255) {
        let record = artifact("sqlite", "runtime", cap(), EvidenceKind::RuntimeFaultInjectionAndTrace, RunOutcome::Passed);
        let mut bytes = rtk_codec::to_vec(record.run()).unwrap();
        let index = index % bytes.len(); bytes[index] ^= change;
        if let Ok(parsed) = ResultRecord::from_artifact("runtime", &bytes) {
            prop_assert_eq!(parsed.artifact_hash(), &rtk_crypto::sha256(&bytes));
        }
    }

    #[test]
    fn signed_manifest_mutations_never_panic_or_verify(index in any::<prop::sample::Index>(), change in 1u8..=255) {
        let mut rng = SeededRng::from_u64(503);
        let key = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
        let record = artifact("sqlite", "runtime", cap(), EvidenceKind::RuntimeFaultInjectionAndTrace, RunOutcome::Passed);
        let mut manifest = EvidenceManifest::from_results([1; 32], "sqlite", vec![record]).unwrap();
        sign(&mut manifest, &key);
        let mut bytes = rtk_codec::to_vec(&manifest).unwrap();
        let index = index.index(bytes.len());
        bytes[index] ^= change;
        let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            rtk_codec::from_slice::<EvidenceManifest>(&bytes)
                .ok()
                .and_then(|decoded| decoded.verify(&key.verifying_key(), &[1; 32], "sqlite").ok())
                .is_some()
        }));
        prop_assert!(accepted.is_ok());
        prop_assert!(!accepted.unwrap());
    }
}

#[test]
fn ordinary_test_failures_block_stronger_runtime_claims() {
    let manifest = EvidenceManifest::from_results(
        [1; 32],
        "sqlite",
        vec![
            artifact(
                "sqlite",
                "behavior",
                cap(),
                EvidenceKind::Implementation,
                RunOutcome::Failed,
            ),
            artifact(
                "sqlite",
                "runtime",
                cap(),
                EvidenceKind::RuntimeFaultInjectionAndTrace,
                RunOutcome::Passed,
            ),
        ],
    )
    .unwrap();
    assert!(
        !manifest.capabilities[&"core.admission-validation".parse().unwrap()]
            .records(EvidenceStatus::ImplementationTested)
    );
}
