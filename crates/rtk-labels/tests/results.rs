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

#[test]
fn runtime_evidence_requires_the_selected_engines_full_suites_and_both_comparisons() {
    use rtk_labels::evidence::results::extension_runtime_label;
    let key = SigningKey::generate(&mut SeededRng::from_u64(808), KeyClass::ReleaseSigner);
    let record = |case: &str, engine: &str, outcome| {
        let kind = if case.starts_with("differential_") {
            EvidenceKind::Interoperability {
                implementations: ["wasmi".into(), "wasmtime".into()].into(),
                required_implementations: ["wasmi".into(), "wasmtime".into()].into(),
            }
        } else {
            EvidenceKind::Implementation
        };
        artifact(
            "active",
            case,
            ResultTarget::ExtensionRuntime(engine.into()),
            kind,
            outcome,
        )
    };
    let verify = |runs: Vec<ResultRecord>| {
        let mut m = EvidenceManifest::from_results([1; 32], "active", runs).unwrap();
        sign(&mut m, &key);
        m.verify(&key.verifying_key(), &[1; 32], "active").unwrap()
    };
    let mut runs = Vec::new();
    for case in [
        "rtk-wasm",
        "rtk-e2e/extensions",
        "differential_numeric_results_and_traps",
        "differential_structural_and_resource_corpus",
    ] {
        let incomplete = verify(runs.clone());
        assert_eq!(
            extension_runtime_label(Some(&incomplete), "wasmtime"),
            "unproven in this build"
        );
        runs.push(record(case, "wasmtime", RunOutcome::Passed));
    }
    let complete = verify(runs.clone());
    assert_eq!(
        extension_runtime_label(Some(&complete), "wasmtime"),
        "extension suite passed"
    );
    assert_eq!(
        extension_runtime_label(Some(&complete), "wasmi"),
        "unproven in this build"
    );
    assert_eq!(
        extension_runtime_label(None, "wasmtime"),
        "unproven in this build"
    );
    for outcome in [RunOutcome::Skipped, RunOutcome::Failed] {
        let mut partial = runs.clone();
        partial.push(record("additional case", "wasmtime", outcome));
        assert_eq!(
            extension_runtime_label(Some(&verify(partial)), "wasmtime"),
            "unproven in this build"
        );
    }
    let mut single = runs;
    single.pop();
    single.push(artifact(
        "active",
        "differential_structural_and_resource_corpus",
        ResultTarget::ExtensionRuntime("wasmtime".into()),
        EvidenceKind::Interoperability {
            implementations: ["wasmtime".into()].into(),
            required_implementations: ["wasmtime".into()].into(),
        },
        RunOutcome::Passed,
    ));
    assert_eq!(
        extension_runtime_label(Some(&verify(single)), "wasmtime"),
        "unproven in this build"
    );
}

#[test]
fn adapters_and_franking_have_independent_review_and_pair_obligations() {
    let mut manifest = EvidenceManifest::new([1; 32], "release");
    let jwt: rtk_types::CapabilityId = "secret.adapter.jwt".parse().unwrap();
    let reporting: rtk_types::CapabilityId = "reporting.franking".parse().unwrap();
    for id in [&jwt, &reporting] {
        assert!(manifest.capabilities[id].records(EvidenceStatus::Unreviewed));
    }
    assert!(
        manifest
            .pairs
            .iter()
            .any(|pair| pair.first == reporting && pair.second == jwt && !pair.covered)
    );
    assert_eq!(
        manifest.validate().unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let signer = SigningKey::generate(&mut SeededRng::from_u64(503), KeyClass::ReleaseSigner);
    sign(&mut manifest, &signer);
    manifest
        .verify(&signer.verifying_key(), &[1; 32], "release")
        .unwrap();
}

#[test]
fn claims_require_their_own_measurement_drill_and_reflection_review() {
    use rtk_labels::guarantees::{Bounds, evaluate};
    let mut records = Vec::new();
    let key = SigningKey::generate(&mut SeededRng::from_u64(520), KeyClass::ReleaseSigner);
    for id in [
        "core.verification-states",
        "store.postgres.fenced",
        "secret.adapter.jwt",
    ] {
        let target = ResultTarget::Capability(id.parse().unwrap());
        for (index, kind) in [
            EvidenceKind::RuntimeFaultInjectionAndTrace,
            EvidenceKind::Rehearsal,
            EvidenceKind::IndependentReview {
                reviewer: "external".into(),
                scope: "ordinary review".into(),
                usability_record: None,
            },
        ]
        .into_iter()
        .enumerate()
        {
            records.push(artifact(
                "test",
                &format!("{id}-{index}"),
                target.clone(),
                kind,
                RunOutcome::Passed,
            ));
        }
    }
    for measured in [false, true] {
        if measured {
            records.push(artifact(
                "test",
                "detection-latency-ms=40",
                ResultTarget::Capability("core.verification-states".parse().unwrap()),
                EvidenceKind::RuntimeFaultInjectionAndTrace,
                RunOutcome::Passed,
            ));
            records.push(artifact(
                "test",
                "promotion",
                ResultTarget::Capability("store.postgres.fenced".parse().unwrap()),
                EvidenceKind::OperationalDrill,
                RunOutcome::Passed,
            ));
        }
        let mut manifest =
            EvidenceManifest::from_results([1; 32], "test", records.clone()).unwrap();
        sign(&mut manifest, &key);
        let verified = manifest
            .verify(&key.verifying_key(), &[1; 32], "test")
            .unwrap();
        let view = evaluate(
            "completeness",
            &Bounds::ok(),
            &BTreeSet::new(),
            Some(&verified),
        )
        .unwrap();
        assert_eq!(view.assurance.is_some(), measured);
        let id = "core.verification-states".parse().unwrap();
        assert_eq!(
            verified.claim(&id, "verified").unwrap().label == "verified",
            measured
        );
        let storage: rtk_types::CapabilityId = "store.postgres.fenced".parse().unwrap();
        assert_eq!(
            manifest.capabilities[&storage].meets_requirement(),
            measured
        );
        let adapter: rtk_types::CapabilityId = "secret.adapter.jwt".parse().unwrap();
        assert!(!manifest.capabilities[&adapter].meets_requirement());
    }
}

/// PRD §23.2 and §23.5 together. The reflection exercise earns an adapter its status; the
/// canonical scenario and the review of its definition of done stand beside it, and a failed one
/// of any kind still counts.
#[test]
fn an_adapter_keeps_its_reflection_evidence_beside_its_other_runs() {
    let id: rtk_types::CapabilityId = "secret.adapter.jwt".parse().unwrap();
    let run = |case: &str, kind, outcome| {
        artifact(
            "test",
            case,
            ResultTarget::Capability(id.clone()),
            kind,
            outcome,
        )
    };
    let review = |scope: &str| EvidenceKind::IndependentReview {
        reviewer: "external".into(),
        scope: scope.into(),
        usability_record: None,
    };
    let meets = |records| {
        EvidenceManifest::from_results([1; 32], "test", records)
            .unwrap()
            .capabilities[&id]
            .meets_requirement()
    };
    use RunOutcome::{Failed, Passed};
    let beside = |outcome| {
        vec![
            run("canonical scenario", EvidenceKind::Rehearsal, outcome),
            run("claim", review("claims.toml:sha256:00"), Passed),
        ]
    };
    let reflection = [
        run("reflecting-fake:jwt", EvidenceKind::Rehearsal, Passed),
        run("adapter", review("adapter-and-reflection:jwt"), Passed),
    ];
    assert!(!meets(beside(Passed)));
    assert!(meets([beside(Passed), reflection.to_vec()].concat()));
    assert!(!meets([beside(Failed), reflection.to_vec()].concat()));
    for missing in 0..2 {
        let mut records = [beside(Passed), reflection.to_vec()].concat();
        records.remove(2 + missing);
        assert!(!meets(records));
    }
}

#[test]
fn the_peer_list_must_be_independent_of_observations_and_complete() {
    let id: rtk_types::CapabilityId = "interop.age".parse().unwrap();
    let record = |case: &str, peers: &[&str], required: &[&str]| {
        artifact(
            "test",
            case,
            ResultTarget::Capability(id.clone()),
            EvidenceKind::Interoperability {
                implementations: peers.iter().map(|s| s.to_string()).collect(),
                required_implementations: required.iter().map(|s| s.to_string()).collect(),
            },
            RunOutcome::Passed,
        )
    };
    let key = SigningKey::generate(&mut SeededRng::from_u64(522), KeyClass::ReleaseSigner);
    let proven = |records| {
        let mut manifest = EvidenceManifest::from_results([1; 32], "test", records).unwrap();
        sign(&mut manifest, &key);
        let verified = manifest
            .verify(&key.verifying_key(), &[1; 32], "test")
            .unwrap();
        rtk_labels::require_capability("interop.age", Some(&verified)).is_ok()
    };
    let roster = record("inventory", &[], &["a", "b"]);
    let first = record("first", &["a"], &[]);
    assert!(!proven(vec![record("self", &["a"], &["a"])]));
    assert!(!proven(vec![first.clone(), roster.clone()]));
    assert!(proven(vec![first, roster, record("second", &["b"], &[])]));
}

#[test]
fn signers_cannot_change_the_coverage_axes_or_make_operational_defaults_mandatory() {
    let key = SigningKey::generate(&mut SeededRng::from_u64(502), KeyClass::ReleaseSigner);
    let baseline = EvidenceManifest::new([1; 32], "sqlite");
    let mut changed = baseline.clone();
    changed
        .parameter_partitions
        .get_mut(&"secret.s2.bound".parse().unwrap())
        .unwrap()
        .pop();
    let mut extra = baseline;
    let default = rtk_types::defaults::all()
        .find(|spec| spec.kind == rtk_types::defaults::BoundKind::Operational)
        .unwrap();
    assert!(extra.bound_parameters.insert(default.param));
    for mut manifest in [changed, extra] {
        sign(&mut manifest, &key);
        assert_eq!(
            manifest
                .verify(&key.verifying_key(), &[1; 32], "sqlite")
                .unwrap_err()
                .outcome(),
            Outcome::Malformed
        );
    }
}

#[test]
fn a_drill_or_a_ceremony_review_alone_cannot_establish_an_enforced_guarantee() {
    let signer = SigningKey::generate(&mut SeededRng::from_u64(504), KeyClass::ReleaseSigner);
    let mut records = Vec::new();
    for id in ["store.restore", "store.succession", "tls.renewal"] {
        records.push(artifact(
            "test",
            id,
            ResultTarget::Capability(id.parse().unwrap()),
            EvidenceKind::OperationalDrill,
            RunOutcome::Passed,
        ));
    }
    records.push(artifact(
        "test",
        "review",
        ResultTarget::Capability("ceremony.cli".parse().unwrap()),
        EvidenceKind::IndependentReview {
            reviewer: "external".into(),
            scope: "CLI confirmation".into(),
            usability_record: Some("flow report".into()),
        },
        RunOutcome::Passed,
    ));
    let mut manifest = EvidenceManifest::from_results([1; 32], "test", records).unwrap();
    sign(&mut manifest, &signer);
    let verified = manifest
        .verify(&signer.verifying_key(), &[1; 32], "test")
        .unwrap();
    for id in [
        "store.restore",
        "store.succession",
        "secret.s1",
        "bridge.notify.fixed",
        "bridge.platforms/1",
        "wake.join",
    ] {
        let evidence = &manifest.capabilities[&id.parse().unwrap()];
        assert!(evidence.records(EvidenceStatus::Unreviewed), "{id}");
        assert!(!evidence.meets_requirement());
    }
    for id in ["ceremony.cli", "tls.renewal"] {
        let id = id.parse().unwrap();
        assert!(manifest.capabilities[&id].meets_requirement());
        for label in ["enforced", "enforced-conditional", "verified"] {
            assert_eq!(
                verified.claim(&id, label).unwrap().label,
                "unproven in this build"
            );
        }
    }
    let id = "bridge.notify".parse().unwrap();
    assert_eq!(
        verified.claim(&id, "enforced").unwrap_err().outcome(),
        Outcome::CapabilityWithdrawn { id }
    );
}
