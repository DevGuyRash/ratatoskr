use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultTarget, RunOutcome};
use rtk_types::{EvidenceStatus, Timestamp};
use std::path::Path;
use std::process::Command;
use xtask::evidence;

fn context() -> EvidenceRun {
    EvidenceRun {
        build_hash: rtk_crypto::sha256(&std::fs::read(env!("CARGO_BIN_EXE_xtask")).unwrap()),
        configuration: "xtask-fixture".into(),
        case: "public xtask tiers command".into(),
        completed_at: Timestamp::from_millis(100),
        target: ResultTarget::Capability("core.admission-validation".parse().unwrap()),
        kind: EvidenceKind::Implementation,
        outcome: RunOutcome::Passed,
    }
}
fn key() -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(25), KeyClass::ReleaseSigner)
}
fn generate(dir: &Path) -> rtk_labels::EvidenceManifest {
    evidence::generate(
        Path::new(env!("CARGO_BIN_EXE_xtask")),
        "xtask-fixture",
        dir,
        &key(),
    )
    .unwrap()
}

#[test]
fn actual_command_result_is_bound_to_binary_configuration_and_signature() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        evidence::record(
            Command::new(env!("CARGO_BIN_EXE_xtask")).arg("tiers"),
            context(),
            &dir.path().join("tiers.rce")
        )
        .unwrap()
    );
    let mut manifest = generate(dir.path());
    let id = "core.admission-validation".parse().unwrap();
    assert!(
        manifest.capabilities[&id]
            .statuses
            .contains(&EvidenceStatus::ImplementedUnproven)
    );
    assert!(
        !manifest.capabilities[&id]
            .statuses
            .contains(&EvidenceStatus::ImplementationTested)
    );
    assert_eq!(
        manifest.capabilities.len(),
        rtk_types::capabilities::all().count()
    );
    assert_eq!(manifest.groups.len(), 21);
    assert!(manifest.groups.iter().all(|g| !g.covered));
    assert!(manifest.pairs.iter().all(|p| !p.covered));
    manifest
        .verify(
            &key().verifying_key(),
            &context().build_hash,
            "xtask-fixture",
        )
        .unwrap();
    assert!(
        manifest
            .verify(&key().verifying_key(), &[0; 32], "xtask-fixture")
            .is_err()
    );
    assert!(
        manifest
            .verify(&key().verifying_key(), &context().build_hash, "other")
            .is_err()
    );
    manifest
        .capabilities
        .get_mut(&id)
        .unwrap()
        .statuses
        .insert(EvidenceStatus::Reviewed);
    assert!(
        manifest
            .verify(
                &key().verifying_key(),
                &context().build_hash,
                "xtask-fixture"
            )
            .is_err()
    );
}

#[test]
fn failures_skips_stale_results_and_fake_reviews_never_become_proof() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("test.rce");
    assert!(
        !evidence::record(
            Command::new(env!("CARGO_BIN_EXE_xtask")).arg("unknown-command"),
            context(),
            &file
        )
        .unwrap()
    );
    let failed = generate(dir.path());
    assert_eq!(failed.results[0].run().outcome, RunOutcome::Failed);
    assert!(
        evidence::generate(
            Path::new(env!("CARGO_BIN_EXE_xtask")),
            "other",
            dir.path(),
            &key()
        )
        .is_err()
    );
    evidence::record(
        Command::new(env!("CARGO_BIN_EXE_xtask")).arg("tiers"),
        context(),
        &file,
    )
    .unwrap();
    std::fs::write(
        dir.path().join(xtask::results::POSTGRES_SKIPPED),
        "test\tPG unavailable\n",
    )
    .unwrap();
    let skipped = generate(dir.path());
    assert!(
        skipped
            .results
            .iter()
            .any(|r| r.run().outcome == RunOutcome::Skipped)
    );
    let id = "core.admission-validation".parse().unwrap();
    assert!(
        !skipped.capabilities[&id]
            .statuses
            .contains(&EvidenceStatus::ImplementedUnproven)
    );
    let mut fake = context();
    fake.kind = EvidenceKind::IndependentReview {
        reviewer: "self".into(),
        scope: "all".into(),
        usability_record: None,
    };
    std::fs::write(&file, rtk_codec::to_vec(&fake).unwrap()).unwrap();
    assert!(
        evidence::generate(
            Path::new(env!("CARGO_BIN_EXE_xtask")),
            "xtask-fixture",
            dir.path(),
            &key()
        )
        .unwrap_err()
        .contains("independent reviewed")
    );
}

#[test]
fn cli_publishes_signed_manifest_and_fails_on_malformed_result_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let results = dir.path().join("results");
    std::fs::create_dir(&results).unwrap();
    let output = dir.path().join("manifest.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("evidence")
            .arg(env!("CARGO_BIN_EXE_xtask"))
            .arg("xtask-fixture")
            .arg(&results)
            .arg(&output)
            .output()
            .unwrap()
    };
    let good = run();
    assert!(good.status.success(), "{good:?}");
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    let manifest: rtk_labels::EvidenceManifest =
        serde_json::from_value(json["manifest"].clone()).unwrap();
    let public: rtk_crypto::VerifyingKey =
        serde_json::from_value(json["verification_key"].clone()).unwrap();
    manifest
        .verify(&public, &context().build_hash, "xtask-fixture")
        .unwrap();
    std::fs::write(results.join("malformed.rce"), b"not a result").unwrap();
    assert!(!run().status.success());
}

proptest::proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(32))]
    #[test]
    fn arbitrary_result_artifacts_never_panic(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
        let dir = tempfile::tempdir().unwrap();
        let binary = dir.path().join("binary"); std::fs::write(&binary,b"artifact").unwrap();
        let results = dir.path().join("results"); std::fs::create_dir(&results).unwrap();
        std::fs::write(results.join("input.rce"),bytes).unwrap();
        let _ = evidence::generate(&binary,"fixture",&results,&key());
    }
}

#[test]
fn workspace_postgres_skips_do_not_erase_an_unrelated_binarys_results() {
    let root = tempfile::tempdir().unwrap();
    let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_xtask"));
    let name = binary.file_name().unwrap().to_str().unwrap();
    let results = root.path().join(name);
    std::fs::create_dir(&results).unwrap();
    evidence::record(
        Command::new(&binary).arg("tiers"),
        context(),
        &results.join("tiers.rce"),
    )
    .unwrap();
    std::fs::write(
        root.path().join(xtask::results::POSTGRES_SKIPPED),
        "store-pg-test\tPG skipped in a different suite\n",
    )
    .unwrap();
    evidence::publish_builds(std::slice::from_ref(&binary), "xtask-fixture", root.path()).unwrap();
    assert!(!results.join(xtask::results::POSTGRES_SKIPPED).exists());
    let published: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.path().join(format!("{name}-evidence.json"))).unwrap(),
    )
    .unwrap();
    let manifest: rtk_labels::EvidenceManifest =
        serde_json::from_value(published["manifest"].clone()).unwrap();
    let id = "core.admission-validation".parse().unwrap();
    assert!(
        manifest.capabilities[&id]
            .statuses
            .contains(&EvidenceStatus::ImplementedUnproven)
    );
    let gaps: Vec<String> =
        serde_json::from_slice(&std::fs::read(root.path().join("backend-gaps.json")).unwrap())
            .unwrap();
    assert!(gaps[0].contains("store-pg-test"));
}
