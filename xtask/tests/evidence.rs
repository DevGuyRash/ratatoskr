use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_labels::evidence::{EvidenceKind, EvidenceRun, ResultTarget, RunOutcome};
use rtk_types::{EvidenceStatus, Timestamp};
use std::path::Path;
use std::process::Command;
use xtask::evidence;

// Stand in for an external collector producing the documented RCE input format.
fn record_fixture(
    command: &mut Command,
    mut run: EvidenceRun,
    output: &Path,
) -> Result<bool, String> {
    let status = command.output().map_err(|e| e.to_string())?.status;
    run.outcome = if status.success() {
        RunOutcome::Passed
    } else {
        RunOutcome::Failed
    };
    std::fs::write(output, rtk_codec::to_vec(&run).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    Ok(status.success())
}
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
        record_fixture(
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
        !record_fixture(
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
    record_fixture(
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
fn failed_tests_keep_their_error_and_publish_unproven_manifests_and_backend_gaps() {
    let root = tempfile::tempdir().unwrap();
    let binary = std::path::PathBuf::from(env!("CARGO_BIN_EXE_xtask"));
    let name = binary.file_name().unwrap().to_str().unwrap();
    std::fs::write(
        root.path().join(xtask::results::POSTGRES_SKIPPED),
        "store-pg-test\tPG skipped\n",
    )
    .unwrap();
    let publish = |directory: &Path, tests| {
        evidence::publish_builds(
            std::slice::from_ref(&binary),
            "xtask-fixture",
            directory,
            tests,
        )
    };
    assert_eq!(
        publish(root.path(), Err("cargo test failed".into())).unwrap_err(),
        "cargo test failed"
    );
    assert!(
        !root.path().join(name).exists(),
        "CI must not create unused per-binary collector directories"
    );
    let published: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root.path().join(format!("{name}-evidence.json"))).unwrap(),
    )
    .unwrap();
    let manifest: rtk_labels::EvidenceManifest =
        serde_json::from_value(published["manifest"].clone()).unwrap();
    assert!(manifest.results.is_empty());
    assert!(
        manifest
            .capabilities
            .values()
            .all(|entry| !entry.meets_requirement())
    );
    let gaps: Vec<String> =
        serde_json::from_slice(&std::fs::read(root.path().join("backend-gaps.json")).unwrap())
            .unwrap();
    assert!(gaps[0].contains("store-pg-test"));
    let blocked = root.path().join("not-a-directory");
    std::fs::write(&blocked, "publication cannot write here").unwrap();
    assert_eq!(
        publish(&blocked, Err("cargo test failed".into())).unwrap_err(),
        "cargo test failed"
    );
    assert!(publish(&blocked, Ok(())).is_err());
    assert_eq!(
        evidence::reach::publish_after(&blocked, "fixture", Err("registry failed".into()))
            .unwrap_err(),
        "registry failed"
    );
    assert!(evidence::reach::publish_after(&blocked, "fixture", Ok(())).is_err());
}

#[test]
fn real_cargo_results_are_published_for_the_executed_binary_only() {
    let dir = tempfile::tempdir().unwrap();
    evidence::run_tests(
        &["test", "--locked", "-p", "rtk-types", "--test", "bounds"],
        dir.path(),
        "default-features",
    )
    .unwrap();
    let scopes = std::fs::read_dir(dir.path().join("capability-runs"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(scopes.len(), 1);
    let records = std::fs::read_dir(&scopes[0])
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            rtk_labels::evidence::ResultRecord::from_artifact(
                e.file_name().to_string_lossy(),
                &std::fs::read(e.path()).unwrap(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(
        records.len(),
        3,
        "only explicitly mapped cases contribute capability evidence"
    );
    for record in &records {
        assert_eq!(record.run().outcome, RunOutcome::Passed);
        assert!(matches!(record.run().kind, EvidenceKind::Implementation));
        assert_eq!(
            record.run().target,
            ResultTarget::Capability("core.security-bounds".parse().unwrap())
        );
        assert_ne!(
            record.run().build_hash,
            context().build_hash,
            "the collector executable is not the test executable"
        );
    }
    evidence::publish_builds(
        &[Path::new(env!("CARGO_BIN_EXE_xtask")).to_path_buf()],
        "release-fixture",
        dir.path(),
        Ok(()),
    )
    .unwrap();
    let published = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .map(|p| serde_json::from_slice::<serde_json::Value>(&std::fs::read(p).unwrap()).unwrap())
        .collect::<Vec<_>>();
    let expected = &records[0].run().build_hash;
    let test = published
        .iter()
        .find(|v| {
            v.get("manifest")
                .is_some_and(|m| m["build_hash"] == serde_json::json!(expected))
        })
        .expect("actual test executable manifest");
    assert_eq!(test["manifest"]["results"].as_array().unwrap().len(), 3);
    assert!(
        published.iter().any(|v| v
            .get("manifest")
            .is_some_and(|m| m["configuration"] == "release-fixture"
                && m["results"].as_array().is_some_and(|r| r.is_empty()))),
        "a passing test executable cannot qualify an unrelated release binary"
    );
    let mut fake = records[0].run().clone();
    fake.kind = EvidenceKind::IndependentReview {
        reviewer: "untrusted test record".into(),
        scope: "self-published input".into(),
        usability_record: None,
    };
    std::fs::write(
        scopes[0].join("fake-review.rce"),
        rtk_codec::to_vec(&fake).unwrap(),
    )
    .unwrap();
    assert!(
        evidence::publish_builds(&[], "release-fixture", dir.path(), Ok(()))
            .unwrap_err()
            .contains("independent reviewed")
    );
    assert_eq!(
        evidence::publish_builds(
            &[],
            "release-fixture",
            dir.path(),
            Err("primary test failure".into())
        )
        .unwrap_err(),
        "primary test failure"
    );
}

#[test]
fn a_named_group_is_bound_to_the_completed_test_and_backend_skips_block_publication_credit() {
    let dir = tempfile::tempdir().unwrap();
    evidence::run_tests(
        &[
            "test",
            "--locked",
            "-p",
            "rtk-sdk",
            "--test",
            "archives",
            "archives_on_sqlite",
        ],
        dir.path(),
        "sqlite",
    )
    .unwrap();
    let scopes = std::fs::read_dir(dir.path().join("capability-runs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    assert_eq!(scopes.len(), 1);
    let file = std::fs::read_dir(&scopes[0])
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let record = rtk_labels::evidence::ResultRecord::from_artifact(
        file.file_name().to_string_lossy(),
        &std::fs::read(file.path()).unwrap(),
    )
    .unwrap();
    let run = record.run();
    assert_eq!(run.case, "archives_on_sqlite");
    assert_eq!(run.target, ResultTarget::Group("NG-02".into()));
    assert_eq!(run.outcome, RunOutcome::Passed);
    let published = || {
        evidence::publish_builds(&[], "test", dir.path(), Ok(())).unwrap();
        let file = dir.path().join(format!(
            "{}-evidence.json",
            scopes[0].file_name().unwrap().to_string_lossy()
        ));
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let manifest: rtk_labels::EvidenceManifest =
            serde_json::from_value(json["manifest"].clone()).unwrap();
        assert_eq!(manifest.build_hash, run.build_hash);
        manifest
            .groups
            .into_iter()
            .filter(|g| g.covered)
            .map(|g| g.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(published(), ["NG-02"]);
    std::fs::write(
        dir.path().join(xtask::results::POSTGRES_SKIPPED),
        "promotion\tbackend unavailable\n",
    )
    .unwrap();
    assert!(published().is_empty());
}

#[test]
fn native_journey_report_keeps_missing_and_failed_cases_and_never_qualifies_w5() {
    let dir = tempfile::tempdir().unwrap();
    let programs = dir.path().join("programs");
    std::fs::create_dir(&programs).unwrap();
    std::fs::write(programs.join("rtk-e2e.test.extensions.log"),
        "test whole_journey::sqlite_pb1 ... ok\ntest whole_journey::postgres_pb2 ... FAILED\ntest whole_journey::sqlite_pb3 ... ignored, unavailable\ntest unrelated::postgres_pb1 ... ok\n").unwrap();
    let result = evidence::publish_builds(&[], "test", dir.path(), Err("failed case".into()));
    assert_eq!(result, Err("failed case".into()));
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("w5.json")).unwrap()).unwrap();
    assert_eq!(report["status"], "open");
    let cases = &report["native"];
    assert_eq!(cases.as_object().unwrap().len(), 10);
    assert_eq!(cases["sqlite_pb1"], "passed");
    assert_eq!(cases["postgres_pb2"], "failed");
    assert_eq!(cases["sqlite_pb3"], "skipped");
    assert_eq!(cases["postgres_pb1"], "not observed");
}

#[test]
fn reach_publication_requires_a_complete_class_in_one_run() {
    use xtask::ci::{Features, Outcome, Program, Record};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let programs = root.join("programs");
    std::fs::create_dir(&programs).unwrap();
    let fixture = |package: &str, name: &str, cases: &[&str]| {
        let program = Program {
            package: package.into(),
            kind: "test".into(),
            name: name.into(),
            features: Features::Workspace,
        };
        let id = program.id();
        let log = cases
            .iter()
            .map(|case| format!("test {case} ... ok\n"))
            .collect::<String>();
        std::fs::write(programs.join(format!("{id}.log")), log).unwrap();
        std::fs::write(
            programs.join(format!("{id}.sha256")),
            xtask::supply::digest(id.as_bytes()),
        )
        .unwrap();
        std::fs::write(
            programs.join(format!("{id}.json")),
            serde_json::to_vec(&Record {
                program,
                outcome: Outcome::Passed,
                seconds: 1,
            })
            .unwrap(),
        )
        .unwrap();
    };
    let publish = || {
        evidence::reach::publish(root, "fixture", true).unwrap();
        serde_json::from_slice::<serde_json::Value>(
            &std::fs::read(root.join("tested-agents.json")).unwrap(),
        )
        .unwrap()
    };
    let paste = "rtk_paste_prints_a_url_that_opens_once_and_a_passphrase_makes_it_l2";
    fixture("rtk-e2e", "links", &[paste]);
    fixture(
        "rtk-e2e",
        "gateway",
        &[
            "an_operator_brings_a_gateway_into_service_and_takes_it_out_again",
            "a_header_only_client_leaves_a_message_in_a_drop_box_of_the_gateway",
        ],
    );
    fixture("rtk-gateway", "process", &["standalone_gateway::sqlite"]);
    assert_eq!(publish()["tested"], serde_json::json!({}));
    fixture(
        "rtk-e2e",
        "links",
        &[
            paste,
            "rtk_link_create_makes_a_drop_box_whose_deposits_the_daemon_screens",
        ],
    );
    let report = publish();
    assert!(report["tested"]["reach.r0"].is_string());
    assert!(report["tested"]["reach.r2"].is_string());
    assert!(report["tested"]["reach.r1"].is_null());
    fixture(
        "rtk-gateway",
        "process",
        &["standalone_gateway_with_handle::sqlite"],
    );
    let report = publish();
    assert_eq!(report["tested"].as_object().unwrap().len(), 3);
    assert_eq!(report["tested"]["reach.r1"], "scripted curl");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("agents-evidence.json")).unwrap()).unwrap();
    assert_eq!(manifest["manifest"]["build_hash"], report["build_hash"]);
    assert_eq!(manifest["manifest"]["results"].as_array().unwrap().len(), 3);
    evidence::reach::publish(root, "fixture", false).unwrap();
    let failed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("tested-agents.json")).unwrap()).unwrap();
    assert_eq!(failed["tested"], serde_json::json!({}));
}

#[test]
fn release_requires_the_provider_runs_even_with_no_claims() {
    let directory = tempfile::tempdir().unwrap();
    let logs = directory.path().join("programs");
    std::fs::create_dir(&logs).unwrap();
    let check = || evidence::require_release_runs(directory.path(), "linux").unwrap_err();
    assert!(check().contains("rtk-mls.test.lifecycle"));
    let log = logs.join("rtk-mls.test.lifecycle.log");
    let case = "test three_members_aad_removal_exporters_and_epoch_stale ... ";
    std::fs::write(&log, format!("{case}ignored\n")).unwrap();
    assert!(check().contains("missing passing release case"));
    std::fs::write(&log, format!("{case}ok\n")).unwrap();
    assert!(check().contains("rtk-store.test.apply_state"));
}

#[test]
fn release_requires_applicable_cases_on_each_platform() {
    use std::io::Write;
    for os in ["linux", "macos", "windows"] {
        let dir = tempfile::tempdir().unwrap();
        let results = dir.path();
        let logs = results.join("programs");
        let records = results.join("capability-runs/fixture");
        std::fs::create_dir(&logs).unwrap();
        std::fs::create_dir_all(&records).unwrap();
        let log = |program: &str, case: &str| {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(logs.join(format!("{program}.log")))
                .unwrap();
            writeln!(file, "test {case} ... ok").unwrap();
        };
        log(
            "rtk-mls.test.lifecycle",
            "three_members_aad_removal_exporters_and_epoch_stale",
        );
        log(
            "rtk-store.test.apply_state",
            "sqlite_domain_tables_and_burn_commit_with_journal_progress",
        );
        for case in [
            "differential_numeric_results_and_traps",
            "differential_structural_and_resource_corpus",
        ] {
            log("rtk-wasm.test.runtime.all-features", case);
        }
        let cases = [
            (
                "rtk-calls.test.transport",
                "hidden_speaking_and_silence_have_identical_forwarder_traces",
                "call.sframe",
            ),
            (
                "rtk-types.test.bounds",
                "every_section_3_9_row_has_its_prd_default_and_bound",
                "core.security-bounds",
            ),
            (
                "rtk-types.test.bounds",
                "stricter_values_pass_and_looser_values_fail_bound_violated",
                "core.security-bounds",
            ),
            (
                "rtk-types.test.bounds",
                "a_value_of_the_wrong_unit_fails_closed",
                "core.security-bounds",
            ),
            (
                "rtk-sdk.test.label_contract",
                "the_endpoint_label_tracks_witnessed_kt_and_current_host_export_policy",
                "core.admission-validation",
            ),
            ("rtk-sdk.test.archives", "archives_on_sqlite", "NG-02"),
            (
                "rtk-sdk.test.links",
                "shortener::a_cached_shortener_destination_cannot_serve_a_burned_snapshot",
                "NG-06",
            ),
            (
                "rtkd-core.test.ops_identity_controller",
                "a_compromised_keys_loosening_is_reverted_and_explained",
                "NG-18",
            ),
            (
                "rtk-store-pg.test.topology",
                "promotion_fences_predecessor_and_serializes_duplicate_evidence_writers",
                "NG-19",
            ),
        ];
        let base = context();
        let digest = xtask::supply::digest(&std::fs::read(env!("CARGO_BIN_EXE_xtask")).unwrap());
        for (program, case, id) in cases {
            let mut run = base.clone();
            run.case = case.into();
            run.configuration = format!(
                "default-features;test-executable;features=[];postgres=18;{}-{os}",
                std::env::consts::ARCH
            );
            std::fs::write(logs.join(format!("{program}.sha256")), &digest).unwrap();
            run.target = if id.starts_with("NG-") {
                ResultTarget::Group(id.into())
            } else {
                ResultTarget::Capability(id.parse().unwrap())
            };
            if os == "windows" && id == "NG-18" {
                run.outcome = RunOutcome::Skipped;
            } else {
                log(program, case);
                run.outcome = RunOutcome::Passed;
            }
            let path = records.join(format!("{}.rce", case.replace(':', "_")));
            if id == "NG-19" {
                let check = || evidence::require_release_runs(results, os);
                assert!(check().unwrap_err().contains("missing release evidence"));
                run.outcome = RunOutcome::Skipped;
                std::fs::write(&path, rtk_codec::to_vec(&run).unwrap()).unwrap();
                assert!(check().unwrap_err().contains("did not pass"));
                run.outcome = RunOutcome::Passed;
                let mut other = run.clone();
                other.build_hash[0] ^= 1;
                std::fs::write(&path, rtk_codec::to_vec(&other).unwrap()).unwrap();
                assert!(check().unwrap_err().contains("missing release evidence"));
                other = run.clone();
                other.configuration =
                    format!("default-features;test-executable;features=[];other-{os}");
                std::fs::write(&path, rtk_codec::to_vec(&other).unwrap()).unwrap();
                assert!(check().unwrap_err().contains("missing release evidence"));
            }
            std::fs::write(path, rtk_codec::to_vec(&run).unwrap()).unwrap();
        }
        evidence::require_release_runs(results, os).unwrap();
    }
}

#[test]
fn release_vetting_checks_the_resolved_features_and_version() {
    let room = tempfile::tempdir().unwrap();
    let graph = room.path().join("graph.json");
    let record = room.path().join("record.json");
    let data = rtk_labels::evidence::VettingRecord {
        component: "example".into(),
        release: "1.0.0".into(),
        enabled_features: vec!["tls".into()],
        review_scope: "transport".into(),
        reviewer: "external".into(),
        reviewed_at: Timestamp::from_millis(1),
        open_findings: vec!["one finding".into()],
        update_policy: "review on change".into(),
    };
    std::fs::write(&record, serde_json::to_vec(&data).unwrap()).unwrap();
    let check = |version: &str, feature: &str| {
        std::fs::write(
            &graph,
            serde_json::to_vec(&serde_json::json!({
                "packages": [{"id":"component","name":"example","version":version}],
                "resolve":{"nodes":[{"id":"component","features":[feature]}]}
            }))
            .unwrap(),
        )
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("vetting")
            .arg(&graph)
            .arg(&record)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(check("1.0.0", "tls"));
    assert!(!check("1.0.1", "tls"));
    assert!(!check("1.0.0", "extra"));
}

#[test]
fn a_promotion_drill_does_not_credit_a_filtered_out_fencing_case() {
    let room = tempfile::tempdir().unwrap();
    evidence::run_tests(
        &[
            "test",
            "--locked",
            "-p",
            "rtk-store-pg",
            "--test",
            "topology",
            "promotion_preserves_synchronous_messages_and_register_effects",
        ],
        room.path(),
        "promotion",
    )
    .unwrap();
    evidence::publish_builds(&[], "release", room.path(), Ok(())).unwrap();
    let file = std::fs::read_dir(room.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with("-evidence.json"))
        .unwrap();
    let published: serde_json::Value =
        serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    let manifest: rtk_labels::EvidenceManifest =
        serde_json::from_value(published["manifest"].clone()).unwrap();
    let id: rtk_types::CapabilityId = "store.postgres.fenced".parse().unwrap();
    assert!(!manifest.capabilities[&id].records(EvidenceStatus::OperationallyTested));
    for outcome in [RunOutcome::Passed, RunOutcome::Skipped] {
        assert!(
            manifest
                .results
                .iter()
                .any(|r| r.run().kind == EvidenceKind::OperationalDrill
                    && r.run().outcome == outcome)
        );
    }
}

#[test]
fn the_stock_age_process_supplies_an_observation_but_no_peer_inventory() {
    let room = tempfile::tempdir().unwrap();
    evidence::run_tests(
        &[
            "test",
            "--locked",
            "-p",
            "rtk-links",
            "--test",
            "boxes_locators",
            "stock_age_and_openssl_open_the_documented_nested_format",
        ],
        room.path(),
        "peer",
    )
    .unwrap();
    let scope = std::fs::read_dir(room.path().join("capability-runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let path = std::fs::read_dir(scope)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let record =
        rtk_labels::evidence::ResultRecord::from_artifact("case", &std::fs::read(path).unwrap())
            .unwrap();
    assert_eq!(
        record.run().target,
        ResultTarget::Capability("interop.age".parse().unwrap())
    );
    assert_eq!(record.run().outcome, RunOutcome::Passed);
    assert!(
        matches!(&record.run().kind, EvidenceKind::Interoperability {implementations, required_implementations} if implementations.contains("Go age") && required_implementations.is_empty())
    );
}

#[test]
fn a_platform_exclusion_is_distinct_from_a_missing_drill() {
    for suite in [
        "recovery",
        "object_journal",
        "network_lifecycle",
        "ops_identity_controller",
    ] {
        assert_eq!(evidence::omitted_case(suite, "linux"), RunOutcome::Skipped);
        assert_eq!(
            evidence::omitted_case(suite, "windows"),
            RunOutcome::NotApplicable
        );
    }
    assert_eq!(
        evidence::omitted_case("recovery", "macos"),
        RunOutcome::NotApplicable
    );
    assert_eq!(
        evidence::omitted_case("object_journal", "macos"),
        RunOutcome::Skipped
    );
    assert_eq!(
        evidence::omitted_case("topology", "windows"),
        RunOutcome::Skipped
    );
}

/// §25 B2 and B4: the reader of a release learns which component shows what, on which build.
#[test]
fn each_component_lists_its_own_version_programs_and_runs() {
    let room = tempfile::tempdir().unwrap();
    let binaries = room.path().join("binaries");
    std::fs::create_dir(&binaries).unwrap();
    let place = |name: &str| {
        let path = binaries.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        std::fs::write(&path, name).unwrap();
        path
    };
    let programs = ["rtkd", "rtk-gateway"].map(place);
    let configuration =
        evidence::release_configuration(&evidence::release_envelope(), &programs[1]).unwrap();
    let endpoint = xtask::supply::digest(b"rtkd");
    for (case, program, config) in [
        ("gateway", "rtk-gateway", configuration.clone()),
        (
            "other settings",
            "rtk-gateway",
            evidence::release_envelope(),
        ),
        ("other component", "rtkd", evidence::release_envelope()),
    ] {
        let mut run = context();
        run.build_hash = rtk_crypto::sha256(program.as_bytes());
        run.target = ResultTarget::Capability("reach.r1".parse().unwrap());
        run.configuration = config;
        run.case = case.into();
        let scope = room.path().join("capability-runs").join(case);
        std::fs::create_dir_all(&scope).unwrap();
        std::fs::write(scope.join("case.rce"), rtk_codec::to_vec(&run).unwrap()).unwrap();
    }
    assert!(configuration.contains(&format!("broker=rtkd:{endpoint}")));
    assert!(configuration.contains(&format!("endpoint=rtkd:{endpoint}")));

    evidence::publish_builds(
        &programs,
        &evidence::release_envelope(),
        room.path(),
        Ok(()),
    )
    .unwrap();
    let graph = xtask::inventory::metadata(&xtask::workspace::root()).unwrap();
    evidence::components::publish(&graph, &programs, room.path()).unwrap();
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(room.path().join(name)).unwrap()).unwrap()
    };
    let file = programs[1].file_name().unwrap().to_str().unwrap();
    let manifest = read(&format!("{file}-evidence.json"));
    assert_eq!(manifest["manifest"]["configuration"], configuration);
    let components = read("components-evidence.json");
    let of = |name: &str| {
        let all = components.as_array().unwrap();
        all.iter().find(|c| c["name"] == name).unwrap().clone()
    };
    assert_eq!(
        of("ratatoskr-gateway")["covers"],
        serde_json::json!(["reach.r1"])
    );
    assert_eq!(
        of("ratatoskr-gateway")["programs"][0]["configuration"],
        configuration
    );
    let gateway = of("ratatoskr-gateway");
    let runs = gateway["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 3);
    for run in runs {
        assert_eq!(run["released"], run["case"] == "gateway", "{run}");
    }
    let core = of("ratatoskr")["covers"].as_array().unwrap().clone();
    assert!(core.contains(&"reach.r0".into()) && core.contains(&"reach.r2".into()));
    assert!(!core.contains(&"reach.r1".into()) && !core.contains(&"call.sframe".into()));
}
