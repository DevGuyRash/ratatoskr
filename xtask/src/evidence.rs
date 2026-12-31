//! PRD §21.4/§23.2: publish actual capability-bound results for exact artifact/configuration
//! pairs. Ordinary test success never grants runtime-fault, interoperability or review status.
pub mod components;
pub mod reach;
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_labels::evidence::{
    EvidenceKind, EvidenceManifest, ResultRecord, ResultTarget, RunOutcome,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

fn read_records(directory: &Path, skipped_backend: bool) -> Result<Vec<ResultRecord>, String> {
    let mut records = Vec::new();
    for entry in std::fs::read_dir(directory).map_err(|e| format!("result directory: {e}"))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_name() == crate::results::POSTGRES_SKIPPED {
            continue;
        }
        let path = entry.path();
        if !entry.file_type().map_err(|e| e.to_string())?.is_file()
            || path.extension().is_none_or(|e| e != "rce")
        {
            return Err(format!(
                "unrecognized result artifact {} (expected a regular .rce file)",
                path.display()
            ));
        }
        if entry.metadata().map_err(|e| e.to_string())?.len() > 64 * 1024 {
            return Err("result artifact exceeds its size limit".into());
        }
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .map_err(|e| e.to_string())?
            .take(64 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        let record = ResultRecord::from_artifact(entry.file_name().to_string_lossy(), &bytes)
            .map_err(|e| e.to_string())?;
        if record.requires_review_authority() {
            return Err("test results cannot grant independent reviewed status".into());
        }
        records.push(record);
    }
    if skipped_backend {
        let originals = records.clone();
        for (index, original) in originals.iter().enumerate() {
            let mut run = original.run().clone();
            run.case = "PostgreSQL backend skipped; unproven in this build".into();
            run.outcome = RunOutcome::Skipped;
            records.push(
                ResultRecord::from_artifact(
                    format!("postgres-skipped-{index}"),
                    &rtk_codec::to_vec(&run).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?,
            );
        }
    }
    Ok(records)
}
fn sign_records(
    build: [u8; 32],
    configuration: &str,
    records: Vec<ResultRecord>,
    signer: &SigningKey,
) -> Result<EvidenceManifest, String> {
    if configuration.trim().is_empty() {
        return Err("evidence configuration must not be empty".into());
    }
    let mut manifest =
        EvidenceManifest::from_results(build, configuration, records).map_err(|e| e.to_string())?;
    manifest.signature = Some(
        signer
            .sign(
                StatementClass::new("ratatoskr.evidence-manifest", KeyClass::ReleaseSigner),
                &manifest,
            )
            .map_err(|e| e.to_string())?,
    );
    manifest
        .verify(&signer.verifying_key(), &build, configuration)
        .map_err(|e| e.to_string())?;
    Ok(manifest)
}
/// Generate evidence from actual result artifacts. A trusted release pipeline supplies its
/// established signer; the writable test directory cannot supply independent reviews.
pub fn generate(
    artifact: &Path,
    configuration: &str,
    results: &Path,
    signer: &SigningKey,
) -> Result<EvidenceManifest, String> {
    let build = rtk_crypto::sha256(
        &std::fs::read(artifact)
            .map_err(|e| format!("build artifact {}: {e}", artifact.display()))?,
    );
    let records = read_records(results, !crate::results::unproven(results)?.is_empty())?;
    sign_records(build, configuration, records, signer)
}
fn save(
    manifest: &EvidenceManifest,
    signer: &SigningKey,
    backend_gaps: &[String],
    output: &Path,
) -> Result<(), String> {
    #[derive(Serialize)]
    struct Published<'a> {
        manifest: &'a EvidenceManifest,
        verification_key: rtk_crypto::VerifyingKey,
        signer_scope: &'static str,
        unproven: Vec<String>,
        backend_gaps: &'a [String],
    }
    let unproven = manifest
        .capabilities
        .iter()
        .filter(|(_, e)| !e.meets_requirement())
        .map(|(id, _)| id.to_string())
        .collect();
    let published = Published {
        manifest,
        verification_key: signer.verifying_key(),
        signer_scope: "CI collector key; not a registered release-authority key",
        unproven,
        backend_gaps,
    };
    std::fs::write(
        output,
        serde_json::to_vec_pretty(&published).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}
/// Publish a CI artifact without presenting the ephemeral collector as a release authority.
pub fn publish(
    artifact: &Path,
    configuration: &str,
    results: &Path,
    output: &Path,
) -> Result<(), String> {
    let signer = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::ReleaseSigner);
    let manifest = generate(artifact, configuration, results, &signer)?;
    save(
        &manifest,
        &signer,
        &crate::results::unproven(results)?,
        output,
    )
}
/// The configuration every release program of this platform is built in.
pub fn release_envelope() -> String {
    format!(
        "release;{}-{}",
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}
/// The configuration a release program's evidence is bound to. The gateway has a release line of its
/// own, so its evidence names the broker and the endpoint build it was rehearsed against (§25 B2):
/// `rtkd` beside it, which is both in the gateway journeys of `rtk-e2e`.
pub fn release_configuration(base: &str, binary: &Path) -> Result<String, String> {
    let endpoint = binary.with_file_name(format!("rtkd{}", std::env::consts::EXE_SUFFIX));
    if binary.file_stem().is_none_or(|name| name != "rtk-gateway") || !endpoint.is_file() {
        return Ok(base.to_owned());
    }
    let build = std::fs::read(&endpoint).map_err(|e| format!("{}: {e}", endpoint.display()))?;
    let build = crate::supply::digest(&build);
    Ok(format!("{base};broker=rtkd:{build};endpoint=rtkd:{build}"))
}
/// Publish every actual test/runtime artifact and the requested release binaries. Only exact
/// build/configuration matches contribute records to a requested binary; absent matches remain
/// explicitly unproven. Publication also runs after failure, preserving that primary failure.
pub fn publish_builds(
    binaries: &[PathBuf],
    configuration: &str,
    results: &Path,
    test_result: Result<(), String>,
) -> Result<(), String> {
    let publication = (|| {
        write_w5(results)?;
        let gaps = crate::results::unproven(results)?;
        std::fs::write(
            results.join("backend-gaps.json"),
            serde_json::to_vec_pretty(&gaps).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let signer = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::ReleaseSigner);
        let mut actual = BTreeMap::new();
        let runs = results.join("capability-runs");
        if runs.is_dir() {
            for scope in std::fs::read_dir(runs).map_err(|e| e.to_string())? {
                let scope = scope.map_err(|e| e.to_string())?;
                if !scope.file_type().map_err(|e| e.to_string())?.is_dir() {
                    return Err("unexpected capability result scope".into());
                }
                let records = read_records(&scope.path(), !gaps.is_empty())?;
                let Some(first) = records.first() else {
                    continue;
                };
                let build = first.run().build_hash;
                let envelope = first.run().configuration.clone();
                let manifest = sign_records(build, &envelope, records, &signer)?;
                save(
                    &manifest,
                    &signer,
                    &gaps,
                    &results.join(format!(
                        "{}-evidence.json",
                        scope.file_name().to_string_lossy()
                    )),
                )?;
                if actual.insert((build, envelope), manifest).is_some() {
                    return Err("duplicate build/configuration result scope".into());
                }
            }
        }
        for binary in binaries {
            let name = binary
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("non UTF-8 binary name")?;
            let build = rtk_crypto::sha256(&std::fs::read(binary).map_err(|e| e.to_string())?);
            let configuration = release_configuration(configuration, binary)?;
            let key = (build, configuration);
            let manifest = match actual.get(&key) {
                Some(manifest) => manifest.clone(),
                None => sign_records(build, &key.1, Vec::new(), &signer)?,
            };
            save(
                &manifest,
                &signer,
                &gaps,
                &results.join(format!("{name}-evidence.json")),
            )?;
        }
        Ok(())
    })();
    after_tests(test_result, publication)
}

fn after_tests(
    test_result: Result<(), String>,
    publication: Result<(), String>,
) -> Result<(), String> {
    match (test_result, publication) {
        (Err(test), Err(publication)) => {
            eprintln!("evidence publication after test failure: {publication}");
            Err(test)
        }
        (Err(test), _) => Err(test),
        (Ok(()), result) => result,
    }
}

/// Explicit capability bindings for behavioral suites. A name is included only when the test
/// exercises that capability's public contract; a passing crate never proves all its features.
const PEERS: &[(&str, &str, &str, &str)] = &[
    (
        "rtk-links",
        "boxes_locators",
        "stock_age_and_openssl_open_the_documented_nested_format",
        "interop.age",
    ),
    (
        "rtk-links",
        "dropbox_tools",
        "curl_and_stock_age_fetch_descriptor_and_deposit_armored_ciphertext",
        "interop.age",
    ),
    (
        "rtk-links",
        "dropbox_tools",
        "curl_and_stock_age_fetch_descriptor_and_deposit_armored_ciphertext",
        "interop.tls",
    ),
    (
        "rtk-crypto",
        "external_signers",
        "sshsig::stock_ssh_keygen_signs_what_this_crate_verifies",
        "interop.ssh-signatures",
    ),
    (
        "rtk-crypto",
        "webauthn",
        "an_assertion_made_with_user_verification_verifies",
        "interop.webauthn",
    ),
    (
        "rtk-webhooks",
        "signatures",
        "published_standard_webhooks_vectors_and_custodial_hmac",
        "interop.standard-webhooks",
    ),
    (
        "rtk-bridges",
        "email",
        "gnupg_opens_protected_mail_and_signs_what_the_bridge_verifies",
        "interop.openpgp-hp",
    ),
];

/// The independent implementation that the [`PEERS`] of a protocol run against.
fn peer(target: &str) -> Option<&'static str> {
    Some(match target {
        "interop.age" => "Go age",
        "interop.tls" => "curl",
        "interop.ssh-signatures" => "OpenSSH",
        // Published output of another implementation, not a program that runs.
        "interop.webauthn" => "W3C WebAuthn Level 3 test vectors",
        "interop.standard-webhooks" => "Standard Webhooks and Svix published vectors",
        "interop.openpgp-hp" => "GnuPG",
        _ => return None,
    })
}

const CASES: &[(&str, &str, &str, &str)] = &[
    // §25 B4: speaking and silent senders leave identical traces at the forwarder.
    (
        "rtk-calls",
        "transport",
        "hidden_speaking_and_silence_have_identical_forwarder_traces",
        "call.sframe",
    ),
    (
        "rtk-types",
        "bounds",
        "every_section_3_9_row_has_its_prd_default_and_bound",
        "core.security-bounds",
    ),
    (
        "rtk-types",
        "bounds",
        "stricter_values_pass_and_looser_values_fail_bound_violated",
        "core.security-bounds",
    ),
    (
        "rtk-types",
        "bounds",
        "a_value_of_the_wrong_unit_fails_closed",
        "core.security-bounds",
    ),
    (
        "rtk-sdk",
        "label_contract",
        "the_endpoint_label_tracks_witnessed_kt_and_current_host_export_policy",
        "core.admission-validation",
    ),
    ("rtk-sdk", "archives", "archives_on_sqlite", "NG-02"),
    (
        "rtk-sdk",
        "links",
        "shortener::a_cached_shortener_destination_cannot_serve_a_burned_snapshot",
        "NG-06",
    ),
    (
        "rtkd-core",
        "ops_identity_controller",
        "a_compromised_keys_loosening_is_reverted_and_explained",
        "NG-18",
    ),
    (
        "rtk-store-pg",
        "topology",
        "promotion_fences_predecessor_and_serializes_duplicate_evidence_writers",
        "NG-19",
    ),
];

/// The runner records these test executables independently of Cargo's artifact stream.
pub(crate) fn tracked(program: &crate::ci::Program) -> bool {
    reach::tracked(&program.id())
        || (program.kind == "test"
            && program.features == crate::ci::Features::Workspace
            && CASES
                .iter()
                .any(|&(package, suite, _, _)| program.package == package && program.name == suite))
}

// §21.4. Keep these separate from implementation cases, including when a
// topology test also covers a named group. Never transfer a drill to another build.
const DRILLS: &[(&str, &str, &str, &str)] = &[
    (
        "rtk-e2e",
        "object_journal",
        "a_sqlite_broker_restored_from_an_older_backup_keeps_what_its_object_store_recorded",
        "store.restore",
    ),
    (
        "rtk-e2e",
        "object_journal",
        "an_operator_is_told_every_effect_a_short_journal_leaves_open",
        "store.restore",
    ),
    (
        "rtk-store-pg",
        "topology",
        "promotion_preserves_synchronous_messages_and_register_effects",
        "store.postgres.fenced",
    ),
    (
        "rtk-store-pg",
        "topology",
        "promotion_fences_predecessor_and_serializes_duplicate_evidence_writers",
        "store.postgres.fenced",
    ),
    (
        "rtk-broker",
        "raft",
        "a_minority_holder_stops_and_a_majority_takes_over::sqlite",
        "store.succession",
    ),
    (
        "rtk-broker",
        "raft",
        "a_minority_holder_stops_and_a_majority_takes_over::postgres",
        "store.succession",
    ),
    (
        "rtk-e2e",
        "recovery",
        "a_person_who_lost_every_device_recovers_with_the_code_they_wrote_down",
        "identity.recovery",
    ),
    (
        "rtkd-core",
        "ops_identity_controller",
        "a_re_established_controller_set_takes_effect_after_its_window_and_reaches_kt",
        "controller.set",
    ),
    (
        "rtk-e2e",
        "network_lifecycle",
        "shipped_servers_keep_valid_tls_after_a_renewal_alert_then_swap_and_restore",
        "tls.renewal",
    ),
];

/// Run real Cargo tests and collect their individual completion lines. Cargo's JSON artifact
/// records bind each test to its exact executable bytes and enabled features. These are ordinary
/// implementation results, never rehearsal, runtime-fault, review or interoperability evidence.
/// An uncompleted mapped case is skipped, including after an earlier process aborts the suite.
pub fn run_tests(args: &[&str], results: &Path, envelope: &str) -> Result<(), String> {
    run_tests_observed(args, results, envelope, &mut |_| {})
}

/// [`run_tests`], showing `observe` every JSON message of Cargo's as it arrives.
pub fn run_tests_observed(
    args: &[&str],
    results: &Path,
    envelope: &str,
    observe: &mut dyn FnMut(&serde_json::Value),
) -> Result<(), String> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let postgres = std::env::var("RTK_EVIDENCE_PG_MAJOR")
        .map(|major| format!(";postgres={major}"))
        .unwrap_or_default();
    let mut command = crate::workspace::cargo();
    command
        .args(args)
        .arg("--message-format=json")
        .env(crate::results::RESULTS_ENV, results)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot start tests: {e}"))?;
    let output = child.stdout.take().ok_or("missing test output")?;
    let mut artifacts = BTreeMap::<(String, String), ([u8; 32], String)>::new();
    let mut completed = BTreeSet::new();
    let mut collection = Ok(());
    for line in BufReader::new(output).lines() {
        let line = match line {
            Ok(line) => line,
            Err(e) => {
                collection = Err(e.to_string());
                break;
            }
        };
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) {
            observe(&value);
            if value["reason"] == "compiler-artifact" && value["profile"]["test"] == true {
                if let (Some(package), Some(target), Some(executable)) = (
                    value["package_id"].as_str(),
                    value["target"]["name"].as_str(),
                    value["executable"].as_str(),
                ) {
                    for (expected, suite, _, _) in CASES.iter().chain(DRILLS).chain(PEERS) {
                        if target == *suite
                            && value["target"]["src_path"].as_str().is_some_and(|path| {
                                std::path::Path::new(path)
                                    == crate::workspace::root()
                                        .join("crates")
                                        .join(expected)
                                        .join("tests")
                                        .join(format!("{suite}.rs"))
                            })
                            && (package
                                .rsplit('#')
                                .next()
                                .is_some_and(|id| id.starts_with(&format!("{expected}@")))
                                || package.split('#').next().and_then(|p| p.rsplit('/').next())
                                    == Some(*expected))
                        {
                            if artifacts.contains_key(&((*expected).into(), target.into())) {
                                continue;
                            }
                            match std::fs::read(executable) {
                                Ok(bytes) => {
                                    let features = value["features"].to_string();
                                    artifacts.insert(((*expected).into(),target.into()),(rtk_crypto::sha256(&bytes),format!("{envelope};test-executable;features={features}{postgres};{}-{}",std::env::consts::ARCH,std::env::consts::OS)));
                                }
                                Err(e) => collection = Err(format!("test artifact: {e}")),
                            }
                        }
                    }
                }
            } else if value["reason"] == "compiler-message"
                && let Some(rendered) = value["message"]["rendered"].as_str()
            {
                eprint!("{rendered}");
            }
            continue;
        }
        println!("{line}");
        if let Some((case, status)) = line
            .strip_prefix("test ")
            .and_then(|s| s.split_once(" ... "))
        {
            let outcome = match status.trim() {
                "ok" => RunOutcome::Passed,
                "FAILED" => RunOutcome::Failed,
                s if s.starts_with("ignored") => RunOutcome::Skipped,
                _ => continue,
            };
            for (package, suite, expected, target) in CASES.iter().chain(DRILLS).chain(PEERS) {
                if case != *expected {
                    continue;
                }
                if let Some((hash, configuration)) =
                    artifacts.get(&((*package).into(), (*suite).into()))
                {
                    let result =
                        write_test_result(results, *hash, configuration, case, target, outcome);
                    if let Err(e) = result {
                        collection = Err(e);
                    }
                    completed.insert(((*package).to_owned(), (*suite).to_owned(), case.to_owned()));
                }
            }
        }
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    for (package, suite, case, target) in CASES.iter().chain(DRILLS).chain(PEERS) {
        if !completed.contains(&((*package).into(), (*suite).into(), (*case).into()))
            && let Some((hash, configuration)) =
                artifacts.get(&((*package).into(), (*suite).into()))
        {
            write_test_result(
                results,
                *hash,
                configuration,
                case,
                target,
                omitted_case(suite, std::env::consts::OS),
            )?;
        }
    }
    if !status.success() {
        return Err(format!("cargo {} failed ({status})", args.join(" ")));
    }
    collection
}
/// Outcome when Cargo built a suite but no completion arrived for the
/// mapped case. Mirror the suite-level cfg, never infer it from a failure.
pub fn omitted_case(suite: &str, os: &str) -> RunOutcome {
    match suite {
        "recovery" if os != "linux" => RunOutcome::NotApplicable,
        "object_journal" | "network_lifecycle" | "ops_identity_controller" if os == "windows" => {
            RunOutcome::NotApplicable
        }
        _ => RunOutcome::Skipped,
    }
}

fn write_test_result(
    results: &Path,
    hash: [u8; 32],
    configuration: &str,
    case: &str,
    target: &str,
    outcome: RunOutcome,
) -> Result<(), String> {
    let hash_text = crate::supply::hex(&hash);
    let config_text = crate::supply::digest(configuration.as_bytes());
    let scope = results
        .join("capability-runs")
        .join(format!("{hash_text}-{config_text}"));
    std::fs::create_dir_all(&scope).map_err(|e| e.to_string())?;
    let bytes = test_result(hash, configuration, case, target, outcome)?;
    // Rust module paths contain colons, which cannot name a file on Windows.
    let result_hash = crate::supply::digest(&bytes);
    std::fs::write(scope.join(format!("{result_hash}.rce")), bytes).map_err(|e| e.to_string())
}

fn case_target(target: &str) -> Result<ResultTarget, String> {
    if rtk_labels::evidence::NAMED_GROUPS.contains(&target) {
        Ok(ResultTarget::Group(target.into()))
    } else {
        target
            .parse()
            .map(ResultTarget::Capability)
            .map_err(|e: rtk_types::ParseError| e.to_string())
    }
}

fn test_result(
    hash: [u8; 32],
    configuration: &str,
    case: &str,
    target: &str,
    outcome: RunOutcome,
) -> Result<Vec<u8>, String> {
    let completed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_millis();
    let run = rtk_labels::evidence::EvidenceRun {
        build_hash: hash,
        configuration: configuration.into(),
        case: case.into(),
        completed_at: rtk_types::Timestamp::from_millis(
            u64::try_from(completed_at).map_err(|e| e.to_string())?,
        ),
        target: case_target(target)?,
        kind: if let Some(peer) = peer(target) {
            EvidenceKind::Interoperability {
                implementations: [peer.into()].into(),
                required_implementations: Default::default(),
            }
        } else if DRILLS
            .iter()
            .any(|(_, _, name, id)| *name == case && *id == target)
        {
            EvidenceKind::OperationalDrill
        } else {
            EvidenceKind::Implementation
        },
        outcome,
    };
    rtk_codec::to_vec(&run).map_err(|e| e.to_string())
}

// PRD §15.3, §21.3. Read the CI runner's per-program output, never an aggregate
// exit code. These observations cannot grant a capability or qualify a release.
fn write_w5(results: &Path) -> Result<(), String> {
    let log = results.join("programs/rtk-e2e.test.extensions.log");
    let output = match std::fs::read(&log) {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(format!("{}: {error}", log.display())),
    };
    let mut native = BTreeMap::new();
    for backend in ["sqlite", "postgres"] {
        for boundary in 1..=5 {
            native.insert(format!("{backend}_pb{boundary}"), "not observed");
        }
    }
    for line in String::from_utf8_lossy(&output).lines() {
        if let Some((name, status)) = line
            .strip_prefix("test whole_journey::")
            .and_then(|line| line.split_once(" ... "))
            && let Some(state) = native.get_mut(name)
        {
            *state = match status.trim() {
                "FAILED" => "failed",
                _ if *state == "failed" => "failed",
                "ok" => "passed",
                s if s.starts_with("ignored") => "skipped",
                _ => continue,
            };
        }
    }
    let report = serde_json::json!({
        "status":"open",
        "scope":"Linux workspace test log, keyed HTTP extension, no release credit",
        "native":native,
        "missing":["bound-use HTTP with relay, projection and partitioned budget",
                   "full fault combinations and independent argument privacy evidence",
                   "qualifying durable-storage measurements"]
    });
    std::fs::write(
        results.join("w5.json"),
        serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())
}

/// §22.2. Require a fresh full run on *every* release, including replacements
/// inside a provider that leave the package name and version unchanged. Called
/// only after the complete CI verdict on the freshly emptied results directory.
pub fn require_release_runs(results: &Path, os: &str) -> Result<(), String> {
    // The whole controller suite has cfg(unix). Its absence on Windows
    // earns no group coverage and cannot satisfy a claim requiring NG-18.
    let mut excluded = std::collections::BTreeSet::new();
    let gaps = crate::results::unproven(results)?;
    if !gaps.is_empty() {
        return Err(gaps.join("\n"));
    }
    let log_passed = |program: &str, case: &str| {
        let path = results.join("programs").join(format!("{program}.log"));
        let log = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let expected = format!("test {case} ... ok");
        if !log.lines().any(|line| line == expected) {
            return Err(format!("{program}: missing passing release case {case}"));
        }
        Ok(())
    };
    for (program, case) in [
        (
            "rtk-mls.test.lifecycle",
            "three_members_aad_removal_exporters_and_epoch_stale",
        ),
        (
            "rtk-store.test.apply_state",
            "sqlite_domain_tables_and_burn_commit_with_journal_progress",
        ),
        (
            "rtk-wasm.test.runtime.all-features",
            "differential_numeric_results_and_traps",
        ),
        (
            "rtk-wasm.test.runtime.all-features",
            "differential_structural_and_resource_corpus",
        ),
    ] {
        log_passed(program, case)?;
    }
    let mut pending = BTreeMap::new();
    for &(package, suite, case, target) in CASES {
        let key = (case.to_owned(), case_target(target)?);
        if suite == "ops_identity_controller" && os == "windows" {
            excluded.insert(key);
            continue;
        }
        let program = format!("{package}.test.{suite}");
        log_passed(&program, case)?;
        let path = results.join("programs").join(format!("{program}.sha256"));
        let digest =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        pending.insert(key, digest);
    }
    for entry in std::fs::read_dir(results.join("capability-runs")).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        for record in read_records(&path, false)? {
            let run = record.run();
            let key = (run.case.clone(), run.target.clone());
            if run.outcome == RunOutcome::Failed
                || (run.outcome == RunOutcome::Skipped && !excluded.contains(&key))
            {
                return Err(format!("release case {} did not pass", run.case));
            }
            if run.outcome == RunOutcome::Passed
                && run.kind == EvidenceKind::Implementation
                && run.configuration.starts_with("default-features;")
                && run
                    .configuration
                    .split(';')
                    .any(|part| part == "test-executable")
                && run
                    .configuration
                    .ends_with(&format!(";{}-{os}", std::env::consts::ARCH))
                && let Some(digest) = pending.get(&key)
                && *digest == crate::supply::hex(&run.build_hash)
            {
                pending.remove(&key);
            }
        }
    }
    if !pending.is_empty() {
        return Err(format!("missing release evidence: {pending:?}"));
    }
    Ok(())
}
