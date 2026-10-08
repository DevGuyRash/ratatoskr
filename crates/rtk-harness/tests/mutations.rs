//! Run with `cargo test -p rtk-harness --features mutation-tests --test mutations`.
//! Changes machine/driver source in a disposable copy, never criteria or recorded answers.
#![cfg(feature = "mutation-tests")]
use rtk_harness::{CaseReport, StoreModel, canonical_scenario, run_case};
use std::{fs, path::Path, process::Command};

struct Mutation {
    name: &'static str,
    path: &'static str,
    function: &'static str,
    from: &'static str,
    to: &'static str,
    criterion: &'static str,
}
const EFFECT: &str = "crates/rtk-delivery/src/effect.rs";
const RESTORE: &str = "crates/rtk-store/src/restore.rs";
const APPLY: &str = "crates/rtk-store/src/apply.rs";
const MUTATIONS: &[Mutation] = &[
    Mutation {
        name: "R1-authority",
        path: "crates/rtk-harness/src/store.rs",
        function: "fn ensure_serving",
        from: "if self.serving {",
        to: "if true {",
        criterion: "authority crash stops service",
    },
    Mutation {
        name: "R1-dropped-ack",
        path: "crates/rtk-harness/src/network.rs",
        function: "pub fn send",
        from: "if faults.drop {",
        to: "if false && faults.drop {",
        criterion: "dropped ack is not success",
    },
    Mutation {
        name: "R1-request-batch",
        path: "crates/rtk-harness/src/store.rs",
        function: "pub fn send(",
        from: ".append_ciphertext(key(&encode(&request.key())?), ciphertext)",
        to: ".append_ciphertext(key(&encode(&request.key())?), Vec::new())",
        criterion: "request batch delivered exactly once per endpoint",
    },
    Mutation {
        name: "R1-result-counters",
        path: "crates/rtk-harness/src/canonical.rs",
        function: "fn results",
        from: "self.observed[index],",
        to: "0_u64,",
        criterion: "external duplicates counted and reported",
    },
    Mutation {
        name: "R1-backup",
        path: "crates/rtk-harness/src/store.rs",
        function: "pub fn load_backup",
        from: "rusqlite::Connection::open(self.directory.path().join(\"primary.db\"))\n            .map_err(storage_io)?\n            .restore(\n                \"main\",\n                backup.file.path(),\n                None::<fn(rusqlite::backup::Progress)>,\n            )\n            .map_err(storage_io)?;",
        to: "let _ = backup;",
        criterion: "E1 survives modeled broker backup",
    },
    Mutation {
        name: "R1-afterapply",
        path: EFFECT,
        function: "pub fn journal_result",
        from: "JournalResult::Unavailable => return Err(Outcome::JournalUnavailable.into()),",
        to: "JournalResult::Unavailable => {},",
        criterion: "evidence journal fault stops acknowledgment",
    },
    Mutation {
        name: "M3b",
        path: EFFECT,
        function: "pub fn journal_result",
        from: "self.possible_duplicates = self.possible_duplicates.saturating_add(1);",
        to: "let _ = self.possible_duplicates;",
        criterion: "at-least-once lost response counts a possible duplicate",
    },
    Mutation {
        name: "S2",
        path: APPLY,
        function: "async fn apply_to_head",
        from: "rtk_proto::verify_chain(&tx.head(), std::slice::from_ref(&entry))\n                .map_err(|e| StoreError::Invalid(e.to_string()))?;",
        to: "let _ = &entry;",
        criterion: "replay refuses diverged primary history",
    },
    Mutation {
        name: "S6",
        path: APPLY,
        function: "async fn verify_evidence",
        from: "&& tx.get(crate::evidence_gap_id(request)).await?.is_some()",
        to: "&& false && tx.get(crate::evidence_gap_id(request)).await?.is_some()",
        criterion: "gap-marked attempt refused after service resumes",
    },
    Mutation {
        name: "S8",
        path: APPLY,
        function: "async fn verify_evidence",
        from: "&& claim.closed_at.is_some()",
        to: "&& false && claim.closed_at.is_some()",
        criterion: "closed claim attempt fenced",
    },
    Mutation {
        name: "M10-holder",
        path: EFFECT,
        function: "pub fn check_fence",
        from: "if executor != self.current_holder\n            || generation != self.claim_generation",
        to: "if false && executor != self.current_holder\n            || generation != self.claim_generation",
        criterion: "non-holder at current generation cannot prepare",
    },
    Mutation {
        name: "X2",
        path: EFFECT,
        function: "fn check_policy",
        from: "if !self.evidence_complete {",
        to: "if false && !self.evidence_complete {",
        criterion: "evidence policy blocks fresh attempts",
    },
    Mutation {
        name: "X1",
        path: EFFECT,
        function: "pub fn recover",
        from: "OutcomeStatus::Done => {\n                    self.state = AttemptState::Done;",
        to: "OutcomeStatus::Done => {\n                    if self.contract.class == EffectClass::E3 && self.contract.stance == E3Stance::AtMostOnce {\n                        self.state = AttemptState::OutcomeUnknown;\n                        return Ok(RecoveryAction::Reconcile);\n                    }\n                    self.state = AttemptState::Done;",
        criterion: "E3 confirmed outcome survives takeover",
    },
    Mutation {
        name: "X5",
        path: EFFECT,
        function: "pub fn journal_result",
        from: "ExternalResult::Done => AttemptState::Done,",
        to: "ExternalResult::Done => AttemptState::FailedDefinite,",
        criterion: "acknowledged done outcome has a done machine state",
    },
    Mutation {
        name: "M1",
        path: EFFECT,
        function: "pub fn recover",
        from: "self.state = AttemptState::OutcomeUnknown;\n        Ok(RecoveryAction::Reconcile)",
        to: "self.state = AttemptState::RetryReady;\n        Ok(RecoveryAction::RetrySameKey)",
        criterion: "E3 at-most-once never silently retried",
    },
    Mutation {
        name: "M2",
        path: EFFECT,
        function: "pub fn report_duplicate",
        from: "self.observed_duplicates = self.observed_duplicates.saturating_add(1)",
        to: "let _ = self;",
        criterion: "machine duplicate counters account for external effects",
    },
    Mutation {
        name: "M3",
        path: EFFECT,
        function: "pub fn recover",
        from: "self.possible_duplicates = self.possible_duplicates.saturating_add(1);",
        to: "let _ = self.possible_duplicates;",
        criterion: "at-least-once recovery counts possible duplicates",
    },
    Mutation {
        name: "M4-validate",
        path: APPLY,
        function: "pub async fn commit_journal_first",
        from: "validate(&mut tx).await?;",
        to: "let _ = validate;",
        criterion: "stale attempt append fenced",
    },
    Mutation {
        name: "M4-replay",
        path: APPLY,
        function: "pub async fn replay_journal",
        from: "apply_to_head(&mut tx, journal, head, apply).await?;",
        to: "let _ = (&mut tx, journal, head, apply);",
        criterion: "evidence journal crash replays committed writes",
    },
    Mutation {
        name: "M5",
        path: "crates/rtk-crypto/src/effect.rs",
        function: "pub fn args_commitment",
        from: "Ok(hmac_parts(effect_key.expose_secret(), &[&input]))",
        to: "Ok(hmac_parts(&[0; 32], &[&input]))",
        criterion: "broker arguments resist keyless enumeration",
    },
    Mutation {
        name: "M6",
        path: RESTORE,
        function: "pub fn evidence_gap_requests",
        from: "c.effect_class != EffectClass::E1",
        to: "c.effect_class == EffectClass::E2",
        criterion: "restore lists every affected request",
    },
    Mutation {
        name: "M7",
        path: RESTORE,
        function: "pub fn decide_restore",
        from: "if failures.is_empty() {",
        to: "failures.retain(|(kind, _)| *kind != JournalKind::Evidence);\n    if failures.is_empty() {",
        criterion: "restore decision matches scheduled journal loss",
    },
    Mutation {
        name: "M8",
        path: EFFECT,
        function: "pub fn start_call",
        from: "if self.state != AttemptState::Journaled || self.contradicted {",
        to: "if !matches!(self.state, AttemptState::Journaled | AttemptState::OutcomeUnknown) || self.contradicted {",
        criterion: "recovered E3 never silently re-executes",
    },
    Mutation {
        name: "M10",
        path: EFFECT,
        function: "pub fn check_fence",
        from: "if executor != self.current_holder\n            || generation != self.claim_generation\n            || now >= self.lease_expires",
        to: "if false && (executor != self.current_holder\n            || generation != self.claim_generation\n            || now >= self.lease_expires)",
        criterion: "stale executor cannot prepare",
    },
    Mutation {
        name: "M11",
        path: EFFECT,
        function: "pub fn mark_evidence_gap",
        from: "self.state = AttemptState::OutcomeUnknown;\n            RecoveryAction::Reconcile",
        to: "self.state = AttemptState::RetryReady;\n            RecoveryAction::RetrySameKey",
        criterion: "evidence gap chooses lookup or reconciliation",
    },
    Mutation {
        name: "M15",
        path: EFFECT,
        function: "pub fn recover",
        from: "self.state = AttemptState::LookingUp;\n            return Ok(RecoveryAction::Lookup(self.external_key(effect_key)));",
        to: "self.state = AttemptState::RetryReady;\n            return Ok(RecoveryAction::RetrySameKey);",
        criterion: "E2 lookup precedes retry",
    },
    Mutation {
        name: "M16",
        path: EFFECT,
        function: "pub fn mark_evidence_gap",
        from: "self.evidence_gap = true;",
        to: "self.evidence_gap = false;",
        criterion: "evidence gap retained by machine",
    },
    Mutation {
        name: "M17",
        path: "crates/rtk-delivery/src/claim.rs",
        function: "pub fn accepts",
        from: "self.holder == holder && self.claim_generation == generation && self.valid_at(now)",
        to: "self.valid_at(now)",
        criterion: "stale E1 writer fenced",
    },
    Mutation {
        name: "M21",
        path: EFFECT,
        function: "fn check_policy",
        from: "self.authority.clone()?;",
        to: "let _ = &self.authority;",
        criterion: "revoked executor cannot prepare",
    },
];

#[test]
fn mutation_probe() {
    let report = canonical_scenario(StoreModel::Sqlite);
    let expected = std::env::var("RTK_EXPECT_MUTATION").unwrap_or_else(|_| "baseline".into());
    if expected == "baseline" {
        assert!(report.passed, "baseline machine runs failed");
        return;
    }
    let mutation = MUTATIONS
        .iter()
        .find(|m| m.name == expected)
        .expect("known test mutation");
    let failure = report
        .cases
        .iter()
        .find(|c| {
            c.criteria.get(mutation.criterion) == Some(&false)
                && (mutation.name != "R1-afterapply"
                    || c.schedule.broker == rtk_harness::store::CommitFault::AfterApply)
        })
        .unwrap_or_else(|| {
            panic!(
                "{} survived criterion '{}'; failed criteria: {:?}",
                mutation.name,
                mutation.criterion,
                report
                    .cases
                    .iter()
                    .flat_map(|c| c.criteria.iter().filter(|(_, ok)| !**ok))
                    .collect::<Vec<_>>()
            )
        });
    assert!(!report.passed);
    assert!(!failure.passed());
    // SEC-15.4-DET-REPLAY: persist a genuinely failed case, then regenerate it from its seed
    // and schedule against the same faulty real machine. No passing trace is byte-mutated.
    let saved = std::env::var_os("RTK_MUTATION_CASE").expect("isolated failed-case path");
    fs::write(&saved, serde_json::to_vec(failure).unwrap()).unwrap();
    let saved: CaseReport = serde_json::from_slice(&fs::read(saved).unwrap()).unwrap();
    let replayed = run_case(StoreModel::Sqlite, saved.seed, saved.schedule).unwrap();
    assert!(!replayed.passed());
    assert_eq!(saved, replayed);
    eprintln!(
        "{} rejected by '{}' and reproduced from saved seed {}",
        mutation.name, mutation.criterion, saved.seed
    );
}

fn run_probe(copy: &Path, name: &str) {
    let storage_test = match name {
        "S2" => Some("replay_refuses_a_journal_suffix_from_a_different_primary_history"),
        "S6" => Some("gap_marked_request_cannot_append_after_service_resumes"),
        "S8" => Some("closed_claim_cannot_append_a_new_attempt"),
        _ => None,
    };
    let output = Command::new(env!("CARGO"))
        .current_dir(copy)
        .args([
            "test",
            "--offline",
            "-p",
            "rtk-harness",
            "--features",
            "mutation-tests",
            "--test",
            if storage_test.is_some() {
                "storage_network"
            } else {
                "mutations"
            },
            "--target-dir",
        ])
        .arg(copy.join("target"))
        .args([
            "--",
            "--exact",
            storage_test.unwrap_or("mutation_probe"),
            "--nocapture",
        ])
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_PROFILE_TEST_DEBUG", "0")
        .env("RTK_EXPECT_MUTATION", name)
        .env("RTK_MUTATION_CASE", copy.join("failed-case.json"))
        .env_remove("RTK_FAILPOINTS")
        .output()
        .expect("run copied real machines");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if storage_test.is_some() {
        let mutation = MUTATIONS.iter().find(|m| m.name == name).unwrap();
        assert!(
            !output.status.success()
                && stderr.contains(mutation.criterion)
                && stdout.contains("1 failed"),
            "{name} survived storage criterion '{}': {stdout}\n{stderr}",
            mutation.criterion
        );
        eprintln!(
            "{name}: rejected by storage criterion '{}'",
            mutation.criterion
        );
        return;
    }
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{name}: {stdout}\n{stderr}"
    );
    if name == "baseline" {
        eprintln!("baseline: real-machine criteria passed");
    } else {
        eprintln!("{name}: real-machine criterion and saved-seed replay passed");
    }
}

#[test]
fn reviewer_mutations_are_rejected_by_real_machine_criteria() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let tracked = Command::new("git")
        .current_dir(root)
        .args(["ls-files", "-z"])
        .output()
        .unwrap();
    assert!(tracked.status.success());
    let mut paths: Vec<_> = tracked
        .stdout
        .split(|b| *b == 0)
        .filter(|b| !b.is_empty())
        .map(|b| std::str::from_utf8(b).unwrap().to_owned())
        .collect();
    // The test is also runnable before its first commit.
    paths.push("crates/rtk-harness/tests/mutations.rs".into());
    for relative in paths {
        let source = root.join(&relative);
        if !source.is_file() {
            continue;
        }
        let destination = scratch.path().join(relative);
        fs::create_dir_all(destination.parent().unwrap()).unwrap();
        fs::copy(source, destination).unwrap();
    }
    run_probe(scratch.path(), "baseline");
    for mutation in MUTATIONS {
        let path = scratch.path().join(mutation.path);
        let original = fs::read_to_string(&path).unwrap();
        let start = original
            .find(mutation.function)
            .expect("mutation function still exists");
        let offset = start
            + original[start..]
                .find(mutation.from)
                .unwrap_or_else(|| panic!("update {} mutation seam", mutation.name));
        let mut changed = original.clone();
        changed.replace_range(offset..offset + mutation.from.len(), mutation.to);
        fs::write(&path, changed).unwrap();
        run_probe(scratch.path(), mutation.name);
        fs::write(path, original).unwrap();
    }
    // TempDir drops the copied sources, saved failures and Cargo target after every child exits.
}
