//! First public package and operator curation through the offline installer (§7.8, §25 A2).
#[path = "../../rtk-kt/tests/support/review.rs"]
mod review;
#[path = "support/release.rs"]
mod support;

use rtk_crypto::KeyClass;
use rtk_env::Clock;
use rtk_kt::*;
use rtk_types::{DurationMs, Timestamp};
use rtkd_core::release::{Genesis, ReleaseConfiguration, ReleaseRecord};
use support::{ORIGIN, key};

fn witnessed(log: &RecordLog<MemoryStore>, at: Timestamp) -> CheckpointNote {
    signed_head(log, at, &[1, 2, 4, 5])
}

fn signed_head(log: &RecordLog<MemoryStore>, at: Timestamp, seeds: &[u8]) -> CheckpointNote {
    let signer = TransparencySigningKey::from_seed(ORIGIN, NoteRole::Log, &[9; 32]).unwrap();
    let mut note = log.checkpoint(&signer).unwrap();
    for &seed in seeds {
        let witness = TransparencySigningKey::from_seed(
            format!("release-w{seed}"),
            NoteRole::Witness,
            &[seed; 32],
        )
        .unwrap();
        let signature = Cosignature::sign(&witness, &note, at)
            .unwrap()
            .to_note_signature(&witness.public_key());
        note = note.with_signature(signature).unwrap();
    }
    note
}

fn reviewed(witness: WitnessRecord, history: &[CheckpointNote; 2]) -> CuratedPoolMember {
    let operator = key(
        match witness.name.as_str() {
            "release-w1" => 11,
            "release-w2" => 12,
            "release-w4" => 14,
            _ => 15,
        },
        KeyClass::Broker,
    );
    review::reviewed(
        witness,
        history,
        operator,
        [7, 8].map(|seed| key(seed, KeyClass::ReleaseSigner)),
    )
}

#[test]
fn only_a_witnessed_package_under_the_reviewed_genesis_reaches_disk() {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name);
    let now = rtk_env::SystemClock.now();
    let mut log = RecordLog::open(ORIGIN.into(), MemoryStore::new()).unwrap();
    log.append(b"private build".to_vec()).unwrap();
    let history = [
        witnessed(&log, now.checked_sub(DurationMs::from_days(30)).unwrap()),
        witnessed(&log, now),
    ];
    let config = reviewed_channel(&history);
    let package = support::package(&mut log, 3, b"public package", None);
    let mut record = ReleaseRecord {
        update: package.update,
        rotations: vec![],
        trust_changes: vec![],
        consistency: Default::default(),
    };
    record.update.checkpoint = witnessed(&log, now);
    let run = |config: &ReleaseConfiguration, record: &ReleaseRecord, bytes: &[u8]| {
        std::fs::write(path("channel"), rtk_codec::to_vec(config).unwrap()).unwrap();
        std::fs::write(path("record"), rtk_codec::to_vec(record).unwrap()).unwrap();
        std::fs::write(path("download"), bytes).unwrap();
        std::process::Command::new(&binary)
            .current_dir(directory.path())
            .args([
                "release",
                "verify-first",
                "--channel",
                "channel",
                "--record",
                "record",
                "--artifact",
                "download",
                "--output",
                "verified",
            ])
            .output()
            .unwrap()
    };
    let mut bad = config.clone();
    bad.genesis = None;
    assert!(!run(&bad, &record, &package.artifact).status.success());
    let mut bad = config.clone();
    bad.genesis.as_mut().unwrap().list.signatures.pop();
    assert!(!run(&bad, &record, &package.artifact).status.success());
    let mut bad = config.clone();
    let short = [
        witnessed(&log, now.checked_sub(DurationMs::from_days(29)).unwrap()),
        witnessed(&log, now),
    ];
    bad.genesis.as_mut().unwrap().members[2] = reviewed(support::witness(4), &short);
    assert!(!run(&bad, &record, &package.artifact).status.success());
    let mut bad = config.clone();
    bad.trust.witnesses.host_operator = support::witness(4).independence;
    assert!(!run(&bad, &record, &package.artifact).status.success());
    let mut unsigned = record.clone();
    unsigned.update.signatures.pop();
    assert!(!run(&config, &unsigned, &package.artifact).status.success());
    assert!(!run(&config, &record, b"other bytes").status.success());
    assert!(!path("verified").exists());
    let accepted = run(&config, &record, &package.artifact);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(std::fs::read(path("verified")).unwrap(), b"public package");
    assert!(!run(&config, &record, &package.artifact).status.success());

    // A real list change, logged under the old quorum. The package that follows it
    // needs the newcomer to reach quorum. Only the signed review varies across attempts.
    std::fs::remove_file(path("verified")).unwrap();
    let previous = &config.trust;
    let mut next = previous.clone();
    let newcomer = support::witness(5);
    next.witnesses.witnesses[1] = newcomer.clone();
    let index = log
        .append(TrustChange::leaf(previous, &next).unwrap())
        .unwrap();
    let change = TrustChange {
        previous: previous.clone(),
        signatures: [7, 8]
            .into_iter()
            .map(|seed| {
                sign_trust_change(&key(seed, KeyClass::ReleaseSigner), previous, &next).unwrap()
            })
            .collect(),
        next,
        reviews: vec![],
        log_index: index,
        inclusion_proof: log.inclusion(index).unwrap(),
        checkpoint: signed_head(&log, now, &[1, 2]),
    };
    let later = support::package(&mut log, 4, b"after the change", None);
    record.update = later.update;
    record.update.checkpoint = signed_head(&log, now, &[1, 5]);
    record.trust_changes.push(change);
    let refused = |record: &ReleaseRecord| {
        assert!(!run(&config, record, &later.artifact).status.success());
        assert!(!path("verified").exists());
    };
    refused(&record);
    record.trust_changes[0].reviews = vec![reviewed(newcomer.clone(), &short)];
    refused(&record);
    record.trust_changes[0].reviews = vec![reviewed(support::witness(4), &history)];
    refused(&record);
    let valid = reviewed(newcomer, &history);
    let mut unsigned = valid.clone();
    unsigned.signatures.pop();
    record.trust_changes[0].reviews = vec![unsigned];
    refused(&record);
    record.trust_changes[0].reviews = vec![valid];
    let accepted = run(&config, &record, &later.artifact);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert_eq!(
        std::fs::read(path("verified")).unwrap(),
        b"after the change"
    );
}

/// §25 A3. A declaration alone qualifies only as a peer's, even when
/// its independence facts match a reviewed operator word for word.
fn pool_verifier(
    program: &std::path::Path,
    channel: &std::path::Path,
    mut config: ReleaseConfiguration,
) {
    use serde_json::{Value, json};
    use std::io::Write;
    use std::process::{Command, Stdio};
    let root = tempfile::tempdir().unwrap();
    let run = |action: &str, state: &str, input: Value| {
        let mut child = Command::new(program)
            .args([action, "--state-dir"])
            .arg(root.path().join(state))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&input).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let review = &config.genesis.as_ref().unwrap().members[0];
    let declaration = run(
        "verifier-key",
        "signer",
        json!({
            "independence":review.witness.independence, "availability_commitment":"every day"
        }),
    );
    assert!(declaration.status.success());
    let signed: Value = serde_json::from_slice(&declaration.stdout).unwrap();
    let verifier = signed["statement"]["key"].clone();
    assert!(
        signed["statement"]["availability_commitment"]
            .as_str()
            .unwrap()
            .contains("never values, policies or destinations")
    );
    let plan = json!({"generation":0,"urls":["https://v.example/v"],"pool_verifiers":[verifier],
        "network":{"ca":[],"internal_destinations":[]},
        "configuration":{"members":[signed],"quorum":1,"host":support::witness(41).independence,
            "custodian":support::witness(42).independence,"trusted_clock":false,"bootstrap":false,
            "witnesses":[],"release_witness_quorum":0,"release_log":null}});
    assert!(
        !run("verifier-init", "unlisted", plan.clone())
            .status
            .success()
    );
    let mut reviewed = review.clone();
    reviewed.verifier_key = Some(serde_json::from_value(verifier).unwrap());
    let mut statement = reviewed.operator_statement.statement.clone();
    statement.roles.insert(OperatorRole::Verifier);
    reviewed.operator_statement =
        sign_operator_statement(statement, &key(11, KeyClass::Broker)).unwrap();
    config.genesis.as_mut().unwrap().members[0] = reviewed.clone();
    std::fs::write(channel, rtk_codec::to_vec(&config).unwrap()).unwrap();
    assert!(
        !run("verifier-init", "unsigned", plan.clone())
            .status
            .success()
    );
    reviewed.signatures = [7, 8]
        .into_iter()
        .map(|seed| sign_pool_curation(&key(seed, KeyClass::ReleaseSigner), &reviewed).unwrap())
        .collect();
    config.genesis.as_mut().unwrap().members[0] = reviewed;
    std::fs::write(channel, rtk_codec::to_vec(&config).unwrap()).unwrap();
    let installed = run("verifier-init", "reviewed", plan);
    assert!(
        installed.status.success(),
        "{}",
        String::from_utf8_lossy(&installed.stderr)
    );
    let result: Value = serde_json::from_slice(&installed.stdout).unwrap();
    assert_eq!(result["checked_pool_verifiers"], 1);
}

fn reviewed_channel(history: &[CheckpointNote; 2]) -> ReleaseConfiguration {
    let mut trust = support::trust();
    trust.log_key = TransparencySigningKey::from_seed(ORIGIN, NoteRole::Log, &[9; 32])
        .unwrap()
        .public_key();
    trust.witnesses.witnesses.push(support::witness(4));
    let mut list = WitnessList::new(0, 2, trust.witnesses.witnesses.clone(), None);
    list.signatures = [7, 8]
        .into_iter()
        .map(|seed| sign_witness_list(&key(seed, KeyClass::ReleaseSigner), &list).unwrap())
        .collect();
    let members = list
        .witnesses
        .iter()
        .cloned()
        .map(|w| reviewed(w, history))
        .collect();
    ReleaseConfiguration {
        trust,
        genesis: Some(Genesis { list, members }),
        installer_artifact: Some(ReleaseArtifact {
            version: 2,
            digest: [0; 32],
        }),
        endpoint: "https://release.example/package".into(),
        ca: vec![],
        addresses: vec![],
    }
}

fn packaged(
    dir: &std::path::Path,
) -> (std::path::PathBuf, std::path::PathBuf, ReleaseConfiguration) {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let path = |name: &str| dir.join(name);
    let now = rtk_env::SystemClock.now();
    let mut log = RecordLog::open(ORIGIN.into(), MemoryStore::new()).unwrap();
    log.append(b"public release".to_vec()).unwrap();
    let config = reviewed_channel(&[
        witnessed(&log, now.checked_sub(DurationMs::from_days(30)).unwrap()),
        witnessed(&log, now),
    ]);
    // The same signed pool is the deployment default of the packaged server.
    let channels = path("share/ratatoskr/channels");
    std::fs::create_dir_all(&channels).unwrap();
    std::fs::create_dir(path("bin")).unwrap();
    let program = path("bin").join(binary.file_name().unwrap());
    std::fs::copy(&binary, &program).unwrap();
    let channel = channels.join("rtkd.rce");
    std::fs::write(&channel, rtk_codec::to_vec(&config).unwrap()).unwrap();
    (program, channel, config)
}

#[test]
fn a_packaged_server_selects_the_reviewed_pool() {
    let directory = tempfile::tempdir().unwrap();
    let (program, channel, config) = packaged(directory.path());
    let mut bad = config.clone();
    bad.genesis.as_mut().unwrap().list.signatures.pop();
    let server = directory.path().join("server");
    let init = || {
        std::process::Command::new(&program)
            .args(["server", "init", "--dir"])
            .arg(&server)
            .args(["--domain", "example.org", "--address", "127.0.0.1:443"])
            .args(["--operator", "Example Org", "--jurisdiction", "NL"])
            .args(["--infrastructure", "our own rack"])
            .output()
            .unwrap()
    };
    std::fs::write(&channel, rtk_codec::to_vec(&bad).unwrap()).unwrap();
    assert!(!init().status.success());
    assert!(!server.exists());
    std::fs::write(&channel, rtk_codec::to_vec(&config).unwrap()).unwrap();
    let initialized = init();
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let layout = rtkd_core::server::Layout::new(&server).unwrap();
    let selected = layout.read_connection().unwrap().kt.witnesses;
    assert_eq!(selected.k, config.trust.witnesses.k);
    assert_eq!(selected.witnesses, config.trust.witnesses.witnesses);
    selected.validate_pins().unwrap();
}

#[test]
fn only_a_reviewed_key_can_be_a_pool_verifier() {
    let directory = tempfile::tempdir().unwrap();
    let (program, channel, config) = packaged(directory.path());
    pool_verifier(&program, &channel, config);
}

/// §25 A2: a witness operator and two release signers, each with a state directory of their own,
/// make the evidence for the first public channel with the commands alone.
#[test]
fn the_commands_review_the_witnesses_and_sign_the_first_list() {
    use serde_json::json;
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let room = tempfile::tempdir().unwrap();
    let path = |name: &str| room.path().join(name).to_str().unwrap().to_owned();
    let run = |arguments: &[&str]| {
        let output = std::process::Command::new(&binary)
            .args(arguments)
            .output()
            .unwrap();
        output
            .status
            .success()
            .then_some(output.stdout)
            .ok_or(String::from_utf8_lossy(&output.stderr).into_owned())
    };
    let save = |name: &str, bytes: Vec<u8>| {
        std::fs::write(path(name), bytes).unwrap();
        path(name)
    };
    let signers = [path("s1"), path("s2")];
    let mut trust = support::trust();
    trust.signers = ReleaseSignerSet::new(
        signers
            .iter()
            .map(|state| {
                let printed = run(&["release", "signer-key", "--state-dir", state]).unwrap();
                serde_json::from_slice(&printed).unwrap()
            })
            .collect(),
        2,
    )
    .unwrap();
    trust.log_key = TransparencySigningKey::from_seed(ORIGIN, NoteRole::Log, &[9; 32])
        .unwrap()
        .public_key();
    trust.witnesses.witnesses.push(support::witness(4));

    // Two releases of a private line, 30 days apart.
    let now = rtk_env::SystemClock.now();
    let mut log = RecordLog::open(ORIGIN.into(), MemoryStore::new()).unwrap();
    let mut release = |version: u64, days_ago: u64, seen: Option<LogHead>| {
        let update = support::package(&mut log, version, b"private build", None).update;
        let checkpoint = witnessed(
            &log,
            now.checked_sub(DurationMs::from_days(days_ago)).unwrap(),
        );
        let record = ReleaseRecord {
            update: ReleaseUpdate {
                checkpoint: checkpoint.clone(),
                ..update
            },
            rotations: vec![],
            trust_changes: vec![],
            consistency: seen
                .map(|head| (head.size, log.consistency(&head).unwrap()))
                .into_iter()
                .collect(),
        };
        (record, checkpoint.head().clone())
    };
    let (first, head) = release(1, 30, None);
    let (recent, _) = release(2, 29, Some(head.clone()));
    let (latest, _) = release(3, 0, Some(head));
    let first = save("first.rce", rtk_codec::to_vec(&first).unwrap());
    let recent = save("recent.rce", rtk_codec::to_vec(&recent).unwrap());
    let latest = save("latest.rce", rtk_codec::to_vec(&latest).unwrap());
    let mut configuration = ReleaseConfiguration {
        trust,
        genesis: None,
        installer_artifact: None,
        endpoint: "https://release.example/package".into(),
        ca: vec![],
        addresses: vec![],
    };
    let channel = save("private.rce", rtk_codec::to_vec(&configuration).unwrap());

    let mut reviews = Vec::new();
    for witness in configuration.trust.witnesses.witnesses.clone() {
        let state = path(&witness.name);
        std::fs::create_dir_all(format!("{state}/witness")).unwrap();
        std::fs::write(
            format!("{state}/witness/configuration.rce"),
            rtk_codec::to_vec(&rtkd_core::roles::WitnessConfiguration {
                record: witness.clone(),
                initial_log: rtkd_core::roles::WitnessLogRegistration {
                    origin: ORIGIN.into(),
                    key: configuration.trust.log_key.clone(),
                },
                listen: "127.0.0.1:1".parse().unwrap(),
                certificates: vec![],
            })
            .unwrap(),
        )
        .unwrap();
        let statement = |roles: &[&str]| {
            let text = json!({
                "operator": witness.declared_operator, "jurisdiction": "test jurisdiction",
                "independence": witness.independence, "client_ip_retention": "none",
                "session_log_retention": "none", "audit_log_retention": "none",
                "delivery_record_retention": "none", "link_webhook_log_retention": "none",
                "join_request_retention": "none", "call_metadata_retention": "none",
                "roles": roles, "at_rest_encryption": "volume", "backup_retention_ms": 0,
                "legal_demand_policy": "published", "transparency_report_cadence": "annual",
                "gateway_configs": []
            });
            let file = save("statement.json", serde_json::to_vec(&text).unwrap());
            run(&[
                "witness-statement",
                "--state-dir",
                &state,
                "--statement",
                &file,
            ])
        };
        assert!(statement(&["gateway"]).is_err(), "it is about a witness");
        let record = save("witness.json", serde_json::to_vec(&witness).unwrap());
        let review = |statement: &str, first: &str| {
            run(&[
                "release",
                "review-witness",
                "--channel",
                &channel,
                "--witness",
                &record,
                "--statement",
                statement,
                "--identity-review",
                "records/identity",
                "--state-review",
                "records/state",
                "--first",
                first,
                "--latest",
                &latest,
            ])
        };
        let signer_too = statement(&["kt-witness", "release-signer"]).unwrap();
        let signer_too = save("signed.json", signer_too);
        assert!(review(&signer_too, &first).is_err());
        let signed = save("signed.json", statement(&["kt-witness"]).unwrap());
        assert!(review(&signed, &recent).is_err(), "29 days are too few");
        let mut file = save(
            &format!("{}.review", witness.name),
            review(&signed, &first).unwrap(),
        );
        for signer in &signers {
            let review = run(&[
                "release",
                "sign-review",
                "--state-dir",
                signer,
                "--channel",
                &channel,
                "--review",
                &file,
            ])
            .unwrap();
            file = save(&format!("{}.review", witness.name), review);
        }
        reviews.push(file);
    }

    let mut arguments = vec!["release", "genesis"];
    for review in &reviews {
        arguments.extend(["--review", review]);
    }
    let mut genesis = save("genesis.json", run(&arguments).unwrap());
    let mut show = |genesis: &str| {
        let genesis = std::fs::read(genesis).unwrap();
        configuration.genesis = Some(serde_json::from_slice(&genesis).unwrap());
        let file = save("public.rce", rtk_codec::to_vec(&configuration).unwrap());
        run(&["release", "show", "--channel", &file])
    };
    for signer in &signers {
        assert!(show(&genesis).is_err(), "a signature is missing");
        let signed = run(&[
            "release",
            "sign-genesis",
            "--state-dir",
            signer,
            "--genesis",
            &genesis,
        ])
        .unwrap();
        genesis = save("genesis.json", signed);
    }
    show(&genesis).unwrap();
}

/// §25 A2: a witness is removed on proven equivocation. The signers prove it from two releases.
#[test]
fn two_releases_of_one_size_prove_which_witness_signed_both() {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    let room = tempfile::tempdir().unwrap();
    let now = rtk_env::SystemClock.now();
    let save = |name: &str, bytes: Vec<u8>| {
        let file = room.path().join(name);
        std::fs::write(&file, bytes).unwrap();
        file
    };
    // Each log holds one release, and a different one.
    let release = |name: &str, build: &[u8], witnesses: &[u8]| {
        let mut log = RecordLog::open(ORIGIN.into(), MemoryStore::new()).unwrap();
        let update = support::package(&mut log, 1, build, None).update;
        let record = ReleaseRecord {
            update: ReleaseUpdate {
                checkpoint: signed_head(&log, now, witnesses),
                ..update
            },
            rotations: vec![],
            trust_changes: vec![],
            consistency: Default::default(),
        };
        save(name, rtk_codec::to_vec(&record).unwrap())
    };
    let shown = release("shown.rce", b"the build everybody reviewed", &[1, 2]);
    let hidden = release("hidden.rce", b"the build one person got", &[1, 4]);
    let proven = |seed: u8, second: &std::path::Path| {
        let witness = save(
            "witness.json",
            serde_json::to_vec(&support::witness(seed)).unwrap(),
        );
        std::process::Command::new(&binary)
            .args(["release", "prove-equivocation", "--witness"])
            .arg(witness)
            .arg("--first")
            .arg(&shown)
            .arg("--second")
            .arg(second)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(proven(1, &hidden), "it co-signed both");
    assert!(!proven(2, &hidden), "it co-signed one of them");
    assert!(!proven(1, &shown), "one head contradicts nothing");
}
