//! First public package and operator curation through the offline installer (§7.8, §25 A2).
#[path = "support/release.rs"]
mod support;

use rtk_crypto::KeyClass;
use rtk_env::Clock;
use rtk_kt::*;
use rtk_types::{DurationMs, Timestamp};
use rtkd_core::release::{Genesis, ReleaseConfiguration, ReleaseRecord};
use support::{ORIGIN, key};

fn witnessed(log: &RecordLog<MemoryStore>, at: Timestamp) -> CheckpointNote {
    let signer = TransparencySigningKey::from_seed(ORIGIN, NoteRole::Log, &[9; 32]).unwrap();
    let mut note = log.checkpoint(&signer).unwrap();
    for seed in [1, 2, 4] {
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
            _ => 14,
        },
        KeyClass::Broker,
    );
    let statement = OperatorStatement {
        operator: witness.declared_operator.clone(),
        jurisdiction: "test jurisdiction".into(),
        independence: witness.independence.clone(),
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "none".into(),
        delivery_record_retention: "none".into(),
        link_webhook_log_retention: "none".into(),
        join_request_retention: "none".into(),
        call_metadata_retention: "none".into(),
        roles: [OperatorRole::KtWitness].into(),
        at_rest_encryption: "volume".into(),
        backup_retention_ms: Some(0),
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "annual".into(),
        gateway_configs: vec![],
    };
    let mut member = CuratedPoolMember {
        witness,
        operator_statement: sign_operator_statement(statement, &operator).unwrap(),
        operator_key: operator.verifying_key(),
        identity_review_record: "identity reviewed".into(),
        durable_state_review_record: "rollback protection reviewed".into(),
        release_history: history.clone(),
        consistency_proof: vec![],
        signatures: vec![],
    };
    member.signatures = [7, 8]
        .into_iter()
        .map(|seed| sign_pool_curation(&key(seed, KeyClass::ReleaseSigner), &member).unwrap())
        .collect();
    member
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
        .map(|w| reviewed(w, &history))
        .collect();
    let config = ReleaseConfiguration {
        trust,
        genesis: Some(Genesis { list, members }),
        installer_artifact: Some(ReleaseArtifact {
            version: 2,
            digest: [0; 32],
        }),
        endpoint: "https://release.example/package".into(),
        ca: vec![],
        addresses: vec![],
    };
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
}
