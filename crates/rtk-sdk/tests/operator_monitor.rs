//! Logged operator changes persist and can only lower labels (PRD §3.8; spec 01 §3.8).
mod common;
use common::{Member, system_pki};
use rtk_kt::{Cosignature, MemoryStore, OperatorRole, RecordLog};
use rtk_proto::PrincipalKind;
use rtk_sdk::{OperatorObservation, SpaceKind};

fn witnessed(
    log: &RecordLog<MemoryStore>,
    key: &rtk_kt::TransparencySigningKey,
    now: rtk_types::Timestamp,
) -> rtk_kt::CheckpointNote {
    let mut checkpoint = log.checkpoint(key).unwrap();
    for seed in [1, 2] {
        let key = common::release::witness_key(seed);
        checkpoint = checkpoint
            .with_signature(
                Cosignature::sign(&key, &checkpoint, now)
                    .unwrap()
                    .to_note_signature(&key.public_key()),
            )
            .unwrap();
    }
    checkpoint
}

fn observe(
    log: &mut RecordLog<MemoryStore>,
    statement: rtk_kt::SignedOperatorStatement,
    previous: Option<&rtk_kt::LogHead>,
    now: rtk_types::Timestamp,
) -> OperatorObservation {
    let pinned = common::release::trust();
    let index = log
        .append(statement.statement.digest().unwrap().to_vec())
        .unwrap();
    let checkpoint = witnessed(log, &common::release::log_key(), now);
    OperatorObservation {
        statement,
        inclusion: rtk_broker::OperatorInclusion {
            origin: pinned.origin.clone(),
            checkpoint,
            log_index: index,
            inclusion_proof: log.inclusion(index).unwrap(),
        },
        earlier: Vec::new(),
        consistency: previous.map_or_else(Vec::new, |old| log.consistency(old).unwrap()),
        trust: rtk_kt::ReleaseTrust {
            signers: pinned.signers,
            witnesses: pinned.witnesses,
            origin: pinned.origin,
            log_key: pinned.log_key,
            max_staleness: pinned.max_staleness,
        },
        reference: "https://broker.example/v1/operator-statement".into(),
    }
}

#[tokio::test]
async fn operator_changes_need_exact_logged_statements_and_cannot_erase_adverse_declarations() {
    let pki = system_pki();
    let mut alice = Member::enroll(&pki, 19031, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let mut log = RecordLog::open(common::release::trust().origin, MemoryStore::new()).unwrap();
    let mut statement = rtk_kt::OperatorStatement {
        operator: "test operator".into(),
        jurisdiction: "test jurisdiction".into(),
        independence: common::release::trust().witnesses.host_operator,
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "one year".into(),
        delivery_record_retention: "one week".into(),
        link_webhook_log_retention: "none".into(),
        join_request_retention: "none".into(),
        call_metadata_retention: "none".into(),
        roles: [OperatorRole::Custodian].into(),
        encryption_layer: None,
        at_rest_encryption: "volume encryption".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published policy".into(),
        transparency_report_cadence: "quarterly".into(),
        gateway_configs: vec![],
    };
    let first = observe(
        &mut log,
        rtk_kt::sign_operator_statement(statement.clone(), &pki.broker).unwrap(),
        None,
        pki.now(),
    );
    let original_digest = first.statement.statement.digest().unwrap();
    let first_head = first.inclusion.checkpoint.head().clone();
    let mut missing_inclusion = first.clone();
    missing_inclusion.statement.statement.jurisdiction = "changed without inclusion".into();
    missing_inclusion.statement =
        rtk_kt::sign_operator_statement(missing_inclusion.statement.statement, &pki.broker)
            .unwrap();
    assert!(
        alice
            .endpoint
            .monitor_operator(missing_inclusion)
            .await
            .is_err()
    );
    assert!(
        alice
            .endpoint
            .transparency_status()
            .await
            .unwrap()
            .operator_changes
            .is_empty()
    );
    let original = first.statement.clone();
    alice.endpoint.monitor_operator(first).await.unwrap();
    let facts = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .operator_statements
        .join(" ");
    assert!(facts.contains(r#"encryption layer unknown, method "volume encryption""#));
    assert!(facts.contains("backup retention after deletion: unknown"));
    assert!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .label_text
            .contains("operator statement: host operates Custodian")
    );
    alice.reopen(&pki).await;
    let first_status = alice.endpoint.transparency_status().await.unwrap();
    assert_eq!(first_status.operator_changes.len(), 1);
    statement.roles.clear();
    statement.jurisdiction = "new logged jurisdiction".into();
    let changed = observe(
        &mut log,
        rtk_kt::sign_operator_statement(statement, &pki.broker).unwrap(),
        Some(&first_head),
        pki.now(),
    );
    alice
        .endpoint
        .monitor_operator(changed.clone())
        .await
        .unwrap();
    assert_eq!(
        alice
            .endpoint
            .transparency_status()
            .await
            .unwrap()
            .operator_changes
            .len(),
        2
    );
    assert!(
        alice
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .label_text
            .contains("operator statement: host operates Custodian"),
        "removing a declaration cannot remove the retained adverse label input"
    );

    let dated = pki
        .now()
        .checked_sub(rtk_types::DurationMs::from_secs(30))
        .unwrap();
    let mut returned = observe(
        &mut log,
        original,
        Some(changed.inclusion.checkpoint.head()),
        dated,
    );
    alice
        .endpoint
        .monitor_operator(returned.clone())
        .await
        .unwrap();
    returned.consistency.clear();
    returned.inclusion.checkpoint = witnessed(&log, &common::release::log_key(), pki.now());
    alice
        .endpoint
        .monitor_operator(returned.clone())
        .await
        .unwrap();
    let before = alice.endpoint.transparency_status().await.unwrap();
    assert_eq!(before.operator_changes.len(), 3);
    // A new proof of the old leaf under the new head is not a return to those terms.
    let mut replay = returned;
    replay.statement = changed.statement.clone();
    replay.inclusion.log_index = 1;
    replay.inclusion.inclusion_proof = log.inclusion(1).unwrap();
    replay.consistency.clear();
    assert!(alice.endpoint.monitor_operator(replay).await.is_err());

    alice.endpoint.monitoring_unavailable().await.unwrap();
    alice.reopen(&pki).await;
    let after = alice.endpoint.transparency_status().await.unwrap();
    assert_eq!(after.operator_changes, before.operator_changes);
    let events = serde_json::to_value(after.operator_changes).unwrap();
    for (i, event) in events.as_array().unwrap().iter().enumerate() {
        assert_eq!(event["log_index"], i);
    }
    assert_eq!(events[0]["digest"], serde_json::json!(original_digest));
    assert_eq!(events[2]["digest"], events[0]["digest"]);
    assert_eq!(
        events[1]["statement"]["jurisdiction"],
        "new logged jurisdiction"
    );
    assert_eq!(events[2]["statement"]["jurisdiction"], "test jurisdiction");
    assert_eq!(events[2]["witnessed_by"], dated.as_millis() / 1000 * 1000);
    assert!(events[2]["observed_at"].as_u64().unwrap() > dated.as_millis());
    let label = alice.endpoint.space_info(space).await.unwrap().label_text;
    assert_eq!(
        label
            .matches("https://broker.example/v1/operator-statement")
            .count(),
        1
    );
    let facts = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .operator_statements;
    let changes: Vec<_> = facts
        .iter()
        .filter(|line| line.contains("Verified operator statement"))
        .collect();
    assert_eq!(changes.len(), 3);
    assert!(changes[1].contains("new logged jurisdiction"));
    assert!(changes[2].contains("test jurisdiction"));
    assert!(changes[2].contains(&(dated.as_millis() / 1000 * 1000).to_string()));

    // The monitor still has the installer's original pin when the updater changes logs.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("release.db");
    let previous = changed.trust.clone();
    let mut channel = rtk_kt::ReleaseChannel::open(&path, previous.clone()).unwrap();
    let mut next = previous.clone();
    next.origin = "release.test/replacement".into();
    let key =
        rtk_kt::TransparencySigningKey::from_seed(&next.origin, rtk_kt::NoteRole::Log, &[105; 32])
            .unwrap();
    next.log_key = key.public_key();
    let mut replacement = RecordLog::open(next.origin.clone(), MemoryStore::new()).unwrap();
    replacement
        .append(rtk_kt::TrustChange::leaf(&previous, &next).unwrap())
        .unwrap();
    let change = rtk_kt::TrustChange {
        reviews: vec![],
        signatures: [80, 81]
            .into_iter()
            .map(|seed| {
                rtk_kt::sign_trust_change(
                    &common::release::signer(seed, rtk_crypto::KeyClass::ReleaseSigner),
                    &previous,
                    &next,
                )
                .unwrap()
            })
            .collect(),
        previous,
        next,
        log_index: 0,
        inclusion_proof: replacement.inclusion(0).unwrap(),
        checkpoint: witnessed(&replacement, &key, pki.now()),
    };
    let mut migrated = changed.clone();
    let mut updated = changed.statement.statement.clone();
    updated.jurisdiction = "after replacement".into();
    migrated.statement = rtk_kt::sign_operator_statement(updated, &pki.broker).unwrap();
    let digest = migrated.statement.statement.digest().unwrap();
    let index = replacement.append(digest.to_vec()).unwrap();
    migrated.inclusion = rtk_broker::OperatorInclusion {
        origin: change.next.origin.clone(),
        checkpoint: witnessed(&replacement, &key, pki.now()),
        log_index: index,
        inclusion_proof: replacement.inclusion(index).unwrap(),
    };
    migrated.consistency.clear();
    assert!(
        alice
            .endpoint
            .monitor_operator_with_channel(
                migrated.clone(),
                Some(rtk_kt::channel::MonitorChannel::Database(path.clone()))
            )
            .await
            .is_err()
    );
    assert!(channel.change_trust(&change, pki.now()).unwrap());
    alice
        .endpoint
        .monitor_operator_with_channel(
            migrated,
            Some(rtk_kt::channel::MonitorChannel::Database(path.clone())),
        )
        .await
        .unwrap();
    let installed = rtk_codec::to_vec(&channel.history().unwrap()).unwrap();
    let system = rtk_kt::channel::MonitorChannel::System(std::sync::Arc::new(
        rtk_codec::from_slice(&installed).unwrap(),
    ));
    assert_eq!(
        system
            .resolve(&change.previous, Some(&change.previous))
            .unwrap(),
        change.next
    );
    alice.reopen(&pki).await;
    assert!(
        alice
            .endpoint
            .monitor_operator_with_channel(
                changed,
                Some(rtk_kt::channel::MonitorChannel::Database(path))
            )
            .await
            .is_err()
    );
    let changes = alice
        .endpoint
        .transparency_status()
        .await
        .unwrap()
        .operator_changes;
    assert_eq!(changes.len(), 4);
    assert_eq!(
        serde_json::to_value(changes).unwrap()[3]["digest"],
        serde_json::json!(digest)
    );
}

fn terms(roles: &[OperatorRole]) -> rtk_kt::OperatorStatement {
    rtk_kt::OperatorStatement {
        operator: "test operator".into(),
        jurisdiction: "test jurisdiction".into(),
        independence: common::release::trust().witnesses.host_operator,
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "one year".into(),
        delivery_record_retention: "one week".into(),
        link_webhook_log_retention: "none".into(),
        join_request_retention: "none".into(),
        call_metadata_retention: "none".into(),
        roles: roles.iter().copied().collect(),
        encryption_layer: None,
        at_rest_encryption: "volume encryption".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published policy".into(),
        transparency_report_cadence: "quarterly".into(),
        gateway_configs: vec![],
    }
}

/// PRD §3.8: every change is an event that members see. A server that says A, then B while this
/// device is away, and then A again has said B, and what it does not show of that time is named.
#[tokio::test]
async fn terms_that_came_and_went_while_a_device_was_away_are_shown() {
    let pki = system_pki();
    let alice = Member::enroll(&pki, 19041, PrincipalKind::Human).await;
    let space = alice
        .endpoint
        .create_space(
            pki.template(rtk_policy::SpaceTemplate::Solo),
            SpaceKind::Solo,
        )
        .await
        .unwrap();
    let mut log = RecordLog::open(common::release::trust().origin, MemoryStore::new()).unwrap();
    let sign = |roles: &[OperatorRole]| {
        rtk_kt::sign_operator_statement(terms(roles), &pki.broker).unwrap()
    };
    let (harmless, adverse) = (sign(&[]), sign(&[OperatorRole::Custodian]));
    let first = observe(&mut log, harmless.clone(), None, pki.now());
    let head = first.inclusion.checkpoint.head().clone();
    alice.endpoint.monitor_operator(first).await.unwrap();
    let label = async || alice.endpoint.space_info(space).await.unwrap().label_text;
    assert!(!label().await.contains("host operates Custodian"));

    let between = adverse.statement.digest().unwrap().to_vec();
    assert_eq!(log.append(between.clone()).unwrap(), 1);
    assert_eq!(log.append(b"somebody else's entry".to_vec()).unwrap(), 2);
    let mut back = observe(&mut log, harmless, Some(&head), pki.now());
    let entry = rtk_broker::OperatorEntry {
        log_index: 1,
        leaf: between,
        inclusion_proof: log.inclusion(1).unwrap(),
        statement: Some(adverse),
    };
    // It cannot be passed off for another entry.
    let mut moved = entry.clone();
    moved.log_index = 2;
    back.earlier = vec![moved];
    assert!(alice.endpoint.monitor_operator(back.clone()).await.is_err());

    back.earlier = vec![entry];
    alice.endpoint.monitor_operator(back).await.unwrap();
    let status = alice.endpoint.transparency_status().await.unwrap();
    let seen = status
        .operator_changes
        .iter()
        .map(|change| (change.log_index, change.statement.roles.len()))
        .collect::<Vec<_>>();
    assert_eq!(seen, [(0, 0), (1, 1), (3, 0)]);
    let gaps = status
        .operator_gaps
        .iter()
        .map(|gap| (gap.from, gap.to))
        .collect::<Vec<_>>();
    assert_eq!(gaps, [(2, 2)], "what nobody explained is named");
    assert!(
        label().await.contains("host operates Custodian"),
        "the adverse terms lower the label although they are gone"
    );
}
