//! Logged operator changes persist and can only lower labels (PRD §3.8; spec 01 §3.8).
mod common;
use common::{Member, system_pki};
use rtk_kt::{Cosignature, MemoryStore, OperatorRole, RecordLog};
use rtk_proto::PrincipalKind;
use rtk_sdk::{OperatorObservation, SpaceKind};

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
    let mut checkpoint = log.checkpoint(&common::release::log_key()).unwrap();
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
    OperatorObservation {
        statement,
        inclusion: rtk_broker::OperatorInclusion {
            origin: pinned.origin.clone(),
            checkpoint,
            log_index: index,
            inclusion_proof: log.inclusion(index).unwrap(),
        },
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
    alice.endpoint.monitor_operator(first).await.unwrap();
    let facts = alice
        .endpoint
        .space_inventories(space)
        .await
        .unwrap()
        .operator_statements
        .join(" ");
    assert!(facts.contains("encryption at rest: volume encryption"));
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
    assert_eq!(
        alice
            .endpoint
            .transparency_status()
            .await
            .unwrap()
            .operator_changes,
        vec![original_digest]
    );
    statement.roles.clear();
    statement.jurisdiction = "new logged jurisdiction".into();
    let changed = observe(
        &mut log,
        rtk_kt::sign_operator_statement(statement, &pki.broker).unwrap(),
        Some(&first_head),
        pki.now(),
    );
    alice.endpoint.monitor_operator(changed).await.unwrap();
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
}
