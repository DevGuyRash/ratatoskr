//! Signed public witness review for release-channel tests (§25 A2).
use rtk_crypto::SigningKey;
use rtk_kt::*;

pub fn reviewed(
    witness: WitnessRecord,
    history: &[CheckpointNote; 2],
    operator: SigningKey,
    signers: impl IntoIterator<Item = SigningKey>,
) -> CuratedPoolMember {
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
        encryption_layer: None,
        at_rest_encryption: "volume".into(),
        backup_retention_ms: Some(0),
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "annual".into(),
        gateway_configs: vec![],
    };
    let mut member = CuratedPoolMember {
        verifier_key: None,
        witness,
        operator_statement: sign_operator_statement(statement, &operator).unwrap(),
        operator_key: operator.verifying_key(),
        identity_review_record: "identity reviewed".into(),
        durable_state_review_record: "rollback protection reviewed".into(),
        release_history: history.clone(),
        consistency_proof: vec![],
        signatures: vec![],
    };
    member.signatures = signers
        .into_iter()
        .map(|key| sign_pool_curation(&key, &member).unwrap())
        .collect();
    member
}
