//! PRD §5/A4 test inputs: actual operator/list/registration signatures and independently
//! constructed one-leaf RFC 6962 roots with prepublication and fresh witness signatures.
#![allow(dead_code)]
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_kt::*;
use rtk_proto::Signed;
use rtk_sdk::public_fetch::{PublicFetchConfig, PublicFetchProof, RelayPreference};
use rtk_types::{DurationMs, Timestamp};
use std::path::Path;

pub fn signer(seed: u8, class: KeyClass) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), class)
}
pub fn independence(name: &str) -> IndependenceStatement {
    IndependenceStatement {
        controlling_entity: name.into(),
        administrators: vec![format!("{name}-admin")],
        hosting_account: format!("{name}-host"),
        state_backend: format!("{name}-state"),
        infrastructure: vec![format!("{name}-infra")],
    }
}
fn witness(seed: u8) -> (WitnessRecord, TransparencySigningKey) {
    let name = format!("fetch-witness-{seed}");
    let key = TransparencySigningKey::from_seed(&name, NoteRole::Witness, &[seed; 32]).unwrap();
    let declaration = signer(seed, KeyClass::Witness);
    let record = WitnessRecord {
        name: name.clone(),
        public_key: key.public_key(),
        declared_operator: name.clone(),
        declared_infrastructure: format!("{name}-infra"),
        cosigning_endpoint: format!("https://w{seed}.test/"),
        independence: independence(&name),
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    (record, key)
}
fn checkpoint(statement: &SignedOperatorStatement, at: Timestamp) -> CheckpointNote {
    // RFC 6962: a one-leaf root is SHA-256(0x00 || leaf); its inclusion proof is empty.
    let mut leaf = vec![0];
    leaf.extend_from_slice(&statement.statement.digest().unwrap());
    let log =
        TransparencySigningKey::from_seed("public-fetch-log", NoteRole::Log, &[100; 32]).unwrap();
    let mut note = CheckpointNote::sign(
        LogHead {
            origin: "public-fetch/log".into(),
            size: 1,
            root: rtk_crypto::sha256(&leaf),
        },
        &log,
    )
    .unwrap();
    for seed in [1, 2] {
        let (_, key) = witness(seed);
        note = note
            .with_signature(
                Cosignature::sign(&key, &note, at)
                    .unwrap()
                    .to_note_signature(&key.public_key()),
            )
            .unwrap();
    }
    note
}
pub fn operator(
    broker_id: [u8; 32],
    gateway: &str,
    encoded: &[u8],
    now: Timestamp,
) -> SignedOperatorStatement {
    let statement = OperatorStatement {
        operator: "target".into(),
        jurisdiction: "US".into(),
        independence: independence("target"),
        client_ip_retention: "none".into(),
        session_log_retention: "none".into(),
        audit_log_retention: "none".into(),
        delivery_record_retention: "none".into(),
        link_webhook_log_retention: "none".into(),
        join_request_retention: "none".into(),
        call_metadata_retention: "none".into(),
        roles: [OperatorRole::Gateway].into_iter().collect(),
        encryption_layer: None,
        at_rest_encryption: "test volume".into(),
        backup_retention_ms: None,
        legal_demand_policy: "published".into(),
        transparency_report_cadence: "yearly".into(),
        gateway_configs: vec![GatewayKeyConfig {
            broker: broker_id,
            utc_day: now.as_millis() / 86_400_000,
            gateway: gateway.into(),
            key_config_digest: rtk_crypto::sha256(encoded),
            revoked: false,
        }],
    };
    sign_operator_statement(statement, &signer(70, KeyClass::Broker)).unwrap()
}
pub fn proof(
    operator: SignedOperatorStatement,
    encoded: &[u8],
    relay: &str,
    now: Timestamp,
) -> PublicFetchProof {
    let published = Timestamp::from_millis(now.as_millis() / 86_400_000 * 86_400_000 - 1);
    let publication = checkpoint(&operator, published);
    let current = checkpoint(&operator, now);
    let relay_key = signer(90, KeyClass::Broker);
    let relays = vec![RelayRecord {
        id: "independent-relay".into(),
        endpoint: relay.into(),
        operator: Some("relay operator".into()),
        infrastructure: Some("relay infrastructure".into()),
        registration_key: relay_key.verifying_key(),
    }];
    let signatures = [80, 81]
        .into_iter()
        .map(|seed| sign_relay_list(&signer(seed, KeyClass::ReleaseSigner), &relays).unwrap())
        .collect();
    let registration = Signed::sign(
        RelayRegistration {
            broker: operator.statement.gateway_configs[0].broker,
            relay_endpoint: relay.into(),
            gateway: operator.statement.gateway_configs[0].gateway.clone(),
        },
        &relay_key,
    )
    .unwrap();
    PublicFetchProof {
        operator,
        publication,
        log_index: 0,
        inclusion: Vec::new(),
        current,
        consistency: Vec::new(),
        gateway_key_config: encoded.to_vec(),
        release_relays: relays,
        release_signatures: signatures,
        org_relays: Vec::new(),
        org_signature: None,
        registrations: vec![registration],
    }
}
pub fn install(
    state: &Path,
    broker: &str,
    operator_key: rtk_crypto::VerifyingKey,
    proof: &PublicFetchProof,
    root_pem: &str,
) -> PublicFetchConfig {
    let (a, _) = witness(1);
    let (b, _) = witness(2);
    let config = PublicFetchConfig {
        broker: broker.into(),
        broker_id: rtk_proto::BrokerId::from_bytes(
            proof.operator.statement.gateway_configs[0].broker,
        ),
        operator_key,
        release_origin: "public-fetch/log".into(),
        release_log_key: TransparencySigningKey::from_seed(
            "public-fetch-log",
            NoteRole::Log,
            &[100; 32],
        )
        .unwrap()
        .public_key(),
        witnesses: WitnessPolicy::new(2, vec![a, b], independence("target")).unwrap(),
        relay_signers: ReleaseSignerSet::new(
            [80, 81]
                .into_iter()
                .map(|seed| signer(seed, KeyClass::ReleaseSigner).verifying_key())
                .collect(),
            2,
        )
        .unwrap(),
        org_relay_key: None,
        proof_file: "public-fetch-proof.rce".into(),
        preference: RelayPreference::Automatic,
        relay_ca: Some("public-fetch-ca.pem".into()),
        relay_internal_addresses: vec!["127.0.0.1".parse().unwrap()],
    };
    std::fs::write(
        state.join("public-fetch.rce"),
        rtk_codec::to_vec(&config).unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.join("public-fetch-proof.rce"),
        rtk_codec::to_vec(proof).unwrap(),
    )
    .unwrap();
    std::fs::write(state.join("public-fetch-ca.pem"), root_pem).unwrap();
    config
}
pub fn refresh(state: &Path, proof: &PublicFetchProof) {
    std::fs::write(
        state.join("public-fetch-proof.rce"),
        rtk_codec::to_vec(proof).unwrap(),
    )
    .unwrap();
}
pub fn fresh_again(old: &PublicFetchProof, encoded: &[u8], now: Timestamp) -> PublicFetchProof {
    proof(
        old.operator.clone(),
        encoded,
        &old.release_relays[0].endpoint,
        now.saturating_add(DurationMs::from_millis(1)),
    )
}
