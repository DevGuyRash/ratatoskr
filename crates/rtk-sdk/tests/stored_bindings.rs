//! Public stored-history boundary tests for PRD §4.11, §12.9 and F1. Layouts are spelled
//! independently, signed with real keys, written through EndpointStore and read through SDK.

mod common;

use common::{Member, system_pki};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{
    BindingEvidence, BindingRevocation, BindingRevocationProof, ExternalRoleBinding,
    IdentityAttestation, JournalPoint,
};
use rtk_proto::{
    BindingRole, ControllerSet, ControllerSignature, ControllerStatement, ControllerStatementBody,
    KeyMaterial, PrincipalKind, RoleBinding, SignedControllerStatement, Statement,
};
use rtk_types::{PrincipalId, Timestamp};
use serde::Serialize;

#[derive(Clone, Serialize)]
struct StoredBinding {
    authorization: SignedControllerStatement,
    evidence: BindingEvidence,
    set: ControllerSet,
    installed_at: Timestamp,
    kt_head_at: Timestamp,
    renewals: Vec<StoredRenewal>,
    revocations: Vec<StoredRevocation>,
    authorized: Option<JournalPoint>,
}
#[derive(Clone, Serialize)]
struct StoredRenewal {
    authorization: SignedControllerStatement,
    evidence: BindingEvidence,
    set: ControllerSet,
    at: Timestamp,
    kt_head_at: Timestamp,
    authorized: Option<JournalPoint>,
}
#[derive(Clone, Serialize)]
struct StoredRevocation {
    proof: BindingRevocationProof,
    statement: BindingRevocation,
    at: Timestamp,
    position: Option<u64>,
}
fn point(hours: u64, position: u64) -> JournalPoint {
    JournalPoint {
        at: Timestamp::from_millis(1_000_000 + hours * 3_600_000),
        position,
    }
}
fn key(seed: u64) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed), KeyClass::Controller)
}
fn material(key: &SigningKey) -> KeyMaterial {
    KeyMaterial::ExternalEd25519(key.verifying_key())
}
fn set(natives: &[&SigningKey], external: &[&SigningKey]) -> ControllerSet {
    ControllerSet::new(
        1,
        natives
            .iter()
            .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
            .chain(external.iter().map(|key| material(key)))
            .collect(),
        1,
        2,
    )
    .unwrap()
}
#[allow(clippy::too_many_arguments)]
fn record(
    principal: PrincipalId,
    external: &SigningKey,
    set: &ControllerSet,
    natives: &[&SigningKey],
    bound: &[&SigningKey],
    attester: &SigningKey,
    at: JournalPoint,
    hours: u64,
) -> StoredBinding {
    let start = point(0, 0).at;
    let expiry = point(hours, 0).at;
    let statement = ControllerStatement {
        principal,
        signed_at: start,
        body: ControllerStatementBody::RoleBinding(RoleBinding {
            role: BindingRole::Controller,
            key: material(external),
            validity_start: start,
            expiry,
            status_sources: vec![],
        }),
    };
    let mut authorization =
        SignedControllerStatement::sign_ed25519(statement.clone(), natives).unwrap();
    for key in bound {
        authorization.signatures.push((
            material(key).id().unwrap(),
            ControllerSignature::Ed25519(
                key.sign(statement.statement_class(), &statement).unwrap(),
            ),
        ));
    }
    let evidence = IdentityAttestation::sign_ed25519(
        principal,
        material(external),
        start,
        expiry,
        attester,
        external,
        None,
    )
    .unwrap()
    .evidence(None, None);
    StoredBinding {
        authorization,
        evidence,
        set: set.clone(),
        installed_at: at.at,
        kt_head_at: at.at,
        renewals: vec![],
        revocations: vec![],
        authorized: Some(at),
    }
}
fn renewal(record: StoredBinding) -> StoredRenewal {
    StoredRenewal {
        authorization: record.authorization,
        evidence: record.evidence,
        set: record.set,
        at: record.installed_at,
        kt_head_at: record.kt_head_at,
        authorized: record.authorized,
    }
}
fn revoke(record: &mut StoredBinding, since: Option<Timestamp>, at: JournalPoint) {
    let ControllerStatementBody::RoleBinding(value) = &record.authorization.statement.body else {
        unreachable!()
    };
    let attestation = IdentityAttestation::from_signatures(
        record.authorization.statement.principal,
        value.key.clone(),
        value.validity_start,
        value.expiry,
        record.evidence.controller_signature.clone(),
        record.evidence.external_signature.clone(),
        None,
    )
    .unwrap();
    let KeyMaterial::ExternalEd25519(key) = value.key else {
        unreachable!()
    };
    let binding = ExternalRoleBinding::new_verified_ed25519(
        record.authorization.statement.principal,
        value.role,
        attestation,
        &record.set,
        &[],
        &record.authorization,
        &key,
        record.installed_at,
        record.authorized,
        record.kt_head_at,
        rtk_types::defaults::KT_MAX_STALENESS,
        None,
        None,
    )
    .unwrap();
    let statement = binding.revocation_statement(since).unwrap();
    record.revocations.push(StoredRevocation {
        proof: BindingRevocationProof::Controllers {
            statement: statement.clone(),
            signatures: vec![],
        },
        statement,
        at: at.at,
        position: Some(at.position),
    });
}
async fn read(member: &Member, records: &[&StoredBinding]) -> Vec<ExternalRoleBinding> {
    rtk_store::EndpointStore::open(&member.db)
        .unwrap()
        .with_txn(|tx| {
            tx.execute("DELETE FROM sdk_records WHERE kind = 'binding'", [])
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            for (index, record) in records.iter().enumerate() {
                tx.execute(
                    "INSERT INTO sdk_records(kind, key, value) VALUES ('binding', ?1, ?2)",
                    (&[index as u8; 32][..], rtk_codec::to_vec(record).unwrap()),
                )
                .map_err(|error| rtk_store::StoreError::Backend(error.to_string()))?;
            }
            Ok(())
        })
        .unwrap();
    member.endpoint.external_bindings().await.unwrap()
}

#[tokio::test]
async fn an_unappliable_revocation_refuses_the_stored_record() {
    let member = Member::enroll(&system_pki(), 9401, PrincipalKind::Human).await;
    let (a, b, e) = (key(1), key(2), key(3));
    let natives = [&a, &b];
    let controllers = set(&natives, &[]);
    let valid = record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &a,
        point(1, 10),
        100,
    );
    assert_eq!(
        read(&member, &[&valid]).await.len(),
        1,
        "native-rooted control"
    );
    let mut revoked = valid.clone();
    revoke(&mut revoked, None, point(0, 5));
    assert!(
        read(&member, &[&revoked]).await.is_empty(),
        "revocation before grant refuses the record"
    );
}

#[tokio::test]
async fn an_unappliable_renewal_refuses_the_stored_record() {
    let member = Member::enroll(&system_pki(), 9405, PrincipalKind::Human).await;
    let (a, b, e) = (key(1), key(2), key(3));
    let natives = [&a, &b];
    let controllers = set(&natives, &[]);
    let valid = record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &a,
        point(1, 10),
        100,
    );
    assert_eq!(
        read(&member, &[&valid]).await.len(),
        1,
        "native-rooted control"
    );
    let mut renewed = valid.clone();
    renewed.renewals.push(renewal(record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &a,
        point(0, 5),
        200,
    )));
    assert!(
        read(&member, &[&renewed]).await.is_empty(),
        "renewal before grant refuses the record"
    );
}

#[tokio::test]
async fn a_rootless_three_binding_cycle_has_no_authority_in_any_record_order() {
    let member = Member::enroll(&system_pki(), 9402, PrincipalKind::Human).await;
    let (a, b, c) = (key(11), key(12), key(13));
    let controllers = set(&[], &[&a, &b, &c]);
    let records = [
        record(
            member.principal,
            &a,
            &controllers,
            &[],
            &[&b, &c],
            &b,
            point(1, 1),
            100,
        ),
        record(
            member.principal,
            &b,
            &controllers,
            &[],
            &[&a, &c],
            &c,
            point(2, 2),
            100,
        ),
        record(
            member.principal,
            &c,
            &controllers,
            &[],
            &[&a, &b],
            &a,
            point(3, 3),
            100,
        ),
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        assert!(read(&member, &order.map(|i| &records[i])).await.is_empty());
    }
}

