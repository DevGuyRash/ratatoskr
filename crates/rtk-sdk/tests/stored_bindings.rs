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
use rtk_types::{DurationMs, PrincipalId, Timestamp};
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

fn roles(entry: &rtk_kt::KtEntry) -> Vec<&rtk_kt::ExternalKeyRoleBinding> {
    entry
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            rtk_kt::KtAttribute::ExternalKeyRole(role) => Some(role),
            _ => None,
        })
        .collect()
}

/// PRD §4.11: disproving a controller grant does not disprove a recovery grant of the
/// same key that another device published and whose evidence has not reached this device.
#[tokio::test]
async fn a_disproved_role_preserves_an_unknown_role_of_the_same_key() {
    let member = Member::enroll(&system_pki(), 9406, PrincipalKind::Human).await;
    let (a, b, e) = (key(1), key(2), key(3));
    let natives = [&a, &b];
    let valid = record(
        member.principal,
        &e,
        &set(&natives, &[]),
        &natives,
        &[],
        &a,
        point(1, 10),
        100,
    );
    assert_eq!(read(&member, &[&valid]).await.len(), 1);
    let mut current = member.endpoint.kt_entry(None, 10).await.unwrap().unwrap();
    let [known] = roles(&current)[..] else {
        panic!("the native-rooted controller binding was not published");
    };
    let unknown = rtk_kt::ExternalKeyRoleBinding {
        role: "recovery-signer".into(),
        ..known.clone()
    };
    current
        .attributes
        .push(rtk_kt::KtAttribute::ExternalKeyRole(unknown.clone()));
    let mut disproved = valid;
    revoke(&mut disproved, None, point(0, 5));
    assert!(read(&member, &[&disproved]).await.is_empty());
    let next = member
        .endpoint
        .kt_entry(Some(current.clone()), 11)
        .await
        .unwrap()
        .unwrap_or(current);
    assert_eq!(
        roles(&next),
        vec![&unknown],
        "only the disproved controller grant is removed"
    );
}

/// PRD §4.11: a known role retains its own KT status, and another role of the same key
/// whose evidence is unknown stays published, including when that other role is revoked.
#[tokio::test]
async fn different_roles_of_the_same_key_keep_independent_kt_status() {
    let member = Member::enroll(&system_pki(), 9407, PrincipalKind::Human).await;
    let (a, b, e) = (key(1), key(2), key(3));
    let natives = [&a, &b];
    let valid = record(
        member.principal,
        &e,
        &set(&natives, &[]),
        &natives,
        &[],
        &a,
        point(1, 10),
        100,
    );
    assert_eq!(read(&member, &[&valid]).await.len(), 1);
    let mut current = member.endpoint.kt_entry(None, 10).await.unwrap().unwrap();
    let [known] = roles(&current)[..] else {
        panic!("the native-rooted controller binding was not published");
    };
    let controller = rtk_kt::KtAttribute::ExternalKeyRole(known.clone());
    let recovery = rtk_kt::KtAttribute::ExternalKeyRole(rtk_kt::ExternalKeyRoleBinding {
        role: "recovery-signer".into(),
        kt_position: 7,
        revoked_at: Some(8),
        ..known.clone()
    });
    // The recovery attribute precedes the controller, so a fingerprint-only lookup would
    // carry its revocation and publication position into the valid controller grant.
    current.attributes.insert(0, recovery.clone());
    let next = member
        .endpoint
        .kt_entry(Some(current.clone()), 11)
        .await
        .unwrap()
        .unwrap_or(current);
    assert!(
        next.attributes.contains(&controller),
        "the controller keeps its own unrevoked KT status"
    );
    assert!(
        next.attributes.contains(&recovery),
        "the other device's recovery grant stays as published"
    );
    assert_eq!(roles(&next).len(), 2);
}

/// §4.11, §7.9: an external recovery key only signs, so its person has a backup code that the key
/// granted. The code goes on when the grant of the role ended by itself and not when it was revoked.
#[tokio::test]
async fn an_external_recovery_key_grants_a_backup_code() {
    use rtk_identity::{BACKUP_CODE_GRANT, RecoveryCode};
    use rtk_sdk::BackupRecipient;
    use rtk_types::{HasOutcome, Outcome};
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(rtk_env::Clock::now(
        &rtk_env::SystemClock,
    )));
    let pki = common::Pki::new(clock.clone());
    let member = Member::enroll(&pki, 9403, PrincipalKind::Human).await;
    let (a, b, e) = (key(1), key(2), key(3));
    let controllers = set(&[&a, &b], &[]);
    let start = pki.now();
    let expiry = start.saturating_add(DurationMs::from_days(2));
    let at = JournalPoint {
        at: start,
        position: 10,
    };
    let statement = ControllerStatement {
        principal: member.principal,
        signed_at: start,
        body: ControllerStatementBody::RoleBinding(RoleBinding {
            role: BindingRole::RecoverySigner,
            key: material(&e),
            validity_start: start,
            expiry,
            status_sources: vec![],
        }),
    };
    let attested = IdentityAttestation::sign_ed25519(
        member.principal,
        material(&e),
        start,
        expiry,
        &a,
        &e,
        None,
    );
    let role = StoredBinding {
        authorization: SignedControllerStatement::sign_ed25519(statement, &[&a, &b]).unwrap(),
        evidence: attested.unwrap().evidence(None, None),
        set: controllers,
        installed_at: start,
        kt_head_at: start,
        renewals: vec![],
        revocations: vec![],
        authorized: Some(at),
    };
    let granted = |by: &SigningKey, seed| {
        let code = RecoveryCode::generate(&mut SeededRng::from_u64(seed));
        let grant = code.backup_code_grant(member.principal, pki.now());
        let signature = by.sign(BACKUP_CODE_GRANT, &grant).unwrap();
        code.bind_backup_code(
            member.principal,
            pki.now(),
            Some(ControllerSignature::Ed25519(signature)),
        )
        .unwrap()
    };
    let sdk = &member.endpoint;
    let named = granted(&e, 61);
    let refused = sdk.bind_backup_key(named.clone(), false).await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
    assert_eq!(read(&member, &[&role]).await.len(), 1);
    let forged = sdk.bind_backup_key(granted(&a, 62), false).await;
    assert_eq!(forged.unwrap_err().outcome(), Outcome::SignatureInvalid);
    // An installed service takes it too.
    sdk.bind_backup_key(named.clone(), false).await.unwrap();
    let own = BackupRecipient::Own(named.statement.key);
    assert_eq!(sdk.backup_recipient().await.unwrap(), own);

    let mut revoked = role.clone();
    revoke(
        &mut revoked,
        None,
        JournalPoint {
            at: start,
            position: 11,
        },
    );
    assert_eq!(read(&member, &[&revoked]).await.len(), 1);
    assert_eq!(
        sdk.backup_recipient().await.unwrap(),
        BackupRecipient::Unknown
    );

    read(&member, &[&role]).await;
    clock.advance(DurationMs::from_days(3));
    sdk.apply_feeds(pki.feeds(12)).await.unwrap();
    assert_eq!(sdk.backup_recipient().await.unwrap(), own);
    let late = sdk.bind_backup_key(granted(&e, 63), false).await;
    assert_eq!(late.unwrap_err().outcome(), Outcome::SignatureInvalid);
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

#[tokio::test]
async fn transitive_compromise_reverts_immediate_grants_and_renewals_in_both_record_orders() {
    let member = Member::enroll(&system_pki(), 9403, PrincipalKind::Human).await;
    let (a, b, e, t, u, r) = (key(21), key(22), key(23), key(24), key(25), key(26));
    let natives = [&a, &b];
    let controllers = set(&natives, &[&e, &t]);
    let mut e_record = record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &a,
        point(1, 1),
        200,
    );
    let t_record = record(
        member.principal,
        &t,
        &controllers,
        &[&a],
        &[&e],
        &a,
        point(2, 2),
        200,
    );
    let u_record = record(
        member.principal,
        &u,
        &controllers,
        &[&a],
        &[&t],
        &a,
        point(3, 3),
        200,
    );
    let mut r_record = record(
        member.principal,
        &r,
        &controllers,
        &natives,
        &[],
        &a,
        point(1, 4),
        100,
    );
    r_record.renewals.push(renewal(record(
        member.principal,
        &r,
        &controllers,
        &[&a],
        &[&t],
        &a,
        point(3, 5),
        200,
    )));
    for reversed in [false, true] {
        let mut records = [&e_record, &t_record, &u_record, &r_record];
        if reversed {
            records.reverse();
        }
        assert_eq!(
            read(&member, &records).await.len(),
            4,
            "pre-compromise control"
        );
    }
    revoke(
        &mut e_record,
        Some(point(1, 1).at.saturating_add(DurationMs::from_mins(30))),
        point(80, 6),
    );
    for reversed in [false, true] {
        let mut records = [&e_record, &t_record, &u_record, &r_record];
        if reversed {
            records.reverse();
        }
        let held = read(&member, &records).await;
        assert!(
            !held.iter().any(|binding| binding.key() == &material(&u)),
            "invented window retained a dependent grant"
        );
        assert_eq!(
            held.iter()
                .find(|binding| binding.key() == &material(&r))
                .unwrap()
                .expiry(),
            point(100, 0).at,
            "invented window retained a dependent renewal"
        );
    }
}

#[tokio::test]
async fn a_renewals_own_attester_obeys_its_later_compromise() {
    let member = Member::legacy_human(&system_pki(), 9404).await;
    let (a, b, e) = (key(31), key(32), key(33));
    let natives = [&a, &b];
    let controllers = set(&natives, &[&e]);
    let mut stored = record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &a,
        point(1, 1),
        100,
    );
    stored.renewals.push(renewal(record(
        member.principal,
        &e,
        &controllers,
        &natives,
        &[],
        &e,
        point(2, 2),
        200,
    )));
    let bytes = data_encoding::HEXLOWER.encode(&rtk_codec::to_vec(&stored.renewals[0]).unwrap());
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::write(
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/golden/legacy-renewal.txt"
            ),
            &bytes,
        )
        .unwrap();
    } else {
        assert_eq!(bytes, include_str!("golden/legacy-renewal.txt"));
    }

    assert_eq!(
        read(&member, &[&stored]).await[0].expiry(),
        point(200, 0).at,
        "uncompromised self-attester control"
    );
    revoke(
        &mut stored,
        Some(point(1, 1).at.saturating_add(DurationMs::from_mins(30))),
        point(3, 3),
    );
    assert_eq!(
        read(&member, &[&stored]).await[0].expiry(),
        point(100, 0).at,
        "suspect self-attestation cannot extend the binding"
    );
}

/// §4.11, §12.9. A separate authority sees an external controller's
/// signature only after the journal contains both directions of its grant.
#[tokio::test]
async fn the_authority_replays_the_evidence_before_counting_an_external_controller() {
    use rtk_identity::{
        DeviceSet, IdentityContext, IdentityEvent, IdentityRecord, JournaledIdentity,
    };
    let member = Member::enroll(&system_pki(), 9510, PrincipalKind::Human).await;
    let principal = member.principal;
    let first = &member.facts.chain[0];
    let devices = DeviceSet::from_initial(
        first.certificate.clone(),
        &first.signer,
        member.facts.recovery_key,
    )
    .unwrap();
    let (one, two, external, added) = (key(11), key(12), key(13), key(14));
    let native = [&one, &two];
    let initial = set(&native, &[&external]);
    let grant = record(
        principal,
        &external,
        &initial,
        &native,
        &[],
        &one,
        point(0, 2),
        200,
    );
    let now = point(1, 3).at;
    let next = KeyMaterial::Ed25519(added.verifying_key());
    let body = ControllerStatement {
        principal,
        signed_at: now,
        body: ControllerStatementBody::ControllerChange {
            base_version: initial.version(),
            change: rtk_proto::ControllerSetChange::AddKey(next.clone()),
            proposed_at: now,
        },
    };
    let mut change = SignedControllerStatement::sign_ed25519(body.clone(), &[&one]).unwrap();
    change.signatures.push((
        material(&external).id().unwrap(),
        ControllerSignature::Ed25519(external.sign(body.statement_class(), &body).unwrap()),
    ));
    let entries = [
        JournaledIdentity {
            position: 1,
            sequenced_at: point(0, 1).at,
            event: IdentityEvent::Record(IdentityRecord::BindingEvidence {
                principal,
                statement: grant.authorization.digest().unwrap(),
                evidence: grant.evidence,
            }),
        },
        JournaledIdentity {
            position: 2,
            sequenced_at: point(0, 2).at,
            event: IdentityEvent::Statement(grant.authorization),
        },
        JournaledIdentity {
            position: 3,
            sequenced_at: now,
            event: IdentityEvent::Statement(change),
        },
    ];
    let context = IdentityContext {
        owner: principal,
        initial_set: &initial,
        device_set: &devices,
        root: None,
        bindings: &[],
        kt_head_at: now,
        kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
        windows: &rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW.into(),
        suspect: &[],
        recorded: &[],
        verifier: None,
    };
    let replay = |entries: &[JournaledIdentity]| {
        rtk_sdk::replay_authority(entries, &context, now)
            .unwrap()
            .controller_set
            .unwrap()
    };
    assert!(!replay(&entries[1..]).keys().contains(&next));
    assert!(replay(&entries).keys().contains(&next));
}

/// §4.6, §4.11. Later controllers than the enrolled ones grant a recovery role. Its use is checked by
/// people who know only the enrolled ones, so it counts with the authority's word on the set that
/// granted it, at the binding and at every use, and without that word at neither.
#[tokio::test]
async fn a_recovery_role_of_changed_controllers_counts_by_the_authoritys_word() {
    use rtk_identity::{
        ControllerStatus, DeviceSet, IdentityAuthorityKeyCertificate, IdentityContext,
        IdentityEvent, IdentityRecord, JournaledIdentity, OrgRoot, RECOVERY_MANDATE,
        RecoveryAction, RecoveryControllerVeto, RecoveryMandate, RecoveryRoleUse, StatementState,
    };
    use rtk_proto::{ControllerSetChange, Signed};
    let pki = system_pki();
    let member = Member::enroll(&pki, 9511, PrincipalKind::Human).await;
    let principal = member.principal;
    let first = &member.facts.chain[0];
    let devices = DeviceSet::from_initial(
        first.certificate.clone(),
        &first.signer,
        member.facts.recovery_key,
    )
    .unwrap();
    let (one, two, recovery, added, other) = (key(21), key(22), key(23), key(24), key(25));
    let native = [&one, &two];
    let enrolled = set(&native, &[]);
    let root = OrgRoot::new(pki.org, pki.root.verifying_key());
    let mut credential = member.facts.credential.statement.clone();
    credential.controller_set = Some(enrolled.clone());
    let devices = devices
        .with_enrolled_controllers(&credential)
        .unwrap()
        .with_history_root(&root);
    let change = |base_version, added: &SigningKey, at: Timestamp, signers: &[&SigningKey]| {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal,
                signed_at: at,
                body: ControllerStatementBody::ControllerChange {
                    base_version,
                    change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                        added.verifying_key(),
                    )),
                    proposed_at: at,
                },
            },
            signers,
        )
        .unwrap()
    };
    let entry = |position, event| JournaledIdentity {
        position,
        sequenced_at: point(position, 0).at,
        event,
    };
    let grown = entry(
        1,
        IdentityEvent::Statement(change(1, &added, point(1, 0).at, &native)),
    );
    let now = point(2000, 0).at;
    let context = IdentityContext {
        owner: principal,
        initial_set: &enrolled,
        device_set: &devices,
        root: Some(&root),
        bindings: &[],
        kt_head_at: now,
        kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
        windows: &rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW.into(),
        suspect: &[],
        recorded: &[],
        verifier: None,
    };
    let in_force = rtk_sdk::replay_authority(std::slice::from_ref(&grown), &context, now)
        .unwrap()
        .controller_set
        .unwrap();
    assert_ne!(in_force, enrolled);

    let mut grant = record(
        principal,
        &recovery,
        &in_force,
        &native,
        &[],
        &one,
        point(3, 3),
        1000,
    );
    let ControllerStatementBody::RoleBinding(role) = &mut grant.authorization.statement.body else {
        unreachable!()
    };
    role.role = BindingRole::RecoverySigner;
    let authorization = SignedControllerStatement::sign_ed25519(
        grant.authorization.statement.clone(),
        &[&one, &added],
    )
    .unwrap();
    let authority = IdentityAuthorityKeyCertificate::sign(
        pki.org,
        pki.authority.verifying_key(),
        point(0, 0).at,
        now,
        &pki.root,
    )
    .unwrap();
    let word = |set: &ControllerSet, signer: &SigningKey| {
        let status = ControllerStatus {
            principal,
            set: set.clone(),
            deciding: None,
            authority: authority.clone(),
            at: point(2, 0).at,
        };
        Some(Box::new(Signed::sign(status, signer).unwrap()))
    };

    // Somebody with one controller key wants another one in, and the role objects.
    let disputed = change(in_force.version(), &other, point(4, 0).at, &[&one]);
    let digest = disputed.digest().unwrap();
    let delegate = SigningKey::generate(&mut SeededRng::from_u64(26), KeyClass::RecoverySigner);
    let replayed = |status: Option<Box<Signed<ControllerStatus>>>| {
        let evidence = BindingEvidence {
            status,
            ..grant.evidence.clone()
        };
        let mandate = RecoveryMandate {
            authorization: authorization.clone(),
            evidence: evidence.clone(),
            action: RecoveryAction::Object(digest),
            delegate: delegate.verifying_key(),
            next: None,
        };
        let role = RecoveryRoleUse {
            signature: ControllerSignature::Ed25519(
                recovery.sign(RECOVERY_MANDATE, &mandate).unwrap(),
            ),
            mandate,
        };
        let used = role.verify(
            principal,
            &role.mandate.action,
            point(5, 0).at,
            &enrolled,
            Some(&root),
        );
        let veto = RecoveryControllerVeto {
            principal,
            change: digest,
            role: Some(Box::new(role)),
        };
        let evidence = IdentityRecord::BindingEvidence {
            principal,
            statement: authorization.digest().unwrap(),
            evidence,
        };
        let entries = [
            grown.clone(),
            entry(2, IdentityEvent::Record(evidence)),
            entry(3, IdentityEvent::Statement(authorization.clone())),
            entry(4, IdentityEvent::Statement(disputed.clone())),
            entry(
                5,
                IdentityEvent::Record(IdentityRecord::RecoveryVeto(
                    Signed::sign(veto, &delegate).unwrap(),
                )),
            ),
        ];
        let state = rtk_sdk::replay_authority(&entries, &context, now).unwrap();
        let vetoed = state.statements.last().unwrap().state == StatementState::Vetoed;
        (used.is_ok(), vetoed)
    };
    assert_eq!(replayed(word(&in_force, &pki.authority)), (true, true));
    // Without the word, with one on other controllers, or with somebody else's.
    assert_eq!(replayed(None), (false, false));
    assert_eq!(replayed(word(&enrolled, &pki.authority)), (false, false));
    let stranger = SigningKey::generate(&mut SeededRng::from_u64(27), KeyClass::IdentityAuthority);
    assert_eq!(replayed(word(&in_force, &stranger)), (false, false));
}
