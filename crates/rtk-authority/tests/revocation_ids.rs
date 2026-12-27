mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_identity::EnrollmentProof;
use rtk_proto::*;
use rtk_store::{JournalApplier, JournalStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

async fn collision<P: JournalApplier, J: JournalStore>(
    p: Arc<P>,
    j: Arc<J>,
    recovery: bool,
    finalize: bool,
) {
    let mut f = Fixture::new();
    let a = f.open(p.clone(), j.clone()).await;
    let (old, old_key) = f.enroll(&a, 90, PrincipalKind::Human).await;
    let op = old.credential.statement.principal_id;
    let (throwaway, _) = f.enroll(&a, 95, PrincipalKind::Human).await;
    let successor = f.plan(91, PrincipalKind::Human);
    let command = f.command(f.reidentification(op, successor.clone()));
    let (ticket, notice) = a.reidentify(command, &mut f.rng).await.unwrap();
    // The operator holds the successor ticket and enrolls it with its own device and keys.
    let key = SigningKey::generate(&mut f.rng, KeyClass::Device);
    let new_device = DeviceId::from_bytes([92; 16]);
    let proof = EnrollmentProof::sign(&ticket.ticket, &ticket.token, new_device, &key).unwrap();
    let cert = Signed::sign(
        DeviceCertificate {
            device: new_device,
            principal: notice.new,
            device_key: key.verifying_key(),
            client_class: successor.client_class,
            key_custody: successor.key_custody.clone(),
            admitted_by: Admitter::Device(new_device),
            issued_at: f.clock.now(),
        },
        &key,
    )
    .unwrap();
    let (submission, confirmation) = f.human_submission(&ticket.ticket, cert, &key, None);
    a.enroll_human(ticket.token, proof, submission, confirmation)
        .await
        .unwrap();
    let blocked_id = if finalize {
        let digest = tagged_digest(
            "ratatoskr.authority.finalize-reissue",
            &(notice.old, notice.new, notice.ticket),
        )
        .unwrap();
        RevocationId::from_bytes(digest[..16].try_into().unwrap())
    } else {
        RevocationId::from_bytes(*notice.new.as_bytes())
    };
    // Consume the old predictable source ID in the caller-assignable range. The
    // system now emits a distinct reserved ID, keeping explain-by-ID unambiguous.
    let mut source_id = *blocked_id.as_bytes();
    source_id[0] &= 0x7f;
    let blocked_id = RevocationId::from_bytes(source_id);
    a.revoke(f.command(Revoke {
        id: blocked_id,
        target: RevocationTarget::Device {
            principal: throwaway.credential.statement.principal_id,
            device: throwaway.certificate.statement.device,
        },
        compromised_since: None,
    }))
    .await
    .unwrap();
    if finalize {
        f.clock.advance(defaults::CONTROLLER_OBJECTION_WINDOW);
        a.finalize_reissue(notice.new).await.unwrap();
        let head = a.journal_head().await.unwrap();
        a.finalize_reissue(notice.new).await.unwrap();
        assert_eq!(head, a.journal_head().await.unwrap());
        assert!(a.principal(op).await.unwrap().revoked);
        assert!(!a.principal(notice.new).await.unwrap().revoked);
        assert_unique_feed_ids(&a, &f).await;
        return;
    }
    if recovery {
        let statement = RecoveryReissueVeto {
            old: op,
            new: notice.new,
        };
        let signature = f.recovery[&op].sign(&statement).unwrap();
        let veto = Signed {
            statement,
            signature,
        };
        a.veto_reissue_by_recovery(veto.clone()).await.unwrap();
        let head = a.journal_head().await.unwrap();
        a.veto_reissue_by_recovery(veto).await.unwrap();
        assert_eq!(head, a.journal_head().await.unwrap());
    } else {
        let veto = Signed::sign(
            ReissueVeto {
                old: op,
                new: notice.new,
                device: old.certificate.statement.device,
            },
            &old_key,
        )
        .unwrap();
        // The enrolled successor floods KT while the old device vetoes it. All
        // streams are bounded and joined; one revocation must complete without retry.
        let mut certificates = Vec::new();
        for _ in 0..4 {
            certificates.push(
                Signed::sign(
                    CustodianKeyCertificate {
                        device: new_device,
                        custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                        custodian_class: CustodianClass::Sc2,
                        issued_at: f.clock.now(),
                    },
                    &key,
                )
                .unwrap(),
            );
            f.clock.advance(DurationMs::from_millis(1));
        }
        let next = Signed::sign(
            CustodianKeyCertificate {
                device: new_device,
                custodian_key: X25519Secret::generate(&mut f.rng).public_key(),
                custodian_class: CustodianClass::Sc2,
                issued_at: f.clock.now(),
            },
            &key,
        )
        .unwrap();
        for certificate in certificates.iter().take(4) {
            a.publish_custodian(certificate.clone()).await.unwrap();
        }
        // Force the first flood write to finish before the veto can revoke the device.
        let error = a.publish_custodian(next.clone()).await.unwrap_err();
        assert_eq!(error.outcome(), Outcome::Overloaded);
        let flood = || async {
            for _ in 0..20 {
                let error = a.publish_custodian(next.clone()).await.unwrap_err();
                assert!(matches!(
                    error.outcome(),
                    Outcome::Overloaded | Outcome::NotAdmitted
                ));
            }
        };
        let ((), (), (), result) =
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                tokio::join!(flood(), flood(), flood(), a.veto_reissue(veto.clone()))
            })
            .await
            .unwrap();
        result.unwrap();
        let head = a.journal_head().await.unwrap();
        a.veto_reissue(veto).await.unwrap();
        assert_eq!(head, a.journal_head().await.unwrap());
    }
    assert_unique_feed_ids(&a, &f).await;
    drop(a);
    let a = f.open(p, j).await;
    assert!(a.reissue_notice(notice.new).await.unwrap().unwrap().vetoed);
    assert!(a.principal(notice.new).await.unwrap().revoked);
    assert!(!a.principal(op).await.unwrap().revoked);
    f.clock.advance(defaults::CONTROLLER_OBJECTION_WINDOW);
    assert_eq!(
        a.finalize_reissue(notice.new).await.unwrap_err().outcome(),
        Outcome::PolicyDenied
    );
    let signature = old_key
        .sign(DEVICE_AUTHENTICATION, &b"survived".as_slice())
        .unwrap();
    assert_eq!(
        a.authenticate_device(old.certificate.statement.device, b"survived", &signature)
            .await
            .unwrap(),
        op
    );
}

#[tokio::test]
async fn operator_cannot_consume_device_veto_id() {
    collision(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
        false,
    )
    .await;
}
#[tokio::test]
async fn operator_cannot_consume_recovery_veto_id() {
    collision(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        true,
        false,
    )
    .await;
}
#[tokio::test]
async fn operator_cannot_consume_finalization_id() {
    collision(
        Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
        Arc::new(SqliteJournalStore::in_memory().unwrap()),
        false,
        true,
    )
    .await;
}

#[cfg(feature = "openpgp")]
#[tokio::test]
async fn operator_cannot_consume_self_authenticating_openpgp_revocation_id() {
    use pgp::{
        composed::{ArmorOptions, DetachedSignature, KeyType, SignedKeyDetails, SignedPublicKey},
        crypto::hash::HashAlgorithm,
        packet::{
            KeyFlags, PubKeyInner, PublicKey, SecretKey, SignatureConfig, SignatureType, Subpacket,
            SubpacketData,
        },
        types::{KeyDetails, KeyVersion, Password, Timestamp as PgpTime},
    };
    use rtk_identity::{AttestationSignature, ExternalRoleBinding, IdentityAttestation};
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let (unrelated, _) = f.enroll(&a, 3, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let created = PgpTime::from_secs(1);
    let (public, secret) = KeyType::Ed25519.generate(&mut f.rng).unwrap();
    let primary = PublicKey::from_inner(
        PubKeyInner::new(
            KeyVersion::V6,
            KeyType::Ed25519.to_alg(),
            created,
            None,
            public,
        )
        .unwrap(),
    )
    .unwrap();
    let secret = SecretKey::new(primary.clone(), secret).unwrap();
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    let mut config = SignatureConfig::from_key(&mut f.rng, &secret, SignatureType::Key).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
    ];
    let direct = config
        .sign_key(&secret, &Password::empty(), &primary)
        .unwrap();
    let mut certificate = SignedPublicKey::new(
        primary.clone(),
        SignedKeyDetails::new(vec![], vec![direct], vec![], vec![]),
        vec![],
    );
    let live = OpenPgpCert::from_armored(
        &certificate
            .to_armored_string(ArmorOptions::default())
            .unwrap(),
    )
    .unwrap();
    let fingerprint = live.fingerprint();
    let material = KeyMaterial::OpenPgp {
        fingerprint: fingerprint.clone(),
        primary: fingerprint.clone(),
    };
    let now = f.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    #[derive(Clone, serde::Serialize)]
    struct Body<'a> {
        principal: PrincipalId,
        key: &'a KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let body = Body {
        principal,
        key: &material,
        validity_start: now,
        expiry,
        direction: "controller-to-external",
    };
    let controllers = &f.controllers[&principal];
    let controller_signature = controllers[0].sign(class, &body).unwrap();
    let bytes = signed_bytes(
        class,
        &Body {
            direction: "external-to-controller",
            ..body
        },
    )
    .unwrap();
    let signature = DetachedSignature::sign_binary_data(
        &mut f.rng,
        &secret,
        &Password::empty(),
        HashAlgorithm::Sha256,
        bytes.as_slice(),
    )
    .unwrap();
    let attestation = IdentityAttestation::from_signatures(
        principal,
        material.clone(),
        now,
        expiry,
        AttestationSignature::Ed25519(controller_signature),
        AttestationSignature::OpenPgp {
            signer: fingerprint.clone(),
            armored: signature
                .to_armored_string(ArmorOptions::default())
                .unwrap(),
        },
        None,
    )
    .unwrap();
    let url = "https://keys.example.org/revocations".to_owned();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: now,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: material.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![url.clone()],
            }),
        },
        &[&controllers[0], &controllers[1]],
    )
    .unwrap();
    let binding = ExternalRoleBinding::new_verified_external(
        principal,
        BindingRole::Controller,
        attestation,
        human.credential.statement.controller_set.as_ref().unwrap(),
        &[],
        &authorization,
        Some((&live, &fingerprint)),
        now,
        None,
        now,
        defaults::KT_MAX_STALENESS,
        None,
        None,
    )
    .unwrap();
    a.monitor_binding(
        f.command(MonitorRegistration::new(
            principal,
            material.clone(),
            vec![StatusSource::OpenPgp { url }],
        )),
        binding,
        BindingAuthorization::Controllers(authorization),
    )
    .await
    .unwrap();
    let mut config =
        SignatureConfig::from_key(&mut f.rng, &secret, SignatureType::KeyRevocation).unwrap();
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
    ];
    certificate.details.revocation_signatures.push(
        config
            .sign_key(&secret, &Password::empty(), &primary)
            .unwrap(),
    );
    let document = certificate
        .to_armored_bytes(ArmorOptions::default())
        .unwrap();
    let revocation = verify_external_revocation(&material, &document)
        .unwrap()
        .unwrap();
    let id = material.id().unwrap();
    let digest = tagged_digest(
        "ratatoskr.authority.external-revocation",
        &(principal, id, &revocation),
    )
    .unwrap();
    let mut legacy_id: [u8; 16] = digest[..16].try_into().unwrap();
    legacy_id[0] &= 0x7f;
    a.revoke(f.command(Revoke {
        id: RevocationId::from_bytes(legacy_id),
        target: RevocationTarget::Device {
            principal: unrelated.credential.statement.principal_id,
            device: unrelated.certificate.statement.device,
        },
        compromised_since: None,
    }))
    .await
    .unwrap();
    a.submit_external_revocation(principal, id, document)
        .await
        .unwrap();
    let rtk_kt::LookupResult::Found(found) = a
        .kt_lookup(rtk_kt::LookupIdentifier::Principal(principal))
        .await
        .unwrap()
    else {
        panic!("missing binding")
    };
    let entry = rtk_kt::verify_lookup(&found, a.kt_verification_keys().0).unwrap();
    assert!(entry.attributes.iter().any(|attr| matches!(attr, rtk_kt::KtAttribute::ExternalKeyRole(binding) if binding.key_fingerprint == id.0 && binding.revoked_at.is_some())));
}

#[tokio::test]
async fn operator_cannot_allocate_system_revocation_ids() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    for prefix in [0x80, 0xff] {
        let error = a
            .revoke(f.command(Revoke {
                id: RevocationId::from_bytes([prefix; 16]),
                target: RevocationTarget::Principal(human.credential.statement.principal_id),
                compromised_since: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(error.outcome(), Outcome::PolicyDenied);
        assert!(
            !a.principal(human.credential.statement.principal_id)
                .await
                .unwrap()
                .revoked
        );
    }
}

async fn assert_unique_feed_ids<P: JournalApplier, J: JournalStore>(
    a: &Authority<P, J, MemoryKeyStore>,
    f: &Fixture,
) {
    let feed = a.authority_feed(f.feed_request(1, 128)).await.unwrap();
    let mut ids = std::collections::BTreeSet::new();
    let mut system_count = 0;
    for (_, event) in feed.events {
        if let AuthorityEvent::Revocation { id, .. } = event {
            assert!(ids.insert(*id.as_bytes()), "ambiguous revocation ID");
            system_count += usize::from(id.as_bytes()[0] & 0x80 != 0);
        }
    }
    assert!(system_count > 0);
}
