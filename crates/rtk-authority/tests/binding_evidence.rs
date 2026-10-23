//! External-key role bindings are registered from serialized evidence, never from a typestate
//! a caller asserts (PRD §4.11; spec 02 §3.6).
mod support;
use rtk_authority::*;
use rtk_crypto::*;
use rtk_env::Clock;
use rtk_proto::*;
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_types::*;
use std::sync::Arc;
use support::Fixture;

#[derive(Clone, serde::Serialize)]
struct Body<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: Timestamp,
    expiry: Timestamp,
    direction: &'static str,
}

/// Both attestation directions, signed the way the key holders' tooling signs them.
fn attestation(
    principal: PrincipalId,
    key: &KeyMaterial,
    window: (Timestamp, Timestamp),
    controller: &SigningKey,
    external: &SigningKey,
) -> (BindingSignature, BindingSignature) {
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let body = Body {
        principal,
        key,
        validity_start: window.0,
        expiry: window.1,
        direction: "controller-to-external",
    };
    let controller_signature = controller.sign(class, &body).unwrap();
    let external_signature = external
        .sign(
            class,
            &Body {
                direction: "external-to-controller",
                ..body
            },
        )
        .unwrap();
    (
        BindingSignature::Ed25519(controller_signature),
        BindingSignature::Ed25519(external_signature),
    )
}

#[tokio::test]
async fn evidence_is_verified_before_a_binding_is_registered() {
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, device_key) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let device = human.certificate.statement.device;
    let controllers = f.controllers[&principal].clone();
    let source = "https://keys.example.org/status".to_owned();
    let now = f.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let external = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let statement = ControllerStatement {
        principal,
        body: ControllerStatementBody::RoleBinding(RoleBinding {
            role: BindingRole::Controller,
            key: key.clone(),
            validity_start: now,
            expiry,
            status_sources: vec![source.clone()],
        }),
        signed_at: now,
    };
    let authorization = SignedControllerStatement::sign_ed25519(
        statement.clone(),
        &controllers.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let registration = MonitorRegistration::new(
        principal,
        key.clone(),
        vec![StatusSource::PublishedDocument {
            url: source.clone(),
        }],
    );
    let (controller_signature, external_signature) =
        attestation(principal, &key, (now, expiry), &controllers[0], &external);

    // The key's own direction forged by the controller: refused, and nothing is registered.
    let (_, forged) = attestation(
        principal,
        &key,
        (now, expiry),
        &controllers[0],
        &controllers[0],
    );
    let head = a.journal_head().await.unwrap();
    assert_eq!(
        a.register_monitor(
            f.command(registration.clone()),
            ExternalBindingEvidence {
                controller_signature: controller_signature.clone(),
                external_signature: forged,
                authorization: BindingAuthorization::Controllers(authorization.clone()),
                openpgp_certificate: None,
            },
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::SignatureInvalid
    );
    // An authorization signed by fewer controllers than the change threshold: refused.
    let weak =
        SignedControllerStatement::sign_ed25519(statement.clone(), &[&controllers[0]]).unwrap();
    assert!(
        a.register_monitor(
            f.command(registration.clone()),
            ExternalBindingEvidence {
                controller_signature: controller_signature.clone(),
                external_signature: external_signature.clone(),
                authorization: BindingAuthorization::Controllers(weak),
                openpgp_certificate: None,
            },
        )
        .await
        .is_err()
    );
    // A status source must be an HTTPS document: a mail or database address is refused even
    // when the controller set authorized it, and nothing is registered.
    let smtp = "smtp://keys.example.org".to_owned();
    let mut for_smtp = statement.clone();
    let ControllerStatementBody::RoleBinding(body) = &mut for_smtp.body else {
        unreachable!("a role binding")
    };
    body.status_sources = vec![smtp.clone()];
    assert_eq!(
        a.register_monitor(
            f.command(MonitorRegistration::new(
                principal,
                key.clone(),
                vec![StatusSource::PublishedDocument { url: smtp }]
            )),
            ExternalBindingEvidence {
                controller_signature: controller_signature.clone(),
                external_signature: external_signature.clone(),
                authorization: BindingAuthorization::Controllers(
                    SignedControllerStatement::sign_ed25519(
                        for_smtp,
                        &controllers.iter().collect::<Vec<_>>()
                    )
                    .unwrap()
                ),
                openpgp_certificate: None,
            },
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::PolicyDenied
    );
    // The certificate kept beside a watch is bounded before anything is verified.
    assert_eq!(
        a.register_monitor(
            f.command(registration.clone()),
            ExternalBindingEvidence {
                controller_signature: controller_signature.clone(),
                external_signature: external_signature.clone(),
                authorization: BindingAuthorization::Controllers(authorization.clone()),
                openpgp_certificate: Some("x".repeat(256 * 1024 + 1)),
            },
        )
        .await
        .unwrap_err()
        .outcome(),
        Outcome::Malformed
    );
    // A certificate has no meaning for a key that is not OpenPGP.
    assert!(
        a.register_monitor(
            f.command(registration.clone()),
            ExternalBindingEvidence {
                controller_signature: controller_signature.clone(),
                external_signature: external_signature.clone(),
                authorization: BindingAuthorization::Controllers(authorization.clone()),
                openpgp_certificate: Some("not a certificate".into()),
            },
        )
        .await
        .is_err()
    );
    assert_eq!(a.journal_head().await.unwrap(), head);
    assert!(a.monitor_page(0, 128).await.unwrap().due.is_empty());

    a.register_monitor(
        f.command(registration),
        ExternalBindingEvidence {
            controller_signature,
            external_signature,
            authorization: BindingAuthorization::Controllers(authorization),
            openpgp_certificate: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        a.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, key.id().unwrap())]
    );

    // The device-plus-recovery-signer alternative is verified the same way.
    let second = SigningKey::generate(&mut f.rng, KeyClass::Controller);
    let second_key = KeyMaterial::ExternalEd25519(second.verifying_key());
    let statement = ControllerStatement {
        principal,
        body: ControllerStatementBody::RoleBinding(RoleBinding {
            role: BindingRole::Controller,
            key: second_key.clone(),
            validity_start: now,
            expiry,
            status_sources: vec![source.clone()],
        }),
        signed_at: now,
    };
    let device_signature = device_key
        .sign(rtk_identity::DEVICE_ROLE_BINDING_AUTHORIZATION, &statement)
        .unwrap();
    let recovery_signature = f.recovery[&principal]
        .sign(&RecoveryRoleBindingAuthorization(statement.clone()))
        .unwrap();
    let (controller_signature, external_signature) = attestation(
        principal,
        &second_key,
        (now, expiry),
        &controllers[0],
        &second,
    );
    let registration = MonitorRegistration::new(
        principal,
        second_key.clone(),
        vec![StatusSource::PublishedDocument { url: source }],
    );
    let evidence = |recovery_signature| ExternalBindingEvidence {
        controller_signature: controller_signature.clone(),
        external_signature: external_signature.clone(),
        authorization: BindingAuthorization::DeviceAndRecovery {
            statement: statement.clone(),
            device,
            device_signature,
            recovery_signature,
        },
        openpgp_certificate: None,
    };
    assert!(
        a.register_monitor(f.command(registration.clone()), evidence(device_signature))
            .await
            .is_err()
    );
    a.register_monitor(f.command(registration), evidence(recovery_signature))
        .await
        .unwrap();
    assert_eq!(a.monitor_page(0, 128).await.unwrap().due.len(), 2);
    assert_eq!(a.key_bindings(principal).await.unwrap().len(), 2);
}

/// An OpenPGP key's binding is registered from the certificate and the key's own armored
/// signature, which only the adopted verifier can judge.
#[cfg(feature = "openpgp")]
#[tokio::test]
async fn an_openpgp_binding_needs_its_certificate_and_the_keys_own_signature() {
    use pgp::{
        composed::{ArmorOptions, DetachedSignature, KeyType, SignedKeyDetails, SignedPublicKey},
        crypto::hash::HashAlgorithm,
        packet::{
            KeyFlags, PubKeyInner, PublicKey, SecretKey, SignatureConfig, SignatureType, Subpacket,
            SubpacketData,
        },
        types::{KeyDetails, KeyVersion, Password, Timestamp as PgpTime},
    };
    let mut f = Fixture::new();
    let a = f
        .open(
            Arc::new(SqlitePrimaryStore::in_memory().unwrap()),
            Arc::new(SqliteJournalStore::in_memory().unwrap()),
        )
        .await;
    let (human, _) = f.enroll(&a, 2, PrincipalKind::Human).await;
    let principal = human.credential.statement.principal_id;
    let controllers = f.controllers[&principal].clone();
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
    let certificate = SignedPublicKey::new(
        primary.clone(),
        SignedKeyDetails::new(vec![], vec![direct], vec![], vec![]),
        vec![],
    )
    .to_armored_string(ArmorOptions::default())
    .unwrap();
    let fingerprint = OpenPgpCert::from_armored(&certificate)
        .unwrap()
        .fingerprint();
    let key = KeyMaterial::OpenPgp {
        fingerprint: fingerprint.clone(),
        primary: fingerprint.clone(),
    };
    let now = f.clock.now();
    let expiry = now.saturating_add(DurationMs::from_days(1));
    let url = "https://keys.example.org/key".to_owned();
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let body = Body {
        principal,
        key: &key,
        validity_start: now,
        expiry,
        direction: "controller-to-external",
    };
    let controller_signature =
        BindingSignature::Ed25519(controllers[0].sign(class, &body).unwrap());
    let armored = |direction, rng: &mut SeededRng| {
        let bytes = signed_bytes(
            class,
            &Body {
                direction,
                ..body.clone()
            },
        )
        .unwrap();
        DetachedSignature::sign_binary_data(
            rng,
            &secret,
            &Password::empty(),
            HashAlgorithm::Sha256,
            bytes.as_slice(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap()
    };
    let external = |armored| BindingSignature::OpenPgp {
        signer: fingerprint.clone(),
        armored,
    };
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::Controller,
                key: key.clone(),
                validity_start: now,
                expiry,
                status_sources: vec![url.clone()],
            }),
            signed_at: now,
        },
        &controllers.iter().collect::<Vec<_>>(),
    )
    .unwrap();
    let registration =
        MonitorRegistration::new(principal, key.clone(), vec![StatusSource::OpenPgp { url }]);
    let evidence = |external_signature, certificate| ExternalBindingEvidence {
        controller_signature: controller_signature.clone(),
        external_signature,
        authorization: BindingAuthorization::Controllers(authorization.clone()),
        openpgp_certificate: certificate,
    };
    let right = armored("external-to-controller", &mut f.rng);
    // The signature the key made for the other direction proves nothing for this one.
    let wrong = armored("controller-to-external", &mut f.rng);
    for refused in [
        evidence(external(right.clone()), None),
        evidence(external(wrong), Some(certificate.clone())),
    ] {
        assert!(
            a.register_monitor(f.command(registration.clone()), refused)
                .await
                .is_err()
        );
    }
    assert!(a.monitor_page(0, 128).await.unwrap().due.is_empty());
    a.register_monitor(
        f.command(registration),
        evidence(external(right), Some(certificate)),
    )
    .await
    .unwrap();
    assert_eq!(
        a.monitor_page(0, 128).await.unwrap().due,
        vec![(principal, key.id().unwrap())]
    );
}
