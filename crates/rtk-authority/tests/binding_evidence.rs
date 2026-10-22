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
