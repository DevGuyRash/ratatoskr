//! Reference OpenSSH/GnuPG signatures over the public canonical attestation format.
use rtk_crypto::{OpenPgpCert, SeededRng, signed_bytes};
use rtk_identity::*;
use rtk_proto::{ControllerStatementBody, RoleBinding, Statement};
use rtk_types::{DurationMs, PrincipalId, SecretHandleId, Timestamp};
use serde::Serialize;

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
fn principal() -> PrincipalId {
    PrincipalId::from_bytes([50; 16])
}
const ATTESTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.identity-attestation",
    KeyClass::Controller,
);
#[derive(Clone, Serialize)]
struct AttestationBody<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: Timestamp,
    expiry: Timestamp,
    direction: &'static str,
}
fn controller_statement() -> ControllerStatement {
    ControllerStatement {
        principal: principal(),
        signed_at: at(1),
        body: ControllerStatementBody::Reveal {
            secret: SecretHandleId::from_bytes([51; 16]),
        },
    }
}

#[test]
fn reference_ssh_and_openpgp_attestations_create_verified_external_bindings() {
    let mut rng = SeededRng::from_u64(708);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let controller_material = KeyMaterial::Ed25519(controller.verifying_key());
    // Two keys of the set authorize each binding, which puts it in force at once (F1).
    let cosigner = SigningKey::generate(&mut rng, KeyClass::Controller);
    let set = ControllerSet::new(
        1,
        vec![
            controller_material.clone(),
            KeyMaterial::Ed25519(cosigner.verifying_key()),
        ],
        1,
        1,
    )
    .unwrap();
    let pgp = OpenPgpCert::from_armored(include_str!("fixtures/openpgp.asc")).unwrap();
    let fingerprint = pgp.fingerprint();
    for (key, signature, bytes, certificate) in [
        (
            KeyMaterial::Ssh(include_str!("fixtures/ssh.pub").trim().into()),
            AttestationSignature::Sshsig(include_str!("fixtures/ssh-attestation.sig").into()),
            include_bytes!("fixtures/ssh-attestation.bin").as_slice(),
            None,
        ),
        (
            KeyMaterial::OpenPgp {
                fingerprint: fingerprint.clone(),
                primary: fingerprint.clone(),
            },
            AttestationSignature::OpenPgp {
                signer: fingerprint.clone(),
                armored: include_str!("fixtures/openpgp-attestation.asc").into(),
            },
            include_bytes!("fixtures/openpgp-attestation.bin").as_slice(),
            Some((&pgp, fingerprint.as_slice())),
        ),
    ] {
        let body = AttestationBody {
            principal: principal(),
            key: &key,
            validity_start: at(1),
            expiry: at(1000),
            direction: "controller-to-external",
        };
        let controller_signature = controller.sign(ATTESTATION, &body).unwrap();
        let (direction, request) =
            IdentityAttestation::agent_request(principal(), &key, at(1), at(1000), &controller)
                .unwrap();
        assert_eq!(
            direction,
            AttestationSignature::Ed25519(controller_signature)
        );
        assert_eq!(request, bytes);
        assert_eq!(
            signed_bytes(
                ATTESTATION,
                &AttestationBody {
                    direction: "external-to-controller",
                    ..body
                }
            )
            .unwrap(),
            bytes
        );
        let attestation = IdentityAttestation::from_signatures(
            principal(),
            key.clone(),
            at(1),
            at(1000),
            AttestationSignature::Ed25519(controller_signature),
            signature,
            None,
        )
        .unwrap();
        attestation
            .verify_external(&controller_material, None, certificate)
            .unwrap();
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: principal(),
                signed_at: at(1),
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role: BindingRole::Controller,
                    key: key.clone(),
                    validity_start: at(1),
                    expiry: at(1000),
                    status_sources: vec![],
                }),
            },
            &[&controller, &cosigner],
        )
        .unwrap();
        let binding = ExternalRoleBinding::new_verified_external(
            principal(),
            BindingRole::Controller,
            attestation,
            &set,
            &[],
            &authorization,
            certificate,
            at(2),
            None,
            at(2),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
        assert_eq!(binding.key(), &key);
        assert_eq!(
            binding.state(
                at(2),
                DurationMs::from_hours(1),
                at(2),
                at(2),
                DurationMs::from_hours(1)
            ),
            Ok(BindingState::ExternalStatusStale)
        );
        let mut renewed = binding.clone();
        renewed
            .renew(
                at(1),
                at(1000),
                renewed.attestation().clone(),
                &set,
                &[],
                &authorization,
                certificate,
                at(2),
                None,
                at(2),
                DurationMs::from_hours(1),
                None,
                None,
            )
            .unwrap();
        let forged = IdentityAttestation::from_signatures(
            principal(),
            key.clone(),
            at(1),
            at(1000),
            AttestationSignature::Ed25519(controller_signature),
            AttestationSignature::Ed25519(Signature::from_bytes(&[0; 64])),
            None,
        )
        .unwrap();
        let mut forged_renewal = binding.clone();
        assert_eq!(
            forged_renewal.renew(
                at(1),
                at(1000),
                forged.clone(),
                &set,
                &[],
                &authorization,
                certificate,
                at(2),
                None,
                at(2),
                DurationMs::from_hours(1),
                None,
                None,
            ),
            Err(IdentityError::SignatureInvalid)
        );
        assert_eq!(forged_renewal, binding);
        assert_eq!(
            ExternalRoleBinding::new_verified_external(
                principal(),
                BindingRole::Controller,
                forged,
                &set,
                &[],
                &authorization,
                certificate,
                at(2),
                None,
                at(2),
                DurationMs::from_hours(1),
                None,
                None,
            )
            .unwrap_err(),
            IdentityError::SignatureInvalid
        );
        if matches!(key, KeyMaterial::Ssh(_)) {
            let statement = controller_statement();
            assert_eq!(
                signed_bytes(statement.statement_class(), &statement).unwrap(),
                include_bytes!("fixtures/ssh-controller.bin")
            );
            let signed = SignedControllerStatement {
                statement,
                signatures: vec![(
                    key.id().unwrap(),
                    ControllerSignature::Sshsig(include_str!("fixtures/ssh-controller.sig").into()),
                )],
            };
            let ssh_set = ControllerSet::new(1, vec![key], 1, 1).unwrap();
            let count = |bindings: &[ExternalRoleBinding], now, seq, head| {
                valid_controller_signature_count(
                    &ssh_set,
                    &signed,
                    bindings,
                    at(now),
                    at(seq),
                    at(head),
                    DurationMs::from_millis(10),
                    None,
                )
            };
            assert_eq!(count(&[], 500, 500, 500), Ok(0));
            assert_eq!(count(std::slice::from_ref(&binding), 500, 500, 500), Ok(1));
            assert_eq!(
                count(std::slice::from_ref(&binding), 1000, 1000, 1000),
                Ok(0)
            );
            // The log's clock may be a minute ahead, and no more (§3.9).
            assert_eq!(
                count(std::slice::from_ref(&binding), 500, 500, 60_500),
                Ok(1)
            );
            assert_eq!(
                count(std::slice::from_ref(&binding), 500, 500, 60_501),
                Err(IdentityError::PolicyInputStale)
            );
            assert_eq!(
                count(std::slice::from_ref(&binding), 500, 500, 1),
                Err(IdentityError::PolicyInputStale)
            );
            let mut revoked = binding;
            let revocation = revoked.revocation_statement(None).unwrap();
            revoked
                .revoke_by_controllers(
                    &revocation,
                    &[(
                        KeyMaterial::Ed25519(controller.verifying_key())
                            .id()
                            .unwrap(),
                        ControllerSignature::Ed25519(
                            controller.sign(BINDING_REVOCATION, &revocation).unwrap(),
                        ),
                    )],
                    &set,
                    &[],
                    at(400),
                    at(400),
                    at(400),
                    DurationMs::from_hours(1),
                    None,
                )
                .unwrap();
            assert_eq!(count(std::slice::from_ref(&revoked), 500, 500, 500), Ok(0));
            let revocation = revoked.revocation_statement(None).unwrap();
            revoked
                .revoke_by_controllers(
                    &revocation,
                    &[(
                        KeyMaterial::Ed25519(controller.verifying_key())
                            .id()
                            .unwrap(),
                        ControllerSignature::Ed25519(
                            controller.sign(BINDING_REVOCATION, &revocation).unwrap(),
                        ),
                    )],
                    &set,
                    &[],
                    at(600),
                    at(600),
                    at(600),
                    DurationMs::from_hours(1),
                    None,
                )
                .unwrap();
            assert_eq!(count(&[revoked], 500, 500, 500), Ok(0));
        }
    }
}
