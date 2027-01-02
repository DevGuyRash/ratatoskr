use proptest::prelude::*;
use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_proto::{ControllerKeyId, RoleBinding};
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, OrgId, PrincipalId, Timestamp,
};

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
fn principal_id() -> PrincipalId {
    PrincipalId::from_bytes([50; 16])
}
struct Fixture {
    binding: ExternalRoleBinding,
    controllers: ControllerSet,
    controller: SigningKey,
    /// The set's second key: with `controller`, the two keys that put a binding in force at
    /// once (F1); one key alone puts it in force only after the objection window.
    cosigner: SigningKey,
    principal: Principal,
    device: SigningKey,
    recovery: SigningKey,
    issuer: SigningKey,
    external: SigningKey,
    authority: IdentityAuthorityKeyCertificate,
    root: OrgRoot,
}
fn fixture() -> Fixture {
    let mut rng = SeededRng::from_u64(804);
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    let external = SigningKey::generate(&mut rng, KeyClass::Controller);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let issuer = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let cosigner = SigningKey::generate(&mut rng, KeyClass::Controller);
    let org = OrgId::from_bytes([2; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        issuer.verifying_key(),
        at(1),
        at(1_000_000_000),
        &root_key,
    )
    .unwrap();
    let id = DeviceId::from_bytes([3; 16]);
    let devices = DeviceSet::from_initial(
        Signed::sign(
            DeviceCertificate {
                principal: principal_id(),
                device: id,
                device_key: device.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(id),
                issued_at: at(1),
            },
            &device,
        )
        .unwrap(),
        &device.verifying_key(),
        Some(recovery.verifying_key()),
    )
    .unwrap();
    let controllers = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(controller.verifying_key()),
            KeyMaterial::Ed25519(cosigner.verifying_key()),
        ],
        1,
        1,
    )
    .unwrap();
    let principal = Principal::from_verified(
        &Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: None,
                principal_id: principal_id(),
                org,
                kind: PrincipalKind::Human,
                handle: None,
                controller_set: Some(controllers.clone()),
                objection_windows: Default::default(),
                issued_at: at(1),
                expiry: at(1_000_000_000),
            },
            &issuer,
        )
        .unwrap(),
        &authority,
        &root,
        at(2),
        devices,
    )
    .unwrap();
    let key = KeyMaterial::ExternalEd25519(external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        principal_id(),
        key.clone(),
        at(1),
        at(900_000_000),
        &controller,
        &external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key,
                role: BindingRole::Controller,
                validity_start: at(1),
                expiry: at(900_000_000),
                status_sources: vec!["https://keys.example/status".into()],
            }),
        },
        &[&controller, &cosigner],
    )
    .unwrap();
    let binding = ExternalRoleBinding::new_verified_ed25519(
        principal_id(),
        BindingRole::Controller,
        attestation,
        &controllers,
        &[],
        &authorization,
        &external.verifying_key(),
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    Fixture {
        binding,
        controllers,
        controller,
        cosigner,
        principal,
        device,
        recovery,
        issuer,
        external,
        authority,
        root,
    }
}
fn proof(
    key: &SigningKey,
    statement: &BindingRevocation,
) -> Vec<(ControllerKeyId, ControllerSignature)> {
    vec![(
        KeyMaterial::Ed25519(key.verifying_key()).id().unwrap(),
        ControllerSignature::Ed25519(key.sign(BINDING_REVOCATION, statement).unwrap()),
    )]
}

fn renewal(
    f: &Fixture,
    start: u64,
    expiry: u64,
) -> (IdentityAttestation, SignedControllerStatement) {
    let key = KeyMaterial::ExternalEd25519(f.external.verifying_key());
    let attestation = IdentityAttestation::sign_ed25519(
        principal_id(),
        key.clone(),
        at(start),
        at(expiry),
        &f.controller,
        &f.external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key,
                role: BindingRole::Controller,
                validity_start: at(start),
                expiry: at(expiry),
                status_sources: f.binding.status_sources().to_vec(),
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    (attestation, authorization)
}

#[test]
fn p3_future_renewal_cannot_suspend_the_grant_or_prevent_revocation() {
    let mut f = fixture();
    let (attestation, authorization) = renewal(&f, 900, 900_000_001);
    let before = f.binding.clone();
    let error = f
        .binding
        .renew(
            at(900),
            at(900_000_001),
            attestation,
            &f.controllers,
            &[],
            &authorization,
            None,
            at(300),
            None,
            at(300),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(
        rtk_types::HasOutcome::outcome(&error).to_string(),
        "policy-denied"
    );
    assert_eq!(f.binding, before);
    revoke_and_check_no_authority(&mut f, 400);
}

fn revoke_and_check_no_authority(f: &mut Fixture, sequenced: u64) {
    let revocation = f.binding.revocation_statement(None).unwrap();
    f.binding
        .revoke_by_controllers(
            &revocation,
            &proof(&f.controller, &revocation),
            &f.controllers,
            &[],
            at(sequenced),
            at(500),
            at(500),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(f.binding.revoked_at(), Some(at(sequenced)));
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::ExternalEd25519(f.external.verifying_key())],
        1,
        1,
    )
    .unwrap();
    let signed = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([7; 16]),
            },
        },
        &[&f.external],
    )
    .unwrap();
    assert_eq!(
        valid_controller_signature_count(
            &set,
            &signed,
            std::slice::from_ref(&f.binding),
            at(1000),
            at(1000),
            at(1000),
            DurationMs::from_hours(1),
            None,
        ),
        Ok(0)
    );
}

#[test]
fn p4_earlier_sequenced_revocation_survives_an_already_applied_renewal() {
    let mut f = fixture();
    let original_id = f.binding.binding_id().unwrap();
    let (attestation, authorization) = renewal(&f, 450, 900_000_001);
    f.binding
        .renew(
            at(450),
            at(900_000_001),
            attestation,
            &f.controllers,
            &[],
            &authorization,
            None,
            at(450),
            None,
            at(450),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
    assert_eq!(f.binding.binding_id().unwrap(), original_id);
    revoke_and_check_no_authority(&mut f, 400);
}

#[test]
fn p5_earlier_sequenced_signature_survives_an_on_time_renewal() {
    let mut f = fixture();
    let set = ControllerSet::new(1, vec![f.binding.key().clone()], 1, 1).unwrap();
    let signed = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([7; 16]),
            },
        },
        &[&f.external],
    )
    .unwrap();
    let count = |binding: &ExternalRoleBinding, sequenced| {
        valid_controller_signature_count(
            &set,
            &signed,
            std::slice::from_ref(binding),
            at(500),
            at(sequenced),
            at(500),
            DurationMs::from_hours(1),
            None,
        )
    };
    assert_eq!(count(&f.binding, 300), Ok(1));
    assert_eq!(count(&f.binding, 0), Ok(0));
    let original_id = f.binding.binding_id().unwrap();
    let (attestation, authorization) = renewal(&f, 450, 900_000_001);
    f.binding
        .renew(
            at(450),
            at(900_000_001),
            attestation,
            &f.controllers,
            &[],
            &authorization,
            None,
            at(450),
            None,
            at(450),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
    assert_eq!(f.binding.binding_id().unwrap(), original_id);
    assert_eq!(f.binding.validity_start(), at(450));
    assert_eq!(count(&f.binding, 300), Ok(1));
    assert_eq!(count(&f.binding, 0), Ok(0));
}

#[test]
fn p6_earlier_sequenced_veto_survives_an_on_time_renewal() {
    let mut f = fixture();
    let set = ControllerSet::new(
        1,
        vec![
            KeyMaterial::Ed25519(f.controller.verifying_key()),
            f.binding.key().clone(),
        ],
        1,
        2,
    )
    .unwrap();
    let proposal = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(100),
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                proposed_at: at(100),
                change: ControllerSetChange::RemoveKey(f.binding.key().id().unwrap()),
            },
        },
        &[&f.controller],
    )
    .unwrap();
    let veto = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(300),
            body: ControllerStatementBody::Veto {
                change: proposal.digest().unwrap(),
            },
        },
        &[&f.external],
    )
    .unwrap();
    let evaluate = |binding: &ExternalRoleBinding, now, vetoes: &[_]| {
        evaluate_controller_change(
            &set,
            &proposal,
            principal_id(),
            at(now),
            at(100),
            DurationMs::from_hours(24),
            vetoes,
            None,
            &[],
            &[],
            f.principal.devices(),
            &[],
            std::slice::from_ref(binding),
            at(now),
            DurationMs::from_hours(1),
            None,
        )
    };
    assert!(matches!(
        evaluate(&f.binding, 100, &[]),
        Ok(ControllerEvaluation::Pending(_))
    ));
    let end = 100 + 24 * 3_600_000;
    let vetoes = [(veto, at(300).into())];
    assert_eq!(
        evaluate(&f.binding, end, &vetoes),
        Ok(ControllerEvaluation::Vetoed)
    );
    let (attestation, authorization) = renewal(&f, 450, 900_000_001);
    f.binding
        .renew(
            at(450),
            at(900_000_001),
            attestation,
            &f.controllers,
            &[],
            &authorization,
            None,
            at(450),
            None,
            at(450),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        evaluate(&f.binding, end, &vetoes),
        Ok(ControllerEvaluation::Vetoed)
    );
    assert!(matches!(
        evaluate(&f.binding, end, &[]),
        Ok(ControllerEvaluation::Applied(_))
    ));
}

#[test]
fn status_observed_before_renewal_remains_valid_for_the_same_grant() {
    let mut f = fixture();
    let mut in_order = f.binding.clone();
    let update = Signed::sign(
        BindingStatusUpdate {
            principal: principal_id(),
            binding: f.binding.binding_id().unwrap(),
            sources: f.binding.status_sources().to_vec(),
            polled_at: at(300),
        },
        &f.issuer,
    )
    .unwrap();
    in_order
        .update_status(
            &update,
            &f.principal,
            &f.authority,
            &f.root,
            at(400),
            at(500),
        )
        .unwrap();
    let (attestation, authorization) = renewal(&f, 450, 900_000_001);
    for binding in [&mut in_order, &mut f.binding] {
        binding
            .renew(
                at(450),
                at(900_000_001),
                attestation.clone(),
                &f.controllers,
                &[],
                &authorization,
                None,
                at(450),
                None,
                at(450),
                DurationMs::from_hours(1),
                None,
                None,
            )
            .unwrap();
    }
    f.binding
        .update_status(
            &update,
            &f.principal,
            &f.authority,
            &f.root,
            at(400),
            at(500),
        )
        .unwrap();
    assert_eq!(f.binding.status_high_water(), Some(at(300)));
    assert_eq!(f.binding, in_order);
}

#[test]
fn passkey_adapter_evidence_is_bound_to_the_exact_statement_and_assertion() {
    use rtk_proto::Statement;
    use serde::Serialize;
    // This tests the identity/crypto adapter contract, not a WebAuthn implementation.
    struct ExpectedChallenge(Vec<[u8; 32]>);
    impl WebAuthnVerifier for ExpectedChallenge {
        fn verify(
            &self,
            credential: &[u8],
            cose: &[u8],
            challenge: [u8; 32],
            auth: &[u8],
            json: &[u8],
            signature: &[u8],
        ) -> Result<(), IdentityError> {
            if self.0.contains(&challenge)
                && credential == [1]
                && cose == [2]
                && auth == [3]
                && json == [4]
                && signature == [5]
            {
                Ok(())
            } else {
                Err(IdentityError::SignatureInvalid)
            }
        }
    }
    #[derive(Clone, Serialize)]
    struct Body {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let f = fixture();
    let key = KeyMaterial::Passkey {
        credential_id: vec![1],
        cose_key: vec![2],
    };
    let assertion = ControllerSignature::WebAuthn {
        authenticator_data: vec![3],
        client_data_json: vec![4],
        signature: vec![5],
    };
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let body = Body {
        principal: principal_id(),
        key: key.clone(),
        validity_start: at(1),
        expiry: at(1000),
        direction: "controller-to-external",
    };
    let attestation = IdentityAttestation::from_signatures(
        principal_id(),
        key.clone(),
        at(1),
        at(1000),
        AttestationSignature::Ed25519(f.controller.sign(class, &body).unwrap()),
        AttestationSignature::WebAuthn(assertion.clone()),
        None,
    )
    .unwrap();
    let verifier = ExpectedChallenge(vec![rtk_crypto::sha256(
        &rtk_crypto::signed_bytes(
            class,
            &Body {
                direction: "external-to-controller",
                ..body
            },
        )
        .unwrap(),
    )]);
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key: key.clone(),
                role: BindingRole::Controller,
                validity_start: at(1),
                expiry: at(1000),
                status_sources: vec![],
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    assert!(
        ExternalRoleBinding::new_verified_passkey(
            attestation.clone(),
            &f.controllers,
            &[],
            &authorization,
            &ExpectedChallenge(vec![[0; 32]]),
            at(2),
            None,
            at(2),
            DurationMs::from_hours(1)
        )
        .is_err()
    );
    let binding = ExternalRoleBinding::new_verified_passkey(
        attestation,
        &f.controllers,
        &[],
        &authorization,
        &verifier,
        at(2),
        None,
        at(2),
        DurationMs::from_hours(1),
    )
    .unwrap();
    let set = ControllerSet::new(1, vec![key.clone()], 1, 1).unwrap();
    let statement = SignedControllerStatement {
        statement: ControllerStatement {
            principal: principal_id(),
            signed_at: at(3),
            body: ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([7; 16]),
            },
        },
        signatures: vec![(key.id().unwrap(), assertion.clone())],
    };
    let mut second = statement.clone();
    second.statement.signed_at = at(4);
    let verifier = ExpectedChallenge(
        [&statement, &second]
            .into_iter()
            .map(|signed| {
                rtk_crypto::sha256(
                    &rtk_crypto::signed_bytes(
                        signed.statement.statement_class(),
                        &signed.statement,
                    )
                    .unwrap(),
                )
            })
            .collect(),
    );
    let count = |signed: &SignedControllerStatement, verifier: Option<&dyn WebAuthnVerifier>| {
        valid_controller_signature_count(
            &set,
            signed,
            std::slice::from_ref(&binding),
            at(5),
            at(5),
            at(5),
            DurationMs::from_hours(1),
            verifier,
        )
    };
    let before = binding.clone();
    assert_eq!(
        count(&statement, None).unwrap_err().outcome().to_string(),
        "policy-input-stale"
    );
    // Evaluating one assertion cannot overwrite evidence for another statement.
    for signed in [&statement, &second, &statement] {
        assert_eq!(count(signed, Some(&verifier)), Ok(1));
    }
    let mut mutated = statement.clone();
    mutated.statement.signed_at = at(6);
    assert_eq!(count(&mutated, Some(&verifier)), Ok(0));
    mutated = statement.clone();
    mutated.signatures[0].1 = ControllerSignature::WebAuthn {
        authenticator_data: vec![3],
        client_data_json: vec![4],
        signature: vec![6],
    };
    assert_eq!(count(&mutated, Some(&verifier)), Ok(0));
    assert_eq!(binding, before);

    // A valid renewal proof cannot suspend the live grant until a future start (T-ROT-7).
    let body = Body {
        principal: principal_id(),
        key: key.clone(),
        validity_start: at(900),
        expiry: at(1100),
        direction: "controller-to-external",
    };
    let attestation = IdentityAttestation::from_signatures(
        principal_id(),
        key.clone(),
        body.validity_start,
        body.expiry,
        AttestationSignature::Ed25519(f.controller.sign(class, &body).unwrap()),
        AttestationSignature::WebAuthn(assertion),
        None,
    )
    .unwrap();
    let verifier = ExpectedChallenge(vec![rtk_crypto::sha256(
        &rtk_crypto::signed_bytes(
            class,
            &Body {
                direction: "external-to-controller",
                ..body
            },
        )
        .unwrap(),
    )]);
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(300),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key,
                role: BindingRole::Controller,
                validity_start: at(900),
                expiry: at(1100),
                status_sources: vec![],
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    let mut renewed = binding.clone();
    assert_eq!(
        renewed
            .renew_passkey(
                attestation.clone(),
                &f.controllers,
                &[],
                &authorization,
                &verifier,
                at(300),
                None,
                at(300),
                DurationMs::from_hours(1),
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(renewed, binding);
    // So it is where the journal holds it at 300, however late it is verified.
    assert_eq!(
        renewed
            .renew_passkey(
                attestation.clone(),
                &f.controllers,
                &[],
                &authorization,
                &verifier,
                at(950),
                Some(JournalPoint {
                    at: at(300),
                    position: 2,
                }),
                at(950),
                DurationMs::from_hours(1),
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(renewed, binding);
    renewed
        .renew_passkey(
            attestation.clone(),
            &f.controllers,
            &[],
            &authorization,
            &verifier,
            at(900),
            None,
            at(900),
            DurationMs::from_hours(1),
        )
        .unwrap();
    assert_eq!(renewed.binding_id(), binding.binding_id());
    assert_eq!(renewed.expiry(), at(1100));
    // The journal holds the renewal at 900: verified at 1050, after the old expiry at 1000, it
    // renews the binding as it did when verified at once (§4.11).
    let mut caught_up = binding.clone();
    caught_up
        .renew_passkey(
            attestation,
            &f.controllers,
            &[],
            &authorization,
            &verifier,
            at(1050),
            Some(JournalPoint {
                at: at(900),
                position: 3,
            }),
            at(1050),
            DurationMs::from_hours(1),
        )
        .unwrap();
    assert_eq!(caught_up.expiry(), at(1100));
}

#[test]
fn every_external_issuance_path_requires_an_external_ed25519_declaration() {
    let f = fixture();
    let before = (f.controllers.clone(), f.principal.devices().clone());
    for key in [
        KeyMaterial::Ed25519(f.external.verifying_key()),
        KeyMaterial::ExternalEd25519(f.external.verifying_key()),
    ] {
        let attestation = IdentityAttestation::sign_ed25519(
            principal_id(),
            key.clone(),
            at(1),
            at(1000),
            &f.controller,
            &f.external,
            None,
        )
        .unwrap();
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: principal_id(),
                signed_at: at(1),
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    key: key.clone(),
                    role: BindingRole::Controller,
                    validity_start: at(1),
                    expiry: at(1000),
                    status_sources: vec![],
                }),
            },
            &[&f.controller, &f.cosigner],
        )
        .unwrap();
        let by_controllers = ExternalRoleBinding::new_verified_external(
            principal_id(),
            BindingRole::Controller,
            attestation.clone(),
            &f.controllers,
            &[],
            &authorization,
            None,
            at(2),
            None,
            at(2),
            DurationMs::from_hours(1),
            None,
            None,
        );
        let by_device_and_recovery = ExternalRoleBinding::new_verified_by_device_and_recovery(
            attestation,
            &f.controllers,
            &[],
            &authorization.statement,
            f.principal.devices(),
            &f.device
                .sign(DEVICE_ROLE_BINDING_AUTHORIZATION, &authorization.statement)
                .unwrap(),
            &f.recovery
                .sign(
                    RECOVERY_ROLE_BINDING_AUTHORIZATION,
                    &authorization.statement,
                )
                .unwrap(),
            None,
            at(2),
            at(2),
            DurationMs::from_hours(1),
            None,
            None,
        );
        for result in [by_controllers, by_device_and_recovery] {
            if matches!(key, KeyMaterial::Ed25519(_)) {
                assert_eq!(result.unwrap_err().outcome().to_string(), "policy-denied");
            } else {
                assert_eq!(result.unwrap().key(), &key);
            }
        }
        assert_eq!(
            (f.controllers.clone(), f.principal.devices().clone()),
            before
        );
    }
}

#[test]
fn external_controllers_authorize_bindings_only_while_their_own_role_is_live() {
    let mut f = fixture();
    let mut rng = SeededRng::from_u64(811);
    let new_external = SigningKey::generate(&mut rng, KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(new_external.verifying_key());
    let set = ControllerSet::new(
        1,
        vec![KeyMaterial::ExternalEd25519(f.external.verifying_key())],
        1,
        1,
    )
    .unwrap();
    // One key of the set authorizes the binding, so it comes into force only after the
    // objection window, which it outlives (F1).
    let attestation = IdentityAttestation::sign_ed25519(
        principal_id(),
        material.clone(),
        at(10),
        at(300_000_000),
        &f.external,
        &new_external,
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(10),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key: material,
                role: BindingRole::Controller,
                validity_start: at(10),
                expiry: at(300_000_000),
                status_sources: vec![],
            }),
        },
        &[&f.external],
    )
    .unwrap();
    // A fresh head can precede a space statement's sequencing time.
    let create = |binding: &ExternalRoleBinding, now| {
        ExternalRoleBinding::new_verified_ed25519(
            principal_id(),
            BindingRole::Controller,
            attestation.clone(),
            &set,
            std::slice::from_ref(binding),
            &authorization,
            &new_external.verifying_key(),
            at(now),
            None,
            at(now - 1),
            DurationMs::from_hours(1),
            None,
            None,
        )
    };
    assert!(create(&f.binding, 10).is_ok());
    let statement = f.binding.revocation_statement(None).unwrap();
    f.binding
        .revoke_by_controllers(
            &statement,
            &proof(&f.controller, &statement),
            &f.controllers,
            &[],
            at(11),
            at(11),
            at(11),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(
        create(&f.binding, 12).unwrap_err(),
        IdentityError::PolicyDenied
    );
}

#[test]
fn revocation_needs_threshold_or_both_device_and_recovery_and_never_narrows_compromise() {
    let mut f = fixture();
    let original = f.binding.clone();
    let statement = f.binding.revocation_statement(Some(at(10))).unwrap();
    let mut rng = SeededRng::from_u64(805);
    let other = SigningKey::generate(&mut rng, KeyClass::Controller);
    let two = ControllerSet::new(
        2,
        vec![
            KeyMaterial::Ed25519(f.controller.verifying_key()),
            KeyMaterial::Ed25519(other.verifying_key()),
        ],
        1,
        2,
    )
    .unwrap();
    let mut signatures = proof(&f.controller, &statement);
    signatures.extend(signatures.clone());
    assert_eq!(
        f.binding.revoke_by_controllers(
            &statement,
            &signatures,
            &two,
            &[],
            at(20),
            at(20),
            at(20),
            DurationMs::from_hours(1),
            None,
        ),
        Err(IdentityError::PolicyDenied)
    );
    assert_eq!(f.binding, original);
    signatures.extend(proof(&other, &statement));
    f.binding
        .revoke_by_controllers(
            &statement,
            &signatures,
            &two,
            &[],
            at(20),
            at(20),
            at(20),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert!(f.binding.statement_is_suspect(at(15)));
    let replay = f.binding.revocation_statement(Some(at(15))).unwrap();
    f.binding
        .revoke_by_controllers(
            &replay,
            &proof(&f.controller, &replay),
            &f.controllers,
            &[],
            at(30),
            at(30),
            at(30),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(f.binding.revoked_at(), Some(at(20)));
    assert_eq!(f.binding.compromised_since(), Some(at(10)));

    let mut binding = original.clone();
    let device_sig = f
        .device
        .sign(DEVICE_BINDING_REVOCATION, &statement)
        .unwrap();
    let recovery_sig = f
        .recovery
        .sign(RECOVERY_BINDING_REVOCATION, &statement)
        .unwrap();
    assert_eq!(
        binding.revoke_by_device_and_recovery(
            &statement,
            f.principal.devices(),
            &device_sig,
            &Signature::from_bytes(&[0; 64]),
            at(20).into(),
            at(20)
        ),
        Err(IdentityError::SignatureInvalid)
    );
    assert_eq!(binding, original);
    assert_eq!(
        binding
            .revoke_by_device_and_recovery(
                &statement,
                f.principal.devices(),
                &Signature::from_bytes(&[0; 64]),
                &recovery_sig,
                at(20).into(),
                at(20)
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "signature-invalid"
    );
    assert_eq!(binding, original);
    binding
        .revoke_by_device_and_recovery(
            &statement,
            f.principal.devices(),
            &device_sig,
            &recovery_sig,
            at(20).into(),
            at(20),
        )
        .unwrap();
    assert_eq!(binding.revoked_at(), Some(at(20)));
}

#[test]
fn signed_status_updates_are_bound_monotone_and_do_not_resurrect_a_role() {
    let mut f = fixture();
    assert_eq!(f.binding.status_high_water(), None);
    // Issuance alone does not prove a successful poll.
    assert_eq!(
        f.binding.state(
            at(2),
            DurationMs::from_hours(24),
            at(2),
            at(2),
            DurationMs::from_hours(1)
        ),
        Ok(BindingState::ExternalStatusStale)
    );
    assert_eq!(
        BindingState::ExternalStatusStale.as_str(),
        "external-status-stale"
    );
    assert_eq!(BindingState::Suspect.as_str(), "suspect");
    let now = 100_000_000;
    assert_eq!(
        f.binding.state(
            at(now),
            DurationMs::from_hours(24),
            at(now),
            at(now),
            DurationMs::from_hours(1)
        ),
        Ok(BindingState::ExternalStatusStale)
    );
    let update = BindingStatusUpdate {
        principal: principal_id(),
        binding: f.binding.binding_id().unwrap(),
        sources: f.binding.status_sources().to_vec(),
        polled_at: at(now),
    };
    let signed = Signed::sign(update.clone(), &f.issuer).unwrap();
    f.binding
        .update_status(
            &signed,
            &f.principal,
            &f.authority,
            &f.root,
            at(now),
            at(now),
        )
        .unwrap();
    assert_eq!(
        f.binding.state(
            at(now),
            DurationMs::from_hours(24),
            at(now),
            at(now),
            DurationMs::from_hours(1)
        ),
        Ok(BindingState::Live)
    );
    assert_eq!(f.binding.status_high_water(), Some(at(now)));
    let current = f.binding.clone();
    for change in 0..5 {
        let mut bad = update.clone();
        match change {
            0 => bad.polled_at = at(now - 1),
            1 => bad.polled_at = at(now + 1),
            2 => bad.binding = [0; 32],
            3 => bad.principal = PrincipalId::from_bytes([0; 16]),
            _ => bad.sources.clear(),
        }
        assert!(
            f.binding
                .update_status(
                    &Signed::sign(bad, &f.issuer).unwrap(),
                    &f.principal,
                    &f.authority,
                    &f.root,
                    at(now),
                    at(now)
                )
                .is_err()
        );
        assert_eq!(f.binding, current);
    }
    let mut forged = signed.clone();
    forged.signature = Signature::from_bytes(&[0; 64]);
    assert_eq!(
        f.binding.update_status(
            &forged,
            &f.principal,
            &f.authority,
            &f.root,
            at(now),
            at(now)
        ),
        Err(IdentityError::SignatureInvalid)
    );
    let revoke = Signed::sign(
        ReidentifiedBindingRevocation(f.binding.revocation_statement(None).unwrap()),
        &f.issuer,
    )
    .unwrap();
    f.binding
        .revoke_by_reidentification(
            &revoke,
            &f.principal,
            &f.authority,
            &f.root,
            at(now),
            at(now),
        )
        .unwrap();
    f.binding
        .update_status(
            &signed,
            &f.principal,
            &f.authority,
            &f.root,
            at(now),
            at(now),
        )
        .unwrap();
    assert_eq!(
        f.binding.state(
            at(now),
            DurationMs::from_hours(24),
            at(now),
            at(now),
            DurationMs::from_hours(1)
        ),
        Ok(BindingState::Revoked)
    );
}

proptest! {
    #[test]
    fn untrusted_revocation_packets_cannot_revoke_an_unrelated_key(bytes in proptest::collection::vec(any::<u8>(), 0..1024)) {
        let certificate = include_str!("fixtures/lifecycle-public.asc");
        let cert = rtk_crypto::OpenPgpCert::from_armored(certificate).unwrap();
        let key = KeyMaterial::OpenPgp { primary: cert.fingerprint(), fingerprint: cert.fingerprint() };
        let input = String::from_utf8_lossy(&bytes);
        prop_assert!(verify_openpgp_revocation(&key, certificate, &input, at(1_700_000_200_000)).is_err());
        prop_assert!(verify_openpgp_revocation(&key, &input, include_str!("fixtures/lifecycle-revocation.asc"), at(1_700_000_200_000)).is_err());
    }
    #[test]
    fn reordered_signed_status_never_rolls_back_the_high_water(polls in proptest::collection::vec(2u64..100_000, 1..25)) {
        let mut f = fixture();
        let mut high = 0;
        for poll in polls {
            let update = Signed::sign(BindingStatusUpdate { principal: principal_id(), binding: f.binding.binding_id().unwrap(), sources: f.binding.status_sources().to_vec(), polled_at: at(poll) }, &f.issuer).unwrap();
            let result = f.binding.update_status(&update, &f.principal, &f.authority, &f.root, at(100_000), at(100_000));
            prop_assert_eq!(result.is_ok(), poll >= high);
            high = high.max(poll);
            prop_assert_eq!(f.binding.status_high_water(), Some(at(high)));
        }
    }
}

#[test]
fn openpgp_controller_signs_until_self_authenticating_compromise_revocation() {
    use serde::Serialize;
    #[derive(Serialize)]
    struct Body<'a> {
        principal: PrincipalId,
        key: &'a KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let f = fixture();
    let cert_text = include_str!("fixtures/lifecycle-public.asc");
    let cert = rtk_crypto::OpenPgpCert::from_armored(cert_text).unwrap();
    let fingerprint = cert.fingerprint();
    let key = KeyMaterial::OpenPgp {
        fingerprint: fingerprint.clone(),
        primary: fingerprint.clone(),
    };
    let start = at(1_700_000_000_000);
    let expiry = at(1_700_086_400_000);
    let body = Body {
        principal: principal_id(),
        key: &key,
        validity_start: start,
        expiry,
        direction: "controller-to-external",
    };
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let attestation = IdentityAttestation::from_signatures(
        principal_id(),
        key.clone(),
        start,
        expiry,
        AttestationSignature::Ed25519(f.controller.sign(class, &body).unwrap()),
        AttestationSignature::OpenPgp {
            signer: fingerprint.clone(),
            armored: include_str!("fixtures/lifecycle-attestation.asc").into(),
        },
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: start,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key: key.clone(),
                role: BindingRole::Controller,
                validity_start: start,
                expiry,
                status_sources: vec![],
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    let mut binding = ExternalRoleBinding::new_verified_external(
        principal_id(),
        BindingRole::Controller,
        attestation,
        &f.controllers,
        &[],
        &authorization,
        Some((&cert, &fingerprint)),
        start,
        None,
        start,
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    binding.attach_openpgp_certificate(cert_text).unwrap();
    let statement = SignedControllerStatement {
        statement: ControllerStatement {
            principal: principal_id(),
            signed_at: at(1_700_000_020_000),
            body: ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([51; 16]),
            },
        },
        signatures: vec![(
            key.id().unwrap(),
            ControllerSignature::OpenPgp(
                include_bytes!("fixtures/lifecycle-controller.asc").to_vec(),
            ),
        )],
    };
    let set = ControllerSet::new(1, vec![key.clone()], 1, 1).unwrap();
    let count = |binding: &ExternalRoleBinding, signed: &SignedControllerStatement, time| {
        valid_controller_signature_count(
            &set,
            signed,
            std::slice::from_ref(binding),
            at(time),
            at(time),
            at(time),
            DurationMs::from_hours(1),
            None,
        )
    };
    assert_eq!(count(&binding, &statement, 1_700_000_030_000), Ok(1));
    let mut changed = statement.clone();
    changed.statement.signed_at = start;
    assert_eq!(count(&binding, &changed, 1_700_000_030_000), Ok(0));
    for (sequenced, now) in [
        (1_700_000_000_000 - 1, 1_700_000_200_000),
        (1_700_000_200_001, 1_700_000_200_000),
    ] {
        let before = binding.clone();
        assert_eq!(
            binding
                .revoke_by_openpgp(
                    cert_text,
                    include_str!("fixtures/lifecycle-revocation.asc"),
                    at(sequenced),
                    at(now)
                )
                .unwrap_err()
                .outcome()
                .to_string(),
            "policy-denied"
        );
        assert_eq!(binding, before);
    }
    let unchanged = binding.clone();
    assert!(
        binding
            .revoke_by_openpgp(
                cert_text,
                include_str!("fixtures/lifecycle-controller.asc"),
                at(1_700_000_200_000),
                at(1_700_000_200_000)
            )
            .is_err()
    );
    assert_eq!(binding, unchanged);
    binding
        .revoke_by_openpgp(
            cert_text,
            include_str!("fixtures/lifecycle-revocation.asc"),
            at(1_700_000_200_000),
            at(1_700_000_200_000),
        )
        .unwrap();
    assert_eq!(binding.compromised_since(), Some(at(1_700_000_100_000)));
    assert!(binding.statement_is_suspect(at(1_700_000_150_000)));
    assert_eq!(count(&binding, &statement, 1_700_000_200_000), Ok(0));
    // At a current head, the signature counts at the position it was sequenced (§4.11): before
    // the compromise range it stands, inside the range it is suspect, after the revocation it
    // is rejected.
    for (sequenced, counted) in [
        (1_700_000_030_000, 1),
        (1_700_000_150_000, 0),
        (1_700_000_200_001, 0),
    ] {
        assert_eq!(
            valid_controller_signature_count(
                &set,
                &statement,
                std::slice::from_ref(&binding),
                at(1_700_000_200_001),
                at(sequenced),
                at(1_700_000_200_001),
                DurationMs::from_hours(1),
                None,
            ),
            Ok(counted),
            "sequenced at {sequenced}"
        );
    }
    let unrelated = KeyMaterial::OpenPgp {
        fingerprint: vec![0; 20],
        primary: vec![0; 20],
    };
    assert!(
        verify_openpgp_revocation(
            &unrelated,
            cert_text,
            include_str!("fixtures/lifecycle-revocation.asc"),
            at(1_700_000_200_000)
        )
        .is_err()
    );
}

#[test]
fn revocation_and_status_reject_future_compromise_and_foreign_authority() {
    let mut f = fixture();
    let before = f.binding.clone();
    let revocation = f.binding.revocation_statement(Some(at(101))).unwrap();
    assert_eq!(
        f.binding
            .revoke_by_controllers(
                &revocation,
                &proof(&f.controller, &revocation),
                &f.controllers,
                &[],
                at(100),
                at(100),
                at(100),
                DurationMs::from_hours(1),
                None,
            )
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(f.binding, before);
    let status = Signed::sign(
        BindingStatusUpdate {
            principal: principal_id(),
            binding: f.binding.binding_id().unwrap(),
            sources: f.binding.status_sources().to_vec(),
            polled_at: at(0),
        },
        &f.issuer,
    )
    .unwrap();
    assert_eq!(
        f.binding
            .update_status(&status, &f.principal, &f.authority, &f.root, at(2), at(2))
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-input-stale"
    );
    assert_eq!(f.binding, before);
    let mut rng = SeededRng::from_u64(917);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let org = OrgId::from_bytes([99; 16]);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let authority = IdentityAuthorityKeyCertificate::sign(
        org,
        f.issuer.verifying_key(),
        at(1),
        at(1000),
        &root_key,
    )
    .unwrap();
    let revoke = Signed::sign(
        ReidentifiedBindingRevocation(f.binding.revocation_statement(None).unwrap()),
        &f.issuer,
    )
    .unwrap();
    assert_eq!(
        f.binding
            .revoke_by_reidentification(&revoke, &f.principal, &authority, &root, at(100), at(100))
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-denied"
    );
    assert_eq!(f.binding, before);
}

#[test]
fn reidentification_can_revoke_after_the_principal_credential_expires() {
    let mut f = fixture();
    let mut credential = f.principal.credential().clone();
    credential.expiry = at(100);
    let principal = Principal::from_verified(
        &Signed::sign(credential, &f.issuer).unwrap(),
        &f.authority,
        &f.root,
        at(2),
        f.principal.devices().clone(),
    )
    .unwrap();
    let revoke = Signed::sign(
        ReidentifiedBindingRevocation(f.binding.revocation_statement(None).unwrap()),
        &f.issuer,
    )
    .unwrap();
    f.binding
        .revoke_by_reidentification(&revoke, &principal, &f.authority, &f.root, at(101), at(101))
        .unwrap();
    assert_eq!(f.binding.revoked_at(), Some(at(101)));
}

#[test]
fn omitted_binding_never_restores_an_external_ed25519_controller() {
    let mut f = fixture();
    let set = ControllerSet::new(1, vec![f.binding.key().clone()], 1, 1).unwrap();
    let signed = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(10),
            body: ControllerStatementBody::Reveal {
                secret: rtk_types::SecretHandleId::from_bytes([7; 16]),
            },
        },
        &[&f.external],
    )
    .unwrap();
    let count = |bindings: &[ExternalRoleBinding]| {
        valid_controller_signature_count(
            &set,
            &signed,
            bindings,
            at(20),
            at(20),
            at(20),
            DurationMs::from_hours(1),
            None,
        )
    };
    assert_eq!(count(std::slice::from_ref(&f.binding)), Ok(1));
    let revoke = f.binding.revocation_statement(None).unwrap();
    f.binding
        .revoke_by_controllers(
            &revoke,
            &proof(&f.controller, &revoke),
            &f.controllers,
            &[],
            at(15),
            at(20),
            at(20),
            DurationMs::from_hours(1),
            None,
        )
        .unwrap();
    assert_eq!(count(std::slice::from_ref(&f.binding)), Ok(0));
    let before = (f.binding.clone(), set.clone());
    assert_eq!(count(&[]), Ok(0));
    assert_eq!((f.binding, set), before);
}

#[test]
fn subkey_revocation_cannot_revoke_a_different_signer() {
    let armored = include_str!("fixtures/revision-old.asc");
    let cert = rtk_crypto::OpenPgpCert::from_armored(armored).unwrap();
    let keys = cert.subkey_fingerprints();
    let key = |fingerprint| KeyMaterial::OpenPgp {
        fingerprint,
        primary: cert.fingerprint(),
    };
    let signature = include_str!("fixtures/subkey-revocation.asc");
    assert!(
        verify_openpgp_revocation(
            &key(keys[0].clone()),
            armored,
            signature,
            at(1_700_000_300_000)
        )
        .is_ok()
    );
    for other in [keys[1].clone(), cert.fingerprint()] {
        let material = key(other);
        let before = material.clone();
        assert_eq!(
            verify_openpgp_revocation(&material, armored, signature, at(1_700_000_300_000))
                .unwrap_err()
                .outcome()
                .to_string(),
            "signature-invalid"
        );
        assert_eq!(material, before);
    }
}

#[test]
fn openpgp_certificate_metadata_cannot_roll_back() {
    use serde::Serialize;
    #[derive(Serialize)]
    struct Body {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let f = fixture();
    let old = include_str!("fixtures/revision-old.asc");
    let newer = include_str!("fixtures/revision-new.asc");
    let cert = rtk_crypto::OpenPgpCert::from_armored(old).unwrap();
    let key = KeyMaterial::OpenPgp {
        fingerprint: cert.fingerprint(),
        primary: cert.fingerprint(),
    };
    let body = Body {
        principal: principal_id(),
        key: key.clone(),
        validity_start: at(1_700_000_000_000),
        expiry: at(1_700_086_400_000),
        direction: "controller-to-external",
    };
    let class = StatementClass::new(
        "ratatoskr.identity.identity-attestation",
        KeyClass::Controller,
    );
    let attestation = IdentityAttestation::from_signatures(
        principal_id(),
        key.clone(),
        body.validity_start,
        body.expiry,
        AttestationSignature::Ed25519(f.controller.sign(class, &body).unwrap()),
        AttestationSignature::OpenPgp {
            signer: cert.fingerprint(),
            armored: include_str!("fixtures/revision-attestation.asc").into(),
        },
        None,
    )
    .unwrap();
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: body.validity_start,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key: key.clone(),
                role: BindingRole::Controller,
                validity_start: body.validity_start,
                expiry: body.expiry,
                status_sources: vec![],
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    let mut binding = ExternalRoleBinding::new_verified_external(
        principal_id(),
        BindingRole::Controller,
        attestation,
        &f.controllers,
        &[],
        &authorization,
        Some((&cert, &cert.fingerprint())),
        at(1_700_000_300_000),
        None,
        at(1_700_000_300_000),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    binding.attach_openpgp_certificate(old).unwrap();
    binding.attach_openpgp_certificate(newer).unwrap();
    let before = binding.clone();
    assert_eq!(
        binding
            .attach_openpgp_certificate(old)
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-input-stale"
    );
    assert_eq!(binding, before);
    binding.attach_openpgp_certificate(newer).unwrap();
    assert_eq!(binding, before);
}

#[test]
fn openpgp_subkey_renewal_preserves_revocations_and_rejects_metadata_rollback() {
    use serde::Serialize;
    #[derive(Serialize)]
    struct Body {
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        direction: &'static str,
    }
    let f = fixture();
    let old = include_str!("fixtures/renewal-public.asc");
    let newer = include_str!("fixtures/renewal-refreshed.asc");
    let old_cert = rtk_crypto::OpenPgpCert::from_armored(old).unwrap();
    let cert = rtk_crypto::OpenPgpCert::from_armored(newer).unwrap();
    let signer = old_cert.subkey_fingerprints().remove(0);
    let key = KeyMaterial::OpenPgp {
        fingerprint: signer.clone(),
        primary: old_cert.fingerprint(),
    };
    // Only the subkey binding changed; a primary-metadata check cannot detect its rollback.
    assert_eq!(
        old_cert.has_older_signing_metadata_than(&cert, &old_cert.fingerprint()),
        Ok(false)
    );
    let proof = |start, expiry, external_signature: &str| {
        let body = Body {
            principal: principal_id(),
            key: key.clone(),
            validity_start: at(start),
            expiry: at(expiry),
            direction: "controller-to-external",
        };
        let attestation = IdentityAttestation::from_signatures(
            principal_id(),
            key.clone(),
            body.validity_start,
            body.expiry,
            AttestationSignature::Ed25519(
                f.controller
                    .sign(
                        StatementClass::new(
                            "ratatoskr.identity.identity-attestation",
                            KeyClass::Controller,
                        ),
                        &body,
                    )
                    .unwrap(),
            ),
            AttestationSignature::OpenPgp {
                signer: signer.clone(),
                armored: external_signature.to_owned(),
            },
            None,
        )
        .unwrap();
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: principal_id(),
                signed_at: body.validity_start,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    key: key.clone(),
                    role: BindingRole::Controller,
                    validity_start: body.validity_start,
                    expiry: body.expiry,
                    status_sources: vec![],
                }),
            },
            &[&f.controller, &f.cosigner],
        )
        .unwrap();
        (attestation, authorization)
    };
    let (attestation, authorization) = proof(
        1_700_000_020_000,
        1_700_086_400_000,
        include_str!("fixtures/renewal-attestation.asc"),
    );
    let mut binding = ExternalRoleBinding::new_verified_external(
        principal_id(),
        BindingRole::Controller,
        attestation,
        &f.controllers,
        &[],
        &authorization,
        Some((&old_cert, &signer)),
        at(1_700_000_200_000),
        None,
        at(1_700_000_200_000),
        DurationMs::from_hours(1),
        None,
        None,
    )
    .unwrap();
    binding.attach_openpgp_certificate(old).unwrap();
    binding.attach_openpgp_certificate(newer).unwrap();
    let before = binding.clone();
    assert_eq!(
        binding
            .attach_openpgp_certificate(old)
            .unwrap_err()
            .outcome()
            .to_string(),
        "policy-input-stale"
    );
    assert_eq!(binding, before);
    binding.attach_openpgp_certificate(newer).unwrap();
    assert_eq!(binding, before);

    let (attestation, authorization) = proof(
        1_700_000_450_000,
        1_700_086_401_000,
        include_str!("fixtures/renewal-attestation-renewed.asc"),
    );
    binding
        .renew(
            at(1_700_000_450_000),
            at(1_700_086_401_000),
            attestation,
            &f.controllers,
            &[],
            &authorization,
            Some((&cert, &signer)),
            at(1_700_000_450_000),
            None,
            at(1_700_000_450_000),
            DurationMs::from_hours(1),
            None,
            None,
        )
        .unwrap();
    assert_eq!(binding.binding_id(), before.binding_id());
    // The revocation was sequenced under the original grant, before the renewed start.
    binding
        .revoke_by_openpgp(
            newer,
            include_str!("fixtures/renewal-revocation.asc"),
            at(1_700_000_300_000),
            at(1_700_000_500_000),
        )
        .unwrap();
    assert_eq!(binding.revoked_at(), Some(at(1_700_000_300_000)));
    assert_eq!(
        binding.state(
            at(1_700_000_500_000),
            DurationMs::from_hours(1),
            at(1_700_000_500_000),
            at(1_700_000_500_000),
            DurationMs::from_hours(1),
        ),
        Ok(BindingState::Revoked)
    );
}

fn recovery_grant(f: &Fixture, expiry: Timestamp) -> (SignedControllerStatement, BindingEvidence) {
    let key = KeyMaterial::ExternalEd25519(f.external.verifying_key());
    let evidence = IdentityAttestation::sign_ed25519(
        principal_id(),
        key.clone(),
        at(1),
        expiry,
        &f.controller,
        &f.external,
        None,
    )
    .unwrap()
    .evidence(None, None);
    let authorization = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: principal_id(),
            signed_at: at(1),
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                key,
                role: BindingRole::RecoverySigner,
                validity_start: at(1),
                expiry,
                status_sources: vec!["https://keys.example/status".into()],
            }),
        },
        &[&f.controller, &f.cosigner],
    )
    .unwrap();
    (authorization, evidence)
}

#[test]
fn independent_recovery_role_can_remove_only_while_live_and_only_its_named_device() {
    let f = fixture();
    let expiry = at(900_000_000);
    let (authorization, evidence) = recovery_grant(&f, expiry);
    let device = DeviceId::from_bytes([3; 16]);
    let mut rng = SeededRng::from_u64(914);
    let delegate = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
    let mandate = RecoveryMandate {
        authorization,
        evidence,
        action: RecoveryAction::Remove(device),
        delegate: delegate.verifying_key(),
        next: Some(SigningKey::generate(&mut rng, KeyClass::RecoverySigner).verifying_key()),
    };
    let role = RecoveryRoleUse {
        signature: rtk_proto::ControllerSignature::Ed25519(
            f.external.sign(RECOVERY_MANDATE, &mandate).unwrap(),
        ),
        mandate,
    };
    let mut binding = role
        .verify(
            principal_id(),
            &RecoveryAction::Remove(device),
            at(2),
            &f.controllers,
            None,
        )
        .unwrap();
    assert!(
        role.verify(
            principal_id(),
            &RecoveryAction::Remove(DeviceId::from_bytes([4; 16])),
            at(2),
            &f.controllers,
            None,
        )
        .is_err()
    );
    let mut bounds = rtk_types::SecurityBounds::default();
    bounds
        .set(
            rtk_types::Param::KtMaxStaleness,
            rtk_types::defaults::Value::Duration(DurationMs::from_secs(1)),
        )
        .unwrap();
    let bindings = std::slice::from_ref(&binding);
    role.live(bindings, at(1002), at(2), &bounds).unwrap();
    assert_eq!(
        role.live(bindings, at(1003), at(2), &bounds),
        Err(IdentityError::PolicyInputStale)
    );
    let removal = Signed::sign(
        DeviceSetRecoveryRemoval {
            principal: principal_id(),
            device,
            removed_at: at(2),
            role: Some(Box::new(role)),
        },
        &delegate,
    )
    .unwrap();
    let set = f
        .principal
        .devices()
        .clone()
        .with_enrolled_controllers(f.principal.credential())
        .unwrap();
    let attempt = |binding: &ExternalRoleBinding, now| {
        let mut held = set.clone();
        held.remove_by_recovery_at(
            removal.clone(),
            &delegate.verifying_key(),
            now,
            std::slice::from_ref(binding),
            now,
        )
    };
    attempt(&binding, at(3)).unwrap();
    assert!(attempt(&binding, expiry).is_err());
    let revoke = binding.revocation_statement(None).unwrap();
    binding
        .record_journaled_revocation(&revoke, at(4).into())
        .unwrap();
    assert!(attempt(&binding, at(5)).is_err());
}

#[test]
fn recovery_role_objections_use_the_journal_position_even_when_read_after_expiry() {
    let f = fixture();
    let principal = principal_id();
    let expiry = at(900_000_000);
    let (authorization, evidence) = recovery_grant(&f, expiry);
    let mut credential = f.principal.credential().clone();
    let set = ControllerSet::new(1, f.controllers.keys().to_vec(), 1, 2).unwrap();
    credential.controller_set = Some(set.clone());
    let devices = f
        .principal
        .devices()
        .clone()
        .with_enrolled_controllers(&credential)
        .unwrap();
    let mut rng = SeededRng::from_u64(918);
    let proposed_at = at(899_999_990);
    let change = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal,
            signed_at: proposed_at,
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                proposed_at,
                change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                    SigningKey::generate(&mut rng, KeyClass::Controller).verifying_key(),
                )),
            },
        },
        &[&f.controller],
    )
    .unwrap();
    let delegate = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
    let digest = change.digest().unwrap();
    let mandate = RecoveryMandate {
        authorization: authorization.clone(),
        evidence: evidence.clone(),
        action: RecoveryAction::Object(digest),
        delegate: delegate.verifying_key(),
        next: None,
    };
    let role = RecoveryRoleUse {
        signature: ControllerSignature::Ed25519(
            f.external.sign(RECOVERY_MANDATE, &mandate).unwrap(),
        ),
        mandate,
    };
    let veto = Signed::sign(
        RecoveryControllerVeto {
            principal,
            change: digest,
            role: Some(Box::new(role)),
        },
        &delegate,
    )
    .unwrap();
    let now = at(900_000_001);
    let cx = IdentityContext {
        owner: principal,
        device_set: &devices,
        initial_set: &set,
        root: None,
        bindings: &[],
        kt_head_at: now,
        kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
        windows: &Default::default(),
        suspect: &[],
        recorded: &[],
        verifier: None,
    };
    let entry = |position, sequenced_at, event| JournaledIdentity {
        position,
        sequenced_at,
        event,
    };
    let mut entries = [
        entry(
            1,
            at(1),
            IdentityEvent::Record(IdentityRecord::BindingEvidence {
                principal,
                statement: authorization.digest().unwrap(),
                evidence,
            }),
        ),
        entry(2, at(2), IdentityEvent::Statement(authorization)),
        entry(3, proposed_at, IdentityEvent::Statement(change)),
        entry(
            4,
            at(899_999_999),
            IdentityEvent::Record(IdentityRecord::RecoveryVeto(veto)),
        ),
    ];
    let replay = |events: &[JournaledIdentity]| {
        replay_identity(events, &cx, now)
            .unwrap()
            .statements
            .last()
            .unwrap()
            .state
            .clone()
    };
    assert_eq!(replay(&entries), StatementState::Vetoed);
    assert!(matches!(replay(&entries[2..]), StatementState::Pending(_)));
    entries[3].sequenced_at = expiry;
    assert!(matches!(replay(&entries), StatementState::Pending(_)));
}
