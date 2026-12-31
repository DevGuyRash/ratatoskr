//! Objection-window decisions through the same public evaluators used during replay.
use rtk_crypto::SeededRng;
use rtk_identity::*;
use rtk_proto::ControllerStatementBody;
use rtk_types::{
    ClientClass, DeviceId, DurationMs, HasOutcome, KeyCustody, OrgId, PrincipalId, Timestamp,
};

fn at(ms: u64) -> Timestamp {
    Timestamp::from_millis(ms)
}
const WINDOW: DurationMs = DurationMs::from_hours(24);
const END: u64 = 100 + 24 * 3_600_000;

#[test]
fn p1_external_members_do_not_block_a_threshold_controller_change() {
    let f = Fixture::new();
    for external in [
        KeyMaterial::OpenPgp {
            fingerprint: vec![4; 20],
            primary: vec![4; 20],
        },
        KeyMaterial::Passkey {
            credential_id: vec![5],
            cose_key: vec![6],
        },
    ] {
        let set = ControllerSet::new(
            1,
            vec![
                KeyMaterial::Ed25519(f.controllers[0].verifying_key()),
                KeyMaterial::Ed25519(f.controllers[1].verifying_key()),
                external.clone(),
            ],
            1,
            2,
        )
        .unwrap();
        let statement = ControllerStatement {
            principal: f.principal,
            signed_at: at(1),
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                proposed_at: at(1),
                change: ControllerSetChange::RemoveKey(external.id().unwrap()),
            },
        };
        let signed = SignedControllerStatement::sign_ed25519(
            statement.clone(),
            &[&f.controllers[0], &f.controllers[1]],
        )
        .unwrap();
        let evaluate = |signed: &SignedControllerStatement| {
            evaluate_controller_change(
                &set,
                signed,
                f.principal,
                at(100),
                at(100),
                WINDOW,
                &[],
                None,
                &[],
                &[],
                &f.devices,
                &[],
                &[],
                at(100),
                DurationMs::from_hours(1),
                None,
            )
        };
        let ControllerEvaluation::Applied(next) = evaluate(&signed).unwrap() else {
            panic!("threshold applies")
        };
        assert!(!next.keys().contains(&external));
        let before = set.clone();
        let unbound = SignedControllerStatement {
            statement,
            signatures: vec![(
                external.id().unwrap(),
                match external {
                    KeyMaterial::OpenPgp { .. } => ControllerSignature::OpenPgp(
                        include_bytes!("fixtures/lifecycle-controller.asc").to_vec(),
                    ),
                    _ => ControllerSignature::WebAuthn {
                        authenticator_data: vec![],
                        client_data_json: vec![],
                        signature: vec![],
                    },
                },
            )],
        };
        let error = evaluate(&unbound).unwrap_err();
        assert_eq!(
            rtk_types::HasOutcome::outcome(&error).to_string(),
            "policy-denied"
        );
        assert_eq!(set, before);
    }
}

struct Fixture {
    principal: PrincipalId,
    controllers: Vec<SigningKey>,
    device: SigningKey,
    recovery: SigningKey,
    devices: DeviceSet,
}

impl Fixture {
    fn new() -> Self {
        let mut rng = SeededRng::from_u64(700);
        let principal = PrincipalId::from_bytes([7; 16]);
        let id = DeviceId::from_bytes([8; 16]);
        let device = SigningKey::generate(&mut rng, KeyClass::Device);
        let recovery = SigningKey::generate(&mut rng, KeyClass::RecoverySigner);
        let certificate = Signed::sign(
            DeviceCertificate {
                principal,
                device: id,
                device_key: device.verifying_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(id),
                issued_at: at(1),
            },
            &device,
        )
        .unwrap();
        let devices = DeviceSet::from_initial(
            certificate,
            &device.verifying_key(),
            Some(recovery.verifying_key()),
        )
        .unwrap();
        Self {
            principal,
            device,
            recovery,
            devices,
            controllers: (0..3)
                .map(|_| SigningKey::generate(&mut rng, KeyClass::Controller))
                .collect(),
        }
    }
    fn set(&self, n: usize, use_threshold: u8, change_threshold: u8) -> ControllerSet {
        ControllerSet::new(
            1,
            self.controllers[..n]
                .iter()
                .map(|key| KeyMaterial::Ed25519(key.verifying_key()))
                .collect(),
            use_threshold,
            change_threshold,
        )
        .unwrap()
    }
    fn change(&self, n: usize) -> SignedControllerStatement {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: self.principal,
                body: ControllerStatementBody::ControllerChange {
                    base_version: 1,
                    change: ControllerSetChange::RemoveKey(
                        KeyMaterial::Ed25519(self.controllers[2].verifying_key())
                            .id()
                            .unwrap(),
                    ),
                    proposed_at: at(1),
                },
                signed_at: at(1),
            },
            &self.controllers[..n].iter().collect::<Vec<_>>(),
        )
        .unwrap()
    }
    fn high_risk(&self, n: usize) -> SignedControllerStatement {
        SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: self.principal,
                body: ControllerStatementBody::Reveal {
                    secret: rtk_types::SecretHandleId::from_bytes([9; 16]),
                },
                signed_at: at(1),
            },
            &self.controllers[..n].iter().collect::<Vec<_>>(),
        )
        .unwrap()
    }
}

#[test]
fn all_multi_key_vetoers_are_checked_at_their_sequencing_position() {
    let f = Fixture::new();
    let set = f.set(3, 1, 2);
    for high_risk in [false, true] {
        let statement = if high_risk {
            f.high_risk(1)
        } else {
            f.change(1)
        };
        let digest = statement.digest().unwrap();
        let controller = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: f.principal,
                body: ControllerStatementBody::Veto { change: digest },
                signed_at: at(1), // A backdated signature cannot rescue a late veto.
            },
            &[&f.controllers[1]],
        )
        .unwrap();
        let device = Signed::sign(
            DeviceControllerVeto {
                signer: f.device.verifying_key(),
                principal: f.principal,
                change: digest,
            },
            &f.device,
        )
        .unwrap();
        let recovery = Signed::sign(
            RecoveryControllerVeto {
                role: None,
                principal: f.principal,
                change: digest,
            },
            &f.recovery,
        )
        .unwrap();
        for kind in 0..3 {
            for (now, veto_at, expected_veto) in [
                (200, 150, true),
                (END + 1, 150, true),
                (END + 1, END, false),
                (END + 1, END + 1, false),
                (200, 99, false),
                (200, 201, false),
            ] {
                let controllers = if kind == 0 {
                    vec![(controller.clone(), at(veto_at).into())]
                } else {
                    vec![]
                };
                let devices: Vec<_> = (kind == 1)
                    .then(|| (device.clone(), at(veto_at).into()))
                    .into_iter()
                    .collect();
                let recoveries: Vec<_> = (kind == 2)
                    .then(|| (recovery.clone(), at(veto_at).into()))
                    .into_iter()
                    .collect();
                if high_risk {
                    let result = evaluate_high_risk_statement(
                        &set,
                        &statement,
                        f.principal,
                        at(now),
                        at(100),
                        WINDOW,
                        &controllers,
                        None,
                        &devices,
                        &recoveries,
                        &f.devices,
                        &[],
                        &[],
                        at(now),
                        DurationMs::from_hours(1),
                        None,
                    )
                    .unwrap();
                    if expected_veto {
                        assert_eq!(result, StatementEvaluation::Vetoed);
                    } else if now >= END {
                        assert_eq!(result, StatementEvaluation::Applied);
                    } else {
                        assert!(matches!(result, StatementEvaluation::Pending(_)));
                    }
                } else {
                    let result = evaluate_controller_change(
                        &set,
                        &statement,
                        f.principal,
                        at(now),
                        at(100),
                        WINDOW,
                        &controllers,
                        None,
                        &devices,
                        &recoveries,
                        &f.devices,
                        &[],
                        &[],
                        at(now),
                        DurationMs::from_hours(1),
                        None,
                    )
                    .unwrap();
                    if expected_veto {
                        assert_eq!(result, ControllerEvaluation::Vetoed);
                    } else if now >= END {
                        assert!(matches!(result, ControllerEvaluation::Applied(_)));
                    } else {
                        assert!(matches!(result, ControllerEvaluation::Pending(_)));
                    }
                }
            }
        }
    }
}

#[test]
fn one_key_authority_veto_is_bound_to_root_digest_and_sequence_time() {
    let f = Fixture::new();
    let set = f.set(1, 1, 1);
    let mut rng = SeededRng::from_u64(701);
    let org = OrgId::from_bytes([10; 16]);
    let root_key = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
    let authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
    let root = OrgRoot::new(org, root_key.verifying_key());
    let certificate = IdentityAuthorityKeyCertificate::sign(
        org,
        authority.verifying_key(),
        at(1),
        at(1000),
        &root_key,
    )
    .unwrap();
    let expired = IdentityAuthorityKeyCertificate::sign(
        org,
        authority.verifying_key(),
        at(1),
        at(150),
        &root_key,
    )
    .unwrap();
    let unpinned = OrgRoot::new(
        org,
        SigningKey::generate(&mut rng, KeyClass::OrgRoot).verifying_key(),
    );
    let change = SignedControllerStatement::sign_ed25519(
        ControllerStatement {
            principal: f.principal,
            signed_at: at(1),
            body: ControllerStatementBody::ControllerChange {
                base_version: 1,
                proposed_at: at(1),
                change: ControllerSetChange::AddKey(KeyMaterial::Ed25519(
                    f.controllers[1].verifying_key(),
                )),
            },
        },
        &[&f.controllers[0]],
    )
    .unwrap();
    for statement in [change, f.high_risk(1)] {
        let veto = Signed::sign(
            IdentityAuthorityVeto {
                principal: f.principal,
                change: statement.digest().unwrap(),
            },
            &authority,
        )
        .unwrap();
        let wrong = Signed::sign(
            IdentityAuthorityVeto {
                principal: f.principal,
                change: [0; 32],
            },
            &authority,
        )
        .unwrap();
        for (cert, pinned, signed, veto_at, now, expected) in [
            (&certificate, &root, &veto, 150, 200, Ok(true)),
            (&certificate, &root, &veto, 150, END + 1, Ok(true)), // Cert expires after the timely veto.
            (&certificate, &root, &veto, END, END + 1, Ok(false)),
            (&certificate, &root, &wrong, 150, 200, Ok(false)),
            (&expired, &root, &veto, 150, 200, Ok(false)),
            (&certificate, &unpinned, &veto, 150, 200, Ok(false)),
        ] {
            let evidence = Some((signed, cert, pinned, at(veto_at)));
            let result = if matches!(
                statement.statement.body,
                ControllerStatementBody::ControllerChange { .. }
            ) {
                evaluate_controller_change(
                    &set,
                    &statement,
                    f.principal,
                    at(now),
                    at(100),
                    WINDOW,
                    &[],
                    evidence,
                    &[],
                    &[],
                    &f.devices,
                    &[],
                    &[],
                    at(now),
                    DurationMs::from_hours(1),
                    None,
                )
                .map(|result| matches!(result, ControllerEvaluation::Vetoed))
            } else {
                evaluate_high_risk_statement(
                    &set,
                    &statement,
                    f.principal,
                    at(now),
                    at(100),
                    WINDOW,
                    &[],
                    evidence,
                    &[],
                    &[],
                    &f.devices,
                    &[],
                    &[],
                    at(now),
                    DurationMs::from_hours(1),
                    None,
                )
                .map(|result| matches!(result, StatementEvaluation::Vetoed))
            };
            assert_eq!(result, expected);
        }
    }
}

#[test]
fn recovery_signer_veto_is_authenticated_and_timely_even_during_replay() {
    let f = Fixture::new();
    let event = recovery_event(
        f.principal,
        RecoveryEventKind::IdentityReissued,
        None,
        None,
        at(1),
        at(100),
        WINDOW,
    )
    .unwrap();
    let veto = Signed::sign(
        RecoveryControllerVeto {
            role: None,
            principal: f.principal,
            change: event.digest().unwrap(),
        },
        &f.recovery,
    )
    .unwrap();
    for now in [200, END + 1] {
        assert_eq!(
            evaluate_recovery(
                event.clone(),
                event.sequenced_at.into(),
                at(now),
                &[],
                &[(veto.clone(), at(150).into())],
                &f.devices
            )
            .unwrap(),
            RecoveryDecision::Vetoed
        );
    }
    for veto_at in [99, END, END + 1] {
        assert!(matches!(
            evaluate_recovery(
                event.clone(),
                event.sequenced_at.into(),
                at(END + 1),
                &[],
                &[(veto.clone(), at(veto_at).into())],
                &f.devices
            )
            .unwrap(),
            RecoveryDecision::Applied(_)
        ));
    }
    let forged = Signed {
        statement: veto.statement.clone(),
        signature: Signature::from_bytes(&[0; 64]),
    };
    assert!(matches!(
        evaluate_recovery(
            event.clone(),
            event.sequenced_at.into(),
            at(END + 1),
            &[],
            &[(forged.clone(), at(150).into())],
            &f.devices
        )
        .unwrap(),
        RecoveryDecision::Applied(_)
    ));
}

#[test]
fn threshold_changes_apply_immediately_and_removal_clamps_both_thresholds() {
    let f = Fixture::new();
    let set = f.set(3, 3, 2);
    let result = evaluate_controller_change(
        &set,
        &f.change(2),
        f.principal,
        at(100),
        at(100),
        WINDOW,
        &[],
        None,
        &[],
        &[],
        &f.devices,
        &[],
        &[],
        at(100),
        DurationMs::from_hours(1),
        None,
    )
    .unwrap();
    let ControllerEvaluation::Applied(next) = result else {
        panic!("threshold change must apply")
    };
    assert_eq!(
        (
            next.version(),
            next.keys().len(),
            next.use_threshold(),
            next.change_threshold()
        ),
        (2, 2, 2, 2)
    );
    for (use_threshold, signers, expected) in [
        (1, 2, Ok(StatementEvaluation::Applied)),
        (3, 2, Err(IdentityError::PolicyDenied)),
        (3, 3, Ok(StatementEvaluation::Applied)),
    ] {
        assert_eq!(
            evaluate_high_risk_statement(
                &f.set(3, use_threshold, 2),
                &f.high_risk(signers),
                f.principal,
                at(100),
                at(100),
                WINDOW,
                &[],
                None,
                &[],
                &[],
                &f.devices,
                &[],
                &[],
                at(100),
                DurationMs::from_hours(1),
                None,
            ),
            expected
        );
    }
}

#[test]
fn replacing_a_controller_cannot_duplicate_another_member_key() {
    let f = Fixture::new();
    let set = f.set(2, 1, 2);
    let old = set.keys()[0].id().unwrap();
    let before = set.clone();
    for (signers, now) in [(2, 100), (1, END)] {
        let evaluate = |new: KeyMaterial| {
            let proposal = SignedControllerStatement::sign_ed25519(
                ControllerStatement {
                    principal: f.principal,
                    signed_at: at(100),
                    body: ControllerStatementBody::ControllerChange {
                        base_version: set.version(),
                        proposed_at: at(100),
                        change: ControllerSetChange::ReplaceKey { old, new },
                    },
                },
                &f.controllers[..signers].iter().collect::<Vec<_>>(),
            )
            .unwrap();
            evaluate_controller_change(
                &set,
                &proposal,
                f.principal,
                at(now),
                at(100),
                WINDOW,
                &[],
                None,
                &[],
                &[],
                &f.devices,
                &[],
                &[],
                at(now),
                DurationMs::from_hours(1),
                None,
            )
        };
        for duplicate in [
            set.keys()[1].clone(),
            KeyMaterial::ExternalEd25519(f.controllers[1].verifying_key()),
        ] {
            assert_eq!(
                evaluate(duplicate).unwrap_err().outcome().to_string(),
                "not-admitted"
            );
            assert_eq!(set, before);
        }
        let new = KeyMaterial::Ed25519(f.controllers[2].verifying_key());
        let ControllerEvaluation::Applied(next) = evaluate(new.clone()).unwrap() else {
            panic!("a distinct replacement must apply")
        };
        assert_eq!(next.keys(), &[new, set.keys()[1].clone()]);
        assert_eq!(next.change_threshold(), 2);
        assert!(!next.is_single_key());
    }
}

#[test]
fn forged_cosigner_ids_cannot_suppress_vetoes_or_become_pending_signers() {
    let f = Fixture::new();
    let set = f.set(3, 1, 2);
    for high_risk in [false, true] {
        let mut statement = if high_risk {
            f.high_risk(1)
        } else {
            f.change(1)
        };
        statement.signatures.push((
            KeyMaterial::Ed25519(f.controllers[1].verifying_key())
                .id()
                .unwrap(),
            ControllerSignature::Ed25519(Signature::from_bytes(&[0; 64])),
        ));
        let veto = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: f.principal,
                signed_at: at(150),
                body: ControllerStatementBody::Veto {
                    change: statement.digest().unwrap(),
                },
            },
            &[&f.controllers[1]],
        )
        .unwrap();
        if high_risk {
            assert_eq!(
                evaluate_high_risk_statement(
                    &set,
                    &statement,
                    f.principal,
                    at(200),
                    at(100),
                    WINDOW,
                    &[(veto, at(150).into())],
                    None,
                    &[],
                    &[],
                    &f.devices,
                    &[],
                    &[],
                    at(200),
                    DurationMs::from_hours(1),
                    None,
                )
                .unwrap(),
                StatementEvaluation::Vetoed
            );
            let StatementEvaluation::Pending(pending) = evaluate_high_risk_statement(
                &set,
                &statement,
                f.principal,
                at(200),
                at(100),
                WINDOW,
                &[],
                None,
                &[],
                &[],
                &f.devices,
                &[],
                &[],
                at(200),
                DurationMs::from_hours(1),
                None,
            )
            .unwrap() else {
                panic!("one verified signer opens a window")
            };
            assert_eq!(
                pending.signers,
                vec![
                    KeyMaterial::Ed25519(f.controllers[0].verifying_key())
                        .id()
                        .unwrap()
                ]
            );
        } else {
            assert_eq!(
                evaluate_controller_change(
                    &set,
                    &statement,
                    f.principal,
                    at(200),
                    at(100),
                    WINDOW,
                    &[(veto, at(150).into())],
                    None,
                    &[],
                    &[],
                    &f.devices,
                    &[],
                    &[],
                    at(200),
                    DurationMs::from_hours(1),
                    None,
                )
                .unwrap(),
                ControllerEvaluation::Vetoed
            );
            let ControllerEvaluation::Pending(pending) = evaluate_controller_change(
                &set,
                &statement,
                f.principal,
                at(200),
                at(100),
                WINDOW,
                &[],
                None,
                &[],
                &[],
                &f.devices,
                &[],
                &[],
                at(200),
                DurationMs::from_hours(1),
                None,
            )
            .unwrap() else {
                panic!("one verified signer opens a window")
            };
            assert_eq!(
                pending.signers,
                vec![
                    KeyMaterial::Ed25519(f.controllers[0].verifying_key())
                        .id()
                        .unwrap()
                ]
            );
        }
    }
}
