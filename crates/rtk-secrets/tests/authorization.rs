mod common;
use common::*;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_policy::CapabilityIssuer;
use rtk_secrets::{custody::*, machine::*, passport::*, policy::*, *};
use rtk_types::*;
#[test]
fn signed_policy_passport_and_exact_pipeline() {
    let mut rng = SeededRng::from_seed([2; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let p = policy();
    let c = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let v = c
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    let a = attestation(&key);
    let req = request(&p, &key, 1);
    let mut book = PassportBook::default();
    let passport = book
        .redeem(&req, &a, principal(2), req.statement.request_id, now())
        .unwrap();
    let dest = destination();
    let adapter = adapter();
    let ctx = context(&dest, &adapter);
    let mut state = UseState::new(&p, now()).unwrap();
    let result = state
        .admit(&v, &passport, &ctx, &mut ledger(), now())
        .unwrap();
    assert_eq!(result.class(), UseClass::Mediated(MraClass::Mra3));
    assert_eq!(state.counts().remaining(CustodianId([1; 32])), Some(99));
    assert!(
        book.redeem(&req, &a, principal(2), req.statement.request_id, now())
            .is_err()
    );
}
#[test]
fn verification_cannot_be_reused_for_another_holder_or_time() {
    let mut rng = SeededRng::from_seed([3; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let other = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let p = policy();
    let c = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let v = c
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    let req = request(&p, &other, 1);
    let a = attestation(&other);
    let mut book = PassportBook::default();
    let passport = book
        .redeem(&req, &a, principal(2), req.statement.request_id, now())
        .unwrap();
    let dest = destination();
    let adapter = adapter();
    let ctx = context(&dest, &adapter);
    assert!(
        UseState::new(&p, now())
            .unwrap()
            .admit(&v, &passport, &ctx, &mut ledger(), now())
            .is_err(),
        "policy verification must be bound to passport holder"
    );
}
#[test]
fn floors_apply_to_capability_and_every_path() {
    let p = policy();
    let mut e = p.evidence;
    let path = recipient_path();
    check_recipient(&e, path).unwrap();
    for i in 0..5 {
        let mut e = e.clone();
        match i {
            0 => e.policy_decrypts = true,
            1 => e.policy_mints = true,
            2 => e.destination_mints = true,
            3 => e.issuer_scope_mints = true,
            _ => e.creator_declares_minting = true,
        };
        let mut path = path;
        path.signed_same_host_ack = true;
        assert!(check_recipient(&e, path).is_err());
        path.custody.class = CustodianClass::Sc1;
        check_recipient(&e, path).unwrap();
        path.veiled = true;
        assert!(check_recipient(&e, path).is_err());
        path.mode = CarryMode::S1;
        check_recipient(&e, path).unwrap();
    }
    e.kind = SecretKind::SigningKey;
    assert!(check_recipient(&e, path).is_err());
    let mut ack = path;
    ack.signed_same_host_ack = true;
    check_recipient(&e, ack).unwrap();
    e.recognized_kind = Some(SecretKind::DecryptionKey);
    assert!(e.validate_kind().is_err());
}
#[test]
fn policy_tail_and_raw_crypto_refusals() {
    let base = policy();
    base.validate(now()).unwrap();
    let mut variants = vec![];
    let mut p = base.clone();
    p.expires = now();
    variants.push(p);
    let mut p = base.clone();
    p.acknowledgments.reviewed_not_tested = false;
    variants.push(p);
    let mut p = base.clone();
    p.budget.slices[0].size = 101;
    variants.push(p);
    let mut p = base.clone();
    p.revocation_freshness = DurationMs::from_mins(16);
    variants.push(p);
    let mut p = base.clone();
    p.uses[0].name = "sign".into();
    variants.push(p);
    let mut p = base.clone();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra5);
    variants.push(p);
    let mut p = base.clone();
    p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
    variants.push(p);
    for p in variants {
        assert!(p.validate(now()).is_err());
    }
    let mut child = base.clone();
    child.require_charged = true;
    base.intersect(&child, now()).unwrap();
    child.expires = Timestamp::from_millis(base.expires.as_millis() + 1);
    assert!(base.intersect(&child, now()).is_err());
}

#[test]
fn signed_leakage_ceiling_cannot_be_removed_or_raised() {
    let mut rng = SeededRng::from_u64(914);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let mut parent = policy();
    parent.q_l = Some(16);
    let credential = PolicyCredential::mint(
        parent.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        parent.expires,
        &mut rng,
    )
    .unwrap();
    credential
        .verify(issuer.root().unwrap(), &verification(&key))
        .unwrap();
    for cap in [None, Some(17)] {
        let mut wider = parent.clone();
        wider.q_l = cap;
        assert!(parent.intersect(&wider, now()).is_err());
        let tampered = PolicyCredential::from_parts(
            wider,
            rtk_policy::CapabilityToken::from_bytes(credential.token().to_bytes()).unwrap(),
        );
        assert!(
            tampered
                .verify(issuer.root().unwrap(), &verification(&key))
                .is_err(),
            "the capability's signed audience binds the requested ceiling"
        );
    }
    let mut narrower = parent.clone();
    narrower.q_l = Some(8);
    parent.intersect(&narrower, now()).unwrap();
    narrower.q_l = Some(defaults::Q_L_CAP_BITS + 1);
    assert_eq!(
        narrower.validate(now()).unwrap_err().outcome(),
        Outcome::BoundViolated {
            parameter: Param::QL
        }
    );
}

#[test]
fn passport_tampering_wrong_request_and_unattested_keys_refused() {
    let mut rng = SeededRng::from_u64(777);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let p = policy();
    let request = request(&p, &key, 1);
    let mut a = attestation(&key);
    let mut book = PassportBook::default();
    assert!(
        book.redeem(
            &request,
            &a,
            principal(3),
            request.statement.request_id,
            now()
        )
        .is_err()
    );
    assert!(
        book.redeem(
            &request,
            &a,
            principal(2),
            RequestId::from_bytes([2; 16]),
            now()
        )
        .is_err()
    );
    let mut changed = request.clone();
    changed.statement.nonce = [9; 32];
    assert_eq!(
        book.redeem(
            &changed,
            &a,
            principal(2),
            request.statement.request_id,
            now()
        )
        .err()
        .unwrap()
        .outcome(),
        Outcome::SignatureInvalid
    );
    let mut changed = request.statement.clone();
    changed.clause = "another clause".into();
    let changed = rtk_proto::Signed::sign(changed, &key).unwrap();
    assert!(
        book.redeem(
            &changed,
            &a,
            principal(2),
            request.statement.request_id,
            now()
        )
        .is_err()
    );
    a.verified = false;
    assert!(
        book.redeem(
            &request,
            &a,
            principal(2),
            request.statement.request_id,
            now()
        )
        .is_err()
    );
    for format in [
        DecryptionFormat::Age,
        DecryptionFormat::Hpke,
        DecryptionFormat::OpenPgp {
            integrity_protected: true,
        },
    ] {
        assert_eq!(
            check_decryption(format, false, true).unwrap_err().outcome(),
            Outcome::DecryptFailed
        );
        assert_eq!(
            check_decryption(format, true, false).unwrap_err().outcome(),
            Outcome::DecryptFailed
        );
    }
    assert_eq!(
        check_decryption(
            DecryptionFormat::OpenPgp {
                integrity_protected: false
            },
            true,
            true
        )
        .unwrap_err()
        .outcome(),
        Outcome::DecryptFailed
    );
    for output in [
        CryptoOutput::PublicSignature,
        CryptoOutput::Mac,
        CryptoOutput::Otp,
        CryptoOutput::Decryption,
    ] {
        assert_ne!(
            crypto_output(rtk_secrets::ledger::Tier::L, output),
            OutputDisposition::ReturnPublic
        );
    }
    let p = policy();
    assert_eq!(
        p.clause("not-admitted")
            .err()
            .unwrap()
            .outcome()
            .to_string(),
        "secret-use-denied: outside adapter"
    );
}
proptest::proptest! {
    #[test]
    fn policy_parser_and_validation_never_panic(mutations in proptest::collection::vec((proptest::prelude::any::<usize>(),proptest::prelude::any::<u8>()),0..10)) {
        let mut bytes=rtk_codec::to_vec(&policy()).unwrap();
        for (at,value) in mutations {let n=bytes.len();bytes[at%n]=value;}
        if let Ok(p)=rtk_codec::from_slice::<UsePolicy>(&bytes) {let _=p.validate(now());let _=p.digest();}
    }
}

#[test]
fn creator_cannot_relabel_an_agent_as_human_to_bypass_reveal_ceremony() {
    let mut rng = SeededRng::from_u64(980);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let mut p = policy();
    p.recipients[0].agent = false;
    p.reveal = Reveal::HumanRecipient;
    let credential = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    assert!(
        credential
            .verify(issuer.root().unwrap(), &verification(&key))
            .is_err()
    );
    let mut human = verification(&key);
    human.caller_is_agent = false;
    let verified = credential.verify(issuer.root().unwrap(), &human).unwrap();
    let mut state = UseState::new(&p, now()).unwrap();
    state
        .reveal(
            &verified,
            principal(2),
            recipient_path(),
            &p.evidence,
            None,
            now(),
        )
        .unwrap();
    assert!(state.rotate_at_source());
    let mut observed = p.evidence.clone();
    observed.policy_decrypts = true;
    assert_eq!(
        state
            .reveal(
                &verified,
                principal(2),
                recipient_path(),
                &observed,
                None,
                now()
            )
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForRecipient
    );
}

#[test]
fn custodian_conformance_requires_listed_build_and_current_pinned_attestation() {
    let mut conformance = Conformance {
        claimed: CustodianClass::Sc1,
        signed_build_statement: true,
        kt_digest_bound: true,
        every_construction_listed: true,
        reproducible_harness_pass: true,
        pinned_vendor_attestation: true,
        key_build_binding: true,
        attested_until: Some(Timestamp::from_millis(2000)),
    };
    assert_eq!(conformance.evaluate(now()).basis, ClassBasis::Attested);
    assert_eq!(
        conformance.evaluate(Timestamp::from_millis(2000)).basis,
        ClassBasis::Declared
    );
    conformance.every_construction_listed = false;
    assert_eq!(conformance.evaluate(now()).class, CustodianClass::Sc2);
    conformance.reproducible_harness_pass = false;
    assert_eq!(conformance.evaluate(now()).class, CustodianClass::Sc3);
    let mut path = recipient_path();
    path.require_attested = true;
    assert_eq!(
        check_recipient(&policy().evidence, path)
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForRecipient
    );
}

#[test]
fn reveal_uses_signed_attestation_and_custody_requirements() {
    let mut rng = SeededRng::from_u64(981);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let mut p = policy();
    p.recipients[0].agent = false;
    p.reveal = Reveal::HumanRecipient;
    p.require_attested = true;
    let credential = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut human = verification(&key);
    human.caller_is_agent = false;
    let verified = credential.verify(issuer.root().unwrap(), &human).unwrap();
    let mut state = UseState::new(&p, now()).unwrap();
    assert_eq!(
        state
            .reveal(
                &verified,
                principal(2),
                recipient_path(),
                &p.evidence,
                None,
                now(),
            )
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForRecipient
    );
    assert!(!state.rotate_at_source());
    let mut path = recipient_path();
    path.custody.basis = ClassBasis::Attested;
    path.signed_same_host_ack = true;
    let mut observed = p.evidence.clone();
    observed.production = true;
    assert_eq!(
        state
            .reveal(&verified, principal(2), path, &observed, None, now())
            .unwrap_err()
            .outcome(),
        Outcome::UnsupportedForRecipient,
        "an unsigned path flag cannot lower the production custody floor"
    );
    path.custody.class = CustodianClass::Sc1;
    state
        .reveal(&verified, principal(2), path, &observed, None, now())
        .unwrap();
    assert!(state.rotate_at_source());
}

#[test]
fn policy_creation_refusals_share_policy_denied_with_reasons() {
    let mut mra4 = policy();
    mra4.uses[0].class = UseClass::Mediated(MraClass::Mra4);
    mra4.acknowledgments.reveal_equivalent = true;
    mra4.validate(now()).unwrap();
    for case in 0..6 {
        let mut p = mra4.clone();
        match case {
            0 => p.high_value = true,
            1 => p.evidence.policy_mints = true,
            2 => p.uses[0].rate = None,
            3 => p.acknowledgments.reveal_equivalent = false,
            4 => {
                p.uses[0].class = UseClass::Mediated(MraClass::Mra2);
                p.uses[0].twin = None;
            }
            _ => {
                p.uses[0].class = UseClass::Veiled;
                p.uses[0].form = UseForm::Veiled {
                    form: ContainedForm::Env,
                };
            }
        }
        let error = p.validate(now()).unwrap_err();
        assert_eq!(error.outcome(), Outcome::PolicyDenied, "case {case}");
        assert!(!error.reason.is_empty());
    }
}

#[test]
fn policy_verification_enforces_its_own_stricter_feed_window() {
    let mut p = policy();
    p.revocation_freshness = DurationMs::from_mins(1);
    let mut rng = SeededRng::from_u64(7);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.now = now().saturating_add(DurationMs::from_millis(60_000));
    cred.verify(issuer.root().unwrap(), &check).unwrap();
    check.now = now().saturating_add(DurationMs::from_millis(60_001));
    assert_eq!(
        cred.verify(issuer.root().unwrap(), &check)
            .err()
            .unwrap()
            .outcome(),
        Outcome::PolicyInputStale
    );
}

#[test]
fn verified_policy_caller_must_match_the_passport_caller() {
    let mut p = policy();
    p.recipients.push(Recipient {
        device: None,
        principal: principal(3),
        agent: true,
        custodian: CustodianId([1; 32]),
    });
    let mut rng = SeededRng::from_u64(9);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
    let cred = PolicyCredential::mint(
        p.clone(),
        &issuer,
        key.verifying_key().to_bytes(),
        now(),
        p.expires,
        &mut rng,
    )
    .unwrap();
    let mut check = verification(&key);
    check.caller = principal(3);
    let verified = cred.verify(issuer.root().unwrap(), &check).unwrap();
    let req = request(&p, &key, 1);
    let att = attestation(&key);
    let mut book = PassportBook::default();
    let passport = book
        .redeem(&req, &att, principal(2), req.statement.request_id, now())
        .unwrap();
    let d = destination();
    let a = adapter();
    let c = context(&d, &a);
    let mut state = UseState::new(&p, now()).unwrap();
    assert!(
        state
            .admit(&verified, &passport, &c, &mut ledger(), now())
            .is_err()
    );
    assert_eq!(state.counts().remaining(c.custodian), Some(100));
}

#[test]
fn reveal_policy_never_and_human_recipient_do_not_confer_agent_reveal() {
    for reveal in [Reveal::Never, Reveal::HumanRecipient] {
        let mut p = policy();
        p.reveal = reveal;
        let mut rng = SeededRng::from_u64(10);
        let key = SigningKey::generate(&mut rng, KeyClass::Session);
        let issuer = CapabilityIssuer::from_bytes(&[5; 32]);
        let cred = PolicyCredential::mint(
            p.clone(),
            &issuer,
            key.verifying_key().to_bytes(),
            now(),
            p.expires,
            &mut rng,
        )
        .unwrap();
        let verified = cred
            .verify(issuer.root().unwrap(), &verification(&key))
            .unwrap();
        let mut state = UseState::new(&p, now()).unwrap();
        assert!(
            state
                .reveal(
                    &verified,
                    principal(2),
                    recipient_path(),
                    &p.evidence,
                    None,
                    now()
                )
                .is_err()
        );
        assert!(!state.rotate_at_source());
    }
}

/// §7.11 veiled uses: a veiled use names where its cell's program finds the value. An
/// environment variable is a portable name, a file an absolute path without `.` or `..`, and
/// standard input names nothing; anything else, or a destination other than an executable, is
/// refused. A `Veiled` form signed before the place was named keeps decoding (pinned bytes).
#[test]
fn veiled_uses_name_where_the_value_goes() {
    let veiled = |form: ContainedForm, position: &str| {
        let mut p = policy();
        p.uses[0].form = UseForm::VeiledAt {
            form,
            position: position.into(),
        };
        p.uses[0].class = UseClass::Veiled;
        p.uses[0].destination = Destination::Executable {
            digest: [5; 32],
            arguments: vec![],
        };
        p
    };
    for (form, position) in [
        (ContainedForm::Env, "API_TOKEN"),
        (ContainedForm::File, "/run/secret/token"),
        (ContainedForm::Stdin, ""),
    ] {
        veiled(form, position).validate(now()).unwrap();
    }
    for (form, position) in [
        (ContainedForm::Env, ""),
        (ContainedForm::Env, "1TOKEN"),
        (ContainedForm::Env, "API-TOKEN"),
        (ContainedForm::File, "run/secret"),
        (ContainedForm::File, "/run/../etc/passwd"),
        (ContainedForm::File, "/run/secret/"),
        (ContainedForm::Stdin, "API_TOKEN"),
        (ContainedForm::HttpHeader, "authorization"),
    ] {
        assert!(
            veiled(form, position).validate(now()).is_err(),
            "{form:?} {position:?}"
        );
    }
    let mut origin = veiled(ContainedForm::Env, "API_TOKEN");
    origin.uses[0].destination = Destination::Origin {
        origin: "https://api.example".into(),
        identity_pin: [0; 32],
    };
    assert!(origin.validate(now()).is_err());
    // `Veiled { form: Stdin }` as RCE encoded it before `VeiledAt` existed.
    let old = [
        0x06, 0x56, 0x65, 0x69, 0x6c, 0x65, 0x64, 0x01, 0x04, 0x66, 0x6f, 0x72, 0x6d, 0x05, 0x53,
        0x74, 0x64, 0x69, 0x6e,
    ];
    assert_eq!(
        rtk_codec::from_slice::<UseForm>(&old).unwrap(),
        UseForm::Veiled {
            form: ContainedForm::Stdin
        }
    );
}

#[test]
fn a_new_attestation_of_the_same_key_does_not_reset_its_nonces() {
    let mut rng = SeededRng::from_seed([7; 32]);
    let key = SigningKey::generate(&mut rng, KeyClass::Session);
    let mut proof = attestation(&key);
    let mut book = PassportBook::default();
    let original = request(&policy(), &key, 1);
    let id = original.statement.request_id;
    book.redeem(&original, &proof, principal(2), id, now())
        .unwrap();
    let later = proof.valid_until;
    let mut next = original.statement;
    next.attestation.push(4);
    proof.attestation_digest = rtk_crypto::sha256(&next.attestation);
    proof.valid_until = Timestamp::from_millis(later.as_millis() + 1000);
    let mut reopened: PassportBook =
        rtk_codec::from_slice(&rtk_codec::to_vec(&book).unwrap()).unwrap();
    let signed = rtk_proto::Signed::sign(next, &key).unwrap();
    assert!(
        reopened
            .redeem(&signed, &proof, principal(2), id, later)
            .is_err()
    );
    assert_eq!(reopened.retained_nonces(), 1);
}
