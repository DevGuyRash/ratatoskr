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
    assert_eq!(result.class, UseClass::Mediated(MraClass::Mra3));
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
