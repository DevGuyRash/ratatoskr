//! The minimal identity surface preserves native enrollment without an OpenPGP parser.
#![cfg(not(feature = "openpgp"))]
use rtk_identity::{KeyMaterial, verify_openpgp_revocation};
use rtk_types::{HasOutcome, Outcome, Timestamp};

#[test]
fn excluded_openpgp_verification_reports_capability_absent() {
    let material = KeyMaterial::OpenPgp {
        fingerprint: vec![1; 20],
        primary: vec![1; 20],
    };
    let error = verify_openpgp_revocation(
        &material,
        "not a certificate",
        "not a revocation",
        Timestamp::from_millis(1),
    )
    .unwrap_err();
    assert_eq!(error.outcome(), Outcome::CapabilityAbsent);
}

#[test]
fn native_identity_attestation_remains_usable() {
    let mut rng = rtk_crypto::SeededRng::from_u64(89);
    let controller = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller);
    let external = rtk_crypto::SigningKey::generate(&mut rng, rtk_crypto::KeyClass::Controller);
    let material = KeyMaterial::ExternalEd25519(external.verifying_key());
    let attestation = rtk_identity::IdentityAttestation::sign_ed25519(
        rtk_types::PrincipalId::from_bytes([5; 16]),
        material,
        Timestamp::from_millis(1),
        Timestamp::from_millis(1000),
        &controller,
        &external,
        None,
    )
    .unwrap();
    attestation
        .verify_external(
            &KeyMaterial::Ed25519(controller.verifying_key()),
            None,
            None,
        )
        .unwrap();
}
