//! Domain-separated Ed25519 statements (§4.1, §6.9, §12.9).

use proptest::prelude::*;
use rtk_crypto::{
    CryptoError, KeyClass, SeededRng, Signature, SigningKey, StatementClass, VerifyingKey,
    signed_bytes,
};
use serde::{Deserialize, Serialize};

const APPROVAL: StatementClass = StatementClass::new("ratatoskr.approval", KeyClass::Device);
const RECEIPT: StatementClass = StatementClass::new("ratatoskr.receipt", KeyClass::Device);
const CONSENT_LOOSENING: StatementClass =
    StatementClass::new("ratatoskr.consent-loosening", KeyClass::Controller);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Approval {
    request_id: [u8; 16],
    decision: String,
    expiry: u64,
}

fn approval() -> Approval {
    Approval {
        request_id: [9; 16],
        decision: "approve".into(),
        expiry: 1_700_000_000,
    }
}

#[test]
fn a_statement_verifies_under_its_class_only() {
    let mut rng = SeededRng::from_u64(1);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    let public = device.verifying_key();
    let signature = device.sign(APPROVAL, &approval()).unwrap();

    assert_eq!(public.verify(APPROVAL, &approval(), &signature), Ok(()));
    // The same key and bytes, presented as another statement class, do not verify.
    assert_eq!(
        public.verify(RECEIPT, &approval(), &signature),
        Err(CryptoError::VerificationFailed)
    );
    // Any change to the statement fails.
    let mut altered = approval();
    altered.decision = "reject".into();
    assert_eq!(
        public.verify(APPROVAL, &altered, &signature),
        Err(CryptoError::VerificationFailed)
    );
    // Another key's signature fails.
    let other = SigningKey::generate(&mut rng, KeyClass::Device);
    assert_eq!(
        other
            .verifying_key()
            .verify(APPROVAL, &approval(), &signature),
        Err(CryptoError::VerificationFailed)
    );
}

#[test]
fn a_device_key_cannot_sign_a_controller_statement() {
    let mut rng = SeededRng::from_u64(2);
    let device = SigningKey::generate(&mut rng, KeyClass::Device);
    assert_eq!(
        device.sign(CONSENT_LOOSENING, &approval()).unwrap_err(),
        CryptoError::KeyClassMismatch {
            key: KeyClass::Device,
            statement: "ratatoskr.consent-loosening",
        }
    );
    let controller = SigningKey::generate(&mut rng, KeyClass::Controller);
    assert!(controller.sign(APPROVAL, &approval()).is_err());
    let signature = controller.sign(CONSENT_LOOSENING, &approval()).unwrap();
    assert!(
        controller
            .verifying_key()
            .verify(CONSENT_LOOSENING, &approval(), &signature)
            .is_ok()
    );
}

#[test]
fn signed_bytes_are_the_length_prefixed_tag_then_the_canonical_value() {
    let bytes = signed_bytes(APPROVAL, &7u64).unwrap();
    let mut expected = vec![18];
    expected.extend_from_slice(b"ratatoskr.approval");
    expected.push(7);
    assert_eq!(bytes, expected);
    // A tag that is a prefix of another cannot collide: the length prefix differs.
    let short = StatementClass::new("ratatoskr.a", KeyClass::Device);
    assert_ne!(
        signed_bytes(short, "pproval").unwrap(),
        signed_bytes(APPROVAL, "").unwrap()
    );
}

#[test]
fn public_keys_and_signatures_round_trip_through_rce() {
    let mut rng = SeededRng::from_u64(3);
    let key = SigningKey::generate(&mut rng, KeyClass::Broker);
    let broker = StatementClass::new("ratatoskr.annotation", KeyClass::Broker);
    let signature = key.sign(broker, &approval()).unwrap();

    let public_bytes = rtk_codec::to_vec(&key.verifying_key()).unwrap();
    assert_eq!(public_bytes.len(), 32);
    let public: VerifyingKey = rtk_codec::from_slice(&public_bytes).unwrap();
    let signature_bytes = rtk_codec::to_vec(&signature).unwrap();
    assert_eq!(signature_bytes.len(), 65);
    let decoded: Signature = rtk_codec::from_slice(&signature_bytes).unwrap();
    assert_eq!(public.verify(broker, &approval(), &decoded), Ok(()));

    assert!(rtk_codec::from_slice::<Signature>(&signature_bytes[..64]).is_err());
}

#[test]
fn invalid_public_keys_are_refused() {
    // y = 2 is not on the curve.
    let mut not_a_point = [0u8; 32];
    not_a_point[0] = 2;
    assert_eq!(
        VerifyingKey::from_bytes(&not_a_point),
        Err(CryptoError::InvalidKey)
    );
    assert!(rtk_codec::from_slice::<VerifyingKey>(&not_a_point).is_err());
}

#[test]
fn small_order_keys_never_verify() {
    // The identity point: every signature "verifies" under cofactorless lax rules; strict
    // verification refuses it.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let key = VerifyingKey::from_bytes(&identity).unwrap();
    let mut forged = [0u8; 64];
    forged[0] = 1;
    assert_eq!(
        key.verify(APPROVAL, &approval(), &Signature::from_bytes(&forged)),
        Err(CryptoError::VerificationFailed)
    );
}

#[test]
fn seeded_generation_replays_exactly() {
    let a = SigningKey::generate(&mut SeededRng::from_u64(42), KeyClass::Device);
    let b = SigningKey::generate(&mut SeededRng::from_u64(42), KeyClass::Device);
    let c = SigningKey::generate(&mut SeededRng::from_u64(43), KeyClass::Device);
    assert_eq!(a.verifying_key(), b.verifying_key());
    assert_ne!(a.verifying_key(), c.verifying_key());
}

proptest! {
    #[test]
    fn hostile_keys_and_signatures_never_panic(
        key in any::<[u8; 32]>(),
        signature in proptest::collection::vec(any::<u8>(), 64),
        value in any::<u64>(),
    ) {
        let signature: [u8; 64] = signature.try_into().unwrap();
        if let Ok(key) = VerifyingKey::from_bytes(&key) {
            let _ = key.verify(APPROVAL, &value, &Signature::from_bytes(&signature));
        }
        let mut encoded = vec![64];
        encoded.extend_from_slice(&signature);
        prop_assert!(rtk_codec::from_slice::<Signature>(&encoded).is_ok());
    }
}

#[test]
fn offline_signers_are_pinned_and_cannot_become_device_keys() {
    let mut rng = SeededRng::from_u64(879);
    for class in [
        KeyClass::OrgRoot,
        KeyClass::ReleaseSigner,
        KeyClass::RecoverySigner,
    ] {
        let local = SigningKey::generate(&mut rng, class);
        let public = local.verifying_key();
        let statement = StatementClass::new("ratatoskr.offline.test", class);
        let expected = signed_bytes(statement, &approval()).unwrap();
        let token = SigningKey::offline_provider(class, public, move |bytes| {
            assert_eq!(bytes, expected);
            local.sign(statement, &approval())
        })
        .unwrap();
        let signature = token.sign(statement, &approval()).unwrap();
        public.verify(statement, &approval(), &signature).unwrap();
        assert!(token.sign(APPROVAL, &approval()).is_err());
        let wrong = SigningKey::generate(&mut rng, class);
        let token = SigningKey::offline_provider(class, public, move |_| {
            wrong.sign(statement, &approval())
        })
        .unwrap();
        assert_eq!(
            token.sign(statement, &approval()),
            Err(CryptoError::VerificationFailed)
        );
        assert!(
            SigningKey::offline_provider(KeyClass::Device, public, move |_| Ok(signature)).is_err()
        );
    }
}

#[test]
fn an_old_sealed_signature_still_verifies_with_an_extended_nested_record() {
    use rtk_crypto::{AeadKey, AeadNonce};
    #[derive(Serialize)]
    enum OldLimit {
        Days(u32),
    }
    #[derive(Serialize)]
    struct Old {
        limit: OldLimit,
    }
    #[derive(Serialize, Deserialize)]
    enum Limit {
        Days(u32),
        Milliseconds(u64),
    }
    #[derive(Serialize, Deserialize)]
    struct Current {
        limit: Limit,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    }

    let mut rng = SeededRng::from_u64(68);
    let signer = SigningKey::generate(&mut rng, KeyClass::Device);
    let old = Old {
        limit: OldLimit::Days(3),
    };
    let signature = signer.sign(APPROVAL, &old).unwrap();
    // Independent RCE fixture. One field, the variant name and its minimal varint payload.
    let bytes = b"\x01\x05limit\x04Days\x03";
    assert_eq!(rtk_codec::to_vec(&old).unwrap(), bytes);
    let key = AeadKey::generate(&mut rng);
    let ciphertext = key.seal(&AeadNonce::ZERO, b"record", bytes).unwrap();
    let opened = key.open(&AeadNonce::ZERO, b"record", &ciphertext).unwrap();
    let mut read: Current = rtk_codec::from_slice(&opened).unwrap();
    assert!(matches!(read.limit, Limit::Days(3)));
    assert_eq!(rtk_codec::to_vec(&read).unwrap(), bytes);
    let public = signer.verifying_key();
    public.verify(APPROVAL, &read, &signature).unwrap();
    read.limit = Limit::Milliseconds(3);
    assert!(public.verify(APPROVAL, &read, &signature).is_err());
}
