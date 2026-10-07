//! HPKE envelopes, X25519 agreement, and ChaCha20-Poly1305 (§7.1, §7.11, §22.3).

use proptest::prelude::*;
use rtk_crypto::{
    AeadKey, AeadNonce, CryptoError, HpkeEnvelope, SeededRng, X25519Public, X25519Secret,
    hpke_open, hpke_seal,
};

#[test]
fn hpke_envelopes_open_only_for_the_recipient_with_the_same_context() {
    let mut rng = SeededRng::from_u64(10);
    let custodian = X25519Secret::generate(&mut rng);
    let stranger = X25519Secret::generate(&mut rng);
    let envelope = hpke_seal(
        &custodian.public_key(),
        b"ratatoskr.secret-envelope",
        b"handle:42",
        b"value",
    )
    .unwrap();

    let opened = hpke_open(
        &custodian,
        b"ratatoskr.secret-envelope",
        b"handle:42",
        &envelope,
    )
    .unwrap();
    assert_eq!(opened.as_slice(), b"value");

    let refused = Err(CryptoError::DecryptionFailed);
    assert_eq!(
        hpke_open(
            &stranger,
            b"ratatoskr.secret-envelope",
            b"handle:42",
            &envelope
        )
        .map(|_| ()),
        refused
    );
    assert_eq!(
        hpke_open(&custodian, b"other-info", b"handle:42", &envelope).map(|_| ()),
        refused
    );
    assert_eq!(
        hpke_open(
            &custodian,
            b"ratatoskr.secret-envelope",
            b"handle:43",
            &envelope
        )
        .map(|_| ()),
        refused
    );
    let mut tampered = envelope.clone();
    tampered.ciphertext[0] ^= 1;
    assert_eq!(
        hpke_open(
            &custodian,
            b"ratatoskr.secret-envelope",
            b"handle:42",
            &tampered
        )
        .map(|_| ()),
        refused
    );
}

#[test]
fn hpke_sealing_is_randomized_and_envelopes_encode_canonically() {
    let mut rng = SeededRng::from_u64(11);
    let recipient = X25519Secret::generate(&mut rng);
    let a = hpke_seal(&recipient.public_key(), b"", b"", b"same").unwrap();
    let b = hpke_seal(&recipient.public_key(), b"", b"", b"same").unwrap();
    assert_ne!(a, b);

    let bytes = rtk_codec::to_vec(&a).unwrap();
    let decoded: HpkeEnvelope = rtk_codec::from_slice(&bytes).unwrap();
    assert_eq!(
        hpke_open(&recipient, b"", b"", &decoded)
            .unwrap()
            .as_slice(),
        b"same"
    );
}

#[test]
fn x25519_agreement_is_symmetric_and_refuses_small_order_peers() {
    let mut rng = SeededRng::from_u64(12);
    let alice = X25519Secret::generate(&mut rng);
    let bob = X25519Secret::generate(&mut rng);
    assert_eq!(
        *alice.diffie_hellman(&bob.public_key()).unwrap(),
        *bob.diffie_hellman(&alice.public_key()).unwrap()
    );
    let zero = X25519Public::from_bytes([0; 32]);
    assert!(matches!(
        alice.diffie_hellman(&zero),
        Err(CryptoError::InvalidKey)
    ));
    let public = alice.public_key();
    let decoded: X25519Public =
        rtk_codec::from_slice(&rtk_codec::to_vec(&public).unwrap()).unwrap();
    assert_eq!(decoded, public);
}

#[test]
fn aead_round_trips_and_detects_tampering() {
    let mut rng = SeededRng::from_u64(13);
    let key = AeadKey::generate(&mut rng);
    let nonce = AeadNonce::random(&mut rng);
    let sealed = key.seal(&nonce, b"header", b"body").unwrap();
    assert_eq!(sealed.len(), 4 + rtk_crypto::AEAD_TAG_LEN);
    assert_eq!(
        key.open(&nonce, b"header", &sealed).unwrap().as_slice(),
        b"body"
    );

    assert!(key.open(&nonce, b"other header", &sealed).is_err());
    assert!(key.open(&AeadNonce::ZERO, b"header", &sealed).is_err());
    let mut flipped = sealed.clone();
    flipped[1] ^= 0x80;
    assert!(key.open(&nonce, b"header", &flipped).is_err());
    assert!(key.open(&nonce, b"header", &sealed[..3]).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn hostile_envelopes_never_open_or_panic(
        enc in any::<[u8; 32]>(),
        ciphertext in proptest::collection::vec(any::<u8>(), 0..80),
    ) {
        let recipient = X25519Secret::generate(&mut SeededRng::from_u64(14));
        let envelope = HpkeEnvelope { enc, ciphertext };
        prop_assert!(hpke_open(&recipient, b"info", b"aad", &envelope).is_err());
    }
}
