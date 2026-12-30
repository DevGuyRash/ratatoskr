//! PRD §17.6. A mailbox with a local encryption subkey for public bridge tests.
use pgp::composed::KeyType;

const CURVE25519: KeyType = KeyType::ECDH(pgp::crypto::ecc_curve::ECCCurve::Curve25519Legacy);

pub fn recipient(rng: &mut rtk_crypto::SeededRng) -> pgp::composed::SignedSecretKey {
    recipient_with(rng, vec![CURVE25519])
}

/// As [`recipient`], with a second encryption subkey after the first, as a long-lived
/// certificate has after its holder adds a new key.
#[allow(dead_code)]
pub fn recipient_with_two_encryption_subkeys(
    rng: &mut rtk_crypto::SeededRng,
) -> pgp::composed::SignedSecretKey {
    recipient_with(rng, vec![CURVE25519, CURVE25519])
}

/// An Ed25519 certificate with an encryption subkey of each of `subkeys`, in this order.
pub fn recipient_with(
    rng: &mut rtk_crypto::SeededRng,
    subkeys: Vec<KeyType>,
) -> pgp::composed::SignedSecretKey {
    recipient_key(rng, KeyType::Ed25519Legacy, subkeys)
}

pub fn recipient_key(
    rng: &mut rtk_crypto::SeededRng,
    primary: KeyType,
    subkeys: Vec<KeyType>,
) -> pgp::composed::SignedSecretKey {
    use pgp::composed::{EncryptionCaps, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    let subkeys = subkeys
        .into_iter()
        .map(|key_type| {
            SubkeyParamsBuilder::default()
                .key_type(key_type)
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap()
        })
        .collect::<Vec<_>>();
    SecretKeyParamsBuilder::default()
        .key_type(primary)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Human <human@example.test>".into())
        .subkeys(subkeys)
        .build()
        .unwrap()
        .generate(rng)
        .unwrap()
}
