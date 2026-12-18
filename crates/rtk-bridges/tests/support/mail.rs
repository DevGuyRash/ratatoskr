//! PRD §17.6. A mailbox with a local encryption subkey for public bridge tests.
pub fn recipient(rng: &mut rtk_crypto::SeededRng) -> pgp::composed::SignedSecretKey {
    use pgp::{
        composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder},
        crypto::ecc_curve::ECCCurve,
    };
    SecretKeyParamsBuilder::default()
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Human <human@example.test>".into())
        .subkey(
            SubkeyParamsBuilder::default()
                .key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy))
                .can_encrypt(EncryptionCaps::All)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
        .generate(rng)
        .unwrap()
}
