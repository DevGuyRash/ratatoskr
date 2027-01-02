//! Broker fixture for signed succession and restore evidence (PRD §§7.7, 18.4).
use rtk_crypto::{KeyClass, SeededRng, SigningKey};

pub fn signer(seed: &[u8; 32]) -> SigningKey {
    let mut signing = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        seed,
        b"ratatoskr.broker.signing",
        &mut *signing,
    )
    .unwrap();
    SigningKey::generate(&mut SeededRng::from_seed(*signing), KeyClass::Broker)
}
