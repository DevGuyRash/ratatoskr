//! HPKE (RFC 9180) base mode through the MLS provider's implementation (`hpke-rs` with its
//! RustCrypto backend), so Ratatoskr carries one HPKE, not two (§7.1, §7.11, §22.3).
//!
//! Suite: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, the primitives of MLS
//! ciphersuite 0x0003. The ephemeral key comes from the provider's own OS-seeded generator;
//! `hpke-rs` does not accept an injected one. Sealing is not a decision, so this does not reach
//! the deterministic domain.

use hpke_rs::{Hpke, HpkePrivateKey, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, X25519Public, X25519Secret};

/// An HPKE ciphertext: the encapsulated key and the AEAD ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpkeEnvelope {
    /// The sender's encapsulated ephemeral public key.
    pub enc: [u8; 32],
    /// The sealed plaintext with its 16-byte tag.
    pub ciphertext: Vec<u8>,
}

fn suite() -> Hpke<HpkeRustCrypto> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}

/// Seal `plaintext` to `recipient`, binding `info` (context) and `aad` (associated data).
pub fn hpke_seal(
    recipient: &X25519Public,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeEnvelope, CryptoError> {
    let public = HpkePublicKey::new(recipient.to_bytes().to_vec());
    let (enc, ciphertext) = suite()
        .seal(&public, info, aad, plaintext, None, None, None)
        .map_err(|_| CryptoError::Hpke)?;
    let enc: [u8; 32] = enc.try_into().map_err(|_| CryptoError::Hpke)?;
    Ok(HpkeEnvelope { enc, ciphertext })
}

/// Open an envelope sealed to `recipient` with the same `info` and `aad`.
pub fn hpke_open(
    recipient: &X25519Secret,
    info: &[u8],
    aad: &[u8],
    envelope: &HpkeEnvelope,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let secret = HpkePrivateKey::new(recipient.bytes().to_vec());
    suite()
        .open(
            &envelope.enc,
            &secret,
            info,
            aad,
            &envelope.ciphertext,
            None,
            None,
            None,
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::DecryptionFailed)
}
