//! ChaCha20-Poly1305 (RFC 8439), adopted (§22.3).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

use crate::{CryptoError, Rng};

/// Size of a nonce in bytes.
pub const AEAD_NONCE_LEN: usize = 12;
/// Size of the authentication tag appended to every ciphertext.
pub const AEAD_TAG_LEN: usize = 16;

/// A ChaCha20-Poly1305 key, zeroized on drop, with no `Debug` or serialization.
///
/// The caller owns nonce uniqueness: never seal twice under one key with the same nonce. A key
/// used for a single message may use [`AeadNonce::ZERO`]; otherwise draw nonces with
/// [`AeadNonce::random`] and rotate the key long before 2^32 messages.
pub struct AeadKey(Zeroizing<[u8; 32]>);

/// A 96-bit ChaCha20-Poly1305 nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadNonce(pub [u8; AEAD_NONCE_LEN]);

impl AeadNonce {
    /// The all-zero nonce, for keys that seal exactly one message.
    pub const ZERO: AeadNonce = AeadNonce([0; AEAD_NONCE_LEN]);

    /// A random nonce.
    pub fn random(rng: &mut dyn Rng) -> Self {
        AeadNonce(crate::rng::random_array(rng))
    }
}

impl AeadKey {
    /// A fresh random key.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(bytes.as_mut());
        AeadKey(bytes)
    }

    /// A key from 32 bytes (for example an HKDF output or an unwrapped key).
    pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> Self {
        AeadKey(bytes)
    }

    /// The raw key, for callers that must carry it inside a sealed body or wrap it.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encrypt and authenticate `plaintext`, also authenticating `aad`.
    pub fn seal(
        &self,
        nonce: &AeadNonce,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.cipher()
            .encrypt(
                Nonce::from_slice(&nonce.0),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::InvalidLength)
    }

    /// Decrypt `ciphertext` sealed with the same nonce and `aad`.
    pub fn open(
        &self,
        nonce: &AeadNonce,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.cipher()
            .decrypt(
                Nonce::from_slice(&nonce.0),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    pub(crate) fn cipher(&self) -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(Key::from_slice(self.0.as_ref()))
    }
}
