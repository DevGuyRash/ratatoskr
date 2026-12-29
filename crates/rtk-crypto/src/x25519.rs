//! X25519 key agreement keys; also the HPKE recipient keys (DHKEM(X25519, HKDF-SHA256)).

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{CryptoError, Rng};

/// An X25519 secret key, zeroized on drop, with no `Debug` or serialization.
pub struct X25519Secret(Zeroizing<[u8; 32]>);

impl X25519Secret {
    /// A fresh secret key.
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(bytes.as_mut());
        X25519Secret(bytes)
    }

    /// Derive a recipient key from a high-entropy process secret and a
    /// domain-separated context unique to one enrollment offer (§4.2).
    pub fn for_oidc_offer(seed: &[u8; 32], context: &[u8]) -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        crate::hkdf_sha256(b"ratatoskr.oidc.offer-key", seed, context, bytes.as_mut())?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_bytes(bytes: &[u8; 32]) -> Self {
        X25519Secret(Zeroizing::new(*bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The matching public key.
    pub fn public_key(&self) -> X25519Public {
        let secret = x25519_dalek::StaticSecret::from(*self.0);
        X25519Public(x25519_dalek::PublicKey::from(&secret).to_bytes())
    }

    /// The X25519 shared secret with `peer`.
    ///
    /// Refused when the result is the all-zero point (a small-order peer key), which would make
    /// the "shared" secret known to everyone.
    pub fn diffie_hellman(&self, peer: &X25519Public) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let secret = x25519_dalek::StaticSecret::from(*self.0);
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer.0));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

impl Clone for X25519Secret {
    fn clone(&self) -> Self {
        X25519Secret(Zeroizing::new(*self.0))
    }
}

/// An X25519 public key. Encodes as its 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct X25519Public([u8; 32]);

impl X25519Public {
    /// Wrap 32 public-key bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        X25519Public(bytes)
    }

    /// The 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }
}

impl fmt::Debug for X25519Public {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "X25519Public(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}
