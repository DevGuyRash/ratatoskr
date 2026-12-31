//! Hiding commitment for the ordered file declaration (§§6.3, 7.9, 22.3).
use crate::{Rng, Sha256Stream};
use zeroize::Zeroizing;

/// Independent of both the file keys and the franking key. The sequencer
/// must learn neither of those when checking the declaration.
pub struct FileOpening(Zeroizing<[u8; 32]>);

impl FileOpening {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut bytes = Zeroizing::new([0; 32]);
        rng.fill_bytes(bytes.as_mut());
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    /// RCE tuples concatenate their members. A fixed byte array is raw
    /// bytes, so this hashes RCE((opening, uses)) without copying the salt.
    pub fn commitment(&self, encoded_uses: &[u8]) -> [u8; 32] {
        let mut digest = Sha256Stream::new();
        digest.update(b"ratatoskr.file-commitment/1");
        digest.update(self.expose_secret());
        digest.update(encoded_uses);
        digest.finish()
    }
}
