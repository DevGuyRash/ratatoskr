//! Attachment encryption (§7.9): a STREAM-style chunked AEAD, as `age` uses.
//!
//! Each attachment gets its own random key, generated inside [`AttachmentSealer::new`] so a key
//! is never reused (and nothing is deduplicated across spaces, §6.10). Plaintext is cut into
//! [`CHUNK_SIZE`] chunks, each sealed with ChaCha20-Poly1305 under STREAM-BE32 nonces: a 32-bit
//! chunk index and a final-chunk flag are part of every nonce, so dropping, reordering or
//! truncating chunks fails authentication. The message body carries the key and the SHA-256 of
//! the concatenated ciphertext chunks; the broker stores only the chunks.

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::stream::{
    DecryptorBE32, EncryptorBE32, NewStream, StreamBE32, StreamPrimitive,
};
use zeroize::Zeroizing;

use crate::aead::AEAD_TAG_LEN;
use crate::hash::Sha256Stream;
use crate::{AeadKey, CryptoError, Rng};

/// Plaintext bytes per chunk (64 KiB, as `age`). Every chunk but the last is exactly this long.
pub const CHUNK_SIZE: usize = 64 * 1024;
/// Ciphertext bytes of every chunk but the last.
pub const SEALED_CHUNK_SIZE: usize = CHUNK_SIZE + AEAD_TAG_LEN;

/// The per-attachment key. Carried in the sealed message body; no `Debug` or serialization.
pub struct AttachmentKey(AeadKey);

impl AttachmentKey {
    /// Rebuild from the 32 bytes carried in a message body.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        AttachmentKey(AeadKey::from_bytes(Zeroizing::new(bytes)))
    }

    /// The raw key, for placing in the sealed message body.
    pub fn expose_secret(&self) -> &[u8; 32] {
        self.0.expose_secret()
    }
}

/// What a sealed attachment's message body records: its key and its ciphertext hash.
pub struct SealedAttachment {
    /// The attachment key.
    pub key: AttachmentKey,
    /// SHA-256 over the concatenation of all ciphertext chunks, in order.
    pub ciphertext_hash: [u8; 32],
}

fn stream_nonce() -> GenericArray<u8, chacha20poly1305::aead::consts::U7> {
    // The key is single-use, so the STREAM nonce prefix is fixed, as in `age`.
    GenericArray::default()
}

/// Seals one attachment, chunk by chunk.
pub struct AttachmentSealer {
    key: AttachmentKey,
    encryptor: EncryptorBE32<ChaCha20Poly1305>,
    hash: Sha256Stream,
}

impl AttachmentSealer {
    /// Start a new attachment under a fresh random key.
    pub fn new(rng: &mut dyn Rng) -> Self {
        let key = AttachmentKey(AeadKey::generate(rng));
        let encryptor = EncryptorBE32::from_aead(key.0.cipher(), &stream_nonce());
        AttachmentSealer {
            key,
            encryptor,
            hash: Sha256Stream::new(),
        }
    }

    /// Seal a non-final chunk, which must be exactly [`CHUNK_SIZE`] bytes.
    pub fn seal_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if plaintext.len() != CHUNK_SIZE {
            return Err(CryptoError::InvalidLength);
        }
        let sealed = self
            .encryptor
            .encrypt_next(plaintext)
            .map_err(|_| CryptoError::StreamExhausted)?;
        self.hash.update(&sealed);
        Ok(sealed)
    }

    /// Seal the final chunk (at most [`CHUNK_SIZE`] bytes; empty only for an empty attachment)
    /// and return it with the attachment's key and ciphertext hash.
    pub fn seal_final(
        mut self,
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, SealedAttachment), CryptoError> {
        if plaintext.len() > CHUNK_SIZE {
            return Err(CryptoError::InvalidLength);
        }
        let sealed = self
            .encryptor
            .encrypt_last(plaintext)
            .map_err(|_| CryptoError::StreamExhausted)?;
        self.hash.update(&sealed);
        Ok((
            sealed,
            SealedAttachment {
                key: self.key,
                ciphertext_hash: self.hash.finish(),
            },
        ))
    }
}

/// Opens one attachment, chunk by chunk, and checks the ciphertext hash at the end.
///
/// Chunks are authenticated one at a time; only [`AttachmentOpener::open_final`] confirms the
/// whole attachment, so treat earlier plaintext as provisional until it succeeds.
pub struct AttachmentOpener {
    decryptor: DecryptorBE32<ChaCha20Poly1305>,
    hash: Sha256Stream,
    expected_hash: [u8; 32],
}

impl AttachmentOpener {
    /// Start opening an attachment with the key and hash from its message body.
    pub fn new(key: &AttachmentKey, ciphertext_hash: [u8; 32]) -> Self {
        AttachmentOpener {
            decryptor: DecryptorBE32::from_aead(key.0.cipher(), &stream_nonce()),
            hash: Sha256Stream::new(),
            expected_hash: ciphertext_hash,
        }
    }

    /// Open a non-final chunk, which must be exactly [`SEALED_CHUNK_SIZE`] bytes.
    pub fn open_chunk(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() != SEALED_CHUNK_SIZE {
            return Err(CryptoError::DecryptionFailed);
        }
        self.hash.update(ciphertext);
        self.decryptor
            .decrypt_next(ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    /// Open the final chunk and confirm the ciphertext hash of the whole attachment.
    pub fn open_final(mut self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if ciphertext.len() < AEAD_TAG_LEN || ciphertext.len() > SEALED_CHUNK_SIZE {
            return Err(CryptoError::DecryptionFailed);
        }
        self.hash.update(ciphertext);
        if !bool::from(subtle::ConstantTimeEq::ct_eq(
            &self.hash.finish()[..],
            &self.expected_hash[..],
        )) {
            return Err(CryptoError::DecryptionFailed);
        }
        self.decryptor
            .decrypt_last(ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }
}

/// Authenticate one STREAM chunk at its absolute position. The caller must first verify
/// the complete ciphertext hash from the signed attachment metadata; this function preserves
/// the STREAM position and final-flag binding without decrypting preceding chunks.
pub fn open_attachment_chunk(
    key: &AttachmentKey,
    index: u32,
    last: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < AEAD_TAG_LEN
        || ciphertext.len() > SEALED_CHUNK_SIZE
        || (!last && ciphertext.len() != SEALED_CHUNK_SIZE)
    {
        return Err(CryptoError::DecryptionFailed);
    }
    StreamBE32::<ChaCha20Poly1305>::from_aead(key.0.cipher(), &stream_nonce())
        .decrypt(index, last, ciphertext)
        .map_err(|_| CryptoError::DecryptionFailed)
}

/// Seal a whole in-memory attachment; returns its ciphertext chunks and body record.
pub fn seal_attachment(
    rng: &mut dyn Rng,
    plaintext: &[u8],
) -> Result<(Vec<Vec<u8>>, SealedAttachment), CryptoError> {
    let mut sealer = AttachmentSealer::new(rng);
    let mut chunks = Vec::with_capacity(plaintext.len() / CHUNK_SIZE + 1);
    let mut rest = plaintext;
    while rest.len() > CHUNK_SIZE {
        let (chunk, tail) = rest.split_at(CHUNK_SIZE);
        chunks.push(sealer.seal_chunk(chunk)?);
        rest = tail;
    }
    let (last, sealed) = sealer.seal_final(rest)?;
    chunks.push(last);
    Ok((chunks, sealed))
}

/// Open a whole attachment: verify the ciphertext hash first, then decrypt every chunk.
pub fn open_attachment<C: AsRef<[u8]>>(
    key: &AttachmentKey,
    ciphertext_hash: [u8; 32],
    chunks: &[C],
) -> Result<Vec<u8>, CryptoError> {
    let mut hash = Sha256Stream::new();
    for chunk in chunks {
        hash.update(chunk.as_ref());
    }
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        &hash.finish()[..],
        &ciphertext_hash[..],
    )) {
        return Err(CryptoError::DecryptionFailed);
    }
    let (last, body) = chunks.split_last().ok_or(CryptoError::DecryptionFailed)?;
    let mut opener = AttachmentOpener::new(key, ciphertext_hash);
    let total: usize = chunks.iter().map(|chunk| chunk.as_ref().len()).sum();
    let mut plaintext = Vec::with_capacity(total);
    for chunk in body {
        plaintext.extend_from_slice(&opener.open_chunk(chunk.as_ref())?);
    }
    plaintext.extend_from_slice(&opener.open_final(last.as_ref())?);
    Ok(plaintext)
}
