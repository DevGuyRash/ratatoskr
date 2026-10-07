//! Passphrases and Argon2id wraps (§3.9, §4.4, §4.11, §22.3).
//!
//! Argon2id (RFC 9106) stretches a passphrase or a machine-bound key into a wrap key. Its cost is
//! a §3.9 security bound: at least 64 MiB and 3 passes (default 256 MiB, 3 passes). Parameters
//! below the bound are refused with `bound-violated:argon2id-cost`. A wrapped object's recorded
//! parameters are unauthenticated until it is opened, so costs above a ceiling of four times the
//! default memory and a few passes are refused before stretching, and the working memory is
//! reserved fallibly: a hostile wrapped object gets a typed refusal, never an abort. The working
//! memory is zeroized after use, since its final blocks determine the derived key.
//!
//! Generated passphrases carry 96 bits by default and never fewer than 80.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{AeadKey, AeadNonce, CryptoError, Rng};

/// The §3.9 parameter name used in `bound-violated:<parameter>` for the Argon2id cost.
pub const ARGON2ID_COST: &str = "argon2id-cost";
/// The §3.9 parameter name used in `bound-violated:<parameter>` for generated-passphrase entropy.
pub const PASSPHRASE_ENTROPY: &str = "passphrase-entropy";

/// Default entropy of a generated passphrase, in bits (§3.9).
pub const DEFAULT_PASSPHRASE_BITS: u32 = 96;
/// Minimum entropy of a generated passphrase, in bits (§3.9 bound).
pub const MIN_PASSPHRASE_BITS: u32 = 80;

/// What the client says, in these words, when a user chooses a passphrase weaker than the bound
/// (§4.11).
pub const WEAK_PASSPHRASE_WARNING: &str =
    "Anyone who obtains the wrapped object can guess it offline.";

/// Argon2id cost parameters, recorded beside every wrapped object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Number of passes (time cost).
    pub passes: u32,
    /// Degree of parallelism (lanes).
    pub parallelism: u32,
}

impl Argon2Params {
    /// The §3.9 default: 256 MiB, 3 passes, one lane.
    pub const DEFAULT: Argon2Params = Argon2Params {
        memory_kib: 256 * 1024,
        passes: 3,
        parallelism: 1,
    };
    /// The §3.9 bound's memory floor: 64 MiB.
    pub const MIN_MEMORY_KIB: u32 = 64 * 1024;
    /// The §3.9 bound's pass floor.
    pub const MIN_PASSES: u32 = 3;
    /// Ceiling on memory (1 GiB, four times the default): higher costs are refused before
    /// stretching.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    /// Ceiling on passes.
    pub const MAX_PASSES: u32 = 8;
    /// Sanity ceiling on lanes.
    pub const MAX_PARALLELISM: u32 = 16;

    /// Check the parameters against the §3.9 bound and the sanity ceilings.
    pub fn check(&self) -> Result<(), CryptoError> {
        if self.memory_kib < Self::MIN_MEMORY_KIB || self.passes < Self::MIN_PASSES {
            return Err(CryptoError::BoundViolated {
                parameter: ARGON2ID_COST,
            });
        }
        if self.memory_kib > Self::MAX_MEMORY_KIB
            || self.passes > Self::MAX_PASSES
            || self.parallelism == 0
            || self.parallelism > Self::MAX_PARALLELISM
        {
            return Err(CryptoError::ExcessiveWorkFactor);
        }
        Ok(())
    }

    /// Stretch `secret` with `salt` into a 32-byte wrap key, after checking the parameters.
    pub(crate) fn derive_key(
        &self,
        secret: &[u8],
        salt: &[u8; 16],
    ) -> Result<AeadKey, CryptoError> {
        self.check()?;
        let mut key = Zeroizing::new([0u8; 32]);
        self.stretch(secret, salt, key.as_mut())?;
        Ok(AeadKey::from_bytes(key))
    }

    /// Argon2id of `secret` and `salt` into all of `out`, in working memory that is reserved
    /// fallibly (refused as [`CryptoError::ExcessiveWorkFactor`] when it cannot be had) and
    /// zeroized afterwards. The caller has checked the parameters.
    pub(crate) fn stretch(
        &self,
        secret: &[u8],
        salt: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        let params = argon2::Params::new(self.memory_kib, self.passes, self.parallelism, None)
            .map_err(|_| CryptoError::ExcessiveWorkFactor)?;
        let mut memory: Zeroizing<Vec<argon2::Block>> = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(params.block_count())
            .map_err(|_| CryptoError::ExcessiveWorkFactor)?;
        memory.resize(params.block_count(), argon2::Block::default());
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into_with_memory(secret, salt, out, &mut memory[..])
            .map_err(|_| CryptoError::InvalidLength)
    }
}

impl Default for Argon2Params {
    fn default() -> Self {
        Argon2Params::DEFAULT
    }
}

/// A passphrase, zeroized on drop, with no `Debug`, `Display` or serialization.
pub struct Passphrase {
    text: Zeroizing<String>,
    generated_bits: Option<u32>,
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

impl Passphrase {
    /// A passphrase the user typed or chose.
    pub fn new(text: String) -> Self {
        Passphrase {
            text: Zeroizing::new(text),
            generated_bits: None,
        }
    }

    /// Generate a passphrase of at least `bits` bits of entropy: lowercase base32 in groups of
    /// four, e.g. `k3fa-x2pq-…`. Fewer than [`MIN_PASSPHRASE_BITS`] is refused.
    pub fn generate(rng: &mut dyn Rng, bits: u32) -> Result<Self, CryptoError> {
        if bits < MIN_PASSPHRASE_BITS {
            return Err(CryptoError::BoundViolated {
                parameter: PASSPHRASE_ENTROPY,
            });
        }
        let symbols = bits.div_ceil(5);
        let mut text = Zeroizing::new(String::with_capacity(symbols as usize * 5 / 4 + 1));
        for index in 0..symbols {
            if index > 0 && index % 4 == 0 {
                text.push('-');
            }
            // Rejection-free: 32 symbols divide 256, so `byte % 32` is uniform.
            let mut byte = [0u8; 1];
            rng.fill_bytes(&mut byte);
            text.push(char::from(BASE32[usize::from(byte[0] % 32)]));
        }
        Ok(Passphrase {
            text,
            generated_bits: Some(symbols * 5),
        })
    }

    /// The passphrase text, to show a generated passphrase to its owner once or to pass to an
    /// external tool.
    pub fn expose_secret(&self) -> &str {
        &self.text
    }

    /// Entropy in bits: exact for a generated passphrase; for a chosen one, the conservative
    /// NIST SP 800-63-1 Appendix A estimate (4 bits for the first character, 2 for the next
    /// seven, 1.5 for the next twelve, 1 thereafter, plus 6 for mixed case with non-letters).
    pub fn entropy_bits(&self) -> u32 {
        if let Some(bits) = self.generated_bits {
            return bits;
        }
        let mut half_bits: u32 = 0;
        for (index, _) in self.text.chars().enumerate() {
            half_bits += match index {
                0 => 8,
                1..=7 => 4,
                8..=19 => 3,
                _ => 2,
            };
        }
        let has_upper = self.text.chars().any(char::is_uppercase);
        let has_non_letter = self.text.chars().any(|c| !c.is_alphabetic());
        if has_upper && has_non_letter {
            half_bits += 12;
        }
        half_bits / 2
    }

    /// The §4.11 warning, in its exact words, when this passphrase is below the 80-bit bound.
    pub fn weakness_warning(&self) -> Option<&'static str> {
        (self.entropy_bits() < MIN_PASSPHRASE_BITS).then_some(WEAK_PASSPHRASE_WARNING)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

/// A value wrapped under a passphrase, with its Argon2id parameters recorded beside it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseWrapped {
    /// The stretching parameters used.
    pub params: Argon2Params,
    /// The Argon2id salt.
    pub salt: [u8; 16],
    /// The AEAD nonce.
    pub nonce: [u8; 12],
    /// ChaCha20-Poly1305 ciphertext of the wrapped value.
    pub ciphertext: Vec<u8>,
}

const WRAP_TAG: &str = "ratatoskr.passphrase-wrap";

fn wrap_aad(params: &Argon2Params, salt: &[u8; 16], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(rtk_codec::to_vec(&(WRAP_TAG, params, salt, aad))?)
}

/// Wrap `plaintext` under `passphrase` (backup wraps, the L2 link factor, §4.11, §13.4).
///
/// `aad` binds the wrapped object to its context; unwrapping needs the same `aad`.
pub fn wrap_with_passphrase(
    rng: &mut dyn Rng,
    passphrase: &Passphrase,
    params: Argon2Params,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<PassphraseWrapped, CryptoError> {
    let salt: [u8; 16] = crate::rng::random_array(rng);
    let key = params.derive_key(passphrase.as_bytes(), &salt)?;
    let nonce = AeadNonce::random(rng);
    let ciphertext = key.seal(&nonce, &wrap_aad(&params, &salt, aad)?, plaintext)?;
    Ok(PassphraseWrapped {
        params,
        salt,
        nonce: nonce.0,
        ciphertext,
    })
}

/// Unwrap a [`PassphraseWrapped`] value. The recorded parameters are checked against the bound
/// before any stretching.
pub fn unwrap_with_passphrase(
    wrapped: &PassphraseWrapped,
    passphrase: &Passphrase,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let key = wrapped
        .params
        .derive_key(passphrase.as_bytes(), &wrapped.salt)?;
    key.open(
        &AeadNonce(wrapped.nonce),
        &wrap_aad(&wrapped.params, &wrapped.salt, aad)?,
        &wrapped.ciphertext,
    )
}
