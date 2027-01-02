//! Contracts: typed wrappers over adopted cryptographic primitives.
//!
//! PRD: §4.1 and §12.9 (key classes; domain-separated statements no other key class can sign),
//! §4.11 (external keys as controllers via sshsig or OpenPGP; OPAQUE for its two uses),
//! §4.4 (the key file: mode 0600, Argon2id wrap with parameters beside it, machine-binding
//! record, monotonic state counter), §4.11 and §3.9 (passphrases: Argon2id ≥ 64 MiB and ≥ 3
//! passes, default 256 MiB / 3; generated passphrases 96 bits, never fewer than 80; the exact
//! weak-passphrase warning), §7.1 and §7.11 (HPKE from the MLS provider), §7.9 (attachments:
//! per-attachment keys, STREAM chunks with authenticated index and final flag, ciphertext hash),
//! §9.4 (franking), §10.3 (`effect_id`, `ext_key`, `args_commitment`), §15.1 and §22.8 ED-16
//! (bounded compute pool), §22.3 (adopted primitives; Ratatoskr compositions stay
//! `unreviewed`), §22.8 ED-6 (zeroizing secret containers without `Debug`, `Display` or
//! serialization).
//!
//! # Public API
//!
//! - Randomness: every generator takes `&mut dyn` [`Rng`] (`rand_core` 0.6 `CryptoRng +
//!   RngCore`); drivers pass [`OsRng`], harnesses and tests a [`SeededRng`].
//! - Signatures: [`SigningKey`] (of one [`KeyClass`]) signs `RCE(tag) ‖ RCE(value)` for a
//!   [`StatementClass`]; [`VerifyingKey::verify`] checks strictly; [`signed_bytes`] gives the
//!   exact signed bytes for external signers. [`Signature`] and [`VerifyingKey`] serialize.
//! - Key agreement and envelopes: [`X25519Secret`]/[`X25519Public`], [`hpke_seal`] /
//!   [`hpke_open`] producing an [`HpkeEnvelope`] (RFC 9180 base mode with `info` and `aad`).
//! - AEAD: [`AeadKey`] with [`AeadNonce`] (ChaCha20-Poly1305).
//! - Attachments: [`AttachmentSealer`] / [`AttachmentOpener`] for streaming, or
//!   [`seal_attachment`] / [`open_attachment`] in memory; [`SealedAttachment`] is what the body
//!   carries.
//! - Hashes and KDFs: [`sha256`], [`hmac_sha256`], [`verify_hmac_sha256`], [`hkdf_sha256`].
//! - Passphrases: [`Passphrase`] (generate, entropy, [`WEAK_PASSPHRASE_WARNING`]),
//!   [`Argon2Params`] (bound-checked), [`wrap_with_passphrase`] / [`unwrap_with_passphrase`].
//! - Effects (§10.3): [`EffectKey`], [`effect_id`], [`ext_key`], [`args_commitment`].
//! - Franking (§9.4): [`FrankingKey`], [`commit`], [`verify_opening`], [`BrokerFrankingKey`],
//!   [`broker_tag`], [`verify_broker_tag`].
//! - [`ComputePool`]: bounded std-thread pool; [`ComputePool::submit`] returns an awaitable
//!   [`Pending`], [`ComputePool::run`] and [`ComputePool::run_batch`] block.
//! - Key storage: the [`KeyStore`] trait, [`MemoryKeyStore`], and the §4.4 [`FileKeyStore`]
//!   ([`MachineId`], [`MachineKey`], [`Unlock`]).
//! - External keys and OPAQUE (§4.11), each behind a feature: `sshsig` (`SshPublicKey`,
//!   `verify_sshsig`, namespace `ratatoskr-controller`, FIDO presence and verification flags),
//!   `openpgp` (`OpenPgpCert` with its signing-key expiry, `verify_openpgp_detached`, with
//!   subkey binding and back-signature checks), `smime` (`verify_smime_detached` and
//!   `verify_smime_statement`, naming the signing key and never a person), and `opaque`
//!   (`OpaqueServerSetup`, `OpaqueRecord`, `OpaqueClientRegistration`, `OpaqueClientLogin`,
//!   `OpaqueServerLogin`). External signers sign the same [`signed_bytes`] a native key signs.
//! - Passkeys (§4.2, §4.11), behind the `webauthn` feature: `WebAuthnRelyingParty` verifies an
//!   ES256 authenticator's assertion over a caller's challenge, with user presence and user
//!   verification.
//!
//! Errors are typed: [`CryptoError`], [`KeyStoreError`], [`PoolError`]. Each implements
//! `rtk_types::HasOutcome`; for example [`CryptoError::BoundViolated`] carries a registered
//! `rtk_types::Param` and reports the PRD's `bound-violated:<parameter>`.
#![forbid(unsafe_code)]

mod aead;
mod device_file;
mod effect;
mod error;
mod file;
mod franking;
mod hash;
mod hpke;
mod keyfile;
mod keystore;
pub mod log;
#[cfg(feature = "opaque")]
mod opaque;
#[cfg(feature = "openpgp")]
mod openpgp;
mod passphrase;
mod pool;
pub mod private_fs;
mod rng;
mod sign;
#[cfg(feature = "smime")]
mod smime;
#[cfg(feature = "smime")]
mod smime_encrypt;
#[cfg(feature = "sshsig")]
mod sshsig;
mod stream;
#[cfg(feature = "webauthn")]
mod webauthn;
mod x25519;

pub use aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadKey, AeadNonce};
pub use effect::{EffectKey, args_commitment, effect_id, ext_key};
pub use error::CryptoError;
pub use file::FileOpening;
pub use franking::{
    BrokerFrankingKey, ContentCommitment, FrankingContext, FrankingKey, FrankingTag, broker_tag,
    commit, verify_broker_tag, verify_opening,
};
pub use hash::{Sha256Stream, hkdf_sha256, hmac_sha256, sha256, verify_hmac_sha256};
pub use hpke::{HpkeEnvelope, hpke_open, hpke_seal};
pub use keyfile::{FileKeyStore, MachineId, MachineKey, StateCounter, Unlock};
pub use keystore::{KeyStore, KeyStoreError, MemoryKeyStore};
#[cfg(feature = "opaque")]
pub use opaque::{
    OpaqueClientLogin, OpaqueClientRegistration, OpaqueRecord, OpaqueSecret, OpaqueServerLogin,
    OpaqueServerSetup,
};
#[cfg(feature = "openpgp")]
pub use openpgp::{OpenPgpCert, parse_openpgp_signature, verify_openpgp_detached};
pub use passphrase::{
    Argon2Params, DEFAULT_PASSPHRASE_BITS, MIN_PASSPHRASE_BITS, Passphrase, PassphraseWrapped,
    WEAK_PASSPHRASE_WARNING, unwrap_with_passphrase, wrap_with_passphrase,
};
pub use pool::{ComputePool, Pending, PoolError};
pub use rand_core;
pub use rng::{OsRng, Rng, SeededRng};
pub use sign::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey, signed_bytes};
#[cfg(feature = "smime")]
pub use smime::{SmimeSigner, verify_smime_detached, verify_smime_statement};
#[cfg(feature = "smime")]
pub use smime_encrypt::SmimeRecipient;
#[cfg(feature = "sshsig")]
pub use sshsig::{SSHSIG_CONTROLLER_NAMESPACE, SshPublicKey, unwrap_ssh_key, verify_sshsig};
pub use stream::{
    AttachmentKey, AttachmentOpener, AttachmentSealer, CHUNK_SIZE, SEALED_CHUNK_SIZE,
    SealedAttachment, open_attachment, open_attachment_chunk, seal_attachment,
};
#[cfg(feature = "webauthn")]
pub use webauthn::{
    PasskeyOptions, PasskeyRegistration, SECURITY_KEY_ORIGIN, SECURITY_KEY_PARTY,
    WebAuthnRelyingParty,
};
pub use x25519::{X25519Public, X25519Secret};

/// PKCS#1 public key used for OIDC (§4.2, RFC 7518 §6.3.1).
#[cfg(feature = "oidc")]
#[derive(der::Sequence)]
struct OidcKey<'a> {
    modulus: der::asn1::UintRef<'a>,
    exponent: der::asn1::UintRef<'a>,
}

/// Read the unsigned RSA components of an operator's RS256 public key.
#[cfg(feature = "oidc")]
pub fn oidc_key_parts(key: &[u8]) -> Result<(&[u8], &[u8]), CryptoError> {
    use der::Decode;
    let public = OidcKey::from_der(key).map_err(|_| CryptoError::InvalidKey)?;
    let n = public.modulus.as_bytes();
    let e = public.exponent.as_bytes();
    if !(256..=1024).contains(&n.len())
        || (n.len() == 256 && n[0] < 128)
        || n.last().is_none_or(|b| b & 1 == 0)
        || !(1..=5).contains(&e.len())
        || e == [1]
        || e.last().is_none_or(|b| b & 1 == 0)
    {
        return Err(CryptoError::InvalidKey);
    }
    Ok((n, e))
}

/// Encode the minimal unsigned integers of an OIDC JWK for the RS256 verifier.
#[cfg(feature = "oidc")]
pub fn oidc_public_key(n: &[u8], e: &[u8]) -> Result<Vec<u8>, CryptoError> {
    use der::Encode;
    let key = OidcKey {
        modulus: der::asn1::UintRef::new(n).map_err(|_| CryptoError::InvalidKey)?,
        exponent: der::asn1::UintRef::new(e).map_err(|_| CryptoError::InvalidKey)?,
    }
    .to_der()
    .map_err(|_| CryptoError::InvalidKey)?;
    if oidc_key_parts(&key)? != (n, e) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(key)
}

/// Verify the RS256 signing input of an OIDC ID token (PRD §4.2) with the
/// provider's pinned PKCS#1 DER public key and the TLS provider's verifier.
#[cfg(feature = "oidc")]
pub fn verify_oidc_rs256(key: &[u8], input: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    webpki::aws_lc_rs::RSA_PKCS1_2048_8192_SHA256
        .verify_signature(key, input, signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Classic age recipients are the interoperable X25519 keys used by link
/// fragments (§13.4), deposit descriptors and webhook sinks (§17.3).
#[cfg(feature = "age")]
#[expect(
    deprecated,
    reason = "the published classic age recipient format is required for interoperability"
)]
pub type ClassicAgeRecipient = age::x25519::Recipient;

/// Generate the identity for that same classic format. A PQ identity uses a
/// different fragment grammar and cannot be substituted for a 32-byte key.
#[cfg(feature = "age")]
#[expect(deprecated, reason = "the link format carries an X25519 identity")]
pub fn classic_age_identity() -> age::x25519::Identity {
    age::x25519::Identity::generate()
}
