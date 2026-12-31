//! SSH keys as external signers (§4.11): an `sshsig` signature over the domain-separated
//! canonical statement, verified with the adopted `ssh-key` implementation.
//!
//! A controller statement signed with an SSH key uses the namespace
//! [`SSHSIG_CONTROLLER_NAMESPACE`]. The signed message is [`signed_bytes`](crate::signed_bytes)
//! of the statement, exactly what a native key would sign. Allowed algorithms: `ssh-ed25519`
//! and the FIDO-backed `sk-ssh-ed25519@openssh.com`. SSH has no revocation format; a role ends
//! by binding expiry or a Ratatoskr revocation, which the caller checks.
//!
//! What verification establishes beyond `ssh-key`'s own check (§4.11, spec 02 rule 175):
//! - the Ed25519 key is not a small-order point. `ssh-key` verifies with the permissive Ed25519
//!   equation, under which such a key accepts a signature on any message that anyone can make;
//!   native keys verify strictly and never accept one either;
//! - for a FIDO key, the authenticator's signed flags show user presence, and user verification
//!   too when the caller's role requires it. A plain `ssh-ed25519` key has no authenticator data,
//!   so it never satisfies a user-verification requirement.

use serde::Serialize;
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, PublicKey, SshSig};

use crate::{CryptoError, StatementClass, signed_bytes};

/// The `sshsig` namespace for controller statements (§4.11).
pub const SSHSIG_CONTROLLER_NAMESPACE: &str = "ratatoskr-controller";

/// Upper bound on the size of an OpenSSH public key line or armored signature we parse.
const MAX_TEXT: usize = 16 * 1024;

/// The FIDO authenticator-data flag for user presence.
const USER_PRESENT: u8 = 0x01;
/// The FIDO authenticator-data flag for user verification.
const USER_VERIFIED: u8 = 0x04;

/// The Ed25519 seed inside an OpenSSH private key that `passphrase` protects.
///
/// Its own file states how often bcrypt runs, so a number far above what `ssh-keygen` writes is
/// refused before the work.
pub fn unwrap_ssh_key(
    passphrase: &[u8],
    key: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    const MAX_ROUNDS: u32 = 256;
    if key.len() > MAX_TEXT {
        return Err(CryptoError::Malformed);
    }
    let text = std::str::from_utf8(key).map_err(|_| CryptoError::Malformed)?;
    let wrapped = ssh_key::PrivateKey::from_openssh(text).map_err(|_| CryptoError::Malformed)?;
    match wrapped.kdf() {
        ssh_key::Kdf::Bcrypt { rounds, .. } if *rounds <= MAX_ROUNDS => {}
        ssh_key::Kdf::Bcrypt { .. } => return Err(CryptoError::ExcessiveWorkFactor),
        _ => return Err(CryptoError::Malformed),
    }
    if wrapped.algorithm() != Algorithm::Ed25519 {
        return Err(CryptoError::UnsupportedAlgorithm);
    }
    let opened = wrapped
        .decrypt(passphrase)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    match opened.key_data() {
        ssh_key::private::KeypairData::Ed25519(pair) => {
            Ok(zeroize::Zeroizing::new(pair.private.to_bytes()))
        }
        _ => Err(CryptoError::UnsupportedAlgorithm),
    }
}

/// An SSH public key on the allowed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKey(PublicKey);

impl SshPublicKey {
    /// Parse an OpenSSH public key line (`ssh-ed25519 AAAA… comment`), refusing algorithms off
    /// the allowed list and Ed25519 keys that are not valid, non-small-order points.
    pub fn from_openssh(line: &str) -> Result<Self, CryptoError> {
        if line.len() > MAX_TEXT {
            return Err(CryptoError::Malformed);
        }
        let key = PublicKey::from_openssh(line.trim()).map_err(|_| CryptoError::Malformed)?;
        let point = match key.key_data() {
            KeyData::Ed25519(point) => point.0,
            KeyData::SkEd25519(sk) => sk.public_key().0,
            _ => return Err(CryptoError::UnsupportedAlgorithm),
        };
        let point =
            ed25519_dalek::VerifyingKey::from_bytes(&point).map_err(|_| CryptoError::InvalidKey)?;
        if point.is_weak() {
            return Err(CryptoError::InvalidKey);
        }
        Ok(SshPublicKey(key))
    }

    /// Check a forge account's OpenSSH public-key list. A malformed document
    /// cannot establish absence. Ignore comments and allow other key algorithms.
    pub fn listed_by_forge(&self, document: &[u8]) -> Result<bool, CryptoError> {
        let mut listed = false;
        let text = std::str::from_utf8(document).map_err(|_| CryptoError::Malformed)?;
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            if line.len() > MAX_TEXT {
                return Err(CryptoError::Malformed);
            }
            let key = PublicKey::from_openssh(line).map_err(|_| CryptoError::Malformed)?;
            listed |= key.key_data() == self.0.key_data();
        }
        Ok(listed)
    }

    /// Whether a FIDO authenticator holds the key. [`verify_sshsig`] accepts none of its
    /// signatures without the authenticator's user-presence flag.
    pub fn needs_presence(&self) -> bool {
        matches!(self.0.key_data(), KeyData::SkEd25519(_))
    }

    /// The key's `SHA256:…` fingerprint, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint(ssh_key::HashAlg::Sha256).to_string()
    }
}

/// Verify an armored `sshsig` signature (`-----BEGIN SSH SIGNATURE-----`) by `key`, in
/// `namespace`, over `value` as a statement of `class`.
///
/// A FIDO key's signature must carry the user-presence flag, and also the user-verification
/// flag when `require_user_verification` is set (the role requires it); a plain key is refused
/// when user verification is required.
pub fn verify_sshsig<T: Serialize + ?Sized>(
    key: &SshPublicKey,
    namespace: &str,
    class: StatementClass,
    value: &T,
    armored_signature: &str,
    require_user_verification: bool,
) -> Result<(), CryptoError> {
    if armored_signature.len() > MAX_TEXT {
        return Err(CryptoError::Malformed);
    }
    let signature =
        SshSig::from_pem(armored_signature.trim()).map_err(|_| CryptoError::Malformed)?;
    let message = signed_bytes(class, value)?;
    key.0
        .verify(namespace, &message, &signature)
        .map_err(|_| CryptoError::VerificationFailed)?;
    let required = if require_user_verification {
        USER_PRESENT | USER_VERIFIED
    } else {
        USER_PRESENT
    };
    let flags = match signature.algorithm() {
        // The signature data is the Ed25519 signature, the flags byte, then the counter.
        Algorithm::SkEd25519 => signature.signature().as_bytes().get(64).copied(),
        _ => None,
    };
    match flags {
        Some(flags) if flags & required == required => Ok(()),
        None if !require_user_verification => Ok(()),
        _ => Err(CryptoError::VerificationFailed),
    }
}
