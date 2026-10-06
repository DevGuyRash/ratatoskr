//! SSH keys as external signers (§4.11): an `sshsig` signature over the domain-separated
//! canonical statement, verified with the adopted `ssh-key` implementation.
//!
//! A controller statement signed with an SSH key uses the namespace
//! [`SSHSIG_CONTROLLER_NAMESPACE`]. The signed message is [`signed_bytes`](crate::signed_bytes)
//! of the statement, exactly what a native key would sign. Allowed algorithms: `ssh-ed25519`
//! and the FIDO-backed `sk-ssh-ed25519@openssh.com`. SSH has no revocation format; a role ends
//! by binding expiry or a Ratatoskr revocation, which the caller checks.

use serde::Serialize;
use ssh_key::{Algorithm, PublicKey, SshSig};

use crate::{CryptoError, StatementClass, signed_bytes};

/// The `sshsig` namespace for controller statements (§4.11).
pub const SSHSIG_CONTROLLER_NAMESPACE: &str = "ratatoskr-controller";

/// Upper bound on the size of an OpenSSH public key line or armored signature we parse.
const MAX_TEXT: usize = 16 * 1024;

/// An SSH public key on the allowed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPublicKey(PublicKey);

impl SshPublicKey {
    /// Parse an OpenSSH public key line (`ssh-ed25519 AAAA… comment`), refusing algorithms off
    /// the allowed list.
    pub fn from_openssh(line: &str) -> Result<Self, CryptoError> {
        if line.len() > MAX_TEXT {
            return Err(CryptoError::Malformed);
        }
        let key = PublicKey::from_openssh(line.trim()).map_err(|_| CryptoError::Malformed)?;
        if !allowed(&key.algorithm()) {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        Ok(SshPublicKey(key))
    }

    /// The key's `SHA256:…` fingerprint, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint(ssh_key::HashAlg::Sha256).to_string()
    }
}

fn allowed(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::SkEd25519)
}

/// Verify an armored `sshsig` signature (`-----BEGIN SSH SIGNATURE-----`) by `key`, in
/// `namespace`, over `value` as a statement of `class`.
pub fn verify_sshsig<T: Serialize + ?Sized>(
    key: &SshPublicKey,
    namespace: &str,
    class: StatementClass,
    value: &T,
    armored_signature: &str,
) -> Result<(), CryptoError> {
    if armored_signature.len() > MAX_TEXT {
        return Err(CryptoError::Malformed);
    }
    let signature =
        SshSig::from_pem(armored_signature.trim()).map_err(|_| CryptoError::Malformed)?;
    let message = signed_bytes(class, value)?;
    key.0
        .verify(namespace, &message, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}
