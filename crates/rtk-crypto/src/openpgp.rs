//! OpenPGP keys as external signers (§4.11): a detached signature over the domain-separated
//! canonical statement, verified with the adopted `pgp` (rPGP) implementation.
//!
//! A role binding names the exact signing-capable key or subkey by fingerprint, together with
//! its primary key. Verification establishes exactly the §4.11 properties and nothing else:
//! - the signature is a binary-document signature, valid over
//!   [`signed_bytes`](crate::signed_bytes) of the statement, by the named key;
//! - the key's algorithm and size are on the allowed list (Ed25519; ECDSA on P-256, P-384 or
//!   P-521; RSA of at least 3072 bits);
//! - a primary signer carries a valid self-signature allowing signing; a subkey signer carries a
//!   valid binding signature from the primary allowing signing, with a valid embedded primary-key
//!   binding (back-)signature, as RFC 9580 requires;
//! - neither the signer nor its primary carries a valid revocation in the certificate.
//!
//! Third-party certifications are ignored: web-of-trust signatures are not trust. Binding
//! lifetime, KT liveness and external revocation evidence are checked by the caller.

use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::packet::{Signature, SignatureType};
use pgp::types::{EcdsaPublicParams, EddsaLegacyPublicParams, KeyDetails, PublicParams, Tag};
use rsa::traits::PublicKeyParts;
use serde::Serialize;

use crate::{CryptoError, StatementClass, signed_bytes};

/// Upper bound on armored input we parse (a certificate or a signature).
const MAX_ARMOR: usize = 1024 * 1024;
/// Smallest RSA modulus accepted, in bits.
const MIN_RSA_BITS: usize = 3072;

/// A parsed OpenPGP certificate (transferable public key).
#[derive(Debug, Clone)]
pub struct OpenPgpCert(SignedPublicKey);

impl OpenPgpCert {
    /// Parse an ASCII-armored public key block.
    pub fn from_armored(text: &str) -> Result<Self, CryptoError> {
        if text.len() > MAX_ARMOR {
            return Err(CryptoError::Malformed);
        }
        let (key, _headers) =
            SignedPublicKey::from_string(text).map_err(|_| CryptoError::Malformed)?;
        Ok(OpenPgpCert(key))
    }

    /// The primary key's fingerprint.
    pub fn fingerprint(&self) -> Vec<u8> {
        self.0.primary_key.fingerprint().as_bytes().to_vec()
    }

    /// Fingerprints of the certificate's subkeys (bindings are checked at verification).
    pub fn subkey_fingerprints(&self) -> Vec<Vec<u8>> {
        self.0
            .public_subkeys
            .iter()
            .map(|subkey| subkey.key.fingerprint().as_bytes().to_vec())
            .collect()
    }
}

/// Verify an armored detached signature by the key with fingerprint `signer` in `cert`, over
/// `value` as a statement of `class`.
pub fn verify_openpgp_detached<T: Serialize + ?Sized>(
    cert: &OpenPgpCert,
    signer: &[u8],
    class: StatementClass,
    value: &T,
    armored_signature: &str,
) -> Result<(), CryptoError> {
    if armored_signature.len() > MAX_ARMOR {
        return Err(CryptoError::Malformed);
    }
    let (detached, _headers) =
        DetachedSignature::from_string(armored_signature).map_err(|_| CryptoError::Malformed)?;
    if detached.signature.typ() != Some(SignatureType::Binary) {
        return Err(CryptoError::VerificationFailed);
    }
    let message = signed_bytes(class, value)?;
    let primary = &cert.0.primary_key;
    if primary_revoked(&cert.0) {
        return Err(CryptoError::VerificationFailed);
    }

    if primary.fingerprint().as_bytes() == signer {
        check_allowed(primary.public_params())?;
        if !primary_may_sign(&cert.0) {
            return Err(CryptoError::VerificationFailed);
        }
        return detached
            .verify(primary, &message)
            .map_err(|_| CryptoError::VerificationFailed);
    }

    let subkey = cert
        .0
        .public_subkeys
        .iter()
        .find(|subkey| subkey.key.fingerprint().as_bytes() == signer)
        .ok_or(CryptoError::VerificationFailed)?;
    check_allowed(subkey.key.public_params())?;
    let revoked = subkey.signatures.iter().any(|sig| {
        sig.typ() == Some(SignatureType::SubkeyRevocation)
            && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
    });
    let bound_for_signing = subkey.signatures.iter().any(|sig| {
        sig.typ() == Some(SignatureType::SubkeyBinding)
            && sig.key_flags().sign()
            && sig.verify_subkey_binding(primary, &subkey.key).is_ok()
            && sig.embedded_signature().is_some_and(|back| {
                back.verify_primary_key_binding(&subkey.key, primary)
                    .is_ok()
            })
    });
    if revoked || !bound_for_signing {
        return Err(CryptoError::VerificationFailed);
    }
    detached
        .verify(&subkey.key, &message)
        .map_err(|_| CryptoError::VerificationFailed)
}

fn check_allowed(params: &PublicParams) -> Result<(), CryptoError> {
    let allowed = match params {
        PublicParams::Ed25519(_) => true,
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. }) => true,
        PublicParams::ECDSA(
            EcdsaPublicParams::P256 { .. }
            | EcdsaPublicParams::P384 { .. }
            | EcdsaPublicParams::P521 { .. },
        ) => true,
        PublicParams::RSA(rsa) => rsa.key.n().bits() >= MIN_RSA_BITS,
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedAlgorithm)
    }
}

fn primary_revoked(key: &SignedPublicKey) -> bool {
    key.details
        .revocation_signatures
        .iter()
        .any(|sig| sig.verify_key(&key.primary_key).is_ok())
}

/// A valid self-signature (user ID certification or direct-key signature) allowing signing.
fn primary_may_sign(key: &SignedPublicKey) -> bool {
    let primary = &key.primary_key;
    let allows_signing = |sig: &Signature| sig.key_flags().sign();
    let by_user_id = key.details.users.iter().any(|user| {
        user.signatures.iter().any(|sig| {
            allows_signing(sig)
                && sig
                    .verify_certification(primary, Tag::UserId, &user.id)
                    .is_ok()
        })
    });
    let by_direct_key = key
        .details
        .direct_signatures
        .iter()
        .any(|sig| allows_signing(sig) && sig.verify_key(primary).is_ok());
    by_user_id || by_direct_key
}
