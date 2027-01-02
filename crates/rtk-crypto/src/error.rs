//! Errors of the primitive wrappers.

use rtk_types::{HasOutcome, Outcome, Param};

use crate::sign::KeyClass;

/// Why a cryptographic operation was refused or failed.
///
/// Verification and decryption failures carry no detail on purpose: the caller learns that the
/// input is not authentic, never why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// A signature, MAC, commitment opening or franking tag did not verify.
    #[error("verification failed")]
    VerificationFailed,
    /// A short digest could hide a primary key's revocation or tighter binding.
    #[error("The OpenPGP signature digest is too short for the primary key's ECDSA curve.")]
    OpenPgpDigestTooShort,
    /// The certificate contains a primary revocation its owner did not authenticate.
    #[error(
        "The OpenPGP key revocation could not be verified against this certificate's primary key."
    )]
    OpenPgpUnassignedRevocation,
    /// Authenticated decryption failed: wrong key, wrong associated data, or tampered input.
    #[error("decryption failed")]
    DecryptionFailed,
    /// A key of one class was asked to sign a statement of another class.
    #[error("a {key:?} key cannot sign `{statement}` statements")]
    KeyClassMismatch {
        /// The class of the key that was asked to sign.
        key: KeyClass,
        /// The domain tag of the statement class.
        statement: &'static str,
    },
    /// Key bytes that do not form a valid key.
    #[error("invalid key encoding")]
    InvalidKey,
    /// An input of the wrong length (a chunk, a key, a requested output size).
    #[error("invalid length")]
    InvalidLength,
    /// A security parameter outside its §3.9 bound, shown as `bound-violated:<parameter>`.
    #[error("bound-violated:{parameter}")]
    BoundViolated {
        /// The registered parameter that is out of bound.
        parameter: Param,
    },
    /// Stretching parameters above the ceiling, refused before any work is done, or whose
    /// working memory could not be reserved.
    #[error("excessive work factor")]
    ExcessiveWorkFactor,
    /// A value could not be encoded canonically.
    #[error(transparent)]
    Encoding(#[from] rtk_codec::Error),
    /// An attachment's chunk count exceeded what the stream construction can number.
    #[error("attachment too long")]
    StreamExhausted,
    /// The HPKE provider failed for a reason other than authentication.
    #[error("hpke provider error")]
    Hpke,
    /// A key, signature or protocol message that does not parse.
    #[error("malformed input")]
    Malformed,
    /// An external key whose algorithm or size is not on the allowed list (§4.11).
    #[error("key algorithm or size not allowed")]
    UnsupportedAlgorithm,
    /// The selected non-exportable signer is offline or refused the operation.
    #[error("external signer unavailable")]
    SignerUnavailable,
}

impl HasOutcome for CryptoError {
    /// The outcome a caller reports:
    ///
    /// - `signature-invalid` when a signature, MAC, commitment opening or franking tag does not
    ///   verify, and `decrypt-failed` when authenticated decryption fails, with no more detail
    ///   in either case;
    /// - `bound-violated:<parameter>` for a security parameter outside its bound;
    /// - `policy-denied` for a refusal by a security rule: a key class asked to sign another
    ///   class's statement, or an external key off the allowed list;
    /// - `malformed` for key bytes, lengths and messages that do not validate;
    /// - `failed` when nothing took effect for a reason that names no more specific outcome
    ///   (work factor refused, stream numbering exhausted, HPKE provider failure);
    /// - whatever the RCE error maps to, for an encoding error.
    fn outcome(&self) -> Outcome {
        match self {
            CryptoError::SignerUnavailable => Outcome::TargetUnavailable,
            CryptoError::VerificationFailed
            | CryptoError::OpenPgpUnassignedRevocation
            | CryptoError::OpenPgpDigestTooShort => Outcome::SignatureInvalid,
            CryptoError::DecryptionFailed => Outcome::DecryptFailed,
            CryptoError::BoundViolated { parameter } => Outcome::BoundViolated {
                parameter: *parameter,
            },
            CryptoError::KeyClassMismatch { .. } | CryptoError::UnsupportedAlgorithm => {
                Outcome::PolicyDenied
            }
            CryptoError::InvalidKey | CryptoError::InvalidLength | CryptoError::Malformed => {
                Outcome::Malformed
            }
            CryptoError::ExcessiveWorkFactor | CryptoError::StreamExhausted | CryptoError::Hpke => {
                Outcome::Failed
            }
            CryptoError::Encoding(error) => error.outcome(),
        }
    }
}
