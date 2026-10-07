//! Errors of the primitive wrappers.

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
    /// A security parameter outside its §3.9 bound; the string is the PRD outcome.
    #[error("bound-violated:{parameter}")]
    BoundViolated {
        /// Name of the bounded parameter.
        parameter: &'static str,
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
}
