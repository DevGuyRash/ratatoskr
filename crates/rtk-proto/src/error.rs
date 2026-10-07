//! The one error type of the wire contracts.

use rtk_crypto::CryptoError;
use rtk_types::{HasOutcome, Outcome, Param};

/// Why a wire structure was refused, could not be built, or did not verify.
///
/// Every refusal of untrusted bytes is one of these; decoding never panics. Messages name the
/// rule that failed and never echo the rejected input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProtoError {
    /// The bytes are not the canonical RCE encoding of the expected type.
    #[error(transparent)]
    Codec(#[from] rtk_codec::Error),
    /// A signature did not verify, or a key was asked to sign a statement of another class.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// A decoded or constructed value breaks an invariant of its type (named here).
    #[error("invalid {0}")]
    Invalid(&'static str),
    /// A message body does not agree with its sender-signed header (§6.3 header honesty).
    #[error("header and body disagree: {0}")]
    HeaderMismatch(&'static str),
    /// The quote would weaken the quoted message's retention or burn class (§6.7).
    #[error("quote-weakens-class")]
    QuoteWeakensClass,
    /// Pipeline evidence was produced for a different message than the one it is used with.
    #[error("evidence belongs to another message")]
    EvidenceMismatch,
    /// A §3.9 or §25 C1 bound was exceeded (bundle size, items, QR parts, reassembly time).
    #[error("bound-violated:{0}")]
    BoundViolated(Param),
    /// A frame larger than the transport or decoder allows.
    #[error("frame of {len} bytes exceeds the {limit}-byte limit")]
    FrameTooLarge {
        /// Encoded size of the frame.
        len: usize,
        /// The limit in force.
        limit: usize,
    },
    /// A frame's capability and operation are not the ones the body type belongs to.
    #[error("frame carries another operation")]
    UnexpectedOperation,
    /// A record names an issuer that may not issue it (§9.2: a receipt only by its issuer role).
    #[error("issuer may not issue this record")]
    WrongIssuer,
    /// A journal's hash chain is broken at this position (§19).
    #[error("journal chain broken at position {0}")]
    ChainBroken(u64),
    /// A typed refusal from negotiation or a gate: `unsupported-requirement:<id>`,
    /// `capability-withdrawn:<id>`, `capability-absent`.
    #[error("{0}")]
    Refused(Outcome),
}

impl HasOutcome for ProtoError {
    /// - `malformed` for bytes and values that do not validate, broken chains and oversized
    ///   frames;
    /// - `signature-invalid` (or the crypto error's own outcome) when a signature fails;
    /// - `header-mismatch` and `quote-weakens-class` for the §6.3/§6.7 consistency checks;
    /// - `bound-violated:<parameter>` for bundle limits;
    /// - `policy-denied` for an issuer outside a record's issuer role;
    /// - `failed` for evidence presented with the wrong message, which is a caller defect;
    /// - the carried outcome for a typed refusal.
    fn outcome(&self) -> Outcome {
        match self {
            ProtoError::Codec(error) => error.outcome(),
            ProtoError::Crypto(error) => error.outcome(),
            ProtoError::Invalid(_)
            | ProtoError::FrameTooLarge { .. }
            | ProtoError::UnexpectedOperation
            | ProtoError::ChainBroken(_) => Outcome::Malformed,
            ProtoError::HeaderMismatch(_) => Outcome::HeaderMismatch,
            ProtoError::QuoteWeakensClass => Outcome::QuoteWeakensClass,
            ProtoError::EvidenceMismatch => Outcome::Failed,
            ProtoError::BoundViolated(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            ProtoError::WrongIssuer => Outcome::PolicyDenied,
            ProtoError::Refused(outcome) => outcome.clone(),
        }
    }
}
