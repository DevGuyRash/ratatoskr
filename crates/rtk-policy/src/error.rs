use rtk_types::{HasOutcome, Outcome, Param, ProposalId, RuleId};
use thiserror::Error;

/// Errors returned by the policy decision layer.
///
/// The policy crate deliberately maps all public failures to the shared PRD outcome vocabulary.
/// Details that could disclose a private consent rule are kept out of the error text.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PolicyError {
    /// The requested operation is outside the current authority intersection.
    #[error("policy denied")]
    PolicyDenied,
    /// An input used for a decision is older than its allowed freshness window.
    #[error("policy input stale")]
    PolicyInputStale,
    /// A derivative projection is missing or stale and must be synchronized.
    #[error("policy stale: sync required")]
    PolicyStaleSyncRequired,
    /// A configured security bound is outside the registry.
    #[error("bound violated: {0}")]
    BoundViolated(Param),
    /// The operation needs a human ceremony and no conforming channel was supplied.
    #[error("ceremony required")]
    CeremonyRequired { proposal: ProposalId },
    /// The requested decision requires separated controller material.
    #[error("controller separation required")]
    SeparationRequired,
    /// A recipient's consent declined an inbound action.
    #[error("declined by recipient policy")]
    DeclinedByRecipientPolicy,
    /// The wake request was denied by recipient policy.
    #[error("wake denied by recipient policy")]
    WakeDeniedRecipientPolicy,
    /// The mention was not delivered by recipient policy.
    #[error("not notified by recipient policy")]
    NotNotifiedRecipientPolicy,
    /// The operation was declined by the executor's own allow-list.
    #[error("declined by executor")]
    DeclinedByExecutor,
    /// No eligible anycast executor was willing to act.
    #[error("no willing executor")]
    NoWillingExecutor,
    /// A consent change was not monotone.
    #[error("consent narrowing is not monotone")]
    NonMonotoneConsent,
    /// A controller compare-and-set named an old manifest version.
    #[error("consent compare-and-set conflict")]
    CasConflict,
    /// A capability token is malformed or cannot be verified.
    #[error("invalid capability token")]
    InvalidToken,
    /// A capability token was larger than the parser limit.
    #[error("capability token is too large")]
    TokenTooLarge,
    /// A capability token's revocation identifier is present in the current feed.
    #[error("capability token revoked")]
    TokenRevoked,
    /// A capability token was presented by the wrong holder.
    #[error("capability holder mismatch")]
    HolderMismatch,
    /// An operation is not in the registry or has invalid arguments.
    #[error("operation is invalid")]
    InvalidOperation,
    /// An approval does not satisfy the operation's requirement.
    #[error("approval is invalid")]
    InvalidApproval,
    /// A space template failed signature, floor, or policy validation.
    #[error("space template is invalid")]
    InvalidTemplate,
    /// A link combination is prohibited by the normative verdict table.
    #[error("link combination is forbidden: {0}")]
    LinkForbidden(LinkForbiddenReason),
    /// A link reader cannot perform the requested operation.
    #[error("operation is unsupported for this reach class")]
    UnsupportedForReachClass,
    /// A required construction is unavailable in this build.
    #[error("capability is absent")]
    CapabilityAbsent,
    /// A caller supplied an invalid value that has no more specific outcome.
    #[error("malformed policy input")]
    Malformed,
    /// A signed statement did not verify.
    #[error("policy signature invalid")]
    SignatureInvalid,
    /// A class or posture requirement was not met.
    #[error("unsupported for recipient")]
    UnsupportedForRecipient,
    /// A stale projection has a lower consent generation than one already accepted.
    #[error("consent projection regressed")]
    ProjectionRegressed,
    /// An implementation rule from the prohibited-combination registry was hit.
    #[error("prohibited combination")]
    ProhibitedCombination(RuleId),
}

/// Reasons used by the link verdict table. They are explanatory data, while the public outcome
/// remains the typed `policy-denied`/`unsupported-for-reach-class` outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum LinkForbiddenReason {
    NoExpiry,
    CeilingRight,
    ViewOnceSnapshot,
    SecretSnapshot,
    JoinLockedSpace,
    JoinHostConfidentialWithoutApproval,
    PassphraseOutsideIdentityLayer,
    PassphraseOnly,
    SecretInQuery,
    CredentialInPath,
    SecretThroughShortener,
    ConsumingGet,
    ActionLink,
    HostOperatedGateway,
    AuthorConsent,
    NoHostProofPath,
    NotProvided,
}

impl std::fmt::Display for LinkForbiddenReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoExpiry => "no-expiry",
            Self::CeilingRight => "ceiling-right",
            Self::ViewOnceSnapshot => "view-once-snapshot",
            Self::SecretSnapshot => "secret-snapshot",
            Self::JoinLockedSpace => "join-locked-space",
            Self::JoinHostConfidentialWithoutApproval => "join-hc-without-approve-on-redeem",
            Self::PassphraseOutsideIdentityLayer => "passphrase-outside",
            Self::PassphraseOnly => "passphrase-only",
            Self::SecretInQuery => "secret-in-query",
            Self::CredentialInPath => "credential-in-path",
            Self::SecretThroughShortener => "shortened-secret",
            Self::ConsumingGet => "consuming-get",
            Self::ActionLink => "action-link",
            Self::HostOperatedGateway => "host-operated-gateway-in-hc",
            Self::AuthorConsent => "author-consent",
            Self::NoHostProofPath => "no-host-proof-path",
            Self::NotProvided => "not-provided",
        })
    }
}

impl HasOutcome for PolicyError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::PolicyDenied
            | Self::InvalidOperation
            | Self::InvalidApproval
            | Self::InvalidTemplate
            | Self::LinkForbidden(_)
            | Self::NonMonotoneConsent
            | Self::SignatureInvalid
            | Self::Malformed
            | Self::ProjectionRegressed => Outcome::PolicyDenied,
            Self::ProhibitedCombination(rule) => {
                Outcome::ProhibitedCombination { rule: rule.clone() }
            }
            Self::PolicyInputStale => Outcome::PolicyInputStale,
            Self::PolicyStaleSyncRequired => Outcome::PolicyStaleSyncRequired,
            Self::BoundViolated(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::CeremonyRequired { .. } => Outcome::CeremonyRequired,
            Self::SeparationRequired => Outcome::SeparationRequired,
            Self::DeclinedByRecipientPolicy => Outcome::DeclinedByRecipientPolicy,
            Self::WakeDeniedRecipientPolicy => Outcome::WakeDenied {
                reason: Some(rtk_types::WakeReason::RecipientPolicy),
            },
            Self::NotNotifiedRecipientPolicy => Outcome::NotNotifiedRecipientPolicy,
            Self::DeclinedByExecutor => Outcome::DeclinedByExecutor,
            Self::NoWillingExecutor => Outcome::NoWillingExecutor,
            Self::CasConflict => Outcome::CasConflict,
            Self::InvalidToken
            | Self::TokenTooLarge
            | Self::TokenRevoked
            | Self::HolderMismatch => Outcome::PolicyDenied,
            Self::UnsupportedForReachClass => Outcome::UnsupportedForReachClass,
            Self::CapabilityAbsent => Outcome::CapabilityAbsent,
            Self::UnsupportedForRecipient => Outcome::UnsupportedForRecipient,
        }
    }
}

impl From<rtk_proto::ProtoError> for PolicyError {
    fn from(_: rtk_proto::ProtoError) -> Self {
        Self::Malformed
    }
}
