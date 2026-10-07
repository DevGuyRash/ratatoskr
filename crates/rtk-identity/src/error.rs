//! Typed errors returned by the identity decision machines.

use rtk_types::{HasOutcome, Outcome, Param, ProposalId};

/// The admission check that failed.  The order is the wire and implementation order from
/// §4.3; callers can use it to preserve evidence without revealing any key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdmissionCheck {
    /// (a) The certificate chain was not valid.
    CertificateChain,
    /// (b) The device was not in a fresh witnessed KT head.
    KeyTransparency,
    /// (c) The committer did not have the right to admit.
    CommitterRight,
    /// (d) The client class did not fit the space label.
    ClientClass,
    /// (e) The space's membership lock or custody rule failed.
    MembershipCriteria,
    /// (f) A valid invitee join-consent was absent.
    JoinConsent,
}

/// Why an identity decision was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    /// A caller supplied a value that is not a valid identity record.
    #[error("invalid identity input: {0}")]
    Invalid(&'static str),
    /// A signed record did not verify under the required key and statement class.
    #[error("identity signature invalid")]
    SignatureInvalid,
    /// A certificate or admission failed one of the ordered checks.
    #[error("admission check failed: {check:?}")]
    AdmissionRejected { check: AdmissionCheck },
    /// A ticket has expired or was already redeemed.
    #[error("enrollment ticket is not usable")]
    TicketNotUsable,
    /// The workspace is bound to another machine.
    #[error("workspace machine binding mismatch")]
    MachineBindingMismatch,
    /// A second live session used the same device key.
    #[error("device-duplicate")]
    DeviceDuplicate,
    /// A principal or device was not admitted to the requested scope.
    #[error("not-admitted")]
    NotAdmitted,
    /// A fresh KT head was not available.
    #[error("policy-input-stale")]
    PolicyInputStale,
    /// A configured security bound was outside the registry.
    #[error("bound-violated:{0}")]
    BoundViolated(Param),
    /// A controller operation needs a real ceremony.
    #[error("ceremony-required")]
    CeremonyRequired { proposal: ProposalId },
    /// A CC-3 key cannot satisfy an F1 human approval.
    #[error("separation-required")]
    SeparationRequired,
    /// A handle is unavailable.  The error intentionally contains no colliding name.
    #[error("handle-unavailable")]
    HandleUnavailable,
    /// A handle is permanently retired.
    #[error("handle-retired")]
    HandleRetired,
    /// A duplicate or conflicting append would violate an authenticated chain.
    #[error("device-set conflict")]
    DeviceSetConflict,
    /// The broker's record is older than endpoint evidence.
    #[error("broker-record-regressed")]
    BrokerRecordRegressed,
    /// A restored endpoint cannot establish complete execution evidence.
    #[error("outcome-unknown: evidence-gap")]
    EvidenceGap,
    /// A role or key material is not valid for the requested role.
    #[error("policy-denied")]
    PolicyDenied,
    /// Pairing is deliberately unavailable until the review gate has a §22.4 record.
    #[error("capability-absent: pairing.cpace (no §22.4 record)")]
    PairingUnavailable,
}

impl HasOutcome for IdentityError {
    fn outcome(&self) -> Outcome {
        match self {
            IdentityError::Invalid(_) => Outcome::Malformed,
            IdentityError::SignatureInvalid => Outcome::SignatureInvalid,
            IdentityError::AdmissionRejected { .. }
            | IdentityError::TicketNotUsable
            | IdentityError::NotAdmitted
            | IdentityError::DeviceSetConflict => Outcome::NotAdmitted,
            IdentityError::MachineBindingMismatch => Outcome::PolicyDenied,
            IdentityError::DeviceDuplicate => Outcome::DeviceDuplicate,
            IdentityError::PolicyInputStale => Outcome::PolicyInputStale,
            IdentityError::BoundViolated(parameter) => Outcome::BoundViolated {
                parameter: *parameter,
            },
            IdentityError::CeremonyRequired { .. } => Outcome::CeremonyRequired,
            IdentityError::SeparationRequired => Outcome::SeparationRequired,
            IdentityError::HandleUnavailable => Outcome::HandleUnavailable,
            IdentityError::HandleRetired => Outcome::HandleRetired,
            IdentityError::BrokerRecordRegressed => Outcome::BrokerRecordRegressed,
            IdentityError::EvidenceGap => Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap),
            },
            IdentityError::PolicyDenied => Outcome::PolicyDenied,
            IdentityError::PairingUnavailable => Outcome::CapabilityAbsent,
        }
    }
}
