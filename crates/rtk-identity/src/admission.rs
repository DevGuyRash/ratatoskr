//! Endpoint-side admission validation, KT freshness, membership locks and pre-send holds.

use std::collections::BTreeSet;

use rtk_proto::{DeviceCertificate, KeyPackageRef};
use rtk_types::{ClientClass, DurationMs, KeyCustody, OrgId, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::{AdmissionCheck, IdentityError};
use crate::join::VerifiedJoinConsent;

/// Space labels relevant to the client-class admission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpaceLabel {
    /// Strong label: host-trusting devices cannot join.
    HostConfidential,
    /// Encrypted space without every host-confidential requirement.
    Sealed,
    /// Encrypted but host-satisfiable admission.
    OpenSealed,
    /// Broker-readable.
    Transparent,
}

/// Membership locks for direct, solo and bridged-pair spaces.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MembershipLock {
    /// No fixed principal set.
    None,
    /// Exactly these two principals may be members.
    Pair {
        first: PrincipalId,
        second: PrincipalId,
    },
    /// Only the one principal may be a member.
    Solo(PrincipalId),
    /// A bridge pair's three locked parties (counterpart, represented principal and bridge).
    BridgedPair { parties: BTreeSet<PrincipalId> },
}

impl MembershipLock {
    fn permits(&self, principal: PrincipalId) -> bool {
        match self {
            MembershipLock::None => true,
            MembershipLock::Pair { first, second } => principal == *first || principal == *second,
            MembershipLock::Solo(owner) => principal == *owner,
            MembershipLock::BridgedPair { parties } => {
                parties.len() == 3 && parties.contains(&principal)
            }
        }
    }

    /// Whether this is a direct/solo lock requiring principal-held custody.
    pub fn requires_principal_held(&self) -> bool {
        matches!(self, MembershipLock::Pair { .. } | MembershipLock::Solo(_))
    }
}

/// Witnessed KT evidence supplied by the `rtk-kt` driver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtAdmissionEvidence {
    /// Whether the certificate's device is included at this head.
    pub device_in_set: bool,
    /// Time at which the head was witnessed.
    pub head_at: Timestamp,
    /// Independent witness operator identifiers.  Duplicates are rejected.
    pub witness_operators: Vec<String>,
    /// Whether the head was itself witnessed by the host/operator.  Such a witness cannot count
    /// toward host-confidential admission.
    pub host_witness: bool,
}

impl KtAdmissionEvidence {
    /// Checks freshness and independent-witness requirements.
    pub fn fresh(&self, now: Timestamp, max_staleness: DurationMs, required_k: usize) -> bool {
        if !self.device_in_set
            || self.host_witness
            || required_k < 2
            || now.saturating_since(self.head_at) > max_staleness
        {
            return false;
        }
        let mut unique = BTreeSet::new();
        self.witness_operators.iter().all(|w| unique.insert(w)) && unique.len() >= required_k
    }
}

/// The inputs that a compliant endpoint must authenticate before it accepts an Add leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// The candidate certificate (its signature chain is checked by the caller/driver).
    pub certificate: DeviceCertificate,
    /// Result of certificate-chain verification (check a).
    pub certificate_chain_valid: bool,
    /// Fresh witnessed KT inclusion (check b).
    pub kt: KtAdmissionEvidence,
    /// Maximum allowed KT age for the space.
    pub kt_max_staleness: DurationMs,
    /// Required number of independent witnesses.
    pub witness_k: usize,
    /// Whether the committer has `invite`/`admit`, or the declared auto-admit rule applies.
    pub committer_can_admit: bool,
    /// Space label.
    pub label: SpaceLabel,
    /// Membership lock.
    pub lock: MembershipLock,
    /// Whether the candidate's custody is principal-held.
    pub key_custody: KeyCustody,
    /// Expected join-consent context.
    pub space: SpaceId,
    /// KeyPackage reference in the pending commit.
    pub key_package_ref: KeyPackageRef,
    /// Principal that invited the candidate.
    pub inviter_principal: PrincipalId,
    /// Verified invitee endpoint consent.
    pub join_consent: Option<VerifiedJoinConsent>,
}

/// Evidence that all (a)–(f) checks passed before MLS key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmissionAccepted {
    /// Candidate device.
    pub device: rtk_types::DeviceId,
    /// Marker used by drivers to order this result before MLS merge/key derivation.
    pub before_key_derivation: bool,
}

/// The current endpoint view of a space's authenticated history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SpaceVerificationState {
    /// No authenticated head has been checked yet.
    Unchecked,
    /// All observed evidence agrees and is fresh.
    Verified,
    /// Inputs are older than their freshness bounds.
    Stale,
    /// An admission or fork contradiction was observed.
    Contradicted,
}

/// Validates checks (a)–(f) in order.  It has no I/O, clock reads, randomness or key derivation.
pub fn validate_add_commit(
    request: &AdmissionRequest,
    now: Timestamp,
) -> Result<AdmissionAccepted, AdmissionReject> {
    if !request.certificate_chain_valid {
        return Err(AdmissionReject {
            check: AdmissionCheck::CertificateChain,
        });
    }
    if !request
        .kt
        .fresh(now, request.kt_max_staleness, request.witness_k)
    {
        return Err(AdmissionReject {
            check: AdmissionCheck::KeyTransparency,
        });
    }
    if !request.committer_can_admit {
        return Err(AdmissionReject {
            check: AdmissionCheck::CommitterRight,
        });
    }
    if request.label == SpaceLabel::HostConfidential
        && request.certificate.client_class == ClientClass::HostTrusting
    {
        return Err(AdmissionReject {
            check: AdmissionCheck::ClientClass,
        });
    }
    if !request.lock.permits(request.certificate.principal)
        || request.certificate.key_custody != request.key_custody
        || (request.lock.requires_principal_held()
            && request.key_custody != KeyCustody::PrincipalHeld)
    {
        return Err(AdmissionReject {
            check: AdmissionCheck::MembershipCriteria,
        });
    }
    let Some(consent) = request.join_consent.as_ref() else {
        return Err(AdmissionReject {
            check: AdmissionCheck::JoinConsent,
        });
    };
    if consent.space() != request.space
        || consent.key_package_ref() != request.key_package_ref
        || consent.inviter_principal() != request.inviter_principal
        || now >= consent.expiry()
    {
        return Err(AdmissionReject {
            check: AdmissionCheck::JoinConsent,
        });
    }
    Ok(AdmissionAccepted {
        device: request.certificate.device,
        before_key_derivation: true,
    })
}

/// Bounds-checked admission entry point for drivers that need to preserve the exact typed
/// `bound-violated:<parameter>` outcome separately from a failed check (a)–(f).
pub fn validate_add_commit_checked(
    request: &AdmissionRequest,
    now: Timestamp,
) -> Result<AdmissionAccepted, IdentityError> {
    if request.kt_max_staleness > DurationMs::from_hours(24) {
        return Err(IdentityError::BoundViolated(
            rtk_types::Param::KtMaxStaleness,
        ));
    }
    if request.witness_k < 2 {
        return Err(IdentityError::BoundViolated(rtk_types::Param::KtWitnessK));
    }
    validate_add_commit(request, now).map_err(Into::into)
}

/// The typed failure from `validate_add_commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("admission check failed: {check:?}")]
pub struct AdmissionReject {
    /// Ordered check that failed.
    pub check: AdmissionCheck,
}

impl rtk_types::HasOutcome for AdmissionReject {
    fn outcome(&self) -> rtk_types::Outcome {
        rtk_types::Outcome::NotAdmitted
    }
}

impl From<AdmissionReject> for IdentityError {
    fn from(value: AdmissionReject) -> Self {
        IdentityError::AdmissionRejected { check: value.check }
    }
}

/// The reason a pre-send snapshot changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GrowthKind {
    /// A new principal/member was added.
    Member,
    /// A new device for an existing principal was added.
    Device,
    /// A bridge destination was attached.
    Bridge,
    /// A notify destination was registered.
    Notify,
}

/// The last snapshot acknowledged by a sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SendSnapshot {
    /// Membership generation.
    pub membership_generation: u64,
    /// Declared destination generation.
    pub destination_generation: u64,
}

/// The current state compared with a sender's last snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CurrentExpansion {
    /// Current membership generation.
    pub membership_generation: u64,
    /// Current destination generation.
    pub destination_generation: u64,
}

/// Expansion policy for a space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExpansionPolicy {
    /// Pause until a ceremony or a validated agent policy confirms the diff.
    Hold,
    /// Show/apply the diff and continue.
    Review,
}

/// What the endpoint must do before the next send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreSendDecision {
    /// No growth since the last acknowledged snapshot.
    Send,
    /// Growth was observed and the sender may review it.
    PendingReview,
    /// Sends are paused under `expansion: hold`.
    Paused,
}

/// Checks the pre-send rule without contacting the broker.
pub fn pre_send_check(
    snapshot: SendSnapshot,
    current: CurrentExpansion,
    policy: ExpansionPolicy,
) -> PreSendDecision {
    if snapshot.membership_generation >= current.membership_generation
        && snapshot.destination_generation >= current.destination_generation
    {
        PreSendDecision::Send
    } else {
        match policy {
            ExpansionPolicy::Hold => PreSendDecision::Paused,
            ExpansionPolicy::Review => PreSendDecision::PendingReview,
        }
    }
}

/// Confirms a held expansion.  Non-ceremony callers receive the exact `ceremony-required`
/// outcome with their proposal identifier.
pub fn confirm_expansion(
    decision: PreSendDecision,
    ceremony_confirmed: bool,
    proposal: rtk_types::ProposalId,
) -> Result<PreSendDecision, IdentityError> {
    match decision {
        PreSendDecision::Paused if ceremony_confirmed => Ok(PreSendDecision::Send),
        PreSendDecision::Paused => Err(IdentityError::CeremonyRequired { proposal }),
        other => Ok(other),
    }
}

/// A compact helper for callers that need to describe the growth shown to a human.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpansionEvent {
    /// Kind of growth.
    pub kind: GrowthKind,
    /// A principal involved, if one exists.
    pub principal: Option<PrincipalId>,
    /// An org involved, if one exists.
    pub org: Option<OrgId>,
}
