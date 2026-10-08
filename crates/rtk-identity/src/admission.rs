//! Endpoint-side admission validation, KT freshness, membership locks and pre-send holds.

use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, DeviceCertificate,
    KeyPackageRef, Proposal, Signed, Statement, rendered_digest,
};
use rtk_types::{DurationMs, PrincipalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::core::DeviceSet;
use crate::error::{AdmissionCheck, IdentityError};
use crate::join::VerifiedJoinConsent;

/// The canonical confidentiality label used by the protocol and admission checks.
pub type SpaceLabel = rtk_types::ConfidentialityLabel;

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

/// The admission rights a sequenced authority record can grant to a committer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdmissionRight {
    /// The committer holds `invite`.
    Invite,
    /// The committer holds `admit`.
    Admit,
    /// The space's declared auto-admit rule applies.
    AutoAdmit,
}

/// A broker/authority-signed admission authorization. The validator checks the signature and
/// binds its principal, space and committer to the candidate commit.
pub const ADMISSION_AUTHORIZATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.admission-authorization",
    KeyClass::Broker,
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitterAdmission {
    /// Space in which the committer may admit.
    pub space: SpaceId,
    /// Principal whose device is being admitted.
    pub candidate_principal: PrincipalId,
    /// Principal whose device is performing the commit.
    pub committer_principal: PrincipalId,
    /// Existing committer device.
    pub committer: rtk_types::DeviceId,
    /// Granted right.
    pub right: AdmissionRight,
}

impl Statement for CommitterAdmission {
    fn statement_class(&self) -> StatementClass {
        ADMISSION_AUTHORIZATION
    }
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
    /// Device included at this head.
    pub device: rtk_types::DeviceId,
    /// Device key included at this head.
    pub device_key: VerifyingKey,
    /// Time at which the head was witnessed.
    pub head_at: Timestamp,
    /// Independent witness operator identifiers. Duplicates are rejected case-insensitively.
    pub witness_operators: Vec<String>,
    /// The host/operator identifier, when the host co-signed this head. It is excluded from the
    /// independent witness count rather than invalidating the whole head.
    pub host_operator: Option<String>,
}

impl KtAdmissionEvidence {
    /// Checks freshness and independent-witness requirements.
    pub fn fresh(&self, now: Timestamp, max_staleness: DurationMs, required_k: usize) -> bool {
        if self.head_at > now
            || required_k < 2
            || now.saturating_since(self.head_at) > max_staleness
        {
            return false;
        }
        let mut unique = BTreeSet::new();
        self.witness_operators
            .iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| {
                self.host_operator
                    .as_ref()
                    .is_none_or(|host| w != &host.trim().to_ascii_lowercase())
            })
            .all(|w| unique.insert(w))
            && unique.len() >= required_k
    }
}

/// The inputs that a compliant endpoint must authenticate before it accepts an Add leaf.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// The candidate certificate and its admitting signature.
    pub certificate: Signed<DeviceCertificate>,
    /// Key that signed the candidate certificate.
    pub certificate_signer: VerifyingKey,
    /// Authenticated device-set snapshot used for chain verification and principal binding.
    pub device_set: DeviceSet,
    /// Fresh witnessed KT inclusion (check b).
    pub kt: KtAdmissionEvidence,
    /// Maximum allowed KT age for the space.
    pub kt_max_staleness: DurationMs,
    /// Required number of independent witnesses.
    pub witness_k: usize,
    /// Broker/authority-signed committer right.
    pub committer: Signed<CommitterAdmission>,
    /// Broker key that signed the committer authorization.
    pub committer_signer: VerifyingKey,
    /// Authenticated device set of the committer's principal.
    pub committer_device_set: DeviceSet,
    /// The committer's current device certificate from that set.
    pub committer_certificate: Signed<DeviceCertificate>,
    /// Public device key named by the committer certificate.
    pub committer_device_key: VerifyingKey,
    /// Space label.
    pub label: SpaceLabel,
    /// Membership lock.
    pub lock: MembershipLock,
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
    device: rtk_types::DeviceId,
}

impl AdmissionAccepted {
    /// Candidate device whose commit passed every check.
    pub fn device(&self) -> rtk_types::DeviceId {
        self.device
    }
}

/// Validates checks (a)–(f) in order.  It has no I/O, clock reads, randomness or key derivation.
pub fn validate_add_commit(
    request: &AdmissionRequest,
    now: Timestamp,
) -> Result<AdmissionAccepted, IdentityError> {
    let certificate = request
        .device_set
        .validate_certificate(&request.certificate, &request.certificate_signer, now)
        .map_err(|_| IdentityError::AdmissionRejected {
            check: AdmissionCheck::CertificateChain,
        })?;
    if request.kt.device != certificate.device || request.kt.device_key != certificate.device_key {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency,
        });
    }
    rtk_types::defaults::Param::KtMaxStaleness
        .check(rtk_types::defaults::Value::Duration(
            request.kt_max_staleness,
        ))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtMaxStaleness))?;
    rtk_types::defaults::Param::KtWitnessK
        .check(rtk_types::defaults::Value::Count(request.witness_k as u64))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtWitnessK))?;
    if !request
        .kt
        .fresh(now, request.kt_max_staleness, request.witness_k)
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency,
        });
    }
    let committer = request
        .committer
        .verify(&request.committer_signer)
        .map_err(|_| IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight,
        })?;
    let committer_certificate = request
        .committer_device_set
        .verify_current_device(
            &request.committer_certificate,
            &request.committer_device_key,
        )
        .map_err(|_| IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight,
        })?;
    if committer.space != request.space
        || committer.candidate_principal != certificate.principal
        || committer.committer_principal != committer_certificate.principal
        || committer.committer != committer_certificate.device
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight,
        });
    }
    if request.label == SpaceLabel::HostConfidential
        && certificate.client_class == rtk_types::ClientClass::HostTrusting
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::ClientClass,
        });
    }
    if !request.lock.permits(certificate.principal)
        || (request.lock.requires_principal_held()
            && certificate.key_custody != rtk_types::KeyCustody::PrincipalHeld)
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::MembershipCriteria,
        });
    }
    let Some(consent) = request.join_consent.as_ref() else {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent,
        });
    };
    if consent.space() != request.space
        || consent.key_package_ref() != request.key_package_ref
        || consent.inviter_principal() != request.inviter_principal
        || *consent.verified_by() != certificate.device_key
        || now >= consent.expiry()
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent,
        });
    }
    Ok(AdmissionAccepted {
        device: certificate.device,
    })
}

/// The last snapshot acknowledged by a sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SendSnapshot {
    /// Membership generation.
    pub membership_generation: u64,
    /// Declared destination generation.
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
    current: SendSnapshot,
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
    proposal: &Proposal,
    rendered: &str,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    device_set: Option<&DeviceSet>,
) -> Result<PreSendDecision, IdentityError> {
    match decision {
        PreSendDecision::Paused => {
            let Some(signed) = confirmation else {
                return Err(IdentityError::CeremonyRequired {
                    proposal: proposal.id,
                });
            };
            let Some(device_set) = device_set else {
                return Err(IdentityError::SignatureInvalid);
            };
            let confirmed = &signed.statement;
            let device = device_set
                .device(confirmed.device)
                .filter(|device| device.is_active())
                .ok_or(IdentityError::NotAdmitted)?;
            signed
                .verify(&device.current_key())
                .map_err(|_| IdentityError::SignatureInvalid)?;
            if confirmed.proposal != proposal.id
                || proposal.principal != device_set.principal()
                || proposal.class != CeremonyClass::DestinationGrowth
                || confirmed.class != proposal.class
                || confirmed.decision != CeremonyDecision::Confirm
                || confirmed.confirmed_at < proposal.created_at
                || confirmed.confirmed_at >= proposal.expiry
                || confirmed.rendered
                    != rendered_digest(proposal, rendered)
                        .map_err(|_| IdentityError::Invalid("ceremony digest"))?
            {
                return Err(IdentityError::PolicyDenied);
            }
            if !matches!(
                confirmed.channel,
                CeremonyChannel::SeparateDevice | CeremonyChannel::HardwareAuthenticator
            ) {
                return Err(IdentityError::SeparationRequired);
            }
            Ok(PreSendDecision::Send)
        }
        other => Ok(other),
    }
}
