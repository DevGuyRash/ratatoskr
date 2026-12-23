//! Endpoint-side admission validation, KT freshness, membership locks and pre-send holds.

use std::collections::{BTreeMap, BTreeSet};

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
    /// A platform-only user has no principal and no MLS leaf (§6.11). Only the bridge
    /// and counterpart are admissible; linking a user requires a new authenticated lock.
    UnlinkedBridgedPair {
        bridge: PrincipalId,
        counterpart: PrincipalId,
    },
}

/// The admission path claimed by a commit. A broker signature grants none of these rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdmissionRight {
    /// The committer holds `invite`.
    Invite,
    /// The committer holds `admit`.
    Admit,
    /// The space's declared auto-admit rule applies.
    AutoAdmit,
    /// The committer stands in for the only holder of `invite`, whose restored device it
    /// readmits ([`EndpointAdmissionPolicy::stands_in`]).
    StandIn,
}

/// Device-signed committer context. Possession proves who made the claim, never the right:
/// check (c) always consults the endpoint's independently authenticated sealed role state.
pub const ADMISSION_AUTHORIZATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.admission-authorization",
    KeyClass::Device,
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
    /// Exact Add payload and current policy snapshot; an old signature cannot be redirected.
    pub key_package_ref: KeyPackageRef,
    pub policy_generation: u64,
}

impl Statement for CommitterAdmission {
    fn statement_class(&self) -> StatementClass {
        ADMISSION_AUTHORIZATION
    }
}

/// The endpoint's local projection of authenticated sealed roles and join policy (§4.3).
///
/// The SDK supplies the sealed policy state at the commit's sequencing position separately
/// from the untrusted commit. Never deserialize it from broker input or
/// populate it from `CommitterAdmission`. Tier-1 policy evaluation is an injected decision;
/// identity does not trust a broker's evaluation or depend on `rtk-policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointAdmissionPolicy {
    pub space: SpaceId,
    pub generation: u64,
    /// Current MLS members, binding each device to its principal.
    pub members: BTreeMap<rtk_types::DeviceId, PrincipalId>,
    pub invite_holders: BTreeSet<PrincipalId>,
    pub admit_holders: BTreeSet<PrincipalId>,
    /// Approved requests bind the candidate and its exact KeyPackage, not just its name.
    pub approved_joins: BTreeSet<(PrincipalId, [u8; 32])>,
    /// Results of the declared auto-admit rule for the committer, candidate and KeyPackage.
    /// External commits are limited to verified devices of the candidate's own principal.
    pub auto_admit: BTreeSet<(rtk_types::DeviceId, PrincipalId, [u8; 32])>,
}

impl EndpointAdmissionPolicy {
    /// Checks the committer's rights at sequencing. An unrelated intervening policy edit does
    /// not invalidate a claim, but a removed right does; a header ahead of local state must wait.
    pub fn permits(
        &self,
        claim: &CommitterAdmission,
        package: KeyPackageRef,
        generation: u64,
    ) -> bool {
        if self.space != claim.space
            || generation > self.generation
            || claim.policy_generation != generation
            || claim.key_package_ref != package
        {
            return false;
        }
        let candidate = (claim.candidate_principal, package.0);
        if claim.right == AdmissionRight::AutoAdmit {
            return (self.members.get(&claim.committer) == Some(&claim.committer_principal)
                || claim.committer_principal == claim.candidate_principal)
                && self
                    .auto_admit
                    .contains(&(claim.committer, candidate.0, candidate.1));
        }
        if self.members.get(&claim.committer) != Some(&claim.committer_principal) {
            return false;
        }
        match claim.right {
            AdmissionRight::Invite => self.invite_holders.contains(&claim.committer_principal),
            AdmissionRight::Admit => {
                self.admit_holders.contains(&claim.committer_principal)
                    && self.approved_joins.contains(&candidate)
            }
            AdmissionRight::StandIn => {
                claim.committer_principal != claim.candidate_principal
                    && self.stands_in(claim.candidate_principal)
            }
            AdmissionRight::AutoAdmit => false,
        }
    }

    /// Whether any member may readmit a restored device of `returning`: nobody else in the space
    /// could, because that principal is its only holder of `invite`.
    ///
    /// This is Ratatoskr's reading of PRD §4.6 step 4. Beside the `invite` holder it names a second
    /// route, an external commit by a verified device of the same principal, and this build
    /// carries no external commits. Another member's commit carries that route, for a device that
    /// is already a member ([`validate_add_commit`] checks it), on that device's own signed
    /// request. It adds no principal and no device, and ends as soon as another holder joins.
    pub fn stands_in(&self, returning: PrincipalId) -> bool {
        self.invite_holders.iter().eq([&returning])
    }
}

impl MembershipLock {
    /// Check principal membership in this lock. Full admission additionally checks
    /// certificate custody, authority, KT and join consent through `validate_add_commit`.
    pub fn permits(&self, principal: PrincipalId) -> bool {
        match self {
            MembershipLock::None => true,
            MembershipLock::Pair { first, second } => principal == *first || principal == *second,
            MembershipLock::Solo(owner) => principal == *owner,
            MembershipLock::BridgedPair { parties } => {
                parties.len() == 3 && parties.contains(&principal)
            }
            MembershipLock::UnlinkedBridgedPair {
                bridge,
                counterpart,
            } => bridge != counterpart && (principal == *bridge || principal == *counterpart),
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
    /// The identity authority is also excluded from the independent witness count (§3.6).
    pub identity_authority_operator: Option<String>,
}

impl KtAdmissionEvidence {
    /// Whether the head is recent enough, whoever observed it.
    fn current(&self, now: Timestamp, max_staleness: DurationMs) -> bool {
        self.head_at <= now && now.saturating_since(self.head_at) <= max_staleness
    }

    /// Checks freshness and independent-witness requirements.
    pub fn fresh(&self, now: Timestamp, max_staleness: DurationMs, required_k: usize) -> bool {
        if required_k < 2 || !self.current(now, max_staleness) {
            return false;
        }
        let mut unique = BTreeSet::new();
        self.witness_operators
            .iter()
            .map(|w| w.trim().to_ascii_lowercase())
            .filter(|w| {
                !w.is_empty()
                    && [&self.host_operator, &self.identity_authority_operator]
                        .iter()
                        .all(|operator| {
                            operator
                                .as_ref()
                                .is_none_or(|operator| w != &operator.trim().to_ascii_lowercase())
                        })
            })
            .all(|w| unique.insert(w))
            && unique.len() >= required_k
    }
}

/// Inclusion verified by the KT driver for the complete custodian certificate (including its
/// key and separation class), at the same witnessed head as its certifying device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KtCustodianEvidence {
    pub certificate_digest: [u8; 32],
    pub device: KtAdmissionEvidence,
}

/// Only the sealing gate constructs this value. The custodian/SDK seals to this certificate,
/// after cryptographic inclusion verification in `rtk-kt` has supplied the evidence input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedCustodianKey(rtk_proto::CustodianKeyCertificate);

impl AuthorizedCustodianKey {
    pub fn certificate(&self) -> &rtk_proto::CustodianKeyCertificate {
        &self.0
    }
}

/// Digest whose inclusion the KT adapter must prove; binds the full signed certificate.
pub fn custodian_certificate_digest(
    certificate: &Signed<rtk_proto::CustodianKeyCertificate>,
) -> Result<[u8; 32], IdentityError> {
    rtk_proto::tagged_digest("ratatoskr.identity.custodian-inclusion", certificate)
        .map_err(|_| IdentityError::Invalid("custodian inclusion digest"))
}

/// Refuses sealing without an active certifying device and fresh witnessed inclusion of the
/// exact custodian key. Caller-provided KT evidence is a trusted adapter result, not wire data.
#[allow(clippy::too_many_arguments)]
pub fn authorize_custodian_sealing(
    certificate: &Signed<rtk_proto::CustodianKeyCertificate>,
    devices: &DeviceSet,
    device: &Signed<DeviceCertificate>,
    current_key: &VerifyingKey,
    evidence: Option<&KtCustodianEvidence>,
    now: Timestamp,
    max_staleness: DurationMs,
    witness_k: usize,
) -> Result<AuthorizedCustodianKey, IdentityError> {
    let device = devices.verify_current_device(device, current_key)?;
    let verified = crate::core::verify_custodian_key_certificate(certificate, &device)?;
    rtk_types::Param::KtMaxStaleness
        .check(rtk_types::defaults::Value::Duration(max_staleness))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtMaxStaleness))?;
    rtk_types::Param::KtWitnessK
        .check(rtk_types::defaults::Value::Count(witness_k as u64))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtWitnessK))?;
    let evidence = evidence.ok_or(IdentityError::PolicyInputStale)?;
    if evidence.device.device != verified.device
        || evidence.device.device_key != device.device_key
        || evidence.certificate_digest != custodian_certificate_digest(certificate)?
        || verified.issued_at > evidence.device.head_at
        || !evidence.device.fresh(now, max_staleness, witness_k)
    {
        return Err(IdentityError::PolicyInputStale);
    }
    Ok(AuthorizedCustodianKey(verified))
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
    /// Required number of independent witnesses. 0 states that the log is operated by its own
    /// members and has none (§5.1, §7.6), which no host-confidential space accepts.
    pub witness_k: usize,
    /// Device-signed claim, checked against the separately supplied endpoint policy.
    pub committer: Signed<CommitterAdmission>,
    /// Policy generation authenticated by the MLS commit/header.
    pub policy_generation: u64,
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
    /// When the commit was sequenced, or now for a commit still being made. The consent must have
    /// stood then: a member that reads the commit later judges it as the others did.
    pub sequenced_at: Timestamp,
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
    policy: &EndpointAdmissionPolicy,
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
    let fresh = if request.witness_k == 0 && request.label != SpaceLabel::HostConfidential {
        request.kt.current(now, request.kt_max_staleness)
    } else {
        rtk_types::defaults::Param::KtWitnessK
            .check(rtk_types::defaults::Value::Count(request.witness_k as u64))
            .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtWitnessK))?;
        request
            .kt
            .fresh(now, request.kt_max_staleness, request.witness_k)
    };
    if !fresh {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::KeyTransparency,
        });
    }
    let committer_certificate = request
        .committer_device_set
        .verify_current_device(
            &request.committer_certificate,
            &request.committer_device_key,
        )
        .map_err(|_| IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight,
        })?;
    let committer = request
        .committer
        .verify(&committer_certificate.device_key)
        .map_err(|_| IdentityError::AdmissionRejected {
            check: AdmissionCheck::CommitterRight,
        })?;
    if request.policy_generation > policy.generation {
        return Err(IdentityError::PolicyInputStale);
    }
    if committer.space != request.space
        || committer.candidate_principal != certificate.principal
        || committer.committer_principal != committer_certificate.principal
        || committer.committer != committer_certificate.device
        || !policy.permits(
            committer,
            request.key_package_ref,
            request.policy_generation,
        )
        || (committer.right == AdmissionRight::StandIn
            && policy.members.get(&certificate.device) != Some(&certificate.principal))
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
        || request.sequenced_at >= consent.expiry()
    {
        return Err(IdentityError::AdmissionRejected {
            check: AdmissionCheck::JoinConsent,
        });
    }
    Ok(AdmissionAccepted {
        device: certificate.device,
    })
}

/// A local agent-policy decision over the precise growth being reviewed. Supplied by the
/// endpoint's policy evaluator, never by a broker message or by the agent model itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgentExpansionApproval {
    pub space: SpaceId,
    pub snapshot: SendSnapshot,
    pub policy_generation: u64,
    pub decision: rtk_proto::ConsentDecision,
}

/// Clears `expansion: hold` only for the exact snapshot accepted by the current agent policy.
/// Seeing a bridge in this diff does not create the separate author bridge opt-in.
pub fn confirm_expansion_by_policy(
    kind: rtk_proto::PrincipalKind,
    proposal: rtk_types::ProposalId,
    space: SpaceId,
    current: SendSnapshot,
    policy_generation: u64,
    approval: &AgentExpansionApproval,
) -> Result<SendSnapshot, IdentityError> {
    if kind != rtk_proto::PrincipalKind::Agent {
        return Err(IdentityError::CeremonyRequired { proposal });
    }
    if approval.space != space
        || approval.snapshot != current
        || approval.policy_generation != policy_generation
    {
        return Err(IdentityError::PolicyInputStale);
    }
    match approval.decision {
        rtk_proto::ConsentDecision::Allow => Ok(current),
        rtk_proto::ConsentDecision::Ask => Err(IdentityError::CeremonyRequired { proposal }),
        rtk_proto::ConsentDecision::Deny => Err(IdentityError::PolicyDenied),
    }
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
