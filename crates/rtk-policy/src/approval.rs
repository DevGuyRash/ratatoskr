use crate::authority::{MemberDeclaration, proposal_id};
use crate::enforcement::template_floor_right;
use crate::error::PolicyError;
use crate::operation::OperationDescriptor;
use rtk_types::{ControllerSeparation, ProposalId};
use serde::{Deserialize, Serialize};

/// A controller/approver profile at the point of approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalProfile {
    /// Distinct controller keys available.
    pub controller_keys: u8,
    /// Separation class of the signing key.
    pub separation: ControllerSeparation,
    /// Whether a conforming human ceremony channel was used.
    pub ceremony_completed: bool,
    /// Whether the caller is a service key rather than a human controller key.
    pub service_key: bool,
}

/// The approvals supplied at commit time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalContext {
    /// Number of distinct principals that signed valid approvals.
    pub distinct_approvers: u8,
    /// Operation policy generation named by the approvals.
    pub approval_policy_generation: u64,
    /// Current operation policy generation.
    pub current_policy_generation: u64,
}

/// A commit-time approval decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// The approval conjunct is satisfied.
    Approved,
    /// A human ceremony is needed.
    CeremonyRequired { proposal: ProposalId },
    /// A one-key high-risk action waits through the controller objection window.
    ObjectionWindow { proposal: ProposalId },
    /// The action needs separated controller material.
    SeparationRequired,
    /// The approval does not satisfy the requirement.
    Denied(PolicyError),
}

/// A named approval requirement; registry descriptors supply this information.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequirement {
    /// Number of distinct approver principals required.
    pub threshold: u8,
    /// Human ceremony required by the registry.
    pub human_required: bool,
    /// High-risk F1 floor: two keys or a pending objection window.
    pub high_risk: bool,
}

impl ApprovalRequirement {
    /// Requirement derived from an operation descriptor.
    pub fn for_operation(descriptor: &OperationDescriptor) -> Self {
        Self {
            threshold: if descriptor.approval_required { 1 } else { 0 },
            human_required: descriptor.ceremony_required,
            high_risk: descriptor.approval_required && Self::high_risk_operation(descriptor),
        }
    }

    /// F1 applies to a decision even when the space, rather than the registry, asks for it.
    pub fn high_risk_operation(descriptor: &OperationDescriptor) -> bool {
        descriptor.effect_class == rtk_types::EffectClass::E3
            || descriptor.required_rights.iter().any(template_floor_right)
    }
}

/// Evaluate approval at the operation commit point. Approval never adds an otherwise-missing
/// right; callers run `effective_authority` separately.
pub fn evaluate_approval(
    requirement: ApprovalRequirement,
    profile: ApprovalProfile,
    context: ApprovalContext,
    decision_digest: &[u8],
) -> ApprovalDecision {
    let proposal = proposal_id(decision_digest);
    if requirement.threshold == 0 && !requirement.human_required {
        return ApprovalDecision::Approved;
    }
    if context.approval_policy_generation != context.current_policy_generation {
        return ApprovalDecision::Denied(PolicyError::PolicyInputStale);
    }
    if requirement.human_required {
        if profile.service_key || profile.separation > ControllerSeparation::Cc2 {
            return ApprovalDecision::SeparationRequired;
        }
        if !profile.ceremony_completed {
            return ApprovalDecision::CeremonyRequired { proposal };
        }
    }
    if requirement.high_risk
        && profile.controller_keys < rtk_types::defaults::HIGH_RISK_CONTROLLER_KEYS
    {
        return ApprovalDecision::ObjectionWindow { proposal };
    }
    if context.distinct_approvers < requirement.threshold {
        return ApprovalDecision::Denied(PolicyError::InvalidApproval);
    }
    ApprovalDecision::Approved
}

/// A ceremony decision returned to CLI/API callers without changing state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeremonyRequired {
    /// Stable proposal ID bound to the canonical decision digest.
    pub proposal: ProposalId,
    /// Operation name rendered by the ceremony client.
    pub operation: String,
}

/// Build the typed ceremony error used by non-conforming callers.
pub fn ceremony_required(operation: &str, decision_digest: &[u8]) -> PolicyError {
    PolicyError::CeremonyRequired {
        proposal: proposal_id(&[operation.as_bytes(), decision_digest].concat()),
    }
}

/// A human-required operation cannot be satisfied by a CC-3 key.
pub fn require_human_separation(member: &MemberDeclaration) -> Result<(), PolicyError> {
    if member.controller_separation > ControllerSeparation::Cc2 {
        Err(PolicyError::SeparationRequired)
    } else {
        Ok(())
    }
}
