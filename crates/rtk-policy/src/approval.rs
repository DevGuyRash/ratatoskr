use crate::authority::{MemberDeclaration, proposal_id};
use crate::error::PolicyError;
use crate::operation::OperationDescriptor;
use rtk_types::{ControllerSeparation, ProposalId, Timestamp};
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalContext {
    /// Number of distinct principals that signed valid approvals.
    pub distinct_approvers: u8,
    /// Operation policy generation named by the approvals.
    pub approval_policy_generation: u64,
    /// Current operation policy generation.
    pub current_policy_generation: u64,
    /// Whether all signatures are valid and unconsumed.
    pub signatures_valid: bool,
    /// Whether the revocation feed was fresh enough to check standing.
    pub revocation_fresh: bool,
    /// Whether an approval has already been consumed.
    pub consumed: bool,
    /// Whether the approval is inside its time window.
    pub time_valid: bool,
}

impl Default for ApprovalContext {
    fn default() -> Self {
        Self {
            distinct_approvers: 0,
            approval_policy_generation: 0,
            current_policy_generation: 0,
            signatures_valid: true,
            revocation_fresh: true,
            consumed: false,
            time_valid: true,
        }
    }
}

/// A commit-time approval decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// The approval conjunct is satisfied.
    Approved,
    /// A human ceremony is needed.
    CeremonyRequired { proposal: ProposalId },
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
            high_risk: descriptor.ceremony_required
                || descriptor.effect_class == rtk_types::EffectClass::E3,
        }
    }
}

/// Evaluate approval at the operation commit point. Approval never adds an otherwise-missing
/// right; callers run `effective_authority` separately.
pub fn evaluate_approval(
    now: Timestamp,
    descriptor: &OperationDescriptor,
    requirement: ApprovalRequirement,
    profile: ApprovalProfile,
    context: ApprovalContext,
    decision_digest: &[u8],
) -> ApprovalDecision {
    let proposal = proposal_id(decision_digest);
    if requirement.threshold == 0 && !requirement.human_required {
        return ApprovalDecision::Approved;
    }
    if !context.signatures_valid {
        return ApprovalDecision::Denied(PolicyError::InvalidApproval);
    }
    if context.consumed {
        return ApprovalDecision::Denied(PolicyError::InvalidApproval);
    }
    if !context.time_valid {
        return ApprovalDecision::Denied(PolicyError::InvalidApproval);
    }
    if context.approval_policy_generation != context.current_policy_generation {
        return ApprovalDecision::Denied(PolicyError::PolicyInputStale);
    }
    if !context.revocation_fresh {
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
    if requirement.high_risk && profile.controller_keys < 2 {
        return ApprovalDecision::SeparationRequired;
    }
    if context.distinct_approvers < requirement.threshold {
        return ApprovalDecision::Denied(PolicyError::InvalidApproval);
    }
    let _ = (now, descriptor);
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
