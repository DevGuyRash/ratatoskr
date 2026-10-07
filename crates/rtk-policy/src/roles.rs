use crate::authority::{Constraint, Right, RoleDocument};
use crate::error::PolicyError;
use rtk_crypto::VerifyingKey;
use rtk_types::{Generation, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A signed/audited role edit record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEditRecord {
    /// Editor principal.
    pub editor: PrincipalId,
    /// Prior version.
    pub from_version: u64,
    /// New version.
    pub to_version: u64,
    /// Rights removed and added.
    pub removed_rights: BTreeSet<crate::authority::Right>,
    pub added_rights: BTreeSet<crate::authority::Right>,
    /// Restrictions added and removed.
    pub added_constraints: BTreeSet<Constraint>,
    pub removed_constraints: BTreeSet<Constraint>,
    /// Mandatory reason.
    pub reason: String,
    /// Sequencing time.
    pub edited_at: Timestamp,
    /// Signature bytes supplied by the authority service.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl RoleEditRecord {
    /// Whether this record tightens, loosens, or changes both directions.
    pub fn kind(&self) -> RoleEditKind {
        match (
            self.removed_rights.is_empty() && self.added_constraints.is_empty(),
            self.added_rights.is_empty() && self.removed_constraints.is_empty(),
        ) {
            (true, true) => RoleEditKind::Noop,
            (false, true) => RoleEditKind::Tightening,
            (true, false) => RoleEditKind::Loosening,
            (false, false) => RoleEditKind::Mixed,
        }
    }

    /// Tightenings apply to existing grants at their next boundary.
    pub fn applies_to_existing(&self) -> bool {
        matches!(self.kind(), RoleEditKind::Tightening | RoleEditKind::Mixed)
    }
}

/// Asymmetric role-edit category.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RoleEditKind {
    Noop,
    Tightening,
    Loosening,
    Mixed,
}

/// Result of applying a role edit to an authority snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleChangeEffect {
    /// New role version.
    pub role: RoleDocument,
    /// Edit record.
    pub edit: RoleEditRecord,
    /// Whether old grants are checked against it immediately.
    pub tightens_existing: bool,
    /// New authority generation for explicit replacement authority.
    pub authority_generation: Generation,
    /// Restrictions applied immediately to existing work.
    pub tightening_denied_rights: BTreeSet<Right>,
    /// Rights available only to future grants.
    pub loosening_added_rights: BTreeSet<Right>,
}

/// Apply an edited role while preserving the tighten-now/loosen-later semantics.
pub fn apply_role_edit(
    old: &RoleDocument,
    new: RoleDocument,
    editor: PrincipalId,
    reason: impl Into<String>,
    edited_at: Timestamp,
) -> Result<RoleChangeEffect, PolicyError> {
    // The legacy entry point has no verification key and therefore cannot safely accept a role
    // document. Callers must use `apply_role_edit_verified`.
    let _ = (old, new, editor, reason, edited_at);
    Err(PolicyError::SignatureInvalid)
}

/// Apply an edit after verifying the role signature and the editor's `role:edit` right.
pub fn apply_role_edit_verified(
    old: &RoleDocument,
    new: RoleDocument,
    editor: PrincipalId,
    editor_rights: &BTreeSet<Right>,
    verifying_key: &VerifyingKey,
    reason: impl Into<String>,
    edited_at: Timestamp,
) -> Result<RoleChangeEffect, PolicyError> {
    if !editor_rights
        .iter()
        .any(|right| right.covers(&Right::literal("role:edit")))
    {
        return Err(PolicyError::PolicyDenied);
    }
    new.verify(verifying_key)?;
    if new.issuer != Some(editor) {
        return Err(PolicyError::PolicyDenied);
    }
    if new.role_id != old.role_id || new.version != old.version.saturating_add(1) {
        return Err(PolicyError::PolicyDenied);
    }
    let reason = reason.into();
    if reason.trim().is_empty() {
        return Err(PolicyError::Malformed);
    }
    if new.reason != reason {
        return Err(PolicyError::Malformed);
    }
    let removed_rights = old
        .rights
        .difference(&new.rights)
        .cloned()
        .collect::<BTreeSet<_>>();
    let added_rights = new
        .rights
        .difference(&old.rights)
        .cloned()
        .collect::<BTreeSet<_>>();
    let added_constraints = new
        .constraints
        .difference(&old.constraints)
        .cloned()
        .collect::<BTreeSet<_>>();
    let removed_constraints = old
        .constraints
        .difference(&new.constraints)
        .cloned()
        .collect::<BTreeSet<_>>();
    let edit = RoleEditRecord {
        editor,
        from_version: old.version,
        to_version: new.version,
        removed_rights,
        added_rights,
        added_constraints,
        removed_constraints,
        reason,
        edited_at,
        signature: new.signature.clone(),
    };
    let tightens_existing = edit.applies_to_existing();
    let tightening_denied_rights = old.rights.difference(&new.rights).cloned().collect();
    let loosening_added_rights = new.rights.difference(&old.rights).cloned().collect();
    Ok(RoleChangeEffect {
        authority_generation: new.authority_generation,
        role: new,
        edit,
        tightens_existing,
        tightening_denied_rights,
        loosening_added_rights,
    })
}

/// Emergency loosening issues replacement authority; it never mutates a signed chain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum InFlightAuthority {
    #[default]
    ContinueUnderOriginalLimits,
    StopAtSafePointAndResumeUnderNewGeneration,
}

/// A replacement authority decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplacementAuthority {
    /// Prior generation.
    pub old_generation: Generation,
    /// New generation.
    pub new_generation: Generation,
    /// In-flight default.
    pub in_flight: InFlightAuthority,
}

/// Issue an explicit replacement generation for emergency loosening.
pub fn replace_authority(
    current: Generation,
    requested: Generation,
    in_flight: InFlightAuthority,
) -> Result<ReplacementAuthority, PolicyError> {
    if requested <= current {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(ReplacementAuthority {
        old_generation: current,
        new_generation: requested,
        in_flight,
    })
}

/// Issue a replacement using the PRD's continue-under-original-limits default.
pub fn replace_authority_default(
    current: Generation,
    requested: Generation,
) -> Result<ReplacementAuthority, PolicyError> {
    replace_authority(current, requested, InFlightAuthority::default())
}
