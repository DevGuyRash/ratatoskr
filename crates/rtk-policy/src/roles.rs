//! Role edits (PRD §12.2): the audited diff of one role version against the previous one, its
//! tightening/loosening split, and explicit replacement authority for emergency loosening.
use crate::authority::{Constraint, Right, RoleDocument};
use crate::error::PolicyError;
use rtk_crypto::VerifyingKey;
use rtk_types::{Generation, PrincipalId, RequestId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The longest reason an edit record carries.
pub const MAX_ROLE_REASON: usize = 1024;

/// A signed/audited role edit record: the editor, the diff and the mandatory reason (§12.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEditRecord {
    /// Editor principal.
    pub editor: PrincipalId,
    /// Prior version (0 when the edit creates the role).
    pub from_version: u64,
    /// New version.
    pub to_version: u64,
    /// Rights removed and added.
    pub removed_rights: BTreeSet<crate::authority::Right>,
    pub added_rights: BTreeSet<crate::authority::Right>,
    /// Restrictions added and removed.
    pub added_constraints: BTreeSet<Constraint>,
    pub removed_constraints: BTreeSet<Constraint>,
    /// Principals who stop and start holding the role.
    pub removed_holders: BTreeSet<PrincipalId>,
    pub added_holders: BTreeSet<PrincipalId>,
    /// Roles it stops and starts taking rights and restrictions from.
    pub removed_parents: BTreeSet<String>,
    pub added_parents: BTreeSet<String>,
    /// When the role stops conferring anything, before and after an edit that changes it.
    pub expiry: Option<ExpiryChange>,
    /// Mandatory reason.
    pub reason: String,
    /// Sequencing time.
    pub edited_at: Timestamp,
    /// Signature bytes supplied by the authority service.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// A role's expiry before and after an edit; `None` never expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiryChange {
    pub from: Option<Timestamp>,
    pub to: Option<Timestamp>,
}
impl ExpiryChange {
    fn shortens(self) -> bool {
        match (self.from, self.to) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(from), Some(to)) => to < from,
        }
    }
}

impl RoleEditRecord {
    /// Whether this record tightens, loosens, or changes both directions. Removing a right or a
    /// holder, adding a restriction or an earlier expiry tightens; the opposite changes loosen.
    /// A parent confers rights and restrictions alike, so changing one counts as both.
    pub fn kind(&self) -> RoleEditKind {
        let parents = !self.removed_parents.is_empty() || !self.added_parents.is_empty();
        match (
            self.removed_rights.is_empty()
                && self.added_constraints.is_empty()
                && self.removed_holders.is_empty()
                && !parents
                && !self.expiry.is_some_and(ExpiryChange::shortens),
            self.added_rights.is_empty()
                && self.removed_constraints.is_empty()
                && self.added_holders.is_empty()
                && !parents
                && self.expiry.is_none_or(ExpiryChange::shortens),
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
    if new.reason != reason {
        return Err(PolicyError::Malformed);
    }
    let holders = BTreeSet::new();
    let edit = role_edit_record(
        Some(RoleState {
            version: old.version,
            rights: &old.rights,
            constraints: &old.constraints,
            holders: &holders,
            parents: &[],
            expires: None,
        }),
        RoleState {
            version: new.version,
            rights: &new.rights,
            constraints: &new.constraints,
            holders: &holders,
            parents: &[],
            expires: None,
        },
        editor,
        &reason,
        edited_at,
        new.signature.clone(),
    )?;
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

/// One version of a named role as an edit diff sees it: what it grants and restricts, and who
/// holds it.
#[derive(Clone, Copy, Debug)]
pub struct RoleState<'a> {
    /// The role version.
    pub version: u64,
    /// Rights the version grants its holders.
    pub rights: &'a BTreeSet<Right>,
    /// Restrictions the version places on them.
    pub constraints: &'a BTreeSet<Constraint>,
    /// Principals holding the role.
    pub holders: &'a BTreeSet<PrincipalId>,
    /// Roles it takes rights and restrictions from.
    pub parents: &'a [String],
    /// When it stops conferring anything.
    pub expires: Option<Timestamp>,
}

/// The audited record of one role edit (§12.2): the next version (version 1 creates the role),
/// edited by `editor` for a non-empty `reason`, with the diff of everything that decides who may
/// do what that splits it into the tightening applied at the next boundary of every outstanding grant and
/// the loosening that only later grants receive.
pub fn role_edit_record(
    old: Option<RoleState<'_>>,
    new: RoleState<'_>,
    editor: PrincipalId,
    reason: &str,
    edited_at: Timestamp,
    signature: Vec<u8>,
) -> Result<RoleEditRecord, PolicyError> {
    if reason.trim().is_empty() || reason.len() > MAX_ROLE_REASON {
        return Err(PolicyError::Malformed);
    }
    let from_version = old.map_or(0, |old| old.version);
    if from_version.checked_add(1) != Some(new.version) {
        return Err(PolicyError::PolicyDenied);
    }
    let empty_rights = BTreeSet::new();
    let empty_constraints = BTreeSet::new();
    let empty_holders = BTreeSet::new();
    let (old_rights, old_constraints, old_holders) = old
        .map_or((&empty_rights, &empty_constraints, &empty_holders), |old| {
            (old.rights, old.constraints, old.holders)
        });
    let diff = |left: &BTreeSet<_>, right: &BTreeSet<_>| -> BTreeSet<_> {
        left.difference(right).cloned().collect()
    };
    let parents = |state: Option<RoleState<'_>>| -> BTreeSet<String> {
        state.map_or_else(BTreeSet::new, |state| {
            state.parents.iter().cloned().collect()
        })
    };
    let (old_parents, new_parents) = (parents(old), parents(Some(new)));
    // Creating a role with an expiry limits what is new; it changes nothing that was.
    let expiry = old
        .filter(|old| old.expires != new.expires)
        .map(|old| ExpiryChange {
            from: old.expires,
            to: new.expires,
        });
    Ok(RoleEditRecord {
        editor,
        from_version,
        to_version: new.version,
        removed_rights: old_rights.difference(new.rights).cloned().collect(),
        added_rights: new.rights.difference(old_rights).cloned().collect(),
        added_constraints: new
            .constraints
            .difference(old_constraints)
            .cloned()
            .collect(),
        removed_constraints: old_constraints
            .difference(new.constraints)
            .cloned()
            .collect(),
        removed_holders: diff(old_holders, new.holders),
        added_holders: diff(new.holders, old_holders),
        removed_parents: old_parents.difference(&new_parents).cloned().collect(),
        added_parents: new_parents.difference(&old_parents).cloned().collect(),
        expiry,
        reason: reason.to_owned(),
        edited_at,
        signature,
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

impl ReplacementAuthority {
    /// Choose a per-request replacement policy, defaulting to continue under original limits.
    pub fn in_flight_for(
        &self,
        request: RequestId,
        choices: &BTreeMap<RequestId, InFlightAuthority>,
    ) -> InFlightAuthority {
        choices.get(&request).copied().unwrap_or(self.in_flight)
    }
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
