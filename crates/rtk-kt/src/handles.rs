//! KT-recorded handle attributes and external-key role bindings.
//!
//! Handle normalization, namespace reservation, and confusable detection belong to
//! `rtk-identity`. This crate only carries the already-normalized attribute and verifies the
//! position-ordered lifetime of an external-key role binding.

use crate::error::KtError;
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// A handle binding recorded in KT history. The `handle` value has already been normalized by
/// the identity authority before it reaches this crate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandleBinding {
    /// Normalized `name@org` value.
    pub handle: String,
    /// Principal that owned the binding.
    pub principal: PrincipalId,
    /// Binding lifecycle.
    pub status: HandleStatus,
    /// Sequenced issue/rename position.
    pub kt_position: u64,
    /// Optional end of an explicitly opted-in forward.
    pub forward_until: Option<Timestamp>,
}

/// Handle lifecycle state. Retired bindings stay in KT and are never treated as unissued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HandleStatus {
    /// The binding is current.
    Active,
    /// The name can never be reissued.
    Retired,
}

/// An external key role binding carried as a KT attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalKeyRoleBinding {
    /// Key fingerprint or stable external-key identifier.
    #[serde(with = "serde_bytes")]
    pub key_fingerprint: Vec<u8>,
    /// Role granted by the binding.
    pub role: String,
    /// KT position at which it was sequenced.
    pub kt_position: u64,
    /// Start time of the binding.
    pub valid_from: Timestamp,
    /// Optional expiry.
    pub expires_at: Option<Timestamp>,
    /// KT position at which revocation was sequenced.
    pub revoked_at: Option<u64>,
    /// KT position from which signed statements become suspect after compromise.
    pub compromised_since: Option<u64>,
}

/// Verify that a binding is live at a specific KT position. Signer-provided timestamps are not
/// consulted for revocation ordering.
pub fn verify_role_binding(
    binding: &ExternalKeyRoleBinding,
    kt_position: u64,
    now: Timestamp,
) -> Result<(), KtError> {
    if binding.kt_position > kt_position
        || binding
            .revoked_at
            .is_some_and(|position| position <= kt_position)
        || binding
            .compromised_since
            .is_some_and(|position| position <= kt_position)
        || now < binding.valid_from
        || binding.expires_at.is_some_and(|expiry| now >= expiry)
    {
        return Err(KtError::RoleBindingRevoked);
    }
    Ok(())
}

/// Whether an external-key statement remains authoritative after a compromise marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoleBindingState {
    /// The statement is within the live binding range.
    Active,
    /// The statement was sequenced at or after `compromised_since` and must not loosen policy.
    Suspect,
}

/// Classify a statement at its KT sequence position while ignoring signer-provided timestamps for
/// revocation ordering. A statement cannot predate the binding that claims to authorize it.
pub fn classify_role_binding(
    binding: &ExternalKeyRoleBinding,
    statement_position: u64,
    now: Timestamp,
) -> Result<RoleBindingState, KtError> {
    if binding.kt_position > statement_position
        || binding
            .revoked_at
            .is_some_and(|position| position <= statement_position)
        || now < binding.valid_from
        || binding.expires_at.is_some_and(|expiry| now >= expiry)
    {
        return Err(KtError::RoleBindingRevoked);
    }
    if binding
        .compromised_since
        .is_some_and(|position| position <= statement_position)
    {
        Ok(RoleBindingState::Suspect)
    } else {
        Ok(RoleBindingState::Active)
    }
}
