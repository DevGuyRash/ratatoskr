//! Typed card data consumed by the label/surface layer (§4.6, §12.9, F1).
use crate::{ControllerKeyInfo, IdentityError, default_org_managed_set};
use rtk_proto::{ControllerKeyId, ControllerSet};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityMarking {
    OneKeyControllerTakeover,
    ReissuedNoContinuity,
}
impl IdentityMarking {
    pub const fn text(self) -> &'static str {
        match self {
            Self::OneKeyControllerTakeover => {
                "Controller takeover: one key. Whoever obtains this key can replace the controller permanently after 72 hours."
            }
            Self::ReissuedNoContinuity => "reissued — no continuity",
        }
    }
}

/// Rendering data; it grants no controller authority.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ControllerCard {
    pub key_count: usize,
    pub use_threshold: u8,
    pub change_threshold: u8,
    pub marking: Option<IdentityMarking>,
}
impl ControllerCard {
    pub fn from_set(set: &ControllerSet) -> Self {
        Self {
            key_count: set.keys().len(),
            use_threshold: set.use_threshold(),
            change_threshold: set.change_threshold(),
            marking: set
                .is_single_key()
                .then_some(IdentityMarking::OneKeyControllerTakeover),
        }
    }
}

/// Named F1 roles and thresholds for the org-managed agent's card. The role assignment is
/// explicit at enrollment rather than inferred later from the order of the controller keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgManagedControllers {
    pub set: ControllerSet,
    pub approval_service: ControllerKeyId,
    pub accountable_operator: ControllerKeyId,
    pub offline_recovery: ControllerKeyId,
    pub routine_use_threshold: u8,
    pub high_risk_use_threshold: u8,
}
pub fn named_org_managed_controllers(
    approval_service: ControllerKeyInfo,
    accountable_operator: ControllerKeyInfo,
    offline_recovery: ControllerKeyInfo,
) -> Result<OrgManagedControllers, IdentityError> {
    let id = |key: &ControllerKeyInfo| {
        key.key
            .id()
            .map_err(|_| IdentityError::Invalid("controller id"))
    };
    let service_id = id(&approval_service)?;
    let operator_id = id(&accountable_operator)?;
    let recovery_id = id(&offline_recovery)?;
    let set = default_org_managed_set([approval_service, accountable_operator, offline_recovery])?;
    Ok(OrgManagedControllers {
        set,
        approval_service: service_id,
        accountable_operator: operator_id,
        offline_recovery: recovery_id,
        routine_use_threshold: 1,
        high_risk_use_threshold: rtk_types::defaults::HIGH_RISK_CONTROLLER_KEYS,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspaceRemedy {
    EnrollNewDevice,
}
impl WorkspaceRemedy {
    pub const fn command(self) -> &'static str {
        "rtk enroll --new-device"
    }
}
impl IdentityError {
    pub fn workspace_remedy(&self) -> Option<WorkspaceRemedy> {
        matches!(self, Self::MachineBindingMismatch).then_some(WorkspaceRemedy::EnrollNewDevice)
    }
}
