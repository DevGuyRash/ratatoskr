//! Settling a recovery that somebody objected to (§4.6, §4.11, §12.9).
//!
//! The journal cannot tell who is honest: the one who recovered with the code, or the one whose
//! device objected. So an objection ends nothing by itself. The recovered device keeps reading and
//! writing, gets no high-risk right and no controllers, and removes, links and replaces nothing any
//! more; no other recovery takes the controllers over either. That lasts until one of these settles
//! it:
//!
//! - A device that no recovery brought and the recovery code in force, together. They may remove any
//!   other device, also the one that objected and the one that decides, and a new code replaces the
//!   used one in the same act ([`RecoverySettlement`]). Whoever stole a phone has no code, and whoever
//!   stole the code has no such device.
//! - A device that holds the controllers in force removes the recovered one. The code that recovery
//!   brought is then void, and so is one that whom it let in put in force. From there on the code
//!   settles nothing, also not with a settlement that was journaled before and waited.
//! - The identity authority re-establishes the controller set.

use crate::core::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceSet, DeviceSetRecoveryRemoval, DeviceSetRemoval,
    RecoveryKeyRotation,
};
use crate::error::IdentityError;
use crate::journal::DeviceSetChange;
use rtk_crypto::{Signature, VerifyingKey};
use rtk_proto::{Admitter, Signed};
use rtk_types::{DeviceId, PrincipalId};
use serde::{Deserialize, Serialize};

/// What a device asks the person's recovery client for: to agree with the code to the removal of
/// `removed`. None of it is secret, and none of it is trusted: the person is shown it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRequest {
    /// The principal.
    pub principal: PrincipalId,
    /// The device that asks and signs the removal.
    pub device: DeviceId,
    /// The device to remove.
    pub removed: DeviceId,
    /// The first date for it that is behind all that the device holds of the principal. A change of the
    /// code dated no later than the last one never counts.
    pub not_before: rtk_types::Timestamp,
}

/// What the recovery client answers, both signed with the code this uses up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementProof {
    /// Its agreement to the removal.
    pub consent: Signed<DeviceSetRecoveryRemoval>,
    /// The next code.
    pub rotation: Signed<RecoveryKeyRotation>,
}

/// A removal that a device and the recovery code in force decided together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySettlement {
    /// The removal, signed by the device.
    pub removal: Signed<DeviceSetRemoval>,
    /// The key it signed with.
    pub signer: VerifyingKey,
    /// The same removal, signed with the recovery code.
    pub consent: Signed<DeviceSetRecoveryRemoval>,
    /// The next recovery signer, signed with the code this uses up.
    pub rotation: Signed<RecoveryKeyRotation>,
    /// The device's signature over it.
    pub device_signature: Signature,
}

impl RecoverySettlement {
    /// The principal.
    pub fn principal(&self) -> PrincipalId {
        self.removal.statement.principal
    }

    /// The device it removes.
    pub fn removed(&self) -> DeviceId {
        self.removal.statement.device
    }

    /// Check it against `set` as that stands before it, where `code` is the recovery signer in
    /// force: a device that is active and came in by no recovery signed it, the code agreed to
    /// exactly this removal, and both name the next code.
    pub fn check(&self, set: &DeviceSet, code: &VerifyingKey) -> Result<(), IdentityError> {
        self.signed_by(set.active_with(&self.signer), set, code)
    }

    /// The same where `by` signed for its device and `set` may have gone on since.
    pub(crate) fn checks_with(&self, by: Admitter, set: &DeviceSet, code: &VerifyingKey) -> bool {
        let by = match by {
            Admitter::Device(by) => Some(by),
            _ => None,
        };
        self.signed_by(by, set, code).is_ok()
    }

    fn signed_by(
        &self,
        by: Option<DeviceId>,
        set: &DeviceSet,
        code: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let removal = &self.removal.statement;
        let consent = &self.consent.statement;
        let rotation = &self.rotation.statement;
        let by = by
            .filter(|device| set.recovered_through(*device).is_none())
            .ok_or(IdentityError::NotAdmitted)?;
        if removal.principal != set.principal()
            || consent.principal != removal.principal
            || rotation.principal != removal.principal
            || consent.device != removal.device
            || removal.device == by
        {
            return Err(IdentityError::PolicyDenied);
        }
        crate::known::verify(&self.removal, &self.signer)?;
        if consent.role != rotation.role || rotation.controllers.is_some() {
            return Err(IdentityError::PolicyDenied);
        }
        let delegate;
        let code = if let Some(role) = &consent.role {
            delegate = set.role_for(
                role,
                &crate::RecoveryAction::Remove(consent.device),
                consent.removed_at,
            )?;
            if role.mandate.next != Some(rotation.new_key) {
                return Err(IdentityError::PolicyDenied);
            }
            &delegate
        } else {
            code
        };
        crate::known::verify(&self.consent, code)?;
        crate::known::verify(&self.rotation, code)?;
        crate::known::signed(
            &self.signer,
            DEVICE_SET_RECOVERY_KEY_ROTATION,
            rotation,
            &self.device_signature,
        )
    }

    /// What it changes in the device set, in this order.
    pub fn changes(&self) -> [DeviceSetChange; 2] {
        [
            DeviceSetChange::RecoveryRotated {
                rotation: self.rotation.clone(),
                device_signature: self.device_signature,
                signer: self.signer,
            },
            DeviceSetChange::Removed {
                removal: self.removal.clone(),
                signer: self.signer,
            },
        ]
    }
}
