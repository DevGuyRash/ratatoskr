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
//!   brought is then void.
//! - The identity authority re-establishes the controller set.

use crate::core::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceSet, DeviceSetRecoveryRemoval, DeviceSetRemoval,
    JournalPoint, RecoveryKeyRotation,
};
use crate::error::IdentityError;
use crate::journal::DeviceSetChange;
use rtk_crypto::{Signature, VerifyingKey};
use rtk_proto::Signed;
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
    /// No change of the code dated before this can follow what the principal's devices changed last.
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
        let by = set.active_devices().find(|device| {
            set.device(*device)
                .is_some_and(|held| held.current_key() == self.signer)
        });
        self.signed_by(by, set, code)
    }

    /// The same where the journal holds it, at `point`.
    pub(crate) fn check_at(
        &self,
        set: &DeviceSet,
        point: JournalPoint,
    ) -> Result<(), IdentityError> {
        let code = set
            .recovery_key_at(point)
            .ok_or(IdentityError::NotAdmitted)?;
        self.signed_by(set.member_with(&self.signer, point), set, &code)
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
        let invalid = |_| IdentityError::SignatureInvalid;
        self.removal.verify(&self.signer).map_err(invalid)?;
        self.consent.verify(code).map_err(invalid)?;
        self.rotation.verify(code).map_err(invalid)?;
        self.signer
            .verify(
                DEVICE_SET_RECOVERY_KEY_ROTATION,
                rotation,
                &self.device_signature,
            )
            .map_err(|_| IdentityError::SignatureInvalid)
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
