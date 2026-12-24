//! A recovery that also brings the principal's controllers (§4.6, §12.9).
//!
//! A person's controller keys are on a device of their own, away from their agents. When that device
//! is lost, its keys are lost with it, and the device the recovery code admits would decide nothing.
//! So the recovery signer may name, in the same step, keys made on that device to take the place of
//! the whole controller set. The device signs them too, in its announcement and with each of the
//! keys, so a code alone names nobody else's and a device alone names nothing.
//!
//! They take over when the objection window of the recovery ends without an objection, whatever the
//! set was changed to meanwhile: until then the old set stays in force. Two sets are never taken
//! over: one the org manages, and one that is contested, which only the identity authority
//! re-establishes.

use crate::error::IdentityError;
use crate::separation::DeviceStanding;
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{ControllerSet, DeviceCertificate, KeyMaterial, Signed, Statement};
use rtk_types::{DeviceId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// The recovery signer's word on which keys of the device it admits become the controllers.
pub const CONTROLLER_RECOVERY: StatementClass = StatementClass::new(
    "ratatoskr.identity.controller-recovery",
    KeyClass::RecoverySigner,
);

/// The controllers a recovery brings, as the recovery signer names them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerRecovery {
    /// The principal.
    pub principal: PrincipalId,
    /// The device the same signer admits, which made the keys.
    pub device: DeviceId,
    /// The keys and their thresholds. Its version means nothing: the set is numbered after the one
    /// it replaces when it takes effect.
    pub set: ControllerSet,
    /// When it was signed.
    pub at: Timestamp,
}

impl Statement for ControllerRecovery {
    fn statement_class(&self) -> StatementClass {
        CONTROLLER_RECOVERY
    }
}

/// [`ControllerRecovery`] with what the new device says of itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredControllers {
    /// Which keys take over, signed by the recovery signer that admitted the device.
    pub named: Signed<ControllerRecovery>,
    /// Where the device is, that it serves no agent, and that it holds each of those keys.
    pub standing: Signed<DeviceStanding>,
}

impl RecoveredControllers {
    /// Check everything but the recovery signer's signature against the device `certificate`
    /// admits: whoever knows that signer checks it with [`Self::named_by`].
    pub fn check(&self, certificate: &DeviceCertificate) -> Result<(), IdentityError> {
        let named = &self.named.statement;
        let standing = DeviceStanding::verify(
            &self.standing,
            certificate.principal,
            &certificate.device_key,
        )?;
        let keys = named.set.keys();
        let distinct = |(index, key): (usize, &KeyMaterial)| !keys[..index].contains(key);
        if named.principal != certificate.principal
            || named.device != certificate.device
            || standing.device != certificate.device
            || standing.serves_agents
            || !keys.iter().enumerate().all(distinct)
            || !keys.iter().all(|key| standing.holds(key))
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }

    /// Check that `signer`, the recovery signer that admitted the device, named the keys.
    pub fn named_by(&self, signer: &VerifyingKey) -> Result<(), IdentityError> {
        self.named
            .verify(signer)
            .map(|_| ())
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}
