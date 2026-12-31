//! FIDO2-as-sole-recovery-method acknowledgment (§4.11, T-BYO-5).
use crate::{DeviceSet, IdentityError};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, ControllerKeyId,
    Proposal, Signed, rendered_digest,
};
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UnrecoverableAsset {
    Identity,
    EncryptedBackup,
}

/// The enrollment's exact credential and loss scope, displayed by the trusted client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FidoRecoveryEnrollment {
    pub principal: PrincipalId,
    pub credential: ControllerKeyId,
    pub unrecoverable: BTreeSet<UnrecoverableAsset>,
}
impl FidoRecoveryEnrollment {
    pub fn rendered(&self) -> String {
        let assets = self
            .unrecoverable
            .iter()
            .map(|asset| match asset {
                UnrecoverableAsset::Identity => "identity",
                UnrecoverableAsset::EncryptedBackup => "encrypted backup",
            })
            .collect::<Vec<_>>()
            .join(", ");
        let fingerprint = self
            .credential
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!(
            "Recovery key {}. If this is your only recovery method and you lose it, these become unrecoverable: {assets}.",
            fingerprint
        )
    }
}

/// Endpoint-owned inventory of successfully enrolled recovery methods, read from local
/// authenticated enrollment state. Never populate it from the requested enrollment or broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryMethodInventory {
    pub principal: PrincipalId,
    pub methods: BTreeSet<ControllerKeyId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FidoRecoveryDecision {
    SecondMethodAvailable,
    SoleMethodAcknowledged,
}

/// A second method must actually be present in local state. Otherwise only a signed ceremony
/// acknowledging this credential and exact loss scope permits enrolling it as the sole method.
pub fn validate_fido_recovery_enrollment(
    enrollment: &FidoRecoveryEnrollment,
    inventory: &RecoveryMethodInventory,
    proposal: &Proposal,
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    devices: &DeviceSet,
    now: Timestamp,
) -> Result<FidoRecoveryDecision, IdentityError> {
    if enrollment.principal != inventory.principal
        || devices.principal() != enrollment.principal
        || enrollment.unrecoverable.is_empty()
    {
        return Err(IdentityError::PolicyDenied);
    }
    if inventory
        .methods
        .iter()
        .any(|key| *key != enrollment.credential)
    {
        return Ok(FidoRecoveryDecision::SecondMethodAvailable);
    }
    let signed = confirmation.ok_or(IdentityError::CeremonyRequired {
        proposal: proposal.id,
    })?;
    let confirmed = &signed.statement;
    let device = devices
        .device(confirmed.device)
        .filter(|device| device.is_active())
        .ok_or(IdentityError::NotAdmitted)?;
    signed
        .verify(&device.current_key())
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if proposal.principal != enrollment.principal
        || proposal.class != CeremonyClass::ExternalKeyBinding
        || proposal.decision
            != rtk_codec::to_vec(enrollment)
                .map_err(|_| IdentityError::Invalid("FIDO recovery enrollment"))?
        || confirmed.proposal != proposal.id
        || confirmed.class != proposal.class
        || confirmed.decision != CeremonyDecision::Confirm
        || confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at.is_ahead_of(now)
        || now >= proposal.expiry
        || confirmed.rendered
            != rendered_digest(proposal, &enrollment.rendered())
                .map_err(|_| IdentityError::Invalid("recovery rendering"))?
    {
        return Err(IdentityError::PolicyDenied);
    }
    if !matches!(
        confirmed.channel,
        CeremonyChannel::SeparateDevice | CeremonyChannel::HardwareAuthenticator
    ) {
        return Err(IdentityError::SeparationRequired);
    }
    Ok(FidoRecoveryDecision::SoleMethodAcknowledged)
}
