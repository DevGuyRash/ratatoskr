//! Key rotation, revocation scope, BYOK role matrix and continuity decisions.

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
pub use rtk_proto::RevocationTarget;
use rtk_proto::{CustodianKeyCertificate, DeviceCertificate, RevocationId, Signed};
use rtk_types::{DeviceId, Seq, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// Device-key continuity statement.  It proves the old holder signed the new key; it is not an
/// authorization shortcut for admission.
pub const DEVICE_KEY_ROTATION: StatementClass =
    StatementClass::new("ratatoskr.identity.device-key-rotation", KeyClass::Device);

/// A low-key device-key rotation record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRotation {
    /// Device identifier.
    pub device: DeviceId,
    /// Old public key.
    pub old_key: VerifyingKey,
    /// New public key.
    pub new_key: VerifyingKey,
    /// Rotation time.
    pub rotated_at: Timestamp,
    /// Old-key continuity signature.
    pub old_signature: Signature,
}

impl rtk_proto::Statement for DeviceKeyRotation {
    fn statement_class(&self) -> StatementClass {
        DEVICE_KEY_ROTATION
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DeviceRotationBody {
    device: DeviceId,
    old_key: VerifyingKey,
    new_key: VerifyingKey,
    rotated_at: Timestamp,
}

impl DeviceKeyRotation {
    /// Signs a new device key with the old device key.
    pub fn sign(
        device: DeviceId,
        old: &SigningKey,
        new_key: VerifyingKey,
        rotated_at: Timestamp,
    ) -> Result<Self, IdentityError> {
        if old.class() != KeyClass::Device {
            return Err(IdentityError::PolicyDenied);
        }
        let body = DeviceRotationBody {
            device,
            old_key: old.verifying_key(),
            new_key,
            rotated_at,
        };
        let old_signature = old
            .sign(DEVICE_KEY_ROTATION, &body)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self {
            device,
            old_key: body.old_key,
            new_key,
            rotated_at,
            old_signature,
        })
    }

    /// Verifies continuity.
    pub fn verify(&self) -> Result<(), IdentityError> {
        let body = DeviceRotationBody {
            device: self.device,
            old_key: self.old_key,
            new_key: self.new_key,
            rotated_at: self.rotated_at,
        };
        self.old_key
            .verify(DEVICE_KEY_ROTATION, &body, &self.old_signature)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// What members see of a device-key rotation (§4.5): a low-key event, never a silent one. The
/// old key's signature proves the same holder, not that the rotation is legitimate.
pub fn rotation_text(principal_name: &str, rotation: &DeviceKeyRotation) -> String {
    format!(
        "{principal_name} rotated the key of device {}; its previous key signed the new one.",
        rotation.device
    )
}

/// Custodian-key rotation authorization. Slice counters move with the envelope. Both certificates
/// are verified under the device certificate before counters are released to the custodian.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodianKeyRotation {
    /// Old signed custodian certificate.
    pub old: Signed<CustodianKeyCertificate>,
    /// New signed custodian certificate.
    pub new: Signed<CustodianKeyCertificate>,
    /// Signed device certificate that certifies both records.
    pub device_certificate: Signed<DeviceCertificate>,
    /// Partitioned spent counters preserved across reseal.
    pub spent_counters: Vec<u64>,
}

impl CustodianKeyRotation {
    /// Validates the local rotation and returns preserved slice counters.
    pub fn apply(&self, device_set: &crate::core::DeviceSet) -> Result<Vec<u64>, IdentityError> {
        let device_id = self.device_certificate.statement.device;
        let current_key = device_set
            .device(device_id)
            .ok_or(IdentityError::NotAdmitted)?
            .current_key();
        let device_certificate =
            device_set.verify_current_device(&self.device_certificate, &current_key)?;
        let old_key = device_set
            .device_key_at(device_id, self.old.statement.issued_at.into())
            .ok_or(IdentityError::NotAdmitted)?;
        let old = crate::core::verify_custodian_key_certificate_with_key(
            &self.old,
            device_certificate.device,
            &old_key,
        )?;
        let new = crate::core::verify_custodian_key_certificate_with_key(
            &self.new,
            device_certificate.device,
            &current_key,
        )?;
        if old.device != new.device || old.custodian_key == new.custodian_key {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(self.spent_counters.clone())
    }
}

/// Key roles in the §4.11 material matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyRole {
    /// Device/MLS/session signing key.
    Device,
    /// Controller statement signer.
    Controller,
    /// Recovery signer.
    RecoverySigner,
    /// Two-way identity attestation.
    IdentityAttestation,
    /// Local wrap/backup/custodian wrapping.
    Wrap,
    /// Org root or release signer.
    OrgRoot,
    /// Custodian key.
    Custodian,
    /// OPAQUE-backed bridge/gateway web-session sign-in.
    WebSessionSignIn,
    /// OPAQUE-backed encrypted-backup retrieval.
    BackupRetrieval,
    /// Broker login; deliberately refused for every material.
    BrokerLogin,
}

/// Material classes accepted by the role matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MaterialKind {
    /// Platform keystore/TPM/Secure Enclave.
    PlatformKeystore,
    /// WebAuthn passkey.
    Passkey,
    /// FIDO2 roaming key.
    Fido2,
    /// OpenPGP key.
    OpenPgp,
    /// SSH key.
    Ssh,
    /// Smartcard/PKCS#11/HSM/KMS.
    HardwareModule,
    /// Passphrase.
    Passphrase,
    /// Server-held OPAQUE verifier.
    OpaqueRecord,
    /// Recovery code.
    RecoveryCode,
}

/// The explicit allowed/refused BYOK role matrix.
pub fn role_allowed(material: MaterialKind, role: KeyRole) -> bool {
    match material {
        MaterialKind::PlatformKeystore => {
            matches!(role, KeyRole::Device | KeyRole::Custodian | KeyRole::Wrap)
        }
        MaterialKind::Passkey => matches!(role, KeyRole::Controller | KeyRole::Wrap),
        MaterialKind::Fido2 => matches!(
            role,
            KeyRole::Controller | KeyRole::RecoverySigner | KeyRole::Wrap
        ),
        MaterialKind::OpenPgp => matches!(
            role,
            KeyRole::Controller | KeyRole::RecoverySigner | KeyRole::IdentityAttestation
        ),
        MaterialKind::Ssh => matches!(role, KeyRole::Controller | KeyRole::IdentityAttestation),
        MaterialKind::HardwareModule => matches!(
            role,
            KeyRole::Controller | KeyRole::RecoverySigner | KeyRole::OrgRoot | KeyRole::Custodian
        ),
        MaterialKind::Passphrase => matches!(role, KeyRole::Wrap),
        MaterialKind::OpaqueRecord => {
            matches!(role, KeyRole::WebSessionSignIn | KeyRole::BackupRetrieval)
        }
        MaterialKind::RecoveryCode => matches!(role, KeyRole::RecoverySigner),
    }
}

/// Refuses a role before any material is imported or used.
pub fn require_role(material: MaterialKind, role: KeyRole) -> Result<(), IdentityError> {
    if role_allowed(material, role) {
        Ok(())
    } else {
        Err(IdentityError::PolicyDenied)
    }
}

/// Verifies an OpenPGP binding statement with the adopted certificate verifier. The verifier checks
/// the named signing key, primary-key binding and subkey back-signature; no caller booleans are
/// accepted as evidence.
pub fn verify_openpgp_binding_evidence(
    cert: &crate::OpenPgpCert,
    fingerprint: &[u8],
    class: StatementClass,
    value: &impl Serialize,
    armored_signature: &str,
) -> Result<(), IdentityError> {
    #[cfg(not(feature = "openpgp"))]
    {
        let _ = (cert, fingerprint, class, value, armored_signature);
        Err(IdentityError::ExternalKeyUnavailable)
    }
    #[cfg(feature = "openpgp")]
    {
        if fingerprint.is_empty()
            || (fingerprint != cert.fingerprint().as_slice()
                && !cert
                    .subkey_fingerprints()
                    .iter()
                    .any(|subkey| subkey.as_slice() == fingerprint))
        {
            return Err(IdentityError::PolicyDenied);
        }
        rtk_crypto::verify_openpgp_detached(cert, fingerprint, class, value, armored_signature)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(())
    }
}

/// Journal-first revocation record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    /// Stable revocation identifier.
    pub id: RevocationId,
    /// Canonical authority target.
    pub target: RevocationTarget,
    /// KT/journal sequence time.
    pub sequenced_at: Timestamp,
    /// Optional OpenPGP/Ratatoskr suspect range start.
    pub compromised_since: Option<Timestamp>,
    /// Durable journal position/receipt. `None` means the authority event was not committed.
    pub journal_position: Option<Seq>,
}

/// Scope of effects a revocation must fan out to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RevocationEffects {
    /// End live sessions.
    pub end_sessions: bool,
    /// Invalidate delegated credentials and descendants.
    pub invalidate_tokens: bool,
    /// Fence claims.
    pub fence_claims: bool,
    /// Commit MLS Removes.
    pub remove_from_spaces: bool,
    /// Revoke custodian key.
    pub revoke_custodian: bool,
    /// End links owned by the revoked target.
    pub end_links: bool,
    /// Remove webhook, bridge and notify registrations owned by the target.
    pub remove_registrations: bool,
    /// Fence secret-use policies owned by the target.
    pub fence_secret_policies: bool,
}

/// Journal-first means no effect is acknowledged until the authority journal has committed.
pub fn revocation_effects(record: &RevocationRecord) -> Result<RevocationEffects, IdentityError> {
    if record.journal_position.is_none() {
        return Err(IdentityError::PolicyDenied);
    }
    match &record.target {
        RevocationTarget::Device { .. } => Ok(RevocationEffects {
            end_sessions: true,
            invalidate_tokens: true,
            fence_claims: true,
            remove_from_spaces: true,
            revoke_custodian: true,
            end_links: true,
            remove_registrations: true,
            fence_secret_policies: true,
        }),
        RevocationTarget::Principal(_) => Ok(RevocationEffects {
            end_sessions: true,
            invalidate_tokens: true,
            fence_claims: true,
            remove_from_spaces: true,
            revoke_custodian: true,
            end_links: true,
            remove_registrations: true,
            fence_secret_policies: true,
        }),
        RevocationTarget::ExternalBinding { .. } => Ok(RevocationEffects {
            end_sessions: false,
            invalidate_tokens: false,
            fence_claims: false,
            remove_from_spaces: false,
            revoke_custodian: false,
            end_links: false,
            remove_registrations: false,
            fence_secret_policies: false,
        }),
        RevocationTarget::Secret { .. } | RevocationTarget::SecretThrough { .. } => {
            Ok(RevocationEffects {
                end_sessions: false,
                invalidate_tokens: false,
                fence_claims: false,
                remove_from_spaces: false,
                revoke_custodian: false,
                end_links: false,
                remove_registrations: false,
                fence_secret_policies: false,
            })
        }
    }
}

/// Statement status for a key revoked with `compromised-since`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatementStatus {
    /// Accepted.
    Valid,
    /// Sequenced after the suspect range and therefore narrowed/reverted.
    Suspect,
    /// Sequenced after explicit revocation/expiry.
    Rejected,
}

/// Classifies an external statement at sequencing time; signer timestamps do not override the
/// KT/journal order.
pub fn classify_statement(
    statement_sequenced_at: Timestamp,
    binding_expiry: Timestamp,
    revoked_at: Option<Timestamp>,
    compromised_since: Option<Timestamp>,
) -> StatementStatus {
    if revoked_at.is_some_and(|revoked| statement_sequenced_at >= revoked)
        || statement_sequenced_at >= binding_expiry
    {
        return StatementStatus::Rejected;
    }
    if compromised_since.is_some_and(|since| statement_sequenced_at >= since) {
        StatementStatus::Suspect
    } else {
        StatementStatus::Valid
    }
}
