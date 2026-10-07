//! Key rotation, revocation scope, BYOK role matrix and continuity decisions.

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::KeyMaterial;
use rtk_types::{DeviceId, DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// Device-key continuity statement.  It proves the old holder signed the new key; it is not an
/// authorization shortcut for admission.
pub const DEVICE_KEY_ROTATION: StatementClass =
    StatementClass::new("ratatoskr.identity.device-key-rotation", KeyClass::Device);

/// Principal-key continuity statement.
pub const PRINCIPAL_KEY_ROTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.principal-key-rotation",
    KeyClass::IdentityAuthority,
);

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

/// A principal-key rotation requires both the old principal key and one existing device.  The
/// signatures are verified by their owning service; this type carries the two authenticated facts
/// so the decision cannot accidentally accept only one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalKeyRotation {
    /// Principal.
    pub principal: PrincipalId,
    /// Old principal key.
    pub old_key: VerifyingKey,
    /// New principal key.
    pub new_key: VerifyingKey,
    /// Existing approving device.
    pub approving_device: DeviceId,
    /// Old principal signature was verified.
    pub old_key_verified: bool,
    /// Existing device signature was verified.
    pub device_verified: bool,
    /// Rotation time.
    pub rotated_at: Timestamp,
}

impl PrincipalKeyRotation {
    /// Validates both continuity signatures.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.old_key_verified && self.device_verified {
            Ok(())
        } else {
            Err(IdentityError::PolicyDenied)
        }
    }
}

/// Custodian-key rotation authorization.  Slice counters move with the envelope; this decision
/// only gates the certifying device signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodianKeyRotation {
    /// Certifying device.
    pub device: DeviceId,
    /// Old custodian key.
    pub old_key: rtk_crypto::X25519Public,
    /// New custodian key.
    pub new_key: rtk_crypto::X25519Public,
    /// Device signature was verified.
    pub device_signature_verified: bool,
    /// Partitioned spent counters preserved across reseal.
    pub spent_counters: Vec<u64>,
}

impl CustodianKeyRotation {
    /// Validates the local rotation and returns preserved slice counters.
    pub fn apply(&self) -> Result<Vec<u64>, IdentityError> {
        if !self.device_signature_verified {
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
        MaterialKind::Passkey => {
            matches!(
                role,
                KeyRole::Controller | KeyRole::Wrap | KeyRole::IdentityAttestation
            )
        }
        MaterialKind::Fido2 => matches!(
            role,
            KeyRole::Controller
                | KeyRole::RecoverySigner
                | KeyRole::Wrap
                | KeyRole::IdentityAttestation
        ),
        MaterialKind::OpenPgp => matches!(
            role,
            KeyRole::Controller | KeyRole::RecoverySigner | KeyRole::IdentityAttestation
        ),
        MaterialKind::Ssh => matches!(role, KeyRole::Controller | KeyRole::IdentityAttestation),
        MaterialKind::HardwareModule => matches!(
            role,
            KeyRole::Controller
                | KeyRole::RecoverySigner
                | KeyRole::OrgRoot
                | KeyRole::Wrap
                | KeyRole::Custodian
        ),
        MaterialKind::Passphrase => matches!(role, KeyRole::Wrap),
        MaterialKind::OpaqueRecord => false,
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

/// External-key binding evidence that must be present for exact OpenPGP subkeys.
pub fn verify_openpgp_binding_evidence(
    fingerprint: &[u8],
    primary: &[u8],
    primary_binding: bool,
    back_signature: bool,
) -> Result<(), IdentityError> {
    if fingerprint.is_empty()
        || primary.is_empty()
        || fingerprint == primary
        || !primary_binding
        || !back_signature
    {
        return Err(IdentityError::PolicyDenied);
    }
    Ok(())
}

/// A revocation target and optional suspect range.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationTarget {
    /// Device.
    Device(DeviceId),
    /// Principal.
    Principal(PrincipalId),
    /// External controller/recovery binding.
    ExternalBinding {
        principal: PrincipalId,
        key: KeyMaterial,
    },
}

/// Journal-first revocation record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationRecord {
    /// Stable revocation identifier.
    pub id: [u8; 16],
    /// Target.
    pub target: RevocationTarget,
    /// KT/journal sequence time.
    pub sequenced_at: Timestamp,
    /// Optional OpenPGP/Ratatoskr suspect range start.
    pub compromised_since: Option<Timestamp>,
    /// Journal append completed before apply/acknowledgment.
    pub journal_committed: bool,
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
}

/// Journal-first means no effect is acknowledged until the authority journal has committed.
pub fn revocation_effects(record: &RevocationRecord) -> Result<RevocationEffects, IdentityError> {
    if !record.journal_committed {
        return Err(IdentityError::PolicyDenied);
    }
    Ok(RevocationEffects {
        end_sessions: true,
        invalidate_tokens: true,
        fence_claims: true,
        remove_from_spaces: true,
        revoke_custodian: matches!(record.target, RevocationTarget::Device(_)),
    })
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

/// Scope of an identity re-issuance: a new principal and permanently retired old handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReissuedIdentity {
    /// New principal ID.
    pub new_principal: PrincipalId,
    /// Old principal ID.
    pub old_principal: PrincipalId,
    /// Exact member-visible marking.
    pub marking: &'static str,
    /// Existing direct spaces are closed; re-admission must be explicit.
    pub direct_spaces_closed: bool,
}

impl ReissuedIdentity {
    /// Constructs the no-continuity result after org re-identification.
    pub fn new(old_principal: PrincipalId, new_principal: PrincipalId) -> Self {
        Self {
            new_principal,
            old_principal,
            marking: "reissued — no continuity",
            direct_spaces_closed: true,
        }
    }
}

/// Checks a capability token lifetime against the sensitivity bound.
pub fn check_token_lifetime(
    issued_at: Timestamp,
    expiry: Timestamp,
    effect_sensitive: bool,
) -> Result<(), IdentityError> {
    let bound = if effect_sensitive {
        DurationMs::from_hours(1)
    } else {
        DurationMs::from_hours(24)
    };
    if expiry <= issued_at || expiry.saturating_since(issued_at) > bound {
        return Err(IdentityError::BoundViolated(if effect_sensitive {
            rtk_types::Param::CapabilityTokenLifetimeSensitive
        } else {
            rtk_types::Param::CapabilityTokenLifetime
        }));
    }
    Ok(())
}
