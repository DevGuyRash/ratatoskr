//! Recovery signers beside the recovery code (PRD §4.6, §4.11): an OpenPGP key or card, or an
//! Ed25519 key in an HSM or a cloud KMS, bound to the principal as [`BindingRole::RecoverySigner`].
//!
//! Such a key signs outside Ratatoskr, so it cannot sign a device certificate as the recovery
//! signer of the device-set chain does. It signs one thing: which Ed25519 key succeeds that
//! signer. The person's recovery client makes that key, uses it once for the new device, and
//! hands the person the code that replaces it, exactly as when a code is used.
//!
//! Every change here is an entry of the device-set chain and proves itself against that chain. A
//! binding is authorized by a device of the principal and its recovery signer, and accepted by the
//! key itself; the same two revoke it. A FIDO2 key wraps the recovery code instead (§4.11): the
//! chain never learns of it.

use rtk_crypto::{KeyClass, Signature, StatementClass, VerifyingKey};
use rtk_proto::{
    BindingRole, ControllerSignature, ControllerStatement, ControllerStatementBody, KeyMaterial,
    RoleBinding,
};
use rtk_types::{PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;
use crate::handles::{DEVICE_ROLE_BINDING_AUTHORIZATION, RECOVERY_ROLE_BINDING_AUTHORIZATION};

/// The bound key's acceptance of its role: the third signature over the authorization.
pub const RECOVERY_KEY_ACCEPTANCE: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-key-acceptance",
    KeyClass::RecoverySigner,
);
/// A device's half of a revocation.
pub const RECOVERY_KEY_REVOCATION_DEVICE: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-key-revocation.device",
    KeyClass::Device,
);
/// The recovery signer's half of a revocation.
pub const RECOVERY_KEY_REVOCATION_RECOVERY: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-key-revocation.recovery",
    KeyClass::RecoverySigner,
);
/// A bound key's word for the recovery signer that comes next.
pub const RECOVERY_SUCCESSION: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-succession",
    KeyClass::RecoverySigner,
);

/// The most recovery keys a principal has at once.
pub const MAX_RECOVERY_KEYS: usize = 8;

/// A key bound as a recovery signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyBinding {
    /// The role binding all three sign.
    pub authorization: ControllerStatement,
    /// By an active device, under [`DEVICE_ROLE_BINDING_AUTHORIZATION`].
    pub device_signature: Signature,
    /// By the present recovery signer, under [`RECOVERY_ROLE_BINDING_AUTHORIZATION`].
    pub recovery_signature: Signature,
    /// By the key itself, under [`RECOVERY_KEY_ACCEPTANCE`].
    pub acceptance: ControllerSignature,
    /// The armored certificate of an OpenPGP key.
    #[serde(default)]
    pub openpgp_certificate: Option<String>,
}

/// The end of a key's role as a recovery signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyRevocation {
    /// The principal.
    pub principal: PrincipalId,
    /// The key.
    pub key: KeyMaterial,
    /// When it was signed.
    pub revoked_at: Timestamp,
}

/// Which key succeeds the principal's recovery signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySuccession {
    /// The principal.
    pub principal: PrincipalId,
    /// The bound key that signs this.
    pub key: KeyMaterial,
    /// The next recovery signer.
    pub new_key: VerifyingKey,
    /// When it was signed.
    pub signed_at: Timestamp,
}

/// A change to who can recover a principal beside its recovery code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum RecoveryKeyChange {
    /// A key was bound.
    Bound(RecoveryKeyBinding),
    /// A bound key was revoked.
    Revoked {
        /// The revocation both sign.
        revocation: RecoveryKeyRevocation,
        /// By an active device, under [`RECOVERY_KEY_REVOCATION_DEVICE`].
        device_signature: Signature,
        /// By the present recovery signer, under [`RECOVERY_KEY_REVOCATION_RECOVERY`].
        recovery_signature: Signature,
    },
    /// A bound key named the next recovery signer.
    Succeeded {
        /// The succession.
        succession: RecoverySuccession,
        /// By the bound key, under [`RECOVERY_SUCCESSION`].
        signature: ControllerSignature,
    },
}

impl RecoveryKeyChange {
    /// The principal it is about.
    pub fn principal(&self) -> PrincipalId {
        match self {
            Self::Bound(binding) => binding.authorization.principal,
            Self::Revoked { revocation, .. } => revocation.principal,
            Self::Succeeded { succession, .. } => succession.principal,
        }
    }

    /// When its signers dated it.
    pub fn at(&self) -> Timestamp {
        match self {
            Self::Bound(binding) => binding.authorization.signed_at,
            Self::Revoked { revocation, .. } => revocation.revoked_at,
            Self::Succeeded { succession, .. } => succession.signed_at,
        }
    }
}

impl RecoveryKeyBinding {
    /// What is bound.
    pub fn binding(&self) -> Result<&RoleBinding, IdentityError> {
        match &self.authorization.body {
            ControllerStatementBody::RoleBinding(binding)
                if binding.role == BindingRole::RecoverySigner =>
            {
                Ok(binding)
            }
            _ => Err(IdentityError::PolicyDenied),
        }
    }

    /// Verify everything but its place in the chain: that `devices` and `recovery` authorized it,
    /// that the key accepts it and may hold the role, and for no longer than it lasts.
    pub(crate) fn verify(
        &self,
        mut devices: impl Iterator<Item = VerifyingKey>,
        recovery: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let binding = self.binding()?;
        if !devices.any(|key| {
            key.verify(
                DEVICE_ROLE_BINDING_AUTHORIZATION,
                &self.authorization,
                &self.device_signature,
            )
            .is_ok()
        }) || recovery
            .verify(
                RECOVERY_ROLE_BINDING_AUTHORIZATION,
                &self.authorization,
                &self.recovery_signature,
            )
            .is_err()
        {
            return Err(IdentityError::SignatureInvalid);
        }
        self.signed(
            RECOVERY_KEY_ACCEPTANCE,
            &self.authorization,
            &self.acceptance,
        )?;
        crate::org::check_external_binding_lifetime(
            binding.validity_start,
            binding.expiry,
            self.key_expiry(&binding.key)?,
        )
    }

    /// The OpenPGP key's own expiry.
    fn key_expiry(&self, key: &KeyMaterial) -> Result<Option<Timestamp>, IdentityError> {
        let KeyMaterial::OpenPgp { fingerprint, .. } = key else {
            return Ok(None);
        };
        let certificate = self.certificate()?;
        crate::handles::verified_external_expiry(
            key,
            Some((&certificate, fingerprint.as_slice())),
            None,
        )
    }

    fn certificate(&self) -> Result<crate::OpenPgpCert, IdentityError> {
        let armored = self
            .openpgp_certificate
            .as_deref()
            .ok_or(IdentityError::PolicyInputStale)?;
        crate::OpenPgpCert::from_armored(armored).map_err(|_| IdentityError::SignatureInvalid)
    }

    /// Verify the bound key's `signature` over `value`. A key of any other kind holds no such
    /// role (§4.11): an SSH key none, a passkey or FIDO2 key only by wrapping the code.
    fn signed<T: Serialize>(
        &self,
        class: StatementClass,
        value: &T,
        signature: &ControllerSignature,
    ) -> Result<(), IdentityError> {
        match (&self.binding()?.key, signature) {
            (KeyMaterial::ExternalEd25519(key), ControllerSignature::Ed25519(signature)) => key
                .verify(class, value, signature)
                .map_err(|_| IdentityError::SignatureInvalid),
            #[cfg(feature = "openpgp")]
            (
                KeyMaterial::OpenPgp {
                    fingerprint,
                    primary,
                },
                ControllerSignature::OpenPgp(armored),
            ) => {
                let certificate = self.certificate()?;
                if certificate.fingerprint() != *primary {
                    return Err(IdentityError::PolicyDenied);
                }
                let armored =
                    std::str::from_utf8(armored).map_err(|_| IdentityError::SignatureInvalid)?;
                rtk_crypto::verify_openpgp_detached(
                    &certificate,
                    fingerprint,
                    class,
                    value,
                    armored,
                )
                .map_err(|_| IdentityError::SignatureInvalid)
            }
            #[cfg(not(feature = "openpgp"))]
            (KeyMaterial::OpenPgp { .. }, _) => Err(IdentityError::OpenPgpUnavailable),
            _ => Err(IdentityError::PolicyDenied),
        }
    }

    /// Verify that this key, while it is bound, names the next recovery signer.
    pub(crate) fn succeeds(
        &self,
        succession: &RecoverySuccession,
        signature: &ControllerSignature,
    ) -> Result<(), IdentityError> {
        let binding = self.binding()?;
        if succession.signed_at < binding.validity_start || succession.signed_at >= binding.expiry {
            return Err(IdentityError::NotAdmitted);
        }
        self.signed(RECOVERY_SUCCESSION, succession, signature)
    }
}
