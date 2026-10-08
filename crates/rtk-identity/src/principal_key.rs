//! Principal continuity keys (§4.5). A principal key is distinct from its device, recovery and
//! controller keys; it authorizes only continuity rotation, together with an existing device.
use ed25519_dalek::Signer;
use rtk_crypto::{KeyClass, Rng, Signature, StatementClass};
use rtk_proto::{Signed, Statement};
use rtk_types::{DeviceId, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{IdentityAuthorityKeyCertificate, IdentityError, KeyMaterial, OrgRoot, Principal};

pub(crate) const ROTATION_DOMAIN: &str = "ratatoskr.identity.principal-key.rotation";
pub const PRINCIPAL_KEY_CERTIFICATE: StatementClass = StatementClass::new(
    "ratatoskr.identity.principal-key.certificate",
    KeyClass::IdentityAuthority,
);
pub const PRINCIPAL_KEY_DEVICE_APPROVAL: StatementClass = StatementClass::new(
    "ratatoskr.identity.principal-key.device-approval",
    KeyClass::Device,
);

/// A separately held principal continuity key. The adopted key zeroizes on drop. This wrapper
/// has no Debug/Display/Serialize and exposes no general-purpose signing operation.
pub struct PrincipalSigningKey(ed25519_dalek::SigningKey);
impl PrincipalSigningKey {
    pub fn generate(rng: &mut dyn Rng) -> Self {
        let mut rng = rng;
        Self(ed25519_dalek::SigningKey::generate(&mut rng))
    }
    pub fn public_key(&self) -> PrincipalVerifyingKey {
        PrincipalVerifyingKey(self.0.verifying_key().to_bytes())
    }
    pub fn sign_rotation(
        &self,
        statement: &PrincipalKeyRotation,
    ) -> Result<Signature, IdentityError> {
        let bytes = rotation_bytes(statement)?;
        Ok(Signature::from_bytes(&self.0.sign(&bytes).to_bytes()))
    }
}

/// Public half of the principal's continuity-only key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalVerifyingKey([u8; 32]);
impl PrincipalVerifyingKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, IdentityError> {
        ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self(bytes))
    }
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Authority-certified principal attribute. Kept alongside the canonical principal credential
/// so adding continuity keys does not change the existing credential's signed wire encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalKeyCertificate {
    pub principal: PrincipalId,
    pub org: OrgId,
    pub key: PrincipalVerifyingKey,
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
}
impl Statement for PrincipalKeyCertificate {
    fn statement_class(&self) -> StatementClass {
        PRINCIPAL_KEY_CERTIFICATE
    }
}

/// Both signers endorse the same principal, predecessor, successor, generation and device.
/// `at` is assigned by the authenticated KT driver when applying it, never by a signer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalKeyRotation {
    pub principal: PrincipalId,
    pub old_key: PrincipalVerifyingKey,
    pub new_key: PrincipalVerifyingKey,
    pub generation: u64,
    pub approving_device: DeviceId,
}
impl Statement for PrincipalKeyRotation {
    fn statement_class(&self) -> StatementClass {
        PRINCIPAL_KEY_DEVICE_APPROVAL
    }
}

fn rotation_bytes(statement: &PrincipalKeyRotation) -> Result<Vec<u8>, IdentityError> {
    // Same domain-tag + canonical payload framing as rtk_crypto::signed_bytes. This dedicated
    // key type cannot sign device/controller statements and needs no new tier-0 key-class API.
    rtk_codec::to_vec(&(ROTATION_DOMAIN, statement))
        .map_err(|_| IdentityError::Invalid("principal rotation"))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPrincipalKeyRotation {
    pub statement: PrincipalKeyRotation,
    pub principal_signature: Signature,
    pub device_signature: Signature,
}

/// Endpoint-owned monotone chain. Persist its certificate and applied signed rotations in KT;
/// reconstruct by replay against authenticated device-set state, never from a broker snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalKeyState {
    certificate: PrincipalKeyCertificate,
    key: PrincipalVerifyingKey,
    generation: u64,
    at: Timestamp,
    used: Vec<PrincipalVerifyingKey>,
}
impl PrincipalKeyState {
    pub fn from_certificate(
        certificate: &Signed<PrincipalKeyCertificate>,
        principal: &Principal,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        now: Timestamp,
    ) -> Result<Self, IdentityError> {
        authority.verify(root, now)?;
        let certificate = certificate
            .verify(&authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if certificate.principal != principal.id()
            || certificate.org != principal.org()
            || certificate.org != root.org()
            || certificate.issued_at > now
            || certificate.expiry <= now
            || certificate.expiry > principal.credential().expiry
            || certificate.expiry <= certificate.issued_at
        {
            return Err(IdentityError::NotAdmitted);
        }
        let bytes = certificate.key.0;
        if principal
            .devices()
            .active_device_keys()
            .any(|key| key.to_bytes() == bytes)
            || principal
                .devices()
                .recovery_key()
                .is_some_and(|key| key.to_bytes() == bytes)
            || principal
                .credential()
                .controller_set
                .as_ref()
                .is_some_and(|set| {
                    set.keys().iter().any(
                        |key| matches!(key, KeyMaterial::Ed25519(key) if key.to_bytes() == bytes),
                    )
                })
        {
            return Err(IdentityError::PolicyDenied);
        }
        PrincipalVerifyingKey::from_bytes(bytes)?;
        Ok(Self {
            certificate: certificate.clone(),
            key: certificate.key,
            generation: 0,
            at: certificate.issued_at,
            used: vec![certificate.key],
        })
    }
    pub fn key(&self) -> PrincipalVerifyingKey {
        self.key
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn principal(&self) -> PrincipalId {
        self.certificate.principal
    }

    pub fn apply_rotation(
        &mut self,
        signed: &SignedPrincipalKeyRotation,
        principal: &Principal,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        let rotation = &signed.statement;
        let devices = principal.devices();
        if rotation.principal != self.principal()
            || devices.principal() != self.principal()
            || rotation.old_key != self.key
            || Some(rotation.generation) != self.generation.checked_add(1)
            || self.used.contains(&rotation.new_key)
            || at <= self.at
            || at > now
            || now >= self.certificate.expiry
            || now >= principal.credential().expiry
            || principal.org() != self.certificate.org
        {
            return Err(IdentityError::DeviceSetConflict);
        }
        let device = devices
            .device(rotation.approving_device)
            .filter(|device| device.is_active())
            .ok_or(IdentityError::NotAdmitted)?;
        let new_key = PrincipalVerifyingKey::from_bytes(rotation.new_key.0)?;
        if devices.active_device_keys().any(|key| key.to_bytes() == new_key.0) || devices.recovery_key().is_some_and(|key| key.to_bytes() == new_key.0)
            || principal.credential().controller_set.as_ref().is_some_and(|set| set.keys().iter().any(|key| matches!(key, KeyMaterial::Ed25519(key) if key.to_bytes() == new_key.0))) {
            return Err(IdentityError::PolicyDenied);
        }
        let key = ed25519_dalek::VerifyingKey::from_bytes(&self.key.0)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        key.verify_strict(
            &rotation_bytes(rotation)?,
            &ed25519_dalek::Signature::from_bytes(&signed.principal_signature.to_bytes()),
        )
        .map_err(|_| IdentityError::SignatureInvalid)?;
        device
            .current_key()
            .verify(
                PRINCIPAL_KEY_DEVICE_APPROVAL,
                rotation,
                &signed.device_signature,
            )
            .map_err(|_| IdentityError::SignatureInvalid)?;
        self.key = new_key;
        self.generation = rotation.generation;
        self.at = at;
        self.used.push(new_key);
        Ok(())
    }
}
