//! Principal, device and authenticated device-set decisions.

use std::collections::BTreeMap;

use rtk_crypto::{KeyClass, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{
    Admitter, CustodianKeyCertificate, DeviceCertificate, PrincipalCredential, PrincipalKind,
    Signed, Statement,
};
use rtk_types::{DeviceId, Generation, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// The identity protocol's domain-separated removal statement.  Additions use the
/// `DeviceCertificate` classes already defined by `rtk-proto`.
pub const DEVICE_SET_REMOVAL: StatementClass =
    StatementClass::new("ratatoskr.identity.device-set-removal", KeyClass::Device);

/// A removal from a device set.  Device sets remain append-only: the record is retained with an
/// inactive flag rather than deleting the historical entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSetRemoval {
    /// Principal whose set is changed.
    pub principal: PrincipalId,
    /// Device being removed.
    pub device: DeviceId,
    /// Sequenced time of the removal.
    pub removed_at: Timestamp,
}

impl Statement for DeviceSetRemoval {
    fn statement_class(&self) -> StatementClass {
        DEVICE_SET_REMOVAL
    }
}

/// A currently known device and its monotonic endpoint generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    certificate: DeviceCertificate,
    generation: Generation,
    active: bool,
}

impl Device {
    /// Creates an active device record.  The certificate itself must be verified before this
    /// constructor is used; [`DeviceSet::from_initial`] performs that check.
    pub fn new(certificate: DeviceCertificate) -> Self {
        Self {
            certificate,
            generation: Generation(0),
            active: true,
        }
    }

    /// The device certificate.
    pub fn certificate(&self) -> &DeviceCertificate {
        &self.certificate
    }

    /// The endpoint's registered monotonic generation.
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// Whether the device is currently admitted.
    pub fn is_active(&self) -> bool {
        self.active
    }
}

/// One append-only entry in the authenticated device-set chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSetEntry {
    /// The signed device certificate or removal operation.
    pub certificate: Option<Signed<DeviceCertificate>>,
    /// A signed removal, if this entry is a removal.
    pub removal: Option<Signed<DeviceSetRemoval>>,
    /// The device that authorized the entry, when known from the certificate.
    pub admitted_by: Admitter,
    /// Sequence position in the local append-only view.
    pub position: u64,
}

/// The authenticated, append-only device set for one principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSet {
    principal: PrincipalId,
    entries: Vec<DeviceSetEntry>,
    devices: BTreeMap<DeviceId, Device>,
    recovery_key: Option<VerifyingKey>,
    allow_org_enrollment: bool,
}

impl DeviceSet {
    /// Starts a set from the first device certificate.  The initial certificate is still
    /// verified under its declared admitting key; for a human, callers must provide a device or
    /// recovery signer, while an org-managed agent may use the identity-authority key.
    pub fn from_initial(
        signed: Signed<DeviceCertificate>,
        signer: &VerifyingKey,
        recovery_key: Option<VerifyingKey>,
    ) -> Result<Self, IdentityError> {
        let certificate = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        let principal = certificate.principal;
        let mut set = DeviceSet {
            principal,
            entries: Vec::new(),
            devices: BTreeMap::new(),
            recovery_key,
            allow_org_enrollment: matches!(certificate.admitted_by, Admitter::OrgEnrollment(_)),
        };
        set.append_certificate(signed, certificate, signer)?;
        Ok(set)
    }

    /// Creates a set from a trusted initial certificate without a signature check.  This is for
    /// restore code that has already validated the KT chain; untrusted callers should use
    /// [`DeviceSet::from_initial`].
    pub fn trusted_initial(
        certificate: DeviceCertificate,
        recovery_key: Option<VerifyingKey>,
    ) -> Result<Self, IdentityError> {
        let principal = certificate.principal;
        let device = Device::new(certificate.clone());
        let id = certificate.device;
        let mut devices = BTreeMap::new();
        devices.insert(id, device);
        Ok(DeviceSet {
            principal,
            entries: Vec::new(),
            devices,
            recovery_key,
            allow_org_enrollment: matches!(certificate.admitted_by, Admitter::OrgEnrollment(_)),
        })
    }

    /// The principal this set belongs to.
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// Historical chain entries, including removals.
    pub fn entries(&self) -> &[DeviceSetEntry] {
        &self.entries
    }

    /// Active device IDs in deterministic order.
    pub fn active_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices
            .iter()
            .filter_map(|(id, d)| d.active.then_some(*id))
    }

    /// Returns a device record when it is present in the authenticated chain.
    pub fn device(&self, id: DeviceId) -> Option<&Device> {
        self.devices.get(&id)
    }

    /// Installs or replaces the recovery verifier.  The key is public; the recovery code and
    /// private signer never enter this crate's public records.
    pub fn set_recovery_key(&mut self, key: VerifyingKey) {
        self.recovery_key = Some(key);
    }

    /// Allows the org enrollment authority to append certificates for an org-managed agent.
    pub fn allow_org_enrollment(&mut self, allowed: bool) {
        self.allow_org_enrollment = allowed;
    }

    /// Append a device certificate.  The declared admitting party is checked before the
    /// certificate is accepted, so a non-member device cannot extend the chain.
    pub fn admit_certificate(
        &mut self,
        signed: Signed<DeviceCertificate>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let certificate = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if certificate.principal != self.principal {
            return Err(IdentityError::Invalid("device certificate principal"));
        }
        match certificate.admitted_by {
            Admitter::Device(admitter) => {
                let Some(device) = self.devices.get(&admitter) else {
                    return Err(IdentityError::AdmissionRejected {
                        check: crate::error::AdmissionCheck::CertificateChain,
                    });
                };
                if !device.active || device.certificate.device_key != *signer {
                    return Err(IdentityError::AdmissionRejected {
                        check: crate::error::AdmissionCheck::CertificateChain,
                    });
                }
            }
            Admitter::RecoverySigner(principal) => {
                if principal != self.principal || self.recovery_key != Some(*signer) {
                    return Err(IdentityError::AdmissionRejected {
                        check: crate::error::AdmissionCheck::CertificateChain,
                    });
                }
            }
            Admitter::OrgEnrollment(_) if !self.allow_org_enrollment => {
                return Err(IdentityError::AdmissionRejected {
                    check: crate::error::AdmissionCheck::CertificateChain,
                });
            }
            Admitter::OrgEnrollment(_) => {}
        }
        if self.devices.contains_key(&certificate.device) {
            return Err(IdentityError::DeviceSetConflict);
        }
        self.append_certificate(signed, certificate, signer)
    }

    /// Signs and appends a certificate with the appropriate admitting key.  This helper is
    /// intentionally thin; the signed wire record remains the source of truth.
    pub fn sign_and_admit(
        &mut self,
        certificate: DeviceCertificate,
        signer: &SigningKey,
    ) -> Result<Signed<DeviceCertificate>, IdentityError> {
        let signed =
            Signed::sign(certificate, signer).map_err(|_| IdentityError::SignatureInvalid)?;
        self.admit_certificate(signed.clone(), &signer.verifying_key())?;
        Ok(signed)
    }

    /// Removes a device by a signed append-only removal statement.  A removal is valid only when
    /// signed by an active member or by the recovery signer.
    pub fn remove(
        &mut self,
        signed: Signed<DeviceSetRemoval>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let removal = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if removal.principal != self.principal {
            return Err(IdentityError::Invalid("device removal principal"));
        }
        let authorized = self
            .devices
            .values()
            .any(|d| d.active && d.certificate.device_key == *signer)
            || self.recovery_key == Some(*signer);
        if !authorized {
            return Err(IdentityError::AdmissionRejected {
                check: crate::error::AdmissionCheck::CertificateChain,
            });
        }
        let Some(device) = self.devices.get_mut(&removal.device) else {
            return Err(IdentityError::Invalid("device removal target"));
        };
        if !device.active {
            return Err(IdentityError::DeviceSetConflict);
        }
        device.active = false;
        self.entries.push(DeviceSetEntry {
            certificate: None,
            removal: Some(signed),
            admitted_by: Admitter::Device(device.certificate.device),
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// Advances a device generation.  Regressions are refused, which is the endpoint-side part
    /// of safe rejoin and clone detection.
    pub fn register_generation(
        &mut self,
        device: DeviceId,
        generation: Generation,
    ) -> Result<(), IdentityError> {
        let Some(record) = self.devices.get_mut(&device) else {
            return Err(IdentityError::NotAdmitted);
        };
        if generation < record.generation {
            return Err(IdentityError::BrokerRecordRegressed);
        }
        record.generation = generation;
        Ok(())
    }

    fn append_certificate(
        &mut self,
        signed: Signed<DeviceCertificate>,
        certificate: DeviceCertificate,
        _signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        if certificate.principal != self.principal || self.devices.contains_key(&certificate.device)
        {
            return Err(IdentityError::DeviceSetConflict);
        }
        let id = certificate.device;
        let admitted_by = certificate.admitted_by;
        self.devices.insert(id, Device::new(certificate));
        self.entries.push(DeviceSetEntry {
            certificate: Some(signed),
            removal: None,
            admitted_by,
            position: self.entries.len() as u64,
        });
        Ok(())
    }
}

/// A principal plus its current credential and authenticated device set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    credential: PrincipalCredential,
    devices: DeviceSet,
}

/// Verifies a custodian-key certificate against the device that certifies it.  The caller may
/// then publish the returned wire record in KT together with its SC class.
pub fn verify_custodian_key_certificate(
    signed: &Signed<CustodianKeyCertificate>,
    device: &DeviceCertificate,
) -> Result<CustodianKeyCertificate, IdentityError> {
    let certificate = signed
        .verify(&device.device_key)
        .map_err(|_| IdentityError::SignatureInvalid)?
        .clone();
    if certificate.device != device.device {
        return Err(IdentityError::Invalid("custodian certificate device"));
    }
    Ok(certificate)
}

/// Verifies a principal credential through its currently valid identity-authority certificate and
/// the pinned organization root.  Unknown roots, expired authority keys and expired credentials
/// fail closed before a session can start.
pub fn verify_principal_credential(
    signed: &Signed<PrincipalCredential>,
    authority_key: &crate::org::IdentityAuthorityKeyCertificate,
    root: &crate::org::OrgRoot,
    now: Timestamp,
) -> Result<PrincipalCredential, IdentityError> {
    authority_key.verify(root, now)?;
    let credential = signed
        .verify(&authority_key.key)
        .map_err(|_| IdentityError::SignatureInvalid)?
        .clone();
    if credential.org != root.org()
        || now < credential.issued_at
        || now >= credential.expiry
        || credential.expiry <= credential.issued_at
    {
        return Err(IdentityError::PolicyInputStale);
    }
    Ok(credential)
}

impl Principal {
    /// Creates a principal after checking that its credential and device set name the same
    /// principal and organization.
    pub fn new(credential: PrincipalCredential, devices: DeviceSet) -> Result<Self, IdentityError> {
        if credential.principal_id != devices.principal() {
            return Err(IdentityError::Invalid("principal/device-set mismatch"));
        }
        Ok(Self {
            credential,
            devices,
        })
    }

    /// Principal credential issued by the identity authority.
    pub fn credential(&self) -> &PrincipalCredential {
        &self.credential
    }

    /// Authenticated device set.
    pub fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// Mutable device-set view used by the endpoint admission driver.
    pub fn devices_mut(&mut self) -> &mut DeviceSet {
        &mut self.devices
    }

    /// Principal identifier.
    pub fn id(&self) -> PrincipalId {
        self.credential.principal_id
    }

    /// Organization identifier.
    pub fn org(&self) -> OrgId {
        self.credential.org
    }

    /// Principal kind.
    pub fn kind(&self) -> PrincipalKind {
        self.credential.kind
    }
}
