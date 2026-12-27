//! Principal, device and authenticated device-set decisions.

use std::collections::BTreeMap;

use rtk_crypto::{KeyClass, Signature, StatementClass, VerifyingKey};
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

/// Domain-separated removal signed by the enrolled recovery signer.
pub const DEVICE_SET_RECOVERY_REMOVAL: StatementClass = StatementClass::new(
    "ratatoskr.identity.device-set-removal.recovery",
    KeyClass::RecoverySigner,
);
/// Existing-device approval of a recovery-signer rotation.
/// Both signatures cover the identical rotation under distinct statement classes.
pub const DEVICE_SET_RECOVERY_KEY_ROTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.device-set-recovery-key-rotation",
    KeyClass::Device,
);

/// Old recovery signer's authorization of its replacement (§4.5, T-ROT-2).
pub const RECOVERY_SIGNER_KEY_ROTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-signer-key-rotation",
    KeyClass::RecoverySigner,
);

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

/// A recovery-signer device removal.  Recovery removals use their own statement class so a
/// recovery key can never be mistaken for a device signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSetRecoveryRemoval {
    /// Principal whose set is changed.
    pub principal: PrincipalId,
    /// Device being removed.
    pub device: DeviceId,
    /// Sequenced time of the removal.
    pub removed_at: Timestamp,
}

impl Statement for DeviceSetRecoveryRemoval {
    fn statement_class(&self) -> StatementClass {
        DEVICE_SET_RECOVERY_REMOVAL
    }
}

/// A principal's first recovery signer, bound by its first device (§4.6). Later ones need the
/// signer they replace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBinding {
    /// The principal.
    pub principal: PrincipalId,
    /// The recovery signer's public key.
    pub key: VerifyingKey,
    /// When it was bound.
    pub bound_at: Timestamp,
}

impl Statement for RecoveryBinding {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.recovery-binding", KeyClass::Device)
    }
}

/// Authenticated replacement of the recovery verifier in the device-set chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryKeyRotation {
    /// Principal whose verifier changes.
    pub principal: PrincipalId,
    /// New recovery public key.
    pub new_key: VerifyingKey,
    /// What the new signer says opens backups, once the person has the code (§7.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key: Option<Box<Signed<crate::BackupKeyBinding>>>,
    /// Sequenced rotation time.
    pub rotated_at: Timestamp,
}

impl Statement for RecoveryKeyRotation {
    fn statement_class(&self) -> StatementClass {
        RECOVERY_SIGNER_KEY_ROTATION
    }
}

/// A currently known device and its monotonic endpoint generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    certificate: DeviceCertificate,
    current_key: VerifyingKey,
    generation: Generation,
    active: bool,
}

impl Device {
    // Constructed only after the device-set admission checks.
    fn new(certificate: DeviceCertificate) -> Self {
        Self {
            current_key: certificate.device_key,
            certificate,
            generation: Generation(0),
            active: true,
        }
    }

    /// The original certificate retained in the signed admission chain.
    pub fn certificate(&self) -> &DeviceCertificate {
        &self.certificate
    }

    /// The active signing key after all authenticated continuity rotations.
    pub fn current_key(&self) -> VerifyingKey {
        self.current_key
    }

    /// The certificate as it stands after every authenticated continuity rotation (§4.5): the
    /// admitted certificate until the device rotates its key; then the same certificate naming
    /// the current key, admitted by the device itself, whose previous key signed the rotation.
    pub fn current_certificate(&self) -> DeviceCertificate {
        if self.current_key == self.certificate.device_key {
            return self.certificate.clone();
        }
        DeviceCertificate {
            device_key: self.current_key,
            admitted_by: Admitter::Device(self.certificate.device),
            ..self.certificate.clone()
        }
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
pub enum DeviceSetEntryKind {
    /// A signed device certificate.
    Certificate(Signed<DeviceCertificate>),
    /// A removal signed by an active device.
    Removal(Signed<DeviceSetRemoval>),
    /// A removal signed by the recovery signer.
    RecoveryRemoval(Signed<DeviceSetRecoveryRemoval>),
    /// A recovery-key rotation authorized by the old recovery signer and an active device.
    RecoveryKeyRotation {
        recovery: Signed<RecoveryKeyRotation>,
        device_signature: Signature,
    },
    /// A device-key continuity rotation, authenticated by the old key.
    DeviceKeyRotation(crate::rotation::DeviceKeyRotation),
}

/// An authenticated device-set chain entry and its author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSetEntry {
    /// Signed chain operation.
    pub kind: DeviceSetEntryKind,
    /// The party that authorized the entry.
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
    initial_recovery_key: Option<VerifyingKey>,
    org_enrollment_key: Option<VerifyingKey>,
    enrollment_org: Option<OrgId>,
    org_enrollment_expiry: Option<Timestamp>,
    principal_kind: Option<PrincipalKind>,
    /// The position of the principal's identity journal that holds each key rotation and
    /// removal of the set, by entry position, once the set is read against that journal
    /// ([`Self::sequenced_by`]). Such a change is then in force for what the journal holds after
    /// it, and one the journal does not hold is in force at no point of it: journal order
    /// decides, ties of time included, and the time its signer put in it is informational
    /// (§4.11). `None` for a set read on its own, whose changes are in force from their signers'
    /// times.
    sequenced: Option<BTreeMap<u64, u64>>,
}

/// A point of a principal's history: when something was sequenced and its position in the
/// principal's identity journal. Points are in journal order: by time, and within one instant by
/// position (§4.11). A device set read against the journal decides by the position alone, a set
/// read on its own by the time alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JournalPoint {
    /// When it was sequenced.
    pub at: Timestamp,
    /// Its position in the principal's identity journal.
    pub position: u64,
}

impl JournalPoint {
    /// The first point at `at`, before everything the journal sequenced then: where a binding
    /// revocation known only by its time takes effect, so it holds for all of them.
    pub fn first_at(at: Timestamp) -> Self {
        Self { at, position: 0 }
    }
}

impl From<Timestamp> for JournalPoint {
    /// A time outside the journal, after everything the journal sequenced then: for a device set
    /// read on its own, and for a statement checked by its time alone.
    fn from(at: Timestamp) -> Self {
        Self {
            at,
            position: u64::MAX,
        }
    }
}

impl DeviceSet {
    /// Starts a set from a self-admitted first device (§4.1).
    pub fn from_initial(
        signed: Signed<DeviceCertificate>,
        signer: &VerifyingKey,
        recovery_key: Option<VerifyingKey>,
    ) -> Result<Self, IdentityError> {
        let certificate = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if !matches!(certificate.admitted_by, Admitter::Device(device)
            if device == certificate.device && certificate.device_key == *signer)
        {
            return Err(IdentityError::PolicyDenied);
        }
        Self::first(signed, recovery_key, None)
    }

    /// The authority attests to the external approver's key. Only the new agent's
    /// device enters the set. The approver acquires no authority over later additions.
    pub fn from_sponsored(
        signed: Signed<DeviceCertificate>,
        admission: &Signed<rtk_proto::SponsoredAdmission>,
        authority: &crate::org::IdentityAuthorityKeyCertificate,
        root: &crate::org::OrgRoot,
        kind: PrincipalKind,
        recovery_key: Option<VerifyingKey>,
    ) -> Result<Self, IdentityError> {
        // The approval is historical. The caller verifies the live principal
        // credential independently, including its current expiration and standing. The clock that
        // dated the approval may have run ahead, and the certificate was made again since: it is
        // judged at that date moved into its own time.
        authority.verify(
            root,
            admission
                .statement
                .confirmed_at
                .max(authority.issued_at)
                .min(Timestamp::from_millis(
                    authority.expiry.as_millis().saturating_sub(1),
                )),
        )?;
        let proof = admission
            .verify(&authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let cert = &signed.statement;
        if !matches!(kind, PrincipalKind::Agent | PrincipalKind::Service)
            || !matches!(cert.admitted_by, Admitter::Device(id) if id != cert.device)
            || cert.issued_at > proof.confirmed_at
            || proof.signer == cert.device_key
        {
            return Err(IdentityError::NotAdmitted);
        }
        let expected = rtk_proto::SponsoredAdmission::new(
            root.org(),
            kind,
            proof.signer,
            proof.confirmed_at,
            &signed,
        )
        .map_err(|_| IdentityError::SignatureInvalid)?;
        if proof != &expected {
            return Err(IdentityError::NotAdmitted);
        }
        let mut set = Self::first(signed, recovery_key, Some(kind))?;
        set.enrollment_org = Some(authority.org);
        Ok(set)
    }

    fn first(
        signed: Signed<DeviceCertificate>,
        recovery_key: Option<VerifyingKey>,
        principal_kind: Option<PrincipalKind>,
    ) -> Result<Self, IdentityError> {
        let mut set = DeviceSet {
            principal: signed.statement.principal,
            entries: Vec::new(),
            devices: BTreeMap::new(),
            recovery_key,
            initial_recovery_key: recovery_key,
            org_enrollment_key: None,
            enrollment_org: None,
            org_enrollment_expiry: None,
            principal_kind,
            sequenced: None,
        };
        let certificate = signed.statement.clone();
        set.append_certificate(signed, certificate)?;
        Ok(set)
    }

    /// Starts an org-managed agent/service set with the pinned identity-authority key. Human
    /// principals cannot use the org-enrollment admission class.
    pub fn from_initial_org(
        signed: Signed<DeviceCertificate>,
        authority_key: &crate::org::IdentityAuthorityKeyCertificate,
        root: &crate::org::OrgRoot,
        now: Timestamp,
        principal_kind: PrincipalKind,
        recovery_key: Option<VerifyingKey>,
    ) -> Result<Self, IdentityError> {
        if !matches!(
            principal_kind,
            PrincipalKind::Agent | PrincipalKind::Service
        ) {
            return Err(IdentityError::PolicyDenied);
        }
        authority_key.verify(root, now)?;
        let certificate = signed
            .verify(&authority_key.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if certificate.admitted_by != Admitter::OrgEnrollment(authority_key.org) {
            return Err(IdentityError::PolicyDenied);
        }
        let mut set = Self::first(signed, recovery_key, Some(principal_kind))?;
        set.org_enrollment_key = Some(authority_key.key);
        set.enrollment_org = Some(authority_key.org);
        set.org_enrollment_expiry = Some(authority_key.expiry);
        Ok(set)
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

    /// Active device signing keys in the authenticated set.
    pub fn active_device_keys(&self) -> impl Iterator<Item = VerifyingKey> + '_ {
        self.devices
            .values()
            .filter_map(|device| device.active.then_some(device.current_key))
    }

    /// The enrolled recovery-signer verification key, if one exists.
    pub fn recovery_key(&self) -> Option<VerifyingKey> {
        self.recovery_key
    }

    /// The signing keys of the devices that were members of the set at `at`: certified by then
    /// and not yet removed, each with the key it held then. A decision about something signed at
    /// `at` (a veto in an objection window) is made against these, so a later removal or key
    /// rotation never takes back what a member signed while it was one.
    pub fn active_device_keys_at(
        &self,
        at: JournalPoint,
    ) -> impl Iterator<Item = VerifyingKey> + '_ {
        self.devices.keys().filter_map(move |device| {
            let removed = self.entries.iter().any(|entry| match &entry.kind {
                DeviceSetEntryKind::Removal(removal) => {
                    removal.statement.device == *device
                        && self.in_force(entry, removal.statement.removed_at, at)
                }
                DeviceSetEntryKind::RecoveryRemoval(removal) => {
                    removal.statement.device == *device
                        && self.in_force(entry, removal.statement.removed_at, at)
                }
                _ => false,
            });
            if removed {
                None
            } else {
                self.device_key_at(*device, at)
            }
        })
    }

    /// The device that was active at `at` with `key`.
    pub(crate) fn member_with(&self, key: &VerifyingKey, at: JournalPoint) -> Option<DeviceId> {
        self.devices
            .keys()
            .copied()
            .find(|device| self.device_key_at(*device, at) == Some(*key))
            .filter(|_| self.active_device_keys_at(at).any(|held| held == *key))
    }

    /// The device that holds `key`, or held it before a rotation.
    pub(crate) fn device_with(&self, key: &VerifyingKey) -> Option<DeviceId> {
        self.entries.iter().find_map(|entry| match &entry.kind {
            DeviceSetEntryKind::Certificate(held) if held.statement.device_key == *key => {
                Some(held.statement.device)
            }
            DeviceSetEntryKind::DeviceKeyRotation(rotation) if rotation.new_key == *key => {
                Some(rotation.device)
            }
            _ => None,
        })
    }

    /// The recovery signers whose first use `device` agreed to: the code its own recovery brought.
    pub(crate) fn codes_of(&self, device: DeviceId) -> impl Iterator<Item = VerifyingKey> + '_ {
        self.entries
            .iter()
            .filter_map(move |entry| match &entry.kind {
                DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. }
                    if entry.admitted_by == Admitter::Device(device) =>
                {
                    Some(recovery.statement.new_key)
                }
                _ => None,
            })
    }

    /// The devices that were in the set immediately before `at`: admitted before it and not removed
    /// before it. The journal's order decides both; a certificate the journal does not hold is
    /// older than the journal.
    pub(crate) fn members_before(&self, at: JournalPoint) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices.keys().copied().filter(move |device| {
            self.entries.iter().all(|entry| match &entry.kind {
                DeviceSetEntryKind::Certificate(held) if held.statement.device == *device => {
                    match &self.sequenced {
                        None => held.statement.issued_at <= at.at,
                        Some(sequenced) => sequenced
                            .get(&entry.position)
                            .is_none_or(|journaled| *journaled < at.position),
                    }
                }
                DeviceSetEntryKind::Removal(held) if held.statement.device == *device => {
                    !self.in_force(entry, held.statement.removed_at, at)
                }
                DeviceSetEntryKind::RecoveryRemoval(held) if held.statement.device == *device => {
                    !self.in_force(entry, held.statement.removed_at, at)
                }
                _ => true,
            })
        })
    }

    /// The device a recovery signer admitted that `device` is in the set through: itself, or the
    /// one that admitted it or whoever did (§4.6). `None` for a device no recovery brought.
    pub fn recovered_through(&self, device: DeviceId) -> Option<DeviceId> {
        let mut device = device;
        // Each admitter was in the set before, so the way back is no longer than the set.
        for _ in 0..self.devices.len() {
            match self.devices.get(&device)?.certificate.admitted_by {
                Admitter::RecoverySigner(_) => return Some(device),
                Admitter::Device(admitter) if admitter != device => device = admitter,
                _ => return None,
            }
        }
        None
    }

    /// The recovery signer that admitted `device`: the one in force where the chain holds its
    /// certificate.
    pub(crate) fn recovery_signer_of(&self, device: DeviceId) -> Option<VerifyingKey> {
        let mut key = self.initial_recovery_key;
        for entry in &self.entries {
            match &entry.kind {
                DeviceSetEntryKind::Certificate(held) if held.statement.device == device => {
                    return key.filter(|_| {
                        matches!(held.statement.admitted_by, Admitter::RecoverySigner(_))
                    });
                }
                DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => {
                    key = Some(recovery.statement.new_key);
                }
                _ => {}
            }
        }
        None
    }

    /// Whether `certificate` is in the chain, `code` admitted it, and what put this code in force is
    /// not journaled at `at` or after it. A change of the code that the journal does not hold is older
    /// than the journal.
    pub(crate) fn came_with(
        &self,
        certificate: &Signed<DeviceCertificate>,
        code: &VerifyingKey,
        at: JournalPoint,
    ) -> bool {
        self.recovery_signer_of(certificate.statement.device) == Some(*code)
            && self.entries.iter().any(|entry| {
                matches!(&entry.kind, DeviceSetEntryKind::Certificate(held) if held == certificate)
            })
            && self.change_to(code).is_none_or(|entry| {
                self.sequenced
                    .as_ref()
                    .and_then(|sequenced| sequenced.get(&entry.position))
                    .is_none_or(|journaled| *journaled < at.position)
            })
    }

    /// The recovered device behind the code that admitted `device`: the one whose recovery brought
    /// that code, or through which the device came that changed the code to it. `None` where no
    /// recovery is behind it.
    pub(crate) fn code_brought_by(&self, device: DeviceId) -> Option<DeviceId> {
        match self
            .change_to(&self.recovery_signer_of(device)?)?
            .admitted_by
        {
            Admitter::Device(by) => self.recovered_through(by),
            _ => None,
        }
    }

    /// The change that put `code` in force; `None` for the first one.
    fn change_to(&self, code: &VerifyingKey) -> Option<&DeviceSetEntry> {
        self.entries.iter().find(|entry| {
            matches!(&entry.kind, DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. }
                if recovery.statement.new_key == *code)
        })
    }

    /// The change of the recovery signer in the chain that the journal holds first at `position`.
    pub(crate) fn code_change_at(&self, position: u64) -> Option<&Signed<RecoveryKeyRotation>> {
        let sequenced = self.sequenced.as_ref()?;
        self.entries.iter().find_map(|entry| match &entry.kind {
            DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. }
                if sequenced.get(&entry.position) == Some(&position) =>
            {
                Some(recovery)
            }
            _ => None,
        })
    }

    /// The recovery signer's key in force at `at`: the enrolled key, replaced by each rotation
    /// once it is in force.
    pub fn recovery_key_at(&self, at: JournalPoint) -> Option<VerifyingKey> {
        let mut key = self.initial_recovery_key;
        for entry in &self.entries {
            if let DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } = &entry.kind
                && self.in_force(entry, recovery.statement.rotated_at, at)
            {
                key = Some(recovery.statement.new_key);
            }
        }
        key
    }

    /// This set read against its principal's identity journal: the key rotation or removal at
    /// each entry position in `sequenced` is in force for what the journal holds after the
    /// position it was journaled at, and every other one at no point of the journal (§4.11).
    pub(crate) fn sequenced_by(&self, sequenced: BTreeMap<u64, u64>) -> Self {
        Self {
            sequenced: Some(sequenced),
            ..self.clone()
        }
    }

    /// Whether the change at `entry`, which its signer dated `signed_at`, is in force at `at`.
    /// Read against the journal, a change is in force only for what the journal holds after it:
    /// position decides, also between entries sequenced in the same instant.
    fn in_force(&self, entry: &DeviceSetEntry, signed_at: Timestamp, at: JournalPoint) -> bool {
        match &self.sequenced {
            None => signed_at <= at.at,
            Some(sequenced) => sequenced
                .get(&entry.position)
                .is_some_and(|journaled| *journaled < at.position),
        }
    }

    /// Returns a device record when it is present in the authenticated chain.
    pub fn device(&self, id: DeviceId) -> Option<&Device> {
        self.devices.get(&id)
    }

    /// Append a device certificate.  The declared admitting party is checked before the
    /// certificate is accepted, so a non-member device cannot extend the chain. This path applies
    /// authenticated remote chain entries; local device linking uses `admit_certificate_linked`.
    pub fn admit_certificate(
        &mut self,
        signed: Signed<DeviceCertificate>,
        signer: &VerifyingKey,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        let certificate = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if certificate.principal != self.principal {
            return Err(IdentityError::Invalid("device certificate principal"));
        }
        self.validate_admitter(&certificate, signer, now)?;
        if self.devices.contains_key(&certificate.device) {
            return Err(IdentityError::DeviceSetConflict);
        }
        self.append_certificate(signed, certificate)
    }

    fn validate_admitter(
        &self,
        certificate: &DeviceCertificate,
        signer: &VerifyingKey,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        match certificate.admitted_by {
            Admitter::Device(admitter) => {
                let Some(device) = self.devices.get(&admitter) else {
                    return Err(IdentityError::NotAdmitted);
                };
                if !device.active || device.current_key != *signer {
                    return Err(IdentityError::NotAdmitted);
                }
            }
            Admitter::RecoverySigner(principal) => {
                if principal != self.principal || self.recovery_key != Some(*signer) {
                    return Err(IdentityError::NotAdmitted);
                }
            }
            Admitter::OrgEnrollment(org) => {
                if self.org_enrollment_key != Some(*signer)
                    || self.enrollment_org != Some(org)
                    || self
                        .org_enrollment_expiry
                        .is_none_or(|expiry| now >= expiry)
                    || !matches!(
                        self.principal_kind,
                        Some(PrincipalKind::Agent | PrincipalKind::Service)
                    )
                {
                    return Err(IdentityError::NotAdmitted);
                }
            }
        }
        Ok(())
    }

    /// Appends a newly linked device only after the off-broker SAS ceremony produced a matching
    /// approval token.
    pub fn admit_certificate_linked(
        &mut self,
        signed: Signed<DeviceCertificate>,
        signer: &VerifyingKey,
        link: &crate::enrollment::LinkApproved,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if link.approving_device()
            != match signed.statement.admitted_by {
                Admitter::Device(device) => device,
                _ => return Err(IdentityError::NotAdmitted),
            }
            || signed.statement.device != link.new_device()
            || signed.statement.device_key != link.new_key()
        {
            return Err(IdentityError::NotAdmitted);
        }
        self.admit_certificate(signed, signer, now)
    }

    /// Verifies a candidate certificate against the authenticated set without mutating it. This is
    /// the certificate-chain check used by space admission before any MLS material is derived.
    /// Returns the certificate attributes with the current key from authenticated rotations.
    pub fn validate_certificate(
        &self,
        signed: &Signed<DeviceCertificate>,
        signer: &VerifyingKey,
        now: Timestamp,
    ) -> Result<DeviceCertificate, IdentityError> {
        let certificate = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if certificate.principal != self.principal {
            return Err(IdentityError::NotAdmitted);
        }
        if let Some(device) = self.devices.get(&certificate.device) {
            let recorded = self.entries.iter().any(|entry| {
                matches!(&entry.kind, DeviceSetEntryKind::Certificate(recorded) if recorded == signed)
            });
            if !device.active || !recorded || device.certificate != certificate {
                return Err(IdentityError::NotAdmitted);
            }
            return Ok(DeviceCertificate {
                device_key: device.current_key,
                ..certificate
            });
        }
        self.validate_admitter(&certificate, signer, now)?;
        Ok(certificate)
    }

    /// Verifies that a signed certificate is the authenticated current certificate for an active
    /// device in this set. The chain entry is the source of truth for the admitting signature;
    /// the returned view carries the current key after authenticated continuity rotations.
    pub fn verify_current_device(
        &self,
        signed: &Signed<DeviceCertificate>,
        device_key: &VerifyingKey,
    ) -> Result<DeviceCertificate, IdentityError> {
        let certificate = signed.statement.clone();
        let Some(device) = self.devices.get(&certificate.device) else {
            return Err(IdentityError::NotAdmitted);
        };
        if !device.active || device.current_key != *device_key {
            return Err(IdentityError::NotAdmitted);
        }
        let recorded = self.entries.iter().any(|entry| {
            matches!(&entry.kind, DeviceSetEntryKind::Certificate(recorded) if recorded == signed)
        });
        if !recorded || certificate.principal != self.principal {
            return Err(IdentityError::NotAdmitted);
        }
        Ok(DeviceCertificate {
            device_key: device.current_key,
            ..certificate
        })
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
        let Some(admitted_by) = self
            .devices
            .iter()
            .find(|(_, d)| d.active && d.current_key == *signer)
            .map(|(id, _)| Admitter::Device(*id))
        else {
            return Err(IdentityError::AdmissionRejected {
                check: crate::error::AdmissionCheck::CertificateChain,
            });
        };
        let Some(device) = self.devices.get_mut(&removal.device) else {
            return Err(IdentityError::Invalid("device removal target"));
        };
        if !device.active {
            return Err(IdentityError::DeviceSetConflict);
        }
        device.active = false;
        self.entries.push(DeviceSetEntry {
            kind: DeviceSetEntryKind::Removal(signed),
            admitted_by,
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// Removes a device using the enrolled recovery signer. The distinct statement class makes
    /// this path reachable without accepting a recovery key as a device signature.
    pub fn remove_by_recovery(
        &mut self,
        signed: Signed<DeviceSetRecoveryRemoval>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let removal = signed
            .verify(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .clone();
        if removal.principal != self.principal || self.recovery_key != Some(*signer) {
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
            kind: DeviceSetEntryKind::RecoveryRemoval(signed),
            admitted_by: Admitter::RecoverySigner(self.principal),
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// Rotates the principal's recovery signer with both its old key and an active device.
    pub fn rotate_recovery_key(
        &mut self,
        signed: Signed<RecoveryKeyRotation>,
        device_signature: Signature,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let rotation = &signed.statement;
        if let Some(binding) = &rotation.backup_key
            && (binding.statement.principal != self.principal
                || binding.verify(&rotation.new_key).is_err())
        {
            return Err(IdentityError::SignatureInvalid);
        }
        if rotation.principal != self.principal {
            return Err(IdentityError::NotAdmitted);
        }
        let admitted_by = self
            .devices
            .iter()
            .find(|(_, device)| device.active && device.current_key == *signer)
            .map(|(id, _)| Admitter::Device(*id))
            .ok_or(IdentityError::NotAdmitted)?;
        let reused = self.initial_recovery_key == Some(rotation.new_key)
            || self.entries.iter().any(|entry| {
                matches!(&entry.kind, DeviceSetEntryKind::RecoveryKeyRotation { recovery: previous, .. }
                    if previous.statement.rotated_at >= rotation.rotated_at
                        || previous.statement.new_key == rotation.new_key)
            });
        if reused {
            return Err(IdentityError::DeviceSetConflict);
        }
        let recovery_key = self.recovery_key.ok_or(IdentityError::NotAdmitted)?;
        signed
            .verify(&recovery_key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        signer
            .verify(
                DEVICE_SET_RECOVERY_KEY_ROTATION,
                rotation,
                &device_signature,
            )
            .map_err(|_| IdentityError::SignatureInvalid)?;
        self.recovery_key = Some(rotation.new_key);
        self.entries.push(DeviceSetEntry {
            kind: DeviceSetEntryKind::RecoveryKeyRotation {
                recovery: signed,
                device_signature,
            },
            admitted_by,
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// Applies a low-key device rotation only when the current authenticated device key is the
    /// old key named by the signed continuity record.
    pub fn apply_device_key_rotation(
        &mut self,
        rotation: crate::rotation::DeviceKeyRotation,
    ) -> Result<(), IdentityError> {
        rotation.verify()?;
        let Some(device) = self.devices.get(&rotation.device) else {
            return Err(IdentityError::NotAdmitted);
        };
        if !device.active || device.current_key != rotation.old_key {
            return Err(IdentityError::NotAdmitted);
        }

        let last_rotation = self
            .entries
            .iter()
            .filter_map(|entry| match &entry.kind {
                DeviceSetEntryKind::DeviceKeyRotation(previous)
                    if previous.device == rotation.device =>
                {
                    Some(previous.rotated_at)
                }
                _ => None,
            })
            .max()
            .unwrap_or(device.certificate.issued_at);
        let reused = rotation.rotated_at <= last_rotation
            || rotation.new_key == device.certificate.device_key
            || self.entries.iter().any(|entry| {
                matches!(&entry.kind, DeviceSetEntryKind::DeviceKeyRotation(previous)
                    if previous.device == rotation.device && previous.new_key == rotation.new_key)
            });
        if reused {
            return Err(IdentityError::DeviceSetConflict);
        }
        let device = self
            .devices
            .get_mut(&rotation.device)
            .ok_or(IdentityError::NotAdmitted)?;
        device.current_key = rotation.new_key;
        self.entries.push(DeviceSetEntry {
            kind: DeviceSetEntryKind::DeviceKeyRotation(rotation),
            admitted_by: Admitter::Device(device.certificate.device),
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// The key `device` held at `at`: its certified key, replaced by each of its rotations once
    /// the rotation is in force.
    pub(crate) fn device_key_at(&self, device: DeviceId, at: JournalPoint) -> Option<VerifyingKey> {
        let device_record = self.devices.get(&device)?;
        // Nothing comes before the first device. The date in its certificate is what its own clock
        // said, and that may have run ahead.
        let first = self.entries.first().is_some_and(|entry| {
            matches!(&entry.kind, DeviceSetEntryKind::Certificate(held)
                if held.statement.device == device)
        });
        if !first && at.at < device_record.certificate.issued_at {
            return None;
        }
        let mut key = device_record.certificate.device_key;
        for entry in &self.entries {
            if let DeviceSetEntryKind::DeviceKeyRotation(rotation) = &entry.kind
                && rotation.device == device
                && self.in_force(entry, rotation.rotated_at, at)
            {
                key = rotation.new_key;
            }
        }
        Some(key)
    }

    /// Every key `device` held from `from` to `to`, the first one first.
    pub(crate) fn device_keys_between(
        &self,
        device: DeviceId,
        from: JournalPoint,
        to: JournalPoint,
    ) -> Vec<VerifyingKey> {
        let first = self
            .device_key_at(device, from)
            .or_else(|| self.device_key_at(device, to));
        let later = self.entries.iter().filter_map(|entry| match &entry.kind {
            DeviceSetEntryKind::DeviceKeyRotation(rotation)
                if rotation.device == device
                    && self.in_force(entry, rotation.rotated_at, to)
                    && !self.in_force(entry, rotation.rotated_at, from) =>
            {
                Some(rotation.new_key)
            }
            _ => None,
        });
        first.into_iter().chain(later).collect()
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
            return Err(IdentityError::PolicyDenied);
        }
        record.generation = generation;
        Ok(())
    }

    fn append_certificate(
        &mut self,
        signed: Signed<DeviceCertificate>,
        certificate: DeviceCertificate,
    ) -> Result<(), IdentityError> {
        if certificate.principal != self.principal || self.devices.contains_key(&certificate.device)
        {
            return Err(IdentityError::DeviceSetConflict);
        }
        let id = certificate.device;
        let admitted_by = certificate.admitted_by;
        self.devices.insert(id, Device::new(certificate));
        self.entries.push(DeviceSetEntry {
            kind: DeviceSetEntryKind::Certificate(signed),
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
    marking: Option<crate::markings::IdentityMarking>,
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
        return Err(IdentityError::NotAdmitted);
    }
    if let Some(handle) = &credential.handle {
        let handle = crate::normalize_handle(handle)?;
        if root.namespace() != Some(handle.org.as_str()) {
            return Err(IdentityError::PolicyDenied);
        }
    }
    Ok(credential)
}

impl Principal {
    /// Creates a principal only from a credential whose identity-authority and org-root signatures
    /// were verified at the supplied sequencing time.
    pub fn from_verified(
        signed: &Signed<PrincipalCredential>,
        authority_key: &crate::org::IdentityAuthorityKeyCertificate,
        root: &crate::org::OrgRoot,
        now: Timestamp,
        devices: DeviceSet,
    ) -> Result<Self, IdentityError> {
        let credential = verify_principal_credential(signed, authority_key, root, now)?;
        if credential.principal_id != devices.principal() {
            return Err(IdentityError::Invalid("principal/device-set mismatch"));
        }
        if devices
            .enrollment_org
            .is_some_and(|org| org != credential.org)
        {
            return Err(IdentityError::PolicyDenied);
        }
        if devices
            .principal_kind
            .is_some_and(|kind| kind != credential.kind || credential.kind == PrincipalKind::Human)
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            credential,
            devices,
            marking: None,
        })
    }

    /// Principal credential issued by the identity authority.
    pub fn credential(&self) -> &PrincipalCredential {
        &self.credential
    }

    /// Total-loss recovery creates a distinct principal and carries no continuity or old
    /// membership. The authority's re-identification procedure supplies the signed credential.
    pub fn from_reissued(
        previous: PrincipalId,
        signed: &Signed<PrincipalCredential>,
        authority_key: &crate::org::IdentityAuthorityKeyCertificate,
        root: &crate::org::OrgRoot,
        now: Timestamp,
        devices: DeviceSet,
    ) -> Result<Self, IdentityError> {
        let mut principal = Self::from_verified(signed, authority_key, root, now, devices)?;
        if principal.id() == previous {
            return Err(IdentityError::PolicyDenied);
        }
        principal.marking = Some(crate::markings::IdentityMarking::ReissuedNoContinuity);
        Ok(principal)
    }

    pub fn marking(&self) -> Option<crate::markings::IdentityMarking> {
        self.marking
    }

    /// Authenticated device set.
    pub fn devices(&self) -> &DeviceSet {
        &self.devices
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
