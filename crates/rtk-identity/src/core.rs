//! Principal, device and authenticated device-set decisions.

use std::collections::{BTreeMap, HashMap};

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

/// Who decided that a device is removed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemovalGround {
    /// Its person, on that device itself.
    Confirmed {
        confirmation: Box<Signed<rtk_proto::CeremonyConfirmation>>,
        /// Included in the text the device signed.
        expiry: Timestamp,
    },
    /// The administrator of an installed service, on the word of that service: the device whose
    /// statement of itself is the first in the principal's identity journal.
    Administrator,
    /// A device that no recovery brought, together with the recovery code: the settlement that says
    /// so is in the principal's identity journal (§4.6).
    RecoveryCode,
}

impl RemovalGround {
    /// The same signed rendering and deadline are checked on receipt and during replay.
    pub fn confirms(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        key: &VerifyingKey,
        now: Timestamp,
    ) -> bool {
        let Self::Confirmed {
            confirmation,
            expiry,
        } = self
        else {
            return false;
        };
        let said = &confirmation.statement;
        let shown = rtk_proto::rendered_digest(
            &rtk_proto::Proposal {
                id: said.proposal,
                class: said.class,
                principal,
                decision: Vec::new(),
                created_at: said.confirmed_at,
                expiry: *expiry,
            },
            &crate::render_device_removal(principal, device, *expiry),
        );

        now < *expiry
            && said.confirmed_at < *expiry
            && !said.confirmed_at.is_ahead_of(now)
            && *expiry
                <= said
                    .confirmed_at
                    .saturating_add(rtk_types::DurationMs::from_days(1))
            && said.class == rtk_proto::CeremonyClass::DeviceLinking
            && said.device == device
            && said.decision == rtk_proto::CeremonyDecision::Confirm
            && said.channel == rtk_proto::CeremonyChannel::SeparateDevice
            && shown.is_ok_and(|shown| shown == said.rendered)
            && confirmation.verify(key).is_ok()
    }
}

/// A removal from a device set.  Device sets remain append-only: the record is retained with an
/// inactive flag rather than deleting the historical entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSetRemoval {
    /// The approval travels under the removing device's signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ground: Option<RemovalGround>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Box<crate::RecoveryRoleUse>>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Box<crate::RecoveryRoleUse>>,
    /// Instead of the old signer, the enrolled controllers authorize the new signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controllers: Option<Box<crate::ControllerHandover>>,
    /// Principal whose verifier changes.
    pub principal: PrincipalId,
    /// New recovery public key.
    pub new_key: VerifyingKey,
    /// What the new signer says opens backups, once the person has the code (§7.9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_key: Option<Box<Signed<crate::BackupKeyBinding>>>,
    /// The verifier this replaces. Nobody can tell from a signature whose it is, so a change that
    /// comes before its verifier is in force says for which one it waits. One that does not say it
    /// counts only where that verifier is in force already.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_key: Option<VerifyingKey>,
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
    /// When it got its current key.
    keyed_at: Timestamp,
    /// The recovered device it is in the set through ([`DeviceSet::recovered_through`]).
    through: Option<DeviceId>,
    /// The recovery signer in force when it came in.
    code: Option<VerifyingKey>,
    /// The entries of the chain about it, by position: its certificate, its keys, its removal.
    entries: Vec<usize>,
}

impl Device {
    // Constructed only after the device-set admission checks.
    fn new(
        certificate: DeviceCertificate,
        through: Option<DeviceId>,
        code: Option<VerifyingKey>,
    ) -> Self {
        Self {
            current_key: certificate.device_key,
            keyed_at: certificate.issued_at,
            through,
            code,
            entries: Vec::new(),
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

    /// When the device got that key.
    pub fn keyed_at(&self) -> Timestamp {
        self.keyed_at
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

/// A key of a device from some point of the journal on ([`DeviceSet::keys_from`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeySince {
    pub(crate) device: DeviceId,
    pub(crate) key: VerifyingKey,
    /// The entry of the chain that gave it to the device, where that is not in force at that point.
    entry: Option<usize>,
    /// Whether the device had it there. The date in its certificate may be a later one.
    held: bool,
}

/// The authenticated, append-only device set for one principal.
///
/// Somebody who fills a set makes everybody else check it, so looking something up in it does not
/// go through the whole chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSet {
    principal: PrincipalId,
    entries: Vec<DeviceSetEntry>,
    devices: BTreeMap<DeviceId, Device>,
    /// Lifetime ownership, including historical rotations learned after removal.
    keys: HashMap<VerifyingKey, DeviceId>,
    pub(crate) codes: crate::history::CodeHistory,
    pub(crate) objection_windows: rtk_proto::ObjectionWindows,
    pub(crate) history_root: Option<crate::OrgRoot>,
    pub(crate) enrolled_controllers: Option<rtk_proto::ControllerSet>,
    pub(crate) recovery_receipts: Vec<[u8; 32]>,
    pub(crate) certified_roles: Vec<rtk_proto::CredentialRole>,
    pub(crate) role_vetoes: BTreeMap<u64, [u8; 64]>,
    /// The removals of devices that are not there yet, each with the device that signed it.
    ahead: BTreeMap<DeviceId, (Signed<DeviceSetRemoval>, Admitter)>,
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
    /// Two real journal entries are ordered solely by position. An instant with no
    /// position (a deadline, or an observation outside the journal) still needs time.
    pub(crate) fn precedes(self, other: Self) -> bool {
        if matches!(self.position, 0 | u64::MAX) || matches!(other.position, 0 | u64::MAX) {
            self < other
        } else {
            self.position < other.position
        }
    }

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
        crate::known::verify(&signed, signer)?;
        let certificate = &signed.statement;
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

    pub(crate) fn empty(
        principal: PrincipalId,
        recovery_key: Option<VerifyingKey>,
        principal_kind: Option<PrincipalKind>,
    ) -> Self {
        Self {
            principal,
            entries: Vec::new(),
            devices: BTreeMap::new(),
            keys: HashMap::new(),
            codes: crate::history::CodeHistory::new(recovery_key),
            objection_windows: Default::default(),
            history_root: None,
            enrolled_controllers: None,
            recovery_receipts: Vec::new(),
            certified_roles: Vec::new(),
            role_vetoes: BTreeMap::new(),
            ahead: BTreeMap::new(),
            org_enrollment_key: None,
            enrollment_org: None,
            org_enrollment_expiry: None,
            principal_kind,
            sequenced: None,
        }
    }

    /// The broker starts with the authority's authenticated KT views for devices
    /// admitted outside this journal. They are not signed chain entries.
    pub(crate) fn listed(&mut self, certificate: DeviceCertificate) -> Result<(), IdentityError> {
        let id = certificate.device;
        if certificate.principal != self.principal || self.devices.contains_key(&id) {
            return Err(IdentityError::DeviceSetConflict);
        }
        self.claim(id, certificate.device_key)?;
        self.devices
            .insert(id, Device::new(certificate, None, self.codes.current()));
        Ok(())
    }

    pub(crate) fn first(
        signed: Signed<DeviceCertificate>,
        recovery_key: Option<VerifyingKey>,
        principal_kind: Option<PrincipalKind>,
    ) -> Result<Self, IdentityError> {
        let mut set = Self::empty(signed.statement.principal, recovery_key, principal_kind);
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
        self.codes.current()
    }

    /// The signing keys of the devices that were members of the set at `at`: certified by then
    /// and not yet removed, each with the key it held then. A decision about something signed at
    /// `at` (a veto in an objection window) is made against these, so a later removal or key
    /// rotation never takes back what a member signed while it was one.
    pub fn active_device_keys_at(
        &self,
        at: JournalPoint,
    ) -> impl Iterator<Item = VerifyingKey> + '_ {
        let devices = self.devices.keys();
        devices.filter_map(move |device| self.active_key_at(*device, at))
    }

    /// The key `device` held at `at`, where it was a member of the set then.
    fn active_key_at(&self, device: DeviceId, at: JournalPoint) -> Option<VerifyingKey> {
        let mut entries = self.about(device);
        if entries.any(|entry| self.removed_by(entry, device, at)) {
            return None;
        }
        self.device_key_at(device, at)
    }

    /// The entries of the chain about `device`.
    fn about(&self, device: DeviceId) -> impl Iterator<Item = &DeviceSetEntry> {
        let entries = self.devices.get(&device).map(|held| held.entries.iter());
        (entries.into_iter().flatten()).filter_map(|index| self.entries.get(*index))
    }

    /// Whether `entry` removes `device` and is in force at `at`.
    fn removed_by(&self, entry: &DeviceSetEntry, device: DeviceId, at: JournalPoint) -> bool {
        match &entry.kind {
            DeviceSetEntryKind::Removal(removal) => {
                removal.statement.device == device
                    && self.in_force(entry, removal.statement.removed_at, at)
            }
            DeviceSetEntryKind::RecoveryRemoval(removal) => {
                removal.statement.device == device
                    && self.in_force(entry, removal.statement.removed_at, at)
            }
            _ => false,
        }
    }

    /// The only device that has ever held `key`.
    pub(crate) fn device_with(&self, key: &VerifyingKey) -> Option<DeviceId> {
        self.keys.get(key).copied()
    }

    /// Every key that `device` had, up to its removal.
    pub fn keys_of(&self, device: DeviceId) -> impl Iterator<Item = VerifyingKey> + '_ {
        self.about(device).filter_map(|entry| match &entry.kind {
            DeviceSetEntryKind::Certificate(held) => Some(held.statement.device_key),
            DeviceSetEntryKind::DeviceKeyRotation(rotation) => Some(rotation.new_key),
            _ => None,
        })
    }

    /// The active device whose current key is `key`.
    pub fn active_with(&self, key: &VerifyingKey) -> Option<DeviceId> {
        let id = self.device_with(key)?;
        let device = self.device(id)?;
        (device.active && device.current_key == *key).then_some(id)
    }

    /// Whether `key` is the recovery signer in force or was it.
    pub(crate) fn had_code(&self, key: &VerifyingKey) -> bool {
        self.codes.had(key)
    }

    /// The devices that were in the set immediately before `at`: admitted before it and not removed
    /// before it. The journal's order decides both; a certificate the journal does not hold is
    /// older than the journal.
    pub(crate) fn members_before(&self, at: JournalPoint) -> impl Iterator<Item = DeviceId> + '_ {
        let devices = self.devices.keys().copied();
        devices.filter(move |device| self.member_before(*device, at))
    }

    /// Every device that is or was in the set.
    pub(crate) fn ever(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices.keys().copied()
    }

    /// Whether `device` was in the set immediately before `at` ([`Self::members_before`]).
    pub(crate) fn member_before(&self, device: DeviceId, at: JournalPoint) -> bool {
        self.devices.contains_key(&device)
            && self.about(device).all(|entry| match &entry.kind {
                DeviceSetEntryKind::Certificate(held) => match &self.sequenced {
                    None => held.statement.issued_at <= at.at,
                    Some(sequenced) => sequenced
                        .get(&entry.position)
                        .is_none_or(|journaled| *journaled < at.position),
                },
                _ => !self.removed_by(entry, device, at),
            })
    }

    /// The device a recovery signer admitted that `device` is in the set through: itself, or the
    /// one that admitted it or whoever did (§4.6). `None` for a device no recovery brought.
    pub fn recovered_through(&self, device: DeviceId) -> Option<DeviceId> {
        self.devices.get(&device)?.through
    }

    /// The recovery signer that admitted `device`: the one in force where the chain holds its
    /// certificate.
    pub(crate) fn recovery_signer_of(&self, device: DeviceId) -> Option<VerifyingKey> {
        let device = self.devices.get(&device)?;
        device
            .code
            .filter(|_| matches!(device.certificate.admitted_by, Admitter::RecoverySigner(_)))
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
            && self.about(certificate.statement.device).any(|entry| {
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
        self.entries.get(*self.codes.entries.get(code)?)
    }

    /// The recovery signer's key in force at `at`: the enrolled key, replaced by each rotation
    /// once it is in force.
    pub fn recovery_key_at(&self, at: JournalPoint) -> Option<VerifyingKey> {
        let mut key = self.codes.first;
        for entry in &self.entries {
            if let DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } = &entry.kind
                && self.in_force(entry, recovery.statement.rotated_at, at)
            {
                key = Some(recovery.statement.new_key);
            }
        }
        key
    }

    /// Read this set against its principal's journal from now on, which holds the entries of its chain
    /// where `places` says, each by its position in the chain.
    pub(crate) fn journaled(&mut self, places: impl IntoIterator<Item = (u64, u64)>) {
        let sequenced = self.sequenced.get_or_insert_default();
        sequenced.extend(places);
    }

    /// The position of the journal that has the chain entry at `entry`, where that is known.
    pub(crate) fn placed(&self, entry: u64) -> Option<u64> {
        self.sequenced.as_ref()?.get(&entry).copied()
    }

    /// The recovery signer the set began with.
    pub(crate) fn first_code(&self) -> Option<VerifyingKey> {
        self.codes.first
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
        proof: &crate::DeviceProof,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        crate::known::verify(&signed, signer)?;
        let certificate = signed.statement.clone();
        if certificate.principal != self.principal {
            return Err(IdentityError::Invalid("device certificate principal"));
        }
        if let crate::DeviceProof::ExternalRecovery(_, role) = proof {
            if role.mandate.delegate != *signer {
                return Err(IdentityError::NotAdmitted);
            }
            self.role_for(
                role,
                &crate::RecoveryAction::Admit(Box::new(certificate.clone())),
                certificate.issued_at,
            )?;
            proof.verify(&signed, signer)?;
            let id = certificate.device;
            self.append_certificate(signed, certificate)?;
            self.devices
                .get_mut(&id)
                .ok_or(IdentityError::NotAdmitted)?
                .code = Some(*signer);
            return Ok(());
        }
        self.validate_admitter(&certificate, signer, now)?;
        proof.verify(&signed, signer)?;
        self.append_certificate(signed, certificate)
    }

    pub(crate) fn role_for(
        &self,
        role: &crate::RecoveryRoleUse,
        action: &crate::RecoveryAction,
        at: Timestamp,
    ) -> Result<VerifyingKey, IdentityError> {
        let set = self
            .enrolled_controllers
            .as_ref()
            .ok_or(IdentityError::NotAdmitted)?;
        role.verify(self.principal, action, at, set, self.history_root())?;
        Ok(role.mandate.delegate)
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
                if principal != self.principal || self.codes.current() != Some(*signer) {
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
        proof: &crate::DeviceProof,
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
        self.admit_certificate(signed, signer, proof, now)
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
        crate::known::verify(signed, signer)?;
        let certificate = signed.statement.clone();
        if certificate.principal != self.principal {
            return Err(IdentityError::NotAdmitted);
        }
        if let Some(device) = self.devices.get(&certificate.device) {
            let recorded = self.about(certificate.device).any(|entry| {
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
        self.require_unused(&certificate.device_key)?;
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
        let recorded = self.about(certificate.device).any(|entry| {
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
        crate::known::verify(&signed, signer)?;
        let removal = signed.statement.clone();
        if removal.principal != self.principal {
            return Err(IdentityError::Invalid("device removal principal"));
        }
        let Some(admitted_by) = self.active_with(signer).map(Admitter::Device) else {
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
        self.append_removal(
            removal.device,
            DeviceSetEntryKind::Removal(signed),
            admitted_by,
        );
        Ok(())
    }

    /// Take on the removal of a device that is not there yet, by a device that is: whoever may remove a
    /// device may do it before everybody knows of it. [`Self::remove_ahead`] carries it out. Only the
    /// first one for a device counts.
    pub fn remove_later(
        &mut self,
        signed: Signed<DeviceSetRemoval>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let device = signed.statement.device;
        if self.devices.contains_key(&device) || self.ahead.contains_key(&device) {
            return Err(IdentityError::DeviceSetConflict);
        }
        let by = self.active_with(signer).ok_or(IdentityError::NotAdmitted)?;
        crate::known::verify(&signed, signer)?;
        if signed.statement.principal != self.principal {
            return Err(IdentityError::Invalid("device removal principal"));
        }
        self.ahead.insert(device, (signed, Admitter::Device(by)));
        Ok(())
    }

    /// Whether `device`, which is not there yet, is removed already ([`Self::remove_later`]).
    pub fn removed_ahead(&self, device: DeviceId) -> bool {
        self.ahead.contains_key(&device)
    }

    /// Remove `device`, which came in, where that was decided before. Whether it was.
    pub fn remove_ahead(&mut self, device: DeviceId) -> bool {
        let Some(held) = self.devices.get_mut(&device).filter(|held| held.active) else {
            return false;
        };
        let Some((signed, by)) = self.ahead.remove(&device) else {
            return false;
        };
        held.active = false;
        self.append_removal(device, DeviceSetEntryKind::Removal(signed), by);
        true
    }

    /// Removes a device using the enrolled recovery signer. The distinct statement class makes
    /// this path reachable without accepting a recovery key as a device signature.
    pub fn remove_by_recovery(
        &mut self,
        signed: Signed<DeviceSetRecoveryRemoval>,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        if signed.statement.role.is_some() {
            return Err(IdentityError::PolicyInputStale);
        }
        let at = signed.statement.removed_at;
        self.remove_by_recovery_at(signed, signer, at, &[], at)
    }

    /// Apply a role-authorized removal only at its actual sequencing time.
    pub fn remove_by_recovery_at(
        &mut self,
        signed: Signed<DeviceSetRecoveryRemoval>,
        signer: &VerifyingKey,
        at: Timestamp,
        bindings: &[crate::ExternalRoleBinding],
        head: Timestamp,
    ) -> Result<(), IdentityError> {
        crate::known::verify(&signed, signer)?;
        let removal = signed.statement.clone();
        if let Some(role) = &removal.role {
            role.live(bindings, at, head, &rtk_types::SecurityBounds::default())?;
        }
        let expected = match &removal.role {
            Some(role) => {
                Some(self.role_for(role, &crate::RecoveryAction::Remove(removal.device), at)?)
            }
            None => self.codes.current(),
        };
        if removal.principal != self.principal || expected != Some(*signer) {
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
        self.append_removal(
            removal.device,
            DeviceSetEntryKind::RecoveryRemoval(signed),
            Admitter::RecoverySigner(self.principal),
        );
        Ok(())
    }

    fn append_removal(
        &mut self,
        removed: DeviceId,
        kind: DeviceSetEntryKind,
        admitted_by: Admitter,
    ) {
        if let Some(device) = self.devices.get_mut(&removed) {
            device.entries.push(self.entries.len());
        }
        self.entries.push(DeviceSetEntry {
            kind,
            admitted_by,
            position: self.entries.len() as u64,
        });
    }

    fn require_unused(&self, key: &VerifyingKey) -> Result<(), IdentityError> {
        if self.keys.contains_key(key) {
            return Err(IdentityError::DeviceSetConflict);
        }
        Ok(())
    }

    /// Claim only after checking the transition, including for a removed device.
    pub(crate) fn claim(
        &mut self,
        device: DeviceId,
        key: VerifyingKey,
    ) -> Result<(), IdentityError> {
        self.require_unused(&key)?;
        self.keys.insert(key, device);
        Ok(())
    }

    /// Start a standalone chain at the controller set from the authenticated credential.
    pub fn with_enrolled_controllers(
        mut self,
        credential: &PrincipalCredential,
    ) -> Result<Self, IdentityError> {
        if credential.principal_id != self.principal || self.entries.len() != 1 {
            return Err(IdentityError::NotAdmitted);
        }
        self.objection_windows
            .clone_from(&credential.objection_windows);
        self.recovery_receipts
            .clone_from(&credential.recovery_receipts);
        self.certified_roles.clone_from(&credential.external_roles);
        self.enrolled_controllers
            .clone_from(&credential.controller_set);
        Ok(self)
    }

    /// The pinned org root with which this chain checks what the identity authority signed.
    pub fn history_root(&self) -> Option<&crate::OrgRoot> {
        self.history_root.as_ref()
    }

    /// A standalone chain uses the same pinned org root as a journal reader
    /// to authenticate a settled controller set (§4.6).
    pub fn with_history_root(mut self, root: &crate::OrgRoot) -> Self {
        self.history_root = Some(root.clone());
        self
    }

    /// Require an active device and either the predecessor or the controller change threshold.
    pub fn rotate_recovery_key(
        &mut self,
        signed: Signed<RecoveryKeyRotation>,
        device_signature: Signature,
        signer: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let rotation = &signed.statement;
        if let Some(binding) = &rotation.backup_key
            && (binding.statement.principal != self.principal
                || binding.statement.code.is_some()
                || binding.verify(&rotation.new_key).is_err())
        {
            return Err(IdentityError::SignatureInvalid);
        }
        if rotation.principal != self.principal {
            return Err(IdentityError::NotAdmitted);
        }
        let admitted_by = self
            .active_with(signer)
            .map(Admitter::Device)
            .ok_or(IdentityError::NotAdmitted)?;
        if !self.code_may_follow(rotation) {
            return Err(IdentityError::DeviceSetConflict);
        }
        let recovery_key = self.codes.current().ok_or(IdentityError::NotAdmitted)?;
        if rotation.old_key.is_some_and(|old| old != recovery_key) {
            return Err(IdentityError::NotAdmitted);
        }
        if let Some(role) = &rotation.role {
            if role.mandate.next != Some(rotation.new_key)
                || rotation.controllers.is_some()
                || matches!(role.mandate.action, crate::RecoveryAction::Object(_))
            {
                return Err(IdentityError::PolicyDenied);
            }
            let delegate = self.role_for(role, &role.mandate.action, rotation.rotated_at)?;
            crate::known::verify(&signed, &delegate)?;
        } else if let Some(proof) = &rotation.controllers {
            let enrolled = self
                .enrolled_controllers
                .as_ref()
                .ok_or(IdentityError::NotAdmitted)?;
            proof.verify(
                rotation,
                enrolled,
                self.history_root.as_ref(),
                &self.active_device_keys().collect::<Vec<_>>(),
            )?;
            crate::known::verify(&signed, &rotation.new_key)?;
        } else {
            crate::known::verify(&signed, &recovery_key)?;
        }
        crate::known::signed(
            signer,
            DEVICE_SET_RECOVERY_KEY_ROTATION,
            rotation,
            &device_signature,
        )?;
        self.codes.record(rotation, self.entries.len());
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

    /// Whether `rotation` follows the current signer and names a previously unused key.
    pub fn code_may_follow(&self, rotation: &RecoveryKeyRotation) -> bool {
        self.codes.may_follow(rotation)
    }

    /// Applies a low-key device rotation only when the current authenticated device key is the
    /// old key named by the signed continuity record.
    pub fn apply_device_key_rotation(
        &mut self,
        rotation: crate::rotation::DeviceKeyRotation,
    ) -> Result<(), IdentityError> {
        rotation.verify(self.principal())?;
        let Some(device) = self.devices.get(&rotation.device) else {
            return Err(IdentityError::NotAdmitted);
        };
        if !device.active || device.current_key != rotation.old_key {
            return Err(IdentityError::NotAdmitted);
        }

        if rotation.rotated_at <= device.keyed_at {
            return Err(IdentityError::DeviceSetConflict);
        }
        self.claim(rotation.device, rotation.new_key)?;
        let device = self
            .devices
            .get_mut(&rotation.device)
            .ok_or(IdentityError::NotAdmitted)?;
        device.current_key = rotation.new_key;
        device.keyed_at = rotation.rotated_at;
        device.entries.push(self.entries.len());
        self.entries.push(DeviceSetEntry {
            admitted_by: Admitter::Device(rotation.device),
            kind: DeviceSetEntryKind::DeviceKeyRotation(rotation),
            position: self.entries.len() as u64,
        });
        Ok(())
    }

    /// Whether `device` has `key` or had it.
    pub fn had(&self, device: DeviceId, key: &VerifyingKey) -> bool {
        self.device_with(key) == Some(device)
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
        let there = match &self.sequenced {
            None => device_record.certificate.issued_at <= at.at,
            // One that the journal does not hold is older than the journal. The entry that lets a
            // device in can already be signed by it.
            Some(sequenced) => (device_record.entries.first())
                .and_then(|entry| sequenced.get(&(*entry as u64)))
                .is_none_or(|journaled| *journaled <= at.position),
        };
        if !first && !there {
            return None;
        }
        let mut key = device_record.certificate.device_key;
        for entry in self.about(device) {
            if let DeviceSetEntryKind::DeviceKeyRotation(rotation) = &entry.kind
                && self.in_force(entry, rotation.rotated_at, at)
            {
                key = rotation.new_key;
            }
        }
        Some(key)
    }

    /// Every key that `device` held at `from` or got since, as far as this set goes.
    pub(crate) fn keys_from(&self, device: DeviceId, from: JournalPoint) -> Vec<KeySince> {
        let Some(record) = self.devices.get(&device) else {
            return Vec::new();
        };
        let mut first = record.certificate.device_key;
        let mut later = Vec::new();
        for index in &record.entries {
            let entry = &self.entries[*index];
            if let DeviceSetEntryKind::DeviceKeyRotation(rotation) = &entry.kind {
                if self.in_force(entry, rotation.rotated_at, from) {
                    first = rotation.new_key;
                } else {
                    later.push(KeySince {
                        device,
                        key: rotation.new_key,
                        entry: Some(*index),
                        held: true,
                    });
                }
            }
        }
        later.insert(
            0,
            KeySince {
                device,
                key: first,
                entry: None,
                held: self.device_key_at(device, from).is_some(),
            },
        );
        later
    }

    /// Whether its device held `key` at some time from where [`Self::keys_from`] looked to `to`.
    pub(crate) fn held_by(&self, key: &KeySince, to: JournalPoint) -> bool {
        match key.entry.and_then(|index| self.entries.get(index)) {
            Some(entry) => match &entry.kind {
                DeviceSetEntryKind::DeviceKeyRotation(rotation) => {
                    self.in_force(entry, rotation.rotated_at, to)
                }
                _ => false,
            },
            None => key.held || self.device_key_at(key.device, to) == Some(key.key),
        }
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
        let through = match admitted_by {
            Admitter::RecoverySigner(_) => Some(id),
            Admitter::Device(admitter) => self.recovered_through(admitter),
            Admitter::OrgEnrollment(_) => None,
        };
        self.claim(id, certificate.device_key)?;
        let mut device = Device::new(certificate, through, self.codes.current());
        device.entries.push(self.entries.len());
        self.devices.insert(id, device);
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
    if credential.home_nonce.is_some() && credential.require_home().is_err() {
        return Err(IdentityError::SignatureInvalid);
    }
    if credential.org != root.org()
        || now < credential.issued_at
        || now >= credential.expiry
        || credential.expiry <= credential.issued_at
        || !credential.objection_windows.is_valid()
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
