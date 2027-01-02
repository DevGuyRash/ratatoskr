//! The principal identity journal (§4.5, §4.6, §12.9, F1, §19).
//!
//! Controller-set changes, one-key high-risk statements, every veto of them, and every
//! recovery or re-issuance event are authority events, committed journal-first under the
//! principal's scope by the principal's sequencer. The sequencer's journal position orders them
//! and its sequencing time starts each objection window; no signer timestamp does.
//!
//! [`replay_identity`] runs that journal through the evaluators this crate already owns
//! ([`evaluate_controller_change`], [`evaluate_high_risk_statement`], [`evaluate_recovery`]) and
//! returns the controller set in force and the state of every statement and recovery event at
//! `now`. It is the only window lifecycle and adds no decision rule of its own beyond ordering:
//! a set change takes effect at its sequencing time on path 1 and at its window's end on path 2,
//! and a change whose base version was superseded meanwhile is refused by the evaluator.
//!
//! Controller-signed statements travel as `AuthorityEvent::ControllerSetChange` (a statement
//! awaiting or claiming effect) and `AuthorityEvent::ControllerVeto`. Everything else a
//! principal's devices, recovery signer or identity authority signs about a pending change
//! travels as one [`IdentityRecord`] inside `AuthorityEvent::IdentityRecord`.

use std::collections::{BTreeMap, BTreeSet};

use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{
    Admitter, AuthorityEvent, ControllerKeyId, ControllerSet, ControllerStatementBody,
    DeviceCertificate, Signed, SignedControllerStatement, Statement,
};
use rtk_types::{DeviceId, DurationMs, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::controller::{
    ControllerEvaluation, ControllerSetHistory, DeviceControllerVeto, IdentityAuthorityVeto,
    PendingChange, RecoveryControllerVeto, StatementEvaluation, StatementRisk,
    effective_without_window, evaluate_controller_change, evaluate_high_risk_statement,
    objection_window_end, statement_risk, valid_controller_signers,
};
use crate::controller_recovery::RecoveredControllers;
use crate::core::{DeviceSet, DeviceSetEntry, DeviceSetEntryKind, JournalPoint};
use crate::error::IdentityError;
use crate::external::{BindingRevocation, BindingRevocationProof};
use crate::handles::ExternalRoleBinding;
use crate::objections::JournalIndex;
use crate::org::{IdentityAuthorityKeyCertificate, OrgRoot};
use crate::recovery::{
    RecoveryAuthority, RecoveryDecision, RecoveryEvent, RecoveryEventKind, RecoveryLossCase,
    authorize_recovery, decided, objection_to, recovery_device_replacement_event, recovery_event,
};
use crate::separation::{CustodyRecords, DeviceCustodian, DeviceStanding, SignedOrgCustody};
use crate::settlement::RecoverySettlement;

/// Bounds for decoding an identity record received from a sequencer or a peer.
const RECORD_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 64 * 1024,
    max_depth: 16,
    max_seq_len: 256,
};

/// A recovery announcement signed by the device its loss case names.
pub const RECOVERY_ANNOUNCEMENT_DEVICE: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-announcement.device",
    KeyClass::Device,
);
/// A re-issuance or controller-set re-establishment announced by the identity authority.
pub const RECOVERY_ANNOUNCEMENT_AUTHORITY: StatementClass = StatementClass::new(
    "ratatoskr.identity.recovery-announcement.authority",
    KeyClass::IdentityAuthority,
);

/// A principal's expulsion by the identity authority of its org.
pub const EXPULSION: StatementClass =
    StatementClass::new("ratatoskr.identity.expulsion", KeyClass::IdentityAuthority);

/// The identity authority of `org` expels a principal it certified (§4.1, §4.7). It is final, and
/// it is the word on which the members of a space remove the principal's devices from it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expulsion {
    /// When present only this device leaves. Absence preserves the signed principal decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceId>,
    /// Who is expelled.
    pub principal: PrincipalId,
    /// The org that expels them.
    pub org: OrgId,
    /// When the authority decided it; displayed only.
    pub at: Timestamp,
}

impl Statement for Expulsion {
    fn statement_class(&self) -> StatementClass {
        EXPULSION
    }
}

impl Expulsion {
    /// The exact scope of this signed decision (§4.7).
    pub fn target(&self) -> rtk_proto::RevocationTarget {
        match self.device {
            Some(device) => rtk_proto::RevocationTarget::Device {
                principal: self.principal,
                device,
            },
            None => rtk_proto::RevocationTarget::Principal(self.principal),
        }
    }

    /// Verify that the key which `authority` names signed it, and that `root` certifies that key at
    /// `now`: a Remove cannot be taken back, so no key counts that the org gave up since.
    pub fn verify(
        signed: &Signed<Self>,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if signed.statement.org != root.org() || authority.org != root.org() {
            return Err(IdentityError::PolicyDenied);
        }
        authority.verify(root, now)?;
        signed
            .verify(&authority.key)
            .map(|_| ())
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// Who signs a recovery announcement (§4.6 loss-case table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnnouncementSigner {
    /// The surviving device that approved a replacement, or the device the recovery signer
    /// admitted.
    Device(DeviceId),
    /// The identity authority, after its re-identification procedure.
    Authority,
}

/// A recovery or re-issuance event, announced so its objection window can run (§4.6). It
/// carries no time the window could use: the window starts when the sequencer journals it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAnnouncement {
    /// The principal recovered or re-issued.
    pub principal: PrincipalId,
    /// The member-visible event kind.
    pub kind: RecoveryEventKind,
    /// The signer the loss case authorizes.
    pub signer: AnnouncementSigner,
    /// The device that joined: the replacement, or the device the recovery signer admitted.
    pub device: Option<DeviceId>,
    /// The surviving device that approved a replacement.
    pub approving_device: Option<DeviceId>,
    /// The device a replacement removed.
    pub removed_device: Option<DeviceId>,
    /// Home nonce reserved for a new principal by a re-issuance. Its ID is
    /// `PrincipalCredential::id_for_home(org, nonce)`. Older announcements
    /// lack this opening and require the authority's original reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<[u8; 16]>,
    /// The org named in re-issuance and re-establishment text.
    pub org: Option<OrgId>,
    /// The controller set the identity authority re-establishes after a contested change, or the
    /// one a recovery brings (§12.9).
    pub controller_set: Option<ControllerSet>,
    /// A signer up to a minute ahead can delay the deadline by that amount.
    pub proposed_at: Timestamp,
}

impl Statement for RecoveryAnnouncement {
    fn statement_class(&self) -> StatementClass {
        match self.signer {
            AnnouncementSigner::Device(_) => RECOVERY_ANNOUNCEMENT_DEVICE,
            AnnouncementSigner::Authority => RECOVERY_ANNOUNCEMENT_AUTHORITY,
        }
    }
}

impl RecoveryAnnouncement {
    /// What the device `certificate` admits announces about its own recovery with the recovery
    /// signer. It is dated by the certificate, so the same admission always announces the same.
    pub fn recovered(certificate: &DeviceCertificate) -> Self {
        Self {
            principal: certificate.principal,
            kind: RecoveryEventKind::RecoveredWithRecoveryKey,
            signer: AnnouncementSigner::Device(certificate.device),
            device: Some(certificate.device),
            approving_device: None,
            removed_device: None,
            replacement: None,
            org: None,
            controller_set: None,
            proposed_at: certificate.issued_at,
        }
    }

    /// The same, of a recovery that also brings `set` as the controllers.
    pub fn recovered_with(certificate: &DeviceCertificate, set: ControllerSet) -> Self {
        Self {
            controller_set: Some(set),
            ..Self::recovered(certificate)
        }
    }

    /// Check that `signed` is that announcement, signed by the device `certificate` admits, with
    /// the `controllers` it says it brings.
    pub fn of_recovered(
        signed: &Signed<Self>,
        certificate: &DeviceCertificate,
        controllers: Option<&RecoveredControllers>,
    ) -> Result<(), IdentityError> {
        let expected = match controllers {
            Some(controllers) => {
                controllers.check(certificate)?;
                Self::recovered_with(certificate, controllers.named.statement.set.clone())
            }
            None => Self::recovered(certificate),
        };
        if certificate.admitted_by != Admitter::RecoverySigner(certificate.principal)
            || signed.statement != expected
        {
            return Err(IdentityError::PolicyDenied);
        }
        crate::known::verify(signed, &certificate.device_key)
    }

    /// Verify the announcement journaled at `journaled` under the authority its loss case names
    /// and build the event whose objection window starts at its sequencing time (§4.6).
    ///
    /// - A replacement is signed by the surviving device that admitted the new device.
    /// - A recovery-key recovery is signed by the device the recovery signer admitted.
    /// - A re-issuance or a controller-set re-establishment is signed by an identity-authority
    ///   key certified by the pinned org root at the sequencing time.
    pub fn verify(
        signed: &Signed<Self>,
        device_set: &DeviceSet,
        authority: Option<(&IdentityAuthorityKeyCertificate, &OrgRoot)>,
        journaled: JournalPoint,
        window: DurationMs,
    ) -> Result<RecoveryEvent, IdentityError> {
        let sequenced_at = journaled.at;
        let announcement = &signed.statement;
        let principal = announcement.principal;
        if principal != device_set.principal() {
            return Err(IdentityError::NotAdmitted);
        }
        if let Some(replacement) = announcement.replacement
            && (announcement.kind != RecoveryEventKind::IdentityReissued
                || announcement.device.is_some()
                || announcement.org.is_none_or(|org| {
                    rtk_proto::PrincipalCredential::id_for_home(org, replacement) == principal
                }))
        {
            return Err(IdentityError::PolicyDenied);
        }
        let proposed_at = announcement.proposed_at;
        match (announcement.kind, announcement.signer) {
            (RecoveryEventKind::NewDevice, AnnouncementSigner::Device(approver)) => {
                authorize_recovery(
                    RecoveryLossCase::ReplaceDevice,
                    RecoveryAuthority::SurvivingDevice(approver),
                )?;
                if announcement.approving_device != Some(approver) {
                    return Err(IdentityError::PolicyDenied);
                }
                // The key the approving device held where the announcement was journaled: a
                // rotation journaled after it never takes back what it signed (§4.5).
                let approving = device_set
                    .device_key_at(approver, journaled)
                    .ok_or(IdentityError::NotAdmitted)?;
                crate::known::verify(signed, &approving)?;
                let replacement = announcement.device.ok_or(IdentityError::Invalid(
                    "replacement announcement names no device",
                ))?;
                let admitted = device_set
                    .device(replacement)
                    .ok_or(IdentityError::NotAdmitted)?;
                if admitted.certificate().admitted_by != Admitter::Device(approver) {
                    return Err(IdentityError::PolicyDenied);
                }
                match announcement.removed_device {
                    Some(removed) => recovery_device_replacement_event(
                        principal,
                        replacement,
                        approver,
                        removed,
                        announcement.org,
                        proposed_at,
                        sequenced_at,
                        window,
                    ),
                    None => {
                        let mut event = recovery_event(
                            principal,
                            RecoveryEventKind::NewDevice,
                            Some(replacement),
                            announcement.org,
                            proposed_at,
                            sequenced_at,
                            window,
                        )?;
                        event.approving_device = Some(approver);
                        Ok(event)
                    }
                }
            }
            (RecoveryEventKind::RecoveredWithRecoveryKey, AnnouncementSigner::Device(device)) => {
                authorize_recovery(
                    RecoveryLossCase::RecoverySigner,
                    RecoveryAuthority::RecoverySigner,
                )?;
                if announcement.device != Some(device) {
                    return Err(IdentityError::PolicyDenied);
                }
                let recovered = device_set
                    .device(device)
                    .ok_or(IdentityError::NotAdmitted)?;
                if recovered.certificate().admitted_by != Admitter::RecoverySigner(principal) {
                    return Err(IdentityError::PolicyDenied);
                }
                let key = device_set
                    .device_key_at(device, journaled)
                    .ok_or(IdentityError::NotAdmitted)?;
                crate::known::verify(signed, &key)?;
                recovery_event(
                    principal,
                    RecoveryEventKind::RecoveredWithRecoveryKey,
                    Some(device),
                    announcement.org,
                    proposed_at,
                    sequenced_at,
                    window,
                )
            }
            (
                kind @ (RecoveryEventKind::IdentityReissued
                | RecoveryEventKind::ControllerSetReestablished),
                AnnouncementSigner::Authority,
            ) => {
                let case = if kind == RecoveryEventKind::IdentityReissued {
                    RecoveryLossCase::Reissue
                } else {
                    RecoveryLossCase::ControllerSet
                };
                authorize_recovery(case, RecoveryAuthority::IdentityAuthority)?;
                if kind == RecoveryEventKind::ControllerSetReestablished
                    && announcement.controller_set.is_none()
                {
                    return Err(IdentityError::Invalid(
                        "re-establishment names no controller set",
                    ));
                }
                let (certificate, root) = authority.ok_or(IdentityError::PolicyInputStale)?;
                if certificate.org != root.org()
                    || (announcement.replacement.is_some()
                        && announcement.org != Some(certificate.org))
                {
                    return Err(IdentityError::PolicyDenied);
                }
                root.vouched(certificate, sequenced_at)?;
                signed
                    .verify(&certificate.key)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                recovery_event(
                    principal,
                    kind,
                    announcement.device,
                    announcement.org,
                    proposed_at,
                    sequenced_at,
                    window,
                )
            }
            _ => Err(IdentityError::PolicyDenied),
        }
    }
}

/// A journaled identity record that is not a controller-signed statement (§4.6, §12.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum IdentityRecord {
    /// Replacement authority signature for an earlier entry (§18.6).
    /// This record itself never opens a second window.
    Recertified {
        /// The owner of the original journal.
        principal: PrincipalId,
        /// A canonical carried decision including the original receipt fields.
        #[serde(with = "serde_bytes")]
        decision: Vec<u8>,
    },
    /// A device of the principal vetoes a pending statement or recovery event.
    DeviceVeto(Signed<DeviceControllerVeto>),
    /// The principal's recovery signer vetoes a pending statement or recovery event.
    RecoveryVeto(Signed<RecoveryControllerVeto>),
    /// The identity authority vetoes a one-key set's change; nobody else can (§12.9).
    AuthorityVeto {
        /// The veto.
        veto: Signed<IdentityAuthorityVeto>,
        /// The authority key that signed it, certified by the org root.
        authority: IdentityAuthorityKeyCertificate,
    },
    /// A recovery or re-issuance event opening an objection window (§4.6).
    #[serde(deserialize_with = "recovery_fields")]
    Recovery {
        /// The announcement.
        announcement: Signed<RecoveryAnnouncement>,
        /// The authority key for an authority-signed announcement.
        authority: Option<IdentityAuthorityKeyCertificate>,
        /// The certificate the recovery signer signed for the device it recovered the
        /// principal to, so every device and member that had not seen that admission records
        /// it, checked against the recovery signer it holds, before checking the announcement.
        certificate: Option<Signed<DeviceCertificate>>,
        /// The controllers the recovery brings. Omitted where it brings none, as in records from
        /// before it could.
        #[serde(skip_serializing_if = "Option::is_none")]
        controllers: Option<RecoveredControllers>,
        /// How the recovery uses its code up. Every announcement by a device that a recovery signer
        /// admitted has it.
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<SpentCode>,
    },
    /// The two-way attestation evidence of a role binding, journaled before the controller
    /// statement that authorizes it, so every device of the principal installs the same binding
    /// when that statement takes effect (§4.11).
    BindingEvidence {
        /// The principal.
        principal: PrincipalId,
        /// The digest of the `RoleBinding` statement it is the evidence for.
        statement: [u8; 32],
        /// The evidence.
        evidence: crate::external::BindingEvidence,
    },
    /// The revocation of a role binding, in effect from its sequencing time (§4.7, §4.11).
    BindingRevocation {
        /// Its authorization.
        proof: crate::external::BindingRevocationProof,
        /// What it revokes, and from when the key's statements are suspect.
        revocation: crate::external::BindingRevocation,
    },
    /// A change of the principal's device set (§4.1), signed as the device-set chain requires,
    /// so every device of the principal and its identity authority apply the same changes in
    /// journal order.
    DeviceSet(DeviceSetChange),
    /// What a device states about the controller keys it holds and the machine it runs on
    /// (§12.9), which its org's identity authority and every peer decide a class from.
    DeviceStanding(Signed<DeviceStanding>),
    /// A device and the recovery code together remove another device, which settles a contested
    /// recovery and puts a new code in force (§4.6, §4.11).
    Settlement(Box<RecoverySettlement>),
    /// The identity authority's statement of the controller keys its services hold (§25 F1).
    OrgCustody(SignedOrgCustody),
    /// The custodian of one of the principal's devices, for the principal's identity authority to
    /// publish in KT (§7.11, §25 F2).
    Custodian(Signed<DeviceCustodian>),
    /// The declaration the principal's org signed about one of its devices (§12.1, §12.6). Its
    /// terms are policy's; this crate carries the bytes, and their reader checks the signature.
    Posture {
        /// The principal.
        principal: PrincipalId,
        /// A separately verifiable public decision, independent of the declaration.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        status: Option<Box<Signed<crate::ControllerStatus>>>,
        /// The signed declaration.
        #[serde(with = "serde_bytes")]
        declaration: Vec<u8>,
    },
    /// The identity authority renewed the principal's credential (§4.1). It changes nothing but
    /// how long the principal stays certified, so it bears on no statement and no window.
    Renewal(crate::renewal::CredentialRenewal),
    /// The identity authority expelled the principal (§4.7).
    Expulsion {
        /// The expulsion.
        expulsion: Signed<Expulsion>,
        /// The authority key that signed it, certified by the org root.
        authority: IdentityAuthorityKeyCertificate,
    },
}

/// The change to the next recovery code, in the announcement of the recovery that used the last one
/// (§4.6): whoever reads of the device puts the next code in force with it, and nothing that stops in
/// between leaves the used one good.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpentCode {
    /// The recovery signer that admitted the device.
    pub signer: rtk_crypto::VerifyingKey,
    /// Its rotation to the key of the next code.
    pub rotation: Signed<crate::core::RecoveryKeyRotation>,
    /// The new device's signature over the rotation.
    pub device_signature: rtk_crypto::Signature,
}

impl SpentCode {
    /// Check that one recovery signer admitted the device of `certificate` and handed over to the
    /// next, and that the device agreed. Whether it is the signer in force only a reader of the
    /// device set can tell.
    pub fn check(&self, certificate: &Signed<DeviceCertificate>) -> Result<(), IdentityError> {
        let device = &certificate.statement;
        let rotation = &self.rotation.statement;
        if rotation.principal != device.principal
            || device.admitted_by != Admitter::RecoverySigner(device.principal)
        {
            return Err(IdentityError::PolicyDenied);
        }
        if rotation.controllers.is_some()
            || rotation.role.as_ref().is_some_and(|role| {
                role.mandate.delegate != self.signer
                    || !matches!(&role.mandate.action, crate::RecoveryAction::Admit(cert) if cert.as_ref() == device)
                    || role.mandate.next != Some(rotation.new_key)
            })
        {
            return Err(IdentityError::PolicyDenied);
        }
        crate::known::verify(certificate, &self.signer)?;
        crate::known::verify(&self.rotation, &self.signer)?;
        crate::known::signed(
            &device.device_key,
            crate::core::DEVICE_SET_RECOVERY_KEY_ROTATION,
            rotation,
            &self.device_signature,
        )
    }
}

type RecoveryFields = (
    Signed<RecoveryAnnouncement>,
    Option<IdentityAuthorityKeyCertificate>,
    Option<Signed<DeviceCertificate>>,
    Option<RecoveredControllers>,
    Option<SpentCode>,
);
/// The fields of [`IdentityRecord::Recovery`], with or without its newer ones.
fn recovery_fields<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<RecoveryFields, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        announcement: Signed<RecoveryAnnouncement>,
        authority: Option<IdentityAuthorityKeyCertificate>,
        certificate: Option<Signed<DeviceCertificate>>,
        #[serde(default)]
        controllers: rtk_proto::compat::Newer<Option<RecoveredControllers>>,
        #[serde(default)]
        code: rtk_proto::compat::Newer<Option<SpentCode>>,
    }
    let fields: Fields = rtk_proto::compat::fields(deserializer)?;
    Ok((
        fields.announcement,
        fields.authority,
        fields.certificate,
        fields.controllers.0,
        fields.code.0,
    ))
}

/// A change of a principal's device set: each is signed by a device already in the set or by
/// the principal's recovery signer (§4.1, §4.3, §4.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceSetChange {
    /// A device admitted to the set.
    Admitted {
        /// Evidence supplied by the admitted device.
        proof: crate::DeviceProof,
        /// Its certificate.
        certificate: Signed<DeviceCertificate>,
        /// The key that signed it: the admitting device's, or the recovery signer's.
        signer: rtk_crypto::VerifyingKey,
    },
    /// A device removed from the set.
    Removed {
        /// The removal.
        removal: Signed<crate::core::DeviceSetRemoval>,
        /// The key that signed it.
        signer: rtk_crypto::VerifyingKey,
    },
    /// A device rotated its key, both keys signing the transition (§4.5): continuity of the
    /// holder, shown to members as a low-key event.
    KeyRotated {
        /// The principal.
        principal: PrincipalId,
        /// The transition, signed by both keys.
        rotation: crate::rotation::DeviceKeyRotation,
    },
    /// The recovery signer rotated, with its previous key and an active device's approval.
    RecoveryRotated {
        /// The rotation, signed by the previous recovery signer.
        rotation: Signed<crate::core::RecoveryKeyRotation>,
        /// The approving device's signature over it.
        device_signature: rtk_crypto::Signature,
        /// The approving device's key.
        signer: rtk_crypto::VerifyingKey,
    },
    /// The first recovery signer, bound by the principal's first device while it was alone (§4.6).
    /// Its place in the journal says that, never the date its signer chose.
    RecoveryBound {
        /// The binding, signed by the first device.
        binding: Signed<crate::core::RecoveryBinding>,
    },
}

impl DeviceSetChange {
    /// The principal whose set it changes.
    pub fn principal(&self) -> PrincipalId {
        match self {
            Self::Admitted { certificate, .. } => certificate.statement.principal,
            Self::Removed { removal, .. } => removal.statement.principal,
            Self::KeyRotated { principal, .. } => *principal,
            Self::RecoveryRotated { rotation, .. } => rotation.statement.principal,
            Self::RecoveryBound { binding } => binding.statement.principal,
        }
    }

    /// The signature that tells this from every other change: only its signer can make another change
    /// with the same one.
    pub fn signature(&self) -> rtk_crypto::Signature {
        match self {
            Self::Admitted { certificate, .. } => certificate.signature,
            Self::Removed { removal, .. } => removal.signature,
            Self::KeyRotated { rotation, .. } => rotation.old_signature,
            Self::RecoveryRotated { rotation, .. } => rotation.signature,
            Self::RecoveryBound { binding } => binding.signature,
        }
    }

    /// The device key that signed this, where it lets another device in, removes one or changes the
    /// recovery code. None of these counts from a device whose recovery is contested
    /// ([`ContestedDevices`]).
    pub fn decided_with(&self) -> Option<&rtk_crypto::VerifyingKey> {
        match self {
            Self::Admitted { signer, .. }
            | Self::Removed { signer, .. }
            | Self::RecoveryRotated { signer, .. } => Some(signer),
            Self::KeyRotated { .. } | Self::RecoveryBound { .. } => None,
        }
    }

    /// Whether this journals the device-set chain entry `kind`: the same admission, key rotation,
    /// removal or recovery-signer rotation.
    pub(crate) fn journals(&self, kind: &DeviceSetEntryKind) -> bool {
        match (self, kind) {
            (Self::Admitted { certificate, .. }, DeviceSetEntryKind::Certificate(held)) => {
                certificate == held
            }
            (Self::KeyRotated { rotation, .. }, DeviceSetEntryKind::DeviceKeyRotation(held)) => {
                rotation == held
            }
            (Self::Removed { removal, .. }, DeviceSetEntryKind::Removal(held)) => removal == held,
            (
                Self::RecoveryRotated {
                    rotation,
                    device_signature,
                    ..
                },
                DeviceSetEntryKind::RecoveryKeyRotation {
                    recovery,
                    device_signature: held,
                },
            ) => rotation == recovery && device_signature == held,
            _ => false,
        }
    }
}

impl IdentityRecord {
    /// The principal the record is about.
    pub fn principal(&self) -> PrincipalId {
        match self {
            Self::DeviceVeto(veto) => veto.statement.principal,
            Self::RecoveryVeto(veto) => veto.statement.principal,
            Self::AuthorityVeto { veto, .. } => veto.statement.principal,
            Self::Recovery { announcement, .. } => announcement.statement.principal,
            Self::Recertified { principal, .. } | Self::BindingEvidence { principal, .. } => {
                *principal
            }
            Self::BindingRevocation { revocation, .. } => revocation.principal,
            Self::DeviceSet(change) => change.principal(),
            Self::DeviceStanding(standing) => standing.statement.principal,
            Self::Settlement(settlement) => settlement.principal(),
            Self::OrgCustody(custody) => custody.custody.statement.principal,
            Self::Custodian(custodian) => custodian.statement.principal,
            Self::Posture { principal, .. } => *principal,
            Self::Renewal(renewal) => renewal.credential.statement.principal_id,
            Self::Expulsion { expulsion, .. } => expulsion.statement.principal,
        }
    }

    /// Whether this is, or could be taken for, the announcement of a recovery with the recovery code
    /// (§4.6), which the principal's identity authority alone journals. Its kind says so, or anything it
    /// brings: a surviving device that announces a replacement sends none of that.
    pub fn is_recovery_by_code(&self) -> bool {
        matches!(self, Self::Recovery { announcement, certificate, controllers, code, .. }
            if announcement.statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
                || certificate.is_some()
                || controllers.is_some()
                || code.is_some())
    }

    /// The digest a veto names; `None` for any other record.
    pub fn target(&self) -> Option<[u8; 32]> {
        match self {
            Self::DeviceVeto(veto) => Some(veto.statement.change),
            Self::RecoveryVeto(veto) => Some(veto.statement.change),
            Self::AuthorityVeto { veto, .. } => Some(veto.statement.change),
            Self::Recovery { .. }
            | Self::Recertified { .. }
            | Self::BindingEvidence { .. }
            | Self::BindingRevocation { .. }
            | Self::DeviceSet(_)
            | Self::DeviceStanding(_)
            | Self::OrgCustody(_)
            | Self::Custodian(_)
            | Self::Posture { .. }
            | Self::Renewal(_)
            | Self::Expulsion { .. }
            | Self::Settlement(_) => None,
        }
    }

    /// The canonical encoding carried in `AuthorityEvent::IdentityRecord`.
    pub fn encode(&self) -> Result<Vec<u8>, IdentityError> {
        rtk_codec::to_vec(self).map_err(|_| IdentityError::Invalid("identity record encoding"))
    }

    /// Decode a record within bounds; anything else is malformed input, never a panic.
    pub fn decode(bytes: &[u8]) -> Result<Self, IdentityError> {
        rtk_codec::from_slice_with_limits(bytes, RECORD_LIMITS)
            .map_err(|_| IdentityError::Invalid("identity record"))
    }
}

/// One principal identity event as the sequencer journals it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum IdentityEvent {
    /// A controller statement awaiting or claiming effect: a set change or a high-risk
    /// statement.
    Statement(SignedControllerStatement),
    /// A veto signed by controller keys.
    ControllerVeto(SignedControllerStatement),
    /// Device, recovery-signer and identity-authority vetoes, and recovery events.
    Record(IdentityRecord),
}

impl IdentityEvent {
    /// The identity event an authority event carries, or `None` for any other authority event.
    /// A statement that does not belong under its variant is malformed.
    pub fn from_authority(event: &AuthorityEvent) -> Result<Option<Self>, IdentityError> {
        Ok(Some(match event {
            AuthorityEvent::ControllerSetChange(statement) => {
                if matches!(
                    statement.statement.body,
                    ControllerStatementBody::Veto { .. }
                ) {
                    return Err(IdentityError::Invalid("veto journaled as a statement"));
                }
                Self::Statement(statement.clone())
            }
            AuthorityEvent::ControllerVeto(statement) => {
                if !matches!(
                    statement.statement.body,
                    ControllerStatementBody::Veto { .. }
                ) {
                    return Err(IdentityError::Invalid("statement journaled as a veto"));
                }
                Self::ControllerVeto(statement.clone())
            }
            AuthorityEvent::IdentityRecord { principal, record } => {
                let record = IdentityRecord::decode(record)?;
                if record.principal() != *principal {
                    return Err(IdentityError::Invalid("identity record principal"));
                }
                Self::Record(record)
            }
            _ => return Ok(None),
        }))
    }

    /// The authority event that journals this identity event. Whoever reads the journal learns of a
    /// sealed consent that there is one, so its opening stays behind here (§3.3).
    pub fn to_authority(&self) -> Result<AuthorityEvent, IdentityError> {
        Ok(match self {
            Self::Statement(statement) => AuthorityEvent::ControllerSetChange(statement.closed()),
            Self::ControllerVeto(statement) => AuthorityEvent::ControllerVeto(statement.clone()),
            Self::Record(record) => AuthorityEvent::IdentityRecord {
                principal: record.principal(),
                record: record.encode()?,
            },
        })
    }

    /// The principal the event is about.
    pub fn principal(&self) -> PrincipalId {
        match self {
            Self::Statement(statement) | Self::ControllerVeto(statement) => {
                statement.statement.principal
            }
            Self::Record(record) => record.principal(),
        }
    }
}

/// An identity event at its journal position and sequencing time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournaledIdentity {
    /// The position in the principal's authority journal.
    pub position: u64,
    /// The sequencer's time for that position.
    pub sequenced_at: Timestamp,
    /// The event.
    pub event: IdentityEvent,
}

/// A [`JournaledIdentity`] as the sequencer holds it, for a record of what was decided from it.
pub type RecordedIdentity = (u64, Timestamp, AuthorityEvent);

impl JournaledIdentity {
    /// The entry as the sequencer holds it.
    pub fn recorded(&self) -> Result<RecordedIdentity, IdentityError> {
        Ok((self.position, self.sequenced_at, self.event.to_authority()?))
    }

    /// Read a recorded entry again.
    pub fn of_recorded(entry: &RecordedIdentity) -> Result<Self, IdentityError> {
        let (position, sequenced_at, event) = entry;
        Ok(Self {
            position: *position,
            sequenced_at: *sequenced_at,
            event: IdentityEvent::from_authority(event)?
                .ok_or(IdentityError::Invalid("recorded entry"))?,
        })
    }

    /// Where it stands in the principal's history.
    pub(crate) fn point(&self) -> JournalPoint {
        JournalPoint {
            at: self.sequenced_at,
            position: self.position,
        }
    }

    /// Whether this only says how something stands, and is journaled again whenever that changes:
    /// the last one in the journal holds, and none opens, closes or decides anything that waits. So
    /// its position alone counts. One that a wrong clock dated neither waits for that day nor puts
    /// the other entries out of order.
    pub(crate) fn states(&self) -> bool {
        matches!(
            self.event,
            IdentityEvent::Record(
                IdentityRecord::DeviceStanding(_)
                    | IdentityRecord::Custodian(_)
                    | IdentityRecord::Posture { .. }
                    | IdentityRecord::Renewal(_)
            )
        )
    }

    /// The key that `device` had in `sequenced`, a set read against this journal, where this entry
    /// stands, for an entry that only states something ([`Self::states`]).
    fn stated_with(
        &self,
        sequenced: &DeviceSet,
        device: DeviceId,
    ) -> Option<rtk_crypto::VerifyingKey> {
        sequenced.device_key_at(
            device,
            JournalPoint {
                at: Timestamp::from_millis(u64::MAX),
                position: self.position,
            },
        )
    }
}

/// The authenticated inputs a replay evaluates against.
#[derive(Clone, Copy)]
pub struct IdentityContext<'a> {
    /// The principal whose journal this is.
    pub owner: PrincipalId,
    /// The controller set before the first journaled change (the credential's set).
    pub initial_set: &'a ControllerSet,
    /// The principal's authenticated device set.
    pub device_set: &'a DeviceSet,
    /// The pinned root of the principal's org, for identity-authority vetoes and announcements.
    pub root: Option<&'a OrgRoot>,
    /// The principal's external-key role bindings, with the revocations recorded here applied.
    /// The replay applies each further revocation where the journal holds it and its proof
    /// authorizes it, so what follows it is decided with the binding revoked.
    pub bindings: &'a [ExternalRoleBinding],
    /// When the KT head the bindings were read at was current.
    pub kt_head_at: Timestamp,
    /// The freshness bound for that head.
    pub kt_max_staleness: DurationMs,
    /// The objection windows (bound-checked by the evaluators).
    pub windows: &'a rtk_proto::ObjectionWindows,
    /// Controller keys with a declared `compromised-since` time (§4.11).
    pub suspect: &'a [(ControllerKeyId, Timestamp)],
    /// The journal positions of the binding revocations recorded here: each was decided against
    /// the journal it followed when it was recorded, and stays in force where the journal holds
    /// it without being decided again, whatever inputs this replay has (§4.11).
    pub recorded: &'a [u64],
    /// The adopted WebAuthn verifier, for passkey controller signatures.
    pub verifier: Option<&'a dyn crate::WebAuthnVerifier>,
}

impl<'a> IdentityContext<'a> {
    /// Replay a supplied device history at the receipt preceding a decision.
    pub(crate) fn for_history(
        device_set: &'a DeviceSet,
        initial_set: &'a ControllerSet,
        root: Option<&'a OrgRoot>,
        at: Timestamp,
    ) -> Self {
        Self {
            owner: device_set.principal(),
            device_set,
            initial_set,
            root,
            bindings: &[],
            kt_head_at: at,
            kt_max_staleness: rtk_types::defaults::KT_MAX_STALENESS,
            windows: &device_set.objection_windows,
            suspect: &[],
            recorded: &[],
            verifier: None,
        }
    }
}

/// Where a journaled controller statement stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatementState {
    /// In effect since `at`: its sequencing time on path 1, its window's end on path 2.
    Applied { at: Timestamp },
    /// Waiting out its objection window; it has no effect and its signers can sign nothing.
    Pending(PendingChange),
    /// A valid, timely veto stopped it.
    Vetoed,
    /// It and a competing change vetoed one another: only re-identification resolves it.
    Deadlocked,
    /// Signed by a key at or after its declared `compromised-since` time: no effect (§4.11).
    Suspect,
    /// The evaluator refused it (bad signature, superseded base version, signer of an open
    /// change, …).
    Refused(IdentityError),
}

/// A journaled controller statement and its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementRecord {
    /// Signatures verified against the set and bindings in force, excluding unverified claims.
    pub verified_signers: Vec<ControllerKeyId>,
    /// The statement.
    pub statement: SignedControllerStatement,
    /// Its digest, which vetoes name.
    pub digest: [u8; 32],
    /// Its journal position.
    pub position: u64,
    /// Its sequencing time.
    pub sequenced_at: Timestamp,
    /// Its state at the replay's `now`.
    pub state: StatementState,
}

impl StatementRecord {
    /// Where the journal holds it.
    fn point(&self) -> JournalPoint {
        JournalPoint {
            at: self.sequenced_at,
            position: self.position,
        }
    }
}

/// Where a journaled recovery event stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryState {
    /// The window is open: the event is broadcast and high-risk rights are withheld.
    WindowOpen { until: Timestamp },
    /// A surviving device or the recovery signer vetoed it.
    Vetoed,
    /// The window closed without a veto.
    Applied { at: Timestamp },
    /// The announcement did not verify.
    Refused(IdentityError),
}

/// A journaled recovery announcement and its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRecord {
    /// The signed announcement.
    pub announcement: Signed<RecoveryAnnouncement>,
    /// Its journal position.
    pub position: u64,
    /// Its sequencing time.
    pub sequenced_at: Timestamp,
    /// The verified event, whose digest vetoes name.
    pub event: Option<RecoveryEvent>,
    /// The controllers it brings once its window closed without an objection, where both the
    /// recovery signer and the device signed them. Without that it recovers the device alone.
    pub controllers: Option<ControllerSet>,
    /// Where the journal holds the first objection to it that counts.
    pub objected: Option<JournalPoint>,
    /// Its state at the replay's `now`.
    pub state: RecoveryState,
}

/// A recovery somebody objected to (§4.6). Until it is settled nobody takes the controllers over by a
/// recovery; what settles it is in [`crate::settlement`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryContest {
    /// The device it brought.
    pub device: DeviceId,
    /// Where the journal holds the objection.
    pub since: JournalPoint,
    /// Where it was settled.
    pub settled: Option<JournalPoint>,
}

impl RecoveryContest {
    /// Whether it stands at `point`.
    fn stands(&self, point: JournalPoint) -> bool {
        self.since.precedes(point) && self.settled.is_none_or(|settled| !settled.precedes(point))
    }
}

/// Where a journaled binding revocation stands (§4.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RevocationState {
    /// Its proof authorizes it at its journal position: the binding is revoked from its
    /// sequencing time.
    Authorized,
    /// The binding it names is not one of the principal's bindings held here: it is decided once
    /// that binding is.
    Unbound,
    /// Its proof does not authorize it, so it revokes nothing.
    Refused(IdentityError),
}

/// A journaled binding revocation and its state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingRevocationRecord {
    /// The authorization it carries.
    pub proof: BindingRevocationProof,
    /// What it revokes, and from when its key's statements are suspect.
    pub revocation: BindingRevocation,
    /// Its journal position.
    pub position: u64,
    /// Its sequencing time.
    pub sequenced_at: Timestamp,
    /// Its state at the replay's `now`.
    pub state: RevocationState,
}

/// The principal's identity state at one instant, derived from its journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityState {
    /// The issuer's latest independently verifiable statement of the set in force.
    pub controller_status: Option<Box<Signed<crate::ControllerStatus>>>,
    /// Verified bindings used by this replay, including their revocations.
    pub bindings: Vec<ExternalRoleBinding>,
    /// The controller set in force; `None` for a principal whose credential carries none (§4.1
    /// attaches one for agents and services), whose journal only recovery events, their vetoes
    /// and device-set changes affect.
    pub controller_set: Option<ControllerSet>,
    /// Every version the set had, with the time it took effect.
    pub history: Vec<ControllerSetHistory>,
    /// Every journaled controller statement.
    pub statements: Vec<StatementRecord>,
    /// Every journaled recovery event.
    pub recoveries: Vec<RecoveryRecord>,
    /// Every journaled binding revocation, decided at its journal position.
    pub revocations: Vec<BindingRevocationRecord>,
    /// Every recovery somebody objected to, with where that was settled.
    pub contests: Vec<RecoveryContest>,
    /// The recovery signers that sign for nobody any more, because the controllers in force removed
    /// the device whose contested recovery brought them.
    pub void_codes: Vec<rtk_crypto::VerifyingKey>,
}

impl IdentityState {
    /// The recovery somebody objected to and nobody settled yet.
    pub fn contested_recovery(&self) -> Option<&RecoveryContest> {
        self.contests
            .iter()
            .find(|contest| contest.settled.is_none())
    }

    /// Statements waiting out their window.
    pub fn pending(&self) -> impl Iterator<Item = &StatementRecord> {
        self.statements
            .iter()
            .filter(|record| matches!(record.state, StatementState::Pending(_)))
    }

    /// Whether two changes vetoed one another and no identity-authority re-establishment has
    /// resolved the deadlock since (§12.9 contested changes).
    pub fn contested(&self) -> bool {
        let deadlocked = self
            .statements
            .iter()
            .filter(|record| record.state == StatementState::Deadlocked)
            .map(|record| record.position)
            .max();
        let resolved = self
            .recoveries
            .iter()
            .filter(|record| {
                record.announcement.statement.kind == RecoveryEventKind::ControllerSetReestablished
                    && matches!(record.state, RecoveryState::Applied { .. })
            })
            .map(|record| record.position)
            .max();
        deadlocked.is_some_and(|deadlocked| resolved.is_none_or(|resolved| resolved < deadlocked))
    }

    /// Until when high-risk rights stay withheld for an open recovery window (§4.6).
    pub fn high_risk_withheld_until(&self) -> Option<Timestamp> {
        self.recoveries
            .iter()
            .filter_map(|record| match record.state {
                RecoveryState::WindowOpen { until } => Some(until),
                _ => None,
            })
            .max()
    }

    /// Devices whose recovery admission was vetoed: they never gain high-risk rights.
    pub fn vetoed_recovery_devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.recoveries
            .iter()
            .filter(|record| record.state == RecoveryState::Vetoed)
            .filter_map(|record| record.announcement.statement.device)
    }
}

#[derive(Default)]
struct Vetoes {
    /// Controller, device and recovery-signer vetoes with their journal points: which keys could
    /// sign them is decided by journal position (§4.11).
    controller: Vec<(SignedControllerStatement, JournalPoint)>,
    device: Vec<(Signed<DeviceControllerVeto>, JournalPoint)>,
    recovery: Vec<(Signed<RecoveryControllerVeto>, JournalPoint)>,
    authority: Vec<(
        Signed<IdentityAuthorityVeto>,
        IdentityAuthorityKeyCertificate,
        JournalPoint,
    )>,
}

impl Vetoes {
    /// The vetoes sequenced strictly before `position`, for deciding what was still open then.
    fn before(&self, position: u64) -> Self {
        Self {
            controller: self
                .controller
                .iter()
                .filter(|(_, at)| at.position < position)
                .cloned()
                .collect(),
            device: self
                .device
                .iter()
                .filter(|(_, at)| at.position < position)
                .cloned()
                .collect(),
            recovery: self
                .recovery
                .iter()
                .filter(|(_, at)| at.position < position)
                .cloned()
                .collect(),
            authority: self
                .authority
                .iter()
                .filter(|(_, _, at)| at.position < position)
                .cloned()
                .collect(),
        }
    }
}

enum Evaluated {
    Applied(Option<ControllerSet>),
    Pending(PendingChange),
    Vetoed,
    Deadlocked,
}

/// Run one statement through its owning evaluator. Identity-authority vetoes are offered one
/// at a time because the evaluators take at most one (a set has one identity authority).
#[allow(clippy::too_many_arguments)]
fn evaluate(
    cx: &IdentityContext<'_>,
    bindings: &[ExternalRoleBinding],
    set: &ControllerSet,
    statement: &SignedControllerStatement,
    sequenced: JournalPoint,
    vetoes: &Vetoes,
    pending: &[PendingChange],
    now: Timestamp,
) -> Result<Evaluated, IdentityError> {
    let digest = statement
        .digest()
        .map_err(|_| IdentityError::Invalid("statement digest"))?;
    let controller = &vetoes.controller[vetoes
        .controller
        .partition_point(|(_, p)| p.position <= sequenced.position)..];
    let devices = &vetoes.device[vetoes
        .device
        .partition_point(|(_, p)| p.position <= sequenced.position)..];
    let codes = &vetoes.recovery[vetoes
        .recovery
        .partition_point(|(_, p)| p.position <= sequenced.position)..];
    let candidates = cx
        .root
        .into_iter()
        .flat_map(|root| {
            vetoes
                .authority
                .iter()
                .filter(move |(veto, _, p)| {
                    p.position > sequenced.position && veto.statement.change == digest
                })
                .map(move |(veto, certificate, at)| Some((veto, certificate, root, at.at)))
        })
        .chain(std::iter::once(None));
    let mut last = None;
    for authority in candidates {
        let result = if matches!(
            statement.statement.body,
            ControllerStatementBody::ControllerChange { .. }
        ) {
            match evaluate_controller_change(
                set,
                statement,
                cx.owner,
                now,
                sequenced,
                cx.windows.at(sequenced.at),
                controller,
                authority,
                devices,
                codes,
                cx.device_set,
                pending,
                bindings,
                cx.kt_head_at,
                cx.kt_max_staleness,
                cx.verifier,
            )? {
                ControllerEvaluation::Applied(next) => Evaluated::Applied(Some(next)),
                ControllerEvaluation::Pending(change) => Evaluated::Pending(change),
                ControllerEvaluation::Vetoed => Evaluated::Vetoed,
                ControllerEvaluation::Deadlocked => Evaluated::Deadlocked,
            }
        } else {
            match evaluate_high_risk_statement(
                set,
                statement,
                cx.owner,
                now,
                sequenced,
                cx.windows.at(sequenced.at),
                controller,
                authority,
                devices,
                codes,
                cx.device_set,
                pending,
                bindings,
                cx.kt_head_at,
                cx.kt_max_staleness,
                cx.verifier,
            )? {
                StatementEvaluation::Applied => Evaluated::Applied(None),
                StatementEvaluation::Pending(change) => Evaluated::Pending(change),
                StatementEvaluation::Vetoed => Evaluated::Vetoed,
            }
        };
        if matches!(result, Evaluated::Vetoed | Evaluated::Deadlocked) {
            return Ok(result);
        }
        last = Some(result);
    }
    last.ok_or(IdentityError::Invalid("no evaluation"))
}

/// The set version a statement is based on: a set change names it, any other statement is
/// evaluated against the set in force.
fn base_version(statement: &SignedControllerStatement, set: &ControllerSet) -> u64 {
    match statement.statement.body {
        ControllerStatementBody::ControllerChange { base_version, .. } => base_version,
        _ => set.version(),
    }
}

/// A path-2 statement, or a recovery event that names a controller set, whose effect waits for
/// its window's end.
struct Open {
    /// Index into `statements`, or into `recoveries` for a recovery event.
    index: usize,
    recovery: bool,
    ends: Timestamp,
    /// The changes that were open when this one was proposed.
    snapshot: Vec<PendingChange>,
}

struct Replay<'a, 'b> {
    /// Latest completed journal read, independent of individual notices and the device clock.
    read: JournalPoint,
    cx: &'a IdentityContext<'b>,
    now: Timestamp,
    vetoes: Vetoes,
    /// The controller keys the org last said its services hold (§25 F1).
    managed: Vec<ControllerKeyId>,
    /// The position of the last entry replayed.
    through: u64,
    contests: Vec<RecoveryContest>,
    /// Every change of the recovery code so far: the device that agreed to it and the next signer.
    codes: Vec<(Option<DeviceId>, rtk_crypto::VerifyingKey)>,
    void_codes: Vec<rtk_crypto::VerifyingKey>,
    /// Since where the one in force is void. Each code hands over to the next one alone, so from there on
    /// none counts.
    void_active: bool,
    voids: Vec<u64>,
    /// What each device last stated of the controller keys it holds.
    holding: std::collections::BTreeMap<DeviceId, DeviceStanding>,
    /// The principal's role bindings as the journal stands at the entry being replayed: those
    /// it holds, with each revocation the journal authorized so far applied, in journal order.
    bindings: Vec<ExternalRoleBinding>,
    set: ControllerSet,
    history: Vec<ControllerSetHistory>,
    statements: Vec<StatementRecord>,
    recoveries: Vec<RecoveryRecord>,
    revocations: Vec<BindingRevocationRecord>,
    open: Vec<Open>,
}

impl Replay<'_, '_> {
    /// Whether a contested deadlock (§12.9) that began at or before `began_by` is still
    /// unresolved at `at`: two changes vetoed one another and no identity-authority
    /// re-establishment of the set has taken effect since. Until one does, no other change of
    /// the set takes effect either.
    fn contested(&self, began_by: u64, at: Timestamp) -> bool {
        self.statements
            .iter()
            .filter(|record| {
                record.state == StatementState::Deadlocked && record.position <= began_by
            })
            .any(|deadlocked| {
                !self.recoveries.iter().any(|record| {
                    record.announcement.statement.kind
                        == RecoveryEventKind::ControllerSetReestablished
                        && matches!(record.state, RecoveryState::Applied { at: applied }
                            if record.position > deadlocked.position && applied <= at)
                })
            })
    }

    /// The pending change of each open statement that no veto sequenced before `t` stopped.
    fn open_at(&self, position: u64) -> Result<Vec<PendingChange>, IdentityError> {
        let earlier = self.vetoes.before(position);
        let mut open = Vec::new();
        for item in self.open.iter().filter(|item| !item.recovery) {
            let record = &self.statements[item.index];
            match evaluate(
                self.cx,
                &self.bindings,
                &self.set,
                &record.statement,
                record.point(),
                &earlier,
                &item.snapshot,
                self.now,
            ) {
                Ok(Evaluated::Vetoed | Evaluated::Deadlocked) | Err(_) => {}
                Ok(_) => open.push(PendingChange {
                    principal: self.cx.owner,
                    digest: record.digest,
                    base_version: base_version(&record.statement, &self.set),
                    proposed_at: record.sequenced_at,
                    window_ends: item.ends,
                    // A signer set that no longer verifies opens nothing to protect.
                    signers: valid_controller_signers(
                        &self.set,
                        &record.statement,
                        &self.bindings,
                        self.now,
                        record.point(),
                        self.cx.kt_head_at,
                        self.cx.kt_max_staleness,
                        self.cx.verifier,
                    )
                    .unwrap_or_default(),
                }),
            }
        }
        Ok(open)
    }

    /// Settle, in window-end order, every open item whose window ended at or before `upto`.
    fn mature(&mut self, upto: Timestamp) -> Result<(), IdentityError> {
        loop {
            let Some((slot, _)) = self
                .open
                .iter()
                .enumerate()
                .filter(|(_, item)| item.ends <= upto)
                .min_by_key(|(_, item)| item.ends)
            else {
                return Ok(());
            };
            let item = self.open.remove(slot);
            if item.recovery {
                if let Some(next) = self.recovered_set(item.index, item.ends)? {
                    self.set = next;
                    self.history.push(ControllerSetHistory {
                        sequenced_at: item.ends,
                        set: self.set.clone(),
                        point: JournalPoint::first_at(item.ends),
                    });
                }
                let record = &mut self.recoveries[item.index];
                if record.announcement.statement.kind
                    != RecoveryEventKind::ControllerSetReestablished
                {
                    continue;
                }
                let reestablished = record.announcement.statement.controller_set.clone();
                match reestablished {
                    Some(next) if next.version() > self.set.version() => {
                        self.set = next;
                        self.history.push(ControllerSetHistory {
                            sequenced_at: item.ends,
                            set: self.set.clone(),
                            point: JournalPoint::first_at(item.ends),
                        });
                        record.state = RecoveryState::Applied { at: item.ends };
                        self.settle(JournalPoint::first_at(item.ends));
                    }
                    _ => {
                        record.state = RecoveryState::Refused(IdentityError::DeviceSetConflict);
                    }
                }
                continue;
            }
            let record = &self.statements[item.index];
            let contested = self.contested(record.position, item.ends);
            let state = match evaluate(
                self.cx,
                &self.bindings,
                &self.set,
                &record.statement,
                record.point(),
                &self.vetoes,
                &item.snapshot,
                self.now,
            ) {
                // A change proposed while the set was contested never takes effect.
                Ok(Evaluated::Applied(Some(_))) if contested => {
                    StatementState::Refused(IdentityError::PolicyDenied)
                }
                // An incomplete device can observe a veto, but cannot infer silence from its clock.
                Ok(Evaluated::Applied(Some(_)))
                    if self.read.at < item.ends || self.read.position < record.position =>
                {
                    continue;
                }
                Ok(Evaluated::Applied(next)) => {
                    if let Some(next) = next {
                        self.set = next;
                        self.history.push(ControllerSetHistory {
                            sequenced_at: item.ends,
                            set: self.set.clone(),
                            point: JournalPoint::first_at(item.ends),
                        });
                    }
                    StatementState::Applied { at: item.ends }
                }
                Ok(Evaluated::Pending(change)) => StatementState::Pending(change),
                Ok(Evaluated::Vetoed) => StatementState::Vetoed,
                Ok(Evaluated::Deadlocked) => {
                    let record = &self.statements[item.index];
                    let change = PendingChange {
                        principal: self.cx.owner,
                        digest: record.digest,
                        base_version: base_version(&record.statement, &self.set),
                        proposed_at: record.sequenced_at,
                        window_ends: item.ends,
                        signers: valid_controller_signers(
                            &self.set,
                            &record.statement,
                            &self.bindings,
                            self.now,
                            record.point(),
                            self.cx.kt_head_at,
                            self.cx.kt_max_staleness,
                            self.cx.verifier,
                        )
                        .unwrap_or_default(),
                    };
                    self.deadlock_competitors(&change, &item.snapshot);
                    StatementState::Deadlocked
                }
                Err(error) => StatementState::Refused(error),
            };
            self.statements[item.index].state = state;
        }
    }

    /// A change that deadlocked against the changes open when it was proposed deadlocks them
    /// too: each vetoed the other, so neither takes effect and only re-identification resolves
    /// the set (§12.9). The competitor is re-run through the evaluator with `change` open.
    fn deadlock_competitors(&mut self, change: &PendingChange, competitors: &[PendingChange]) {
        for competitor in competitors {
            let Some(index) = self
                .statements
                .iter()
                .position(|record| record.digest == competitor.digest)
            else {
                continue;
            };
            let record = &self.statements[index];
            if !matches!(
                record.state,
                StatementState::Vetoed | StatementState::Pending(_)
            ) {
                continue;
            }
            if let Ok(Evaluated::Deadlocked) = evaluate(
                self.cx,
                &self.bindings,
                &self.set,
                &record.statement,
                record.point(),
                &self.vetoes,
                std::slice::from_ref(change),
                self.now,
            ) {
                self.statements[index].state = StatementState::Deadlocked;
                self.open
                    .retain(|item| item.recovery || item.index != index);
            }
        }
    }

    fn statement(
        &mut self,
        statement: &SignedControllerStatement,
        position: u64,
        sequenced_at: Timestamp,
    ) -> Result<(), IdentityError> {
        let digest = statement
            .digest()
            .map_err(|_| IdentityError::Invalid("statement digest"))?;
        let index = self.statements.len();
        self.statements.push(StatementRecord {
            verified_signers: Vec::new(),
            statement: statement.clone(),
            digest,
            position,
            sequenced_at,
            state: StatementState::Refused(IdentityError::PolicyDenied),
        });
        if statement.statement.principal != self.cx.owner {
            self.statements[index].state = StatementState::Refused(IdentityError::NotAdmitted);
            return Ok(());
        }
        if statement_risk(&statement.statement) != StatementRisk::HighRisk {
            // Routine statements apply at the endpoint without a window; they are never
            // journaled as pending authority events.
            self.statements[index].state =
                StatementState::Refused(IdentityError::Invalid("routine statement journaled"));
            return Ok(());
        }
        // While two changes that vetoed one another stand unresolved, only the identity
        // authority's re-establishment changes the set (§12.9): a fresh proposal does not.
        if matches!(
            statement.statement.body,
            ControllerStatementBody::ControllerChange { .. }
        ) && self.contested(position, sequenced_at)
        {
            self.statements[index].state = StatementState::Refused(IdentityError::PolicyDenied);
            return Ok(());
        }
        // A statement a key of the set signed at or after the key's declared compromise is
        // suspect and has no effect (§4.11). The key's binding no longer counts its signature
        // in that range, so the signature is recognized by the key it names: marking a
        // statement suspect only ever takes an effect away.
        if statement.signatures.iter().any(|(signer, _)| {
            self.set
                .keys()
                .iter()
                .any(|key| key.id().ok().as_ref() == Some(signer))
                && self
                    .cx
                    .suspect
                    .iter()
                    .any(|(key, since)| key == signer && sequenced_at >= *since)
        }) {
            self.statements[index].state = StatementState::Suspect;
            return Ok(());
        }
        let point = JournalPoint {
            at: sequenced_at,
            position,
        };
        let signers = match valid_controller_signers(
            &self.set,
            statement,
            &self.bindings,
            self.now,
            point,
            self.cx.kt_head_at,
            self.cx.kt_max_staleness,
            self.cx.verifier,
        ) {
            Ok(signers) => signers,
            Err(error) => {
                self.statements[index].state = StatementState::Refused(error);
                return Ok(());
            }
        };
        self.statements[index].verified_signers = signers.clone();
        let snapshot = self.open_at(position)?;
        let immediate =
            effective_without_window(&self.set, &statement.statement.body, signers.len());
        let ends = match objection_window_end(sequenced_at, self.cx.windows.at(sequenced_at)) {
            Ok(ends) => ends,
            Err(error) => {
                self.statements[index].state = StatementState::Refused(error);
                return Ok(());
            }
        };
        let change = PendingChange {
            principal: self.cx.owner,
            digest,
            base_version: base_version(statement, &self.set),
            proposed_at: sequenced_at,
            window_ends: ends,
            signers,
        };
        let state = match evaluate(
            self.cx,
            &self.bindings,
            &self.set,
            statement,
            point,
            &self.vetoes,
            &snapshot,
            self.now,
        ) {
            Ok(Evaluated::Applied(next)) if immediate => {
                if let Some(next) = next {
                    self.set = next;
                    self.history.push(ControllerSetHistory {
                        sequenced_at,
                        set: self.set.clone(),
                        point,
                    });
                }
                self.statements[index].state = StatementState::Applied { at: sequenced_at };
                return Ok(());
            }
            // Path 2: the effect, if any, lands at the window's end, in order with every other
            // open item.
            Ok(Evaluated::Applied(_) | Evaluated::Pending(_)) => {
                StatementState::Pending(change.clone())
            }
            Ok(Evaluated::Vetoed) => StatementState::Vetoed,
            Ok(Evaluated::Deadlocked) => {
                self.deadlock_competitors(&change, &snapshot);
                StatementState::Deadlocked
            }
            Err(error) => {
                self.statements[index].state = StatementState::Refused(error);
                return Ok(());
            }
        };
        // The statement opened an objection window when it was journaled: until a veto stops
        // it, it is open to every change proposed in the meantime, even one a later veto
        // stops, so mutual vetoes deadlock both.
        self.open.push(Open {
            index,
            recovery: false,
            ends,
            snapshot,
        });
        self.statements[index].state = state;
        Ok(())
    }

    /// Decide a journaled binding revocation at its journal position (§4.11): the journal
    /// receipt grants nothing, its proof must authorize it against the controller set in force
    /// there, the role bindings as the earlier revocations left them and the device set as it
    /// stood there. One it authorizes takes effect at once, so what the journal holds after it
    /// is decided with the binding revoked.
    fn revocation(
        &mut self,
        proof: &BindingRevocationProof,
        revocation: &BindingRevocation,
        position: u64,
        sequenced_at: Timestamp,
    ) {
        let point = JournalPoint {
            at: sequenced_at,
            position,
        };
        let index = self.bindings.iter().position(|binding| {
            binding.principal() == revocation.principal
                && binding.binding_id().ok() == Some(revocation.binding)
        });
        let state = match index {
            _ if revocation.principal != self.cx.owner => {
                RevocationState::Refused(IdentityError::NotAdmitted)
            }
            None => RevocationState::Unbound,
            Some(index) if self.cx.recorded.contains(&position) => {
                match self.bindings[index].record_journaled_revocation(revocation, point) {
                    Ok(()) => RevocationState::Authorized,
                    Err(error) => RevocationState::Refused(error),
                }
            }
            Some(index) => match self.bindings[index].authorizes(
                proof,
                revocation,
                &self.set,
                &self.bindings,
                self.cx.device_set,
                point,
                self.now,
                self.cx.kt_head_at,
                self.cx.kt_max_staleness,
                self.cx.verifier,
            ) {
                Ok(()) => match self.bindings[index].record_journaled_revocation(revocation, point)
                {
                    Ok(()) => RevocationState::Authorized,
                    Err(error) => RevocationState::Refused(error),
                },
                Err(error) => RevocationState::Refused(error),
            },
        };
        self.revocations.push(BindingRevocationRecord {
            proof: proof.clone(),
            revocation: revocation.clone(),
            position,
            sequenced_at,
            state,
        });
    }

    /// The set in force from `ends` on where the recovery at `index` brings the controllers (§4.6):
    /// it replaces the whole set, whatever a holder of the lost keys changed it to meanwhile.
    /// `None` where the org manages the set or it is contested, where the device was removed in the
    /// meantime, and while an objection to any recovery is not settled.
    fn recovered_set(
        &self,
        index: usize,
        ends: Timestamp,
    ) -> Result<Option<ControllerSet>, IdentityError> {
        let record = &self.recoveries[index];
        let device = record.announcement.statement.device;
        let managed = self.managed.iter().any(|managed| {
            self.set
                .keys()
                .iter()
                .any(|key| key.id().is_ok_and(|id| id == *managed))
        });
        // As the journal stood when the window closed: a removal after that takes nothing back.
        let closed = JournalPoint {
            at: ends,
            position: self.through.saturating_add(1),
        };
        let devices = self.cx.device_set;
        let present = device
            .and_then(|device| devices.device_key_at(device, closed))
            .is_some_and(|key| {
                devices
                    .active_device_keys_at(closed)
                    .any(|held| held == key)
            });
        let Some(set) = record.controllers.as_ref().filter(|_| {
            present
                && !managed
                && !self.contested(self.through, ends)
                && !self.contests.iter().any(|contest| contest.stands(closed))
        }) else {
            return Ok(None);
        };
        let version = self
            .set
            .version()
            .checked_add(1)
            .ok_or(IdentityError::Invalid("controller set version"))?;
        ControllerSet::new(
            version,
            set.keys().to_vec(),
            set.use_threshold(),
            set.change_threshold(),
        )
        .map(Some)
        .map_err(|_| IdentityError::Invalid("recovered controller set"))
    }

    /// Take on `record`, what [`replay_recoveries`] found of the announcement that came with
    /// `controllers`.
    fn recovery(&mut self, mut record: RecoveryRecord, controllers: Option<&RecoveredControllers>) {
        let statement = record.announcement.statement.clone();
        let signer = statement
            .device
            .and_then(|device| self.cx.device_set.recovery_signer_of(device));
        if signer.is_some_and(|signer| self.void_codes.contains(&signer)) {
            refuse(&mut record, IdentityError::NotAdmitted);
        }
        if record.controllers.is_some()
            && let Some(controllers) = controllers
        {
            let standing = &controllers.standing.statement;
            self.holding.insert(standing.device, standing.clone());
        }
        if let (Some(device), Some(since)) = (statement.device, record.objected)
            && statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
        {
            self.contests.push(RecoveryContest {
                device,
                since,
                settled: None,
            });
        }
        let index = self.recoveries.len();
        if (statement.kind == RecoveryEventKind::ControllerSetReestablished
            || record.controllers.is_some())
            && let (Some(event), RecoveryState::Applied { .. }) = (&record.event, &record.state)
        {
            // The set it names takes effect at its window's end, in order.
            self.open.push(Open {
                index,
                recovery: true,
                ends: event.window_ends(),
                snapshot: Vec::new(),
            });
        }
        self.recoveries.push(record);
    }

    /// Settle at `point` every contested recovery that somebody objected to before.
    fn settle(&mut self, point: JournalPoint) {
        for contest in &mut self.contests {
            if contest.stands(point) {
                contest.settled = Some(point);
            }
        }
    }

    /// The device `by` of the principal removed `device` at `point`. Where it holds the controllers in
    /// force and the recovery that brought `device` was contested, that settles it, and the code this
    /// recovery brought signs for nobody any more, and neither does one that whom it let in put in
    /// force. One that another device put in its place before stays good.
    fn removed(&mut self, device: DeviceId, by: DeviceId, point: JournalPoint) {
        let decides = self
            .holding
            .get(&by)
            .is_some_and(|held| self.set.keys().iter().any(|key| held.holds(key)));
        if !decides {
            return;
        }
        for contest in &mut self.contests {
            if contest.device == device && contest.stands(point) {
                contest.settled = Some(point);
                let through = |by| self.cx.device_set.recovered_through(by);
                let brought =
                    |(by, _): &&(Option<DeviceId>, _)| by.and_then(through) == Some(device);
                let codes = self.codes.iter().filter(brought).map(|(_, code)| *code);
                self.void_codes.extend(codes);
                if !self.void_active && self.codes.last().is_some_and(|last| brought(&last)) {
                    self.voids.push(point.position);
                    self.void_active = true;
                }
                return;
            }
        }
    }

    /// Take on what `entry` of the device set changed at `point`: it removed a device or changed the
    /// recovery code. `settles` says whether a settlement did.
    fn changed(&mut self, entry: &DeviceSetEntry, settles: bool, point: JournalPoint) {
        let by = match entry.admitted_by {
            Admitter::Device(by) => Some(by),
            _ => None,
        };
        match &entry.kind {
            DeviceSetEntryKind::RecoveryKeyRotation { recovery, .. } => {
                let next = recovery.statement.new_key;
                self.codes.push((by, next));
                if recovery.statement.controllers.is_some() || recovery.statement.role.is_some() {
                    self.void_active = false;
                    if settles {
                        self.settle(point);
                    }
                } else if self.void_active {
                    self.void_codes.push(next);
                } else if settles {
                    self.settle(point);
                }
            }
            DeviceSetEntryKind::Removal(removal) => {
                if let Some(by) = by.filter(|_| !settles) {
                    self.removed(removal.statement.device, by, point);
                }
            }
            _ => {}
        }
    }
}

/// What a recovery announcement is verified and evaluated against.
struct RecoveryInputs<'a> {
    device_set: &'a DeviceSet,
    root: Option<&'a OrgRoot>,
    windows: &'a rtk_proto::ObjectionWindows,
    now: Timestamp,
}

/// `record`, unless the recovery of the same device was announced before, by its place in the
/// journal: `announced` has the devices that were. The first valid announcement alone opens a window,
/// takes objections and brings controllers. Whoever can write to the journal can repeat it at any
/// time in other bytes, and a repetition must not begin anything anew or undo what is settled.
fn first_announced(
    announced: &mut BTreeSet<DeviceId>,
    mut record: RecoveryRecord,
) -> RecoveryRecord {
    let statement = &record.announcement.statement;
    if statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
        && record.event.is_some()
        && let Some(device) = statement.device
        && !announced.insert(device)
    {
        refuse(&mut record, IdentityError::DeviceSetConflict);
    }
    record
}

fn refuse(record: &mut RecoveryRecord, error: IdentityError) {
    record.event = None;
    record.controllers = None;
    record.objected = None;
    record.state = RecoveryState::Refused(error);
}

/// Whether `record` is a valid announcement of a device that the recovery code admitted.
fn recovered_with_code(record: &RecoveryRecord) -> bool {
    record.event.is_some()
        && record.announcement.statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
}

/// The first objection to this recovery or one that brought its code, in journal order.
pub(crate) fn earliest_objection(
    device: DeviceId,
    device_set: &DeviceSet,
    objection: impl Fn(DeviceId) -> Option<JournalPoint>,
) -> Option<JournalPoint> {
    // Each code came into the chain before the device it admitted.
    std::iter::successors(Some(device), |by| device_set.code_brought_by(*by))
        .filter_map(objection)
        .min_by_key(|point| point.position)
}

/// An objection to a recovery counts against every recovery made with the code it brought, and with
/// what came of that code (§4.6). Otherwise whoever holds a stolen code would recover once more, onto
/// a device that nobody is left to object to. The broker has the same rule (`rtk-broker`
/// `identity.rs`, `Recoveries::contested`). In which order the journal holds the recoveries does not
/// matter.
fn inherit_objections(records: &mut [RecoveryRecord], device_set: &DeviceSet) {
    let own: BTreeMap<DeviceId, JournalPoint> = records
        .iter()
        .filter(|record| recovered_with_code(record))
        .filter_map(|record| Some((record.announcement.statement.device?, record.objected?)))
        .collect();
    for record in records
        .iter_mut()
        .filter(|record| recovered_with_code(record))
    {
        let Some(device) = record.announcement.statement.device else {
            continue;
        };
        record.objected = earliest_objection(device, device_set, |by| own.get(&by).copied());
        if record.objected.is_some() {
            record.state = RecoveryState::Vetoed;
        }
    }
}

/// Whether `announcement` names the controllers that came with it, and the device it admits holds
/// them. One whose controllers were taken away or exchanged on the way is no announcement.
fn names_its_controllers(
    announcement: &RecoveryAnnouncement,
    controllers: Option<&RecoveredControllers>,
    device_set: &DeviceSet,
) -> bool {
    announcement.kind != RecoveryEventKind::RecoveredWithRecoveryKey
        || announcement.controller_set.as_ref()
            == controllers.map(|controllers| &controllers.named.statement.set)
            && controllers.is_none_or(|controllers| {
                announcement
                    .device
                    .and_then(|device| device_set.device(device))
                    .is_some_and(|device| controllers.check(device.certificate()).is_ok())
            })
}

/// The certificate and the change of the code that a recovery was journaled with.
type Shown<'a> = Option<(&'a Signed<DeviceCertificate>, &'a SpentCode)>;

/// Whether everybody who read the entry at `point` could see the recovery: it has the certificate that
/// is in the chain, and a code that was in force just before. Only then do the 72 hours begin (§4.6).
/// Without that whoever holds the code could let them run out before anybody knew of the device.
fn visible(shown: Shown<'_>, device_set: &DeviceSet, point: JournalPoint) -> bool {
    shown.is_some_and(|(certificate, code)| {
        code.check(certificate).is_ok() && device_set.came_with(certificate, &code.signer, point)
    })
}

/// The event that `announcement`, which the journal holds at `point`, begins: `Err` where it is none.
fn verified_recovery(
    announcement: &Signed<RecoveryAnnouncement>,
    authority: Option<(&IdentityAuthorityKeyCertificate, &OrgRoot)>,
    controllers: Option<&RecoveredControllers>,
    shown: Shown<'_>,
    point: JournalPoint,
    device_set: &DeviceSet,
    window: DurationMs,
) -> Result<RecoveryEvent, IdentityError> {
    let event = RecoveryAnnouncement::verify(announcement, device_set, authority, point, window)?;
    if !names_its_controllers(&announcement.statement, controllers, device_set) {
        return Err(IdentityError::PolicyDenied);
    }
    if announcement.statement.kind == RecoveryEventKind::RecoveredWithRecoveryKey
        && !visible(shown, device_set, point)
    {
        return Err(IdentityError::NotAdmitted);
    }
    Ok(event)
}

/// The event that the journal's `entry` begins, where it announces a recovery with the recovery code
/// that counts there.
pub(crate) fn recovery_by_code(
    entry: &JournaledIdentity,
    device_set: &DeviceSet,
    window: DurationMs,
) -> Option<RecoveryEvent> {
    let IdentityEvent::Record(IdentityRecord::Recovery {
        announcement,
        certificate,
        controllers,
        code,
        ..
    }) = &entry.event
    else {
        return None;
    };
    let shown = certificate.as_ref().zip(code.as_ref());
    let (controllers, at) = (controllers.as_ref(), entry.point());
    verified_recovery(
        announcement,
        None,
        controllers,
        shown,
        at,
        device_set,
        window,
    )
    .ok()
    .filter(|event| event.kind == RecoveryEventKind::RecoveredWithRecoveryKey)
}

/// Verify one journaled recovery announcement and decide where it stands at `now`.
fn recovery_record(
    announcement: &Signed<RecoveryAnnouncement>,
    authority: Option<&IdentityAuthorityKeyCertificate>,
    controllers: Option<&RecoveredControllers>,
    shown: Shown<'_>,
    point: JournalPoint,
    inputs: &RecoveryInputs<'_>,
    vetoes: &Vetoes,
) -> RecoveryRecord {
    let authority = authority.zip(inputs.root);
    let verified = verified_recovery(
        announcement,
        authority,
        controllers,
        shown,
        point,
        inputs.device_set,
        inputs.windows.at(point.at),
    );
    let objected = |event: &RecoveryEvent| {
        objection_to(
            event,
            point,
            inputs.now,
            &vetoes.device,
            &vetoes.recovery,
            inputs.device_set,
        )
    };
    let (event, objected, state) = match verified {
        Err(error) => (None, None, RecoveryState::Refused(error)),
        Ok(event) => match objected(&event) {
            Err(error) => (Some(event), None, RecoveryState::Refused(error)),
            Ok(objected) => {
                let state = match decided(event.clone(), inputs.now, objected.is_some()) {
                    RecoveryDecision::WindowOpen(event) => RecoveryState::WindowOpen {
                        until: event.window_ends(),
                    },
                    RecoveryDecision::Vetoed => RecoveryState::Vetoed,
                    RecoveryDecision::Applied(event) => RecoveryState::Applied {
                        at: event.window_ends(),
                    },
                };
                (Some(event), objected, state)
            }
        },
    };
    // Keys that another than the recovery signer named are left out, and the recovery still opens
    // its window: the broker cannot tell, and a refusal would leave the device without one.
    let controllers = controllers
        .filter(|controllers| {
            let set = inputs.device_set;
            event.is_some()
                && announcement
                    .statement
                    .device
                    .and_then(|device| set.recovery_signer_of(device))
                    .is_some_and(|signer| controllers.named_by(&signer).is_ok())
        })
        .map(|controllers| controllers.named.statement.set.clone());
    RecoveryRecord {
        announcement: announcement.clone(),
        position: point.position,
        sequenced_at: point.at,
        event,
        controllers,
        objected,
        state,
    }
}

/// `entries` in journal-position order. A journal whose positions repeat is refused.
fn in_order<'a>(
    entries: impl Iterator<Item = &'a JournaledIdentity>,
) -> Result<Vec<&'a JournaledIdentity>, IdentityError> {
    let mut ordered: Vec<_> = entries.collect();
    ordered.sort_by_key(|entry| entry.position);
    let mut pairs = ordered.windows(2);
    if pairs.any(|pair| pair[0].position == pair[1].position) {
        return Err(IdentityError::Invalid("identity journal order"));
    }
    Ok(ordered)
}

/// Every veto in `owner`'s journal, with the time `at` it.
fn vetoes_of(ordered: &[&JournaledIdentity], owner: PrincipalId) -> Vetoes {
    let mut vetoes = Vetoes::default();
    for entry in ordered {
        let point = entry.point();
        if entry.event.principal() != owner {
            continue;
        }
        match &entry.event {
            IdentityEvent::ControllerVeto(veto) => {
                vetoes.controller.push((veto.clone(), point));
            }
            IdentityEvent::Record(IdentityRecord::DeviceVeto(veto)) => {
                vetoes.device.push((veto.clone(), point));
            }
            IdentityEvent::Record(IdentityRecord::RecoveryVeto(veto)) => {
                vetoes.recovery.push((veto.clone(), point));
            }
            IdentityEvent::Record(IdentityRecord::AuthorityVeto { veto, authority }) => {
                vetoes
                    .authority
                    .push((veto.clone(), authority.clone(), point));
            }
            IdentityEvent::Statement(_)
            | IdentityEvent::Record(
                IdentityRecord::Recovery { .. }
                | IdentityRecord::Recertified { .. }
                | IdentityRecord::BindingEvidence { .. }
                | IdentityRecord::BindingRevocation { .. }
                | IdentityRecord::DeviceSet(_)
                | IdentityRecord::DeviceStanding(_)
                | IdentityRecord::OrgCustody(_)
                | IdentityRecord::Custodian(_)
                | IdentityRecord::Posture { .. }
                | IdentityRecord::Renewal(_)
                | IdentityRecord::Expulsion { .. }
                | IdentityRecord::Settlement(_),
            ) => {}
        }
    }
    vetoes
}

/// What `owner`'s journal says about where its controller keys and custodians are, each statement
/// checked with the key its signer held where it was journaled. One that does not check says
/// nothing: its submitter's broker session is no proof of what it states.
pub fn replay_custody(
    entries: &[JournaledIdentity],
    owner: PrincipalId,
    device_set: &DeviceSet,
    root: Option<&OrgRoot>,
    windows: impl Into<rtk_proto::ObjectionWindows>,
    now: Timestamp,
) -> Result<CustodyRecords, IdentityError> {
    let recoveries = replay_recoveries(entries, owner, device_set, root, windows, now)?;
    // What an objection met says nothing about where the person's keys are, and names no custodian
    // to seal their secrets to.
    let objected = |device: DeviceId| {
        device_set.recovered_through(device).is_some_and(|through| {
            recoveries.iter().any(|record| {
                record.state == RecoveryState::Vetoed
                    && record.announcement.statement.device == Some(through)
            })
        })
    };
    let ordered = in_order(entries.iter())?;
    let index = JournalIndex::of(ordered.iter().copied());
    let sequenced = index.sequenced(device_set, &index.counted(device_set));
    let mut records = CustodyRecords::default();
    for entry in ordered {
        let IdentityEvent::Record(record) = &entry.event else {
            continue;
        };
        match record {
            IdentityRecord::Recovery {
                controllers: Some(controllers),
                ..
            } => {
                if recoveries
                    .iter()
                    .any(|record| record.position == entry.position && record.controllers.is_some())
                    && !objected(controllers.standing.statement.device)
                {
                    records.state(controllers.standing.statement.clone());
                }
            }
            IdentityRecord::DeviceStanding(signed) if !objected(signed.statement.device) => {
                let device = signed.statement.device;
                if let Some(key) = entry.stated_with(&sequenced, device)
                    && let Ok(standing) = DeviceStanding::verify(signed, owner, &key)
                {
                    records.state(standing.clone());
                }
            }
            IdentityRecord::OrgCustody(custody) => {
                if let Some(root) = root
                    && let Ok(custody) = custody.verify(owner, root)
                {
                    records.org = Some(custody.clone());
                }
            }
            IdentityRecord::Custodian(signed) => {
                let certificate = &signed.statement.certificate;
                let device = certificate.statement.device;
                if signed.statement.principal == owner
                    && !objected(device)
                    && let Some(key) = entry.stated_with(&sequenced, device)
                    && signed.verify(&key).is_ok()
                    && certificate.verify(&key).is_ok()
                {
                    records.state_custodian(device, signed.statement.clone());
                }
            }
            _ => {}
        }
    }
    Ok(records)
}

/// The recovery and re-issuance events of `owner`'s journal at `now`, decided exactly as
/// [`replay_identity`] decides them, for any principal, with or without a controller set: a
/// recovery window withholds every principal's high-risk rights (§4.6), and only the vetoes of
/// its surviving devices and recovery signer bear on it.
pub fn replay_recoveries(
    entries: &[JournaledIdentity],
    owner: PrincipalId,
    device_set: &DeviceSet,
    root: Option<&OrgRoot>,
    windows: impl Into<rtk_proto::ObjectionWindows>,
    now: Timestamp,
) -> Result<Vec<RecoveryRecord>, IdentityError> {
    if device_set.principal() != owner {
        return Err(IdentityError::NotAdmitted);
    }
    let ordered = in_order(entries.iter())?;
    let index = JournalIndex::of(ordered.iter().copied());
    let inputs = RecoveryInputs {
        device_set: &index.sequenced(device_set, &index.counted(device_set)),
        root,
        windows: &windows.into(),
        now,
    };
    Ok(recoveries_in(&ordered, &inputs))
}

/// The same for `ordered`, against a device set that was read against it.
fn recoveries_in(
    ordered: &[&JournaledIdentity],
    inputs: &RecoveryInputs<'_>,
) -> Vec<RecoveryRecord> {
    let owner = inputs.device_set.principal();
    let vetoes = vetoes_of(ordered, owner);
    let mut announced = BTreeSet::new();
    let mut records: Vec<_> = ordered
        .iter()
        .filter_map(|entry| match &entry.event {
            IdentityEvent::Record(IdentityRecord::Recovery {
                announcement,
                authority,
                certificate,
                controllers,
                code,
            }) if announcement.statement.principal == owner => Some(recovery_record(
                announcement,
                authority.as_ref(),
                controllers.as_ref(),
                certificate.as_ref().zip(code.as_ref()),
                entry.point(),
                inputs,
                &vetoes,
            )),
            _ => None,
        })
        .map(|record| first_announced(&mut announced, record))
        .collect();
    inherit_objections(&mut records, inputs.device_set);
    records
}

/// Replay a principal's identity journal at `now` (§4.5, §4.6, §12.9, F1).
///
/// Positions order the supplied prefix, even after clock corrections. Receipt times determine
/// deadlines. Supply only the prefix already known at the decision being replayed.
pub fn replay_identity(
    entries: &[JournaledIdentity],
    cx: &IdentityContext<'_>,
    now: Timestamp,
) -> Result<IdentityState, IdentityError> {
    replay_observed_identity(entries, cx, now, now.into())
}

/// Replay on a device that may have only a prefix and broadcasts (§12.9). A one-key controller
/// change waits for a complete signed journal read covering its position and window end.
pub fn replay_observed_identity(
    entries: &[JournaledIdentity],
    cx: &IdentityContext<'_>,
    now: Timestamp,
    read: JournalPoint,
) -> Result<IdentityState, IdentityError> {
    if cx.device_set.principal() != cx.owner {
        return Err(IdentityError::NotAdmitted);
    }
    let ordered = in_order(entries.iter())?;
    replay(&ordered, cx, now, read, true).map(|(state, _)| state)
}

/// Positions where the current recovery code became void, including before a later replacement.
///
/// Members decide with this which devices a person has, so no time in the journal stops it. A server's
/// clock can have been ahead and set back since. So each entry is taken as no later than any behind it:
/// nothing that waits for a time comes before the entries that were journaled before that time.
pub(crate) fn code_voids(
    entries: &[JournaledIdentity],
    cx: &IdentityContext<'_>,
) -> Result<Vec<u64>, IdentityError> {
    let ordered = in_order(entries.iter())?;
    let last = ordered.iter().map(|entry| entry.sequenced_at).max();
    let Some(now) = last else {
        return Ok(Vec::new());
    };
    let cx = IdentityContext {
        kt_head_at: now,
        ..*cx
    };
    replay(&ordered, &cx, now, now.into(), true).map(|(_, voids)| voids)
}

/// The prefix already has its recovery objections checked in order. Do not
/// recursively revalidate them while deciding whether a grant itself took effect.
pub(crate) fn grant_applied(
    prefix: &[&JournaledIdentity],
    cx: &IdentityContext<'_>,
    at: Timestamp,
    position: u64,
) -> bool {
    replay(prefix, cx, at, at.into(), false).is_ok_and(|(state, _)| {
        state.statements.iter().any(|record| {
            record.position == position && matches!(record.state, StatementState::Applied { .. })
        })
    })
}

/// The controller set that `prefix` leaves in force at `point`.
pub(crate) fn controllers_at(
    prefix: &[&JournaledIdentity],
    cx: &IdentityContext<'_>,
    at: Timestamp,
    point: JournalPoint,
) -> Option<ControllerSet> {
    let (state, _) = replay(prefix, cx, at, at.into(), false).ok()?;
    state
        .history
        .into_iter()
        .filter(|version| version.point < point)
        .max_by_key(|version| version.point)
        .map(|version| version.set)
        .or_else(|| Some(cx.initial_set.clone()))
}

/// Replay the supplied prefix. An unrelated receipt can neither open a window earlier nor extend it.
/// Only advance pending decisions as far as every remaining decision and the reader's clock allow.
fn replay(
    ordered: &[&JournaledIdentity],
    cx: &IdentityContext<'_>,
    now: Timestamp,
    read: JournalPoint,
    verify_roles: bool,
) -> Result<(IdentityState, Vec<u64>), IdentityError> {
    let mut through = now;
    let mut maturity = Vec::with_capacity(ordered.len());
    for entry in ordered.iter().rev() {
        if !entry.states() {
            through = through.min(entry.sequenced_at);
        }
        maturity.push(through);
    }
    let vetoes = vetoes_of(ordered, cx.owner);
    let index = JournalIndex::of(ordered.iter().copied());
    let counted = index.counted(cx.device_set);
    let device_set = if verify_roles {
        index.sequenced(cx.device_set, &counted)
    } else {
        index.sequenced_devices(cx.device_set, &counted)
    };
    let cx = &IdentityContext {
        device_set: &device_set,
        ..*cx
    };
    let inputs = RecoveryInputs {
        device_set: &device_set,
        root: cx.root,
        windows: cx.windows,
        now,
    };
    let recoveries = recoveries_in(ordered, &inputs).into_iter();
    let mut recoveries: BTreeMap<_, _> = recoveries.map(|held| (held.position, held)).collect();
    // What removes a device or changes the code, by where it counts. What no entry says decides nothing.
    let mut changes: BTreeMap<u64, Vec<(&DeviceSetEntry, bool)>> = BTreeMap::new();
    for entry in device_set.entries() {
        if let Some(held) = counted.get(&entry.position) {
            let there = changes.entry(held.position).or_default();
            there.push((entry, held.settles));
        }
    }
    let mut replay = Replay {
        read,
        cx,
        now,
        vetoes,
        managed: Vec::new(),
        through: 0,
        contests: Vec::new(),
        codes: Vec::new(),
        void_codes: Vec::new(),
        void_active: false,
        voids: Vec::new(),
        holding: Default::default(),
        bindings: cx.bindings.to_vec(),
        set: cx.initial_set.clone(),
        history: vec![ControllerSetHistory {
            sequenced_at: Timestamp::from_millis(0),
            set: cx.initial_set.clone(),
            point: JournalPoint::first_at(Timestamp::from_millis(0)),
        }],
        statements: Vec::new(),
        recoveries: Vec::new(),
        revocations: Vec::new(),
        open: Vec::new(),
    };
    for (entry, upto) in ordered.iter().zip(maturity.into_iter().rev()) {
        let point = entry.point();
        if !entry.states() {
            replay.mature(upto)?;
        }
        match &entry.event {
            IdentityEvent::Statement(statement) => {
                replay.statement(statement, entry.position, point.at)?;
            }
            IdentityEvent::Record(IdentityRecord::OrgCustody(custody)) => {
                // Without the org's root it cannot be checked. It then counts, because all it does
                // here is to leave the set as it is.
                if custody.custody.statement.principal == cx.owner
                    && cx
                        .root
                        .is_none_or(|root| custody.verify(cx.owner, root).is_ok())
                {
                    replay.managed = custody
                        .custody
                        .statement
                        .keys
                        .iter()
                        .map(|(key, _)| *key)
                        .collect();
                }
            }
            IdentityEvent::Record(IdentityRecord::Recovery { controllers, .. }) => {
                if let Some(record) = recoveries.remove(&entry.position) {
                    replay.recovery(record, controllers.as_ref());
                }
            }
            IdentityEvent::Record(IdentityRecord::DeviceStanding(signed)) => {
                let device = signed.statement.device;
                if let Some(key) = entry.stated_with(cx.device_set, device)
                    && let Ok(standing) = DeviceStanding::verify(signed, cx.owner, &key)
                {
                    replay.holding.insert(device, standing.clone());
                }
            }
            IdentityEvent::Record(IdentityRecord::BindingRevocation { proof, revocation }) => {
                replay.revocation(proof, revocation, entry.position, point.at);
            }
            IdentityEvent::ControllerVeto(_) | IdentityEvent::Record(_) => {}
        }
        for (change, settles) in changes.remove(&entry.position).into_iter().flatten() {
            replay.changed(change, settles, point);
        }
        replay.through = entry.position;
    }
    replay.mature(now)?;
    let controller_status = ordered.iter().rev().find_map(|entry| {
        let IdentityEvent::Record(IdentityRecord::Posture {
            status: Some(status),
            ..
        }) = &entry.event
        else {
            return None;
        };
        if status.statement.set != replay.set || entry.position > read.position {
            return None;
        }
        crate::ControllerStatus::verify(status, cx.owner, cx.root?, entry.sequenced_at).ok()?;
        Some(status.clone())
    });
    let state = IdentityState {
        controller_status,
        bindings: replay.bindings,
        controller_set: Some(replay.set),
        history: replay.history,
        statements: replay.statements,
        recoveries: replay.recoveries,
        revocations: replay.revocations,
        contests: replay.contests,
        void_codes: replay.void_codes,
    };
    Ok((state, replay.voids))
}
