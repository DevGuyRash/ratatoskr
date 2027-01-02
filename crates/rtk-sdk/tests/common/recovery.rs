//! A device that a recovery code let in, and what the identity journal says of it (PRD §4.6).

use super::{Member, Pki};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, DeviceControllerVeto, IdentityEvent, IdentityRecord,
    RecoveryAnnouncement, RecoveryCode, RecoveryEventKind, RecoveryKeyRotation, SpentCode,
    recovery_event,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed, Statement};
use rtk_sdk::IdentityNotice;
use rtk_types::{ClientClass, DeviceId, KeyCustody, PrincipalId, Timestamp};

/// The recovery code of `member`, which its facts name from now on.
pub async fn with_code(member: &mut Member) -> RecoveryCode {
    member.endpoint.prepare_recovery_handoff().await.unwrap();
    member.facts = member
        .endpoint
        .identity_facts(member.principal)
        .await
        .unwrap();
    let code = member.endpoint.unsaved_recovery_code().await.unwrap();
    RecoveryCode::from_bytes(&code.unwrap()).unwrap()
}

pub fn signed<T: Statement>(statement: T, code: &RecoveryCode) -> Signed<T> {
    Signed {
        signature: code.sign(&statement).unwrap(),
        statement,
    }
}

/// A device that runs no program of ours: its ID and its key.
pub struct Device {
    pub id: DeviceId,
    pub key: SigningKey,
}

impl Device {
    pub fn new(seed: u8) -> Self {
        Self {
            id: DeviceId::from_bytes([seed; 16]),
            key: device_key(seed),
        }
    }

    pub fn certificate(
        &self,
        principal: PrincipalId,
        admitted_by: Admitter,
        issued_at: Timestamp,
    ) -> DeviceCertificate {
        DeviceCertificate {
            device: self.id,
            principal,
            device_key: self.key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by,
            issued_at,
        }
    }

    /// The certificate `code` signs for this device.
    pub fn recovered(
        &self,
        principal: PrincipalId,
        code: &RecoveryCode,
        at: Timestamp,
    ) -> Signed<DeviceCertificate> {
        let admitted_by = Admitter::RecoverySigner(principal);
        signed(self.certificate(principal, admitted_by, at), code)
    }

    /// What announces that recovery: the certificate and the change to the next code.
    pub fn announcement(
        &self,
        certificate: &Signed<DeviceCertificate>,
        code: &RecoveryCode,
    ) -> IdentityRecord {
        let next = RecoveryCode::generate(&mut SeededRng::from_u64(7));
        self.announcement_with(certificate, code, &next)
    }

    /// The same where the recovery puts `next` in force.
    pub fn announcement_with(
        &self,
        certificate: &Signed<DeviceCertificate>,
        code: &RecoveryCode,
        next: &RecoveryCode,
    ) -> IdentityRecord {
        let recovered = &certificate.statement;
        let rotation = RecoveryKeyRotation {
            role: None,
            controllers: None,
            backup_key: None,
            principal: recovered.principal,
            new_key: next.verifying_key(),
            rotated_at: recovered.issued_at,
            old_key: None,
        };
        let device_signature = self
            .key
            .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation)
            .unwrap();
        let announcement = RecoveryAnnouncement::recovered(recovered);
        IdentityRecord::Recovery {
            announcement: Signed::sign(announcement, &self.key).unwrap(),
            authority: None,
            certificate: Some(certificate.clone()),
            controllers: None,
            code: Some(SpentCode {
                signer: code.verifying_key(),
                rotation: signed(rotation, code),
                device_signature,
            }),
        }
    }
}

pub fn device_key(seed: u8) -> SigningKey {
    SigningKey::generate(&mut SeededRng::from_u64(seed.into()), KeyClass::Device)
}

/// `record` as the broker journaled it at `position`.
pub fn journaled(
    pki: &Pki,
    position: u64,
    at: Timestamp,
    record: IdentityRecord,
) -> IdentityNotice {
    let principal = record.principal();
    let event = IdentityEvent::Record(record).to_authority().unwrap();
    IdentityNotice {
        receipt: Signed::sign(
            rtk_broker::wire::IdentitySequenced {
                principal,
                position,
                event: event.dedup_key().unwrap().0,
                sequenced_at: at,
            },
            &pki.broker,
        )
        .unwrap(),
        event,
    }
}

/// The objection that `signer`, a controller of the person, makes to the recovery `certificate`
/// came from.
pub fn objection(
    certificate: &Signed<DeviceCertificate>,
    recovered_at: Timestamp,
    signer: &SigningKey,
) -> IdentityRecord {
    let recovered = &certificate.statement;
    let event = recovery_event(
        recovered.principal,
        RecoveryEventKind::RecoveredWithRecoveryKey,
        Some(recovered.device),
        None,
        recovered.issued_at,
        recovered_at,
        rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW,
    )
    .unwrap();
    let veto = DeviceControllerVeto {
        signer: signer.verifying_key(),
        principal: recovered.principal,
        change: event.digest().unwrap(),
    };
    IdentityRecord::DeviceVeto(Signed::sign(veto, signer).unwrap())
}
