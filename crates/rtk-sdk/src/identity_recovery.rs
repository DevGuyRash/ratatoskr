//! The second loss case of §4.6: every device of a principal is lost and its recovery code was
//! kept.
//!
//! The code is entered only into a native client, which derives the recovery signer from it
//! locally and signs two statements: the certificate of a new device (admitted by the recovery
//! signer, which has the same authority as a device) and the rotation of the recovery signer to
//! the key of a fresh code it generated, so the code it used is consumed. The new device
//! countersigns the rotation and carries both to the principal's org identity authority, which
//! records them in the principal's device-set chain and in KT; from then on the old code
//! admits nothing. The new device installs the recovered identity and, once it reaches the
//! principal's sequencer, journals a recovery announcement that opens an objection window: any
//! surviving device of the principal can veto it, and the principal's high-risk rights are
//! withheld until it closes. A recovery key beside the code (§4.11,
//! [`rtk_identity::recovery_keys`]) takes the same path: it names the signer the native client
//! made, which then signs as a code's would. Neither the code nor anything derived from it but those two
//! signatures ever leaves the native client.

use rtk_identity::{
    AnnouncementSigner, DEVICE_SET_RECOVERY_KEY_ROTATION, IdentityRecord, LinkApproval,
    RecoveryAdmission, RecoveryAnnouncement, RecoveryEventKind, RecoveryKeyChange,
    RecoveryKeyRotation,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{ClientClass, KeyCustody, Outcome};

use crate::endpoint::Ctx;
use crate::facts::{ChainEntry, PrincipalFacts, RecoveryChange};
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// The recovered identity this device installed and has not yet announced.
const UNANNOUNCED: &[u8] = b"recovery-unannounced";

/// How long after it was signed a recovery key's word is taken: time to carry it by hand. A bound
/// key whose role has ended cannot date itself back past this.
const SUCCESSION_FRESHNESS: rtk_types::DurationMs = rtk_types::DurationMs::from_hours(24);

/// The approval an identity authority hands back for `facts`, admitting `certificate`.
fn approval(
    facts: &PrincipalFacts,
    certificate: Signed<DeviceCertificate>,
    signer: rtk_crypto::VerifyingKey,
) -> Result<LinkApproval> {
    Ok(LinkApproval {
        certificate,
        certificate_signer: signer,
        credential: facts.credential.clone(),
        authority: facts.authority.clone(),
        facts: rtk_codec::to_vec(facts)?,
    })
}

/// Whether `approval` admits exactly the certificate this device asked a recovery signer for.
pub(crate) fn requested(ctx: &Ctx<'_>, approval: &LinkApproval) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<Signed<DeviceCertificate>>(
            kind::RECOVERY_REQUESTED,
            approval.certificate.statement.principal.as_bytes(),
        )?
        .is_some_and(|certificate| certificate == approval.certificate))
}

/// Installing a recovered identity signs its recovery announcement, which waits for the
/// principal's sequencer. Until it is journaled no objection window has opened, so the
/// principal's high-risk rights stay withheld (§4.6).
pub(crate) fn installed(ctx: &Ctx<'_>, approval: &LinkApproval) -> Result<()> {
    let certificate = &approval.certificate.statement;
    if certificate.admitted_by == Admitter::RecoverySigner(certificate.principal) {
        let announcement = Signed::sign(
            RecoveryAnnouncement {
                principal: certificate.principal,
                kind: RecoveryEventKind::RecoveredWithRecoveryKey,
                signer: AnnouncementSigner::Device(ctx.inner.device),
                device: Some(ctx.inner.device),
                approving_device: None,
                removed_device: None,
                org: Some(approval.credential.statement.org),
                controller_set: None,
                proposed_at: ctx.now,
            },
            ctx.inner.keys().signing(),
        )?;
        ctx.tx.put(
            kind::SINGLETON,
            UNANNOUNCED,
            &IdentityRecord::Recovery {
                announcement,
                authority: None,
                certificate: Some(approval.certificate.clone()),
            },
        )?;
        // The admission and the recovery signer's rotation go to the principal's journal too,
        // in that order, so every device of the principal and its identity authority hold them.
        let facts = crate::facts::load(ctx.tx, certificate.principal)?
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        // What made the certificate's signer the recovery signer comes before what it signed.
        if let Some(record) = facts.recovery_keys.last()
            && matches!(&record.change, RecoveryKeyChange::Succeeded { succession, .. }
                if succession.new_key == approval.certificate_signer)
        {
            crate::identity_journal::journal_device_set(
                ctx,
                rtk_identity::DeviceSetChange::RecoveryKey(record.change.clone()),
            )?;
        }
        crate::identity_journal::journal_device_set(
            ctx,
            rtk_identity::DeviceSetChange::Admitted {
                certificate: approval.certificate.clone(),
                signer: approval.certificate_signer,
            },
        )?;
        if let Some(change) = facts.recovery_changes.last() {
            crate::identity_journal::journal_device_set(
                ctx,
                rtk_identity::DeviceSetChange::RecoveryRotated {
                    rotation: change.rotation.clone(),
                    device_signature: change.device_signature,
                    signer: change.signer,
                },
            )?;
        }
    }
    ctx.tx.delete_prefix(kind::RECOVERY_REQUESTED, &[])
}

/// A recovery announced in a principal's journal: record the device the recovery signer
/// admitted in this endpoint's view of the principal's device set, checked against the
/// recovery signer that view holds (§4.3: a device certificate is signed by a device in the set
/// or by the recovery signer). A certificate that does not check is left out.
pub(crate) fn learn(ctx: &Ctx<'_>, event: &rtk_proto::AuthorityEvent) -> Result<()> {
    let Ok(Some(rtk_identity::IdentityEvent::Record(IdentityRecord::Recovery {
        certificate: Some(certificate),
        ..
    }))) = rtk_identity::IdentityEvent::from_authority(event)
    else {
        return Ok(());
    };
    let principal = certificate.statement.principal;
    let Some(mut facts) = crate::facts::load(ctx.tx, principal)? else {
        return Ok(());
    };
    let Some(signer) =
        crate::receive::verdict(facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust))?
            .ok()
            .and_then(|set| {
                set.recovery_key()
                    .filter(|_| set.device(certificate.statement.device).is_none())
            })
    else {
        return Ok(());
    };
    if certificate.statement.admitted_by != Admitter::RecoverySigner(principal) {
        return Ok(());
    }
    facts.chain.push(ChainEntry {
        certificate,
        signer,
    });
    if let Err(error) = crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts) {
        tracing::info!(target: "rtk_sdk", %principal, %error, "a recovered device did not check against the recovery signer");
    }
    Ok(())
}

/// Whether this device holds a recovered identity it has not announced yet.
pub(crate) fn unannounced(ctx: &Ctx<'_>) -> Result<bool> {
    ctx.tx.exists(kind::SINGLETON, UNANNOUNCED)
}

impl Endpoint {
    /// On the new device: take part in the recovery a native client authorized with the
    /// principal's recovery signer. `certificate` must certify this device's own key for the
    /// principal, admitted by its recovery signer; this device countersigns `rotation`, the
    /// recovery signer's rotation to the key of the native client's fresh code. Only an
    /// endpoint that belongs to no space can take on a recovered identity.
    pub async fn prepare_recovery_admission(
        &self,
        certificate: Signed<DeviceCertificate>,
        rotation: Signed<RecoveryKeyRotation>,
        succession: Option<RecoveryKeyChange>,
    ) -> Result<RecoveryAdmission> {
        let device = self.device();
        let key = self.device_key();
        self.run(move |ctx| {
            let principal = rotation.statement.principal;
            let expected = DeviceCertificate {
                device,
                principal,
                device_key: key,
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::RecoverySigner(principal),
                issued_at: certificate.statement.issued_at,
            };
            if certificate.statement != expected
                || certificate.statement.issued_at > ctx.now
                || rotation.statement.rotated_at > ctx.now
                || rotation.statement.new_key == key
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if !crate::space::all(ctx.tx)?.is_empty() {
                return Err(Outcome::PolicyDenied.into());
            }
            let device_signature = ctx
                .inner
                .keys()
                .signing()
                .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation.statement)?;
            ctx.tx
                .put(kind::RECOVERY_REQUESTED, principal.as_bytes(), &certificate)?;
            Ok(RecoveryAdmission {
                certificate,
                rotation,
                device_signature,
                succession,
            })
        })
        .await
    }

    /// At the principal's org identity authority, `authority` being the key this endpoint
    /// certifies the principal's credential with: record the recovery `admission` in the
    /// principal's device-set chain (§4.6). The certificate must be signed by the recovery
    /// signer the chain holds now and the rotation by the same signer and the new device, so a
    /// code admits one device once. Repeating the same admission returns the same approval.
    pub async fn admit_recovered_device(
        &self,
        admission: RecoveryAdmission,
        authority: rtk_crypto::VerifyingKey,
    ) -> Result<LinkApproval> {
        self.run_changed(move |ctx| {
            let certificate = &admission.certificate.statement;
            let principal = certificate.principal;
            let mut facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            if facts.authority.key != authority {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::identity_journal::require_not_ended(ctx, principal)?;
            if let Some(entry) = facts
                .chain
                .iter()
                .find(|entry| entry.certificate == admission.certificate)
            {
                return approval(&facts, entry.certificate.clone(), entry.signer);
            }
            if let Some(change) = &admission.succession {
                // A key whose binding ended names nobody any more, whatever time it signs: its word
                // is taken only while it is fresh and the binding still runs.
                let RecoveryKeyChange::Succeeded { succession, .. } = change else {
                    return Err(Outcome::PolicyDenied.into());
                };
                if succession.signed_at > ctx.now
                    || ctx.now.saturating_since(succession.signed_at) > SUCCESSION_FRESHNESS
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let live = facts
                    .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?
                    .recovery_keys()
                    .iter()
                    .filter_map(|held| held.binding().ok())
                    .any(|binding| binding.key == succession.key && ctx.now < binding.expiry);
                if !live {
                    return Err(Outcome::NotAdmitted.into());
                }
                facts.recovery_keys.push(crate::facts::RecoveryKeyRecord {
                    after_certificates: facts.chain.len(),
                    change: change.clone(),
                });
            }
            let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            let signer = set
                .recovery_key()
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            // A spent code no longer signs for the principal's recovery signer.
            if admission.certificate.verify(&signer).is_err() {
                return Err(Outcome::NotAdmitted.into());
            }
            if certificate.client_class != ClientClass::Native
                || certificate.key_custody != KeyCustody::PrincipalHeld
                || certificate.admitted_by != Admitter::RecoverySigner(principal)
                || admission.rotation.statement.principal != principal
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if set.device(certificate.device).is_some() {
                return Err(Outcome::DeviceDuplicate.into());
            }
            facts.chain.push(ChainEntry {
                certificate: admission.certificate.clone(),
                signer,
            });
            facts.recovery_changes.push(RecoveryChange {
                after_certificates: facts.chain.len(),
                signer: certificate.device_key,
                rotation: admission.rotation.clone(),
                device_signature: admission.device_signature,
            });
            crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts.clone())?;
            tracing::info!(target: "rtk_sdk", %principal, device = %certificate.device, "device admitted by the recovery signer");
            approval(&facts, admission.certificate, signer)
        })
        .await
    }

    /// Bind or revoke one of this principal's recovery keys beside its code (§4.11), as the
    /// person's own device and recovery signer signed it, and journal it for the principal.
    pub async fn change_recovery_keys(&self, change: RecoveryKeyChange) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            if change.principal() != principal
                || matches!(change, RecoveryKeyChange::Succeeded { .. })
                || change.at() > ctx.now
                || ctx.now.saturating_since(change.at()) > SUCCESSION_FRESHNESS
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let mut facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            if facts.recovery_keys.iter().any(|held| held.change == change) {
                return Ok(());
            }
            facts.recovery_keys.push(crate::facts::RecoveryKeyRecord {
                after_certificates: facts.chain.len(),
                change: change.clone(),
            });
            crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?;
            crate::identity_journal::journal_device_set(
                ctx,
                rtk_identity::DeviceSetChange::RecoveryKey(change),
            )
        })
        .await
    }

    /// On a device that installed a recovered identity: journal its recovery announcement at
    /// the principal's sequencer, which opens the objection window, and broadcast it (§4.6).
    /// Returns whether there was one to announce.
    pub async fn announce_recovery(&self, client: &BrokerClient) -> Result<bool> {
        let record = self
            .run(|ctx| ctx.tx.get::<IdentityRecord>(kind::SINGLETON, UNANNOUNCED))
            .await?;
        let Some(record) = record else {
            return Ok(false);
        };
        self.submit_identity_record(client, record).await?;
        self.run(|ctx| ctx.tx.delete(kind::SINGLETON, UNANNOUNCED))
            .await?;
        Ok(true)
    }
}
