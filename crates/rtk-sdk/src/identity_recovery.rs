//! The second loss case of §4.6: every device of a principal is lost and its recovery code was
//! kept.
//!
//! The code is entered only into a native client, which derives the recovery signer from it
//! locally and signs two statements: the certificate of a new device (admitted by the recovery
//! signer, which has the same authority as a device) and the rotation of the recovery signer to
//! the key of a fresh code it generated, so the code it used is consumed. The new device
//! countersigns the rotation and carries both to the principal's org identity authority, which
//! records them in the principal's device-set chain and in KT; from then on the old code
//! admits nothing. The new device signs a recovery announcement into the same admission. The
//! authority journals it at the principal's sequencer before KT names the device, which opens an
//! objection window: any surviving device of the principal can veto it, and the principal's
//! high-risk rights are withheld until it closes. The new device journals the same announcement
//! once it is connected, so it holds the entry itself. Neither the code nor anything derived from it but those two
//! signatures ever leaves the native client.

use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, IdentityRecord, LinkApproval, RecoveredControllers,
    RecoveryAdmission, RecoveryAnnouncement, RecoveryKeyRotation, RecoveryState,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{ClientClass, DeviceId, HasOutcome, KeyCustody, Outcome, PrincipalId};

use crate::endpoint::Ctx;
use crate::facts::{ChainEntry, PrincipalFacts, RecoveryChange};
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// At an identity authority: the announcement of a recovery it admitted and has not journaled yet,
/// by principal.
const ADMITTED: &str = "recovery-admitted";

/// The settlement this device signed and journals, by the device it removes.
const SETTLING: &str = "recovery-settling";

/// The recovered identity this device installed and has not yet announced.
const UNANNOUNCED: &[u8] = b"recovery-unannounced";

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
        .get::<RecoveryAdmission>(
            kind::RECOVERY_REQUESTED,
            approval.certificate.statement.principal.as_bytes(),
        )?
        .is_some_and(|admission| admission.certificate == approval.certificate))
}

/// Installing a recovered identity leaves its recovery announcement to journal at the principal's
/// sequencer. Until this device holds that entry it withholds the principal's high-risk rights
/// itself (§4.6).
pub(crate) fn installed(ctx: &Ctx<'_>, approval: &LinkApproval) -> Result<()> {
    let certificate = &approval.certificate.statement;
    if certificate.admitted_by == Admitter::RecoverySigner(certificate.principal) {
        let admission: RecoveryAdmission = ctx
            .tx
            .get(kind::RECOVERY_REQUESTED, certificate.principal.as_bytes())?
            .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
        let announced = admission.announced(ctx.now)?;
        ctx.tx.put(kind::SINGLETON, UNANNOUNCED, &announced)?;
        journal_admission(ctx, &admission, approval.certificate_signer)?;
    }
    ctx.tx.delete_prefix(kind::RECOVERY_REQUESTED, &[])
}

/// An admission that was tried on the principal's device set and holds.
struct Checked {
    /// The journal record that announces it.
    announced: IdentityRecord,
    /// The recovery signer that made it.
    signer: rtk_crypto::VerifyingKey,
    /// The principal's facts with the device admitted and the next code in force.
    facts: PrincipalFacts,
}

/// Check `admission` against `facts`: the recovery signer in force must have signed it, because a
/// spent code signs for nobody any more. The device and the next code are tried together, before
/// anything of it is journaled: a device let in while the change of the code fails would leave the
/// person with a new code that is worthless and the used one in force.
fn checked(
    ctx: &Ctx<'_>,
    facts: &PrincipalFacts,
    admission: &RecoveryAdmission,
) -> Result<Checked> {
    let announced = admission.announced(ctx.now)?;
    let certificate = &admission.certificate.statement;
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let signer = set
        .recovery_key()
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    if admission.certificate.verify(&signer).is_err()
        || crate::identity_journal::state_of(ctx, facts.principal())?
            .void_codes
            .contains(&signer)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    if let Some(controllers) = &admission.controllers {
        controllers.named_by(&signer)?;
    }
    if certificate.client_class != ClientClass::Native
        || certificate.key_custody != KeyCustody::PrincipalHeld
        || certificate.admitted_by != Admitter::RecoverySigner(certificate.principal)
        || admission.rotation.statement.principal != certificate.principal
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if set.device(certificate.device).is_some() {
        return Err(Outcome::DeviceDuplicate.into());
    }
    let mut facts = facts.clone();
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
    let tried =
        crate::receive::verdict(facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust))?;
    if tried.ok().and_then(|set| set.recovery_key()) != Some(admission.rotation.statement.new_key) {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(Checked {
        announced,
        signer,
        facts,
    })
}

/// The admission and the recovery signer's rotation go to the principal's journal too, in that
/// order, so every device of the principal and its identity authority hold them.
fn journal_admission(
    ctx: &Ctx<'_>,
    admission: &RecoveryAdmission,
    signer: rtk_crypto::VerifyingKey,
) -> Result<()> {
    crate::identity_journal::journal_device_set(
        ctx,
        rtk_identity::DeviceSetChange::Admitted {
            certificate: admission.certificate.clone(),
            signer,
        },
    )?;
    crate::identity_journal::journal_device_set(
        ctx,
        rtk_identity::DeviceSetChange::RecoveryRotated {
            rotation: admission.rotation.clone(),
            device_signature: admission.device_signature,
            signer: admission.certificate.statement.device_key,
        },
    )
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

/// Another device of the principal announced this one's recovery where `held` has that entry.
pub(crate) fn announced_elsewhere(
    ctx: &Ctx<'_>,
    held: &[crate::identity_journal::IdentityNotice],
) -> Result<()> {
    let Some(record) = ctx.tx.get::<IdentityRecord>(kind::SINGLETON, UNANNOUNCED)? else {
        return Ok(());
    };
    let event = rtk_identity::IdentityEvent::Record(record).to_authority()?;
    if held.iter().any(|notice| notice.event == event) {
        ctx.tx.delete(kind::SINGLETON, UNANNOUNCED)?;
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
    /// recovery signer's rotation to the key of the native client's fresh code. `controllers` are the
    /// keys made here that the recovery signer names to take the controllers' place, where this
    /// device serves no agent (§12.9). Only an endpoint that belongs to no space can take on a
    /// recovered identity.
    pub async fn prepare_recovery_admission(
        &self,
        certificate: Signed<DeviceCertificate>,
        rotation: Signed<RecoveryKeyRotation>,
        controllers: Option<RecoveredControllers>,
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
            let announcement = Signed::sign(
                match &controllers {
                    Some(controllers) => RecoveryAnnouncement::recovered_with(
                        &certificate.statement,
                        controllers.named.statement.set.clone(),
                    ),
                    None => RecoveryAnnouncement::recovered(&certificate.statement),
                },
                ctx.inner.keys().signing(),
            )?;
            let admission = RecoveryAdmission {
                certificate,
                rotation,
                device_signature,
                announcement,
                controllers,
            };
            admission.announced(ctx.now)?;
            ctx.tx
                .put(kind::RECOVERY_REQUESTED, principal.as_bytes(), &admission)?;
            Ok(admission)
        })
        .await
    }

    /// At the principal's org identity authority, `authority` being the key this endpoint
    /// certifies the principal's credential with: record the recovery `admission` in the
    /// principal's device-set chain (§4.6). The certificate must be signed by the recovery
    /// signer the chain holds now and the rotation by the same signer and the new device, so a
    /// code admits one device once. Repeating the same admission returns the same approval.
    ///
    /// The recovery's announcement waits here for [`Self::announce_admitted`], which the authority
    /// calls before it publishes the device.
    pub async fn admit_recovered_device(
        &self,
        admission: RecoveryAdmission,
        authority: rtk_crypto::VerifyingKey,
    ) -> Result<LinkApproval> {
        self.run_changed(move |ctx| {
            let certificate = &admission.certificate.statement;
            let principal = certificate.principal;
            let facts = crate::facts::load(ctx.tx, principal)?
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
            let Checked {
                announced,
                signer,
                facts,
            } = checked(ctx, &facts, &admission)?;
            crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts.clone())?;
            let mut waiting: Vec<IdentityRecord> = ctx
                .tx
                .get(ADMITTED, principal.as_bytes())?
                .unwrap_or_default();
            waiting.push(announced);
            ctx.tx.put(ADMITTED, principal.as_bytes(), &waiting)?;
            tracing::info!(target: "rtk_sdk", %principal, device = %certificate.device, "device admitted by the recovery signer");
            approval(&facts, admission.certificate, signer)
        })
        .await
    }

    /// At `principal`'s identity authority, under its `access`: journal the announcement of each
    /// recovery it admitted, which opens the objection window (§4.6). Nobody learns of the device
    /// before this succeeded. Whether there was one. One that is refused stays unannounced, holds up
    /// no other, and is the error this ends with.
    pub async fn announce_admitted(
        &self,
        client: &BrokerClient,
        access: rtk_broker::wire::AuthorityAccess,
        principal: PrincipalId,
    ) -> Result<bool> {
        let waiting: Vec<IdentityRecord> = self
            .run(move |ctx| {
                Ok(ctx
                    .tx
                    .get(ADMITTED, principal.as_bytes())?
                    .unwrap_or_default())
            })
            .await?;
        if waiting.is_empty() {
            return Ok(false);
        }
        let mut refused = None;
        let mut announced = Vec::new();
        for record in waiting {
            match self
                .announce(client, access.clone(), principal, record.clone())
                .await
            {
                Ok(()) => announced.push(record),
                Err(error) => {
                    tracing::warn!(target: "rtk_sdk", %principal, outcome = %error.outcome(), "a recovery was not announced, and its device stays unpublished");
                    refused.get_or_insert(error);
                }
            }
        }
        let any = !announced.is_empty();
        self.run(move |ctx| {
            // One admitted meanwhile still waits.
            let mut held: Vec<IdentityRecord> = ctx
                .tx
                .get(ADMITTED, principal.as_bytes())?
                .unwrap_or_default();
            held.retain(|record| !announced.contains(record));
            ctx.tx.put(ADMITTED, principal.as_bytes(), &held)
        })
        .await?;
        refused.map_or(Ok(any), Err)
    }

    /// Journal one admitted recovery, and see that its readers accept it.
    async fn announce(
        &self,
        client: &BrokerClient,
        access: rtk_broker::wire::AuthorityAccess,
        principal: PrincipalId,
        record: IdentityRecord,
    ) -> Result<()> {
        let IdentityRecord::Recovery { announcement, .. } = &record else {
            return Ok(());
        };
        let announcement = announcement.clone();
        self.authority_submit(client, access, record).await?;
        // An entry every reader refuses, as one dated after the sequencer's clock, opens no window:
        // the device then stays unpublished.
        let state = self
            .run(move |ctx| {
                // The authority may recover its own principal.
                let own = principal == ctx.principal()?;
                crate::identity_journal::recovery_state(
                    ctx.tx,
                    &ctx.inner.trust,
                    ctx.now,
                    principal,
                    own,
                    &announcement,
                )
            })
            .await?;
        match state {
            None | Some(RecoveryState::Refused(_)) => Err(Outcome::PolicyDenied.into()),
            Some(_) => Ok(()),
        }
    }

    /// The devices a recovery code admitted to `principal` whose announcement is not journaled as far
    /// as this endpoint knows: those it admitted as the authority, and its own.
    pub async fn unannounced_devices(&self, principal: PrincipalId) -> Result<Vec<DeviceId>> {
        self.run(move |ctx| {
            let waiting: Vec<IdentityRecord> = ctx
                .tx
                .get(ADMITTED, principal.as_bytes())?
                .unwrap_or_default();
            let own: Option<IdentityRecord> = ctx.tx.get(kind::SINGLETON, UNANNOUNCED)?;
            Ok(waiting
                .into_iter()
                .chain(own)
                .filter_map(|record| match record {
                    IdentityRecord::Recovery { announcement, .. }
                        if announcement.statement.principal == principal =>
                    {
                        announcement.statement.device
                    }
                    _ => None,
                })
                .collect())
        })
        .await
    }

    /// On a device of the principal that `admission` recovers: journal the announcement, which opens
    /// the objection window, and then the admission and the rotation of the recovery signer. The new
    /// device reads and writes no broker, so another device of its principal does this for it. The
    /// same admission again goes on where it stopped.
    pub async fn announce_for(
        &self,
        client: &BrokerClient,
        admission: RecoveryAdmission,
    ) -> Result<()> {
        let carried = admission.clone();
        let (record, signer) = self
            .run(move |ctx| {
                let principal = ctx.principal()?;
                let certificate = &carried.certificate;
                if certificate.statement.principal != principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                let facts = crate::facts::load(ctx.tx, principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                let known = facts
                    .chain
                    .iter()
                    .find(|entry| entry.certificate == *certificate)
                    .map(|entry| entry.signer);
                match known {
                    Some(signer) => Ok((carried.announced(ctx.now)?, signer)),
                    None => checked(ctx, &facts, &carried)
                        .map(|checked| (checked.announced, checked.signer)),
                }
            })
            .await?;
        self.submit_identity_record(client, record).await?;
        self.run(move |ctx| journal_admission(ctx, &admission, signer))
            .await?;
        self.submit_device_set_changes(client).await
    }

    /// On a device that no recovery brought: what the person's recovery client is asked, so that the
    /// code agrees to the removal of `removed` (§4.6, §4.11).
    pub async fn settlement_request(
        &self,
        removed: rtk_types::DeviceId,
    ) -> Result<rtk_identity::SettlementRequest> {
        self.run(move |ctx| {
            let principal = ctx.principal()?;
            let facts = crate::facts::load(ctx.tx, principal)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
            if set.recovered_through(ctx.inner.device).is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            if removed == ctx.inner.device || !set.active_devices().any(|device| device == removed)
            {
                return Err(Outcome::NotFound.into());
            }
            Ok(rtk_identity::SettlementRequest {
                principal,
                device: ctx.inner.device,
                removed,
                not_before: facts.next_change_at(ctx.now),
            })
        })
        .await
    }

    /// Settle, with what the recovery client signed: journal the removal together with the change of
    /// the code. The same proof again goes on where it stopped. The device is then removed like any
    /// other, and what decided that is this record. Returns that device.
    pub async fn settle_recovery(
        &self,
        client: &BrokerClient,
        proof: rtk_identity::SettlementProof,
    ) -> Result<rtk_types::DeviceId> {
        let removed = proof.consent.statement.device;
        let settlement = self
            .run(move |ctx| {
                let held: Option<rtk_identity::RecoverySettlement> =
                    ctx.tx.get(SETTLING, removed.as_bytes())?;
                if let Some(held) = held
                    .filter(|held| held.consent == proof.consent && held.rotation == proof.rotation)
                {
                    return Ok(held);
                }
                let principal = ctx.principal()?;
                let facts = crate::facts::load(ctx.tx, principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let code = set
                    .recovery_key()
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                let rotated_at = proof.rotation.statement.rotated_at;
                if rotated_at > facts.next_change_at(ctx.now) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let removal = rtk_identity::DeviceSetRemoval {
                    principal,
                    device: removed,
                    // The change of the code comes first, and no two changes share a time.
                    removed_at: rotated_at.saturating_add(rtk_types::DurationMs::from_millis(1)),
                };
                let keys = ctx.inner.keys();
                let settlement = rtk_identity::RecoverySettlement {
                    removal: Signed::sign(removal, keys.signing())?,
                    signer: keys.verifying_key(),
                    device_signature: keys
                        .signing()
                        .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &proof.rotation.statement)?,
                    consent: proof.consent,
                    rotation: proof.rotation,
                };
                settlement.check(&set, &code)?;
                // Both changes are tried together before anything is journaled.
                let mut tried = facts;
                let after_certificates = tried.chain.len();
                tried.recovery_changes.push(RecoveryChange {
                    after_certificates,
                    signer: settlement.signer,
                    rotation: settlement.rotation.clone(),
                    device_signature: settlement.device_signature,
                });
                tried.removals.push(crate::facts::DeviceRemoval {
                    after_certificates,
                    removal: settlement.removal.clone(),
                    signer: settlement.signer,
                });
                let after = tried.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust);
                let next = crate::receive::verdict(after)?
                    .ok()
                    .and_then(|set| set.recovery_key());
                if next != Some(settlement.rotation.statement.new_key) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let key = removed.as_bytes();
                ctx.tx.put(SETTLING, key, &settlement)?;
                ctx.tx.put(
                    crate::identity_ops::PENDING_REMOVAL,
                    key,
                    &settlement.removal,
                )?;
                ctx.tx.put(
                    crate::identity_confirm::REMOVAL_DECIDED,
                    key,
                    &rtk_broker::wire::RemovalGround::RecoveryCode,
                )?;
                Ok(settlement)
            })
            .await?;
        self.submit_identity_record(client, IdentityRecord::Settlement(Box::new(settlement)))
            .await?;
        Ok(removed)
    }

    /// Journal the settlement that decided the removal of `device`, if one did: the broker revokes the
    /// device on that ground only once it has the record.
    pub async fn resume_settlement(
        &self,
        client: &BrokerClient,
        device: rtk_types::DeviceId,
    ) -> Result<()> {
        let held = self
            .run(move |ctx| {
                ctx.tx
                    .get::<rtk_identity::RecoverySettlement>(SETTLING, device.as_bytes())
            })
            .await?;
        if let Some(settlement) = held {
            self.submit_identity_record(client, IdentityRecord::Settlement(Box::new(settlement)))
                .await?;
        }
        Ok(())
    }

    /// On a device that installed a recovered identity: journal its recovery announcement at
    /// the principal's sequencer, as its authority did, and hold the entry (§4.6).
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
