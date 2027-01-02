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

use rtk_env::log::{Step, note};
use rtk_identity::{
    DEVICE_SET_RECOVERY_KEY_ROTATION, IdentityRecord, LinkApproval, RecoveredControllers,
    RecoveryAdmission, RecoveryAnnouncement, RecoveryKeyRotation, RecoveryState,
};
use rtk_proto::{Admitter, DeviceCertificate, Signed};
use rtk_types::{ClientClass, DeviceId, HasOutcome, KeyCustody, Outcome, PrincipalId, Timestamp};

use crate::endpoint::Ctx;
use crate::facts::{ChainEntry, PrincipalFacts, RecoveryChange};
use crate::first_code::Why;
use crate::store::kind;
use crate::{BrokerClient, Endpoint, Result, SdkError};

/// At an identity authority: the announcement of a recovery it admitted and has not journaled yet,
/// by principal.
const ADMITTED: &str = "recovery-admitted";

/// A lost reply proves nothing. Retire a pending admission only when replay
/// accepted another spend of its signer, including dependent grants made here.
pub(crate) fn overtaken(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    read: &rtk_identity::history::History<'_>,
) -> Result<Vec<IdentityRecord>> {
    let Some(mut pending) = ctx
        .tx
        .get::<Vec<IdentityRecord>>(ADMITTED, principal.as_bytes())?
    else {
        return Ok(Vec::new());
    };
    let mut lost = Vec::new();
    let mut ended = Vec::new();
    pending.retain(|record| {
        let IdentityRecord::Recovery {
            code: Some(code), ..
        } = record
        else {
            return true;
        };
        if read.has(record)
            || !(ended.contains(&code.signer)
                || read
                    .facts
                    .recovery_changes
                    .iter()
                    .any(|held| held.rotation.verify(&code.signer).is_ok()))
        {
            return true;
        }
        ended.push(code.rotation.statement.new_key);
        lost.push(record.clone());
        false
    });
    if !lost.is_empty() {
        ctx.tx.put(ADMITTED, principal.as_bytes(), &pending)?;
    }
    Ok(lost)
}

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
        let announced = admission.announced(approval.certificate_signer, ctx.now)?;
        ctx.tx.put(kind::SINGLETON, UNANNOUNCED, &announced)?;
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
/// spent code signs for nobody any more. While the journal is known to go on beyond what was read of
/// it, nobody can say which code that is. The device and the next code are tried together, before
/// anything of it is journaled: a device let in while the change of the code fails would leave the
/// person with a new code that is worthless and the used one in force.
fn checked(
    ctx: &Ctx<'_>,
    facts: &PrincipalFacts,
    admission: &RecoveryAdmission,
) -> Result<Checked> {
    admission.check(ctx.now)?;
    if crate::first_code::ahead(ctx, facts)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    let certificate = &admission.certificate.statement;
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let signer = set
        .recovery_key()
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let signer = if let Some(role) = &admission.rotation.statement.role {
        let head = crate::facts::marks(ctx.tx)?
            .kt_at
            .ok_or(Outcome::PolicyInputStale)?;
        role.live(
            &crate::identity_bindings::live(ctx, facts.principal())?,
            ctx.now,
            head,
            &ctx.bounds()?,
        )?;
        role.mandate.delegate
    } else {
        signer
    };
    if admission.certificate.verify(&signer).is_err()
        || crate::identity_journal::state_of(ctx, facts.principal())?
            .void_codes
            .contains(&signer)
        || crate::first_code::contradicted(ctx, facts)?
    {
        return Err(Outcome::NotAdmitted.into());
    }
    if crate::first_code::displaced(ctx, facts.principal())? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "recovery waits for the owner to check an unexpected first code",
            principal = facts.principal()
        );
        return Err(SdkError::RecoveryStep {
            outcome: Outcome::NotAdmitted,
            reason: "The first recovery code in the identity journal differs from the one made here. Read the device alerts and compare the key with your paper code on a trusted computer. Only if it matches, use `rtk device accept-alerts` and confirm on your separate device. If it differs or no device can confirm, ask your organization to issue a new identity and verify it with your contacts.",
        });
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
    facts.require_room(&rtk_identity::DeviceSetChange::Admitted {
        proof: rtk_identity::DeviceProof::recovery(
            &admission.announcement,
            &admission.rotation.statement,
        ),
        certificate: admission.certificate.clone(),
        signer,
    })?;
    let announced = admission.announced(signer, ctx.now)?;
    let facts = recovered(
        facts.clone(),
        &admission.announcement,
        admission.certificate.clone(),
        signer,
        admission.rotation.clone(),
        admission.device_signature,
    );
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

/// A journaled recovery that counts for nothing here, and why.
pub(crate) struct Ignored {
    principal: PrincipalId,
    device: DeviceId,
    why: Why,
}

impl Ignored {
    /// `record`, where that is a recovery and something before it in the journal may be missing here.
    pub(crate) fn unread(record: &IdentityRecord) -> Option<Self> {
        Self::of(record, Why::Unread)
    }

    /// `record`, where that is a recovery, and `why`.
    pub(crate) fn of(record: &IdentityRecord, why: Why) -> Option<Self> {
        let IdentityRecord::Recovery {
            certificate: Some(certificate),
            ..
        } = record
        else {
            return None;
        };
        Some(Self {
            principal: certificate.statement.principal,
            device: certificate.statement.device,
            why,
        })
    }

    /// Leave a line that says so, once for each reason.
    pub(crate) fn say(&self, ctx: &Ctx<'_>) -> Result<()> {
        crate::first_code::ignored(ctx, self.principal, self.device, self.why)
    }
}

/// `facts` with the device that `signer`, the recovery code, admitted, and with the next code.
fn recovered(
    mut facts: PrincipalFacts,
    announcement: &Signed<RecoveryAnnouncement>,
    certificate: Signed<DeviceCertificate>,
    signer: rtk_crypto::VerifyingKey,
    rotation: Signed<RecoveryKeyRotation>,
    device_signature: rtk_crypto::Signature,
) -> PrincipalFacts {
    let device_key = certificate.statement.device_key;
    facts.chain.push(ChainEntry {
        proof: rtk_identity::DeviceProof::recovery(announcement, &rotation.statement),
        certificate,
        signer,
    });
    facts.recovery_changes.push(RecoveryChange {
        after_certificates: facts.chain.len(),
        signer: device_key,
        rotation,
        device_signature,
    });
    facts
}

/// The device set of `facts` as it would be with every recovery in `journal` that waits beyond
/// `through` ([`crate::device_history::derive`]) and checks against what is held; `None`
/// where there is none. It lets nobody in. It is what the objection window is judged by (§4.6): the
/// person can object, and members withhold, from when the recovery is heard of.
pub(crate) fn with_waiting(
    tx: &crate::store::Tx<'_>,
    trust: &crate::endpoint::TrustAnchors,
    now: Timestamp,
    facts: &PrincipalFacts,
    journal: &[rtk_identity::JournaledIdentity],
    through: u64,
) -> Result<Option<(PrincipalFacts, rtk_identity::DeviceSet)>> {
    let mut shown: Option<(PrincipalFacts, rtk_identity::DeviceSet)> = None;
    for entry in journal.iter().filter(|entry| entry.position > through) {
        let rtk_identity::IdentityEvent::Record(IdentityRecord::Recovery {
            announcement,
            certificate: Some(certificate),
            code: Some(code),
            ..
        }) = &entry.event
        else {
            continue;
        };
        let known = shown.as_ref().map_or(facts, |(known, _)| known);
        let mut chain = known.chain.iter();
        if chain.any(|held| held.certificate == *certificate) {
            continue;
        }
        let tried = recovered(
            known.clone(),
            announcement,
            certificate.clone(),
            code.signer,
            code.rotation.clone(),
            code.device_signature,
        );
        if let Ok(set) = crate::receive::verdict(tried.device_set_with_trust(tx, now, trust))? {
            shown = Some((tried, set));
        }
    }
    Ok(shown)
}

/// This principal's facts and its recovery code in force, where this device may agree to a change of
/// it. A device that came through a contested recovery changes nothing any more, and a void code
/// hands over to none.
fn changeable(
    ctx: &Ctx<'_>,
    controllers: bool,
) -> Result<(PrincipalFacts, rtk_crypto::VerifyingKey)> {
    let principal = ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let code = set
        .recovery_key()
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let state = crate::identity_journal::state_of(ctx, principal)?;
    if !controllers && state.void_codes.contains(&code) {
        return Err(Outcome::NotFound.into());
    }
    let through = set.recovered_through(ctx.inner.device);
    if state.recoveries.iter().any(|record| {
        record.state == RecoveryState::Vetoed
            && through.is_some()
            && record.announcement.statement.device == through
    }) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok((facts, code))
}

/// Whether `rotation` is part of `principal`'s history as this endpoint holds it.
fn rotated(
    ctx: &Ctx<'_>,
    principal: PrincipalId,
    rotation: &Signed<RecoveryKeyRotation>,
) -> Result<bool> {
    Ok(crate::facts::load(ctx.tx, principal)?.is_some_and(|facts| {
        let mut changes = facts.recovery_changes.iter();
        changes.any(|held| held.rotation == *rotation)
    }))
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
            crate::withdrawal::require_named(ctx.tx, "identity.recovery")?;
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
                || certificate.statement.issued_at.is_ahead_of(ctx.now)
                || rotation.statement.rotated_at.is_ahead_of(ctx.now)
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
            admission.check(ctx.now)?;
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
            crate::withdrawal::require_named(ctx.tx, "identity.recovery")?;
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
            note!(
                Info,
                Step::Admission,
                "device admitted by the recovery signer; its announcement waits",
                principal,
                device = certificate.device,
                waiting = waiting.len()
            );
            approval(&facts, admission.certificate, signer)
        })
        .await
    }

    /// At `principal`'s identity authority, under its `access`: journal the announcement of each
    /// recovery it admitted, which opens the objection window (§4.6). Nobody learns of the device
    /// before this succeeded. Whether there was one. One that is refused is the error this ends with,
    /// and those after it wait: each brings the code of the next.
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
                    note!(
                        Error,
                        Step::Admission,
                        "a recovery was not announced, and its device stays unpublished",
                        principal,
                        announced = announced.len(),
                        outcome = error.outcome()
                    );
                    refused = Some(error);
                    break;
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
                not_before: ctx.now,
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
        let asked = proof.rotation.clone();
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
                if rotated_at.is_ahead_of(ctx.now) {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let removal = rtk_identity::DeviceSetRemoval {
                    ground: Some(rtk_identity::RemovalGround::RecoveryCode),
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
                if let Some(role) = &settlement.rotation.statement.role {
                    let head = crate::facts::marks(ctx.tx)?
                        .kt_at
                        .ok_or(Outcome::PolicyInputStale)?;
                    role.live(
                        &crate::identity_bindings::live(ctx, principal)?,
                        ctx.now,
                        head,
                        &ctx.bounds()?,
                    )?;
                }
                settlement.check(&set, &code)?;
                let [rotation, _] = settlement.changes();
                facts.require_room(&rotation)?;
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
                    signed_after: None,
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
        self.submit_in_order(client, IdentityRecord::Settlement(Box::new(settlement)))
            .await?;
        let done = self
            .run(move |ctx| rotated(ctx, ctx.principal()?, &asked))
            .await?;
        if !done {
            // Another use of the code came first, and this one decides nothing.
            self.abandon_device_removal(removed).await?;
            return Err(Outcome::PolicyInputStale.into());
        }
        Ok(removed)
    }

    /// What the person's recovery client is asked, so that the code in force hands over to a fresh
    /// one while this device is still there (§4.6, §4.11).
    pub async fn code_change_request(&self) -> Result<rtk_identity::CodeChangeRequest> {
        self.run(move |ctx| {
            let (facts, signer) = changeable(ctx, true)?;
            Ok(rtk_identity::CodeChangeRequest {
                principal: facts.principal(),
                device: ctx.inner.device,
                signer,
                not_before: ctx.now,
            })
        })
        .await
    }

    /// Whether the code brought by this exact rotation still counts for recovery and backups
    /// in the synchronized journal. A successful repeat alone only proves it once counted.
    pub async fn recovery_rotation_current(
        &self,
        principal: PrincipalId,
        rotation: Signed<RecoveryKeyRotation>,
    ) -> Result<bool> {
        self.run(move |ctx| {
            let signer = rotation.statement.new_key;
            if !rotated(ctx, principal, &rotation)?
                || crate::recovery_handoff::in_force(ctx, principal)? != Some(signer)
            {
                return Ok(false);
            }
            crate::recovery_handoff::usable(ctx, principal, signer)
        })
        .await
    }

    /// Hand over to the next recovery code with `rotation`, which the recovery client signed with the
    /// one it uses up; this device agrees to it. Nothing changes here before the principal's journal
    /// holds it, because a recovery with the old code may be there first. The same rotation again goes
    /// on where it stopped.
    pub async fn change_recovery_code(
        &self,
        client: &BrokerClient,
        rotation: Signed<RecoveryKeyRotation>,
    ) -> Result<()> {
        let asked = rotation.clone();
        let change = self
            .run(move |ctx| {
                let principal = ctx.principal()?;
                if rotated(ctx, principal, &rotation)? {
                    return Ok(None);
                }
                let (mut tried, _) = changeable(ctx, rotation.statement.controllers.is_some())?;
                if rotation.statement.role.is_some() {
                    return Err(Outcome::PolicyDenied.into());
                }
                if let Some(proof) = &rotation.statement.controllers {
                    let state = crate::identity_journal::state_of(ctx, principal)?;
                    if !rtk_identity::ControllerHandover::current(&state, &proof.set) {
                        rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Admission,
                            "recovery handover requires the uncontested current controllers",
                            principal
                        );
                        return Err(Outcome::PolicyDenied.into());
                    }
                }
                let at = rotation.statement.rotated_at;
                if at.is_ahead_of(ctx.now)
                    || (rotation.statement.old_key.is_none()
                        && at < tried.next_change_at(Timestamp::UNIX_EPOCH))
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                let next = rotation.statement.new_key;
                let keys = ctx.inner.keys();
                let signer = keys.verifying_key();
                let device_signature = keys
                    .signing()
                    .sign(DEVICE_SET_RECOVERY_KEY_ROTATION, &rotation.statement)?;
                let change = rtk_identity::DeviceSetChange::RecoveryRotated {
                    rotation: rotation.clone(),
                    device_signature,
                    signer,
                };
                tried.require_room(&change)?;
                tried.recovery_changes.push(RecoveryChange {
                    after_certificates: tried.chain.len(),
                    signer,
                    rotation,
                    device_signature,
                });
                let after = tried.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust);
                if crate::receive::verdict(after)?
                    .ok()
                    .and_then(|set| set.recovery_key())
                    != Some(next)
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                Ok(Some(change))
            })
            .await?;
        let Some(change) = change else {
            return Ok(());
        };
        self.submit_in_order(client, IdentityRecord::DeviceSet(change))
            .await?;
        let done = self
            .run(move |ctx| rotated(ctx, ctx.principal()?, &asked))
            .await?;
        // Another use of the old code came first, and this one counts for nobody.
        done.then_some(())
            .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))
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
