//! Completing a confirmed identity proposal (§20.1, §4.3, §4.6, §4.11).
//!
//! An identity proposal is prepared on the machine path and completed only with a ceremony
//! confirmation over exactly its rendering, signed on a separated channel by an active device
//! of the principal. Completion then performs the decision: a link admits the new device; a
//! recovery removes the lost devices journal-first and announces the replacement in an
//! objection window; a key binding or revocation goes to the principal's identity journal.

use rtk_identity::{
    AnnouncementSigner, IdentityRecord, LinkApproval, RecoveryAnnouncement, RecoveryEventKind,
    RecoveryState,
};
use rtk_proto::{Admitter, CeremonyConfirmation, RevocationTarget, Signed};
use rtk_types::{DeviceId, Outcome, ProposalId, Seq, Timestamp};

use crate::identity_ops::IdentityDecision;
use crate::store::kind;
use crate::{BrokerClient, ControllerWrite, Endpoint, Result, SdkError, TypedDecision};

/// How long a removal waits for the sequencer's acknowledgement.
const REVOKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// What a confirmed identity proposal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityOutcome {
    /// The new device was admitted; hand it this approval out of band.
    Linked(Box<LinkApproval>),
    /// The lost devices were removed and the replacement announced; its objection window is
    /// open until the given time.
    Recovered {
        /// When the objection window closes.
        window_ends: Timestamp,
    },
    /// The binding statement went to the principal's identity journal.
    Bound(ControllerWrite),
    /// The binding was revoked.
    Revoked,
}

/// A confirmed decision whose remaining steps need the sequencer.
enum Confirmed {
    Done(IdentityOutcome),
    Recover(Vec<DeviceId>),
    Bind(
        Box<rtk_proto::SignedControllerStatement>,
        rtk_identity::BindingEvidence,
    ),
    Revoke(
        rtk_proto::ControllerKeyId,
        rtk_identity::BindingRevocationProof,
    ),
}

impl Endpoint {
    /// Complete the identity proposal `proposal` with the human's ceremony confirmation (§20.1).
    /// The confirmation must sign the digest of exactly this library's rendering, come from an
    /// active device of this principal on a separated channel, within the proposal's lifetime;
    /// then the decision is carried out and the proposal is spent.
    pub async fn confirm_identity(
        &self,
        client: &BrokerClient,
        proposal: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<IdentityOutcome> {
        let confirmed = self
            .run_changed(move |ctx| {
                let pending = crate::ceremony::pending(ctx.tx, proposal)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let TypedDecision::Identity(decision) = crate::ceremony::decision(&pending)? else {
                    return Err(Outcome::Malformed.into());
                };
                let principal = ctx.principal()?;
                if pending.principal != principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::ceremony::separated_device(ctx, principal, confirmation.statement.device)?;
                let devices = crate::facts::load(ctx.tx, principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                    .device_set(ctx.now)?;
                crate::ceremony::complete(
                    &pending,
                    &confirmation,
                    &devices,
                    crate::ceremony::Separation::Required,
                    ctx.now,
                )?;
                let confirmed = match decision {
                    IdentityDecision::LinkDevice { invitation, offer } => {
                        let approval = crate::identity_link::complete_link(
                            ctx,
                            &pending,
                            &confirmation,
                            &invitation,
                            &offer,
                        )?;
                        Confirmed::Done(IdentityOutcome::Linked(Box::new(approval)))
                    }
                    IdentityDecision::Recover { lost_devices, .. } => {
                        replacement(ctx, &lost_devices)?;
                        Confirmed::Recover(lost_devices)
                    }
                    IdentityDecision::BindKey {
                        statement,
                        evidence,
                    } => Confirmed::Bind(statement, evidence),
                    IdentityDecision::RevokeKey { key, proof, .. } => Confirmed::Revoke(key, proof),
                    // Replacing a device's key in place needs the endpoint's signing key, its
                    // broker session certificate and its MLS leaf in every space to change
                    // together, which this build cannot do.
                    IdentityDecision::RotateDevice { .. } => {
                        return Err(Outcome::CapabilityAbsent.into());
                    }
                };
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                Ok(confirmed)
            })
            .await?;
        match confirmed {
            Confirmed::Done(outcome) => Ok(outcome),
            Confirmed::Recover(lost) => self.replace_lost_devices(client, lost).await,
            Confirmed::Bind(statement, evidence) => Ok(IdentityOutcome::Bound(
                self.bind_external_key(client, *statement, evidence).await?,
            )),
            Confirmed::Revoke(key, proof) => {
                self.revoke_external_key(client, key, proof).await?;
                Ok(IdentityOutcome::Revoked)
            }
        }
    }

    /// The first loss case of §4.6: this surviving device removes the lost devices
    /// journal-first (sessions end, sends are denied, members commit the MLS removals) and
    /// announces the replacement it admitted. The announcement opens an objection window in
    /// which any surviving device or the recovery signer can veto it, and the principal's
    /// high-risk rights are withheld until it closes.
    async fn replace_lost_devices(
        &self,
        client: &BrokerClient,
        lost: Vec<DeviceId>,
    ) -> Result<IdentityOutcome> {
        let principal = self.run(|ctx| ctx.principal()).await?;
        for device in &lost {
            let removal = self.sign_device_removal(*device).await?;
            let digest = rtk_proto::tagged_digest("ratatoskr.authority.device-removal", &removal)?;
            let mut id = [0; 16];
            id.copy_from_slice(&digest[..16]);
            let id = rtk_proto::RevocationId::from_bytes(id);
            let target = RevocationTarget::Device {
                principal,
                device: *device,
            };
            let requested_at = removal.statement.removed_at;
            let ack: rtk_broker::wire::AuthorityAck = client
                .request(
                    &rtk_broker::wire::RevokeSubmit {
                        id,
                        target: target.clone(),
                        compromised_since: None,
                        requested_at,
                    },
                    REVOKE_TIMEOUT,
                )
                .await?;
            let spaces = self
                .apply_device_removal(
                    removal,
                    rtk_identity::RevocationRecord {
                        id,
                        target,
                        sequenced_at: requested_at,
                        compromised_since: None,
                        journal_position: Some(Seq(ack.position)),
                    },
                )
                .await?;
            for space in spaces {
                let outbox = self.queue_native_removal(space, *device).await?;
                self.commit_native_change(client, outbox).await?;
            }
        }
        let announcement = self
            .run(move |ctx| {
                let replacement = replacement(ctx, &lost)?;
                let identity = ctx.identity()?;
                Ok(Signed::sign(
                    RecoveryAnnouncement {
                        principal: identity.certificate.statement.principal,
                        kind: RecoveryEventKind::NewDevice,
                        signer: AnnouncementSigner::Device(ctx.inner.device),
                        device: Some(replacement),
                        approving_device: Some(ctx.inner.device),
                        removed_device: lost.first().copied(),
                        org: Some(identity.credential.statement.org),
                        controller_set: None,
                        proposed_at: ctx.now,
                    },
                    ctx.inner.keys.signing(),
                )?)
            })
            .await?;
        let state = self
            .submit_identity_record(
                client,
                IdentityRecord::Recovery {
                    announcement: announcement.clone(),
                    authority: None,
                    certificate: None,
                },
            )
            .await?;
        state
            .recoveries
            .iter()
            .find(|record| record.announcement == announcement)
            .and_then(|record| match record.state {
                RecoveryState::WindowOpen { until } => Some(until),
                _ => None,
            })
            .map(|window_ends| IdentityOutcome::Recovered { window_ends })
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
    }
}

/// The replacement a surviving device announces: the newest active device it admitted that is
/// not itself lost. Without one there is nothing to recover to, and the lost devices are
/// simply revoked (`device.revoke`).
fn replacement(ctx: &crate::endpoint::Ctx<'_>, lost: &[DeviceId]) -> Result<DeviceId> {
    let principal = ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let set = facts.device_set(ctx.now)?;
    if lost.is_empty()
        || lost.contains(&ctx.inner.device)
        || lost.iter().any(|device| set.device(*device).is_none())
    {
        return Err(Outcome::PolicyDenied.into());
    }
    facts
        .chain
        .iter()
        .rev()
        .map(|entry| &entry.certificate.statement)
        .find(|certificate| {
            certificate.admitted_by == Admitter::Device(ctx.inner.device)
                && certificate.device != ctx.inner.device
                && !lost.contains(&certificate.device)
                && set
                    .device(certificate.device)
                    .is_some_and(|device| device.is_active())
        })
        .map(|certificate| certificate.device)
        .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
}
