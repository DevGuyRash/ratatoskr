//! Completing a confirmed identity proposal (§20.1, §4.3, §4.6, §4.11).
//!
//! An identity proposal is prepared on the machine path and completed only with a ceremony
//! confirmation over exactly its rendering, signed on a separated channel by an active device
//! of the principal. Completion then performs the decision: a link admits the new device; a
//! recovery removes the lost devices journal-first and announces the replacement in an
//! objection window; a key binding or revocation goes to the principal's identity journal; a
//! device-key rotation goes to every space of the device and to the journal.

use rtk_env::log::{Step, note};
use rtk_identity::{
    AnnouncementSigner, IdentityRecord, LinkApproval, RecoveryAnnouncement, RecoveryEventKind,
    RecoveryState,
};
use rtk_proto::{Admitter, CeremonyConfirmation, RevocationTarget, Signed};
use rtk_types::{DeviceId, Outcome, PrincipalId, ProposalId, Seq, Timestamp};
use serde::{Deserialize, Serialize};

use crate::identity_ops::IdentityDecision;
use crate::store::kind;
use crate::{BrokerClient, ControllerWrite, Endpoint, Result, SdkError, TypedDecision};

/// The devices whose removal was decided, each with who decided it.
pub(crate) const REMOVAL_DECIDED: &str = "device-removal-decided";
/// The members somebody confirmed the expulsion of.
pub(crate) const EXPULSION_DECIDED: &str = "expulsion-decided";
/// The expulsions that were decided and are not finished, by member: since when.
pub(crate) const EXPULSION_OPEN: &str = "expulsion-open";

/// What a confirmed identity proposal did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityOutcome {
    /// The new device was admitted; hand it this approval out of band.
    Linked(Box<LinkApproval>),
    /// This device is to be removed; the caller records it with the authority and the broker.
    RemovalDecided(DeviceId),
    /// This member is to be expelled; the caller, which holds the org's authority, does it.
    ExpulsionDecided(Vec<PrincipalId>),
    /// The probation of these members ends; the caller, which holds the org's authority, does it.
    ProbationEndDecided(Vec<PrincipalId>),
    /// The lost devices were removed and the replacement announced; its objection window is
    /// open until the given time.
    Recovered {
        /// When the objection window closes.
        window_ends: Timestamp,
        /// Spaces in which at least one lost device may still hold a leaf.
        left: std::collections::BTreeSet<rtk_types::SpaceId>,
    },
    /// The binding statement went to the principal's identity journal.
    Bound(ControllerWrite),
    /// The binding was revoked.
    Revoked,
    /// This device's new key is in its leaf in every space it is active in and its rotation is
    /// in the principal's identity journal; the device takes the new key into use once KT
    /// lists the certificate naming it.
    Rotated,
    /// The approved key-transparency entries are expected from now on.
    AlertsAccepted,
    /// The human acknowledged one journaled re-issue on this endpoint.
    ReissueAcknowledged,
}

/// A confirmed decision whose remaining steps need the sequencer.
enum Confirmed {
    Done(IdentityOutcome),
    Pending(Action),
}

/// The sequencer steps a confirmed decision authorized. They are kept, with the confirmation
/// that authorized them, until they complete, so a failure part-way is retried with the same
/// confirmation instead of leaving the decision spent and its work undone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Action {
    /// Remove the lost devices and announce the replacement, as proposed at the given time.
    Recover(Vec<DeviceId>, Timestamp),
    Bind(
        Box<rtk_proto::SignedControllerStatement>,
        rtk_identity::BindingEvidence,
    ),
    Revoke(
        rtk_proto::ControllerKeyId,
        rtk_identity::BindingRevocationProof,
    ),
    /// Carry this device's started key rotation through its spaces and into the journal.
    Rotate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Authorized {
    confirmation: Signed<CeremonyConfirmation>,
    action: Action,
}

impl Endpoint {
    /// Complete the identity proposal `proposal` with the human's ceremony confirmation (§20.1).
    /// The confirmation must sign the digest of exactly this library's rendering, come from an
    /// active device of this principal on a separated channel, within the proposal's lifetime;
    /// then the decision is carried out, and the proposal is spent once the steps it authorized
    /// have completed at the sequencer. Steps that failed resume when the same confirmation is
    /// presented again, even after the proposal's lifetime.
    pub async fn confirm_identity(
        &self,
        client: &BrokerClient,
        proposal: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<IdentityOutcome> {
        // A shared shell or a touch without separation decides only until there is a
        // separate device. Another device can have linked one since we last looked.
        if confirmation.statement.channel != rtk_proto::CeremonyChannel::SeparateDevice {
            self.sync_identity(client).await?;
        }
        let confirmed = self
            .run_changed(move |ctx| {
                let authorized = ctx
                    .tx
                    .get::<Authorized>(kind::IDENTITY_AUTHORIZED, proposal.as_bytes())?;
                // Steps this confirmation already authorized resume where they stopped.
                if let Some(authorized) = &authorized
                    && authorized.confirmation == confirmation
                {
                    return Ok(Confirmed::Pending(authorized.action.clone()));
                }
                let pending = crate::ceremony::pending(ctx.tx, proposal)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let TypedDecision::Identity(decision) = crate::ceremony::decision(&pending)? else {
                    return Err(Outcome::Malformed.into());
                };
                let principal = ctx.principal()?;
                if pending.principal != principal {
                    return Err(Outcome::PolicyDenied.into());
                }
                // A person's first separate device is linked before any channel is separated: that
                // comparison is confirmed where it is made, and labeled for it (§20.1). So is an
                // expulsion or the end of a probation where the operator has no such device.
                let in_shell = matches!(
                    decision,
                    IdentityDecision::LinkDevice { .. }
                        | IdentityDecision::Expel { .. }
                        | IdentityDecision::EndProbation { .. }
                ) && confirmation.statement.channel
                    != rtk_proto::CeremonyChannel::SeparateDevice
                    && !crate::declaration::has_separate_device(ctx, principal)?;
                crate::ceremony::complete_own(
                    ctx,
                    &pending,
                    &confirmation,
                    if in_shell {
                        crate::ceremony::Separation::Labeled
                    } else {
                        crate::ceremony::Separation::Required
                    },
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
                    IdentityDecision::RemoveDevice { device } => {
                        ctx.tx.put(
                            REMOVAL_DECIDED,
                            device.as_bytes(),
                            &rtk_broker::wire::RemovalGround::Confirmed {
                                confirmation: Box::new(confirmation.clone()),
                                expiry: pending.expiry,
                            },
                        )?;
                        Confirmed::Done(IdentityOutcome::RemovalDecided(device))
                    }
                    IdentityDecision::Expel {
                        member,
                        agents: mut expelled,
                        stays,
                    } => {
                        if !stays {
                            expelled.insert(0, member);
                        }
                        for who in &expelled {
                            ctx.tx
                                .put(EXPULSION_DECIDED, who.as_bytes(), &confirmation)?;
                            ctx.tx.put(EXPULSION_OPEN, who.as_bytes(), &ctx.now)?;
                        }
                        Confirmed::Done(IdentityOutcome::ExpulsionDecided(expelled))
                    }
                    IdentityDecision::EndProbation { members } => {
                        for who in &members {
                            crate::probation::decide_end(ctx, *who)?;
                        }
                        Confirmed::Done(IdentityOutcome::ProbationEndDecided(members))
                    }
                    IdentityDecision::Recover { lost_devices, .. } => {
                        replacement(ctx, &lost_devices)?;
                        Confirmed::Pending(Action::Recover(
                            lost_devices,
                            confirmation.statement.confirmed_at,
                        ))
                    }
                    IdentityDecision::BindKey {
                        statement,
                        evidence,
                    } => Confirmed::Pending(Action::Bind(statement, evidence)),
                    IdentityDecision::RevokeKey { key, proof, .. } => {
                        Confirmed::Pending(Action::Revoke(key, proof))
                    }
                    // The new key is generated and signed over by the current one now; the
                    // spaces, the journal and KT take it on in the steps that follow (§4.5).
                    IdentityDecision::RotateDevice { device } if authorized.is_none() => {
                        crate::device_rotation::start(ctx, device)?;
                        Confirmed::Pending(Action::Rotate)
                    }
                    IdentityDecision::RotateDevice { .. } => Confirmed::Pending(Action::Rotate),
                    IdentityDecision::AcknowledgeReissue {
                        principal, digest, ..
                    } => {
                        let current = crate::identity_ops::reissue_decision(
                            ctx,
                            principal,
                            crate::proposal_id(&digest),
                        )?;
                        if current != decision {
                            return Err(Outcome::PolicyInputStale.into());
                        }
                        ctx.tx.put(
                            crate::identity_ops::REISSUE_SEEN,
                            proposal.as_bytes(),
                            &ctx.now,
                        )?;
                        Confirmed::Done(IdentityOutcome::ReissueAcknowledged)
                    }
                    IdentityDecision::AcceptAlerts { alerts } => {
                        crate::transparency::accept(ctx, &alerts, confirmation.statement.device)?;
                        Confirmed::Done(IdentityOutcome::AlertsAccepted)
                    }
                };
                match confirmed {
                    Confirmed::Done(_) => {
                        ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                        Ok(confirmed)
                    }
                    // A decision already authorized keeps the steps it authorized first; the
                    // proposal stays until they complete.
                    Confirmed::Pending(_) if authorized.is_some() => Ok(Confirmed::Pending(
                        authorized
                            .map(|authorized| authorized.action)
                            .ok_or(SdkError::Outcome(Outcome::NotFound))?,
                    )),
                    Confirmed::Pending(action) => {
                        ctx.tx.put(
                            kind::IDENTITY_AUTHORIZED,
                            proposal.as_bytes(),
                            &Authorized {
                                confirmation,
                                action: action.clone(),
                            },
                        )?;
                        Ok(Confirmed::Pending(action))
                    }
                }
            })
            .await?;
        let action = match confirmed {
            Confirmed::Done(outcome) => return Ok(outcome),
            Confirmed::Pending(action) => action,
        };
        let outcome = match action {
            Action::Recover(lost, proposed_at) => {
                self.replace_lost_devices(client, lost, proposed_at).await?
            }
            Action::Bind(statement, evidence) => {
                IdentityOutcome::Bound(self.bind_external_key(client, *statement, evidence).await?)
            }
            Action::Revoke(key, proof) => {
                self.revoke_external_key(client, key, proof).await?;
                IdentityOutcome::Revoked
            }
            Action::Rotate => {
                self.rotate_device_key(client).await?;
                IdentityOutcome::Rotated
            }
        };
        // The sequencer has the result: the authorized steps are complete and the decision is
        // spent.
        self.run_changed(move |ctx| {
            ctx.tx
                .delete(kind::IDENTITY_AUTHORIZED, proposal.as_bytes())?;
            ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())
        })
        .await?;
        Ok(outcome)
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
        proposed_at: Timestamp,
    ) -> Result<IdentityOutcome> {
        // Every lost device is revoked and the replacement announced before any is taken out of a
        // space, so that no space holds that up: `remove_departed` takes out who is left.
        let (mut leaving, mut refused) = (Vec::new(), None);
        for device in &lost {
            match self.revoke_lost_device(client, *device).await {
                Ok(spaces) => leaving.extend(spaces.into_iter().map(|space| (space, *device))),
                // It keeps none of the others in.
                Err(error) => {
                    note!(
                        Error,
                        Step::Admission,
                        "a lost device was not revoked; the others go on",
                        device,
                        lost = lost.len(),
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                    refused.get_or_insert(error);
                }
            }
        }
        // The other members take a device out on its signed removal, which they read there.
        let journaled = self.submit_device_set_changes(client).await;
        if let Some(error) = refused {
            return Err(error);
        }
        journaled?;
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
                        replacement: None,
                        org: Some(identity.credential.statement.org),
                        controller_set: None,
                        // The confirmation's time, so a retried announcement is the same event.
                        proposed_at,
                    },
                    ctx.inner.keys().signing(),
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
                    controllers: None,
                    code: None,
                },
            )
            .await?;
        let taken = self.take_out_revoked(client, leaving).await;
        state
            .recoveries
            .iter()
            .find(|record| record.announcement == announcement)
            .and_then(|record| match record.state {
                RecoveryState::WindowOpen { until } => Some(until),
                _ => None,
            })
            .map(|window_ends| IdentityOutcome::Recovered {
                window_ends,
                left: taken.left,
            })
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
    }

    /// Revoke `device`, and say which spaces of this device it is in still. One that another device
    /// of this principal removed is out already.
    async fn revoke_lost_device(
        &self,
        client: &BrokerClient,
        device: DeviceId,
    ) -> Result<Vec<rtk_types::SpaceId>> {
        let removal = match self.sign_device_removal(device).await {
            Err(SdkError::Outcome(Outcome::NotFound)) => return Ok(Vec::new()),
            signed => signed?,
        };
        let mut record = self.device_revocation_request(&removal)?;
        let ack = self.publish_device_revocation(client, &record).await?;
        record.journal_position = Some(Seq(ack.position));
        self.apply_device_removal(removal, record).await
    }

    /// The broker request for [`Self::sign_device_removal`]. The same signature identifies
    /// a retry, even after a lost acknowledgment.
    pub fn device_revocation_request(
        &self,
        removal: &Signed<rtk_identity::DeviceSetRemoval>,
    ) -> Result<rtk_identity::RevocationRecord> {
        let principal = removal.statement.principal;
        let device = removal.statement.device;
        let digest = rtk_proto::tagged_digest("ratatoskr.authority.device-removal", removal)?;
        let mut id = [0; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(rtk_identity::RevocationRecord {
            id: rtk_proto::RevocationId::from_bytes(id),
            target: RevocationTarget::Device { principal, device },
            // Not the removal's own time: an attempt after an outage would be refused as a replay, and
            // the removal may be dated later than now.
            sequenced_at: self.now(),
            compromised_since: None,
            journal_position: None,
        })
    }
}

/// The replacement a surviving device announces: the newest active device it admitted that is
/// not itself lost. Without one there is nothing to recover to, and the lost devices are
/// simply revoked (`device.revoke`).
fn replacement(ctx: &crate::endpoint::Ctx<'_>, lost: &[DeviceId]) -> Result<DeviceId> {
    let principal = ctx.principal()?;
    let facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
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
