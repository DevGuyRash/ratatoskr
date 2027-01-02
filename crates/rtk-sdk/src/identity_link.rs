//! Out-of-band device linking (§4.3, §4.1, §4.5).
//!
//! An existing device of the principal admits a new device over a channel that does not pass
//! through the broker: it shows an invitation (a QR code or typed text), the new device answers
//! with an offer signed by its locally generated key, and the user compares the short
//! authenticated string both devices show in a device-linking ceremony on the approving side.
//! The approving device then signs the new device's certificate, records it in the principal's
//! device-set chain and announces it, with the device that approved it, in every space the
//! principal belongs to. The identity authority publishes the grown device set in KT; the new
//! device installs the approval it is handed back out of band.

use rtk_identity::{LinkApproval, LinkInvitation, LinkOffer};
use rtk_proto::{Admitter, CeremonyConfirmation, DeviceCertificate, Signed};
use rtk_types::{ClientClass, DurationMs, Outcome, PrincipalId, ProposalId};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, Identity};
use crate::facts::ChainEntry;
use crate::identity_ops::IdentityDecision;
use crate::store::kind;
use crate::{Endpoint, Result, SdkError, TypedDecision};

/// The domain control name of a device-set notice.
pub(crate) const DEVICE_SET_CONTROL: &str = "rtk-sdk.device-set";
/// How long a link invitation can be answered.
const INVITATION_LIFETIME: DurationMs = DurationMs::from_mins(15);
const NOTICE_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 16 * 1024,
    max_depth: 16,
    max_seq_len: 64,
};
const APPROVAL_LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 4 * 1024 * 1024,
    max_depth: 24,
    max_seq_len: 8192,
};

/// A device-set addition announced in the principal's spaces (§4.5): the certificate and the
/// key of the device that admitted it, which members check against the principal's chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSetNotice {
    /// The chain entry.
    pub entry: ChainEntry,
}

/// Where a link proposal stands on the approving device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkProposal {
    /// Waiting for the human to compare the codes in the device-linking ceremony.
    Pending(ProposalId),
    /// Confirmed: hand this approval to the new device out of band.
    Approved(Box<LinkApproval>),
}

fn offer_key(offer: &Signed<LinkOffer>) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest("ratatoskr.sdk.link-offer", offer)?)
}

/// Admit the device of a confirmed link proposal (§4.3): the ceremony confirmation and the
/// short authenticated string are checked by `rtk_identity::validate_device_link`, the
/// certificate is signed by this device and appended to the principal's chain, and the
/// addition is announced in every space.
pub(crate) fn complete_link(
    ctx: &mut Ctx<'_>,
    proposal: &rtk_proto::Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
    invitation: &LinkInvitation,
    offer: &Signed<LinkOffer>,
) -> Result<LinkApproval> {
    let identity = ctx.identity()?;
    let principal = identity.certificate.statement.principal;
    let own_key = ctx.inner.keys().verifying_key();
    if invitation.principal != principal
        || invitation.approving_device != ctx.inner.device
        || invitation.approving_key != own_key
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::identity_journal::require_not_ended(ctx, principal)?;
    let mut facts =
        crate::facts::load(ctx.tx, principal)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    let mut set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let rendered = crate::ceremony::render(proposal)?;
    // A security key's touch was judged already, by `complete_own`, against this person's controllers.
    let approved = rtk_identity::validate_device_link(
        &rtk_identity::DeviceLinkRequest {
            approving_device: ctx.inner.device,
            new_device: offer.statement.device,
            approving_key: own_key,
            new_key: offer.statement.device_key,
            transcript: rtk_identity::link_transcript(invitation, &offer.statement),
            presented_sas: rtk_identity::link_comparison(invitation, &offer.statement),
            proposal: proposal.clone(),
            confirmation: confirmation.clone(),
            rendered: rendered.text,
            first_separate_device: !crate::declaration::has_separate_device(ctx, principal)?,
        },
        &set,
    )?;
    let certificate = Signed::sign(
        DeviceCertificate {
            device: offer.statement.device,
            principal,
            device_key: offer.statement.device_key,
            client_class: offer.statement.client_class,
            // A service's operator holds the keys of every device it links (§4.1).
            key_custody: identity.certificate.statement.key_custody.clone(),
            admitted_by: Admitter::Device(ctx.inner.device),
            issued_at: ctx.now,
        },
        ctx.inner.keys().signing(),
    )?;
    rtk_identity::verify_link_offer(invitation, offer, ctx.now)?;
    let proof = rtk_identity::DeviceProof::link(invitation, offer);
    set.admit_certificate_linked(certificate.clone(), &own_key, &approved, &proof, ctx.now)?;
    let entry = ChainEntry {
        proof,
        certificate: certificate.clone(),
        signer: own_key,
    };
    let change = rtk_identity::DeviceSetChange::Admitted {
        proof: entry.proof.clone(),
        certificate: entry.certificate.clone(),
        signer: own_key,
    };
    facts.require_room(&change)?;
    facts.chain.push(entry.clone());
    crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts.clone())?;
    crate::transparency::expect_device(ctx, &certificate.statement)?;
    crate::identity_journal::journal_device_set(ctx, change)?;
    let body = rtk_codec::to_vec(&DeviceSetNotice { entry })?;
    crate::identity_journal::broadcast(ctx, DEVICE_SET_CONTROL, &body)?;
    let approval = link_approval(ctx, facts, certificate, own_key)?;
    ctx.tx.put(
        kind::LINK_APPROVAL,
        offer.statement.device.as_bytes(),
        &(offer_key(offer)?, &approval),
    )?;
    ctx.tx
        .delete(kind::LINK_INVITATION, &invitation.digest()?)?;
    if offer.statement.client_class == ClientClass::HostTrusting {
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "linked host-trusting device under the compared browser offer",
            device = offer.statement.device
        );
    } else {
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "linked native device under the compared offer",
            device = offer.statement.device
        );
    }
    Ok(approval)
}

/// Carry the current credential and the facts it belongs to, even on a delayed repeat.
fn link_approval(
    ctx: &Ctx<'_>,
    mut facts: crate::PrincipalFacts,
    certificate: Signed<DeviceCertificate>,
    certificate_signer: rtk_crypto::VerifyingKey,
) -> Result<LinkApproval> {
    // An unconfirmed first code comes from the journal alone.
    if crate::first_code::foreign(ctx)?.is_some() && facts.recovery_changes.is_empty() {
        facts.recovery_key = None;
        facts.recovery_binding = None;
    }
    Ok(LinkApproval {
        facts: rtk_codec::to_vec(&facts)?,
        credential: facts.credential,
        authority: facts.authority,
        certificate,
        certificate_signer,
    })
}

/// A device-set notice delivered in a space by a device of `sender`: the principal's chain
/// grows by the announced certificate, which must chain to a device already in it. Whom the recovery
/// code admitted is not taken from here, but from its announcement in the journal (§4.6).
pub(crate) fn receive(ctx: &Ctx<'_>, sender: PrincipalId, bytes: &[u8]) -> Result<()> {
    let notice: DeviceSetNotice = rtk_codec::from_slice_with_limits(bytes, NOTICE_LIMITS)?;
    let principal = notice.entry.certificate.statement.principal;
    // Only a principal's own devices announce its device set.
    if principal != sender {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::device_history::hear(
        ctx,
        rtk_identity::DeviceSetChange::Admitted {
            proof: notice.entry.proof,
            certificate: notice.entry.certificate,
            signer: notice.entry.signer,
        },
    )
}

impl Endpoint {
    /// Start linking a new device to this principal: the invitation this device shows out of
    /// band (§4.3).
    pub async fn link_invitation(&self) -> Result<LinkInvitation> {
        self.run(|ctx| {
            let identity = ctx.identity()?;
            let invitation = LinkInvitation {
                principal: identity.certificate.statement.principal,
                org: identity.credential.statement.org,
                approving_device: ctx.inner.device,
                approving_key: ctx.inner.keys().verifying_key(),
                nonce: ctx.random::<32>(),
                expires: ctx.now.saturating_add(INVITATION_LIFETIME),
            };
            ctx.tx
                .put(kind::LINK_INVITATION, &invitation.digest()?, &invitation)?;
            Ok(invitation)
        })
        .await
    }

    /// On the new device: answer `invitation` with this device's locally generated key. The
    /// returned code is shown on this device and compared on the approving one.
    pub async fn link_offer(
        &self,
        invitation: LinkInvitation,
    ) -> Result<(Signed<LinkOffer>, String)> {
        self.link_offer_for(invitation, ClientClass::Native).await
    }

    /// Answer for the class established by the local connection, never a request argument.
    pub async fn link_offer_for(
        &self,
        invitation: LinkInvitation,
        client_class: ClientClass,
    ) -> Result<(Signed<LinkOffer>, String)> {
        self.run(move |ctx| {
            if ctx.now >= invitation.expires {
                return Err(SdkError::Identity(
                    rtk_identity::IdentityError::TicketNotUsable,
                ));
            }
            let offer = Signed::sign(
                LinkOffer {
                    client_class,
                    invitation: invitation.digest()?,
                    device: ctx.inner.device,
                    device_key: ctx.inner.keys().verifying_key(),
                    nonce: ctx.random::<32>(),
                },
                ctx.inner.keys().signing(),
            )?;
            let code = rtk_identity::link_comparison(&invitation, &offer.statement);
            ctx.tx.put(
                kind::LINK_ANSWERED,
                &invitation.digest()?,
                &(invitation, client_class),
            )?;
            Ok((offer, code))
        })
        .await
    }

    /// On the approving device: propose admitting the device that answered this device's
    /// invitation with `offer`, in a device-linking ceremony that shows the code to compare.
    /// Once the ceremony completed, the approval to hand back to the new device.
    pub async fn propose_link(
        &self,
        invitation: LinkInvitation,
        offer: Signed<LinkOffer>,
    ) -> Result<LinkProposal> {
        self.run(move |ctx| {
            // Only the original signed offer can collect its approval after expiry.
            // A restarted exchange first proves possession again with a fresh invitation.
            let kept = ctx.tx.get::<([u8; 32], LinkApproval)>(
                kind::LINK_APPROVAL,
                offer.statement.device.as_bytes(),
            )?;
            let digest = offer_key(&offer)?;
            if kept
                .as_ref()
                .is_none_or(|(original, _)| *original != digest)
            {
                let issued: LinkInvitation = ctx
                    .tx
                    .get(kind::LINK_INVITATION, &invitation.digest()?)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if issued != invitation || invitation.approving_device != ctx.inner.device {
                    return Err(Outcome::PolicyDenied.into());
                }
                rtk_identity::verify_link_offer(&invitation, &offer, ctx.now)?;
            }
            if let Some((_, approval)) = kept {
                let principal = ctx.principal()?;
                crate::identity_journal::require_not_ended(ctx, principal)?;
                let facts = crate::facts::load(ctx.tx, principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
                let set = facts.device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let certificate = &approval.certificate.statement;
                if invitation.digest()? != offer.statement.invitation
                    || certificate.principal != principal
                    || certificate.device != offer.statement.device
                    || certificate.client_class != offer.statement.client_class
                    || certificate.device_key != offer.statement.device_key
                    || certificate.admitted_by != Admitter::Device(ctx.inner.device)
                    || approval.certificate_signer != invitation.approving_key
                    || !set.device(certificate.device).is_some_and(|device| {
                        device.is_active()
                            && device.certificate() == certificate
                            && device.current_key() == certificate.device_key
                    })
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                let refreshed = link_approval(
                    ctx,
                    facts,
                    approval.certificate,
                    approval.certificate_signer,
                )?;
                return Ok(LinkProposal::Approved(Box::new(refreshed)));
            }
            let principal = ctx.principal()?;
            crate::identity_journal::require_not_ended(ctx, principal)?;
            if crate::facts::principal_of(ctx.tx, offer.statement.device)?.is_some() {
                return Err(Outcome::DeviceDuplicate.into());
            }
            let expiry = invitation.expires;
            let proposal = crate::ceremony::proposal(
                principal,
                &TypedDecision::Identity(IdentityDecision::LinkDevice { invitation, offer }),
                ctx.now,
                expiry,
            )?;
            if crate::ceremony::pending(ctx.tx, proposal.id)?.is_none() {
                crate::ceremony::keep(ctx.tx, &proposal)?;
            }
            Ok(LinkProposal::Pending(proposal.id))
        })
        .await
    }

    /// On the new device: take on the identity an approving device admitted this device to, the
    /// one an enrollment ticket this device presented was redeemed for, or the one a recovery
    /// signer recovered to it. The approval must answer an invitation this device answered or
    /// certify exactly the certificate it presented with a ticket or asked a recovery signer
    /// for, certify this device's own key and carry the principal's authenticated device set.
    /// Only an endpoint that belongs to no space yet can take on another identity. A device whose
    /// clock is a little behind the authority's waits until the credential has begun.
    pub async fn install_link(&self, approval: LinkApproval) -> Result<Identity> {
        let device = self.device();
        let key = self.device_key();
        self.reach(approval.credential.statement.issued_at).await?;
        let identity = self
            .run_changed(move |ctx| {
                let certificate = approval
                    .certificate
                    .verify(&approval.certificate_signer)?
                    .clone();
                if certificate.device != device || certificate.device_key != key {
                    return Err(Outcome::SignatureInvalid.into());
                }
                let answered = ctx
                    .tx
                    .scan::<(LinkInvitation, ClientClass)>(kind::LINK_ANSWERED, &[])?
                    .into_iter()
                    .any(|(_, (invitation, class))| {
                        class == certificate.client_class
                            && invitation.principal == certificate.principal
                            && invitation.approving_key == approval.certificate_signer
                            && certificate.admitted_by
                                == Admitter::Device(invitation.approving_device)
                    });
                if !answered
                    && !crate::identity_ticket::presented(ctx, &approval)?
                    && !crate::identity_recovery::requested(ctx, &approval)?
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                if !crate::space::all(ctx.tx)?.is_empty() {
                    return Err(Outcome::PolicyDenied.into());
                }
                let facts: crate::PrincipalFacts =
                    rtk_codec::from_slice_with_limits(&approval.facts, APPROVAL_LIMITS)?;
                if facts.credential != approval.credential
                    || !facts
                        .chain
                        .iter()
                        .any(|entry| entry.certificate == approval.certificate)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::facts::record(ctx.tx, &ctx.inner.trust, ctx.now, facts)?;
                ctx.tx.delete_prefix(kind::LINK_ANSWERED, &[])?;
                for (_, presentation) in ctx
                    .tx
                    .scan::<rtk_identity::TicketPresentation>(kind::TICKET_PRESENTED, &[])?
                {
                    if presentation.certificate == approval.certificate {
                        crate::recovery_handoff::enrolled(ctx, &presentation)?;
                    }
                }
                ctx.tx.delete_prefix(kind::TICKET_PRESENTED, &[])?;
                crate::identity_recovery::installed(ctx, &approval)?;
                let identity = Identity {
                    certificate: approval.certificate,
                    certificate_signer: approval.certificate_signer,
                    credential: approval.credential,
                    authority: approval.authority,
                };
                // With what it answers, which is used up: a device that stopped in between would take
                // the same approval no more.
                crate::endpoint::install(ctx, &identity, None)?;
                Ok(identity)
            })
            .await?;
        self.enrolled();
        Ok(identity)
    }
}
