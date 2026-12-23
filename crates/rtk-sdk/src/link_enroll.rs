//! Enrollment by link (PRD §4.2, §13.5, §13.8; docs/notes/join-links.md): an enrollment ticket in
//! a link's box. The new device opens the box, presents the ticket as it would one handed over by
//! hand, and `POST`s the claim to the link. It holds no session, because it is nobody yet. The
//! link's creator collects the claim, compares a code with it where the link asks for that, and
//! has whoever keeps the org's identity authority redeem the ticket. The approval goes back
//! through the ticket to the device that made that claim, and to nobody else.
//!
//! Redeeming such a link makes a principal and no member: it joins no space by it (§13.3).
use crate::ceremony::{Separation, TypedDecision};
use crate::endpoint::Ctx;
use crate::link_join::{self, Decision, TicketContent};
use crate::links::{mapped, private_get, private_put};
use crate::{BrokerClient, Endpoint, LinkRedemption, Result, SdkError};
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, EnrollmentTicketId, LinkApproval, TicketClaim,
    TicketPresentation,
};
use rtk_links::machine::Declaration;
use rtk_links::ticket::{
    EnrollmentApproval, EnrollmentAuthorization, Redemption, TicketCredential,
};
use rtk_links::tickets::{TicketAnswer, TicketSubmission, TicketTask};
use rtk_links::{LinkVerb, urls::OpenUrl, urls::PublicLinkUrl};
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::{Zeroize, Zeroizing};

/// The enrollment this device opened a link for, by link.
const OPENED: &str = "enroll-link-opened";
/// Its bearer credential and its ticket's token, sealed locally.
const CREDENTIAL: &str = "enroll-link-credential";
const TOKEN: &str = "enroll-link-token";
/// The ticket in an enrollment link this device created, by link.
const ISSUED: &str = "enroll-link-issued";
/// Who redeemed an enrollment link this device created, by link.
const WAITING: &str = "enroll-link-waiting";
/// How long its creator has to compare codes.
const PATIENCE: DurationMs = DurationMs::from_days(1);

/// Whom an enrollment link enrolls.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollSpec {
    /// An agent, or a human whose first device this is.
    pub kind: rtk_proto::PrincipalKind,
    /// Whether the creator compares a code with the device first. A human's always is (§13.5).
    pub approve_on_redeem: bool,
}

/// A ticket's bearer token inside the box.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct BoxedToken(#[serde(with = "serde_bytes")] Vec<u8>);
impl Drop for BoxedToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct Opened {
    declaration: Declaration,
    /// Where the redemption is `POST`ed: the link's public URL, without its fragment.
    url: String,
    ticket: EnrollmentTicket,
    claim_key: rtk_crypto::X25519Public,
    redemption: Option<Redeemed>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Redeemed {
    redemption: Signed<Redemption>,
    #[serde(with = "serde_bytes")]
    claim: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Waiting {
    declaration: Declaration,
    redemption: Signed<Redemption>,
    claim: TicketClaim,
    proposal: Option<ProposalId>,
    approval: Option<crate::ceremony::AdmissionApproval>,
    decision: Option<Decision>,
}

/// A redeemer its creator decided on, for whoever holds the identity authority to enroll.
pub struct LinkEnrollment {
    pub link: LinkId,
    pub claim: TicketClaim,
}

/// The ticket an enrollment link carries, issued when its box is sealed.
pub(crate) fn content(
    ctx: &mut Ctx<'_>,
    declaration: &Declaration,
    spec: EnrollSpec,
) -> Result<Vec<u8>> {
    let lifetime = declaration.expiry.saturating_since(ctx.now);
    let (ticket, token, claim_key) =
        crate::identity_ticket::issue_bearer(
            ctx,
            spec.kind,
            rtk_types::KeyCustody::PrincipalHeld,
            Some(lifetime),
        )?;
    ctx.tx
        .put(ISSUED, declaration.link.as_bytes(), &ticket.id)?;
    Ok(rtk_codec::to_vec(&TicketContent::Enroll {
        creator: Box::new(crate::IdentityCard::own(ctx)?),
        declaration: Box::new(declaration.clone()),
        ticket: Box::new(ticket),
        token: BoxedToken(token.expose().to_vec()),
        claim_key,
    })?)
}

fn opened(ctx: &Ctx<'_>, link: LinkId) -> Result<Opened> {
    ctx.tx
        .get(OPENED, link.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}
fn waiting(ctx: &Ctx<'_>, link: LinkId) -> Result<Waiting> {
    ctx.tx
        .get(WAITING, link.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}
fn view(
    ctx: &Ctx<'_>,
    declaration: &Declaration,
    redemption: &Redemption,
    proposal: Option<ProposalId>,
) -> Result<LinkRedemption> {
    link_join::redemption_view(ctx, declaration, redemption, proposal, None)
}

impl Endpoint {
    /// On the new device: fetch and open the box behind an enrollment link, and keep the ticket
    /// it holds. Nothing is redeemed. Opening it again finds the ticket it kept.
    pub async fn open_enrollment_link(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        network: &rtk_net::Network,
    ) -> Result<(LinkId, EnrollmentTicket)> {
        let open = OpenUrl::parse(url).map_err(mapped)?;
        let public = PublicLinkUrl::parse(open.destination().url()).map_err(mapped)?;
        let (link, url) = (public.id(), public.as_str().to_owned());
        if let Ok(held) = self.run(move |ctx| opened(ctx, link)).await {
            return Ok((link, held.ticket));
        }
        let (boxed, fragment) = link_join::fetch(open, network).await?;
        let passphrase = crate::links::passphrase(passphrase)?;
        self.run_changed(move |ctx| {
            let (declaration, credential, content) =
                link_join::open(ctx, link, &boxed, &fragment, passphrase.as_ref())?;
            let TicketContent::Enroll {
                ticket,
                token,
                claim_key,
                ..
            } = content
            else {
                return Err(Outcome::TargetMismatch.into());
            };
            if declaration.verb != LinkVerb::Enroll
                || declaration.enrollment_org != Some(ticket.org)
                || ctx.now >= ticket.expiry
            {
                return Err(Outcome::NotAdmitted.into());
            }
            private_put(
                ctx,
                CREDENTIAL,
                link,
                credential.expose_for_redemption().as_bytes(),
            )?;
            private_put(ctx, TOKEN, link, &token.0)?;
            ctx.tx.put(
                OPENED,
                link.as_bytes(),
                &Opened {
                    declaration,
                    url,
                    ticket: *ticket,
                    claim_key,
                    redemption: None,
                },
            )?;
            Ok((link, opened(ctx, link)?.ticket))
        })
        .await
    }

    /// How this device redeemed the enrollment link it opened, if it did.
    pub async fn enrollment_link_redemption(&self, link: LinkId) -> Result<Option<LinkRedemption>> {
        self.run(move |ctx| {
            let held = opened(ctx, link)?;
            held.redemption
                .map(|redeemed| view(ctx, &held.declaration, &redeemed.redemption.statement, None))
                .transpose()
        })
        .await
    }

    /// Redeem an opened enrollment link with this device's presentation of its ticket. The claim
    /// is stored before it is sent, so the same one is sent again after a restart.
    pub async fn redeem_enrollment_link(
        &self,
        link: LinkId,
        presentation: TicketPresentation,
    ) -> Result<LinkRedemption> {
        self.run_changed(move |ctx| {
            let mut held = opened(ctx, link)?;
            if let Some(redeemed) = &held.redemption {
                return view(ctx, &held.declaration, &redeemed.redemption.statement, None);
            }
            let principal = held.ticket.principal.ok_or(Outcome::Malformed)?;
            if presentation.proof.ticket != held.ticket.id
                || presentation.proof.device != ctx.inner.device
            {
                return Err(Outcome::TargetMismatch.into());
            }
            let token = private_get(ctx, TOKEN, link)?.ok_or(Outcome::NotAdmitted)?;
            let sealed_token = rtk_crypto::hpke_seal(
                &held.claim_key,
                rtk_identity::TICKET_CLAIM_CONTEXT,
                &presentation.digest()?,
                &token,
            )?;
            let claim = rtk_codec::to_vec(&TicketClaim {
                presentation,
                sealed_token,
            })?;
            let keys = ctx.inner.keys();
            let redemption =
                Redemption::sign(link, principal, ctx.inner.device, None, keys.signing())
                    .map_err(mapped)?;
            let seen = view(ctx, &held.declaration, &redemption.statement, None)?;
            held.redemption = Some(Redeemed { redemption, claim });
            ctx.tx.put(OPENED, link.as_bytes(), &held)?;
            Ok(seen)
        })
        .await
    }

    /// Where the redemption of an enrollment link stands: the approval to install, or `None`
    /// while its creator has not decided. A creator that refuses answers `not-found`, as a link
    /// that ended does.
    pub async fn enrollment_link_answer(
        &self,
        link: LinkId,
        network: &rtk_net::Network,
    ) -> Result<Option<LinkApproval>> {
        let (url, body) = self
            .run(move |ctx| {
                let held = opened(ctx, link)?;
                let redeemed = held.redemption.ok_or(Outcome::NotAdmitted)?;
                let credential = private_get(ctx, CREDENTIAL, link)?.ok_or(Outcome::NotAdmitted)?;
                let credential = std::str::from_utf8(&credential)
                    .map_err(|_| crate::store::corrupt("ticket credential"))?;
                let credential = TicketCredential::parse(credential).map_err(mapped)?;
                let submission =
                    TicketSubmission::new(&credential, redeemed.redemption, redeemed.claim);
                Ok((held.url, submission.encode().map_err(mapped)?))
            })
            .await?;
        match rtk_links::client::redeem_ticket(network, &url, body)
            .await
            .map_err(mapped)?
        {
            TicketAnswer::Reserved => Ok(None),
            TicketAnswer::Consumed { reply } => {
                let reply = reply.ok_or(Outcome::Malformed)?;
                Ok(Some(rtk_codec::from_slice(&reply)?))
            }
        }
    }

    /// Who redeemed an enrollment link of this endpoint's and waits for its decision.
    pub async fn enrollment_link_redeemer(&self, link: LinkId) -> Result<Option<LinkRedemption>> {
        self.run(move |ctx| {
            let Some(held) = ctx.tx.get::<Waiting>(WAITING, link.as_bytes())? else {
                return Ok(None);
            };
            if held.decision.is_some() {
                return Ok(None);
            }
            view(
                ctx,
                &held.declaration,
                &held.redemption.statement,
                held.proposal,
            )
            .map(Some)
        })
        .await
    }
}

/// This device's enrollment link `link` ended: its ticket is void, and nobody who waited for it
/// is enrolled any more (§13.8).
pub(crate) fn ended(ctx: &Ctx<'_>, link: LinkId) -> Result<()> {
    if let Some(ticket) = ctx.tx.get::<EnrollmentTicketId>(ISSUED, link.as_bytes())? {
        ctx.tx
            .delete(crate::store::kind::ENROLLMENT_TICKET, &ticket.0)?;
        ctx.tx.delete(ISSUED, link.as_bytes())?;
    }
    match ctx.tx.get::<Waiting>(WAITING, link.as_bytes())? {
        Some(held) => settle(ctx, held, Decision::Refuse),
        None => Ok(()),
    }
}
/// `held` is not enrolled: its ticket is to be freed.
fn settle(ctx: &Ctx<'_>, mut held: Waiting, decision: Decision) -> Result<()> {
    if let Some(proposal) = held.proposal.take() {
        ctx.tx
            .delete(crate::store::kind::PROPOSAL, proposal.as_bytes())?;
    }
    held.decision = Some(decision);
    ctx.tx.put(WAITING, held.declaration.link.as_bytes(), &held)
}

/// Take up the reservation of an enrollment link this device created. `false` refuses it.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    declaration: Declaration,
    task: TicketTask,
) -> Result<bool> {
    let redemption = Redemption::verify(&task.redemption)
        .map_err(mapped)?
        .clone();
    let link = declaration.link;
    if let Some(held) = ctx.tx.get::<Waiting>(WAITING, link.as_bytes())? {
        return Ok(held.redemption == task.redemption
            && held
                .decision
                .is_none_or(|decision| decision == Decision::Admit));
    }
    let Ok(claim) = rtk_codec::from_slice::<TicketClaim>(&task.claim) else {
        return Ok(false);
    };
    let proof = &claim.presentation.proof;
    if redemption.link != link
        || proof.device != redemption.device
        || proof.device_key != redemption.public_key
        || claim.presentation.certificate.statement.principal != redemption.principal
    {
        return Ok(false);
    }
    let mut held = Waiting {
        declaration: declaration.clone(),
        redemption: task.redemption,
        claim,
        proposal: None,
        approval: None,
        decision: None,
    };
    if declaration.approve_on_redeem {
        let decision = TypedDecision::Admission(redemption.context(&declaration));
        let expires = declaration.expiry.min(ctx.now.saturating_add(PATIENCE));
        let proposal = crate::ceremony::proposal(ctx.principal()?, &decision, ctx.now, expires)?;
        crate::ceremony::keep(ctx.tx, &proposal)?;
        held.proposal = Some(proposal.id);
    } else {
        held.decision = Some(Decision::Admit);
    }
    ctx.tx.put(WAITING, link.as_bytes(), &held)?;
    Ok(true)
}

/// The creator's decision on the redeemer behind `proposal`, if it is an enrollment link's.
pub(crate) fn confirm(
    ctx: &mut Ctx<'_>,
    link: LinkId,
    pending: rtk_proto::Proposal,
    confirmation: Signed<CeremonyConfirmation>,
) -> Result<LinkRedemption> {
    let mut held = waiting(ctx, link)?;
    if held.decision.is_some() || held.proposal != Some(pending.id) {
        return Err(Outcome::CasConflict.into());
    }
    let principal = ctx.principal()?;
    let devices = crate::facts::load(ctx.tx, principal)?
        .ok_or(Outcome::NotAdmitted)?
        .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let decision = match crate::ceremony::complete(
        &pending,
        &confirmation,
        &devices,
        Separation::Required,
        ctx.now,
    ) {
        Ok(_) => Decision::Admit,
        Err(SdkError::Outcome(Outcome::DeclinedByRecipientPolicy)) => Decision::Refuse,
        Err(error) => return Err(error),
    };
    crate::ceremony::separated_device(ctx, principal, confirmation.statement.device)?;
    let seen = view(ctx, &held.declaration, &held.redemption.statement, None)?;
    ctx.tx
        .delete(crate::store::kind::PROPOSAL, pending.id.as_bytes())?;
    held.approval = Some(crate::ceremony::AdmissionApproval {
        proposal: pending,
        confirmation,
    });
    held.decision = Some(decision);
    ctx.tx.put(WAITING, link.as_bytes(), &held)?;
    Ok(seen)
}

/// Let go the redeemers whose ceremony lapsed without an answer, or whose link expired.
pub(crate) fn lapse_unanswered(ctx: &mut Ctx<'_>) -> Result<()> {
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        let unanswered = match held.proposal {
            Some(proposal) if held.decision.is_none() => !link_join::answerable(ctx, proposal)?,
            _ => false,
        };
        if unanswered || ctx.now >= held.declaration.expiry {
            settle(ctx, held, Decision::Lapsed)?;
        }
    }
    Ok(())
}

/// Decide on the redeemer in the exchange `request`, if it is an enrollment link's.
pub(crate) fn decide(ctx: &mut Ctx<'_>, request: RequestId, approve: bool) -> Result<bool> {
    for (key, mut held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if held.redemption.statement.exchange().map_err(mapped)? != request {
            continue;
        }
        match (held.decision, held.proposal) {
            // A yes can be taken back until the link has answered.
            (_, _) if !approve => settle(ctx, held, Decision::Refuse)?,
            (Some(Decision::Admit), _) => {}
            (Some(_), _) => return Err(Outcome::CasConflict.into()),
            (None, Some(proposal)) => return Err(SdkError::CeremonyRequired(proposal)),
            (None, None) => {
                held.decision = Some(Decision::Admit);
                ctx.tx.put(WAITING, &key, &held)?;
            }
        }
        return Ok(true);
    }
    Ok(false)
}

impl BrokerClient {
    /// The redeemers this endpoint approved and has not enrolled yet. Whoever holds the org's
    /// identity authority redeems each claim, and [`Self::answer_enrollment`] sends the result.
    /// The broker still has to hold each one's reservation: it knows first when somebody else
    /// revoked the link, and a principal once made is not unmade.
    pub async fn approved_enrollments(&self) -> Result<Vec<LinkEnrollment>> {
        let approved = self
            .endpoint
            .run(|ctx| {
                let held = ctx.tx.scan::<Waiting>(WAITING, &[])?;
                Ok(held
                    .into_iter()
                    .map(|(_, held)| held)
                    .filter(|held| {
                        held.decision == Some(Decision::Admit) && ctx.now < held.declaration.expiry
                    })
                    .collect::<Vec<_>>())
            })
            .await?;
        let spaces: BTreeSet<_> = approved.iter().map(|held| held.declaration.space).collect();
        let mut reserved = Vec::new();
        for space in spaces {
            let tasks = self.poll_tickets(space).await?;
            reserved.extend(tasks.into_iter().map(|task| task.redemption));
        }
        Ok(approved
            .into_iter()
            .filter(|held| reserved.contains(&held.redemption))
            .map(|held| LinkEnrollment {
                link: held.declaration.link,
                claim: held.claim,
            })
            .collect())
    }

    /// Free the tickets of the redeemers this endpoint let go.
    pub(crate) async fn refuse_enrollments(&self) -> Result<()> {
        let refused = self
            .endpoint
            .run(|ctx| {
                let held = ctx.tx.scan::<Waiting>(WAITING, &[])?;
                Ok(held
                    .into_iter()
                    .filter(|(_, held)| {
                        held.decision
                            .is_some_and(|decision| decision != Decision::Admit)
                    })
                    .collect::<Vec<_>>())
            })
            .await?;
        for (key, held) in refused {
            let d = held.declaration;
            let bar = held.decision == Some(Decision::Refuse);
            match self
                .refuse_ticket(d.space, d.level, held.redemption.statement, bar)
                .await
            {
                Err(error) if error.outcome() != Outcome::NotFound => return Err(error),
                _ => {}
            }
            self.endpoint
                .run_changed(move |ctx| ctx.tx.delete(WAITING, &key))
                .await?;
        }
        Ok(())
    }

    /// Use the ticket of `link` up and send its redeemer `approval`, which the holder of the
    /// identity-authority key `authority` made of its claim. Sending the same one again is safe.
    pub async fn answer_enrollment(
        &self,
        link: LinkId,
        approval: LinkApproval,
        authority: &rtk_crypto::SigningKey,
    ) -> Result<()> {
        let certificate = approval.authority.clone();
        let reply = rtk_codec::to_vec(&approval)?;
        let draft = self
            .endpoint
            .run(move |ctx| {
                let held = waiting(ctx, link)?;
                let redemption = &held.redemption.statement;
                let enrolled = &approval.certificate.statement;
                if held.decision != Some(Decision::Admit)
                    || enrolled.device != redemption.device
                    || enrolled.device_key != redemption.public_key
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                Ok(EnrollmentAuthorization {
                    link,
                    org: approval.credential.statement.org,
                    principal: redemption.principal,
                    device: redemption.device,
                    device_key: redemption.public_key,
                    mode: match approval.credential.statement.kind {
                        rtk_proto::PrincipalKind::Human => EnrollmentMode::HumanFirstDevice,
                        _ => EnrollmentMode::AgentTicket,
                    },
                    device_code_required: held.declaration.approve_on_redeem,
                    device_code_approved: held.approval.is_some(),
                    approver: held.declaration.creator,
                    issued_at: ctx.now,
                    expiry: held.declaration.expiry,
                })
            })
            .await?;
        let authorization = Signed::sign(draft, authority)?;
        let consume = self
            .endpoint
            .run(move |ctx| {
                let held = waiting(ctx, link)?;
                let root = crate::trust::root(ctx, authorization.statement.org)?;
                let decided =
                    EnrollmentApproval::verify(&authorization, &certificate, &root, ctx.now)
                        .map_err(mapped)?;
                let redemption = &held.redemption.statement;
                let ceremony = held
                    .approval
                    .as_ref()
                    .map(|approval| {
                        let devices = crate::facts::load(ctx.tx, held.declaration.creator)?
                            .ok_or(Outcome::NotAdmitted)?
                            .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                        approval.verify(&devices, &redemption.context(&held.declaration), ctx.now)
                    })
                    .transpose()?;
                rtk_links::ticket::approve_enrollment(
                    &held.declaration,
                    redemption,
                    &decided,
                    ceremony.as_ref(),
                    ctx.now,
                )
                .and_then(|grant| {
                    grant.consumption_request(ctx.inner.device, ctx.inner.keys().signing())
                })
                .map_err(mapped)
            })
            .await?;
        self.consume_ticket(consume, Some(reply)).await?;
        self.endpoint
            .run_changed(move |ctx| {
                ctx.tx.delete(ISSUED, link.as_bytes())?;
                ctx.tx.delete(WAITING, link.as_bytes())
            })
            .await
    }
}
