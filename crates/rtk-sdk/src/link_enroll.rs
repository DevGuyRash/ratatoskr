//! Enrollment by link (PRD §4.2, §13.5, §13.8; docs/notes/join-links.md): an enrollment ticket in
//! a link's box. The new device opens the box, presents the ticket as it would one handed over by
//! hand, and `POST`s the claim to the link. It holds no session, because it is nobody yet. The
//! link's creator collects the claim, compares a code with it where the link asks for that, and
//! has whoever keeps the org's identity authority redeem the ticket. The approval goes back
//! through the ticket to the device that made that claim, and to nobody else.
//!
//! The ticket of an agent the org manages is the org's own: its enrollment service issued it to an
//! operator and is the only one that redeems it (§4.2). A link hands such a ticket over. The box
//! says which ticket it is. What opens the ticket follows, sealed to the device the link's creator
//! let through, and that device takes both to the service itself.
//!
//! Redeeming such a link makes a principal and no member: it joins no space by it (§13.3).
use crate::ceremony::{Separation, TypedDecision};
use crate::endpoint::Ctx;
use crate::link_join::{self, TicketContent};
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
use zeroize::{Zeroize, Zeroizing};

/// The enrollment this device opened a link for, by link.
const OPENED: &str = "enroll-link-opened";
/// Its bearer credential and its ticket's token, sealed locally.
const CREDENTIAL: &str = "enroll-link-credential";
const TOKEN: &str = "enroll-link-token";
/// The key an org's ticket is opened to this device under, by link, sealed locally.
const HANDOVER_KEY: &str = "enroll-link-handover-key";
const HANDOVER: &[u8] = b"ratatoskr.link.org-ticket";
/// The org's tickets this endpoint may hand over, by ticket, and which link hands over which.
const ORG_TICKET: &str = "enroll-link-org-ticket";
const ORG_LINK: &str = "enroll-link-org";
/// What opens the ticket a link hands over, sealed locally by link.
const ORG_BEARER: &str = "enroll-link-org-bearer";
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
    /// For an agent the org manages: which of its tickets the link hands over
    /// ([`Endpoint::hold_org_ticket`]).
    pub org_ticket: Option<EnrollmentTicketId>,
}

/// What a redeeming device tells the link's creator beside its redemption.
#[derive(Clone, Serialize, Deserialize)]
enum Claim {
    /// It presents the creator's own ticket, for the creator to redeem.
    Ticket(Box<TicketClaim>),
    /// It asks for the org's ticket, to be sealed to this key.
    Handover(rtk_crypto::X25519Public),
}
/// What the creator leaves for that device at the link.
#[derive(Serialize, Deserialize)]
enum Answer {
    Approval(Box<LinkApproval>),
    Handover(rtk_crypto::HpkeEnvelope),
}
/// Where a redeemed enrollment link led.
pub enum LinkAnswer {
    /// The identity to install.
    Approval(Box<LinkApproval>),
    /// The org's ticket, and the bearer secret that its enrollment service redeems it for.
    OrgTicket(Box<EnrollmentTicket>, Zeroizing<Vec<u8>>),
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
    /// What the token is sealed to on its way back. The org's own ticket has none.
    claim_key: Option<rtk_crypto::X25519Public>,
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
    claim: Claim,
    proposal: Option<ProposalId>,
    approval: Option<crate::ceremony::AdmissionApproval>,
    decision: Option<bool>,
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
    let (ticket, token, claim_key) = if let Some(id) = spec.org_ticket {
        let (ticket, bearer) = org_ticket(ctx, id)?;
        private_put(ctx, ORG_BEARER, declaration.link, &bearer)?;
        ctx.tx
            .put(ORG_LINK, declaration.link.as_bytes(), &ticket)?;
        (ticket, None, None)
    } else {
        let lifetime = declaration.expiry.saturating_since(ctx.now);
        let (ticket, token, claim_key) =
            crate::identity_ticket::issue_bearer(ctx, spec.kind, Some(lifetime))?;
        let token = BoxedToken(token.expose().to_vec());
        (ticket, Some(token), Some(claim_key))
    };
    Ok(rtk_codec::to_vec(&TicketContent::Enroll {
        creator: Box::new(crate::IdentityCard::own(ctx)?),
        declaration: Box::new(declaration.clone()),
        ticket: Box::new(ticket),
        token,
        claim_key,
    })?)
}

/// The org's ticket `id`, which this endpoint holds and which is still good.
fn org_ticket(
    ctx: &Ctx<'_>,
    id: EnrollmentTicketId,
) -> Result<(EnrollmentTicket, Zeroizing<Vec<u8>>)> {
    let (ticket, sealed): (EnrollmentTicket, crate::keys::SealedLocal) = ctx
        .tx
        .get(ORG_TICKET, &id.0)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if ticket.expiry <= ctx.now {
        return Err(Outcome::NotAdmitted.into());
    }
    let keystore = ctx.inner.keystore.as_ref();
    let bearer =
        crate::keys::open_local(keystore, &sealed, ORG_TICKET.as_bytes(), ticket.id.0.as_slice())?;
    Ok((ticket, bearer))
}

/// A link that hands over the org's ticket lasts no longer than the ticket and enrolls whom the
/// ticket does.
pub(crate) fn check_spec(ctx: &Ctx<'_>, spec: EnrollSpec, expiry: Timestamp) -> Result<()> {
    let Some(id) = spec.org_ticket else {
        return Ok(());
    };
    let (ticket, _) = org_ticket(ctx, id)?;
    if spec.kind != rtk_proto::PrincipalKind::Agent || expiry > ticket.expiry {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

impl Waiting {
    /// The creator's confirmation of this redeemer, if there was one.
    fn ceremony(
        &self,
        ctx: &Ctx<'_>,
    ) -> Result<Option<rtk_links::admission::VerifiedCeremony>> {
        self.approval
            .as_ref()
            .map(|approval| {
                let devices = crate::facts::load(ctx.tx, self.declaration.creator)?
                    .ok_or(Outcome::NotAdmitted)?
                    .device_set_with_trust(ctx.now, &ctx.inner.trust)?;
                let context = self.redemption.statement.context(&self.declaration);
                approval.verify(&devices, &context, ctx.now)
            })
            .transpose()
    }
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
    declaration: &Declaration,
    redemption: &Redemption,
    proposal: Option<ProposalId>,
) -> Result<LinkRedemption> {
    link_join::redemption_view(declaration, redemption, proposal)
}

impl Endpoint {
    /// Keep a ticket the org's enrollment service issued for an agent the org manages, and the
    /// `bearer` that opens it, for an enrollment link to hand over (§4.2, §13.5).
    pub async fn hold_org_ticket(
        &self,
        ticket: EnrollmentTicket,
        bearer: Zeroizing<Vec<u8>>,
    ) -> Result<EnrollmentTicketId> {
        self.run_changed(move |ctx| {
            let org = ctx.identity()?.credential.statement.org;
            if ticket.mode != EnrollmentMode::OrgManaged
                || ticket.org != org
                || ticket.issuer != rtk_identity::TicketIssuer::Org(org)
                || ticket.principal.is_none()
                || ticket.expiry <= ctx.now
            {
                return Err(Outcome::NotAdmitted.into());
            }
            let id = ticket.id;
            let sealed = crate::keys::seal_local(
                ctx.inner.keystore.as_ref(),
                ctx.rng,
                ORG_TICKET.as_bytes(),
                &id.0,
                &bearer,
            )?;
            ctx.tx.put(ORG_TICKET, &id.0, &(ticket, sealed))?;
            Ok(id)
        })
        .await
    }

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
            // Whoever opens the box of the org's own ticket cannot redeem it with what is there.
            let handover = ticket.mode == EnrollmentMode::OrgManaged;
            if handover != token.is_none()
                || handover != claim_key.is_none()
                || declaration.verb != LinkVerb::Enroll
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
            if let Some(token) = &token {
                private_put(ctx, TOKEN, link, &token.0)?;
            }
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
                .map(|redeemed| view(&held.declaration, &redeemed.redemption.statement, None))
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
                return view(&held.declaration, &redeemed.redemption.statement, None);
            }
            let principal = held.ticket.principal.ok_or(Outcome::Malformed)?;
            if presentation.proof.ticket != held.ticket.id
                || presentation.proof.device != ctx.inner.device
            {
                return Err(Outcome::TargetMismatch.into());
            }
            let token = private_get(ctx, TOKEN, link)?.ok_or(Outcome::NotAdmitted)?;
            let claim_key = held.claim_key.ok_or(Outcome::TargetMismatch)?;
            let sealed_token = rtk_crypto::hpke_seal(
                &claim_key,
                rtk_identity::TICKET_CLAIM_CONTEXT,
                &presentation.digest()?,
                &token,
            )?;
            let claim = Claim::Ticket(Box::new(TicketClaim {
                presentation,
                sealed_token,
            }));
            redeem(ctx, link, held, principal, &claim)
        })
        .await
    }

    /// Redeem the opened link for the org's ticket behind it, which its creator hands over.
    pub async fn redeem_org_enrollment_link(&self, link: LinkId) -> Result<LinkRedemption> {
        self.run_changed(move |ctx| {
            let held = opened(ctx, link)?;
            if let Some(redeemed) = &held.redemption {
                return view(&held.declaration, &redeemed.redemption.statement, None);
            }
            if held.ticket.mode != EnrollmentMode::OrgManaged {
                return Err(Outcome::TargetMismatch.into());
            }
            let principal = held.ticket.principal.ok_or(Outcome::Malformed)?;
            let key = rtk_crypto::X25519Secret::generate(ctx.rng);
            private_put(ctx, HANDOVER_KEY, link, &key.to_bytes()[..])?;
            redeem(ctx, link, held, principal, &Claim::Handover(key.public_key()))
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
    ) -> Result<Option<LinkAnswer>> {
        // What the creator handed over is kept, so that the org's service can be asked again
        // after the link ended.
        let kept = self
            .run(move |ctx| {
                let ticket = opened(ctx, link)?.ticket;
                let bearer = private_get(ctx, ORG_BEARER, link)?;
                Ok(bearer.map(|bearer| LinkAnswer::OrgTicket(Box::new(ticket), bearer)))
            })
            .await?;
        if kept.is_some() {
            return Ok(kept);
        }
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
                match rtk_codec::from_slice(&reply.ok_or(Outcome::Malformed)?)? {
                    Answer::Approval(approval) => Ok(Some(LinkAnswer::Approval(approval))),
                    Answer::Handover(sealed) => self
                        .run_changed(move |ctx| {
                            let held = opened(ctx, link)?;
                            let redeemed = held.redemption.ok_or(Outcome::NotAdmitted)?;
                            let key =
                                private_get(ctx, HANDOVER_KEY, link)?.ok_or(Outcome::NotAdmitted)?;
                            let key = key[..].try_into().map_err(|_| {
                                crate::store::corrupt("enrollment link handover key")
                            })?;
                            let bearer = rtk_crypto::hpke_open(
                                &rtk_crypto::X25519Secret::from_bytes(key),
                                HANDOVER,
                                &handover_aad(&redeemed.redemption.statement)?,
                                &sealed,
                            )?;
                            private_put(ctx, ORG_BEARER, link, &bearer)?;
                            Ok(Some(LinkAnswer::OrgTicket(Box::new(held.ticket), bearer)))
                        })
                        .await,
                }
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
            view(&held.declaration, &held.redemption.statement, held.proposal).map(Some)
        })
        .await
    }

    /// The redeemers this endpoint approved and has not enrolled yet. Whoever holds the org's
    /// identity authority redeems each claim, and [`BrokerClient::answer_enrollment`] sends the
    /// result.
    pub async fn approved_enrollments(&self) -> Result<Vec<LinkEnrollment>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<Waiting>(WAITING, &[])?
                .into_iter()
                .map(|(_, held)| held)
                .filter(|held| held.decision == Some(true) && ctx.now < held.declaration.expiry)
                .filter_map(|held| match held.claim {
                    Claim::Ticket(claim) => Some(LinkEnrollment {
                        link: held.declaration.link,
                        claim: *claim,
                    }),
                    Claim::Handover(_) => None,
                })
                .collect())
        })
        .await
    }
}

/// This device's redemption of the link it opened, with what it tells the creator.
fn redeem(
    ctx: &Ctx<'_>,
    link: LinkId,
    mut held: Opened,
    principal: PrincipalId,
    claim: &Claim,
) -> Result<LinkRedemption> {
    let claim = rtk_codec::to_vec(claim)?;
    let keys = ctx.inner.keys();
    let redemption = Redemption::sign(link, principal, ctx.inner.device, None, keys.signing())
        .map_err(mapped)?;
    let seen = view(&held.declaration, &redemption.statement, None)?;
    held.redemption = Some(Redeemed { redemption, claim });
    ctx.tx.put(OPENED, link.as_bytes(), &held)?;
    Ok(seen)
}
fn handover_aad(redemption: &Redemption) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.link.org-ticket/1",
        redemption,
    )?)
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
        return Ok(held.redemption == task.redemption && held.decision != Some(false));
    }
    let Ok(claim) = rtk_codec::from_slice::<Claim>(&task.claim) else {
        return Ok(false);
    };
    let handed: Option<EnrollmentTicket> = ctx.tx.get(ORG_LINK, link.as_bytes())?;
    let fits = match (&claim, &handed) {
        (Claim::Ticket(claim), None) => {
            let proof = &claim.presentation.proof;
            proof.device == redemption.device
                && proof.device_key == redemption.public_key
                && claim.presentation.certificate.statement.principal == redemption.principal
        }
        (Claim::Handover(_), Some(ticket)) => ticket.principal == Some(redemption.principal),
        _ => false,
    };
    if redemption.link != link || !fits {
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
        held.decision = Some(true);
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
        .device_set_with_trust(ctx.now, &ctx.inner.trust)?;
    let decision = match crate::ceremony::complete(
        &pending,
        &confirmation,
        &devices,
        Separation::Required,
        ctx.now,
    ) {
        Ok(_) => true,
        Err(SdkError::Outcome(Outcome::DeclinedByRecipientPolicy)) => false,
        Err(error) => return Err(error),
    };
    crate::ceremony::separated_device(ctx, principal, confirmation.statement.device)?;
    let seen = view(&held.declaration, &held.redemption.statement, None)?;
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

/// Refuse the redeemers whose ceremony lapsed without an answer.
pub(crate) fn lapse_unanswered(ctx: &mut Ctx<'_>) -> Result<()> {
    for (key, mut held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if let Some(proposal) = held.proposal
            && held.decision.is_none()
            && !link_join::answerable(ctx, proposal)?
        {
            held.decision = Some(false);
            ctx.tx.put(WAITING, &key, &held)?;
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
            (Some(decided), _) if decided != approve => return Err(Outcome::CasConflict.into()),
            (None, Some(proposal)) if approve => return Err(SdkError::CeremonyRequired(proposal)),
            _ => {}
        }
        held.decision = Some(approve);
        ctx.tx.put(WAITING, &key, &held)?;
        return Ok(true);
    }
    Ok(false)
}

impl BrokerClient {
    /// Free the tickets of the redeemers this endpoint refused.
    pub(crate) async fn refuse_enrollments(&self) -> Result<()> {
        let refused = self
            .endpoint
            .run(|ctx| {
                let held = ctx.tx.scan::<Waiting>(WAITING, &[])?;
                Ok(held
                    .into_iter()
                    .filter(|(_, held)| held.decision == Some(false))
                    .collect::<Vec<_>>())
            })
            .await?;
        for (key, held) in refused {
            let d = held.declaration;
            match self
                .refuse_ticket(d.space, d.level, held.redemption.statement)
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

    /// Hand the org's tickets to the redeemers this endpoint let through.
    pub(crate) async fn hand_over_org_tickets(&self) -> Result<()> {
        let approved = self
            .endpoint
            .run(|ctx| {
                let mut ready = Vec::new();
                for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
                    let link = held.declaration.link;
                    let Claim::Handover(key) = &held.claim else {
                        continue;
                    };
                    if held.decision != Some(true) || ctx.now >= held.declaration.expiry {
                        continue;
                    }
                    let redemption = &held.redemption.statement;
                    let bearer = private_get(ctx, ORG_BEARER, link)?.ok_or(Outcome::NotFound)?;
                    let sealed =
                        rtk_crypto::hpke_seal(key, HANDOVER, &handover_aad(redemption)?, &bearer)?;
                    let consume = rtk_links::ticket::approve_handover(
                        &held.declaration,
                        redemption,
                        held.ceremony(ctx)?.as_ref(),
                        ctx.now,
                    )
                    .and_then(|grant| {
                        grant.consumption_request(ctx.inner.device, ctx.inner.keys().signing())
                    })
                    .map_err(mapped)?;
                    let answer = rtk_codec::to_vec(&Answer::Handover(sealed))?;
                    ready.push((link, consume, answer));
                }
                Ok(ready)
            })
            .await?;
        for (link, consume, answer) in approved {
            self.consume_ticket(consume, Some(answer)).await?;
            self.endpoint
                .run_changed(move |ctx| {
                    if let Some(ticket) =
                        ctx.tx.get::<EnrollmentTicket>(ORG_LINK, link.as_bytes())?
                    {
                        ctx.tx.delete(ORG_TICKET, &ticket.id.0)?;
                    }
                    for kind in [ORG_LINK, ORG_BEARER, WAITING] {
                        ctx.tx.delete(kind, link.as_bytes())?;
                    }
                    Ok(())
                })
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
        let reply = rtk_codec::to_vec(&Answer::Approval(Box::new(approval.clone())))?;
        let draft = self
            .endpoint
            .run(move |ctx| {
                let held = waiting(ctx, link)?;
                let redemption = &held.redemption.statement;
                let enrolled = &approval.certificate.statement;
                if held.decision != Some(true)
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
                let ceremony = held.ceremony(ctx)?;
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
            .run_changed(move |ctx| ctx.tx.delete(WAITING, link.as_bytes()))
            .await
    }
}
