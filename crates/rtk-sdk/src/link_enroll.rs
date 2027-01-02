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
use crate::link_join::{self, Decision, TicketContent};
use crate::links::{mapped, private_get, private_put};
use crate::{BrokerClient, Endpoint, LinkRedemption, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, EnrollmentTicketId, LinkApproval, TicketClaim,
    TicketPresentation,
};
use rtk_links::machine::Declaration;
use rtk_links::ticket::{
    EnrollmentApproval, EnrollmentAuthorization, Redemption, TicketCredential,
};
use rtk_links::tickets::{SETTLED_FOR, TicketAnswer, TicketReply, TicketSubmission, TicketTask};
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
/// The HPKE context of an org ticket's bearer secret sealed to the device it is handed to.
const HANDOVER: &[u8] = b"ratatoskr.link.org-ticket";
/// The org's tickets this endpoint may hand over, by ticket, and which link hands over which.
const ORG_TICKET: &str = "enroll-link-org-ticket";
const ORG_LINK: &str = "enroll-link-org";
/// What opens the ticket a link hands over, sealed locally by link.
const ORG_BEARER: &str = "enroll-link-org-bearer";
/// The ticket in an enrollment link this device created, by link.
const ISSUED: &str = "enroll-link-issued";
/// Who redeemed an enrollment link this device created, by link.
const WAITING: &str = "enroll-link-waiting";
/// Why the last redeemer of a link this device created could not be enrolled, by link.
const PROBLEM: &str = "enroll-link-problem";
/// How far ahead a new machine's clock may be: what it signed is waited for that long. The same as
/// for other signed times (`rtk-delivery`, the broker's authority journal).
const CLOCK_AHEAD: DurationMs = DurationMs::from_mins(5);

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
    /// It asks for the org's ticket.
    Handover(Signed<HandoverRequest>),
}
/// Where the bearer secret of the org's ticket goes. The device signs it, because the host carries
/// it: a key the host put there instead would open the ticket to the host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HandoverRequest {
    link: LinkId,
    key: rtk_crypto::X25519Public,
}
impl rtk_proto::Statement for HandoverRequest {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        rtk_crypto::StatementClass::new(
            "ratatoskr.link.handover-request/1",
            rtk_crypto::KeyClass::Device,
        )
    }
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
    /// When the broker's reservation for it is over, unless its use was taken by then, and which
    /// one of this redemption it is ([`rtk_links::wire::ConsumeTicket::turn`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "rtk_proto::compat::is_zero")]
    turn: u64,
    claim: Claim,
    proposal: Option<ProposalId>,
    approval: Option<crate::ceremony::AdmissionApproval>,
    decision: Option<Decision>,
    /// This endpoint asked for the use of the link for it. Until then everything can end the
    /// enrollment. From then on nothing does but the broker's no: a principal may exist.
    use_asked: Option<UseAsked>,
}
/// The request for the use of a link, stored before it is sent, so that the same one is sent again
/// after a stop (§13.8).
#[derive(Clone, Serialize, Deserialize)]
struct UseAsked {
    /// When the claim was judged.
    at: Timestamp,
    /// Signed anew at each send, because the device key may have been replaced meanwhile.
    consume: rtk_links::wire::ConsumeTicket,
    /// The org's ticket is handed over with the use itself.
    #[serde(with = "serde_bytes")]
    reply: Option<Vec<u8>>,
    /// The creator's authority signs once. A hosted authority signs at redemption instead.
    status: Option<Signed<rtk_identity::PrincipalStatus>>,
    /// The broker said yes.
    taken: bool,
    /// A restored decision is never enough to spend a use.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    check_only: bool,
}

/// A redeemer its creator decided on, for whoever holds the identity authority to enroll.
pub struct LinkEnrollment {
    pub link: LinkId,
    claim: TicketClaim,
    judged_at: Timestamp,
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
        let handed = HandedOver {
            ticket,
            until: declaration.expiry,
        };
        ctx.tx.put(ORG_LINK, declaration.link.as_bytes(), &handed)?;
        (handed.ticket, None, None)
    } else {
        let lifetime = declaration.expiry.saturating_since(ctx.now);
        let (ticket, token, claim_key) = crate::identity_ticket::issue_bearer(
            ctx,
            spec.kind,
            KeyCustody::PrincipalHeld,
            Some(lifetime),
        )?;
        ctx.tx
            .put(ISSUED, declaration.link.as_bytes(), &ticket.id)?;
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
    let bearer = crate::keys::open_local(
        keystore,
        &sealed,
        ORG_TICKET.as_bytes(),
        ticket.id.0.as_slice(),
    )?;
    Ok((ticket, bearer))
}

/// The org's ticket behind a link of this device's.
#[derive(Serialize, Deserialize)]
struct HandedOver {
    ticket: EnrollmentTicket,
    /// The link's expiry.
    until: Timestamp,
}

/// The link `link` that hands over the org's ticket lasts no longer than the ticket and enrolls whom
/// the ticket does. A ticket is good once, so it is behind one live link at a time.
pub(crate) fn check_spec(
    ctx: &Ctx<'_>,
    link: LinkId,
    spec: EnrollSpec,
    expiry: Timestamp,
) -> Result<()> {
    let Some(id) = spec.org_ticket else {
        return Ok(());
    };
    let (ticket, _) = org_ticket(ctx, id)?;
    if spec.kind != rtk_proto::PrincipalKind::Agent || expiry > ticket.expiry {
        return Err(Outcome::PolicyDenied.into());
    }
    for (key, handed) in ctx.tx.scan::<HandedOver>(ORG_LINK, &[])? {
        if key != link.as_bytes() && handed.ticket.id == id && ctx.now < handed.until {
            return Err(Outcome::CasConflict.into());
        }
    }
    Ok(())
}

pub(crate) fn pending_count(ctx: &Ctx<'_>, only: Option<SpaceId>) -> Result<usize> {
    let mut count = 0;
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        let d = &held.declaration;
        if held.decision.is_none()
            && held.until() > ctx.now
            && crate::join::visible_redemption(ctx, d, only)?
        {
            count += 1;
        }
    }
    Ok(count)
}

impl Waiting {
    fn until(&self) -> Timestamp {
        link_join::ends(&self.declaration, self.until)
    }
    /// The creator's confirmation of this redeemer, if there was one.
    fn ceremony(&self, ctx: &Ctx<'_>) -> Result<Option<rtk_links::admission::VerifiedCeremony>> {
        self.approval
            .as_ref()
            .map(|approval| {
                let devices = crate::facts::load(ctx.tx, self.declaration.creator)?
                    .ok_or(Outcome::NotAdmitted)?
                    .device_set_with_trust(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let context = self.redemption.statement.context(&self.declaration);
                approval.verify(ctx, &devices, &context, ctx.now)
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
    ctx: &Ctx<'_>,
    declaration: &Declaration,
    redemption: &Redemption,
    proposal: Option<ProposalId>,
) -> Result<LinkRedemption> {
    link_join::redemption_view(ctx, declaration, redemption, proposal, None)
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
            // Another open may have ended meanwhile, and the link been redeemed since.
            if let Some(held) = ctx.tx.get::<Opened>(OPENED, link.as_bytes())? {
                return Ok((link, held.ticket));
            }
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
            let held = opened(ctx, link)?;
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
                return view(ctx, &held.declaration, &redeemed.redemption.statement, None);
            }
            if held.ticket.mode != EnrollmentMode::OrgManaged {
                return Err(Outcome::TargetMismatch.into());
            }
            let principal = held.ticket.principal.ok_or(Outcome::Malformed)?;
            let key = crate::identity_ticket::claim_key(ctx)?.public_key();
            let request = Signed::sign(HandoverRequest { link, key }, ctx.inner.keys().signing())?;
            redeem(ctx, link, held, principal, &Claim::Handover(request))
        })
        .await
    }

    /// Where the redemption of an enrollment link stands: the approval to install, or `None`
    /// while its creator has not decided. The broker does not say that a creator refused or that a
    /// link ended apart from a look-up that took too long. All of it is `target-unavailable` until
    /// the link's expiry, and asking again is safe. Afterwards it is `not-found`.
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
        let (url, body, expiry) = self
            .run(move |ctx| {
                let held = opened(ctx, link)?;
                let redeemed = held.redemption.ok_or(Outcome::NotAdmitted)?;
                let credential = private_get(ctx, CREDENTIAL, link)?.ok_or(Outcome::NotAdmitted)?;
                let credential = std::str::from_utf8(&credential)
                    .map_err(|_| crate::store::corrupt("ticket credential"))?;
                let credential = TicketCredential::parse(credential).map_err(mapped)?;
                let submission = TicketSubmission::new(
                    &credential,
                    redeemed.redemption,
                    redeemed.claim,
                    ctx.rng,
                )
                .map_err(mapped)?;
                Ok((
                    held.url,
                    submission.encode().map_err(mapped)?,
                    held.declaration.expiry,
                ))
            })
            .await?;
        let answer = rtk_links::client::redeem_ticket(network, &url, body)
            .await
            .map_err(SdkError::from);
        let answer = match answer {
            Err(error) if error.outcome() == Outcome::NotFound && self.now() < expiry => {
                Err(crate::link_refusal::unsettled())
            }
            answer => answer,
        };
        match answer? {
            TicketAnswer::Reserved { .. } => Ok(None),
            TicketAnswer::OutcomeUnknown => Err(SdkError::EnrollmentUnresolved),
            // The link is used up for this device, and its identity is being made.
            TicketAnswer::Consumed { reply: None } => Ok(None),
            TicketAnswer::Consumed { reply: Some(reply) } => match rtk_codec::from_slice(&reply)? {
                Answer::Approval(approval) => Ok(Some(LinkAnswer::Approval(approval))),
                Answer::Handover(sealed) => {
                    self.run_changed(move |ctx| {
                        let held = opened(ctx, link)?;
                        let redeemed = held.redemption.ok_or(Outcome::NotAdmitted)?;
                        let bearer = rtk_crypto::hpke_open(
                            &crate::identity_ticket::claim_key(ctx)?,
                            HANDOVER,
                            &handover_aad(&redeemed.redemption.statement)?,
                            &sealed,
                        )?;
                        private_put(ctx, ORG_BEARER, link, &bearer)?;
                        Ok(Some(LinkAnswer::OrgTicket(Box::new(held.ticket), bearer)))
                    })
                    .await
                }
            },
        }
    }

    /// Make the principal of a redeemer whose use of the link was taken, with the key of the org's
    /// identity authority. Again it returns the same one.
    pub async fn enroll_redeemer(
        &self,
        enrollment: &LinkEnrollment,
        authority: rtk_crypto::SigningKey,
    ) -> Result<LinkApproval> {
        let claim = enrollment.claim.clone();
        self.redeem_claim(claim, authority, Some(enrollment.judged_at))
            .await
    }

    /// Why the last redeemer of an enrollment link of this endpoint's is not enrolled, if something
    /// is in the way: it was let go, or it waits for what is missing here.
    pub async fn enrollment_link_problem(&self, link: LinkId) -> Result<Option<Outcome>> {
        self.run(move |ctx| ctx.tx.get(PROBLEM, link.as_bytes()))
            .await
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

/// Discard the authority of decisions in a restored snapshot (§4.6, §13.8).
/// An already requested use might have made a principal. Keep its claim only
/// to reconcile with the broker and the identity authority.
pub(crate) fn restored(tx: &crate::store::Tx<'_>, only: Option<SpaceId>) -> Result<()> {
    for (key, mut held) in tx.scan::<Waiting>(WAITING, &[])? {
        if only.is_some_and(|space| held.declaration.space != space) {
            continue;
        }
        if let Some(asked) = &mut held.use_asked {
            asked.taken = false;
            asked.check_only = true;
        } else {
            if let Some(proposal) = held.proposal.take() {
                tx.delete(crate::store::kind::PROPOSAL, proposal.as_bytes())?;
            }
            held.decision = Some(Decision::Refuse);
        }
        tx.put(WAITING, &key, &held)?;
    }
    Ok(())
}

/// This device's enrollment link `link` ended: its ticket is void, and nobody who waited for it
/// is enrolled any more (§13.8).
pub(crate) fn ended(ctx: &Ctx<'_>, link: LinkId) -> Result<()> {
    let held = ctx.tx.get::<Waiting>(WAITING, link.as_bytes())?;
    if held.as_ref().is_some_and(|held| held.use_asked.is_some()) {
        return Ok(());
    }
    if let Some(ticket) = ctx.tx.get::<EnrollmentTicketId>(ISSUED, link.as_bytes())? {
        ctx.tx
            .delete(crate::store::kind::ENROLLMENT_TICKET, &ticket.0)?;
        ctx.tx.delete(ISSUED, link.as_bytes())?;
    }
    // The org's own ticket stays good, for another link to hand over.
    ctx.tx.delete(ORG_LINK, link.as_bytes())?;
    ctx.tx.delete(ORG_BEARER, link.as_bytes())?;
    match held {
        Some(held) => settle(ctx, held, Decision::Refuse),
        None => Ok(()),
    }
}
/// The broker did not take the use of a link that `held` asked for. While the link stands, its place
/// is free for whoever comes next, the same device too.
fn not_used(ctx: &Ctx<'_>, mut held: Waiting) -> Result<()> {
    let link = held.declaration.link;
    ctx.tx
        .put(PROBLEM, link.as_bytes(), &Outcome::NotAdmitted)?;
    held.use_asked = None;
    let over = ctx.now >= held.declaration.expiry || crate::links::has_ended(ctx, link)?;
    settle(ctx, held, Decision::Lapsed)?;
    if over { ended(ctx, link) } else { Ok(()) }
}
/// Whether this device's `ticket` is behind a link. Whoever has the link's URL can read the ticket's
/// token, so only the link's own way redeems it: there its creator compares the code, and a link
/// that ended ends it (§13.5, §13.8).
pub(crate) fn behind_link(ctx: &Ctx<'_>, ticket: EnrollmentTicketId) -> Result<bool> {
    let issued = ctx.tx.scan::<EnrollmentTicketId>(ISSUED, &[])?;
    Ok(issued.iter().any(|(_, issued)| *issued == ticket))
}
/// Whether the use of a link was asked for with this device's `ticket`.
pub(crate) fn in_use(ctx: &Ctx<'_>, ticket: EnrollmentTicketId) -> Result<bool> {
    for (link, issued) in ctx.tx.scan::<EnrollmentTicketId>(ISSUED, &[])? {
        let held = ctx.tx.get::<Waiting>(WAITING, &link)?;
        if issued == ticket && held.is_some_and(|held| held.use_asked.is_some()) {
            return Ok(true);
        }
    }
    Ok(false)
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

/// This device's redemption of the link it opened, with what it tells the creator.
fn redeem(
    ctx: &mut Ctx<'_>,
    link: LinkId,
    mut held: Opened,
    principal: PrincipalId,
    claim: &Claim,
) -> Result<LinkRedemption> {
    let claim = rtk_codec::to_vec(claim)?;
    let keys = ctx.inner.keys();
    let (device, signer) = (ctx.inner.device, keys.signing());
    // The device makes one redemption of a link, and sends the same one again.
    let redemption = Redemption::sign(link, principal, device, None, ctx.now, signer, ctx.rng)
        .map_err(mapped)?;
    let seen = view(ctx, &held.declaration, &redemption.statement, None)?;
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
        let settled = held
            .decision
            .is_some_and(|decision| decision != Decision::Admit);
        let previous = &held.redemption.statement;
        let newer = if previous.public_key == redemption.public_key {
            link_join::reservation_order(&redemption, task.turn)?
                > link_join::reservation_order(previous, held.turn)?
        } else {
            // Different devices have independent clocks. The broker can give the one place
            // to another device only after this reservation ends.
            task.until > held.until()
        };
        if newer && held.use_asked.is_none() && !settled {
            settle(ctx, held, Decision::Lapsed)?;
        }
        // Whoever comes next is taken up after the earlier one was let go.
        return Ok(true);
    }
    if crate::links::has_ended(ctx, link)?
        || crate::space::load(ctx.tx, declaration.space)?.state != crate::SpaceState::Active
    {
        return Ok(false);
    }
    let Ok(claim) = rtk_codec::from_slice::<Claim>(&task.claim) else {
        return Ok(false);
    };
    let handed: Option<HandedOver> = ctx.tx.get(ORG_LINK, link.as_bytes())?;
    if handed.is_none() && !ctx.tx.exists(ISSUED, link.as_bytes())? {
        // The one use of the link was answered while the broker's list was on its way.
        return Ok(true);
    }
    let fits = match (&claim, &handed) {
        (Claim::Ticket(claim), None) => {
            let proof = &claim.presentation.proof;
            proof.device == redemption.device
                && proof.device_key == redemption.public_key
                && claim.presentation.certificate.statement.principal == redemption.principal
        }
        (Claim::Handover(request), Some(handed)) => {
            handed.ticket.principal == Some(redemption.principal)
                && request
                    .verify(&redemption.public_key)
                    .is_ok_and(|request| request.link == link)
        }
        _ => false,
    };
    if redemption.link != link || !fits {
        return Ok(false);
    }
    let mut held = Waiting {
        declaration: declaration.clone(),
        redemption: task.redemption,
        until: Some(task.until),
        turn: task.turn,
        claim,
        proposal: None,
        approval: None,
        decision: None,
        use_asked: None,
    };
    if declaration.approve_on_redeem {
        let decision = TypedDecision::Admission(redemption.context(&declaration));
        let expires = held.until();
        let proposal = crate::ceremony::proposal(ctx.principal()?, &decision, ctx.now, expires)?;
        crate::ceremony::keep(ctx.tx, &proposal)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Enrollment,
            "holding enrollment for code comparison without waking",
            space = declaration.space
        );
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
    let decision =
        match crate::ceremony::complete_own(ctx, &pending, &confirmation, Separation::Required) {
            Ok(_) => Decision::Admit,
            Err(SdkError::Outcome(Outcome::DeclinedByRecipientPolicy)) => Decision::Refuse,
            Err(error) => return Err(error),
        };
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

/// Let go the redeemers whose reservation is over, or whose ceremony lapsed without an answer.
pub(crate) fn lapse_unanswered(ctx: &mut Ctx<'_>) -> Result<()> {
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        // An unanswered consume may have committed. Retry it even after a long absence. And whoever
        // was refused stays so, however late the broker hears it.
        if held.use_asked.is_some() || held.decision == Some(Decision::Refuse) {
            continue;
        }
        let unanswered = match held.proposal {
            Some(proposal) if held.decision.is_none() => !link_join::answerable(ctx, proposal)?,
            _ => false,
        };
        if unanswered || ctx.now >= held.until() {
            settle(ctx, held, Decision::Lapsed)?;
        }
    }
    Ok(())
}

/// Ask for the use of `link` for the redeemer its creator approved, once: with the org's `authority`
/// saying whom it will enroll. `false` when its claim can never work: it is let go.
fn ask_enrollment(
    ctx: &mut Ctx<'_>,
    link: LinkId,
    authority: &rtk_crypto::SigningKey,
) -> Result<bool> {
    let Some(held) = undecided_use(ctx, link)? else {
        return Ok(true);
    };
    let Claim::Ticket(claim) = &held.claim else {
        return Err(Outcome::TargetMismatch.into());
    };
    let now = ctx.now;
    let judged = crate::identity_ticket::enrollable(ctx, claim, now);
    let judged = crate::receive::verdict(judged)?;
    // A machine whose clock is a little ahead dates what it signs in the future. That passes.
    let dated = crate::identity_ticket::dated(&claim.presentation);
    let ahead = dated > now && dated <= now.saturating_add(CLOCK_AHEAD);
    if ahead && judged.is_err() {
        return Err(Outcome::PolicyInputStale.into());
    }
    let ticket = match judged {
        Ok((ticket, ..)) => ticket,
        Err(
            outcome @ (Outcome::NotAdmitted
            | Outcome::DeviceDuplicate
            | Outcome::SignatureInvalid
            | Outcome::PolicyDenied
            | Outcome::Malformed),
        ) => {
            ctx.tx.put(PROBLEM, link.as_bytes(), &outcome)?;
            settle(ctx, held, Decision::Refuse)?;
            return Ok(false);
        }
        // Something is missing here, not there.
        Err(outcome) => return Err(outcome.into()),
    };
    let certificate = ctx.identity()?.authority;
    let redemption = &held.redemption.statement;
    let authorization = Signed::sign(
        EnrollmentAuthorization {
            link,
            org: ticket.org,
            principal: redemption.principal,
            device: redemption.device,
            device_key: redemption.public_key,
            mode: ticket.mode,
            device_code_required: held.declaration.approve_on_redeem,
            device_code_approved: held.approval.is_some(),
            approver: held.declaration.creator,
            issued_at: ctx.now,
            expiry: held.declaration.expiry.min(certificate.expiry),
        },
        authority,
    )?;
    let root = crate::trust::root(ctx, ticket.org)?;
    let decided =
        EnrollmentApproval::verify(&authorization, &certificate, &root, ctx.now).map_err(mapped)?;
    let grant = rtk_links::ticket::approve_enrollment(
        &held.declaration,
        redemption,
        &decided,
        held.ceremony(ctx)?.as_ref(),
        ctx.now,
    )
    .map_err(mapped)?;
    let status =
        rtk_identity::PrincipalStatus::enrolled_by_link(ticket.org, redemption.principal, ctx.now);
    let status = Signed::sign(status, authority)?;
    ask_use(ctx, held, &grant, None, Some(status))?;
    Ok(true)
}

/// As [`ask_enrollment`], for the org's own ticket: its bearer secret goes with the use, sealed to
/// the device that redeemed the link.
fn ask_handover(ctx: &mut Ctx<'_>, link: LinkId) -> Result<()> {
    let Some(held) = undecided_use(ctx, link)? else {
        return Ok(());
    };
    let Claim::Handover(request) = &held.claim else {
        return Err(Outcome::TargetMismatch.into());
    };
    let redemption = &held.redemption.statement;
    let bearer = private_get(ctx, ORG_BEARER, link)?.ok_or(Outcome::NotFound)?;
    let aad = handover_aad(redemption)?;
    let sealed = rtk_crypto::hpke_seal(&request.statement.key, HANDOVER, &aad, &bearer)?;
    let grant = rtk_links::ticket::approve_handover(
        &held.declaration,
        redemption,
        held.ceremony(ctx)?.as_ref(),
        ctx.now,
    )
    .map_err(mapped)?;
    let reply = rtk_codec::to_vec(&Answer::Handover(sealed))?;
    ask_use(ctx, held, &grant, Some(reply), None)
}

/// The approved redeemer of `link`, unless the use was asked for already.
fn undecided_use(ctx: &Ctx<'_>, link: LinkId) -> Result<Option<Waiting>> {
    let held = waiting(ctx, link)?;
    if held.decision != Some(Decision::Admit) {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(held.use_asked.is_none().then_some(held))
}
fn ask_use(
    ctx: &Ctx<'_>,
    mut held: Waiting,
    grant: &rtk_links::ticket::TicketGrant,
    reply: Option<Vec<u8>>,
    status: Option<Signed<rtk_identity::PrincipalStatus>>,
) -> Result<()> {
    if !grant.probationary {
        return Err(Outcome::NotAdmitted.into());
    }
    let consume = grant
        .consumption_request(ctx.inner.device, held.turn, ctx.inner.keys().signing())
        .map_err(mapped)?
        .statement;
    held.use_asked = Some(UseAsked {
        at: ctx.now,
        consume,
        reply,
        status,
        taken: false,
        check_only: false,
    });
    let link = held.declaration.link;
    ctx.tx.delete(PROBLEM, link.as_bytes())?;
    ctx.tx.put(WAITING, link.as_bytes(), &held)
}

/// Decide on the redeemer in the exchange `request`, if it is an enrollment link's.
pub(crate) fn decide(ctx: &mut Ctx<'_>, request: RequestId, approve: bool) -> Result<bool> {
    for (key, mut held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if held.redemption.statement.exchange().map_err(mapped)? != request {
            continue;
        }
        match (held.decision, held.proposal) {
            // A yes can be taken back until the use of the link was asked for.
            (_, _) if !approve && held.use_asked.is_some() => {
                return Err(Outcome::CasConflict.into());
            }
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
    /// The redeemers this endpoint approved and has not enrolled yet, each with the use of the
    /// link taken. Whoever holds the org's identity-authority key `authority` then makes the
    /// principal ([`Endpoint::enroll_redeemer`]), and [`Self::answer_enrollment`] sends it.
    ///
    /// The use goes first: the broker takes it only while the link stands, whoever revoked it, and
    /// nobody can unmake a principal. So a claim is checked whole before that.
    pub async fn approved_enrollments(
        &self,
        authority: &rtk_crypto::SigningKey,
    ) -> Result<Vec<LinkEnrollment>> {
        let approved = self
            .approved(|claim| matches!(claim, Claim::Ticket(_)))
            .await?;
        let mut taken = Vec::new();
        for link in approved {
            let authority = authority.clone();
            let asked = self
                .endpoint
                .run_changed(move |ctx| ask_enrollment(ctx, link, &authority))
                .await;
            let used = match asked {
                Ok(true) => self.take_use(link).await,
                Ok(false) => continue,
                Err(error) => Err(error),
            };
            match used {
                Ok(Some(enrollment)) => taken.push(enrollment),
                Ok(None) => {}
                Err(error) => self.note_problem(link, &error).await?,
            }
        }
        Ok(taken)
    }

    /// An approved redeemer of `link` waits, because of `error`: its creator is shown why.
    pub async fn note_problem(&self, link: LinkId, error: &SdkError) -> Result<()> {
        let outcome = error.outcome();
        note!(
            Warn,
            Step::Enrollment,
            "an approved redeemer of an enrollment link waits; its creator is shown why",
            outcome
        );
        self.endpoint
            .run_changed(move |ctx| match ctx.tx.exists(WAITING, link.as_bytes())? {
                true => ctx.tx.put(PROBLEM, link.as_bytes(), &outcome),
                // It was settled meanwhile.
                false => Ok(()),
            })
            .await
    }

    /// The links with an approved redeemer whose claim is `wanted`, while it can still end well.
    async fn approved(&self, wanted: fn(&Claim) -> bool) -> Result<Vec<LinkId>> {
        self.endpoint
            .run(move |ctx| {
                let held = ctx.tx.scan::<Waiting>(WAITING, &[])?;
                Ok(held
                    .into_iter()
                    .map(|(_, held)| held)
                    .filter(|held| {
                        held.decision == Some(Decision::Admit)
                            && wanted(&held.claim)
                            && (held.use_asked.is_some() || ctx.now < held.until())
                    })
                    .map(|held| held.declaration.link)
                    .collect())
            })
            .await
    }

    /// Take the use of `link` this endpoint asked for. The same request again gets the same
    /// answer. `None` when the broker did not take it: nobody was enrolled, and its redeemer is let
    /// go, for good if the link had ended. Nothing else ends it: a principal may have to be made.
    /// `outcome-unknown` once the answer is missing for long.
    async fn take_use(&self, link: LinkId) -> Result<Option<LinkEnrollment>> {
        let (asked, consume, late) = self
            .endpoint
            .run(move |ctx| {
                let held = waiting(ctx, link)?;
                let late = held.declaration.expiry.saturating_add(SETTLED_FOR) <= ctx.now;
                let asked = held.use_asked.ok_or(Outcome::NotAdmitted)?;
                let consume = Signed::sign(asked.consume.clone(), ctx.inner.keys().signing())?;
                Ok((asked, consume, late))
            })
            .await?;
        let mut used = true;
        if !asked.taken {
            let exchange = consume.statement.redemption.exchange().map_err(mapped)?;
            let ask = async {
                let answer = self
                    .consume_ticket(consume, asked.reply, asked.check_only)
                    .await;
                if answer.is_ok() {
                    rtk_env::failpoint!("link.after_use")?;
                }
                answer
            };
            used = match self.endpoint.ask_ticket(exchange, None, ask).await {
                Ok(()) => true,
                Err(error) => match error.outcome() {
                    Outcome::NotAdmitted => false,
                    Outcome::TargetUnavailable if late => {
                        return Err(Outcome::OutcomeUnknown { reason: None }.into());
                    }
                    _ => return Err(error),
                },
            };
        }
        // Only a consumed ticket may put a principal on probation. A lost acknowledgement
        // repeats the identical signed version before the credential can be issued.
        if used && let Some(status) = asked.status {
            let _: rtk_broker::wire::AuthorityAck = self
                .request(
                    &rtk_broker::wire::PrincipalStatusSubmit { status },
                    std::time::Duration::from_secs(20),
                )
                .await?;
        }
        let (consume, taken) = (asked.consume, asked.taken);
        self.endpoint
            .run_changed(move |ctx| {
                // Another pass may have settled it meanwhile, and somebody else redeemed the link.
                let Some(mut held) = ctx.tx.get::<Waiting>(WAITING, link.as_bytes())? else {
                    return Ok(None);
                };
                let Some(asked) = held.use_asked.as_mut().filter(|a| a.consume == consume) else {
                    return Ok(None);
                };
                if !used {
                    return not_used(ctx, held).map(|()| None);
                }
                asked.taken = true;
                let judged_at = asked.at;
                if let Some(status) = asked.status.clone() {
                    crate::probation::began(ctx, status, true)?;
                }
                ctx.tx.put(WAITING, link.as_bytes(), &held)?;
                if !taken {
                    ctx.tx.delete(PROBLEM, link.as_bytes())?;
                }
                Ok(match held.claim {
                    Claim::Ticket(claim) => Some(LinkEnrollment {
                        link,
                        claim: *claim,
                        judged_at,
                    }),
                    // Its answer went with the use, and the org does the rest.
                    Claim::Handover(_) => {
                        if let Some(handed) = ctx.tx.get::<HandedOver>(ORG_LINK, link.as_bytes())? {
                            ctx.tx.delete(ORG_TICKET, &handed.ticket.id.0)?;
                        }
                        for kind in [ORG_LINK, ORG_BEARER, WAITING] {
                            ctx.tx.delete(kind, link.as_bytes())?;
                        }
                        None
                    }
                })
            })
            .await
    }

    /// Free the tickets of the redeemers this endpoint let go.
    pub(crate) async fn refuse_enrollments(&self) -> Result<()> {
        let refused = self
            .endpoint
            .run(|ctx| {
                let mut refused = Vec::new();
                for (key, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
                    if matches!(held.decision, None | Some(Decision::Admit)) {
                        continue;
                    }
                    let end = link_join::ticket_end(ctx, &held.declaration)?;
                    refused.push((key, end, held));
                }
                Ok(refused)
            })
            .await?;
        for (key, end, held) in refused {
            let (turn, decision) = (held.turn, held.decision);
            let redemption = held.redemption.statement.clone();
            let exchange = redemption.exchange().map_err(mapped)?;
            let bar = decision == Some(Decision::Refuse);
            let (space, level) = (held.declaration.space, held.declaration.level);
            let refuse = self.refuse_ticket(space, level, redemption, turn, bar);
            match self.endpoint.ask_ticket(exchange, Some(end), refuse).await {
                // Once the link ended, there is nothing to free.
                Err(error) if self.endpoint.now() < end => {
                    note!(
                        Warn,
                        Step::Enrollment,
                        "the refusal of a redeemer did not reach the server; sent again next pass",
                        space,
                        until = end,
                        outcome = error.outcome()
                    );
                    continue;
                }
                _ => {}
            }
            self.endpoint
                .run_changed(move |ctx| {
                    // A no said meanwhile goes out as well, and whoever redeemed next stays.
                    let said = ctx.tx.get::<Waiting>(WAITING, &key)?.is_some_and(|now| {
                        (&now.redemption, now.turn, now.decision)
                            == (&held.redemption, turn, decision)
                    });
                    match said {
                        true => ctx.tx.delete(WAITING, &key),
                        false => Ok(()),
                    }
                })
                .await?;
        }
        Ok(())
    }

    /// Hand the org's tickets to the redeemers this endpoint let through.
    pub(crate) async fn hand_over_org_tickets(&self) -> Result<()> {
        for link in self
            .approved(|claim| matches!(claim, Claim::Handover(_)))
            .await?
        {
            let asked = self
                .endpoint
                .run_changed(move |ctx| ask_handover(ctx, link))
                .await;
            let used = match asked {
                Ok(()) => self.take_use(link).await,
                Err(error) => Err(error),
            };
            // One link that is stuck holds up no other.
            if let Err(error) = used {
                self.note_problem(link, &error).await?;
            }
        }
        Ok(())
    }

    /// Send the redeemer of `link` the `approval` made of its claim, once its use of the link was
    /// taken. Sending it again is safe.
    pub async fn answer_enrollment(&self, link: LinkId, approval: LinkApproval) -> Result<()> {
        let answer = self
            .endpoint
            .run(move |ctx| {
                let held = waiting(ctx, link)?;
                let redemption = held.redemption.statement;
                let enrolled = &approval.certificate.statement;
                if held.decision != Some(Decision::Admit)
                    || !held.use_asked.is_some_and(|asked| asked.taken)
                    || enrolled.device != redemption.device
                    || enrolled.device_key != redemption.public_key
                {
                    return Err(Outcome::NotAdmitted.into());
                }
                Ok(TicketReply {
                    space: held.declaration.space,
                    redemption,
                    reply: rtk_codec::to_vec(&Answer::Approval(Box::new(approval)))?,
                })
            })
            .await?;
        self.answer_ticket(answer).await?;
        self.endpoint
            .run_changed(move |ctx| {
                for kind in [ISSUED, PROBLEM, WAITING] {
                    ctx.tx.delete(kind, link.as_bytes())?;
                }
                Ok(())
            })
            .await
    }
}
