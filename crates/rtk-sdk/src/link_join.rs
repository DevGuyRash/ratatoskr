//! Joining by link (PRD §13.5, §13.8; docs/notes/join-links.md): the redeemer opens the ticket box
//! and redeems it with a KeyPackage of its own, and the link's creator approves that device,
//! admits it and spends the ticket with that Add. Between the redemption and the Add runs the exchange a join
//! request runs ([`crate::join_flow`]), so a restart on either side resumes where it stood.
//!
//! What the space's members check is [`crate::join_link`]'s. This module is the two parties.
use crate::ceremony::{AdmissionApproval, Separation, TypedDecision};
use crate::endpoint::{Ctx, with_mls};
use crate::identity_card::IdentityCard;
use crate::join_flow::{self, JoinProgress};
use crate::links::{mapped, private_get, private_put};
use crate::space::{self, Invitation};
use crate::{BrokerClient, Endpoint, Result, SdkError};
use rtk_env::log::{Step, note};
use rtk_links::admission::{AdmissionContext, comparison_code};
use rtk_links::machine::Declaration;
use rtk_links::ticket::{OpenedTicket, Redemption, TicketCredential};
use rtk_links::tickets::{self, TicketAnswer, TicketRefuse, TicketSubmission, TicketTask};
use rtk_links::{LinkVerb, linkbox, urls::OpenUrl, urls::PublicLinkUrl};
use rtk_mls::KeyPackage;
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

/// What this device redeemed, by link.
const REDEEMED: &str = "join-link-redeemed";
/// The bearer credential of a redemption on its way, sealed locally.
const CREDENTIAL: &str = "join-link-credential";
/// Who redeemed a link this device created, by link and exchange.
const WAITING: &str = "join-link-waiting";

/// What a ticket box carries beside its credential: who made it, for a redeemer that never met
/// them, and what it is a ticket to. Whoever finds the URL can read it, so it names no member but
/// the creator (§13.9). A projection's manifest names its audience, and stays with the members,
/// who checked the digest in the declaration against it.
#[derive(Serialize, Deserialize)]
pub(crate) enum TicketContent {
    Join {
        creator: Box<IdentityCard>,
        declaration: Box<Declaration>,
        space_name: String,
    },
    Enroll {
        creator: Box<IdentityCard>,
        declaration: Box<Declaration>,
        ticket: Box<rtk_identity::EnrollmentTicket>,
        /// What opens the ticket. An agent's that the org manages comes later (`link_enroll`).
        token: Option<crate::link_enroll::BoxedToken>,
        /// What the token is sealed to on its way back.
        claim_key: Option<rtk_crypto::X25519Public>,
    },
}
impl TicketContent {
    fn creator(&self) -> &IdentityCard {
        match self {
            Self::Join { creator, .. } | Self::Enroll { creator, .. } => creator,
        }
    }
    fn declaration(&self) -> &Declaration {
        match self {
            Self::Join { declaration, .. } | Self::Enroll { declaration, .. } => declaration,
        }
    }
}

/// Fetch a ticket's box. It is acquired by `POST`, which consumes nothing.
pub(crate) async fn fetch(
    mut open: OpenUrl,
    network: &rtk_net::Network,
) -> Result<(Zeroizing<Vec<u8>>, rtk_links::urls::Fragment)> {
    let boxed = rtk_links::client::fetch_box(network, &mut open, true).await?;
    Ok((boxed, open.fragment))
}

/// Open and authenticate the box of the ticket `link`: its creator is who the card in it proves,
/// and signed the box and the declaration in it.
pub(crate) fn open(
    ctx: &mut Ctx<'_>,
    link: LinkId,
    boxed: &[u8],
    fragment: &rtk_links::urls::Fragment,
    passphrase: Option<&rtk_crypto::Passphrase>,
) -> Result<(Declaration, TicketCredential, TicketContent)> {
    let unverified = linkbox::decrypt(boxed, fragment, passphrase).map_err(mapped)?;
    let (principal, device) = unverified.creator_hint();
    let hint = unverified.ticket_hint().ok_or(Outcome::TargetMismatch)?;
    let hint: TicketContent = rtk_codec::from_slice(hint)?;
    if hint.creator().principal() != principal {
        return Err(Outcome::NotAdmitted.into());
    }
    hint.creator().clone().learn(ctx)?;
    let certificate = crate::links::certificate_of(ctx, principal, device)?;
    let ticket =
        OpenedTicket::from_verified(unverified.verify(&certificate, link).map_err(mapped)?)
            .map_err(mapped)?;
    let content: TicketContent = rtk_codec::from_slice(&ticket.content)?;
    let declaration = content.declaration().clone();
    if declaration
        .enrollment_org
        .is_some_and(|org| org != hint.creator().org())
        || declaration.link != link
        || declaration.creator != principal
        || declaration.device != device
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok((declaration, ticket.credential, content))
}

/// An opened ticket goes back to the home of the creator proved by the
/// signed box. Check again on retry, including after a change of partner list.
fn destination(
    ctx: &Ctx<'_>,
    origin: &str,
    creator: PrincipalId,
) -> Result<Option<(OrgId, rtk_proto::BrokerId)>> {
    let home = crate::partner::log_of_principal(ctx.tx, &ctx.inner.trust, creator)?.partner();
    let Some(org) = home else {
        // A partner can advertise the local origin. It cannot sign a
        // local creator's card or select where a local redemption goes.
        return Ok(None);
    };
    let broker = crate::partner::broker_at(ctx.tx, origin)?
        .filter(|broker| broker.anchor.org == org)
        .ok_or(Outcome::TargetMismatch)?;
    Ok(Some((org, rtk_proto::BrokerId::from_key(&broker.broker))))
}

/// A ticket box this device opened and authenticated, before anything is redeemed.
pub struct OpenedJoinTicket {
    origin: String,
    partner: Option<(OrgId, rtk_proto::BrokerId)>,
    credential: TicketCredential,
    /// What the creator declared to the space.
    pub declaration: Declaration,
    pub space_name: String,
}

impl OpenedJoinTicket {
    /// Whether the signed creator belongs to an installed partner.
    pub fn is_partner(&self) -> bool {
        self.partner.is_some()
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Redeemed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    partner: Option<(OrgId, rtk_proto::BrokerId)>,
    declaration: Declaration,
    origin: String,
    redemption: Signed<Redemption>,
    #[serde(with = "serde_bytes")]
    key_package: Vec<u8>,
    space_name: String,
}

/// A device that redeemed a link of this endpoint's.
#[derive(Clone, Serialize, Deserialize)]
struct Waiting {
    declaration: Declaration,
    redemption: Signed<Redemption>,
    /// When the broker's reservation ends.
    until: Timestamp,
    /// The ceremony its approval takes, where the link or the space's label asks for one.
    proposal: Option<ProposalId>,
    approval: Option<AdmissionApproval>,
    decision: Option<Decision>,
    /// A withdrawal sequenced before this time still counts during catch-up, and when a member
    /// hands over one that was missing.
    invited_until: Option<Timestamp>,
}
pub(crate) fn pending_count(ctx: &Ctx<'_>, only: Option<SpaceId>) -> Result<usize> {
    let mut count = 0;
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        let d = &held.declaration;
        if held.decision.is_none()
            && held.until > ctx.now
            && crate::join::visible_redemption(ctx, d, only)?
        {
            count += 1;
        }
    }
    Ok(count)
}

impl Waiting {
    /// A late collection must not reopen a refused device's earlier redemption.
    /// A lapse matters until the space has caught up with the end of the invitation, and as long as
    /// a withdrawal may be missing.
    fn needed_after_exchange(&self, ctx: &Ctx<'_>) -> Result<bool> {
        if ctx.now >= ticket_end(ctx, &self.declaration)? {
            return Ok(false);
        }
        if self.decision == Some(Decision::Refuse) {
            return Ok(true);
        }
        let Some(until) = self.invited_until else {
            return Ok(false);
        };
        let space = rtk_links::ticket::target_space(&self.declaration);
        Ok(crate::missed::lacks_a_withdrawal(ctx.tx, space)?
            || crate::receive::applied_until(ctx.tx, space)?.is_none_or(|at| at < until))
    }
}
/// When an exchange of the link `declaration` made is over: at the time the broker said, and with the
/// link at the latest.
pub(crate) fn ends(declaration: &Declaration, until: Option<Timestamp>) -> Timestamp {
    until.map_or(declaration.expiry, |until| until.min(declaration.expiry))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Decision {
    Admit,
    /// The Add was accepted. Only a removal can undo it now.
    Admitted,
    Refuse,
    /// Nobody answered in time, or the guest did not want to come. The device may ask again.
    Lapsed,
}

/// What an Add through a link rests on: the redemption, the creator's confirmation, and when the
/// first of the link and that confirmation runs out.
pub(crate) struct Redeemer {
    pub redemption: Signed<Redemption>,
    pub approval: Option<AdmissionApproval>,
    pub until: Timestamp,
}

/// Where a join by link stands, for either party. Both see the same code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRedemption {
    pub link: LinkId,
    pub space: SpaceId,
    /// The exchange the join continues in, as a join request's.
    pub request: RequestId,
    pub principal: PrincipalId,
    pub device: DeviceId,
    /// What the two sides compare over a channel the host does not control.
    pub code: String,
    /// The creator's pending decision, if it still has to take one.
    pub proposal: Option<ProposalId>,
    /// Who is on the other side, by the credential this device verified: for the creator who
    /// redeemed, and for the redeemer who made the link. Nobody yet, for a new principal.
    pub party: Option<LinkParty>,
    /// At a redeemer: what the creator calls the space it becomes a guest of.
    pub space_name: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkParty {
    pub principal: PrincipalId,
    /// Its handle, if the key-transparency log confirms it.
    pub handle: Option<String>,
    /// Who that is, for the person who decides.
    pub who: crate::Who,
    pub org: OrgId,
    pub kind: rtk_proto::PrincipalKind,
}
fn party(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Option<LinkParty>> {
    let who = crate::Who::of(ctx, principal)?;
    Ok(who.credential.map(|(kind, org)| LinkParty {
        principal,
        handle: match &who.name {
            crate::Name::Logged(name, _) => Some(name.clone()),
            _ => None,
        },
        org,
        kind,
        who,
    }))
}
pub(crate) fn redemption_view(
    ctx: &Ctx<'_>,
    declaration: &Declaration,
    redemption: &Redemption,
    proposal: Option<ProposalId>,
    space_name: Option<String>,
) -> Result<LinkRedemption> {
    let other = if redemption.device == ctx.inner.device {
        declaration.creator
    } else {
        redemption.principal
    };
    Ok(LinkRedemption {
        link: redemption.link,
        space: rtk_links::ticket::target_space(declaration),
        request: redemption.exchange().map_err(mapped)?,
        principal: redemption.principal,
        device: redemption.device,
        code: comparison_code(&redemption.context(declaration)).map_err(mapped)?,
        proposal,
        party: party(ctx, other)?,
        space_name,
    })
}

/// What the ticket box of a join link says.
pub(crate) fn ticket_content(ctx: &Ctx<'_>, declaration: &Declaration) -> Result<Vec<u8>> {
    let record = space::load(ctx.tx, declaration.space)?;
    Ok(rtk_codec::to_vec(&TicketContent::Join {
        creator: Box::new(IdentityCard::own(ctx)?),
        declaration: Box::new(declaration.clone()),
        space_name: record.policy.name,
    })?)
}

fn load_redeemed(ctx: &Ctx<'_>, link: LinkId) -> Result<Redeemed> {
    ctx.tx
        .get(REDEEMED, link.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))
}
fn waiting_key(link: LinkId, request: RequestId) -> Vec<u8> {
    [link.as_bytes().as_slice(), request.as_bytes()].concat()
}
fn load_waiting(ctx: &Ctx<'_>, link: LinkId, request: RequestId) -> Result<Waiting> {
    ctx.tx
        .get(WAITING, &waiting_key(link, request))?
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// The creator's record of how `device` redeemed `link`, for the admission data of its Add. None
/// is made once the link ended or the creator withdrew its yes: the members void such an Add, and
/// the broker orders this device's commits only against what others did.
pub(crate) fn redeemed(ctx: &Ctx<'_>, link: LinkId, device: DeviceId) -> Result<Redeemer> {
    let waiting = ctx
        .tx
        .scan::<Waiting>(WAITING, link.as_bytes())?
        .into_iter()
        .map(|(_, waiting)| waiting)
        .find(|waiting| {
            // An earlier redemption of the device is there until its exchange is over.
            waiting.redemption.statement.device == device
                && waiting.decision == Some(Decision::Admit)
        })
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    if crate::links::has_ended(ctx, link)? {
        return Err(Outcome::NotAdmitted.into());
    }
    let confirmed = waiting.approval.as_ref().map(|held| held.proposal.expiry);
    Ok(Redeemer {
        until: confirmed
            .into_iter()
            .chain([waiting.declaration.expiry])
            .min()
            .unwrap_or(waiting.declaration.expiry),
        redemption: waiting.redemption,
        approval: waiting.approval,
    })
}

/// What this device's join-consent names, when it answers `link` (§4.3, §13.8).
pub(crate) fn consent_digest(ctx: &Ctx<'_>, link: LinkId) -> Result<[u8; 32]> {
    let held = load_redeemed(ctx, link)?;
    rtk_links::ticket::consent_digest(&held.declaration, &held.redemption.statement).map_err(mapped)
}

/// The KeyPackage this device redeemed `link` with.
pub(crate) fn key_package(ctx: &Ctx<'_>, link: LinkId) -> Result<Vec<u8>> {
    Ok(load_redeemed(ctx, link)?.key_package)
}

/// An invitation that says it answers a redemption: this device redeemed that link, and the
/// invitation comes from its creator, into its space.
pub(crate) fn check_invitation(ctx: &Ctx<'_>, link: LinkId, invitation: &Invitation) -> Result<()> {
    let declaration = load_redeemed(ctx, link)?.declaration;
    if declaration.creator != invitation.inviter
        || declaration.device != invitation.inviter_device
        || rtk_links::ticket::target_space(&declaration) != invitation.space
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

/// The invitation this device's flow for `link` waits for is one into that link's guest role.
pub(crate) fn expects(invitation: &Invitation, link: Option<LinkId>) -> Result<()> {
    if invitation.link != link {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(())
}

impl Endpoint {
    /// Fetch and open the ticket box behind a join link's URL, without redeeming it. The creator
    /// is authenticated by the facts in the box, against the org roots this endpoint pinned.
    pub async fn open_join_ticket(
        &self,
        url: &str,
        passphrase: Option<Zeroizing<Vec<u8>>>,
        network: &rtk_net::Network,
    ) -> Result<OpenedJoinTicket> {
        let open = OpenUrl::parse(url).map_err(mapped)?;
        let public = PublicLinkUrl::parse(open.destination().url()).map_err(mapped)?;
        let origin = public.origin().as_str().to_owned();
        let link = public.id();
        let passphrase = crate::links::passphrase(passphrase)?;
        let (boxed, fragment) = fetch(open, network).await?;
        self.run_changed(move |ctx| {
            let (declaration, credential, content) =
                self::open(ctx, link, &boxed, &fragment, passphrase.as_ref())?;
            let TicketContent::Join { space_name, .. } = content else {
                return Err(Outcome::TargetMismatch.into());
            };
            if declaration.verb != LinkVerb::JoinGuest {
                return Err(Outcome::NotAdmitted.into());
            }
            Ok(OpenedJoinTicket {
                partner: destination(ctx, &origin, declaration.creator)?,
                origin,
                credential,
                declaration,
                space_name,
            })
        })
        .await
    }

    /// Redeem an opened ticket: sign the redemption with a fresh KeyPackage and store it with the
    /// exchange that carries it, which the join driver submits. Redeeming a link again resumes
    /// the redemption this device already made of it, and tries it at once.
    pub async fn redeem_join_ticket(
        &self,
        ticket: OpenedJoinTicket,
    ) -> Result<(JoinProgress, LinkRedemption)> {
        self.run_changed(move |ctx| {
            let declaration = ticket.declaration;
            let link = declaration.link;
            let target = rtk_links::ticket::target_space(&declaration);
            let inside = space::find(ctx.tx, target)?
                .is_some_and(|held| !matches!(held.state, crate::SpaceState::Removed));
            let held = ctx.tx.get::<Redeemed>(REDEEMED, link.as_bytes())?;
            if let Some(held) = &held {
                let redemption = &held.redemption.statement;
                let name = Some(held.space_name.clone());
                let view = redemption_view(ctx, &held.declaration, redemption, None, name)?;
                let progress = join_flow::progress(ctx, view.request)?.ok_or(Outcome::NotFound)?;
                // A link somebody else held may be free again, and an approval nobody gave can be
                // asked for again. Whether this device may is the broker's to say, and whether
                // somebody who left may come back the creator's.
                if progress.status == crate::JoinStatus::Pending
                    || inside && progress.status == crate::JoinStatus::Admitted
                {
                    crate::link_refusal::forget(ctx, view.request)?;
                    return Ok((progress, view));
                }
            }
            if inside {
                // A member does not become a guest.
                return Err(Outcome::CasConflict.into());
            }
            if ctx.now >= declaration.expiry {
                return Err(Outcome::NotAdmitted.into());
            }
            let credential = ticket.credential.expose_for_redemption();
            let certificate = ctx.identity()?.certificate.statement;
            let (package, reference) = with_mls(ctx, |provider, validation| {
                let package = KeyPackage::generate(
                    provider,
                    ctx.inner.keys().mls(),
                    &certificate,
                    rtk_mls::KEY_PACKAGE_LIFETIME,
                    validation,
                )?;
                Ok((package.encode()?, package.reference()))
            })?;
            // Later than the one before, also where this device's clock was set back since.
            let made_at = held.map_or(ctx.now, |held| {
                let earlier = held.redemption.statement.made_at;
                ctx.now
                    .max(earlier.saturating_add(DurationMs::from_millis(1)))
            });
            let redemption = Redemption::sign(
                link,
                certificate.principal,
                certificate.device,
                Some(reference),
                made_at,
                ctx.inner.keys().signing(),
                ctx.rng,
            )
            .map_err(mapped)?;
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Admission,
                "bound a fresh guest key to the membership offer",
                space = target
            );
            let name = Some(ticket.space_name.clone());
            let view = redemption_view(ctx, &declaration, &redemption.statement, None, name)?;
            // The broker counts the exchange's day, and says when it ends once it took this up.
            let expires = declaration.expiry;
            crate::join_packages::answered_by(ctx, reference, expires)?;
            let progress = join_flow::redeem(ctx, link, target, view.request, expires)?;
            private_put(ctx, CREDENTIAL, link, credential.as_bytes())?;
            ctx.tx.put(
                REDEEMED,
                link.as_bytes(),
                &Redeemed {
                    declaration,
                    origin: ticket.origin,
                    partner: ticket.partner,
                    redemption,
                    key_package: package,
                    space_name: ticket.space_name,
                },
            )?;
            Ok((progress, view))
        })
        .await
    }

    /// Who redeemed `link` and waits for its creator: each device, and the code to compare.
    pub async fn link_redeemers(&self, link: LinkId) -> Result<Vec<LinkRedemption>> {
        self.run(move |ctx| {
            ctx.tx
                .scan::<Waiting>(WAITING, link.as_bytes())?
                .into_iter()
                .filter(|(_, waiting)| waiting.decision.is_none())
                .map(|(_, waiting)| {
                    let redemption = &waiting.redemption.statement;
                    let declaration = &waiting.declaration;
                    redemption_view(ctx, declaration, redemption, waiting.proposal, None)
                })
                .collect()
        })
        .await
    }

    /// The creator of a link, or the approver of a join request, compared codes and confirmed it
    /// on a separated channel: admit that device.
    /// A confirmation that says no refuses it.
    pub async fn confirm_redemption(
        &self,
        proposal: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let pending = crate::ceremony::pending(ctx.tx, proposal)?.ok_or(Outcome::NotFound)?;
            let (link, verb) = match crate::ceremony::decision(&pending)? {
                TypedDecision::Admission(AdmissionContext::Ticket { link, verb, .. }) => {
                    (link, verb)
                }
                TypedDecision::Admission(AdmissionContext::Request { space, request, .. }) => {
                    return join_flow::confirm(ctx, space, request, pending, confirmation);
                }
                _ => return Err(Outcome::PolicyDenied.into()),
            };
            if verb == LinkVerb::Enroll {
                return crate::link_enroll::confirm(ctx, link, pending, confirmation).map(drop);
            }
            let mut waiting = ctx
                .tx
                .scan::<Waiting>(WAITING, link.as_bytes())?
                .into_iter()
                .map(|(_, waiting)| waiting)
                .find(|waiting| waiting.decision.is_none() && waiting.proposal == Some(proposal))
                .ok_or(Outcome::NotFound)?;
            if !confirmed(ctx, &pending, &confirmation)? {
                return decide(ctx, waiting, Decision::Refuse).map(drop);
            }
            waiting.approval = Some(AdmissionApproval {
                proposal: pending,
                confirmation,
            });
            decide(ctx, waiting, Decision::Admit).map(drop)
        })
        .await
    }

    /// Decide on the device that redeemed the link of exchange `request`, without a ceremony:
    /// refuse it, or admit it where none is asked for. A yes can be taken back until the Add is
    /// made. A no is about the device, so it ends what else that redeemed the link for. `false` when
    /// `request` is no redemption.
    pub async fn decide_redemption(&self, request: RequestId, approve: bool) -> Result<bool> {
        self.run_changed(move |ctx| {
            for (_, waiting) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
                if waiting.redemption.statement.exchange().map_err(mapped)? != request {
                    continue;
                }
                if waiting.decision == Some(Decision::Lapsed) && !join_flow::running(ctx, request)?
                {
                    return Ok(false);
                }
                match (waiting.decision, waiting.proposal) {
                    _ if !approve => {
                        let link = waiting.declaration.link;
                        let device = waiting.redemption.statement.device;
                        for (_, held) in ctx.tx.scan::<Waiting>(WAITING, link.as_bytes())? {
                            if held.redemption.statement.device == device {
                                refuse(ctx, held)?;
                            }
                        }
                    }
                    (Some(Decision::Admit | Decision::Admitted), _) => {}
                    (Some(_), _) => return Err(Outcome::CasConflict.into()),
                    (None, Some(proposal)) => {
                        return Err(SdkError::CeremonyRequired(proposal));
                    }
                    (None, None) => drop(decide(ctx, waiting, Decision::Admit)?),
                }
                return Ok(true);
            }
            crate::link_enroll::decide(ctx, request, approve)
        })
        .await
    }
}

/// The creator's person says no to `waiting`, whatever was decided about it before. `cas-conflict`
/// once this device made its Add.
fn refuse(ctx: &mut Ctx<'_>, mut waiting: Waiting) -> Result<()> {
    let link = waiting.declaration.link;
    let request = waiting.redemption.statement.exchange().map_err(mapped)?;
    match waiting.decision {
        None => return decide(ctx, waiting, Decision::Refuse).map(drop),
        Some(Decision::Refuse) => return Ok(()),
        Some(Decision::Admitted) => return Err(Outcome::CasConflict.into()),
        // Even a device that the broker let go already is barred now.
        Some(Decision::Admit | Decision::Lapsed) => {}
    }
    waiting.decision = Some(Decision::Refuse);
    ctx.tx.put(WAITING, &waiting_key(link, request), &waiting)?;
    join_flow::withdraw(ctx, link, request)
}

/// Whether this device's human said on a separated channel that the codes `pending` shows are the
/// same. `false` is a clear no.
pub(crate) fn confirmed(
    ctx: &Ctx<'_>,
    pending: &rtk_proto::Proposal,
    confirmation: &Signed<CeremonyConfirmation>,
) -> Result<bool> {
    match crate::ceremony::complete_own(ctx, pending, confirmation, Separation::Required) {
        Ok(_) => Ok(true),
        Err(SdkError::Outcome(Outcome::DeclinedByRecipientPolicy)) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Start the exchange that admits or refuses `waiting`'s device.
fn decide(ctx: &mut Ctx<'_>, mut waiting: Waiting, decision: Decision) -> Result<JoinProgress> {
    let declaration = &waiting.declaration;
    let redemption = &waiting.redemption.statement;
    waiting.decision = Some(decision);
    if let Some(proposal) = waiting.proposal {
        ctx.tx
            .delete(crate::store::kind::PROPOSAL, proposal.as_bytes())?;
    }
    let request = redemption.exchange().map_err(mapped)?;
    let target = rtk_links::ticket::target_space(declaration);
    let expires = waiting.until;
    let progress = if decision == Decision::Admit {
        let of = crate::permission::Exchange {
            request,
            device: redemption.device,
            key_package: None,
            link: Some(declaration.link),
            until: expires,
        };
        let invitation = space::invite_guest(ctx, target, redemption.principal, of)?;
        waiting.invited_until = Some(expires.min(invitation.statement.expires));
        join_flow::invite(
            ctx,
            target,
            request,
            expires,
            redemption.principal,
            invitation,
        )?
    } else {
        join_flow::refuse(ctx, target, request, expires, redemption)?
    };
    ctx.tx
        .put(WAITING, &waiting_key(declaration.link, request), &waiting)?;
    Ok(progress)
}

/// A local no still counts while a lapsed invitation's exchange is being closed.
/// An undecided request and a completed admission are not invitations.
pub(crate) fn withdraw_invitations(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
) -> Result<bool> {
    let mut found = false;
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if held.redemption.statement.principal == person
            && rtk_links::ticket::target_space(&held.declaration) == space
            && held.invited_until.is_some()
            && matches!(held.decision, Some(Decision::Admit | Decision::Lapsed))
            && join_flow::running(ctx, held.redemption.statement.exchange().map_err(mapped)?)?
        {
            refuse(ctx, held)?;
            found = true;
        }
    }
    Ok(found)
}

/// Expiry or a new invitation may already have cleared the permission. Judge a
/// withdrawal or removal at its sequenced time, including after a restart.
pub(crate) fn withdraw_earlier(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    person: PrincipalId,
    at: Timestamp,
) -> Result<()> {
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if held.redemption.statement.principal != person
            || rtk_links::ticket::target_space(&held.declaration) != space
            || held.invited_until.is_none_or(|until| at >= until)
        {
            continue;
        }
        match held.decision {
            Some(Decision::Lapsed) => refuse(ctx, held)?,
            Some(Decision::Admit) => {
                let request = held.redemption.statement.exchange().map_err(mapped)?;
                end_yes(ctx, held.declaration.link, request, true)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// A readmission cannot restore the unrecorded withdrawal of an earlier
/// invitation (§13.8). Bar the same redemption even if the old exchange
/// lapsed while we were away. Fresh invitations use a new link.
pub(crate) fn missed_withdrawal(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    for (_, held) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if rtk_links::ticket::target_space(&held.declaration) == space
            && held.invited_until.is_some()
            && matches!(held.decision, Some(Decision::Admit | Decision::Lapsed))
        {
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Control,
                "ending earlier link invitation after possible withdrawal",
                space
            );
            refuse(ctx, held)?;
        }
    }
    Ok(())
}

/// Whether the ceremony `proposal` can still be answered.
pub(crate) fn answerable(ctx: &Ctx<'_>, proposal: ProposalId) -> Result<bool> {
    Ok(crate::ceremony::pending(ctx.tx, proposal)?.is_some_and(|held| ctx.now < held.expiry))
}

/// This device's join link `link` ended: whoever still waited for a decision is refused, and what
/// its human was asked about them goes (§13.8). An admission that is under way ends by its own check
/// ([`redeemed`]).
pub(crate) fn ended(ctx: &mut Ctx<'_>, link: LinkId) -> Result<()> {
    for (_, waiting) in ctx.tx.scan::<Waiting>(WAITING, link.as_bytes())? {
        if waiting.decision.is_none() {
            decide(ctx, waiting, Decision::Refuse)?;
        }
    }
    Ok(())
}

/// Let go the redeemers whose ceremony lapsed and discard decisions no longer needed.
fn lapse_unanswered(ctx: &mut Ctx<'_>) -> Result<()> {
    for (key, waiting) in ctx.tx.scan::<Waiting>(WAITING, &[])? {
        if let Some(proposal) = waiting.proposal
            && waiting.decision.is_none()
            && !answerable(ctx, proposal)?
        {
            decide(ctx, waiting, Decision::Lapsed)?;
        } else if matches!(waiting.decision, Some(Decision::Lapsed | Decision::Refuse))
            && !waiting.needed_after_exchange(ctx)?
            && !join_flow::running(
                ctx,
                waiting.redemption.statement.exchange().map_err(mapped)?,
            )?
        {
            ctx.tx.delete(WAITING, &key)?;
        }
    }
    crate::link_enroll::lapse_unanswered(ctx)
}

/// Whether the card in `claim` proves the device that signed `redemption`.
fn proven(ctx: &Ctx<'_>, redemption: &Redemption, claim: &[u8]) -> Result<bool> {
    let presented = rtk_codec::from_slice::<IdentityCard>(claim)
        .map_err(SdkError::from)
        .and_then(|card| {
            if card.principal() != redemption.principal {
                return Err(Outcome::NotAdmitted.into());
            }
            card.begun(ctx.now)?;
            card.learn(ctx)?;
            crate::links::certificate_of(ctx, redemption.principal, redemption.device)
        });
    match crate::receive::verdict(presented)? {
        Ok(certificate) => Ok(certificate.device_key == redemption.public_key),
        Err(Outcome::PolicyInputStale) => Err(Outcome::PolicyInputStale.into()),
        Err(_) => Ok(false),
    }
}

/// The broker orders one device's redemptions by creation time and exchange. An enrollment
/// may also reserve the same redemption again, with a higher turn.
pub(crate) fn reservation_order(
    redemption: &Redemption,
    turn: u64,
) -> Result<(Timestamp, RequestId, u64)> {
    Ok((
        redemption.made_at,
        redemption.exchange().map_err(mapped)?,
        turn,
    ))
}

/// Take up one reservation of a link this device created. A device that proves who it is and may not
/// come in is refused and told so. `false` refuses one that proves nothing at the broker alone:
/// whoever found the URL can make up any number of those, so nothing is kept about them.
fn receive(ctx: &mut Ctx<'_>, declaration: Declaration, task: TicketTask) -> Result<bool> {
    let redemption = Redemption::verify(&task.redemption)
        .map_err(mapped)?
        .clone();
    let link = declaration.link;
    let order = reservation_order(&redemption, task.turn)?;
    let exchange = order.1;
    let key = waiting_key(link, exchange);
    // An exchange that is over stays so, whatever the broker still lists.
    if ctx.tx.exists(WAITING, &key)? || join_flow::known(ctx, exchange)? {
        return Ok(true);
    }
    if redemption.link != link || !proven(ctx, &redemption, &task.claim)? {
        return Ok(false);
    }
    let target = rtk_links::ticket::target_space(&declaration);
    let record = space::load(ctx.tx, target)?;
    // A link admits a principal once: whoever was removed does not come back by itself through one
    // that admits several, from this device or another of theirs (§13.8).
    let mut admitted = false;
    let mut pending = false;
    // Nor does a device the creator said no to, which the broker may not have heard yet.
    let mut barred = false;
    let waiting = ctx.tx.scan::<Waiting>(WAITING, link.as_bytes())?;
    // A delayed poll may be the first time this endpoint sees an older redemption.
    for (_, held) in &waiting {
        let other = &held.redemption.statement;
        if other.public_key == redemption.public_key && reservation_order(other, 0)? > order {
            return Ok(true);
        }
    }
    for (_, earlier) in waiting {
        let redeemed = &earlier.redemption.statement;
        if redeemed.principal != redemption.principal {
            continue;
        }
        let exchange = redeemed.exchange().map_err(mapped)?;
        // A device redeems a link anew once its earlier exchange is over for it.
        let anew = redeemed.device == redemption.device;
        match earlier.decision {
            None if anew => drop(decide(ctx, earlier, Decision::Lapsed)?),
            Some(Decision::Refuse) if anew => barred = true,
            Some(Decision::Admitted) => admitted = true,
            // Only a live exchange on another device takes precedence. After its
            // deadline, release it or wait for its Add just as for the same device.
            Some(Decision::Admit) if !anew && ctx.now < earlier.until => pending = true,
            // The outbox still owns the Add. Leave this reservation at the broker
            // for the next poll, with its original deadline.
            Some(Decision::Admit) if !join_flow::let_go(ctx, exchange)? => return Ok(true),
            _ => {}
        }
    }
    let mut waiting = Waiting {
        declaration: declaration.clone(),
        redemption: task.redemption,
        until: ends(&declaration, Some(task.until)),
        proposal: None,
        approval: None,
        decision: None,
        invited_until: None,
    };
    if admitted
        || barred
        || record.policy.rights.contains_key(&redemption.principal)
        || record.policy.join_links.is_closed(link)
        || !record.policy.stands(&declaration, ctx.now)
    {
        decide(ctx, waiting, Decision::Refuse)?;
        return Ok(true);
    }
    if pending {
        // Another device has the first invitation. Free this place without barring
        // the device in case that invitation never leads to an admission.
        decide(ctx, waiting, Decision::Lapsed)?;
        return Ok(true);
    }
    if !declaration.approve_on_redeem
        && crate::facts::load(ctx.tx, redemption.principal)?
            .is_some_and(|facts| !facts.credential.statement.reissued)
        && space::protection(ctx, &record)? != ConfidentialityLabel::HostConfidential
    {
        decide(ctx, waiting, Decision::Admit)?;
        return Ok(true);
    }
    let decision = TypedDecision::Admission(redemption.context(&declaration));
    let expires = waiting.until;
    let proposal = crate::ceremony::proposal(ctx.principal()?, &decision, ctx.now, expires)?;
    crate::ceremony::keep(ctx.tx, &proposal)?;
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Admission,
        "holding guest redemption for code comparison without waking",
        space = waiting.declaration.space
    );
    waiting.proposal = Some(proposal.id);
    ctx.tx.put(WAITING, &key, &waiting)?;
    Ok(true)
}

impl BrokerClient {
    /// Collect the redemptions of this device's join links and start on each: a ceremony where
    /// one is asked for, the admission where none is.
    pub(crate) async fn collect_redemptions(&self) -> Result<()> {
        let links = self.live_links().await?;
        let tickets: Vec<_> = links
            .into_iter()
            .filter(|link| matches!(link.verb, LinkVerb::JoinGuest | LinkVerb::Enroll))
            .collect();
        let spaces: BTreeSet<_> = tickets.iter().map(|link| link.space).collect();
        // Whom their creator's human never answered is refused, so that the use is free again.
        self.endpoint.run_changed(lapse_unanswered).await?;
        for space in spaces {
            // One space that does not answer keeps no other one's redeemers waiting.
            // Only retire proposals that already existed before this complete poll.
            // A concurrent collection can have picked up a later reservation.
            let before = self
                .endpoint
                .run(move |ctx| {
                    Ok(ctx
                        .tx
                        .scan::<Waiting>(WAITING, &[])?
                        .into_iter()
                        .filter(|(_, held)| {
                            held.declaration.space == space && held.decision.is_none()
                        })
                        .map(|(key, _)| key)
                        .collect::<BTreeSet<_>>())
                })
                .await?;
            let tasks = match self.poll_tickets(space).await {
                Ok(tasks) => tasks,
                Err(error) => {
                    note!(
                        Warn,
                        Step::Admission,
                        "join link redemptions of a space not read; asked again next pass",
                        space,
                        outcome = error.outcome()
                    );
                    continue;
                }
            };
            rtk_env::failpoint!("link.after_collection")?;
            let mut gone = before;
            for task in &tasks {
                let r = &task.redemption.statement;
                gone.remove(&waiting_key(r.link, r.exchange().map_err(mapped)?));
            }
            if !gone.is_empty() {
                self.endpoint
                    .run_changed(move |ctx| {
                        for key in gone {
                            if let Some(held) = ctx.tx.get::<Waiting>(WAITING, &key)?
                                && held.decision.is_none()
                            {
                                decide(ctx, held, Decision::Lapsed)?;
                                rtk_env::log::note!(
                                    Info,
                                    rtk_env::log::Step::Admission,
                                    "retired a comparison for a released reservation",
                                    space
                                );
                            }
                        }
                        Ok(())
                    })
                    .await?;
            }
            for task in tasks {
                let redemption = task.redemption.statement.clone();
                let Some(declaration) = tickets
                    .iter()
                    .find(|link| link.link == redemption.link)
                    .cloned()
                else {
                    continue;
                };
                let (level, turn) = (declaration.level, task.turn);
                let taken = self
                    .endpoint
                    .run_changed(move |ctx| match declaration.verb {
                        LinkVerb::Enroll => crate::link_enroll::receive(ctx, declaration, task),
                        _ => receive(ctx, declaration, task),
                    })
                    .await;
                let settled = match taken {
                    Ok(true) => Ok(()),
                    Ok(false) => {
                        self.refuse_ticket(space, level, redemption, turn, true)
                            .await
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = settled {
                    note!(
                        Warn,
                        Step::Admission,
                        "a redemption was not taken in or refused; tried again next pass",
                        space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        self.refuse_enrollments().await?;
        self.hand_over_org_tickets().await
    }

    /// Every redeemer in `space` that waits for this device.
    pub(crate) async fn poll_tickets(&self, space: SpaceId) -> Result<Vec<TicketTask>> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            let frame = self
                .domain_request(
                    // Every level's handler serves the same ops; L1 carries them.
                    crate::links::capability(LinkLevel::L1)?,
                    tickets::POLL.into(),
                    tickets::TicketPoll { space, after },
                )
                .await?;
            let page: Vec<TicketTask> = rtk_codec::from_slice(&frame.body)?;
            let Some(last) = page.last() else {
                return Ok(all);
            };
            let last = last.redemption.statement.exchange().map_err(mapped)?;
            // Pages move forward, whatever the broker sends.
            if after.is_some_and(|after| last <= after) {
                return Err(Outcome::Malformed.into());
            }
            after = Some(last);
            all.extend(page);
        }
    }

    pub(crate) async fn answer_ticket(&self, answer: tickets::TicketReply) -> Result<()> {
        self.domain_request(
            crate::links::capability(LinkLevel::L1)?,
            tickets::ANSWER.into(),
            answer,
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn consume_ticket(
        &self,
        consume: Signed<rtk_links::wire::ConsumeTicket>,
        reply: Option<Vec<u8>>,
        check_only: bool,
    ) -> Result<()> {
        self.domain_request(
            // As for a poll, whichever level the link has.
            crate::links::capability(LinkLevel::L1)?,
            tickets::CONSUME.into(),
            tickets::TicketConsume {
                consume,
                reply,
                check_only,
            },
        )
        .await?;
        Ok(())
    }

    /// Let the redeemer go, and with `bar` keep its device out from now on. If the broker
    /// cannot hold another refusal, ask it to revoke the link.
    pub(crate) async fn refuse_ticket(
        &self,
        space: SpaceId,
        level: LinkLevel,
        redemption: Redemption,
        turn: u64,
        bar: bool,
    ) -> Result<()> {
        let link = redemption.link;
        let refuse = TicketRefuse {
            space,
            redemption,
            turn,
            bar,
        };
        let capability = crate::links::capability(level)?;
        let answer = self
            .domain_request(capability, tickets::REFUSE.into(), refuse)
            .await?;
        if !rtk_codec::from_slice::<bool>(&answer.body)? {
            rtk_env::failpoint!("link.before_auto_revoke")?;
            self.end_leaked(space, link).await?;
        }
        rtk_env::failpoint!("link.after_refusal")?;
        Ok(())
    }

    /// Redeem `link` at the broker with the redemption stored for it. The same bytes again get
    /// the same answer, so a lost one is asked for again.
    pub(crate) async fn submit_redemption(&self, link: LinkId) -> Result<TicketAnswer> {
        let (level, route) = self
            .endpoint
            .run(move |ctx| {
                let held = load_redeemed(ctx, link)?;
                let issuer = crate::partner::log_of_principal(
                    ctx.tx,
                    &ctx.inner.trust,
                    held.declaration.creator,
                )?
                .partner();
                if issuer != held.partner.map(|p| p.0) {
                    return Err(Outcome::TargetMismatch.into());
                }
                let route = if let Some(issuer) = issuer {
                    let partner =
                        crate::partner::find(ctx.tx, issuer)?.ok_or(Outcome::PolicyInputStale)?;
                    let broker = rtk_proto::BrokerId::from_key(&partner.broker.broker);
                    let route = tickets::TicketRoute {
                        issuer,
                        broker,
                        nonce: ctx.random(),
                    };
                    Some((route, partner.broker.broker))
                } else {
                    None
                };
                Ok((held.declaration.level, route))
            })
            .await?;
        let cap = crate::links::capability(level)?;
        let key = if let Some((route, issuer)) = route {
            let ask = tickets::TicketRelay {
                route,
                sealed: None,
            };
            let answer = self
                .domain_request(cap.clone(), tickets::RELAY.into(), ask)
                .await?;
            let signed: Signed<tickets::TicketKey> = rtk_codec::from_slice(&answer.body)?;
            Some((route, issuer, signed))
        } else {
            None
        };
        let request = self
            .endpoint
            .run(move |ctx| {
                let held = load_redeemed(ctx, link)?;
                let issuer = crate::partner::log_of_principal(
                    ctx.tx,
                    &ctx.inner.trust,
                    held.declaration.creator,
                )?
                .partner();
                if issuer != key.as_ref().map(|(route, _, _)| route.issuer)
                    || issuer != held.partner.map(|p| p.0)
                {
                    return Err(Outcome::TargetMismatch.into());
                }
                let credential = private_get(ctx, CREDENTIAL, link)?.ok_or(Outcome::NotAdmitted)?;
                let credential = std::str::from_utf8(&credential)
                    .map_err(|_| crate::store::corrupt("ticket credential"))?;
                let credential = TicketCredential::parse(credential).map_err(mapped)?;
                let claim = rtk_codec::to_vec(&IdentityCard::own_proven(ctx)?)?;
                let submission =
                    TicketSubmission::new(&credential, held.redemption, claim, ctx.rng)
                        .map_err(mapped)?;
                if let Some((route, issuer, signed)) = key {
                    let current = crate::partner::find(ctx.tx, route.issuer)?
                        .ok_or(Outcome::PolicyInputStale)?;
                    if current.broker.broker != issuer {
                        return Err(Outcome::PolicyInputStale.into());
                    }
                    let relay = tickets::TicketRelay::seal(route, &issuer, &signed, &submission)
                        .map_err(mapped)?;
                    rtk_env::log::note!(
                        Info,
                        rtk_env::log::Step::Admission,
                        "sealed guest redemption to the currently pinned partner",
                        space = held.declaration.space,
                        replaced = held.partner != Some((route.issuer, route.broker))
                    );
                    crate::client::domain_frame(ctx, cap, tickets::RELAY.into(), relay)
                } else {
                    crate::client::domain_frame(ctx, cap, tickets::REDEEM.into(), submission)
                }
            })
            .await?;
        let frame = self.domain(request).await?;
        Ok(rtk_codec::from_slice(&frame.body)?)
    }
}

/// The exchange ended for the redeemer: its credential is worthless now.
pub(crate) fn forget_credential(ctx: &Ctx<'_>, link: LinkId) -> Result<()> {
    ctx.tx.delete(CREDENTIAL, link.as_bytes())
}
/// When the declared link of this device ends, or ended as far as it knows: from then on its ticket
/// needs no freeing.
pub(crate) fn ticket_end(ctx: &Ctx<'_>, declaration: &Declaration) -> Result<Timestamp> {
    Ok(match crate::links::has_ended(ctx, declaration.link)? {
        true => declaration.expiry.min(ctx.now),
        false => declaration.expiry,
    })
}
/// The broker said that the exchange of this device's redemption of `link` is over at `until`.
/// Returns when it stops.
pub(crate) fn reserved(ctx: &Ctx<'_>, link: LinkId, until: Timestamp) -> Result<Timestamp> {
    let held = load_redeemed(ctx, link)?;
    let until = ends(&held.declaration, Some(until));
    if let Some(package) = held.redemption.statement.key_package {
        crate::join_packages::answered_by(ctx, package, until)?;
    }
    Ok(until)
}
/// Record the Add in the same transaction that makes the guest a member. It wins over
/// any withdrawal, even if the Welcome cannot be handed over.
pub(crate) fn admitted(ctx: &Ctx<'_>, redemption: &Redemption) -> Result<()> {
    let request = redemption.exchange().map_err(mapped)?;
    let mut held = load_waiting(ctx, redemption.link, request)?;
    held.decision = Some(Decision::Admitted);
    ctx.tx
        .put(WAITING, &waiting_key(redemption.link, request), &held)
}

/// The yes to the redeemer in the exchange `request` led nowhere. It ended by a decision against
/// that device if `refused`, and otherwise nobody answered in time or the guest said no itself.
/// Only the first bars it from the link. False if the guest came in after all.
pub(crate) fn end_yes(
    ctx: &Ctx<'_>,
    link: LinkId,
    request: RequestId,
    refused: bool,
) -> Result<bool> {
    let mut held = load_waiting(ctx, link, request)?;
    if held.decision == Some(Decision::Admit) {
        held.invited_until = held.invited_until.map(|until| until.min(ctx.now));
        held.decision = Some(match refused {
            true => Decision::Refuse,
            false => Decision::Lapsed,
        });
        ctx.tx.put(WAITING, &waiting_key(link, request), &held)?;
    }
    Ok(held.decision != Some(Decision::Admitted))
}
/// The creator's decision survives changes of phase, including an Add attempt.
pub(crate) fn refused(ctx: &Ctx<'_>, link: LinkId, request: RequestId) -> Result<bool> {
    Ok(load_waiting(ctx, link, request)?.decision == Some(Decision::Refuse))
}

/// The broker needs the redemption and the decision even after the reservation ends.
pub(crate) fn waiting(
    ctx: &Ctx<'_>,
    link: LinkId,
    request: RequestId,
) -> Result<(Redemption, SpaceId, LinkLevel, bool, Timestamp)> {
    let held = load_waiting(ctx, link, request)?;
    Ok((
        held.redemption.statement,
        held.declaration.space,
        held.declaration.level,
        held.decision == Some(Decision::Refuse),
        ticket_end(ctx, &held.declaration)?,
    ))
}

impl Endpoint {
    /// The guests of `space` that came by `link` and are still in it.
    pub async fn link_guests(&self, space: SpaceId, link: LinkId) -> Result<Vec<PrincipalId>> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let guests = record.policy.join_links.guests().iter();
            Ok(guests
                .filter(|(_, guest)| guest.link == link)
                .map(|(principal, _)| *principal)
                .collect())
        })
        .await
    }
}

#[cfg(feature = "test-support")]
impl Endpoint {
    /// Test support: forget here that this device is a guest of `space`, as a modified client
    /// would. The space's other members and the broker know better.
    pub async fn forget_guest_role(&self, space: SpaceId) -> Result<()> {
        self.run_changed(move |ctx| {
            let mut record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            crate::join_link::departed(&mut record.policy, me);
            let rights = space::expected_rights(&record.policy, me);
            record.policy.rights.insert(me, rights);
            space::store(ctx.tx, &record)
        })
        .await
    }

    /// Test support: be in the middle of exactly `count` admissions to `space` for the next hour, as
    /// far as the permissions on record go.
    pub async fn hold_admissions(&self, space: SpaceId, count: u64) -> Result<()> {
        const HELD: &str = "identity-join-permission";
        self.run_changed(move |ctx| {
            let identity = ctx.identity()?;
            let sequencer = crate::sequencer::id(ctx, space)?;
            type Held = Signed<rtk_broker::identity_admission::JournalPermission>;
            for (key, _) in ctx.tx.scan::<Held>(HELD, &[])? {
                ctx.tx.delete(HELD, &key)?;
            }
            for n in 0..count {
                let permission = rtk_broker::identity_admission::JournalPermission {
                    home: crate::secret_gate::directory(ctx)?.map(Box::new),
                    principal: identity.certificate.statement.principal,
                    org: identity.credential.statement.org,
                    device: ctx.inner.device,
                    space,
                    sequencer,
                    expires: ctx.now.saturating_add(DurationMs::from_hours(1)),
                    consent: None,
                };
                let permission = Signed::sign(permission, ctx.inner.keys().signing())?;
                ctx.tx.put(HELD, &n.to_be_bytes(), &permission)?;
            }
            Ok(())
        })
        .await
    }
}

/// Guests of a link that are on their way out, by space and link.
const REMOVAL: &str = "join-link-removal";

impl Endpoint {
    /// Remove the guests that came by `link` (§13.8). Its creator may, and an administrator. The
    /// removals are stored here and committed one after another by the join driver, so neither a
    /// restart nor a lost race drops one. That begins once the link admits nobody any more, so
    /// somebody whose admission was under way goes as well. Returns how many guests are here to go.
    pub async fn remove_link_guests(&self, space: SpaceId, link: LinkId) -> Result<usize> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let administers = record.policy.holds_at(me, "space:admin", ctx.now);
            let guests: Vec<_> = record
                .policy
                .join_links
                .guests()
                .iter()
                .filter(|(_, guest)| guest.link == link)
                .map(|(principal, _)| *principal)
                .collect();
            if !administers
                && guests
                    .iter()
                    .any(|guest| !crate::join_link::may_remove(&record.policy, me, *guest))
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if !guests.is_empty() || administers || crate::links::creator_of(ctx, link)? == Some(me)
            {
                let key = [space.as_bytes().as_slice(), link.as_bytes()].concat();
                ctx.tx.put(REMOVAL, &key, &(space, link))?;
            }
            Ok(guests.len())
        })
        .await
    }

    /// Take the stored removals one step further. Who still has to go is asked anew each time: a
    /// guest that left and was invited back as a member did not come by the link.
    pub(crate) async fn remove_guests(&self) -> Result<()> {
        let jobs = self
            .run(|ctx| ctx.tx.scan::<(SpaceId, LinkId)>(REMOVAL, &[]))
            .await?;
        for (key, (space, link)) in jobs {
            self.run_changed(move |ctx| {
                let Some(record) = space::find(ctx.tx, space)? else {
                    return ctx.tx.delete(REMOVAL, &key);
                };
                let admits = record
                    .policy
                    .live_join_links(ctx.now)
                    .any(|live| live.link == link);
                if !record.is_operational() || record.pending_commit.is_some() || admits {
                    return Ok(());
                }
                let next = space::roster(ctx, space)?.into_iter().find(|member| {
                    record
                        .policy
                        .guest(member.principal)
                        .is_some_and(|guest| guest.link == link)
                });
                match next {
                    Some(member) => {
                        space::remove_device(ctx, space, member.principal, member.device).map(drop)
                    }
                    None => ctx.tx.delete(REMOVAL, &key),
                }
            })
            .await?;
        }
        Ok(())
    }
}
