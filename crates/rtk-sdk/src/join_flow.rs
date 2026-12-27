//! Durable requester and approver handoffs, for a join request and for a redeemed join link
//! ([`crate::link_join`]), and diagnostic status (PRD §13.9, §17.5, §21.1).
//! The database owns progress;
//! a service owns polling and supplies its current broker session.
use crate::endpoint::Ctx;
use crate::permission;
use crate::space::{self, PendingAdmission};
use crate::{BrokerClient, Endpoint, JoinHandoff, Result};
use rtk_links::tickets::TicketAnswer;
use rtk_types::{
    DeviceId, HasOutcome, LinkId, Outcome, PrincipalId, RequestId, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio::{sync::watch, task::JoinSet};

const FLOW: &str = "join-flow";
const SUBJECT: &str = "join-request-subject";
const DECLINED: &[u8] = b"ratatoskr.join.declined";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinStatus {
    Pending,
    Admitted,
    NotAdmitted,
    Failed(Outcome),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinProgress {
    pub space: SpaceId,
    pub request: RequestId,
    pub expires: Timestamp,
    pub status: JoinStatus,
    /// What the next step waits for, or a new request would have to, in words for the person.
    pub waiting: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum AfterSend {
    Offer,
    Welcome,
    Complete,
    Declined,
    Failed(Outcome),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
enum Phase {
    /// The redeemer of a join link: submit the redemption stored for it.
    Redeem,
    /// The creator of a join link: free its ticket, then tell the redeemer.
    Refuse {
        redemption: Box<rtk_links::ticket::Redemption>,
        next: AfterSend,
    },
    /// The creator of a join link: use its ticket up, then commit the Add this offer allows.
    Consume {
        requester: PrincipalId,
        offer: Box<crate::JoinOffer>,
        consume: Box<rtk_proto::Signed<rtk_links::wire::ConsumeTicket>>,
    },
    Submit(Vec<u8>),
    Invitation,
    Consent(Box<rtk_proto::Signed<crate::Invitation>>),
    Send {
        recipient: PrincipalId,
        payload: Vec<u8>,
        next: AfterSend,
    },
    Offer {
        requester: PrincipalId,
    },
    Commit {
        requester: PrincipalId,
        pending: PendingAdmission,
    },
    Welcome,
    Done,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Flow {
    progress: JoinProgress,
    phase: Phase,
    /// The join link this exchange is about, unless it is a join request's.
    link: Option<LinkId>,
    /// Whether the approver's invitation may have left this device.
    #[serde(default)]
    sent: bool,
    /// Whether the other approvers were told that this device's approval ended.
    #[serde(default)]
    told: bool,
}
fn store(ctx: &Ctx<'_>, flow: &Flow) -> Result<()> {
    ctx.tx.put(FLOW, flow.progress.request.as_bytes(), flow)
}
/// Whether `began`, an exchange as a step of it found it, is still what is stored. While the step was
/// under way a person or a rule may have ended the exchange, or another pass gone on with it. Then
/// nothing the step brings counts, as if this device had stopped before storing it.
fn untouched(ctx: &Ctx<'_>, began: &Flow) -> Result<bool> {
    let encoded = |flow: &Flow| {
        let mut flow = flow.clone();
        // What its person reads meanwhile changes nothing.
        flow.progress.waiting = None;
        rtk_codec::to_vec(&flow)
    };
    let held = ctx
        .tx
        .get::<Flow>(FLOW, began.progress.request.as_bytes())?;
    Ok(match held {
        Some(held) => encoded(&held)? == encoded(began)?,
        None => false,
    })
}
/// Marks a request of this device whose answer says something about it that no longer holds, and
/// whose Welcome may be on its way.
const OUTDATED: &str = "join-declaration-outdated";
impl Flow {
    /// When this side stops. The exchange's deadline is for being let in. Once the Add may have been
    /// made, the Welcome is still sent and still taken in: the requester is a member by then, and the
    /// consent has to have stood when the Add was sequenced, not when the Welcome is read (§4.3). So
    /// is the word that nothing came of the Add. A broker that knows of no Add ends it before.
    fn until(&self) -> Timestamp {
        let deadline = self.progress.expires;
        match &self.phase {
            Phase::Send {
                next: AfterSend::Offer,
                ..
            } => deadline,
            Phase::Commit { .. } | Phase::Welcome | Phase::Send { .. } => {
                deadline.saturating_add(rtk_broker::wire::WELCOME_KEPT)
            }
            _ => deadline,
        }
    }
    /// Once the Add is under way the outbox owns the permission, until acceptance or refusal.
    fn abandon_grant(&self, ctx: &Ctx<'_>) -> Result<()> {
        if let Phase::Consume { offer, .. } = &self.phase {
            space::release_admission(ctx.tx, &offer.consent)?;
        }
        Ok(())
    }
    /// Whether this side said yes to a guest and did not use the link's ticket up for it yet.
    fn awaits_guest(&self) -> bool {
        self.invites() || matches!(self.phase, Phase::Consume { .. })
    }
    /// Whether nobody comes in by this exchange any more, and the other side is about to hear it.
    fn turns_away(&self) -> bool {
        matches!(
            self.phase,
            Phase::Send {
                next: AfterSend::Declined | AfterSend::Failed(_),
                ..
            }
        )
    }
    /// Whether this side said yes and waits for the other side's answer.
    fn invites(&self) -> bool {
        matches!(
            self.phase,
            Phase::Offer { .. }
                | Phase::Send {
                    next: AfterSend::Offer,
                    ..
                }
        )
    }
}
/// What this device joins with, once its person or a rule of theirs accepted `invitation`.
fn accepted(
    ctx: &Ctx<'_>,
    invitation: &rtk_proto::Signed<crate::Invitation>,
) -> Result<Option<space::PendingJoin>> {
    let held = ctx
        .tx
        .scan::<space::PendingJoin>(crate::store::kind::JOIN, &[])?;
    let mut held = held.into_iter().map(|(_, pending)| pending);
    Ok(held.find(|pending| pending.invitation.as_ref() == Some(invitation)))
}
/// Whether the creator of the link in `flow` may let anybody in at the moment. What stands against
/// that is no word about the guest, so both sides wait for it until the reservation is over.
fn may_admit(ctx: &Ctx<'_>, flow: &Flow) -> Result<()> {
    if flow.link.is_none() {
        return Ok(());
    }
    match space::require_own_invite(ctx, flow.progress.space) {
        Err(error) if crate::receive::item_error(&error) => {
            let stale = Outcome::PolicyInputStale;
            Err(rtk_links::Error::new(stale, INVITE_WITHHELD).into())
        }
        checked => checked,
    }
}
/// Whether this side's yes in `flow` ended before anybody came in by it.
fn yes_ended(ctx: &Ctx<'_>, flow: &Flow) -> Result<bool> {
    let progress = &flow.progress;
    Ok(flow.awaits_guest() && !permission::exchange_open(ctx, progress.space, progress.request)?)
}
/// What this endpoint decided about a request that others wait for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    None,
    /// Approved, and the requester's answer is not here yet: it can still be taken back.
    Approved,
    /// The requester's answer is being carried out.
    Admitting,
    /// Another device approved it: this one ends it only through the space.
    Elsewhere(PrincipalId, DeviceId),
    Final,
}
pub(crate) fn decision(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Decision> {
    // An exchange about a request into another space that has the same ID is not about this one.
    let Some(flow) = ctx
        .tx
        .get::<Flow>(FLOW, request.as_bytes())?
        .filter(|flow| flow.progress.space == space)
    else {
        return Ok(match elsewhere(ctx, space, request)? {
            None => Decision::None,
            Some(by) if by.approved => Decision::Elsewhere(by.principal, by.device),
            Some(_) => Decision::Final,
        });
    };
    if matches!(flow.phase, Phase::Commit { .. }) {
        return Ok(Decision::Admitting);
    }
    Ok(if flow.invites() && !yes_ended(ctx, &flow)? {
        Decision::Approved
    } else {
        Decision::Final
    })
}

/// The sealed control in which an approver tells the others who may decide what it decided.
pub(crate) const DECISION_CONTROL: &str = "rtk-sdk.join-decision";
/// What another device decided, by space and request.
const ELSEWHERE: &str = "join-decision-elsewhere";
#[derive(Serialize, Deserialize)]
struct DecisionNotice {
    request: RequestId,
    approved: bool,
}
#[derive(Serialize, Deserialize)]
struct Elsewhere {
    principal: PrincipalId,
    device: DeviceId,
    approved: bool,
}
fn elsewhere(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<Elsewhere>> {
    ctx.tx
        .get(ELSEWHERE, &crate::join::request_key(space, request))
}
/// Tell the other devices that may decide requests into `space` what this one decided.
fn announce(ctx: &mut Ctx<'_>, space: SpaceId, request: RequestId, approved: bool) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    let others: BTreeSet<_> = space::roster(ctx, space)?
        .into_iter()
        .filter(|member| member.device != ctx.inner.device)
        .map(|member| member.principal)
        .filter(|principal| may_decide(ctx, &record, *principal))
        .collect();
    if others.is_empty() || !record.is_operational() {
        return Ok(());
    }
    let mut compose = crate::Compose::new(
        space,
        record.main_thread,
        rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: DECISION_CONTROL.into(),
            body: rtk_codec::to_vec(&DecisionNotice { request, approved })?,
        }),
    );
    compose.audience = rtk_proto::Audience::Principals(others);
    crate::outbox::queue(ctx, compose).map(drop)
}
fn may_decide(ctx: &Ctx<'_>, record: &space::SpaceRecord, principal: PrincipalId) -> bool {
    ["admit", "invite"]
        .iter()
        .any(|right| record.policy.holds_at(principal, right, ctx.now))
}
/// Keep what another approver says it decided. It is for this device's reader alone: nobody is
/// admitted or refused by it, and the broker holds the exchange to the first decision anyway.
pub(crate) fn apply_decision(
    ctx: &Ctx<'_>,
    space: SpaceId,
    (principal, device): (PrincipalId, DeviceId),
    bytes: &[u8],
) -> Result<()> {
    let notice: DecisionNotice = rtk_codec::from_slice(bytes)?;
    let record = space::load(ctx.tx, space)?;
    let held = elsewhere(ctx, space, notice.request)?;
    // Whoever lost the right to decide still says that its own approval ended.
    let ends_own = !notice.approved && held.as_ref().is_some_and(|held| held.device == device);
    if !ends_own && !may_decide(ctx, &record, principal)
        || held.is_some_and(|held| held.device != device)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    if crate::join::find(ctx, Some(space), notice.request)?.is_none() {
        return Ok(());
    }
    ctx.tx.put(
        ELSEWHERE,
        &crate::join::request_key(space, notice.request),
        &Elsewhere {
            principal,
            device,
            approved: notice.approved,
        },
    )
}

/// Keep an undecided request as decided: nobody is let in by it any more.
fn settle(ctx: &Ctx<'_>, asked: &crate::join::PendingJoinRequest) -> Result<()> {
    // An exchange that runs under the same ID for another space goes on.
    if running(ctx, asked.request)? {
        crate::join::forget_comparison(ctx, asked.space, asked.request)?;
        return ctx.tx.delete(
            crate::store::kind::JOIN_REQUEST,
            &crate::join::request_key(asked.space, asked.request),
        );
    }
    let mut flow = Flow {
        progress: JoinProgress {
            space: asked.space,
            request: asked.request,
            expires: asked.expires,
            status: JoinStatus::NotAdmitted,
            waiting: None,
        },
        phase: Phase::Done,
        link: None,
        sent: false,
        told: false,
    };
    ctx.tx.put(
        SUBJECT,
        asked.request.as_bytes(),
        &(asked.space, asked.requester),
    )?;
    terminal(ctx, &mut flow, JoinStatus::NotAdmitted)
}
/// Whether this device took part in the exchange `request`, also if that is over.
pub(crate) fn known(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    ctx.tx.exists(FLOW, request.as_bytes())
}
fn running(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    let flow = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
    Ok(flow.is_some_and(|flow| flow.progress.status == JoinStatus::Pending))
}
/// `device` came into `space`, by whatever way and whoever let it in: what it still asks for
/// there needs no decision any more.
pub(crate) fn came_in(ctx: &Ctx<'_>, space: SpaceId, device: DeviceId) -> Result<()> {
    let asked = ctx.tx.scan::<crate::join::PendingJoinRequest>(
        crate::store::kind::JOIN_REQUEST,
        space.as_bytes(),
    )?;
    for (_, asked) in asked {
        if asked.device == device
            && matches!(
                decision(ctx, space, asked.request)?,
                Decision::None | Decision::Elsewhere(..)
            )
        {
            settle(ctx, &asked)?;
        }
    }
    Ok(())
}
/// End the requests of `principal` into `space`, or of everybody, that wait for a decision: each is
/// kept as decided, so that it does not come in again. Approvals end with their permission.
pub(crate) fn end_requests(
    ctx: &Ctx<'_>,
    space: SpaceId,
    principal: Option<PrincipalId>,
) -> Result<()> {
    let asked = ctx
        .tx
        .scan::<crate::join::PendingJoinRequest>(crate::store::kind::JOIN_REQUEST, &[])?;
    for (_, asked) in asked {
        if asked.space != space || principal.is_some_and(|gone| gone != asked.requester) {
            continue;
        }
        match decision(ctx, asked.space, asked.request)? {
            Decision::None | Decision::Elsewhere(..) => settle(ctx, &asked)?,
            Decision::Approved | Decision::Admitting | Decision::Final => {}
        }
    }
    Ok(())
}
/// The exchange is over, and with it what this side permitted in it and what it still asks its
/// human about it.
fn terminal(ctx: &Ctx<'_>, flow: &mut Flow, status: JoinStatus) -> Result<()> {
    let (space, request) = (flow.progress.space, flow.progress.request);
    permission::end(ctx, space, permission::Which::Exchange(request))?;
    if let Phase::Consent(invitation) = &flow.phase {
        space::burn_invitation(ctx, space, &space::invitation_digest(invitation)?)?;
    }
    flow.progress.status = status;
    flow.progress.waiting.take_if(|what| what != DEVICE_GONE);
    flow.phase = Phase::Done;
    if let Some(link) = flow.link {
        crate::link_join::forget_credential(ctx, link)?;
        crate::link_refusal::forget(ctx, request)?;
        if flow.progress.status != JoinStatus::Admitted {
            crate::link_join::forget_redeemer(ctx, link, request)?;
        }
    }
    crate::join::forget_own(ctx, flow.progress.request)?;
    ctx.tx.delete(
        ELSEWHERE,
        &crate::join::request_key(flow.progress.space, flow.progress.request),
    )?;
    ctx.tx.delete(OUTDATED, flow.progress.request.as_bytes())?;
    crate::join::forget_comparison(ctx, space, request)?;
    ctx.tx.delete(
        crate::store::kind::JOIN_REQUEST,
        &crate::join::request_key(flow.progress.space, flow.progress.request),
    )?;
    store(ctx, flow)
}

/// Take an approval back. A requester that may hold the invitation is refused with its offer.
fn take_back(ctx: &mut Ctx<'_>, space: SpaceId, request: RequestId) -> Result<()> {
    permission::end(ctx, space, permission::Which::Exchange(request))?;
    follow_ending(ctx, request)
}
/// Where this device's yes ended before anybody came in by it, whatever ended it: the other
/// approvers are told, and an asker whose invitation has not left this device is declined instead.
fn follow_ending(ctx: &mut Ctx<'_>, request: RequestId) -> Result<()> {
    let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? else {
        return Ok(());
    };
    if !yes_ended(ctx, &flow)? {
        return Ok(());
    }
    if flow.link.is_some() {
        // Withdrawals already changed the phase. An invitation that ran out bars nobody.
        return give_up(ctx, &mut flow);
    }
    if !flow.told {
        // Best said, and nothing rests on it: this device may not be able to say anything there.
        crate::receive::verdict(announce(ctx, flow.progress.space, request, false))?.ok();
        flow.told = true;
        store(ctx, &flow)?;
    }
    if flow.sent {
        return Ok(());
    }
    if let Phase::Send { payload, next, .. } = &mut flow.phase {
        *payload = DECLINED.to_vec();
        *next = AfterSend::Declined;
        store(ctx, &flow)?;
    }
    Ok(())
}

/// The exchange ends without an admission, by its time or because the other side ended it. If it is
/// a redemption of this device's own link whose ticket is not used up yet, that is freed first, and
/// the same device may come again.
fn give_up(ctx: &Ctx<'_>, flow: &mut Flow) -> Result<()> {
    let Some(link) = flow.link.filter(|_| flow.awaits_guest()) else {
        return terminal(ctx, flow, JoinStatus::NotAdmitted);
    };
    let given = permission::Which::Exchange(flow.progress.request);
    permission::end(ctx, flow.progress.space, given)?;
    crate::link_join::end_yes(ctx, link, flow.progress.request, false)?;
    let_go_of(ctx, link, flow)
}
/// Next, tell the broker that the redeemer of this device's `link` in `flow` is let go, and then the
/// redeemer.
fn let_go_of(ctx: &Ctx<'_>, link: LinkId, flow: &mut Flow) -> Result<()> {
    crate::link_refusal::forget(ctx, flow.progress.request)?;
    flow.abandon_grant(ctx)?;
    flow.phase = Phase::Refuse {
        redemption: Box::new(crate::link_join::waiting(ctx, link, flow.progress.request)?.0),
        next: AfterSend::Declined,
    };
    store(ctx, flow)
}
/// Start the exchange a redemption opens, on the redeemer's side.
pub(crate) fn redeem(
    ctx: &Ctx<'_>,
    link: LinkId,
    space: SpaceId,
    request: RequestId,
    expires: Timestamp,
) -> Result<JoinProgress> {
    let exchange = (link, space, request, expires);
    start(ctx, exchange, ctx.principal()?, Phase::Redeem)
}
/// This device's person no longer wants what it asked for by a link. Once they accepted the invitation,
/// the creator may be admitting it, and only leaving the space helps: `cas-conflict`. `None` if
/// `request` is no redemption of this device's.
fn cancel(ctx: &Ctx<'_>, space: SpaceId, request: RequestId) -> Result<Option<JoinProgress>> {
    let held = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
    let Some(mut flow) = held.filter(|flow| flow.link.is_some() && flow.progress.space == space)
    else {
        return Ok(None);
    };
    if flow.turns_away() {
        // The person declined the invitation. That word still goes out.
        flow.progress.status = JoinStatus::NotAdmitted;
        return Ok(Some(flow.progress));
    }
    let undecided = match &flow.phase {
        Phase::Redeem | Phase::Invitation => true,
        Phase::Consent(invitation) => accepted(ctx, invitation)?.is_none(),
        _ => false,
    };
    if !undecided {
        return Err(Outcome::CasConflict.into());
    }
    terminal(ctx, &mut flow, JoinStatus::NotAdmitted)?;
    Ok(Some(flow.progress))
}
/// The guest of the exchange `request` came by the same link anew, so that one is over for it, unless
/// its Add may have been made. Whether it is over.
pub(crate) fn let_go(ctx: &Ctx<'_>, request: RequestId) -> Result<bool> {
    let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? else {
        return Ok(true);
    };
    if !flow.awaits_guest() {
        return Ok(false);
    }
    give_up(ctx, &mut flow)?;
    Ok(true)
}
/// Start it on the creator's side, once the creator approved the redeemer.
pub(crate) fn invite(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    expires: Timestamp,
    redeemer: PrincipalId,
    invitation: rtk_proto::Signed<crate::Invitation>,
) -> Result<JoinProgress> {
    let link = invitation.statement.link.ok_or(Outcome::Malformed)?;
    let cards = crate::identity_card::for_invitation(ctx, &invitation.statement)?;
    let phase = Phase::Send {
        recipient: redeemer,
        payload: rtk_codec::to_vec(&JoinHandoff::Invitation(invitation, cards))?,
        next: AfterSend::Offer,
    };
    let exchange = (link, space, request, expires);
    start(ctx, exchange, redeemer, phase)
}
/// An invitation ended by a person or a rule. A sequenced change can also invalidate an
/// outstanding Add, whose result the commit phase must still collect.
pub(crate) fn invitation_withdrawn(ctx: &Ctx<'_>, link: LinkId, request: RequestId) -> Result<()> {
    if let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?
        && flow.awaits_guest()
    {
        crate::link_join::end_yes(ctx, link, request, true)?;
        let_go_of(ctx, link, &mut flow)?;
    }
    Ok(())
}

/// This device's person took back their yes to whoever redeemed `link` in the exchange `request`.
/// Once this device made the Add, only removing the guest helps. An Add that failed made nobody a
/// guest: that one is still told, and does not come by the link again.
pub(crate) fn withdraw(ctx: &Ctx<'_>, link: LinkId, request: RequestId) -> Result<()> {
    let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? else {
        return Ok(());
    };
    match &flow.phase {
        Phase::Commit { .. }
        | Phase::Send {
            next: AfterSend::Complete,
            ..
        } => Err(Outcome::CasConflict.into()),
        Phase::Done if flow.progress.status == JoinStatus::Admitted => {
            Err(Outcome::CasConflict.into())
        }
        Phase::Refuse { .. } => Ok(()),
        _ => {
            let given = permission::Which::Exchange(request);
            permission::end(ctx, flow.progress.space, given)?;
            flow.progress.status = JoinStatus::Pending;
            let_go_of(ctx, link, &mut flow)
        }
    }
}
/// Start it on the creator's side to refuse the redeemer.
pub(crate) fn refuse(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    expires: Timestamp,
    redemption: rtk_links::ticket::Redemption,
) -> Result<JoinProgress> {
    let (link, redeemer) = (redemption.link, redemption.principal);
    let next = AfterSend::Declined;
    let redemption = Box::new(redemption);
    let phase = Phase::Refuse { redemption, next };
    let exchange = (link, space, request, expires);
    start(ctx, exchange, redeemer, phase)
}
fn start(
    ctx: &Ctx<'_>,
    (link, space, request, expires): (LinkId, SpaceId, RequestId, Timestamp),
    redeemer: PrincipalId,
    phase: Phase,
) -> Result<JoinProgress> {
    ctx.tx
        .put(SUBJECT, request.as_bytes(), &(space, redeemer))?;
    let flow = Flow {
        progress: JoinProgress {
            space,
            request,
            expires,
            status: JoinStatus::Pending,
            waiting: None,
        },
        phase,
        link: Some(link),
        sent: false,
        told: false,
    };
    store(ctx, &flow)?;
    Ok(flow.progress)
}
pub(crate) fn progress(ctx: &Ctx<'_>, request: RequestId) -> Result<Option<JoinProgress>> {
    let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())? else {
        return Ok(None);
    };
    if flow.progress.status == JoinStatus::Pending
        && flow.until() <= ctx.now
        && !matches!(flow.phase, Phase::Refuse { .. })
    {
        match give_up(ctx, &mut flow) {
            // Its Add is under way, which decides it.
            Err(error) if error.outcome() == Outcome::CasConflict => {}
            ended => ended?,
        }
    }
    if yes_ended(ctx, &flow)? {
        flow.progress.status = JoinStatus::NotAdmitted;
    }
    Ok(Some(flow.progress))
}

/// Start the exchange that admits or declines whoever sent `asked`.
fn decide(ctx: &mut Ctx<'_>, asked: crate::join::PendingJoinRequest, approve: bool) -> Result<()> {
    let (space, request) = (asked.space, asked.request);
    let (requester, expires) = (asked.requester, asked.expires);
    announce(ctx, space, request, approve)?;
    let (payload, next) = if approve {
        let invitation = space::invite_requested(ctx, asked)?;
        let cards = crate::identity_card::for_invitation(ctx, &invitation.statement)?;
        (
            rtk_codec::to_vec(&JoinHandoff::Invitation(invitation, cards))?,
            AfterSend::Offer,
        )
    } else {
        // An invitation made for it without an exchange.
        permission::end(ctx, space, permission::Which::Exchange(request))?;
        crate::join::forget_comparison(ctx, space, request)?;
        (DECLINED.to_vec(), AfterSend::Declined)
    };
    ctx.tx
        .put(SUBJECT, request.as_bytes(), &(space, requester))?;
    store(
        ctx,
        &Flow {
            progress: JoinProgress {
                space,
                request,
                expires,
                status: JoinStatus::Pending,
                waiting: None,
            },
            phase: Phase::Send {
                recipient: requester,
                payload,
                next,
            },
            link: None,
            sent: false,
            told: false,
        },
    )
}

/// The approver's human answered whether the codes of `request` are the same.
pub(crate) fn confirm(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    proposal: rtk_proto::Proposal,
    confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<()> {
    let asked = crate::join::pending_request(ctx, Some(space), request)?;
    if decision(ctx, space, request)? != Decision::None || running(ctx, request)? {
        return Err(Outcome::CasConflict.into());
    }
    let approve = crate::link_join::confirmed(ctx, &proposal, &confirmation)?;
    if approve {
        let approval = crate::ceremony::AdmissionApproval {
            proposal,
            confirmation,
        };
        crate::join::compared(ctx, &asked, approval)?;
    }
    decide(ctx, asked, approve)
}

/// Read the durable handoff's actual status, including after the airlock entry was removed.
pub(crate) fn explain_request(
    ctx: &Ctx<'_>,
    request: RequestId,
) -> Result<rtk_explain::explain::JoinRequestReport> {
    let flow: Option<Flow> = ctx.tx.get(FLOW, request.as_bytes())?;
    let space = flow.as_ref().map(|flow| flow.progress.space);
    let pending = crate::join::find(ctx, space, request)?;
    let subject: Option<(SpaceId, PrincipalId)> = ctx.tx.get(SUBJECT, request.as_bytes())?;
    let (space, requester) = subject
        .or_else(|| pending.as_ref().map(|p| (p.space, p.requester)))
        .ok_or(Outcome::NotAdmitted)?;
    let me = ctx.principal()?;
    if requester != me {
        let record = space::load(ctx.tx, space)?;
        if !record.policy.holds_at(me, "admit", ctx.now)
            && !record.policy.holds_at(me, "invite", ctx.now)
        {
            return Err(Outcome::NotAdmitted.into());
        }
    }
    let status = match flow {
        Some(flow) => match flow.progress.status {
            JoinStatus::Pending if flow.until() > ctx.now && !yes_ended(ctx, &flow)? => {
                rtk_explain::explain::JoinRequestStatus::Pending
            }
            JoinStatus::Admitted => rtk_explain::explain::JoinRequestStatus::Admitted,
            _ => rtk_explain::explain::JoinRequestStatus::NotAdmitted,
        },
        None if pending.is_some_and(|p| p.expires > ctx.now) => {
            rtk_explain::explain::JoinRequestStatus::Pending
        }
        None => rtk_explain::explain::JoinRequestStatus::NotAdmitted,
    };
    Ok(rtk_explain::explain::JoinRequestReport {
        id: request,
        requester,
        status,
    })
}

impl Endpoint {
    /// Store the exact sealed submission before any broker write. A retry resumes these bytes.
    pub async fn queue_join_submission(&self, bytes: Vec<u8>) -> Result<JoinProgress> {
        self.run_changed(move |ctx| {
            let request: crate::join::SealedJoinRequest = rtk_codec::from_slice(&bytes)?;
            if request.request == RequestId::from_bytes([0; 16])
                || request.sealed.requester != ctx.principal()?
                || request.sealed.device != ctx.inner.device
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if ctx.tx.exists(FLOW, request.request.as_bytes())? {
                return Err(Outcome::CasConflict.into());
            }
            if ctx
                .tx
                .scan::<Flow>(FLOW, &[])?
                .into_iter()
                .filter(|(_, f)| matches!(f.progress.status, JoinStatus::Pending))
                .count()
                >= 128
            {
                return Err(Outcome::Overloaded.into());
            }
            ctx.tx.put(
                SUBJECT,
                request.request.as_bytes(),
                &(request.sealed.key.space, request.sealed.requester),
            )?;
            let flow = Flow {
                progress: JoinProgress {
                    space: request.sealed.key.space,
                    request: request.request,
                    expires: ctx.now.saturating_add(ctx.operational()?.airlock_window),
                    status: JoinStatus::Pending,
                    waiting: None,
                },
                phase: Phase::Submit(bytes),
                link: None,
                sent: false,
                told: false,
            };
            store(ctx, &flow)?;
            Ok(flow.progress)
        })
        .await
    }
    /// Persist a decision and its signed invitation before submitting it. Repeated approvals
    /// resume the existing exchange instead of making a second invitation or MLS commit. A
    /// decline takes an earlier approval back until the requester's answer is being carried out,
    /// when it is too late: `cas-conflict`.
    pub async fn queue_join_decision(&self, request: RequestId, approve: bool) -> Result<()> {
        self.decide_join(None, request, approve).await
    }
    /// [`queue_join_decision`](Self::queue_join_decision) about the request into `space`, for an
    /// ID that names requests into several.
    ///
    /// Into a host-confidential space an approval is `ceremony-required` until this device's human
    /// compared codes with the requester; confirming that approves the request (§13.9 step 4).
    pub async fn decide_join(
        &self,
        space: Option<SpaceId>,
        request: RequestId,
        approve: bool,
    ) -> Result<()> {
        let proposal = self
            .run_changed(move |ctx| {
                let pending = crate::join::pending_request(ctx, space, request)?;
                match decision(ctx, pending.space, request)? {
                    // Exchanges go by their ID: this one starts when the other is over.
                    Decision::None if running(ctx, request)? => {
                        return Err(Outcome::CasConflict.into());
                    }
                    Decision::None => {}
                    Decision::Approved if approve => return Ok(None),
                    Decision::Approved => {
                        return take_back(ctx, pending.space, request).map(|()| None);
                    }
                    Decision::Admitting if approve => return Ok(None),
                    // A device that does not hold the approval ends it through the space, which its
                    // owner and the approver's own other devices may do.
                    Decision::Elsewhere(approver, _) if !approve => {
                        let me = ctx.principal()?;
                        let policy = space::load(ctx.tx, pending.space)?.policy;
                        if approver != me && !policy.holds_at(me, "space:admin", ctx.now) {
                            return Err(Outcome::CasConflict.into());
                        }
                        permission::end_elsewhere(ctx, pending.space, pending.requester)?;
                        // The device that approved it refuses the requester.
                        return settle(ctx, &pending).map(|()| None);
                    }
                    Decision::Admitting | Decision::Elsewhere(..) => {
                        return Err(Outcome::CasConflict.into());
                    }
                    // Somebody else declined it.
                    Decision::Final if elsewhere(ctx, pending.space, request)?.is_some() => {
                        return Err(Outcome::CasConflict.into());
                    }
                    Decision::Final => return Err(Outcome::NotAdmitted.into()),
                }
                let record = space::load(ctx.tx, pending.space)?;
                if approve
                    && crate::auto_admit::needs_comparison(ctx, &record)?
                    && let Some(proposal) = crate::join::require_comparison(ctx, &pending)?
                {
                    return Ok(Some(proposal));
                }
                decide(ctx, pending, approve)?;
                Ok(None)
            })
            .await?;
        match proposal {
            Some(proposal) => Err(crate::SdkError::CeremonyRequired(proposal)),
            None => Ok(()),
        }
    }
    /// How a decision of this device's went, once the broker has it. `None` while it is on its way.
    pub async fn sent_join_decision(&self, request: RequestId) -> Result<Option<JoinStatus>> {
        self.run(move |ctx| {
            let flow = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
            Ok(flow
                .filter(|flow| !matches!(flow.phase, Phase::Send { .. }))
                .map(|flow| flow.progress.status))
        })
        .await
    }
    /// As the requester, give up the requests whose approver was told that this gateway runs
    /// somewhere else than at `placement` (§13.6): what was approved is not what would come in. An
    /// invitation that was already granted is not taken up. Where this gateway's answer is out and
    /// it may be a member already, it leaves in the step that lets it in, so that no member keeps a
    /// device in its list that never comes.
    pub async fn end_outdated_joins(
        &self,
        placement: rtk_labels::inventory::Placement,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            for (_, mut flow) in ctx.tx.scan::<Flow>(FLOW, &[])? {
                let progress = &flow.progress;
                let subject: Option<(SpaceId, PrincipalId)> =
                    ctx.tx.get(SUBJECT, progress.request.as_bytes())?;
                // From its `Complete` on, this gateway is a member and leaves as one.
                let joined = matches!(
                    flow.phase,
                    Phase::Send {
                        next: AfterSend::Complete,
                        ..
                    }
                );
                if progress.status == JoinStatus::Pending
                    && subject.is_some_and(|(_, requester)| requester == me)
                    && !joined
                    && !crate::egress::prepared_at(ctx, progress.space, &placement)?
                {
                    if matches!(flow.phase, Phase::Welcome) {
                        ctx.tx.put(OUTDATED, progress.request.as_bytes(), &())?;
                    } else {
                        terminal(ctx, &mut flow, JoinStatus::NotAdmitted)?;
                    }
                }
            }
            Ok(())
        })
        .await
    }
    /// Durable progress for the existing request read view. Lapse and decline have the same
    /// public result (§13.9), while an actual failed validation retains its typed outcome.
    pub async fn join_progress(&self, request: RequestId) -> Result<Option<JoinProgress>> {
        self.run(move |ctx| progress(ctx, request)).await
    }
    /// Advance the pending exchanges once. It is safe to call after reopening the endpoint or
    /// reconnecting its broker session; no phase depends on a process-local flag.
    pub async fn drive_pending_joins(&self, client: &BrokerClient) -> Result<()> {
        self.drive_joins(client, None).await
    }
    /// End a redemption of this device's own that its person no longer wants. `cas-conflict` once the
    /// device accepted the invitation, and `None` when `request` is no such redemption.
    pub async fn cancel_redemption(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<JoinProgress>> {
        self.run_changed(move |ctx| cancel(ctx, space, request))
            .await
    }
    /// [`drive_pending_joins`](Self::drive_pending_joins), reading from `kt` what the log has to
    /// show of whoever joins and of whom it joins (§4.3).
    pub async fn drive_joins(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
    ) -> Result<()> {
        // A redemption of this device's own join links starts an exchange like any other.
        if let Err(error) = client.collect_redemptions().await {
            tracing::debug!(outcome = %error.outcome(), "join link redemptions deferred");
        }
        if let Err(error) = self.remove_guests().await {
            tracing::debug!(outcome = %error.outcome(), "guest removal deferred");
        }
        self.admit_by_rule().await?;
        let flows = self
            .run(|ctx| {
                Ok(ctx
                    .tx
                    .scan::<Flow>(FLOW, &[])?
                    .into_iter()
                    .map(|(_, f)| f)
                    .filter(|f| f.progress.status == JoinStatus::Pending)
                    .collect::<Vec<_>>())
            })
            .await?;
        for flow in flows {
            let request = flow.progress.request;
            let requester = match &flow.phase {
                Phase::Offer { requester }
                | Phase::Consume { requester, .. }
                | Phase::Commit { requester, .. } => Some(*requester),
                _ => None,
            };
            let (waited, phase) = (flow.progress.waiting.clone(), waits_for(&flow.phase));
            let redeems = matches!(flow.phase, Phase::Redeem);
            let asks_ticket = redeems || matches!(flow.phase, Phase::Consume { .. });
            let awaits_use = flow.link.is_some() && matches!(flow.phase, Phase::Welcome);
            // The broker takes a step of an exchange once, and `cas-conflict` says that the exchange
            // is over: somebody else decided, or the other side ended it.
            let (sends, answers) = match &flow.phase {
                Phase::Send { next, .. } => (true, matches!(next, AfterSend::Welcome)),
                _ => (false, false),
            };
            // The broker carries no decline while it waits for the guest's answer. The guest is not
            // admitted all the same.
            let declines = matches!(
                &flow.phase,
                Phase::Send {
                    next: AfterSend::Declined,
                    ..
                }
            );
            let (began, result) = match self.begin_step(flow.clone()).await {
                Ok(Some(began)) => (began.clone(), self.advance_join(client, kt, began).await),
                Ok(None) => continue,
                Err(error) => (flow, Err(error)),
            };
            let may_be_gone = redeems
                && self
                    .run(move |ctx| crate::link_refusal::often(ctx, request))
                    .await?;
            let waiting = match &result {
                Err(crate::SdkError::Link(error)) if error.reason == INVITE_WITHHELD => {
                    Some(INVITE_WITHHELD.to_owned())
                }
                Err(error) if waits_for_retry(error) => Some(match error.outcome() {
                    Outcome::PolicyInputStale => phase.to_owned(),
                    Outcome::TargetUnavailable if asks_ticket && error.retry_after().is_some() => {
                        match may_be_gone {
                            true => TICKET_MAY_BE_GONE.to_owned(),
                            false => TICKET_UNSETTLED.to_owned(),
                        }
                    }
                    outcome => format!("the next try, after `{outcome}`"),
                }),
                Ok(()) if awaits_use => Some(USE_PENDING.to_owned()),
                _ => None,
            };
            if waiting != waited {
                self.run(move |ctx| {
                    if let Some(mut flow) = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?
                        && flow.progress.waiting.as_deref() != Some(DEVICE_GONE)
                        && (waiting.is_none() || flow.progress.status == JoinStatus::Pending)
                    {
                        flow.progress.waiting = waiting;
                        store(ctx, &flow)?;
                    }
                    Ok(())
                })
                .await?;
            }
            if let Err(error) = result {
                let outcome = error.outcome();
                let over = sends && outcome == Outcome::CasConflict;
                if waits_for_retry(&error) && !over {
                    tracing::debug!(%request, %outcome, "join waits for retry");
                } else {
                    let ended = self.run_changed(move |ctx| {
                        if untouched(ctx, &began)? {
                            let mut flow = began;
                            if flow.link.is_some()
                                && flow.awaits_guest()
                                && (outcome == Outcome::NotFound || yes_ended(ctx, &flow)?)
                            {
                                // The invitation or the reservation expired during the step.
                                return give_up(ctx, &mut flow);
                            }
                            let status = if outcome == Outcome::NotFound
                                || outcome == Outcome::NotAdmitted
                                || (over && answers)
                                || declines
                            {
                                JoinStatus::NotAdmitted
                            } else {
                                JoinStatus::Failed(outcome.clone())
                            };
                            if let Some(recipient) = requester {
                                let given = permission::Which::Exchange(request);
                                permission::end(ctx, flow.progress.space, given)?;
                                let next = match status {
                                    JoinStatus::NotAdmitted => AfterSend::Declined,
                                    _ => AfterSend::Failed(outcome),
                                };
                                // Nobody came by the link, so its ticket is free for somebody
                                // else, unless it was used up already.
                                flow.phase = match (flow.link, &flow.phase) {
                                    (Some(link), Phase::Offer { .. } | Phase::Consume { .. }) => {
                                        // This side judges the guest's answer before it asks for
                                        // the use, and refusing that is a rule's no. An Add that
                                        // fails after the use is nobody's decision against it.
                                        let judged = matches!(flow.phase, Phase::Offer { .. });
                                        crate::link_join::end_yes(ctx, link, request, judged)?;
                                        flow.abandon_grant(ctx)?;
                                        Phase::Refuse {
                                            redemption: Box::new(
                                                crate::link_join::waiting(ctx, link, request)?.0,
                                            ),
                                            next,
                                        }
                                    }
                                    _ => Phase::Send {
                                        recipient,
                                        payload: DECLINED.to_vec(),
                                        next,
                                    },
                                };
                                store(ctx, &flow)?;
                            } else {
                                terminal(ctx, &mut flow, status)?;
                            }
                        }
                        Ok(())
                    });
                    match ended.await {
                        // An answer from another exchange is being admitted by the yes of this one,
                        // which decides it: the next tick takes this up again.
                        Err(error) if error.outcome() == Outcome::CasConflict => {}
                        ended => ended?,
                    }
                }
            }
        }
        // Nothing above waits for these.
        if let Some(kt) = kt
            && let Err(error) = self.refresh_own_lookup(kt).await
        {
            tracing::debug!(outcome = %error.outcome(), "own lookup not refreshed");
        }
        if let Err(error) = self.discard_introductions(client).await {
            tracing::debug!(outcome = %error.outcome(), "stored introductions not discarded");
        }
        Ok(())
    }
    /// What the next step of `flow` goes on from. A yes that goes out is stored as sent first, and
    /// one that ended is told to whoever has to know. `None` if there is nothing to go on with, or the
    /// exchange changed since this pass began.
    async fn begin_step(&self, flow: Flow) -> Result<Option<Flow>> {
        let request = flow.progress.request;
        let (flow, told) = self
            .run(move |ctx| {
                let mut flow = flow;
                if !untouched(ctx, &flow)? {
                    return Ok((None, true));
                }
                if !flow.awaits_guest() || flow.until() <= ctx.now {
                    return Ok((Some(flow), true));
                }
                if yes_ended(ctx, &flow)? {
                    let told = flow.sent && flow.told;
                    return Ok((Some(flow), told));
                }
                if !flow.sent {
                    flow.sent = true;
                    store(ctx, &flow)?;
                }
                Ok((Some(flow), true))
            })
            .await?;
        if told {
            return Ok(flow);
        }
        self.run_changed(move |ctx| {
            follow_ending(ctx, request)?;
            // Whoever may hold the invitation is refused with its answer.
            let held = ctx.tx.get::<Flow>(FLOW, request.as_bytes())?;
            Ok(held.filter(|flow| flow.sent))
        })
        .await
    }
    /// Store what a step of `began` led to, if that still counts.
    async fn end_step(
        &self,
        began: Flow,
        led_to: impl FnOnce(&mut Ctx<'_>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        self.run_changed(move |ctx| match untouched(ctx, &began)? {
            true => led_to(ctx),
            false => Ok(()),
        })
        .await
    }
    /// Leave `answer` in the exchange of `flow` for its recipient, or read what the other side left.
    ///
    /// Of a link's exchange, `not-found` is no answer before its deadline: the broker keeps the
    /// reservation, and tells the creator of it, before it opens the exchange, and the redeemer hears
    /// there what ended. Only a decline needs no exchange, because the broker says that by itself.
    async fn exchange(
        &self,
        client: &BrokerClient,
        flow: &Flow,
        answer: Option<(Vec<u8>, PrincipalId)>,
    ) -> Result<Option<Vec<u8>>> {
        let JoinProgress {
            space,
            request,
            expires,
            ..
        } = flow.progress;
        let declines = matches!(&answer, Some((payload, _)) if payload == DECLINED);
        let (payload, recipient) = answer.unzip();
        let wait = Duration::from_secs(5);
        let answer = client
            .join_request(space, request, Vec::new(), payload, recipient, wait)
            .await;
        match answer {
            Err(error)
                if error.outcome() == Outcome::NotFound
                    && flow.link.is_some()
                    && !declines
                    && self.now() < expires =>
            {
                Err(crate::link_refusal::unsettled())
            }
            answer => answer,
        }
    }
    async fn advance_join(
        &self,
        client: &BrokerClient,
        kt: Option<&crate::KtSource>,
        mut flow: Flow,
    ) -> Result<()> {
        let began = flow.clone();
        // Freeing a link's ticket is the one step left to do after the exchange lapsed.
        if flow.until() <= self.now() && !matches!(flow.phase, Phase::Refuse { .. }) {
            return self
                .end_step(began, move |ctx| give_up(ctx, &mut flow))
                .await;
        }
        let space = flow.progress.space;
        let request = flow.progress.request;
        match &flow.phase {
            Phase::Redeem => {
                let link = flow.link.ok_or(Outcome::Malformed)?;
                let ask = async {
                    let until = match client.submit_redemption(link).await {
                        Ok(TicketAnswer::Reserved { until }) => Some(until),
                        Ok(TicketAnswer::Consumed { .. }) => None,
                        // The broker may have opened the exchange at an earlier try. It says there,
                        // to this device alone, what became of it since.
                        Err(error) if error.outcome() == Outcome::NotFound => {
                            let wait = Duration::from_secs(5);
                            let (sealed, response) = (Vec::new(), None);
                            let opened = client
                                .join_request(space, request, sealed, response, None, wait)
                                .await?;
                            if opened.is_none() {
                                // It waits for its creator, so the ticket is there. Only the answer
                                // to the redemption says until when.
                                self.run(move |ctx| crate::link_refusal::forget(ctx, request))
                                    .await?;
                                return Err(crate::link_refusal::unsettled());
                            }
                            None
                        }
                        Err(error) => return Err(error),
                    };
                    rtk_env::failpoint!("link.after_redeem")?;
                    Ok(until)
                };
                let until = self
                    .ask_ticket(request, Some(flow.progress.expires), ask)
                    .await?;
                return self
                    .end_step(began, move |ctx| {
                        if let Some(until) = until {
                            flow.progress.expires = crate::link_join::reserved(ctx, link, until)?;
                        }
                        flow.phase = Phase::Invitation;
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Refuse { redemption, next } => {
                let link = redemption.link;
                let ((_, source, level, lapsed), end) = self
                    .run(move |ctx| {
                        let end = crate::link_join::link_end(ctx, link, request)?;
                        Ok((crate::link_join::waiting(ctx, link, request)?, end))
                    })
                    .await?;
                let refuse =
                    client.refuse_ticket(source, level, (**redemption).clone(), 0, !lapsed);
                match self.ask_ticket(request, Some(end), refuse).await {
                    // Once the link ended, there is nothing to free.
                    Err(error) if self.now() < end => return Err(error),
                    _ => {}
                }
                let phase = Phase::Send {
                    recipient: redemption.principal,
                    payload: DECLINED.to_vec(),
                    next: next.clone(),
                };
                return self
                    .end_step(began, move |ctx| {
                        // A person may have said no to a device that was let go without a decision.
                        if crate::link_join::waiting(ctx, link, request)?.3 != lapsed {
                            return Ok(());
                        }
                        flow.phase = phase;
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Consume {
                requester,
                offer,
                consume,
            } => {
                // An Add would be refused by now, so the ticket is not used up for it.
                if offer.consent.statement.expiry <= self.now() {
                    return self
                        .end_step(began, move |ctx| give_up(ctx, &mut flow))
                        .await;
                }
                let (requester, offer) = (*requester, (**offer).clone());
                // A saved offer may be resumed after the roster or mandatory
                // documents changed. Recheck before spending the reservation. What no
                // longer passes is refused where every answer is judged.
                let (going, check) = (flow.clone(), offer.clone());
                let judged = async {
                    self.prepare_introductions(client, kt, space, requester)
                        .await?;
                    self.run(move |ctx| {
                        may_admit(ctx, &going)?;
                        space::link_grant(ctx, &check).map(drop)
                    })
                    .await
                };
                match judged.await {
                    Err(error) if !waits_for_retry(&error) => {
                        return self
                            .end_step(began, move |ctx| {
                                flow.abandon_grant(ctx)?;
                                flow.phase = Phase::Offer { requester };
                                store(ctx, &flow)
                            })
                            .await;
                    }
                    judged => judged?,
                }
                let ask = async {
                    let answer = client.consume_ticket((**consume).clone(), None).await;
                    if answer.is_ok() {
                        rtk_env::failpoint!("link.after_use")?;
                    }
                    answer
                };
                let used = self
                    .ask_ticket(request, Some(flow.progress.expires), ask)
                    .await;
                if matches!(&used, Err(error) if error.outcome() == Outcome::NotAdmitted) {
                    // The reservation ended before its use. Nobody decided against the guest.
                    return self
                        .end_step(began, move |ctx| give_up(ctx, &mut flow))
                        .await;
                }
                used?;
                return self
                    .end_step(began, move |ctx| {
                        may_admit(ctx, &flow)?;
                        let pending = space::admit(ctx, offer)?;
                        flow.phase = Phase::Commit { requester, pending };
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Submit(bytes) => {
                client
                    .join_request(
                        space,
                        request,
                        bytes.clone(),
                        None,
                        None,
                        Duration::from_secs(5),
                    )
                    .await?;
                flow.phase = Phase::Invitation;
            }
            Phase::Send {
                recipient,
                payload,
                next,
            } => {
                self.exchange(client, &flow, Some((payload.clone(), *recipient)))
                    .await?;
                flow.phase = match next {
                    AfterSend::Offer => Phase::Offer {
                        requester: *recipient,
                    },
                    AfterSend::Welcome => Phase::Welcome,
                    AfterSend::Complete => {
                        flow.progress.status = JoinStatus::Admitted;
                        Phase::Done
                    }
                    AfterSend::Declined => {
                        flow.progress.status = JoinStatus::NotAdmitted;
                        Phase::Done
                    }
                    AfterSend::Failed(outcome) => {
                        flow.progress.status = JoinStatus::Failed(outcome.clone());
                        Phase::Done
                    }
                };
            }
            Phase::Invitation | Phase::Offer { .. } | Phase::Welcome => {
                let Some(bytes) = self.exchange(client, &flow, None).await? else {
                    return Ok(());
                };
                if bytes == DECLINED {
                    return self
                        .end_step(began, move |ctx| give_up(ctx, &mut flow))
                        .await;
                }
                let handoff: JoinHandoff = rtk_codec::from_slice(&bytes)?;
                match (&flow.phase, &handoff) {
                    (Phase::Invitation, JoinHandoff::Invitation(invitation, cards)) => {
                        self.meet_inviter(kt, &invitation.statement, cards.clone())
                            .await?;
                    }
                    (Phase::Offer { requester }, JoinHandoff::Offer(_)) => {
                        self.prepare_introductions(client, kt, space, *requester)
                            .await?;
                    }
                    (Phase::Welcome, JoinHandoff::Welcome(welcome))
                        if welcome.invitation.statement.space == space =>
                    {
                        if let Err(error) = self.meet_members(welcome, client, kt).await {
                            if error.outcome() == Outcome::NotAdmitted {
                                flow.progress.waiting = Some(DEVICE_GONE.into());
                                self.run(move |ctx| match untouched(ctx, &began)? {
                                    true => store(ctx, &flow),
                                    false => Ok(()),
                                })
                                .await?;
                                // The Add stands, so the exchange stays open until it lapses.
                                return Err(Outcome::PolicyInputStale.into());
                            }
                            return Err(error);
                        }
                    }
                    _ => {}
                }
                return self
                    .end_step(began, move |ctx| {
                        match (&flow.phase, handoff) {
                            (Phase::Invitation, JoinHandoff::Invitation(invitation, _))
                                if invitation.statement.space == space
                                    && invitation.statement.invitee == ctx.principal()? =>
                            {
                                crate::link_join::expects(&invitation.statement, flow.link)?;
                                match space::consider(ctx, invitation.clone())? {
                                    crate::JoinDecision::Offer(offer) => {
                                        flow.phase = Phase::Send {
                                            recipient: offer.invitation.statement.inviter,
                                            payload: rtk_codec::to_vec(&JoinHandoff::Offer(
                                                *offer,
                                            ))?,
                                            next: AfterSend::Welcome,
                                        };
                                    }
                                    crate::JoinDecision::Held { .. } => {
                                        flow.phase = Phase::Consent(Box::new(invitation))
                                    }
                                    crate::JoinDecision::Declined => {
                                        flow.phase = Phase::Send {
                                            recipient: invitation.statement.inviter,
                                            payload: DECLINED.to_vec(),
                                            next: AfterSend::Declined,
                                        }
                                    }
                                }
                            }
                            (Phase::Offer { requester }, JoinHandoff::Offer(offer))
                                if offer.invitation.statement.space == space
                                    && offer.invitation.statement.invitee == *requester =>
                            {
                                let requester = *requester;
                                crate::link_join::expects(&offer.invitation.statement, flow.link)?;
                                // This device was away until the guest's consent ran out.
                                if flow.link.is_some() && offer.consent.statement.expiry <= ctx.now
                                {
                                    return give_up(ctx, &mut flow);
                                }
                                may_admit(ctx, &flow)?;
                                flow.phase = if flow.link.is_some() {
                                    let grant = space::link_grant(ctx, &offer)?;
                                    let consume = grant
                                        .consumption_request(
                                            ctx.inner.device,
                                            // A join's redemption is reserved once.
                                            0,
                                            ctx.inner.keys().signing(),
                                        )
                                        .map_err(crate::links::mapped)?;
                                    Phase::Consume {
                                        requester,
                                        offer: Box::new(offer),
                                        consume: Box::new(consume),
                                    }
                                } else {
                                    let pending = space::admit(ctx, offer)?;
                                    Phase::Commit { requester, pending }
                                };
                            }
                            (Phase::Welcome, JoinHandoff::Welcome(welcome))
                                if welcome.invitation.statement.space == space =>
                            {
                                space::accept_welcome(ctx, welcome)?;
                                if ctx.tx.exists(OUTDATED, request.as_bytes())? {
                                    crate::space_management::leave(ctx, space)?;
                                    return terminal(ctx, &mut flow, JoinStatus::NotAdmitted);
                                }
                                return terminal(ctx, &mut flow, JoinStatus::Admitted);
                            }
                            (_, JoinHandoff::Declined) => {
                                return give_up(ctx, &mut flow);
                            }
                            _ => return Err(Outcome::Malformed.into()),
                        }
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Commit { requester, pending } => {
                let requester = *requester;
                let pending = *pending;
                match self.outbox_status(pending.commit).await? {
                    // The space moved on while the Add was under way: another commit came first,
                    // or a right changed. The offer still stands, and the broker still holds it.
                    // Answer it again with a fresh view of the space, which refuses it if the
                    // right is gone. A link's ticket is used up by now, so giving up would waste
                    // it. This ends by itself: every turn takes somebody else's commit, and the
                    // offer lapses with the consent in it.
                    crate::OutboxStatus::Failed(Outcome::EpochStale) => {
                        flow.phase = Phase::Offer { requester };
                        return self.end_step(began, move |ctx| store(ctx, &flow)).await;
                    }
                    crate::OutboxStatus::Failed(outcome) => return Err(outcome.into()),
                    _ => {}
                }
                let welcome = self.welcome(pending).await?;
                flow.phase = Phase::Send {
                    recipient: requester,
                    payload: rtk_codec::to_vec(&JoinHandoff::Welcome(welcome))?,
                    next: AfterSend::Complete,
                };
                // The approver is done once its Welcome is durably handed off; only the requester
                // can claim to have accepted it. Preserve a pending status until that send succeeds.
            }
            Phase::Consent(invitation) => {
                let invitation = (**invitation).clone();
                // The link's creator may have taken its yes back while the person thinks it over.
                let over = flow.link.is_some()
                    && self.exchange(client, &flow, None).await?.as_deref() == Some(DECLINED);
                return self
                    .end_step(began, move |ctx| {
                        if over {
                            return give_up(ctx, &mut flow);
                        }
                        if let Some(pending) = accepted(ctx, &invitation)? {
                            let offer = crate::JoinOffer {
                                egress: crate::egress::prepared_for(ctx, &invitation.statement)?,
                                permission: space::journal_permission(
                                    ctx,
                                    &invitation,
                                    &pending.consent,
                                )?,
                                invitation: invitation.clone(),
                                key_package: pending.key_package,
                                consent: pending.consent,
                                certificate: ctx.identity()?.certificate,
                            };
                            flow.phase = Phase::Send {
                                recipient: invitation.statement.inviter,
                                payload: rtk_codec::to_vec(&JoinHandoff::Offer(offer))?,
                                next: AfterSend::Welcome,
                            };
                            return store(ctx, &flow);
                        }
                        let digest = space::invitation_digest(&invitation)?;
                        if space::in_airlock(ctx, space, &digest)? {
                            return Ok(());
                        }
                        // It was declined there, or its time ran out: the other side goes on
                        // without this device.
                        flow.phase = Phase::Send {
                            recipient: invitation.statement.inviter,
                            payload: DECLINED.to_vec(),
                            next: AfterSend::Declined,
                        };
                        store(ctx, &flow)
                    })
                    .await;
            }
            Phase::Done => return Ok(()),
        }
        self.end_step(began, move |ctx| {
            if matches!(flow.phase, Phase::Done) {
                let status = flow.progress.status.clone();
                terminal(ctx, &mut flow, status)
            } else {
                store(ctx, &flow)
            }
        })
        .await
    }
}

/// What somebody reads whose join waits for the broker to say `not-found` again
/// (`link_refusal`).
const TICKET_UNSETTLED: &str =
    "the link's server, which did not find the link or was too slow to look it up";
/// What a guest reads that did its part. Its creator may be waiting for the server.
const USE_PENDING: &str =
    "the link's creator, who lets this device in once the server has confirmed the use of the link";
/// The same after a few tries. Only the exchange's deadline ends it then, or the person.
const TICKET_MAY_BE_GONE: &str = "the link's server, which again and again did not find the link or was too slow to look it up; this device goes on trying until the deadline, and `rtk request cancel` stops it; if the link ended or was used up, ask for a new one";
/// What the creator of a link reads that may let nobody in at the moment.
const INVITE_WITHHELD: &str = "this device's right to invite, which is withheld while a recovery of your identity can be objected to, or while the device is below what the space asks of whoever invites";
/// What somebody reads whose join waits because the space holds a device the log no longer lists.
const DEVICE_GONE: &str = "the space to remove a device that one of its members no longer has; if this request ends before that, ask to join again afterwards";

/// What a step of a join exchange lacks when an input of it is out of date.
fn waits_for(phase: &Phase) -> &'static str {
    match phase {
        Phase::Redeem => {
            "the key-transparency log to show this device, by which the link's creator knows it"
        }
        Phase::Invitation | Phase::Consent(_) => {
            "the key-transparency log's word on the device that invites"
        }
        Phase::Welcome => "the key-transparency log's word on the members of the space",
        Phase::Offer { .. } | Phase::Consume { .. } => {
            "the key-transparency log's word on the newcomer and the members; the view of the space names members nobody new can be introduced to"
        }
        _ => "a current view of the org's authority",
    }
}

/// Whether a step of a join exchange that failed leaves it pending, to be taken again at the next
/// tick until the exchange lapses: the broker or the network was not there, an input has not
/// arrived, or this endpoint's own storage or runtime failed, which says nothing about the
/// exchange (it is not declined, and the other side is not told so). Any other outcome ends it.
fn waits_for_retry(error: &crate::SdkError) -> bool {
    !crate::receive::item_error(error)
        || matches!(
            error.outcome(),
            Outcome::DurablyQueued
                | Outcome::TargetUnavailable
                | Outcome::TimedOut
                | Outcome::Overloaded
                | Outcome::OutcomeUnknown { .. }
                | Outcome::PolicyInputStale
                | Outcome::CasConflict
        )
}

/// One owned polling task for an endpoint's durable exchanges. Dropping it stops that task;
/// `close` also observes task completion. Stored work survives either shutdown.
pub struct JoinDriver {
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}
impl JoinDriver {
    /// Reacquire the service's current client on every tick, and where it reads KT when an
    /// exchange needs an entry. An unavailable session pauses polling; replacing a session does
    /// not strand the endpoint's durable exchanges.
    pub fn start<F, Fut>(endpoint: Endpoint, mut client: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Option<(Arc<BrokerClient>, Option<crate::KtSource>)>>
            + Send,
    {
        let (stop, mut receiver) = watch::channel(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = tick.tick() => {
                        tokio::select! {
                            _ = receiver.changed() => break,
                            result = async {
                                match client().await {
                                    Some((client, kt)) => endpoint.drive_joins(&client, kt.as_ref()).await,
                                    None => Ok(()),
                                }
                            } => if let Err(error) = result {
                                tracing::warn!(outcome = %error.outcome(), "join progress could not be stored");
                            }
                        }
                    }
                }
            }
        });
        Self { stop, tasks }
    }
    pub async fn close(mut self) {
        let _ = self.stop.send(true);
        while self.tasks.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdkError;

    /// A join exchange ends for a verdict on it and waits through a fault of this endpoint's own
    /// storage or runtime, which is no verdict: the next tick takes the step again.
    #[test]
    fn a_fault_of_this_endpoint_leaves_a_join_pending_and_a_verdict_ends_it() {
        let waits = [
            SdkError::Store(rtk_store::StoreError::Backend("medium".into())),
            SdkError::Store(rtk_store::StoreError::Invalid(
                "stored join-flow record does not decode".into(),
            )),
            SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Corrupt)),
            SdkError::Failpoint("endpoint.apply_delivery".into()),
            SdkError::Outcome(Outcome::TargetUnavailable),
            SdkError::Outcome(Outcome::PolicyInputStale),
        ];
        for error in waits {
            assert!(waits_for_retry(&error), "{error}");
        }
        let ends = [
            SdkError::Outcome(Outcome::PolicyDenied),
            SdkError::Outcome(Outcome::NotAdmitted),
            SdkError::Outcome(Outcome::Malformed),
        ];
        for error in ends {
            assert!(!waits_for_retry(&error), "{error}");
        }
    }
}
