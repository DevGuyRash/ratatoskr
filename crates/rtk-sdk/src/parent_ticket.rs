//! Tickets a parent principal gets for its agents (PRD §4.2).
//!
//! A principal that doesn't hold its organization's identity authority asks for the ticket with a
//! statement its device signs. The authority issues it in the parent's name and returns the bearer
//! token sealed to the key the statement names. Whoever carries the two sees neither.
//!
//! An agent that a text led astray can be such a parent. Its organization therefore counts a member
//! with everybody it brought in, over all generations, as one family with one limit, and an agent
//! adds agents only where whoever added it allowed that.
use crate::endpoint::{Ctx, Endpoint};
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_crypto::X25519Public;
use rtk_env::log::{Step, note};
pub use rtk_identity::{
    AgentTicketRefusal, AgentTicketRequest, AgentTicketRules, MayAddAgents, OpenTicket,
    OpenTickets, OpenTicketsRequest,
};
use rtk_identity::{EnrollmentTicket, EnrollmentTicketId, LinkApproval, TicketGrant, TicketIssuer};
use rtk_proto::{PrincipalKind, Signed};
use rtk_types::{DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// The tickets an authority issued to a family, by family and recipient, until they lapse.
const ISSUED: &str = "parent-ticket";
/// Whose agent a ticket makes and what that agent may do, until it is redeemed.
const ADDS: &str = "agent-ticket-adds";
/// Which members of an organization may add agents.
const RULES: &[u8] = b"agent-ticket-rules";

/// What a ticket makes of its agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedAgent {
    pub agent_of: Option<PrincipalId>,
    pub may_add_agents: bool,
    /// The device of `agent_of` that asked for the ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked_by: Option<DeviceId>,
}

/// What the ticket `id` makes of its agent. It redeems once.
pub(crate) fn added(ctx: &Ctx<'_>, id: EnrollmentTicketId) -> Result<AddedAgent> {
    let added = ctx.tx.get::<AddedAgent>(ADDS, &id.0)?.unwrap_or_default();
    ctx.tx.delete(ADDS, &id.0)?;
    Ok(added)
}

/// The ticket `id` ends: it makes nobody's agent and frees its place in the family.
pub(crate) fn forget(ctx: &Ctx<'_>, id: EnrollmentTicketId) -> Result<()> {
    ctx.tx.delete(ADDS, &id.0)
}

/// Whether `parent` and its `device` may have an agent let in now.
fn lets_in(ctx: &Ctx<'_>, parent: PrincipalId, device: DeviceId) -> Result<bool> {
    let trust = &ctx.inner.trust;
    Ok(
        !crate::identity_journal::ended(ctx.tx, trust, ctx.now, parent)?
            && crate::receive::verdict(crate::facts::device_key(
                ctx.tx, ctx.now, trust, parent, device,
            ))?
            .is_ok()
            && !crate::identity_journal::withholds_high_risk(ctx, parent, device)?,
    )
}

/// Whether whoever `ticket` rests on still stands: its issuer, the member whose agent it makes and
/// the device of that member that asked for it (§4.2, §4.7).
pub(crate) fn stands(ctx: &Ctx<'_>, ticket: &EnrollmentTicket) -> Result<bool> {
    let added = ctx
        .tx
        .get::<AddedAgent>(ADDS, &ticket.id.0)?
        .unwrap_or_default();
    if let TicketIssuer::Principal(issuer) = ticket.issuer
        && crate::identity_journal::ended(ctx.tx, &ctx.inner.trust, ctx.now, issuer)?
    {
        return Ok(false);
    }
    match (added.agent_of, added.asked_by) {
        (Some(parent), Some(device)) => lets_in(ctx, parent, device),
        (Some(parent), None) => Ok(!crate::identity_journal::ended(
            ctx.tx,
            &ctx.inner.trust,
            ctx.now,
            parent,
        )?),
        (None, _) => Ok(true),
    }
}

/// The tickets of this authority that nobody used and that haven't lapsed. A link's own are ended
/// with the link.
fn open(ctx: &Ctx<'_>) -> Result<Vec<OpenTicket>> {
    let mut open = Vec::new();
    for (_, ticket) in ctx
        .tx
        .scan::<EnrollmentTicket>(kind::ENROLLMENT_TICKET, &[])?
    {
        if ticket.is_used()
            || ticket.expiry <= ctx.now
            || ctx.tx.exists(kind::TICKET_REDEEMED, &ticket.id.0)?
            || crate::link_enroll::behind_link(ctx, ticket.id)?
        {
            continue;
        }
        open.push(OpenTicket {
            id: ticket.id,
            mode: ticket.mode,
            parent: ctx
                .tx
                .get::<AddedAgent>(ADDS, &ticket.id.0)?
                .and_then(|added| added.agent_of),
            issued_at: ticket.issued_at,
            expires: ticket.expiry,
            stands: stands(ctx, &ticket)?,
        });
    }
    open.sort_by_key(|ticket| ticket.issued_at);
    Ok(open)
}

/// Who came in through whom, whoever still belongs to the organization. Even a removed agent
/// connects its children to the original family.
fn descent(ctx: &Ctx<'_>) -> Result<rtk_identity::AgentFamilies> {
    let mut families = rtk_identity::AgentFamilies::default();
    for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])? {
        families.record(&facts.credential.statement, None);
    }
    Ok(families)
}

/// The same with the members of now. `lapsed` takes in those whose credential ran out, who can
/// renew it and come back.
fn families(ctx: &Ctx<'_>, lapsed: bool) -> Result<rtk_identity::AgentFamilies> {
    let authority = ctx.identity()?.authority.key;
    let roster = crate::org_reissue::credentials(ctx, authority, true)?;
    let mut families = descent(ctx)?;
    for member in roster.issued.into_iter().chain(roster.strangers) {
        let since = (lapsed || member.credential.expiry > ctx.now).then_some(member.enrolled_at);
        families.record(&member.credential, since);
    }
    Ok(families)
}

impl Endpoint {
    /// Ask this principal's organization for a ticket for an agent of its own.
    pub async fn request_agent_ticket(
        &self,
        recipient: X25519Public,
        may_add_agents: bool,
    ) -> Result<Signed<AgentTicketRequest>> {
        self.run(move |ctx| {
            crate::identity_journal::require_high_risk(ctx)?;
            Ok(Signed::sign(
                AgentTicketRequest {
                    parent: ctx.principal()?,
                    device: ctx.inner.device,
                    recipient,
                    may_add_agents,
                    asked_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// Ask this principal's organization which tickets for its agents are still open, and have
    /// `withdraw` end.
    pub async fn request_open_tickets(
        &self,
        withdraw: Option<EnrollmentTicketId>,
    ) -> Result<Signed<OpenTicketsRequest>> {
        self.run(move |ctx| {
            Ok(Signed::sign(
                OpenTicketsRequest {
                    parent: ctx.principal()?,
                    device: ctx.inner.device,
                    withdraw,
                    asked_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// At the organization's identity authority: every ticket that is still open, for its operator.
    pub async fn open_tickets(&self) -> Result<Vec<OpenTicket>> {
        self.run(|ctx| open(ctx)).await
    }

    /// At the organization's identity authority: answer a member about the tickets for its agents
    /// and theirs, and end the one it names. It learns nothing of any other.
    pub async fn answer_open_tickets(
        &self,
        request: Signed<OpenTicketsRequest>,
    ) -> Result<OpenTickets> {
        self.run_changed(move |ctx| {
            let asked = &request.statement;
            let denied = || SdkError::Outcome(Outcome::NotAdmitted);
            let trust = &ctx.inner.trust;
            let key = crate::facts::device_key(ctx.tx, ctx.now, trust, asked.parent, asked.device)?;
            request.verify(&key).map_err(|_| denied())?;
            if crate::identity_journal::ended(ctx.tx, trust, ctx.now, asked.parent)? {
                return Err(denied());
            }
            if !asked.is_fresh(ctx.now) {
                return Err(Outcome::PolicyInputStale.into());
            }
            let descent = descent(ctx)?;
            let theirs = |parent: Option<PrincipalId>| {
                parent.is_some_and(|id| descent.includes(asked.parent, id))
            };
            let mut answer = OpenTickets::default();
            if let Some(id) = asked.withdraw {
                let used = ctx
                    .tx
                    .get::<([u8; 32], LinkApproval)>(kind::TICKET_REDEEMED, &id.0)?
                    .map(|(_, approval)| approval.credential.statement);
                let parent = match &used {
                    Some(member) => member.agent_of,
                    None => ctx
                        .tx
                        .get::<AddedAgent>(ADDS, &id.0)?
                        .and_then(|added| added.agent_of),
                };
                if !theirs(parent) {
                    return Err(Outcome::NotFound.into());
                }
                answer.used_by = crate::identity_ticket::cancel(ctx, id)?;
                if answer.used_by.is_none() {
                    note!(
                        Info,
                        Step::Enrollment,
                        "a member withdrew an invitation for an agent",
                        principal = asked.parent,
                        device = asked.device
                    );
                }
            }
            answer.open = open(ctx)?;
            answer.open.retain(|ticket| theirs(ticket.parent));
            Ok(answer)
        })
        .await
    }

    /// At the organization's identity authority: end the open tickets for agents of `principal`
    /// that were issued from `since` on. Returns how many there were.
    pub async fn withdraw_tickets_for(
        &self,
        principal: PrincipalId,
        since: Option<Timestamp>,
    ) -> Result<usize> {
        self.run_changed(move |ctx| {
            let mut ended = 0;
            for ticket in open(ctx)? {
                if ticket.parent == Some(principal)
                    && since.is_none_or(|since| ticket.issued_at >= since)
                    && crate::identity_ticket::cancel(ctx, ticket.id)?.is_none()
                {
                    ended += 1;
                }
            }
            if ended > 0 {
                note!(
                    Info,
                    Step::Enrollment,
                    "withdrew the open invitations for agents of a member",
                    principal,
                    tickets = ended
                );
            }
            Ok(ended)
        })
        .await
    }

    /// Take the operator's choice of who adds agents.
    pub async fn configure_agent_tickets(&self, rules: AgentTicketRules) -> Result<()> {
        self.run(move |ctx| {
            if ctx.tx.get::<AgentTicketRules>(kind::SINGLETON, RULES)? == Some(rules) {
                return Ok(());
            }
            ctx.tx.put(kind::SINGLETON, RULES, &rules)
        })
        .await
    }

    /// At the organization's identity authority: a ticket for an agent the operator adds. Without
    /// `added.agent_of` it is nobody's agent.
    pub async fn issue_operators_agent_ticket(
        &self,
        recipient: X25519Public,
        lifetime: Option<DurationMs>,
        added: AddedAgent,
    ) -> Result<TicketGrant> {
        self.run(move |ctx| {
            let (kind, custody) = (PrincipalKind::Agent, KeyCustody::PrincipalHeld);
            let grant =
                crate::identity_ticket::issue(ctx, recipient, kind, custody, lifetime, None)?;
            ctx.tx.put(ADDS, &grant.ticket.id.0, &added)?;
            Ok(grant)
        })
        .await
    }

    /// At the organization's identity authority: the members that came in through `principal`, over
    /// all generations, from `since` on. A restored authority that hasn't met everybody yet and a
    /// removal under way leave the answer open.
    pub async fn agents_through(
        &self,
        principal: PrincipalId,
        since: Option<Timestamp>,
    ) -> Result<Vec<PrincipalId>> {
        self.run(move |ctx| {
            Ok(families(ctx, true)?
                .live(principal)
                .filter(|(_, added)| since.is_none_or(|since| *added >= since))
                .map(|(agent, _)| agent)
                .collect())
        })
        .await
    }

    /// At the organization's identity authority: issue the ticket a member's device asked for. It
    /// is for an agent, lasts 24 hours and names its parent.
    pub async fn issue_agent_ticket(
        &self,
        request: Signed<AgentTicketRequest>,
    ) -> Result<std::result::Result<TicketGrant, AgentTicketRefusal>> {
        self.run_changed(move |ctx| {
            let asked = &request.statement;
            let key = crate::facts::device_key(
                ctx.tx,
                ctx.now,
                &ctx.inner.trust,
                asked.parent,
                asked.device,
            )?;
            request
                .verify(&key)
                .map_err(|_| SdkError::Outcome(Outcome::NotAdmitted))?;
            let org = ctx.identity()?.credential.statement.org;
            let parent = crate::facts::load(ctx.tx, asked.parent)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?
                .credential
                .statement;
            if parent.org != org
                || parent.expiry <= ctx.now
                || !lets_in(ctx, asked.parent, asked.device)?
            {
                return Err(Outcome::NotAdmitted.into());
            }
            if !asked.is_fresh(ctx.now) {
                return Err(Outcome::PolicyInputStale.into());
            }
            let rules: AgentTicketRules = ctx.tx.get(kind::SINGLETON, RULES)?.unwrap_or_default();
            if let Err(refusal) = rules.permits(&parent) {
                return Ok(Err(refusal));
            }
            let families = families(ctx, false)?;
            let family = families.root(asked.parent);
            let at = [family.as_bytes().as_slice(), &asked.recipient.to_bytes()].concat();
            if ctx.tx.exists(ISSUED, &at)? {
                return Err(Outcome::CasConflict.into());
            }
            let held = ctx
                .tx
                .scan::<(Timestamp, EnrollmentTicketId)>(ISSUED, family.as_bytes())?;
            let (mut today, mut unused) = (0, 0);
            for (key, (lapses, ticket)) in held {
                if lapses <= ctx.now {
                    ctx.tx.delete(ISSUED, &key)?;
                    ctx.tx.delete(ADDS, &ticket.0)?;
                } else {
                    today += 1;
                    unused += usize::from(ctx.tx.exists(ADDS, &ticket.0)?);
                }
            }
            if let Err(refusal) = rules.capacity(today, unused, families.live(family).count()) {
                return Ok(Err(refusal));
            }
            let mut grant = crate::identity_ticket::issue(
                ctx,
                asked.recipient,
                PrincipalKind::Agent,
                KeyCustody::PrincipalHeld,
                None,
                None,
            )?;
            grant.ticket.issuer = TicketIssuer::Principal(asked.parent);
            ctx.tx
                .put(kind::ENROLLMENT_TICKET, &grant.ticket.id.0, &grant.ticket)?;
            ctx.tx
                .put(ISSUED, &at, &(grant.ticket.expiry, grant.ticket.id))?;
            let added = AddedAgent {
                agent_of: Some(asked.parent),
                may_add_agents: asked.may_add_agents,
                asked_by: Some(asked.device),
            };
            ctx.tx.put(ADDS, &grant.ticket.id.0, &added)?;
            Ok(Ok(grant))
        })
        .await
    }
}
