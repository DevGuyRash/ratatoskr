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
pub use rtk_identity::{AgentTicketRefusal, AgentTicketRequest, AgentTicketRules, MayAddAgents};
use rtk_identity::{EnrollmentTicketId, TicketGrant, TicketIssuer};
use rtk_proto::{PrincipalKind, Signed};
use rtk_types::{DurationMs, KeyCustody, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// The tickets an authority issued to a family, by family and recipient, until they lapse.
const ISSUED: &str = "parent-ticket";
/// Whose agent a ticket makes and what that agent may do, until it is redeemed.
const ADDS: &str = "agent-ticket-adds";
/// Which members of an organization may add agents.
const RULES: &[u8] = b"agent-ticket-rules";
/// How old a request may be. Shorter than any ticket's lifetime, so a repeated one is still known.
const FRESH: DurationMs = DurationMs::from_mins(10);

/// What a ticket makes of its agent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedAgent {
    pub agent_of: Option<PrincipalId>,
    pub may_add_agents: bool,
}

/// What the ticket `id` makes of its agent. It redeems once.
pub(crate) fn added(ctx: &Ctx<'_>, id: EnrollmentTicketId) -> Result<AddedAgent> {
    let added = ctx.tx.get::<AddedAgent>(ADDS, &id.0)?.unwrap_or_default();
    ctx.tx.delete(ADDS, &id.0)?;
    Ok(added)
}

fn families(ctx: &Ctx<'_>) -> Result<rtk_identity::AgentFamilies> {
    let authority = ctx.identity()?.authority.key;
    let roster = crate::org_reissue::credentials(ctx, authority, true)?;
    let mut families = rtk_identity::AgentFamilies::default();
    // Even a removed agent connects its children to the original family.
    for (_, facts) in ctx.tx.scan::<crate::PrincipalFacts>(kind::PEER, &[])? {
        families.record(&facts.credential.statement, None);
    }
    for member in roster.issued.into_iter().chain(roster.strangers) {
        let since = (member.credential.expiry > ctx.now).then_some(member.enrolled_at);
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
            Ok(families(ctx)?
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
                || crate::departure::expelled(ctx.tx, &ctx.inner.trust, ctx.now, asked.parent)?
                || crate::identity_journal::withholds_high_risk(ctx, asked.parent, asked.device)?
            {
                return Err(Outcome::NotAdmitted.into());
            }
            if !asked.asked_at.is_fresh(ctx.now, FRESH) {
                return Err(Outcome::PolicyInputStale.into());
            }
            let rules: AgentTicketRules = ctx.tx.get(kind::SINGLETON, RULES)?.unwrap_or_default();
            if let Err(refusal) = rules.permits(&parent) {
                return Ok(Err(refusal));
            }
            let families = families(ctx)?;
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
            };
            ctx.tx.put(ADDS, &grant.ticket.id.0, &added)?;
            Ok(Ok(grant))
        })
        .await
    }
}
