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
use rtk_crypto::{KeyClass, StatementClass, X25519Public};
use rtk_identity::{EnrollmentTicketId, TicketGrant, TicketIssuer};
use rtk_proto::{PrincipalKind, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, HasOutcome, KeyCustody, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The tickets an authority issued to a family, by family and recipient, until they lapse.
const ISSUED: &str = "parent-ticket";
/// Whose agent a ticket makes and what that agent may do, until it is redeemed.
const ADDS: &str = "agent-ticket-adds";
/// Which members of an organization may add agents.
const RULES: &[u8] = b"agent-ticket-rules";
/// How old a request may be. Shorter than any ticket's lifetime, so a repeated one is still known.
const FRESH: DurationMs = DurationMs::from_mins(10);

/// Which members add agents of their own without the operator, and how many (§4.2). The operator of
/// the organization's identity authority sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct AgentTicketRules {
    pub from: MayAddAgents,
    /// The most tickets a family gets in the lifetime of one, which is a day.
    pub per_day: u32,
    /// The most agents a family has at once, tickets it can still use included.
    pub live: u32,
}
impl Default for AgentTicketRules {
    fn default() -> Self {
        Self {
            from: MayAddAgents::PeopleAndAllowedAgents,
            per_day: 16,
            live: 64,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MayAddAgents {
    /// Nobody but the operator.
    Operator,
    People,
    /// Of the agents, those whose parent allowed it when it added them.
    PeopleAndAllowedAgents,
}

/// Why a member gets no ticket for an agent, and who can change that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentTicketRefusal {
    OperatorAdds,
    PeopleAdd,
    NotAllowed,
    Day(u32),
    Live(u32),
}
impl HasOutcome for AgentTicketRefusal {
    fn outcome(&self) -> Outcome {
        match self {
            Self::OperatorAdds | Self::PeopleAdd | Self::NotAllowed => Outcome::PolicyDenied,
            Self::Day(_) | Self::Live(_) => Outcome::Overloaded,
        }
    }
}
impl std::fmt::Display for AgentTicketRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperatorAdds => f.write_str(
                "in this organization only its operator adds agents. Ask the operator for an invitation. They can change this with `from` under `[agent-tickets]` in the daemon.toml of their daemon",
            ),
            Self::PeopleAdd => f.write_str(
                "in this organization people add agents and agents do not. The operator can change this with `from` under `[agent-tickets]` in the daemon.toml of their daemon",
            ),
            Self::NotAllowed => f.write_str(
                "this agent may not add agents. Only whoever adds an agent allows that, with `rtk enroll --issue-ticket --may-add-agents`. A person or the operator can add the new agent instead",
            ),
            Self::Day(limit) => write!(
                f,
                "you and all agents that came in through you got {limit} invitations within a day, which is the limit. The operator can change it with `per-day` under `[agent-tickets]` in the daemon.toml of their daemon",
            ),
            Self::Live(limit) => write!(
                f,
                "{limit} agents came in through you and your agents, which is the limit. The operator can expel some or change the limit with `live` under `[agent-tickets]` in the daemon.toml of their daemon",
            ),
        }
    }
}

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

/// `principal` and whoever it came in through, up to the one its organization let in.
fn ancestry(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Vec<PrincipalId>> {
    let (mut line, mut seen) = (vec![principal], BTreeSet::from([principal]));
    let mut next = principal;
    while let Some(parent) =
        crate::facts::load(ctx.tx, next)?.and_then(|facts| facts.credential.statement.agent_of)
        && seen.insert(parent)
    {
        line.push(parent);
        next = parent;
    }
    Ok(line)
}

/// The agents that came in through `principal`, over all generations, and are still members.
fn descendants(ctx: &Ctx<'_>, principal: PrincipalId) -> Result<Vec<(PrincipalId, Timestamp)>> {
    let authority = ctx.identity()?.authority.key;
    let roster = crate::org_reissue::credentials(ctx, authority, true)?;
    let mut agents = Vec::new();
    for member in roster.issued.into_iter().chain(roster.strangers) {
        let id = member.credential.principal_id;
        if id != principal
            && member.credential.expiry > ctx.now
            && ancestry(ctx, id)?.contains(&principal)
        {
            agents.push((id, member.enrolled_at));
        }
    }
    Ok(agents)
}

/// A device of `parent` asks its organization for a ticket for one agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTicketRequest {
    pub parent: PrincipalId,
    pub device: DeviceId,
    /// The bearer token is sealed to this key. Each request brings a new one.
    pub recipient: X25519Public,
    /// Whether the agent may add agents of its own.
    pub may_add_agents: bool,
    pub asked_at: Timestamp,
}
impl Statement for AgentTicketRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.agent-ticket-request/1", KeyClass::Device)
    }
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
            Ok(descendants(ctx, principal)?
                .into_iter()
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
            let person = parent.kind == PrincipalKind::Human;
            let refusal = match rules.from {
                MayAddAgents::Operator => Some(AgentTicketRefusal::OperatorAdds),
                _ if person => None,
                MayAddAgents::People => Some(AgentTicketRefusal::PeopleAdd),
                MayAddAgents::PeopleAndAllowedAgents if parent.may_add_agents => None,
                MayAddAgents::PeopleAndAllowedAgents => Some(AgentTicketRefusal::NotAllowed),
            };
            if let Some(refusal) = refusal {
                return Ok(Err(refusal));
            }
            let family = ancestry(ctx, asked.parent)?
                .last()
                .copied()
                .unwrap_or(asked.parent);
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
            if today >= rules.per_day as usize {
                return Ok(Err(AgentTicketRefusal::Day(rules.per_day)));
            }
            if descendants(ctx, family)?.len() + unused >= rules.live as usize {
                return Ok(Err(AgentTicketRefusal::Live(rules.live)));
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
