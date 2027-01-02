//! Family membership and authorization of parent-issued agent tickets (PRD §4.2).
use crate::{EnrollmentMode, EnrollmentTicketId};
use rtk_crypto::{KeyClass, StatementClass, X25519Public};
use rtk_proto::{PrincipalCredential, PrincipalKind, Statement};
use rtk_types::{DeviceId, DurationMs, HasOutcome, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
impl AgentTicketRequest {
    /// Both authorities accept requests for less than a ticket's lifetime so a repeat is still known.
    pub fn is_fresh(&self, now: Timestamp) -> bool {
        self.asked_at.is_fresh(now, DurationMs::from_mins(10))
    }
}
impl Statement for AgentTicketRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.agent-ticket-request/1", KeyClass::Device)
    }
}

/// A ticket nobody has used and that hasn't lapsed (§4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTicket {
    pub id: EnrollmentTicketId,
    pub mode: EnrollmentMode,
    /// The member whose agent it makes.
    pub parent: Option<PrincipalId>,
    pub issued_at: Timestamp,
    pub expires: Timestamp,
    /// Whether it would admit somebody now: the member it is for and the device that asked for it
    /// still stand.
    pub stands: bool,
}

/// What an authority answers about open tickets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTickets {
    pub open: Vec<OpenTicket>,
    /// Who came in with the ticket that was to be withdrawn, before it was.
    pub used_by: Option<PrincipalId>,
}

/// A device of `parent` asks which tickets for agents of that member, or of agents that came in
/// through it, are still open. With `withdraw` that one ends first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenTicketsRequest {
    pub parent: PrincipalId,
    pub device: DeviceId,
    pub withdraw: Option<EnrollmentTicketId>,
    pub asked_at: Timestamp,
}
impl OpenTicketsRequest {
    pub fn is_fresh(&self, now: Timestamp) -> bool {
        self.asked_at.is_fresh(now, DurationMs::from_mins(10))
    }
}
impl Statement for OpenTicketsRequest {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.open-tickets-request/1", KeyClass::Device)
    }
}

impl AgentTicketRules {
    pub fn permits(&self, parent: &PrincipalCredential) -> Result<(), AgentTicketRefusal> {
        match self.from {
            MayAddAgents::Operator => Err(AgentTicketRefusal::OperatorAdds),
            _ if parent.kind == PrincipalKind::Human => Ok(()),
            MayAddAgents::People => Err(AgentTicketRefusal::PeopleAdd),
            MayAddAgents::PeopleAndAllowedAgents if parent.may_add_agents => Ok(()),
            MayAddAgents::PeopleAndAllowedAgents => Err(AgentTicketRefusal::NotAllowed),
        }
    }

    /// A ticket reserves a live place until it expires or its agent takes that place.
    pub fn capacity(
        &self,
        today: usize,
        unused: usize,
        live: usize,
    ) -> Result<(), AgentTicketRefusal> {
        if today >= self.per_day as usize {
            Err(AgentTicketRefusal::Day(self.per_day))
        } else if live.saturating_add(unused) >= self.live as usize {
            Err(AgentTicketRefusal::Live(self.live))
        } else {
            Ok(())
        }
    }
}

/// Include ended parents in the line of descent, but count only current members.
#[derive(Default)]
pub struct AgentFamilies(BTreeMap<PrincipalId, (PrincipalId, Option<Timestamp>)>);

impl AgentFamilies {
    pub fn record(&mut self, member: &PrincipalCredential, active_since: Option<Timestamp>) {
        self.link(member.principal_id, member.agent_of, active_since);
    }

    /// As [`Self::record`], for whoever holds only the line of descent.
    pub fn link(
        &mut self,
        member: PrincipalId,
        agent_of: Option<PrincipalId>,
        active_since: Option<Timestamp>,
    ) {
        if let Some(parent) = agent_of {
            self.0.insert(member, (parent, active_since));
        }
    }

    fn ancestors(&self, mut id: PrincipalId) -> impl Iterator<Item = PrincipalId> + '_ {
        let mut seen = BTreeSet::from([id]);
        std::iter::from_fn(move || {
            id = self.0.get(&id)?.0;
            seen.insert(id).then_some(id)
        })
    }

    pub fn root(&self, id: PrincipalId) -> PrincipalId {
        self.ancestors(id).last().unwrap_or(id)
    }

    /// Whether `id` is `parent`, or came in through it over any number of generations.
    pub fn includes(&self, parent: PrincipalId, id: PrincipalId) -> bool {
        id == parent || self.ancestors(id).any(|held| held == parent)
    }

    pub fn live(&self, parent: PrincipalId) -> impl Iterator<Item = (PrincipalId, Timestamp)> + '_ {
        self.0.iter().filter_map(move |(&id, &(_, since))| {
            let since = since?;
            self.ancestors(id)
                .any(|p| p == parent)
                .then_some((id, since))
        })
    }
}
