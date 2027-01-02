//! An agent brought in by a member instead of the operator (PRD §4.2: "an operator or parent
//! principal issues").
//!
//! A member that doesn't hold its organization's identity authority asks for the ticket the way an
//! enrollment travels: its device signs, the broker relays, and the authority's daemon issues. An
//! authority with its own log answers through the broker's native enrollment channel.
use crate::endpoint::EndpointRuntime;
use crate::ops::domain;
use crate::{Error, Result};
use rtk_api::dto::Rce;
use rtk_identity::{EnrollmentTicketId, TicketGrant};
use rtk_proto::Signed;
use rtk_sdk::{
    AgentTicketRefusal, AgentTicketRequest, OpenTickets, OpenTicketsRequest, TicketHandoff,
};
use rtk_types::{DurationMs, HasOutcome, Outcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The authority asks its broker every two seconds.
const ANSWER: DurationMs = DurationMs::from_secs(15);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Relayed {
    AgentTicket(Rce<Signed<AgentTicketRequest>>),
    OpenTickets(Rce<Signed<OpenTicketsRequest>>),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Answer {
    Ticket(Rce<TicketGrant>),
    Open(Rce<OpenTickets>),
    Refused(String),
    /// The organization's rules for members that add agents stand against it.
    NotGiven(AgentTicketRefusal),
}

/// As for recovery registration, the pinned log identifies the authority.
pub(crate) fn separate(runtime: &EndpointRuntime) -> bool {
    runtime.enrollment().is_ok()
        && runtime.endpoint().kt_trust().log_key.name() != rtk_broker::KT_KEY_NAME
}

/// Have `parent`'s organization issue a ticket whose bearer token only `recipient` opens.
pub(crate) async fn request(
    parent: &EndpointRuntime,
    recipient: rtk_crypto::X25519Public,
    may_add_agents: bool,
) -> Result<TicketGrant> {
    let asked = parent
        .endpoint()
        .request_agent_ticket(recipient, may_add_agents)
        .await
        .map_err(domain)?;
    if separate(parent) {
        return crate::roles::enrollment::agent_ticket(parent, asked).await;
    }
    let asked = Relayed::AgentTicket(
        Rce::new(&asked).map_err(|_| Error::malformed("agent ticket request"))?,
    );
    let answer = crate::identity::relay(parent, &asked, ANSWER).await?;
    match serde_json::from_value(answer) {
        Ok(Answer::Ticket(grant)) => grant
            .decode()
            .map_err(|_| Error::malformed("identity authority answer")),
        Ok(Answer::Refused(outcome)) => Err(Error::refused(
            outcome.parse().unwrap_or(Outcome::NotAdmitted),
            "the organization's identity authority did not issue a ticket for a further agent",
        )),
        Ok(Answer::NotGiven(refusal)) => Err(Error::Explained {
            outcome: refusal.outcome(),
            reason: refusal.to_string(),
        }),
        Ok(Answer::Open(_)) => Err(Error::malformed("identity authority answer")),
        // An authority of an earlier release knows no such request.
        Err(_) => Err(Error::refused(
            Outcome::NotAdmitted,
            "the organization's identity authority issues tickets to its operator alone",
        )),
    }
}

/// The same for an agent on this machine, whose daemon opens the token itself.
pub(crate) async fn for_agent(parent: &EndpointRuntime) -> Result<TicketHandoff> {
    let recipient = rtk_crypto::X25519Secret::generate(&mut rand_core::OsRng);
    let grant = request(parent, recipient.public_key(), false).await?;
    TicketHandoff::open(grant, &recipient).map_err(domain)
}

/// The tickets nobody used yet, after `withdraw` ended: at the identity authority all of them, for
/// its operator, and elsewhere those for agents of this member and for theirs.
pub(crate) async fn open(
    runtime: &EndpointRuntime,
    withdraw: Option<EnrollmentTicketId>,
) -> Result<OpenTickets> {
    let endpoint = runtime.endpoint();
    if crate::identity::org_authority(runtime).await.is_ok() {
        let used_by = match withdraw {
            Some(id) => endpoint
                .cancel_enrollment_ticket(id)
                .await
                .map_err(domain)?,
            None => None,
        };
        return Ok(OpenTickets {
            open: endpoint.open_tickets().await.map_err(domain)?,
            used_by,
        });
    }
    let asked = endpoint
        .request_open_tickets(withdraw)
        .await
        .map_err(domain)?;
    if separate(runtime) {
        return crate::roles::enrollment::open_tickets(runtime, asked).await;
    }
    let asked = Relayed::OpenTickets(
        Rce::new(&asked).map_err(|_| Error::malformed("open tickets request"))?,
    );
    match serde_json::from_value(crate::identity::relay(runtime, &asked, ANSWER).await?) {
        Ok(Answer::Open(tickets)) => tickets
            .decode()
            .map_err(|_| Error::malformed("identity authority answer")),
        Ok(Answer::Refused(outcome)) => Err(match outcome.parse() {
            Ok(Outcome::NotFound) => Error::refused(
                Outcome::NotFound,
                "no such invitation for an agent of yours",
            ),
            outcome => Error::refused(
                outcome.unwrap_or(Outcome::NotAdmitted),
                "the organization's identity authority did not say which invitations are open",
            ),
        }),
        _ => Err(Error::refused(
            Outcome::NotAdmitted,
            "the organization's identity authority answers only its operator about invitations",
        )),
    }
}

/// At the authority: answer `body` if it is such a request.
pub(crate) async fn take(runtime: &EndpointRuntime, body: &[u8]) -> Option<Value> {
    let asked = serde_json::from_slice(body).ok()?;
    let issued = async {
        let asked = match asked {
            Relayed::AgentTicket(asked) => asked,
            Relayed::OpenTickets(asked) => {
                let asked = asked
                    .decode()
                    .map_err(|_| Error::malformed("open tickets request"))?;
                let tickets = runtime
                    .endpoint()
                    .answer_open_tickets(asked)
                    .await
                    .map_err(domain)?;
                let tickets = Rce::new(&tickets).map_err(|_| Error::malformed("open tickets"))?;
                return Ok(Answer::Open(tickets));
            }
        };
        let asked = asked
            .decode()
            .map_err(|_| Error::malformed("agent ticket request"))?;
        let grant = runtime
            .endpoint()
            .issue_agent_ticket(asked)
            .await
            .map_err(domain)?;
        Ok::<_, Error>(match grant {
            Ok(grant) => {
                Answer::Ticket(Rce::new(&grant).map_err(|_| Error::malformed("enrollment ticket"))?)
            }
            Err(refusal) => Answer::NotGiven(refusal),
        })
    };
    let answer = match issued.await {
        Ok(answer) => answer,
        Err(error) => Answer::Refused(error.outcome().to_string()),
    };
    serde_json::to_value(answer).ok()
}
