//! Tickets a parent principal gets for its agents (PRD §4.2).
//!
//! A principal that doesn't hold its organization's identity authority asks for the ticket with a
//! statement its device signs. The authority issues it in the parent's name and returns the bearer
//! token sealed to the key the statement names. Whoever carries the two sees neither.
use crate::endpoint::Endpoint;
use crate::store::kind;
use crate::{Result, SdkError};
use rtk_crypto::{KeyClass, StatementClass, X25519Public};
use rtk_identity::{TicketGrant, TicketIssuer};
use rtk_proto::{PrincipalKind, Signed, Statement};
use rtk_types::{DeviceId, DurationMs, KeyCustody, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

/// The tickets an authority issued to a parent, by parent and recipient, until they lapse.
const ISSUED: &str = "parent-ticket";
/// How old a request may be. Shorter than any ticket's lifetime, so a repeated one is still known.
const FRESH: DurationMs = DurationMs::from_mins(10);
/// The most tickets a parent gets in the lifetime of one, used or not.
const PER_PARENT: usize = 16;

/// A device of `parent` asks its organization for a ticket for one agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTicketRequest {
    pub parent: PrincipalId,
    pub device: DeviceId,
    /// The bearer token is sealed to this key. Each request brings a new one.
    pub recipient: X25519Public,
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
    ) -> Result<Signed<AgentTicketRequest>> {
        self.run(move |ctx| {
            crate::identity_journal::require_high_risk(ctx)?;
            Ok(Signed::sign(
                AgentTicketRequest {
                    parent: ctx.principal()?,
                    device: ctx.inner.device,
                    recipient,
                    asked_at: ctx.now,
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// At the organization's identity authority: issue the ticket a member's device asked for. It
    /// is for an agent, lasts 24 hours and names its parent.
    pub async fn issue_agent_ticket(
        &self,
        request: Signed<AgentTicketRequest>,
    ) -> Result<TicketGrant> {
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
            let at = [
                asked.parent.as_bytes().as_slice(),
                &asked.recipient.to_bytes(),
            ]
            .concat();
            if ctx.tx.exists(ISSUED, &at)? {
                return Err(Outcome::CasConflict.into());
            }
            let held = ctx.tx.scan::<Timestamp>(ISSUED, asked.parent.as_bytes())?;
            let mut kept = held.len();
            for (key, lapses) in held {
                if lapses <= ctx.now {
                    ctx.tx.delete(ISSUED, &key)?;
                    kept -= 1;
                }
            }
            if kept >= PER_PARENT {
                return Err(Outcome::Overloaded.into());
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
            ctx.tx.put(ISSUED, &at, &grant.ticket.expiry)?;
            Ok(grant)
        })
        .await
    }
}
