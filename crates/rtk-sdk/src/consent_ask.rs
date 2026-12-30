//! Controller decisions on individual incoming requests and offers (§12.9, §20.1, F1, F3).
//! Keep a request outside the inbox and normal message storage without stopping the space's cursor.
use crate::{
    AirlockItem, Result, TypedDecision, ceremony,
    endpoint::Ctx,
    receive,
    store::{Tx, kind, seq_key},
};
use rtk_proto::{AskAnswer, ControllerStatementBody, Proposal};
use rtk_types::{MessageRef, Outcome, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};

const PENDING: &str = "pending-consent";
const GRANTED: &str = "dispatch-consent";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Incoming {
    Dispatch {
        op: String,
        args: Vec<u8>,
        high_risk: bool,
    },
    Offer(Box<crate::OfferedSecret>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inquiry {
    pub message: MessageRef,
    pub sender: PrincipalId,
    pub incoming: Incoming,
}

impl Inquiry {
    pub fn render(&self) -> String {
        let action = match &self.incoming {
            Incoming::Dispatch { op, args, .. } => {
                let args = crate::decode_json(args)
                    .map_or_else(|| format!("RCE bytes {args:?}"), |value| value.to_string());
                format!("dispatch {op:?} with arguments {}", args.escape_default())
            }
            Incoming::Offer(secret) => format!(
                "accept secret {} generation {} from creator {} for uses {:?}",
                secret.handle, secret.generation.0, secret.creator, secret.uses
            ),
        };
        format!(
            "Allow once in space {}, sequence {}, from principal {}: {action}?\n",
            self.message.space, self.message.seq.0, self.sender
        )
    }

    /// A routine signature can refuse any request. Only a journal decision may grant a managed high-risk request.
    pub fn answer(&self, proposal: ProposalId, answer: AskAnswer) -> ControllerStatementBody {
        if matches!(
            self.incoming,
            Incoming::Dispatch {
                high_risk: true,
                ..
            }
        ) && answer == AskAnswer::Allow
        {
            ControllerStatementBody::DispatchAllow { proposal }
        } else {
            ControllerStatementBody::AskAnswer { proposal, answer }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    proposal: ProposalId,
    until: Timestamp,
    message: MessageRef,
    bundle: Option<crate::InboxState>,
}

pub(crate) fn hold(
    ctx: &Ctx<'_>,
    inquiry: Inquiry,
    until: Timestamp,
    bundle: Option<crate::InboxState>,
    plaintext: Option<&[u8]>,
) -> Result<()> {
    let message = inquiry.message;
    let proposal = ceremony::proposal(
        ctx.principal()?,
        &TypedDecision::Incoming(Box::new(inquiry)),
        ctx.clock,
        until,
    )?;
    ceremony::keep(ctx.tx, &proposal)?;
    ctx.tx.put_with_secret(
        PENDING,
        &seq_key(message.space, message.seq),
        &Waiting {
            proposal: proposal.id,
            until,
            message,
            bundle,
        },
        plaintext,
    )
}

pub(crate) fn forget(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    if let Some(held) = tx.get::<Waiting>(PENDING, &key)? {
        tx.delete(kind::PROPOSAL, held.proposal.as_bytes())?;
        tx.delete(PENDING, &key)?;
    }
    tx.delete(GRANTED, &key)
}

pub(crate) fn granted(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    Ok(ctx
        .tx
        .get::<MessageRef>(GRANTED, &seq_key(message.space, message.seq))?
        == Some(message))
}

pub(crate) fn decide(
    ctx: &mut Ctx<'_>,
    proposal: &Proposal,
    inquiry: &Inquiry,
    answer: AskAnswer,
) -> Result<()> {
    let message = inquiry.message;
    let key = seq_key(message.space, message.seq);
    let waiting = ctx
        .tx
        .get::<Waiting>(PENDING, &key)?
        .ok_or(Outcome::NotFound)?;
    if waiting.proposal != proposal.id
        || ctx.clock >= waiting.until
        || crate::dispatch::content_gone(ctx.tx, message)?
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let held = receive::held(ctx.tx, message)?;
    if held.reference() != message || held.sender != inquiry.sender {
        return Err(Outcome::TargetMismatch.into());
    }
    match &inquiry.incoming {
        Incoming::Offer(_) => {
            let record = crate::space::load(ctx.tx, message.space)?;
            let rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
                receive::held_body(ctx.tx, &held)?.payload
            else {
                return Err(Outcome::TargetMismatch.into());
            };
            if name != crate::secret_consent::OFFER_CONTROL {
                return Err(Outcome::TargetMismatch.into());
            }
            crate::secret_consent::answer_offer(
                ctx,
                &record,
                &held.annotation,
                held.sender,
                &body,
                Some(answer),
            )?;
        }
        Incoming::Dispatch { .. } => {
            let plaintext = ctx.tx.get_secret(PENDING, &key)?.ok_or(Outcome::NotFound)?;
            if answer == AskAnswer::Allow {
                ctx.tx.put(GRANTED, &key, &message)?;
            }
            receive::finish_ask(ctx, held, &plaintext, waiting.bundle, answer)?;
        }
    }
    ctx.tx.delete(PENDING, &key)?;
    ctx.tx.delete(kind::PROPOSAL, proposal.id.as_bytes())
}

pub(crate) fn settle(ctx: &mut Ctx<'_>) -> Result<()> {
    for (_, waiting) in ctx.tx.scan::<Waiting>(PENDING, &[])? {
        if ctx.clock >= waiting.until || crate::dispatch::content_gone(ctx.tx, waiting.message)? {
            forget(ctx.tx, waiting.message)?;
            continue;
        }
        let Some(proposal) = ceremony::pending(ctx.tx, waiting.proposal)? else {
            continue;
        };
        let body = ControllerStatementBody::DispatchAllow {
            proposal: proposal.id,
        };
        if let TypedDecision::Incoming(inquiry) = ceremony::decision(&proposal)?
            && inquiry.answer(proposal.id, AskAnswer::Allow) == body
            && !crate::identity_journal::applied(ctx, ctx.principal()?, |b| *b == body)?.is_empty()
        {
            decide(ctx, &proposal, &inquiry, AskAnswer::Allow)?;
        }
    }
    Ok(())
}

pub(crate) fn list(ctx: &mut Ctx<'_>, items: &mut Vec<AirlockItem>) -> Result<()> {
    settle(ctx)?;
    for (_, waiting) in ctx.tx.scan::<Waiting>(PENDING, &[])? {
        let Some(proposal) = ceremony::pending(ctx.tx, waiting.proposal)? else {
            continue;
        };
        let TypedDecision::Incoming(inquiry) = ceremony::decision(&proposal)? else {
            continue;
        };
        let record = crate::space::load(ctx.tx, waiting.message.space)?;
        items.push(AirlockItem {
            space: record.space,
            inviter: inquiry.sender,
            who: crate::Who::of(ctx, inquiry.sender)?,
            introduction: false,
            solo: matches!(record.group.membership, rtk_mls::MembershipLock::Solo(_)),
            direct: matches!(record.group.membership, rtk_mls::MembershipLock::Pair(..)),
            name: record.policy.name,
            label: record.policy.label,
            history: record.group.history,
            without_separation: record.policy.policy.floor.without_separation(),
            confidentiality: record.policy.policy.confidentiality,
            note: Some(
                match inquiry.incoming {
                    Incoming::Dispatch { .. } => "Dispatch request",
                    Incoming::Offer(_) => "Secret offer",
                }
                .into(),
            ),
            until: waiting.until,
            proposal: waiting.proposal,
        });
    }
    Ok(())
}
