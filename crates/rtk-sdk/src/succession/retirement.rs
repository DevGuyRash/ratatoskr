//! Retire one exact binding vote before replacing it (PRD §§7.7, 18.4–5).
use super::{APPROVED, VOTE, fresh};
use crate::{Endpoint, Result, endpoint::Ctx, store::Tx};
use rtk_broker::succession::{Proposal, RetireVote, fresh::Ballot};
use rtk_delivery::{Retirement, SuccessionStatement, SuccessionVote};
use rtk_proto::{BrokerId, Signed};
use rtk_types::{Outcome, SpaceId};

const RELEASE: &str = "succession-voter-release";
const RETIRED: &str = "succession-retired-decision";

fn id(statement: &SuccessionStatement) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.succession.statement",
        statement,
    )?)
}

fn live(tx: &Tx<'_>, space: SpaceId) -> Result<SuccessionVote> {
    if let Some(ballot) = tx.get::<Ballot>(fresh::SIGNED, space.as_bytes())? {
        return Ok(ballot.vote);
    }
    tx.get(VOTE, space.as_bytes())?
        .ok_or(Outcome::NotFound.into())
}

pub(crate) fn release(
    tx: &Tx<'_>,
    statement: &SuccessionStatement,
) -> Result<Option<Signed<Retirement>>> {
    if tx.exists(RETIRED, &id(statement)?)? {
        return Err(Outcome::CasConflict.into());
    }
    Ok(tx
        .get::<Signed<Retirement>>(RELEASE, statement.space.as_bytes())?
        .filter(|r| r.statement.decision.generation == statement.generation))
}

pub(crate) fn sign(ctx: &Ctx<'_>, statement: SuccessionStatement) -> Result<SuccessionVote> {
    let principal = ctx.principal()?;
    if statement
        .selection
        .as_ref()
        .is_none_or(|s| !s.voters.contains(&principal))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(SuccessionVote {
        retirement: release(ctx.tx, &statement)?,
        device: ctx.inner.device,
        statement: Signed::sign(statement, ctx.inner.keys().signing())?,
    })
}

impl Endpoint {
    /// A conflict or longer history may have made the ballot unusable.
    /// Its signer can still ask the candidate to exclude it.
    pub async fn retire_vote(&self, space: SpaceId) -> Result<Signed<RetireVote>> {
        self.run(move |ctx| {
            let vote = live(ctx.tx, space)?;
            if ctx.delegate.is_some()
                || vote.device != ctx.inner.device
                || super::retired(ctx.tx, space)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let key = ctx.inner.keys();
            let statement = vote.statement.verify(&key.signing().verifying_key())?;
            if statement.space != space
                || super::moves(ctx.tx, space)?
                    .iter()
                    .any(|m| m.installed.statement.0 == *statement)
            {
                return Err(Outcome::Fenced.into());
            }
            Ok(Signed::sign(RetireVote(vote), key.signing())?)
        })
        .await
    }

    /// An old receipt can be imported again but never releases a later vote.
    pub async fn record_retirement(&self, receipt: Signed<Retirement>) -> Result<SpaceId> {
        self.run_changed(move |ctx| {
            let retired = receipt.verify(&receipt.statement.server)?;
            let decision = &retired.decision;
            let space = decision.space;
            let key = space.as_bytes();
            if ctx.delegate.is_some() || BrokerId::from_key(&retired.server) != decision.new_broker
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let digest = id(decision)?;
            if ctx.tx.exists(RETIRED, &digest)? {
                return Ok(space);
            }
            let vote = live(ctx.tx, space)?;
            if vote.device != ctx.inner.device
                || vote
                    .statement
                    .verify(&ctx.inner.keys().signing().verifying_key())?
                    != decision
            {
                return Err(Outcome::CasConflict.into());
            }
            if super::retired(ctx.tx, space)?
                || super::moves(ctx.tx, space)?
                    .iter()
                    .any(|m| m.installed.statement.0 == *decision)
            {
                return Err(Outcome::Fenced.into());
            }
            ctx.tx.put(RETIRED, &digest, &receipt)?;
            ctx.tx.put(RELEASE, key, &receipt)?;
            if ctx.tx.exists(fresh::SIGNED, key)? {
                ctx.tx.delete(fresh::SIGNED, key)?;
                ctx.tx.delete(fresh::CERTIFIED, key)?;
            } else {
                ctx.tx.delete(VOTE, key)?;
                if ctx.tx.get::<Proposal>(APPROVED, key)?.is_some_and(|p| {
                    BrokerId::from_key(&p.successor) == decision.new_broker
                        && p.authority.generation.next() == Some(decision.generation)
                }) {
                    ctx.tx.delete(APPROVED, key)?;
                }
            }
            ctx.inner.route_change.send_replace(());
            ctx.next_generation()?;
            Ok(space)
        })
        .await
    }
}
