//! Retire one exact binding vote before replacing it (PRD §§7.7, 18.4–5).
use super::{APPROVED, VOTE, fresh};
use crate::{Endpoint, Result, endpoint::Ctx, store::Tx};
use rtk_broker::succession::{Installed, Proposal, RetireVote, fresh::Ballot};
use rtk_delivery::{Retirement, SuccessionStatement, SuccessionVote};
use rtk_proto::{BrokerId, Signed};
use rtk_types::{Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const RELEASE: &str = "succession-voter-release";
const RETIRED: &str = "succession-retired-decision";
const CONFLICT: &str = "succession-conflict";

struct Local {
    eligible: BTreeSet<BrokerId>,
    proof: Signed<Installed>,
}

fn installations(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<Local>> {
    let mut entries: Vec<_> = super::moves(tx, space)?
        .into_iter()
        .map(|m| Local {
            eligible: m.eligible,
            proof: m.installed,
        })
        .collect();
    if let Some(dest) = tx.get::<SpaceId>(fresh::RETIRED, space.as_bytes())? {
        let active = fresh::live(tx, dest)?.ok_or(Outcome::Fenced)?;
        let policy = crate::space::load(tx, space)?.policy;
        entries.push(Local {
            eligible: policy.succession.ok_or(Outcome::Fenced)?.brokers,
            proof: active.receipt.statement.installed,
        });
    }
    Ok(entries)
}

#[derive(Serialize, Deserialize)]
enum Prior {
    Installed(Signed<Installed>),
    Retired(Signed<Retirement>),
}

#[derive(Serialize, Deserialize)]
struct Conflict {
    prior: Prior,
    installed: Signed<Installed>,
}

impl Conflict {
    fn fork(&self, tx: &Tx<'_>, affected: SpaceId) -> Result<crate::Fork> {
        let decision = Installed::verify(&self.installed).map_err(super::refused)?;
        let source = decision.space;
        if super::archive(tx, source)?.map_or(source, |(dest, _, _)| dest) != affected {
            return Err(crate::store::corrupt("succession conflict space"));
        }
        let (same, limit) = match &self.prior {
            Prior::Installed(proof) => {
                let earlier = Installed::verify(proof).map_err(super::refused)?;
                if earlier.space != source
                    || earlier.generation != decision.generation
                    || earlier == decision
                {
                    return Err(crate::store::corrupt("succession conflict"));
                }
                let mut limit = earlier.anchor.seq.min(decision.anchor.seq);
                if earlier.anchor.seq == decision.anchor.seq
                    && earlier.anchor.hash != decision.anchor.hash
                {
                    limit = Seq(limit.0.saturating_sub(1));
                }
                (proof.statement.2 == self.installed.statement.2, limit)
            }
            Prior::Retired(receipt) => {
                // Both prove that they come from the server that the one decision names.
                rtk_broker::succession::check_release(receipt).map_err(super::refused)?;
                if &receipt.statement.decision != decision {
                    return Err(crate::store::corrupt("retirement conflict"));
                }
                (true, decision.anchor.seq)
            }
        };
        Ok(crate::Fork {
            kind: "conflicting-succession".into(),
            response: same.then_some(crate::ForkResponse::BrokerSuccession {
                broker: self.installed.statement.2,
                generation: decision.generation,
                // A fresh group has its own positions. None precede its opening.
                checkpoint: if source == affected { limit } else { Seq(0) },
            }),
            evidence: rtk_proto::tagged_digest("ratatoskr.succession.conflict/1", self)?,
        })
    }
}

pub(crate) fn conflict(tx: &Tx<'_>, space: SpaceId) -> Result<Option<crate::Fork>> {
    tx.scan_after::<Conflict>(CONFLICT, space.as_bytes(), None, 1)?
        .pop()
        .map(|(_, proof)| proof.fork(tx, space))
        .transpose()
}

fn contradict(ctx: &mut Ctx<'_>, prior: Prior, installed: Signed<Installed>) -> Result<()> {
    let source = installed.statement.0.space;
    let affected = super::archive(ctx.tx, source)?.map_or(source, |(dest, _, _)| dest);
    let proof = Conflict { prior, installed };
    let fork = proof.fork(ctx.tx, affected)?;
    // Prefer direct attribution if evidence from two distinct servers arrived first.
    let key = [
        affected.as_bytes().as_slice(),
        &[u8::from(fork.response.is_none())],
        &fork.evidence,
    ]
    .concat();
    if ctx.tx.exists(CONFLICT, &key)? {
        return Ok(());
    }
    ctx.tx.put(CONFLICT, &key, &proof)?;
    crate::space::contradict_with(ctx, affected, &fork.kind)?;
    ctx.next_generation()?;
    Ok(())
}

/// Save the previous receipts carried by a verified quorum, including
/// those of other principals. No such receipt releases this device's vote.
pub(super) fn remember<'a>(
    tx: &Tx<'_>,
    votes: impl Iterator<Item = &'a SuccessionVote>,
) -> Result<()> {
    for receipt in votes.filter_map(|vote| vote.statement.retirement.as_ref()) {
        tx.put(RETIRED, &id(&receipt.statement.decision)?, receipt)?;
    }
    Ok(())
}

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
    Ok(Signed::sign(
        rtk_delivery::BindingVote {
            retirement: release(ctx.tx, &statement)?,
            device: super::own_slot(ctx, statement.space)?,
            decision: statement,
        },
        ctx.inner.keys().signing(),
    )?)
}

impl Endpoint {
    /// Carry the signed decision across different destination IDs.
    pub async fn installation(&self, source: SpaceId) -> Result<Signed<Installed>> {
        self.run(move |ctx| {
            installations(ctx.tx, source)?
                .pop()
                .map(|local| local.proof)
                .ok_or(Outcome::NotFound.into())
        })
        .await
    }

    /// Compare a supplied decision with this generation's installation or
    /// retirement. Without either, there is no agreement to report.
    pub async fn compare_installation(
        &self,
        proof: Signed<Installed>,
    ) -> Result<Signed<Installed>> {
        self.check_installation(proof)
            .await?
            .ok_or(Outcome::NotFound.into())
    }

    /// A first adoption has no local installation yet. Preserve any conflict
    /// in its own transaction before attempting to adopt the package.
    pub(super) async fn check_installation(
        &self,
        proof: Signed<Installed>,
    ) -> Result<Option<Signed<Installed>>> {
        self.run_changed(move |ctx| {
            let decision = Installed::verify(&proof).map_err(super::refused)?;
            let space = decision.space;
            if let Some(retirement) = ctx.tx.get::<Signed<Retirement>>(RETIRED, &id(decision)?)? {
                contradict(ctx, Prior::Retired(retirement), proof)?;
                return Ok(Err(Outcome::Fenced.into()));
            }
            for local in installations(ctx.tx, space)? {
                let prior = &local.proof.statement.0;
                if prior.generation != decision.generation {
                    continue;
                }
                if prior != decision {
                    let line = crate::server_keys::line_to(
                        ctx.tx,
                        crate::server_keys::newest(ctx.tx, proof.statement.2)?,
                    )?;
                    if !local
                        .eligible
                        .iter()
                        .any(|id| *id == decision.new_broker || line.names(id))
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    contradict(ctx, Prior::Installed(local.proof), proof)?;
                    return Ok(Err(Outcome::Fenced.into()));
                }
                return Ok(Ok(Some(local.proof)));
            }
            Ok(Ok(None))
        })
        .await?
    }

    /// A conflict or longer history may have made the ballot unusable.
    /// Its signer can still ask the candidate to exclude it.
    pub async fn retire_vote(&self, space: SpaceId) -> Result<Signed<RetireVote>> {
        self.run(move |ctx| {
            let vote = live(ctx.tx, space)?;
            if ctx.delegate.is_some()
                || vote.statement.device != super::own_slot(ctx, space)?
                || super::retired(ctx.tx, space)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let key = ctx.inner.keys();
            let statement = &vote.verify(&key.signing().verifying_key())?.decision;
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
        rtk_broker::succession::check_release(&receipt).map_err(super::refused)?;
        let check = receipt.clone();
        if self
            .run_changed(move |ctx| {
                let space = check.statement.decision.space;
                for local in installations(ctx.tx, space)? {
                    if local.proof.statement.0 == check.statement.decision {
                        contradict(ctx, Prior::Retired(check), local.proof)?;
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await?
        {
            return Err(Outcome::Fenced.into());
        }
        self.run_changed(move |ctx| {
            let retired = &receipt.statement;
            let decision = &retired.decision;
            let space = decision.space;
            let key = space.as_bytes();
            if ctx.delegate.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            let changes = rtk_broker::KeyLine::decode(&retired.changes).map_err(super::refused)?;
            crate::server_keys::require_uncontradicted(
                ctx.tx,
                Some(&changes).filter(|line| !line.is_empty()),
            )?;
            let digest = id(decision)?;
            if ctx.tx.get::<Signed<Retirement>>(RELEASE, key)?.as_ref() == Some(&receipt) {
                return Ok(space);
            }
            let vote = live(ctx.tx, space)?;
            if vote.statement.device != super::own_slot(ctx, space)?
                || &vote
                    .verify(&ctx.inner.keys().signing().verifying_key())?
                    .decision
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
