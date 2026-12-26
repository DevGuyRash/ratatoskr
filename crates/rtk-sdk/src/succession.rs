//! Principal approval and durable adoption at a direct space's intact tip (PRD §18.2, §18.4).
//! Members exchange the proposal and signed votes outside the failed server. A vote
//! never switches routes. The successor must first acknowledge the joint decision.

use rtk_broker::succession::{Appointment, Devices, Installed, Proposal};
use rtk_crypto::VerifyingKey;
use rtk_delivery::{SuccessionStatement, SuccessionVote};
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::{HasOutcome, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SdkError, TypedDecision, ceremony, receive, sequencer, space};

const VOTE: &str = "succession-vote";
const MOVES: &str = "succession-moves";

#[derive(Serialize, Deserialize)]
pub(crate) struct Move {
    pub previous: VerifyingKey,
    pub successor: VerifyingKey,
    pub installed: Signed<Installed>,
}

pub(crate) fn moves(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<Move>> {
    Ok(tx.get(MOVES, space.as_bytes())?.unwrap_or_default())
}

pub(crate) fn current(tx: &Tx<'_>, space: SpaceId) -> Result<Option<VerifyingKey>> {
    Ok(moves(tx, space)?.last().map(|entry| entry.successor))
}

fn refused(error: rtk_broker::BrokerError) -> SdkError {
    error.outcome().into()
}

fn check(
    ctx: &mut Ctx<'_>,
    proposal: &Proposal,
) -> Result<(rtk_broker::SpacePolicy, Devices, SuccessionStatement)> {
    let space = proposal.space;
    crate::recovery_evidence::require_ready(ctx)?;
    crate::contradiction::require_whole(ctx.tx, space)?;
    let record = space::load(ctx.tx, space)?;
    if ctx.delegate.is_some()
        || !record.is_operational()
        || record.pending_commit.is_some()
        || sequencer::partner(ctx.tx, space)?.is_some()
        || sequencer::id(ctx, space)? != proposal.previous
        || ctx.tx.any_with_prefix(kind::AHEAD, space.as_bytes())?
        || crate::facts::sequencer_generation(ctx.tx, space)?
            .is_some_and(|g| g > proposal.authority.generation)
    {
        return Err(Outcome::Fenced.into());
    }
    let policy: rtk_broker::SpacePolicy = ctx
        .tx
        .get(crate::join::BROKER_POLICY, space.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if policy.succession != record.policy.succession
        || policy.lock != space::admission_lock(&record.group)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let devices: Devices = space::roster(ctx, space)?
        .into_iter()
        .map(|cert| (cert.device, (cert.principal, cert.device_key)))
        .collect();
    if devices.get(&ctx.inner.device)
        != Some(&(ctx.principal()?, ctx.inner.keys().signing().verifying_key()))
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let statement = proposal.statement(&policy, &devices).map_err(refused)?;
    if record.cursor != statement.anchor.seq {
        return Err(Outcome::Fenced.into());
    }
    // The creator checks from position one. The second member checks from the
    // Welcome's commit, including that commit. Neither takes a digest on trust.
    for n in record.joined_at.0.max(1)..=record.cursor.0 {
        let annotation = receive::shown(ctx.tx, space, Seq(n))?
            .ok_or(SdkError::Outcome(Outcome::DependencyMissing))?;
        let seen = sequencer::verify_item(ctx, &annotation)?;
        if seen.seq != Seq(n) || !proposal.contains(seen).map_err(refused)? {
            return Err(Outcome::HeaderMismatch.into());
        }
    }
    Ok((policy, devices, statement))
}

impl Endpoint {
    /// Confirm this exact proposal on a separated device. A repeated call returns
    /// the same durable vote. Conflicting votes for this generation are refused.
    pub async fn approve_succession(
        &self,
        proposal: Proposal,
        confirmation: Option<Signed<CeremonyConfirmation>>,
    ) -> Result<SuccessionVote> {
        self.run_changed(move |ctx| {
            let (_, _, statement) = check(ctx, &proposal)?;
            let space = statement.space;
            if let Some(old) = ctx.tx.get::<SuccessionVote>(VOTE, space.as_bytes())?
                && old.statement.statement.generation >= statement.generation
            {
                if old.statement.statement == statement {
                    return Ok(Ok(old));
                }
                return Err(Outcome::CasConflict.into());
            }
            let typed = TypedDecision::Succession {
                previous: proposal.previous,
                statement: statement.clone(),
            };
            let window = ctx.operational()?.airlock_window;
            let Some(confirmation) = confirmation else {
                let (id, _) = ceremony::require_once(ctx, typed, window)?;
                return Ok(Err(SdkError::CeremonyRequired(id)));
            };
            let id = ceremony::proposal(ctx.principal()?, &typed, ctx.now, ctx.now)?.id;
            let pending = ceremony::pending(ctx.tx, id)?
                .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let vote = SuccessionVote {
                device: ctx.inner.device,
                statement: Signed::sign(statement, ctx.inner.keys().signing())?,
            };
            ctx.tx.put(VOTE, space.as_bytes(), &vote)?;
            ctx.next_generation()?;
            Ok(Ok(vote))
        })
        .await?
    }

    /// Install a verified appointment and its signer interval together with the
    /// generation high water. A broker's acknowledgment cannot replace the votes.
    pub async fn adopt_succession(
        &self,
        proposal: Proposal,
        decision: Appointment,
        installed: Signed<Installed>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let space = proposal.space;
            let mut moves = moves(ctx.tx, space)?;
            if moves.last().is_some_and(|m| {
                m.installed == installed && installed.statement.0 == decision.statement
            }) {
                return Ok(());
            }
            let (policy, devices, statement) = check(ctx, &proposal)?;
            proposal
                .verify(&policy, &devices, &decision)
                .map_err(refused)?;
            if installed.verify(&proposal.successor)?.0 != statement {
                return Err(Outcome::Fenced.into());
            }
            let voted: SuccessionVote = ctx
                .tx
                .get(VOTE, space.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
            if voted.statement.statement != statement {
                return Err(Outcome::CasConflict.into());
            }
            let previous = sequencer::key(ctx, space)?;
            moves.push(Move {
                previous,
                successor: proposal.successor,
                installed,
            });
            receive::observe_generation(ctx.tx, space, statement.generation)?;
            ctx.tx.put(MOVES, space.as_bytes(), &moves)?;
            // Reconnect under the new partition of spaces. A driver re-reads the
            // partition in a transaction, so even a failed commit just reconnects.
            ctx.inner.route_change.send_replace(());
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }
}

/// Fixed for one authenticated connection. A change of tenure ends the session.
#[derive(Clone, Default)]
pub(crate) struct Route {
    pub space: Option<SpaceId>,
    moved: std::collections::BTreeSet<SpaceId>,
}

impl Route {
    pub fn load(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<(Self, VerifyingKey)> {
        let mut moved = std::collections::BTreeSet::new();
        for (id, _) in ctx.tx.scan::<Vec<Move>>(MOVES, &[])? {
            moved.insert(SpaceId::from_bytes(crate::store::exact(
                &id,
                "moved space",
            )?));
        }
        let key = match space {
            Some(space) => current(ctx.tx, space)?.ok_or(SdkError::Outcome(Outcome::Fenced))?,
            None => ctx.inner.trust.broker,
        };
        Ok((Self { space, moved }, key))
    }

    pub fn serves(&self, space: SpaceId) -> bool {
        match self.space {
            Some(only) => space == only,
            None => !self.moved.contains(&space),
        }
    }

    pub fn check(&self, space: SpaceId) -> Result<()> {
        if !self.serves(space) {
            return Err(Outcome::Fenced.into());
        }
        Ok(())
    }

    pub fn permits(&self, frame: &rtk_proto::Frame) -> bool {
        if self.space.is_none() && self.moved.is_empty() {
            return true;
        }
        match rtk_broker::spaces_of(frame) {
            Some(spaces) if !spaces.is_empty() => {
                spaces.into_iter().all(|space| self.serves(space))
            }
            _ => self.space.is_none(),
        }
    }
    pub fn scoped(&self) -> bool {
        self.space.is_some() || !self.moved.is_empty()
    }
}
