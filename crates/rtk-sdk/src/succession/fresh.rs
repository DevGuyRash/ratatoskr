//! Comparing survivors' records and appointing a fresh group (PRD §§7.7, 18.4).
//! Reports can travel in any order. Only a separated confirmation makes a
//! vote. Neither a report nor a vote is consent to join the new group.
use super::{INSPECTION_LIFETIME, VOTE, ballot_ready, membership, refused};
use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{
    Endpoint, Result, SdkError, SpaceState, TypedDecision, ceremony, receive, sequencer, space,
};
use rtk_broker::succession::{
    Devices, HistoryGap, Offer,
    fresh::{Ballot, Certificate, History, Plan},
};
use rtk_delivery::SuccessionVote;
use rtk_proto::{CeremonyConfirmation, Signed, tagged_digest};
use rtk_types::{Generation, Outcome, ProposalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};

const REVIEW: &str = "fresh-appointment-review";
const SIGNED: &str = "fresh-appointment-vote";
const CERTIFIED: &str = "fresh-appointment";

#[derive(Serialize, Deserialize)]
struct Review {
    offer: Signed<Offer>,
    reports: Vec<Signed<History>>,
}

pub(super) fn require_uncommitted(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
) -> Result<()> {
    if tx
        .get::<Ballot>(SIGNED, space.as_bytes())?
        .is_some_and(|b| b.vote.statement.statement.generation >= generation)
        || tx.exists(CERTIFIED, space.as_bytes())?
    {
        return Err(Outcome::CasConflict.into());
    }
    Ok(())
}

struct Local {
    policy: rtk_broker::SpacePolicy,
    devices: Devices,
    history: History,
}

fn local(ctx: &mut Ctx<'_>, signed: &Signed<Offer>) -> Result<Local> {
    let offer = signed.verify(&signed.statement.proposal.successor)?;
    let proposal = &offer.proposal;
    let source = proposal.space;
    let record = space::load(ctx.tx, source)?;
    let proof = crate::contradiction::broker_proof(ctx.tx, source)?;
    if !(record.is_operational() || (record.state == SpaceState::Contradicted && proof.is_some()))
        || !matches!(
            record.policy.kind,
            space::SpaceKind::Direct { .. } | space::SpaceKind::Group
        )
        || crate::contradiction::device_lost(ctx.tx)?
        || ctx.tx.any_with_prefix(kind::AHEAD, source.as_bytes())? && proof.is_none()
    {
        return Err(Outcome::Fenced.into());
    }
    let (policy, devices, statement) = membership(ctx, proposal, &record, None)?;
    crate::evidence::check_appointment(ctx.tx, source, proposal.evidence)?;
    if crate::facts::sequencer_generation(ctx.tx, source)?
        .is_some_and(|g| g > proposal.authority.generation)
    {
        return Err(Outcome::Fenced.into());
    }
    if ctx
        .tx
        .get::<SuccessionVote>(VOTE, source.as_bytes())?
        .is_some_and(|vote| vote.statement.statement.generation >= statement.generation)
        || ctx
            .tx
            .get::<super::Proposal>(super::APPROVED, source.as_bytes())?
            .is_some_and(|p| p.authority.generation >= proposal.authority.generation)
    {
        return Err(Outcome::CasConflict.into());
    }
    let mut records = Vec::new();
    for position in record.joined_at.0.max(1)..=record.cursor.0 {
        let signed = receive::shown(ctx.tx, source, Seq(position))?
            .ok_or(HistoryGap::Unverified { position })?;
        let at = sequencer::verify_item(ctx, &signed)?;
        if at.space != source || at.seq != Seq(position) {
            return Err(HistoryGap::Unverified { position }.into());
        }
        records.push(signed);
    }
    // Only the digest travels. The capability root and private membership
    // material never appear in a report or the confirmation.
    let settings = tagged_digest(
        "ratatoskr.succession.settings/1",
        &(&record.policy, &record.group),
    )?;
    let history = History {
        device: ctx.inner.device,
        inspection: statement.anchor.hash,
        settings,
        records,
        conflict: proof,
    };
    Ok(Local {
        policy,
        devices,
        history,
    })
}

fn checkpoint(ctx: &Ctx<'_>, space: SpaceId, position: Seq) -> Result<[u8; 32]> {
    let at = crate::verification::held_at(ctx, space, position)?
        .ok_or(HistoryGap::Unverified {
            position: position.0,
        })?
        .statement;
    Ok(tagged_digest(
        "ratatoskr.succession.mls/1",
        &(
            space,
            position,
            at.epoch,
            at.epoch_authenticator,
            at.chain_heads,
        ),
    )?)
}

fn fresh(ctx: &mut Ctx<'_>, offer: &Offer) -> Result<()> {
    if !offer.checked_at.is_fresh(ctx.now, INSPECTION_LIFETIME) {
        return Err(Outcome::PolicyStaleSyncRequired.into());
    }
    ballot_ready(ctx, offer)
}

fn examine(ctx: &mut Ctx<'_>, review: &Review) -> Result<(Plan, Signed<History>)> {
    let here = local(ctx, &review.offer)?;
    let proposal = &review.offer.statement.proposal;
    let comparison = proposal
        .compare_histories(&here.policy, &here.devices, review.reports.clone())
        .map_err(refused)?;
    let own = comparison
        .reports
        .get(&ctx.inner.device)
        .ok_or(Outcome::PolicyDenied)?;
    if own.statement != here.history {
        return Err(Outcome::Fenced.into());
    }
    let hash = checkpoint(ctx, proposal.space, comparison.through)?;
    let plan = comparison
        .plan(proposal, &here.policy, &here.devices, hash)
        .map_err(refused)?;
    if space::find(ctx.tx, plan.destination)?.is_some() {
        return Err(Outcome::CasConflict.into());
    }
    Ok((plan, own.clone()))
}

fn checked(ctx: &mut Ctx<'_>, certificate: &Certificate) -> Result<Plan> {
    let here = local(ctx, &certificate.offer)?;
    let plan = certificate
        .verify(&here.policy, &here.devices)
        .map_err(refused)?;
    let source = plan.statement.space;
    let at = plan.statement.anchor.seq;
    if here.history.settings != plan.settings || checkpoint(ctx, source, at)? != plan.checkpoint {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(own) = certificate
        .ballots
        .iter()
        .find(|b| b.vote.device == ctx.inner.device)
        && own.report.statement != here.history
    {
        return Err(Outcome::Fenced.into());
    }
    if let Some(saved) = ctx.tx.get::<Ballot>(SIGNED, source.as_bytes())?
        && saved.vote.statement.statement != plan.statement
    {
        return Err(Outcome::CasConflict.into());
    }
    Ok(plan)
}

impl Endpoint {
    pub async fn succession_history(&self, offer: Signed<Offer>) -> Result<Signed<History>> {
        self.run(move |ctx| {
            let here = local(ctx, &offer)?;
            fresh(ctx, &offer.statement)?;
            Ok(Signed::sign(here.history, ctx.inner.keys().signing())?)
        })
        .await
    }

    /// First call asks for confirmation. The same request after confirmation
    /// returns the stored ballot, including after a lost reply or restart.
    pub async fn appoint_fresh(
        &self,
        offer: Signed<Offer>,
        reports: Vec<Signed<History>>,
    ) -> Result<(Plan, std::result::Result<Ballot, ProposalId>)> {
        self.run(move |ctx| {
            let review = Review { offer, reports };
            let (plan, _) = examine(ctx, &review)?;
            let source = plan.statement.space;
            if let Some(ballot) = ctx.tx.get::<Ballot>(SIGNED, source.as_bytes())? {
                if ballot.vote.statement.statement != plan.statement {
                    return Err(Outcome::CasConflict.into());
                }
                return Ok((plan, Ok(ballot)));
            }
            fresh(ctx, &review.offer.statement)?;
            let expires = review
                .offer
                .statement
                .checked_at
                .saturating_add(INSPECTION_LIFETIME);
            let (id, _) = ceremony::require_once(
                ctx,
                TypedDecision::FreshAppointment(plan.clone()),
                expires.saturating_since(ctx.now),
            )?;
            ctx.tx.put(REVIEW, id.as_bytes(), &review)?;
            Ok((plan, Err(id)))
        })
        .await
    }

    pub async fn confirm_fresh(
        &self,
        id: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let review: Review = ctx
                .tx
                .get(REVIEW, id.as_bytes())?
                .ok_or(Outcome::PolicyStaleSyncRequired)?;
            let (plan, report) = examine(ctx, &review)?;
            let source = plan.statement.space;
            fresh(ctx, &review.offer.statement)?;
            require_uncommitted(ctx.tx, source, plan.statement.generation)?;
            let pending = ceremony::pending(ctx.tx, id)?.ok_or(Outcome::CeremonyRequired)?;
            if ceremony::decision(&pending)? != TypedDecision::FreshAppointment(plan.clone()) {
                return Err(Outcome::HeaderMismatch.into());
            }
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let vote = SuccessionVote {
                device: ctx.inner.device,
                statement: Signed::sign(plan.statement, ctx.inner.keys().signing())?,
            };
            ctx.tx.put(
                SIGNED,
                source.as_bytes(),
                &Ballot {
                    report,
                    vote,
                    checkpoint: plan.checkpoint,
                },
            )?;
            ctx.tx.delete(REVIEW, id.as_bytes())?;
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }

    pub async fn appointed_space(&self, source: SpaceId) -> Result<(Plan, Certificate)> {
        self.run(move |ctx| {
            let saved: Certificate = ctx
                .tx
                .get(CERTIFIED, source.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            let plan = checked(ctx, &saved)?;
            if plan.statement.space != source {
                return Err(Outcome::Fenced.into());
            }
            Ok((plan, saved))
        })
        .await
    }

    pub async fn certify_fresh(&self, mut certificate: Certificate) -> Result<(Plan, Certificate)> {
        self.run_changed(move |ctx| {
            certificate.ballots.sort_by_key(|b| b.vote.device);
            let plan = checked(ctx, &certificate)?;
            let source = plan.statement.space;
            if let Some(old) = ctx.tx.get::<Certificate>(CERTIFIED, source.as_bytes())? {
                if checked(ctx, &old)? != plan {
                    return Err(Outcome::CasConflict.into());
                }
                return Ok((plan, old));
            }
            ctx.tx.put(CERTIFIED, source.as_bytes(), &certificate)?;
            ctx.next_generation()?;
            Ok((plan, certificate))
        })
        .await
    }
}
