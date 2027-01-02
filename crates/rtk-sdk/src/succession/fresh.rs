//! Comparing survivors' records and appointing a fresh group (PRD §§7.7, 18.4).
//! Reports can travel in any order. Only a separated confirmation makes a
//! vote. Neither a report nor a vote is consent to join the new group.
mod admission;
mod home;
pub(super) use admission::agreed_device;
pub(crate) use admission::{
    agreed_add, agreed_snapshot, awaits, began_anew, consume, handover, invited, opened_with,
};
pub(crate) use home::{record_home, require_home};
pub(super) mod rules;
use super::{INSPECTION_LIFETIME, VOTE, ballot_ready, membership, past, refused};
use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SpaceState, TypedDecision, ceremony, receive, sequencer, space};
use rtk_broker::succession::{
    Devices, HistoryGap, Offer,
    fresh::{Ballot, Certificate, History, LaterChange, LaterChanges, Plan, Signers},
};
use rtk_delivery::SuccessionVote;
use rtk_proto::{CeremonyConfirmation, Signed, tagged_digest};
use rtk_types::PrincipalId;
use rtk_types::{Generation, Outcome, ProposalId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const REVIEW: &str = "fresh-appointment-review";
pub(super) const SIGNED: &str = "fresh-appointment-vote";
pub(super) const CERTIFIED: &str = "fresh-appointment";
pub(super) const FROZEN: &str = "fresh-source-frozen";

fn freeze(ctx: &Ctx<'_>, source: SpaceId) -> Result<()> {
    ctx.tx.put(FROZEN, source.as_bytes(), &())?;
    ctx.inner.route_change.send_replace(());
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FreshDraft {
    pub offer: Signed<Offer>,
    pub reports: Vec<Signed<History>>,
    /// What each device knows of later changes, for a space whose server left no stores.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub later: Vec<Signed<LaterChanges>>,
    pub members: Option<BTreeSet<PrincipalId>>,
}

pub(super) fn require_uncommitted(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: Generation,
) -> Result<()> {
    if tx
        .get::<Ballot>(SIGNED, space.as_bytes())?
        .is_some_and(|b| b.vote.statement.decision.generation >= generation)
    {
        return Err(Outcome::CasConflict.into());
    }
    Ok(())
}

pub(super) struct Local {
    policy: rtk_broker::SpacePolicy,
    devices: Devices,
    history: History,
    pub signers: Signers,
}

pub(super) fn local(
    ctx: &mut Ctx<'_>,
    signed: &Signed<Offer>,
    decided_at: Option<rtk_types::Timestamp>,
) -> Result<Local> {
    let offer = signed.verify(&signed.statement.proposal.successor)?;
    let proposal = &offer.proposal;
    let source = proposal.space;
    let record = space::load(ctx.tx, source)?;
    let proof = crate::contradiction::broker_proof(ctx.tx, source)?;
    // Proof of one disagreement says nothing about later records still
    // waiting behind a gap, including restrictions and burn notices.
    // A lost server sends nothing more, so there the gap stays, and the stretch behind it counts as
    // lost.
    if offer.lost.is_none() && ctx.tx.any_with_prefix(kind::AHEAD, source.as_bytes())? {
        return Err(HistoryGap::Buffered.into());
    }
    if !(record.is_operational() || (record.state == SpaceState::Contradicted && proof.is_some()))
        || !matches!(
            record.policy.kind,
            space::SpaceKind::Direct { .. } | space::SpaceKind::Group
        )
        || crate::contradiction::device_lost(ctx.tx)?
    {
        return Err(Outcome::Fenced.into());
    }
    let (policy, devices, statement) = membership(ctx, proposal, &record, decided_at, Some(offer))?;
    if offer.lost.is_none() {
        crate::evidence::check_appointment(ctx.tx, source, proposal.evidence)?;
    }
    if crate::facts::sequencer_generation(ctx.tx, source)?
        .is_some_and(|g| g > proposal.authority.generation)
    {
        return Err(Outcome::Fenced.into());
    }
    let mut records = Vec::new();
    let mut page = rtk_broker::succession::PageCheck::default();
    let mut verified_through = None;
    let mut matches = proposal
        .rebuilt
        .is_none_or(|unseen| record.joined_at.max(Seq(1)) > unseen);
    for position in record.joined_at.0.max(1)..=record.cursor.0 {
        let signed = receive::shown(ctx.tx, source, Seq(position))?
            .ok_or(HistoryGap::Unverified { position })?;
        let at = sequencer::verify_item(ctx, &signed)?;
        if at.space != source || at.seq != Seq(position) {
            return Err(HistoryGap::Unverified { position }.into());
        }
        let result = page.observe(proposal, at).map_err(refused)?;
        rtk_broker::succession::check_capacity(
            "uncompacted history records",
            records.len() + 1,
            2048,
        )?;
        records.push(signed);
        if let Some((_, valid)) = result {
            matches &= valid;
            if matches && records.len() > 1 && proposal.pages.contains_key(&Seq(position)) {
                // Keep the signed admission itself and only the unchecked
                // tail. The inspection hash commits to all omitted pages.
                records.truncate(1);
                verified_through = Some(Seq(position));
            }
        }
    }
    // Only the digest travels. The capability root and private membership
    // material never appear in a report or the confirmation.
    let settings = match &offer.lost {
        // Rules that only some of the members got are compared one by one ([`past`]).
        Some(lost) => lost.rules,
        None => tagged_digest(
            "ratatoskr.succession.settings/1",
            &(&record.policy, &record.group),
        )?,
    };
    let history = History {
        device: super::own_slot(ctx, source)?,
        inspection: statement.anchor.hash,
        settings,
        verified_through,
        records,
        admission: crate::chain::admission(ctx.tx, source)?,
        conflict: proof,
    };
    let mut signers = signers(ctx, &record)?;
    // The others' records from before this device came in.
    signers.replaced.learn(&offer.vouched).map_err(refused)?;
    Ok(Local {
        signers,
        policy,
        devices,
        history,
    })
}

/// Who signed the history of `record`'s space, as this device knows them.
pub(super) fn signers(ctx: &Ctx<'_>, record: &space::SpaceRecord) -> Result<Signers> {
    let source = record.space;
    let current = crate::server_keys::newest(ctx.tx, sequencer::key(ctx, source)?)?;
    let previous: Vec<_> = sequencer::intervals(&super::moves(ctx.tx, source)?).collect();
    let replaced = crate::server_keys::replaced(
        ctx,
        source,
        previous.iter().map(|(_, key)| *key).chain([current]),
        record.joined_at.0.max(1)..=record.cursor.0,
    )?;
    Ok(Signers {
        replaced,
        current,
        previous,
    })
}

fn checkpoint(ctx: &Ctx<'_>, space: SpaceId, position: Seq) -> Result<[u8; 32]> {
    let at = crate::verification::held_at(ctx, space, position)?
        .ok_or(HistoryGap::Unverified {
            position: position.0,
        })?
        .statement;
    rtk_broker::succession::fresh::checkpoint_digest(&at).map_err(refused)
}

fn verify_admissions<'a>(
    ctx: &Ctx<'_>,
    space: SpaceId,
    reports: impl Iterator<Item = &'a Signed<History>>,
) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    for report in reports {
        let Some(checked) = &report.statement.admission else {
            continue;
        };
        let at = &checked.checkpoint.statement;
        if at.position < record.joined_at {
            continue;
        }
        let missing = || HistoryGap::Admission {
            position: at.position.0,
        };
        let held = crate::verification::held_at(ctx, space, at.position)?.ok_or_else(missing)?;
        if held.statement.epoch != at.epoch
            || held.statement.epoch_authenticator != at.epoch_authenticator
            || held.statement.chain_heads != at.chain_heads
        {
            return Err(missing().into());
        }
    }
    Ok(())
}

fn fresh(ctx: &mut Ctx<'_>, offer: &Offer) -> Result<()> {
    if !offer.checked_at.is_fresh(ctx.now, INSPECTION_LIFETIME) {
        return Err(Outcome::PolicyStaleSyncRequired.into());
    }
    crate::server_keys::require_present(ctx.tx, offer.proposal.successor)?;
    ballot_ready(ctx, offer)
}

// Only known, readable controls can establish that the current governance
// still describes the common checkpoint. Call policy survives a call.
fn neutral_control(ctx: &Ctx<'_>, row: &receive::MessageRecord) -> Result<bool> {
    use rtk_proto::{ControlPayload, Payload};
    if !row.has_content() {
        return Ok(false);
    }
    Ok(match receive::held_opened(ctx.tx, row)?.1.payload {
        Payload::Control(ControlPayload::Attempt(_) | ControlPayload::OutcomeDetails { .. }) => {
            true
        }
        #[cfg(feature = "calls")]
        Payload::Control(ControlPayload::Domain { name, body })
            if name == crate::calls::CONTROL =>
        {
            use crate::calls::CallCommand;
            matches!(
                crate::calls::decode(&body),
                Ok(CallCommand::Start { .. }
                    | CallCommand::Join { .. }
                    | CallCommand::Answer { .. }
                    | CallCommand::Leave { .. }
                    | CallCommand::Check { .. }
                    | CallCommand::Serving { .. }
                    | CallCommand::Phone { .. }
                    | CallCommand::Record(_))
            )
        }
        Payload::Control(ControlPayload::Domain { name, .. }) => matches!(
            name.as_str(),
            crate::effect::DISCLOSURE_CONTROL
                | crate::effect::EXTENSION_TARGET_CONTROL
                | crate::verification::CONTROL
                | crate::ops::SUBSCRIPTION_CONTROL
                | crate::ops::SUBSCRIPTION_OFFER_CONTROL
                | crate::ops::MENTION_RESULT_CONTROL
                | crate::availability::CONTROL
        ),
        _ => false,
    })
}

// A current policy is usable at the checkpoint only when nothing in
// the excluded stretch could have installed it. Never grant authority
// from a later membership change, role edit or policy notice.
fn unchanged_governance(ctx: &Ctx<'_>, source: SpaceId, through: Seq) -> Result<()> {
    let record = space::load(ctx.tx, source)?;
    for n in through.0.saturating_add(1)..=record.cursor.0 {
        if unclear(ctx, source, Seq(n))?.is_some() || server_rules(ctx, source, Seq(n))? {
            return Err(HistoryGap::Governance { position: n }.into());
        }
    }
    Ok(())
}

/// Whether the server announced rules of its own at `seq`.
fn server_rules(ctx: &Ctx<'_>, source: SpaceId, seq: Seq) -> Result<bool> {
    use rtk_broker::wire::{Notice, NoticeDeliver};
    let key = crate::store::seq_key(source, seq);
    let notice: Option<NoticeDeliver> = ctx.tx.get(crate::native_broker::NOTICE, &key)?;
    Ok(notice.is_some_and(|n| matches!(n.notice, Notice::Policy(_) | Notice::Floor { .. })))
}

/// The same for a comparison with what this device recorded of every rule ([`past`]). A control that
/// it read when it came is in there with all that it changed, also if its text is gone by now.
pub(super) fn unread(ctx: &Ctx<'_>, source: SpaceId, seq: Seq) -> Result<Option<&'static str>> {
    use receive::MessageStatus;
    if let Some(row) = receive::message(ctx.tx, source, seq)?
        && row.header.statement.kind == rtk_types::Kind::Control
        && row.header.statement.op_class != rtk_types::OpClass::Membership
        && row.refused_at.is_none()
        && matches!(
            row.status,
            MessageStatus::Validated | MessageStatus::Own | MessageStatus::Burned
        )
        && !crate::missed::lacks(ctx.tx, source, seq)?
    {
        return Ok(None);
    }
    unclear(ctx, source, seq)
}

/// What the item at `seq` may have changed about who belongs or decides, where its own record
/// doesn't rule that out. The server's rules follow the sealed ones and say nothing of their own.
pub(super) fn unclear(ctx: &Ctx<'_>, source: SpaceId, seq: Seq) -> Result<Option<&'static str>> {
    let key = crate::store::seq_key(source, seq);
    let Some(row) = receive::message(ctx.tx, source, seq)? else {
        let known = ctx.tx.exists(crate::native_broker::NOTICE, &key)?;
        return Ok((!known).then_some("an item that this device does not have"));
    };
    if row.header.statement.op_class == rtk_types::OpClass::Membership {
        let renewal = row.status == receive::MessageStatus::Commit
            && ctx.tx.exists(crate::space_management::RENEWAL, &key)?;
        return Ok((!renewal).then_some("a change of the members' devices"));
    }
    let clear =
        row.header.statement.kind != rtk_types::Kind::Control || neutral_control(ctx, &row)?;
    Ok((!clear).then_some("a change that this device could not read or judge"))
}

/// What came after the agreed position, for a space that goes on without its stores.
#[derive(Default)]
struct After {
    shown: Vec<LaterChange>,
    unheard: BTreeSet<PrincipalId>,
    later: Vec<past::Later>,
}

/// Nothing may have changed after `at`, or, without the stores, everything that did is on a list
/// that leaves out nothing known here.
fn after(
    ctx: &mut Ctx<'_>,
    offer: &Offer,
    devices: &Devices,
    accounts: &[Signed<LaterChanges>],
    at: Seq,
) -> Result<Option<After>> {
    let source = offer.proposal.space;
    let Some(lost) = &offer.lost else {
        unchanged_governance(ctx, source, at)?;
        return Ok(None);
    };
    past::unchanged(ctx.tx, source, at, lost.rules_at)?;
    let known = past::known(offer, devices, accounts, at)?;
    let shown = past::shown(&known, devices);
    let later: Vec<_> = known.into_iter().map(|(later, _)| later).collect();
    past::complete(ctx, source, at, &later)?;
    Ok(Some(After {
        shown,
        unheard: past::unheard(devices, accounts),
        later,
    }))
}

/// The same list again from a certificate that was checked before.
pub(super) fn agreed_later(
    offer: &Offer,
    ballots: &[Ballot],
    at: Seq,
) -> Result<Option<Vec<past::Later>>> {
    let Some(lost) = &offer.lost else {
        return Ok(None);
    };
    let accounts = ballots.first().map_or(&[][..], |b| &b.later);
    let known = past::known(offer, &lost.devices(), accounts, at)?;
    Ok(Some(known.into_iter().map(|(later, _)| later).collect()))
}

fn examine(ctx: &mut Ctx<'_>, review: &FreshDraft) -> Result<(Plan, Option<Signed<History>>)> {
    let here = local(ctx, &review.offer, None)?;
    let proposal = &review.offer.statement.proposal;
    let comparison = proposal
        .compare_histories(
            &here.policy,
            &here.devices,
            &here.signers,
            review.reports.clone(),
        )
        .map_err(refused)?;
    let own = comparison.reports.get(&here.history.device);
    if own.is_some_and(|report| report.statement != here.history)
        || comparison.settings != here.history.settings
    {
        return Err(Outcome::Fenced.into());
    }
    verify_admissions(ctx, proposal.space, comparison.reports.values())?;
    let offer = &review.offer.statement;
    let after = after(ctx, offer, &here.devices, &review.later, comparison.through)?;
    let later = after.as_ref().map(|after| &after.later[..]);
    let members = super::lost::going_on(
        ctx,
        offer,
        &comparison.members,
        review.members.as_ref(),
        (comparison.through, later.unwrap_or_default()),
    )?;
    let hash = checkpoint(ctx, proposal.space, comparison.through)?;
    let rules = rules::derive(
        ctx,
        proposal.space,
        comparison.through,
        members.as_ref().unwrap_or(&comparison.members),
        later,
    )?;
    let mut plan = comparison
        .plan(
            proposal,
            &here.policy,
            &here.devices,
            hash,
            members,
            (rules.digest()?, rules.organizer),
        )
        .map_err(refused)?;
    plan.lost = offer.losses();
    let After { shown, unheard, .. } = after.unwrap_or_default();
    (plan.later, plan.unheard) = (shown, unheard);
    if space::find(ctx.tx, plan.destination)?.is_some() {
        return Err(Outcome::CasConflict.into());
    }
    Ok((plan, own.cloned()))
}

fn ready_to_vote(
    ctx: &mut Ctx<'_>,
    plan: &Plan,
    review: &FreshDraft,
    agreements: &[Agreement],
) -> Result<()> {
    let source = plan.statement.space;
    fresh(ctx, &review.offer.statement)?;
    require_uncommitted(ctx.tx, source, plan.statement.generation)?;
    if ctx
        .tx
        .get::<SuccessionVote>(VOTE, source.as_bytes())?
        .is_some_and(|vote| vote.statement.decision.generation >= plan.statement.generation)
    {
        return Err(Outcome::CasConflict.into());
    }
    verify_agreements(
        ctx,
        plan,
        agreements,
        &review.offer.statement,
        &review.later,
    )
}

fn checked(
    ctx: &mut Ctx<'_>,
    certificate: &Certificate,
    decided_at: Option<rtk_types::Timestamp>,
) -> Result<Plan> {
    let here = local(ctx, &certificate.offer, decided_at)?;
    let mut plan = certificate
        .verify(&here.policy, &here.devices, &here.signers)
        .map_err(refused)?;
    super::retirement::remember(ctx.tx, certificate.ballots.iter().map(|b| &b.vote))?;
    let source = plan.statement.space;
    let at = plan.statement.anchor.seq;
    verify_admissions(ctx, source, certificate.ballots.iter().map(|b| &b.report))?;
    let offer = &certificate.offer.statement;
    let accounts = certificate.ballots.first().map_or(&[][..], |b| &b.later);
    let after = after(ctx, offer, &here.devices, accounts, at)?;
    let later = after.as_ref().map(|after| &after.later[..]);
    super::lost::going_on(
        ctx,
        offer,
        &plan.members,
        Some(&plan.members),
        (at, later.unwrap_or_default()),
    )?;
    let terms = rules::derive(ctx, source, at, &plan.members, later)?;
    let After { shown, unheard, .. } = after.unwrap_or_default();
    (plan.later, plan.unheard) = (shown, unheard);
    if terms.digest()? != plan.rules
        || terms.organizer != plan.organizer
        || here.history.settings != plan.settings
        || checkpoint(ctx, source, at)? != plan.checkpoint
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(own) = certificate
        .ballots
        .iter()
        .find(|b| b.vote.statement.device == here.history.device)
        && own.report.statement != here.history
    {
        return Err(Outcome::Fenced.into());
    }
    Ok(plan)
}

/// Also long after the offer, and for somebody whom nobody waited for.
fn account(
    ctx: &mut Ctx<'_>,
    offer: &Signed<Offer>,
    proven: bool,
) -> Result<Option<Signed<LaterChanges>>> {
    let source = offer.statement.proposal.space;
    let Some(lost) = &offer.statement.lost else {
        return Ok(None);
    };
    let here = local(ctx, offer, None)?;
    let record = space::load(ctx.tx, source)?;
    let described = lost.rules_at.min(record.cursor);
    let start = record
        .joined_at
        .max(past::settled(ctx.tx, source, described)?);
    let changes = past::later(ctx, source, start, described)?;
    let proofs = if proven {
        super::proof::of(ctx.tx, source, &changes)?
    } else {
        Vec::new()
    };
    let account = LaterChanges {
        device: here.history.device,
        inspection: here.history.inspection,
        changes: rtk_codec::to_vec(&changes)?,
        proofs,
    };
    Ok(Some(Signed::sign(account, ctx.inner.keys().signing())?))
}

impl Endpoint {
    /// What this device knows of rule changes, for the comparison after a loss. Every member can
    /// give one, also somebody who has no vote. `None` where the stores survived.
    pub async fn later_changes(
        &self,
        offer: Signed<Offer>,
    ) -> Result<Option<Signed<LaterChanges>>> {
        self.run(move |ctx| account(ctx, &offer, false)).await
    }

    /// The same for somebody whom nobody waited for, with the messages that prove a change.
    pub async fn missed_changes(
        &self,
        offer: Signed<Offer>,
    ) -> Result<Option<Signed<LaterChanges>>> {
        self.run(move |ctx| account(ctx, &offer, true)).await
    }

    pub async fn succession_history(&self, offer: Signed<Offer>) -> Result<Signed<History>> {
        self.run(move |ctx| {
            let here = local(ctx, &offer, None)?;
            super::require_voting_device(ctx, offer.statement.proposal.space, &here.devices)?;
            fresh(ctx, &offer.statement)?;
            Ok(Signed::sign(here.history, ctx.inner.keys().signing())?)
        })
        .await
    }

    /// Compare the signed histories without authorizing installation.
    pub async fn draft_fresh(&self, draft: FreshDraft) -> Result<Plan> {
        self.run(move |ctx| {
            let (plan, own) = examine(ctx, &draft)?;
            own.ok_or(Outcome::PolicyDenied)?;
            fresh(ctx, &draft.offer.statement)?;
            Ok(plan)
        })
        .await
    }

    /// A binding vote requires every continuing member’s exact agreement.
    pub async fn appoint_fresh(
        &self,
        review: FreshDraft,
        agreements: Vec<Agreement>,
    ) -> Result<(Plan, std::result::Result<Ballot, ProposalId>)> {
        self.run(move |ctx| {
            let (plan, own) = examine(ctx, &review)?;
            own.ok_or(Outcome::PolicyDenied)?;
            let source = plan.statement.space;
            if let Some(ballot) = ctx.tx.get::<Ballot>(SIGNED, source.as_bytes())? {
                if ballot.vote.statement.decision != plan.statement {
                    return Err(Outcome::CasConflict.into());
                }
                return Ok((plan, Ok(ballot)));
            }
            ready_to_vote(ctx, &plan, &review, &agreements)?;
            let expires = review
                .offer
                .statement
                .checked_at
                .saturating_add(INSPECTION_LIFETIME);
            let (id, _) = ceremony::require_once(
                ctx,
                TypedDecision::FreshAppointment(plan.clone(), review.offer.statement.files),
                expires.saturating_since(ctx.now),
            )?;
            ctx.tx.put(REVIEW, id.as_bytes(), &(review, agreements))?;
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
            let (review, agreements): (FreshDraft, Vec<Agreement>) = ctx
                .tx
                .get(REVIEW, id.as_bytes())?
                .ok_or(Outcome::PolicyStaleSyncRequired)?;
            let (plan, report) = examine(ctx, &review)?;
            let source = plan.statement.space;
            let report = report.ok_or(Outcome::PolicyDenied)?;
            ready_to_vote(ctx, &plan, &review, &agreements)?;
            let pending = ceremony::pending(ctx.tx, id)?.ok_or(Outcome::CeremonyRequired)?;
            if ceremony::decision(&pending)?
                != TypedDecision::FreshAppointment(plan.clone(), review.offer.statement.files)
            {
                return Err(Outcome::HeaderMismatch.into());
            }
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let vote = super::retirement::sign(ctx, plan.statement)?;
            ctx.tx.put(
                SIGNED,
                source.as_bytes(),
                &Ballot {
                    later: review.later,
                    report,
                    vote,
                    organizer: plan.organizer,
                    rules: plan.rules,
                    checkpoint: plan.checkpoint,
                    members: plan.members,
                },
            )?;
            ctx.tx.delete(REVIEW, id.as_bytes())?;
            freeze(ctx, source)?;
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }

    /// A prepared archive has no authority to settle old work.
    pub async fn retired_destination(&self, source: SpaceId) -> Result<Option<SpaceId>> {
        self.run(move |ctx| ctx.tx.get(RETIRED, source.as_bytes()))
            .await
    }

    /// Current holder of the retired space's evidence and file duties.
    pub async fn archive_holder(&self, source: SpaceId) -> Result<Option<SpaceId>> {
        self.run(move |ctx| Ok(super::archive(ctx.tx, source)?.map(|(holder, _, _)| holder)))
            .await
    }

    /// Whether the own home, which still serves, vouches for the organizer of the group `destination`:
    /// a partner's server ordered the space that it goes on from.
    pub async fn opens_beside_home(&self, destination: SpaceId) -> Result<bool> {
        self.run(move |ctx| Ok(opened_with(ctx, destination)?.is_some()))
            .await
    }

    /// The space whose own session reaches the server of `held`. None where the home session does,
    /// because a partner's server ordered the space before.
    pub async fn session_of(&self, held: SpaceId) -> Result<Option<SpaceId>> {
        self.run(move |ctx| Ok((!sequencer::through_home(ctx.tx, held)?).then_some(held)))
            .await
    }

    /// What the server that was appointed as `successor` signed about the work that was open.
    pub(crate) async fn read_work(
        &self,
        successor: rtk_crypto::VerifyingKey,
        work: Signed<rtk_broker::succession::fresh::Work>,
    ) -> Result<rtk_broker::succession::fresh::Work> {
        self.run(move |ctx| {
            check_work(ctx, successor, &work)?;
            Ok(work.statement)
        })
        .await
    }

    pub async fn appointed_space(&self, source: SpaceId) -> Result<(Plan, Certificate)> {
        self.run(move |ctx| {
            // Activation checked and sealed the certificate and plan together.
            // A closed source must never be treated as a fresh ballot again.
            if let Some(dest) = ctx.tx.get::<SpaceId>(RETIRED, source.as_bytes())? {
                let active = live(ctx.tx, dest)?.ok_or(Outcome::Fenced)?;
                let archive: Archive = ctx
                    .tx
                    .get(ARCHIVE, dest.as_bytes())?
                    .ok_or(Outcome::Fenced)?;
                if active.plan.statement.space != source
                    || active.plan.destination != dest
                    || archive.certificate.offer.statement.proposal.successor != active.key
                {
                    return Err(Outcome::Fenced.into());
                }
                return Ok((active.plan, archive.certificate));
            }
            let saved: Certificate = ctx
                .tx
                .get(CERTIFIED, source.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            let plan = checked(ctx, &saved, None)?;
            if plan.statement.space != source {
                return Err(Outcome::Fenced.into());
            }
            Ok((plan, saved))
        })
        .await
    }

    pub async fn certify_fresh(&self, mut certificate: Certificate) -> Result<(Plan, Certificate)> {
        self.run_changed(move |ctx| {
            certificate.ballots.sort_by_key(|b| b.vote.statement.device);
            let plan = checked(ctx, &certificate, None)?;
            // Every voter agreed to the same list by the digest of the rules. Once is enough.
            for ballot in certificate.ballots.iter_mut().skip(1) {
                ballot.later.clear();
            }
            let source = plan.statement.space;
            if let Some(old) = ctx.tx.get::<Certificate>(CERTIFIED, source.as_bytes())?
                && old.offer.statement.checked_at >= certificate.offer.statement.checked_at
                && old
                    .ballots
                    .first()
                    .is_some_and(|b| b.vote.statement.decision == plan.statement)
            {
                checked(ctx, &old, None)?;
                return Ok((plan, old));
            }
            ctx.tx.put(CERTIFIED, source.as_bytes(), &certificate)?;
            freeze(ctx, source)?;
            ctx.next_generation()?;
            Ok((plan, certificate))
        })
        .await
    }
}

// The participant's agreement is distinct from a quorum ballot. Keep the
// old space as the owner of every message, retention decision and role.
const RENEWAL: &str = "fresh-membership-decision";
const JOIN_REVIEW: &str = "fresh-membership-review";
const AGREED: &str = "fresh-membership-agreement";
pub(crate) const ARCHIVE: &str = "fresh-membership-archive";
type Agreement = Signed<crate::RecoveryAgreement>;

use rtk_broker::succession::fresh::Assembly as Archive;

/// Metadata only. Read the original references through the usual view gates.
pub struct FreshArchive {
    /// What was lost with the old server and which changes did or did not come along.
    pub lost: Option<String>,
    pub active: bool,
    pub plan: Plan,
    pub name: String,
    pub roles: Vec<String>,
    pub role_holders: std::collections::BTreeMap<String, Vec<PrincipalId>>,
    pub creator: PrincipalId,
    pub approval_threshold: usize,
    pub carried: Vec<rtk_types::MessageRef>,
}

pub(crate) const ACTIVE: &str = "succession-open";
pub(super) const RETIRED: &str = "succession-closed";

#[derive(Serialize, Deserialize)]
pub(super) struct Active {
    pub plan: Plan,
    pub key: rtk_crypto::VerifyingKey,
    pub receipt: Signed<rtk_broker::succession::fresh::Receipt>,
    pub welcome: Option<[u8; 32]>,
}

/// It may have changed its key since the appointment. This endpoint then follows the change too.
fn check_work(
    ctx: &Ctx<'_>,
    successor: rtk_crypto::VerifyingKey,
    work: &Signed<rtk_broker::succession::fresh::Work>,
) -> Result<()> {
    rtk_broker::succession::fresh::Work::signer(work, successor).map_err(refused)?;
    let changes = &work.statement.changes;
    crate::server_keys::take_appointed(ctx.tx, Some(changes).filter(|line| !line.is_empty()))
}

pub(super) fn live(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Active>> {
    tx.get(ACTIVE, space.as_bytes())
}

type Receipt = Signed<rtk_broker::succession::fresh::Receipt>;

fn renewal(tx: &Tx<'_>, destination: SpaceId) -> Result<Option<Receipt>> {
    tx.get(RENEWAL, destination.as_bytes())
}

fn prepared(ctx: &mut Ctx<'_>, destination: SpaceId) -> Result<Option<Plan>> {
    if let Some(active) = live(ctx.tx, destination)? {
        if !space::load(ctx.tx, active.plan.statement.space)?
            .policy
            .holds_at(ctx.principal()?, "read", ctx.now)
        {
            return Err(Outcome::NotVisible.into());
        }
        return Ok(Some(active.plan));
    }
    let Some(saved) = ctx.tx.get::<Archive>(ARCHIVE, destination.as_bytes())? else {
        return Ok(None);
    };
    let plan = match renewal(ctx.tx, destination)? {
        Some(receipt) => admission::decision(ctx, &receipt)?.0,
        None => participant(ctx, &saved.certificate, None)?,
    };
    if plan.destination != destination {
        return Err(Outcome::Fenced.into());
    }
    if !space::load(ctx.tx, plan.statement.space)?.policy.holds_at(
        ctx.principal()?,
        "read",
        ctx.now,
    ) {
        return Err(Outcome::NotVisible.into());
    }
    Ok(Some(plan))
}

/// Reuse the installation and the exact ballot set checked on activation.
pub(super) fn opened(
    ctx: &Ctx<'_>,
    destination: SpaceId,
) -> Result<Option<(SpaceId, rtk_custodian::follow::Moved)>> {
    let Some(active) = live(ctx.tx, destination)? else {
        return Ok(None);
    };
    let source = active.plan.statement.space;
    let Some(page) = crate::custody_evidence::server_page(ctx.tx, source)? else {
        return Ok(None);
    };
    let archive: Archive = ctx
        .tx
        .get(ARCHIVE, destination.as_bytes())?
        .ok_or(Outcome::Fenced)?;
    let policy = match &archive.certificate.offer.statement.lost {
        Some(lost) => lost.policy.clone(),
        None => ctx
            .tx
            .get(crate::join::BROKER_POLICY, source.as_bytes())?
            .ok_or(Outcome::PolicyInputStale)?,
    };
    let decision = rtk_broker::succession::Appointment {
        statement: active.plan.statement,
        votes: archive
            .certificate
            .ballots
            .into_iter()
            .map(|b| b.vote)
            .collect(),
        continuity: None,
        // The installation below says which key it was signed with.
        changes: Default::default(),
    };
    Ok(Some((
        source,
        page.shown(
            archive.certificate.offer.statement.proposal,
            policy,
            decision,
            active.receipt.statement.installed,
            Some(active.plan.opening),
        ),
    )))
}

/// Only for reads. Never translate a write, burn, receipt or effect ID.
pub(crate) fn read_prefix(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<(SpaceId, Option<Seq>)> {
    if let Some(dest) = ctx.tx.get::<SpaceId>(RETIRED, space.as_bytes())? {
        let plan = prepared(ctx, dest)?.ok_or(Outcome::Fenced)?;
        if plan.statement.space != space {
            return Err(Outcome::Fenced.into());
        }
        return Ok((space, Some(plan.statement.anchor.seq)));
    }
    if ctx.tx.exists(ACTIVE, space.as_bytes())? {
        return Ok((space, None));
    }
    Ok(prepared(ctx, space)?.map_or((space, None), |plan| {
        (plan.statement.space, Some(plan.statement.anchor.seq))
    }))
}

fn agreement_id(plan: &Plan) -> Result<[u8; 32]> {
    plan.agreement_id().map_err(refused)
}

/// The member's own stay must agree with the voters through the anchor.
/// Agreement about sender chains alone would miss a disputed server notice.
fn participant(
    ctx: &mut Ctx<'_>,
    certificate: &Certificate,
    decided_at: Option<rtk_types::Timestamp>,
) -> Result<Plan> {
    let plan = checked(ctx, certificate, decided_at)?;
    participant_history(
        ctx,
        &plan,
        &certificate.offer.statement.proposal,
        certificate.ballots.iter().map(|b| &b.report),
    )?;
    Ok(plan)
}

fn participant_history<'a>(
    ctx: &mut Ctx<'_>,
    plan: &Plan,
    proposal: &rtk_broker::succession::Proposal,
    reports: impl Iterator<Item = &'a Signed<History>>,
) -> Result<()> {
    let source = plan.statement.space;
    let at = plan.statement.anchor.seq;
    let held = space::load(ctx.tx, source)?;
    if plan.left_out.contains(&ctx.principal()?) {
        return Err(HistoryGap::LeftOut.into());
    }
    for &member in &plan.members {
        if member != ctx.principal()? && space::consent_withdrawn(ctx, &held, member)? {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    if !plan.members.contains(&ctx.principal()?)
        || held.joined_at > at
        || held.cursor < at
        // A server that is gone may have shown somebody without a vote more than the voters had. Like
        // everything after the agreed position it does not count, and a restriction in it can be
        // brought afterwards. One that still serves would have shown it to all.
        || (held.cursor > plan.end && proposal.rebuilt.is_none())
        || space::find(ctx.tx, plan.destination)?.is_some()
    {
        return Err(Outcome::Fenced.into());
    }
    if let Some((_, later)) = crate::contradiction::broker_proof(ctx.tx, source)?
        && plan
            .fork
            .is_none_or(|fork| later.statement.seq < fork || later.statement.seq > plan.end)
    {
        return Err(Outcome::Fenced.into());
    }
    let mut common = std::collections::BTreeMap::new();
    for report in reports {
        for record in &report.statement.records {
            if record.statement.seq <= at {
                common.insert(record.statement.seq, &record.statement);
            }
        }
    }
    // Earlier material is covered by the first admission checkpoint,
    // compared to this member's own record in verify_admissions.
    let first = common.keys().next().ok_or(Outcome::Fenced)?;
    let unseen = proposal.rebuilt.unwrap_or(Seq(0));
    let mut page = rtk_broker::succession::PageCheck::default();
    let last_page = proposal
        .pages
        .last_key_value()
        .map_or(Seq(0), |(end, _)| *end);
    for n in held.joined_at.0.max(first.0)..=at.0 {
        let own = receive::shown(ctx.tx, source, Seq(n))?
            .ok_or(HistoryGap::Unverified { position: n })?;
        if Seq(n) > unseen && Seq(n) <= last_page {
            let seen = sequencer::verify_item(ctx, &own)?;
            if seen.seq != Seq(n)
                || matches!(
                    page.observe(proposal, seen).map_err(refused)?,
                    Some((_, false))
                )
            {
                return Err(HistoryGap::Different { position: n }.into());
            }
            continue;
        }
        if common
            .get(&Seq(n))
            .is_none_or(|seen| !seen.same_item(&own.statement))
        {
            return Err(HistoryGap::Different { position: n }.into());
        }
    }
    Ok(())
}

/// Assembly is durable evidence of past agreement. Only this device's
/// own confirmation, still in time, can answer a current request to ask.
fn current_agreement(ctx: &Ctx<'_>, plan: &Plan) -> Result<Option<Agreement>> {
    let Some(prior) = ctx
        .tx
        .get::<Agreement>(AGREED, plan.destination.as_bytes())?
    else {
        return Ok(None);
    };
    if prior.statement.expires <= ctx.now {
        return Ok(None);
    }
    let own = prior.verify(&ctx.inner.keys().signing().verifying_key())?;
    if own.device != ctx.inner.device
        || own.principal != ctx.principal()?
        || own.plan != agreement_id(plan)?
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    Ok(Some(prior))
}

fn verify_agreements(
    ctx: &mut Ctx<'_>,
    plan: &Plan,
    agreements: &[Agreement],
    offer: &Offer,
    accounts: &[Signed<LaterChanges>],
) -> Result<()> {
    let devices = space::shown_roster(ctx, plan.statement.space)?
        .into_iter()
        .map(|cert| (person_device(&cert), (cert.principal, cert.device_key)))
        .collect();
    plan.verify_agreements(&devices, agreements, ctx.now)
        .map_err(refused)?;
    if let Some(lost) = &offer.lost {
        let at = plan.statement.anchor.seq;
        let later: Vec<_> = past::known(offer, &lost.devices(), accounts, at)?
            .into_iter()
            .map(|(later, _)| later)
            .collect();
        let (_, gone) = past::gone(&later);
        for agreement in agreements {
            let own = &agreement.statement;
            super::lost::was_here(ctx, offer, (own.principal, own.device), at, &gone)?;
        }
    }
    if !plan.members.contains(&ctx.principal()?) {
        // An administrator can vote without continuing in the destination.
        return Ok(());
    }
    let own: Agreement = ctx
        .tx
        .get(AGREED, plan.destination.as_bytes())?
        .ok_or(Outcome::PolicyDenied)?;
    if own.statement.principal != ctx.principal()? || !agreements.contains(&own) {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

/// Two people can share a device number. This names one device of one person wherever no order of
/// admission is known yet.
fn person_device(cert: &rtk_proto::DeviceCertificate) -> rtk_types::DeviceId {
    rtk_proto::qualified_device(cert.principal, cert.device)
}

fn pending_sends(ctx: &Ctx<'_>, space: SpaceId) -> Result<u64> {
    Ok(crate::outbox::entries(ctx.tx, space)?
        .iter()
        .filter(|e| e.waits() && matches!(e.kind, crate::outbox::EntryKind::Message))
        .count() as u64)
}

fn request_agreement(
    ctx: &mut Ctx<'_>,
    draft: &FreshDraft,
    plan: Plan,
    retired: bool,
) -> Result<(Plan, std::result::Result<Agreement, ProposalId>)> {
    if let Some(prior) = current_agreement(ctx, &plan)? {
        return Ok((plan, Ok(prior)));
    }
    if retired {
        ballot_ready(ctx, &draft.offer.statement)?;
    } else {
        fresh(ctx, &draft.offer.statement)?;
    }
    let (id, _) = ceremony::require_once(
        ctx,
        TypedDecision::FreshMembership(plan.clone(), pending_sends(ctx, plan.statement.space)?),
        INSPECTION_LIFETIME,
    )?;
    ctx.tx.put(JOIN_REVIEW, id.as_bytes(), draft)?;
    Ok((plan, Err(id)))
}

impl From<Certificate> for FreshDraft {
    fn from(certificate: Certificate) -> Self {
        Self {
            members: certificate.ballots.first().map(|b| b.members.clone()),
            later: certificate
                .ballots
                .first()
                .map(|b| b.later.clone())
                .unwrap_or_default(),
            offer: certificate.offer,
            reports: certificate.ballots.into_iter().map(|b| b.report).collect(),
        }
    }
}

fn proposed_membership(ctx: &mut Ctx<'_>, draft: &FreshDraft) -> Result<Plan> {
    let (plan, _) = examine(ctx, draft)?;
    participant_history(
        ctx,
        &plan,
        &draft.offer.statement.proposal,
        draft.reports.iter(),
    )?;
    Ok(plan)
}

impl Endpoint {
    pub async fn agree_draft(
        &self,
        draft: FreshDraft,
    ) -> Result<(Plan, std::result::Result<Agreement, ProposalId>)> {
        self.run(move |ctx| {
            let plan = proposed_membership(ctx, &draft)?;
            request_agreement(ctx, &draft, plan, false)
        })
        .await
    }

    /// Every person confirms separately, including every voter.
    pub async fn agree_fresh(
        &self,
        certificate: Certificate,
    ) -> Result<(Plan, std::result::Result<Agreement, ProposalId>)> {
        self.run(move |ctx| {
            let plan = participant(ctx, &certificate, None)?;
            request_agreement(ctx, &certificate.into(), plan, false)
        })
        .await
    }

    /// After retirement the old holder cannot supply a new inspection.
    /// Use the final decision for this device's previously agreed roster.
    /// Only a new separated confirmation can extend an expired approval.
    pub async fn renew_fresh(
        &self,
        receipt: Receipt,
    ) -> Result<(Plan, std::result::Result<Agreement, ProposalId>)> {
        self.run(move |ctx| {
            let (plan, saved) = admission::decision(ctx, &receipt)?;
            ctx.tx.put(RENEWAL, plan.destination.as_bytes(), &receipt)?;
            request_agreement(ctx, &saved.certificate.into(), plan, true)
        })
        .await
    }

    pub async fn confirm_membership(
        &self,
        id: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let pending = ceremony::pending(ctx.tx, id)?.ok_or(Outcome::CeremonyRequired)?;
            let TypedDecision::FreshMembership(wanted, count) = ceremony::decision(&pending)?
            else {
                return Err(Outcome::HeaderMismatch.into());
            };
            let plan = if let Some(receipt) = renewal(ctx.tx, wanted.destination)? {
                let (plan, saved) = admission::decision(ctx, &receipt)?;
                ballot_ready(ctx, &saved.certificate.offer.statement)?;
                plan
            } else {
                let draft: FreshDraft = ctx
                    .tx
                    .get(JOIN_REVIEW, id.as_bytes())?
                    .ok_or(Outcome::PolicyStaleSyncRequired)?;
                let plan = proposed_membership(ctx, &draft)?;
                fresh(ctx, &draft.offer.statement)?;
                plan
            };
            if plan != wanted || count != pending_sends(ctx, plan.statement.space)? {
                return Err(Outcome::HeaderMismatch.into());
            }
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let deletions = match plan.lost {
                Some(_) => {
                    super::lost::deletions(ctx, plan.statement.space, plan.statement.anchor.seq)?
                }
                None => Vec::new(),
            };
            let agreement = Signed::sign(
                crate::RecoveryAgreement {
                    plan: agreement_id(&plan)?,
                    principal: ctx.principal()?,
                    device: ctx.inner.device,
                    expires: ctx.now.saturating_add(rtk_types::DurationMs::from_hours(1)),
                    deletions,
                },
                ctx.inner.keys().signing(),
            )?;
            ctx.tx
                .put(AGREED, plan.destination.as_bytes(), &agreement)?;
            ctx.tx.delete(JOIN_REVIEW, id.as_bytes())?;
            ctx.next_generation()?;
            Ok(())
        })
        .await
    }

    pub async fn assemble_fresh(
        &self,
        certificate: Certificate,
        mut agreements: Vec<Agreement>,
    ) -> Result<Plan> {
        self.run_changed(move |ctx| {
            let plan = participant(ctx, &certificate, None)?;
            agreements.sort_by_key(|a| a.statement.principal);
            let key = plan.destination.as_bytes();
            if let Some(prior) = ctx.tx.get::<Archive>(ARCHIVE, key)? {
                if checked(ctx, &prior.certificate, None)? != plan {
                    return Err(Outcome::CasConflict.into());
                }
                if prior.agreements == agreements {
                    return Ok(plan);
                }
                // The group and checkpoint cannot change. A participant
                // delayed past expiry can bring a renewed set of consents.
                // Check every signature again before replacing the set.
            }
            let later = certificate.ballots.first().map_or(&[][..], |b| &b.later);
            verify_agreements(ctx, &plan, &agreements, &certificate.offer.statement, later)?;
            let source = plan.statement.space.as_bytes();
            if ctx
                .tx
                .get::<Certificate>(CERTIFIED, source)?
                .is_none_or(|old| {
                    old.offer.statement.checked_at < certificate.offer.statement.checked_at
                        || old
                            .ballots
                            .first()
                            .is_none_or(|b| b.vote.statement.decision != plan.statement)
                })
            {
                ctx.tx.put(CERTIFIED, source, &certificate)?;
            }
            freeze(ctx, plan.statement.space)?;
            ctx.tx.put(
                ARCHIVE,
                key,
                &Archive {
                    certificate,
                    agreements,
                },
            )?;
            ctx.next_generation()?;
            Ok(plan)
        })
        .await
    }

    /// The historical scope for a local read of a prepared archive.
    /// The caller must keep the original ID on all returned references.
    pub async fn recovery_prefix(&self, space: SpaceId) -> Result<(SpaceId, Option<Seq>)> {
        self.run(move |ctx| read_prefix(ctx, space)).await
    }

    /// Read by reference, without making a second copy of the body or
    /// spending a counted view simply to list it. No 64-item carry list.
    pub async fn fresh_archive(&self, destination: SpaceId) -> Result<Option<FreshArchive>> {
        self.run_changed(move |ctx| {
            let Some(plan) = prepared(ctx, destination)? else {
                return Ok(None);
            };
            let source = plan.statement.space;
            let record = space::load(ctx.tx, source)?;
            let mut carried = Vec::new();
            for n in record.joined_at.0.max(1)..=plan.statement.anchor.seq.0 {
                if let Some(row) = receive::message(ctx.tx, source, Seq(n))?
                    && row.has_content()
                    && row.header.statement.kind != rtk_types::Kind::Secret
                    && crate::dispatch::retention_gate(ctx, row.reference())?.is_ok()
                {
                    carried.push(row.reference());
                }
            }
            let saved: Archive = ctx
                .tx
                .get(ARCHIVE, destination.as_bytes())?
                .ok_or(Outcome::Fenced)?;
            let at = plan.statement.anchor.seq;
            let certificate = &saved.certificate;
            let later = agreed_later(&certificate.offer.statement, &certificate.ballots, at)?;
            let starting = rules::derive(ctx, source, at, &plan.members, later.as_deref())?;
            let lost = super::lost::told(ctx, &plan)?;
            let role_holders: std::collections::BTreeMap<_, Vec<_>> = starting
                .roles
                .iter()
                .filter(|(_, role)| role.expires.is_none_or(|expiry| expiry > ctx.now))
                .map(|(name, role)| (name.clone(), role.holders.iter().copied().collect()))
                .collect();
            Ok(Some(FreshArchive {
                lost,
                active: ctx.tx.exists(ACTIVE, destination.as_bytes())?,
                plan,
                name: record.shown_name(),
                roles: role_holders.keys().cloned().collect(),
                role_holders,
                creator: starting.base.creator,
                approval_threshold: starting.base.approval_threshold,
                carried,
            }))
        })
        .await
    }
}
