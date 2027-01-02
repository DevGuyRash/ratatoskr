//! Principal approval and durable adoption at a space’s intact tip (PRD §18.2, §18.4).
//! Members exchange the proposal and signed votes outside the failed server. A vote
//! never switches routes. The successor must first acknowledge the joint decision.

pub(crate) mod fresh;
pub(crate) mod late;
mod lost;
pub(crate) mod past;
pub(crate) mod proof;
pub use late::{LateChange, LateList, LateStep, WaitingChanges};
pub use lost::Losses;
pub(crate) use lost::{changes, unheard};
pub(crate) mod retirement;
pub(crate) use fresh::{
    ARCHIVE, agreed_add, agreed_snapshot, consume, handover, invited, opened_with, read_prefix,
    record_home,
};
pub use fresh::{FreshArchive, FreshDraft};

use rtk_broker::succession::{
    Appointment, Devices, HistoryGap, Installed, Offer, Proposal, require_intact_tip,
};
use rtk_crypto::VerifyingKey;
use rtk_delivery::{SuccessionStatement, SuccessionVote};
use rtk_proto::{CeremonyConfirmation, Signed};
use rtk_types::{HasOutcome, Outcome, Seq, SpaceId};
use serde::{Deserialize, Serialize};

use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{Endpoint, Result, SdkError, TypedDecision, ceremony, receive, sequencer, space};

const INSPECTION_LIFETIME: rtk_types::DurationMs = rtk_types::DurationMs::from_mins(5);
pub(crate) const INSPECTED: &str = "succession-inspected";
pub(crate) const VOTE: &str = "succession-vote";
const OFFER: &str = "succession-review";
const APPROVED: &str = "succession-approved";
pub(crate) const MOVES: &str = "succession-moves";

#[derive(Serialize, Deserialize)]
pub(crate) struct Move {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub votes: Vec<SuccessionVote>,
    // Later policy edits must not authorize a signer for an earlier generation.
    pub eligible: std::collections::BTreeSet<rtk_proto::BrokerId>,
    pub previous: VerifyingKey,
    pub successor: VerifyingKey,
    pub installed: Signed<Installed>,
    /// What a custodian accepts the move by, where this device had it from the former server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<rtk_custodian::follow::Moved>,
}

pub(crate) fn moves(tx: &Tx<'_>, space: SpaceId) -> Result<Vec<Move>> {
    Ok(tx.get(MOVES, space.as_bytes())?.unwrap_or_default())
}

/// A newcomer did not witness the old epochs. Require the actual votes
/// under independently certified voter keys and the installed receipt
/// for each generation. An invitation cannot itself name a new broker.
pub(crate) fn invited_moves(ctx: &Ctx<'_>, letter: &space::Invitation) -> Result<Vec<Move>> {
    use rtk_delivery::{SuccessionPolicy, SuccessionSigner, verify_succession};
    if letter.appointments.is_empty() {
        return Ok(Vec::new());
    }
    let plan = letter
        .policy
        .succession
        .as_ref()
        .ok_or(Outcome::NotAdmitted)?;
    if plan.pair.is_some() {
        return Err(Outcome::NotAdmitted.into());
    }
    let origin = match invited_partner(ctx, letter)? {
        // The list may name the lost server or the one that its org has now.
        Some(_) => crate::server_keys::newest(ctx.tx, plan.origin)?,
        None => ctx.inner.trust.broker,
    };
    let quorum = plan
        .quorum(&space::admission_lock(&letter.group))
        .map_err(refused)?;
    let (eligible, required) = quorum.required().map_err(|e| SdkError::from(e.outcome()))?;
    crate::server_keys::require_uncontradicted(ctx.tx, &letter.appointed_keys)?;
    let mut previous = origin;
    let mut generation = rtk_types::Generation(1);
    let mut after = Seq(0);
    let mut result = Vec::new();
    for (installed, votes) in &letter.appointments {
        let statement = Installed::verify(installed).map_err(refused)?;
        let named = installed.statement.voted_key();
        crate::server_keys::require_uncontradicted(ctx.tx, installed.statement.changes())?;
        if votes.len() != required || statement.anchor.seq <= after || previous == named {
            return Err(Outcome::Fenced.into());
        }
        let mut devices = std::collections::BTreeMap::new();
        let selected = statement.selection.as_ref().ok_or(Outcome::NotAdmitted)?;
        if !selected.voters.is_subset(&eligible) {
            return Err(Outcome::PolicyDenied.into());
        }
        for &principal in &selected.voters {
            let facts = crate::facts::load(ctx.tx, principal)?.ok_or(Outcome::PolicyInputStale)?;
            for vote in votes {
                let device = vote.statement.device;
                if let Some(key) = facts.keys_of(device).find(|key| vote.verify(key).is_ok()) {
                    devices.insert(
                        device,
                        SuccessionSigner {
                            principal,
                            key: *key,
                            verified_anchor: statement.anchor,
                        },
                    );
                }
            }
        }
        let mut rule = SuccessionPolicy {
            space: letter.space,
            generation,
            eligible_brokers: plan
                .eligible(&letter.appointed_keys, named)
                .map_err(refused)?,
            released_by: Default::default(),
            quorum: quorum.clone(),
            devices,
        };
        plan.count_releases(votes, &mut rule).map_err(refused)?;
        verify_succession(statement, votes, &rule).map_err(|e| SdkError::from(e.outcome()))?;
        result.push(Move {
            votes: votes.clone(),
            proof: None,
            previous,
            eligible: plan.brokers.clone(),
            successor: named,
            installed: installed.clone(),
        });
        previous = named;
        generation = statement.generation;
        after = statement.anchor.seq;
    }
    if letter.sequencer
        != Some(rtk_proto::BrokerId::from_key(&present_of(
            letter, previous,
        )?))
    {
        return Err(Outcome::Fenced.into());
    }
    Ok(result)
}

/// The key that the server `appointed` uses by the time of the letter. It may have changed its key
/// after the appointment. The letter then has the changes as both keys signed them.
fn present_of(letter: &space::Invitation, appointed: VerifyingKey) -> Result<VerifyingKey> {
    for line in &letter.appointed_keys {
        if let Some(last) = line.last()
            && letter.sequencer == Some(rtk_proto::BrokerId::from_key(&last))
            && line.names(&rtk_proto::BrokerId::from_key(&appointed))
        {
            line.since(&appointed)
                .map_err(|_| Outcome::SignatureInvalid)?;
            return Ok(last);
        }
    }
    Ok(appointed)
}

/// The partner org whose server ordered the space of `letter` first; `None` for the own one. The
/// installed list has to name that server, or one that the members appointed after it. With the
/// home gone a list may name the replacement alone.
fn invited_partner(
    ctx: &Ctx<'_>,
    letter: &space::Invitation,
) -> Result<Option<sequencer::Partner>> {
    let plan = letter
        .policy
        .succession
        .as_ref()
        .ok_or(Outcome::NotAdmitted)?;
    let appointed = letter
        .appointments
        .iter()
        .map(|(installed, _)| installed.statement.voted_key());
    for key in std::iter::once(plan.origin).chain(appointed) {
        let named = Some(rtk_proto::BrokerId::from_key(&key));
        match sequencer::named(ctx, named) {
            Err(error) if error.outcome() == Outcome::NotAdmitted => {}
            found => return found,
        }
    }
    Err(Outcome::NotAdmitted.into())
}

/// Who orders the space of `letter` for this device, where its members appointed the server.
/// Absent where nobody did.
pub(crate) fn invited_to(
    ctx: &Ctx<'_>,
    letter: &space::Invitation,
) -> Result<Option<(VerifyingKey, Option<sequencer::Partner>)>> {
    let Some(last) = invited_moves(ctx, letter)?.pop() else {
        return Ok(None);
    };
    let key = present_of(letter, last.successor)?;
    let partner =
        invited_partner(ctx, letter)?.map(|partner| sequencer::Partner { key, ..partner });
    Ok(Some((key, partner)))
}

pub(crate) fn join_installed(ctx: &Ctx<'_>, letter: &space::Invitation) -> Result<()> {
    let mut incoming = invited_moves(ctx, letter)?;
    if incoming.is_empty() {
        return Ok(());
    }
    let current = moves(ctx.tx, letter.space)?;
    if current.len() > incoming.len()
        || current
            .iter()
            .zip(&incoming)
            .any(|(old, new)| old.installed != new.installed)
    {
        return Err(Outcome::Fenced.into());
    }
    // The invitation proves the installation but cannot supply the former server's
    // page that this device retained for its custodian.
    for (old, new) in current.into_iter().zip(&mut incoming) {
        new.proof = old.proof;
        if !old.votes.is_empty() {
            new.votes = old.votes;
        }
    }
    for entry in &incoming {
        retirement::remember(ctx.tx, entry.votes.iter())?;
    }
    crate::server_keys::take_appointed(ctx.tx, &letter.appointed_keys)?;
    for entry in &incoming {
        crate::server_keys::take_appointed(ctx.tx, entry.installed.statement.changes())?;
    }
    ctx.tx.put(MOVES, letter.space.as_bytes(), &incoming)?;
    ctx.inner.route_change.send_replace(());
    Ok(())
}

/// The key of the appointed server that this device has a session of its own with for `space`.
/// None where the home session carries it, also to a server that a partner's space moved to.
pub(crate) fn session_key(tx: &Tx<'_>, space: SpaceId) -> Result<Option<VerifyingKey>> {
    if sequencer::through_home(tx, space)? {
        return Ok(None);
    }
    current(tx, space)
}

pub(crate) fn current(tx: &Tx<'_>, space: SpaceId) -> Result<Option<VerifyingKey>> {
    let key = match moves(tx, space)?.last() {
        Some(entry) => Some(entry.successor),
        None => match fresh::live(tx, space)? {
            Some(active) => Some(active.key),
            None => crate::pair_service::original(tx, space)?,
        },
    };
    // The appointed server may have replaced its key since.
    key.map(|key| crate::server_keys::newest(tx, key))
        .transpose()
}

fn refused(error: rtk_broker::BrokerError) -> SdkError {
    match error {
        rtk_broker::BrokerError::SuccessionHistory(gap) => gap.into(),
        other => other.outcome().into(),
    }
}

pub(crate) fn administrators(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    at: rtk_types::Timestamp,
) -> Result<std::collections::BTreeSet<rtk_types::PrincipalId>> {
    let right = rtk_policy::Right::new("space:admin")?;
    let mut principals = std::collections::BTreeSet::new();
    for cert in space::shown_roster(ctx, record.space)? {
        if crate::authority::may_at(record, cert.principal, &right, at)? {
            principals.insert(cert.principal);
        }
    }
    Ok(principals)
}

fn require_complete(tx: &Tx<'_>, record: &space::SpaceRecord, tip: Seq) -> Result<()> {
    require_intact_tip(record.cursor, tip)?;
    if tx.any_with_prefix(kind::AHEAD, record.space.as_bytes())? {
        return Err(HistoryGap::Buffered.into());
    }
    Ok(())
}

fn own_slot(ctx: &Ctx<'_>, space: SpaceId) -> Result<rtk_types::DeviceId> {
    crate::chain::slot(ctx.tx, space, ctx.principal()?, ctx.inner.device)
}

fn can_vote(ctx: &Ctx<'_>, space: SpaceId, devices: &Devices) -> Result<bool> {
    let device =
        rtk_broker::succession::voting_device(devices, ctx.principal()?).map_err(refused)?;
    Ok(device == own_slot(ctx, space)?)
}

fn require_voting_device(ctx: &Ctx<'_>, space: SpaceId, devices: &Devices) -> Result<()> {
    let device =
        rtk_broker::succession::voting_device(devices, ctx.principal()?).map_err(refused)?;
    if device != own_slot(ctx, space)? {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Admission,
            "another current device holds this principal's vote",
            space,
            device
        );
        return Err(HistoryGap::VotingDevice { device }.into());
    }
    Ok(())
}

fn membership(
    ctx: &mut Ctx<'_>,
    proposal: &Proposal,
    record: &space::SpaceRecord,
    decided_at: Option<rtk_types::Timestamp>,
    inspection: Option<&Offer>,
) -> Result<(rtk_broker::SpacePolicy, Devices, SuccessionStatement)> {
    let space = proposal.space;
    if moves(ctx.tx, space)?
        .iter()
        .any(|m| m.previous == proposal.successor)
    {
        return Err(Outcome::Fenced.into());
    }
    if ctx.delegate.is_some() {
        return Err(Outcome::Fenced.into());
    }
    crate::server_keys::follow_proposed(ctx, space, proposal)?;
    let present = crate::server_keys::newest(ctx.tx, sequencer::key(ctx, space)?)?;
    if rtk_proto::BrokerId::from_key(&present) != proposal.previous {
        return Err(Outcome::Fenced.into());
    }
    if let Some(offer) = inspection
        && let Some(known) = offer.rebuilt().map_err(refused)?
    {
        let devices = own_devices(ctx, space)?;
        return lost::membership(ctx, offer, record, &devices, known);
    }
    let mut policy: rtk_broker::SpacePolicy = ctx
        .tx
        .get(crate::join::BROKER_POLICY, space.as_bytes())?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    if policy.succession != record.policy.succession
        || policy.lock != space::admission_lock(&record.group)
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    let devices = own_devices(ctx, space)?;
    if let Some(plan) = policy.succession.as_mut()
        && plan.group.is_some()
    {
        plan.electorate(administrators(ctx, record, decided_at.unwrap_or(ctx.now))?)
            .map_err(refused)?;
    }
    if policy.succession.as_ref().is_some_and(|p| p.pair.is_some())
        && (crate::pair_service::space(ctx.tx)? != Some(space)
            || crate::pair_service::initial(ctx, space, &record.policy.kind)? != policy.succession)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let statement = statement_for(proposal, &policy, &devices, decided_at.unwrap_or(ctx.now))?;
    if record.pending_commit.is_some() {
        // A missing reply alone says nothing. The signed inspection must
        // exclude acceptance both in the ordered log and in MLS. Keep the
        // original outbox entry and idempotency key through an intact move.
        let saved;
        let report = if let Some(report) = inspection {
            report
        } else {
            saved = ctx
                .tx
                .get::<Signed<Offer>>(INSPECTED, &statement.anchor.hash)?
                .ok_or(Outcome::Fenced)?;
            saved.verify(&proposal.successor)?
        };
        let local = crate::recovery_evidence::one_space(ctx, space)?;
        if report.proposal != *proposal
            || record.cursor != statement.anchor.seq
            || local.epochs.as_slice() != [(space, report.epoch)]
        {
            return Err(Outcome::Fenced.into());
        }
    }
    Ok((policy, devices, statement))
}

fn own_devices(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Devices> {
    let devices: Devices = space::shown_roster(ctx, space)?
        .into_iter()
        .map(|cert| {
            Ok((
                crate::chain::slot(ctx.tx, space, cert.principal, cert.device)?,
                (cert.principal, cert.device_key),
            ))
        })
        .collect::<Result<_>>()?;
    if devices.get(&own_slot(ctx, space)?)
        != Some(&(ctx.principal()?, ctx.inner.keys().signing().verifying_key()))
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(devices)
}

fn statement_for(
    proposal: &Proposal,
    policy: &rtk_broker::SpacePolicy,
    devices: &Devices,
    at: rtk_types::Timestamp,
) -> Result<SuccessionStatement> {
    policy
        .succession
        .as_ref()
        .ok_or(Outcome::PolicyDenied)?
        .check_administrators(policy, devices, at)
        .map_err(refused)?;
    proposal.statement(policy, devices).map_err(refused)
}

fn check(
    ctx: &mut Ctx<'_>,
    proposal: &Proposal,
    decided_at: Option<rtk_types::Timestamp>,
) -> Result<(rtk_broker::SpacePolicy, Devices, SuccessionStatement)> {
    check_history(ctx, proposal, decided_at, false, None)
}

/// A non-voting follower can schedule a live comparison when the whole
/// signed remainder is in the import buffer. Nobody votes on buffered
/// messages, and installation still requires the applied tip.
fn check_history(
    ctx: &mut Ctx<'_>,
    proposal: &Proposal,
    decided_at: Option<rtk_types::Timestamp>,
    allow_carried: bool,
    inspection: Option<&Offer>,
) -> Result<(rtk_broker::SpacePolicy, Devices, SuccessionStatement)> {
    let space = proposal.space;
    crate::contradiction::require_consistent_broker(ctx, space)?;
    crate::contradiction::require_whole(ctx.tx, space)?;
    let record = space::load(ctx.tx, space)?;
    if !record.is_operational() {
        return Err(Outcome::Fenced.into());
    }
    let (mut policy, devices, mut statement) =
        membership(ctx, proposal, &record, decided_at, inspection)?;
    let mut page = rtk_broker::succession::PageCheck::default();
    let mut compare = |n, seen: &rtk_proto::DeliveryAnnotation| -> Result<()> {
        if seen.seq != Seq(n) {
            return Err(HistoryGap::Different { position: n }.into());
        }
        if let Some((first, false)) = page.observe(proposal, seen).map_err(refused)? {
            return Err(HistoryGap::Different { position: first.0 }.into());
        }
        Ok(())
    };
    // Check the entire overlap first. A difference early in it must not
    // be hidden by a matching last item or by unequal advertised lengths.
    // A joiner can vouch only for its own stay, starting at its Welcome.
    for n in record.joined_at.0.max(1)..=record.cursor.0.min(statement.anchor.seq.0) {
        let annotation =
            receive::shown(ctx.tx, space, Seq(n))?.ok_or(HistoryGap::Unverified { position: n })?;
        let seen = sequencer::verify_item(ctx, &annotation)?;
        compare(n, seen)?;
    }
    let tip = statement.anchor.seq;
    if allow_carried
        && record.cursor < tip
        && policy
            .succession
            .as_ref()
            .is_some_and(|s| s.group.is_some())
    {
        for n in record.cursor.0 + 1..=tip.0 {
            let annotation = receive::carried_at(ctx, space, Seq(n), &mut policy)?.ok_or(
                HistoryGap::Behind {
                    first: n,
                    last: tip.0,
                },
            )?;
            let seen = sequencer::verify_item(ctx, &annotation)?;
            compare(n, seen)?;
        }
        if !ctx
            .tx
            .scan_after::<receive::Sequenced>(
                kind::AHEAD,
                space.as_bytes(),
                Some(&crate::store::seq_key(space, tip)),
                1,
            )?
            .is_empty()
        {
            return Err(HistoryGap::Buffered.into());
        }
        statement = statement_for(proposal, &policy, &devices, decided_at.unwrap_or(ctx.now))?;
    } else {
        require_complete(ctx.tx, &record, tip)?;
    }
    crate::evidence::check_appointment(ctx.tx, space, proposal.evidence)?;
    if crate::facts::sequencer_generation(ctx.tx, space)?
        .is_some_and(|g| g > proposal.authority.generation)
    {
        return Err(Outcome::Fenced.into());
    }
    Ok((policy, devices, statement))
}

impl Endpoint {
    /// Check this before starting an administration ceremony. A fresh
    /// destination is inseparable from the retired log it maintains.
    pub async fn check_successor_naming(&self, space: SpaceId) -> Result<()> {
        self.run(move |ctx| require_naming(ctx.tx, space)).await
    }

    /// Verify the candidate signature, both local policy copies and the
    /// complete common tip without casting a vote.
    pub async fn inspect_succession(
        &self,
        offer: Signed<rtk_broker::succession::Offer>,
    ) -> Result<SuccessionStatement> {
        let done = self
            .run(move |ctx| {
                let inspection = offer.verify(&offer.statement.proposal.successor)?;
                // Do not present an old report as present readiness. A new inspection
                // of an unchanged checkpoint preserves the ballots.
                if !inspection.checked_at.is_fresh(ctx.now, INSPECTION_LIFETIME) {
                    return Err(Outcome::PolicyStaleSyncRequired.into());
                }
                let proposal = &inspection.proposal;
                crate::server_keys::require_present(ctx.tx, proposal.successor)?;
                let (_, _, decision) = check_history(ctx, proposal, None, false, Some(inspection))?;
                if let Some(old) = ctx
                    .tx
                    .get::<SuccessionVote>(VOTE, proposal.space.as_bytes())?
                    && old.statement.decision.generation >= decision.generation
                    && old.statement.decision != decision
                {
                    return Err(Outcome::CasConflict.into());
                }
                ballot_ready(ctx, inspection)?;
                ctx.tx.put(INSPECTED, &decision.anchor.hash, &offer)?;
                Ok(decision)
            })
            .await?;
        // What the proposal proved of the former server's keys counts for the connection too.
        self.resume_server_keys().await?;
        Ok(done)
    }

    /// Check carried signatures against the actual members, not the transport.
    pub async fn check_succession_votes(
        &self,
        proposal: Proposal,
        votes: Vec<SuccessionVote>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let (policy, devices, statement) = check(ctx, &proposal, None)?;
            proposal
                .verify(
                    &policy,
                    &devices,
                    &Appointment {
                        continuity: crate::pair_service::held(ctx.tx, &statement)?,
                        statement,
                        votes,
                        changes: Default::default(),
                    },
                )
                .map_err(refused)
        })
        .await
    }

    /// How many people reach the server of this conversation through a server of their own
    /// organization. They reach a replacement only once their operator added it as a peer, so
    /// whoever plans for one is told while the server is still there.
    pub async fn people_behind_partners(&self, space: SpaceId) -> Result<usize> {
        self.run(move |ctx| {
            let host = sequencer::partner(ctx.tx, space)?.map(|partner| partner.org);
            let roots = &ctx.inner.trust.org_roots;
            let mut people = std::collections::BTreeSet::new();
            for cert in space::shown_roster(ctx, space)? {
                let org = crate::facts::load(ctx.tx, cert.principal)?
                    .map(|facts| facts.credential.statement.org);
                if org.is_some_and(|org| match host {
                    Some(host) => org != host,
                    None => roots.iter().all(|root| root.org() != org),
                }) {
                    people.insert(cert.principal);
                }
            }
            Ok(people.len())
        })
        .await
    }

    /// A member who did not vote may carry the verified decision to their
    /// daemon. This starts only its challenge and installation checks.
    pub async fn follow_succession(
        &self,
        offer: Signed<rtk_broker::succession::Offer>,
        votes: Vec<SuccessionVote>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let inspected = offer.verify(&offer.statement.proposal.successor)?;
            let proposal = &inspected.proposal;
            // This only schedules the challenge. Adoption verifies the
            // installation instant separately, even for a late follower.
            let (policy, devices, statement) = check_history(
                ctx,
                proposal,
                Some(inspected.checked_at),
                true,
                Some(inspected),
            )?;
            ctx.tx.put(INSPECTED, &statement.anchor.hash, &offer)?;
            if matches!(policy.lock, rtk_identity::MembershipLock::Pair { .. })
                && can_vote(ctx, proposal.space, &devices)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            proposal
                .verify(
                    &policy,
                    &devices,
                    &Appointment {
                        continuity: crate::pair_service::held(ctx.tx, &statement)?,
                        statement,
                        votes,
                        changes: Default::default(),
                    },
                )
                .map_err(refused)?;
            ctx.tx.put(APPROVED, proposal.space.as_bytes(), proposal)?;
            ctx.inner.route_change.send_replace(());
            Ok(())
        })
        .await?;
        // What the proposal proved of the former server's keys counts for the connection too.
        self.resume_server_keys().await
    }

    /// Only the exact decision shown to this principal may be confirmed.
    pub async fn confirm_succession(
        &self,
        id: rtk_types::ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<SuccessionVote> {
        if let Some(proof) = self.represented_review(id).await? {
            return self.approve_represented(proof, Some(confirmation)).await;
        }
        let proposal = self
            .run(move |ctx| {
                ctx.tx
                    .get::<Proposal>(OFFER, id.as_bytes())?
                    .ok_or(Outcome::NotFound.into())
            })
            .await?;
        self.approve_succession(proposal, Some(confirmation)).await
    }

    /// The operator can collect this durable ballot even after the daemon closed.
    pub async fn succession_vote(&self, space: SpaceId) -> Result<Option<SuccessionVote>> {
        self.run(move |ctx| {
            if ctx.delegate.is_some() {
                return Err(Outcome::PolicyDenied.into());
            }
            let vote = ctx.tx.get::<SuccessionVote>(VOTE, space.as_bytes())?;
            if let Some(ballot) = &vote {
                let decision = &ballot.statement.decision;
                // Retain the durable one-vote constraint even when the former
                // writer returned and advanced before installation. Never hand
                // out that vote as permission to cut off the new end.
                if !moves(ctx.tx, space)?
                    .iter()
                    .any(|m| m.installed.statement.0 == *decision)
                {
                    crate::contradiction::require_consistent_broker(ctx, space)?;
                    // A represented voter never receives the pair's history or
                    // operator offer. Their durable ballot binds the checkpoint
                    // in the bridge report verified by approve_represented.
                    if let Some(report) = crate::pair_service::held(ctx.tx, decision)?
                        && report.statement.statement == *decision
                        && let Some((person, device, key)) =
                            report.statement.plan.pair.and_then(|pair| pair.represented)
                        && person == ctx.principal()?
                        && device == ctx.inner.device
                        && key == ctx.inner.keys().verifying_key()
                        && space::find(ctx.tx, space)?.is_none()
                    {
                        return Ok(vote);
                    }
                    let record = space::load(ctx.tx, space)?;
                    require_complete(ctx.tx, &record, decision.anchor.seq)?;
                    let approved = ctx
                        .tx
                        .get::<Proposal>(APPROVED, space.as_bytes())?
                        .ok_or(Outcome::Fenced)?;
                    crate::evidence::check_appointment(ctx.tx, space, approved.evidence)?;
                }
            }
            Ok(vote)
        })
        .await
    }

    /// Every move of `space` away from the organization's own server, for a custodian that pins that
    /// one. It ends before a move that this device holds no page of the former server for.
    pub async fn moved_from_home(
        &self,
        space: SpaceId,
    ) -> Result<Vec<rtk_custodian::follow::Moved>> {
        self.run(move |ctx| {
            let shown = |space| -> Result<(usize, Vec<_>)> {
                let taken = moves(ctx.tx, space)?;
                let count = taken.len();
                let shown = taken.into_iter().map_while(|step| step.proof);
                Ok((count, shown.collect()))
            };
            // Walk back to the original group. Every earlier move must have its proof.
            let mut current = space;
            let mut seen = std::collections::BTreeSet::from([space]);
            let mut steps = shown(space)?.1;
            steps.reverse();
            while let Some((source, opening)) = fresh::opened(ctx, current)? {
                if !seen.insert(source) {
                    return Err(Outcome::Fenced.into());
                }
                let (count, earlier) = shown(source)?;
                if earlier.len() != count {
                    return Ok(Vec::new());
                }
                steps.push(opening);
                steps.extend(earlier.into_iter().rev());
                current = source;
            }
            steps.reverse();
            Ok(steps)
        })
        .await
    }

    /// An approved vote alone does not move traffic.
    pub async fn has_successor(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| Ok(!moves(ctx.tx, space)?.is_empty()))
            .await
    }

    /// A dedicated original pair and its successors use the same scoped transport.
    pub async fn uses_space_session(&self, space: SpaceId) -> Result<bool> {
        // Exclude retired scopes from the home session too, even if
        // the source was never moved before this appointment.
        // The home session carries what a partner's server orders, and what followed that.
        self.run(move |ctx| {
            Ok(!sequencer::through_home(ctx.tx, space)?
                && (retired(ctx.tx, space)? || current(ctx.tx, space)?.is_some()))
        })
        .await
    }
    /// A connection made for one of these spaces waits for the installed proof.
    pub async fn succession_routes(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| {
            let mut routes = std::collections::BTreeSet::new();
            for (_, p) in ctx.tx.scan::<Proposal>(APPROVED, &[])? {
                if route_key(ctx.tx, &p)?.is_some() && !sequencer::through_home(ctx.tx, p.space)? {
                    routes.insert(p.space);
                }
            }
            for (_, active) in ctx.tx.scan::<fresh::Active>(fresh::ACTIVE, &[])? {
                routes.remove(&active.plan.statement.space);
                let destination = active.plan.destination;
                if !retired(ctx.tx, destination)? && !sequencer::through_home(ctx.tx, destination)?
                {
                    routes.insert(destination);
                }
            }
            for (_, entries) in ctx.tx.scan::<Vec<Move>>(MOVES, &[])? {
                if let Some(entry) = entries.last() {
                    let space = entry.installed.statement.0.space;
                    if !retired(ctx.tx, space)? && !sequencer::through_home(ctx.tx, space)? {
                        routes.insert(space);
                    }
                }
            }
            routes.extend(crate::pair_service::space(ctx.tx)?);
            Ok(routes.into_iter().collect())
        })
        .await
    }

    /// Confirm this exact proposal on a separated device. A repeated call returns
    /// the same durable vote. Conflicting votes for this generation are refused.
    pub async fn approve_succession(
        &self,
        proposal: Proposal,
        confirmation: Option<Signed<CeremonyConfirmation>>,
    ) -> Result<SuccessionVote> {
        self.run_changed(move |ctx| {
            crate::server_keys::require_present(ctx.tx, proposal.successor)?;
            let (policy, devices, statement) = check(ctx, &proposal, None)?;
            require_voting_device(ctx, proposal.space, &devices)?;
            // Only another signature needs retirement. A different quorum
            // can include this member without using their vote.
            fresh::require_uncommitted(ctx.tx, statement.space, statement.generation)?;
            let plan = policy.succession.as_ref().ok_or(Outcome::PolicyDenied)?;
            let (voters, _) = plan
                .quorum(&policy.lock)
                .map_err(refused)?
                .required()
                .map_err(|e| SdkError::from(e.outcome()))?;
            let principal = ctx.principal()?;
            if !voters.contains(&principal) || !proposal.selection.voters.contains(&principal) {
                return Err(Outcome::PolicyDenied.into());
            }
            let space = statement.space;
            if plan.pair.is_some() {
                crate::pair_service::require(ctx, &statement)?;
            }
            if let Some(old) = ctx.tx.get::<SuccessionVote>(VOTE, space.as_bytes())?
                && old.statement.decision.generation >= statement.generation
            {
                if old.statement.decision == statement {
                    return Ok(Ok(old));
                }
                return Err(Outcome::CasConflict.into());
            }
            let report = ctx
                .tx
                .get::<Signed<rtk_broker::succession::Offer>>(INSPECTED, &statement.anchor.hash)?;
            if let Some(report) = &report {
                let inspection = report.verify(&proposal.successor)?;
                if inspection.proposal != proposal
                    || !inspection.checked_at.is_fresh(ctx.now, INSPECTION_LIFETIME)
                {
                    return Err(Outcome::PolicyStaleSyncRequired.into());
                }
                ballot_ready(ctx, inspection)?;
            } else {
                require_ready(ctx, space)?;
            }
            if plan.pair.is_some() && report.is_none() {
                return Err(Outcome::DependencyMissing.into());
            }
            let inspected_at = report.as_ref().map(|r| r.statement.checked_at);
            let typed = TypedDecision::Succession {
                previous: proposal.previous,
                inspected_at,
                files: report.as_ref().and_then(|r| r.statement.files),
                rule: plan.rule(),
                statement: statement.clone(),
            };
            let window = inspected_at.map_or(INSPECTION_LIFETIME, |at| {
                at.saturating_add(INSPECTION_LIFETIME)
                    .saturating_since(ctx.now)
            });
            if window == rtk_types::DurationMs::ZERO {
                return Err(Outcome::PolicyStaleSyncRequired.into());
            }
            let Some(confirmation) = confirmation else {
                let (id, _) = ceremony::require_once(ctx, typed, window)?;
                ctx.tx.put(OFFER, id.as_bytes(), &proposal)?;
                return Ok(Err(SdkError::CeremonyRequired(id)));
            };
            let id = ceremony::proposal(ctx.principal()?, &typed, ctx.now, ctx.now)?.id;
            if confirmation.statement.proposal != id {
                return Err(Outcome::PolicyStaleSyncRequired.into());
            }
            let pending = ceremony::pending(ctx.tx, id)?
                .ok_or(SdkError::Outcome(Outcome::CeremonyRequired))?;
            ceremony::complete_own(ctx, &pending, &confirmation, ceremony::Separation::Required)?;
            let vote = retirement::sign(ctx, statement)?;
            ctx.tx.put(VOTE, space.as_bytes(), &vote)?;
            ctx.tx.put(APPROVED, space.as_bytes(), &proposal)?;
            ctx.tx.delete(OFFER, id.as_bytes())?;
            ctx.inner.route_change.send_replace(());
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
        self.check_installation(installed.clone()).await?;
        self.run_changed(move |ctx| {
            let space = proposal.space;
            let mut moves = moves(ctx.tx, space)?;
            if moves.last().is_some_and(|m| {
                m.installed == installed && installed.statement.0 == decision.statement
            }) {
                return Ok(());
            }
            Installed::verify(&installed).map_err(refused)?;
            let proof = &installed.statement;
            let (policy, devices, statement) =
                check_history(ctx, &proposal, Some(proof.1), true, None)?;
            proposal
                .verify(&policy, &devices, &decision)
                .map_err(refused)?;
            if proof.0 != statement || proof.voted_key() != proposal.successor {
                return Err(Outcome::Fenced.into());
            }
            crate::server_keys::take_appointed(ctx.tx, proof.changes())?;
            retirement::remember(ctx.tx, decision.votes.iter())?;
            // The comparison was with the server as it is now, under a later key perhaps.
            let present = crate::server_keys::newest(ctx.tx, proposal.successor)?;
            let approved = ctx.tx.get::<Proposal>(APPROVED, space.as_bytes())?;
            if approved.as_ref() != Some(&proposal) {
                return Err(Outcome::PolicyDenied.into());
            }
            if matches!(policy.lock, rtk_identity::MembershipLock::Pair { .. })
                && can_vote(ctx, proposal.space, &devices)?
            {
                let voted: SuccessionVote = ctx
                    .tx
                    .get(VOTE, space.as_bytes())?
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
                if voted.statement.decision != statement {
                    return Err(Outcome::CasConflict.into());
                }
            }
            if crate::recovery_evidence::require_ready(ctx).is_err()
                && !compared(ctx, space, present)
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            if space::load(ctx.tx, space)?.cursor < statement.anchor.seq {
                if !compared(ctx, space, present)
                    || crate::rejoin::restore_unresolved(ctx.tx, space)?
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                receive::apply_carried(ctx, space)?;
                let (applied, roster, checked) = check(ctx, &proposal, Some(proof.1))?;
                if checked != statement || roster != devices || applied != policy {
                    return Err(Outcome::Fenced.into());
                }
            }
            crate::server_keys::take_appointed(ctx.tx, proposal.successor_changes())?;
            let previous = crate::server_keys::newest(ctx.tx, sequencer::key(ctx, space)?)?;
            // The signed grants bind the published plan. The custodian derives the
            // electorate at installation from those grants, just as we did locally.
            let mut policy = policy;
            policy.succession = space::load(ctx.tx, space)?.policy.succession;
            moves.push(Move {
                votes: decision.votes.clone(),
                eligible: policy
                    .succession
                    .as_ref()
                    .ok_or(Outcome::Fenced)?
                    .brokers
                    .clone(),
                previous,
                successor: proposal.successor,
                proof: crate::custody_evidence::take_page(ctx, space)?.map(|page| {
                    page.shown(proposal.clone(), policy, decision, installed.clone(), None)
                }),
                installed,
            });
            crate::evidence::install_appointment(
                ctx.tx,
                space,
                proposal.evidence,
                statement.generation,
            )?;
            receive::observe_generation(ctx.tx, space, statement.generation)?;
            ctx.tx.put(MOVES, space.as_bytes(), &moves)?;
            // The authenticated generation change ends pending fresh
            // choices for the predecessor, including partial votes.
            ctx.tx.delete(fresh::FROZEN, space.as_bytes())?;
            ctx.tx.delete(fresh::SIGNED, space.as_bytes())?;
            ctx.tx.delete(fresh::CERTIFIED, space.as_bytes())?;
            // Reconnect under the new partition of spaces. A driver re-reads the
            // partition in a transaction, so even a failed commit just reconnects.
            ctx.inner.route_change.send_replace(());
            ctx.next_generation()?;
            Ok(())
        })
        .await?;
        // What the proposal proved of the former server's keys counts for the connection too.
        self.resume_server_keys().await
    }
}

pub(crate) fn retired(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(fresh::RETIRED, space.as_bytes())
}

/// Authority over deletion and counted reads, never over source messages.
pub(crate) fn archive(
    tx: &Tx<'_>,
    source: SpaceId,
) -> Result<Option<(SpaceId, Seq, VerifyingKey)>> {
    let Some(dest) = tx.get::<SpaceId>(fresh::RETIRED, source.as_bytes())? else {
        return Ok(None);
    };
    let active = fresh::live(tx, dest)?.ok_or(Outcome::Fenced)?;
    if active.plan.statement.space != source || active.plan.destination != dest {
        return Err(Outcome::Fenced.into());
    }
    let mut seen = std::collections::BTreeSet::from([source]);
    let mut holder = dest;
    while let Some(next) = tx.get::<SpaceId>(fresh::RETIRED, holder.as_bytes())? {
        let successor = fresh::live(tx, next)?.ok_or(Outcome::Fenced)?;
        if !seen.insert(holder)
            || successor.plan.statement.space != holder
            || successor.plan.destination != next
        {
            return Err(Outcome::Fenced.into());
        }
        holder = next;
    }
    Ok(Some((
        holder,
        active.plan.statement.anchor.seq,
        current(tx, holder)?.ok_or(Outcome::Fenced)?,
    )))
}

pub(crate) fn retention_key(ctx: &Ctx<'_>, space: SpaceId) -> Result<VerifyingKey> {
    match archive(ctx.tx, space)? {
        Some((_, _, key)) => Ok(key),
        None => sequencer::key(ctx, space),
    }
}

pub(crate) fn retention_route(tx: &Tx<'_>, message: rtk_types::MessageRef) -> Result<SpaceId> {
    match archive(tx, message.space)? {
        Some((dest, through, _)) if message.seq <= through => Ok(dest),
        Some(_) => Err(Outcome::NotVisible.into()),
        None => Ok(message.space),
    }
}

pub(crate) fn frozen(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(fresh::FROZEN, space.as_bytes())
}

const LOST: &str = "succession-lost-files";

/// What a voter should know about the files before the move (§18.4), from the operator's signed
/// inspection. Counts only: the server cannot say which files these are.
pub fn files_ahead(report: Option<&rtk_broker::blob::FileRecovery>) -> String {
    let what_then = "The messages stay readable. Whoever shared such a file can share it again.";
    match report {
        None => format!("Nobody checked the files of earlier messages. Any whose content or record is gone will not open after the move. {what_then}"),
        Some(report) if report.withheld == 0 => {
            "The replacement can take over every file it found there. If one is lost before the move, it will not open and the replacement reports it.".into()
        }
        Some(report) => format!(
            "Files of earlier messages that will not open after the move: {}. Files whose content is missing or damaged: {}. The replacement cannot tell which files these are. {what_then}",
            report.withheld, report.missing
        ),
    }
}

impl Endpoint {
    /// Keep what the appointed server reported. A group opened afresh and the archive it goes on
    /// from have one report between them.
    pub(crate) async fn note_lost_files(
        &self,
        space: SpaceId,
        lost: rtk_broker::blob::FileRecovery,
    ) -> Result<()> {
        self.run(move |ctx| {
            let route = Route::load(ctx, Some(space))?.0;
            for kept in std::iter::once(space).chain(route.archive.into_keys()) {
                if lost == Default::default() {
                    ctx.tx.delete(LOST, kept.as_bytes())?;
                } else {
                    ctx.tx.put(LOST, kept.as_bytes(), &lost)?;
                }
            }
            Ok(())
        })
        .await
    }

    /// How many attachments of earlier messages in `space` its new server could not take over
    /// (§18.4), as that server last said. Nothing where none was lost.
    pub async fn lost_files(
        &self,
        space: SpaceId,
    ) -> Result<Option<rtk_broker::blob::FileRecovery>> {
        self.run(move |ctx| ctx.tx.get(LOST, space.as_bytes()))
            .await
    }
}

/// Maintenance may prepare new work only for an installed route. The
/// candidate connection exists earlier, while it verifies installation.
pub(crate) fn maintains(tx: &Tx<'_>, only: Option<SpaceId>, space: SpaceId) -> Result<bool> {
    if frozen(tx, space)? {
        return Ok(false);
    }
    Ok(match only {
        Some(named) if named != space => false,
        _ => only.is_some() == session_key(tx, space)?.is_some(),
    })
}

/// Fixed for one authenticated connection. A change of tenure ends the session.
#[derive(Clone, Default)]
pub(crate) struct Route {
    pub space: Option<SpaceId>,
    pub archive: std::collections::BTreeMap<SpaceId, Seq>,
    moved: std::collections::BTreeSet<SpaceId>,
}

impl Route {
    pub fn load(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<(Self, VerifyingKey)> {
        let mut moved = std::collections::BTreeSet::new();
        let mut archive = std::collections::BTreeMap::new();
        moved.extend(crate::pair_service::space(ctx.tx)?);
        for (id, ()) in ctx.tx.scan::<()>(fresh::FROZEN, &[])? {
            moved.insert(SpaceId::from_bytes(crate::store::exact(
                &id,
                "frozen space",
            )?));
        }
        for (_, active) in ctx.tx.scan::<fresh::Active>(fresh::ACTIVE, &[])? {
            if let Some((holder, through, _)) = self::archive(ctx.tx, active.plan.statement.space)?
                && match space {
                    Some(space) => space == holder,
                    None => sequencer::through_home(ctx.tx, holder)?,
                }
            {
                archive.insert(active.plan.statement.space, through);
            }
            moved.insert(active.plan.statement.space);
            if !sequencer::through_home(ctx.tx, active.plan.destination)? {
                moved.insert(active.plan.destination);
            }
        }
        for (id, _) in ctx.tx.scan::<Vec<Move>>(MOVES, &[])? {
            let id = SpaceId::from_bytes(crate::store::exact(&id, "moved space")?);
            if !sequencer::through_home(ctx.tx, id)? {
                moved.insert(id);
            }
        }
        let key = match space {
            Some(space) => candidate(ctx.tx, space)?,
            None => ctx.inner.trust.broker,
        };
        Ok((
            Self {
                space,
                moved,
                archive,
            },
            key,
        ))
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
        if self
            .archive
            .keys()
            .any(|source| rtk_broker::archive_request(frame, *source))
        {
            return true;
        }
        if self.space.is_none() && self.moved.is_empty() {
            return true;
        }
        // This question names no space the asker works in, and its caller chose the connection.
        if frame.is::<rtk_broker::wire::CheckProjection>() {
            return true;
        }
        // Creation is local at the explicitly selected service. It must never
        // participate in the broker's partnership forwarding or appointed dispatch.
        if frame.is::<rtk_broker::wire::SpaceCreate>() {
            return frame
                .open::<rtk_broker::wire::SpaceCreate>()
                .is_ok_and(|request| self.serves(request.space));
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

/// Keep following an already installed signer for restrictions, never a
/// pending replacement once there is evidence against the broker (§7.7).
fn route_key(tx: &Tx<'_>, proposal: &Proposal) -> Result<Option<VerifyingKey>> {
    if crate::contradiction::has_broker_evidence(tx, proposal.space)? {
        return current(tx, proposal.space);
    }
    crate::server_keys::newest(tx, proposal.successor).map(Some)
}

pub(crate) fn candidate(tx: &Tx<'_>, space: SpaceId) -> Result<VerifyingKey> {
    if retired(tx, space)? {
        return Err(Outcome::Fenced.into());
    }
    if let Some(p) = tx.get::<Proposal>(APPROVED, space.as_bytes())? {
        return route_key(tx, &p)?.ok_or(Outcome::Fenced.into());
    }
    if frozen(tx, space)? {
        return Err(Outcome::Fenced.into());
    }
    current(tx, space)?.ok_or(Outcome::Fenced.into())
}

/// Only a space that passed its own nonce, storage and epoch comparison may
/// resume without the home broker. Device-wide work stays held.
pub(crate) fn require_ready(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if retired(ctx.tx, space)? {
        return Err(Outcome::Fenced.into());
    }
    if ctx.recovery_start == Some(space) || crate::recovery_evidence::require_ready(ctx).is_ok() {
        return Ok(());
    }
    if current(ctx.tx, space)?.is_some_and(|key| compared(ctx, space, key)) {
        return Ok(());
    }
    Err(Outcome::PolicyInputStale.into())
}

/// After a normal restart a home session may never come back. A
/// comparison with the installed signer suffices to read an existing
/// obligation in this intact space. A restore still needs full recovery.
pub(crate) fn following_intact(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    Ok(!retired(ctx.tx, space)?
        && moves(ctx.tx, space)?
            .last()
            .map(|m| crate::server_keys::newest(ctx.tx, m.successor))
            .transpose()?
            .is_some_and(|key| compared(ctx, space, key))
        && !crate::rejoin::restore_unresolved(ctx.tx, space)?)
}

pub(crate) fn is_fresh_group(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(fresh::ACTIVE, space.as_bytes())
}

pub(crate) fn require_naming(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    if retired(tx, space)? || frozen(tx, space)? {
        return Err(Outcome::Fenced.into());
    }
    Ok(())
}

pub(crate) fn require_agreed_add(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let active = fresh::live(ctx.tx, space)?.ok_or(Outcome::Fenced)?;
    let key = crate::server_keys::newest(ctx.tx, active.key)?;
    if !compared(ctx, space, key) || current(ctx.tx, space)? != Some(key) {
        return Err(Outcome::PolicyInputStale.into());
    }
    fresh::require_home(ctx, &active.plan)?;
    crate::facts::require_appointed_feeds(ctx, space)
}

fn compared(ctx: &Ctx<'_>, space: SpaceId, key: VerifyingKey) -> bool {
    // A partner's replacement answers for all of its spaces at once.
    if let Ok(Some(partner)) = sequencer::partner(ctx.tx, space)
        && partner.key == key
        && sequencer::is_compared(ctx, &partner)
    {
        return true;
    }
    ctx.inner
        .successors_compared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&space)
        == Some(&key)
}

// A fresh signed inspection can establish readiness for a ballot. It never
// authorizes resumption. Only compare() records the live nonce comparison.
fn compare_state(
    ctx: &Ctx<'_>,
    local: &crate::DeviceState,
    generation: u64,
    epoch: u64,
    queued_handshakes: u64,
) -> Result<()> {
    let identity = ctx.identity()?;
    let device_key = crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        identity.credential.statement.principal_id,
        local.device,
    )?;
    if device_key != ctx.inner.keys().signing().verifying_key() {
        return Err(Outcome::NotAdmitted.into());
    }
    let [(space, held)] = local.epochs.as_slice() else {
        return Err(Outcome::Fenced.into());
    };
    // Another org's server knows only what this device sent there. A number it named that this
    // device already began anew for says nothing more, and one it lacks is no loss.
    let elsewhere = sequencer::partner(ctx.tx, *space)?;
    let generation = match &elsewhere {
        Some(partner)
            if generation <= crate::recovery_evidence::partner_named(ctx.tx, partner)? =>
        {
            generation.min(local.generation)
        }
        _ => generation,
    };
    let decision = rtk_identity::safe_rejoin_decision(rtk_identity::SafeRejoinInput {
        local_generation: local.generation,
        broker_generation: generation,
        hardware_counter: Some(ctx.inner.keystore.state_counter()),
        local_epoch: *held,
        broker_epoch: epoch,
        queued_handshakes,
        checkpoint_generation: None,
        key_status: rtk_identity::KeyAdmissionStatus::Active,
    })?;
    // A server that began without the lost stores can't know what this device told the lost one.
    let confirmed = if elsewhere.is_some() || fresh::began_anew(ctx, *space)? {
        Some(0)
    } else if crate::pair_service::space(ctx.tx)? == Some(*space) {
        Some(crate::pair_service::confirmed(ctx.tx, *space)?)
    } else {
        crate::recovery_evidence::confirmed_generation(ctx.tx)?
    };
    // A Remove may have committed just before the process stopped.
    // The existing startup decision above rejects any unexplained epoch
    // gap. Inspections have no queued handshakes and still need equality.
    if *held > epoch
        || !matches!(
            decision,
            rtk_identity::SafeRejoinDecision::Normal
                | rtk_identity::SafeRejoinDecision::BrokerRegressed
        )
        || confirmed.is_none_or(|g| g > generation)
    {
        return Err(Outcome::Fenced.into());
    }
    Ok(())
}

pub(crate) fn ballot_ready(
    ctx: &mut Ctx<'_>,
    inspection: &rtk_broker::succession::Offer,
) -> Result<()> {
    let space = inspection.proposal.space;
    if require_ready(ctx, space).is_ok() {
        return Ok(());
    }
    if inspection.lost.is_some() {
        // No server can say how far this device was. Its own counter still shows a restored copy.
        let local = crate::recovery_evidence::one_space(ctx, space)?;
        if crate::contradiction::device_lost(ctx.tx)?
            || ctx.inner.keystore.state_counter() != local.generation
        {
            return Err(Outcome::PolicyInputStale.into());
        }
        return Ok(());
    }
    let generation = *inspection
        .generations
        .get(&own_slot(ctx, space)?)
        .ok_or(Outcome::NotAdmitted)?;
    let local = crate::recovery_evidence::one_space(ctx, space)?;
    if crate::contradiction::device_lost(ctx.tx)?
        || ctx.inner.keystore.state_counter() != local.generation
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    compare_state(ctx, &local, generation, inspection.epoch, 0)
}

pub(crate) async fn compare(
    endpoint: &Endpoint,
    space: SpaceId,
    key: VerifyingKey,
    nonce: [u8; 32],
    evidence: Signed<crate::StartupEvidence>,
) -> Result<()> {
    endpoint
        .run(move |ctx| {
            if candidate(ctx.tx, space)? != key {
                return Err(Outcome::Fenced.into());
            }
            let value = evidence.verify(&key)?;
            let local = crate::recovery_evidence::one_space(ctx, space)?;
            let [epoch] = value.epochs.as_slice() else {
                return Err(Outcome::PolicyInputStale.into());
            };
            if value.nonce != nonce
                || value.device != local.device
                || epoch.space != space
                || !value
                    .at
                    .is_fresh(ctx.now, ctx.bounds()?.revocation_feed_freshness())
                || crate::contradiction::device_lost(ctx.tx)?
                || crate::contradiction::lost(ctx.tx, space)?
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            compare_state(
                ctx,
                &local,
                value.generation,
                epoch.epoch,
                epoch.queued_handshakes,
            )?;
            Ok(())
        })
        .await?;
    endpoint
        .inner
        .successors_compared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(space, key);
    Ok(())
}

/// The spaces of partners whose members agreed on another server, where this device has yet to take
/// its installed appointment. The home session asks for it ([`crate::BrokerClient::follow_partners`]).
pub(crate) fn awaited(ctx: &Ctx<'_>) -> Result<Vec<SpaceId>> {
    let mut spaces = Vec::new();
    for (_, proposal) in ctx.tx.scan::<Proposal>(APPROVED, &[])? {
        let space = proposal.space;
        if let Some(partner) = sequencer::partner(ctx.tx, space)?
            && crate::partner::find(ctx.tx, partner.org)?.is_some()
            && !retired(ctx.tx, space)?
            && !frozen(ctx.tx, space)?
            && !crate::contradiction::has_broker_evidence(ctx.tx, space)?
            && current(ctx.tx, space)?
                != Some(crate::server_keys::newest(ctx.tx, proposal.successor)?)
        {
            spaces.push(space);
        }
    }
    Ok(spaces)
}

/// Recover a lost installation reply before subscribing or touching the outbox.
pub(crate) async fn pending(endpoint: &Endpoint, space: SpaceId) -> Result<Option<Proposal>> {
    endpoint
        .run(move |ctx| {
            let proposal = ctx.tx.get::<Proposal>(APPROVED, space.as_bytes())?;
            let current = current(ctx.tx, space)?;
            if crate::contradiction::has_broker_evidence(ctx.tx, space)? {
                return Ok(None);
            }
            let Some(proposal) = proposal else {
                return Ok(None);
            };
            let successor = crate::server_keys::newest(ctx.tx, proposal.successor)?;
            Ok((Some(successor) != current).then_some(proposal))
        })
        .await
}
