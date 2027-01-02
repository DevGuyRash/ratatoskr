//! Going on from a contradicted space in a new one (§7.7, §20.1, §24 T19).
//!
//! Nothing is sent in a contradicted space again, so the members who go on meet in a new one, and
//! what they need for that travels outside the old one, as text each of them carries:
//!
//! 1. One of them **proposes**: the last position before the fork, who goes on, which messages
//!    carry over, and the new space, planned but not created. Everybody else gets an invitation
//!    to it that names the plan.
//! 2. Each of them **agrees**, in a ceremony over the whole plan, after their own device found the
//!    same state at that position. The decision says what that device's own evidence shows, never
//!    what the proposer's does. The answer carries the agreement and that device's join consent.
//! 3. The proposer **completes**: with every agreement in hand the space is created and each
//!    answer admitted as any join is. Each member gets a Welcome back, and **joins**.
//!
//! A member the proposer's evidence names stays out, and cannot be invited later. No device proposes
//! or agrees to go on with a member its own evidence names. Where the evidence names nobody the
//! proposer says who goes on. A device whose own copy of the space was not stopped can answer, too:
//! one that was misled stops alone.
//!
//! Only messages from before the fork carry over, as history. No claim, approval, grant, role,
//! effect key or ratchet does. When the broker equivocated no plan can be made here: the space
//! needs a new sequencer first (§18.4).
use crate::endpoint::Ctx;
use crate::space::{self, JoinOffer, PendingAdmission, ProposedSpace};
use crate::{BrokerClient, Endpoint, Invitation, JoinDecision, Result, SdkError, Welcome};
use rtk_kt::{ComparisonArtifacts, ForkResponse};
use rtk_proto::{Checkpoint, Payload, Signed};
use rtk_types::{MessageRef, Outcome, PrincipalId, ProposalId, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::Duration;

/// What this device proposed, by the space it plans.
const PROPOSED: &str = "recovery-proposed";
/// The pending no-history plan for this source and its current evidence.
const DEFAULT_PLAN: &str = "recovery-default-plan";
/// The invitation this device was given into a planned space.
const INVITED: &str = "recovery-invited";
/// This device's own agreement to a plan, by the planned space.
const AGREED: &str = "recovery-agreed";
/// The admissions the proposer has under way, by planned space and principal.
const ADMITTED: &str = "recovery-admitted";
/// The planned space each carried message has a copy in, and where.
const HISTORY: &str = "recovered-history";
const SOURCE: &str = "recovered-source";
/// The most members that can agree on one plan, and the most messages it carries over.
const MAX_SURVIVORS: usize = 1024;
const MAX_CARRIED: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReinitializationPlan {
    pub source: SpaceId,
    /// The planned space.
    pub destination: SpaceId,
    /// Who can never be admitted to the new space: all members the proposer's evidence names.
    pub excluded: BTreeSet<PrincipalId>,
    /// Their two statements that cannot both be true, for members who did not get both: one that
    /// joined between them, or that the broker kept one from.
    pub proofs: Vec<(ComparisonArtifacts, ComparisonArtifacts)>,
    /// The state every member who goes on held, from before the fork.
    pub checkpoint: Signed<Checkpoint>,
    pub survivors: BTreeSet<PrincipalId>,
    pub carry: Vec<MessageRef>,
    pub template: rtk_policy::TemplateDocument,
    /// Explicitly included in each surviving member's signed agreement (§20.1, F1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub without_separation: bool,
}
/// What the new space's policy says about where it came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMembership {
    pub source: SpaceId,
    pub checkpoint: rtk_types::Seq,
    pub excluded: BTreeSet<PrincipalId>,
    pub participants: BTreeSet<PrincipalId>,
    pub evidence: [u8; 32],
}
pub use rtk_broker::succession::fresh::RecoveryAgreement;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReinitializationDecision {
    pub plan: ReinitializationPlan,
    /// Who creates the new space, and administers it from then on.
    pub owner: PrincipalId,
    /// The member this device's own evidence names.
    pub named: Option<PrincipalId>,
    /// Whose conflicting statements this device checked in the proposal.
    pub proven: BTreeSet<PrincipalId>,
    /// The other members who are not to go on. They can be invited later.
    pub left_out: BTreeSet<PrincipalId>,
    /// Where this device's own evidence names nobody, whose statement or change it disagreed with.
    pub disputed: BTreeSet<PrincipalId>,
    /// The kind of this device's own evidence; empty when its copy of the space was not stopped.
    pub kind: String,
    pub evidence: [u8; 32],
}
/// What the proposer hands one member.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryInvitation {
    pub plan: ReinitializationPlan,
    pub invitation: Signed<Invitation>,
}
/// What that member hands back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAnswer {
    pub agreement: Signed<RecoveryAgreement>,
    pub offer: JoinOffer,
}
/// A proposed recovery.
#[derive(Clone, Debug)]
pub struct RecoveryProposal {
    pub plan: ReinitializationPlan,
    /// The proposer's own decision about it.
    pub proposal: ProposalId,
    pub invitations: Vec<(PrincipalId, RecoveryInvitation)>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Proposed {
    plan: ReinitializationPlan,
    planned: ProposedSpace,
}

fn digest(plan: &ReinitializationPlan) -> Result<[u8; 32]> {
    Ok(rtk_proto::tagged_digest(
        "ratatoskr.sdk.reinitialization-plan",
        plan,
    )?)
}
/// What this device's own evidence about `source` shows.
struct Found {
    named: Option<PrincipalId>,
    disputed: BTreeSet<PrincipalId>,
    /// The last position before the space stopped here.
    before: rtk_types::Seq,
    kind: String,
    evidence: [u8; 32],
}
fn found(ctx: &mut Ctx<'_>, source: SpaceId) -> Result<Found> {
    let cursor = space::load(ctx.tx, source)?.cursor;
    let Some(fork) = crate::contradiction::fork(ctx, source)? else {
        return Ok(Found {
            named: None,
            disputed: BTreeSet::new(),
            before: cursor,
            kind: String::new(),
            evidence: [0; 32],
        });
    };
    let disputed = crate::contradiction::disputed(ctx.tx, source, fork.response.as_ref())?;
    let (named, before) = match fork.response {
        Some(ForkResponse::MemberReinitialize { member, checkpoint }) => (Some(member), checkpoint),
        // No local acknowledgment replaces a valid succession (§18.4).
        Some(ForkResponse::BrokerSuccession { checkpoint, .. }) => {
            return Err(rtk_broker::succession::HistoryGap::Conflict {
                last_before: checkpoint.0,
            }
            .into());
        }
        Some(
            ForkResponse::CustodianRevoked { .. } | ForkResponse::ConflictingReservations { .. },
        )
        | None => {
            let before = crate::contradiction::before(ctx.tx, source)?;
            (None, before.unwrap_or(cursor))
        }
    };
    Ok(Found {
        named,
        disputed,
        before,
        kind: fork.kind,
        evidence: fork.evidence,
    })
}
/// The same invitation can pass through the ordinary space commands.
/// Check the original space again when issuing or consuming the Welcome.
/// Later invitations to other members are independent of this recovery.
pub(crate) fn check_handover(ctx: &Ctx<'_>, invitation: &Invitation) -> Result<()> {
    if let Some(plan) = &invitation.policy.recovery
        && plan.participants.contains(&invitation.invitee)
        && !crate::succession::handover(ctx, invitation)?
    {
        crate::contradiction::require_consistent_broker(ctx, plan.source)?;
    }
    Ok(())
}

/// Judge a plan by what this device itself holds.
fn check(ctx: &mut Ctx<'_>, plan: &ReinitializationPlan) -> Result<ReinitializationDecision> {
    let found = found(ctx, plan.source)?;
    crate::facts::require_fresh_in(ctx, plan.source)?;
    crate::recovery_evidence::require_ready(ctx)?;
    space::verify_template(ctx, &plan.template)?;
    let source = space::load(ctx.tx, plan.source)?;
    let checkpoint = &plan.checkpoint.statement;
    if plan.without_separation != space::retains_exception(&source.policy, &plan.survivors)
        || plan.survivors.len() > MAX_SURVIVORS
        || plan.carry.len() > MAX_CARRIED
        || !plan.survivors.contains(&ctx.principal()?)
        || !plan.excluded.is_disjoint(&plan.survivors)
        || plan.proofs.len() > plan.excluded.len()
        || plan.excluded.len() > MAX_SURVIVORS
        || plan
            .survivors
            .iter()
            .any(|p| !source.policy.rights.contains_key(p))
        || plan.destination == plan.source
        || checkpoint.space != plan.source
        // Members can have stopped at different positions. What they held alike is before the
        // fork; only evidence that names a member says where that began.
        || (found.named.is_some() && checkpoint.position > found.before)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let signer = crate::facts::signed_by(ctx.tx, checkpoint.signer, &plan.checkpoint)?
        .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    if !plan.survivors.contains(&signer) {
        return Err(Outcome::PolicyDenied.into());
    }
    plan.checkpoint.verify(&crate::facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        signer,
        checkpoint.signer,
    )?)?;
    let own = crate::verification::held_at(ctx, plan.source, checkpoint.position)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?
        .statement;
    if own.epoch != checkpoint.epoch
        || own.epoch_authenticator != checkpoint.epoch_authenticator
        || own.chain_heads != checkpoint.chain_heads
    {
        return Err(Outcome::PolicyDenied.into());
    }
    for message in &plan.carry {
        if message.space != plan.source || message.seq > checkpoint.position {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::dispatch::retention_gate(ctx, *message)?.map_err(SdkError::Outcome)?;
    }
    let mut proven = BTreeSet::new();
    for claims in &plan.proofs {
        let principal = crate::verification::convicts(ctx, plan.source, claims)?
            .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?;
        if !plan.excluded.contains(&principal) || !proven.insert(principal) {
            return Err(Outcome::PolicyDenied.into());
        }
        crate::verification::keep_conflict(ctx.tx, plan.source, principal, &claims.0, &claims.1)?;
    }
    let known = crate::verification::conflicts(ctx.tx, plan.source, found.named)?;
    if known
        .keys()
        .copied()
        .chain(found.named)
        .any(|p| !plan.excluded.contains(&p))
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut left_out: BTreeSet<_> = source.policy.rights.keys().copied().collect();
    left_out.retain(|member| !plan.excluded.contains(member) && !plan.survivors.contains(member));
    Ok(ReinitializationDecision {
        plan: plan.clone(),
        owner: signer,
        named: found.named,
        proven,
        left_out,
        disputed: found.disputed,
        kind: found.kind,
        evidence: found.evidence,
    })
}
fn agreement(
    ctx: &Ctx<'_>,
    plan: &ReinitializationPlan,
) -> Result<Option<Signed<RecoveryAgreement>>> {
    let wanted = digest(plan)?;
    Ok(ctx
        .tx
        .get::<Signed<RecoveryAgreement>>(AGREED, plan.destination.as_bytes())?
        .filter(|held| held.statement.plan == wanted && held.statement.expires > ctx.now))
}
/// The proposal of this device's decision about `plan`, asked anew where it lapsed.
fn ask(ctx: &mut Ctx<'_>, plan: &ReinitializationPlan) -> Result<ProposalId> {
    let decision = crate::TypedDecision::Reinitialize(check(ctx, plan)?);
    let window = ctx.operational()?.airlock_window;
    match crate::ceremony::require(ctx, decision, window)? {
        SdkError::CeremonyRequired(proposal) => Ok(proposal),
        error => Err(error),
    }
}
/// Complete the decision about a plan: this device's signed agreement, kept for its answer.
pub(crate) fn agree(
    ctx: &mut Ctx<'_>,
    decision: ReinitializationDecision,
    expires: Timestamp,
) -> Result<()> {
    // What the human saw has to hold now, too.
    if check(ctx, &decision.plan)? != decision {
        return Err(Outcome::PolicyInputStale.into());
    }
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Consent,
        "member confirmed the replacement group and its controller requirements",
        space = decision.plan.destination,
        without_separation = decision.plan.without_separation
    );
    let signed = Signed::sign(
        RecoveryAgreement {
            deletions: Vec::new(),
            plan: digest(&decision.plan)?,
            principal: ctx.principal()?,
            device: ctx.inner.device,
            expires,
        },
        ctx.inner.keys().signing(),
    )?;
    ctx.tx
        .put(AGREED, decision.plan.destination.as_bytes(), &signed)
}
/// Keep this device's own copies of the messages a plan carries into `plan.destination`.
fn carry(ctx: &mut Ctx<'_>, plan: &ReinitializationPlan) -> Result<()> {
    for source in &plan.carry {
        let Some(held) = crate::receive::message(ctx.tx, source.space, source.seq)?
            .filter(|held| held.reference() == *source && held.has_content())
        else {
            // A member that never held it, or whose copy burned since, has none to carry.
            continue;
        };
        if crate::dispatch::retention_gate(ctx, *source)?.is_err() {
            continue;
        }
        let body = crate::receive::held_body(ctx.tx, &held)?;
        // Historical payloads are data, never applied as operations. Secret objects and
        // attachment or effect keys are not carried into the new cryptographic group.
        if matches!(body.payload, Payload::Secret(_)) {
            continue;
        }
        let at = crate::store::seq_key(source.space, source.seq);
        let key = [plan.destination.as_bytes().to_vec(), at.clone()].concat();
        let encoded = zeroize::Zeroizing::new(rtk_codec::to_vec(&body.payload)?);
        ctx.tx
            .put_with_secret(HISTORY, &key, source, Some(&encoded))?;
        ctx.tx.put(
            SOURCE,
            &[at, plan.destination.as_bytes().to_vec()].concat(),
            &key,
        )?;
    }
    Ok(())
}
fn member_key(space: SpaceId, principal: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), principal.as_bytes()].concat()
}

fn invitations(
    ctx: &Ctx<'_>,
    planned: &ProposedSpace,
    plan: &ReinitializationPlan,
) -> Result<Vec<(PrincipalId, RecoveryInvitation)>> {
    let me = ctx.principal()?;
    let mut invitations = Vec::new();
    for survivor in plan.survivors.iter().filter(|member| **member != me) {
        invitations.push((
            *survivor,
            RecoveryInvitation {
                plan: plan.clone(),
                invitation: space::invite_planned(ctx, planned, *survivor, None, false)?,
            },
        ));
    }
    Ok(invitations)
}

fn pending_plan(
    ctx: &Ctx<'_>,
    source: SpaceId,
    evidence: [u8; 32],
) -> Result<Option<(SpaceId, ProposalId)>> {
    let Some((digest, destination, proposal)) = ctx
        .tx
        .get::<([u8; 32], SpaceId, ProposalId)>(DEFAULT_PLAN, source.as_bytes())?
    else {
        return Ok(None);
    };
    Ok((digest == evidence
        && crate::ceremony::pending(ctx.tx, proposal)?.is_some_and(|p| ctx.now < p.expiry))
    .then_some((destination, proposal)))
}

impl Endpoint {
    /// A pending proposal without history for this exact contradiction, if any.
    pub async fn pending_reinitialization(
        &self,
        source: SpaceId,
        evidence: [u8; 32],
    ) -> Result<Option<ProposalId>> {
        self.run(move |ctx| Ok(pending_plan(ctx, source, evidence)?.map(|(_, id)| id)))
            .await
    }
    /// Propose to go on from a contradicted space, or from one of which this device lacks a change that
    /// may have been a stop. `survivors` are the members to go on with. When
    /// omitted, everyone except the members identified by the evidence goes on. Without an
    /// attribution the caller must choose. A list including any excluded member is refused.
    /// The caller's own decision waits for its ceremony, and each other member gets an invitation to
    /// answer.
    pub async fn propose_reinitialization(
        &self,
        source: SpaceId,
        survivors: Option<BTreeSet<PrincipalId>>,
        carry: Vec<MessageRef>,
        template: rtk_policy::TemplateDocument,
    ) -> Result<RecoveryProposal> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, source)?;
            // One that lacks a change nobody can give it any more is no way on either: its agents would
            // be held for good, and it could admit nobody ([`crate::missed`]).
            let held = record.state == crate::SpaceState::Active
                && crate::missed::hole(ctx.tx, source)?.is_some();
            if record.state != crate::SpaceState::Contradicted && !held {
                return Err(Outcome::PolicyDenied.into());
            }
            let found = found(ctx, source)?;
            crate::facts::require_fresh_in(ctx, source)?;
            crate::recovery_evidence::require_ready(ctx)?;
            let default_plan = survivors.is_none() && carry.is_empty();
            if default_plan
                && let Some((destination, proposal)) = pending_plan(ctx, source, found.evidence)?
                && let Some(saved) = ctx.tx.get::<Proposed>(PROPOSED, destination.as_bytes())?
                && saved.plan.template == template
            {
                check(ctx, &saved.plan)?;
                return Ok(RecoveryProposal {
                    invitations: invitations(ctx, &saved.planned, &saved.plan)?,
                    plan: saved.plan,
                    proposal,
                });
            }
            let conflicts = crate::verification::conflicts(ctx.tx, source, found.named)?;
            let excluded: BTreeSet<_> = conflicts.keys().copied().chain(found.named).collect();
            let survivors = match survivors {
                Some(survivors) => survivors,
                None if !excluded.is_empty() => record
                    .policy
                    .rights
                    .keys()
                    .copied()
                    .filter(|p| !excluded.contains(p))
                    .collect(),
                None => return Err(Outcome::PolicyDenied.into()),
            };
            let position = found.before.min(record.cursor);
            let checkpoint = crate::verification::held_at(ctx, source, position)?
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
            let membership = RecoveryMembership {
                source,
                checkpoint: position,
                excluded: excluded.clone(),
                participants: survivors.clone(),
                evidence: found.evidence,
            };
            let planned = space::plan_reinitialized(ctx, template.clone(), membership)?;
            let mut proofs = Vec::new();
            for (member, claims) in conflicts {
                if crate::verification::convicts(ctx, source, &claims)? == Some(member) {
                    proofs.push(claims);
                }
            }
            let plan = ReinitializationPlan {
                without_separation: space::retains_exception(&record.policy, &survivors),
                source,
                destination: planned.space,
                excluded,
                proofs,
                checkpoint,
                survivors,
                carry,
                template,
            };
            let proposal = ask(ctx, &plan)?;
            let invitations = invitations(ctx, &planned, &plan)?;
            if default_plan {
                ctx.tx.put(
                    DEFAULT_PLAN,
                    source.as_bytes(),
                    &(found.evidence, plan.destination, proposal),
                )?;
            }
            ctx.tx.put(
                PROPOSED,
                plan.destination.as_bytes(),
                &Proposed {
                    plan: plan.clone(),
                    planned,
                },
            )?;
            Ok(RecoveryProposal {
                plan,
                proposal,
                invitations,
            })
        })
        .await
    }
    /// Answer an invitation to go on in a new space. Until this member's human confirmed the plan
    /// the answer is `ceremony-required`; from then on each call makes an answer whose join
    /// consent is fresh.
    pub async fn answer_reinitialization(
        &self,
        invited: RecoveryInvitation,
    ) -> Result<RecoveryAnswer> {
        self.run_changed(move |ctx| {
            let plan = &invited.plan;
            let invitation = &invited.invitation.statement;
            let Some(offered) = &invitation.policy.recovery else {
                return Err(Outcome::PolicyDenied.into());
            };
            if invitation.space != plan.destination
                || invitation.invitee != ctx.principal()?
                || invitation.inviter_device != plan.checkpoint.statement.signer
            {
                return Err(Outcome::PolicyDenied.into());
            }
            space::verify_invitation(ctx, &invited.invitation)?;
            let decision = check(ctx, plan)?;
            // What this member's human is shown is the plan. The space it joins is that one.
            let recovery = RecoveryMembership {
                source: plan.source,
                checkpoint: plan.checkpoint.statement.position,
                excluded: plan.excluded.clone(),
                participants: plan.survivors.clone(),
                // The proposer's own evidence, which this device cannot judge and does not show.
                evidence: offered.evidence,
            };
            if invitation.inviter != decision.owner
                || !space::offers_recovery(ctx, invitation, &plan.template, recovery)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let Some(agreement) = agreement(ctx, plan)? else {
                return Ok(Err(SdkError::CeremonyRequired(ask(ctx, plan)?)));
            };
            ctx.tx.put(INVITED, plan.destination.as_bytes(), plan)?;
            // The plan this member confirmed is its consent to join.
            match space::join_offer(ctx, invited.invitation, true)? {
                JoinDecision::Offer(offer) => Ok(Ok(RecoveryAnswer {
                    agreement,
                    offer: *offer,
                })),
                JoinDecision::Held { .. } | JoinDecision::Declined => {
                    Err(Outcome::DeclinedByRecipientPolicy.into())
                }
            }
        })
        .await?
    }
    /// Create the planned space once everybody it is planned with agreed, this member included.
    /// Repeating it answers the same space.
    pub async fn reinitialize(
        &self,
        destination: SpaceId,
        agreements: Vec<Signed<RecoveryAgreement>>,
    ) -> Result<SpaceId> {
        self.run_changed(move |ctx| {
            let proposed: Proposed = ctx
                .tx
                .get(PROPOSED, destination.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if space::find(ctx.tx, destination)?.is_some() {
                // A retry can still publish, admit and issue Welcomes.
                crate::contradiction::require_consistent_broker(ctx, proposed.plan.source)?;
                return Ok(Ok(destination));
            }
            let plan = proposed.plan;
            check(ctx, &plan)?;
            let Some(own) = agreement(ctx, &plan)? else {
                return Ok(Err(SdkError::CeremonyRequired(ask(ctx, &plan)?)));
            };
            let wanted = digest(&plan)?;
            let mut agreed = BTreeSet::new();
            for signed in agreements.into_iter().chain([own]) {
                let a = &signed.statement;
                signed.verify(&crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    &ctx.inner.trust,
                    a.principal,
                    a.device,
                )?)?;
                if a.plan != wanted || a.expires <= ctx.now {
                    return Err(Outcome::PolicyDenied.into());
                }
                agreed.insert(a.principal);
            }
            if agreed != plan.survivors {
                return Err(Outcome::PolicyDenied.into());
            }
            space::materialize_pending(ctx, proposed.planned)?;
            carry(ctx, &plan)?;
            Ok(Ok(destination))
        })
        .await?
    }
    /// [`reinitialize`](Self::reinitialize), publish the space and admit everybody who answered.
    /// Each member's Welcome is theirs to join with. Repeating it goes on where it stopped.
    pub async fn complete_reinitialization(
        &self,
        client: &BrokerClient,
        destination: SpaceId,
        answers: Vec<RecoveryAnswer>,
    ) -> Result<Vec<(PrincipalId, Welcome)>> {
        const SEQUENCED: Duration = Duration::from_secs(20);
        self.reinitialize(
            destination,
            answers.iter().map(|a| a.agreement.clone()).collect(),
        )
        .await?;
        // A repetition finds the space published, and further than it was then.
        if self.space_info(destination).await?.state == crate::SpaceState::PendingPublication {
            self.publish_space(client, destination).await?;
            client.flush();
        }
        let mut welcomes = Vec::new();
        for answer in answers {
            let principal = answer.agreement.statement.principal;
            let consented = &answer.offer.certificate.statement;
            if answer.offer.invitation.statement.space != destination
                || (consented.principal, consented.device)
                    != (principal, answer.agreement.statement.device)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let key = member_key(destination, principal);
            let at = key.clone();
            let mut under_way = self
                .run(move |ctx| ctx.tx.get::<PendingAdmission>(ADMITTED, &at))
                .await?;
            // A commit the broker refused admitted nobody: the answer is taken up again.
            if let Some(pending) = under_way
                && matches!(
                    self.outbox_status(pending.commit).await?,
                    crate::OutboxStatus::Failed(_)
                )
            {
                under_way = None;
            }
            let pending = match under_way {
                Some(pending) => pending,
                None => {
                    self.run_changed(move |ctx| {
                        let pending = space::admit(ctx, answer.offer)?;
                        ctx.tx.put(ADMITTED, &key, &pending)?;
                        Ok(pending)
                    })
                    .await?
                }
            };
            client.wait_accepted(pending.commit, SEQUENCED).await?;
            welcomes.push((principal, self.welcome(pending).await?));
        }
        Ok(welcomes)
    }
    /// Join the new space with the Welcome its proposer sent back.
    pub async fn join_reinitialized(&self, welcome: Welcome) -> Result<SpaceId> {
        self.run_changed(move |ctx| {
            let destination = welcome.invitation.statement.space;
            let plan: ReinitializationPlan = ctx
                .tx
                .get(INVITED, destination.as_bytes())?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if space::find(ctx.tx, destination)?.is_none() {
                crate::contradiction::require_consistent_broker(ctx, plan.source)?;
                space::accept_welcome(ctx, welcome)?;
                carry(ctx, &plan)?;
            }
            Ok(destination)
        })
        .await
    }
    /// The messages carried over into `space` that this device still holds a copy of.
    pub async fn recovered_history(&self, space: SpaceId) -> Result<Vec<(MessageRef, Payload)>> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if record.policy.recovery.is_none() {
                return Err(Outcome::NotFound.into());
            }
            let mut out = Vec::new();
            for (key, source) in
                ctx.tx
                    .scan_after::<MessageRef>(HISTORY, space.as_bytes(), None, MAX_CARRIED)?
            {
                if crate::dispatch::retention_gate(ctx, source)?.is_err() {
                    ctx.tx.delete(HISTORY, &key)?;
                    continue;
                }
                // The row is there, so its payload is this endpoint's own record of it: a burn
                // deletes the two together.
                let bytes = ctx
                    .tx
                    .get_secret(HISTORY, &key)?
                    .ok_or_else(|| crate::store::missing("recovered history"))?;
                out.push((source, crate::store::stored("recovered history", &bytes)?));
            }
            Ok(out)
        })
        .await
    }
}

pub(crate) fn burned(tx: &crate::store::Tx<'_>, source: MessageRef) -> Result<()> {
    let prefix = crate::store::seq_key(source.space, source.seq);
    let mut after = None;
    loop {
        let page = tx.scan_after::<Vec<u8>>(SOURCE, &prefix, after.as_deref(), 64)?;
        if page.is_empty() {
            break;
        }
        for (at, key) in page {
            tx.delete(HISTORY, &key)?;
            after = Some(at);
        }
    }
    Ok(())
}
