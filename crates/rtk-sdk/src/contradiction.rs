//! What stops this device's work in a space, whose evidence says so, and what a human
//! acknowledges about it (§4.6, §7.7, §19, §20.1).
//!
//! * **Whose evidence conflicts.** [`fork`] names the party only where a signature of its own
//!   shows it: two items the broker signed for one position, two checkpoints one device signed
//!   that cannot both be true, or a commit that does what only an administrator may, by a member
//!   that was none. A commit refused for anything a device was sent or knows locally names nobody:
//!   the broker can damage or withhold that. Two
//!   honest members can hold different views when a third misled one of them, a missing message
//!   can be the broker's doing or its sender's, and a device that missed a control may be the one
//!   that is behind. Those stop the space as well, and name nobody.
//! * **What the response is.** For a member, a new space without it ([`crate::reinitialize`]);
//!   for the broker, a new sequencer (§18.4). Where the evidence names nobody, a new space with
//!   whom the person decides: one liar can stop a space in ways that never prove who lied, and
//!   that must not end it for the others. Only what everybody who goes on held alike before the
//!   space stopped carries over.
//! * **What an acknowledgment does.** It records that the human knows. A contradicted space stays
//!   stopped, and a request whose evidence has a gap is not run again. Only a broker's lost
//!   record is different: this device holds everything it would send through that broker until
//!   its human takes the loss as it is, or the broker has the record again. Even then nothing goes
//!   out in the space the loss is in, because the broker would give it a position this device
//!   already holds.
use crate::ceremony::{CeremonyLabel, ContradictionDecision, EvidenceGapDecision, TypedDecision};
use crate::endpoint::{Ctx, Endpoint};
use crate::store::{Tx, kind};
use crate::{Result, SdkError, SpaceState, space};
use rtk_kt::{Attribution, ForkResponse, VerificationState};
use rtk_proto::{CeremonyConfirmation, Checkpoint, Signed, SignedAnnotation, SignedHeader};
use rtk_types::{Outcome, PrincipalId, ProposalId, RequestId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A member's commit this device rejected, by space: the first one.
const REJECTED: &str = "rejected-commit";
/// Who administered a space at some time since its epoch began, by space.
const ADMINISTERED: &str = "epoch-administrators";
/// The last position before a space stopped and what this device held there, by space.
const FORK_POINT: &str = "fork-point";
/// Whose statement or act this device disagreed with when a space stopped, by space.
const CONCERNS: &str = "contradiction-concerns";
/// The evidence of a contradiction the human acknowledged, and when, by space.
const CONTRADICTION_SEEN: &str = "contradiction-acknowledged";
/// When the human acknowledged a request's evidence gap, by space and request.
const GAP_SEEN: &str = "evidence-gap-acknowledged";
/// Where a broker's record was found older than this device's own: by space, and under the empty
/// key for the broker's record of this device itself.
const REGRESSION: &str = "broker-regression";

/// Whose conflicting evidence contradicted a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fork {
    /// The kind of evidence, by the name it was recorded under.
    pub kind: String,
    /// What §7.7 has members do about the party it names; nothing when it names none.
    pub response: Option<ForkResponse>,
    /// The digest of the evidence.
    pub evidence: [u8; 32],
}
#[derive(Clone, Serialize, Deserialize)]
struct Rejected {
    annotation: SignedAnnotation,
    header: SignedHeader,
    member: PrincipalId,
}
#[derive(Clone, Serialize, Deserialize)]
struct ForkPoint {
    before: Seq,
    state: Option<Checkpoint>,
    /// Whether a member was found at fault there.
    named: bool,
}

/// What a rejected commit breaks that the commit and the sequenced state alone decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Breaks {
    /// It does what only an administrator may ([`space::oversteps`]).
    Authority,
    /// The group's own membership lock, which every member's MLS state carries.
    Lock,
    /// Nothing that would show whose doing it is.
    Nothing,
}
/// A commit of `space` was rejected. Its committer is named only for what it `breaks`, and only
/// when this device misses nothing of the state that rests on. Anything else can be the broker's
/// doing: it can damage or withhold what a member needs to judge an honest commit.
pub(crate) fn reject_commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (annotation, header): (&SignedAnnotation, &SignedHeader),
    breaks: Breaks,
) -> Result<()> {
    let roster = space::roster(ctx, space)?;
    let committer = roster
        .into_iter()
        .find(|member| member.device == header.statement.sender_device);
    if let Some(member) = &committer {
        concerns(ctx, space, member.principal)?;
    }
    // One that missed a control may be judging without what the commit rests on.
    if crate::newcomer::misses_any(ctx.tx, space)? {
        return space::contradict_with(ctx, space, "missing-control");
    }
    if breaks != Breaks::Nothing
        && crate::newcomer::confirmation(ctx, space)? == crate::StateConfirmation::Confirmed
        && !ctx.tx.exists(REJECTED, space.as_bytes())?
        && let Some(member) = committer
        && header.verify(&member.device_key).is_ok()
        && (breaks == Breaks::Lock || never_administered(ctx.tx, space, member.principal)?)
    {
        ctx.tx.put(
            REJECTED,
            space.as_bytes(),
            &Rejected {
                annotation: annotation.clone(),
                header: header.clone(),
                member: member.principal,
            },
        )?;
        mark(ctx, space, true)?;
    }
    space::contradict_with(ctx, space, "invalid-commit")
}
/// Whom the policy of `space` gives `space:admin` at any time, added to whom it did since the epoch
/// began, or alone when an epoch `begins`. A member commits on what it has read: one that lost the
/// right on the way did nothing wrong. The times in an annotation are the broker's word, so none of
/// them counts here: it could stamp an administrator's grant too early or their commit too late.
pub(crate) fn administrators(ctx: &Ctx<'_>, space: SpaceId, begins: bool) -> Result<()> {
    let policy = space::load(ctx.tx, space)?.policy;
    let mut all: BTreeSet<PrincipalId> = match begins {
        true => BTreeSet::new(),
        false => match ctx.tx.get(ADMINISTERED, space.as_bytes())? {
            Some(all) => all,
            // Nobody knows who did before.
            None => return Ok(()),
        },
    };
    all.extend(
        policy
            .rights
            .keys()
            .filter(|member| policy.ever_administers(**member)),
    );
    ctx.tx.put(ADMINISTERED, space.as_bytes(), &all)
}
/// Whether `member` is known never to have administered `space` in this epoch.
fn never_administered(tx: &Tx<'_>, space: SpaceId, member: PrincipalId) -> Result<bool> {
    let all: Option<BTreeSet<PrincipalId>> = tx.get(ADMINISTERED, space.as_bytes())?;
    Ok(all.is_some_and(|all| !all.contains(&member)))
}
/// `space` stops at the item being applied: everything before it is from before the fork, whatever
/// position a member's own statements name. What this device holds is kept now, because the log
/// goes on and it forgets. Evidence that names a member (`named`) settles where that was.
pub(crate) fn mark(ctx: &Ctx<'_>, space: SpaceId, named: bool) -> Result<()> {
    let known: Option<ForkPoint> = ctx.tx.get(FORK_POINT, space.as_bytes())?;
    if known.is_some_and(|point| point.named || !named) {
        return Ok(());
    }
    let before = space::load(ctx.tx, space)?.cursor;
    let state = crate::verification::held_at(ctx, space, before)?.map(|signed| signed.statement);
    let point = ForkPoint {
        before,
        state,
        named,
    };
    ctx.tx.put(FORK_POINT, space.as_bytes(), &point)
}
/// `principal` signed what this device disagrees with, or did what it rejects, in `space`. That
/// does not show which of them is wrong. A person who decides whom to go on with needs to know.
pub(crate) fn concerns(ctx: &Ctx<'_>, space: SpaceId, principal: PrincipalId) -> Result<()> {
    let mut all = concerned(ctx.tx, space)?;
    all.insert(principal);
    ctx.tx.put(CONCERNS, space.as_bytes(), &all)
}
fn concerned(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeSet<PrincipalId>> {
    Ok(tx.get(CONCERNS, space.as_bytes())?.unwrap_or_default())
}
/// The last position before `space` stopped here.
pub(crate) fn before(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Seq>> {
    Ok(tx
        .get::<ForkPoint>(FORK_POINT, space.as_bytes())?
        .map(|point| point.before))
}
/// The state kept for `position`, where that is the last one before the space stopped.
pub(crate) fn kept(tx: &Tx<'_>, space: SpaceId, position: Seq) -> Result<Option<Checkpoint>> {
    Ok(tx
        .get::<ForkPoint>(FORK_POINT, space.as_bytes())?
        .filter(|point| point.before == position)
        .and_then(|point| point.state))
}
/// What members do about one of them.
fn without(tx: &Tx<'_>, space: SpaceId, member: PrincipalId) -> Result<ForkResponse> {
    let point: ForkPoint = tx.require(FORK_POINT, space.as_bytes(), "fork point")?;
    Ok(ForkResponse::MemberReinitialize {
        member,
        checkpoint: point.before,
    })
}
/// The latest reason `space` was contradicted for.
fn recorded(tx: &Tx<'_>, space: SpaceId) -> Result<Option<String>> {
    Ok(tx
        .scan::<String>(kind::CONTRADICTION, space.as_bytes())?
        .pop()
        .map(|(_, reason)| reason))
}
/// The evidence that contradicted `space`, if it is contradicted.
pub(crate) fn fork(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<Fork>> {
    if space::load(ctx.tx, space)?.state != SpaceState::Contradicted {
        return Ok(None);
    }
    // What the broker itself signed comes first: on a broker that equivocated no other response
    // would hold.
    let pairs = ctx.tx.scan_after::<(SignedAnnotation, SignedAnnotation)>(
        kind::EQUIVOCATION,
        space.as_bytes(),
        None,
        1,
    )?;
    if let Some((_, (left, right))) = pairs.first() {
        let evidence =
            rtk_kt::ContradictionEvidence::broker_sequences(left, right, &ctx.inner.trust.broker)
                .map_err(|_| crate::store::corrupt("sequence conflict"))?;
        return Ok(Some(Fork {
            kind: "broker-signed-sequence-conflict".into(),
            response: Some(evidence.response()?),
            evidence: evidence.digest()?,
        }));
    }
    let misdated = ctx
        .tx
        .get::<(SignedAnnotation, SignedAnnotation)>(crate::receive::MISDATED, space.as_bytes())?;
    if let Some((earlier, later)) = misdated {
        let broker = ctx.inner.trust.broker;
        let [earlier, later] = [&earlier, &later].map(|signed| signed.verify(&broker));
        let (Ok(earlier), Ok(later)) = (earlier, later) else {
            return Err(crate::store::corrupt("misdated item"));
        };
        return Ok(Some(Fork {
            kind: "broker-signed-time-regression".into(),
            response: Some(ForkResponse::BrokerSuccession {
                broker,
                generation: later.generation,
                checkpoint: earlier.seq,
            }),
            evidence: rtk_proto::tagged_digest("ratatoskr.sdk.misdated-item", &(earlier, later))?,
        }));
    }
    if let Some(rejected) = ctx.tx.get::<Rejected>(REJECTED, space.as_bytes())? {
        return Ok(Some(Fork {
            kind: "invalid-commit".into(),
            response: Some(without(ctx.tx, space, rejected.member)?),
            evidence: rtk_proto::tagged_digest(
                "ratatoskr.sdk.rejected-commit",
                &(&rejected.annotation, &rejected.header),
            )?,
        }));
    }
    if let VerificationState::Contradicted { evidence } = crate::verification::state(ctx, space)? {
        let response = match evidence.attributed_party() {
            Some(Attribution::Device { principal, .. }) => Some(without(ctx.tx, space, principal)?),
            _ => None,
        };
        return Ok(Some(Fork {
            kind: "authenticated-peer-comparison".into(),
            response,
            evidence: evidence.digest()?,
        }));
    }
    let kind = recorded(ctx.tx, space)?.unwrap_or_else(|| "unrecorded".into());
    let evidence = rtk_proto::tagged_digest("ratatoskr.sdk.contradiction", &(space, &kind))?;
    Ok(Some(Fork {
        kind,
        response: None,
        evidence,
    }))
}

/// A record of the broker older than what this device holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Regression {
    /// The space whose log is short, or `None` for the broker's record of this device.
    pub space: Option<SpaceId>,
    /// How far this device got: a position of the space, or its own state generation.
    pub held: u64,
    /// How far the broker's record goes.
    pub broker: u64,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Regressed {
    of: Regression,
    acknowledged: Option<Timestamp>,
}
fn regression_key(space: Option<SpaceId>) -> Vec<u8> {
    space.map_or_else(Vec::new, |space| space.as_bytes().to_vec())
}
/// Whether the broker's record of `space` is short, acknowledged or not. Nothing leaves this
/// device's outbox there: each new message would take a position it already holds.
pub(crate) fn lost(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(REGRESSION, &regression_key(Some(space)))
}
/// Where the broker's record of `space` was found to end, while that is short.
pub(crate) fn lost_from(tx: &Tx<'_>, space: SpaceId) -> Result<Option<u64>> {
    Ok(tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?
        .map(|regressed| regressed.of.broker))
}
/// Whether work through the broker is held: a regression nobody acknowledged is left.
pub(crate) fn held(tx: &Tx<'_>) -> Result<bool> {
    Ok(tx
        .scan::<Regressed>(REGRESSION, &[])?
        .iter()
        .any(|(_, regressed)| regressed.acknowledged.is_none()))
}
/// The broker's record is older than this device's own. Whether that holds this device's work: it
/// does until its human acknowledges the loss.
pub(crate) fn regressed(ctx: &Ctx<'_>, of: Regression) -> Result<bool> {
    let key = regression_key(of.space);
    // A space that stopped already says more than this would.
    if let Some(space) = of.space
        && space::load(ctx.tx, space)?.state != SpaceState::Active
    {
        return Ok(false);
    }
    let known = ctx.tx.get::<Regressed>(REGRESSION, &key)?;
    // Nothing more is missing than was known. What others wrote since is no part of what was lost,
    // so the entry keeps where the record ended. A space stands still meanwhile; this device's own
    // generation does not.
    if let Some(known) = known
        && of.broker >= known.of.broker
        && (of.space.is_none() || of.held == known.of.held)
    {
        return Ok(known.acknowledged.is_none());
    }
    ctx.tx.put(
        REGRESSION,
        &key,
        &Regressed {
            of,
            acknowledged: None,
        },
    )?;
    Ok(true)
}
/// The broker's record of `space` was read to its end after a loss. Whether that settles the loss:
/// every position from where the record had ended up to this device's cursor has to hold what this
/// device was shown there. Either that item came `again`, or a notice says that it burned
/// meanwhile. As long as one position is open the space stays held: a record that is only as long
/// as before can be another one. A space that stopped waits for nothing.
pub(crate) fn recovered(ctx: &mut Ctx<'_>, space: SpaceId, again: &BTreeSet<Seq>) -> Result<bool> {
    if let Some(end) = lost_from(ctx.tx, space)?
        && !settled_since(ctx, space, end, again)?
        && space::load(ctx.tx, space)?.state == SpaceState::Active
    {
        return Ok(false);
    }
    caught_up(ctx, Some(space))?;
    Ok(true)
}
fn settled_since(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    end: u64,
    again: &BTreeSet<Seq>,
) -> Result<bool> {
    let record = space::load(ctx.tx, space)?;
    // What came before this device's stay is none of its record.
    let first = end.saturating_add(1).max(record.joined_at.0);
    let burns = crate::receive::burns_from(ctx.tx, space, Seq(first))?;
    for seq in (first..=record.cursor.0).map(Seq) {
        let settled = if again.contains(&seq) {
            crate::receive::shown(ctx.tx, space, seq)?.is_some()
        } else if let Some((burn, notice)) = burns.get(&seq) {
            matches!(
                crate::receive::burned_item(ctx, notice, burn)?,
                crate::receive::BurnedItem::Same
            )
        } else {
            false
        };
        if !settled {
            return Ok(false);
        }
    }
    Ok(true)
}
/// The broker's record reaches as far as this device's again.
pub(crate) fn caught_up(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<()> {
    ctx.tx.delete(REGRESSION, &regression_key(space))
}

/// What a human can be asked to acknowledge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acknowledge {
    /// That a space is contradicted.
    Contradiction(SpaceId),
    /// That a request's evidence has a gap.
    EvidenceGap(SpaceId, RequestId),
    /// That the broker lost part of a space's record, or of its record of this device.
    Regression(Option<SpaceId>),
}
/// What stands in the way of work in a space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trouble {
    /// The contradiction, and when its human acknowledged it.
    pub contradiction: Option<(Fork, Option<Timestamp>)>,
    /// Whose statement or act this device disagreed with there. Where the evidence names nobody,
    /// it does not show which of them is wrong.
    pub disputed_with: BTreeSet<PrincipalId>,
    /// What the broker lost, and when that was acknowledged.
    pub regressions: Vec<(Regression, Option<Timestamp>)>,
    /// Requests that are `outcome-unknown: evidence-gap`, and when that was acknowledged.
    pub evidence_gaps: Vec<(RequestId, Option<Timestamp>)>,
}
fn gap_key(space: SpaceId, request: RequestId) -> Vec<u8> {
    [space.as_bytes().as_slice(), request.as_bytes()].concat()
}
/// The decision about `what`, from what this device holds now.
fn decision(ctx: &mut Ctx<'_>, what: Acknowledge) -> Result<TypedDecision> {
    Ok(match what {
        Acknowledge::Contradiction(space) => {
            let fork = fork(ctx, space)?.ok_or(Outcome::NotFound)?;
            TypedDecision::AcknowledgeContradiction(ContradictionDecision {
                space,
                evidence: fork.kind,
                digest: fork.evidence,
            })
        }
        Acknowledge::EvidenceGap(space, request) => {
            if !crate::effect::unknown(ctx)?.contains(&(space, request, true)) {
                return Err(Outcome::NotFound.into());
            }
            TypedDecision::AcknowledgeEvidenceGap(EvidenceGapDecision { space, request })
        }
        Acknowledge::Regression(space) => TypedDecision::AcknowledgeRegression(
            ctx.tx
                .get::<Regressed>(REGRESSION, &regression_key(space))?
                .filter(|regressed| regressed.acknowledged.is_none())
                .ok_or(Outcome::NotFound)?
                .of,
        ),
    })
}
fn separation(ctx: &Ctx<'_>, space: Option<SpaceId>) -> Result<crate::Separation> {
    // The broker's record of this device concerns every space it is in.
    let spaces = match space {
        Some(space) => vec![space::load(ctx.tx, space)?],
        None => space::all(ctx.tx)?,
    };
    Ok(spaces
        .iter()
        .map(|record| space::separation_for(&record.policy))
        .find(|separation| *separation == crate::Separation::Required)
        .unwrap_or(crate::Separation::Labeled))
}

impl Endpoint {
    /// What stands in the way of work in `space`, and what its human knows of it.
    pub async fn trouble(&self, space: SpaceId) -> Result<Trouble> {
        self.run(move |ctx| {
            let contradiction = match fork(ctx, space)? {
                Some(fork) => {
                    let seen = ctx
                        .tx
                        .get::<([u8; 32], Timestamp)>(CONTRADICTION_SEEN, space.as_bytes())?
                        .filter(|(evidence, _)| *evidence == fork.evidence);
                    Some((fork, seen.map(|(_, at)| at)))
                }
                None => None,
            };
            let mut regressions = Vec::new();
            for key in [Some(space), None] {
                if let Some(regressed) =
                    ctx.tx.get::<Regressed>(REGRESSION, &regression_key(key))?
                {
                    regressions.push((regressed.of, regressed.acknowledged));
                }
            }
            let mut evidence_gaps = Vec::new();
            for (of, request, gap) in crate::effect::unknown(ctx)? {
                if of == space && gap {
                    evidence_gaps.push((request, ctx.tx.get(GAP_SEEN, &gap_key(space, request))?));
                }
            }
            Ok(Trouble {
                disputed_with: match contradiction {
                    Some(_) => concerned(ctx.tx, space)?,
                    None => BTreeSet::new(),
                },
                contradiction,
                regressions,
                evidence_gaps,
            })
        })
        .await
    }
    /// The party the evidence held here names and the last position before the fork (§7.7).
    pub async fn fork_response(&self, space: SpaceId) -> Result<ForkResponse> {
        self.run(move |ctx| {
            fork(ctx, space)?
                .and_then(|fork| fork.response)
                .ok_or(SdkError::Outcome(Outcome::PolicyDenied))
        })
        .await
    }
    /// Propose an acknowledgment to this endpoint's human (§20.1 CER-7).
    pub async fn propose_acknowledgment(&self, what: Acknowledge) -> Result<ProposalId> {
        self.run_changed(move |ctx| {
            let decision = decision(ctx, what)?;
            let window = ctx.operational()?.airlock_window;
            match crate::ceremony::require(ctx, decision, window)? {
                SdkError::CeremonyRequired(proposal) => Ok(proposal),
                error => Err(error),
            }
        })
        .await
    }
    /// Complete a decision about recovering a space: an acknowledgment, or this member's
    /// agreement to go on in a new one. What it is about has to stand as it was shown.
    pub async fn confirm_recovery(
        &self,
        proposal: ProposalId,
        confirmation: Signed<CeremonyConfirmation>,
    ) -> Result<CeremonyLabel> {
        let (label, held) = self
            .run_changed(move |ctx| {
                let pending = crate::ceremony::pending(ctx.tx, proposal)?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                let shown = crate::ceremony::decision(&pending)?;
                let (what, separation) = match &shown {
                    TypedDecision::AcknowledgeContradiction(d) => (
                        Some(Acknowledge::Contradiction(d.space)),
                        separation(ctx, Some(d.space))?,
                    ),
                    TypedDecision::AcknowledgeEvidenceGap(d) => (
                        Some(Acknowledge::EvidenceGap(d.space, d.request)),
                        separation(ctx, Some(d.space))?,
                    ),
                    TypedDecision::AcknowledgeRegression(d) => (
                        Some(Acknowledge::Regression(d.space)),
                        separation(ctx, d.space)?,
                    ),
                    TypedDecision::Reinitialize(_) => (None, crate::Separation::Required),
                    _ => return Err(Outcome::PolicyDenied.into()),
                };
                let label =
                    crate::ceremony::complete_own(ctx, &pending, &confirmation, separation)?;
                if let Some(what) = what
                    && decision(ctx, what)? != shown
                {
                    return Err(Outcome::PolicyInputStale.into());
                }
                match shown {
                    TypedDecision::AcknowledgeContradiction(d) => {
                        ctx.tx
                            .put(CONTRADICTION_SEEN, d.space.as_bytes(), &(d.digest, ctx.now))?;
                    }
                    TypedDecision::AcknowledgeEvidenceGap(d) => {
                        ctx.tx
                            .put(GAP_SEEN, &gap_key(d.space, d.request), &ctx.now)?;
                    }
                    TypedDecision::AcknowledgeRegression(of) => ctx.tx.put(
                        REGRESSION,
                        &regression_key(of.space),
                        &Regressed {
                            of,
                            acknowledged: Some(ctx.now),
                        },
                    )?,
                    TypedDecision::Reinitialize(decision) => {
                        crate::reinitialize::agree(ctx, decision, pending.expiry)?;
                    }
                    _ => return Err(Outcome::PolicyDenied.into()),
                }
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                Ok((label, held(ctx.tx)?))
            })
            .await?;
        self.set_regressed(held);
        Ok(label)
    }
}
