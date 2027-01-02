//! What stops this device's work in a space, whose evidence says so, and what a human
//! acknowledges about it (§4.6, §7.7, §19, §20.1).
//!
//! * **Whose evidence conflicts.** [`fork`] names a party only on evidence that convicts it without
//!   anybody else's word: two items the broker signed for one position, two checkpoints one device
//!   signed in one admission that cannot both be true, or a commit that breaks the membership lock every member's
//!   MLS state carries. Across a proven readmission the device may have lost its earlier history.
//!   That a committer had no right to its commit is no such evidence. A right is
//!   known from controls the broker delivers and dates, so it, or a member who helps it, could
//!   make everybody miss the grant an honest administrator acts on. Such a commit is refused and
//!   stops the space, and its committer is shown as disputed ([`concerns`]), which proves
//!   nothing. Two honest members can hold different views when a third misled one of them, a
//!   missing message can be the broker's doing or its sender's, and a device that missed a control
//!   may be the one that is behind. Those stop the space as well, and name nobody.
//! * **What the response is.** For a member, a new space without it ([`crate::reinitialize`]);
//!   for the broker, a new sequencer (§18.4). Where the evidence names nobody, a new space with
//!   whom the person decides: one liar can stop a space in ways that never prove who lied, and
//!   that must not end it for the others. Only what everybody who goes on held alike before the
//!   space stopped carries over.
//! * **What an acknowledgment does.** It records that the human knows. A contradicted space stays
//!   stopped, and a request whose evidence has a gap is not run again. One contradiction can be an
//!   honest restore: the broker shows another record of attempts than the one this device read.
//!   Where nothing else stopped the space, the human who acknowledges that takes the present record,
//!   and the space goes on ([`accept_evidence`]). Only a broker's lost
//!   record is different: this device starts no work with outside effects through that broker
//!   until its human takes the loss as it is, or the broker has the record again. Nothing goes out
//!   in the space the loss is in, acknowledged or not, because the broker would give it a position
//!   this device already holds. The other spaces go on, unless the loss is in the broker's record
//!   of this device itself: until that is acknowledged nothing goes out anywhere.
use crate::ceremony::{CeremonyLabel, ContradictionDecision, EvidenceGapDecision, TypedDecision};
use crate::endpoint::{Ctx, Endpoint};
use crate::evidence::EvidenceHead;
use crate::store::{Tx, kind};
use crate::{Result, SdkError, SpaceState, space};
use rtk_env::log::{Step, note};
use rtk_kt::{Attribution, ForkResponse, VerificationState};
use rtk_proto::{
    CeremonyConfirmation, Checkpoint, EntryHash, Signed, SignedAnnotation, SignedHeader,
};
use rtk_types::{Outcome, PrincipalId, ProposalId, RequestId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A member's commit this device rejected, by space: the first one.
const REJECTED: &str = "rejected-commit";
/// The last position before a space stopped and what this device held there, by space.
const FORK_POINT: &str = "fork-point";
/// Whose statement or act this device disagreed with when a space stopped, by space.
const CONCERNS: &str = "contradiction-concerns";
/// The other evidence journal that the broker showed, by space.
const OTHER_EVIDENCE: &str = "evidence-journal-replaced";
/// What a space that stopped over [`OTHER_EVIDENCE`] is contradicted for.
pub const EVIDENCE_CONFLICT: &str = "evidence-journal-conflict";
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

/// Both ends of a space's evidence journal that the broker signed, the second without what the
/// first covers (§4.6, §7.7).
#[derive(Serialize, Deserialize)]
struct OtherEvidence {
    known: Signed<EvidenceHead>,
    shown: Signed<EvidenceHead>,
    /// The hash of the present entry at the position of `known`. A shorter journal has none.
    instead: Option<EntryHash>,
    /// What the space goes back to.
    state: SpaceState,
}

/// The broker showed an evidence journal of `space` that is not the one this device read. Nothing
/// goes out there until a human takes it for an honest restore, or for good. A broker that said
/// itself that it lost messages of the space has explained that, and [`lost`] holds the space.
pub(crate) fn other_evidence(
    ctx: &mut Ctx<'_>,
    known: Signed<EvidenceHead>,
    shown: Signed<EvidenceHead>,
    instead: Option<EntryHash>,
) -> Result<()> {
    let space = shown.statement.space;
    let state = space::load(ctx.tx, space)?.state;
    if !matches!(state, SpaceState::Active | SpaceState::Rejoining) || lost(ctx.tx, space)? {
        return Ok(());
    }
    note!(
        Refused,
        Step::Journal,
        "the broker's record of attempts is not the one this device read",
        space,
        read = known.statement.head.position,
        shown = shown.statement.head.position,
        shorter = instead.is_none()
    );
    let evidence = OtherEvidence {
        known,
        shown,
        instead,
        state,
    };
    ctx.tx.put(OTHER_EVIDENCE, space.as_bytes(), &evidence)?;
    space::suspend(ctx, space, EVIDENCE_CONFLICT)
}
/// The other evidence journal, where nothing else stopped `space`.
fn only_other_evidence(tx: &Tx<'_>, space: SpaceId) -> Result<Option<OtherEvidence>> {
    let reasons = tx.scan::<String>(kind::CONTRADICTION, space.as_bytes())?;
    if reasons
        .iter()
        .any(|(_, reason)| reason != EVIDENCE_CONFLICT)
    {
        return Ok(None);
    }
    tx.get(OTHER_EVIDENCE, space.as_bytes())
}
/// A human took the broker's present record of attempts in `space`. What the lost one held and this
/// one does not is unknown from now on, and no longer the end this device compares with.
fn accept_evidence(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let evidence = only_other_evidence(ctx.tx, space)?.ok_or(Outcome::PolicyInputStale)?;
    note!(
        Change,
        Step::Journal,
        "a human took the broker's present record of attempts",
        from = evidence.known.statement.head.position,
        to = evidence.shown.statement.head.position,
        space
    );
    crate::evidence::replaced(ctx.tx, &evidence.known, &evidence.shown)?;
    settled(ctx.tx, space)?;
    let mut record = space::load(ctx.tx, space)?;
    record.state = evidence.state;
    space::store(ctx.tx, &record)
}

/// A commit of `space` was rejected. Its committer is disputed. It is named only when the commit
/// `breaks_lock`: the group's own state decides that, and the commit is signed. Anything else can be
/// the broker's doing, which can withhold, damage or misdate what an honest commit rests on.
pub(crate) fn reject_commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (annotation, header): (&SignedAnnotation, &SignedHeader),
    breaks_lock: bool,
) -> Result<()> {
    let mut holders = space::roster(ctx, space)?;
    holders.retain(|member| member.device == header.statement.sender_device);
    let committer = match holders.len() {
        0 | 1 => holders.pop(),
        // Of two people with one device number, the key says whose commit it is.
        _ => holders
            .into_iter()
            .find(|member| header.verify(&member.device_key).is_ok()),
    };
    if let Some(member) = &committer {
        concerns(ctx, space, member.principal)?;
    }
    if breaks_lock
        && !ctx.tx.exists(REJECTED, space.as_bytes())?
        && let Some(member) = committer
        && header.verify(&member.device_key).is_ok()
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
    // One that missed a control may be judging without what the commit rests on. The lock is in the
    // group's own state.
    if !breaks_lock && crate::missed::any(ctx.tx, space)? {
        return space::contradict_with(ctx, space, crate::missed::BEHIND);
    }
    space::contradict_with(ctx, space, "invalid-commit")
}
/// Whether the space of `record` stopped here for nothing but that this device missed a control. That
/// is a doubt about its own state and evidence against nobody, so it may be admitted again with a
/// fresh leaf and take the members' state (§4.6). Any other reason beside it keeps the space stopped.
/// Until it returns it reads no further: what follows is for the group it comes back to.
pub(crate) fn only_behind(tx: &Tx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    if record.state != SpaceState::Contradicted || lost(tx, record.space)? {
        return Ok(false);
    }
    let reasons = tx.scan::<String>(kind::CONTRADICTION, record.space.as_bytes())?;
    Ok(!reasons.is_empty()
        && reasons
            .iter()
            .all(|(_, reason)| reason == crate::missed::BEHIND))
}
/// This device was let into `space` again and holds what one member handed it. What it has against
/// somebody it keeps until another member confirms that state ([`confirmed_by`]).
pub(crate) fn returned(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    if concerned(tx, space)?.is_empty() {
        settled(tx, space)?;
    }
    Ok(())
}
/// `principal` confirmed the state that this device was handed in `space`.
pub(crate) fn confirmed_by(tx: &Tx<'_>, space: SpaceId, principal: PrincipalId) -> Result<()> {
    if concerned(tx, space)?.contains(&principal) {
        return Ok(());
    }
    settled(tx, space)
}
/// Nothing is left of what stopped `space` here.
pub(crate) fn settled(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete_prefix(kind::CONTRADICTION, space.as_bytes())?;
    for of in [FORK_POINT, CONCERNS, CONTRADICTION_SEEN, OTHER_EVIDENCE] {
        tx.delete(of, space.as_bytes())?;
    }
    crate::contradiction_notice::settled(tx, space)
}
/// Whether this device's human acknowledged `evidence` in `space`.
pub(crate) fn acknowledged(tx: &Tx<'_>, space: SpaceId, evidence: [u8; 32]) -> Result<bool> {
    Ok(seen(tx, space, evidence)?.is_some())
}
fn seen(tx: &Tx<'_>, space: SpaceId, evidence: [u8; 32]) -> Result<Option<Timestamp>> {
    Ok(tx
        .get::<([u8; 32], Timestamp)>(CONTRADICTION_SEEN, space.as_bytes())?
        .filter(|(seen, _)| *seen == evidence)
        .map(|(_, at)| at))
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
pub(crate) fn concerned(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeSet<PrincipalId>> {
    Ok(tx.get(CONCERNS, space.as_bytes())?.unwrap_or_default())
}
/// Whom a decision about `space` shows as disputed: nobody where the evidence names somebody.
pub(crate) fn disputed(
    tx: &Tx<'_>,
    space: SpaceId,
    response: Option<&ForkResponse>,
) -> Result<BTreeSet<PrincipalId>> {
    match response {
        Some(_) => Ok(BTreeSet::new()),
        None => concerned(tx, space),
    }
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
/// These records are kept even when a member had already contradicted
/// the space. Their presence alone suffices to withhold a pending route.
pub(crate) fn has_broker_evidence(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(tx.any_with_prefix(kind::EQUIVOCATION, space.as_bytes())?
        || tx.exists(crate::receive::MISDATED, space.as_bytes())?
        || crate::succession::retirement::conflict(tx, space)?
            .is_some_and(|fork| fork.response.is_some()))
}

/// Every further step, including one begun before the evidence arrived,
/// must stop at the same signed conflict. Acknowledgment changes none of it.
pub(crate) fn require_consistent_broker(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if let Some(ForkResponse::BrokerSuccession { checkpoint, .. }) =
        broker_fork(ctx, space)?.and_then(|fork| fork.response)
    {
        return Err(rtk_broker::succession::HistoryGap::Conflict {
            last_before: checkpoint.0,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn broker_proof(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<Option<(SignedAnnotation, SignedAnnotation)>> {
    // What the broker itself signed comes first: on a broker that equivocated no other response
    // would hold.
    let pairs = tx.scan_after::<(SignedAnnotation, SignedAnnotation)>(
        kind::EQUIVOCATION,
        space.as_bytes(),
        None,
        1,
    )?;
    let misdated =
        tx.get::<(SignedAnnotation, SignedAnnotation)>(crate::receive::MISDATED, space.as_bytes())?;
    // Either form of signed contradiction bounds the common stretch.
    if let Some((_, (left, _))) = pairs.first()
        && misdated
            .as_ref()
            .is_none_or(|(_, later)| left.statement.seq <= later.statement.seq)
    {
        return Ok(pairs.into_iter().next().map(|(_, pair)| pair));
    }
    Ok(misdated)
}

fn broker_fork(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Fork>> {
    let Some((left, right)) = broker_proof(ctx.tx, space)? else {
        return crate::succession::retirement::conflict(ctx.tx, space);
    };
    if left.statement.seq == right.statement.seq {
        if left.statement.space != space {
            return Err(crate::store::corrupt("sequence conflict space"));
        }
        let sequencer = crate::sequencer::key_of(ctx, &left)?;
        let evidence = rtk_kt::ContradictionEvidence::broker_sequences(&left, &right, &sequencer)
            .map_err(|_| crate::store::corrupt("sequence conflict"))?;
        return Ok(Some(Fork {
            kind: "broker-signed-sequence-conflict".into(),
            response: Some(evidence.response()?),
            evidence: evidence.digest()?,
        }));
    }
    let (earlier, later) = (left, right);
    let broker = crate::sequencer::key_of(ctx, &later)?;
    let earlier = earlier.verify(&crate::sequencer::key_of(ctx, &earlier)?);
    let later = later.verify(&broker);
    let (Ok(earlier), Ok(later)) = (earlier, later) else {
        return Err(crate::store::corrupt("misdated item"));
    };
    if earlier.space != space
        || later.space != space
        || earlier.seq >= later.seq
        || earlier.delivered_at <= later.delivered_at
    {
        return Err(crate::store::corrupt("misdated sequence"));
    }
    Ok(Some(Fork {
        kind: "broker-signed-time-regression".into(),
        response: Some(ForkResponse::BrokerSuccession {
            broker,
            generation: later.generation,
            checkpoint: earlier.seq,
        }),
        evidence: rtk_proto::tagged_digest("ratatoskr.sdk.misdated-item", &(earlier, later))?,
    }))
}

/// The evidence that contradicted `space`, if it is contradicted.
pub(crate) fn fork(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<Fork>> {
    if space::load(ctx.tx, space)?.state != SpaceState::Contradicted {
        return Ok(None);
    }
    if let Some(proof) = broker_fork(ctx, space)? {
        return Ok(Some(proof));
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
    if let Some(conflict) = crate::secret_audit::conflict(ctx.tx, space)? {
        return Ok(Some(Fork {
            kind: conflict.kind().into(),
            response: Some(conflict.response()),
            evidence: conflict.digest()?,
        }));
    }
    if let Some(other) = only_other_evidence(ctx.tx, space)? {
        let broker = crate::sequencer::key(ctx, space)?;
        return Ok(Some(Fork {
            kind: EVIDENCE_CONFLICT.into(),
            response: Some(ForkResponse::BrokerSuccession {
                broker,
                generation: other.shown.statement.head.generation,
                checkpoint: before(ctx.tx, space)?.unwrap_or(Seq(0)),
            }),
            evidence: rtk_proto::tagged_digest(
                "ratatoskr.sdk.other-evidence",
                &(&other.known, &other.shown, other.instead),
            )?,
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
    /// How far the broker's record goes. As far as `held` where the broker itself says that it
    /// lost messages, and this device has nothing that shows which.
    pub broker: u64,
}
impl Regression {
    /// Whether only the broker says so, and nothing this device has shows it.
    pub fn only_told(&self) -> bool {
        self.held == self.broker
    }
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
/// Whether the broker's record of `space` is shorter than what this device has. What the broker
/// shows there may then be of another history.
pub(crate) fn short(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?
        .is_some_and(|regressed| !regressed.of.only_told()))
}
/// Whether a loss of the broker's record concerns this device in the space: one that is in it, or
/// that waits to be let back in and would take a position with its request (§4.6).
fn affects(ctx: &Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    Ok(record.state == SpaceState::Active || space::returns(ctx.tx, record)?)
}
/// Compare the record of `space` with what this device knows of it, before it asks to be let back
/// in. `signed` is how long the broker says now that the log is, if it does. Whether the record is
/// whole, so that a request takes a position nobody holds yet. The device reads no messages while
/// it waits, so it cannot tell a record of the right length from another one: the members can, and
/// it starts from their state.
pub(crate) fn compared(ctx: &Ctx<'_>, space: SpaceId, signed: Option<Seq>) -> Result<bool> {
    let known = ctx
        .tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?;
    let held = crate::burn_sync::signed_length(ctx.tx, space)?
        .max(space::load(ctx.tx, space)?.cursor)
        .0
        .max(known.map_or(0, |known| known.of.held));
    match signed {
        Some(broker) if broker.0 >= held => {
            if known.is_some() {
                loss_over(ctx, space)?;
            }
            Ok(true)
        }
        Some(broker) => {
            let of = Regression {
                space: Some(space),
                held,
                broker: broker.0,
            };
            regressed(ctx, of)?;
            Ok(false)
        }
        None => {
            told(ctx, space)?;
            Ok(false)
        }
    }
}
/// Nothing is left of a loss in `space`: its record is whole, or this device gave the space up.
pub(crate) fn loss_over(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    caught_up(ctx, Some(space))?;
    ctx.regression_change.set(Some(held(ctx.tx)?));
    Ok(())
}
/// The broker says itself that it lost messages of `space` and takes nothing new there. That is no
/// contradiction, and this device may have nothing the broker lacks: what the broker still has is
/// read on. Returns the report that holds this device's work, if any.
pub(crate) fn told(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Regression>> {
    let key = regression_key(Some(space));
    if let Some(known) = ctx.tx.get::<Regressed>(REGRESSION, &key)? {
        return Ok(known.acknowledged.is_none().then_some(known.of));
    }
    let record = space::load(ctx.tx, space)?;
    if !affects(ctx, &record)? {
        return Ok(None);
    }
    let held = crate::burn_sync::signed_length(ctx.tx, space)?.max(record.cursor);
    let of = Regression {
        space: Some(space),
        held: held.0,
        broker: held.0,
    };
    ctx.tx.put(
        REGRESSION,
        &key,
        &Regressed {
            of,
            acknowledged: None,
        },
    )?;
    ctx.regression_change.set(Some(true));
    Ok(Some(of))
}
/// The broker signs a length of `space` again, so what it only [`told`] is over.
pub(crate) fn reopened(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if lost(ctx.tx, space)? && !short(ctx.tx, space)? {
        loss_over(ctx, space)?;
    }
    Ok(())
}
/// Refuse what would take a position in `space` while the broker's record of it is short.
pub(crate) fn require_whole(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    if lost(tx, space)? {
        return Err(Outcome::BrokerRecordRegressed.into());
    }
    Ok(())
}
/// Whether this device's human took the loss of the broker's record of `space`, so that nobody
/// waits for the space to go on.
pub(crate) fn given_up(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?
        .is_some_and(|regressed| regressed.acknowledged.is_some()))
}
/// Where the broker's record of `space` was found to end, while that is [`short`].
pub(crate) fn lost_from(tx: &Tx<'_>, space: SpaceId) -> Result<Option<u64>> {
    Ok(tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?
        .filter(|regressed| !regressed.of.only_told())
        .map(|regressed| regressed.of.broker))
}
/// Whether E2 and E3 work through the broker is held: a regression nobody acknowledged is left.
pub(crate) fn held(tx: &Tx<'_>) -> Result<bool> {
    Ok(tx
        .scan::<Regressed>(REGRESSION, &[])?
        .iter()
        .any(|(_, regressed)| regressed.acknowledged.is_none()))
}
/// Whether the broker's record of this device itself is short and nobody acknowledged that: then
/// nothing is sent in any space.
pub(crate) fn device_lost(tx: &Tx<'_>) -> Result<bool> {
    Ok(tx
        .get::<Regressed>(REGRESSION, &regression_key(None))?
        .is_some_and(|regressed| regressed.acknowledged.is_none()))
}
/// Record the loss and return the report that still holds this device's work, if any.
pub(crate) fn regressed(ctx: &Ctx<'_>, mut of: Regression) -> Result<Option<Regression>> {
    let key = regression_key(of.space);
    if let Some(space) = of.space {
        let record = space::load(ctx.tx, space)?;
        if !affects(ctx, &record)? {
            return Ok(None);
        }
        of.held = of.held.max(record.cursor.0);
    }
    if let Some(known) = ctx.tx.get::<Regressed>(REGRESSION, &key)? {
        // Cursor replay and signed burn heads can report the same loss in either
        // order. Keep the whole missing interval, even after the log grows again.
        if of.space.is_some() {
            of.held = of.held.max(known.of.held);
        }
        if of.broker >= known.of.broker && (of.space.is_none() || of.held == known.of.held) {
            return Ok(known.acknowledged.is_none().then_some(known.of));
        }
        of.broker = of.broker.min(known.of.broker);
    }
    ctx.tx.put(
        REGRESSION,
        &key,
        &Regressed {
            of,
            acknowledged: None,
        },
    )?;
    ctx.regression_change.set(Some(true));
    Ok(Some(of))
}
/// The broker's record of `space` was read to its end after a loss. Whether that settles the loss:
/// every position from where the record had ended up to this device's cursor has to hold what this
/// device was shown there. Either that item came `again`, or a notice says that it burned
/// meanwhile. As long as one position is open the space stays held: a record that is only as long
/// as before can be another one. A space that stopped waits for nothing.
pub(crate) fn recovered(ctx: &mut Ctx<'_>, space: SpaceId, again: &BTreeSet<Seq>) -> Result<bool> {
    if let Some(loss) = ctx
        .tx
        .get::<Regressed>(REGRESSION, &regression_key(Some(space)))?
    {
        let record = space::load(ctx.tx, space)?;
        // A signed head can cover positions we never applied. Length alone
        // cannot prove that replacements there are the missing messages.
        if record.state == SpaceState::Active
            && (loss.of.held > record.cursor.0
                || !settled_since(ctx, &record, loss.of.broker, again)?)
        {
            return Ok(false);
        }
    }
    caught_up(ctx, Some(space))?;
    ctx.regression_change.set(Some(held(ctx.tx)?));
    Ok(true)
}
fn settled_since(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    end: u64,
    again: &BTreeSet<Seq>,
) -> Result<bool> {
    let space = record.space;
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
    /// Two records the broker signed that cannot both be true. They convict it before anybody who
    /// has its key.
    pub broker_records: Option<(SignedAnnotation, SignedAnnotation)>,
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
                disputed: disputed(ctx.tx, space, fork.response.as_ref())?,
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
fn separation(ctx: &mut Ctx<'_>, space: Option<SpaceId>) -> Result<crate::Separation> {
    // The broker's record of this device concerns every space it is in.
    let spaces = match space {
        Some(space) => vec![space::load(ctx.tx, space)?],
        None => space::all(ctx.tx)?,
    };
    let mut asked = crate::Separation::Labeled;
    for record in &spaces {
        if space::growth_separation(ctx, record)? == crate::Separation::Required {
            asked = crate::Separation::Required;
            break;
        }
    }
    crate::ceremony::own_separation(ctx, asked)
}

impl Endpoint {
    /// The broker's loss that holds what waits in the outbox as `id`, when one does.
    pub async fn loss_holding(&self, id: crate::OutboxId) -> Result<Option<Regression>> {
        self.run(move |ctx| {
            let Some(entry) = crate::outbox::load(ctx.tx, id)? else {
                return Ok(None);
            };
            let of_space = ctx
                .tx
                .get::<Regressed>(REGRESSION, &regression_key(Some(entry.space)))?;
            let of_device = ctx
                .tx
                .get::<Regressed>(REGRESSION, &regression_key(None))?
                .filter(|regressed| regressed.acknowledged.is_none());
            Ok(of_space.or(of_device).map(|regressed| regressed.of))
        })
        .await
    }

    /// What stands in the way of work in `space`, and what its human knows of it.
    pub async fn trouble(&self, space: SpaceId) -> Result<Trouble> {
        self.run(move |ctx| {
            let contradiction = match fork(ctx, space)? {
                Some(fork) => {
                    let seen = seen(ctx.tx, space, fork.evidence)?;
                    Some((fork, seen))
                }
                None => None,
            };
            let broker_records = match contradiction {
                Some(_) => broker_proof(ctx.tx, space)?,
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
                broker_records,
                disputed_with: concerned(ctx.tx, space)?,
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
        self.run_changed(move |ctx| {
            let pending = crate::ceremony::pending(ctx.tx, proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let shown = crate::ceremony::decision(&pending)?;
            let (what, separation) = match &shown {
                TypedDecision::AcknowledgeContradiction(d) => (
                    Some(Acknowledge::Contradiction(d.space)),
                    // This one lets work with outside effects start again.
                    if d.evidence == EVIDENCE_CONFLICT {
                        crate::Separation::Required
                    } else {
                        separation(ctx, Some(d.space))?
                    },
                ),
                TypedDecision::AcknowledgeEvidenceGap(d) => (
                    Some(Acknowledge::EvidenceGap(d.space, d.request)),
                    // What may have happened outside cannot be taken back, and an agent may sit
                    // in the same shell. Without this only the requests in the gap wait.
                    crate::Separation::Required,
                ),
                TypedDecision::AcknowledgeRegression(d) => (
                    Some(Acknowledge::Regression(d.space)),
                    separation(ctx, d.space)?,
                ),
                TypedDecision::Reinitialize(d)
                    if d.plan.without_separation
                        && d.plan.template.policy.min_label
                            != rtk_types::ConfidentialityLabel::HostConfidential =>
                {
                    (None, separation(ctx, Some(d.plan.source))?)
                }
                TypedDecision::Reinitialize(_) => (None, crate::Separation::Required),
                _ => return Err(Outcome::PolicyDenied.into()),
            };
            let label = crate::ceremony::complete_own(ctx, &pending, &confirmation, separation)?;
            if let Some(what) = what
                && decision(ctx, what)? != shown
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            match shown {
                TypedDecision::AcknowledgeContradiction(d) if d.evidence == EVIDENCE_CONFLICT => {
                    accept_evidence(ctx, d.space)?;
                }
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
            ctx.regression_change.set(Some(held(ctx.tx)?));
            Ok(label)
        })
        .await
    }
}
