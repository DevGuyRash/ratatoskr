//! What a device does about a control it went on without (PRD §3.1, §3.6, §4.6, §7.7, §8.3).
//!
//! Its content burned or passed the retention ceiling while the device was away, the host withheld or
//! damaged it, or a root this device does not know signed what is in it. The rule, and why it is this
//! one, is in `docs/notes/newcomer-state.md`:
//!
//! * **A hole** is such a control that may have taken something away: its signed header says so
//!   (`op_class: control`), and its sender could. While there is one, this device's own agents start
//!   nothing and it vouches for its state to nobody. What it lacks beside that holds nothing up.
//! * **Only the content ends it.** The signed header commits to it, so a copy proves itself, whoever
//!   hands it over. Nobody's word does, nor silence, nor time, nor that all say they lack it too.
//! * **A copy takes effect in its place.** The state from before the first gap is kept, and what was
//!   sequenced since is judged again after it. That works until a commit follows.
//! * **Otherwise the device comes back.** It takes the members' whole state by a readmission with a
//!   fresh leaf ([`crate::rejoin`]): after such a commit, once nobody may hold a copy any more, and
//!   after [`UNTIL`]. It waits with that while nobody is there who could let it in.

use std::collections::{BTreeMap, BTreeSet};

use rtk_mls::Group;
use rtk_proto::{Audience, ControlPayload, Payload, SignedHeader};
use rtk_types::{
    DeviceId, DurationMs, Kind, OpClass, Outcome, PrincipalId, RetentionClass, Seq, SpaceId,
    Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, with_mls_read};
use crate::outbox;
use crate::receive::{self, MessageRecord, MessageStatus};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::state_control;
use crate::store::{Tx, kind, seq_key};
use crate::{Compose, Result, SdkError};

/// Why a space stopped on a device that is behind its members, or cannot tell. It holds nothing
/// against anybody, and it alone lets the device return ([`crate::contradiction::only_behind`]).
pub(crate) const BEHIND: &str = "missing-control";

/// The sealed control in which a device names what it went on without and asks for copies.
pub(crate) const QUESTION: &str = "rtk-sdk.missed-controls/1";
/// The sealed control that hands one device a copy of a control it went on without.
pub(crate) const COPY: &str = "rtk-sdk.missed-copy/1";

/// The controls this device went on without, by space and position.
const MISSED: &str = "missed-control";
/// The first hole among them, by space.
const HOLE: &str = "missed-control-hole";
/// The state as it was before the first of them that no commit followed yet, by space.
const BEFORE: &str = "missed-control-before";
/// When this device asked for copies, by space.
const SEARCH: &str = "missed-control-search";
/// What another device said last that it lacks, by space and device.
const LACKS: &str = "missed-control-lacks";
/// When this device last handed a copy to another, by space, position and device.
const GIVEN: &str = "missed-control-given";

/// How many positions one question names: the oldest.
pub(crate) const NAMED: usize = 256;
/// How many copies one question is answered with. Whoever got them asks for the next.
const COPIES: usize = 32;
/// How long the members have to answer before a device asks again.
const PATIENCE: DurationMs = DurationMs::from_mins(5);
/// How long a device waits for a copy before it comes back by a readmission.
const UNTIL: DurationMs = DurationMs::from_days(7);
/// How many principals a device asks first, beside whoever sent what it lacks. Each further question
/// asks four times as many.
const ASKED_FIRST: u32 = 3;

/// A device whose questions stay unanswered asks less and less often: those who know may be gone.
fn patience(asked: u32) -> DurationMs {
    DurationMs::from_millis(PATIENCE.as_millis() << asked.saturating_sub(1).min(8))
}

/// A control this device went on without.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Gap {
    /// The epoch it was sequenced in, 0 for one that is missing in the state this device was handed.
    epoch: u64,
    /// Whose header it is, if the header is that member's.
    sender: Option<PrincipalId>,
    /// Whether it may have taken something away.
    takes_away: bool,
    /// Whether it may have taken something from somebody else than its sender gave it to.
    hole: bool,
    /// Whether its content reached this device, which could not open or judge it. Whoever may send
    /// can seal a control that opens for nobody, and nobody can make one that arrives without its
    /// content everywhere.
    received: bool,
    /// When this device noticed, by its own clock.
    since: Timestamp,
    /// The state at this position can no longer be reconstructed.
    overtaken: bool,
}
type Gaps = BTreeMap<Seq, Gap>;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct Search {
    /// How often this device asked since the latest gap or copy, and when it last did.
    asked: u32,
    asked_at: Option<Timestamp>,
}

/// What a device asks: the positions it lacks, and how many principals are to answer.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Question {
    lacks: BTreeSet<Seq>,
    circle: u32,
}
/// The original framed plaintext. Only the header held at this position can authenticate it.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Repair {
    seq: Seq,
    #[serde(with = "serde_bytes")]
    body: Vec<u8>,
}

fn gaps(tx: &Tx<'_>, space: SpaceId) -> Result<Gaps> {
    tx.scan::<Gap>(MISSED, space.as_bytes())?
        .into_iter()
        .map(|(key, gap)| {
            let seq = crate::store::exact(&key[16..], "missed control's position")?;
            Ok((Seq(u64::from_be_bytes(seq)), gap))
        })
        .collect()
}

/// The released endpoint kept positions, but no state from before them. Agreement
/// recorded by that version cannot stand in for the missing content. A fresh
/// admission is the only way to reconstruct such a cut.
pub(crate) fn upgrade(tx: &Tx<'_>, now: Timestamp) -> Result<()> {
    #[derive(Serialize, Deserialize)]
    struct PreviousGap {
        epoch: u64,
        agreed: bool,
    }
    #[derive(Serialize, Deserialize)]
    struct Previous {
        missed: BTreeMap<Seq, PreviousGap>,
        rest: Option<(Seq, PreviousGap)>,
        asked: u32,
        asked_at: Option<Timestamp>,
    }
    const PREVIOUS: &str = "newcomer-gaps";
    for (key, old) in tx.scan::<Previous>(PREVIOUS, &[])? {
        let space = SpaceId::from_bytes(crate::store::exact(&key, "space of missed controls")?);
        for (seq, gap) in old.missed.into_iter().chain(old.rest) {
            let missed = Gap {
                epoch: gap.epoch,
                sender: None,
                takes_away: true,
                hole: true,
                received: false,
                since: now,
                overtaken: true,
            };
            tx.put(MISSED, &seq_key(space, seq), &missed)?;
            if hole(tx, space)?.is_none() {
                tx.put(HOLE, &key, &seq)?;
            }
        }
        tx.delete(PREVIOUS, &key)?;
    }
    Ok(())
}

/// The first hole of `space`: while there is one this device may be behind the members, its state is
/// `unchecked` (§7.7) and its agents start nothing.
pub(crate) fn hole(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Seq>> {
    tx.get(HOLE, space.as_bytes())
}
/// Whether this device went on without any control of `space`: what others do may rest on it, so
/// nobody is accused.
pub(crate) fn any(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.any_with_prefix(MISSED, space.as_bytes())
}
/// Whether `principal` may have taken back in `space` what it gave there itself (an approval, its
/// consent to derivatives, the reach of its request) without this device having read it.
pub(crate) fn may_have_taken_back(
    tx: &Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
) -> Result<bool> {
    Ok(gaps(tx, space)?
        .values()
        .any(|gap| gap.takes_away && gap.sender.is_none_or(|sender| sender == principal)))
}

/// Refuse a commit of this device that rests on a right while it may have lost that right without
/// hearing of it: the members would reject the commit, and the space would stop (§4.3).
///
/// Only what never reached it holds one up. What reached it and did not open took nobody's right
/// where the host is honest, because it opened for no other member either, and any member could hold
/// up its own removal with it.
pub(crate) fn require_rights_known(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    if hole(tx, space)?.is_some()
        && gaps(tx, space)?
            .values()
            .any(|gap| gap.hole && !gap.received)
    {
        return Err(SdkError::MayBeBehind);
    }
    Ok(())
}
/// Refuse to admit anybody while this device may be behind: its newcomer would take its state.
pub(crate) fn require_no_hole(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    match hole(tx, space)? {
        Some(_) => Err(SdkError::MayBeBehind),
        None => Ok(()),
    }
}

/// This device goes on without the control at `seq`, sequenced `at`, which `header` announces.
/// `signed` says whether that header is its sender's, `received` whether the content came.
pub(crate) fn note(
    ctx: &mut Ctx<'_>,
    (space, seq, at): (SpaceId, Seq, Timestamp),
    header: &SignedHeader,
    (signed, received): (bool, bool),
) -> Result<()> {
    let record = space::load(ctx.tx, space)?;
    if record.state != SpaceState::Active {
        return Ok(());
    }
    let sender = match signed {
        true => crate::facts::principal_of(ctx.tx, header.statement.sender_device)?,
        false => None,
    };
    let takes_away = sender.is_none() || header.statement.op_class == OpClass::Control;
    // What an earlier hole changed may have given its sender the right.
    let behind = hole(ctx.tx, space)?.is_some();
    let hole = takes_away
        && (behind || sender.is_none_or(|sender| record.policy.exceeds_a_member(sender, at)));
    let gap = Gap {
        epoch: with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?,
        sender,
        takes_away,
        hole,
        received,
        since: ctx.now,
        overtaken: false,
    };
    if takes_away && !ctx.tx.exists(BEFORE, space.as_bytes())? {
        let before = (seq, crate::newcomer::cut(ctx, space)?);
        ctx.tx.put(BEFORE, space.as_bytes(), &before)?;
    }
    ctx.tx.put(MISSED, &seq_key(space, seq), &gap)?;
    if hole && !behind {
        ctx.tx.put(HOLE, space.as_bytes(), &seq)?;
    }
    if hole || !received {
        // Something new to ask about.
        ctx.tx.delete(SEARCH, space.as_bytes())?;
    }
    Ok(())
}

/// The gap at `seq` is closed.
fn close(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    tx.delete(MISSED, &seq_key(space, seq))?;
    let left = gaps(tx, space)?;
    match left.iter().find(|(_, gap)| gap.hole) {
        Some((seq, _)) => tx.put(HOLE, space.as_bytes(), seq)?,
        None => tx.delete(HOLE, space.as_bytes())?,
    }
    if !left.values().any(|gap| gap.takes_away) {
        tx.delete(BEFORE, space.as_bytes())?;
    }
    tx.delete(SEARCH, space.as_bytes())
}

/// Never restore an earlier state across a change whose body has since burned.
pub(crate) fn burned(tx: &Tx<'_>, space: SpaceId, seq: Seq, body: &rtk_proto::SealedBody) -> Result<()> {
    if state_control::of(&body.payload).is_some_and(|(name, _)| !state_control::stands_alone(name))
        && let Some((from, _)) = tx.get::<(Seq, crate::newcomer::Cut)>(BEFORE, space.as_bytes())?
        && seq >= from
    {
        tx.delete(BEFORE, space.as_bytes())?;
    }
    Ok(())
}

/// A commit started an epoch: what is missing from before it takes effect in its place no more, and
/// a device it took out or let in again (`changed`) says anew what it lacks.
pub(crate) fn epoch_started(
    tx: &Tx<'_>,
    space: SpaceId,
    changed: impl Iterator<Item = DeviceId>,
) -> Result<()> {
    for (seq, mut gap) in gaps(tx, space)? {
        if gap.hole && !gap.overtaken {
            gap.overtaken = true;
            tx.put(MISSED, &seq_key(space, seq), &gap)?;
        }
    }
    for device in changed {
        tx.delete(LACKS, &lacks_key(space, device))?;
    }
    tx.delete(BEFORE, space.as_bytes())
}
fn lacks_key(space: SpaceId, device: DeviceId) -> Vec<u8> {
    [space.as_bytes().as_slice(), device.as_bytes()].concat()
}

/// The existing signed format for anchors and handoffs. This describes omissions for
/// comparison only. No comparison changes the local record of a gap.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Missed {
    named: BTreeSet<Seq>,
    more: bool,
}
impl Missed {
    pub(crate) fn is_empty(&self) -> bool {
        self.named.is_empty() && !self.more
    }
}

pub(crate) fn stated(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<Missed> {
    let gaps = gaps(tx, space)?;
    let mut before = gaps.into_iter().filter(|(_, gap)| gap.epoch < epoch).map(|(seq, _)| seq);
    let named = before.by_ref().take(NAMED).collect();
    Ok(Missed { named, more: before.next().is_some() })
}
/// This device takes the state its committer handed it at `commit`, and what is `handed` as missing
/// in it. What it went on without in an earlier stay ends.
pub(crate) fn replace(
    ctx: &Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    handed: &Missed,
) -> Result<()> {
    for of in [MISSED, LACKS, GIVEN] {
        ctx.tx.delete_prefix(of, space.as_bytes())?;
    }
    for of in [HOLE, BEFORE, SEARCH] {
        ctx.tx.delete(of, space.as_bytes())?;
    }
    for seq in handed.named.iter().take(NAMED).filter(|seq| **seq < commit) {
        let gap = Gap {
            epoch: 0,
            sender: None,
            takes_away: false,
            hole: false,
            received: true,
            since: ctx.now,
            overtaken: false,
        };
        ctx.tx.put(MISSED, &seq_key(space, *seq), &gap)?;
    }
    Ok(())
}

/// Whether nobody holds the content of `held` any more: it burned, or passed the ceiling (§8.3).
fn lapsed(ctx: &Ctx<'_>, record: &SpaceRecord, held: &MessageRecord) -> Result<bool> {
    let sequenced = &held.annotation.statement;
    if held.status == MessageStatus::Burned || crate::facts::burn_notice(ctx.tx, sequenced.space, sequenced.seq)?.is_some() {
        return Ok(true);
    }
    Ok(left(ctx, record, held)?.is_some_and(|left| left == DurationMs::ZERO))
}
/// How long `held` still lives under its ceiling, if it has one.
fn left(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    held: &MessageRecord,
) -> Result<Option<DurationMs>> {
    let header = &held.header.statement;
    let envelope = crate::space_management::message_envelope(ctx.tx, record, header)?;
    let at = held.annotation.statement.delivered_at;
    let ceiling = envelope.retention.ceiling();
    Ok(ceiling.map(|ceiling| at.saturating_add(ceiling).saturating_since(ctx.now)))
}

/// Whether a member is there that may let this device in again and has not said that it lacks the
/// control at `seq` as well. Where nobody is, stopping would only take the space from its person.
fn can_return(ctx: &mut Ctx<'_>, record: &SpaceRecord, seq: Seq) -> Result<bool> {
    let me = ctx.principal()?;
    let roster = space::roster(ctx, record.space)?;
    let others = roster
        .iter()
        .filter(|member| member.device != ctx.inner.device);
    let invites = |principal| record.policy.holds_at(principal, "invite", ctx.now);
    // Where this principal is the only one that may invite, any other member stands in (§4.6).
    let stands_in = invites(me)
        && !roster
            .iter()
            .any(|member| member.principal != me && invites(member.principal));
    for member in others {
        let may = invites(member.principal) || stands_in && member.principal != me;
        let lacks = ctx
            .tx
            .get::<BTreeSet<Seq>>(LACKS, &lacks_key(record.space, member.device))?;
        if may && !lacks.is_some_and(|lacks| lacks.contains(&seq)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What is due about the gaps of `record`'s space, where `alone` says that no other device holds its
/// state: stop to come back, or ask for copies. Returns the question that was queued.
pub(crate) fn due(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    alone: bool,
) -> Result<Option<crate::OutboxId>> {
    let space = record.space;
    let mut gaps = gaps(ctx.tx, space)?;
    if gaps.is_empty() {
        return Ok(None);
    }
    if alone {
        // Losing the last witness proves nothing. There is nobody to ask.
        return Ok(None);
    }
    let mut wanted = BTreeSet::new();
    let mut first = Timestamp::from_millis(u64::MAX);
    for (seq, gap) in &mut gaps {
        if !gap.takes_away { continue; }
        // The clock was set back. It would hold the end off by as much.
        if gap.since > ctx.now {
            gap.since = ctx.now;
            ctx.tx.put(MISSED, &seq_key(space, *seq), gap)?;
        }
        let since = gap.since.max(record.opened_at);
        let waited = ctx.now >= since.saturating_add(UNTIL);
        let gone = match receive::message(ctx.tx, space, *seq)? {
            Some(held) => lapsed(ctx, record, &held)?,
            None => false,
        };
        if gap.hole && (gap.overtaken || gone || waited) && can_return(ctx, record, *seq)? {
            space::contradict_with(ctx, space, BEHIND)?;
            return Ok(None);
        }
        // Nobody hands over what was sent before a device came.
        if gap.epoch == 0 || gap.overtaken || gone || waited && !gap.hole {
            continue;
        }
        wanted.insert(*seq);
        // Whatever opens for nobody is missed by everybody, and not all have to ask at once.
        let turn = if gap.received && !gap.hole {
            let turn = u64::from(ctx.inner.device.as_bytes()[15]);
            PATIENCE.saturating_add(DurationMs::from_secs(5 * turn))
        } else {
            DurationMs::ZERO
        };
        first = first.min(since.saturating_add(turn));
    }
    let mut search: Search = ctx.tx.get(SEARCH, space.as_bytes())?.unwrap_or_default();
    let asked_at = search.asked_at.filter(|at| *at <= ctx.now);
    if wanted.is_empty()
        || ctx.now < first
        || asked_at.is_some_and(|at| ctx.now < at.saturating_add(patience(search.asked)))
    {
        return Ok(None);
    }
    let circle = ASKED_FIRST.saturating_mul(4u32.saturating_pow(search.asked));
    search.asked = search.asked.saturating_add(1);
    search.asked_at = Some(ctx.now);
    ctx.tx.put(SEARCH, space.as_bytes(), &search)?;
    ask(ctx, record, wanted, circle).map(Some)
}

fn ask(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    lacks: BTreeSet<Seq>,
    circle: u32,
) -> Result<crate::OutboxId> {
    let lacks = lacks.into_iter().take(NAMED).collect();
    let body = rtk_codec::to_vec(&Question { lacks, circle })?;
    outbox::queue(ctx, control(record, QUESTION, body))
}
fn control(record: &SpaceRecord, name: &str, body: Vec<u8>) -> Compose {
    let payload = Payload::Control(ControlPayload::Domain {
        name: name.into(),
        body,
    });
    Compose::new(record.space, record.main_thread, payload)
}

/// `device` of `sender` said what it lacks: hand it what this device holds of that, if it is among
/// those that answer. Whoever sent the control always is.
pub(crate) fn asked(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    (sender, device): (PrincipalId, DeviceId),
    bytes: &[u8],
) -> Result<()> {
    let limits = rtk_codec::Limits {
        max_size: 4096,
        max_depth: 4,
        max_seq_len: NAMED,
    };
    let question: Question = rtk_codec::from_slice_with_limits(bytes, limits)?;
    ctx.tx
        .put(LACKS, &lacks_key(space, device), &question.lacks)?;
    let record = space::load(ctx.tx, space)?;
    if question.circle == 0 || !record.is_operational() {
        return Ok(());
    }
    let answers = answers(ctx, &record, sender, question.circle)?;
    let came = crate::acknowledgment::member_since(ctx.tx, space, device)?;
    let mut handed = 0;
    for seq in question.lacks {
        // What was sent before a device came is not for it (§7.3).
        if handed == COPIES || came.is_some_and(|came| seq <= came) {
            continue;
        }
        let Some(held) = receive::message(ctx.tx, space, seq)? else {
            continue;
        };
        let header = &held.header.statement;
        let for_it = match &header.audience {
            Audience::ThreadSubscribers => true,
            Audience::Principals(named) => named.contains(&sender),
        };
        if !(answers || header.sender_device == ctx.inner.device)
            || header.kind != Kind::Control
            || header.op_class != OpClass::Control
            || header.burn_class != Default::default()
            || !for_it
            || lapsed(ctx, &record, &held)?
        {
            continue;
        }
        let Some(body) = receive::message_body(ctx.tx, space, seq)? else {
            continue;
        };
        let key = [seq_key(space, seq).as_slice(), device.as_bytes()].concat();
        let before: Option<Timestamp> = ctx.tx.get(GIVEN, &key)?;
        if before.is_some_and(|at| at <= ctx.now && ctx.now < at.saturating_add(PATIENCE)) {
            continue;
        }
        // A repair must not become a way of asking for arbitrary messages or for
        // other repairs. Preserve the length prefix and the exact committed bytes.
        let opened = crate::store::stored_body(&body)?;
        if !state_control::takes_away(&opened.payload) {
            continue;
        }
        let Some(bytes) = receive::as_sent(header, &body) else { continue };
        let copy = Repair { seq, body: bytes.to_vec() };
        let mut compose = control(&record, COPY, rtk_codec::to_vec(&copy)?);
        compose.audience = Audience::Principals([sender].into());
        // The copy outlives the original only where the floor makes it.
        if let Some(left) = left(ctx, &record, &held)? {
            let envelope = crate::space_management::thread_envelope(
                ctx.tx,
                &record,
                record.main_thread,
            )?;
            let floor = envelope.retention.floor();
            compose.retention = RetentionClass::new(floor, Some(left.max(floor)));
        }
        match receive::verdict(outbox::queue(ctx, compose))? {
            Ok(id) => crate::derivation::track_draft(ctx, id, held.reference())?,
            Err(outcome) => {
                tracing::warn!(target: "rtk_sdk", %space, seq = seq.0, %outcome, "could not send a missing control");
                continue;
            }
        }
        ctx.tx.put(GIVEN, &key, &ctx.now)?;
        handed += 1;
    }
    Ok(())
}

/// Whether this principal is among the first `circle` that answer `asker`, by a digest every member
/// ranks alike.
fn answers(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    asker: PrincipalId,
    circle: u32,
) -> Result<bool> {
    let rank = |principal: PrincipalId| {
        rtk_proto::tagged_digest(
            "ratatoskr.sdk.missed-answering",
            &(record.space, asker, principal),
        )
    };
    let me = ctx.principal()?;
    let own = rank(me)?;
    let members: BTreeSet<PrincipalId> = space::roster(ctx, record.space)?
        .iter()
        .map(|member| member.principal)
        .collect();
    let mut before = 0;
    for other in members {
        if other != asker && other != me && rank(other)? < own {
            before += 1;
        }
    }
    Ok(before < circle)
}

/// A copy of a control this device went on without. It counts by itself: the header is the one the
/// sequencer annotated at that position, its sender signed it, and the body is the one it commits to.
pub(crate) fn given(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    device: DeviceId,
    bytes: &[u8],
) -> Result<()> {
    let Repair { seq, body } = rtk_codec::from_slice(bytes)?;
    let key = seq_key(space, seq);
    let record = space::load(ctx.tx, space)?;
    let Some(mut gap) = ctx.tx.get::<Gap>(MISSED, &key)? else {
        return Ok(());
    };
    if !gap.takes_away || gap.overtaken || gap.epoch == 0 || !record.is_operational() {
        return Ok(());
    }
    let Some(held) = receive::message(ctx.tx, space, seq)? else { return Ok(()) };
    if lapsed(ctx, &record, &held)? {
        return Err(Outcome::TargetBurned.into());
    }
    let copy = receive::open_copy(ctx, &held.annotation, &held.header, body)?;
    if !state_control::takes_away(copy.payload()) {
        return Err(Outcome::HeaderMismatch.into());
    }
    // Whoever hands it over does not lack it, whatever it said before.
    let lacks = lacks_key(space, device);
    if let Some(mut said) = ctx.tx.get::<BTreeSet<Seq>>(LACKS, &lacks)?
        && said.remove(&seq)
    {
        ctx.tx.put(LACKS, &lacks, &said)?;
    }

    if state_control::of(copy.payload()).is_some() {
        let before: Option<(Seq, crate::newcomer::Cut)> = ctx.tx.get(BEFORE, space.as_bytes())?;
        let Some((from, cut)) = before.filter(|(from, _)| *from <= seq) else {
            gap.overtaken = true;
            return ctx.tx.put(MISSED, &key, &gap);
        };
        crate::newcomer::restore(ctx, space, &cut)?;
        judge_again(ctx, space, from.0..seq.0)?;
        if !receive::take_copy(ctx, copy)? {
            // This device cannot judge it now either. What was there stays.
            return Err(Outcome::PolicyInputStale.into());
        }
        let last = space::load(ctx.tx, space)?.cursor;
        judge_again(ctx, space, seq.0.saturating_add(1)..last.0.saturating_add(1))?;
    } else if !receive::take_copy(ctx, copy)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    close(ctx.tx, space, seq)?;
    // Others may be waiting to hear that it can let them in again.
    let still = gaps(ctx.tx, space)?.into_keys().collect();
    let record = space::load(ctx.tx, space)?;
    let said = ask(ctx, &record, still, 0);
    if let Err(outcome) = receive::verdict(said)? {
        tracing::info!(target: "rtk_sdk", %space, %outcome, "what this device lacks no more was not said");
    }
    Ok(())
}

/// Judge the controls of the space's state at `positions` once more, in their order and at their
/// times, on the state as it is now. No commit lies among them.
fn judge_again(ctx: &mut Ctx<'_>, space: SpaceId, positions: std::ops::Range<u64>) -> Result<()> {
    for position in positions {
        let key = seq_key(space, Seq(position));
        let Some(mut held) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)? else {
            continue;
        };
        if held.header.statement.kind != Kind::Control
            || ctx.tx.exists(MISSED, &key)?
            || matches!(held.status, MessageStatus::Commit | MessageStatus::Burned)
        {
            continue;
        }
        let Some(plaintext) = receive::message_body(ctx.tx, space, Seq(position))? else {
            if held.has_content() { return Err(Outcome::PolicyInputStale.into()); }
            continue;
        };
        let body = crate::store::stored_body(&plaintext)?;
        if state_control::of(&body.payload)
            .is_none_or(|(name, _)| state_control::stands_alone(name))
        {
            continue;
        }
        let judged = receive::judge_again(ctx, &held.annotation, &held.header, &body)?;
        if ctx.unjudged.take() { return Err(Outcome::PolicyInputStale.into()); }
        if held.status == MessageStatus::Own {
            continue;
        }
        (held.status, held.refused_at) = match judged {
            Ok(()) => (MessageStatus::Validated, None),
            Err(outcome) => (MessageStatus::Denied(outcome), Some(4)),
        };
        ctx.tx
            .put_with_secret(kind::MESSAGE, &key, &held, Some(plaintext.as_slice()))?;
    }
    Ok(())
}
