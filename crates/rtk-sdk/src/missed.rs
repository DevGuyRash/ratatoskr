//! What a device does about a control it went on without (PRD §4.6, §7.7, §8.1, §12.1, §12.2).
//!
//! Its content burned or passed the retention ceiling while the device was away, the host withheld or
//! damaged it, or a root this device does not know signed what is in it. The name of a control is
//! sealed, so each may have changed the space's state. The rule, and why it is this one, is in
//! `docs/notes/newcomer-state.md`:
//!
//! * **Nothing is made up for later.** The device never applies such a control afterwards. Either
//!   its state turns out to be the members' all the same, or it takes theirs whole, by a
//!   readmission with a fresh leaf ([`crate::rejoin`]).
//! * **Only somebody who had the content settles it,** and once a member says that it read it, only
//!   somebody who read it too. Two that both lack it can hold the same outdated state, and their
//!   agreement shows nothing.
//! * **Nobody's word deletes it.** What was settled stays listed, so that a later difference is
//!   taken for what this device may lack and not for somebody's lie.
//! * **It ends.** After [`UNTIL`] without anybody who had the content, the space stops here, and
//!   the way back is open.

use std::collections::{BTreeMap, BTreeSet};

use rtk_mls::Group;
use rtk_types::{DurationMs, PrincipalId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::Result;
use crate::endpoint::{Ctx, with_mls_read};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::{Tx, seq_key};

/// Why a space stopped on a device that is behind its members, or cannot tell. It holds nothing
/// against anybody, and it alone lets the device return ([`crate::contradiction::only_behind`]).
pub(crate) const BEHIND: &str = "missing-control";

/// The controls this device went on without, by space and position.
const MISSED: &str = "missed-control";
/// What this device did to find out about them, by space.
const SEARCH: &str = "missed-control-search";

/// How many an anchor names one by one: the newest. A digest stands for those before them.
pub(crate) const NAMED: usize = 256;
/// How many a newcomer is told of.
const HANDED: usize = 4096;
/// How long the members have to answer before a device asks again, and before it takes one member's
/// word that something changed the state which reached it and did not open.
const PATIENCE: DurationMs = DurationMs::from_mins(5);
/// How long a device goes on without an answer from anybody who had the content.
const UNTIL: DurationMs = DurationMs::from_days(7);

/// How many principals a device asks first. Each further question asks four times as many.
pub(crate) const ASKED_FIRST: u32 = 3;

/// A device whose questions stay unanswered asks less and less often: those who know may be gone.
fn patience(asked: u32) -> DurationMs {
    DurationMs::from_millis(PATIENCE.as_millis() << asked.saturating_sub(1).min(8))
}

/// A control this device went on without.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Gap {
    /// The epoch it was sequenced in: only the state at a later start shows its effect.
    epoch: u64,
    /// Whether its content reached this device, which could not open or judge it. Whoever may send
    /// can seal a control that opens for nobody, and nobody can make one that arrives without its
    /// content everywhere.
    received: bool,
    /// When this device noticed, by its own clock.
    since: Timestamp,
    /// Whether another principal whom the content reached was seen to hold the same state since.
    settled: bool,
    /// Whether a member that read it stated another state.
    contested: bool,
}
type Gaps = BTreeMap<Seq, Gap>;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Search {
    /// How often this device asked since the latest gap, and when and about which epoch it last did.
    asked: u32,
    asked_at: Option<Timestamp>,
    asked_of: Option<u64>,
    /// Who stated another state since, where only gaps whose content came explain it.
    differs: BTreeSet<PrincipalId>,
}

/// What an anchor's sender went on without, before the cut it names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Stated {
    /// Never got the content.
    absent: BTreeSet<Seq>,
    /// Got it and could not open or judge it.
    received: BTreeSet<Seq>,
    /// Those before the oldest one named.
    older: Option<Older>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Older {
    /// The digest of their positions.
    digest: [u8; 32],
    /// Whether the content of every one of them reached the sender.
    received: bool,
}
impl Older {
    fn digest<'a>(positions: impl Iterator<Item = &'a Seq>) -> Result<[u8; 32]> {
        let positions: Vec<Seq> = positions.copied().collect();
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.missed-controls",
            &positions,
        )?)
    }
}
impl Stated {
    pub(crate) fn is_empty(&self) -> bool {
        *self == Self::default()
    }
    fn of(gaps: &Gaps, epoch: u64) -> Result<Self> {
        let before: Vec<_> = gaps.iter().filter(|(_, gap)| gap.epoch < epoch).collect();
        let (older, named) = before.split_at(before.len().saturating_sub(NAMED));
        let named = |received: bool| -> BTreeSet<Seq> {
            let kind = named.iter().filter(|(_, gap)| gap.received == received);
            kind.map(|(seq, _)| **seq).collect()
        };
        Ok(Self {
            absent: named(false),
            received: named(true),
            older: if older.is_empty() {
                None
            } else {
                Some(Older {
                    digest: Older::digest(older.iter().map(|(seq, _)| *seq))?,
                    received: older.iter().all(|(_, gap)| gap.received),
                })
            },
        })
    }
}

/// What the sender of an anchor says of the gaps of this device before the cut.
#[derive(Debug, Default, PartialEq, Eq)]
struct Compared {
    /// Those it read.
    read: BTreeSet<Seq>,
    /// Those whose content reached it, and that it could not open or judge either.
    received: BTreeSet<Seq>,
    /// Whether it went on without any that this device read.
    lacks: bool,
    /// Whether the older ones it does not name are other ones than those of this device, or it
    /// cannot be told.
    unclear: bool,
}
fn compare(gaps: &Gaps, epoch: u64, stated: &Stated) -> Result<Compared> {
    let mine: BTreeSet<Seq> = gaps
        .iter()
        .filter(|(_, gap)| gap.epoch < epoch)
        .map(|(seq, _)| *seq)
        .collect();
    let named = || stated.absent.iter().chain(&stated.received);
    let mut compared = Compared {
        lacks: named().any(|seq| !mine.contains(seq)),
        ..Default::default()
    };
    let mut rest = mine;
    if let Some(older) = &stated.older {
        let newer = match named().min() {
            Some(first) => rest.split_off(first),
            // Whoever leaves some out names others.
            None => BTreeSet::new(),
        };
        let before = std::mem::replace(&mut rest, newer);
        if Older::digest(before.iter())? != older.digest {
            compared.unclear = true;
        } else if older.received {
            compared.received = before;
        }
    }
    for seq in rest {
        if stated.received.contains(&seq) {
            compared.received.insert(seq);
        } else if !stated.absent.contains(&seq) {
            compared.read.insert(seq);
        }
    }
    Ok(compared)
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
fn put(tx: &Tx<'_>, space: SpaceId, seq: Seq, gap: &Gap) -> Result<()> {
    tx.put(MISSED, &seq_key(space, seq), gap)
}
fn search(tx: &Tx<'_>, space: SpaceId) -> Result<Search> {
    Ok(tx.get(SEARCH, space.as_bytes())?.unwrap_or_default())
}

/// The first control of `space` this device went on without and that nobody settled: while there is
/// one it may be behind the members, its state is `unchecked` (§7.7) and its agents start nothing.
pub(crate) fn unsettled(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Seq>> {
    let gaps = gaps(tx, space)?;
    let mut open = gaps.iter().filter(|(_, gap)| !gap.settled);
    Ok(open.next().map(|(seq, _)| *seq))
}

/// Refuse a commit of this device that rests on a right while it may have lost that right without
/// hearing of it: the members would reject the commit, and the space would stop (§4.3).
///
/// Only what never reached it holds one up. What reached it and did not open took nobody's right
/// where the host is honest, because it opened for no other member either, and any member could hold
/// up its own removal with it.
pub(crate) fn require_none_absent(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    let gaps = gaps(tx, space)?;
    if gaps.values().any(|gap| !gap.received && !gap.settled) {
        return Err(crate::SdkError::MayBeBehind);
    }
    Ok(())
}

/// This device goes on without the control at `seq`. `received` says whether its content came.
pub(crate) fn note(ctx: &mut Ctx<'_>, space: SpaceId, seq: Seq, received: bool) -> Result<()> {
    if space::load(ctx.tx, space)?.state != SpaceState::Active {
        return Ok(());
    }
    let gap = Gap {
        epoch: with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?,
        received,
        since: ctx.now,
        settled: false,
        contested: false,
    };
    put(ctx.tx, space, seq, &gap)?;
    // Something new to ask about.
    let mut search = search(ctx.tx, space)?;
    search.asked = 0;
    ctx.tx.put(SEARCH, space.as_bytes(), &search)
}

/// What this device's anchor of the start of `epoch` states.
pub(crate) fn stated(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<Stated> {
    Stated::of(&gaps(tx, space)?, epoch)
}

/// Another holder has the same state as this device at the start of `epoch`. What it read has changed
/// nothing, or the two states would differ. What came to both and opened for neither opened for no
/// other member either, unless the host damaged it for both: then somebody read it, and says so.
pub(crate) fn agrees(ctx: &Ctx<'_>, space: SpaceId, epoch: u64, stated: &Stated) -> Result<()> {
    let mut gaps = gaps(ctx.tx, space)?;
    if gaps.is_empty() {
        return Ok(());
    }
    let compared = compare(&gaps, epoch, stated)?;
    for seq in compared.read.iter().chain(&compared.received) {
        let read = compared.read.contains(seq);
        if let Some(gap) = gaps.get_mut(seq)
            && !gap.settled
            && (read || !gap.contested)
        {
            gap.settled = true;
            gap.contested = false;
            put(ctx.tx, space, *seq, gap)?;
        }
    }
    if gaps.values().all(|gap| gap.settled) {
        ctx.tx.delete(SEARCH, space.as_bytes())?;
    }
    Ok(())
}

/// What it means that another member holds another state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Difference {
    /// Neither went on without anything that the other read: the two statements conflict.
    Conflict,
    /// The other one is behind, or says so. This device lacks nothing it read.
    Theirs,
    /// This device is behind, or nobody can tell yet. Nobody is accused.
    Open,
}
/// `sender` holds another state than this device at the start of `epoch`.
///
/// If this device alone went on without something, it stops, at once where the content never reached
/// it. Where it came and did not open, the sender may have made it so and lie about it now, so the
/// others are asked first.
pub(crate) fn differs(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    epoch: u64,
    stated: &Stated,
) -> Result<Difference> {
    let mut gaps = gaps(ctx.tx, space)?;
    let compared = compare(&gaps, epoch, stated)?;
    if compared.unclear {
        return Ok(Difference::Open);
    }
    if compared.read.is_empty() {
        return Ok(if compared.lacks {
            Difference::Theirs
        } else {
            Difference::Conflict
        });
    }
    // One that went on without something itself cannot say that the difference comes from these.
    if compared.lacks {
        return Ok(Difference::Open);
    }
    for seq in &compared.read {
        if let Some(gap) = gaps.get_mut(seq) {
            gap.settled = false;
            gap.contested = true;
            put(ctx.tx, space, *seq, gap)?;
        }
    }
    let mut search = search(ctx.tx, space)?;
    if search.differs.is_empty() {
        // The others are asked at once, and have their time from then on.
        search = Search {
            asked_of: search.asked_of,
            ..Default::default()
        };
    }
    search.differs.insert(sender);
    ctx.tx.put(SEARCH, space.as_bytes(), &search)?;
    if compared.read.iter().any(|seq| !gaps[seq].received) {
        stop(ctx, space, &search.differs)?;
    }
    Ok(Difference::Open)
}

/// The space stops here. A person who decides whom to go on with is told who stated another state.
fn stop(ctx: &mut Ctx<'_>, space: SpaceId, others: &BTreeSet<PrincipalId>) -> Result<()> {
    if space::load(ctx.tx, space)?.state != SpaceState::Active {
        return Ok(());
    }
    for other in others {
        crate::contradiction::concerns(ctx, space, *other)?;
    }
    space::contradict_with(ctx, space, BEHIND)
}

/// What is due about the open gaps of `record`'s space, where `latest` is the epoch this device last
/// saw start and `alone` says that no other device's word counts there: stop, prepare a comparison, or
/// ask the members. Returns how many principals to ask now.
pub(crate) fn due(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    latest: Option<u64>,
    alone: bool,
) -> Result<Option<u32>> {
    let space = record.space;
    let mut open = gaps(ctx.tx, space)?;
    open.retain(|_, gap| !gap.settled);
    let Some(epoch) = open.values().map(|gap| gap.epoch).max() else {
        return Ok(None);
    };
    if alone {
        // A sole holder defines the state: there is nothing it could be behind.
        for (seq, gap) in &mut open {
            gap.settled = true;
            put(ctx.tx, space, *seq, gap)?;
        }
        ctx.tx.delete(SEARCH, space.as_bytes())?;
        return Ok(None);
    }
    let mut since = ctx.now;
    for (seq, gap) in &mut open {
        // The clock was set back. It would hold the end off by as much.
        if gap.since > ctx.now {
            gap.since = ctx.now;
            put(ctx.tx, space, *seq, gap)?;
        }
        since = since.min(gap.since.max(record.opened_at));
    }
    let mut search = search(ctx.tx, space)?;
    let asked_at = search.asked_at.filter(|at| *at <= ctx.now);
    let unanswered = open.values().any(|gap| gap.contested)
        && asked_at.is_some_and(|at| ctx.now >= at.saturating_add(PATIENCE));
    if unanswered || ctx.now >= since.saturating_add(UNTIL) {
        stop(ctx, space, &search.differs)?;
        return Ok(None);
    }
    if asked_at.is_some_and(|at| ctx.now < at.saturating_add(patience(search.asked))) {
        return Ok(None);
    }
    // Members compare the states epochs began with, and each states one once.
    if latest.is_none_or(|latest| latest <= epoch || search.asked_of.is_some_and(|of| latest <= of))
    {
        // In a quiet space no epoch would begin for long. Whatever opens for nobody holds up every
        // member, and one of them is enough to begin one.
        let turn = if search.differs.is_empty() && open.values().all(|gap| gap.received) {
            let turn = u64::from(ctx.inner.device.as_bytes()[15]);
            PATIENCE.saturating_add(DurationMs::from_secs(5 * turn))
        } else {
            DurationMs::ZERO
        };
        if ctx.now >= since.saturating_add(turn) && !record.erasure_pending {
            let mut record = space::load(ctx.tx, space)?;
            record.erasure_pending = true;
            space::store(ctx.tx, &record)?;
        }
        return Ok(None);
    }
    // Those asked first may be away. After a difference everybody is asked, before this device stops.
    let circle = if search.differs.is_empty() {
        ASKED_FIRST.saturating_mul(4u32.saturating_pow(search.asked))
    } else {
        u32::MAX
    };
    search.asked = search.asked.saturating_add(1);
    search.asked_at = Some(ctx.now);
    search.asked_of = latest;
    ctx.tx.put(SEARCH, space.as_bytes(), &search)?;
    Ok(Some(circle))
}

/// What a committer hands its newcomer of its gaps: position, whether the content came, and
/// whether it is settled. The newcomer lacks with the state whatever is missing in it.
pub(crate) type Handed = Vec<(Seq, bool, bool)>;
pub(crate) fn handed(tx: &Tx<'_>, space: SpaceId) -> Result<Handed> {
    let gaps = gaps(tx, space)?;
    let newest = gaps.len().saturating_sub(HANDED);
    let told = gaps.iter().skip(newest);
    Ok(told
        .map(|(seq, gap)| (*seq, gap.received, gap.settled))
        .collect())
}
/// This device takes the state its committer handed it at `commit`, and what is `handed` as missing
/// in it. What it went on without in an earlier stay ends.
pub(crate) fn replace(
    ctx: &Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    handed: &[(Seq, bool, bool)],
) -> Result<()> {
    ctx.tx.delete_prefix(MISSED, space.as_bytes())?;
    ctx.tx.delete(SEARCH, space.as_bytes())?;
    for (seq, received, settled) in handed.iter().take(HANDED).filter(|(seq, ..)| *seq < commit) {
        let gap = Gap {
            epoch: 0,
            received: *received,
            since: ctx.now,
            settled: *settled,
            contested: false,
        };
        put(ctx.tx, space, *seq, &gap)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gap(received: bool) -> Gap {
        Gap {
            epoch: 3,
            received,
            since: Timestamp::from_millis(0),
            settled: false,
            contested: false,
        }
    }
    fn missing(positions: impl IntoIterator<Item = u64>, received: bool) -> Gaps {
        let positions = positions.into_iter();
        positions.map(|seq| (Seq(seq), gap(received))).collect()
    }

    /// More gaps than an anchor names are compared all the same: two members with the same list
    /// say so, and one more gap in either is noticed.
    #[test]
    fn a_full_list_is_still_compared() {
        let many = NAMED as u64 + 50;
        let mine = missing(1..=many, true);
        let same = Stated::of(&mine, 4).unwrap();
        assert_eq!(same.received.len(), NAMED);
        let compared = compare(&mine, 4, &same).unwrap();
        assert_eq!(compared.received.len() as u64, many);
        assert!(compared.read.is_empty() && !compared.lacks && !compared.unclear);

        let mut other = mine.clone();
        other.remove(&Seq(7));
        let compared = compare(&other, 4, &same).unwrap();
        assert!(compared.unclear);
        let complete = compare(&mine, 4, &Stated::default()).unwrap();
        assert_eq!(complete.read.len() as u64, many);
    }

    /// Who never got a control either settles nothing about it, and what lies after the cut is not
    /// compared.
    #[test]
    fn only_what_reached_the_sender_counts() {
        let mine = missing([5, 9], false);
        let absent = Stated::of(&missing([5], false), 4).unwrap();
        let compared = compare(&mine, 4, &absent).unwrap();
        assert_eq!(compared.read, BTreeSet::from([Seq(9)]));
        assert!(compared.received.is_empty());

        let damaged = Stated::of(&missing([5, 6], true), 4).unwrap();
        let compared = compare(&mine, 4, &damaged).unwrap();
        assert_eq!(compared.received, BTreeSet::from([Seq(5)]));
        assert!(compared.lacks);

        assert_eq!(compare(&mine, 3, &absent).unwrap().read, BTreeSet::new());
        // One that says it leaves some out and names none says nothing.
        let forged = Stated {
            older: Some(Older {
                digest: [0; 32],
                received: true,
            }),
            ..Stated::default()
        };
        let compared = compare(&mine, 4, &forged).unwrap();
        assert!(compared.unclear && compared.read.is_empty() && compared.received.is_empty());
    }
}
