//! What a device does about a control it went on without (PRD §3.1, §3.6, §4.6, §7.7, §8.3).
//!
//! Its content burned or passed the retention ceiling while the device was away, the host withheld or
//! damaged it, or a root this device does not know signed what is in it. The rule, and why it is this
//! one, is in `docs/notes/newcomer-state.md`:
//!
//! * **A hole** is such a control that may have taken something away: its signed header says so
//!   (`op_class: control`), and its sender could, or may have got the right by an earlier hole. Once
//!   that one is closed, this is asked again. While there is a hole, this device's own agents start
//!   nothing and it vouches for its state to nobody. What it lacks beside that holds nothing up.
//!   People go on in either case. The header does not say whether a control belongs to the space's
//!   state, so the device asks for a copy of everything it lacks.
//! * **What says in its header when it goes is no gap.** A control that all have to read is void for
//!   everybody then ([`state_control::names_its_end`]), so nobody can make one that only some can read.
//! * **A control it read and cannot judge counts as one it lacks.** That is a grant where it may lack
//!   a certificate that decides whose the key is ([`lacks_key_of`]): one from before that member could
//!   restrict anybody is no hole. Everything else that rights follow from is one. A wider consent to
//!   derivatives that the controllers known here did not sign is no gap: the state holds the decision
//!   with what counts until it is verified, the same for everybody. So as long as there
//!   is no hole, this device knows everybody's rights as the members do. A missing change can
//!   also alter which rights fit the size limit. What somebody without a right sends is void whatever is missing, and
//!   holds up nobody.
//! * **Only the content ends it.** The signed header commits to it, so a copy proves itself, whoever
//!   hands it over. Nobody's word does, nor silence, nor time, nor that all say they lack it too.
//! * **A copy takes effect in its place.** The state from before the first gap is kept, and what was
//!   sequenced since is judged again after it. Only a verified key refresh can be crossed.
//! * **Otherwise the device comes back.** It takes the members' whole state by a readmission with a
//!   fresh leaf ([`crate::rejoin`]). It asks for one after such a commit, once nobody may hold a copy
//!   any more, and after [`UNTIL`], and it stops only when the commit that lets it in is sequenced.
//!   For a gap that is no hole it does so once it is shown that its state differs by it.
//! * **What was asked before that is asked again.** The state it was handed does not say which request
//!   somebody restricted or withdrew. So its agents start and continue nothing that was asked before the
//!   last thing it may have missed, and say so to whoever asked ([`asked_before`]).

use std::collections::{BTreeMap, BTreeSet};

use rtk_mls::Group;
use rtk_proto::{Audience, ControlPayload, Payload, Signed, SignedHeader};
use rtk_types::{
    DeviceId, DurationMs, Kind, MessageRef, OpClass, Outcome, PrincipalId, RetentionClass, Seq,
    SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Ctx, with_mls_read};
use crate::outbox;
use crate::receive::{self, MessageRecord, MessageStatus};
use crate::space::{self, PolicyStatement, SpacePolicy, SpaceRecord, SpaceState};
use crate::state_control;
use crate::store::{Tx, kind, seq_key};
use crate::{Compose, Result, SdkError};

/// Why a space stopped on a device that is behind its members, or cannot tell. It holds nothing
/// against anybody, and it alone lets the device return ([`crate::contradiction::only_behind`]).
pub(crate) const BEHIND: &str = "missing-control";

/// The sealed control in which a device names what it went on without and asks for copies.
pub(crate) const QUESTION_CONTROL: &str = "rtk-sdk.missed-controls/1";
/// The sealed control that hands one device a copy of a control it went on without.
pub(crate) const COPY_CONTROL: &str = "rtk-sdk.missed-copy/1";

/// The controls this device went on without, by space and position.
const MISSED: &str = "missed-control";
/// The first hole among them, by space.
const HOLE: &str = "missed-control-hole";
/// The state as it was before the first of them that no commit followed yet, by space.
const BEFORE: &str = "missed-control-before";
/// The policy and its statement as they were before the first hole, by space, with where that hole is.
const SHARED: &str = "missed-control-shared";
/// When this device asked for copies, by space.
const SEARCH: &str = "missed-control-search";
/// How often this device was let in again here, and when it last was, by space.
const RETURNS: &str = "missed-control-returns";
/// Present from the commit that lets this device in again until its Welcome: where that commit is, and
/// whether this device may have missed a stop by then, by space.
const BACK: &str = "missed-control-back";
/// When this device last handed a copy to another, by space, position and device.
const GIVEN: &str = "missed-control-given";
/// Whether the state this device was handed lacks more than it could be told, by space.
const MORE: &str = "missed-control-more";
/// Before which position a request has to be asked again, by space. It only grows, and outlasts what
/// was missing: a return ends the gaps and tells this device nothing of what they said.
const ANEW: &str = "missed-control-anew";
/// Present while the execution evidence of a space has to be read before this device can say of an old
/// request that nothing of it was begun outside, by space.
const EVIDENCE_OWED: &str = "missed-control-evidence";
/// How another device asked this one for copies, by space and device.
const ASKERS: &str = "missed-control-askers";

/// How many positions one question, anchor or handoff names: the oldest, and in a question holes first
/// and then in turn.
pub(crate) const NAMED: usize = 256;
/// How many copies a device hands to one other within [`PERIOD`]. Whoever got them asks for the next.
const COPIES: u32 = 32;
/// The period in which a device answers one other only so often.
const PERIOD: DurationMs = DurationMs::from_hours(1);
/// How long the members have to answer before a device asks again.
const PATIENCE: DurationMs = DurationMs::from_mins(5);
/// How long a device waits for a copy before it comes back by a readmission. It is also the longest
/// that a device which was just let in again waits before it asks for that once more.
const UNTIL: DurationMs = DurationMs::from_days(7);
/// How many principals answer a device's first question, beside whoever sent what it lacks. Four times
/// as many answer each further one.
const ANSWERING: u32 = 3;

/// A device whose questions stay unanswered asks less and less often: those who know may be gone.
pub(crate) fn patience(asked: u32) -> DurationMs {
    DurationMs::from_millis(PATIENCE.as_millis() << asked.saturating_sub(1).min(8))
}

/// Copy policy is independent of the authority snapshot (§12.9). A missing control can
/// still have restricted the sender's own messages even after all the holders agreed.
const MISSING_RESTRICTION: &str = "missing-derivative-restriction";
/// This admission's committer can account for a departed author's control.
const COPY_SOURCE: &str = "copy-policy-committing-member";
fn copy_source(tx: &Tx<'_>, space: SpaceId) -> Result<Option<(PrincipalId, DeviceId)>> {
    tx.get(COPY_SOURCE, space.as_bytes())
}
const PAGE: &str = "derivative-restrictions-page";
/// By space for the main list, or space and author for unsettled positions.
const NEXT_PAGE: &str = "missing-derivative-page";
fn author_page(space: SpaceId, author: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), author.as_bytes()].concat()
}
const PAGE_BYTES: usize = 32 * 1024;
type Digest = [u8; 32];

fn next_page(tx: &Tx<'_>, space: SpaceId) -> Result<Option<(Vec<u8>, Digest)>> {
    Ok(tx.scan_after(NEXT_PAGE, space.as_bytes(), None, 1)?.pop())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MissingRestriction {
    pub(crate) author: PrincipalId,
    pub(crate) device: DeviceId,
    pub(crate) request: rtk_types::RequestId,
    pub(crate) nonce: [u8; 16],
}

impl MissingRestriction {
    fn at(message: &MessageRecord) -> Self {
        let header = &message.header.statement;
        Self {
            author: message.sender,
            device: header.sender_device,
            request: header.request_id,
            nonce: header.idempotency_key.0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Entry {
    Held(Box<crate::governance::Narrowing>),
    Missing(Seq, MissingRestriction),
    Replay(PrincipalId, Digest),
    Lift(Box<crate::governance::Lift>),
}

/// A signed handoff commits to the whole list, including any tail fetched after
/// admission. The list has no space-wide quota another author can use up.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Page {
    entries: Vec<Entry>,
    next: Option<Digest>,
}

fn page_key(space: SpaceId, digest: Digest) -> Vec<u8> {
    [space.as_bytes().as_slice(), &digest].concat()
}

impl Page {
    fn digest(&self, space: SpaceId) -> Result<Digest> {
        Ok(rtk_proto::tagged_digest(
            "ratatoskr.sdk.copy-state",
            &(space, self),
        )?)
    }

    fn cache(&self, tx: &Tx<'_>, space: SpaceId) -> Result<Digest> {
        let digest = self.digest(space)?;
        tx.put(PAGE, &page_key(space, digest), self)?;
        Ok(digest)
    }

    pub(crate) fn reference(&self, tx: &Tx<'_>, space: SpaceId) -> Result<Self> {
        Ok(Self {
            entries: Vec::new(),
            next: Some(self.cache(tx, space)?),
        })
    }

    fn push(&mut self, tx: &Tx<'_>, space: SpaceId, used: &mut usize, entry: Entry) -> Result<()> {
        let size = rtk_codec::to_vec(&entry)?.len();
        if *used + size > PAGE_BYTES {
            *self = self.reference(tx, space)?;
            *used = 0;
        }
        *used += size;
        self.entries.push(entry);
        Ok(())
    }

    fn restriction(
        &mut self,
        tx: &Tx<'_>,
        space: SpaceId,
        used: &mut usize,
        held: crate::governance::Narrowing,
    ) -> Result<()> {
        let position = held.seq;
        self.push(tx, space, used, Entry::Held(Box::new(held)))?;
        self.releases(tx, space, used, position)
    }

    fn releases(
        &mut self,
        tx: &Tx<'_>,
        space: SpaceId,
        used: &mut usize,
        position: Seq,
    ) -> Result<()> {
        for lift in crate::governance::lifts(tx, space, position)? {
            self.push(tx, space, used, Entry::Lift(Box::new(lift)))?;
        }
        Ok(())
    }

    /// Every holder at the Add can answer, including after the committer leaves.
    pub(crate) fn snapshot(tx: &Tx<'_>, space: SpaceId) -> Result<Self> {
        let mut page = Self::default();
        let mut used = 0;
        let mut tails = BTreeMap::new();
        for (key, digest) in tx.scan::<Digest>(NEXT_PAGE, space.as_bytes())? {
            if key.as_slice() == space.as_bytes() {
                page.next = Some(digest);
            } else {
                let author =
                    PrincipalId::from_bytes(crate::store::exact(&key[16..], "copy page author")?);
                tails.insert(author, digest);
            }
        }
        for held in crate::governance::narrowings(tx, space, space.as_bytes())? {
            page.restriction(tx, space, &mut used, held)?;
        }
        let mut seen = BTreeSet::new();
        for (seq, missing) in missing_restrictions(tx, space)? {
            let (author, device) = (missing.author, missing.device);
            page.push(tx, space, &mut used, Entry::Missing(seq, missing))?;
            page.releases(tx, space, &mut used, seq)?;
            if seen.insert((author, device)) {
                // Recovery of this signer's first gap can change which later
                // statements fit. Only this author's copies need those pages.
                let mut tail = Self {
                    entries: Vec::new(),
                    next: tails.get(&author).copied(),
                };
                let mut size = 0;
                crate::governance::pending_replay(tx, space, author, device, seq, |held| {
                    tail.restriction(tx, space, &mut size, held)
                })?;
                if !tail.entries.is_empty() {
                    tails.insert(author, tail.cache(tx, space)?);
                }
            }
        }
        for (author, digest) in tails {
            page.push(tx, space, &mut used, Entry::Replay(author, digest))?;
        }
        Ok(page)
    }

    pub(crate) fn take(
        &self,
        tx: &Tx<'_>,
        space: SpaceId,
        through: Seq,
        list: &[u8],
    ) -> Result<()> {
        let main = list == space.as_bytes();
        for entry in &self.entries {
            match entry {
                Entry::Held(held)
                    if held.seq < through
                        && (main || list == author_page(space, held.author()).as_slice()) =>
                {
                    let key = seq_key(space, held.seq);
                    let header = match receive::message(tx, space, held.seq)? {
                        Some(message) => Some(MissingRestriction::at(&message)),
                        None => tx.get(MISSING_RESTRICTION, &key)?,
                    };
                    if let Some(header) = &header
                        && !matches!(receive::verdict(held.answers(space, header))?, Ok(true))
                    {
                        continue;
                    }
                    // A bad entry cannot invalidate the other entries or the
                    // Welcome. Storage faults still roll the transaction back.
                    if receive::verdict(held.keep(tx, space, header.is_some()))?.is_ok() {
                        tx.delete(MISSING_RESTRICTION, &key)?;
                    }
                }
                Entry::Lift(lift) if lift.at < through => {
                    if let Err(outcome) = receive::verdict(lift.keep(tx, space))? {
                        rtk_env::log::note!(
                            Warn,
                            rtk_env::log::Step::Reception,
                            "the end of an earlier restriction is not kept",
                            space,
                            outcome
                        );
                    }
                }
                Entry::Missing(seq, gap) if main && *seq < through => {
                    if !crate::governance::said_anew(tx, space, gap.author, gap.device, *seq)?
                        && !crate::governance::has_narrowing(tx, space, *seq, gap)?
                    {
                        tx.put(MISSING_RESTRICTION, &seq_key(space, *seq), gap)?;
                    }
                }
                Entry::Replay(author, digest) if main => {
                    tx.put(NEXT_PAGE, &author_page(space, *author), digest)?;
                }
                _ => {}
            }
        }
        match self.next {
            Some(next) => tx.put(NEXT_PAGE, list, &next),
            None => tx.delete(NEXT_PAGE, list),
        }
    }
}

fn inherited(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<Seq, MissingRestriction>> {
    let mut found = BTreeMap::new();
    for (key, gap) in tx.scan::<MissingRestriction>(MISSING_RESTRICTION, space.as_bytes())? {
        let seq = Seq(u64::from_be_bytes(crate::store::exact(
            &key[16..],
            "missing restriction",
        )?));
        if !crate::governance::said_anew(tx, space, gap.author, gap.device, seq)? {
            found.insert(seq, gap);
        }
    }
    Ok(found)
}

fn missing_restrictions(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeMap<Seq, MissingRestriction>> {
    let mut found = inherited(tx, space)?;
    for (seq, gap) in gaps(tx, space)? {
        if gap.takes_away
            && !gap.partial
            && let Some(author) = gap.sender
            && let Some(message) = receive::message(tx, space, seq)?
        {
            let position = MissingRestriction::at(&message);
            if !crate::governance::said_anew(tx, space, author, position.device, seq)?
                && crate::governance::published(tx, space, seq)?.is_none()
            {
                found.insert(seq, position);
            }
        }
    }
    Ok(found)
}

/// A control this device went on without.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Gap {
    /// The epoch it was sequenced in, 0 for one that is missing in the state this device was handed.
    epoch: u64,
    /// Whose header it is, if the header is that member's.
    sender: Option<PrincipalId>,
    /// A frame the sender did not supply, with a possible effect on shared state.
    /// Keep its author through handoffs even after the header is out of reach.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unread: Option<DeviceId>,
    /// Whether it may have taken something away.
    takes_away: bool,
    /// A signed audience omitted a member at this position. A copy restriction
    /// must reach the whole roster. Older records stay conservative.
    #[serde(default)]
    partial: bool,
    /// Whether its sender could restrict others there, by what this device knows of the state before it.
    restricts: bool,
    /// Whether it may have taken something from somebody else than its sender gave it to: it takes away,
    /// and its sender restricts others, or got the right to by an earlier hole ([`settle`]).
    hole: bool,
    /// Whether its sender alone may have kept it from everybody: its content came and did not open or
    /// could not be judged. Whoever may send can do that.
    by_sender: bool,
    /// When this device noticed, by its own clock.
    since: Timestamp,
    /// No copy can close it any more: the state at this position can no longer be reconstructed, or
    /// the content is gone.
    overtaken: bool,
    /// Whether a holder that lacks nothing stated the same state since: it made no difference to that.
    /// What its sender took back only from itself is not part of the state.
    agreed: bool,
    /// Whether it is shown, or a holder that lacks nothing said, that the state of the members differs
    /// from this device's by it.
    differs: bool,
}
impl Gap {
    /// Whether the members had [`UNTIL`] to hand over a copy.
    fn waited(&self, now: Timestamp) -> bool {
        now >= self.since.saturating_add(UNTIL)
    }
}
type Gaps = BTreeMap<Seq, Gap>;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Returns {
    times: u32,
    last: Timestamp,
    /// Whether it may have missed a stop by then, so that its agents wait for a second member's word.
    held: bool,
}
impl Returns {
    /// How long this device waits before it asks to be let in again: twice as long each time.
    fn rest(&self) -> DurationMs {
        let first = crate::rejoin::REJOIN_WAIT.as_millis();
        DurationMs::from_millis(first << self.times.saturating_sub(1).min(8)).min(UNTIL)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct Search {
    /// How often this device asked since the latest gap or copy, and when it last did.
    asked: u32,
    asked_at: Option<Timestamp>,
    /// The last position it asked for among the holes, and among the others. The next question goes on
    /// behind that: what nobody can answer must not keep the rest from ever being asked for.
    #[serde(default)]
    last: [Seq; 2],
}
/// There is something new to ask for, or a copy came: the next question need not wait.
fn ask_anew(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    let Some(search) = tx.get::<Search>(SEARCH, space.as_bytes())? else {
        return Ok(());
    };
    let search = Search {
        last: search.last,
        ..Search::default()
    };
    tx.put(SEARCH, space.as_bytes(), &search)
}

/// What a device asks: the positions it lacks.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Question {
    lacks: BTreeSet<Seq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    page: Option<Digest>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    restrictions: BTreeSet<Seq>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<DeviceId>,
}
/// What this device remembers of another that asks it for something. How many are to answer follows
/// from that, and not from anything the other says.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Asker {
    /// The first position it lacked when it last asked. Once it has that, it starts anew.
    first: Seq,
    /// How often it asked since, and when it last did so that it counted.
    pub(crate) times: u32,
    last: Timestamp,
    /// How many answers it got here since `since`.
    handed: u32,
    since: Timestamp,
}
impl Asker {
    /// It asks at `now`, and `first` is the first position it lacks.
    pub(crate) fn asks(before: Option<Self>, first: Seq, now: Timestamp) -> Self {
        // One from the future was noted before the clock was set back.
        let before = before.filter(|of| of.last <= now && of.since <= now);
        let mut of = before.unwrap_or(Self {
            first,
            times: 0,
            last: now,
            handed: 0,
            since: now,
        });
        if of.first != first {
            (of.first, of.times) = (first, 0);
        }
        // Asked again before the first ones could answer, it reaches nobody else. Its clock and the way
        // here may take a part of that time.
        let answered = DurationMs::from_millis(PATIENCE.as_millis() / 2);
        if of.times == 0 || now >= of.last.saturating_add(answered) {
            (of.times, of.last) = (of.times.saturating_add(1), now);
        }
        if now >= of.since.saturating_add(PERIOD) {
            (of.handed, of.since) = (0, now);
        }
        of
    }
    fn circle(&self) -> u32 {
        ANSWERING.saturating_mul(4u32.saturating_pow(self.times.saturating_sub(1)))
    }
    /// Whether it may get one more answer, where it gets `most` within [`PERIOD`].
    pub(crate) fn may_have(&self, most: u32) -> bool {
        self.handed < most
    }
    pub(crate) fn has_one_more(&mut self) {
        self.handed = self.handed.saturating_add(1);
    }
}
/// Copy state, sent in place of history for a gap inherited at admission.
#[derive(Serialize, Deserialize)]
enum PolicyReply {
    Page(Page),
    Restriction(Box<crate::governance::Narrowing>),
    NoRestriction(Seq),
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

/// The first hole of `space`: while there is one this device may be behind the members, its state is
/// `unchecked` (§7.7) and its agents start nothing.
pub(crate) fn hole(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Seq>> {
    tx.get(HOLE, space.as_bytes())
}
/// The last policy of `space` that this device shares with the others, with its statement, if it has a
/// hole: what it holds since may rest on a change that lost against the missing one. A gap that is no
/// hole changes nothing of that, because its sender could change nobody's rights. A device that was
/// handed the hole knows of no such state.
pub(crate) fn shared(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<Option<(SpacePolicy, Signed<PolicyStatement>)>> {
    let shared: Option<Shared> = tx.get(SHARED, space.as_bytes())?;
    Ok(shared.map(|(_, policy, statement)| (policy, statement)))
}
type Shared = (Seq, SpacePolicy, Signed<PolicyStatement>);
/// `record` is the state right before the hole at `seq`. Nothing is kept where an earlier hole has one.
fn share(tx: &Tx<'_>, record: &SpaceRecord, seq: Seq) -> Result<()> {
    let key = record.space.as_bytes();
    if tx.exists(SHARED, key)? {
        return Ok(());
    }
    let shared: Shared = (seq, record.policy.clone(), record.policy_statement.clone());
    tx.put(SHARED, key, &shared)
}
/// What the others hold is known here for longer now: forget the state from before a hole at `seq` or
/// later, because the first hole that is left has another one before it ([`judge_again`]).
fn shared_from(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let shared: Option<Shared> = tx.get(SHARED, space.as_bytes())?;
    match shared {
        Some((at, ..)) if at >= seq => tx.delete(SHARED, space.as_bytes()),
        _ => Ok(()),
    }
}
/// Whether this device went on without a control of `space` that may have changed its state: what
/// others do may rest on it, so nobody is accused. What somebody took back is no part of that state:
/// [`may_have_taken_back`] tells whether that may be missing.
pub(crate) fn any(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(gaps(tx, space)?.values().any(|gap| !gap.agreed))
}
/// A missing whole-audience change identified in the original handoff.
/// A return can ask explicitly for a state that covers this position.
pub(crate) fn inherited_gap(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Seq>> {
    Ok(gaps(tx, space)?.into_iter().find_map(|(seq, gap)| {
        (gap.epoch == 0 && !gap.agreed && gap.unread.is_some()).then_some(seq)
    }))
}

pub(crate) fn still_missing(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<bool> {
    Ok(tx
        .get::<Gap>(MISSED, &seq_key(space, seq))?
        .is_some_and(|gap| !gap.agreed))
}

/// Whether this device keeps the state from before a missing control, to go back to.
pub(crate) fn goes_back(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(BEFORE, space.as_bytes())
}
fn forget_before(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    crate::request_close::forget_since(tx, space)?;
    tx.delete(BEFORE, space.as_bytes())
}
/// Whether this device went on without the control at `seq`.
pub(crate) fn lacks(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<bool> {
    tx.exists(MISSED, &seq_key(space, seq))
}
/// Whether this device may lack a certificate from before `seq` that decides whether a grant counts that
/// `issuer` signed. `certified` is where this device accepted the certificate that binds the key of the
/// grant to that very device, if it has one.
///
/// The first certificate of a key counts, and the first one of a device. So whose the key is, is settled
/// here only if nothing was missing before `certified`. Then only an earlier certificate of the issuer's
/// own may be missing, and what others sent says nothing about it.
///
/// A full audience frame withheld by the host may have been the first certificate,
/// even if a handoff already carried a later key. A broken frame signed by a
/// send-only member cannot create that uncertainty for other issuers.
pub(crate) fn lacks_key_of(
    tx: &Tx<'_>,
    space: SpaceId,
    (issuer, certified): (DeviceId, Option<Seq>),
    seq: Seq,
) -> Result<bool> {
    let gaps = gaps(tx, space)?;
    let open = |gap: &Gap| !gap.agreed && (gap.epoch != 0 || gap.unread.is_some()) && !gap.partial;
    let unread = |gap: &Gap| open(gap) && !(gap.by_sender && gap.sender.is_some());
    let settled = certified.is_some_and(|at| !gaps.range(..at).any(|(_, gap)| unread(gap)));
    let mut earlier = gaps.range(..seq);
    if tx.exists(UNREAD_MORE, space.as_bytes())? {
        return Ok(true);
    }
    if !settled {
        return Ok(earlier.next().is_some() || tx.exists(MORE, space.as_bytes())?);
    }
    for (at, gap) in earlier.filter(|(_, gap)| open(gap)) {
        let sent = match gap.unread {
            Some(device) => Some(device),
            None if gap.sender.is_none() => return Ok(true),
            None => {
                receive::message(tx, space, *at)?.map(|held| held.header.statement.sender_device)
            }
        };
        if sent == Some(issuer) {
            return Ok(true);
        }
    }
    Ok(false)
}
/// State is capped on its encoded size. A missing whole-space edit can
/// consume or free room. A sender's own undecodable frame consumes none.
pub(crate) fn uncertain_size(tx: &Tx<'_>, space: SpaceId, before: Seq) -> Result<bool> {
    Ok(gaps(tx, space)?.range(..before).any(|(_, gap)| {
        !gap.agreed
            && !gap.partial
            && (gap.unread.is_some() || gap.epoch != 0 && (!gap.by_sender || gap.sender.is_none()))
    }) || tx.exists(UNREAD_MORE, space.as_bytes())?)
}
const UNREAD_MORE: &str = "unlisted-state-changes";

/// A holder that lacks nothing stated the state this device held at the start of `epoch`. What was
/// missing before that made no difference, unless it is a hole: that one ends by its content alone.
pub(crate) fn agreed(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<()> {
    for (seq, mut gap) in gaps(tx, space)? {
        if gap.epoch < epoch && !gap.hole && !gap.agreed {
            gap.agreed = true;
            tx.put(MISSED, &seq_key(space, seq), &gap)?;
        }
    }
    tx.delete(UNREAD_MORE, space.as_bytes())?;
    tx.delete(MORE, space.as_bytes())
}

/// A holder that lacks nothing stated another state for the start of `epoch` than this device held.
/// What was missing before that may explain it. That is one member's word: a copy that still takes
/// effect ends the gap all the same.
pub(crate) fn differed(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<()> {
    for (seq, mut gap) in gaps(tx, space)? {
        if gap.epoch < epoch && !gap.agreed && !gap.differs {
            gap.differs = true;
            tx.put(MISSED, &seq_key(space, seq), &gap)?;
        }
    }
    Ok(())
}

/// Whether this device asks to be let into `record`'s space again: something is left that no copy
/// closes, or none came in time, and it is a hole or shown to make a difference. It goes on meanwhile,
/// its people write and read, and its agents stay held if it is a hole. It stops only when the commit
/// that replaces its leaf is sequenced. So nobody can take a space from its people with a control
/// nobody can read. One return covers everything up to then, and whoever could make this device ask
/// over and over gets rarer and rarer answers.
pub(crate) fn asks_to_return(tx: &Tx<'_>, record: &SpaceRecord, now: Timestamp) -> Result<bool> {
    if record.state != SpaceState::Active {
        return Ok(false);
    }
    let before: Option<Returns> = tx.get(RETURNS, record.space.as_bytes())?;
    if before.is_some_and(|of| of.last <= now && now < of.last.saturating_add(of.rest())) {
        return Ok(false);
    }
    Ok(gaps(tx, record.space)?.values().any(|gap| match gap.hole {
        true => gap.overtaken || gap.waited(now),
        false => gap.differs && !gap.agreed,
    }))
}
/// The commit at `seq` lets this device in again. It has read everything of `space` before that, and
/// stops here.
pub(crate) fn let_in_again(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let held = crate::andon::in_doubt(ctx, space)?;
    ctx.tx.put(BACK, space.as_bytes(), &(seq, held))
}
/// Whether this device's stay in `space` began with such a return, and then whether it may have missed
/// a stop before that.
pub(crate) fn came_back(tx: &Tx<'_>, space: SpaceId) -> Result<Option<bool>> {
    let returns: Option<Returns> = tx.get(RETURNS, space.as_bytes())?;
    Ok(returns.map(|of| of.held))
}
/// This device passes over what stands at `seq` in `space`: it stopped there, or an older copy of its
/// state came back. A request may have been restricted or withdrawn in it.
pub(crate) fn passed_over(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let before: Option<Seq> = tx.get(ANEW, space.as_bytes())?;
    if before.is_none_or(|before| before <= seq) {
        // What stands there is asked anew as well.
        tx.put(ANEW, space.as_bytes(), &Seq(seq.0.saturating_add(1)))?;
    }
    Ok(())
}
/// The commit at `commit` lets the device in again that read `record`'s space up to its cursor. What it
/// skipped, and each control it went on without that may have taken something away, may have concerned
/// a request from before it, also where the members' states agreed: what somebody took back from their
/// own request is no part of them. One that was away and missed nothing has nothing to ask again.
pub(crate) fn comes_back(ctx: &mut Ctx<'_>, record: &SpaceRecord, commit: Seq) -> Result<()> {
    let tx = ctx.tx;
    let space = record.space;
    let skipped = record.cursor.0.saturating_add(1) < commit.0;
    let last = match skipped {
        true => Some(Seq(commit.0 - 1)),
        false => gaps(tx, space)?
            .into_iter()
            .rfind(|(_, gap)| gap.takes_away)
            .map(|(seq, _)| seq),
    };
    if let Some(last) = last {
        crate::link_join::missed_withdrawal(ctx, space)?;
        passed_over(tx, space, last)?;
    }
    if tx.exists(ANEW, space.as_bytes())? {
        // What was read of the evidence before says nothing of the time since.
        crate::evidence::resume_in(tx, space)?;
    }
    Ok(())
}
/// Whether anything that was asked in `space` has to be asked again.
pub(crate) fn asks_anew(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(ANEW, space.as_bytes())
}
/// Whether what was asked in `space` at `seq` has to be asked again.
pub(crate) fn asked_before(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<bool> {
    let anew: Option<Seq> = tx.get(ANEW, space.as_bytes())?;
    Ok(anew.is_some_and(|anew| seq < anew))
}
/// An old request of `space` waits until the execution evidence is read.
pub(crate) fn owe_evidence(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.put(EVIDENCE_OWED, space.as_bytes(), &())
}
/// Whether one does.
pub(crate) fn evidence_owed(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    tx.exists(EVIDENCE_OWED, space.as_bytes())
}
/// The execution evidence of `space` was read to its end.
pub(crate) fn evidence_read(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    tx.delete(EVIDENCE_OWED, space.as_bytes())
}
/// Whether `principal` may have taken back in `space` what it gave there itself at `given` (an
/// approval, the reach of its request) without this device having read it.
pub(crate) fn may_have_taken_back(
    tx: &Tx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    given: Seq,
) -> Result<bool> {
    Ok(gaps(tx, space)?.iter().any(|(seq, gap)| {
        *seq > given && gap.takes_away && gap.sender.is_none_or(|sender| sender == principal)
    }))
}
/// Whether `principal` may have taken something away before `message` without this device having read it.
pub(crate) fn lacks_a_withdrawal_before(
    tx: &Tx<'_>,
    message: rtk_types::MessageRef,
    principal: PrincipalId,
) -> Result<bool> {
    Ok(gaps(tx, message.space)?.iter().any(|(seq, gap)| {
        *seq < message.seq && gap.takes_away && gap.sender.is_none_or(|sender| sender == principal)
    }))
}
/// Whether anybody may have taken something back in `space` without this device having read it.
pub(crate) fn lacks_a_withdrawal(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    Ok(gaps(tx, space)?.values().any(|gap| gap.takes_away))
}
/// Whether `author` may have sent something in `space` that this device went on without, by what it can
/// tell of the senders. What a holder that lacks nothing has settled made no difference.
pub(crate) fn lacks_some_of(tx: &Tx<'_>, space: SpaceId, author: PrincipalId) -> Result<bool> {
    let of_author = |gap: &Gap| gap.sender.is_none_or(|sender| sender == author);
    let known = gaps(tx, space)?;
    Ok(known.values().any(|gap| !gap.agreed && of_author(gap))
        || tx.exists(MORE, space.as_bytes())?)
}
/// Whether `author` may have forbidden copies of its messages in `space` without this device having
/// read it, and has not said since what counts ([`crate::governance::said_anew`]). Whose a header is
/// that nobody signed, no member can tell, and no later word of anybody ends that. So it holds back
/// only a copy that `leaves` the space: a host could otherwise end quoting for everybody.
pub(crate) fn may_have_forbidden_copies(
    tx: &Tx<'_>,
    space: SpaceId,
    author: PrincipalId,
    leaves: bool,
) -> Result<bool> {
    if tx.exists(NEXT_PAGE, space.as_bytes())?
        || tx.exists(NEXT_PAGE, &author_page(space, author))?
        || inherited(tx, space)?
            .values()
            .any(|gap| gap.author == author)
    {
        return Ok(true);
    }
    for (seq, gap) in gaps(tx, space)? {
        let counts = match gap.sender {
            _ if !gap.takes_away || gap.partial => false,
            None => leaves,
            Some(sender) if sender == author => match receive::message(tx, space, seq)? {
                Some(held) => {
                    let device = held.header.statement.sender_device;
                    crate::governance::published(tx, space, seq)?.is_none()
                        && !crate::governance::said_anew(tx, space, author, device, seq)?
                }
                None => true,
            },
            Some(_) => false,
        };
        if counts {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Refuse a commit of this device that rests on a right while it may have lost that right without
/// hearing of it: the members would reject the commit, and the space would stop (§4.3).
///
/// Only what its sender cannot have kept from everybody holds one up, the hole or what the hole cannot
/// be judged without. What reached it and did not open took nobody's right where the host is honest,
/// because it opened for no other member either, and what its header lets go early is void for all. Any
/// member who may restrict others could hold up its own removal with either. Each holds one up for
/// [`UNTIL`] at most: whoever read the change had that long to hand it over, and a host could otherwise
/// leave a space without anybody who can admit or remove somebody.
pub(crate) fn require_rights_known(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if hole(ctx.tx, space)?.is_some()
        && gaps(ctx.tx, space)?
            .values()
            .any(|gap| !gap.by_sender && !gap.waited(ctx.now))
    {
        return Err(SdkError::MayBeBehind);
    }
    Ok(())
}
/// Refuse to let a device in again while this one may be behind: it would come back to the same doubt.
/// A newcomer is told of the hole instead ([`replace`]).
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
        true => crate::facts::sender(ctx.tx, header)?,
        false => None,
    };
    // What an earlier hole changed may have given its sender the right.
    let behind = hole(ctx.tx, space)?.is_some();
    // The header shows that it was void for everybody, or nothing that all have to read.
    if sender.is_some() && state_control::names_its_end(&header.statement) {
        return Ok(());
    }
    let takes_away = sender.is_none() || header.statement.op_class == OpClass::Control;
    // What is of the space's state goes to every member, though it may name each of them.
    let partial = signed
        && !state_control::is_for_all(&header.statement.audience, &space::roster(ctx, space)?);
    if !takes_away && partial {
        return Ok(());
    }
    let restricts = restricts(&record, sender, at);
    let hole = takes_away && (behind || restricts);
    let gap = Gap {
        epoch: with_mls_read(ctx, |p, v| Ok(Group::from_space(space).info(p, v)?.epoch))?,
        sender,
        unread: (signed && !received && !partial).then_some(header.statement.sender_device),
        takes_away,
        partial,
        restricts,
        hole,
        by_sender: received,
        since: ctx.now,
        overtaken: false,
        agreed: false,
        differs: false,
    };
    if !ctx.tx.exists(BEFORE, space.as_bytes())? {
        let before = (seq, crate::newcomer::cut(ctx, space)?);
        ctx.tx.put(BEFORE, space.as_bytes(), &before)?;
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Control,
        "control missing at the original audience",
        space,
        seq,
        partial,
        hole
    );
    ctx.tx.put(MISSED, &seq_key(space, seq), &gap)?;
    if hole && !behind {
        share(ctx.tx, &record, seq)?;
        ctx.tx.put(HOLE, space.as_bytes(), &seq)?;
    }
    if hole || !received {
        ask_anew(ctx.tx, space)?;
    }
    Ok(())
}

/// Whether `sender` of a control sequenced `at` could restrict others by the state in `record`. A header
/// nobody signed counts as such a member's.
fn restricts(record: &SpaceRecord, sender: Option<PrincipalId>, at: Timestamp) -> bool {
    sender.is_none_or(|sender| record.policy.may_restrict_others(sender, at))
}

/// The gap at `seq` is closed.
fn close(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    tx.delete(MISSED, &seq_key(space, seq))?;
    ask_anew(tx, space)?;
    settle(tx, space)
}
/// Say of each gap of `space` whether it is a hole. One that was only because of a hole before it is none
/// once that one is closed.
fn settle(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    let left = gaps(tx, space)?;
    if left.is_empty() {
        forget_before(tx, space)?;
    }
    let mut first = None;
    for (seq, mut gap) in left {
        let hole = gap.takes_away && (gap.restricts || first.is_some());
        if hole != gap.hole {
            gap.hole = hole;
            tx.put(MISSED, &seq_key(space, seq), &gap)?;
        }
        if hole {
            first.get_or_insert(seq);
        }
    }
    match first {
        Some(seq) => tx.put(HOLE, space.as_bytes(), &seq),
        None => {
            tx.delete(SHARED, space.as_bytes())?;
            tx.delete(HOLE, space.as_bytes())
        }
    }
}

/// Never restore an earlier state across a change whose body has since burned.
pub(crate) fn burned(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
    body: &rtk_proto::SealedBody,
) -> Result<()> {
    if state_control::of(&body.payload).is_some_and(|(name, _)| !state_control::stands_alone(name))
        && let Some((from, _)) = tx.get::<(Seq, crate::newcomer::Cut)>(BEFORE, space.as_bytes())?
        && seq >= from
    {
        forget_before(tx, space)?;
    }
    Ok(())
}

/// A commit started an epoch: what is missing from before it takes effect in its place no more.
pub(crate) fn epoch_started(tx: &Tx<'_>, space: SpaceId) -> Result<()> {
    for (seq, mut gap) in gaps(tx, space)? {
        if gap.hole && !gap.overtaken {
            gap.overtaken = true;
            tx.put(MISSED, &seq_key(space, seq), &gap)?;
        }
    }
    forget_before(tx, space)
}

/// What a holder says it lacks, in its anchors and handoffs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Missed {
    named: BTreeSet<Seq>,
    more: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unread: BTreeMap<Seq, DeviceId>,
    #[serde(default)]
    unread_more: bool,
}
impl Missed {
    /// What a test makes a device say.
    #[cfg(feature = "test-support")]
    pub(crate) fn naming(named: BTreeSet<Seq>) -> Self {
        Self {
            named,
            ..Self::default()
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.named.is_empty() && !self.more
    }
    /// Whether it names all, and exactly what `other` does. Two honest members of whom that is true
    /// hold one state: it follows from the log, and they read the same part of it.
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        self == other && !self.more
    }
    /// Whether it names something of `author` in `space` that this device has read.
    pub(crate) fn names_read(
        &self,
        tx: &Tx<'_>,
        space: SpaceId,
        author: PrincipalId,
    ) -> Result<bool> {
        for &seq in &self.named {
            let held = receive::message(tx, space, seq)?;
            if held.is_some_and(|held| held.sender == author) && !lacks(tx, space, seq)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    /// Whether it does not name all.
    pub(crate) fn has_more(&self) -> bool {
        self.more
    }
    /// Those it names from before `commit` that `other` does not account for.
    pub(crate) fn beyond(&self, other: &Self, commit: Seq) -> BTreeSet<Seq> {
        // Only the oldest are named.
        let accounts = |seq: &Seq| {
            other.named.contains(seq) || other.more && other.named.last().is_none_or(|l| l < seq)
        };
        let named = self.named.range(..commit).copied();
        named.filter(|seq| !accounts(seq)).collect()
    }
}

/// What this device lacks of the state at the start of `epoch`.
pub(crate) fn stated(tx: &Tx<'_>, space: SpaceId, epoch: u64) -> Result<Missed> {
    let gaps = gaps(tx, space)?;
    let mut before = gaps
        .into_iter()
        .filter(|(_, gap)| gap.epoch < epoch && !gap.agreed);
    let mut said = Missed::default();
    for (seq, gap) in before.by_ref().take(NAMED) {
        said.named.insert(seq);
        if let Some(device) = gap.unread {
            said.unread.insert(seq, device);
        }
    }
    said.more = tx.exists(MORE, space.as_bytes())?;
    said.unread_more = tx.exists(UNREAD_MORE, space.as_bytes())?;
    for (_, gap) in before {
        said.more = true;
        said.unread_more |= gap.unread.is_some();
    }
    Ok(said)
}
/// This device takes the state its committer handed it at `commit`, and what is `handed` as missing in
/// it, a `hole` among that if the committer had one: its newcomer may lack the same stop. What it went
/// on without in an earlier stay ends. `back` says whether it came back because of that.
pub(crate) fn replace(
    ctx: &Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    committer: (PrincipalId, DeviceId),
    (handed, hole): (&Missed, Option<Seq>),
    back: bool,
) -> Result<()> {
    // Only one that read everything up to `commit` knows whether it may lack a stop. One that stopped
    // before that cannot tell what it was not told: it takes the Welcome of a later commit, or nobody had
    // let it in yet.
    let held = match ctx.tx.get::<(Seq, bool)>(BACK, space.as_bytes())? {
        Some((seq, held)) if seq == commit => held,
        _ => true,
    };
    ctx.tx.put(COPY_SOURCE, space.as_bytes(), &committer)?;
    for of in [MISSED, GIVEN, ASKERS, MISSING_RESTRICTION, NEXT_PAGE] {
        ctx.tx.delete_prefix(of, space.as_bytes())?;
    }
    for of in [HOLE, SHARED, SEARCH, BACK] {
        ctx.tx.delete(of, space.as_bytes())?;
    }
    forget_before(ctx.tx, space)?;
    match handed.more {
        true => ctx.tx.put(MORE, space.as_bytes(), &())?,
        false => ctx.tx.delete(MORE, space.as_bytes())?,
    }
    if handed.more && handed.unread_more {
        ctx.tx.put(UNREAD_MORE, space.as_bytes(), &())?;
    } else {
        ctx.tx.delete(UNREAD_MORE, space.as_bytes())?;
    }
    let named = handed.named.iter().take(NAMED).copied();
    for seq in named.chain(hole).filter(|seq| *seq < commit) {
        let hole = hole == Some(seq);
        let gap = Gap {
            epoch: 0,
            sender: None,
            unread: handed.unread.get(&seq).copied(),
            takes_away: hole,
            partial: false,
            restricts: hole,
            hole,
            by_sender: true,
            since: ctx.now,
            overtaken: true,
            agreed: false,
            differs: false,
        };
        ctx.tx.put(MISSED, &seq_key(space, seq), &gap)?;
        if hole {
            ctx.tx.put(HOLE, space.as_bytes(), &seq)?;
        }
    }
    if !back {
        return ctx.tx.delete(RETURNS, space.as_bytes());
    }
    let before: Option<Returns> = ctx.tx.get(RETURNS, space.as_bytes())?;
    // One that had peace for long starts anew.
    let recent = before.filter(|of| {
        let twice = DurationMs::from_millis(2 * UNTIL.as_millis());
        ctx.now < of.last.saturating_add(twice)
    });
    let times = recent.map_or(0, |of| of.times).saturating_add(1);
    let returns = Returns {
        times,
        last: ctx.now,
        held,
    };
    ctx.tx.put(RETURNS, space.as_bytes(), &returns)
}

/// Whether nobody holds the content of `held` any more: it burned, or passed the ceiling (§8.3).
fn lapsed(ctx: &Ctx<'_>, record: &SpaceRecord, held: &MessageRecord) -> Result<bool> {
    let sequenced = &held.annotation.statement;
    if held.status == MessageStatus::Burned
        || crate::facts::burn_notice(ctx.tx, sequenced.space, sequenced.seq)?.is_some()
    {
        return Ok(true);
    }
    Ok(left(ctx, record, held)?.is_some_and(|left| left == DurationMs::ZERO))
}
/// How long `held` still lives under its ceiling, if it has one.
fn left(ctx: &Ctx<'_>, record: &SpaceRecord, held: &MessageRecord) -> Result<Option<DurationMs>> {
    let header = &held.header.statement;
    let envelope = crate::space_management::message_envelope(ctx.tx, record, header)?;
    let at = held.annotation.statement.delivered_at;
    let ceiling = envelope.retention.ceiling();
    Ok(ceiling.map(|ceiling| at.saturating_add(ceiling).saturating_since(ctx.now)))
}

/// What is due about the gaps of `record`'s space, where `alone` says that no other device holds its
/// state: ask for copies. Returns the question that was queued.
pub(crate) fn due(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    alone: bool,
) -> Result<Option<crate::OutboxId>> {
    let space = record.space;
    let mut gaps = gaps(ctx.tx, space)?;
    let page = next_page(ctx.tx, space)?.map(|(_, digest)| digest);
    let mut policy_only: BTreeSet<_> = inherited(ctx.tx, space)?.into_keys().collect();
    if gaps.is_empty() && policy_only.is_empty() && page.is_none() {
        return Ok(None);
    }
    if alone {
        // Losing the last witness proves nothing. There is nobody to ask.
        return Ok(None);
    }
    // Those that may have been a stop go first: nobody can crowd one out with others.
    let mut wanted = [BTreeSet::new(), BTreeSet::new()];
    wanted[1].extend(policy_only.iter().copied());
    let mut first = if policy_only.is_empty() && page.is_none() {
        Timestamp::from_millis(u64::MAX)
    } else {
        ctx.now
    };
    for (seq, gap) in &mut gaps {
        if gap.agreed && !gap.takes_away {
            continue;
        }
        // The clock was set back. It would hold the end off by as much.
        if gap.since > ctx.now {
            gap.since = ctx.now;
            ctx.tx.put(MISSED, &seq_key(space, *seq), gap)?;
        }
        if !gap.overtaken
            && let Some(held) = receive::message(ctx.tx, space, *seq)?
            && lapsed(ctx, record, &held)?
        {
            gap.overtaken = true;
            ctx.tx.put(MISSED, &seq_key(space, *seq), gap)?;
        }
        if gap.overtaken || !gap.hole && gap.waited(ctx.now) {
            // A withheld control may still have a holder of the signed policy even
            // when nobody can send the message itself any longer.
            if !gap.by_sender
                && gap.takes_away
                && !gap.partial
                && gap.sender.is_some()
                && crate::governance::published(ctx.tx, space, *seq)?.is_none()
            {
                policy_only.insert(*seq);
                wanted[1].insert(*seq);
                first = first.min(ctx.now);
            }
            continue;
        }
        wanted[usize::from(!gap.hole)].insert(*seq);
        // Whatever opens for nobody is missed by everybody, and not all have to ask at once.
        let turn = if gap.by_sender && !gap.hole {
            let turn = u64::from(ctx.inner.device.as_bytes()[15]);
            PATIENCE.saturating_add(DurationMs::from_secs(5 * turn))
        } else {
            DurationMs::ZERO
        };
        first = first.min(gap.since.saturating_add(turn));
    }
    let mut search: Search = ctx.tx.get(SEARCH, space.as_bytes())?.unwrap_or_default();
    let asked_at = search.asked_at.filter(|at| *at <= ctx.now);
    // Whoever answers counts the questions by the first position they name, so that one stays the same.
    let oldest = wanted.iter().flatten().min().copied();
    let mut lacks: BTreeSet<Seq> = oldest.into_iter().collect();
    if (lacks.is_empty() && page.is_none())
        || ctx.now < first
        || asked_at.is_some_and(|at| ctx.now < at.saturating_add(patience(search.asked)))
    {
        return Ok(None);
    }
    search.asked = search.asked.saturating_add(1);
    search.asked_at = Some(ctx.now);
    for (wanted, last) in wanted.iter().zip(&mut search.last) {
        let next = Seq(last.0.saturating_add(1));
        for seq in wanted.range(next..).chain(wanted.range(..next)) {
            if lacks.len() == NAMED {
                break;
            }
            if lacks.insert(*seq) {
                *last = *seq;
            }
        }
    }
    ctx.tx.put(SEARCH, space.as_bytes(), &search)?;
    // A request for a restriction is never a request for the old message.
    let restrictions = lacks.intersection(&policy_only).copied().collect();
    lacks.retain(|seq| !policy_only.contains(seq));
    let body = rtk_codec::to_vec(&Question {
        lacks,
        page,
        restrictions,
        source: copy_source(ctx.tx, space)?.map(|(_, device)| device),
    })?;
    outbox::queue(ctx, control(record, QUESTION_CONTROL, body)).map(Some)
}
fn control(record: &SpaceRecord, name: &str, body: Vec<u8>) -> Compose {
    let payload = Payload::Control(ControlPayload::Domain {
        name: name.into(),
        body,
    });
    Compose::new(record.space, record.main_thread, payload)
}

fn reply(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    of: &mut Asker,
    policy: PolicyReply,
) -> Result<()> {
    // The first message is at 1. Zero is a policy response, never a log position.
    let copy = Repair {
        seq: Seq(0),
        body: rtk_codec::to_vec(&policy)?,
    };
    let mut compose = control(record, COPY_CONTROL, rtk_codec::to_vec(&copy)?);
    compose.audience = Audience::Principals([sender].into());
    if receive::verdict(outbox::queue(ctx, compose))?.is_ok() {
        of.has_one_more();
    }
    Ok(())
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
    let record = space::load(ctx.tx, space)?;
    if !record.is_operational() {
        return Ok(());
    }
    let first = question
        .lacks
        .iter()
        .chain(&question.restrictions)
        .min()
        .copied()
        .unwrap_or(Seq(0));
    let asker = [space.as_bytes().as_slice(), device.as_bytes()].concat();
    let mut of = Asker::asks(ctx.tx.get(ASKERS, &asker)?, first, ctx.now);
    let answers = answers(ctx, &record, sender, of.circle())?;
    if let Some(digest) = question.page
        && of.may_have(COPIES)
        && answers
        && let Some(page) = ctx.tx.get::<Page>(PAGE, &page_key(space, digest))?
    {
        reply(ctx, &record, sender, &mut of, PolicyReply::Page(page))?;
    }
    let came = crate::acknowledgment::member_since(ctx.tx, space, device)?;
    let mut lacks = Vec::new();
    for seq in question.lacks.union(&question.restrictions).copied() {
        let key = [seq_key(space, seq).as_slice(), device.as_bytes()].concat();
        let before: Option<Timestamp> = ctx.tx.get(GIVEN, &key)?;
        // What was sent before a device came is not for it (§7.3).
        if (question.restrictions.contains(&seq) || came.is_none_or(|came| seq > came))
            && before.is_none_or(|at| at > ctx.now || ctx.now >= at.saturating_add(PATIENCE))
        {
            lacks.push((before, seq, key));
        }
    }
    // What it never got goes first: one copy it cannot use must not keep the others from it.
    lacks.sort_unstable();
    for (_, seq, key) in lacks {
        if !of.may_have(COPIES) {
            break;
        }
        // A denied state edit can still have a body: a member may need it to
        // establish what it was not. Leave that path intact. Only answer from
        // policy when asked for it or when no original message is available.
        let policy_only = question.restrictions.contains(&seq);
        let original = receive::message(ctx.tx, space, seq)?;
        if (policy_only || original.as_ref().is_none_or(|held| !held.has_content()))
            && let Some(held) = crate::governance::published(ctx.tx, space, seq)?
            && (answers || held.device == ctx.inner.device)
        {
            reply(
                ctx,
                &record,
                sender,
                &mut of,
                PolicyReply::Restriction(Box::new(held)),
            )?;
            ctx.tx.put(GIVEN, &key, &ctx.now)?;
            continue;
        }
        let Some(held) = original else {
            continue;
        };
        let header = &held.header.statement;
        if policy_only {
            // Silence, a missing body or an unverified narrowing proves
            // nothing. Identify another control without sending its contents.
            if header.kind == Kind::Control
                && header.op_class == OpClass::Control
                && (held.sender == ctx.principal()?
                    || question.source == Some(ctx.inner.device)
                        && !present(ctx, space, held.sender)?)
                && let Some(body) = receive::message_body(ctx.tx, space, seq)?
                && let Payload::Control(ControlPayload::Domain { name, .. }) =
                    crate::store::stored_body(&body)?.payload
                && name != crate::governance::NARROWING_CONTROL
            {
                reply(
                    ctx,
                    &record,
                    sender,
                    &mut of,
                    PolicyReply::NoRestriction(seq),
                )?;
                ctx.tx.put(GIVEN, &key, &ctx.now)?;
            }
            continue;
        }
        let for_it = match &header.audience {
            Audience::ThreadSubscribers => true,
            Audience::Principals(named) => named.contains(&sender),
        };
        if !(answers || header.sender_device == ctx.inner.device)
            || header.kind != Kind::Control
            || header.burn_class != Default::default()
            || !for_it
            || lapsed(ctx, &record, &held)?
        {
            continue;
        }
        let Some(body) = receive::message_body(ctx.tx, space, seq)? else {
            continue;
        };
        // A repair must not become a way of asking for arbitrary messages or for
        // other repairs. Preserve the length prefix and the exact committed bytes.
        let opened = crate::store::stored_body(&body)?;
        if !state_control::leaves_behind(&opened.payload) {
            continue;
        }
        let Some(bytes) = receive::as_sent(header, &body) else {
            continue;
        };
        let copy = Repair {
            seq,
            body: bytes.to_vec(),
        };
        let mut compose = control(&record, COPY_CONTROL, rtk_codec::to_vec(&copy)?);
        compose.audience = Audience::Principals([sender].into());
        // The copy outlives the original only where the floor makes it.
        if let Some(left) = left(ctx, &record, &held)? {
            let envelope =
                crate::space_management::thread_envelope(ctx.tx, &record, record.main_thread)?;
            let floor = envelope.retention.floor();
            compose.retention = RetentionClass::new(floor, Some(left.max(floor)));
        }
        match receive::verdict(outbox::queue(ctx, compose))? {
            Ok(id) => crate::derivation::track_draft(ctx, id, held.reference())?,
            Err(outcome) => {
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Reception,
                    "could not send a missing control",
                    space,
                    seq,
                    outcome
                );
                continue;
            }
        }
        ctx.tx.put(GIVEN, &key, &ctx.now)?;
        of.has_one_more();
    }
    ctx.tx.put(ASKERS, &asker, &of)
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

fn present(ctx: &mut Ctx<'_>, space: SpaceId, author: PrincipalId) -> Result<bool> {
    Ok(space::roster(ctx, space)?
        .iter()
        .any(|member| member.principal == author))
}

/// A copy of a control this device went on without. It counts by itself: the header is the one the
/// sequencer annotated at that position, its sender signed it, and the body is the one it commits to.
pub(crate) fn given(
    ctx: &mut Ctx<'_>,
    carrier: MessageRef,
    own: bool,
    (sender, device): (PrincipalId, DeviceId),
    bytes: &[u8],
) -> Result<()> {
    let Repair { seq, body } = rtk_codec::from_slice(bytes)?;
    let space = carrier.space;
    if seq >= carrier.seq {
        return Err(Outcome::TargetMismatch.into());
    }
    let record = space::load(ctx.tx, space)?;
    if seq == Seq(0) && (own || !record.is_operational()) {
        return Ok(());
    }
    if seq == Seq(0) {
        match rtk_codec::from_slice(&body)? {
            PolicyReply::Page(page) => {
                let Some((list, next)) = next_page(ctx.tx, space)? else {
                    return Ok(());
                };
                if next != page.digest(space)? {
                    return Ok(());
                }
                page.cache(ctx.tx, space)?;
                page.take(ctx.tx, space, record.cursor, &list)?;
            }
            PolicyReply::NoRestriction(at) => {
                let key = seq_key(space, at);
                let Some(gap) = ctx
                    .tx
                    .get::<MissingRestriction>(MISSING_RESTRICTION, &key)?
                else {
                    return Ok(());
                };
                if sender != gap.author
                    && (copy_source(ctx.tx, space)? != Some((sender, device))
                        || present(ctx, space, gap.author)?)
                {
                    return Ok(());
                }
                // This settles only the inherited copy question. The original
                // control is still missing for all other purposes.
                ctx.tx.delete(MISSING_RESTRICTION, &key)?;
            }
            PolicyReply::Restriction(held) => {
                let key = seq_key(space, held.seq);
                let Some(gap) = missing_restrictions(ctx.tx, space)?.remove(&held.seq) else {
                    return Ok(());
                };
                if !held.answers(space, &gap)? {
                    return Err(Outcome::HeaderMismatch.into());
                }
                held.keep(ctx.tx, space, true)?;
                ctx.tx.delete(MISSING_RESTRICTION, &key)?;
                // Only the copy gate credits that projection. A request ID alone
                // never clears a possible stop or any unrelated withdrawal.
            }
        }
        return ask_anew(ctx.tx, space);
    }
    // Track the carrier even on the sending device and on a device that
    // already filled its gap. Without the original header it cannot be
    // authenticated or tied to a future burn, so discard it as well.
    let Some(held) = receive::message(ctx.tx, space, seq)? else {
        return crate::derivation::late_copy(ctx, carrier);
    };
    crate::derivation::record_copy(ctx, held.reference(), carrier)?;
    if lapsed(ctx, &record, &held)? {
        return crate::derivation::late_copy(ctx, carrier);
    }
    if own {
        return Ok(());
    }
    let key = seq_key(space, seq);
    let Some(mut gap) = ctx.tx.get::<Gap>(MISSED, &key)? else {
        return Ok(());
    };
    if gap.overtaken && (gap.hole || gap.differs) || !record.is_operational() {
        return Ok(());
    }
    let copy = receive::open_copy(ctx, &held.annotation, &held.header, body)?;
    if !state_control::leaves_behind(copy.payload()) {
        return Err(Outcome::HeaderMismatch.into());
    }
    if state_control::of(copy.payload()).is_some() {
        let before: Option<(Seq, crate::newcomer::Cut)> = ctx.tx.get(BEFORE, space.as_bytes())?;
        let replayed = before.filter(|(from, _)| {
            *from <= seq
                && state_control::of(copy.payload())
                    .is_none_or(|(name, _)| !state_control::stands_alone(name))
        });
        let Some((from, cut)) = replayed else {
            // Its place is gone, or it says who confirmed whom, which is not judged again. It is of the
            // state: the members' differs by it.
            (gap.overtaken, gap.differs) = (true, true);
            return ctx.tx.put(MISSED, &key, &gap);
        };
        // Closing the last gap forgets them.
        let requests = crate::request_close::since(ctx.tx, space)?;
        return crate::derivation::repairing(ctx, space, |ctx| {
            crate::newcomer::restore(ctx, space, &cut)?;
            space::sealed_policy_since(ctx.tx, space, Seq(from.0.saturating_sub(1)))?;
            shared_from(ctx.tx, space, from)?;
            judge_again(ctx, space, from.0..seq.0, &requests)?;
            if !receive::take_copy(ctx, copy)? {
                // This device cannot judge it now either. What was there stays.
                return Err(Outcome::PolicyInputStale.into());
            }
            space::sealed_policy_since(ctx.tx, space, seq)?;
            if let Some(step) = requests.get(&seq) {
                crate::request_close::again(ctx, space, seq, step)?;
            }
            // What follows no longer waits for it.
            close(ctx.tx, space, seq)?;
            let last = space::load(ctx.tx, space)?.cursor;
            let rest = seq.0.saturating_add(1)..last.0.saturating_add(1);
            judge_again(ctx, space, rest, &requests)?;
            settle(ctx.tx, space)
        });
    }
    if !receive::take_copy(ctx, copy)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    close(ctx.tx, space, seq)
}

/// Judge the controls of the space's state at `positions` once more, in their order and at their
/// times, on the state as it is now. Only verified renewals may lie among them. One that this device read and could not
/// judge before is a gap no longer if it can now. Of one that it still lacks it is asked again whether
/// its sender could restrict others there ([`settle`]). What became of `requests` follows each position.
fn judge_again(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    positions: std::ops::Range<u64>,
    requests: &BTreeMap<Seq, crate::request_close::Step>,
) -> Result<()> {
    for position in positions {
        judge_position(ctx, space, position)?;
        if let Some(step) = requests.get(&Seq(position)) {
            crate::request_close::again(ctx, space, Seq(position), step)?;
        }
    }
    Ok(())
}
fn judge_position(ctx: &mut Ctx<'_>, space: SpaceId, position: u64) -> Result<()> {
    let key = seq_key(space, Seq(position));
    let Some(mut held) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)? else {
        return Ok(());
    };
    if let Some(mut gap) = ctx.tx.get::<Gap>(MISSED, &key)? {
        let record = space::load(ctx.tx, space)?;
        let at = held.annotation.statement.delivered_at;
        gap.restricts = restricts(&record, gap.sender, at);
        ctx.tx.put(MISSED, &key, &gap)?;
        if gap.takes_away && gap.restricts {
            share(ctx.tx, &record, Seq(position))?;
        }
    }
    if held.status == MessageStatus::Commit
        && ctx.tx.exists(crate::space_management::RENEWAL, &key)?
    {
        let annotation = &held.annotation.statement;
        return crate::newcomer::renewed_again(
            ctx,
            space,
            Seq(position),
            annotation.delivered_at,
            annotation.epoch.saturating_add(1),
        );
    }
    if held.header.statement.kind != Kind::Control
        || matches!(held.status, MessageStatus::Commit | MessageStatus::Burned)
    {
        return Ok(());
    }
    let missed = lacks(ctx.tx, space, Seq(position))?;
    let Some(plaintext) = receive::message_body(ctx.tx, space, Seq(position))? else {
        if held.has_content() && !missed {
            return Err(Outcome::PolicyInputStale.into());
        }
        return Ok(());
    };
    let body = crate::store::stored_body(&plaintext)?;
    if state_control::of(&body.payload).is_none_or(|(name, _)| state_control::stands_alone(name)) {
        return Ok(());
    }
    let judged = receive::judge_again(ctx, &held.annotation, &held.header, &body)?;
    space::sealed_policy_since(ctx.tx, space, Seq(position))?;
    match (ctx.unjudged.take(), missed) {
        // A grant that applies all the same keeps its gap.
        (true, true) if judged.is_err() => return Ok(()),
        (true, true) => {}
        (true, false) if judged.is_err() => return Err(Outcome::PolicyInputStale.into()),
        (false, true) => {
            close(ctx.tx, space, Seq(position))?;
            shared_from(ctx.tx, space, Seq(position))?;
        }
        (_, false) => {}
    }
    let own = held.header.statement.sender_device == ctx.inner.device;
    (held.status, held.refused_at) = match judged {
        Ok(()) if own => (MessageStatus::Own, None),
        Ok(()) => (MessageStatus::Validated, None),
        Err(outcome) => (MessageStatus::Denied(outcome), (!own).then_some(4)),
    };
    ctx.tx
        .put_with_secret(kind::MESSAGE, &key, &held, Some(plaintext.as_slice()))?;
    Ok(())
}
