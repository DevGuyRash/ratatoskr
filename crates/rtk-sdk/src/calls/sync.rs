//! Call and speaking-policy synchronization of a device admitted into a space (PRD §6.14).
//!
//! A newcomer has no history (§6.15: team history is `none`), and the call and the speaking
//! policy are order-dependent state, so it can only learn them from other members, and it can
//! only believe them if more than one member says the same thing. It therefore asks, in a
//! sealed control to the whole roster (the call driver has the endpoint ask, see
//! `Endpoint::request_call_states`), and members that hold the state each answer with it as it
//! stands at the request. Every receiver applies one rule to what is sequenced:
//!
//! * a request from a device that is admitted and not yet synchronized opens a *barrier* for 256
//!   positions or 30 s of sequenced time; inside it every call control is void, so the state at
//!   the end of the barrier is the state at the request. A membership commit ends it, and after
//!   a barrier that ran out nobody may open another for 30 s;
//! * the barrier completes when `min(2, eligible)` distinct eligible principals (those in the
//!   roster now that entered it before the requester's Add) have each sequenced
//!   the same state, and it describes this group. Completion makes the requester synchronized;
//!   at the requester it also installs that state. It changes nothing else at any member;
//! * a sequenced authority change ends a barrier in force as a membership commit does, since it
//!   can change the call (a revoked `call:join` leaves it) where the requester holds no call to
//!   change, and the votes already cast describe the state before it.
//!
//! Eligibility is kept in a size linear in the roster, so that the state always fits what a
//! receiver accepts: each waiting device carries the position of the commit that added it, and
//! each principal that entered the roster after the record began carries the position at which
//! it did. A principal is eligible for a device when it is in the roster now and entered it
//! before that device's commit.
//!
//! The committer of the Add has no part in it, and a state one member sends is never enough
//! when a second member could vouch for it. Where the requester has exactly one eligible
//! principal there is no second one, and that principal's state is accepted.
use super::{
    CallSession, MODE, STATE, SpeakingPolicy, authority, queue_body, save, speaking_policy,
};
use crate::{OutboxId, Result, endpoint::Ctx, endpoint::with_mls, space};
use rtk_calls::machine::Call;
use rtk_types::{
    DeviceId, DurationMs, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId, Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(crate) const NAME: &str = "rtk-sdk.call-sync/1";
const RECORD: &str = "call-sync-v1";
/// A barrier covers this many positions after its request...
const POSITIONS: u64 = 256;
/// ...and this much sequenced time; nobody may open another for `PAUSE` after it ends.
const WINDOW: DurationMs = DurationMs::from_millis(30_000);
const PAUSE: DurationMs = DurationMs::from_millis(30_000);
/// A device asks again this long after its last request, if that one is no longer in flight.
const RETRY: DurationMs = DurationMs::from_millis(10_000);
/// How many members answer a request unprompted, ranked by the request's position.
const ANSWERS: usize = 3;
/// Distinct principals that must agree, where there are that many.
const QUORUM: usize = 2;
/// What a receiver accepts of a synchronization message.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 128 * 1024,
    max_depth: 16,
    max_seq_len: 4096,
};

/// What a synchronization carries.
#[derive(Clone, Serialize, Deserialize)]
enum Message {
    /// "I hold no call state: send me yours."
    Request,
    /// A member's state as it stands at the request `request`.
    State { request: Seq, state: Box<Snapshot> },
}

/// Everything that decides whether a later control is valid, and no one's SDP: negotiation
/// belongs to the owner and the participants, and a newcomer takes no part in it.
#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    call: Option<Standing>,
    policy: SpeakingPolicy,
    /// Devices admitted and not yet synchronized, with the position of the commit that added each.
    unsynced: BTreeMap<DeviceId, Seq>,
    /// Principals in the roster, with the position at which each entered it, where known.
    since: BTreeMap<PrincipalId, Seq>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Standing {
    announcement: MessageRef,
    call: Call,
    forwarder: SocketAddr,
    thread: ThreadId,
    muted: BTreeSet<DeviceId>,
    recordings: BTreeMap<DeviceId, rtk_proto::LedgerId>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Record {
    unsynced: BTreeMap<DeviceId, Seq>,
    since: BTreeMap<PrincipalId, Seq>,
    open: Option<Open>,
    /// This device's own latest request: when it was queued and its outbox entry.
    asked: Option<(Timestamp, OutboxId)>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Open {
    device: DeviceId,
    request: Seq,
    at: Timestamp,
    eligible: BTreeSet<PrincipalId>,
    /// Each voting principal's state, by the digest (hex) of its canonical encoding.
    votes: BTreeMap<PrincipalId, String>,
    states: BTreeMap<String, Snapshot>,
}
impl Open {
    fn covers(&self, seq: Seq, at: Timestamp) -> bool {
        seq.0 <= self.request.0.saturating_add(POSITIONS) && at <= self.at.saturating_add(WINDOW)
    }
    /// Whether a new request may not open a barrier: this one is live, or ran out too recently.
    fn blocks(&self, seq: Seq, at: Timestamp) -> bool {
        self.covers(seq, at) || at < self.at.saturating_add(WINDOW).saturating_add(PAUSE)
    }
    fn need(&self) -> usize {
        QUORUM.min(self.eligible.len())
    }
}

fn record(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Record> {
    Ok(tx.get(RECORD, space.as_bytes())?.unwrap_or_default())
}
fn store(tx: &crate::store::Tx<'_>, space: SpaceId, record: &Record) -> Result<()> {
    tx.put(RECORD, space.as_bytes(), record)
}

/// This device holds the call state of `space` (it was not admitted, or its synchronization
/// has completed).
pub(super) fn synchronized(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if record(ctx.tx, space)?
        .unsynced
        .contains_key(&ctx.inner.device)
    {
        Err(Outcome::PolicyInputStale.into())
    } else {
        Ok(())
    }
}

/// Whether a call control sequenced at `seq` and `at` is void at every member: a barrier is open.
pub(super) fn refuse(ctx: &Ctx<'_>, space: SpaceId, seq: Seq, at: Timestamp) -> Result<()> {
    if record(ctx.tx, space)?
        .open
        .as_ref()
        .is_some_and(|open| open.covers(seq, at))
    {
        return Err(Outcome::PolicyInputStale.into());
    }
    Ok(())
}
/// The same, for a control about to be sent: the barrier as this device sees it now.
pub(super) fn preview(ctx: &Ctx<'_>, space: SpaceId, cursor: Seq) -> Result<()> {
    refuse(ctx, space, cursor, ctx.now)
}

fn principals(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<(DeviceId, PrincipalId)>> {
    Ok(space::roster(ctx, space)?
        .iter()
        .map(|m| (m.device, m.principal))
        .collect())
}
/// A membership commit was applied at `commit`: removed devices are no longer waited for, added
/// ones are waiting, and a barrier open at the commit ends (its epoch is gone).
pub(super) fn commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    at: Timestamp,
    adds: &[DeviceId],
    removes: &[DeviceId],
) -> Result<()> {
    let mut record = record(ctx.tx, space)?;
    let roster = principals(ctx, space)?;
    record.membership_changed(commit, at, &roster, adds, removes);
    store(ctx.tx, space, &record)
}

/// An authority change was sequenced at `seq`: a barrier open there ends.
pub(super) fn authority_changed(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    at: Timestamp,
) -> Result<()> {
    let mut record = record(ctx.tx, space)?;
    if record.end_barrier(seq, at) {
        store(ctx.tx, space, &record)?;
    }
    Ok(())
}

impl Record {
    /// `roster` is the roster after the commit.
    fn membership_changed(
        &mut self,
        commit: Seq,
        at: Timestamp,
        roster: &[(DeviceId, PrincipalId)],
        adds: &[DeviceId],
        removes: &[DeviceId],
    ) {
        for device in removes {
            self.unsynced.remove(device);
        }
        self.end_barrier(commit, at);
        let present: BTreeSet<PrincipalId> = roster.iter().map(|(_, p)| *p).collect();
        self.since.retain(|p, _| present.contains(p));
        // A principal enters at this commit when every device it has in the roster is new.
        for principal in &present {
            if roster
                .iter()
                .filter(|(_, p)| p == principal)
                .all(|(d, _)| adds.contains(d))
            {
                self.since.insert(*principal, commit);
            }
        }
        self.unsynced.extend(adds.iter().map(|d| (*d, commit)));
    }
    /// End the barrier in force at `seq` and `at`, if one is; whether one was.
    fn end_barrier(&mut self, seq: Seq, at: Timestamp) -> bool {
        let live = self.open.as_ref().is_some_and(|open| open.covers(seq, at));
        if live {
            self.open = None;
        }
        live
    }
    /// The principals of `roster` that may vouch for `device`: those that entered the roster
    /// before the commit that added it.
    fn eligible(
        &self,
        roster: &[(DeviceId, PrincipalId)],
        device: DeviceId,
    ) -> BTreeSet<PrincipalId> {
        let Some(added) = self.unsynced.get(&device) else {
            return BTreeSet::new();
        };
        roster
            .iter()
            .map(|(_, p)| *p)
            .filter(|p| self.since.get(p).is_none_or(|since| since < added))
            .collect()
    }
}

/// This device was admitted by the Welcome for the commit at `commit`: it holds no call state,
/// and waits for it until it asks.
pub(super) fn admitted(ctx: &mut Ctx<'_>, space: SpaceId, commit: Seq) -> Result<()> {
    let roster = principals(ctx, space)?;
    let me = ctx.inner.device;
    // Whatever this device kept from an earlier stay in the space is not the space's state now.
    ctx.tx.delete(STATE, space.as_bytes())?;
    ctx.tx.delete(MODE, space.as_bytes())?;
    // It knows only that it entered at the commit; the others' entries come with the state.
    let mut record = Record::default();
    record.membership_changed(commit, ctx.now, &roster, &[me], &[]);
    store(ctx.tx, space, &record)
}

/// Ask the members of every space this device waits in for that space's call state, where its
/// last request has had its time: not while that request is still on its way or its barrier is
/// in force, and not again before `RETRY` has passed. Returns the requests queued. A fault in
/// one space never keeps the others from asking.
pub(super) fn ask_all(ctx: &mut Ctx<'_>) -> Result<Vec<OutboxId>> {
    let mut statement = ctx
        .tx
        .raw()
        .prepare("SELECT key FROM sdk_records WHERE kind=?1 ORDER BY key")?;
    let keys = statement
        .query_map([RECORD], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(statement);
    let mut queued = Vec::new();
    for key in keys {
        let Ok(key) = <[u8; 16]>::try_from(key.as_slice()) else {
            continue;
        };
        let space = SpaceId::from_bytes(key);
        ctx.tx.raw().execute_batch("SAVEPOINT call_sync_ask")?;
        match super::readable(ctx, space).and_then(|()| ask(ctx, space)) {
            Ok(Some(id)) => queued.push(id),
            Ok(None) => {}
            Err(_) => ctx.tx.raw().execute_batch("ROLLBACK TO call_sync_ask")?,
        }
        ctx.tx.raw().execute_batch("RELEASE call_sync_ask")?;
    }
    Ok(queued)
}

fn ask(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Option<OutboxId>> {
    let mut record = record(ctx.tx, space)?;
    if !record.unsynced.contains_key(&ctx.inner.device) {
        return Ok(None);
    }
    if let Some((at, id)) = record.asked {
        let in_flight = crate::outbox::load(ctx.tx, id)?.is_some_and(|entry| {
            matches!(
                entry.state,
                crate::outbox::EntryState::Queued | crate::outbox::EntryState::Prepared { .. }
            )
        });
        let live = record
            .open
            .as_ref()
            .is_some_and(|open| ctx.now <= open.at.saturating_add(WINDOW));
        if in_flight || live || ctx.now < at.saturating_add(RETRY) {
            return Ok(None);
        }
    }
    let thread = space::load(ctx.tx, space)?.main_thread;
    let body = rtk_codec::to_vec(&Message::Request)?;
    let id = queue_body(ctx, space, thread, NAME, body)?;
    record.asked = Some((ctx.now, id));
    store(ctx.tx, space, &record)?;
    Ok(Some(id))
}

/// A sealed synchronization message, sequenced.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    ctx.tx.raw().execute_batch("SAVEPOINT call_sync")?;
    let local_now = ctx.now;
    ctx.now = annotation.statement.delivered_at;
    let result = apply(ctx, annotation, header, sender, bytes);
    ctx.now = local_now;
    if result.is_err() {
        ctx.tx.raw().execute_batch("ROLLBACK TO call_sync")?;
    }
    ctx.tx.raw().execute_batch("RELEASE call_sync")?;
    result
}

fn apply(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let space = annotation.statement.space;
    let (seq, at) = (annotation.statement.seq, annotation.statement.delivered_at);
    let device = header.statement.sender_device;
    let message: Message = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    // Like every call control, a synchronization that did not go to the whole roster would leave
    // members with different views, so every receiver refuses it.
    let roster = principals(ctx, space)?;
    let audience = roster.iter().map(|(_, p)| *p).collect();
    if header.statement.audience != rtk_proto::Audience::Principals(audience) {
        return Err(Outcome::PolicyDenied.into());
    }
    authority(ctx, space, sender, device)?;
    let mut record = record(ctx.tx, space)?;
    match message {
        Message::Request => request(ctx, space, &mut record, &roster, device, seq, at)?,
        Message::State { request, state } => {
            vote(ctx, space, &mut record, sender, request, *state, seq, at)?
        }
    }
    store(ctx.tx, space, &record)
}

/// `device` asks for the call state at position `seq`.
fn request(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    record: &mut Record,
    roster: &[(DeviceId, PrincipalId)],
    device: DeviceId,
    seq: Seq,
    at: Timestamp,
) -> Result<()> {
    let me = ctx.inner.device;
    let waiting = record.unsynced.contains_key(&me);
    // The barrier in force, if any, is the same everywhere: a request inside it, or too soon
    // after one that ran out, opens nothing.
    let blocked = record
        .open
        .as_ref()
        .is_some_and(|open| open.blocks(seq, at));
    if waiting {
        // Holding nothing else, this device can judge only its own request.
        if device != me || blocked {
            return Ok(());
        }
    } else if !record.unsynced.contains_key(&device) {
        return Err(Outcome::PolicyDenied.into());
    } else if blocked {
        return Err(Outcome::PolicyInputStale.into());
    }
    let eligible = record.eligible(roster, device);
    record.open = Some(Open {
        device,
        request: seq,
        at,
        eligible: eligible.clone(),
        votes: BTreeMap::new(),
        states: BTreeMap::new(),
    });
    if !waiting && answers(roster, record, &eligible, device, seq, me) {
        let state = Message::State {
            request: seq,
            state: Box::new(snapshot(ctx, space, record)?),
        };
        let thread = space::load(ctx.tx, space)?.main_thread;
        queue_body(ctx, space, thread, NAME, rtk_codec::to_vec(&state)?)?;
    }
    Ok(())
}

/// Whether `me` is among the first `ANSWERS` eligible, synchronized members for this request.
/// Ranking by the request's position gives a later request other members to ask.
fn answers(
    roster: &[(DeviceId, PrincipalId)],
    record: &Record,
    eligible: &BTreeSet<PrincipalId>,
    requester: DeviceId,
    request: Seq,
    me: DeviceId,
) -> bool {
    let mut ranked: Vec<_> = roster
        .iter()
        .filter(|(d, p)| {
            *d != requester && eligible.contains(p) && !record.unsynced.contains_key(d)
        })
        .map(|(d, p)| {
            let mut key = request.0.to_be_bytes().to_vec();
            key.extend_from_slice(d.as_bytes());
            (rtk_crypto::sha256(&key), *d, *p)
        })
        .collect();
    ranked.sort();
    let mut seen = BTreeSet::new();
    ranked
        .into_iter()
        .filter(|(_, _, p)| seen.insert(*p))
        .take(ANSWERS)
        .any(|(_, d, _)| d == me)
}

fn snapshot(ctx: &Ctx<'_>, space: SpaceId, record: &Record) -> Result<Snapshot> {
    let call = ctx
        .tx
        .get::<CallSession>(STATE, space.as_bytes())?
        .filter(|s| s.call.is_active())
        .map(|s| Standing {
            announcement: s.announcement,
            call: s.call,
            forwarder: s.forwarder,
            thread: s.thread,
            muted: s.muted,
            recordings: s.recordings,
        });
    Ok(Snapshot {
        call,
        policy: speaking_policy(ctx.tx, space)?,
        unsynced: record.unsynced.clone(),
        since: record.since.clone(),
    })
}

/// `sender` vouches for the state at the request `request`.
#[allow(clippy::too_many_arguments)]
fn vote(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    record: &mut Record,
    sender: PrincipalId,
    request: Seq,
    state: Snapshot,
    seq: Seq,
    at: Timestamp,
) -> Result<()> {
    let waiting = record.unsynced.contains_key(&ctx.inner.device);
    let Some(open) = record
        .open
        .as_mut()
        .filter(|open| open.request == request && open.covers(seq, at))
    else {
        // Holding nothing, this device cannot tell a request that never opened from one it
        // never saw.
        return if waiting {
            Ok(())
        } else {
            Err(Outcome::PolicyDenied.into())
        };
    };
    if !open.eligible.contains(&sender) {
        return Err(Outcome::PolicyDenied.into());
    }
    // A principal's first vote counts.
    if open.votes.contains_key(&sender) {
        return Ok(());
    }
    let digest = data_encoding::HEXLOWER.encode(&rtk_crypto::sha256(&rtk_codec::to_vec(&state)?));
    open.votes.insert(sender, digest.clone());
    open.states.entry(digest.clone()).or_insert(state);
    let agreed = open.votes.values().filter(|d| **d == digest).count();
    if agreed < open.need() {
        return Ok(());
    }
    let device = open.device;
    let agreed = open.states[&digest].clone();
    if !describes_this_group(ctx, space, &agreed)? {
        return Ok(());
    }
    // Complete: the requester holds the state now.
    let me = ctx.inner.device;
    record.open = None;
    if device == me {
        install(ctx, space, agreed, record)?;
    } else {
        record.unsynced.remove(&device);
    }
    Ok(())
}

/// Whether a state is one this group could have: this space's call at the group's epoch over
/// exactly the group's roster. Every receiver judges the same thing, from its own MLS view.
fn describes_this_group(ctx: &mut Ctx<'_>, space: SpaceId, state: &Snapshot) -> Result<bool> {
    let group = with_mls(
        ctx,
        |p, v| Ok(rtk_mls::Group::from_space(space).info(p, v)?),
    )?;
    let devices: BTreeSet<DeviceId> = group.members.iter().map(|m| m.device).collect();
    Ok(state.call.as_ref().is_none_or(|standing| {
        standing.call.space() == space
            && standing.call.epoch() == group.epoch
            && standing.call.roster() == &devices
    }))
}

/// Take the agreed state as this device's own.
fn install(ctx: &mut Ctx<'_>, space: SpaceId, state: Snapshot, record: &mut Record) -> Result<()> {
    match state.call {
        None => ctx.tx.delete(STATE, space.as_bytes())?,
        Some(standing) => save(
            ctx.tx,
            &CallSession {
                announcement: standing.announcement,
                call: standing.call,
                forwarder: standing.forwarder,
                thread: standing.thread,
                offers: BTreeMap::new(),
                answers: BTreeMap::new(),
                muted: standing.muted,
                recordings: standing.recordings,
            },
        )?,
    }
    ctx.tx.put(MODE, space.as_bytes(), &state.policy)?;
    // The policy feeds the label, whose history goes on from the facts installed here.
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    record.unsynced = state.unsynced;
    record.unsynced.remove(&ctx.inner.device);
    record.since = state.since;
    record.asked = None;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::from_bytes([n; 16])
    }
    fn principal(n: u8) -> PrincipalId {
        PrincipalId::from_bytes([n; 16])
    }

    #[test]
    fn a_commit_forgets_removed_devices_waits_for_added_ones_and_ends_the_barrier_in_force() {
        let (c, d, e) = (device(3), device(4), device(5));
        let mut record = Record::default();
        record.unsynced.insert(c, Seq(5));
        record.unsynced.insert(d, Seq(6));
        record.open = Some(Open {
            device: c,
            request: Seq(10),
            at: Timestamp::from_millis(1_000),
            eligible: [principal(1)].into(),
            votes: BTreeMap::new(),
            states: BTreeMap::new(),
        });
        let roster = [(device(1), principal(1)), (d, principal(4))];
        // A commit after the barrier's last position leaves it alone...
        record.membership_changed(
            Seq(10 + POSITIONS + 1),
            Timestamp::from_millis(1_000),
            &roster,
            &[],
            &[],
        );
        assert!(record.open.is_some());
        // ...one inside it ends it; c is removed, d stays and e is waited for from the commit.
        let roster = [roster[0], roster[1], (e, principal(5))];
        record.membership_changed(Seq(11), Timestamp::from_millis(1_000), &roster, &[e], &[c]);
        assert!(record.open.is_none());
        assert_eq!(
            record.unsynced.keys().copied().collect::<Vec<_>>(),
            vec![d, e]
        );
        assert_eq!(record.unsynced[&e], Seq(11));
        // e's principal entered with it, so it vouches for neither; principal 1 vouches for both.
        assert_eq!(
            record.eligible(&roster, e),
            [principal(1), principal(4)].into()
        );
        assert_eq!(record.since[&principal(5)], Seq(11));
    }

    #[test]
    fn a_principal_vouches_only_for_devices_added_after_it_entered_and_while_it_stays() {
        let (a, b, b2, c) = (device(1), device(2), device(12), device(3));
        let mut record = Record::default();
        let at = Timestamp::from_millis(1_000);
        let mut roster = vec![(a, principal(1)), (b, principal(2))];
        record.membership_changed(Seq(5), at, &roster, &[b], &[]);
        // A second device of a principal already present does not move its entry.
        roster.push((b2, principal(2)));
        record.membership_changed(Seq(6), at, &roster, &[b2], &[]);
        assert_eq!(record.since[&principal(2)], Seq(5));
        assert_eq!(
            record.eligible(&roster, b2),
            [principal(1), principal(2)].into()
        );
        assert_eq!(record.eligible(&roster, b), [principal(1)].into());
        // A principal that leaves and comes back entered again, after c's commit.
        roster.push((c, principal(3)));
        record.membership_changed(Seq(7), at, &roster, &[c], &[]);
        roster.retain(|(_, p)| *p != principal(2));
        record.membership_changed(Seq(8), at, &roster, &[], &[b, b2]);
        assert!(!record.since.contains_key(&principal(2)));
        let b3 = device(22);
        roster.push((b3, principal(2)));
        record.membership_changed(Seq(9), at, &roster, &[b3], &[]);
        assert_eq!(record.eligible(&roster, c), [principal(1)].into());
        // Two devices of new principals added by one commit do not vouch for each other.
        let (d, e) = (device(4), device(5));
        roster.extend([(d, principal(4)), (e, principal(5))]);
        record.membership_changed(Seq(10), at, &roster, &[d, e], &[]);
        assert_eq!(
            record.eligible(&roster, d),
            [principal(1), principal(2), principal(3)].into()
        );
        // A device that is not waiting has nobody to vouch for it.
        assert!(record.eligible(&roster, a).is_empty());
    }

    #[test]
    fn the_state_of_a_full_space_whose_members_never_asked_fits_what_a_receiver_accepts() {
        // PRD §15.3 W2: 300 members. Two use calls; the other 298 were admitted one commit at
        // a time and never asked, so every one of them is waiting.
        let at = Timestamp::from_millis(1_000);
        let mut record = Record::default();
        let mut roster = vec![(device(1), principal(1)), (device(2), principal(2))];
        for n in 3..=300u16 {
            let mut id = [0; 16];
            id[..2].copy_from_slice(&n.to_be_bytes());
            let added = DeviceId::from_bytes(id);
            roster.push((added, PrincipalId::from_bytes(id)));
            record.membership_changed(Seq(u64::from(n)), at, &roster, &[added], &[]);
        }
        assert_eq!(record.unsynced.len(), 298);
        let message = Message::State {
            request: Seq(1_000),
            state: Box::new(Snapshot {
                call: None,
                policy: SpeakingPolicy {
                    mode: rtk_calls::machine::SpeakingMode::Hidden,
                    generation: rtk_types::Generation(0),
                },
                unsynced: record.unsynced.clone(),
                since: record.since.clone(),
            }),
        };
        let bytes = rtk_codec::to_vec(&message).unwrap();
        let Message::State { state, .. } =
            rtk_codec::from_slice_with_limits::<Message>(&bytes, LIMITS).unwrap()
        else {
            panic!("a state");
        };
        assert_eq!(state.unsynced, record.unsynced);
        // The last device admitted may be vouched for by everyone admitted before it.
        let last = roster.last().unwrap().0;
        assert_eq!(record.eligible(&roster, last).len(), 299);
    }

    #[test]
    fn three_synchronized_eligible_members_answer_and_the_set_moves_with_the_request() {
        // Devices 1..=8 of principals 1..=6 (principals 2 and 3 each have a second device);
        // device 9 is the requester, device 7 has not synchronized, principal 6 is not eligible.
        let roster: Vec<_> = [
            (1, 1),
            (2, 2),
            (3, 2),
            (4, 3),
            (5, 3),
            (6, 4),
            (7, 5),
            (8, 6),
            (9, 7),
        ]
        .map(|(d, p)| (device(d), principal(p)))
        .to_vec();
        let eligible: BTreeSet<_> = (1..=5).map(principal).collect();
        let mut record = Record::default();
        record.unsynced.insert(device(7), Seq(1));
        let answering = |request: u64| -> Vec<DeviceId> {
            (1..=9)
                .map(device)
                .filter(|me| answers(&roster, &record, &eligible, device(9), Seq(request), *me))
                .collect()
        };
        let mut ever = BTreeSet::new();
        for request in 1..200 {
            let chosen = answering(request);
            // Three of them, each of a different principal, none of the excluded.
            assert_eq!(chosen.len(), 3, "request {request}");
            let owners: BTreeSet<_> = chosen
                .iter()
                .map(|d| roster.iter().find(|(x, _)| x == d).unwrap().1)
                .collect();
            assert_eq!(owners.len(), 3);
            assert!(
                chosen
                    .iter()
                    .all(|d| ![device(7), device(8), device(9)].contains(d))
            );
            // The same request picks the same members everywhere.
            assert_eq!(chosen, answering(request));
            ever.extend(chosen);
        }
        // A later request asks other members: every eligible, synchronized device is asked.
        assert_eq!(ever, (1..=6).map(device).collect::<BTreeSet<_>>());
    }
}
