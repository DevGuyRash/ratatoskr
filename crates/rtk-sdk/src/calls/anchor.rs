//! Call-state agreement for devices admitted into a space (PRD §6.14, §7.7, §25 B4).
//!
//! A newcomer has no history (§6.15: team history is \`none\`), and the call and the speaking
//! policy are order-dependent state, so it starts from the state its committer hands it in the
//! Welcome and checks that state against what the members already hold. The members' agreement is
//! fixed at epoch boundaries: the broker sequences a sealed message only in the epoch it was framed
//! in, so once the commit that starts epoch \`k\` is sequenced, nothing can change the state *at the
//! start of epoch k* any more. Every member stores the digest of that state when it applies the
//! commit, and an *anchor* is a sealed control framed in epoch \`k\` naming \`k\` and that digest:
//!
//! * the committer of an Add seals the state as it stands right after the Add, signed, under an
//!   exporter key of the new epoch (the broker relays the Welcome but cannot read it), sends an
//!   anchor for that epoch, and releases the Welcome only once an anchor of that epoch or later
//!   is sequenced;
//! * the newcomer installs the handed state provisionally, applies every later control like any
//!   member, refuses call operations with \`policy-input-stale\`, and is synchronized at the first
//!   anchor of an epoch whose start state it holds, when the digests agree;
//! * every receiver that holds the state checks every anchor of the current epoch: a digest that
//!   differs from its own moves the space to \`contradicted\`, as an invalid signed commit does, and
//!   the message naming its signer is kept. A newcomer handed a state that differs from the one
//!   the anchor names likewise stops at two conflicting signed statements, and holds neither.
//!
//! So nobody adopts one member's word about the state when another member holds it: a false
//! handoff or a false anchor halts at the first honest receiver instead of diverging. Calls exist
//! only in spaces that require \`call.sframe\`, so every committer there holds the state.
use super::{CallSession, MODE, STATE, SpeakingPolicy, queue_body, save, speaking_policy};
use crate::{OutboxId, Result, endpoint::Ctx, endpoint::with_mls, space};
use rtk_calls::machine::Call;
use rtk_crypto::{AeadKey, AeadNonce, KeyClass, StatementClass};
use rtk_proto::Signed;
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};
use zeroize::Zeroizing;

pub(crate) const NAME: &str = "rtk-sdk.call-anchor/1";
const RECORD: &str = "call-anchor-v1";
/// What a receiver accepts of a handed state or an anchor.
const LIMITS: rtk_codec::Limits = rtk_codec::Limits {
    max_size: 128 * 1024,
    max_depth: 16,
    max_seq_len: 4096,
};

/// Everything that decides whether a later control is valid, and no one's SDP: negotiation
/// belongs to the owner and the participants, and a newcomer takes no part in it.
#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    call: Option<Standing>,
    policy: SpeakingPolicy,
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

/// The call and speaking-policy state right after the Add commit at \`commit\`, for the device it
/// admitted, signed by the committer. \`state\` is the canonical encoding of the snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CallHandoff {
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
    #[serde(with = "serde_bytes")]
    state: Vec<u8>,
}
impl rtk_proto::Statement for CallHandoff {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.call-handoff", KeyClass::Device)
    }
}

/// The body of an anchor: the digest of the call state at the start of \`epoch\`.
#[derive(Serialize, Deserialize)]
struct Anchor {
    epoch: u64,
    digest: [u8; 32],
}

/// How far this device's call state can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Holding {
    /// It holds the state every member derives, and checks anchors against it.
    Synchronized,
    /// It holds the state its committer handed it, which no anchor has confirmed yet.
    Provisional,
    /// It missed call input (a stale-bundle import): it neither checks anchors nor runs calls.
    Lost,
}

#[derive(Clone, Serialize, Deserialize)]
struct Record {
    holding: Holding,
    /// The current epoch and the digest of the call state at its start, once a commit set it.
    start: Option<(u64, [u8; 32])>,
    /// The latest epoch an anchor confirmed here.
    anchored: Option<u64>,
    /// This device's latest anchor.
    queued: Option<OutboxId>,
}
impl Default for Record {
    /// A space this device created, or held before this record existed.
    fn default() -> Self {
        Self {
            holding: Holding::Synchronized,
            start: None,
            anchored: None,
            queued: None,
        }
    }
}

fn record(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Record> {
    Ok(tx.get(RECORD, space.as_bytes())?.unwrap_or_default())
}
fn store(tx: &crate::store::Tx<'_>, space: SpaceId, record: &Record) -> Result<()> {
    tx.put(RECORD, space.as_bytes(), record)
}

/// This device holds the call state of \`space\` as every member does.
pub(crate) fn synchronized(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if record(ctx.tx, space)?.holding == Holding::Synchronized {
        Ok(())
    } else {
        Err(Outcome::PolicyInputStale.into())
    }
}

fn snapshot(ctx: &Ctx<'_>, space: SpaceId) -> Result<Snapshot> {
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
    })
}
fn digest(snapshot: &Snapshot) -> Result<[u8; 32]> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(snapshot)?))
}
fn epoch(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<u64> {
    with_mls(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).info(p, v)?.epoch)
    })
}

/// A commit was applied: the state now is the state at the start of the new epoch.
pub(crate) fn epoch_started(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if super::enabled(ctx, space).is_err() {
        return Ok(());
    }
    let mut record = record(ctx.tx, space)?;
    record.start = Some((epoch(ctx, space)?, digest(&snapshot(ctx, space)?)?));
    store(ctx.tx, space, &record)
}

/// A call control or authority change was applied history-only: this device no longer holds
/// what the members hold.
pub(crate) fn lost(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if super::enabled(ctx, space).is_err() {
        return Ok(());
    }
    let mut record = record(ctx.tx, space)?;
    record.holding = Holding::Lost;
    store(ctx.tx, space, &record)
}

fn handoff_key(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
) -> Result<(AeadKey, Vec<u8>)> {
    let context = rtk_codec::to_vec(&(commit, newcomer))?;
    let secret = with_mls(ctx, |p, v| {
        Ok(rtk_mls::Group::from_space(space).export_secret(
            p,
            rtk_mls::ExporterPurpose::CallHandoff,
            &context,
            v,
        )?)
    })?;
    let bytes: [u8; 32] = secret
        .as_bytes()
        .try_into()
        .map_err(|_| crate::store::corrupt("call handoff key"))?;
    Ok((AeadKey::from_bytes(Zeroizing::new(bytes)), context))
}

/// The committer of the Add at \`commit\`, right after merging it: seal the state for \`newcomer\`
/// and anchor the new epoch. The Welcome carries the sealed state.
pub(crate) fn handoff(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    newcomer: DeviceId,
) -> Result<Vec<u8>> {
    #[allow(unused_mut)]
    let mut state = snapshot(ctx, space)?;
    #[cfg(feature = "test-support")]
    if let Some(policy) = ctx.tx.get(FALSIFIED, space.as_bytes())? {
        state.policy = policy;
    }
    let signed = Signed::sign(
        CallHandoff {
            space,
            commit,
            newcomer,
            state: rtk_codec::to_vec(&state)?,
        },
        ctx.inner.keys().signing(),
    )?;
    let (key, aad) = handoff_key(ctx, space, commit, newcomer)?;
    let sealed = key
        .seal(&AeadNonce::ZERO, &aad, &rtk_codec::to_vec(&signed)?)
        .map_err(|_| crate::store::corrupt("call handoff seal"))?;
    queue_anchor(ctx, space)?;
    Ok(sealed)
}

/// Where a test lies about the state it hands newcomers (the speaking policy it names).
#[cfg(feature = "test-support")]
const FALSIFIED: &str = "call-handoff-falsified-v1";
#[cfg(feature = "test-support")]
pub(crate) fn falsify(ctx: &Ctx<'_>, space: SpaceId, policy: SpeakingPolicy) -> Result<()> {
    ctx.tx.put(FALSIFIED, space.as_bytes(), &policy)
}

fn queue_anchor(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let mut record = record(ctx.tx, space)?;
    let current = epoch(ctx, space)?;
    // Only a device that holds the members' state at the start of this epoch can vouch for it.
    let Some((start, digest)) = record.start.filter(|(e, _)| *e == current) else {
        return Ok(());
    };
    if record.holding != Holding::Synchronized {
        return Ok(());
    }
    let thread = space::load(ctx.tx, space)?.main_thread;
    let body = rtk_codec::to_vec(&Anchor {
        epoch: start,
        digest,
    })?;
    record.queued = Some(queue_body(ctx, space, thread, NAME, body)?);
    store(ctx.tx, space, &record)
}

/// Whether the Welcome of a device that joins at \`joined\` may go out: an anchor of that epoch or
/// a later one is sequenced. If none is and this device's last one is no longer on its way (the
/// epoch moved on before it was sequenced), it anchors the current epoch again.
pub(crate) fn released(ctx: &mut Ctx<'_>, space: SpaceId, joined: u64) -> Result<()> {
    let record = record(ctx.tx, space)?;
    if record.anchored.is_some_and(|a| a >= joined) {
        return Ok(());
    }
    let in_flight = match record.queued {
        Some(id) => crate::outbox::load(ctx.tx, id)?.is_some_and(|entry| {
            matches!(
                entry.state,
                crate::outbox::EntryState::Queued | crate::outbox::EntryState::Prepared { .. }
            )
        }),
        None => false,
    };
    if !in_flight {
        queue_anchor(ctx, space)?;
    }
    Err(Outcome::PolicyInputStale.into())
}

/// This device joined \`space\` through the Welcome of the Add at \`commit\` (framed in the epoch
/// before \`joined\`), signed by \`committer\`: install the state it hands, provisionally.
pub(crate) fn admitted(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    joined: u64,
    sealed: Option<&[u8]>,
    committer: &rtk_crypto::VerifyingKey,
) -> Result<()> {
    // Whatever this device kept from an earlier stay in the space is not the space's state now.
    ctx.tx.delete(STATE, space.as_bytes())?;
    ctx.tx.delete(MODE, space.as_bytes())?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    if super::enabled(ctx, space).is_err() {
        // No calls here: there is no state to hold.
        return store(ctx.tx, space, &Record::default());
    }
    let sealed = sealed.ok_or(Outcome::Malformed)?;
    let me = ctx.inner.device;
    let (key, aad) = handoff_key(ctx, space, commit, me)?;
    let opened = key
        .open(&AeadNonce::ZERO, &aad, sealed)
        .map_err(|_| Outcome::HeaderMismatch)?;
    let signed: Signed<CallHandoff> = rtk_codec::from_slice_with_limits(&opened, LIMITS)?;
    let handoff = signed
        .verify(committer)
        .map_err(|_| Outcome::HeaderMismatch)?;
    if handoff.space != space || handoff.commit != commit || handoff.newcomer != me {
        return Err(Outcome::HeaderMismatch.into());
    }
    let state: Snapshot = rtk_codec::from_slice_with_limits(&handoff.state, LIMITS)?;
    if !describes_this_group(ctx, space, &state)? {
        return Err(Outcome::HeaderMismatch.into());
    }
    let start = (joined, digest(&state)?);
    if let Some(standing) = state.call {
        save(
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
        )?;
    }
    ctx.tx.put(MODE, space.as_bytes(), &state.policy)?;
    store(
        ctx.tx,
        space,
        &Record {
            holding: Holding::Provisional,
            start: Some(start),
            anchored: None,
            queued: None,
        },
    )
}

/// Whether a handed state is one this group could have: this space's call at the group's epoch
/// over exactly the group's roster.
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

/// A sequenced anchor from \`sender\`. A void anchor is an item error; a false one contradicts the
/// space here, and the message that carried it stays as the evidence naming its signer.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let space = annotation.statement.space;
    super::enabled(ctx, space)?;
    let anchor: Anchor = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    let roster = space::roster(ctx, space)?;
    let audience = roster.iter().map(|m| m.principal).collect();
    if header.statement.audience != rtk_proto::Audience::Principals(audience) {
        return Err(Outcome::PolicyDenied.into());
    }
    let device = header.statement.sender_device;
    if !roster
        .iter()
        .any(|m| m.device == device && m.principal == sender)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let mut record = record(ctx.tx, space)?;
    // An anchor names the epoch it was framed in; one this device holds no start for says
    // nothing it can check.
    let Some((start, digest)) = record.start else {
        return Err(Outcome::PolicyInputStale.into());
    };
    if anchor.epoch != start || start != epoch(ctx, space)? {
        return Err(Outcome::EpochStale.into());
    }
    match record.holding {
        Holding::Lost => return Err(Outcome::PolicyInputStale.into()),
        _ if anchor.digest != digest => {
            return space::contradict_with(ctx, space, "call-anchor");
        }
        Holding::Provisional | Holding::Synchronized => {
            record.holding = Holding::Synchronized;
            record.anchored = record.anchored.max(Some(start));
        }
    }
    store(ctx.tx, space, &record)
}
