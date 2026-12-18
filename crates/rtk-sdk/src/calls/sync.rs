//! The call and speaking policy of a device admitted into a space (PRD §6.14).
//!
//! A newcomer has no history (§6.15: team history is `none`), and the call and the speaking
//! policy are order-dependent state, so it takes them with its admission. The committer of the
//! Add releases the Welcome only after the commit was sequenced and merged (`space::Welcome`),
//! so it puts into it, signed, the state as it stands right after that commit. The newcomer
//! already trusts that committer for everything else in its Welcome (the group, the roster, the
//! chain checkpoint); the state adds no party to trust, and every other member checks it:
//!
//! * each member, applying an Add commit, keeps the digest of its own state right after it for
//!   the added device, for as long as that device is in the roster;
//! * the newcomer installs the state from its Welcome and sends its digest to the whole roster
//!   in a sealed control;
//! * a member whose digest for that device and commit differs has evidence that the committer
//!   gave the newcomer a state the group does not hold, and contradicts the space (§7.7), as it
//!   does for any invalid commit.
//!
//! So the newcomer needs no one after its Welcome: it holds the state at once and applies every
//! call control sequenced after its commit like any member. No member other than the committer
//! can give it a state, and a committer that gives it a false one is exposed to every member
//! that holds the state. A committer whose build has no calls hands over none: the newcomer then
//! refuses every call operation with `policy-input-stale` until it is admitted again.
use super::{
    CallSession, MODE, STATE, SpeakingPolicy, authority, queue_body, save, speaking_policy,
};
use crate::{
    Result,
    endpoint::{Ctx, with_mls},
    space::{self, CallHandoff},
};
use rtk_calls::machine::Call;
use rtk_proto::Signed;
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(crate) const NAME: &str = "rtk-sdk.call-handoff/1";
const RECORD: &str = "call-handoff-v1";
/// What a member or a newcomer accepts of a handed-over state or a report of it.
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

/// The newcomer's report: the state it took for its admission at `commit`.
#[derive(Serialize, Deserialize)]
struct Held {
    commit: Seq,
    digest: [u8; 32],
}

#[derive(Default, Serialize, Deserialize)]
struct Record {
    /// This device was admitted without the state (its committer's build has no calls).
    missing: bool,
    /// Devices admitted while this member held the state: the commit that added each, and the
    /// digest of this member's state right after it.
    admitted: BTreeMap<DeviceId, (Seq, [u8; 32])>,
}

fn record(tx: &crate::store::Tx<'_>, space: SpaceId) -> Result<Record> {
    Ok(tx.get(RECORD, space.as_bytes())?.unwrap_or_default())
}
fn store(tx: &crate::store::Tx<'_>, space: SpaceId, record: &Record) -> Result<()> {
    tx.put(RECORD, space.as_bytes(), record)
}

/// This device holds the call state of `space`.
pub(super) fn synchronized(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if record(ctx.tx, space)?.missing {
        Err(Outcome::PolicyInputStale.into())
    } else {
        Ok(())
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
fn digest(state: &Snapshot) -> Result<[u8; 32]> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(state)?))
}

/// A membership commit was applied at `commit`, with its effect on the call: removed devices
/// are forgotten, and each added one is expected to report the state as it stands now.
pub(super) fn commit(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    adds: &[DeviceId],
    removes: &[DeviceId],
) -> Result<()> {
    let mut record = record(ctx.tx, space)?;
    for device in removes {
        record.admitted.remove(device);
    }
    if !adds.is_empty() {
        let digest = digest(&snapshot(ctx, space)?)?;
        record
            .admitted
            .extend(adds.iter().map(|device| (*device, (commit, digest))));
    }
    store(ctx.tx, space, &record)
}

/// The state this committer hands to the device its Add at `commit` admitted: as it stands
/// right after that commit.
pub(super) fn handoff(ctx: &Ctx<'_>, space: SpaceId, commit: Seq) -> Result<Signed<CallHandoff>> {
    let state = rtk_codec::to_vec(&snapshot(ctx, space)?)?;
    Ok(Signed::sign(
        CallHandoff {
            space,
            commit,
            state,
        },
        ctx.inner.keys().signing(),
    )?)
}

/// This device was admitted by the Welcome for the commit at `commit` from the committer whose
/// device key is `committer`: take the state handed over, and report it to every member.
pub(super) fn admitted(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    handoff: Option<&Signed<CallHandoff>>,
    committer: &rtk_crypto::VerifyingKey,
) -> Result<()> {
    // Whatever this device kept from an earlier stay in the space is not the space's state now.
    ctx.tx.delete(STATE, space.as_bytes())?;
    ctx.tx.delete(MODE, space.as_bytes())?;
    let Some(handoff) = handoff else {
        return store(
            ctx.tx,
            space,
            &Record {
                missing: true,
                ..Record::default()
            },
        );
    };
    let handed = handoff.verify(committer)?;
    if handed.space != space || handed.commit != commit {
        return Err(Outcome::HeaderMismatch.into());
    }
    let state: Snapshot = rtk_codec::from_slice_with_limits(&handed.state, LIMITS)?;
    if !describes_this_group(ctx, space, &state)? {
        return Err(Outcome::HeaderMismatch.into());
    }
    let digest = digest(&state)?;
    install(ctx, space, state)?;
    store(ctx.tx, space, &Record::default())?;
    let thread = space::load(ctx.tx, space)?.main_thread;
    queue_body(
        ctx,
        space,
        thread,
        NAME,
        rtk_codec::to_vec(&Held { commit, digest })?,
    )?;
    Ok(())
}

/// Whether a state is one this group could have: this space's call at the group's epoch over
/// exactly the group's roster.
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

fn install(ctx: &mut Ctx<'_>, space: SpaceId, state: Snapshot) -> Result<()> {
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
    // The policy feeds the label, whose history goes on from the facts installed here.
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())
}

/// A newcomer's report of the state it took, sequenced.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let space = annotation.statement.space;
    let device = header.statement.sender_device;
    let held: Held = rtk_codec::from_slice_with_limits(bytes, LIMITS)?;
    authority(ctx, space, sender, device)?;
    let record = record(ctx.tx, space)?;
    match record.admitted.get(&device) {
        // The committer handed this device a state the group does not hold.
        Some((commit, digest)) if *commit == held.commit && *digest != held.digest => {
            space::contradict_with(ctx, space, "call-handoff")
        }
        // The state the group holds, or an admission this member did not see with the state.
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_of_a_full_call_fits_what_a_newcomer_accepts() {
        // PRD §15.3 W2: 300 members, all in the call's roster, every one muted.
        let roster: BTreeSet<DeviceId> = (0..300u16)
            .map(|n| {
                let mut id = [0; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                DeviceId::from_bytes(id)
            })
            .collect();
        let first = *roster.iter().next().unwrap();
        let space = SpaceId::from_bytes([1; 16]);
        let call = Call::start(
            rtk_calls::machine::Authority {
                device: first,
                start: true,
                join: true,
                administer: true,
            },
            rtk_calls::machine::StartCall {
                id: rtk_calls::machine::CallId([2; 16]),
                space,
                roster: roster.clone(),
                epoch: 7,
                bandwidth: rtk_calls::machine::Bandwidth {
                    downlink_bps: 160_000,
                    stream_bps: 80_000,
                },
                mode: rtk_calls::machine::SpeakingMode::Hidden,
            },
        )
        .unwrap();
        let state = Snapshot {
            call: Some(Standing {
                announcement: MessageRef {
                    space,
                    seq: Seq(9),
                    header_digest: rtk_types::HeaderDigest::from_bytes([5; 32]),
                },
                call,
                forwarder: "127.0.0.1:41001".parse().unwrap(),
                thread: ThreadId::from_bytes([3; 16]),
                muted: roster.clone(),
                recordings: BTreeMap::new(),
            }),
            policy: SpeakingPolicy {
                mode: rtk_calls::machine::SpeakingMode::Hidden,
                generation: rtk_types::Generation(0),
            },
        };
        let bytes = rtk_codec::to_vec(&state).unwrap();
        let taken: Snapshot = rtk_codec::from_slice_with_limits(&bytes, LIMITS).unwrap();
        assert_eq!(digest(&taken).unwrap(), digest(&state).unwrap());
    }
}
