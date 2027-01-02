//! The call and speaking-policy state as the space's members agree on it (PRD §6.14, §25 B4): the
//! part a newly admitted device is handed and every state anchor covers ([`crate::newcomer`]).
use super::{CallPhone, CallSession, MODE, STATE, SpeakingPolicy, save, speaking_policy};
use crate::{Result, endpoint::Ctx};
use rtk_calls::machine::Call;
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, SpaceId, ThreadId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    forwarded_by: Option<Box<rtk_calls::service::Logging>>,
    thread: ThreadId,
    muted: BTreeSet<DeviceId>,
    silenced: BTreeSet<PrincipalId>,
    recordings: BTreeMap<DeviceId, rtk_proto::LedgerId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    phones: BTreeMap<DeviceId, CallPhone>,
    checked: Option<Timestamp>,
}

/// The canonical encoding of the call state this device holds in `space`, where calls exist.
pub(crate) fn capture(ctx: &Ctx<'_>, space: SpaceId) -> Result<Option<Vec<u8>>> {
    if super::enabled(ctx, space).is_err() {
        return Ok(None);
    }
    let call = ctx
        .tx
        .get::<CallSession>(STATE, space.as_bytes())?
        .filter(|s| s.call.is_active())
        .map(|s| Standing {
            announcement: s.announcement,
            call: s.call,
            forwarder: s.forwarder,
            forwarded_by: s.forwarded_by,
            thread: s.thread,
            muted: s.muted,
            silenced: s.silenced,
            recordings: s.recordings,
            phones: s.phones,
            checked: s.checked,
        });
    let snapshot = Snapshot {
        call,
        policy: speaking_policy(ctx.tx, space)?,
    };
    Ok(Some(rtk_codec::to_vec(&snapshot)?))
}

/// Replace what this device holds with a handed state, once it describes this group: present
/// exactly where calls exist, and its call this space's, at the group's epoch, over exactly the
/// group's roster.
pub(crate) fn install(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    handed: Option<&[u8]>,
    group: &rtk_mls::GroupSnapshot,
) -> Result<()> {
    ctx.tx.delete(STATE, space.as_bytes())?;
    ctx.tx.delete(MODE, space.as_bytes())?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    let handed = match (super::enabled(ctx, space).is_ok(), handed) {
        (false, None) => return Ok(()),
        (true, Some(handed)) => handed,
        _ => return Err(Outcome::HeaderMismatch.into()),
    };
    let state: Snapshot = rtk_codec::from_slice_with_limits(
        handed,
        rtk_codec::Limits {
            max_size: 128 * 1024,
            max_depth: 16,
            max_seq_len: 4096,
        },
    )?;
    if let Some(standing) = state.call {
        let members = crate::chain::placed(ctx.tx, space, &group.members)?;
        let devices: BTreeSet<DeviceId> = members.iter().map(|m| m.device).collect();
        if let Some(logging) = &standing.forwarded_by {
            logging
                .verify(standing.forwarder.ip())
                .map_err(super::error)?;
        }
        if standing.call.space() != space
            || standing.call.epoch() != group.epoch
            || standing.call.roster() != &devices
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        save(
            ctx.tx,
            &CallSession {
                announcement: standing.announcement,
                call: standing.call,
                forwarder: standing.forwarder,
                forwarded_by: standing.forwarded_by,
                thread: standing.thread,
                offers: BTreeMap::new(),
                answers: BTreeMap::new(),
                muted: standing.muted,
                silenced: standing.silenced,
                recordings: standing.recordings,
                phones: standing.phones,
                checked: standing.checked,
                own: None,
            },
        )?;
    }
    ctx.tx.put(MODE, space.as_bytes(), &state.policy)
}

/// Test support: `handed` with another speaking policy.
#[cfg(feature = "test-support")]
pub(crate) fn falsified(handed: Option<&[u8]>, policy: SpeakingPolicy) -> Result<Option<Vec<u8>>> {
    handed
        .map(|handed| {
            let mut state: Snapshot = rtk_codec::from_slice(handed)?;
            state.policy = policy;
            Ok(rtk_codec::to_vec(&state)?)
        })
        .transpose()
}
