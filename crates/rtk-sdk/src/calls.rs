//! Sequenced call control, roster tracking and the MLS exporter handoff (PRD §6.14, §25 B4,
//! Appendix A). Call controls are sealed messages in the space's own total order, so every
//! member derives the same call state. One current call per space bounds the live signaling.
//! Media keys are derived inside the endpoint transaction and are never stored.
//!
//! Whatever decides call state is judged at a sequenced position by inputs every member holds:
//! rights lapse, a starter leaves and a starter that no longer answers is given up on at the next
//! commit or call control, by the time the sequencer gave it. What this device itself may send at
//! any moment is a local question ([`Endpoint::call_standing`]) and never waits for the sequencer.
use crate::{
    Compose, Endpoint, OutboxId, Result, SdkError,
    endpoint::{Ctx, with_mls},
    space,
    store::Tx,
};
use rtk_calls::{
    keys::EpochKeys,
    machine::{
        Authority, Bandwidth, Call, CallId, SendProfile, SpeakingMode, StartCall, StreamInstance,
    },
    signaling::{Sdp, offer_profile},
};
use rtk_policy::Right;
use rtk_proto::{ControlPayload, Payload};
use rtk_types::{
    DeviceId, DurationMs, Generation, HasOutcome, MessageRef, OperatingParty, Outcome, PrincipalId,
    ProposalId, SpaceId, ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(crate) const CONTROL: &str = "rtk-sdk.call/1";
const STATE: &str = "call-session-v1";
const RESERVED: &str = "call-stream-reservation-v1";
const MODE: &str = "call-speaking-mode-v1";
pub(crate) mod snapshot;
/// How long, in sequenced time, a starter has to answer that it still serves its call before the
/// others may end it.
pub const SERVING_ANSWER: DurationMs = DurationMs::from_secs(30);

/// One sealed call control. Every variant is re-authorized at each receiver against the
/// authenticated MLS roster and the current sequenced rights, never trusted from the sender.
#[derive(Clone, Serialize, Deserialize)]
pub enum CallCommand {
    /// Announce a call. `id` is only a nonce: the call's identity (and so its media key
    /// context) also binds the sequenced announcement. `forwarder` is the address of the call's
    /// forwarder, and `forwarded_by` who runs it if the starter's own daemon does not.
    Start {
        id: CallId,
        forwarder: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        forwarded_by: Option<Box<rtk_calls::service::Logging>>,
        bandwidth: Bandwidth,
        mode: SpeakingMode,
    },
    /// Join with a freshly reserved stream and the endpoint's SDP offer.
    Join {
        announcement: MessageRef,
        epoch: u64,
        stream: StreamInstance,
        offer: Sdp,
    },
    /// The owner's forwarder answer for the device's current stream.
    Answer {
        announcement: MessageRef,
        device: DeviceId,
        stream: StreamInstance,
        sdp: Sdp,
    },
    Leave {
        announcement: MessageRef,
    },
    End {
        announcement: MessageRef,
    },
    Mute {
        announcement: MessageRef,
        device: DeviceId,
        muted: bool,
    },
    /// The space's visible-or-hidden speaking policy, compare-and-set on its generation.
    SpeakingMode {
        generation: Generation,
        mode: SpeakingMode,
    },
    /// Start a declared, ledgered recording at the sender's own endpoint.
    Record(Box<CallRecordingProof>),
    /// Ask the starter whether it still serves the call. Left unanswered for
    /// [`SERVING_ANSWER`], the call may be ended by whoever could ask.
    Check {
        announcement: MessageRef,
    },
    /// The starter still serves the call. Like every call control it also settles, at its place in
    /// the order, whose right to be in the call has lapsed.
    Serving {
        announcement: MessageRef,
    },
    /// The sender's participation carries a telephone (§17.6 "Phone: voice"): from here on its voice
    /// is `caller`'s, who is no member of the space, and what the others say reaches that telephone.
    Phone {
        announcement: MessageRef,
        /// The platform account, as the bridge vouches for it.
        caller: String,
    },
}
impl CallCommand {
    /// Whether the control tells its readers nothing but that the sender leaves, ends, mutes or
    /// still serves a call they know of. It may then precede this member's confirmation of a
    /// larger audience (§4.3) and a comparison the space waits for (§7.7): waiting would only keep
    /// it in a call it left.
    fn without_content(&self) -> bool {
        matches!(
            self,
            Self::Leave { .. }
                | Self::End { .. }
                | Self::Mute { .. }
                | Self::Check { .. }
                | Self::Serving { .. }
        )
    }
}
/// [`CallCommand::without_content`] of a sealed control's body.
pub(crate) fn without_content(name: &str, body: &[u8]) -> bool {
    name == CONTROL && decode(body).is_ok_and(|command| command.without_content())
}
/// Whether the call control in `body` ends the call, silences somebody or changes how anybody may
/// speak.
pub(crate) fn takes_away(body: &[u8]) -> bool {
    decode(body).is_ok_and(|command| {
        matches!(
            command,
            CallCommand::End { .. } | CallCommand::Mute { .. } | CallCommand::SpeakingMode { .. }
        )
    })
}
/// The call and the speaking policy of `space` as this device holds them, its media negotiation
/// included, to go back to ([`restore`]).
pub(crate) type Kept = (Option<CallSession>, Option<SpeakingPolicy>);
pub(crate) fn kept(tx: &Tx<'_>, space: SpaceId) -> Result<Kept> {
    Ok((
        tx.get(STATE, space.as_bytes())?,
        tx.get(MODE, space.as_bytes())?,
    ))
}
pub(crate) fn restore(tx: &Tx<'_>, space: SpaceId, (call, mode): &Kept) -> Result<()> {
    match call {
        Some(call) => save(tx, call)?,
        None => tx.delete(STATE, space.as_bytes())?,
    }
    match mode {
        Some(mode) => tx.put(MODE, space.as_bytes(), mode)?,
        None => tx.delete(MODE, space.as_bytes())?,
    }
    tx.delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())
}
pub(crate) fn decode(bytes: &[u8]) -> Result<CallCommand> {
    Ok(rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: 128 * 1024,
            max_depth: 16,
            max_seq_len: 4096,
        },
    )?)
}

/// What a person reads of a call control that everyone in the space is told of (§6.14): that a
/// call started and who else forwards it, that a member records it, and that a telephone joined it. The message itself is the
/// reference `call.join` takes. Every other call control only moves the call's state.
pub fn announcement(payload: &Payload) -> Option<Cow<'static, str>> {
    let Payload::Control(ControlPayload::Domain { name, body }) = payload else {
        return None;
    };
    if name != CONTROL {
        return None;
    }
    Some(match decode(body).ok()? {
        CallCommand::Start {
            forwarded_by: Some(operator),
            ..
        } => format!(
            "started a call that {} forwards: they see which devices join, their network addresses and when they send, and hear nothing. {}", operator.operator(), operator.description()
        )
        .into(),
        CallCommand::Start { .. } => "started a call".into(),
        CallCommand::Record(_) => "started recording the call".into(),
        CallCommand::Phone { .. } => {
            "brought a telephone into the call: its provider and the carriers hear everything said"
                .into()
        }
        _ => return None,
    })
}

/// What this device may do in a call now, by its own clock and the space as it holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CallStanding {
    /// It is heard.
    Speaking,
    /// It muted itself or was muted.
    Muted,
    /// It hears the others, but what it says would reach members a message of its own may not
    /// reach yet: the pre-send rule holds it (§4.3, §7.5), or the space was not verified recently
    /// enough (§7.7).
    Listening {
        outcome: Outcome,
        /// The proposal whose confirmation releases it, when a human's is awaited.
        proposal: Option<ProposalId>,
    },
    /// It is not in the call, or its right to be there has ended (§12.1).
    Out(Outcome),
    /// This device sends nothing in the space, neither its own media nor other members' (§7.7).
    Stopped(Outcome),
}

/// Somebody on a telephone, whom a bridge's participation carries (§6.14, §17.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallPhone {
    /// The account as the bridge asserts it: whoever holds that telephone, and nobody's word but
    /// the bridge's.
    pub caller: String,
    /// Who hears the call on the way to the telephone, from the bridge's own declared destination:
    /// the provider and the carriers, and who operates the bridge and its infrastructure.
    pub heard_by: String,
}
/// The longest account name a bridge may give a telephone.
const MAX_CALLER: usize = 128;

/// The current call of a space, as every member derives it. Its devices go by their places in the
/// space: two people can have one device number, and each has its own voice and keys.
#[derive(Clone, Serialize, Deserialize)]
pub struct CallSession {
    pub announcement: MessageRef,
    pub call: Call,
    pub forwarder: SocketAddr,
    /// Who runs the forwarder, by its signed statement, if the starter's own daemon does not. They
    /// see who connects, from where and when packets flow (§3.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_by: Option<Box<rtk_calls::service::Logging>>,
    pub thread: ThreadId,
    pub offers: BTreeMap<DeviceId, Sdp>,
    pub answers: BTreeMap<DeviceId, Sdp>,
    pub muted: BTreeSet<DeviceId>,
    /// Who was muted by an administrator: they do not unmute themselves, and are muted again
    /// when they come back, until an administrator lets them speak or the call is over.
    pub silenced: BTreeSet<PrincipalId>,
    /// Devices recording, each with its disclosure-ledger entry.
    pub recordings: BTreeMap<DeviceId, rtk_proto::LedgerId>,
    /// Participants that carry a telephone.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub phones: BTreeMap<DeviceId, CallPhone>,
    /// When a member asked the starter whether it still serves the call, until it answers.
    pub checked: Option<Timestamp>,
    /// This device's own place, which each reading fills in and nothing stores.
    #[serde(skip)]
    own: Option<DeviceId>,
}
impl CallSession {
    /// Whether `place` is this device's own in the space of the call.
    pub fn is_own(&self, place: DeviceId) -> bool {
        self.own == Some(place)
    }
    /// The stream this device takes part with.
    pub fn own_stream(&self) -> Option<StreamInstance> {
        self.call.participants().get(&self.own?).copied()
    }
    /// Whether this device carries a telephone in the call.
    pub fn has_own_phone(&self) -> bool {
        self.own.is_some_and(|own| self.phones.contains_key(&own))
    }
    /// Whether this device runs the call.
    pub fn is_owner(&self) -> bool {
        self.is_own(self.call.owner())
    }
    /// This device's own place in the space of the call.
    pub fn own_place(&self) -> Option<DeviceId> {
        self.own
    }
    /// What this build can claim about the call's media (PRD §6.14, §22.3): its transport has
    /// no §22.4 review record, so every call is `unreviewed`, which surfaces label "unproven in
    /// this build". Nothing a call does upgrades it.
    pub fn assurance(&self) -> rtk_types::EvidenceStatus {
        rtk_calls::ASSURANCE
    }
    /// Signaling and moderation belong to one participation; erase them with it.
    fn retire(&mut self, device: DeviceId) {
        self.offers.remove(&device);
        self.answers.remove(&device);
        self.muted.remove(&device);
        self.recordings.remove(&device);
        self.phones.remove(&device);
    }
    fn retire_all(&mut self) {
        self.offers.clear();
        self.answers.clear();
        self.muted.clear();
        self.recordings.clear();
        self.phones.clear();
        self.checked = None;
    }
    /// Whether the starter left a question unanswered for so long, at `at`, that the call is
    /// given up on.
    pub fn abandoned(&self, at: Timestamp) -> bool {
        self.checked
            .is_some_and(|asked| at.saturating_since(asked) >= SERVING_ANSWER)
    }
    fn retain_participants(&mut self) {
        let participants = self.call.participants();
        self.offers.retain(|d, _| participants.contains_key(d));
        self.answers.retain(|d, _| participants.contains_key(d));
        self.muted.retain(|d| participants.contains_key(d));
        self.recordings.retain(|d, _| participants.contains_key(d));
        self.phones.retain(|d, _| participants.contains_key(d));
    }
}

/// The space's speaking-activity policy. Hidden until a `space:admin` selects visible.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct SpeakingPolicy {
    pub mode: SpeakingMode,
    pub generation: Generation,
}
fn speaking_policy(tx: &Tx<'_>, space: SpaceId) -> Result<SpeakingPolicy> {
    Ok(tx.get(MODE, space.as_bytes())?.unwrap_or(SpeakingPolicy {
        mode: SpeakingMode::Hidden,
        generation: Generation(0),
    }))
}

fn error(e: rtk_calls::Error) -> SdkError {
    e.outcome().into()
}
fn load(tx: &Tx<'_>, space: SpaceId) -> Result<CallSession> {
    tx.get(STATE, space.as_bytes())?
        .ok_or(Outcome::NotFound.into())
}
fn save(tx: &Tx<'_>, state: &CallSession) -> Result<()> {
    tx.put(STATE, state.call.space().as_bytes(), state)
}
/// A call that ended wakes nobody any more: what is left of its announcement is history.
fn ended(tx: &Tx<'_>, state: &mut CallSession) -> Result<()> {
    state.retire_all();
    if let Some(mut entry) = crate::dispatch::inbox_entry(tx, state.announcement)?
        && entry.state == crate::InboxState::Pending
    {
        entry.state = crate::InboxState::InboxOnly;
        crate::dispatch::store_entry(tx, &entry)?;
    }
    Ok(())
}
fn reference(state: &CallSession, expected: MessageRef) -> Result<()> {
    if state.announcement != expected {
        return Err(Outcome::TargetMismatch.into());
    }
    Ok(())
}
/// What `device` of `principal` may do in the call, from the roster and the current rights.
fn authority(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    principal: PrincipalId,
    device: DeviceId,
) -> Result<Authority> {
    let record = space::load(ctx.tx, space)?;
    if !space::roster(ctx, space)?
        .iter()
        .any(|m| m.device == device && m.principal == principal)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    let may = |right: &str| crate::authority::may(ctx, &record, principal, &Right::new(right)?);
    Ok(Authority {
        device: crate::chain::slot(ctx.tx, space, principal, device)?,
        start: may("call:start")?,
        join: may("call:join")?,
        administer: may("space:admin")?,
    })
}

/// A sequenced membership change, once the space's record holds it: the call roster follows each
/// MLS commit as it is applied, so every member advances it at the same point of the order.
/// Departed devices lose their participation here and their media keys at this epoch, as does a
/// device readmitted with a fresh leaf, which may join again. A call whose starter departed or was
/// readmitted ends, and so does the participation of whoever's right to it has lapsed by the
/// commit's sequenced time `at`. `adds` and `removes` are places.
pub(crate) fn commit_applied(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    epoch: u64,
    at: Timestamp,
    adds: &[DeviceId],
    removes: &[DeviceId],
) -> Result<()> {
    let Some(mut state) = ctx.tx.get::<CallSession>(STATE, space.as_bytes())? else {
        return Ok(());
    };
    if !state.call.is_active() || epoch <= state.call.epoch() {
        return Ok(());
    }
    let mut roster = state.call.roster().clone();
    roster.retain(|d| !removes.contains(d));
    roster.extend(adds.iter().copied());
    state.call.update_roster(epoch, roster).map_err(error)?;
    for returned in removes.iter().filter(|d| adds.contains(d)) {
        if *returned == state.call.owner() {
            state.call.close().map_err(error)?;
            break;
        }
        if state.call.participants().contains_key(returned) {
            state.call.leave(*returned).map_err(error)?;
        }
    }
    if state.call.is_active() {
        state.retain_participants();
    } else {
        ended(ctx.tx, &mut state)?;
    }
    save(ctx.tx, &state)?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    let local_now = std::mem::replace(&mut ctx.now, at);
    let lapsed = authority_changed(ctx, space);
    ctx.now = local_now;
    lapsed.map(drop)
}

/// Calls exist only in a space whose members all hold call state, which the space guarantees by
/// requiring `call.sframe` of every leaf (PRD §23.4): elsewhere every call operation, sent or
/// received, is `unsupported-requirement:call.sframe`.
pub(crate) fn enabled(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    let id: rtk_types::CapabilityId = "call.sframe"
        .parse()
        .map_err(|_| SdkError::Invalid("capability id"))?;
    if space::load(ctx.tx, space)?.group.required.contains(&id) {
        crate::withdrawal::require_usable(ctx.tx, [&id])
    } else {
        Err(Outcome::UnsupportedRequirement { id }.into())
    }
}

/// The participants that may no longer be in the call at `ctx.now`: a role or grant that conferred
/// `call:join` was taken away or expired.
fn lapsed(ctx: &mut Ctx<'_>, state: &CallSession) -> Result<Vec<DeviceId>> {
    if !state.call.is_active() || state.call.participants().is_empty() {
        return Ok(Vec::new());
    }
    let space = state.call.space();
    let record = space::load(ctx.tx, space)?;
    let join = Right::new("call:join")?;
    let mut lapsed = Vec::new();
    let roster = space::roster(ctx, space)?;
    for member in crate::chain::placed(ctx.tx, space, &roster)? {
        if state.call.participants().contains_key(&member.device)
            && !crate::authority::may(ctx, &record, member.principal, &join)?
        {
            lapsed.push(member.device);
        }
    }
    Ok(lapsed)
}

/// Whether the starter may no longer hold the call at `ctx.now`: `call:start` was taken away from it
/// or ran out. The space's one call is not its to keep then.
fn forfeited(ctx: &mut Ctx<'_>, state: &CallSession) -> Result<bool> {
    let owner = state.call.owner();
    let space = state.call.space();
    let roster = space::roster(ctx, space)?;
    let Some(starter) = crate::chain::placed(ctx.tx, space, &roster)?
        .into_iter()
        .find(|member| member.device == owner)
    else {
        return Ok(false);
    };
    let record = space::load(ctx.tx, space)?;
    let start = Right::new("call:start")?;
    Ok(!crate::authority::may(
        ctx,
        &record,
        starter.principal,
        &start,
    )?)
}

/// A tightening takes effect at once (§12.2), and a right that ran out ends what it allowed
/// (§12.1): at the sequenced position of any change to what members may do, and of every commit
/// and call control, the devices that may no longer join leave the call, and a call whose starter
/// may start none any more ends.
/// Returns the devices that left here.
pub(crate) fn authority_changed(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Vec<DeviceId>> {
    let Some(mut state) = ctx.tx.get::<CallSession>(STATE, space.as_bytes())? else {
        return Ok(Vec::new());
    };
    if !state.call.is_active() {
        return Ok(Vec::new());
    }
    let left = if forfeited(ctx, &state)? {
        let participants = state.call.participants().keys().copied().collect();
        state.call.close().map_err(error)?;
        ended(ctx.tx, &mut state)?;
        participants
    } else {
        let left = lapsed(ctx, &state)?;
        if left.is_empty() {
            return Ok(left);
        }
        for device in &left {
            state.call.leave(*device).map_err(error)?;
            state.retire(*device);
        }
        left
    };
    save(ctx.tx, &state)?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    Ok(left)
}

/// The space closed: its call ends for everybody in it (§8.4).
pub(crate) fn space_closed(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    let Some(mut state) = ctx.tx.get::<CallSession>(STATE, space.as_bytes())? else {
        return Ok(());
    };
    if state.call.is_active() {
        state.call.close().map_err(error)?;
        ended(ctx.tx, &mut state)?;
        save(ctx.tx, &state)?;
        ctx.tx
            .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    }
    Ok(())
}

/// Apply a sequenced call control, at its sequenced time.
pub(crate) fn receive(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let message = annotation.statement.message_ref();
    let thread = header.statement.thread;
    let device = header.statement.sender_device;
    let at = annotation.statement.delivered_at;
    let command = decode(bytes)?;
    // A control that did not go to the whole roster would leave members with
    // different call states, so every receiver of such a message refuses it.
    let roster = space::roster(ctx, message.space)?
        .iter()
        .map(|m| m.principal)
        .collect();
    if header.statement.audience != rtk_proto::Audience::Principals(roster) {
        return Err(Outcome::PolicyDenied.into());
    }
    enabled(ctx, message.space)?;
    apply(ctx, message, thread, sender, device, command, at)
}

/// Who may ask whether the starter still serves the call, and end it when nobody answers: its
/// participants, and whoever could start another in its place.
fn may_check(state: &CallSession, actor: &Authority) -> bool {
    actor.start || state.call.participants().contains_key(&actor.device)
}

fn apply(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    thread: ThreadId,
    sender: PrincipalId,
    number: DeviceId,
    command: CallCommand,
    at: Timestamp,
) -> Result<()> {
    let active = |tx: &Tx<'_>| -> Result<bool> {
        let state = tx.get::<CallSession>(STATE, message.space.as_bytes())?;
        Ok(state.is_some_and(|state| state.call.is_active()))
    };
    let running = active(ctx.tx)?;
    let lapsed = authority_changed(ctx, message.space)?;
    // The call ended with its starter's right to it, right here.
    let forfeited = running && !active(ctx.tx)?;
    // This guard runs on raw sequenced input as well as the sending path, before writes.
    let actor = authority(ctx, message.space, sender, number)?;
    let device = actor.device;
    let space = message.space;
    match command {
        CallCommand::Start {
            id,
            forwarder,
            forwarded_by,
            bandwidth,
            mode,
        } => {
            if let Some(logging) = &forwarded_by {
                logging.verify(forwarder.ip()).map_err(error)?;
            }
            if forwarder.port() == 0
                || forwarder.ip().is_unspecified()
                || forwarder.ip().is_multicast()
            {
                return Err(Outcome::Malformed.into());
            }
            // Visible speaking is a space choice; a start cannot select it for the space.
            if mode == SpeakingMode::Visible
                && speaking_policy(ctx.tx, space)?.mode == SpeakingMode::Hidden
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if ctx
                .tx
                .get::<CallSession>(STATE, space.as_bytes())?
                .is_some_and(|s| s.call.is_active())
            {
                return Err(Outcome::CasConflict.into());
            }
            let snapshot = with_mls(
                ctx,
                |p, v| Ok(rtk_mls::Group::from_space(space).info(p, v)?),
            )?;
            // The sequenced announcement, not a sender-chosen nonce, makes the exporter
            // context unique even when a hostile sender reuses its nonce.
            let digest = rtk_crypto::sha256(&rtk_codec::to_vec(&(id, message))?);
            let mut unique = [0; 16];
            unique.copy_from_slice(&digest[..16]);
            let roster = crate::chain::placed(ctx.tx, space, &snapshot.members)?;
            let call = Call::start(
                actor,
                StartCall {
                    id: CallId(unique),
                    space,
                    roster: roster.iter().map(|m| m.device).collect(),
                    epoch: snapshot.epoch,
                    bandwidth,
                    mode,
                },
            )
            .map_err(error)?;
            save(
                ctx.tx,
                &CallSession {
                    announcement: message,
                    call,
                    forwarder,
                    forwarded_by,
                    thread,
                    offers: BTreeMap::new(),
                    answers: BTreeMap::new(),
                    muted: BTreeSet::new(),
                    silenced: BTreeSet::new(),
                    recordings: BTreeMap::new(),
                    phones: BTreeMap::new(),
                    checked: None,
                    own: None,
                },
            )?;
            ctx.tx.delete(RESERVED, space.as_bytes())?;
        }
        CallCommand::SpeakingMode { generation, mode } => {
            if !actor.administer {
                return Err(Outcome::PolicyDenied.into());
            }
            let policy = speaking_policy(ctx.tx, space)?;
            if generation != policy.generation {
                return Err(Outcome::CasConflict.into());
            }
            // A change retires every live leg: they were negotiated for the old mode.
            if let Some(mut state) = ctx.tx.get::<CallSession>(STATE, space.as_bytes())?
                && state.call.is_active()
                && state.call.mode() != mode
            {
                state.call.set_speaking_mode(actor, mode).map_err(error)?;
                state.retire_all();
                save(ctx.tx, &state)?;
            }
            let generation = if policy.mode == mode {
                generation
            } else {
                Generation(generation.0.checked_add(1).ok_or(Outcome::Overloaded)?)
            };
            ctx.tx
                .put(MODE, space.as_bytes(), &SpeakingPolicy { mode, generation })?;
        }
        // What settled that has nothing left to say about the call.
        CallCommand::End { announcement }
        | CallCommand::Leave { announcement }
        | CallCommand::Check { announcement }
        | CallCommand::Serving { announcement }
            if forfeited =>
        {
            reference(&load(ctx.tx, space)?, announcement)?;
        }
        command => {
            let mut state = load(ctx.tx, space)?;
            match command {
                CallCommand::Record(proof) => {
                    if !actor.join {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let at = (message.seq, at);
                    record(ctx, &mut state, (sender, number), &proof, at)?;
                }
                CallCommand::Join {
                    announcement,
                    epoch,
                    stream,
                    offer,
                } => {
                    reference(&state, announcement)?;
                    let profile = offer_profile(&state.call, epoch, &offer).map_err(error)?;
                    state
                        .call
                        .join_reserved(actor, profile, stream)
                        .map_err(error)?;
                    state.offers.insert(device, offer);
                    if state.silenced.contains(&sender) {
                        state.muted.insert(device);
                    }
                }
                CallCommand::Answer {
                    announcement,
                    device: target,
                    stream,
                    sdp,
                } => {
                    reference(&state, announcement)?;
                    // Only the owner runs the forwarder, and an answer belongs to exactly
                    // the stream it was computed for, never to a later rejoin.
                    if device != state.call.owner()
                        || state.call.participants().get(&target) != Some(&stream)
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    // Stored only when the joiner's endpoint can parse it, so a poisoned
                    // answer never reaches a process that would fail on it.
                    rtk_calls::media::validate_answer(sdp.as_str(), state.forwarder)
                        .map_err(error)?;
                    state.answers.insert(target, sdp);
                }
                CallCommand::Leave { announcement } => {
                    reference(&state, announcement)?;
                    // A device whose right ran out has just left by that: its own word for it holds.
                    if !lapsed.contains(&device) {
                        state.call.leave(device).map_err(error)?;
                        state.retire(device);
                    }
                }
                CallCommand::End { announcement } => {
                    reference(&state, announcement)?;
                    if state.abandoned(at) && may_check(&state, &actor) {
                        state.call.close().map_err(error)?;
                    } else {
                        state.call.end(actor).map_err(error)?;
                    }
                    ended(ctx.tx, &mut state)?;
                }
                CallCommand::Check { announcement } => {
                    reference(&state, announcement)?;
                    if !state.call.is_active() {
                        return Err(Outcome::TargetUnavailable.into());
                    }
                    if !may_check(&state, &actor) {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    // One question at a time: asking again does not restart the wait.
                    if state.checked.is_some() {
                        return Err(Outcome::CasConflict.into());
                    }
                    state.checked = Some(at);
                }
                CallCommand::Serving { announcement } => {
                    reference(&state, announcement)?;
                    if !state.call.is_active() {
                        return Err(Outcome::TargetUnavailable.into());
                    }
                    if device != state.call.owner() {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    state.checked = None;
                }
                CallCommand::Phone {
                    announcement,
                    caller,
                } => {
                    reference(&state, announcement)?;
                    if !state.call.participants().contains_key(&device)
                        || caller.is_empty()
                        || caller.len() > MAX_CALLER
                        || caller.chars().any(char::is_control)
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let provider = if caller.starts_with("voice:AC") {
                        "Twilio"
                    } else {
                        "Telnyx"
                    };
                    let heard_by = format!(
                        "{} for this call. {}",
                        provider,
                        carrier(ctx, space, (sender, number))?
                    );
                    state.phones.insert(device, CallPhone { caller, heard_by });
                }
                CallCommand::Mute {
                    announcement,
                    device: target,
                    muted,
                } => {
                    reference(&state, announcement)?;
                    if (device != target && !actor.administer)
                        || !state.call.participants().contains_key(&target)
                    {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    let roster = space::roster(ctx, space)?;
                    let whose = crate::chain::placed(ctx.tx, space, &roster)?
                        .into_iter()
                        .find(|member| member.device == target)
                        .ok_or(Outcome::NotAdmitted)?
                        .principal;
                    if muted {
                        state.muted.insert(target);
                        if whose != sender {
                            state.silenced.insert(whose);
                        }
                    } else if state.silenced.contains(&whose) && !actor.administer {
                        return Err(Outcome::PolicyDenied.into());
                    } else {
                        state.silenced.remove(&whose);
                        state.muted.remove(&target);
                    }
                }
                CallCommand::Start { .. } | CallCommand::SpeakingMode { .. } => {
                    return Err(Outcome::Malformed.into());
                }
            }
            save(ctx.tx, &state)?;
        }
    }
    // Speaking policy and recording destinations feed the space label.
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())?;
    Ok(())
}

/// Who hears what `device` puts on a telephone: the voice bridge its plaintext declaration names to
/// the space (§7.5, §17.6). A device that declared none carries no telephone.
fn carrier(ctx: &Ctx<'_>, space: SpaceId, of: (PrincipalId, DeviceId)) -> Result<String> {
    crate::gateway_inventory::records(ctx, space)?
        .into_iter()
        .map(|inventory| inventory.statement.declaration.statement)
        .find(|declaration| (declaration.member, declaration.device) == of)
        .into_iter()
        .flat_map(|declaration| declaration.destinations)
        .find_map(|destination| match destination.kind {
            rtk_labels::inventory::DestinationKind::Bridge { platform, .. }
                if platform == "voice" =>
            {
                let party = |party: Option<rtk_types::OperatingParty>| {
                    // Whoever is not named may be the space's host (§3.4).
                    party.map_or_else(|| "nobody it names".to_owned(), |party| party.to_string())
                };
                match destination.placement {
                    rtk_labels::inventory::Placement::Service {
                        operator,
                        infrastructure,
                    } => Some(format!(
                        "{}; bridge operated by {} on infrastructure of {}",
                        destination.name,
                        party(operator),
                        party(infrastructure)
                    )),
                    rtk_labels::inventory::Placement::EndpointLocal => None,
                }
            }
            _ => None,
        })
        .ok_or(Outcome::PolicyDenied.into())
}

/// `state` as this device is shown it. Never persist what is member-specific here in shared state.
fn shown(ctx: &mut Ctx<'_>, mut state: CallSession) -> Result<CallSession> {
    state.own = Some(crate::chain::own_slot(ctx, state.call.space())?);
    if !state.phones.is_empty() {
        let space = state.call.space();
        let me = ctx.principal()?;
        let roster = space::shown_roster(ctx, space)?;
        let roster = crate::chain::placed(ctx.tx, space, &roster)?;
        let attachments = crate::bridge_approval::standing(ctx, space)?;
        for (device, phone) in &mut state.phones {
            let registration = roster
                .iter()
                .find(|m| m.device == *device)
                .and_then(|member| {
                    attachments
                        .iter()
                        .map(|row| &row.attachment)
                        .find(|a| a.bridge == member.principal && a.platform == "voice")
                        .map(|a| a.registration)
                });
            let allowed = match registration {
                Some(id) => crate::bridge_support::phone_speakers(ctx, space, id, [me].into())?
                    .contains(&me),
                None => false,
            };
            if !allowed {
                phone.heard_by.push_str(
                    ". This telephone cannot hear you without your current voice opt-in.",
                );
            }
        }
    }
    Ok(state)
}

/// What the human confirms: this call, this recorder and this local destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRecordingDecision {
    pub announcement: MessageRef,
    pub recorder: PrincipalId,
    pub destination: rtk_labels::inventory::Destination,
}
/// The recorder's evidence that the recording is consented, declared and ledgered before it
/// starts: the separated ceremony confirmation, its updated plaintext egress declaration, and
/// the signed attempt carrying the disclosure intent. Members judge what it says; whether the
/// device that signed the confirmation may confirm for the recorder is judged by the recorder's
/// endpoint, and by whoever audits it later.
#[derive(Clone, Serialize, Deserialize)]
pub struct CallRecordingProof {
    pub proposal: rtk_proto::Proposal,
    pub confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    pub inventory: rtk_proto::Signed<crate::GatewayInventory>,
    pub event: rtk_proto::AttemptEvent,
}
fn recording_destination(recorder: PrincipalId) -> Result<rtk_labels::inventory::Destination> {
    use rtk_labels::inventory::*;
    let mut d = Destination {
        id: DestinationId([0; 16]),
        name: format!("endpoint recording by {recorder}"),
        kind: DestinationKind::Archive,
        placement: Placement::EndpointLocal,
    };
    d.id = d.expected_id().map_err(|e| SdkError::from(e.outcome()))?;
    Ok(d)
}
/// The consent behind a recording: its human confirmed it, on a device of its own that the org says
/// is separate from the agent's host. The recorder's endpoint requires this before it announces
/// one. It rests on facts members learn at different times (the devices of a principal that are
/// not in the group, their revocations, their postures), so it decides nothing for the others.
fn check_consent(ctx: &Ctx<'_>, proof: &CallRecordingProof) -> Result<()> {
    crate::ceremony::complete_own(
        ctx,
        &proof.proposal,
        &proof.confirmation,
        crate::ceremony::Separation::Required,
    )?;
    Ok(())
}

/// Apply a sequenced recording. That a member records is a fact the others are told: who is shown
/// as recording is judged by the announcement and the sequence alone, signed by the recorder's own
/// device, and never by what a receiver happens to know of it. What each member then books about it
/// is its own.
fn record(
    ctx: &mut Ctx<'_>,
    state: &mut CallSession,
    (sender, device): (PrincipalId, DeviceId),
    proof: &CallRecordingProof,
    (seq, at): (rtk_types::Seq, Timestamp),
) -> Result<()> {
    let space = state.call.space();
    let place = crate::chain::slot(ctx.tx, space, sender, device)?;
    let crate::TypedDecision::CallRecording(decision) = crate::ceremony::decision(&proof.proposal)?
    else {
        return Err(Outcome::PolicyDenied.into());
    };
    if proof.proposal.principal != sender
        || decision.recorder != sender
        || decision.announcement != state.announcement
        || decision.destination != recording_destination(sender)?
        || state.recordings.contains_key(&place)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::ceremony::confirmed_in_form(
        &proof.proposal,
        &proof.confirmation.statement,
        crate::ceremony::worth(ctx, sender, &proof.confirmation.statement, at)?,
        crate::ceremony::Separation::Required,
        at,
    )?;
    let author = crate::state_control::Author::of(&space::roster(ctx, space)?, sender, device)?;
    let attempt = proof.event.record();
    author.made(attempt, sender, attempt.statement.executor)?;
    let intent = proof.event.disclosure().ok_or(Outcome::PolicyDenied)?;
    author.made(intent, sender, intent.statement.actor)?;
    let mut expected = state
        .call
        .record_start(
            place,
            rtk_calls::machine::PlaintextDestination {
                name: decision.destination.name.clone(),
                host_operated: false,
            },
            intent.statement.ledger_id,
            attempt.statement.attempt_id,
            attempt.statement.time,
        )
        .map_err(error)?;
    // What a device signs names its number.
    expected.disclosure.actor = device;
    if intent.statement != expected.disclosure
        || intent.statement.time > at.saturating_add(crate::governance::CLOCK_SKEW)
        || attempt.statement.effect_class != rtk_types::EffectClass::E1
        || attempt.statement.request_id != rtk_types::RequestId::from_bytes(state.call.id().0)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let inventory = &proof.inventory.statement.declaration;
    let declaration = &inventory.statement;
    author.made(&proof.inventory, declaration.member, declaration.device)?;
    author.made(inventory, declaration.member, declaration.device)?;
    if declaration.space != space
        || !declaration.persists_plaintext_to_disk
        || !declaration.destinations.contains(&decision.destination)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    state.recordings.insert(place, intent.statement.ledger_id);
    // The declaration, the label's history and the ledger as this member keeps them.
    ctx.tx.raw().execute_batch("SAVEPOINT call_recording")?;
    let booked = book(ctx, space, sender, seq, proof);
    if booked.is_err() {
        ctx.tx.raw().execute_batch("ROLLBACK TO call_recording")?;
    }
    ctx.tx.raw().execute_batch("RELEASE call_recording")?;
    if let Err(outcome) = crate::receive::verdict(booked)? {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Media,
            "a call recording is not in this device's ledger",
            space,
            seq,
            sender,
            outcome
        );
    }
    Ok(())
}
fn book(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    seq: rtk_types::Seq,
    proof: &CallRecordingProof,
) -> Result<()> {
    crate::gateway_inventory::apply(
        ctx,
        space,
        sender,
        seq,
        &rtk_codec::to_vec(&proof.inventory)?,
    )?;
    crate::label_state::record_event(
        ctx,
        space,
        &rtk_proto::EvidenceEvent::Attempt(Box::new(proof.event.clone())),
    )?;
    let intent = proof.event.disclosure().ok_or(Outcome::PolicyDenied)?;
    crate::effect::record_disclosure(ctx, intent)
}

/// Complete the recording ceremony: build the plaintext declaration, the ledgered attempt and
/// the sealed `Record` control that announces the recording to every participant.
pub(crate) fn confirm_recording(
    ctx: &mut Ctx<'_>,
    pending: rtk_proto::Proposal,
    confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    decision: CallRecordingDecision,
) -> Result<OutboxId> {
    use rtk_proto::*;
    let principal = ctx.principal()?;
    if pending.principal != principal || decision.recorder != principal {
        return Err(Outcome::PolicyDenied.into());
    }
    let state = load(ctx.tx, decision.announcement.space)?;
    reference(&state, decision.announcement)?;
    let existing = crate::gateway_inventory::draft(ctx, state.call.space())?
        .ok_or(Outcome::PolicyInputStale)?;
    let mut declaration = existing.declaration;
    if !declaration.destinations.contains(&decision.destination) {
        declaration.destinations.push(decision.destination.clone());
    }
    declaration.issued_at = ctx.now;
    declaration.persists_plaintext_to_disk = true;
    declaration.policy_generation = space::load(ctx.tx, state.call.space())?.policy.generation;
    let inventory = Signed::sign(
        crate::GatewayInventory {
            declaration: Signed::sign(declaration, ctx.inner.keys().signing())?,
            host_parties: existing.host_parties,
            org_attestation: None,
        },
        ctx.inner.keys().signing(),
    )?;
    let ledger = LedgerId::from_bytes(ctx.random());
    let attempt = rtk_types::AttemptId::from_bytes(ctx.random());
    let mut started = state
        .call
        .record_start(
            crate::chain::own_slot(ctx, state.call.space())?,
            rtk_calls::machine::PlaintextDestination {
                name: decision.destination.name,
                host_operated: false,
            },
            ledger,
            attempt,
            ctx.now,
        )
        .map_err(error)?;
    started.disclosure.actor = ctx.inner.device;
    let record = Signed::sign(
        AttemptRecord {
            attempt_id: attempt,
            effect_id: rtk_types::EffectId::from_bytes(ctx.random()),
            request_id: rtk_types::RequestId::from_bytes(state.call.id().0),
            claim_generation: Generation(0),
            effect_class: rtk_types::EffectClass::E1,
            executor: ctx.inner.device,
            time: ctx.now,
            disclosure_ref: Some(ledger),
            args_commitment: ArgsCommitment([0; 32]),
        },
        ctx.inner.keys().signing(),
    )?;
    let event = AttemptEvent::new(
        record,
        Some(Signed::sign(
            started.disclosure,
            ctx.inner.keys().signing(),
        )?),
        Default::default(),
    )?;
    let proof = CallRecordingProof {
        proposal: pending.clone(),
        confirmation,
        inventory,
        event,
    };
    check_consent(ctx, &proof)?;
    let command = CallCommand::Record(Box::new(proof));
    let outbox = queue_control(
        ctx,
        state.call.space(),
        state.thread,
        &command,
        Wake::none(),
    )?;
    ctx.tx
        .delete(crate::store::kind::PROPOSAL, pending.id.as_bytes())?;
    Ok(outbox)
}

/// Whom a call's start asks to wake, and how urgently (§11.1).
#[derive(Clone, Debug)]
struct Wake {
    level: WakeLevel,
    /// Empty for everyone else in the space.
    targets: BTreeSet<PrincipalId>,
}
impl Wake {
    fn none() -> Self {
        Self {
            level: WakeLevel::None,
            targets: BTreeSet::new(),
        }
    }
}

/// Queue a call control for the whole roster.
fn queue_control(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    command: &CallCommand,
    wake: Wake,
) -> Result<OutboxId> {
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: CONTROL.into(),
            body: rtk_codec::to_vec(command)?,
        }),
    );
    let everyone: BTreeSet<PrincipalId> = space::roster(ctx, space)?
        .iter()
        .map(|m| m.principal)
        .collect();
    compose.wake = wake.level;
    compose.wake_targets = wake.targets;
    if wake.level != WakeLevel::None && compose.wake_targets.is_empty() {
        let me = ctx.principal()?;
        compose.wake_targets = everyone.iter().copied().filter(|p| *p != me).collect();
    }
    if compose.wake_targets.len() > rtk_wake::MAX_WAKE_TARGETS {
        return Err(Outcome::Overloaded.into());
    }
    // Alone in the space there is nobody to wake.
    if compose.wake_targets.is_empty() {
        compose.wake = WakeLevel::None;
    }
    compose.audience = rtk_proto::Audience::Principals(everyone);
    let id = crate::outbox::queue(ctx, compose)?;
    if matches!(command, CallCommand::Start { .. }) {
        ctx.tx.put(crate::outbox::CALL_START, &id.0, &false)?;
    }
    Ok(id)
}

/// `speaking_visible` feeds the label's LR-17 reduction while visible speaking is selected, and
/// while nobody has confirmed what this newly admitted device was told about it (§7.7).
pub(crate) fn label_facts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    facts: &mut rtk_labels::ConfigFacts,
) -> Result<()> {
    let policy = speaking_policy(ctx.tx, space)?.mode;
    let state: Option<CallSession> = ctx.tx.get(STATE, space.as_bytes())?;
    facts.speaking_visible = state
        .filter(|s| s.call.is_active())
        .map_or(policy, |s| s.call.mode())
        == SpeakingMode::Visible
        || (enabled(ctx, space).is_ok()
            && crate::newcomer::confirmation(ctx, space)?
                != crate::newcomer::StateConfirmation::Confirmed);
    Ok(())
}

const FORWARDING: &str = "call-forwarding-prepared";

fn disclose_forwarding(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    id: CallId,
    operator: &OperatingParty,
) -> Result<()> {
    crate::derivation::disclose_locally(
        ctx,
        crate::derivation::LocalDisclosure {
            space,
            path: rtk_proto::DisclosurePath::CallForwarding(id.0),
            recipient_class: rtk_proto::RecipientClass::NamedSink,
            // Only encrypted media and metadata go there, never host-readable content.
            host_operated: false,
            // The connection lasts for this call. Metadata already seen cannot be recalled.
            expiry: None,
            operation: "call-forwarding",
        },
        &id,
        operator,
    )?;
    Ok(())
}

impl Endpoint {
    /// Record possible exposure before opening an external forwarder's control connection
    /// (§6.14, §7.10). Use a fresh nonce for this start only.
    pub async fn prepare_call_forwarder(
        &self,
        space: SpaceId,
        id: CallId,
        operator: OperatingParty,
    ) -> Result<()> {
        self.change_disclosing(move |ctx| {
            ready(ctx, space)?;
            space::require_sendable(&space::load(ctx.tx, space)?)?;
            require_released(ctx, space)?;
            let principal = ctx.principal()?;
            let device = ctx.inner.device;
            if !authority(ctx, space, principal, device)?.start {
                return Err(Outcome::PolicyDenied.into());
            }
            disclose_forwarding(ctx, space, id, &operator)?;
            // One outstanding start per space. A failed connection leaves its possible
            // exposure in the ledger, but the next preparation replaces this reservation.
            ctx.tx.put(FORWARDING, space.as_bytes(), &(id, operator))
        })
        .await
    }

    /// Check a call control against the current state, then queue it for the whole roster.
    /// The preview rolls back: acceptance at the sequencer is the commit point.
    pub async fn call_command(
        &self,
        space: SpaceId,
        thread: ThreadId,
        command: CallCommand,
    ) -> Result<OutboxId> {
        self.queue_call(space, thread, command, Wake::none()).await
    }

    /// Announce a call as [`call_command`](Self::call_command) does, asking to wake `targets` (the
    /// whole space when empty) at `wake`. Starting it needs `call:start`; the wake is granted, or
    /// reduced, by the caller's wake rights and each recipient's own policy like any other (§11).
    pub async fn call_start(
        &self,
        space: SpaceId,
        thread: ThreadId,
        command: CallCommand,
        wake: WakeLevel,
        targets: BTreeSet<PrincipalId>,
    ) -> Result<OutboxId> {
        if !matches!(command, CallCommand::Start { .. })
            || (wake == WakeLevel::None && !targets.is_empty())
        {
            return Err(Outcome::Malformed.into());
        }
        let level = wake;
        self.queue_call(space, thread, command, Wake { level, targets })
            .await
    }

    async fn queue_call(
        &self,
        space: SpaceId,
        thread: ThreadId,
        command: CallCommand,
        wake: Wake,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            ready(ctx, space)?;
            space::require_sendable(&space::load(ctx.tx, space)?)?;
            if !command.without_content() {
                require_released(ctx, space)?;
            }
            if let CallCommand::Record(proof) = &command {
                check_consent(ctx, proof)?;
            }
            ctx.tx.raw().execute_batch("SAVEPOINT call_preview")?;
            let preview = apply(
                ctx,
                MessageRef {
                    space,
                    seq: rtk_types::Seq(u64::MAX),
                    header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
                },
                thread,
                ctx.principal()?,
                ctx.inner.device,
                command.clone(),
                ctx.now,
            );
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO call_preview; RELEASE call_preview")?;
            preview?;
            if let CallCommand::Start {
                id,
                forwarded_by: Some(operator),
                ..
            } = &command
            {
                let operator = operator.operator();
                let prepared: Option<(CallId, OperatingParty)> =
                    ctx.tx.get(FORWARDING, space.as_bytes())?;
                if prepared
                    .as_ref()
                    .is_some_and(|(nonce, party)| nonce == id && party == operator)
                {
                    ctx.tx.delete(FORWARDING, space.as_bytes())?;
                } else {
                    // Direct SDK callers can announce a forwarder without using the daemon.
                    disclose_forwarding(ctx, space, *id, operator)?;
                }
            }
            queue_control(ctx, space, thread, &command, wake)
        })
        .await
    }

    /// Take back a start nobody waits for any more. `false` if the sequencer may have it: once it
    /// is accepted, the call has to be ended.
    pub async fn withdraw_call_start(&self, id: OutboxId) -> Result<bool> {
        self.run_changed(move |ctx| {
            if !ctx.tx.exists(crate::outbox::CALL_START, &id.0)? {
                return Ok(false);
            }
            crate::outbox::withdraw(ctx, id, Outcome::TimedOut)
        })
        .await
    }

    /// The forwarder owner gives up even if a copy may already have left.
    /// Stop local retries, preserving an uncertain link for late acceptance.
    pub async fn abandon_call_start(&self, id: OutboxId) -> Result<crate::OutboxStatus> {
        self.run_changed(move |ctx| crate::outbox::abandon_start(ctx, id))
            .await
    }

    /// How a call in `space` starts where its caller doesn't say (§6.14): as an administrator chose
    /// for the space, and hidden without a choice. Hidden also while nobody confirmed what this newly
    /// admitted device was told of the space.
    pub async fn call_speaking_default(&self, space: SpaceId) -> Result<SpeakingMode> {
        self.run(move |ctx| {
            enabled(ctx, space)?;
            let confirmed = crate::newcomer::confirmation(ctx, space)?
                == crate::newcomer::StateConfirmation::Confirmed;
            Ok(if confirmed {
                speaking_policy(ctx.tx, space)?.mode
            } else {
                SpeakingMode::Hidden
            })
        })
        .await
    }
    /// The space's speaking-activity policy and the generation to compare-and-set against.
    pub async fn call_speaking_policy(&self, space: SpaceId) -> Result<SpeakingPolicy> {
        self.run(move |ctx| {
            ready(ctx, space)?;
            speaking_policy(ctx.tx, space)
        })
        .await
    }

    /// Render the ceremony proposal that records `announcement` at this endpoint. The
    /// recorder must be this principal, a participant, and must already have published its
    /// egress declaration (`policy-input-stale` otherwise).
    pub async fn propose_call_recording(
        &self,
        announcement: MessageRef,
        recorder: PrincipalId,
    ) -> Result<rtk_types::ProposalId> {
        self.run(move |ctx| {
            ready(ctx, announcement.space)?;
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            let me = ctx.principal()?;
            let place = crate::chain::own_slot(ctx, announcement.space)?;
            if recorder != me || !state.call.participants().contains_key(&place) {
                return Err(Outcome::PolicyDenied.into());
            }
            if !crate::gateway_inventory::records(ctx, announcement.space)?
                .iter()
                .any(|d| {
                    let of = &d.statement.declaration.statement;
                    (of.member, of.device) == (me, ctx.inner.device)
                })
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let decision = crate::TypedDecision::CallRecording(CallRecordingDecision {
                announcement,
                recorder,
                destination: recording_destination(recorder)?,
            });
            let proposal = crate::ceremony::proposal(
                recorder,
                &decision,
                ctx.now,
                ctx.now
                    .saturating_add(rtk_types::DurationMs::from_millis(300_000)),
            )?;
            crate::ceremony::keep(ctx.tx, &proposal)?;
            Ok(proposal.id)
        })
        .await
    }

    /// Authorize agent playback for one unambiguous hosted speech recipient (§6.14, §7.5).
    pub async fn authorize_call_speech(
        &self,
        announcement: MessageRef,
        provider: String,
    ) -> Result<()> {
        use rtk_labels::inventory::{DestinationKind, Placement};
        self.run(move |ctx| {
            let space = announcement.space;
            reference(&load(ctx.tx, space)?, announcement)?;
            require_released(ctx, space)?;
            let declarations = crate::egress::declarations(ctx, space)?;
            let own = (ctx.principal()?, ctx.inner.device);
            let mut matches = declarations
                .iter()
                .map(|d| d.declaration())
                .filter(|d| (d.member, d.device) == own)
                .flat_map(|d| &d.destinations)
                .filter(|d| {
                    d.name == provider
                        && matches!(d.placement, Placement::Service { .. })
                        && matches!(
                            d.kind,
                            DestinationKind::ModelProvider {
                                speech_or_realtime: true,
                                ..
                            }
                        )
                });
            let Some(target) = matches.next().filter(|_| matches.next().is_none()) else {
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Media,
                    "speech recipient missing or ambiguous",
                    declared = false
                );
                return Err(Outcome::PolicyDenied.into());
            };
            crate::egress::authorize(ctx, space, target.id)
        })
        .await
    }

    /// The call `announcement` names, as this member derives it.
    pub async fn call_session(&self, announcement: MessageRef) -> Result<CallSession> {
        self.run(move |ctx| {
            ready(ctx, announcement.space)?;
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            shown(ctx, state)
        })
        .await
    }

    /// What this device may do in the call `announcement` names, now. The gates are a message's
    /// own: the space still accepts sends (§7.7), and nobody it has not accepted yet would hear it
    /// (§4.3, §7.5). Its right to be in the call is judged by this device's clock, so that it goes
    /// quiet when the right runs out and not when the sequencer next says something.
    pub async fn call_standing(&self, announcement: MessageRef) -> Result<CallStanding> {
        self.run(move |ctx| {
            let space = announcement.space;
            let state = load(ctx.tx, space)?;
            reference(&state, announcement)?;
            let record = space::load(ctx.tx, space)?;
            if let Err(error) = readable(ctx, space).and_then(|()| space::require_sendable(&record))
            {
                return Ok(CallStanding::Stopped(error.outcome()));
            }
            let place = crate::chain::own_slot(ctx, space)?;
            if !state.call.participants().contains_key(&place) {
                return Ok(CallStanding::Out(Outcome::TargetUnavailable));
            }
            if !crate::authority::may(ctx, &record, ctx.principal()?, &Right::new("call:join")?)? {
                return Ok(CallStanding::Out(Outcome::PolicyDenied));
            }
            Ok(match content_hold(ctx, space)? {
                Some((outcome, proposal)) => CallStanding::Listening { outcome, proposal },
                None if state.muted.contains(&place) => CallStanding::Muted,
                None => CallStanding::Speaking,
            })
        })
        .await
    }

    /// What would hold a message of this member's back in `space` now, and with it a call it
    /// starts or joins and its voice in one (§4.3, §7.5, §7.7).
    pub async fn call_hold(&self, space: SpaceId) -> Result<Option<(Outcome, Option<ProposalId>)>> {
        self.run(move |ctx| content_hold(ctx, space)).await
    }

    /// Whether the starter of the call has something to state with [`CallCommand::Serving`]: it was
    /// asked, or somebody's right to be in the call has run out and nothing sequenced says so yet.
    pub async fn call_needs_serving(&self, announcement: MessageRef) -> Result<bool> {
        self.run(move |ctx| {
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            Ok(state.checked.is_some()
                || !lapsed(ctx, &state)?.is_empty()
                || forfeited(ctx, &state)?)
        })
        .await
    }

    /// Whose device each participant of the call is, by its place.
    pub async fn call_speakers(
        &self,
        announcement: MessageRef,
    ) -> Result<BTreeMap<DeviceId, PrincipalId>> {
        self.run(move |ctx| {
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            let roster = space::roster(ctx, announcement.space)?;
            Ok(crate::chain::placed(ctx.tx, announcement.space, &roster)?
                .iter()
                .filter(|member| state.call.participants().contains_key(&member.device))
                .map(|member| (member.device, member.principal))
                .collect())
        })
        .await
    }

    /// Whether this device's own recording under `ledger` is in its declaration and its ledger, so
    /// that it may start (§7.10: the exposure is recorded before it happens).
    pub async fn call_recording_ledgered(
        &self,
        space: SpaceId,
        ledger: rtk_proto::LedgerId,
    ) -> Result<bool> {
        self.run(move |ctx| crate::effect::disclosed(ctx.tx, space, ledger))
            .await
    }

    /// Every space's current call. A fault in one space stays attached to that space.
    pub async fn call_sessions(&self) -> Result<Vec<(SpaceId, Result<CallSession>)>> {
        self.run(move |ctx| {
            let mut statement = ctx
                .tx
                .raw()
                .prepare("SELECT key FROM sdk_records WHERE kind=?1 ORDER BY key")?;
            let keys = statement
                .query_map([STATE], |row| row.get::<_, Vec<u8>>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(statement);
            Ok(keys
                .into_iter()
                .filter_map(|key| {
                    let space = SpaceId::from_bytes(key.as_slice().try_into().ok()?);
                    let state = readable(ctx, space)
                        .and_then(|()| load(ctx.tx, space))
                        .and_then(|s| shown(ctx, s));
                    Some((space, state))
                })
                .collect())
        })
        .await
    }

    /// Reserve this device's stream counters and derive its keys for the current epoch. The
    /// reservation persists before any process can hold keys, so a negotiation that fails
    /// still consumes its range and no range is ever handed out twice.
    pub async fn prepare_call_media(&self, announcement: MessageRef) -> Result<EpochKeys> {
        self.run(move |ctx| {
            ready(ctx, announcement.space)?;
            space::require_sendable(&space::load(ctx.tx, announcement.space)?)?;
            require_released(ctx, announcement.space)?;
            let mut state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            let actor = authority(ctx, announcement.space, ctx.principal()?, ctx.inner.device)?;
            let (id, previous): (CallId, u32) = ctx
                .tx
                .get(RESERVED, announcement.space.as_bytes())?
                .unwrap_or((state.call.id(), 0));
            // What the call shows counts too: a device restored from before the call has lost its
            // own reservations, and its next range still follows the last one it joined with.
            let previous = if id == state.call.id() { previous } else { 0 }
                .max(state.call.generation(actor.device));
            let stream = StreamInstance::next(previous).map_err(error)?;
            // Admission is checked on a copy; the sequenced Join is the real admission.
            state
                .call
                .join_reserved(actor, SendProfile::endpoint_audio(), stream)
                .map_err(error)?;
            let keys = derive(ctx, &state.call, announcement.space)?;
            ctx.tx.put(
                RESERVED,
                announcement.space.as_bytes(),
                &(state.call.id(), stream.generation()),
            )?;
            Ok(keys)
        })
        .await
    }

    /// This device's keys for the call's current epoch. Only a participant has any.
    pub async fn call_epoch_keys(&self, announcement: MessageRef) -> Result<EpochKeys> {
        self.run(move |ctx| {
            ready(ctx, announcement.space)?;
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            derive(ctx, &state.call, announcement.space)
        })
        .await
    }
}

fn derive(ctx: &mut Ctx<'_>, call: &Call, space: SpaceId) -> Result<EpochKeys> {
    let device = crate::chain::own_slot(ctx, space)?;
    with_mls(ctx, |p, v| {
        EpochKeys::derive(call, &rtk_mls::Group::from_space(space), p, v, device).map_err(error)
    })
}
/// What holds content of this member's back now: a comparison the space requires is too old
/// (§7.7), or the pre-send rule (§4.3, §7.5), with the proposal whose confirmation a human's
/// endpoint waits for.
fn content_hold(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
) -> Result<Option<(Outcome, Option<ProposalId>)>> {
    use crate::outbox::SendGate;
    let record = space::load(ctx.tx, space)?;
    // A starter can end their call without administrative rights. Only their controls
    // since the announcement can do so. Any administrator's mute is a space-wide hole.
    let mut uncertain =
        crate::receive::behind(ctx, space)? || crate::missed::hole(ctx.tx, space)?.is_some();
    if !uncertain
        && let Some(state) = ctx.tx.get::<CallSession>(STATE, space.as_bytes())?
        && let Some(owner) = match crate::receive::message(ctx.tx, space, state.announcement.seq)? {
            Some(announced) => Some(announced.sender),
            None => crate::facts::principal_of(ctx.tx, state.call.owner())?,
        }
    {
        uncertain =
            crate::missed::may_have_taken_back(ctx.tx, space, owner, state.announcement.seq)?;
    }
    if uncertain {
        use rtk_env::log::{Step, note};
        note!(
            Refused,
            Step::Media,
            "missing controls may have ended the call or muted this device",
            space
        );
        return Ok(Some((Outcome::PolicyInputStale, None)));
    }
    if let Some(outcome) = crate::verification::hold(ctx, &record)? {
        return Ok(Some((outcome, None)));
    }
    let proposal = match crate::outbox::send_gate(ctx, space, None)? {
        SendGate::Waiting(Some(text)) => return Err(SdkError::AudienceChanged(space, text)),
        SendGate::Waiting(None) | SendGate::Refused => {
            return Ok(Some((Outcome::PolicyDenied, None)));
        }
        SendGate::Paused(proposal) => Some(proposal),
        SendGate::Open => None,
    };
    Ok(proposal.map(|proposal| (Outcome::CeremonyRequired, Some(proposal))))
}
fn require_released(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    match content_hold(ctx, space)? {
        None => Ok(()),
        Some((_, Some(proposal))) => Err(SdkError::CeremonyRequired(proposal)),
        Some((outcome, None)) => Err(outcome.into()),
    }
}
/// Call state is only meaningful in a space with calls.
fn ready(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    readable(ctx, space)?;
    enabled(ctx, space)
}
fn readable(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if space::load(ctx.tx, space)?
        .policy
        .holds_at(ctx.principal()?, "read", ctx.now)
    {
        Ok(())
    } else {
        Err(Outcome::NotVisible.into())
    }
}
