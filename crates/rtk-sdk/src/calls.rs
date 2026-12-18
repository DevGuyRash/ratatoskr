//! Sequenced call control, roster tracking and the MLS exporter handoff (PRD §6.14, §25 B4,
//! Appendix A). Call controls are sealed messages in the space's own total order, so every
//! member derives the same call state. One current call per space bounds the live signaling.
//! Media keys are derived inside the endpoint transaction and are never stored.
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
    signaling::{Offer, Sdp},
};
use rtk_proto::{ControlPayload, Payload};
use rtk_types::{
    DeviceId, Generation, HasOutcome, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId,
    Timestamp,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
};

pub(crate) const CONTROL: &str = "rtk-sdk.call/1";
const STATE: &str = "call-session-v1";
const RESERVED: &str = "call-stream-reservation-v1";
const MODE: &str = "call-speaking-mode-v1";
mod sync;
pub(crate) use sync::NAME as SYNC;

/// One sealed call control. Every variant is re-authorized at each receiver against the
/// authenticated MLS roster and the current sequenced rights, never trusted from the sender.
#[derive(Clone, Serialize, Deserialize)]
pub enum CallCommand {
    /// Announce a call. `id` is only a nonce: the call's identity (and so its media key
    /// context) also binds the sequenced announcement. `forwarder` is the starter's bound
    /// forwarder address.
    Start {
        id: CallId,
        forwarder: SocketAddr,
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
}

/// The current call of a space, as every member derives it.
#[derive(Clone, Serialize, Deserialize)]
pub struct CallSession {
    pub announcement: MessageRef,
    pub call: Call,
    pub forwarder: SocketAddr,
    pub thread: ThreadId,
    pub offers: BTreeMap<DeviceId, Sdp>,
    pub answers: BTreeMap<DeviceId, Sdp>,
    pub muted: BTreeSet<DeviceId>,
    /// Devices recording, each with its disclosure-ledger entry.
    pub recordings: BTreeMap<DeviceId, rtk_proto::LedgerId>,
}
impl CallSession {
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
    }
    fn retire_all(&mut self) {
        self.offers.clear();
        self.answers.clear();
        self.muted.clear();
        self.recordings.clear();
    }
    fn retain_participants(&mut self) {
        let participants = self.call.participants();
        self.offers.retain(|d, _| participants.contains_key(d));
        self.answers.retain(|d, _| participants.contains_key(d));
        self.muted.retain(|d| participants.contains_key(d));
        self.recordings.retain(|d, _| participants.contains_key(d));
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
    space::require_sendable(&record)?;
    if !space::roster(ctx, space)?
        .iter()
        .any(|m| m.device == device && m.principal == principal)
    {
        return Err(Outcome::NotAdmitted.into());
    }
    Ok(Authority {
        device,
        start: record.policy.holds(principal, "call:start"),
        join: record.policy.holds(principal, "call:join"),
        administer: record.policy.holds(principal, "space:admin"),
    })
}

/// A sequenced membership change: the call roster follows each MLS commit as it is applied,
/// so every member advances it at the same point of the order. Departed devices lose their
/// participation here and their media keys at this epoch.
pub(crate) fn commit_applied(
    tx: &Tx<'_>,
    space: SpaceId,
    epoch: u64,
    adds: &[DeviceId],
    removes: &[DeviceId],
) -> Result<()> {
    let Some(mut state) = tx.get::<CallSession>(STATE, space.as_bytes())? else {
        return Ok(());
    };
    if !state.call.is_active() || epoch <= state.call.epoch() {
        return Ok(());
    }
    let mut roster = state.call.roster().clone();
    roster.extend(adds.iter().copied());
    roster.retain(|d| !removes.contains(d));
    state.call.update_roster(epoch, roster).map_err(error)?;
    state.retain_participants();
    save(tx, &state)?;
    tx.delete(crate::store::LABEL_INPUT_CACHE, space.as_bytes())
}

/// A sequenced membership commit: the synchronization bookkeeping follows it at the same point
/// of the order everywhere (see [`sync`]).
pub(crate) fn membership_changed(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    at: Timestamp,
    adds: &[DeviceId],
    removes: &[DeviceId],
) -> Result<()> {
    sync::commit(ctx, space, commit, at, adds, removes)
}

/// This device was admitted into `space` by the Welcome for the commit at `commit`: it holds no
/// call state yet.
pub(crate) fn admitted(ctx: &mut Ctx<'_>, space: SpaceId, commit: Seq) -> Result<()> {
    sync::admitted(ctx, space, commit)
}

/// A sequenced authority change at `seq`: it ends a synchronization in force at every member
/// (see [`sync`]), whatever it does to the call.
pub(crate) fn authority_changed(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    at: Timestamp,
) -> Result<()> {
    sync::authority_changed(ctx, space, seq, at)
}

/// A sealed synchronization message, sequenced.
pub(crate) fn receive_sync(
    ctx: &mut Ctx<'_>,
    annotation: &rtk_proto::SignedAnnotation,
    header: &rtk_proto::SignedHeader,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    sync::receive(ctx, annotation, header, sender, bytes)
}

/// Revoking `call:join` takes effect at once (§12.2): the principal's devices leave the call
/// at the sequenced position of the authority change.
pub(crate) fn rights_changed(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
    principal: PrincipalId,
) -> Result<()> {
    let Some(mut state) = ctx.tx.get::<CallSession>(STATE, record.space.as_bytes())? else {
        return Ok(());
    };
    if !state.call.is_active() || record.policy.holds(principal, "call:join") {
        return Ok(());
    }
    let devices: Vec<DeviceId> = space::roster(ctx, record.space)?
        .iter()
        .filter(|m| m.principal == principal)
        .map(|m| m.device)
        .filter(|d| state.call.participants().contains_key(d))
        .collect();
    for device in devices {
        state.call.leave(device).map_err(error)?;
        state.retire(device);
    }
    save(ctx.tx, &state)?;
    ctx.tx
        .delete(crate::store::LABEL_INPUT_CACHE, record.space.as_bytes())
}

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
    let command = rtk_codec::from_slice_with_limits(
        bytes,
        rtk_codec::Limits {
            max_size: 128 * 1024,
            max_depth: 16,
            max_seq_len: 4096,
        },
    )?;
    ctx.tx.raw().execute_batch("SAVEPOINT call_apply")?;
    // The sequencer's delivered time orders authority/ceremony freshness alike
    // at every receiver; the driver's local clock is only a sending preview input.
    let local_now = ctx.now;
    ctx.now = at;
    let result = (|| {
        // A control that did not go to the whole roster would leave members with
        // different call states, so every receiver of such a message refuses it.
        let roster = space::roster(ctx, message.space)?
            .iter()
            .map(|m| m.principal)
            .collect();
        if header.statement.audience != rtk_proto::Audience::Principals(roster) {
            return Err(Outcome::PolicyDenied.into());
        }
        // A device that holds no call yet, or a synchronization in progress, makes every
        // member refuse the control alike.
        sync::refuse(ctx, message.space, message.seq, at)?;
        apply(ctx, message, thread, sender, device, command, at)
    })();
    ctx.now = local_now;
    if result.is_err() {
        ctx.tx.raw().execute_batch("ROLLBACK TO call_apply")?;
    }
    ctx.tx.raw().execute_batch("RELEASE call_apply")?;
    result
}

fn apply(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    thread: ThreadId,
    sender: PrincipalId,
    device: DeviceId,
    command: CallCommand,
    at: Timestamp,
) -> Result<()> {
    // This guard runs on raw sequenced input as well as the sending path, before writes.
    let actor = authority(ctx, message.space, sender, device)?;
    let space = message.space;
    match command {
        CallCommand::Start {
            id,
            forwarder,
            bandwidth,
            mode,
        } => {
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
            let call = Call::start(
                actor,
                StartCall {
                    id: CallId(unique),
                    space,
                    roster: snapshot.members.iter().map(|m| m.device).collect(),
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
                    thread,
                    offers: BTreeMap::new(),
                    answers: BTreeMap::new(),
                    muted: BTreeSet::new(),
                    recordings: BTreeMap::new(),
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
        command => {
            let mut state = load(ctx.tx, space)?;
            match command {
                CallCommand::Record(proof) => {
                    if !actor.join {
                        return Err(Outcome::PolicyDenied.into());
                    }
                    record(ctx, &mut state, sender, device, &proof, at, message.seq)?;
                }
                CallCommand::Join {
                    announcement,
                    epoch,
                    stream,
                    offer,
                } => {
                    reference(&state, announcement)?;
                    let profile = Offer {
                        call: state.call.id(),
                        space,
                        epoch,
                        sdp: offer.clone(),
                    }
                    .profile(&state.call)
                    .map_err(error)?;
                    state
                        .call
                        .join_reserved(actor, profile, stream)
                        .map_err(error)?;
                    state.offers.insert(device, offer);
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
                    state.call.leave(device).map_err(error)?;
                    state.retire(device);
                }
                CallCommand::End { announcement } => {
                    reference(&state, announcement)?;
                    state.call.end(actor).map_err(error)?;
                    state.retire_all();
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
                    if muted {
                        state.muted.insert(target);
                    } else {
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

/// What the human confirms: this call, this recorder and this local destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallRecordingDecision {
    pub announcement: MessageRef,
    pub recorder: PrincipalId,
    pub destination: rtk_labels::inventory::Destination,
}
/// The recorder's evidence that the recording is consented, declared and ledgered before it
/// starts: the separated ceremony confirmation, its updated plaintext egress declaration, and
/// the signed attempt carrying the disclosure intent.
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
fn record(
    ctx: &mut Ctx<'_>,
    state: &mut CallSession,
    sender: PrincipalId,
    device: DeviceId,
    proof: &CallRecordingProof,
    at: Timestamp,
    seq: rtk_types::Seq,
) -> Result<()> {
    use rtk_proto::*;
    let crate::TypedDecision::CallRecording(decision) = crate::ceremony::decision(&proof.proposal)?
    else {
        return Err(Outcome::PolicyDenied.into());
    };
    if proof.proposal.principal != sender
        || decision.recorder != sender
        || decision.announcement != state.announcement
        || decision.destination != recording_destination(sender)?
        || state.recordings.contains_key(&device)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let facts = crate::facts::load(ctx.tx, sender)?.ok_or(Outcome::NotAdmitted)?;
    let devices = facts.device_set_with_trust(at, &ctx.inner.trust)?;
    crate::ceremony::complete(
        &proof.proposal,
        &proof.confirmation,
        &devices,
        crate::ceremony::Separation::Required,
        at,
    )?;
    let posture = crate::posture::current(
        ctx.tx,
        &ctx.inner.trust,
        proof.confirmation.statement.device,
        at,
    )?
    .ok_or(Outcome::SeparationRequired)?;
    if posture.principal != sender
        || posture.declaration.controller_separation == rtk_types::ControllerSeparation::Cc3
    {
        return Err(Outcome::SeparationRequired.into());
    }
    let key = crate::facts::device_key(ctx.tx, at, &ctx.inner.trust, sender, device)?;
    proof.event.record().verify(&key)?;
    let intent = proof.event.disclosure().ok_or(Outcome::PolicyDenied)?;
    intent.verify(&key)?;
    let expected = state
        .call
        .record_start(
            device,
            rtk_calls::machine::PlaintextDestination {
                name: decision.destination.name.clone(),
                host_operated: false,
            },
            intent.statement.ledger_id,
            proof.event.record().statement.attempt_id,
            proof.event.record().statement.time,
        )
        .map_err(error)?;
    if intent.statement != expected.disclosure
        || intent.statement.time > at
        || proof.event.record().statement.executor != device
        || proof.event.record().statement.effect_class != rtk_types::EffectClass::E1
        || proof.event.record().statement.request_id
            != rtk_types::RequestId::from_bytes(state.call.id().0)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let declaration = &proof.inventory.statement.declaration.statement;
    if declaration.device != device
        || declaration.member != sender
        || !declaration.persists_plaintext_to_disk
        || !declaration.destinations.contains(&decision.destination)
    {
        return Err(Outcome::PolicyDenied.into());
    }
    crate::gateway_inventory::apply(
        ctx,
        state.call.space(),
        sender,
        seq,
        &rtk_codec::to_vec(&proof.inventory)?,
    )?;
    crate::label_state::record_event(
        ctx,
        state.call.space(),
        &EvidenceEvent::Attempt(Box::new(proof.event.clone())),
    )?;
    crate::effect::record_disclosure(ctx, intent)?;
    state.recordings.insert(device, intent.statement.ledger_id);
    Ok(())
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
    let devices = crate::facts::load(ctx.tx, principal)?
        .ok_or(Outcome::NotAdmitted)?
        .device_set_with_trust(ctx.now, &ctx.inner.trust)?;
    crate::ceremony::complete(
        &pending,
        &confirmation,
        &devices,
        crate::ceremony::Separation::Required,
        ctx.now,
    )?;
    crate::ceremony::separated_device(ctx, principal, confirmation.statement.device)?;
    let existing = crate::gateway_inventory::records(ctx, state.call.space())?
        .into_iter()
        .find(|d| d.statement.declaration.statement.device == ctx.inner.device)
        .ok_or(Outcome::PolicyInputStale)?;
    let mut declaration = existing.statement.declaration.statement;
    if !declaration.destinations.contains(&decision.destination) {
        declaration.destinations.push(decision.destination.clone());
    }
    declaration.issued_at = ctx.now;
    declaration.persists_plaintext_to_disk = true;
    declaration.policy_generation = space::load(ctx.tx, state.call.space())?.policy.generation;
    let inventory = Signed::sign(
        crate::GatewayInventory {
            declaration: Signed::sign(declaration, ctx.inner.keys().signing())?,
            host_parties: existing.statement.host_parties,
            org_attestation: None,
        },
        ctx.inner.keys().signing(),
    )?;
    let ledger = LedgerId::from_bytes(ctx.random());
    let attempt = rtk_types::AttemptId::from_bytes(ctx.random());
    let started = state
        .call
        .record_start(
            ctx.inner.device,
            rtk_calls::machine::PlaintextDestination {
                name: decision.destination.name,
                host_operated: false,
            },
            ledger,
            attempt,
            ctx.now,
        )
        .map_err(error)?;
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
    let command = CallCommand::Record(Box::new(CallRecordingProof {
        proposal: pending.clone(),
        confirmation,
        inventory,
        event,
    }));
    let outbox = queue_control(ctx, state.call.space(), state.thread, &command)?;
    ctx.tx
        .delete(crate::store::kind::PROPOSAL, pending.id.as_bytes())?;
    Ok(outbox)
}

fn queue_control(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    command: &CallCommand,
) -> Result<OutboxId> {
    queue_body(ctx, space, thread, CONTROL, rtk_codec::to_vec(command)?)
}
/// Queue a sealed control for the whole roster.
fn queue_body(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    name: &str,
    body: Vec<u8>,
) -> Result<OutboxId> {
    let mut compose = Compose::new(
        space,
        thread,
        Payload::Control(ControlPayload::Domain {
            name: name.into(),
            body,
        }),
    );
    compose.audience = rtk_proto::Audience::Principals(
        space::roster(ctx, space)?
            .iter()
            .map(|m| m.principal)
            .collect(),
    );
    crate::outbox::queue(ctx, compose)
}

/// `speaking_visible` feeds the label's LR-17 reduction while visible speaking is selected.
pub(crate) fn label_facts(
    ctx: &Ctx<'_>,
    space: SpaceId,
    mut facts: rtk_labels::ConfigFacts,
) -> Result<rtk_labels::ConfigFacts> {
    let policy = speaking_policy(ctx.tx, space)?.mode;
    let state: Option<CallSession> = ctx.tx.get(STATE, space.as_bytes())?;
    facts.speaking_visible = state
        .filter(|s| s.call.is_active())
        .map_or(policy, |s| s.call.mode())
        == SpeakingMode::Visible;
    Ok(facts)
}

impl Endpoint {
    /// Check a call control against the current state, then queue it for the whole roster.
    /// The preview rolls back: acceptance at the sequencer is the commit point.
    pub async fn call_command(
        &self,
        space: SpaceId,
        thread: ThreadId,
        command: CallCommand,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            // This device holding no call yet, or a synchronization in progress, would void
            // the control at every member once it is sequenced: say so now instead.
            ready(ctx, space)?;
            let cursor = space::load(ctx.tx, space)?.cursor;
            sync::preview(ctx, space, cursor)?;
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
            queue_control(ctx, space, thread, &command)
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

    /// Ask the members for the call state of every space this device waits in, where its last
    /// request has had its time (a device admitted into a space starts without the space's call
    /// and speaking policy, and learns them from the members, never from one alone). The
    /// members that hold the state answer; this device holds it once two of those who were in
    /// the space at its admission agree (one, where only one was), and until then every call
    /// operation answers `policy-input-stale`. Returns the requests queued, if any were due.
    pub async fn request_call_states(&self) -> Result<Vec<OutboxId>> {
        let queued = self.run(sync::ask_all).await?;
        if !queued.is_empty() {
            self.notify();
        }
        Ok(queued)
    }

    /// Whether this device holds the space's call state. A device admitted into a space starts
    /// without it and gets it from the members' synchronization; until then every call
    /// operation answers `policy-input-stale`.
    pub async fn call_synchronized(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            readable(ctx, space)?;
            Ok(sync::synchronized(ctx, space).is_ok())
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
            if recorder != ctx.principal()?
                || !state.call.participants().contains_key(&ctx.inner.device)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if !crate::gateway_inventory::records(ctx, announcement.space)?
                .iter()
                .any(|d| d.statement.declaration.statement.device == ctx.inner.device)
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

    /// The call `announcement` names, as this member derives it.
    pub async fn call_session(&self, announcement: MessageRef) -> Result<CallSession> {
        self.run(move |ctx| {
            ready(ctx, announcement.space)?;
            let state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            Ok(state)
        })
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
                    let state = readable(ctx, space).and_then(|()| load(ctx.tx, space));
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
            let mut state = load(ctx.tx, announcement.space)?;
            reference(&state, announcement)?;
            let actor = authority(ctx, announcement.space, ctx.principal()?, ctx.inner.device)?;
            let (id, previous): (CallId, u32) = ctx
                .tx
                .get(RESERVED, announcement.space.as_bytes())?
                .unwrap_or((state.call.id(), 0));
            let previous = if id == state.call.id() { previous } else { 0 };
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
    let device = ctx.inner.device;
    with_mls(ctx, |p, v| {
        EpochKeys::derive(call, &rtk_mls::Group::from_space(space), p, v, device).map_err(error)
    })
}
/// Call state is only meaningful once this device holds it: until its synchronization
/// completes it answers `policy-input-stale`.
fn ready(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    readable(ctx, space)?;
    sync::synchronized(ctx, space)
}
fn readable(ctx: &Ctx<'_>, space: SpaceId) -> Result<()> {
    if space::load(ctx.tx, space)?
        .policy
        .holds(ctx.principal()?, "read")
    {
        Ok(())
    } else {
        Err(Outcome::NotVisible.into())
    }
}
