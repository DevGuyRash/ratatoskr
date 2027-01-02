//! Call operations over the sequenced SDK and the separate media components (PRD §6.14,
//! §25 B4, T40). The daemon keeps only the operations and the MLS-exporter key derivation: the
//! endpoint media process and the reference forwarder are separate children, reached over
//! authenticated local IPC, and the forwarder never receives a key. An operator may name somebody
//! else's forwarder instead; this daemon then controls its calls there over TLS.
//!
//! One actor owns every child, so a media process has exactly one controller, and it never waits
//! for the sequencer: an operation that needs the sequencer's word leaves the actor with the
//! control queued and comes back when it is accepted or refused. A broker that does not answer
//! therefore holds up nobody's audio and no epoch's keys.
//!
//! What this device does to itself (leaving, muting, no longer serving) holds in its own processes
//! first and is told to the others second, for as long as the call does not show it. The actor
//! reconciles the sequenced call with the processes on every endpoint change: epoch keys follow
//! each MLS commit, the voice goes quiet while a message of this member would be held, answers and
//! moderation reach the media process, and participation without media is withdrawn. A fault in one
//! call is held on that call and never stops another call's pass.
use crate::{
    Error, Result,
    config::{CALL_STREAM_BPS, CallConfig},
    endpoint::EndpointRuntime,
};
use rtk_api::{OperationId, Request, dto};
use rtk_calls::{
    driver::Component,
    ipc::{Command, Control, Response},
    machine::{Bandwidth, CallId, SpeakingMode, StreamInstance},
    service::Access,
    signaling::Sdp,
};
use rtk_env::log::{Step, note};
use rtk_sdk::{
    OutboxId, OutboxStatus,
    calls::{CallCommand, CallSession, CallStanding},
};
use rtk_types::{DeviceId, DurationMs, HasOutcome, MessageRef, Outcome, SpaceId, Timestamp};
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinSet,
};

/// How long an operation waits for the sequencer before it reports that it has not answered yet.
const SEQUENCING_DEADLINE: Duration = Duration::from_secs(10);
/// The same for what this device has already done to itself: its caller is told so without delay,
/// and the call shows later whether the others know.
const LOCAL_DEADLINE: Duration = Duration::from_secs(2);
/// How long a stopping daemon tries to tell the others that it leaves or no longer serves a call.
const FAREWELL: Duration = Duration::from_secs(2);
/// A crashed child, a right that ran out and a silent forwarder are noticed without waiting for
/// the next endpoint change.
const WATCHDOG: Duration = Duration::from_secs(2);
/// A control this daemon sends on its own is sent again after this long if it was refused, or if
/// the call still does not show it. The time is the endpoint's injected clock, like every other
/// decision input; Tokio timers only wait.
const RESEND: DurationMs = DurationMs::from_millis(5_000);
/// How long this device's media goes without a connection before the starter is asked whether it
/// still serves the call.
const LOST: DurationMs = DurationMs::from_secs(10);
/// A starter that answered is not asked again sooner: this device's own network is the likelier
/// fault.
const ASK_AGAIN: DurationMs = DurationMs::from_mins(1);

fn domain(e: impl HasOutcome) -> Error {
    Error::refused(e.outcome(), "call component")
}
/// Only a nonce: the call's identity also binds the sequenced announcement.
fn nonce() -> CallId {
    let mut bytes = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    CallId(bytes)
}
fn mode(hidden: bool) -> SpeakingMode {
    if hidden {
        SpeakingMode::Hidden
    } else {
        SpeakingMode::Visible
    }
}

/// One step of an operation inside the actor.
enum Act {
    Begin(Box<Request>),
    /// The sequencer answered, or did not in time.
    Settled {
        then: Then,
        id: OutboxId,
        result: Result<MessageRef>,
    },
    /// One turn of the voice bridge's own exchange with the call.
    #[cfg(all(unix, feature = "voice"))]
    Voice(MessageRef, Vec<rtk_calls::audio::PcmFrame>, Recordings),
}
/// Who records a call, each with its disclosure-ledger entry.
pub(crate) type Recordings = BTreeMap<DeviceId, rtk_proto::LedgerId>;
/// What the actor made of a step.
enum Turn {
    Done(Value),
    /// The control `id` is queued: come back with what the sequencer says of it.
    Wait {
        id: OutboxId,
        then: Then,
    },
    #[cfg(all(unix, feature = "voice"))]
    Voice(dto::CallVoice, Vec<rtk_calls::audio::ReceivedAudio>),
}
/// How an operation goes on once the sequencer has answered.
enum Then {
    Started(SpaceId),
    Joined(MessageRef),
    /// Negotiate again, now that the participation without media is withdrawn.
    Rejoin(MessageRef),
    /// Show the call; what the sequencer refused is the operation's failure.
    Shown(MessageRef),
    /// Show the call; this device already did its own part whatever the sequencer said.
    Local(MessageRef),
    SpeakingMode(SpaceId),
    Recorded,
}

fn route(request: &Request) -> Option<SpaceId> {
    Some(match request {
        Request::CallStart(v) => v.space,
        Request::CallSetSpeakingMode(v) => v.space,
        Request::CallJoin(v) => v.announcement.space,
        Request::CallLeave(v) => v.announcement.space,
        Request::CallEnd(v) => v.announcement.space,
        Request::CallMute(v) => v.announcement.space,
        Request::CallRecord(v) => v.announcement.space,
        Request::CallMediaStatus(v) => v.announcement.space,
        Request::CallAudioWrite(v) => v.announcement.space,
        Request::CallAudioRead(v) => v.announcement.space,
        Request::CallVideoWrite(v) => v.announcement.space,
        Request::CallVideoRead(v) => v.announcement.space,
        Request::CallSpeechRead(v) => v.announcement.space,
        _ => return None,
    })
}

struct Envelope {
    space: Option<SpaceId>,
    op: OperationId,
    act: Act,
    response: oneshot::Sender<Result<Turn>>,
    /// Present on the first turn of a start. Covers the gap between turns too.
    caller: Option<oneshot::Receiver<()>>,
}

impl Act {
    fn settling_start(&self) -> bool {
        matches!(
            self,
            Self::Settled {
                then: Then::Started(_),
                ..
            }
        )
    }
}

impl Envelope {
    async fn run(self, worker: Arc<Mutex<Worker>>) {
        let mut active = worker.lock().await;
        if self.op == OperationId::CallStart && self.response.is_closed() && self.caller.is_some() {
            return;
        }
        let turn = active.turn(self.op, self.act, &self.response).await;
        active.update_pending();
        drop(active);

        // The caller needs this same worker for the second turn. Watch for
        // cancellation across both turns without holding the space lock.
        let started = match &turn {
            Ok(Turn::Wait {
                id,
                then: Then::Started(space),
            }) => Some((*space, *id)),
            _ => None,
        };
        let _ = self.response.send(turn);
        if let (Some(caller), Some((space, id))) = (self.caller, started)
            && caller.await.is_err()
        {
            let mut active = worker.lock().await;
            active.lost_caller(space, id).await;
            active.update_pending();
        }
    }
}

/// The endpoint owns the actor, its bounded queue, and every component it starts.
pub struct CallDriver {
    runtime: EndpointRuntime,
    sender: mpsc::Sender<Envelope>,
    stop: watch::Sender<bool>,
    tasks: Mutex<JoinSet<()>>,
}
impl CallDriver {
    pub(crate) fn start(runtime: EndpointRuntime, config: CallConfig) -> Result<Self> {
        let directory = match &config.component_directory {
            Some(path) => path.clone(),
            None => crate::process::program()?
                .parent()
                .ok_or_else(|| Error::malformed("component directory"))?
                .to_path_buf(),
        };
        let (sender, mut requests) = mpsc::channel::<Envelope>(16);
        let (stop, mut stopped) = watch::channel(false);
        let mut changes = runtime.endpoint().changes();
        let local = runtime.clone();
        let pending = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
        let make_worker = move |space| {
            Arc::new(Mutex::new(Worker {
                space,
                pending: pending.clone(),
                recording_root: local.state_directory().join("call-recordings"),
                runtime: local.clone(),
                config: config.clone(),
                directory: directory.clone(),
                starting: BTreeMap::new(),
                calls: BTreeMap::new(),
            }))
        };
        let mut tasks = JoinSet::new();
        let endpoint = runtime.clone();
        tasks.spawn(async move {
            // Serialize commands and reconciliation within one space only. A distant
            // forwarder must not hold up playback, mute or discovery in another call.
            let mut workers = BTreeMap::new();
            let mut jobs = JoinSet::new();
            let mut watchdog = tokio::time::interval(WATCHDOG);
            watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stopped.changed() => break,
                    Some(_) = jobs.join_next(), if !jobs.is_empty() => continue,
                    request = requests.recv() => {
                        let Some(request) = request else { break };
                        let worker = workers.entry(request.space).or_insert_with(|| make_worker(request.space));
                        // A queued start already owns a place until its caller takes the answer.
                        if !request.act.settling_start() && (Arc::strong_count(worker) > 16 || jobs.len() >= 256) {
                            let _ = request.response.send(Err(Error::refused(Outcome::Overloaded, "call queue")));
                            continue;
                        }
                        jobs.spawn(request.run(worker.clone()));
                        continue;
                    }
                    changed = changes.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = watchdog.tick() => {}
                }
                workers.retain(|_, worker| Arc::strong_count(worker) > 1 ||
                    worker.try_lock().map_or(true, |w| !w.starting.is_empty() || !w.calls.is_empty()));
                if let Ok(sessions) = endpoint.endpoint().call_sessions().await {
                    for (space, state) in sessions {
                        if state.is_ok_and(|s| s.call.is_active() &&
                            (s.is_owner() || s.own_stream().is_some())) {
                            workers.entry(Some(space)).or_insert_with(|| make_worker(Some(space)));
                        }
                    }
                }
                for (space, worker) in &workers {
                    if space.is_some() && let Ok(mut ready) = worker.clone().try_lock_owned() {
                        jobs.spawn(async move { ready.sync().await; ready.update_pending(); });
                    }
                }
            }
            drop(requests);
            while jobs.join_next().await.is_some() {}
            for (space, worker) in workers {
                if space.is_some() {
                    jobs.spawn(async move { worker.lock().await.farewell().await; });
                }
            }
            while jobs.join_next().await.is_some() {}
        });
        Ok(Self {
            runtime,
            sender,
            stop,
            tasks: Mutex::new(tasks),
        })
    }
    pub async fn dispatch(&self, op: OperationId, request: Request) -> Result<Value> {
        let space = route(&request);
        let (mut receipt, mut caller) = if op == OperationId::CallStart {
            let (tx, rx) = oneshot::channel();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let mut act = Act::Begin(Box::new(request));
        loop {
            let (response, turn) = oneshot::channel();
            let settling_start = act.settling_start();
            let request = Envelope {
                space,
                op,
                act,
                response,
                caller: caller.take(),
            };
            let stopped = || {
                Error::refused(
                    if settling_start {
                        Outcome::OutcomeUnknown { reason: None }
                    } else {
                        Outcome::TargetUnavailable
                    },
                    "call driver stopped",
                )
            };
            if settling_start {
                // The start is already queued. Finish its decision even if
                // a burst of other operations filled the actor's mailbox.
                self.sender.send(request).await.map_err(|_| stopped())?;
            } else {
                self.sender
                    .try_send(request)
                    .map_err(|_| Error::refused(Outcome::Overloaded, "call queue"))?;
            }
            let turn = turn.await.map_err(|_| stopped())??;
            match turn {
                Turn::Done(value) => {
                    if let Some(receipt) = receipt.take() {
                        let _ = receipt.send(());
                    }
                    return Ok(value);
                }
                Turn::Wait { id, then } => {
                    let deadline = match then {
                        Then::Local(_) => LOCAL_DEADLINE,
                        _ => SEQUENCING_DEADLINE,
                    };
                    let result = self.settle(id, deadline).await;
                    act = Act::Settled { then, id, result };
                }
                #[cfg(all(unix, feature = "voice"))]
                Turn::Voice(..) => return Err(Error::malformed("call operation mismatch")),
            }
        }
    }
    /// Send `frames`, when this device is heard, and take what the others said since the last
    /// time: `call.audio_write` and `call.audio_read` in one step. The person on the telephone was
    /// `told` of these recordings: under any other nothing they say goes into the call.
    #[cfg(all(unix, feature = "voice"))]
    pub(crate) async fn voice(
        &self,
        announcement: MessageRef,
        frames: Vec<rtk_calls::audio::PcmFrame>,
        told: Recordings,
    ) -> Result<(dto::CallVoice, Vec<rtk_calls::audio::ReceivedAudio>)> {
        let (response, turn) = oneshot::channel();
        self.sender
            .send(Envelope {
                space: Some(announcement.space),
                op: OperationId::CallAudioRead,
                act: Act::Voice(announcement, frames, told),
                caller: None,
                response,
            })
            .await
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "call driver stopped"))?;
        match turn
            .await
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "call driver stopped"))??
        {
            Turn::Voice(voice, frames) => Ok((voice, frames)),
            _ => Err(Error::malformed("call operation mismatch")),
        }
    }
    /// Wait for the sequencer to accept a queued control, so a denial is reported here.
    async fn settle(&self, id: OutboxId, deadline: Duration) -> Result<MessageRef> {
        let client = self.runtime.sequencer().await?;
        match client.wait_accepted(id, deadline).await {
            Ok(_) => self.runtime.endpoint().sent_ref(id).await.map_err(domain),
            // Still in the durable outbox: the control may yet take effect.
            Err(error) if error.outcome() == Outcome::DurablyQueued => Err(Error::refused(
                Outcome::TimedOut,
                "call control not yet sequenced",
            )),
            Err(error) => Err(domain(error)),
        }
    }
    pub(crate) async fn shutdown(&self) {
        self.stop.send_replace(true);
        let mut tasks = self.tasks.lock().await;
        while tasks.join_next().await.is_some() {}
    }
}

/// This device's participation: its media process and what that process has been told.
struct Media {
    component: Component,
    stream: StreamInstance,
    epoch: u64,
    /// The Join that is to make this process a participant, until the sequencer answers.
    joining: Option<OutboxId>,
    answered: bool,
    silenced: bool,
    muted_sources: std::collections::BTreeSet<DeviceId>,
    recording: Option<rtk_proto::LedgerId>,
    connected: bool,
    /// Since when the process has had no connection to the forwarder.
    lost: Option<Timestamp>,
    /// The recordings that the person on this device's telephone was told of, where it carries one.
    told: Option<Recordings>,
}
impl Media {
    /// Whether the call is recorded and the person on this device's telephone was not told so.
    fn withheld(&self, state: &CallSession) -> bool {
        self.told.as_ref().is_some_and(|told| {
            let mut recordings = state.recordings.iter();
            recordings.any(|(device, ledger)| told.get(device) != Some(ledger))
        })
    }
}

/// Something this daemon keeps telling the others until the call shows it.
struct Tell {
    /// The queued control, while the sequencer has not answered.
    id: Option<OutboxId>,
    sent: Timestamp,
    refused: Option<Outcome>,
}
impl Tell {
    fn due(&self, now: Timestamp) -> bool {
        now.saturating_since(self.sent) >= RESEND
    }
    /// Why the others do not know yet.
    fn awaiting(&self) -> Outcome {
        self.refused.clone().unwrap_or(Outcome::DurablyQueued)
    }
}

/// What this daemon runs, and still has to tell, for the current call of one space.
struct LiveCall {
    call: CallId,
    /// Only the daemon that started the call controls its forwarder.
    forwarder: Option<Component>,
    start_id: Option<OutboxId>,
    media: Option<Media>,
    /// Devices whose offer the forwarder has answered.
    negotiated: BTreeMap<DeviceId, Negotiated>,
    /// This device muted itself. Nobody else opens its microphone again.
    quiet: bool,
    /// Whoever uses this device asked to end a call that only its silent starter's absence allows
    /// it to end.
    ending: bool,
    /// When this device last asked the starter whether it still serves the call.
    asked: Option<Timestamp>,
    leave: Option<Tell>,
    mute: Option<Tell>,
    end: Option<Tell>,
    check: Option<Tell>,
    serving: Option<Tell>,
    held: Option<Outcome>,
}
/// The forwarder's answer to one participant's offer.
struct Negotiated {
    stream: StreamInstance,
    answer: Sdp,
    tell: Option<Tell>,
}
impl LiveCall {
    fn new(call: CallId) -> Self {
        Self {
            call,
            forwarder: None,
            start_id: None,
            media: None,
            negotiated: BTreeMap::new(),
            quiet: false,
            ending: false,
            asked: None,
            leave: None,
            mute: None,
            end: None,
            check: None,
            serving: None,
            held: None,
        }
    }
    async fn stop_media(&mut self) {
        if let Some(media) = self.media.take() {
            stopped(media.component.stop().await);
        }
    }
    async fn stop(&mut self) {
        self.stop_media().await;
        if let Some(forwarder) = self.forwarder.take() {
            stopped(forwarder.stop().await);
        }
    }
    /// Whether anything of the call is this daemon's to run, tell or report.
    fn concerns(&self) -> bool {
        self.media.is_some()
            || self.forwarder.is_some()
            || self.ending
            || self.awaiting().is_some()
            || self.held.is_some()
    }
    /// Why the others have not been told what this device did to itself.
    fn awaiting(&self) -> Option<Outcome> {
        [&self.leave, &self.mute, &self.end]
            .into_iter()
            .flatten()
            .next()
            .map(Tell::awaiting)
    }
}

/// How many 20 ms frames one `call.audio_write` takes: enough for an answer that takes 200 ms.
const AUDIO_FRAMES_PER_WRITE: usize = 10;

/// A forwarder whose call the sequencer has not accepted yet.
struct Starting {
    forwarder: Component,
    local: std::net::SocketAddr,
    id: OutboxId,
}

// Discovery must still report an unannounced local mute, end or leave
// while the space worker waits on the network. Never hold this lock over I/O.
type Pending = Arc<std::sync::Mutex<BTreeMap<SpaceId, (CallId, Outcome)>>>;

struct Worker {
    pending: Pending,
    space: Option<SpaceId>,
    runtime: EndpointRuntime,
    config: CallConfig,
    directory: PathBuf,
    recording_root: PathBuf,
    starting: BTreeMap<SpaceId, Starting>,
    calls: BTreeMap<SpaceId, LiveCall>,
}
impl Worker {
    fn endpoint(&self) -> &rtk_sdk::Endpoint {
        self.runtime.endpoint()
    }
    async fn component(&self, name: &str) -> Result<Component> {
        let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        let binary = self.directory.join(file);
        if !binary.is_file() {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "call component is not installed beside rtkd (calls.component_directory)",
            ));
        }
        Component::spawn(&binary, &mut rand_core::OsRng)
            .await
            .map_err(domain)
    }
    /// A forwarder for one call: somebody else's, if the operator named one, or a process of this
    /// daemon. With it, the address its socket is to have, and who else runs it.
    async fn forwarder(
        &self,
        space: SpaceId,
        id: CallId,
    ) -> Result<(Component, IpAddr, Option<Box<rtk_calls::service::Logging>>)> {
        let Some(path) = &self.config.forwarder_access else {
            let bind_ip = self.bind_ip()?;
            return Ok((self.component("rtk-forwarder").await?, bind_ip, None));
        };
        let file = path.clone();
        let access = tokio::task::spawn_blocking(move || Access::from_file(&file))
            .await
            .map_err(|_| Error::refused(Outcome::Failed, "calls.forwarder_access"))?
            .map_err(|error| {
                note!(Warn, Step::Media, "the file with the access to a call forwarder cannot be used", outcome = error.outcome());
                Error::refused(
                    Outcome::TargetUnavailable,
                    "calls.forwarder_access names no file with the access that a forwarder's operator gave out, readable by this user alone",
                )
            })?;
        self.endpoint()
            .prepare_call_forwarder(space, id, access.operator().clone())
            .await
            .map_err(domain)?;
        let forwarder = Component::connect(&access).await.map_err(|error| {
            let why = match error.outcome() {
                Outcome::PolicyDenied => {
                    "the operator of the forwarder accepts this access no longer"
                }
                Outcome::Overloaded => "the forwarder has no room for another call",
                _ => "the forwarder in calls.forwarder_access does not answer",
            };
            Error::refused(error.outcome(), why)
        })?;
        Ok((
            forwarder,
            access.address(),
            Some(Box::new(access.logging().clone())),
        ))
    }
    /// The operator-measured usable downlink: B4 sets the participant cap from a measurement,
    /// so there is no fabricated default.
    fn bandwidth(&self) -> Result<Bandwidth> {
        let downlink_bps = self.config.measured_downlink_bps.ok_or_else(|| {
            Error::refused(
                Outcome::TargetUnavailable,
                "configure calls.measured_downlink_bps from a downlink measurement",
            )
        })?;
        Ok(Bandwidth {
            downlink_bps,
            // The cap survives an explicit speaking-mode change. Reserve for the
            // largest constant profile with a B4 record from the start.
            stream_bps: CALL_STREAM_BPS,
        })
    }
    fn bind_ip(&self) -> Result<IpAddr> {
        self.config.bind_ip.ok_or_else(|| {
            Error::refused(
                Outcome::TargetUnavailable,
                "configure calls.bind_ip: an address of this host the other members reach, or loopback for calls on this host alone",
            )
        })
    }
    async fn session(&self, announcement: MessageRef) -> Result<CallSession> {
        self.endpoint()
            .call_session(announcement)
            .await
            .map_err(domain)
    }
    /// Queue a call control and hand it to the session that sends it.
    async fn queue(&self, state: &CallSession, command: CallCommand) -> Result<OutboxId> {
        let id = self
            .endpoint()
            .call_command(state.call.space(), state.thread, command)
            .await
            .map_err(domain)?;
        self.flush().await;
        Ok(id)
    }
    /// Without a session the outbox waits for the next one.
    async fn flush(&self) {
        if let Ok(client) = self.runtime.sequencer().await {
            client.flush();
        }
    }
    /// Keep telling the others `command`, which the call does not show yet. One copy at a time is
    /// on its way; a refusal is the call's fault until the next copy goes out.
    async fn tell(
        &self,
        slot: &mut Option<Tell>,
        state: &CallSession,
        command: CallCommand,
    ) -> Result<()> {
        let now = self.endpoint().now();
        if let Some(tell) = slot {
            if let Some(id) = tell.id {
                match self.endpoint().outbox_status(id).await {
                    Ok(OutboxStatus::Queued | OutboxStatus::Held(_)) => return Ok(()),
                    Ok(OutboxStatus::Accepted { .. }) => tell.refused = None,
                    Ok(OutboxStatus::Failed(outcome)) => tell.refused = Some(outcome),
                    Err(error) => tell.refused = Some(error.outcome()),
                }
                tell.id = None;
            }
            if !tell.due(now) {
                return match &tell.refused {
                    Some(outcome) => Err(Error::refused(outcome.clone(), "call control")),
                    None => Ok(()),
                };
            }
        }
        let queued = self.queue(state, command).await;
        *slot = Some(Tell {
            id: queued.as_ref().ok().copied(),
            sent: now,
            refused: queued.as_ref().err().map(HasOutcome::outcome),
        });
        queued.map(|_| ())
    }

    async fn turn(
        &mut self,
        op: OperationId,
        act: Act,
        response: &oneshot::Sender<Result<Turn>>,
    ) -> Result<Turn> {
        match act {
            Act::Begin(request) if op != request.operation() => {
                Err(Error::malformed("call operation mismatch"))
            }
            Act::Begin(request) => self.begin(op, *request, response).await,
            Act::Settled { then, id, result } => self.settled(op, then, id, result).await,
            #[cfg(all(unix, feature = "voice"))]
            Act::Voice(announcement, frames, told) => {
                rtk_env::failpoint!("calls.voice").map_err(domain)?;
                let state = self.session(announcement).await?;
                let (media, voice) = self.media(announcement, false).await?;
                // Without a connection nothing is heard, and what waits for one is stale by then.
                if !media.connected {
                    return Err(unreachable());
                }
                media.told = Some(told);
                let quiet = voice != dto::CallVoice::Sending || media.withheld(&state);
                silence(media, quiet).await?;
                if !quiet {
                    for frame in frames {
                        match media.component.request(Command::Audio(frame)).await {
                            // A full queue takes none of the rest either.
                            Err(error) if error.outcome() == Outcome::Overloaded => break,
                            Err(error) => return Err(domain(error)),
                            Ok(_) => {}
                        }
                    }
                }
                let Response::Audio(frames) = media
                    .component
                    .control(Control::ReadAudio)
                    .await
                    .map_err(domain)?
                else {
                    return Err(Error::malformed("media playback"));
                };
                Ok(Turn::Voice(voice, frames))
            }
        }
    }

    async fn begin(
        &mut self,
        op: OperationId,
        request: Request,
        response: &oneshot::Sender<Result<Turn>>,
    ) -> Result<Turn> {
        match request {
            Request::CallList(input) => self.list(op, &input).await,
            Request::CallStart(input) => match self.held(op, input.space).await? {
                Some(refusal) => Ok(refusal),
                None => self.start(input, response).await,
            },
            Request::CallJoin(input) => match self.held(op, input.announcement.space).await? {
                Some(refusal) => Ok(refusal),
                None => self.join(op, input.announcement).await,
            },
            Request::CallLeave(input) => self.leave(op, input.announcement).await,
            Request::CallEnd(input) => self.end(op, input.announcement).await,
            Request::CallMute(input) => self.mute(op, input).await,
            Request::CallRecord(input) => {
                if input.transcribe {
                    return Err(Error::absent(
                        "no speech-to-text provider is built in; a hosted provider would have to be declared as a plaintext recipient",
                    ));
                }
                if input.approval.is_some() {
                    return Err(Error::denied(
                        "complete the returned recording proposal through confirm",
                    ));
                }
                let proposal = self
                    .endpoint()
                    .propose_call_recording(input.announcement, input.recorder)
                    .await
                    .map_err(domain)?;
                let rendered = self.endpoint().proposal(proposal).await.map_err(domain)?;
                done(
                    op,
                    dto::ProposalView {
                        proposal: dto::Rce::new(&rendered.proposal).map_err(domain)?,
                    },
                )
            }
            Request::CallSetSpeakingMode(input) => {
                let thread = self
                    .endpoint()
                    .space_info(input.space)
                    .await
                    .map_err(domain)?
                    .main_thread;
                let command = CallCommand::SpeakingMode {
                    generation: input.if_generation,
                    mode: mode(input.hidden_speaking),
                };
                let id = self
                    .endpoint()
                    .call_command(input.space, thread, command)
                    .await
                    .map_err(domain)?;
                Ok(Turn::Wait {
                    id,
                    then: Then::SpeakingMode(input.space),
                })
            }
            // The recording ceremony: the separated confirmation declares the destination,
            // ledgers the attempt and announces it to every participant in one sequenced
            // control. The media process opens its sink only when this device sees it.
            Request::Confirm(input) => {
                let confirmation = input
                    .confirmation
                    .ok_or_else(|| Error::malformed("ceremony confirmation"))?
                    .decode()
                    .map_err(|_| Error::malformed("ceremony confirmation"))?;
                let id = self
                    .endpoint()
                    .approve_with_ceremony(input.proposal, confirmation)
                    .await
                    .map_err(domain)?;
                Ok(Turn::Wait {
                    id,
                    then: Then::Recorded,
                })
            }
            Request::CallMediaStatus(input) => self.status(op, input.announcement).await,
            Request::CallAudioWrite(input) => {
                use rtk_calls::audio::{PcmFrame, SAMPLES_PER_FRAME};
                let frames = input.samples.chunks(SAMPLES_PER_FRAME);
                if !(1..=AUDIO_FRAMES_PER_WRITE).contains(&frames.len()) {
                    return Err(Error::malformed("capture frames"));
                }
                let frames: Vec<_> = frames
                    .map(|samples| PcmFrame::new(samples.to_vec()).map_err(domain))
                    .collect::<Result<_>>()?;
                let (media, voice) = self.media(input.announcement, false).await?;
                if voice == dto::CallVoice::Sending {
                    for frame in frames {
                        let audio = Command::Audio(frame);
                        media.component.request(audio).await.map_err(domain)?;
                    }
                }
                done(op, dto::CallAudioQueued { voice })
            }
            Request::CallVideoWrite(input) => {
                if !input.pixels.is_empty() && input.pixels.len() != rtk_calls::video::I420_BYTES {
                    return Err(Error::malformed(
                        "expected a 640 by 360 I420 picture or an empty camera stop",
                    ));
                }
                let (media, voice) = self.media(input.announcement, true).await?;
                if voice == dto::CallVoice::Sending {
                    media
                        .component
                        .request(Command::Video(zeroize::Zeroizing::new(input.pixels)))
                        .await
                        .map_err(domain)?;
                }
                done(op, dto::CallAudioQueued { voice })
            }
            Request::CallVideoRead(input) => {
                let (media, _) = self.media(input.announcement, true).await?;
                let Response::Video(frames) = media
                    .component
                    .control(Control::ReadVideo)
                    .await
                    .map_err(domain)?
                else {
                    return Err(Error::malformed("video playback"));
                };
                done(
                    op,
                    dto::CallVideoBatch {
                        frames: frames
                            .into_iter()
                            .map(|mut f| dto::CallVideoFrame {
                                sender: f.sender,
                                timestamp: f.timestamp,
                                pixels: std::mem::take(&mut f.pixels),
                            })
                            .collect(),
                    },
                )
            }
            Request::CallSpeechRead(input) => {
                self.endpoint()
                    .authorize_call_speech(input.announcement, input.provider)
                    .await
                    .map_err(domain)?;
                self.playback(op, input.announcement).await
            }
            Request::CallAudioRead(input) => self.playback(op, input.announcement).await,
            _ => Err(Error::malformed("call operation mismatch")),
        }
    }

    async fn playback(&mut self, op: OperationId, announcement: MessageRef) -> Result<Turn> {
        let (media, _) = self.media(announcement, false).await?;
        let Response::Audio(frames) = media
            .component
            .control(Control::ReadAudio)
            .await
            .map_err(domain)?
        else {
            return Err(Error::malformed("media playback"));
        };
        done(
            op,
            dto::CallAudioBatch {
                frames: frames
                    .into_iter()
                    .map(|f| dto::CallAudioFrame {
                        sender: f.sender,
                        timestamp: f.timestamp,
                        samples: f.pcm.samples().to_vec(),
                    })
                    .collect(),
            },
        )
    }

    async fn settled(
        &mut self,
        op: OperationId,
        then: Then,
        id: OutboxId,
        mut result: Result<MessageRef>,
    ) -> Result<Turn> {
        if let Then::Started(space) = &then
            && result.is_err()
        {
            // Decide under the same fence as admission and late acceptance.
            // Do this in the worker, before it can serve a lost start.
            match self.endpoint().abandon_call_start(id).await {
                Ok(OutboxStatus::Accepted { .. }) => {
                    result = self.endpoint().sent_ref(id).await.map_err(domain);
                }
                status => {
                    self.stop_start(*space, id).await;
                    result = match status {
                        Ok(OutboxStatus::Failed(Outcome::TimedOut)) => result,
                        Ok(OutboxStatus::Failed(outcome)) => {
                            Err(Error::refused(outcome, "call start"))
                        }
                        _ => Err(Error::refused(
                            Outcome::OutcomeUnknown { reason: None },
                            "call start could not be confirmed",
                        )),
                    };
                }
            }
        }
        self.sync().await;
        match then {
            Then::Started(space) => {
                let announcement = result?;
                if let Some(live) = self.calls.get(&space)
                    && live.forwarder.is_none()
                    && let Some(outcome) = &live.held
                {
                    return Err(Error::refused(outcome.clone(), "call forwarder"));
                }
                let call = self.view(&self.session(announcement).await?);
                let wake_outcome = self.endpoint().wake_outcome(id).await.map_err(domain)?;
                done(op, dto::CallStarted { call, wake_outcome })
            }
            Then::Joined(announcement) => {
                result?;
                let state = self.session(announcement).await?;
                if state.own_stream().is_none() {
                    return Err(Error::refused(
                        Outcome::TargetUnavailable,
                        "the call moved on while this device joined",
                    ));
                }
                done(op, self.view(&state))
            }
            Then::Rejoin(announcement) => {
                result?;
                self.join(op, announcement).await
            }
            Then::Shown(announcement) => {
                result?;
                done(op, self.view(&self.session(announcement).await?))
            }
            Then::Local(announcement) => done(op, self.view(&self.session(announcement).await?)),
            Then::SpeakingMode(space) => {
                let accepted = result?;
                let policy = self
                    .endpoint()
                    .call_speaking_policy(space)
                    .await
                    .map_err(domain)?;
                done(
                    op,
                    dto::Committed {
                        generation: policy.generation,
                        seq: accepted.seq,
                    },
                )
            }
            Then::Recorded => {
                let accepted = result?;
                let info = self
                    .endpoint()
                    .space_info(accepted.space)
                    .await
                    .map_err(domain)?;
                done(
                    op,
                    dto::Committed {
                        generation: info.policy_generation,
                        seq: accepted.seq,
                    },
                )
            }
        }
    }

    /// Starting and joining say something of this device's to the whole space, so they wait for the
    /// confirmation a message would, and name it as a message's refusal does.
    async fn held(&self, op: OperationId, space: SpaceId) -> Result<Option<Turn>> {
        match self.endpoint().call_hold(space).await.map_err(domain)? {
            Some((outcome, Some(proposal))) => {
                crate::api::reported(op, outcome, Some(proposal), None)
                    .map(|refusal| Some(Turn::Done(refusal)))
            }
            Some((Outcome::VerificationStale, None)) => Err(Error::refused(
                Outcome::VerificationStale,
                "the space requires a more recent comparison with another member",
            )),
            Some((outcome, None)) => Err(Error::refused(
                outcome,
                "this agent's policy does not accept the space's new members",
            )),
            None => Ok(None),
        }
    }

    async fn list(&mut self, op: OperationId, input: &dto::PageRequest) -> Result<Turn> {
        let calls = self
            .endpoint()
            .call_sessions()
            .await
            .map_err(domain)?
            .into_iter()
            .filter(|(space, _)| input.space.is_none_or(|wanted| wanted == *space))
            .filter_map(|(_, state)| state.ok())
            .filter(|state| state.call.is_active())
            .map(|state| self.view(&state))
            .collect();
        done(op, crate::ops::thread::page(calls, input)?)
    }

    // The API future disappeared before taking its answer. The forwarder
    // might already have moved into the live call by the time we run.
    async fn lost_caller(&mut self, space: SpaceId, id: OutboxId) {
        abandoned(self.endpoint().abandon_call_start(id).await);
        self.stop_start(space, id).await;
        if let Some(live) = self.calls.get_mut(&space)
            && live.start_id == Some(id)
        {
            live.stop().await;
        }
        self.sync().await;
    }

    async fn stop_start(&mut self, space: SpaceId, id: OutboxId) {
        if self
            .starting
            .get(&space)
            .is_some_and(|start| start.id == id)
            && let Some(start) = self.starting.remove(&space)
        {
            stopped(start.forwarder.stop().await);
        }
    }

    /// Bind the forwarder and announce the call with its address. The forwarder is handed the
    /// call once the sequencer accepted it, however long that takes.
    async fn start(
        &mut self,
        input: dto::CallStartRequest,
        response: &oneshot::Sender<Result<Turn>>,
    ) -> Result<Turn> {
        let bandwidth = self.bandwidth()?;
        if self.starting.contains_key(&input.space) {
            return Err(Error::refused(
                Outcome::CasConflict,
                "a call of this device is already waiting for the sequencer",
            ));
        }
        self.sync().await;
        let running = self.running(input.space).await?;
        if let Some(state) = running {
            return Err(self.occupied(&state).await);
        }
        let speaking = match input.hidden_speaking {
            Some(hidden) => mode(hidden),
            None => self
                .endpoint()
                .call_speaking_default(input.space)
                .await
                .map_err(domain)?,
        };
        let id = nonce();
        let (mut forwarder, bind_ip, forwarded_by) = self.forwarder(input.space, id).await?;
        let bound = forwarder
            .control(Control::BindForwarder {
                bind: (bind_ip, 0).into(),
            })
            .await;
        rtk_env::failpoints::rendezvous("calls.before_start_queue").await;
        if response.is_closed() {
            stopped(forwarder.stop().await);
            return Err(Error::refused(Outcome::TimedOut, "call request expired"));
        }
        let queued = match bound {
            // Every participant sends to this address: only the agreed one, whoever forwards.
            Ok(Response::Ready { local, .. }) if local.ip() == bind_ip => self
                .endpoint()
                .call_start(
                    input.space,
                    input.thread,
                    CallCommand::Start {
                        id,
                        forwarder: local,
                        forwarded_by,
                        bandwidth,
                        mode: speaking,
                    },
                    input.wake,
                    input.wake_targets.into_iter().collect(),
                )
                .await
                .map(|id| (id, local))
                .map_err(domain),
            Ok(_) => Err(Error::malformed("forwarder ready")),
            Err(error) => Err(domain(error)),
        };
        match queued {
            Ok((id, local)) => {
                self.starting.insert(
                    input.space,
                    Starting {
                        forwarder,
                        local,
                        id,
                    },
                );
                self.flush().await;
                Ok(Turn::Wait {
                    id,
                    then: Then::Started(input.space),
                })
            }
            Err(error) => {
                stopped(forwarder.stop().await);
                Err(error)
            }
        }
    }
    /// The call running in `space`, if there is one.
    async fn running(&self, space: SpaceId) -> Result<Option<CallSession>> {
        Ok(self
            .endpoint()
            .call_sessions()
            .await
            .map_err(domain)?
            .into_iter()
            .find(|(at, _)| *at == space)
            .and_then(|(_, state)| state.ok())
            .filter(|state| state.call.is_active()))
    }
    /// Refuse a start while another call runs. One whose starter may be gone is asked about, and
    /// ends by itself when nobody answers, so that a later start finds the space free.
    async fn occupied(&mut self, state: &CallSession) -> Error {
        if !state.is_owner() && self.give_up(state).await.is_ok() {
            return Error::refused(
                Outcome::CasConflict,
                "a call is running here (call.list): join it, or start again in half a minute if its starter does not answer",
            );
        }
        Error::refused(
            Outcome::CasConflict,
            "a call is already running in this space (call.list)",
        )
    }
    /// Ask the starter whether it still serves the call, and end the call if it does not answer.
    async fn give_up(&mut self, state: &CallSession) -> Result<()> {
        let mut live = self.take(state).await;
        let asked = if state.checked.is_some() {
            Ok(())
        } else {
            let check = CallCommand::Check {
                announcement: state.announcement,
            };
            self.tell(&mut live.check, state, check).await
        };
        if asked.is_ok() {
            live.ending = true;
            live.asked = Some(self.endpoint().now());
        }
        self.calls.insert(state.call.space(), live);
        asked
    }
    /// What this daemon has of the call, out of the map while it is worked on.
    async fn take(&mut self, state: &CallSession) -> LiveCall {
        match self.calls.remove(&state.call.space()) {
            Some(live) if live.call == state.call.id() => live,
            Some(mut stale) => {
                stale.stop().await;
                LiveCall::new(state.call.id())
            }
            None => LiveCall::new(state.call.id()),
        }
    }

    async fn join(&mut self, op: OperationId, announcement: MessageRef) -> Result<Turn> {
        let state = self.session(announcement).await?;
        if !state.call.is_active() {
            return Err(Error::refused(Outcome::TargetUnavailable, "call has ended"));
        }
        // Joins above the participant cap are refused, never absorbed by changing the mode:
        // the cap is announced with the call and each endpoint checks it against its own
        // measured downlink.
        if self.bandwidth()?.participant_cap().map_err(domain)? < state.call.cap() {
            return Err(Error::refused(
                Outcome::Overloaded,
                "the call's participant cap exceeds this endpoint's measured downlink",
            ));
        }
        let bind_ip = self.bind_ip()?;
        let forwarder = state.forwarder.ip();
        if forwarder.is_loopback() != bind_ip.is_loopback()
            || forwarder.is_ipv4() != bind_ip.is_ipv4()
        {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "calls.bind_ip cannot reach the call's forwarder: one of them is loopback, or their address families differ",
            ));
        }
        let mine = state.own_stream();
        let mut live = self.take(&state).await;
        // Media that is up, or still coming up, serves this participation; media that has lost
        // the forwarder is negotiated afresh.
        let now = self.endpoint().now();
        let serving = live.media.as_mut().is_some_and(|media| {
            !media.component.has_exited()
                && Some(media.stream) == mine
                && media
                    .lost
                    .is_none_or(|since| now.saturating_since(since) < LOST)
        });
        if serving {
            self.calls.insert(announcement.space, live);
            return done(op, self.view(&state));
        }
        live.stop_media().await;
        live.ending = false;
        if mine.is_some() {
            let leave = CallCommand::Leave { announcement };
            let told = self.tell(&mut live.leave, &state, leave).await;
            let id = live.leave.as_ref().and_then(|tell| tell.id);
            self.calls.insert(announcement.space, live);
            told?;
            return match id {
                Some(id) => Ok(Turn::Wait {
                    id,
                    then: Then::Rejoin(announcement),
                }),
                None => Err(Error::refused(
                    Outcome::TimedOut,
                    "the earlier participation is still being withdrawn",
                )),
            };
        }
        let negotiated = self.negotiate(&state, bind_ip).await;
        let joined = negotiated.map(|(media, id)| {
            live.media = Some(media);
            id
        });
        self.calls.insert(announcement.space, live);
        Ok(Turn::Wait {
            id: joined?,
            then: Then::Joined(announcement),
        })
    }
    /// Start a media process for the call and queue the Join that carries its offer.
    async fn negotiate(&self, state: &CallSession, bind_ip: IpAddr) -> Result<(Media, OutboxId)> {
        let keys = self
            .endpoint()
            .prepare_call_media(state.announcement)
            .await
            .map_err(domain)?;
        let (stream, epoch) = (keys.context().stream, keys.context().epoch);
        let mut component = self.component("rtk-calls-media").await?;
        let queued = async {
            component
                .request(Command::InstallEpoch(keys))
                .await
                .map_err(domain)?;
            let Response::Ready {
                offer: Some(offer), ..
            } = component
                .control(Control::StartMedia {
                    bind: (bind_ip, 0).into(),
                    forwarder: state.forwarder,
                    cap: state.call.cap(),
                    mode: state.call.mode(),
                })
                .await
                .map_err(domain)?
            else {
                return Err(Error::malformed("media ready"));
            };
            let join = CallCommand::Join {
                announcement: state.announcement,
                epoch,
                stream,
                offer: Sdp::new(offer).map_err(domain)?,
            };
            self.queue(state, join).await
        }
        .await;
        match queued {
            Ok(id) => Ok((
                Media {
                    component,
                    stream,
                    epoch,
                    joining: Some(id),
                    answered: false,
                    silenced: false,
                    muted_sources: Default::default(),
                    recording: None,
                    connected: false,
                    lost: None,
                    told: None,
                },
                id,
            )),
            Err(error) => {
                stopped(component.stop().await);
                Err(error)
            }
        }
    }

    async fn leave(&mut self, op: OperationId, announcement: MessageRef) -> Result<Turn> {
        let state = self.session(announcement).await?;
        let mut live = self.take(&state).await;
        let had_media = live.media.is_some();
        live.stop_media().await;
        live.quiet = false;
        live.ending = false;
        let participant = state.own_stream().is_some();
        if participant {
            let leave = CallCommand::Leave { announcement };
            // Told now or later: this device has left either way.
            let _ = self.tell(&mut live.leave, &state, leave).await;
        }
        let id = live.leave.as_ref().and_then(|tell| tell.id);
        self.calls.insert(announcement.space, live);
        match id {
            Some(id) => Ok(Turn::Wait {
                id,
                then: Then::Local(announcement),
            }),
            None if participant || had_media => done(op, self.view(&state)),
            None => Err(Error::denied("this device is not in the call")),
        }
    }

    async fn end(&mut self, op: OperationId, announcement: MessageRef) -> Result<Turn> {
        let state = self.session(announcement).await?;
        if !state.call.is_active() {
            return Err(Error::refused(Outcome::TargetUnavailable, "call has ended"));
        }
        let end = CallCommand::End { announcement };
        if state.is_owner() {
            // Without its forwarder the call is over, whenever the others hear of it.
            let mut live = self.take(&state).await;
            live.stop().await;
            let _ = self.tell(&mut live.end, &state, end).await;
            let id = live.end.as_ref().and_then(|tell| tell.id);
            self.calls.insert(announcement.space, live);
            return match id {
                Some(id) => Ok(Turn::Wait {
                    id,
                    then: Then::Local(announcement),
                }),
                None => done(op, self.view(&state)),
            };
        }
        match self.queue(&state, end).await {
            Ok(id) => {
                let mut live = self.take(&state).await;
                live.stop_media().await;
                self.calls.insert(announcement.space, live);
                Ok(Turn::Wait {
                    id,
                    then: Then::Shown(announcement),
                })
            }
            Err(error)
                if error.outcome() == Outcome::PolicyDenied
                    && self.give_up(&state).await.is_ok() =>
            {
                Err(Error::denied(
                    "only the starter or a space administrator ends a call that is served; the starter was asked, and the call ends in half a minute if it does not answer",
                ))
            }
            Err(error) => Err(error),
        }
    }

    async fn mute(&mut self, op: OperationId, input: dto::CallControlRequest) -> Result<Turn> {
        let announcement = input.announcement;
        let state = self.session(announcement).await?;
        let command = CallCommand::Mute {
            announcement,
            device: input.device,
            muted: input.muted,
        };
        if !state.is_own(input.device) {
            let id = self.queue(&state, command).await?;
            return Ok(Turn::Wait {
                id,
                then: Then::Shown(announcement),
            });
        }
        let mut live = self.take(&state).await;
        let shown = state.muted.contains(&input.device);
        let result = if live.media.is_none() {
            Err(Error::denied("this device is not in the call"))
        } else if input.muted {
            live.quiet = true;
            if let Some(media) = live.media.as_mut()
                && let Err(error) = silence(media, true).await
            {
                note!(
                    Warn,
                    Step::Media,
                    "the media process does not fall silent; it is stopped",
                    space = announcement.space,
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                // A process that cannot be told to be quiet does not get to keep talking.
                live.stop_media().await;
            }
            if !shown {
                let _ = self.tell(&mut live.mute, &state, command).await;
            }
            let told = live.mute.as_ref().and_then(|tell| tell.id);
            Ok(told.map(|id| (id, Then::Local(announcement))))
        } else {
            let told = live.mute.take().is_some();
            live.quiet = false;
            if shown || told {
                self.queue(&state, command)
                    .await
                    .map(|id| Some((id, Then::Shown(announcement))))
            } else {
                Ok(None)
            }
        };
        self.calls.insert(announcement.space, live);
        match result? {
            Some((id, then)) => Ok(Turn::Wait { id, then }),
            None => {
                self.sync().await;
                done(op, self.view(&self.session(announcement).await?))
            }
        }
    }

    /// The call with what this device has not been able to tell the others.
    fn update_pending(&self) {
        let Some(space) = self.space else {
            return;
        };
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(live) = self.calls.get(&space)
            && let Some(why) = live.awaiting()
        {
            pending.insert(space, (live.call, why));
        } else {
            pending.remove(&space);
        }
    }

    fn view(&self, state: &CallSession) -> dto::CallView {
        dto::CallView {
            announcement: state.announcement,
            thread: state.thread,
            starter: state.call.owner(),
            forwarded_by: state
                .forwarded_by
                .as_ref()
                .map(|log| log.operator().to_string()),
            forwarder_logging: state.forwarded_by.as_ref().map(|log| log.description()),
            participants: state.call.participants().keys().copied().collect(),
            own: state.own_stream().and(state.own_place()),
            muted: state.muted.iter().copied().collect(),
            recorders: state.recordings.keys().copied().collect(),
            phones: state
                .phones
                .iter()
                .map(|(device, phone)| dto::CallPhone {
                    device: *device,
                    caller: phone.caller.clone(),
                    heard_by: phone.heard_by.clone(),
                })
                .collect(),
            active: state.call.is_active(),
            hidden_speaking: state.call.mode() == SpeakingMode::Hidden,
            assurance: state.assurance(),
            awaiting: if self.space.is_none() {
                self.pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&state.call.space())
                    .filter(|(id, _)| *id == state.call.id())
                    .map(|(_, why)| why.clone())
            } else {
                self.calls
                    .get(&state.call.space())
                    .filter(|live| live.call == state.call.id())
                    .and_then(LiveCall::awaiting)
            },
        }
    }

    /// The live media of a call this device is in and whether it is heard now. Media
    /// that may no longer be in the call stops here, not at the next pass.
    async fn media(
        &mut self,
        announcement: MessageRef,
        video: bool,
    ) -> Result<(&mut Media, dto::CallVoice)> {
        let absent = || Error::refused(Outcome::TargetUnavailable, "media is not joined");
        let standing = self
            .endpoint()
            .call_standing(announcement)
            .await
            .map_err(domain)?;
        let state = self.session(announcement).await?;
        if video && state.call.mode() == SpeakingMode::Hidden {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Media,
                "hidden video lacks traffic evidence",
                hidden = true
            );
            return Err(Error::refused(
                Outcome::CapabilityAbsent,
                "hidden video lacks B4 traffic and bandwidth evidence",
            ));
        }
        let live = self.calls.get_mut(&announcement.space).ok_or_else(absent)?;
        match &standing {
            CallStanding::Out(_) if live.media.as_ref().is_some_and(|m| m.joining.is_some()) => {
                return Err(absent());
            }
            CallStanding::Stopped(outcome) => {
                live.stop().await;
                return Err(Error::refused(
                    outcome.clone(),
                    "the space accepts no sends",
                ));
            }
            CallStanding::Out(outcome) => {
                live.stop_media().await;
                return Err(Error::refused(outcome.clone(), "media is not joined"));
            }
            _ => {}
        }
        let voice = voice(&standing, live.quiet);
        let media = live.media.as_mut().ok_or_else(absent)?;
        mute_sources(media, &state).await?;
        // Whether a telephone's voice may go on is decided with each turn of its own exchange.
        if voice != dto::CallVoice::Sending || media.told.is_none() {
            silence(media, voice != dto::CallVoice::Sending).await?;
        }
        Ok((media, voice))
    }

    async fn status(&mut self, op: OperationId, announcement: MessageRef) -> Result<Turn> {
        self.sync().await;
        let state = self.session(announcement).await?;
        let standing = self
            .endpoint()
            .call_standing(announcement)
            .await
            .map_err(domain)?;
        let call = self.view(&state);
        let mut connected = false;
        let mut held = match &standing {
            CallStanding::Stopped(outcome) => Some(outcome.clone()),
            CallStanding::Speaking | CallStanding::Muted | CallStanding::Listening { .. } => {
                Some(Outcome::TargetUnavailable)
            }
            CallStanding::Out(_) => None,
        };
        let mut heard = dto::CallVoice::Absent;
        let mut recording_frames = 0;
        let mut recording_directory = None;
        if let Some(live) = self
            .calls
            .get_mut(&announcement.space)
            .filter(|live| live.call == state.call.id())
        {
            if live.media.is_some() || live.held.is_some() {
                held = live.held.clone();
            }
            if let Some(media) = live.media.as_mut() {
                connected = media.connected;
                heard = voice(&standing, live.quiet);
                // Keys behind the call's epoch are stale until the pass installs the next.
                if media.epoch != state.call.epoch() {
                    held = held.or(Some(Outcome::EpochStale));
                }
                if let Some(ledger) = media.recording {
                    recording_directory =
                        Some(recording_directory_of(&self.recording_root, ledger));
                    match media.component.control(Control::RecordingStatus).await {
                        Ok(Response::Recording { frames }) => recording_frames = frames,
                        Ok(_) => held = Some(Outcome::Failed),
                        Err(error) => held = Some(error.outcome()),
                    }
                }
            }
        }
        let policy = self
            .endpoint()
            .call_speaking_policy(announcement.space)
            .await
            .map_err(domain)?;
        done(
            op,
            dto::CallMediaView {
                call,
                connected,
                held,
                voice: heard,
                participant_cap: u32::try_from(state.call.cap()).unwrap_or(u32::MAX),
                speaking_policy_generation: policy.generation,
                recording_directory,
                recording_frames,
            },
        )
    }

    /// One reconcile pass over every call this device knows. A fault stays with its call.
    async fn sync(&mut self) {
        if self.space.is_none() {
            return;
        }
        // What the sequencer has answered is read before the calls are, so that they show it.
        self.serve_started().await;
        for live in self.calls.values_mut() {
            if let Some(media) = live.media.as_mut()
                && let Some(id) = media.joining
                && !matches!(
                    self.runtime.endpoint().outbox_status(id).await,
                    Ok(OutboxStatus::Queued | OutboxStatus::Held(_))
                )
            {
                media.joining = None;
            }
        }
        let sessions = match self.endpoint().call_sessions().await {
            Ok(sessions) => sessions,
            Err(error) => {
                note!(
                    Warn,
                    Step::Media,
                    "call state pass held",
                    outcome = error.outcome()
                );
                return;
            }
        };
        let mut seen = Vec::new();
        for (space, state) in sessions {
            if Some(space) != self.space {
                continue;
            }
            seen.push(space);
            let Ok(state) = state else {
                note!(
                    Warn,
                    Step::Media,
                    "the call of a space cannot be read; it ends here",
                    space
                );
                if let Some(mut live) = self.calls.remove(&space) {
                    live.stop().await;
                }
                continue;
            };
            let mut live = self.take(&state).await;
            if !state.call.is_active() {
                live.stop().await;
                continue;
            }
            if !live.concerns() && !state.is_owner() && state.own_stream().is_none() {
                continue;
            }
            let result = self.reconcile(&state, &mut live).await;
            let held = result.err().map(|error| error.outcome());
            if held != live.held {
                if let Some(outcome) = &held {
                    note!(Warn, Step::Media, "call media held", space, outcome);
                }
                live.held = held;
            }
            if live.concerns() {
                self.calls.insert(space, live);
            }
        }
        // A space whose call record is gone has nothing left to serve.
        let gone: Vec<SpaceId> = self
            .calls
            .keys()
            .filter(|space| !seen.contains(space))
            .copied()
            .collect();
        for space in gone {
            if let Some(mut live) = self.calls.remove(&space) {
                live.stop().await;
            }
        }
    }

    /// Hand each waiting forwarder the call the sequencer accepted for it.
    async fn serve_started(&mut self) {
        for space in self.starting.keys().copied().collect::<Vec<_>>() {
            let Some(id) = self.starting.get(&space).map(|starting| starting.id) else {
                continue;
            };
            let status = self.endpoint().outbox_status(id).await;
            if matches!(status, Ok(OutboxStatus::Queued | OutboxStatus::Held(_))) {
                // Somebody else's forwarder gives up a daemon that says nothing.
                if let Some(starting) = self.starting.get_mut(&space) {
                    if let Err(error) = starting.forwarder.control(Control::Stats).await {
                        note!(
                            Warn,
                            Step::Media,
                            "the forwarder of a call that waits to start does not answer",
                            space,
                            outcome = rtk_types::HasOutcome::outcome(&error)
                        );
                    }
                }
                continue;
            }
            let Some(mut starting) = self.starting.remove(&space) else {
                continue;
            };
            let served = async {
                let announcement = self.endpoint().sent_ref(id).await.map_err(domain)?;
                let state = self.session(announcement).await?;
                starting
                    .forwarder
                    .control(Control::StartForwarder {
                        bind: starting.local,
                        call: (&state.call).into(),
                    })
                    .await
                    .map_err(domain)?;
                Ok::<_, Error>(state)
            }
            .await;
            match served {
                Ok(state) => {
                    let mut live = self.take(&state).await;
                    live.forwarder = Some(starting.forwarder);
                    live.start_id = Some(id);
                    self.calls.insert(space, live);
                }
                // Refused, or announced and not to be served: the pass ends a call of this
                // device's that has no forwarder.
                Err(error) => {
                    note!(
                        Warn,
                        Step::Media,
                        "call not served",
                        space,
                        outcome = error.outcome()
                    );
                    stopped(starting.forwarder.stop().await);
                }
            }
        }
    }

    /// One pass over one call. Each step is its own fault domain: a step that fails is held
    /// and the others still run, so one participant's bad negotiation can never keep this
    /// device's media from the current epoch.
    async fn reconcile(&self, state: &CallSession, live: &mut LiveCall) -> Result<()> {
        note!(Debug, Step::Media, "call pass", space = state.call.space());
        let mine = state.own_stream();
        let mut held = None;
        // A media process outlives neither its participation nor its mode, nor itself. One whose
        // Join the sequencer has not answered yet is no participant and does not send.
        if live.media.as_mut().is_some_and(|media| {
            media.component.has_exited() || (media.joining.is_none() && Some(media.stream) != mine)
        }) {
            live.stop_media().await;
        }
        if live.forwarder.as_mut().is_some_and(Component::has_exited) {
            live.stop().await;
        }
        // The current epoch's keys come before anything else and fail closed: a process on
        // keys behind the group would keep sending under an epoch the group has left, so one
        // that cannot take the current keys is stopped, not left running. What it may say is
        // asked after the keys are derived and settled before it gets them: nothing this member
        // may not send yet is ever said to an audience that grew.
        let joined = live.media.as_ref().filter(|media| media.joining.is_none());
        let keys = match joined {
            Some(media) if media.epoch != state.call.epoch() => Some(
                self.endpoint()
                    .call_epoch_keys(state.announcement)
                    .await
                    .map_err(domain),
            ),
            _ => None,
        };
        let standing = self
            .endpoint()
            .call_standing(state.announcement)
            .await
            .map_err(domain)?;
        match &standing {
            CallStanding::Stopped(outcome) => {
                live.stop().await;
                return Err(Error::refused(
                    outcome.clone(),
                    "the space accepts no sends",
                ));
            }
            CallStanding::Out(_) if joined_media(live).is_some() => live.stop_media().await,
            _ => {}
        }
        let quiet = voice(&standing, live.quiet) != dto::CallVoice::Sending;
        if let Some(media) = joined_media(live)
            && let Err(error) = async {
                mute_sources(media, state).await?;
                let quiet = quiet || media.withheld(state);
                silence(media, quiet).await?;
                match keys {
                    Some(keys) => install_epoch(state, media, keys?).await,
                    None => Ok(()),
                }
            }
            .await
        {
            live.stop_media().await;
            hold(&mut held, error);
        }
        // Participation without media, or a call whose forwarder lived in a daemon that is
        // gone, cannot be served: withdraw it, for as long as the call still shows it.
        if mine.is_some() && live.media.is_none() {
            let leave = CallCommand::Leave {
                announcement: state.announcement,
            };
            keep(&mut held, self.tell(&mut live.leave, state, leave).await);
        } else {
            live.leave = None;
        }
        if live.quiet
            && live.media.is_some()
            && mine.is_some()
            && let Some(own) = state.own_place().filter(|own| !state.muted.contains(own))
        {
            let mute = CallCommand::Mute {
                announcement: state.announcement,
                device: own,
                muted: true,
            };
            keep(&mut held, self.tell(&mut live.mute, state, mute).await);
        } else {
            live.mute = None;
        }
        // A start accepted since this pass asked for it gets its waiting forwarder in the next one.
        let handed_next = self.starting.contains_key(&state.call.space());
        if state.is_owner() && live.forwarder.is_none() && !handed_next {
            let end = CallCommand::End {
                announcement: state.announcement,
            };
            keep(&mut held, self.tell(&mut live.end, state, end).await);
            return held.map_or(Ok(()), Err);
        }
        if live.forwarder.is_some() {
            keep(&mut held, self.reconcile_forwarder(state, live).await);
        }
        if let Some(media) = joined_media(live) {
            keep(&mut held, self.reconcile_media(state, media).await);
        }
        if !state.is_owner() {
            keep(&mut held, self.reconcile_starter(state, live).await);
        } else if joined_media(live).is_some_and(|media| self.is_lost(media)) {
            hold(&mut held, unreachable());
        }
        held.map_or(Ok(()), Err)
    }

    fn is_lost(&self, media: &Media) -> bool {
        media
            .lost
            .is_some_and(|since| self.endpoint().now().saturating_since(since) >= LOST)
    }

    /// A call whose starter is gone is given up: when this device's media stays unconnected, or
    /// whoever uses it wants the call ended, the starter is asked, and a question it leaves
    /// unanswered ends the call.
    async fn reconcile_starter(&self, state: &CallSession, live: &mut LiveCall) -> Result<()> {
        let lost = joined_media(live).is_some_and(|media| self.is_lost(media));
        let now = self.endpoint().now();
        let mut held = lost.then(unreachable);
        match state.checked {
            Some(_) => live.check = None,
            // It answered: it serves the call, and only it or an administrator ends it.
            None if live.asked.is_some() && live.check.is_none() => live.ending = false,
            None => {}
        }
        if state.abandoned(now) && (lost || live.ending) {
            let end = CallCommand::End {
                announcement: state.announcement,
            };
            keep(&mut held, self.tell(&mut live.end, state, end).await);
        } else {
            live.end = None;
        }
        let asking = live.check.is_some()
            || live
                .asked
                .is_none_or(|asked| now.saturating_since(asked) >= ASK_AGAIN);
        if (lost || live.ending) && state.checked.is_none() && asking {
            let check = CallCommand::Check {
                announcement: state.announcement,
            };
            live.asked = Some(now);
            keep(&mut held, self.tell(&mut live.check, state, check).await);
        }
        held.map_or(Ok(()), Err)
    }

    /// The forwarder follows the call snapshot and answers each new offer once. An offer it
    /// refuses is that participant's failure alone: the others are still answered, and the
    /// pass reports the refusal on the call.
    async fn reconcile_forwarder(&self, state: &CallSession, live: &mut LiveCall) -> Result<()> {
        note!(
            Debug,
            Step::Media,
            "call negotiation",
            space = state.call.space()
        );
        let forwarder = live
            .forwarder
            .as_mut()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "forwarder stopped"))?;
        forwarder
            .control(Control::SyncCall((&state.call).into()))
            .await
            .map_err(domain)?;
        let mut held = None;
        if self
            .endpoint()
            .call_needs_serving(state.announcement)
            .await
            .map_err(domain)?
        {
            let serving = CallCommand::Serving {
                announcement: state.announcement,
            };
            keep(
                &mut held,
                self.tell(&mut live.serving, state, serving).await,
            );
        } else {
            live.serving = None;
        }
        let participants = state.call.participants();
        live.negotiated
            .retain(|d, n| participants.get(d) == Some(&n.stream));
        for (device, offer) in &state.offers {
            let Some(stream) = participants.get(device).copied() else {
                continue;
            };
            if live.negotiated.contains_key(device) {
                continue;
            }
            let answered = forwarder
                .control(Control::Join {
                    call: (&state.call).into(),
                    device: *device,
                    offer: offer.as_str().to_owned(),
                })
                .await;
            let answer = match answered {
                Ok(Response::Answer(sdp)) => Sdp::new(sdp).map_err(domain),
                Ok(_) => Err(Error::malformed("forwarder answer")),
                Err(error) => Err(domain(error)),
            };
            match answer {
                Ok(answer) => {
                    live.negotiated.insert(
                        *device,
                        Negotiated {
                            stream,
                            answer,
                            tell: None,
                        },
                    );
                }
                Err(error) => hold(&mut held, error),
            }
        }
        for (device, negotiated) in &mut live.negotiated {
            if state.answers.get(device) == Some(&negotiated.answer) {
                negotiated.tell = None;
                continue;
            }
            let answer = CallCommand::Answer {
                announcement: state.announcement,
                device: *device,
                stream: negotiated.stream,
                sdp: negotiated.answer.clone(),
            };
            keep(
                &mut held,
                self.tell(&mut negotiated.tell, state, answer).await,
            );
        }
        held.map_or(Ok(()), Err)
    }

    async fn reconcile_media(&self, state: &CallSession, media: &mut Media) -> Result<()> {
        let Some(own) = state.own_place() else {
            return Ok(());
        };
        if !media.answered
            && let Some(sdp) = state.answers.get(&own)
        {
            rtk_env::failpoint!("calls.answer").map_err(domain)?;
            media
                .component
                .control(Control::AcceptAnswer {
                    sdp: sdp.as_str().to_owned(),
                })
                .await
                .map_err(domain)?;
            media.answered = true;
        }
        // The sink opens only once the recording is sequenced: declared, ledgered, announced.
        if let Some(ledger) = state.recordings.get(&own).copied()
            && media.recording != Some(ledger)
            && self
                .endpoint()
                .call_recording_ledgered(state.call.space(), ledger)
                .await
                .map_err(domain)?
        {
            media
                .component
                .control(Control::StartRecording {
                    directory: PathBuf::from(recording_directory_of(&self.recording_root, ledger)),
                })
                .await
                .map_err(domain)?;
            media.recording = Some(ledger);
        }
        let Response::Stats(stats) = media
            .component
            .control(Control::Stats)
            .await
            .map_err(domain)?
        else {
            return Err(Error::malformed("media statistics"));
        };
        media.connected = stats.connected;
        media.lost = if stats.connected {
            None
        } else {
            media.lost.or_else(|| Some(self.endpoint().now()))
        };
        Ok(())
    }

    /// The daemon stops: every process stops first, and the others are told while that is still
    /// possible. What the sequencer does not take now it gets from the outbox next time.
    async fn farewell(&mut self) {
        for (_, mut live) in std::mem::take(&mut self.calls) {
            live.stop().await;
        }
        for (_, starting) in std::mem::take(&mut self.starting) {
            abandoned(self.endpoint().abandon_call_start(starting.id).await);
            stopped(starting.forwarder.stop().await);
        }
        let mut told = Vec::new();
        let sessions = self
            .endpoint()
            .call_sessions()
            .await
            .unwrap_or_else(|error| {
                note!(
                    Warn,
                    Step::Media,
                    "nobody is told that the calls of this device end",
                    outcome = rtk_types::HasOutcome::outcome(&error)
                );
                Vec::new()
            });
        for (space, state) in sessions {
            if Some(space) != self.space {
                continue;
            }
            let Ok(state) = state else { continue };
            if !state.call.is_active() {
                continue;
            }
            let announcement = state.announcement;
            let command = if state.is_owner() {
                CallCommand::End { announcement }
            } else if state.own_stream().is_some() {
                CallCommand::Leave { announcement }
            } else {
                continue;
            };
            match self.queue(&state, command).await {
                Ok(id) => told.push(id),
                Err(error) => {
                    note!(
                        Warn,
                        Step::Media,
                        "the others are not told that this device leaves the call",
                        space,
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
            }
        }
        if let Ok(client) = self.runtime.sequencer().await {
            let started = tokio::time::Instant::now();
            let (ids, mut taken) = (told.len(), 0u64);
            let _ = tokio::time::timeout(FAREWELL, async {
                for id in told {
                    if client.wait_accepted(id, FAREWELL).await.is_ok() {
                        taken += 1;
                    }
                }
            })
            .await;
            note!(
                Wait,
                Step::Media,
                "the sequencer takes the ends of calls",
                limit = FAREWELL,
                elapsed = started.elapsed(),
                calls = ids,
                taken
            );
        }
    }
}

/// Say that a process of a call did not stop in order. Nothing waits for it any longer.
fn stopped<T, E: HasOutcome>(stopped: std::result::Result<T, E>) {
    if let Err(error) = stopped {
        note!(
            Warn,
            Step::Media,
            "a process of a call did not stop in order",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
}

/// Say that the start of a call could not be taken back.
fn abandoned<T, E: HasOutcome>(abandoned: std::result::Result<T, E>) {
    if let Err(error) = abandoned {
        note!(
            Warn,
            Step::Media,
            "the start of a call could not be taken back",
            outcome = rtk_types::HasOutcome::outcome(&error)
        );
    }
}

fn done<T: serde::Serialize>(op: OperationId, result: T) -> Result<Turn> {
    crate::api::completed(op, result).map(Turn::Done)
}
fn unreachable() -> Error {
    Error::refused(
        Outcome::TargetUnavailable,
        "the call's forwarder does not answer",
    )
}
/// The media process of a participation the call shows.
fn joined_media(live: &mut LiveCall) -> Option<&mut Media> {
    live.media.as_mut().filter(|media| media.joining.is_none())
}
/// Whether a participant is heard, by where it stands and whether it muted itself.
fn voice(standing: &CallStanding, quiet: bool) -> dto::CallVoice {
    match standing {
        CallStanding::Out(_) | CallStanding::Stopped(_) => dto::CallVoice::Absent,
        CallStanding::Listening { outcome, proposal } => dto::CallVoice::Held {
            outcome: outcome.clone(),
            proposal: *proposal,
        },
        CallStanding::Muted => dto::CallVoice::Muted,
        CallStanding::Speaking if quiet => dto::CallVoice::Muted,
        CallStanding::Speaking => dto::CallVoice::Sending,
    }
}
async fn mute_sources(media: &mut Media, state: &CallSession) -> Result<()> {
    if state.muted != media.muted_sources {
        media
            .component
            .control(Control::MuteSources(state.muted.clone()))
            .await
            .map_err(domain)?;
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Media,
            "receiver applied sequenced mutes before playback and recording",
            from = media.muted_sources.len(),
            to = state.muted.len()
        );
        media.muted_sources.clone_from(&state.muted);
    }
    Ok(())
}

/// Hidden mode keeps sending encoded silence, so going quiet changes nothing the forwarder sees.
async fn silence(media: &mut Media, quiet: bool) -> Result<()> {
    if media.silenced != quiet {
        media
            .component
            .control(Control::SetMuted(quiet))
            .await
            .map_err(domain)?;
        media.silenced = quiet;
    }
    Ok(())
}
/// Hand the media process the exporter keys of the call's current epoch.
async fn install_epoch(
    state: &CallSession,
    media: &mut Media,
    keys: rtk_calls::keys::EpochKeys,
) -> Result<()> {
    let epoch = keys.context().epoch;
    media
        .component
        .request(Command::InstallEpoch(keys))
        .await
        .map_err(domain)?;
    media.epoch = epoch;
    note!(
        Debug,
        Step::Media,
        "call epoch keys installed",
        space = state.call.space(),
        epoch
    );
    Ok(())
}

/// Remember the first fault of a pass; later ones do not replace it.
fn hold(held: &mut Option<Error>, error: Error) {
    held.get_or_insert(error);
}
fn keep(held: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result {
        hold(held, error);
    }
}

fn recording_directory_of(root: &std::path::Path, ledger: rtk_proto::LedgerId) -> String {
    root.join(data_encoding::HEXLOWER.encode(ledger.as_bytes()))
        .to_string_lossy()
        .into_owned()
}
