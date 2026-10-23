//! Call operations over the sequenced SDK and the separate media components (PRD §6.14,
//! §25 B4, T40). The daemon keeps only the operations and the MLS-exporter key derivation: the
//! endpoint media process and the reference forwarder are separate children, reached over
//! authenticated local IPC, and the forwarder never receives a key.
//!
//! One actor owns every child and serializes the operations, so a media process has exactly
//! one controller. It also reconciles the sequenced call state with the processes on every
//! endpoint change: epoch keys follow each MLS commit, answers and moderation reach the media
//! process, and participation without media (a crashed child, a restart) is withdrawn. A
//! fault in one call is held on that call and never stops another call's pass.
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
    signaling::Sdp,
};
use rtk_sdk::{
    OutboxId,
    calls::{CallCommand, CallSession},
};
use rtk_types::{DeviceId, DurationMs, HasOutcome, MessageRef, Outcome, SpaceId, Timestamp};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
use tokio::{
    sync::{Mutex, mpsc, oneshot, watch},
    task::JoinSet,
};

/// How long a control may wait for the sequencer before its outcome is reported unknown.
const SEQUENCING_DEADLINE: Duration = Duration::from_secs(10);
/// A crashed child is noticed without waiting for the next endpoint change.
const WATCHDOG: Duration = Duration::from_secs(2);
/// A control this daemon sends on its own (an answer, a withdrawal, an end) is sent again after
/// this long if the call still shows that it did not take effect: one that straddles a
/// membership change is void at every member, and nothing tells its sender. The time is the
/// endpoint's injected clock, like every other decision input; Tokio timers only wait.
const RESEND: DurationMs = DurationMs::from_millis(5_000);

/// Whether a control last sent at `sent` (never, if `None`) is due to be sent at `now`.
fn due(sent: Option<Timestamp>, now: Timestamp) -> bool {
    sent.is_none_or(|at| now.saturating_since(at) >= RESEND)
}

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

struct Envelope {
    op: OperationId,
    request: Request,
    response: oneshot::Sender<Result<Value>>,
}

/// The endpoint owns the actor, its bounded queue, and every component it starts.
pub struct CallDriver {
    sender: mpsc::Sender<Envelope>,
    stop: watch::Sender<bool>,
    tasks: Mutex<JoinSet<()>>,
}
impl CallDriver {
    pub(crate) fn start(runtime: EndpointRuntime, config: CallConfig) -> Result<Self> {
        let directory = match &config.component_directory {
            Some(path) => path.clone(),
            None => std::env::current_exe()?
                .parent()
                .ok_or_else(|| Error::malformed("component directory"))?
                .to_path_buf(),
        };
        let (sender, mut requests) = mpsc::channel::<Envelope>(16);
        let (stop, mut stopped) = watch::channel(false);
        let mut changes = runtime.endpoint().changes();
        let mut worker = Worker {
            recording_root: runtime.state_dir().join("call-recordings"),
            runtime,
            config,
            directory,
            calls: BTreeMap::new(),
        };
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut watchdog = tokio::time::interval(WATCHDOG);
            watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stopped.changed() => break,
                    request = requests.recv() => match request {
                        Some(request) => {
                            let result = worker.execute(request.op, request.request).await;
                            let _ = request.response.send(result);
                        }
                        None => break,
                    },
                    changed = changes.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        // Only a daemon that serves a call pays for a pass per change; what a
                        // restart left behind is found by the first operation's own pass.
                        if !worker.calls.is_empty() {
                            worker.sync().await;
                        }
                    }
                    _ = watchdog.tick() => {
                        worker.ask_for_state().await;
                        if !worker.calls.is_empty() {
                            worker.sync().await;
                        }
                    }
                }
            }
            for (_, mut call) in std::mem::take(&mut worker.calls) {
                call.stop().await;
            }
        });
        Ok(Self {
            sender,
            stop,
            tasks: Mutex::new(tasks),
        })
    }
    pub async fn dispatch(&self, op: OperationId, request: Request) -> Result<Value> {
        let (response, result) = oneshot::channel();
        self.sender
            .try_send(Envelope {
                op,
                request,
                response,
            })
            .map_err(|_| Error::refused(Outcome::Overloaded, "call queue"))?;
        result
            .await
            .map_err(|_| Error::refused(Outcome::TargetUnavailable, "call driver stopped"))?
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
    answered: bool,
    muted: bool,
    recording: Option<rtk_proto::LedgerId>,
}

/// What this daemon runs for the current call of one space.
struct LiveCall {
    call: CallId,
    /// Only the daemon that started the call runs its forwarder.
    forwarder: Option<Component>,
    media: Option<Media>,
    /// Devices whose offer the forwarder has answered.
    negotiated: BTreeMap<DeviceId, Negotiated>,
    /// The participation this daemon asked to withdraw, and when.
    withdrawn: Option<(StreamInstance, Timestamp)>,
    /// When this daemon last asked to end a call it can no longer serve.
    ended: Option<Timestamp>,
    held: Option<Outcome>,
}
/// The forwarder's answer to one participant's offer, and when it was last sequenced.
struct Negotiated {
    stream: StreamInstance,
    answer: Sdp,
    sent: Option<Timestamp>,
}
/// The participants whose answer the call does not show yet and that is due to be sent.
fn unanswered(
    negotiated: &BTreeMap<DeviceId, Negotiated>,
    answers: &BTreeMap<DeviceId, Sdp>,
    now: Timestamp,
) -> Vec<DeviceId> {
    negotiated
        .iter()
        .filter(|(device, n)| answers.get(device) != Some(&n.answer) && due(n.sent, now))
        .map(|(device, _)| *device)
        .collect()
}
impl LiveCall {
    fn new(call: CallId) -> Self {
        Self {
            call,
            forwarder: None,
            media: None,
            negotiated: BTreeMap::new(),
            withdrawn: None,
            ended: None,
            held: None,
        }
    }
    async fn stop_media(&mut self) {
        if let Some(media) = self.media.take() {
            let _ = media.component.stop().await;
        }
    }
    async fn stop(&mut self) {
        self.stop_media().await;
        if let Some(forwarder) = self.forwarder.take() {
            let _ = forwarder.stop().await;
        }
    }
}

struct Worker {
    runtime: EndpointRuntime,
    config: CallConfig,
    directory: PathBuf,
    recording_root: PathBuf,
    calls: BTreeMap<SpaceId, LiveCall>,
}
impl Worker {
    fn device(&self) -> DeviceId {
        self.runtime.device()
    }
    async fn component(&self, name: &str) -> Result<Component> {
        let binary = self.directory.join(name);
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
            stream_bps: CALL_STREAM_BPS,
        })
    }
    /// Queue a control and wait for the sequencer to accept it, so a denial is reported here.
    async fn control(
        &self,
        space: SpaceId,
        thread: rtk_types::ThreadId,
        command: CallCommand,
    ) -> Result<MessageRef> {
        let id = self
            .runtime
            .endpoint()
            .call_command(space, thread, command)
            .await
            .map_err(domain)?;
        self.settle(id).await
    }
    async fn settle(&self, id: OutboxId) -> Result<MessageRef> {
        let client = self.runtime.sequencer().await?;
        match client.wait_accepted(id, SEQUENCING_DEADLINE).await {
            Ok(_) => self.runtime.endpoint().sent_ref(id).await.map_err(domain),
            // Still in the durable outbox: the control may yet take effect.
            Err(error) if error.outcome() == Outcome::DurablyQueued => Err(Error::refused(
                Outcome::TimedOut,
                "call control not yet sequenced",
            )),
            Err(error) => Err(domain(error)),
        }
    }
    async fn session(&self, announcement: MessageRef) -> Result<CallSession> {
        self.runtime
            .endpoint()
            .call_session(announcement)
            .await
            .map_err(domain)
    }
    /// The live media of a call this device participates in, for audio.
    async fn media(&mut self, announcement: MessageRef) -> Result<&mut Media> {
        let state = self.session(announcement).await?;
        let own = self.device();
        let stream = state.call.participants().get(&own).copied();
        self.calls
            .get_mut(&announcement.space)
            .filter(|live| live.call == state.call.id())
            .and_then(|live| live.media.as_mut())
            .filter(|media| Some(media.stream) == stream && state.call.is_active())
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "media is not joined"))
    }

    async fn execute(&mut self, op: OperationId, request: Request) -> Result<Value> {
        if op != request.operation() {
            return Err(Error::malformed("call operation mismatch"));
        }
        match request {
            Request::CallStart(input) => self.start(op, input).await,
            Request::CallJoin(input) => self.join(op, input.announcement).await,
            Request::CallLeave(input) => {
                let state = self.session(input.announcement).await?;
                let command = CallCommand::Leave {
                    announcement: input.announcement,
                };
                self.control(input.announcement.space, state.thread, command)
                    .await?;
                self.sync().await;
                self.view(op, input.announcement).await
            }
            Request::CallEnd(input) => {
                let state = self.session(input.announcement).await?;
                let command = CallCommand::End {
                    announcement: input.announcement,
                };
                self.control(input.announcement.space, state.thread, command)
                    .await?;
                self.sync().await;
                self.view(op, input.announcement).await
            }
            Request::CallMute(input) => {
                let state = self.session(input.announcement).await?;
                let command = CallCommand::Mute {
                    announcement: input.announcement,
                    device: input.device,
                    muted: input.muted,
                };
                self.control(input.announcement.space, state.thread, command)
                    .await?;
                self.sync().await;
                self.view(op, input.announcement).await
            }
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
                    .runtime
                    .endpoint()
                    .propose_call_recording(input.announcement, input.recorder)
                    .await
                    .map_err(domain)?;
                let rendered = self
                    .runtime
                    .endpoint()
                    .proposal(proposal)
                    .await
                    .map_err(domain)?;
                crate::api::completed(
                    op,
                    dto::ProposalView {
                        proposal: dto::Rce::new(&rendered.proposal).map_err(domain)?,
                    },
                )
            }
            Request::CallSetSpeakingMode(input) => {
                let thread = self
                    .runtime
                    .endpoint()
                    .space_info(input.space)
                    .await
                    .map_err(domain)?
                    .main_thread;
                let command = CallCommand::SpeakingMode {
                    generation: input.if_generation,
                    mode: mode(input.hidden_speaking),
                };
                let accepted = self.control(input.space, thread, command).await?;
                self.sync().await;
                let policy = self
                    .runtime
                    .endpoint()
                    .call_speaking_policy(input.space)
                    .await
                    .map_err(domain)?;
                crate::api::completed(
                    op,
                    dto::Committed {
                        generation: policy.generation,
                        seq: accepted.seq,
                    },
                )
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
                    .runtime
                    .endpoint()
                    .approve_with_ceremony(input.proposal, confirmation)
                    .await
                    .map_err(domain)?;
                let accepted = self.settle(id).await?;
                self.sync().await;
                let info = self
                    .runtime
                    .endpoint()
                    .space_info(accepted.space)
                    .await
                    .map_err(domain)?;
                crate::api::completed(
                    op,
                    dto::Committed {
                        generation: info.policy_generation,
                        seq: accepted.seq,
                    },
                )
            }
            Request::CallMediaStatus(input) => self.status(op, input.announcement).await,
            Request::CallAudioWrite(input) => {
                let pcm = rtk_calls::audio::PcmFrame::new(input.samples).map_err(domain)?;
                let media = self.media(input.announcement).await?;
                media
                    .component
                    .request(Command::Audio(pcm))
                    .await
                    .map_err(domain)?;
                crate::api::completed(op, dto::Empty {})
            }
            Request::CallAudioRead(input) => {
                let media = self.media(input.announcement).await?;
                let Response::Audio(frames) = media
                    .component
                    .control(Control::ReadAudio)
                    .await
                    .map_err(domain)?
                else {
                    return Err(Error::malformed("media playback"));
                };
                crate::api::completed(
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
            _ => Err(Error::malformed("call operation mismatch")),
        }
    }

    /// Bind the forwarder, announce the call with its address, then hand the forwarder the
    /// call the sequencer accepted.
    async fn start(&mut self, op: OperationId, input: dto::CallStartRequest) -> Result<Value> {
        let bandwidth = self.bandwidth()?;
        let mut forwarder = self.component("rtk-forwarder").await?;
        let Response::Ready { local, .. } = (match forwarder
            .control(Control::BindForwarder {
                bind: (self.config.bind_ip, 0).into(),
            })
            .await
        {
            Ok(response) => response,
            Err(error) => {
                let _ = forwarder.stop().await;
                return Err(domain(error));
            }
        }) else {
            let _ = forwarder.stop().await;
            return Err(Error::malformed("forwarder ready"));
        };
        let announced = self
            .control(
                input.space,
                input.thread,
                CallCommand::Start {
                    id: nonce(),
                    forwarder: local,
                    bandwidth,
                    mode: mode(input.hidden_speaking),
                },
            )
            .await;
        let announcement = match announced {
            Ok(announcement) => announcement,
            Err(error) => {
                // Unsequenced (or unknown): nobody dials a forwarder this daemon is dropping.
                let _ = forwarder.stop().await;
                return Err(error);
            }
        };
        let served = async {
            let state = self.session(announcement).await?;
            forwarder
                .control(Control::StartForwarder {
                    bind: local,
                    call: state.call.clone(),
                })
                .await
                .map_err(domain)?;
            Ok::<_, Error>(state)
        }
        .await;
        match served {
            Ok(state) => {
                let mut live = LiveCall::new(state.call.id());
                live.forwarder = Some(forwarder);
                if let Some(mut old) = self.calls.insert(input.space, live) {
                    old.stop().await;
                }
                crate::api::completed(op, view(&state))
            }
            Err(error) => {
                // The call was announced but cannot be served: end it rather than leave a
                // call whose forwarder is gone.
                let _ = forwarder.stop().await;
                let _ = self
                    .control(input.space, input.thread, CallCommand::End { announcement })
                    .await;
                Err(error)
            }
        }
    }

    async fn join(&mut self, op: OperationId, announcement: MessageRef) -> Result<Value> {
        let mut state = self.session(announcement).await?;
        let own = self.device();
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
        let mine = state.call.participants().get(&own).copied();
        let serving = self
            .calls
            .get(&announcement.space)
            .filter(|live| live.call == state.call.id())
            .and_then(|live| live.media.as_ref())
            .is_some_and(|media| Some(media.stream) == mine);
        if serving {
            return self.view(op, announcement).await;
        }
        // Participation without media is what a restart or a crash leaves behind.
        if mine.is_some() {
            self.control(
                announcement.space,
                state.thread,
                CallCommand::Leave { announcement },
            )
            .await?;
            state = self.session(announcement).await?;
        }
        let keys = self
            .runtime
            .endpoint()
            .prepare_call_media(announcement)
            .await
            .map_err(domain)?;
        let (stream, epoch) = (keys.context().stream, keys.context().epoch);
        let mut component = self.component("rtk-calls-media").await?;
        let started = async {
            component
                .request(Command::InstallEpoch(keys))
                .await
                .map_err(domain)?;
            let Response::Ready {
                offer: Some(offer), ..
            } = component
                .control(Control::StartMedia {
                    bind: (self.config.bind_ip, 0).into(),
                    forwarder: state.forwarder,
                    cap: state.call.cap(),
                    mode: state.call.mode(),
                })
                .await
                .map_err(domain)?
            else {
                return Err(Error::malformed("media ready"));
            };
            Sdp::new(offer).map_err(domain)
        }
        .await;
        let offer = match started {
            Ok(offer) => offer,
            Err(error) => {
                let _ = component.stop().await;
                return Err(error);
            }
        };
        let command = CallCommand::Join {
            announcement,
            epoch,
            stream,
            offer,
        };
        let live = self
            .calls
            .entry(announcement.space)
            .or_insert_with(|| LiveCall::new(state.call.id()));
        if live.call != state.call.id() {
            live.stop().await;
            *live = LiveCall::new(state.call.id());
        }
        live.stop_media().await;
        live.media = Some(Media {
            component,
            stream,
            epoch,
            answered: false,
            muted: false,
            recording: None,
        });
        match self
            .control(announcement.space, state.thread, command)
            .await
        {
            Ok(_) => {}
            // Not yet sequenced: the media stays and a later pass reconciles either outcome.
            Err(error) if error.outcome() == Outcome::TimedOut => return Err(error),
            Err(error) => {
                if let Some(live) = self.calls.get_mut(&announcement.space) {
                    live.stop_media().await;
                }
                return Err(error);
            }
        }
        self.sync().await;
        self.view(op, announcement).await
    }

    async fn view(&self, op: OperationId, announcement: MessageRef) -> Result<Value> {
        crate::api::completed(op, view(&self.session(announcement).await?))
    }

    async fn status(&mut self, op: OperationId, announcement: MessageRef) -> Result<Value> {
        self.sync().await;
        let state = self.session(announcement).await?;
        let participant = state.call.participants().contains_key(&self.device());
        let mut connected = false;
        let mut held = None;
        let mut recording_frames = 0;
        let mut recording_directory = None;
        let live = self
            .calls
            .get_mut(&announcement.space)
            .filter(|live| live.call == state.call.id());
        if let Some(live) = live {
            held = live.held.clone();
            match live.media.as_mut() {
                Some(media) => {
                    // Keys behind the call's epoch are stale until the pass installs the next.
                    if media.epoch != state.call.epoch() {
                        held = held.or(Some(Outcome::EpochStale));
                    }
                    match media.component.control(Control::Stats).await {
                        Ok(Response::Stats(stats)) => connected = stats.connected,
                        Ok(_) => held = Some(Outcome::Failed),
                        Err(error) => held = Some(error.outcome()),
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
                None if participant => held = held.or(Some(Outcome::TargetUnavailable)),
                None => {}
            }
        } else if participant {
            held = Some(Outcome::TargetUnavailable);
        }
        let policy = self
            .runtime
            .endpoint()
            .call_speaking_policy(announcement.space)
            .await
            .map_err(domain)?;
        crate::api::completed(
            op,
            dto::CallMediaView {
                call: view(&state),
                connected,
                held,
                participant_cap: u32::try_from(state.call.cap()).unwrap_or(u32::MAX),
                speaking_policy_generation: policy.generation,
                recorders: state.recordings.keys().copied().collect(),
                recording_directory,
                recording_frames,
            },
        )
    }

    /// A device admitted into a space holds no call state until the members have given it:
    /// ask for it in every space where it still waits, and again when a request has had its
    /// time. The endpoint decides what is due, on its injected clock.
    async fn ask_for_state(&self) {
        if let Err(error) = self.runtime.endpoint().request_call_states().await {
            tracing::warn!(outcome = %error.outcome(), "call state request held");
        }
    }

    /// One reconcile pass over every call this device knows. A fault stays with its call.
    async fn sync(&mut self) {
        let sessions = match self.runtime.endpoint().call_sessions().await {
            Ok(sessions) => sessions,
            Err(error) => {
                tracing::warn!(outcome = %error.outcome(), "call state pass held");
                return;
            }
        };
        let mut seen = Vec::new();
        for (space, state) in sessions {
            seen.push(space);
            let Ok(state) = state else {
                if let Some(mut live) = self.calls.remove(&space) {
                    live.stop().await;
                }
                continue;
            };
            let mut live = match self.calls.remove(&space) {
                Some(live) if live.call == state.call.id() => live,
                Some(mut stale) => {
                    stale.stop().await;
                    LiveCall::new(state.call.id())
                }
                None => LiveCall::new(state.call.id()),
            };
            if !state.call.is_active() {
                live.stop().await;
                continue;
            }
            let result = self.reconcile(&state, &mut live).await;
            let held = result.err().map(|error| error.outcome());
            if held != live.held {
                if let Some(outcome) = &held {
                    tracing::warn!(%space, %outcome, "call media held");
                }
                live.held = held;
            }
            // Only a call this daemon serves, has withdrawn from or is still trying to
            // settle is worth remembering: what is not remembered gets no further pass.
            if live.media.is_some()
                || live.forwarder.is_some()
                || live.withdrawn.is_some()
                || live.ended.is_some()
                || live.held.is_some()
            {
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

    /// One pass over one call. Each step is its own fault domain: a step that fails is held
    /// and the others still run, so one participant's bad negotiation can never keep this
    /// device's media from the current epoch.
    async fn reconcile(&self, state: &CallSession, live: &mut LiveCall) -> Result<()> {
        tracing::debug!(space = %state.call.space(), "call pass");
        let own = self.device();
        let mine = state.call.participants().get(&own).copied();
        let now = self.runtime.endpoint().now();
        let mut held = None;
        // A media process outlives neither its participation nor its mode, nor itself.
        let dead = live
            .media
            .as_mut()
            .is_some_and(|m| m.component.has_exited());
        if dead || live.media.as_ref().is_some_and(|m| Some(m.stream) != mine) {
            live.stop_media().await;
        }
        if live.forwarder.as_mut().is_some_and(Component::has_exited) {
            live.stop().await;
        }
        // The current epoch's keys come before anything else and fail closed: a process on
        // keys behind the group would keep sending under an epoch the group has left, so one
        // that cannot take the current keys is stopped, not left running.
        if let Some(media) = live.media.as_mut()
            && media.epoch != state.call.epoch()
            && let Err(error) = self.install_epoch(state, media).await
        {
            live.stop_media().await;
            hold(&mut held, error);
        }
        // Participation without media, or a call whose forwarder lived in a daemon that is
        // gone, cannot be served: withdraw it, again if the call still shows it later.
        if let Some(stream) = mine
            && live.media.is_none()
            && due(
                live.withdrawn
                    .filter(|(s, _)| *s == stream)
                    .map(|(_, at)| at),
                now,
            )
        {
            let leave = CallCommand::Leave {
                announcement: state.announcement,
            };
            let sent = self
                .control(state.call.space(), state.thread, leave)
                .await
                .map(|_| ());
            if sent.is_ok() {
                live.withdrawn = Some((stream, now));
            }
            keep(&mut held, sent);
        }
        if state.call.owner() == own && live.forwarder.is_none() && due(live.ended, now) {
            let end = CallCommand::End {
                announcement: state.announcement,
            };
            let sent = self
                .control(state.call.space(), state.thread, end)
                .await
                .map(|_| ());
            if sent.is_ok() {
                live.ended = Some(now);
            }
            keep(&mut held, sent);
            return held.map_or(Ok(()), Err);
        }
        if live.forwarder.is_some() {
            keep(&mut held, self.reconcile_forwarder(state, live).await);
        }
        if let Some(media) = live.media.as_mut() {
            keep(&mut held, self.reconcile_media(state, media).await);
        }
        held.map_or(Ok(()), Err)
    }

    /// The forwarder follows the call snapshot and answers each new offer once. An offer it
    /// refuses is that participant's failure alone: the others are still answered, and the
    /// pass reports the refusal on the call.
    async fn reconcile_forwarder(&self, state: &CallSession, live: &mut LiveCall) -> Result<()> {
        tracing::debug!(space = %state.call.space(), "call negotiation");
        let forwarder = live
            .forwarder
            .as_mut()
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "forwarder stopped"))?;
        forwarder
            .control(Control::SyncCall(state.call.clone()))
            .await
            .map_err(domain)?;
        let participants = state.call.participants();
        live.negotiated
            .retain(|d, n| participants.get(d) == Some(&n.stream));
        let mut refused = None;
        for (device, offer) in &state.offers {
            let Some(stream) = participants.get(device).copied() else {
                continue;
            };
            if live.negotiated.contains_key(device) {
                continue;
            }
            let answered = forwarder
                .control(Control::Join {
                    call: state.call.clone(),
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
                            sent: None,
                        },
                    );
                }
                Err(error) => hold(&mut refused, error),
            }
        }
        let client = self.runtime.sequencer().await?;
        let now = self.runtime.endpoint().now();
        for device in unanswered(&live.negotiated, &state.answers, now) {
            let Some(negotiated) = live.negotiated.get_mut(&device) else {
                continue;
            };
            let command = CallCommand::Answer {
                announcement: state.announcement,
                device,
                stream: negotiated.stream,
                sdp: negotiated.answer.clone(),
            };
            self.runtime
                .endpoint()
                .call_command(state.call.space(), state.thread, command)
                .await
                .map_err(domain)?;
            client.flush();
            negotiated.sent = Some(now);
        }
        refused.map_or(Ok(()), Err)
    }

    /// Take the exporter keys of the call's current epoch into the media process.
    async fn install_epoch(&self, state: &CallSession, media: &mut Media) -> Result<()> {
        let keys = self
            .runtime
            .endpoint()
            .call_epoch_keys(state.announcement)
            .await
            .map_err(domain)?;
        let epoch = keys.context().epoch;
        media
            .component
            .request(Command::InstallEpoch(keys))
            .await
            .map_err(domain)?;
        media.epoch = epoch;
        tracing::debug!(space = %state.call.space(), epoch, "call epoch keys installed");
        Ok(())
    }

    async fn reconcile_media(&self, state: &CallSession, media: &mut Media) -> Result<()> {
        let own = self.device();
        if !media.answered
            && let Some(sdp) = state.answers.get(&own)
        {
            media
                .component
                .control(Control::AcceptAnswer {
                    sdp: sdp.as_str().to_owned(),
                })
                .await
                .map_err(domain)?;
            media.answered = true;
        }
        let muted = state.muted.contains(&own);
        if muted != media.muted {
            media
                .component
                .control(Control::SetMuted(muted))
                .await
                .map_err(domain)?;
            media.muted = muted;
        }
        // The sink opens only once the recording is sequenced: declared, ledgered, announced.
        if let Some(ledger) = state.recordings.get(&own).copied()
            && media.recording != Some(ledger)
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
        Ok(())
    }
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

fn view(state: &CallSession) -> dto::CallView {
    dto::CallView {
        announcement: state.announcement,
        participants: state.call.participants().keys().copied().collect(),
        active: state.call.is_active(),
        hidden_speaking: state.call.mode() == SpeakingMode::Hidden,
        assurance: state.assurance(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_control_is_due_when_never_sent_or_when_the_resend_time_has_passed_on_the_clock_it_is_given()
     {
        let sent = Timestamp::from_millis(1_000_000);
        // The clock is a value the caller injects: no sleeping, only moving it.
        assert!(due(None, sent));
        assert!(!due(Some(sent), sent));
        assert!(!due(
            Some(sent),
            sent.saturating_add(DurationMs::from_millis(4_999))
        ));
        assert!(due(Some(sent), sent.saturating_add(RESEND)));
        assert!(due(
            Some(sent),
            sent.saturating_add(DurationMs::from_millis(60_000))
        ));
    }

    #[test]
    fn an_answer_the_call_does_not_show_goes_out_again_only_when_it_is_due() {
        let (a, b, c) = (
            DeviceId::from_bytes([1; 16]),
            DeviceId::from_bytes([2; 16]),
            DeviceId::from_bytes([3; 16]),
        );
        let stream = StreamInstance::next(0).unwrap();
        let ours = Sdp::new("answer".into()).unwrap();
        let now = Timestamp::from_millis(1_000_000);
        let long_ago = Timestamp::from_millis(now.as_millis() - 2 * RESEND.as_millis());
        let negotiated = |sent| Negotiated {
            stream,
            answer: ours.clone(),
            sent,
        };
        let held = BTreeMap::from([
            (a, negotiated(None)),
            (b, negotiated(Some(now))),
            (c, negotiated(Some(long_ago))),
        ]);
        // Never sent, sent just now, sent long ago: the call shows none of them.
        assert_eq!(unanswered(&held, &BTreeMap::new(), now), vec![a, c]);
        // An answer the call shows is settled; a different one in its place is not.
        let shown = BTreeMap::from([(a, ours.clone()), (c, Sdp::new("other".into()).unwrap())]);
        assert_eq!(unanswered(&held, &shown, now), vec![c]);
        // Later on the injected clock, the one sent just now is due too.
        let later = now.saturating_add(RESEND);
        assert_eq!(unanswered(&held, &shown, later), vec![b, c]);
    }
}
