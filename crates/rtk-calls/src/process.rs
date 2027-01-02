//! Process drivers (PRD §6.14, §25 B4). A single bounded ComputePool job owns the RTC state
//! at a time; Opus/DTLS/SFrame work runs there, off the Tokio executor. A pending IPC
//! read is pinned across UDP and timer events, so partial key frames cannot be cancelled.
use crate::{
    Error,
    audio::{MAX_PLAYBACK_FRAMES, ReceivedAudio},
    ipc::{Bootstrap, Command, Control, Response, Stats},
    keys::EpochKeys,
    link::Link,
    media::{Datagram, Endpoint, EndpointOutput, Forwarder, ForwarderOutput, Voice},
    service::{self, Settings},
};
use rtk_crypto::ComputePool;
use rtk_env::{Clock, SystemClock};
use rtk_types::HasOutcome;
use std::{
    collections::VecDeque,
    net::SocketAddr,
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;
use zeroize::Zeroizing;

// Cover the measured worst-case Opus encode time (~0.4 ms), including jobs
// that release a previously queued packet after network feedback or a timeout.
const MEDIA_SEND_OFFSET: Duration = Duration::from_millis(2);

/// How long one datagram may wait for the socket, and how long a failed receive pauses.
const NETWORK_PAUSE: Duration = Duration::from_millis(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Media,
    Forwarder,
}
enum Engine {
    Empty,
    Media(Box<Endpoint>),
    Forwarder(Forwarder),
}
struct State {
    engine: Engine,
    keys: Option<EpochKeys>,
    voice: Option<Voice>,
    audio: VecDeque<ReceivedAudio>,
    stats: Stats,
    role: Role,
    video: crate::vp8::Codecs,
    recording: Option<crate::recording::Recording>,
}
impl State {
    fn collect_media(&mut self, out: EndpointOutput, now: Instant) -> Vec<Datagram> {
        for frame in out.video {
            self.video.receive(now, frame);
        }
        if let Some(recording) = self.recording.as_mut() {
            for audio in &out.captured {
                recording.write(audio);
            }
        }
        for frame in out.media {
            if let Some(recording) = self.recording.as_mut() {
                recording.write(&frame.audio);
            }
            let n = self.stats.received.entry(frame.sender).or_default();
            *n = n.saturating_add(1);
            // Live playback favors fresh audio when its consumer stalls.
            if self.audio.len() == MAX_PLAYBACK_FRAMES {
                self.audio.pop_front();
            }
            self.audio.push_back(frame.audio);
        }
        self.stats.rejected = self.stats.rejected.saturating_add(out.rejected_frames);
        out.datagrams
    }
    fn collect_forwarder(&mut self, out: ForwarderOutput) -> Vec<Datagram> {
        self.stats.forwarded = self.stats.forwarded.saturating_add(out.relayed);
        out.datagrams
    }
    fn tick(&mut self, now: Instant) -> Result<Vec<Datagram>, Error> {
        match &mut self.engine {
            Engine::Empty => Ok(Vec::new()),
            Engine::Media(endpoint) => {
                self.video.tick(endpoint, now);
                let out = match self.voice {
                    Some(voice) => endpoint.tick(now, voice)?,
                    None => endpoint.tick_audio(now)?,
                };
                Ok(self.collect_media(out, now))
            }
            Engine::Forwarder(forwarder) => {
                let out = forwarder.tick(now)?;
                Ok(self.collect_forwarder(out))
            }
        }
    }
    fn receive(
        &mut self,
        now: Instant,
        source: SocketAddr,
        bytes: &[u8],
    ) -> Result<Vec<Datagram>, Error> {
        match &mut self.engine {
            Engine::Empty => Ok(Vec::new()),
            Engine::Media(endpoint) => {
                let out = endpoint.receive(now, source, bytes)?;
                Ok(self.collect_media(out, now))
            }
            Engine::Forwarder(forwarder) => {
                let out = forwarder.receive(now, source, bytes)?;
                Ok(self.collect_forwarder(out))
            }
        }
    }
    fn command(
        &mut self,
        command: Command,
        local: Option<SocketAddr>,
        now: Instant,
    ) -> Result<(Response, Vec<Datagram>), Error> {
        let mut packets = Vec::new();
        let response = match command {
            Command::Video(pixels) => {
                let Engine::Media(endpoint) = &mut self.engine else {
                    return Err(Error::PolicyDenied);
                };
                self.video.capture(endpoint, now, pixels)?;
                Response::Ack
            }
            Command::Audio(frame) => {
                let Engine::Media(endpoint) = &mut self.engine else {
                    return Err(Error::PolicyDenied);
                };
                endpoint.queue_audio(frame)?;
                self.voice = None;
                Response::Ack
            }
            Command::InstallEpoch(keys) => {
                if self.role != Role::Media {
                    return Err(Error::PolicyDenied);
                }
                match &mut self.engine {
                    Engine::Media(endpoint) => {
                        endpoint.install_epoch(keys)?;
                        self.video.reset();
                    }
                    Engine::Empty => {
                        if self.keys.is_some() {
                            return Err(Error::Conflict);
                        }
                        self.keys = Some(keys);
                    }
                    Engine::Forwarder(_) => return Err(Error::PolicyDenied),
                }
                Response::Ack
            }
            Command::Control(control) => match control {
                Control::StartMedia {
                    forwarder,
                    cap,
                    mode,
                    ..
                } => {
                    if self.role != Role::Media || !matches!(self.engine, Engine::Empty) {
                        return Err(Error::PolicyDenied);
                    }
                    let keys = self.keys.take().ok_or(Error::Inactive)?;
                    let local = local.ok_or(Error::Inactive)?;
                    let (endpoint, offer, out) =
                        Endpoint::new(keys, cap, mode, local, forwarder, now)?;
                    packets = self.collect_media(out, now);
                    self.engine = Engine::Media(Box::new(endpoint));
                    Response::Ready {
                        local,
                        offer: Some(offer),
                    }
                }
                Control::BindForwarder { .. } => {
                    if self.role != Role::Forwarder || !matches!(self.engine, Engine::Empty) {
                        return Err(Error::PolicyDenied);
                    }
                    Response::Ready {
                        local: local.ok_or(Error::Inactive)?,
                        offer: None,
                    }
                }
                Control::StartForwarder { call, .. } => {
                    if self.role != Role::Forwarder || !matches!(self.engine, Engine::Empty) {
                        return Err(Error::PolicyDenied);
                    }
                    let local = local.ok_or(Error::Inactive)?;
                    self.engine = Engine::Forwarder(Forwarder::new(call, local, now)?);
                    Response::Ready { local, offer: None }
                }
                Control::AcceptAnswer { sdp } => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    let out = endpoint.accept_answer(&sdp, now)?;
                    packets = self.collect_media(out, now);
                    Response::Ack
                }
                #[cfg(feature = "test-support")]
                Control::SetVoice(voice) => {
                    if self.role != Role::Media {
                        return Err(Error::PolicyDenied);
                    }
                    self.voice = Some(voice);
                    Response::Ack
                }
                Control::StartRecording { directory } => {
                    if !matches!(self.engine, Engine::Media(_)) || self.recording.is_some() {
                        return Err(Error::PolicyDenied);
                    }
                    self.recording = Some(crate::recording::Recording::start(directory)?);
                    Response::Ack
                }
                Control::RecordingStatus => Response::Recording {
                    frames: self.recording.as_ref().ok_or(Error::Inactive)?.status()?,
                },
                Control::MuteSources(muted) => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    self.audio.retain(|frame| !muted.contains(&frame.sender));
                    self.video.discard(&muted);
                    endpoint.mute_sources(muted);
                    Response::Ack
                }
                Control::SetMuted(muted) => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    if muted {
                        self.video.stop();
                    }
                    endpoint.set_muted(muted);
                    Response::Ack
                }
                Control::ReadVideo => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    if !endpoint.video_enabled() {
                        return Err(Error::VideoUnavailable);
                    }
                    Response::Video(self.video.read()?)
                }
                Control::ReadAudio => {
                    if !matches!(self.engine, Engine::Media(_)) {
                        return Err(Error::PolicyDenied);
                    }
                    Response::Audio(self.audio.drain(..).collect())
                }
                Control::Join {
                    call,
                    device,
                    offer,
                } => {
                    let Engine::Forwarder(forwarder) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    let (answer, out) = forwarder.join(call, device, &offer, now)?;
                    packets = self.collect_forwarder(out);
                    Response::Answer(answer)
                }
                Control::SyncCall(call) => {
                    let Engine::Forwarder(forwarder) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    // Exercise a stalled forwarder without platform-specific process signals.
                    #[cfg(feature = "test-support")]
                    rtk_env::failpoint!("calls.forwarder_sync").map_err(|_| Error::Transport)?;
                    forwarder.sync_call(call)?;
                    Response::Ack
                }
                Control::Stats => {
                    self.stats.connected = match &self.engine {
                        Engine::Empty => false,
                        Engine::Media(endpoint) => endpoint.is_connected(),
                        Engine::Forwarder(forwarder) => forwarder.participant_count() > 0,
                    };
                    Response::Stats(self.stats.clone())
                }
                Control::Stop => {
                    self.engine = Engine::Empty;
                    self.keys = None;
                    self.recording = None;
                    self.audio.clear();
                    self.video.reset();
                    Response::Ack
                }
            },
        };
        Ok((response, packets))
    }
    fn deadline(&self) -> Option<Instant> {
        match &self.engine {
            Engine::Empty => None,
            Engine::Media(e) => e.deadline(),
            Engine::Forwarder(f) => f.deadline(),
        }
    }
}

/// The time until the next deadline of the media.
///
/// Tokio's timer on Windows is as coarse as the system's tick of about 16 ms, too coarse for a
/// frame every 20 ms: every other one would be skipped. The standard library sleeps precisely
/// there, on a thread of its own.
#[derive(Default)]
struct Alarm {
    /// The sleep that runs, and the deadline it is for. It outlives a wait that something else
    /// ended, so that packets do not start one each.
    #[cfg(windows)]
    asleep: Option<(Instant, tokio::task::JoinHandle<()>)>,
}
impl Alarm {
    /// Wait `rest`, the time that is left until `at`. It may end early.
    #[cfg(not(windows))]
    async fn wait(&mut self, _at: Instant, rest: Duration) {
        tokio::time::sleep(rest).await;
    }
    #[cfg(windows)]
    async fn wait(&mut self, at: Instant, rest: Duration) {
        /// More than one tick, and more than one frame.
        const PRECISE: Duration = Duration::from_millis(40);
        if let Some(coarse) = rest.checked_sub(PRECISE).filter(|rest| !rest.is_zero()) {
            return tokio::time::sleep(coarse).await;
        }
        if self.asleep.as_ref().is_none_or(|(until, _)| *until != at) {
            self.asleep = Some((at, sleep_precisely(rest)));
        }
        if let Some((_, sleep)) = &mut self.asleep {
            let _ = sleep.await;
        }
        self.asleep = None;
    }
}
#[cfg(windows)]
fn sleep_precisely(rest: Duration) -> tokio::task::JoinHandle<()> {
    tokio::task::spawn_blocking(move || std::thread::sleep(rest))
}

/// Whether a failed receive tells of one datagram and not of the network. Windows reports so that
/// an earlier datagram found nobody, and that one that arrived is larger than any of ours.
fn concerns_one_datagram(error: &std::io::Error) -> bool {
    const WSAEMSGSIZE: i32 = 10040;
    cfg!(windows)
        && (error.kind() == std::io::ErrorKind::ConnectionReset
            || error.raw_os_error() == Some(WSAEMSGSIZE))
}

/// Run a component using an already authenticated connection of its controller. The connection
/// owns its lifetime: EOF/malformed command stops media and drops all keys. The caller
/// must discard the connection on cancellation. No detached tasks or channels are created.
/// A forwarder that serves others takes its sockets from `service`, not from the controller.
pub(crate) async fn run(
    role: Role,
    mut control: Link,
    service: Option<&Settings>,
) -> Result<(), Error> {
    let pool =
        ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN).map_err(|_| Error::Transport)?;
    let mut state = State {
        engine: Engine::Empty,
        keys: None,
        voice: None,
        audio: VecDeque::new(),
        stats: Stats::default(),
        role,
        video: crate::vp8::Codecs::new(tokio::runtime::Handle::current()),
        recording: None,
    };
    // The socket, with the address that the others send to.
    let mut socket: Option<(UdpSocket, SocketAddr)> = None;
    let mut alarm = Alarm::default();
    let origin = Instant::now();
    let origin_time = SystemClock.now();
    let mut last = origin;
    let now = |last: &mut Instant| {
        let elapsed = SystemClock.now().saturating_since(origin_time);
        *last = origin
            .checked_add(Duration::from_millis(elapsed.as_millis()))
            .unwrap_or(*last)
            .max(*last);
        *last
    };
    loop {
        let bytes = {
            let incoming = async {
                match service {
                    Some(_) => tokio::time::timeout(service::SILENCE, control.recv())
                        .await
                        .map_err(|_| Error::Transport)?,
                    None => control.recv().await,
                }
            };
            tokio::pin!(incoming);
            loop {
                let current = now(&mut last);
                let at = state
                    .deadline()
                    .unwrap_or(current + Duration::from_secs(3600));
                let wait = at.saturating_duration_since(current);
                let mut buffer = [0; 2048];
                tokio::select! {
                    result = &mut incoming => break Zeroizing::new(result?),
                    received = receive_udp(&socket, &mut buffer) => {
                        let (size, source) = match received {
                            Ok(received) => received,
                            Err(error) if concerns_one_datagram(&error) => continue,
                            // The network failed, not the call: pause, so that a failure that
                            // lasts does not spin, and listen again.
                            Err(_) => {
                                tokio::time::sleep(NETWORK_PAUSE).await;
                                continue;
                            }
                        };
                        let current = now(&mut last);
                        let started = Instant::now();
                        let (next, result) = pool
                            .submit(move || {
                                let result = state.receive(current, source, &buffer[..size]);
                                (state, result)
                            })
                            .map_err(|_| Error::Transport)?
                            .await
                            .map_err(|_| Error::Transport)?;
                        state = next;
                        match result {
                            Ok(packets) if !packets.is_empty() => transmit(&socket, packets, role, started).await?,
                            Ok(_) => {},
                            Err(Error::Malformed | Error::PolicyDenied) => {},
                            Err(error) => return Err(error),
                        }
                    }
                    () = alarm.wait(at, wait) => {
                        let current = now(&mut last);
                        let started = Instant::now();
                        let (next, result) = pool
                            .submit(move || {
                                let result = state.tick(current);
                                (state, result)
                            })
                            .map_err(|_| Error::Transport)?
                            .await
                            .map_err(|_| Error::Transport)?;
                        state = next;
                        // str0m may queue encoded media for the next timer job.
                        // Pad this job even when it returns no datagrams, so that
                        // next wake cannot inherit the encoding cost either.
                        transmit(&socket, result?, role, started).await?;
                    }
                }
            }
        };
        // The SFU rejects the key opcode before interpreting any secret-bearing
        // payload. It never constructs EpochKeys even for a hostile controller.
        if role == Role::Forwarder && matches!(bytes.first(), Some(1..=3)) {
            return Err(Error::PolicyDenied);
        }
        let command = Command::decode(&bytes)?;
        let stop = matches!(command, Command::Control(Control::Stop));
        let bind = match &command {
            Command::Control(
                Control::StartMedia { bind, .. }
                | Control::StartForwarder { bind, .. }
                | Control::BindForwarder { bind },
            ) => Some(*bind),
            _ => None,
        };
        if let Some(bind) = bind {
            if socket.is_none() {
                socket = Some(match service {
                    Some(settings) => match settings.socket().await {
                        Ok(bound) => bound,
                        Err(error) => {
                            answer(&mut control, &refused(&error)).await?;
                            return Err(error);
                        }
                    },
                    None => {
                        let socket = UdpSocket::bind(bind).await?;
                        let local = socket.local_addr()?;
                        (socket, local)
                    }
                });
            } else if !matches!(&command, Command::Control(Control::StartForwarder { .. })) {
                return Err(Error::Conflict);
            }
        }
        let local = socket.as_ref().map(|(_, local)| *local);
        let current = now(&mut last);
        let started = Instant::now();
        let (next, result) = pool
            .submit(move || {
                let result = state.command(command, local, current);
                (state, result)
            })
            .map_err(|_| Error::Transport)?
            .await
            .map_err(|_| Error::Transport)?;
        state = next;
        let response = match result {
            Ok((response, packets)) => {
                if !packets.is_empty() {
                    transmit(&socket, packets, role, started).await?;
                }
                response
            }
            Err(error) => refused(&error),
        };
        answer(&mut control, &response).await?;
        if stop {
            return Ok(());
        }
    }
}
pub(crate) fn refused(error: &Error) -> Response {
    Response::Refused {
        outcome: error.outcome(),
        reason: error.to_string(),
    }
}
/// A stuck controller cannot keep keys alive indefinitely while responses queue.
/// Cancelling a partial send here is safe because run ends and drops the connection.
async fn answer(control: &mut Link, response: &Response) -> Result<(), Error> {
    let encoded = Zeroizing::new(response.encode()?);
    tokio::time::timeout(Duration::from_secs(1), control.send(&encoded))
        .await
        .map_err(|_| Error::Transport)?
}
async fn receive_udp(
    socket: &Option<(UdpSocket, SocketAddr)>,
    buffer: &mut [u8],
) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some((socket, _)) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}
async fn transmit(
    socket: &Option<(UdpSocket, SocketAddr)>,
    packets: Vec<Datagram>,
    role: Role,
    started: Instant,
) -> Result<(), Error> {
    if role == Role::Media {
        // Anchor to the job's wake, never its content-dependent completion time.
        // An overloaded job already past the offset sends without another delay.
        #[cfg(not(windows))]
        tokio::time::sleep_until((started + MEDIA_SEND_OFFSET).into()).await;
        #[cfg(windows)]
        if let Some(rest) = MEDIA_SEND_OFFSET.checked_sub(started.elapsed()) {
            let _ = sleep_precisely(rest).await;
        }
    }
    // One shared socket wait per batch. A burst of video must not consume
    // a full voice interval per fragment when the socket is congested.
    let deadline = tokio::time::Instant::now() + NETWORK_PAUSE;
    for packet in packets {
        let (socket, local) = socket.as_ref().ok_or(Error::Inactive)?;
        if *local != packet.source {
            return Err(Error::PolicyDenied);
        }
        // A datagram the host cannot send is a lost datagram, as on any path: a network that
        // comes and goes, or one participant's unreachable address, never ends the process.
        let _ = tokio::time::timeout_at(
            deadline,
            socket.send_to(&packet.contents, packet.destination),
        )
        .await;
    }
    Ok(())
}

/// Binaries accept `--control SOCKET EXPECTED_DAEMON_UID`. A fresh bootstrap
/// token arrives only on stdin; both peer credentials and the token are required.
/// The forwarder also takes the commands of an operator who runs it for others.
pub fn main_for(role: Role) -> std::process::ExitCode {
    let result = (|| {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if matches!(&args[..], [only] if only == "--version") {
            let name = match role {
                Role::Media => "rtk-calls-media",
                Role::Forwarder => "rtk-forwarder",
            };
            println!(
                "{}",
                rtk_env::build_description(name, env!("CARGO_PKG_VERSION"))
            );
            return Ok(());
        }
        if role == Role::Forwarder && args.first().is_none_or(|arg| arg != "--control") {
            return service::command(args);
        }
        let [flag, path, uid] = &args[..] else {
            return Err(Error::Malformed);
        };
        if flag != "--control" {
            return Err(Error::Malformed);
        }
        let uid = uid
            .to_str()
            .and_then(|uid| uid.parse().ok())
            .ok_or(Error::Malformed)?;
        let bootstrap = Bootstrap::read_from(&mut std::io::stdin().lock())?;
        let (_, token) = bootstrap.registry()?;
        drop(bootstrap);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let stream = rtk_ipc::connect_with_server_uid(path, &token, uid).await?;
                run(role, Link::Local(stream), None).await
            })
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error}", error.outcome());
            std::process::ExitCode::FAILURE
        }
    }
}
