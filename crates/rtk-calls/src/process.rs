//! Process drivers (PRD §6.14, §25 B4). A single bounded ComputePool job owns the RTC state
//! at a time; all codec/DTLS/SFrame work runs there, off the Tokio executor. A pending IPC
//! read is pinned across UDP and timer events, so partial key frames cannot be cancelled.
use crate::{
    Error,
    audio::{MAX_PLAYBACK_FRAMES, ReceivedAudio},
    ipc::{Bootstrap, Command, Control, Response, Stats},
    keys::EpochKeys,
    media::{Datagram, Endpoint, EndpointOutput, Forwarder, ForwarderOutput, Voice},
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
    recording: Option<crate::recording::Recording>,
}
impl State {
    fn collect_media(&mut self, out: EndpointOutput) -> Vec<Datagram> {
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
                let out = match self.voice {
                    Some(voice) => endpoint.tick(now, voice)?,
                    None => endpoint.tick_audio(now)?,
                };
                Ok(self.collect_media(out))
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
                Ok(self.collect_media(out))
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
                    Engine::Media(endpoint) => endpoint.install_epoch(keys)?,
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
                    packets = self.collect_media(out);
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
                    self.engine = Engine::Forwarder(Forwarder::new(&call, local, now)?);
                    Response::Ready { local, offer: None }
                }
                Control::AcceptAnswer { sdp } => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    let out = endpoint.accept_answer(&sdp, now)?;
                    packets = self.collect_media(out);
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
                Control::SetMuted(muted) => {
                    let Engine::Media(endpoint) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    endpoint.set_muted(muted);
                    Response::Ack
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
                    let (answer, out) = forwarder.join(&call, device, &offer, now)?;
                    packets = self.collect_forwarder(out);
                    Response::Answer(answer)
                }
                Control::SyncCall(call) => {
                    let Engine::Forwarder(forwarder) = &mut self.engine else {
                        return Err(Error::PolicyDenied);
                    };
                    forwarder.sync_call(&call)?;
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

/// Run a component using an already authenticated daemon connection. The connection
/// owns its lifetime: EOF/malformed command stops media and drops all keys. The caller
/// must discard the stream on cancellation. No detached tasks or channels are created.
pub async fn run(role: Role, mut control: rtk_ipc::AuthenticatedUnixStream) -> Result<(), Error> {
    let pool =
        ComputePool::new(NonZeroUsize::MIN, NonZeroUsize::MIN).map_err(|_| Error::Transport)?;
    let mut state = State {
        engine: Engine::Empty,
        keys: None,
        voice: None,
        audio: VecDeque::new(),
        stats: Stats::default(),
        role,
        recording: None,
    };
    let mut socket: Option<UdpSocket> = None;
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
            let incoming = control.recv();
            tokio::pin!(incoming);
            loop {
                let current = now(&mut last);
                let wait = state.deadline().map_or(Duration::from_secs(3600), |at| {
                    at.saturating_duration_since(current)
                });
                let mut buffer = [0; 2048];
                tokio::select! {
                    result = &mut incoming => break Zeroizing::new(result?),
                    received = receive_udp(&socket, &mut buffer) => {
                        let Ok((size, source)) = received else {
                            // The network failed, not the call: pause, so that a failure that
                            // lasts does not spin, and listen again.
                            tokio::time::sleep(NETWORK_PAUSE).await;
                            continue;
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
                    () = tokio::time::sleep(wait) => {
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
        if role == Role::Forwarder && matches!(bytes.first(), Some(1 | 2)) {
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
                socket = Some(UdpSocket::bind(bind).await?);
            } else if !matches!(&command, Command::Control(Control::StartForwarder { .. })) {
                return Err(Error::Conflict);
            }
        }
        let local = socket.as_ref().map(UdpSocket::local_addr).transpose()?;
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
            Err(error) => Response::Refused {
                outcome: error.outcome(),
                reason: error.to_string(),
            },
        };
        // A stuck controller cannot keep keys alive indefinitely while responses queue.
        // Cancelling a partial send here is safe because run ends and drops the socket.
        let encoded = Zeroizing::new(response.encode()?);
        tokio::time::timeout(Duration::from_secs(1), control.send(&encoded))
            .await
            .map_err(|_| Error::Transport)??;
        if stop {
            return Ok(());
        }
    }
}
async fn receive_udp(
    socket: &Option<UdpSocket>,
    buffer: &mut [u8],
) -> Result<(usize, SocketAddr), Error> {
    match socket {
        Some(socket) => Ok(socket.recv_from(buffer).await?),
        None => std::future::pending().await,
    }
}
async fn transmit(
    socket: &Option<UdpSocket>,
    packets: Vec<Datagram>,
    role: Role,
    started: Instant,
) -> Result<(), Error> {
    if role == Role::Media {
        // Anchor to the job's wake, never its content-dependent completion time.
        // An overloaded job already past the offset sends without another delay.
        tokio::time::sleep_until((started + MEDIA_SEND_OFFSET).into()).await;
    }
    for packet in packets {
        let socket = socket.as_ref().ok_or(Error::Inactive)?;
        if socket.local_addr()? != packet.source {
            return Err(Error::PolicyDenied);
        }
        // A datagram the host cannot send is a lost datagram, as on any path: a network that
        // comes and goes, or one participant's unreachable address, never ends the process.
        let _ = tokio::time::timeout(
            NETWORK_PAUSE,
            socket.send_to(&packet.contents, packet.destination),
        )
        .await;
    }
    Ok(())
}

/// Binaries accept `--control SOCKET EXPECTED_DAEMON_UID`. A fresh bootstrap
/// token arrives only on stdin; both peer credentials and the token are required.
pub fn main_for(role: Role) -> std::process::ExitCode {
    let result = (|| {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() != Some("--control") {
            return Err(Error::Malformed);
        }
        let path = args.next().ok_or(Error::Malformed)?;
        let uid = args
            .next()
            .ok_or(Error::Malformed)?
            .parse()
            .map_err(|_| Error::Malformed)?;
        if args.next().is_some() {
            return Err(Error::Malformed);
        }
        let bootstrap = Bootstrap::read_from(&mut std::io::stdin().lock())?;
        let (_, token) = bootstrap.registry()?;
        drop(bootstrap);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let stream = rtk_ipc::connect_unix_with_server_uid(path, &token, uid).await?;
                run(role, stream).await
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
