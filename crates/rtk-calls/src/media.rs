//! Sans-I/O str0m endpoint and ICE-lite forwarder. Feed UDP and monotonic time,
//! then send the returned datagrams. SDP must travel over an authenticated channel.
//! No endpoint ever accepts a remote address other than its configured forwarder.
use crate::{
    Error,
    audio::{Decoder, Encoder, MAX_QUEUED_AUDIO, PcmFrame, ReceivedAudio, SAMPLES_PER_FRAME},
    keys::{ENCRYPTED_FRAME_BYTES, EpochKeys, FRAME_MILLIS, MediaCrypto},
    machine::{CallId, MAX_PARTICIPANTS, RelayedCall, SendProfile, SpeakingMode, StreamInstance},
};
use rtk_types::DeviceId;
#[cfg(feature = "test-support")]
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::SocketAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    time::{Duration, Instant},
};
use str0m::{
    Candidate, Event, Input, Output, Rtc, RtcConfig,
    change::{SdpAnswer, SdpOffer, SdpPendingOffer},
    media::{Direction, Frequency, MediaData, MediaKind, MediaTime, Mid},
    net::{Protocol, Receive},
    rtp::{Extension, ExtensionMap},
};

pub const MAX_SDP_BYTES: usize = 64 * 1024;
const MAX_DATAGRAM_BYTES: usize = 2048;
/// A forwarder silent for this long is gone, or out of reach: it misses several ICE checks.
const FORWARDER_SILENCE: Duration = Duration::from_secs(10);

/// DTLS/SRTP/SRTCP/STUN only. No decrypted media is returned by the forwarder.
#[derive(Clone, Debug)]
pub struct Datagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub contents: Vec<u8>,
}

/// Compatibility test source. Real callers queue PCM and call `Endpoint::tick_audio`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "test-support", derive(Serialize, Deserialize))]
pub enum Voice {
    Speaking,
    #[default]
    Silent,
}
impl Voice {
    fn pcm(self) -> PcmFrame {
        let mut frame = vec![0; SAMPLES_PER_FRAME];
        if self == Self::Speaking {
            // A 400 Hz tone with an integral number of cycles per 20 ms slot.
            for (i, sample) in frame.iter_mut().enumerate() {
                *sample = (12_000.0 * (std::f64::consts::TAU * i as f64 / 120.0).sin()) as i16;
            }
        }
        PcmFrame::new(frame).expect("fixed frame size")
    }
}

/// Plaintext stays at the endpoint and is zeroized when the consumer releases it.
pub struct ReceivedFrame {
    pub sender: DeviceId,
    pub audio: ReceivedAudio,
}

#[derive(Default)]
pub struct EndpointOutput {
    pub datagrams: Vec<Datagram>,
    pub media: Vec<ReceivedFrame>,
    /// The endpoint's own clocked transmission, for its declared local recorder.
    pub captured: Vec<ReceivedAudio>,
    pub rejected_frames: u64,
}

fn slot_size(mode: SpeakingMode, hidden_video: bool, bytes: usize) -> bool {
    match mode {
        SpeakingMode::Hidden if hidden_video => bytes == crate::video::ENCRYPTED,
        SpeakingMode::Hidden => bytes == ENCRYPTED_FRAME_BYTES,
        SpeakingMode::Visible => matches!(bytes, ENCRYPTED_FRAME_BYTES | crate::video::ENCRYPTED),
    }
}

fn rtc_config(lite: bool, mode: SpeakingMode) -> RtcConfig {
    let mut extensions = ExtensionMap::empty();
    extensions.set(4, Extension::RtpMid);
    if mode == SpeakingMode::Visible {
        extensions.set(1, Extension::AudioLevel);
    }
    Rtc::builder()
        .set_ice_lite(lite)
        .clear_codecs()
        .enable_opus(true, false)
        .set_extension_map(extensions)
        .set_stats_interval(None)
}

// Every mutation is immediately drained to Timeout before the next mutation.
struct Session {
    rtc: Rtc,
    timeout: Instant,
    connected: bool,
    uplink: Option<Mid>,
    downlinks: Vec<Mid>,
}
#[derive(Default)]
struct Batch {
    packets: Vec<Datagram>,
    media: Vec<MediaData>,
}
impl Session {
    fn new(
        now: Instant,
        local: SocketAddr,
        lite: bool,
        mode: SpeakingMode,
    ) -> Result<(Self, Batch), Error> {
        let rtc = guarded(|| Ok(rtc_config(lite, mode).build(now)))?;
        let mut session = Self {
            rtc,
            timeout: now,
            connected: false,
            uplink: None,
            downlinks: Vec::new(),
        };
        let mut batch = session.drain()?;
        let candidate = Candidate::host(local, "udp").map_err(|_| Error::Malformed)?;
        session.rtc.add_local_candidate(candidate);
        batch.append(session.drain()?);
        Ok((session, batch))
    }
    fn drain(&mut self) -> Result<Batch, Error> {
        guarded(|| {
            let mut out = Batch::default();
            for _ in 0..512 {
                match self.rtc.poll_output().map_err(|_| Error::Transport)? {
                    Output::Timeout(at) => {
                        self.timeout = at;
                        return Ok(out);
                    }
                    Output::Transmit(packet) => out.packets.push(Datagram {
                        source: packet.source,
                        destination: packet.destination,
                        contents: packet.contents.to_vec(),
                    }),
                    Output::Event(Event::Connected) => self.connected = true,
                    Output::Event(Event::Closed) => return Err(Error::Transport),
                    Output::Event(Event::MediaAdded(media)) => match media.direction {
                        Direction::RecvOnly => {
                            self.uplink = Some(media.mid);
                        }
                        Direction::SendOnly => self.downlinks.push(media.mid),
                        _ => return Err(Error::Nonconforming),
                    },
                    Output::Event(Event::MediaData(data)) => out.media.push(data),
                    _ => {}
                }
            }
            Err(Error::Transport)
        })
    }
    fn input(&mut self, input: Input<'_>) -> Result<Batch, Error> {
        guarded(|| self.rtc.handle_input(input).map_err(|_| Error::Transport))?;
        self.drain()
    }
}
impl Batch {
    fn append(&mut self, other: Self) {
        self.packets.extend(other.packets);
        self.media.extend(other.media);
    }
}
fn guarded<T>(operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
    catch_unwind(AssertUnwindSafe(operation)).map_err(|_| Error::Transport)?
}

/// One endpoint, one remote (the SFU). The only keys it owns are SFrame epoch keys
/// and WebRTC's per-hop ephemeral state. It has no device signing key or MLS group.
pub struct Endpoint {
    session: Option<Session>,
    crypto: Option<MediaCrypto>,
    pending: Option<SdpPendingOffer>,
    local: SocketAddr,
    forwarder: SocketAddr,
    send_mid: Mid,
    mode: SpeakingMode,
    hidden_video: bool,
    next_frame: Option<Instant>,
    media_ticks: u64,
    last_now: Instant,
    /// When the forwarder was last heard: it answers the endpoint's ICE checks every few seconds.
    last_heard: Instant,
    encoder: Encoder,
    decoders: BTreeMap<DeviceId, (Decoder, Instant)>,
    decode_clock: Instant,
    decode_slot: u128,
    decode_counts: BTreeMap<DeviceId, u8>,
    receive_cap: usize,
    audio: VecDeque<PcmFrame>,
    video: crate::video::Video,
    muted_sources: BTreeSet<DeviceId>,
    muted: bool,
}
impl Endpoint {
    /// B4 conformance harness only. Production never negotiates this from a peer.
    #[cfg(feature = "test-support")]
    pub fn measure_hidden_video(&mut self) {
        self.hidden_video = true;
    }

    pub fn new(
        keys: EpochKeys,
        cap: usize,
        mode: SpeakingMode,
        local: SocketAddr,
        forwarder: SocketAddr,
        now: Instant,
    ) -> Result<(Self, String, EndpointOutput), Error> {
        if !(2..=MAX_PARTICIPANTS).contains(&cap)
            || local.port() == 0
            || forwarder.port() == 0
            || local.ip().is_unspecified()
            || forwarder.ip().is_unspecified()
            || forwarder.ip().is_multicast()
        {
            return Err(Error::Malformed);
        }
        let crypto = MediaCrypto::new(keys)?;
        let (mut session, mut batch) = Session::new(now, local, false, mode)?;
        let (send_mid, offer, pending) = guarded(|| {
            let mut change = session.rtc.sdp_api();
            let send_mid =
                change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
            for _ in 1..cap {
                change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
            }
            let (offer, pending) = change.apply().ok_or(Error::Transport)?;
            Ok((send_mid, offer, pending))
        })?;
        batch.append(session.drain()?);
        // These format parameters declare the fixed encoder profile. The actual
        // endpoint also checks every frame's length and schedules independently of voice.
        let offer = mark_cbr(&offer.to_sdp_string());
        let mut endpoint = Self {
            session: Some(session),
            crypto: Some(crypto),
            pending: Some(pending),
            local,
            forwarder,
            send_mid,
            hidden_video: crate::video::HIDDEN_VIDEO_STREAM_BPS.is_some(),
            mode,
            next_frame: None,
            media_ticks: 0,
            last_now: now,
            last_heard: now,
            encoder: Encoder::new()?,
            decoders: BTreeMap::new(),
            decode_clock: now,
            decode_slot: 0,
            decode_counts: BTreeMap::new(),
            receive_cap: cap - 1,
            audio: VecDeque::new(),
            video: Default::default(),
            muted_sources: BTreeSet::new(),
            muted: false,
        };
        let out = endpoint.output(batch, now)?;
        Ok((endpoint, offer, out))
    }
    /// Whether this endpoint has a connection to the forwarder and still hears it.
    pub fn is_connected(&self) -> bool {
        self.established() && self.last_now.duration_since(self.last_heard) < FORWARDER_SILENCE
    }
    fn established(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.connected)
    }
    pub fn is_closed(&self) -> bool {
        self.session.is_none()
    }
    /// Resource-bound evidence only; no codec internals or audio are exposed.
    #[cfg(feature = "test-support")]
    pub fn decoder_senders_for_test(&self) -> Vec<DeviceId> {
        self.decoders.keys().copied().collect()
    }
    pub fn close(&mut self) {
        self.session = None;
        self.crypto = None;
        self.pending = None;
        self.video = Default::default();
        self.next_frame = None;
        self.audio.clear();
        self.decoders.clear();
        self.decode_counts.clear();
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.session
            .as_ref()
            .map(|s| self.next_frame.map_or(s.timeout, |f| f.min(s.timeout)))
    }
    pub fn install_epoch(&mut self, keys: EpochKeys) -> Result<(), Error> {
        self.crypto
            .as_mut()
            .ok_or(Error::Inactive)?
            .install_epoch(keys)?;
        self.video = Default::default();
        let context = self.crypto.as_ref().ok_or(Error::Inactive)?.context();
        self.decoders
            .retain(|device, _| context.members.contains(device));
        self.decode_counts
            .retain(|device, _| context.members.contains(device));
        Ok(())
    }
    pub(crate) fn mute_sources(&mut self, muted: BTreeSet<DeviceId>) {
        self.decoders.retain(|id, _| !muted.contains(id));
        self.video.discard(&muted);
        self.muted_sources = muted;
    }

    pub fn queue_video(&mut self, pixels: Vec<u8>) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Inactive);
        }
        self.video.queue(
            pixels,
            self.mode == SpeakingMode::Visible || self.hidden_video,
            self.muted,
        )
    }
    pub fn read_video(&mut self) -> Result<Vec<crate::video::Picture>, Error> {
        if self.mode == SpeakingMode::Hidden && !self.hidden_video {
            return Err(Error::VideoUnavailable);
        }
        Ok(self.video.read())
    }

    /// Enqueue a 20 ms capture frame. Backpressure is `overloaded`, never unbounded.
    pub fn queue_audio(&mut self, frame: PcmFrame) -> Result<(), Error> {
        if self.is_closed() {
            return Err(Error::Inactive);
        }
        if self.muted {
            return Ok(());
        }
        if self.audio.len() == MAX_QUEUED_AUDIO {
            return Err(Error::AudioQueueFull);
        }
        self.audio.push_back(frame);
        Ok(())
    }
    /// Muting erases pending capture; hidden-mode packets continue on the call clock.
    pub fn set_muted(&mut self, muted: bool) {
        self.muted = muted;
        if muted {
            self.video.mute();
            self.audio.clear();
        }
    }
    pub fn accept_answer(&mut self, answer: &str, now: Instant) -> Result<EndpointOutput, Error> {
        let result = (|| {
            self.check_time(now)?;
            let answer = parse_answer(answer, self.forwarder)?;
            let pending = self.pending.take().ok_or(Error::Conflict)?;
            let session = self.session.as_mut().ok_or(Error::Inactive)?;
            guarded(|| {
                session
                    .rtc
                    .sdp_api()
                    .accept_answer(pending, answer)
                    .map_err(|_| Error::Transport)
            })?;
            let batch = session.drain()?;
            self.output(batch, now)
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
    pub fn receive(
        &mut self,
        now: Instant,
        source: SocketAddr,
        bytes: &[u8],
    ) -> Result<EndpointOutput, Error> {
        if source != self.forwarder || bytes.len() > MAX_DATAGRAM_BYTES {
            return Err(Error::PolicyDenied);
        }
        self.check_time(now)?;
        let received =
            Receive::new(Protocol::Udp, source, self.local, bytes).map_err(|_| Error::Malformed)?;
        let result = (|| {
            let batch = self
                .session
                .as_mut()
                .ok_or(Error::Inactive)?
                .input(Input::Receive(now, received))?;
            self.last_heard = now;
            self.output(batch, now)
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
    /// Run on the call clock. Missed slots are skipped, never emitted as a burst.
    /// Slot selection is voice-independent; encoding has content-dependent cost.
    /// I/O drivers must hold packets until a fixed offset from the job's wake
    /// (see `process::run`) instead of transmitting on encode completion.
    pub fn tick(&mut self, now: Instant, voice: Voice) -> Result<EndpointOutput, Error> {
        self.tick_with_source(now, Some(voice))
    }
    /// Production clock driver: queued PCM, or encoded silence on capture underflow.
    pub fn tick_audio(&mut self, now: Instant) -> Result<EndpointOutput, Error> {
        self.tick_with_source(now, None)
    }
    fn tick_with_source(
        &mut self,
        now: Instant,
        voice: Option<Voice>,
    ) -> Result<EndpointOutput, Error> {
        let result = self.tick_inner(now, voice);
        if result.is_err() {
            self.close();
        }
        result
    }
    fn tick_inner(&mut self, now: Instant, voice: Option<Voice>) -> Result<EndpointOutput, Error> {
        self.check_time(now)?;
        let session = self.session.as_mut().ok_or(Error::Inactive)?;
        let batch = if now >= session.timeout {
            session.input(Input::Timeout(now))?
        } else {
            Batch::default()
        };
        let mut out = self.output(batch, now)?;
        if let Some(at) = self.next_frame
            && now >= at
        {
            let elapsed = u64::try_from(now.duration_since(at).as_millis())
                .map_err(|_| Error::CounterExhausted)?;
            let slots = elapsed / FRAME_MILLIS + 1;
            self.next_frame = Some(
                at.checked_add(Duration::from_millis(
                    slots
                        .checked_mul(FRAME_MILLIS)
                        .ok_or(Error::CounterExhausted)?,
                ))
                .ok_or(Error::CounterExhausted)?,
            );
            self.media_ticks = self
                .media_ticks
                .checked_add(slots)
                .ok_or(Error::CounterExhausted)?;
            // Drop capture corresponding to missed slots instead of replaying stale speech.
            for _ in 1..slots.min(MAX_QUEUED_AUDIO as u64 + 1) {
                self.audio.pop_front();
            }
            let pcm = if self.muted {
                PcmFrame::silence()
            } else {
                self.audio
                    .pop_front()
                    .unwrap_or_else(|| voice.map_or_else(PcmFrame::silence, Voice::pcm))
            };
            let timestamp = self
                .media_ticks
                .checked_mul(960)
                .ok_or(Error::CounterExhausted)?;
            out.captured.push(ReceivedAudio {
                sender: self
                    .crypto
                    .as_ref()
                    .ok_or(Error::Inactive)?
                    .context()
                    .own_device,
                timestamp,
                pcm: pcm.clone(),
            });
            if self.mode == SpeakingMode::Hidden || !pcm.is_silent() || self.video.sending() {
                let mut encoded = self.encoder.encode(&pcm)?;
                self.video.append(&mut encoded, timestamp);
                if self.mode == SpeakingMode::Hidden && self.hidden_video {
                    // Padding is encrypted too. Never change packet size or cadence for
                    // camera availability, missed pictures, speech, silence or mute.
                    encoded.resize(crate::video::COMBINED, 0xff);
                }
                let data = self
                    .crypto
                    .as_mut()
                    .ok_or(Error::Inactive)?
                    .encrypt_slot(&encoded)?;
                let session = self.session.as_mut().ok_or(Error::Inactive)?;
                guarded(|| {
                    let writer = session.rtc.writer(self.send_mid).ok_or(Error::Transport)?;
                    let pt = writer.payload_params().next().ok_or(Error::Transport)?.pt();
                    let writer = if self.mode == SpeakingMode::Visible {
                        writer
                            .audio_level(if pcm.is_silent() { -127 } else { -20 }, !pcm.is_silent())
                    } else {
                        writer
                    };
                    writer
                        .write(
                            pt,
                            now,
                            MediaTime::new(
                                self.media_ticks
                                    .checked_mul(960)
                                    .ok_or(Error::CounterExhausted)?,
                                Frequency::FORTY_EIGHT_KHZ,
                            ),
                            data,
                        )
                        .map_err(|_| Error::Transport)
                })?;
                let batch = session.drain()?;
                let extra = self.output(batch, now)?;
                out.datagrams.extend(extra.datagrams);
                out.media.extend(extra.media);
                out.rejected_frames += extra.rejected_frames;
            }
        }
        Ok(out)
    }
    fn check_time(&mut self, now: Instant) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Malformed);
        }
        self.last_now = now;
        Ok(())
    }
    fn output(&mut self, batch: Batch, now: Instant) -> Result<EndpointOutput, Error> {
        if batch
            .packets
            .iter()
            .any(|p| p.destination != self.forwarder)
        {
            return Err(Error::PolicyDenied);
        }
        if self.established() && self.next_frame.is_none() {
            self.next_frame = Some(now);
        }
        let mut out = EndpointOutput {
            datagrams: batch.packets,
            ..Default::default()
        };
        for media in batch.media {
            if !slot_size(self.mode, self.hidden_video, media.data.len()) {
                out.rejected_frames += 1;
                continue;
            }
            match self
                .crypto
                .as_mut()
                .ok_or(Error::Inactive)?
                .decrypt_slot(&media.data)
            {
                Ok((sender, plaintext)) => {
                    // Trust the local sequenced mute even when the sender is behind.
                    // Do this before decoding, recording or queuing either medium.
                    if self.muted_sources.contains(&sender) {
                        continue;
                    }
                    let slot = now.duration_since(self.decode_clock).as_millis()
                        / u128::from(FRAME_MILLIS);
                    if slot != self.decode_slot {
                        self.decode_slot = slot;
                        self.decode_counts.clear();
                    }
                    // Only authenticated roster identities enter this map. Keep
                    // budgets independent of decoder errors/eviction so cycling
                    // identities or malformed Opus cannot reset a sender's budget.
                    let count = self.decode_counts.entry(sender).or_default();
                    if *count >= 2 {
                        out.rejected_frames += 1;
                        continue;
                    }
                    *count += 1;
                    if !self.decoders.contains_key(&sender) {
                        let decoder = Decoder::new()?;
                        if self.decoders.len() >= self.receive_cap {
                            // Call membership may change without an MLS commit. A
                            // departed sender must not reserve a decoder forever.
                            if let Some(oldest) = self
                                .decoders
                                .iter()
                                .min_by_key(|(_, (_, received))| *received)
                                .map(|(device, _)| *device)
                            {
                                self.decoders.remove(&oldest);
                            }
                        }
                        self.decoders.insert(sender, (decoder, now));
                    }
                    let (decoder, received) =
                        self.decoders.get_mut(&sender).ok_or(Error::Inactive)?;
                    *received = now;
                    self.video.receive(sender, &plaintext, self.receive_cap);
                    let decoded = decoder.decode(&plaintext[..crate::keys::FRAME_BYTES]);
                    match decoded {
                        Ok(pcm) => out.media.push(ReceivedFrame {
                            sender,
                            audio: ReceivedAudio {
                                sender,
                                timestamp: media.time.numer(),
                                pcm,
                            },
                        }),
                        Err(_) => {
                            self.decoders.remove(&sender);
                            out.rejected_frames += 1;
                        }
                    }
                }
                Err(_) => out.rejected_frames += 1, // expected during staggered epoch delivery
            }
        }
        Ok(out)
    }
}

struct Leg {
    session: Session,
    slot: usize,
    /// The send-counter reservation this leg was negotiated for.
    stream: StreamInstance,
}

/// Reference SFU: only SDP, device IDs, WebRTC hop state and opaque payloads.
/// It cannot accept EpochKeys, and has no MediaCrypto or exporter field.
/// Hidden conformance rests on the SDP profile, payload size and RTP marker.
/// Voice extensions are not negotiated or parsed in that mode.
pub struct Forwarder {
    call: CallId,
    revision: u64,
    local: SocketAddr,
    mode: SpeakingMode,
    hidden_video: bool,
    cap: usize,
    legs: BTreeMap<DeviceId, Leg>,
    last_now: Instant,
}
#[derive(Default)]
pub struct ForwarderOutput {
    pub datagrams: Vec<Datagram>,
    /// Number of accepted SFrame payloads, without retaining a copy of their bytes.
    pub relayed: u64,
    pub disconnected: Vec<DeviceId>,
}
impl Forwarder {
    /// B4 conformance harness only. Production never negotiates this from a peer.
    #[cfg(feature = "test-support")]
    pub fn measure_hidden_video(&mut self) {
        self.hidden_video = true;
    }

    pub fn new(
        call: impl Into<RelayedCall>,
        local: SocketAddr,
        now: Instant,
    ) -> Result<Self, Error> {
        let call = call.into();
        if !call.active {
            return Err(Error::Inactive);
        }
        if !(2..=MAX_PARTICIPANTS).contains(&call.cap)
            || local.port() == 0
            || local.ip().is_unspecified()
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            call: call.id,
            revision: call.revision,
            local,
            hidden_video: crate::video::HIDDEN_VIDEO_STREAM_BPS.is_some(),
            mode: call.mode,
            cap: call.cap,
            legs: BTreeMap::new(),
            last_now: now,
        })
    }
    pub fn participant_count(&self) -> usize {
        self.legs.len()
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.legs.values().map(|l| l.session.timeout).min()
    }
    /// The authenticated controller of this call supplies its state, whose join operation
    /// checked rights, current MLS membership, media profile and capacity. Never take it from
    /// anybody else's signaling request.
    pub fn join(
        &mut self,
        call: impl Into<RelayedCall>,
        device: DeviceId,
        offer: &str,
        now: Instant,
    ) -> Result<(String, ForwarderOutput), Error> {
        let call = call.into();
        self.check_call(&call)?;
        if !call.active {
            return Err(Error::Inactive);
        }
        self.check_time(now)?;
        let stream = *call.participants.get(&device).ok_or(Error::PolicyDenied)?;
        // A rejoin holds a newer reservation and replaces the leg of the departed process,
        // which may not have been observed leaving; a repeat of the same one is a conflict.
        if self
            .legs
            .get(&device)
            .is_some_and(|leg| leg.stream.generation() >= stream.generation())
        {
            return Err(Error::Conflict);
        }
        if self.legs.keys().filter(|id| **id != device).count() >= self.cap {
            return Err(Error::ParticipantCap);
        }
        let (_, offer) = parse_offer(offer, self.cap, self.mode)?;
        let (mut session, mut batch) = Session::new(now, self.local, true, self.mode)?;
        let answer = guarded(|| {
            session
                .rtc
                .sdp_api()
                .accept_offer(offer)
                .map_err(|_| Error::Malformed)
        })?;
        batch.append(session.drain()?);
        // MediaAdded is emitted after DTLS connects, not during SDP acceptance.
        let slot = (0..self.cap)
            .find(|slot| {
                self.legs
                    .iter()
                    .all(|(id, leg)| *id == device || leg.slot != *slot)
            })
            .ok_or(Error::ParticipantCap)?;
        self.legs.insert(
            device,
            Leg {
                session,
                slot,
                stream,
            },
        );
        Ok((
            answer.to_sdp_string(),
            ForwarderOutput {
                datagrams: batch.packets,
                ..Default::default()
            },
        ))
    }
    pub fn sync_call(&mut self, call: impl Into<RelayedCall>) -> Result<Vec<DeviceId>, Error> {
        let call = call.into();
        // An explicit mode change retires every negotiated leg. Only a strictly
        // newer authenticated call snapshot may change metadata visibility.
        if call.mode != self.mode {
            if call.id != self.call || call.cap != self.cap || call.revision <= self.revision {
                return Err(Error::PolicyDenied);
            }
            let removed = self.legs.keys().copied().collect();
            self.legs.clear();
            self.mode = call.mode;
            self.revision = call.revision;
            return Ok(removed);
        }
        self.check_call(&call)?;
        let removed = self
            .legs
            .keys()
            .filter(|id| !call.active || !call.participants.contains_key(id))
            .copied()
            .collect();
        self.legs
            .retain(|id, _| call.active && call.participants.contains_key(id));
        Ok(removed)
    }
    pub fn leave(&mut self, device: DeviceId) {
        self.legs.remove(&device);
    }
    pub fn receive(
        &mut self,
        now: Instant,
        source: SocketAddr,
        bytes: &[u8],
    ) -> Result<ForwarderOutput, Error> {
        self.check_time(now)?;
        if bytes.len() > MAX_DATAGRAM_BYTES {
            return Err(Error::Malformed);
        }
        let received =
            Receive::new(Protocol::Udp, source, self.local, bytes).map_err(|_| Error::Malformed)?;
        let input = Input::Receive(now, received);
        let mut selected = None;
        for (id, leg) in &self.legs {
            if guarded(|| Ok(leg.session.rtc.accepts(&input)))? {
                selected = Some(*id);
                break;
            }
        }
        let Some(id) = selected else {
            return Ok(ForwarderOutput::default());
        };
        let result = self
            .legs
            .get_mut(&id)
            .ok_or(Error::Inactive)?
            .session
            .input(input);
        match result {
            Ok(batch) => self.forward(id, batch),
            Err(_) => {
                self.leave(id);
                Ok(ForwarderOutput {
                    disconnected: vec![id],
                    ..Default::default()
                })
            }
        }
    }
    pub fn tick(&mut self, now: Instant) -> Result<ForwarderOutput, Error> {
        self.check_time(now)?;
        let ids: Vec<_> = self
            .legs
            .iter()
            .filter(|(_, l)| now >= l.session.timeout)
            .map(|(id, _)| *id)
            .collect();
        let mut out = ForwarderOutput::default();
        for id in ids {
            let Some(leg) = self.legs.get_mut(&id) else {
                continue;
            };
            match leg.session.input(Input::Timeout(now)) {
                Ok(batch) => out.append(self.forward(id, batch)?),
                Err(_) => {
                    self.leave(id);
                    out.disconnected.push(id);
                }
            }
        }
        Ok(out)
    }
    fn forward(&mut self, from: DeviceId, batch: Batch) -> Result<ForwarderOutput, Error> {
        let mut out = ForwarderOutput {
            datagrams: batch.packets,
            ..Default::default()
        };
        let source = self.legs.get(&from).ok_or(Error::Inactive)?;
        if source.session.connected
            && (source.session.uplink.is_none() || source.session.downlinks.len() != self.cap - 1)
        {
            self.leave(from);
            out.disconnected.push(from);
            return Ok(out);
        }
        let slot = source.slot;
        let uplink = source.session.uplink;
        for data in batch.media {
            if Some(data.mid) != uplink
                || !slot_size(self.mode, self.hidden_video, data.data.len())
                || (self.mode == SpeakingMode::Hidden && data.audio_start_of_talk_spurt)
            {
                self.leave(from);
                out.disconnected.push(from);
                return Ok(out);
            }
            out.relayed += 1;
            for (id, leg) in &mut self.legs {
                if *id == from || !leg.session.connected {
                    continue;
                }
                let index = if slot > leg.slot { slot - 1 } else { slot };
                let sent = guarded(|| {
                    let mid = *leg.session.downlinks.get(index).ok_or(Error::Transport)?;
                    let writer = leg.session.rtc.writer(mid).ok_or(Error::Transport)?;
                    let pt = writer.match_params(data.params).ok_or(Error::Transport)?;
                    writer
                        .write(pt, data.network_time, data.time, data.data.clone())
                        .map_err(|_| Error::Transport)
                })
                .and_then(|()| leg.session.drain());
                match sent {
                    Ok(batch) => out.datagrams.extend(batch.packets),
                    Err(_) => out.disconnected.push(*id),
                }
            }
        }
        for id in &out.disconnected {
            self.legs.remove(id);
        }
        Ok(out)
    }
    fn check_call(&mut self, call: &RelayedCall) -> Result<(), Error> {
        if call.id != self.call
            || call.cap != self.cap
            || call.mode != self.mode
            || call.revision < self.revision
        {
            return Err(Error::PolicyDenied);
        }
        self.revision = call.revision;
        Ok(())
    }
    fn check_time(&mut self, now: Instant) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::Malformed);
        }
        self.last_now = now;
        Ok(())
    }
}
impl ForwarderOutput {
    fn append(&mut self, other: Self) {
        self.datagrams.extend(other.datagrams);
        self.relayed += other.relayed;
        self.disconnected.extend(other.disconnected);
    }
}

fn mark_cbr(sdp: &str) -> String {
    sdp.lines()
        .map(|line| {
            if line.starts_with("a=fmtp:") {
                format!("{line};cbr=1;usedtx=0\r\n")
            } else {
                format!("{line}\r\n")
            }
        })
        .collect()
}

/// Everything a receiver can check about an offer without a live session: the bounded
/// join-profile parser, then str0m's own SDP parser, so an offer that admission accepts is
/// one the forwarder can parse. Hidden offers must declare CBR/no DTX and cannot negotiate
/// voice extensions, video or data channels.
pub fn validate_offer(sdp: &str, cap: usize, mode: SpeakingMode) -> Result<SendProfile, Error> {
    parse_offer(sdp, cap, mode).map(|(profile, _)| profile)
}
fn parse_offer(
    sdp: &str,
    cap: usize,
    mode: SpeakingMode,
) -> Result<(SendProfile, SdpOffer), Error> {
    let profile = check_offer_profile(sdp, cap, mode)?;
    let offer = guarded(|| SdpOffer::from_sdp_string(sdp).map_err(|_| Error::Malformed))?;
    Ok((profile, offer))
}
fn check_offer_profile(sdp: &str, cap: usize, mode: SpeakingMode) -> Result<SendProfile, Error> {
    if sdp.len() > MAX_SDP_BYTES || !(2..=MAX_PARTICIPANTS).contains(&cap) {
        return Err(Error::Malformed);
    }
    let mut media = 0;
    let mut send = 0;
    let mut recv = 0;
    let mut cbr = 0;
    let mut profile = SendProfile {
        constant_bitrate: true,
        dtx: false,
        voice_metadata: false,
    };
    for line in sdp.lines() {
        if line.starts_with("m=") {
            if line.starts_with("m=video ") {
                return Err(Error::VideoUnavailable);
            }
            if !line.starts_with("m=audio ") {
                return Err(Error::Malformed);
            }
            media += 1;
        }
        if line == "a=sendonly" {
            send += 1;
        }
        if line == "a=recvonly" {
            recv += 1;
        }
        if line.starts_with("a=fmtp:") {
            let parameters = line.split_once(' ').map_or("", |(_, v)| v);
            let parameters: Vec<_> = parameters.split(';').map(str::trim).collect();
            if parameters.contains(&"cbr=1") && parameters.contains(&"usedtx=0") {
                cbr += 1;
            }
            profile.dtx |= parameters
                .iter()
                .any(|p| p.starts_with("usedtx=") && *p != "usedtx=0");
            profile.constant_bitrate &= !parameters
                .iter()
                .any(|p| p.starts_with("cbr=") && *p != "cbr=1");
        }
        if line.starts_with("a=extmap:") && !line.ends_with(" urn:ietf:params:rtp-hdrext:sdes:mid")
        {
            profile.voice_metadata = true;
        }
    }
    if media != cap || send != 1 || recv != cap - 1 {
        return Err(Error::Nonconforming);
    }
    profile.constant_bitrate &= cbr == cap;
    profile.check(mode)?;
    Ok(profile)
}
/// An answer is admitted only when it names the call's forwarder as its single ICE-lite
/// candidate and str0m's SDP parser accepts it.
pub fn validate_answer(sdp: &str, forwarder: SocketAddr) -> Result<(), Error> {
    parse_answer(sdp, forwarder).map(|_| ())
}
fn parse_answer(sdp: &str, forwarder: SocketAddr) -> Result<SdpAnswer, Error> {
    check_answer_profile(sdp, forwarder)?;
    guarded(|| SdpAnswer::from_sdp_string(sdp).map_err(|_| Error::Malformed))
}
fn check_answer_profile(sdp: &str, forwarder: SocketAddr) -> Result<(), Error> {
    if sdp.len() > MAX_SDP_BYTES || !sdp.lines().any(|l| l == "a=ice-lite") {
        return Err(Error::Malformed);
    }
    let mut candidates = 0;
    for line in sdp.lines().filter(|l| l.starts_with("a=candidate:")) {
        let parts: Vec<_> = line.split_whitespace().collect();
        let ip = parts
            .get(4)
            .ok_or(Error::Malformed)?
            .parse()
            .map_err(|_| Error::Malformed)?;
        let port = parts
            .get(5)
            .ok_or(Error::Malformed)?
            .parse()
            .map_err(|_| Error::Malformed)?;
        if SocketAddr::new(ip, port) != forwarder
            || !parts.get(2).is_some_and(|v| v.eq_ignore_ascii_case("udp"))
        {
            return Err(Error::PolicyDenied);
        }
        candidates += 1;
    }
    if candidates == 0 {
        return Err(Error::Malformed);
    }
    Ok(())
}
