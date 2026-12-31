#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{
    Error,
    keys::{ENCRYPTED_FRAME_BYTES, EpochKeys, MediaCrypto},
    machine::*,
    media::*,
};
use std::{
    collections::VecDeque,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

struct Harness {
    fixture: CallFixture,
    endpoints: Vec<Endpoint>,
    forwarder: Forwarder,
    sockets: Vec<UdpSocket>,
    queue: VecDeque<Datagram>,
    now: Instant,
    base: Instant,
    media: Vec<Vec<ReceivedFrame>>,
    video: Vec<Vec<rtk_calls::video::Coded>>,
    drop_large: bool,
    lossy_downlink: Option<usize>,
    relayed: u64,
    trace: Vec<(u64, usize)>,
}

#[test]
fn capture_backpressure_and_mute_clear_pending_speech() {
    use rtk_calls::audio::{MAX_QUEUED_AUDIO, PcmFrame};
    use rtk_types::{HasOutcome, Outcome};
    let mut h = Harness::new();
    for _ in 0..MAX_QUEUED_AUDIO {
        h.endpoints[0]
            .queue_audio(PcmFrame::new(vec![12_000; 960]).unwrap())
            .unwrap();
    }
    assert_eq!(
        h.endpoints[0]
            .queue_audio(PcmFrame::silence())
            .unwrap_err()
            .outcome(),
        Outcome::Overloaded
    );
    h.endpoints[0].set_muted(true);
    for _ in 0..MAX_QUEUED_AUDIO + 1 {
        h.endpoints[0]
            .queue_audio(PcmFrame::new(vec![12_000; 960]).unwrap())
            .unwrap();
    }
    h.endpoints[0].set_muted(false);
    for _ in 0..1500 {
        h.step(Voice::Silent, false);
    }
    assert!(h.media[1].len() > 50);
    assert!(
        h.media[1]
            .iter()
            .all(|f| f.audio.pcm.samples().iter().all(|s| s.abs() < 32))
    );
}
impl Harness {
    fn new() -> Self {
        Self::with_mode(SpeakingMode::Hidden)
    }
    fn with_mode(mode: SpeakingMode) -> Self {
        Self::with_cap(mode, 3)
    }
    fn with_cap(mode: SpeakingMode, cap: usize) -> Self {
        let mut fixture = CallFixture::with_mode(mode);
        if cap != 3 {
            let auth = |device| Authority {
                device,
                start: true,
                join: true,
                administer: false,
            };
            fixture.call = Call::start(
                auth(fixture.devices[0].certificate.device),
                StartCall {
                    id: fixture.call.id(),
                    space: fixture.call.space(),
                    epoch: fixture.call.epoch(),
                    roster: fixture
                        .devices
                        .iter()
                        .map(|d| d.certificate.device)
                        .collect(),
                    mode,
                    bandwidth: Bandwidth {
                        downlink_bps: (cap as u64 - 1) * 80_000,
                        stream_bps: 80_000,
                    },
                },
            )
            .unwrap();
            for device in fixture.devices.iter().take(cap) {
                fixture
                    .call
                    .join(auth(device.certificate.device), SendProfile::HIDDEN_AUDIO)
                    .unwrap();
            }
        }
        let sockets: Vec<_> = (0..4)
            .map(|_| {
                let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        let now = Instant::now();
        let local = sockets[3].local_addr().unwrap();
        let mut forwarder = Forwarder::new(&fixture.call, local, now).unwrap();
        let mut endpoints = Vec::new();
        let mut queue = VecDeque::new();
        for (i, socket) in sockets.iter().take(cap).enumerate() {
            let (mut endpoint, offer, out) = Endpoint::new(
                fixture.keys(i),
                cap,
                mode,
                socket.local_addr().unwrap(),
                local,
                now,
            )
            .unwrap();
            queue.extend(out.datagrams);
            assert!(
                validate_offer(&offer, cap, mode).is_ok(),
                "profile {:?}",
                offer
                    .lines()
                    .filter(|l| l.starts_with("m=")
                        || l.starts_with("a=fmtp")
                        || l.starts_with("a=extmap")
                        || *l == "a=sendonly"
                        || *l == "a=recvonly")
                    .collect::<Vec<_>>()
            );
            let (answer, out) = forwarder
                .join(
                    &fixture.call,
                    fixture.devices[i].certificate.device,
                    &offer,
                    now,
                )
                .unwrap();
            queue.extend(out.datagrams);
            queue.extend(endpoint.accept_answer(&answer, now).unwrap().datagrams);
            endpoints.push(endpoint);
        }
        Self {
            fixture,
            endpoints,
            forwarder,
            sockets,
            queue,
            now,
            base: now,
            video: (0..3).map(|_| Vec::new()).collect(),
            drop_large: false,
            lossy_downlink: None,
            media: (0..3).map(|_| Vec::new()).collect(),
            relayed: 0,
            trace: Vec::new(),
        }
    }
    fn endpoint_output(&mut self, i: usize, out: EndpointOutput) {
        self.queue.extend(out.datagrams);
        self.media[i].extend(out.media);
        self.video[i].extend(out.video);
    }
    fn forwarder_output(&mut self, out: ForwarderOutput) {
        assert!(out.disconnected.is_empty());
        self.queue.extend(out.datagrams);
        self.relayed += out.relayed;
    }
    fn step(&mut self, voice: Voice, udp: bool) {
        self.now += Duration::from_millis(1);
        for i in 0..self.endpoints.len() {
            let out = self.endpoints[i]
                .tick(self.now, if i == 0 { voice } else { Voice::Silent })
                .unwrap();
            self.endpoint_output(i, out);
        }
        let out = self.forwarder.tick(self.now).unwrap();
        self.forwarder_output(out);
        for _ in 0..1000 {
            if udp {
                while let Some(p) = self.queue.pop_front() {
                    let s = self
                        .sockets
                        .iter()
                        .find(|s| s.local_addr().unwrap() == p.source)
                        .unwrap();
                    s.send_to(&p.contents, p.destination).unwrap();
                }
                let mut any = false;
                for i in 0..4 {
                    let mut bytes = [0; 2048];
                    while let Ok((size, source)) = self.sockets[i].recv_from(&mut bytes) {
                        any = true;
                        self.deliver(i, source, &bytes[..size]);
                    }
                }
                if !any && self.queue.is_empty() {
                    break;
                }
            } else if let Some(p) = self.queue.pop_front() {
                let i = self
                    .sockets
                    .iter()
                    .position(|s| s.local_addr().unwrap() == p.destination)
                    .expect("all packets go through SFU");
                self.deliver(i, p.source, &p.contents);
            } else {
                break;
            }
        }
    }
    fn deliver(&mut self, i: usize, source: SocketAddr, bytes: &[u8]) {
        if i == 1
            && bytes.len() > 850
            && let Some(n) = self.lossy_downlink.as_mut()
        {
            *n += 1;
            if (*n).is_multiple_of(8) {
                return;
            }
        }
        if i == 3 {
            if self.drop_large && bytes.len() > 900 {
                self.drop_large = false;
                return;
            }
            let hidden = self.fixture.call.mode() == SpeakingMode::Hidden;
            // The SRTP header exposes packet size, not the SFrame payload.
            if hidden && bytes[0] >> 6 == 2 && !(64..=95).contains(&(bytes[1] & 0x7f)) {
                assert!(bytes.len() >= ENCRYPTED_FRAME_BYTES + 12);
            }
            if source == self.sockets[0].local_addr().unwrap() && bytes[0] >> 6 == 2 {
                if hidden && (bytes[1] & 0x7f < 64 || bytes[1] & 0x7f > 95) {
                    assert_eq!(bytes[1] & 0x80, 0, "hidden RTP marker");
                }
                self.trace.push((
                    self.now.duration_since(self.base).as_micros() as u64,
                    bytes.len(),
                ));
            }
            let out = self.forwarder.receive(self.now, source, bytes).unwrap();
            self.forwarder_output(out);
        } else {
            assert_eq!(source, self.sockets[3].local_addr().unwrap());
            let out = self.endpoints[i].receive(self.now, source, bytes).unwrap();
            self.endpoint_output(i, out);
        }
    }
}

#[test]
fn sframe_payload_stays_encrypted_after_srtp_decryption() {
    use str0m::{
        Candidate, Event, Input, Output, Rtc,
        change::SdpOffer,
        net::{Protocol, Receive},
        rtp::{Extension, ExtensionMap},
    };

    for voice in [Voice::Speaking, Voice::Silent] {
        let mut decoder = rtk_calls::audio::Decoder::new().unwrap();
        let mut fixture = CallFixture::new();
        let keys = fixture.keys(1);
        let mut guessed = keys.encode_handoff().unwrap();
        let base_start = guessed.len() - 32;
        guessed[base_start..].fill(0);
        let mut without_epoch_key =
            MediaCrypto::new(EpochKeys::decode_handoff(&guessed).unwrap()).unwrap();
        let mut recipient = MediaCrypto::new(keys).unwrap();
        assert_eq!(without_epoch_key.context(), recipient.context());
        let sender = fixture.devices[0].certificate.device;
        let mut observed = 0;
        let mut drain = |rtc: &mut Rtc| {
            let mut datagrams = Vec::new();
            loop {
                match rtc.poll_output().unwrap() {
                    Output::Timeout(_) => return datagrams,
                    Output::Transmit(p) => datagrams.push(Datagram {
                        source: p.source,
                        destination: p.destination,
                        contents: p.contents.to_vec(),
                    }),
                    Output::Event(Event::MediaData(media)) => {
                        // str0m has removed SRTP here: these are the payload bytes
                        // an SFU sees, before any endpoint SFrame decryption.
                        assert_eq!(media.data.len(), ENCRYPTED_FRAME_BYTES);
                        assert!(matches!(
                            without_epoch_key.decrypt(&media.data),
                            Err(Error::DecryptFailed)
                        ));
                        let (device, plaintext) = recipient.decrypt(&media.data).unwrap();
                        assert_eq!(device, sender);
                        let pcm = decoder.decode(&plaintext).unwrap();
                        if observed > 5 && voice == Voice::Speaking {
                            assert!(pcm.samples().iter().any(|s| s.abs() > 500));
                        } else if voice == Voice::Silent {
                            assert!(pcm.samples().iter().all(|s| s.abs() < 32));
                        }
                        observed += 1;
                    }
                    _ => {}
                }
            }
        };

        let base = Instant::now();
        let local = "127.0.0.1:47001".parse().unwrap();
        let remote = "127.0.0.1:47000".parse().unwrap();
        let mut extensions = ExtensionMap::empty();
        extensions.set(4, Extension::RtpMid);
        // Terminate the endpoint's real ICE/DTLS/SRTP hop without giving this
        // forwarder-side Rtc an SFrame key or an endpoint's decrypting wrapper.
        let mut rtc = Rtc::builder()
            .set_ice_lite(true)
            .clear_codecs()
            .enable_opus(true, false)
            .set_extension_map(extensions)
            .build(base);
        let mut queue = VecDeque::from(drain(&mut rtc));
        rtc.add_local_candidate(Candidate::host(remote, "udp").unwrap());
        queue.extend(drain(&mut rtc));
        let (mut endpoint, offer, out) = Endpoint::new(
            fixture.keys(0),
            3,
            SpeakingMode::Hidden,
            local,
            remote,
            base,
        )
        .unwrap();
        queue.extend(out.datagrams);
        let answer = rtc
            .sdp_api()
            .accept_offer(SdpOffer::from_sdp_string(&offer).unwrap())
            .unwrap();
        queue.extend(drain(&mut rtc));
        queue.extend(
            endpoint
                .accept_answer(&answer.to_sdp_string(), base)
                .unwrap()
                .datagrams,
        );

        for tick in 1..2000 {
            let now = base + Duration::from_millis(tick);
            rtc.handle_input(Input::Timeout(now)).unwrap();
            queue.extend(drain(&mut rtc));
            queue.extend(endpoint.tick(now, voice).unwrap().datagrams);
            while let Some(packet) = queue.pop_front() {
                if packet.destination == remote {
                    assert_eq!(packet.source, local);
                    rtc.handle_input(Input::Receive(
                        now,
                        Receive::new(Protocol::Udp, local, remote, &packet.contents).unwrap(),
                    ))
                    .unwrap();
                    queue.extend(drain(&mut rtc));
                } else {
                    assert_eq!(packet.destination, local);
                    assert_eq!(packet.source, remote);
                    queue.extend(
                        endpoint
                            .receive(now, remote, &packet.contents)
                            .unwrap()
                            .datagrams,
                    );
                }
            }
        }
        assert!(endpoint.is_connected());
        assert!(observed > 50, "must inspect decrypted SRTP media payloads");
    }
}

#[test]
fn three_endpoints_exchange_over_loopback_udp_without_forwarder_keys() {
    let mut h = Harness::new();
    for _ in 0..2000 {
        h.step(Voice::Speaking, true);
    }
    assert!(h.endpoints.iter().all(Endpoint::is_connected));
    assert_eq!(h.forwarder.participant_count(), 3);
    assert!(h.relayed > 200);
    for (i, frames) in h.media.iter().enumerate() {
        let senders: std::collections::BTreeSet<_> = frames.iter().map(|f| f.sender).collect();
        assert_eq!(senders.len(), 2);
        if i != 0 {
            let speaking: Vec<_> = frames
                .iter()
                .filter(|frame| frame.sender == h.fixture.devices[0].certificate.device)
                .collect();
            assert!(speaking.len() > 25);
            assert!(
                speaking.iter().skip(5).all(|frame| frame
                    .audio
                    .pcm
                    .samples()
                    .iter()
                    .any(|s| s.abs() > 500))
            );
        }
        for frame in frames {
            assert_eq!(frame.audio.pcm.samples().len(), 960);
            if frame.sender != h.fixture.devices[0].certificate.device {
                assert!(frame.audio.pcm.samples().iter().all(|s| s.abs() < 32));
            }
            assert_ne!(frame.sender, h.fixture.devices[i].certificate.device);
        }
    }
}

#[test]
fn visible_video_has_its_own_mid_and_hidden_calls_refuse_it() {
    let mut f = CallFixture::with_mode(SpeakingMode::Visible);
    let (_, offer, _) = Endpoint::new(
        f.keys(0),
        3,
        SpeakingMode::Visible,
        "127.0.0.1:45201".parse().unwrap(),
        "127.0.0.1:45200".parse().unwrap(),
        Instant::now(),
    )
    .unwrap();
    assert_eq!(offer.matches("m=video ").count(), 3);
    assert_eq!(offer.matches("m=audio ").count(), 3);
    assert_eq!(offer.to_ascii_lowercase().matches("vp8/90000").count(), 3);
    assert!(
        validate_offer(
            &offer.replace("VP8", "VP9").replace("vp8", "vp9"),
            3,
            SpeakingMode::Visible
        )
        .is_err()
    );
    assert!(matches!(
        validate_offer(&offer, 3, SpeakingMode::Hidden),
        Err(Error::VideoUnavailable)
    ));
    let profile = validate_offer(&offer, 3, SpeakingMode::Visible).unwrap();
    assert!(profile.check(SpeakingMode::Hidden).is_err());
}

#[test]
fn video_survives_fragment_loss_mute_and_staggered_epoch_without_silent_audio() {
    let mut h = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1000 {
        h.step(Voice::Silent, false);
    }
    let payload = vec![0x35; 6300];
    assert!(h.endpoints[0].queue_video(&vec![0; 49153]).is_err());
    h.endpoints[0].queue_video(&payload).unwrap();
    h.drop_large = true;
    for _ in 0..150 {
        h.step(Voice::Silent, false);
    }
    assert!(!h.drop_large);
    assert!(h.video[1].is_empty());
    h.endpoints[0].queue_video(&payload).unwrap();
    for _ in 0..150 {
        h.step(Voice::Silent, false);
    }
    assert!(h.media.iter().all(Vec::is_empty));
    assert_eq!(h.video[1].len(), 1);
    assert_eq!(*h.video[1][0].bytes, payload);
    assert_eq!(
        h.video[1][0].sender,
        h.fixture.devices[0].certificate.device
    );
    h.endpoints[0].queue_video(&payload).unwrap();
    h.endpoints[0].set_muted(true);
    h.endpoints[0].set_muted(false);
    for _ in 0..150 {
        h.step(Voice::Speaking, false);
    }
    assert_eq!(h.video[1].len(), 1);
    assert!(!h.media[1].is_empty());
    h.fixture.rotate();
    h.endpoints[0].install_epoch(h.fixture.keys(0)).unwrap();
    h.endpoints[0].queue_video(&payload).unwrap();
    for _ in 0..150 {
        h.step(Voice::Speaking, false);
    }
    assert_eq!(h.video[1].len(), 1);
    h.endpoints[1].install_epoch(h.fixture.keys(1)).unwrap();
    h.endpoints[0].queue_video(&[7; 20]).unwrap();
    for _ in 0..150 {
        h.step(Voice::Speaking, false);
    }
    assert_eq!(h.video[1].len(), 2);
    assert_eq!(&**h.video[1][1].bytes, &[7; 20]);
    assert_eq!(h.video[2].len(), 1);
}

#[test]
fn hidden_speaking_and_silence_have_identical_forwarder_traces() {
    let trace = |voice, muted, camera| {
        let mut h = Harness::new();
        h.endpoints[0].set_muted(muted);
        for ms in 0..12_000 {
            if camera && ms % 40 == 0 {
                assert!(matches!(
                    h.endpoints[0].queue_video(&[1; 60]),
                    Err(Error::VideoUnavailable)
                ));
            }
            h.step(voice, false);
        }
        assert!(h.trace.len() > 600);
        h.trace
    };
    let speaking = trace(Voice::Speaking, false, false);
    assert_eq!(speaking, trace(Voice::Silent, false, true));
    assert_eq!(speaking, trace(Voice::Silent, false, false));
    assert_eq!(speaking, trace(Voice::Speaking, true, true));
}

#[test]
fn audio_continues_when_a_call_slot_is_reused_without_an_mls_commit() {
    let mut h = Harness::with_cap(SpeakingMode::Hidden, 2);
    for _ in 0..1500 {
        h.step(Voice::Speaking, false);
    }
    let old_sender = h.fixture.devices[1].certificate.device;
    assert!(h.media[0].iter().filter(|f| f.sender == old_sender).count() > 25);
    assert_eq!(h.endpoints[0].decoder_senders_for_test(), vec![old_sender]);
    let epoch = h.fixture.call.epoch();
    h.fixture.call.leave(old_sender).unwrap();
    assert_eq!(
        h.forwarder.sync_call(&h.fixture.call).unwrap(),
        vec![old_sender]
    );
    h.endpoints[1].close();
    let replacement = h.fixture.devices[2].certificate.device;
    h.fixture
        .call
        .join(
            Authority {
                device: replacement,
                start: true,
                join: true,
                administer: false,
            },
            SendProfile::HIDDEN_AUDIO,
        )
        .unwrap();
    let (mut endpoint, offer, out) = Endpoint::new(
        h.fixture.keys(2),
        2,
        SpeakingMode::Hidden,
        h.sockets[1].local_addr().unwrap(),
        h.sockets[3].local_addr().unwrap(),
        h.now,
    )
    .unwrap();
    h.queue.extend(out.datagrams);
    let (answer, out) = h
        .forwarder
        .join(&h.fixture.call, replacement, &offer, h.now)
        .unwrap();
    h.forwarder_output(out);
    h.queue
        .extend(endpoint.accept_answer(&answer, h.now).unwrap().datagrams);
    h.endpoints[1] = endpoint;
    h.media[0].clear();
    for _ in 0..1500 {
        h.step(Voice::Speaking, false);
    }
    assert_eq!(h.fixture.call.epoch(), epoch);
    assert!(
        h.media[0]
            .iter()
            .filter(|f| f.sender == replacement)
            .count()
            > 25
    );
    assert!(h.media[0].iter().all(|f| f.sender != old_sender));
    assert_eq!(h.endpoints[0].decoder_senders_for_test(), vec![replacement]);
}

#[test]
fn forwarder_refuses_a_fourth_leg_without_changing_existing_legs_or_hidden_mode() {
    use rtk_calls::Error;
    use rtk_types::{DeviceId, HasOutcome, Outcome, SpaceId};
    use str0m::{
        Rtc,
        media::{Direction, MediaKind},
        rtp::{Extension, ExtensionMap},
    };

    let devices: Vec<_> = (1..=4).map(|n| DeviceId::from_bytes([n; 16])).collect();
    let authority = |device| Authority {
        device,
        start: true,
        join: true,
        administer: false,
    };
    let mut call = Call::start(
        authority(devices[0]),
        StartCall {
            id: CallId([4; 16]),
            space: SpaceId::from_bytes([4; 16]),
            roster: devices.iter().copied().collect(),
            epoch: 0,
            bandwidth: Bandwidth {
                downlink_bps: 160_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::Hidden,
        },
    )
    .unwrap();
    let now = Instant::now();
    let mut forwarder = Forwarder::new(&call, "127.0.0.1:48000".parse().unwrap(), now).unwrap();
    for (index, device) in devices.iter().copied().enumerate() {
        if index == 3 {
            // The daemon has authorized a replacement, but its SyncCall has not
            // yet removed the old transport leg. The SFU must still enforce cap 3.
            call.leave(devices[0]).unwrap();
        }
        let mut extensions = ExtensionMap::empty();
        extensions.set(4, Extension::RtpMid);
        let mut rtc = Rtc::builder()
            .clear_codecs()
            .enable_opus(true, false)
            .set_extension_map(extensions)
            .build(now);
        let mut change = rtc.sdp_api();
        change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 1..3 {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, _) = change.apply().unwrap();
        let offer: String = offer
            .to_sdp_string()
            .lines()
            .map(|line| {
                if line.starts_with("a=fmtp:") {
                    format!("{line};cbr=1;usedtx=0\r\n")
                } else {
                    format!("{line}\r\n")
                }
            })
            .collect();
        call.join(
            authority(device),
            validate_offer(&offer, 3, SpeakingMode::Hidden).unwrap(),
        )
        .unwrap();
        let result = forwarder.join(&call, device, &offer, now);
        if index < 3 {
            assert!(result.is_ok());
            assert_eq!(forwarder.participant_count(), index + 1);
        } else {
            let Err(error) = result else {
                panic!("fourth transport leg was admitted");
            };
            assert!(matches!(error, Error::ParticipantCap));
            assert_eq!(error.outcome(), Outcome::Overloaded);
            assert_eq!(forwarder.participant_count(), 3);
            assert_eq!(call.mode(), SpeakingMode::Hidden);
            assert_eq!(forwarder.sync_call(&call).unwrap(), vec![devices[0]]);
            assert_eq!(forwarder.participant_count(), 2);
            let nonconforming =
                format!("{offer}a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n");
            assert!(matches!(
                forwarder.join(&call, device, &nonconforming, now),
                Err(Error::Nonconforming)
            ));
            forwarder.join(&call, device, &offer, now).unwrap();
            assert_eq!(forwarder.participant_count(), 3);
        }
    }
}

#[test]
fn visible_mode_exposes_activity_only_after_explicit_policy_selection() {
    let mut silent = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1500 {
        silent.step(Voice::Silent, false);
    }
    assert_eq!(silent.relayed, 0);
    let mut speaking = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1500 {
        speaking.step(Voice::Speaking, false);
    }
    assert!(speaking.relayed > 50);
    assert!(
        speaking.media[1].iter().skip(5).all(|f| f
            .audio
            .pcm
            .samples()
            .iter()
            .any(|s| s.abs() > 500))
    );
}

proptest::proptest! {
    #[test]
    fn sdp_profile_parser_never_panics(sdp in ".{0,4096}", cap in 0usize..100) {
        let _=validate_offer(&sdp,cap,SpeakingMode::Hidden);
        let _=validate_offer(&sdp,cap,SpeakingMode::Visible);
    }
}

#[test]
fn epoch_install_discards_only_departed_senders_decoders() {
    use rtk_mls::Provider;
    let mut h = Harness::new();
    for _ in 0..1000 {
        h.step(Voice::Silent, false);
    }
    let removed = h.fixture.devices[1].certificate.device;
    let retained = h.fixture.devices[2].certificate.device;
    assert_eq!(
        h.endpoints[0].decoder_senders_for_test(),
        vec![removed, retained]
    );
    let f = &mut h.fixture;
    let a = &mut f.devices[0];
    let header = a.header(f.call.space());
    let tx = a.store.transaction();
    let provider = Provider::new(&f.world.crypto, &mut a.rng, &tx);
    let commit = f
        .group
        .remove_member(
            &provider,
            &a.signer,
            &header,
            removed,
            &f.world.validation(),
        )
        .unwrap();
    f.group
        .merge_pending(&provider, &a.signer, &[], &f.world.validation(), |_| Ok(()))
        .unwrap();
    tx.commit();
    for device in &mut f.devices[1..] {
        device.process_commit(&f.world, f.group, &commit, &header, &[]);
    }
    f.call
        .update_roster(
            f.call.epoch() + 1,
            [f.devices[0].certificate.device, retained].into(),
        )
        .unwrap();
    h.endpoints[0].install_epoch(f.keys(0)).unwrap();
    assert_eq!(h.endpoints[0].decoder_senders_for_test(), vec![retained]);
}

#[test]
fn missed_capture_slots_discard_stale_audio_before_new_speech() {
    use rtk_calls::audio::PcmFrame;
    let mut h = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1000 {
        h.step(Voice::Silent, false);
    }
    assert!(h.media[1].is_empty());
    let newest: Vec<i16> = (0..960)
        .map(|i| (10_000.0 * (std::f64::consts::TAU * i as f64 / 120.0).sin()) as i16)
        .collect();
    for i in 0..10 {
        h.endpoints[0]
            .queue_audio(
                PcmFrame::new(if i == 9 {
                    newest.clone()
                } else {
                    vec![12_000; 960]
                })
                .unwrap(),
            )
            .unwrap();
    }
    // The next due slot lies within 20 ms. At +200 ms, nine intervening
    // captures are stale and only the tenth (the new tone) may be emitted.
    h.now += Duration::from_millis(199);
    for _ in 0..40 {
        h.step(Voice::Silent, false);
    }
    assert_eq!(
        h.media[1].len(),
        1,
        "missed slots must not replay stale capture"
    );
    // Compare with the independently computed 400 Hz tone, allowing codec delay
    // and ignoring its initial filter convergence. The older DC frames cannot pass.
    let samples = &h.media[1][0].audio.pcm.samples()[480..];
    let best = (0..120)
        .map(|delay| {
            let (mut cross, mut actual, mut expected) = (0.0, 0.0, 0.0);
            for (i, sample) in samples.iter().enumerate() {
                let a = f64::from(*sample);
                let b = f64::from(newest[(i + delay) % 120]);
                cross += a * b;
                actual += a * a;
                expected += b * b;
            }
            cross / (actual * expected).sqrt()
        })
        .fold(-1.0_f64, f64::max);
    assert!(best > 0.95, "newest capture correlation {best}");
}

#[test]
fn downstream_loss_reduces_the_senders_video_budget_while_audio_continues() {
    let mut h = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1000 {
        h.step(Voice::Silent, false);
    }
    assert_eq!(h.endpoints[0].video_target_bps(), 650_000);
    h.lossy_downlink = Some(0);
    for ms in 0..8000 {
        if ms % 40 == 0 {
            let _ = h.endpoints[0].queue_video(&[0x35; 950]);
        }
        h.step(Voice::Speaking, false);
    }
    assert!(h.lossy_downlink.unwrap() > 50);
    assert!(h.endpoints[0].video_target_bps() <= 320_000);
    assert!(h.media[1].len() > 350);
}
