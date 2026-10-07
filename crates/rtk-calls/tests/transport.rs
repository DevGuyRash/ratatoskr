#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{
    BuildGate,
    keys::{ENCRYPTED_FRAME_BYTES, FRAME_BYTES},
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
    relayed: Vec<Vec<u8>>,
    trace: Vec<(u64, usize)>,
}
impl Harness {
    fn new() -> Self {
        Self::with_mode(SpeakingMode::Hidden)
    }
    fn with_mode(mode: SpeakingMode) -> Self {
        let mut fixture = CallFixture::with_mode(mode);
        let sockets: Vec<_> = (0..4)
            .map(|_| {
                let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                s.set_nonblocking(true).unwrap();
                s
            })
            .collect();
        let now = Instant::now();
        let local = sockets[3].local_addr().unwrap();
        let mut forwarder =
            Forwarder::new(BuildGate::for_test(), &fixture.call, local, now).unwrap();
        let mut endpoints = Vec::new();
        let mut queue = VecDeque::new();
        for (i, socket) in sockets.iter().take(3).enumerate() {
            let (mut endpoint, offer, out) = Endpoint::new(
                BuildGate::for_test(),
                fixture.keys(i),
                3,
                mode,
                socket.local_addr().unwrap(),
                local,
                now,
            )
            .unwrap();
            queue.extend(out.datagrams);
            assert!(
                validate_offer(&offer, 3, mode).is_ok(),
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
            media: (0..3).map(|_| Vec::new()).collect(),
            relayed: Vec::new(),
            trace: Vec::new(),
        }
    }
    fn endpoint_output(&mut self, i: usize, out: EndpointOutput) {
        self.queue.extend(out.datagrams);
        self.media[i].extend(out.media);
    }
    fn forwarder_output(&mut self, out: ForwarderOutput) {
        assert!(out.disconnected.is_empty());
        self.queue.extend(out.datagrams);
        self.relayed.extend(out.relayed.into_iter().map(|(_, p)| p));
    }
    fn step(&mut self, voice: Voice, udp: bool) {
        self.now += Duration::from_millis(1);
        for i in 0..3 {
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
        if i == 3 {
            // RTP and RTCP are visible in the SRTP/SRTCP header, voice remains sealed.
            if source == self.sockets[0].local_addr().unwrap() && bytes[0] >> 6 == 2 {
                if bytes[1] & 0x7f < 64 || bytes[1] & 0x7f > 95 {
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
fn three_endpoints_exchange_over_loopback_udp_without_forwarder_keys() {
    let mut h = Harness::new();
    for _ in 0..2000 {
        h.step(Voice::Speaking, true);
    }
    assert!(h.endpoints.iter().all(Endpoint::is_connected));
    assert_eq!(h.forwarder.participant_count(), 3);
    assert!(h.relayed.len() > 200);
    for payload in &h.relayed {
        assert_eq!(payload.len(), ENCRYPTED_FRAME_BYTES);
        assert!(
            !payload
                .windows(FRAME_BYTES)
                .any(|b| b == [0; FRAME_BYTES] || b == [0x55; FRAME_BYTES])
        );
    }
    for (i, frames) in h.media.iter().enumerate() {
        let senders: std::collections::BTreeSet<_> = frames.iter().map(|f| f.sender).collect();
        assert_eq!(senders.len(), 2);
        for frame in frames {
            let expected = if frame.sender == h.fixture.devices[0].certificate.device {
                [0x55; FRAME_BYTES]
            } else {
                [0; FRAME_BYTES]
            };
            assert_eq!(&*frame.plaintext, &expected);
            assert_ne!(frame.sender, h.fixture.devices[i].certificate.device);
        }
    }
}

#[test]
fn hidden_voice_silent_muted_have_identical_forwarder_traces() {
    let trace = |voice| {
        let mut h = Harness::new();
        for _ in 0..12_000 {
            h.step(voice, false);
        }
        assert!(h.trace.len() > 600);
        h.trace
    };
    let speaking = trace(Voice::Speaking);
    assert_eq!(speaking, trace(Voice::Silent));
    assert_eq!(speaking, trace(Voice::Muted));
}

#[test]
fn visible_mode_exposes_activity_only_after_explicit_policy_selection() {
    let mut silent = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1500 {
        silent.step(Voice::Silent, false);
    }
    assert!(silent.relayed.is_empty());
    let mut speaking = Harness::with_mode(SpeakingMode::Visible);
    for _ in 0..1500 {
        speaking.step(Voice::Speaking, false);
    }
    assert!(speaking.relayed.len() > 50);
    assert!(
        speaking.media[1]
            .iter()
            .all(|f| f.plaintext.as_slice() == [0x55; FRAME_BYTES])
    );
}

proptest::proptest! {
    #[test]
    fn sdp_profile_parser_never_panics(sdp in ".{0,4096}", cap in 0usize..100) {
        let _=validate_offer(&sdp,cap,SpeakingMode::Hidden);
    }
}
