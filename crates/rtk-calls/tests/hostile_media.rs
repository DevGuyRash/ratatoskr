#![cfg(feature = "test-support")]
mod common;
use common::CallFixture;
use rtk_calls::{
    BuildGate,
    keys::{FRAME_BYTES, MediaCrypto},
    media::{Datagram, Forwarder},
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use str0m::{
    Candidate, Event, Input, Output, Rtc,
    change::SdpAnswer,
    media::{Direction, Frequency, MediaKind, MediaTime, Mid},
    net::{Protocol, Receive},
    rtp::{Extension, ExtensionMap},
};

fn drain(
    rtc: &mut Rtc,
    queue: &mut VecDeque<Datagram>,
    connected: &mut bool,
    downlinks: &mut Vec<Mid>,
) {
    loop {
        match rtc.poll_output().unwrap() {
            Output::Timeout(_) => break,
            Output::Transmit(p) => queue.push_back(Datagram {
                source: p.source,
                destination: p.destination,
                contents: p.contents.to_vec(),
            }),
            Output::Event(Event::Connected) => *connected = true,
            Output::Event(Event::MediaAdded(media)) if media.direction == Direction::SendOnly => {
                downlinks.push(media.mid)
            }
            _ => {}
        }
    }
}

#[test]
fn forwarder_disconnects_a_peer_that_lies_about_hidden_conformance() {
    for marker in [true, false] {
        let mut fixture = CallFixture::new();
        let base = Instant::now();
        let local = "127.0.0.1:47001".parse().unwrap();
        let remote = "127.0.0.1:47000".parse().unwrap();
        let device = fixture.devices[0].certificate.device;
        let mut sf = Forwarder::new(BuildGate::for_test(), &fixture.call, remote, base).unwrap();
        let mut crypto = MediaCrypto::new(fixture.keys(0)).unwrap();
        let mut extensions = ExtensionMap::empty();
        extensions.set(4, Extension::RtpMid);
        let mut rtc = Rtc::builder()
            .clear_codecs()
            .enable_opus(true, false)
            .set_extension_map(extensions)
            .build(base);
        let mut queue = VecDeque::new();
        let mut connected = false;
        let mut downlinks = Vec::new();
        drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
        drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        let mut change = rtc.sdp_api();
        let mid = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 1..3 {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = change.apply().unwrap();
        drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        let offer: String = offer
            .to_sdp_string()
            .lines()
            .map(|l| {
                if l.starts_with("a=fmtp:") {
                    format!("{l};cbr=1;usedtx=0\r\n")
                } else {
                    format!("{l}\r\n")
                }
            })
            .collect();
        let (answer, out) = sf.join(&fixture.call, device, &offer, base).unwrap();
        queue.extend(out.datagrams);
        rtc.sdp_api()
            .accept_answer(pending, SdpAnswer::from_sdp_string(&answer).unwrap())
            .unwrap();
        drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        let mut sent = false;
        let mut removed = false;
        for tick in 1..2000 {
            let now = base + Duration::from_millis(tick);
            rtc.handle_input(Input::Timeout(now)).unwrap();
            drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
            queue.extend(sf.tick(now).unwrap().datagrams);
            if connected && !sent {
                let mut payload = crypto.encrypt(&[0; FRAME_BYTES]).unwrap();
                if !marker {
                    payload.pop();
                } // encrypted frame of a nonconforming size
                let writer = rtc.writer(mid).unwrap();
                let pt = writer.payload_params().next().unwrap().pt();
                writer
                    .start_of_talkspurt(marker)
                    .write(
                        pt,
                        now,
                        MediaTime::new(960, Frequency::FORTY_EIGHT_KHZ),
                        payload,
                    )
                    .unwrap();
                drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
                sent = true;
            }
            while let Some(packet) = queue.pop_front() {
                if packet.destination == remote {
                    let out = sf.receive(now, local, &packet.contents).unwrap();
                    removed |= out.disconnected.contains(&device);
                    queue.extend(out.datagrams);
                } else {
                    rtc.handle_input(Input::Receive(
                        now,
                        Receive::new(Protocol::Udp, remote, local, &packet.contents).unwrap(),
                    ))
                    .unwrap();
                    drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
                }
            }
            if removed {
                break;
            }
        }
        assert!(sent && removed, "nonconforming sender must be disconnected");
        assert_eq!(sf.participant_count(), 0);
    }
}

/// Authenticated SFrame can arrive faster than a compliant sender's call clock.
/// Test the receiver through its actual DTLS/SRTP ingress with two MLS senders,
/// including decoder eviction and malformed Opus that discards decoder state.
#[test]
fn decode_budget_is_per_sender_and_resets_only_on_the_local_slot_clock() {
    use rtk_calls::{
        audio::{Encoder, PcmFrame},
        machine::SpeakingMode,
        media::Endpoint,
    };
    use str0m::change::SdpOffer;
    let mut fixture = CallFixture::new();
    let base = Instant::now();
    let local = "127.0.0.1:47101".parse().unwrap();
    let remote = "127.0.0.1:47100".parse().unwrap();
    let senders = [
        fixture.devices[0].certificate.device,
        fixture.devices[1].certificate.device,
    ];
    let mut crypto = [
        MediaCrypto::new(fixture.keys(0)).unwrap(),
        MediaCrypto::new(fixture.keys(1)).unwrap(),
    ];
    let encoded = Encoder::new()
        .unwrap()
        .encode(&PcmFrame::silence())
        .unwrap();
    let (mut endpoint, offer, out) = Endpoint::new(
        BuildGate::for_test(),
        fixture.keys(2),
        2,
        SpeakingMode::Hidden,
        local,
        remote,
        base,
    )
    .unwrap();
    let mut extensions = ExtensionMap::empty();
    extensions.set(4, Extension::RtpMid);
    let mut rtc = Rtc::builder()
        .set_ice_lite(true)
        .clear_codecs()
        .enable_opus(true, false)
        .set_extension_map(extensions)
        .build(base);
    let mut queue = VecDeque::from(out.datagrams);
    let mut connected = false;
    let mut downlinks = Vec::new();
    drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
    rtc.add_local_candidate(Candidate::host(remote, "udp").unwrap());
    drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
    let answer = rtc
        .sdp_api()
        .accept_offer(SdpOffer::from_sdp_string(&offer).unwrap())
        .unwrap();
    drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
    queue.extend(
        endpoint
            .accept_answer(&answer.to_sdp_string(), base)
            .unwrap()
            .datagrams,
    );
    let mut accepted = [0; 2];
    let mut rejected = 0;
    for tick in 1..=1060 {
        let now = base + Duration::from_millis(tick);
        rtc.handle_input(Input::Timeout(now)).unwrap();
        drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        let injection = match tick {
            1001 | 1002 | 1003 | 1005 | 1023 | 1041 | 1042 | 1043 => Some((0, false)),
            1004 | 1006 | 1007 | 1024 | 1044 => Some((1, false)),
            1021 | 1022 => Some((0, true)),
            _ => None,
        };
        if let Some((sender, malformed)) = injection {
            assert!(connected && endpoint.is_connected());
            let mut packet = encoded.to_vec();
            if malformed {
                packet[0] |= 4;
            } // Stereo TOC violates the fixed mono profile.
            let payload = crypto[sender].encrypt(&packet).unwrap();
            let writer = rtc.writer(downlinks[0]).unwrap();
            let pt = writer.payload_params().next().unwrap().pt();
            writer
                .write(
                    pt,
                    now,
                    MediaTime::new(tick * 960, Frequency::FORTY_EIGHT_KHZ),
                    payload,
                )
                .unwrap();
            drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
        }
        let out = endpoint.tick_audio(now).unwrap();
        queue.extend(out.datagrams);
        rejected += out.rejected_frames;
        for media in out.media {
            accepted[senders
                .iter()
                .position(|sender| *sender == media.sender)
                .unwrap()] += 1;
        }
        while let Some(packet) = queue.pop_front() {
            if packet.destination == remote {
                rtc.handle_input(Input::Receive(
                    now,
                    Receive::new(Protocol::Udp, local, remote, &packet.contents).unwrap(),
                ))
                .unwrap();
                drain(&mut rtc, &mut queue, &mut connected, &mut downlinks);
            } else {
                let out = endpoint.receive(now, remote, &packet.contents).unwrap();
                queue.extend(out.datagrams);
                rejected += out.rejected_frames;
                for media in out.media {
                    accepted[senders
                        .iter()
                        .position(|sender| *sender == media.sender)
                        .unwrap()] += 1;
                }
            }
        }
        if tick == 1019 {
            assert_eq!(accepted, [2, 2]);
            assert_eq!(rejected, 3, "eviction must not refresh the sender budget");
        }
        if tick == 1039 {
            assert_eq!(accepted, [2, 3]);
            assert_eq!(rejected, 6, "malformed Opus must consume the sender budget");
        }
    }
    assert_eq!(
        accepted,
        [4, 4],
        "new local slots replenish each sender independently"
    );
    assert_eq!(rejected, 7);
    assert_eq!(endpoint.decoder_senders_for_test().len(), 1);
}
