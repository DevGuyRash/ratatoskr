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
    media::{Direction, Frequency, MediaKind, MediaTime},
    net::{Protocol, Receive},
    rtp::{Extension, ExtensionMap},
};

fn drain(rtc: &mut Rtc, queue: &mut VecDeque<Datagram>, connected: &mut bool) {
    loop {
        match rtc.poll_output().unwrap() {
            Output::Timeout(_) => break,
            Output::Transmit(p) => queue.push_back(Datagram {
                source: p.source,
                destination: p.destination,
                contents: p.contents.to_vec(),
            }),
            Output::Event(Event::Connected) => *connected = true,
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
        drain(&mut rtc, &mut queue, &mut connected);
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
        drain(&mut rtc, &mut queue, &mut connected);
        let mut change = rtc.sdp_api();
        let mid = change.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
        for _ in 1..3 {
            change.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
        }
        let (offer, pending) = change.apply().unwrap();
        drain(&mut rtc, &mut queue, &mut connected);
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
        drain(&mut rtc, &mut queue, &mut connected);
        let mut sent = false;
        let mut removed = false;
        for tick in 1..2000 {
            let now = base + Duration::from_millis(tick);
            rtc.handle_input(Input::Timeout(now)).unwrap();
            drain(&mut rtc, &mut queue, &mut connected);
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
                drain(&mut rtc, &mut queue, &mut connected);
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
                    drain(&mut rtc, &mut queue, &mut connected);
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
