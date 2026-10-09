use proptest::prelude::*;
use rtk_calls::{machine::CallId, signaling::*};
use rtk_proto::Frame;
use rtk_types::SpaceId;

#[test]
fn signaling_bodies_have_stable_rce_and_routes() {
    let offer = Offer {
        call: CallId([1; 16]),
        space: SpaceId::from_bytes([1; 16]),
        epoch: 3,
        sdp: Sdp::new("v=0\r\n".into()).unwrap(),
    };
    // Independently written RCE: four fields, encoded keys ordered bytewise,
    // fixed byte array CallId, varint epoch, canonical base32 SpaceId.
    let golden = [
        b"\x04\x03sdp\x05v=0\r\n\x04call".as_slice(),
        &[1; 16],
        b"\x05epoch\x03\x05space\x20space:aeaqcaibaeaqcaibaeaqcaibae",
    ]
    .concat();
    assert_eq!(rtk_codec::to_vec(&offer).unwrap(), golden);
    let frame = Frame::wrap(27, &offer).unwrap();
    assert_eq!(frame.cap.as_str(), "call.sframe");
    assert_eq!(frame.op, "call.offer");
    assert_eq!(frame.corr, 27);
    assert_eq!(Offer::from_frame(&frame).unwrap(), offer);
    assert!(Answer::from_frame(&frame).is_err());
    let answer = Answer {
        call: offer.call,
        space: offer.space,
        epoch: 3,
        forwarder: "127.0.0.1:50000".parse().unwrap(),
        sdp: offer.sdp.clone(),
    };
    let mut golden_answer = golden;
    golden_answer[0] = 5;
    golden_answer.extend_from_slice(b"\x09forwarder\x02V4\x7f\x00\x00\x01\xd0\x86\x03");
    assert_eq!(rtk_codec::to_vec(&answer).unwrap(), golden_answer);
    let frame = Frame::wrap(27, &answer).unwrap();
    assert_eq!(frame.op, "call.answer");
    assert_eq!(Answer::from_frame(&frame).unwrap(), answer);
    assert!(Offer::from_frame(&frame).is_err());
    let mut wrong = frame;
    wrong.cap = "core.signature-binding".parse().unwrap();
    assert!(Answer::from_frame(&wrong).is_err());
}

#[cfg(feature = "test-support")]
mod common;
#[test]
#[cfg(feature = "test-support")]
fn signaling_context_is_bound_to_the_authenticated_call_epoch_and_forwarder() {
    use rtk_calls::{
        BuildGate, Error,
        machine::SpeakingMode,
        media::{Endpoint, Forwarder},
    };
    let mut f = common::CallFixture::new();
    let now = std::time::Instant::now();
    let local = "127.0.0.1:43001".parse().unwrap();
    let remote = "127.0.0.1:43000".parse().unwrap();
    let (mut endpoint, sdp, _) = Endpoint::new(
        BuildGate::for_test(),
        f.keys(0),
        3,
        SpeakingMode::Hidden,
        local,
        remote,
        now,
    )
    .unwrap();
    let offer = Offer {
        call: f.call.id(),
        space: f.call.space(),
        epoch: f.call.epoch(),
        sdp: Sdp::new(sdp).unwrap(),
    };
    let offer = Offer::from_frame(&Frame::wrap(1, &offer).unwrap()).unwrap();
    let mut sf = Forwarder::new(BuildGate::for_test(), &f.call, remote, now).unwrap();
    let mut wrong = offer.clone();
    wrong.epoch += 1;
    assert!(matches!(
        sf.join_signal(&f.call, f.devices[0].certificate.device, &wrong, now),
        Err(Error::EpochStale)
    ));
    assert_eq!(sf.participant_count(), 0);
    wrong = offer.clone();
    wrong.space = SpaceId::from_bytes([99; 16]);
    assert!(matches!(
        sf.join_signal(&f.call, f.devices[0].certificate.device, &wrong, now),
        Err(Error::PolicyDenied)
    ));
    assert_eq!(sf.participant_count(), 0);
    wrong = offer.clone();
    wrong.call = CallId([42; 16]);
    assert!(matches!(
        sf.join_signal(&f.call, f.devices[0].certificate.device, &wrong, now),
        Err(Error::PolicyDenied)
    ));
    assert_eq!(sf.participant_count(), 0);
    let (answer, _) = sf
        .join_signal(&f.call, f.devices[0].certificate.device, &offer, now)
        .unwrap();
    let answer = Answer::from_frame(&Frame::wrap(1, &answer).unwrap()).unwrap();
    let mut wrong = answer.clone();
    wrong.call = CallId([42; 16]);
    assert!(matches!(
        endpoint.accept_signal_answer(&wrong, now),
        Err(Error::PolicyDenied)
    ));
    wrong = answer.clone();
    wrong.forwarder = local;
    assert!(matches!(
        endpoint.accept_signal_answer(&wrong, now),
        Err(Error::PolicyDenied)
    ));
    wrong = answer.clone();
    wrong.epoch += 1;
    assert!(matches!(
        endpoint.accept_signal_answer(&wrong, now),
        Err(Error::EpochStale)
    ));
    endpoint.accept_signal_answer(&answer, now).unwrap();
    assert!(!endpoint.is_closed());
}

proptest! {
    #[test]
    fn hostile_signaling_is_bounded(bytes in prop::collection::vec(any::<u8>(), 0..8192), sdp in ".{0,1024}") {
        let frame = Frame { cap: "call.sframe".parse().unwrap(), op: "call.offer".into(), corr: 1, body: bytes.clone() };
        let _ = Offer::from_frame(&frame);
        let _ = Answer::from_frame(&Frame { op: "call.answer".into(), ..frame });
        let _ = rtk_codec::from_slice::<Sdp>(&bytes);
        let _ = Sdp::new(sdp);
    }
}

#[test]
fn signaling_sdp_bounds_are_enforced_when_decoding_wire_bodies() {
    use rtk_calls::Error;
    // Hand-built RCE, bypassing Sdp::new: the golden's map ordering and fixed
    // fields, with independently encoded unsigned LEB128 string lengths.
    for sdp in [
        vec![b'x'; 65_536],
        vec![b'x'; 65_537],
        Vec::new(),
        b"v=0\0\r\n".to_vec(),
        vec![b'x'; MAX_SIGNAL_BODY_BYTES + 1],
    ] {
        let mut body = b"\x04\x03sdp".to_vec();
        let mut length = sdp.len();
        loop {
            let mut byte = (length & 0x7f) as u8;
            length >>= 7;
            if length != 0 {
                byte |= 0x80;
            }
            body.push(byte);
            if length == 0 {
                break;
            }
        }
        body.extend_from_slice(&sdp);
        body.extend_from_slice(b"\x04call");
        body.extend_from_slice(&[1; 16]);
        body.extend_from_slice(b"\x05epoch\x03\x05space\x20space:aeaqcaibaeaqcaibaeaqcaibae");
        let frame = Frame {
            cap: "call.sframe".parse().unwrap(),
            op: "call.offer".into(),
            corr: 1,
            body,
        };
        let accepted = sdp.len() == 65_536;
        match Offer::from_frame(&frame) {
            Ok(offer) => {
                assert!(accepted, "SDP length {} admitted", sdp.len());
                assert_eq!(offer.sdp.as_str().as_bytes(), sdp);
            }
            Err(error) => {
                assert!(!accepted);
                assert!(matches!(error, Error::Malformed));
            }
        }
        // Answers share the same ingress bounds and must not bypass them.
        let mut answer = frame;
        answer.op = "call.answer".into();
        answer.body[0] = 5;
        answer
            .body
            .extend_from_slice(b"\x09forwarder\x02V4\x7f\x00\x00\x01\xd0\x86\x03");
        assert_eq!(Answer::from_frame(&answer).is_ok(), accepted);
    }
    // check_size's allocation-before-decoding guard has no distinct outcome:
    // Sdp rejects oversized bodies too. This test claims the public bound only.
}
