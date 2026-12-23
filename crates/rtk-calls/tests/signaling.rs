//! The SDP a call admits (PRD §6.14, §25 B4): bounded wherever it comes from, and made for the
//! epoch the call is in.
use proptest::prelude::*;
#[cfg(feature = "test-support")]
use rtk_calls::Error;
use rtk_calls::signaling::*;

#[cfg(feature = "test-support")]
mod common;
#[test]
#[cfg(feature = "test-support")]
fn an_offer_is_admitted_only_for_the_epoch_it_was_made_in_and_while_the_call_runs() {
    use rtk_calls::{machine::SpeakingMode, media::Endpoint};
    let mut f = common::CallFixture::new();
    let (_, sdp, _) = Endpoint::new(
        f.keys(0),
        3,
        SpeakingMode::Hidden,
        "127.0.0.1:43001".parse().unwrap(),
        "127.0.0.1:43000".parse().unwrap(),
        std::time::Instant::now(),
    )
    .unwrap();
    let offer = Sdp::new(sdp).unwrap();
    let epoch = f.call.epoch();
    assert!(offer_profile(&f.call, epoch, &offer).is_ok());
    for other in [epoch - 1, epoch + 1] {
        assert!(matches!(
            offer_profile(&f.call, other, &offer),
            Err(Error::EpochStale)
        ));
    }
    f.call.close().unwrap();
    assert!(matches!(
        offer_profile(&f.call, epoch, &offer),
        Err(Error::Inactive)
    ));
}

proptest! {
    #[test]
    fn hostile_sdp_is_bounded(bytes in prop::collection::vec(any::<u8>(), 0..8192), sdp in ".{0,1024}") {
        let _ = rtk_codec::from_slice::<Sdp>(&bytes);
        let _ = Sdp::new(sdp);
    }
}

#[test]
fn sdp_bounds_are_enforced_when_decoding_wire_bodies() {
    // Hand-built RCE strings, bypassing Sdp::new, with independently encoded LEB128 lengths.
    for sdp in [
        vec![b'x'; 65_536],
        vec![b'x'; 65_537],
        Vec::new(),
        b"v=0\0\r\n".to_vec(),
    ] {
        let mut body = Vec::new();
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
        match rtk_codec::from_slice::<Sdp>(&body) {
            Ok(decoded) => {
                assert_eq!(sdp.len(), 65_536);
                assert_eq!(decoded.as_str().as_bytes(), sdp);
            }
            Err(_) => assert_ne!(sdp.len(), 65_536),
        }
    }
}
