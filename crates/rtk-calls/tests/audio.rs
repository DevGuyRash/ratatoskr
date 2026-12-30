use proptest::prelude::*;
use rtk_calls::{
    audio::*,
    ipc::{Command, Response},
    keys::FRAME_BYTES,
};

#[test]
fn cbr_speech_silence_and_pcm_ipc_have_fixed_sizes() {
    let mut encoder = Encoder::new().unwrap();
    let mut decoder = Decoder::new().unwrap();
    for index in 0..100 {
        let samples = (0..960)
            .map(|n| {
                if index < 50 {
                    (8_000.0 * (n as f64 * std::f64::consts::TAU / 120.0).sin()) as i16
                } else {
                    0
                }
            })
            .collect();
        let frame = PcmFrame::new(samples).unwrap();
        let Command::Audio(decoded) =
            Command::decode(&Command::Audio(frame.clone()).encode().unwrap()).unwrap()
        else {
            panic!("PCM input");
        };
        assert_eq!(decoded.samples(), frame.samples());
        let packet = encoder.encode(&decoded).unwrap();
        assert_eq!(packet.len(), FRAME_BYTES);
        let audio = decoder.decode(&packet).unwrap();
        assert_eq!(audio.samples().len(), 960);
        if index > 55 {
            assert!(audio.samples().iter().all(|s| s.abs() < 32));
        }
    }
}

proptest! {
    #[test]
    fn hostile_opus_packets_never_escape_the_decoder(bytes in prop::collection::vec(any::<u8>(), 80)) {
        let mut decoder = Decoder::new().unwrap();
        if let Ok(frame) = decoder.decode(&bytes) {
            prop_assert_eq!(frame.samples().len(), 960);
        }
    }
    #[test]
    fn only_a_whole_picture_is_accepted(length in 0usize..10369) {
        let mut input = vec![3];
        input.resize(1 + length, 7);
        prop_assert_eq!(Command::decode(&input).is_ok(), length == 96 * 54);
    }
    #[test]
    fn hostile_audio_ipc_is_bounded(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let mut input = vec![2];
        input.extend_from_slice(&bytes);
        let _ = Command::decode(&input);
        let _ = Response::decode(&bytes);
        let _ = rtk_codec::from_slice::<PcmFrame>(&bytes);
    }
}
