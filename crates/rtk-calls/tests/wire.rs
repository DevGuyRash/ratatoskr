use rtk_calls::ipc::{Command, Control, Response};
#[cfg(feature = "test-support")]
mod common;

#[test]
#[cfg(not(feature = "test-support"))]
fn production_protocol_refuses_synthetic_voice_control() {
    assert!(matches!(
        Command::decode(b"\x00\x08SetVoice\x08Speaking"),
        Err(rtk_calls::Error::Malformed)
    ));
}

#[test]
fn control_wire_golden_vectors_and_malformed_suffixes() {
    let vectors: [(Command, &[u8]); 7] = [
        (Command::Control(Control::Stats), b"\x00\x05Stats"),
        (Command::Control(Control::Stop), b"\x00\x04Stop"),
        (
            Command::Control(Control::SetMuted(true)),
            b"\x00\x08SetMuted\x01",
        ),
        (Command::Control(Control::ReadAudio), b"\x00\x09ReadAudio"),
        (
            Command::Control(Control::RecordingStatus),
            b"\x00\x0fRecordingStatus",
        ),
        (
            Command::Control(Control::BindForwarder {
                bind: "127.0.0.1:50000".parse().unwrap(),
            }),
            b"\x00\x0dBindForwarder\x01\x04bind\x02V4\x7f\x00\x00\x01\xd0\x86\x03",
        ),
        (
            Command::Control(Control::StartRecording {
                directory: "/recordings/one".into(),
            }),
            b"\x00\x0eStartRecording\x01\x09directory\x0f/recordings/one",
        ),
    ];
    for (command, golden) in vectors {
        assert_eq!(command.encode().unwrap().as_slice(), golden);
        assert_eq!(
            Command::decode(golden)
                .unwrap()
                .encode()
                .unwrap()
                .as_slice(),
            golden
        );
        let mut invalid = golden.to_vec();
        invalid.push(0);
        assert!(Command::decode(&invalid).is_err());
    }
    assert_eq!(
        Response::Recording { frames: 7 }.encode().unwrap(),
        b"\x09Recording\x01\x06frames\x07"
    );
    assert_eq!(Response::Ack.encode().unwrap(), b"\x03Ack");
    assert!(Response::decode(b"\x03Ack\0").is_err());
}

#[test]
fn pcm_input_and_playback_have_stable_bounded_wire_encodings() {
    use rtk_calls::audio::{PcmFrame, ReceivedAudio};
    // 960 is the minimal unsigned LEB128 c0 07; each PCM zero is zigzag zero.
    let mut pcm = vec![0xc0, 0x07];
    pcm.extend_from_slice(&[0; 960]);
    let mut command = vec![2];
    command.extend_from_slice(&pcm);
    assert_eq!(
        Command::Audio(PcmFrame::silence())
            .encode()
            .unwrap()
            .as_slice(),
        command
    );
    assert!(matches!(
        Command::decode(&command).unwrap(),
        Command::Audio(_)
    ));
    command.pop();
    assert!(Command::decode(&command).is_err());
    let response = Response::Audio(vec![ReceivedAudio {
        sender: rtk_types::DeviceId::from_bytes([1; 16]),
        timestamp: 960,
        pcm: PcmFrame::silence(),
    }]);
    let mut golden = b"\x05Audio\x01\x03\x03pcm".to_vec();
    golden.extend_from_slice(&pcm);
    golden
        .extend_from_slice(b"\x06sender\x21device:aeaqcaibaeaqcaibaeaqcaibae\x09timestamp\xc0\x07");
    assert_eq!(response.encode().unwrap(), golden);
    assert_eq!(Response::decode(&golden).unwrap().encode().unwrap(), golden);
}

#[test]
fn playback_batch_carries_two_intervals_of_every_stream_at_maximum_call_size() {
    use rtk_calls::audio::{PcmFrame, ReceivedAudio};
    use rtk_calls::machine::MAX_PARTICIPANTS;
    let mut frames = Vec::new();
    for tick in 1..=2 {
        for sender in 1..MAX_PARTICIPANTS {
            frames.push(ReceivedAudio {
                sender: rtk_types::DeviceId::from_bytes([sender as u8; 16]),
                timestamp: tick * 960,
                // This value requires the longest PCM16 varint on the wire.
                pcm: PcmFrame::new(vec![i16::MIN; 960]).unwrap(),
            });
        }
    }
    let wire = Response::Audio(frames).encode().unwrap();
    assert!(wire.len() < rtk_ipc::MAX_FRAME_SIZE);
    let Response::Audio(frames) = Response::decode(&wire).unwrap() else {
        panic!("audio response");
    };
    for sender in 1..MAX_PARTICIPANTS {
        assert_eq!(
            frames
                .iter()
                .filter(|f| f.sender == rtk_types::DeviceId::from_bytes([sender as u8; 16]))
                .count(),
            2
        );
    }
}

/// Like rtk-proto's wire fixtures, deliberate changes use RTK_BLESS_GOLDEN=1.
#[test]
#[cfg(feature = "test-support")]
fn command_response_and_key_handoff_golden_vectors() {
    use rtk_calls::{ipc::Stats, keys::EpochKeys, machine::SpeakingMode, media::Voice};
    let mut fixture = common::CallFixture::new();
    let id = fixture.devices[0].certificate.device;
    let local = "127.0.0.1:50000".parse().unwrap();
    let remote = "127.0.0.1:50001".parse().unwrap();
    let commands = [
        Control::StartMedia {
            bind: local,
            forwarder: remote,
            cap: 3,
            mode: SpeakingMode::Hidden,
        },
        Control::AcceptAnswer {
            sdp: "authenticated answer".into(),
        },
        Control::SetVoice(Voice::Speaking),
        Control::StartForwarder {
            bind: remote,
            call: (&fixture.call).into(),
        },
        Control::Join {
            call: (&fixture.call).into(),
            device: id,
            offer: "authenticated offer".into(),
        },
        Control::SyncCall((&fixture.call).into()),
        Control::Stats,
        Control::Stop,
    ];
    let mut vectors = String::new();
    let mut add = |name: &str, bytes: &[u8]| {
        vectors.push_str(name);
        vectors.push(' ');
        for byte in bytes {
            use std::fmt::Write;
            write!(&mut vectors, "{byte:02x}").unwrap();
        }
        vectors.push('\n');
    };
    for (index, control) in commands.into_iter().enumerate() {
        let bytes = Command::Control(control).encode().unwrap();
        assert_eq!(
            Command::decode(&bytes)
                .unwrap()
                .encode()
                .unwrap()
                .as_slice(),
            bytes.as_slice()
        );
        add(&format!("command-{index}"), &bytes);
    }
    let responses = [
        Response::Ready {
            local,
            offer: Some("authenticated offer".into()),
        },
        Response::Answer("authenticated answer".into()),
        Response::Stats(Stats {
            connected: true,
            received: [(id, 10)].into(),
            rejected: 1,
            forwarded: 20,
        }),
        Response::Ack,
        Response::Refused {
            outcome: rtk_types::Outcome::PolicyDenied,
            reason: "call-hidden-mode-nonconforming".into(),
        },
    ];
    for (index, response) in responses.into_iter().enumerate() {
        let bytes = response.encode().unwrap();
        assert_eq!(Response::decode(&bytes).unwrap().encode().unwrap(), bytes);
        add(&format!("response-{index}"), &bytes);
    }
    // Commit only the public context and a publicly known all-zero fixture
    // base. An actual MLS exporter secret must never appear in a golden file.
    let mut handoff = fixture.keys(0).encode_handoff().unwrap();
    let first = handoff.len() - 32;
    handoff[first..].fill(0);
    assert_eq!(
        EpochKeys::decode_handoff(&handoff)
            .unwrap()
            .encode_handoff()
            .unwrap()
            .as_slice(),
        handoff.as_slice()
    );
    add("key-handoff-with-zero-fixture-base", &handoff);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/wire.txt");
    if std::env::var_os("RTK_BLESS_GOLDEN").is_some() {
        std::fs::write(&path, &vectors).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap(), vectors);
}
