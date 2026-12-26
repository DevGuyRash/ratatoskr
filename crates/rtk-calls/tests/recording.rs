//! PRD §6.14. A declared recording spans participant turnover in a single call.
#![cfg(feature = "test-support")]

use rtk_calls::{
    Recording,
    audio::{PcmFrame, ReceivedAudio},
    machine::*,
};
use rtk_types::{DeviceId, SpaceId};

fn device(id: u8) -> DeviceId {
    DeviceId::from_bytes([id; 16])
}

fn frame(id: u8, tick: u64) -> ReceivedAudio {
    ReceivedAudio {
        sender: device(id),
        timestamp: tick * 960,
        pcm: PcmFrame::new(vec![i16::from(id); 960]).unwrap(),
    }
}

#[test]
fn two_places_can_record_more_than_sixty_four_senders_and_a_return() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("call");
    let mut recording = Recording::start(dir.clone()).unwrap();
    let auth = |id| Authority {
        device: device(id),
        start: id == 1,
        join: true,
        administer: false,
    };
    let mut call = Call::start(
        auth(1),
        StartCall {
            id: CallId([7; 16]),
            space: SpaceId::from_bytes([3; 16]),
            roster: (1..=66).map(device).collect(),
            epoch: 1,
            bandwidth: Bandwidth {
                downlink_bps: 80_000,
                stream_bps: 80_000,
            },
            mode: SpeakingMode::Hidden,
        },
    )
    .unwrap();
    assert_eq!(call.cap(), 2);
    call.join(auth(1), SendProfile::HIDDEN_AUDIO).unwrap();
    for (index, id) in (2..=66).chain([2]).enumerate() {
        call.join(auth(id), SendProfile::HIDDEN_AUDIO).unwrap();
        let tick = index as u64 + 1;
        recording.write(&frame(id, tick));
        recording.write(&frame(1, tick));
        call.leave(device(id)).unwrap();
    }
    assert_eq!(recording.status().unwrap(), 132);
    drop(recording);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 66);
    for id in 1..=66 {
        let name = format!("{}.pcm", device(id)).replace(':', "-");
        let bytes = std::fs::read(dir.join(name)).unwrap();
        let ticks: Vec<u64> = match id {
            1 => (1..=66).collect(),
            2 => vec![1, 66],
            _ => vec![u64::from(id - 1)],
        };
        assert_eq!(bytes.len(), ticks.len() * 1928);
        for (chunk, tick) in bytes.as_chunks::<1928>().0.iter().zip(ticks) {
            assert_eq!(chunk[..8], (tick * 960).to_le_bytes());
            assert_eq!(chunk[8..], [id, 0].repeat(960));
        }
    }
}

#[cfg(unix)]
#[test]
fn a_link_in_place_of_a_closed_stream_holds_the_recording() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("call");
    let mut recording = Recording::start(dir.clone()).unwrap();
    for id in 1..=65 {
        recording.write(&frame(id, 1));
    }
    assert_eq!(recording.status().unwrap(), 65);
    let first = dir.join(format!("{}.pcm", device(1)).replace(':', "-"));
    let original = dir.join("original");
    std::fs::rename(&first, &original).unwrap();
    std::os::unix::fs::symlink(&original, first).unwrap();
    recording.write(&frame(1, 2));
    assert!(recording.status().is_err());
    assert_eq!(std::fs::metadata(original).unwrap().len(), 1928);
}
