//! Two-daemon voice observations over the public call operations (§6.14, §21.2).
use super::until;
use crate::support::Daemon;
use rtk_api::{dto::*, ops};
use rtk_types::DeviceId;

/// One 20 ms capture frame of a clearly audible 400 Hz tone.
fn tone() -> Vec<i16> {
    (0..960)
        .map(|i| (12000.0 * (std::f64::consts::TAU * 400.0 * f64::from(i) / 48000.0).sin()) as i16)
        .collect()
}
fn audible(frames: &[CallAudioFrame], from: DeviceId) -> bool {
    let energy = |frame: &CallAudioFrame| -> i64 {
        let squares = frame.samples.iter().map(|s| i64::from(*s).pow(2));
        squares.sum()
    };
    frames
        .iter()
        .any(|frame| frame.sender == from && energy(frame) > 960 * 1_000_000)
}
pub async fn heard(speaker: &Daemon, from: DeviceId, listener: &Daemon, call: &CallRequest) {
    until("the voice is heard", || async {
        let capture = CallAudioInput {
            announcement: call.announcement,
            samples: tone().repeat(2),
        };
        speaker.call::<ops::CallAudioWrite>(&capture).await;
        let played = listener.call::<ops::CallAudioRead>(call).await.reply;
        matches!(played, Reply::Completed { result } if audible(&result.frames, from))
    })
    .await;
}
