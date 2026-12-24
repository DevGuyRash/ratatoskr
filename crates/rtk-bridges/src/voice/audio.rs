//! Audio between a telephone and a call (PRD §6.14, §17.6): G.711 mu-law at 8 kHz on one side, 20 ms
//! frames of 48 kHz PCM on the other. Everything here is bounded, so audio that is late, repeated
//! or never read is dropped instead of being held.
use std::collections::{BTreeMap, VecDeque};

pub const PHONE_RATE: u32 = 8_000;
/// Samples of one 20 ms frame, on the call's side and on the telephone's.
pub const CALL_FRAME: usize = 960;
pub const PHONE_FRAME: usize = 160;
const RATIO: usize = CALL_FRAME / PHONE_FRAME;
/// The most audio held for a listener that falls behind, in frames: 500 ms.
pub const HELD: usize = 25;
/// Frames gathered before a voice is played, which absorbs uneven arrival: 40 ms.
const START: usize = 2;
/// Packets of the telephone that may wait for one that is late.
const REORDER: usize = 3;

/// ITU-T G.711 mu-law.
fn encode(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    const CLIP: i32 = 32_635;
    let sign = if sample < 0 { 0x80 } else { 0 };
    let magnitude = i32::from(sample).abs().min(CLIP) + BIAS;
    // The magnitude has its top bit in 7..=14, which is the segment.
    let exponent = 31 - magnitude.leading_zeros() as i32 - 7;
    let mantissa = (magnitude >> (exponent + 3)) & 0x0f;
    !(sign | ((exponent as u8) << 4) | mantissa as u8)
}
fn decode(byte: u8) -> i16 {
    let byte = !byte;
    let exponent = i32::from(byte >> 4) & 7;
    let magnitude = ((((i32::from(byte) & 0x0f) << 3) + 0x84) << exponent) - 0x84;
    (if byte & 0x80 == 0 {
        magnitude
    } else {
        -magnitude
    }) as i16
}
fn clamp(sample: f32) -> i16 {
    sample.round().clamp(-32_768.0, 32_767.0) as i16
}

/// Taps of the one low-pass filter both directions use: a Hamming-windowed sinc that passes the
/// telephone's band and stops what would alias at 8 kHz.
const TAPS: usize = 16 * RATIO;
fn low_pass() -> [f32; TAPS] {
    const CUTOFF: f32 = 3_600.0 / 48_000.0;
    let mut taps = [0.0; TAPS];
    let centre = (TAPS - 1) as f32 / 2.0;
    for (index, tap) in taps.iter_mut().enumerate() {
        let at = index as f32 - centre;
        let turn = std::f32::consts::TAU * index as f32 / (TAPS - 1) as f32;
        *tap = (std::f32::consts::TAU * CUTOFF * at).sin() / (std::f32::consts::PI * at)
            * (0.54 - 0.46 * turn.cos());
    }
    let sum: f32 = taps.iter().sum();
    taps.map(|tap| tap / sum)
}

/// The person's voice on its way into the call.
pub struct FromPhone {
    taps: [f32; TAPS],
    history: VecDeque<f32>,
    early: BTreeMap<u64, Vec<u8>>,
    played: Option<u64>,
    samples: VecDeque<i16>,
    playing: bool,
}
impl Default for FromPhone {
    fn default() -> Self {
        Self {
            taps: low_pass(),
            history: vec![0.0; TAPS / RATIO].into(),
            early: BTreeMap::new(),
            played: None,
            samples: VecDeque::new(),
            playing: false,
        }
    }
}
impl FromPhone {
    /// Take in the stream's `chunk`. One that was taken, or that comes after its turn, is dropped.
    pub fn push(&mut self, chunk: u64, payload: Vec<u8>) {
        if self.played.is_some_and(|played| chunk <= played) {
            return;
        }
        self.early.entry(chunk).or_insert(payload);
        while let Some(first) = self.early.first_entry() {
            let next = self
                .played
                .is_none_or(|played| Some(*first.key()) == played.checked_add(1));
            let late = self.early.len() > REORDER;
            if !next && !late {
                break;
            }
            let Some((chunk, payload)) = self.early.pop_first() else {
                break;
            };
            self.played = Some(chunk);
            self.raise(&payload);
        }
    }
    fn raise(&mut self, payload: &[u8]) {
        for byte in payload {
            self.history.pop_front();
            self.history.push_back(f32::from(decode(*byte)));
            for phase in 0..RATIO {
                let sum: f32 = self
                    .history
                    .iter()
                    .rev()
                    .enumerate()
                    .map(|(age, sample)| sample * self.taps[age * RATIO + phase])
                    .sum();
                self.samples.push_back(clamp(sum * RATIO as f32));
            }
        }
        let excess = self.samples.len().saturating_sub(HELD * CALL_FRAME);
        self.samples.drain(..excess);
    }
    /// The next 20 ms for the call, or nothing while the telephone is quiet.
    pub fn frame(&mut self) -> Option<Vec<i16>> {
        if !self.playing && self.samples.len() < START * CALL_FRAME {
            return None;
        }
        self.playing = self.samples.len() >= CALL_FRAME;
        self.playing
            .then(|| self.samples.drain(..CALL_FRAME).collect())
    }
    /// Everything ready for the call, in order. When there is more than `room` frames, the oldest
    /// are dropped.
    pub fn frames(&mut self, room: usize) -> Vec<Vec<i16>> {
        let mut ready: Vec<_> = std::iter::from_fn(|| self.frame()).collect();
        ready.drain(..ready.len().saturating_sub(room));
        ready
    }
}

/// The call's voices on their way to the telephone, each held apart until they are mixed.
pub struct ToPhone<K> {
    taps: [f32; TAPS],
    history: VecDeque<f32>,
    voices: BTreeMap<K, Voice>,
}
#[derive(Default)]
struct Voice {
    frames: VecDeque<Vec<i16>>,
    playing: bool,
}
impl<K: Ord> Default for ToPhone<K> {
    fn default() -> Self {
        Self {
            taps: low_pass(),
            history: vec![0.0; TAPS].into(),
            voices: BTreeMap::new(),
        }
    }
}
impl<K: Ord> ToPhone<K> {
    /// Take in one 20 ms frame of `speaker`.
    pub fn push(&mut self, speaker: K, frame: Vec<i16>) {
        if frame.len() != CALL_FRAME {
            return;
        }
        let voice = self.voices.entry(speaker).or_default();
        voice.frames.push_back(frame);
        if voice.frames.len() > HELD {
            voice.frames.pop_front();
        }
    }
    /// Forget what is held of every speaker `keep` does not name.
    pub fn retain(&mut self, keep: impl Fn(&K) -> bool) {
        self.voices.retain(|speaker, _| keep(speaker));
    }
    /// The next 20 ms for the telephone: everyone who is heard, together.
    pub fn frame(&mut self) -> Vec<u8> {
        let mut mixed = [0.0f32; CALL_FRAME];
        for voice in self.voices.values_mut() {
            if !voice.playing && voice.frames.len() < START {
                continue;
            }
            let frame = voice.frames.pop_front();
            voice.playing = frame.is_some();
            for (sum, sample) in mixed.iter_mut().zip(frame.into_iter().flatten()) {
                *sum += f32::from(sample);
            }
        }
        mixed
            .chunks(RATIO)
            .map(|samples| {
                for sample in samples {
                    self.history.pop_front();
                    self.history.push_back(*sample);
                }
                let sum = self
                    .history
                    .iter()
                    .zip(&self.taps)
                    .map(|(sample, tap)| sample * tap)
                    .sum();
                encode(clamp(sum))
            })
            .collect()
    }
}
