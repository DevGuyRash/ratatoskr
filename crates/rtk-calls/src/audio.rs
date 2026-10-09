//! B4 Opus audio: 48 kHz mono PCM16, 20 ms, 32 kbit/s CBR with DTX disabled.
//! Codec state lives only in the media endpoint, never in the forwarder.
use crate::{Error, keys::FRAME_BYTES};
use opus_pure::{Application, OpusDecoder, OpusEncoder, RateControl};
use rtk_types::DeviceId;
use serde::{Deserialize, Deserializer, Serialize};
use std::panic::{AssertUnwindSafe, catch_unwind};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SAMPLE_RATE: i32 = 48_000;
pub const SAMPLES_PER_FRAME: usize = 960;
/// At most one second of capture input.
pub const MAX_QUEUED_AUDIO: usize = 50;
/// Two 20 ms intervals from every remote stream at the implementation's maximum
/// call size, still fitting one bounded IPC frame even with worst-case PCM16 RCE.
pub const MAX_PLAYBACK_FRAMES: usize = 2 * (crate::machine::MAX_PARTICIPANTS - 1);

/// Exactly one 20 ms mono PCM16 frame. No Debug; samples erase on drop.
#[derive(Clone, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct PcmFrame(Vec<i16>);
impl PcmFrame {
    pub fn new(samples: Vec<i16>) -> Result<Self, Error> {
        let frame = Self(samples);
        if frame.0.len() != SAMPLES_PER_FRAME {
            return Err(Error::Malformed);
        }
        Ok(frame)
    }
    pub fn silence() -> Self {
        Self(vec![0; SAMPLES_PER_FRAME])
    }
    pub fn samples(&self) -> &[i16] {
        &self.0
    }
    pub(crate) fn is_silent(&self) -> bool {
        self.0.iter().all(|sample| *sample == 0)
    }
}
impl<'de> Deserialize<'de> for PcmFrame {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Samples;
        impl<'de> serde::de::Visitor<'de> for Samples {
            type Value = PcmFrame;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("960 PCM16 samples")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut frame = PcmFrame(Vec::with_capacity(SAMPLES_PER_FRAME));
                while let Some(sample) = seq.next_element()? {
                    if frame.0.len() == SAMPLES_PER_FRAME {
                        return Err(serde::de::Error::custom("too many PCM samples"));
                    }
                    frame.0.push(sample);
                }
                if frame.0.len() != SAMPLES_PER_FRAME {
                    return Err(serde::de::Error::custom("incomplete PCM frame"));
                }
                Ok(frame)
            }
        }
        de.deserialize_seq(Samples)
    }
}

/// One sender's decoded frame, with its RTP timestamp in 48 kHz sample ticks.
/// The consumer mixes/plays streams by timestamp; the forwarder never sees PCM.
#[derive(Clone, Serialize, Deserialize)]
pub struct ReceivedAudio {
    pub sender: DeviceId,
    pub timestamp: u64,
    pub pcm: PcmFrame,
}

pub struct Encoder(OpusEncoder);
impl Encoder {
    pub fn new() -> Result<Self, Error> {
        let mut codec =
            OpusEncoder::new(SAMPLE_RATE, 1, Application::Audio).map_err(|_| Error::Transport)?;
        codec.bitrate_bps = 32_000;
        codec.rate_control = RateControl::Cbr;
        codec.use_dtx = false;
        codec.use_inband_fec = false;
        Ok(Self(codec))
    }
    pub fn encode(&mut self, frame: &PcmFrame) -> Result<Zeroizing<Vec<u8>>, Error> {
        // Real-process timing regression: amplify only active audio's encode cost.
        #[cfg(feature = "test-support")]
        if !frame.is_silent() {
            rtk_env::failpoint!("calls.encode_active").map_err(|_| Error::Transport)?;
        }
        let mut packet = Zeroizing::new(vec![0; FRAME_BYTES]);
        let n = catch_unwind(AssertUnwindSafe(|| {
            self.0
                .encode_s16(frame.samples(), SAMPLES_PER_FRAME, &mut packet)
        }))
        .map_err(|_| Error::Transport)?
        .map_err(|_| Error::Transport)?;
        if n != FRAME_BYTES {
            return Err(Error::Nonconforming);
        }
        Ok(packet)
    }
}

pub struct Decoder(OpusDecoder);
impl Decoder {
    pub fn new() -> Result<Self, Error> {
        OpusDecoder::new(SAMPLE_RATE, 1)
            .map(Self)
            .map_err(|_| Error::Transport)
    }
    pub fn decode(&mut self, packet: &[u8]) -> Result<PcmFrame, Error> {
        if packet.len() != FRAME_BYTES
            || packet.first().is_none_or(|toc| toc & 4 != 0)
            || opus_pure::packet::samples(packet, SAMPLE_RATE).ok() != Some(SAMPLES_PER_FRAME)
        {
            return Err(Error::Malformed);
        }
        let mut frame = PcmFrame::silence();
        let n = catch_unwind(AssertUnwindSafe(|| {
            self.0.decode_s16(packet, SAMPLES_PER_FRAME, &mut frame.0)
        }))
        .map_err(|_| Error::Malformed)?
        .map_err(|_| Error::Malformed)?;
        if n != SAMPLES_PER_FRAME {
            return Err(Error::Malformed);
        }
        Ok(frame)
    }
}
