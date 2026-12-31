//! Visible calls (§6.14, B4). One SFrame per coded picture. The two octets
//! outside it are just RTP fragmentation (index and count). No clear VP8 header.
use crate::{
    Error,
    keys::{FRAME_BYTES, MediaCrypto},
};
use rtk_types::DeviceId;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
use str0m::media::Mid;
use zeroize::{Zeroize, Zeroizing};

/// Planar 8-bit Y, U, V in scan order, 4:2:0. Capture and playback use the
/// same canvas even when the encoder scales down.
pub const I420_BYTES: usize = 640 * 360 * 3 / 2;
pub(crate) const MAX_BATCH: usize = 2;
pub(crate) const MAX_CODED: usize = 48 * 1024;
const CHUNK: usize = 1060;
const HEADER: usize = 4 + 8 + 2;
const MAX_SEALED: usize = MAX_CODED + HEADER + 33;
const MAX_PARTS: usize = MAX_SEALED.div_ceil(CHUNK);

#[derive(Clone, Serialize, Deserialize)]
pub struct Picture {
    pub sender: DeviceId,
    /// Authenticated capture time in 90 kHz units.
    pub timestamp: u64,
    #[serde(with = "serde_bytes")]
    pub pixels: Vec<u8>,
}
impl Drop for Picture {
    fn drop(&mut self) {
        self.pixels.zeroize();
    }
}

/// Compressed video stays inside the endpoint media component.
pub struct Coded {
    pub sender: DeviceId,
    pub timestamp: u64,
    pub sequence: u32,
    pub bytes: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Quality {
    Paused,
    Low,
    Medium,
    High,
}
impl Quality {
    pub fn bps(self) -> u64 {
        match self {
            Self::Paused => 0,
            Self::Low => 120_000,
            Self::Medium => 320_000,
            Self::High => 650_000,
        }
    }
    pub fn from_bps(bps: u64) -> Self {
        match bps {
            0..120_000 => Self::Paused,
            120_000..320_000 => Self::Low,
            320_000..650_000 => Self::Medium,
            _ => Self::High,
        }
    }
    pub fn feedback(loss: f32, rtt: Duration) -> Self {
        if loss >= 0.20 || rtt >= Duration::from_millis(900) {
            Self::Paused
        } else if loss >= 0.06 || rtt >= Duration::from_millis(450) {
            Self::Low
        } else if loss >= 0.02 || rtt >= Duration::from_millis(250) {
            Self::Medium
        } else {
            Self::High
        }
    }
    pub fn dimensions(self) -> (u16, u16) {
        match self {
            Self::Low | Self::Paused => (320, 180),
            Self::Medium => (480, 270),
            Self::High => (640, 360),
        }
    }
    pub fn fps(self) -> u32 {
        match self {
            Self::Low | Self::Paused => 10,
            Self::Medium => 16,
            Self::High => 25,
        }
    }
}

/// One bounded picture per negotiated receive mid, even for an unauthenticated
/// stream. Never allocate using a count before checking the size of the pieces.
struct Assembly {
    budget: Budget,
    time: u32,
    count: usize,
    seen: u64,
    end: usize,
    data: Vec<u8>,
}
pub(crate) fn valid_piece(bytes: &[u8]) -> bool {
    let [i, n, body @ ..] = bytes else {
        return false;
    };
    let (i, n) = (*i as usize, *n as usize);
    i < n
        && n <= MAX_PARTS
        && !body.is_empty()
        && body.len() <= CHUNK
        && (i + 1 == n || body.len() == CHUNK)
        && i * CHUNK + body.len() <= MAX_SEALED
}

/// Per-leg limit even for a sender that ignores congestion feedback.
pub(crate) struct Budget {
    since: Instant,
    packets: usize,
    bytes: usize,
}
impl Budget {
    pub fn new(since: Instant) -> Self {
        Self {
            since,
            packets: 0,
            bytes: 0,
        }
    }
    pub fn admit(&mut self, now: Instant, len: usize) -> bool {
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            *self = Self::new(now);
        }
        if self.packets >= 250 || self.bytes + len > 160_000 {
            return false;
        }
        self.packets += 1;
        self.bytes += len;
        true
    }
}

struct Pending {
    timestamp: u32,
    data: Vec<u8>,
    index: usize,
}

#[derive(Default)]
pub(crate) struct Video {
    quality: Option<(Quality, Instant)>,
    pending: Option<Pending>,
    sequence: u32,
    incoming: BTreeMap<Mid, Assembly>,
}

impl Video {
    pub fn quality(&self) -> Quality {
        self.quality.map_or(Quality::High, |v| v.0)
    }
    pub fn feedback(&mut self, now: Instant, ceiling: Quality) {
        let previous = self.quality();
        if ceiling <= previous && ceiling != Quality::High {
            let delay = if ceiling == Quality::Paused { 2 } else { 6 };
            self.quality = Some((ceiling, now + Duration::from_secs(delay)));
        } else if let Some((quality, until)) = self.quality
            && now >= until
        {
            let next = match quality {
                Quality::Paused => Quality::Low,
                Quality::Low => Quality::Medium,
                _ => Quality::High,
            };
            self.quality = Some((next, now + Duration::from_secs(6)));
        }
        if previous != self.quality() {
            self.stop();
            rtk_env::log::note!(
                Change,
                rtk_env::log::Step::Media,
                "video rate changed after network feedback",
                from = previous.bps(),
                to = self.quality().bps()
            );
        }
    }
    pub fn discard_partial(&mut self) {
        self.incoming.clear();
    }
    pub fn stop(&mut self) {
        self.pending = None;
    }
    pub fn busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn queue(
        &mut self,
        crypto: &mut MediaCrypto,
        timestamp: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > MAX_CODED {
            return Err(Error::Malformed);
        }
        if self.busy() {
            return Err(Error::Full);
        }
        self.sequence = self.sequence.wrapping_add(1);
        // Disjoint from Opus even for a tiny predictive frame. Using one
        // allocator and replay window across both mids prevents nonce reuse.
        let mut plain = Zeroizing::new(Vec::with_capacity(
            (HEADER + bytes.len()).max(FRAME_BYTES + 1),
        ));
        plain.extend_from_slice(&self.sequence.to_be_bytes());
        plain.extend_from_slice(&timestamp.to_be_bytes());
        plain.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        plain.extend_from_slice(bytes);
        if plain.len() <= FRAME_BYTES {
            plain.resize(FRAME_BYTES + 1, 0);
        }
        let data = crypto.encrypt_slot(&plain)?;
        self.pending = Some(Pending {
            timestamp: timestamp as u32,
            data,
            index: 0,
        });
        Ok(())
    }
    /// Pace bursts over the audio clock. Never send catch-up video for missed slots.
    pub fn pieces(&mut self) -> Vec<(u32, bool, Vec<u8>)> {
        let budget = match self.quality() {
            Quality::Paused => 0,
            Quality::Low => 1,
            Quality::Medium => 2,
            Quality::High => 3,
        };
        let mut out = Vec::new();
        let Some(frame) = self.pending.as_mut() else {
            return out;
        };
        let count = frame.data.len().div_ceil(CHUNK);
        for body in frame.data.chunks(CHUNK).skip(frame.index).take(budget) {
            let mut piece = vec![frame.index as u8, count as u8];
            piece.extend_from_slice(body);
            frame.index += 1;
            out.push((frame.timestamp, frame.index == count, piece));
        }
        if frame.index == count {
            self.stop();
        }
        out
    }

    pub fn receive(
        &mut self,
        crypto: &mut MediaCrypto,
        mid: Mid,
        time: u32,
        bytes: &[u8],
        now: Instant,
    ) -> Result<Option<Coded>, Error> {
        if !valid_piece(bytes) {
            return Err(Error::Malformed);
        }
        let (index, count) = (bytes[0] as usize, bytes[1] as usize);
        let body = &bytes[2..];
        let part = self.incoming.entry(mid).or_insert_with(|| Assembly {
            budget: Budget::new(now),
            time,
            count,
            seen: 0,
            end: 0,
            data: Vec::new(),
        });
        if !part.budget.admit(now, bytes.len()) {
            return Err(Error::Full);
        }
        if part.time != time || part.count != count {
            part.time = time;
            part.count = count;
            part.seen = 0;
        }
        let end = index * CHUNK + body.len();
        if part.data.len() < end {
            part.data.resize(end, 0);
        }
        part.data[index * CHUNK..end].copy_from_slice(body);
        if index + 1 == count {
            part.end = end;
        }
        part.seen |= 1u64 << index;
        if part.seen != (1u64 << count) - 1 {
            return Ok(None);
        }
        part.seen = 0;
        let sealed = &part.data[..part.end];
        if sealed.len() <= crate::keys::ENCRYPTED_FRAME_BYTES {
            return Err(Error::Malformed);
        }
        let (sender, plain) = crypto.decrypt_slot(sealed)?;
        if plain.len() <= FRAME_BYTES {
            return Err(Error::Malformed);
        }
        let sequence = u32::from_be_bytes(plain[..4].try_into().map_err(|_| Error::Malformed)?);
        let timestamp = u64::from_be_bytes(plain[4..12].try_into().map_err(|_| Error::Malformed)?);
        let len = u16::from_be_bytes([plain[12], plain[13]]) as usize;
        if len == 0
            || len > MAX_CODED
            || (HEADER + len).max(FRAME_BYTES + 1) != plain.len()
            || time != timestamp as u32
        {
            return Err(Error::Malformed);
        }
        Ok(Some(Coded {
            sender,
            timestamp,
            sequence,
            bytes: Zeroizing::new(plain[HEADER..HEADER + len].to_vec()),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn congestion_yields_to_voice_then_probes_one_step_at_a_time() {
        let mut v = Video::default();
        let now = Instant::now();
        assert_eq!(v.quality().dimensions(), (640, 360));
        for (ms, loss, rtt, want) in [
            (0, 0.03, 40, Quality::Medium),
            (1000, 0.0, 500, Quality::Low),
            (2000, 0.25, 40, Quality::Paused),
            (3000, 0.0, 40, Quality::Paused),
            (4000, 0.0, 40, Quality::Low),
            (9900, 0.0, 40, Quality::Low),
            (10000, 0.0, 40, Quality::Medium),
            (16000, 0.0, 40, Quality::High),
        ] {
            v.feedback(
                now + Duration::from_millis(ms),
                Quality::feedback(loss, Duration::from_millis(rtt)),
            );
            assert!(v.quality() == want);
        }
    }
    proptest! {
        #[test]
        fn fragments_fit_the_sealed_frame_limit(index in any::<u8>(),total in any::<u8>(),len in 0usize..2048) {
            let mut piece=vec![index,total];
            piece.resize(len+2,0);
            if valid_piece(&piece) {
                prop_assert!(index<total && total<=47 && len>0 && len<=1060);
                prop_assert!(usize::from(index)*1060+len<=49152+47);
            }
        }
    }
}
