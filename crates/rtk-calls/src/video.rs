//! Call pictures (§6.10, §6.14, B4). Each authenticated media slot carries
//! one strip beside its Opus frame. A missing strip loses only this picture.
use crate::{Error, keys::FRAME_BYTES};
use rtk_types::DeviceId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use zeroize::{Zeroize, Zeroizing};

/// RGB332, top to bottom, left to right. Six strips of nine rows at 20 ms each.
pub const PIXELS: usize = 96 * 54;
/// §25 B4 release evidence. Set to the measured reservation only after
/// hidden_picture_slots_have_identical_forwarder_traces passes on this profile.
/// No caller, SDP or operator setting can assert that the evidence exists.
pub const HIDDEN_VIDEO_STREAM_BPS: Option<u64> = None;

const STRIP: usize = 96 * 9;
const HEADER: usize = 8 + 1;
pub(crate) const COMBINED: usize = FRAME_BYTES + HEADER + STRIP;
pub(crate) const ENCRYPTED: usize = crate::keys::ENCRYPTED_FRAME_BYTES + HEADER + STRIP;

#[derive(Clone, Serialize, Deserialize)]
pub struct Picture {
    pub sender: DeviceId,
    pub timestamp: u64,
    pub pixels: Vec<u8>,
}

impl Drop for Picture {
    fn drop(&mut self) {
        self.pixels.zeroize();
    }
}

#[derive(Default)]
pub(crate) struct Video {
    outgoing: Option<(Zeroizing<Vec<u8>>, usize, u64)>,
    partial: BTreeMap<DeviceId, Picture>,
    ready: VecDeque<Picture>,
}

impl Video {
    pub fn queue(&mut self, pixels: Vec<u8>, enabled: bool, muted: bool) -> Result<(), Error> {
        let pixels = Zeroizing::new(pixels);
        if !enabled {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Media,
                "video has no hidden traffic evidence",
                hidden = true
            );
            return Err(Error::VideoUnavailable);
        }
        if pixels.len() != PIXELS {
            return Err(Error::Malformed);
        }
        if !muted {
            if self.sending() {
                return Err(Error::Full);
            }
            self.outgoing = Some((pixels, 0, 0));
        }
        Ok(())
    }

    pub fn sending(&self) -> bool {
        self.outgoing.is_some()
    }

    pub fn mute(&mut self) {
        self.outgoing = None;
    }

    pub fn append(&mut self, slot: &mut Vec<u8>, timestamp: u64) {
        let Some((pixels, offset, start)) = &mut self.outgoing else {
            return;
        };
        if *offset == 0 {
            *start = timestamp;
        }
        slot.extend_from_slice(&start.to_be_bytes());
        slot.push((*offset / STRIP) as u8);
        slot.extend_from_slice(&pixels[*offset..*offset + STRIP]);
        *offset += STRIP;
        if *offset == PIXELS {
            self.outgoing = None;
        }
    }

    pub fn receive(&mut self, sender: DeviceId, slot: &[u8], cap: usize) {
        if slot.len() != COMBINED {
            return;
        }
        let strip = &slot[FRAME_BYTES..];
        let Ok(bytes) = strip[..8].try_into() else {
            return;
        };
        let timestamp = u64::from_be_bytes(bytes);
        // 0xff marks padding when no picture is ready, including after a mute.
        if strip[8] >= (PIXELS / STRIP) as u8 {
            self.partial.remove(&sender);
            return;
        }
        let offset = usize::from(strip[8]) * STRIP;
        if offset == 0 {
            if self.partial.len() >= cap && !self.partial.contains_key(&sender) {
                self.partial.pop_first();
            }
            self.partial.insert(
                sender,
                Picture {
                    sender,
                    timestamp,
                    pixels: Vec::with_capacity(PIXELS),
                },
            );
        }
        if let Some(picture) = self.partial.get_mut(&sender)
            && picture.timestamp == timestamp
            && picture.pixels.len() == offset
        {
            picture.pixels.extend_from_slice(&strip[HEADER..]);
            if picture.pixels.len() == PIXELS
                && let Some(done) = self.partial.remove(&sender)
            {
                if self.ready.len() == cap {
                    self.ready.pop_front();
                }
                self.ready.push_back(done);
            }
        }
    }

    pub fn discard(&mut self, muted: &std::collections::BTreeSet<DeviceId>) {
        self.partial.retain(|id, _| !muted.contains(id));
        self.ready.retain(|frame| !muted.contains(&frame.sender));
    }

    pub fn read(&mut self) -> Vec<Picture> {
        self.ready.drain(..).collect()
    }
}
