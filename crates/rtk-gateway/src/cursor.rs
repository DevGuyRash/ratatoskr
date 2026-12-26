//! Reader-local continuation for gateway polling and SSE (§17.4).
//! Each block covers 64 neighboring sequence numbers. Store differences between
//! block numbers, with an underscore for a complete run and hex bits for a partial run.
use crate::Result;
use rtk_sdk::services::types::{Outcome, Seq};
use std::collections::BTreeMap;
use std::fmt::Write;

const MAX_CURSOR: usize = 2000;
pub(super) const PAGE_SIZE: usize = 128;

#[derive(Default)]
pub(super) struct InboxCursor {
    pub after: Seq,
    // Start the next bounded retry pass after this position.
    pub tried: Seq,
    blocks: BTreeMap<u64, u64>,
}

impl InboxCursor {
    pub fn parse(cursor: Option<&str>) -> Result<Self> {
        let cursor = cursor.unwrap_or("0");
        if cursor.len() > MAX_CURSOR {
            return Err(Outcome::Malformed.into());
        }
        let number = |s: &str| s.parse::<u64>().map_err(|_| Outcome::Malformed);
        let mut parts = cursor.split('.');
        let after = Seq(number(parts.next().unwrap_or_default())?);
        let mut result = Self {
            after,
            ..Self::default()
        };
        let Some(tried) = parts.next() else {
            return Ok(result);
        };
        result.tried = Seq(after
            .0
            .checked_sub(number(tried)?)
            .ok_or(Outcome::Malformed)?);
        let mut block = after.0 / 64;
        for part in parts {
            let (delta, bits) = part.split_once('-').ok_or(Outcome::Malformed)?;
            let delta = number(delta)?;
            block = block.checked_sub(delta).ok_or(Outcome::Malformed)?;
            let mask = if bits == "_" {
                u64::MAX
            } else {
                u64::from_str_radix(bits, 16).map_err(|_| Outcome::Malformed)?
            };
            if mask == 0
                || (delta == 0 && !result.blocks.is_empty())
                || block * 64 + u64::from(mask.ilog2()) > after.0
                || (block == 0 && mask & 1 != 0)
            {
                return Err(Outcome::Malformed.into());
            }
            result.blocks.insert(block, mask);
        }
        if result.blocks.is_empty() || !result.fits() {
            return Err(Outcome::Malformed.into());
        }
        Ok(result)
    }

    // Reserve the scan head, retry distance and first block distance at
    // maximum width: the scan can advance even if no more blocks fit.
    // A full run may split arbitrarily as individual permissions change.
    // Removing a block merges two differences whose total width cannot grow.
    fn fits(&self) -> bool {
        let mut size = 41;
        let mut previous: Option<u64> = None;
        for (&block, &mask) in self.blocks.iter().rev() {
            let digits = previous.map_or(18, |prev| (prev - block).ilog10() as usize + 1);
            size += 2 + digits + (mask.ilog2() / 4 + 1) as usize;
            previous = Some(block);
        }
        size <= MAX_CURSOR
    }

    pub fn encode(&self) -> String {
        let mut cursor = self.after.0.to_string();
        if self.blocks.is_empty() {
            return cursor;
        }
        // Starting after the scan head and starting at zero both wrap to
        // the oldest pending message.
        let distance = if self.tried.0 == 0 {
            0
        } else {
            self.after.0 - self.tried.0
        };
        let _ = write!(cursor, ".{distance}");
        let mut previous = self.after.0 / 64;
        for (&block, &mask) in self.blocks.iter().rev() {
            let _ = write!(cursor, ".{}-", previous - block);
            if mask == u64::MAX {
                cursor.push('_');
            } else {
                let _ = write!(cursor, "{mask:x}");
            }
            previous = block;
        }
        cursor
    }

    pub fn hold(&mut self, seq: Seq) -> bool {
        *self.blocks.entry(seq.0 / 64).or_default() |= 1 << (seq.0 % 64);
        if !self.fits() {
            self.remove(seq);
            return false;
        }
        self.after = seq;
        true
    }

    pub fn remove(&mut self, seq: Seq) {
        let block = seq.0 / 64;
        if let Some(bits) = self.blocks.get_mut(&block) {
            *bits &= !(1 << (seq.0 % 64));
            if *bits == 0 {
                self.blocks.remove(&block);
            }
        }
    }

    pub fn retries(&self) -> (Vec<Seq>, bool) {
        let positions = self.blocks.iter().flat_map(|(&block, &mask)| {
            (0..64).filter_map(move |bit| (mask & (1 << bit) != 0).then_some(Seq(block * 64 + bit)))
        });
        let mut batch: Vec<_> = positions
            .clone()
            .filter(|s| *s > self.tried)
            .chain(positions.take_while(|s| *s <= self.tried))
            .take(PAGE_SIZE + 1)
            .collect();
        let more = batch.len() > PAGE_SIZE;
        batch.truncate(PAGE_SIZE);
        (batch, more)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn five_complete_runs_near_the_sequence_limit_need_only_one_full_number() {
        let mut cursor = InboxCursor::default();
        for seq in u64::MAX - 319..=u64::MAX {
            assert!(cursor.hold(Seq(seq)));
        }
        let encoded = cursor.encode();
        assert_eq!(encoded, format!("{}.0.0-_.1-_.1-_.1-_.1-_", u64::MAX));
        let mut reader = InboxCursor::parse(Some(&encoded)).unwrap();
        let (batch, more) = reader.retries();
        assert!(more);
        assert_eq!(batch[0], Seq(u64::MAX - 319));
        reader.tried = *batch.last().unwrap();
        let next = InboxCursor::parse(Some(&reader.encode())).unwrap();
        assert_eq!(next.retries().0[0], Seq(u64::MAX - 191));
        assert_eq!(cursor.retries().0, batch);
    }

    #[test]
    fn rejects_duplicate_blocks_and_positions_outside_the_scan() {
        for wire in [
            "64.0.0-1.0-1",
            "64.0.0-2",
            "64.0.2-1",
            "64.65.0-1",
            "1.0.0-1",
            "1.0.0-0",
        ] {
            assert!(InboxCursor::parse(Some(wire)).is_err(), "{wire}");
        }
    }

    #[test]
    fn a_full_cursor_keeps_its_place_even_when_every_run_splits() {
        let mut cursor = InboxCursor::default();
        let mut first = 1;
        while cursor.hold(Seq(first)) {
            first += 1;
            assert!(first < 10000);
        }
        assert!(first > 300);
        assert_eq!(cursor.after, Seq(first - 1));
        let full = cursor.encode();
        assert!(full.len() <= 2000);
        let mut cursor = InboxCursor::parse(Some(&full)).unwrap();
        for seq in (1..first).step_by(2) {
            cursor.remove(Seq(seq));
        }
        let split = cursor.encode();
        assert!(split.len() <= 2000);
        let mut cursor = InboxCursor::parse(Some(&split)).unwrap();
        for seq in (2..first).step_by(2) {
            assert_eq!(cursor.retries().0.first(), Some(&Seq(seq)));
            cursor.remove(Seq(seq));
        }
        assert_eq!(cursor.encode(), (first - 1).to_string());
        assert!(cursor.hold(Seq(first)));
    }

    #[test]
    fn sparse_backlog_stops_before_overflow_and_resumes() {
        let mut cursor = InboxCursor::default();
        for block in 1..1000 {
            let seq = Seq(block * 64 + 63);
            let before = cursor.encode();
            if !cursor.hold(seq) {
                assert_eq!(cursor.encode(), before);
                assert!(before.len() <= 2000 && before.len() > 1900);
                cursor.remove(Seq(127));
                assert!(cursor.hold(seq));
                return;
            }
        }
        panic!("sparse positions must exhaust the cursor budget");
    }

    proptest! {
        #[test]
        fn pending_positions_round_trip(positions in proptest::collection::btree_set(1u64..=u64::MAX, 0..40)) {
            let mut cursor = InboxCursor::default();
            for &seq in &positions {
                prop_assert!(cursor.hold(Seq(seq)));
            }
            let encoded = cursor.encode();
            let parsed = InboxCursor::parse(Some(&encoded)).unwrap();
            prop_assert_eq!(parsed.after, cursor.after);
            prop_assert_eq!(parsed.retries().0, positions.into_iter().map(Seq).collect::<Vec<_>>());
        }

        #[test]
        fn arbitrary_cursor_text_never_panics(wire in "[0-9a-f._+-]{0,2500}") {
            if let Ok(cursor) = InboxCursor::parse(Some(&wire)) {
                prop_assert!(cursor.encode().len() <= 2000);
                for seq in cursor.retries().0 {
                    prop_assert!(seq.0 > 0 && seq <= cursor.after);
                }
            }
        }
    }
}
