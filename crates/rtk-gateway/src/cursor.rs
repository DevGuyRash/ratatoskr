//! Reader-local continuation for gateway polling and SSE (§17.4).
//! Only the gateway sees the pending positions. One bitmap covers 64 neighbors.
use rtk_sdk::services::types::{Outcome, PrincipalId, RequestId, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(super) const PAGE_SIZE: usize = 128;

pub(super) enum Continuation {
    After(u64),
    Waiting(RequestId),
}

impl Continuation {
    const PREFIX: &str = "withheld.";

    pub fn parse(cursor: Option<&str>) -> crate::Result<Self> {
        let wire = cursor.unwrap_or("0");
        if wire.len() > 128 {
            return Err(Outcome::Malformed.into());
        }
        if let Some(id) = wire.strip_prefix(Self::PREFIX) {
            Ok(Self::Waiting(id.parse().map_err(|_| Outcome::Malformed)?))
        } else {
            Ok(Self::After(wire.parse().map_err(|_| Outcome::Malformed)?))
        }
    }

    pub fn encode(&self) -> String {
        match self {
            Self::Waiting(id) => format!("{}{id}", Self::PREFIX),
            Self::After(seq) => seq.to_string(),
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct InboxCursor {
    pub after: Seq,
    pub tried: Seq,
    skipped: BTreeMap<PrincipalId, u64>,
    blocks: BTreeMap<u64, u64>,
}

impl InboxCursor {
    pub fn start(after: u64) -> Self {
        Self {
            after: Seq(after),
            ..Self::default()
        }
    }

    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    pub fn pending(&self) -> bool {
        !self.blocks.is_empty()
    }

    pub fn hold(&mut self, seq: Seq) {
        *self.blocks.entry(seq.0 / 64).or_default() |= 1 << (seq.0 % 64);
        self.after = seq;
    }

    pub fn skip(&mut self, (author, generation): (PrincipalId, u64)) {
        self.skipped.entry(author).or_insert(generation);
    }

    pub async fn changed(
        &self,
        endpoint: &rtk_sdk::Endpoint,
        space: SpaceId,
    ) -> crate::Result<bool> {
        if self.skipped.is_empty() {
            return Ok(false);
        }
        let projections = endpoint
            .consent_projections(space, self.skipped.keys().copied().collect())
            .await?;
        Ok(self.skipped.iter().any(|(&author, &generation)| {
            projections.highest_cg(author, space) != Some(generation)
        }))
    }

    pub fn restart(&mut self) {
        self.tried = Seq(0);
        self.skipped.clear();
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
        let positions = |(&block, &mask): (&u64, &u64)| {
            (0..64).filter_map(move |bit| (mask & (1 << bit) != 0).then_some(Seq(block * 64 + bit)))
        };
        let mut batch: Vec<_> = self
            .blocks
            .range(self.tried.0 / 64..)
            .flat_map(positions)
            .filter(|s| *s > self.tried)
            .chain(
                self.blocks
                    .iter()
                    .flat_map(positions)
                    .take_while(|s| *s <= self.tried),
            )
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
    fn renewal_restarts_at_the_first_unacknowledged_position() {
        let mut cursor = InboxCursor::default();
        for i in 1..=320 {
            cursor.hold(Seq(i * 10000));
        }
        cursor.tried = Seq(1_280_000);

        assert_eq!(cursor.retries().0[0], Seq(1_290_000));
        cursor.remove(Seq(10000));
        cursor.restart();
        assert_eq!(cursor.retries().0[0], Seq(20000));
    }

    proptest! {
        #[test]
        fn cursor_text_is_bounded(wire in "(withheld[.]request:)?[a-z0-9+.]{0,256}") {
            if let Ok(cursor) = Continuation::parse(Some(&wire)) {
                prop_assert!(cursor.encode().len() <= 128);
            }
        }

        #[test]
        fn positions_survive_page_boundaries(positions in proptest::collection::btree_set(1u64..=u64::MAX, 0..400)) {
            let mut cursor = InboxCursor::default();
            for &seq in &positions {
                cursor.hold(Seq(seq));
            }
            let mut recovered = Vec::new();
            while cursor.pending() {
                let (batch, _) = cursor.retries();
                prop_assert!(!batch.is_empty());
                for seq in batch {
                    cursor.remove(seq);
                    recovered.push(seq.0);
                }
            }
            prop_assert_eq!(recovered, positions.into_iter().collect::<Vec<_>>());
        }
    }
}
