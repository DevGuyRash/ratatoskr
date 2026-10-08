//! The directory of deliberately listed spaces (§13.1, §13.9).
//!
//! Nothing is listed by default: a space appears only while its broker-enforced policy says
//! Listed, which takes the `list` right and a sequenced policy generation that carries the
//! signed card. Search covers card fields only, never message content (T-DIR-7), and the
//! directory answers nothing else about what exists: unlisted and private spaces are absent
//! from every result.

use std::collections::BTreeMap;
use std::sync::RwLock;

use rtk_proto::{Card, Signed};
use rtk_types::SpaceId;

/// The most cards one search returns.
pub const MAX_RESULTS: usize = 50;

/// Listed cards, by space.
#[derive(Default)]
pub struct Directory {
    cards: RwLock<BTreeMap<SpaceId, Signed<Card>>>,
}

impl Directory {
    /// Record a space's current card: present when Listed, absent otherwise.
    pub fn set(&self, space: SpaceId, card: Option<Signed<Card>>) {
        let mut cards = self.cards.write().unwrap_or_else(|e| e.into_inner());
        match card {
            Some(card) => {
                cards.insert(space, card);
            }
            None => {
                cards.remove(&space);
            }
        }
    }

    /// Listed cards whose fields contain `query` (case-insensitive). An empty query matches
    /// every listed card.
    pub fn search(&self, query: &str) -> Vec<Signed<Card>> {
        let needle = query.to_lowercase();
        self.cards
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|card| matches(&card.statement, &needle))
            .take(MAX_RESULTS)
            .cloned()
            .collect()
    }
}

fn matches(card: &Card, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let mut fields = vec![card.name.as_str(), card.description.as_str()];
    fields.extend(card.accepted_operations.iter().map(String::as_str));
    fields.extend(card.capabilities.iter().map(|c| c.as_str()));
    fields.extend(card.handle.as_deref());
    fields.extend(card.gateway.as_deref());
    fields
        .iter()
        .any(|field| field.to_lowercase().contains(needle))
}
