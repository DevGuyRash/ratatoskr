//! The directory of deliberately listed spaces and principals (§13.1, §13.9).
//!
//! Nothing is listed by default: a space appears only while its broker-enforced policy says
//! Listed, which takes the `list` right and a sequenced policy generation that carries the
//! signed card; a principal appears only after it published its own card, which lists it by a
//! visibility change committed journal-first. Search covers card fields only, never message
//! content (T-DIR-7), and the directory answers nothing else about what exists: unlisted and
//! private spaces and principals are absent from every result. A principal's entry carries only
//! the wake tier class of its declared availability, never a live state (§13.1).

use std::collections::BTreeMap;
use std::sync::RwLock;

use rtk_proto::{Card, CardSubject, Signed};

/// The most cards one answer holds. A searcher reads on from where a full answer ends.
pub const MAX_RESULTS: usize = 50;

/// Where a card sorts: spaces, then principals, each by ID.
type Order = (u8, [u8; 16]);

/// The order cards are kept in: spaces, then principals, each by ID.
fn order(subject: CardSubject) -> Order {
    match subject {
        CardSubject::Space(space) => (0, *space.as_bytes()),
        CardSubject::Principal(principal) => (1, *principal.as_bytes()),
    }
}

/// Listed cards, by subject.
#[derive(Default)]
pub struct Directory {
    suppressed: std::collections::BTreeSet<Order>,
    cards: RwLock<BTreeMap<Order, Signed<Card>>>,
}

impl Directory {
    pub(crate) fn new(suppressed: Vec<CardSubject>) -> Self {
        Self {
            suppressed: suppressed.into_iter().map(order).collect(),
            ..Self::default()
        }
    }

    pub(crate) fn suppresses(&self, subject: CardSubject) -> bool {
        self.suppressed.contains(&order(subject))
    }

    /// §13.9. Project a persisted card into the public directory only while listed.
    pub fn project(
        &self,
        subject: CardSubject,
        visibility: rtk_types::Discoverability,
        card: Option<Signed<Card>>,
    ) {
        self.set(
            subject,
            card.filter(|item| {
                item.statement.subject == subject
                    && visibility == rtk_types::Discoverability::Listed
            }),
        );
    }

    /// Record a subject's current card: present when Listed, absent otherwise.
    pub fn set(&self, subject: CardSubject, card: Option<Signed<Card>>) {
        // Apply the same operator policy to journal replay and live publication. The
        // owner's signed state stays intact and can be projected again after reinstatement.
        if self.suppresses(subject) {
            return;
        }
        let mut cards = self.cards.write().unwrap_or_else(|e| e.into_inner());
        match card {
            Some(card) => {
                cards.insert(order(subject), card);
            }
            None => {
                cards.remove(&order(subject));
            }
        }
    }

    /// The card listed for `subject`, if any.
    pub fn get(&self, subject: CardSubject) -> Option<Signed<Card>> {
        self.cards
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&order(subject))
            .cloned()
    }

    /// Listed cards whose fields contain `query` (case-insensitive), without the first `from`.
    /// An empty query matches every listed card.
    pub fn search(&self, query: &str, from: usize) -> Vec<Signed<Card>> {
        let needle = query.to_lowercase();
        self.cards
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|card| matches(&card.statement, &needle))
            .skip(from)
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
