use rtk_proto::{EvidenceEvent, JournalEntry, JournalHead, Scope};
use rtk_types::{DeviceId, Generation, Outcome};

use crate::error::{DeliveryError, Result};

/// Availability of the independent journal at restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalCompleteness {
    Complete,
    Incomplete,
    Unavailable,
}

/// Append result at the serial commit point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalAppend {
    Committed(JournalHead),
    Deduplicated(JournalHead),
}

/// In-memory decision model of the independent execution-evidence journal. A real driver persists
/// the same append-CAS protocol in PostgreSQL/object storage.
#[derive(Clone, Debug)]
pub struct EvidenceJournal {
    scope: Scope,
    head: JournalHead,
    generation: Generation,
    holder: DeviceId,
    available: bool,
    witnessed: JournalHead,
    entries: Vec<JournalEntry>,
}

impl EvidenceJournal {
    /// Create an empty journal at a fenced generation.
    pub fn new(scope: Scope, generation: Generation, holder: DeviceId) -> Self {
        let mut head = JournalHead::genesis(scope);
        head.generation = generation;
        Self {
            scope,
            head,
            generation,
            holder,
            available: true,
            witnessed: head,
            entries: Vec::new(),
        }
    }
    /// Current head.
    pub const fn head(&self) -> JournalHead {
        self.head
    }
    /// Current fence.
    pub const fn generation(&self) -> Generation {
        self.generation
    }
    /// Set independent-store availability.
    pub fn set_available(&mut self, available: bool) {
        self.available = available;
    }
    /// Advance the journal fence.
    pub fn advance_generation(&mut self, generation: Generation, holder: DeviceId) -> Result<()> {
        if generation <= self.generation {
            return Err(DeliveryError::Outcome(Outcome::Fenced));
        }
        self.generation = generation;
        self.holder = holder;
        self.head.generation = generation;
        Ok(())
    }
    /// Record a witness-co-signed head supplied by the witness layer.
    pub fn set_witnessed_head(&mut self, head: JournalHead) {
        self.witnessed = head;
    }
    /// Append one evidence event after checking holder/generation and dedup key.
    pub fn append(
        &mut self,
        generation: Generation,
        holder: DeviceId,
        event: &EvidenceEvent,
    ) -> Result<JournalAppend> {
        if !self.available {
            return Err(DeliveryError::Outcome(Outcome::JournalUnavailable));
        }
        if generation != self.generation || holder != self.holder {
            return Err(DeliveryError::Outcome(Outcome::Fenced));
        }
        let dedup = event.dedup_key()?;
        if let Some(previous) = self.entries.iter().find(|entry| entry.dedup_key() == dedup) {
            return Ok(JournalAppend::Deduplicated(previous.head()));
        }
        let entry = JournalEntry::after(&self.head, generation, dedup, event.to_body()?)?;
        self.head = entry.head();
        self.entries.push(entry);
        Ok(JournalAppend::Committed(self.head))
    }
    /// Journal completeness used by restore.
    pub fn completeness(&self) -> JournalCompleteness {
        if !self.available {
            return JournalCompleteness::Unavailable;
        }
        let genesis = JournalHead::genesis(self.scope);
        if rtk_proto::verify_chain(&genesis, &self.entries).is_err()
            || self.witnessed.scope != self.scope
            || self.head.position < self.witnessed.position
        {
            JournalCompleteness::Incomplete
        } else {
            JournalCompleteness::Complete
        }
    }
    /// Restore gate. Incomplete evidence maps every external effect to evidence-gap.
    pub fn restore_effect(&self, external: bool) -> Result<()> {
        match (self.completeness(), external) {
            (JournalCompleteness::Complete, _) | (_, false) => Ok(()),
            (JournalCompleteness::Unavailable, true) => {
                Err(DeliveryError::Outcome(Outcome::JournalUnavailable))
            }
            (JournalCompleteness::Incomplete, true) => {
                Err(DeliveryError::Outcome(Outcome::OutcomeUnknown {
                    reason: Some(rtk_types::UnknownReason::EvidenceGap),
                }))
            }
        }
    }
    /// Read immutable entries for replay.
    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }
    /// Journal scope.
    pub const fn scope(&self) -> Scope {
        self.scope
    }
}
