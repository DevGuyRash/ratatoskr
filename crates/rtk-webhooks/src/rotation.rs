//! Key overlap is explicit. Old keys are retained until both the retry horizon has passed and
//! all events queued under them are final. Pinning the replacement precedes retirement.
use crate::{Error, Result, event::EventId, registration::Registration, signing::WebhookSigner};
use rtk_types::{Generation, Timestamp, defaults};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
struct Slot {
    signer: Arc<WebhookSigner>,
    queued: BTreeSet<EventId>,
    retired_at: Option<Timestamp>,
}
pub struct SigningKeys {
    active: Generation,
    pinned: Generation,
    keys: BTreeMap<Generation, Slot>,
    max_events: usize,
}
impl SigningKeys {
    pub fn new(generation: Generation, signer: WebhookSigner, max_events: usize) -> Result<Self> {
        if max_events == 0 {
            return Err(Error::malformed("key event capacity"));
        }
        Ok(Self {
            active: generation,
            pinned: generation,
            keys: [(
                generation,
                Slot {
                    signer: Arc::new(signer),
                    queued: BTreeSet::new(),
                    retired_at: None,
                },
            )]
            .into(),
            max_events,
        })
    }
    pub fn active_generation(&self) -> Generation {
        self.active
    }
    pub fn queue(&mut self, event: EventId) -> Result<Generation> {
        if self.keys.values().map(|k| k.queued.len()).sum::<usize>() >= self.max_events {
            return Err(Error::overloaded("key event capacity"));
        }
        if self.keys.values().any(|slot| slot.queued.contains(&event)) {
            return Err(Error::policy("event already queued under key"));
        }
        self.keys
            .get_mut(&self.active)
            .ok_or_else(|| Error::malformed("active signing key"))?
            .queued
            .insert(event);
        Ok(self.active)
    }
    pub fn rotate(
        &mut self,
        generation: Generation,
        signer: WebhookSigner,
        registration: &mut Registration,
        now: Timestamp,
    ) -> Result<()> {
        if generation <= self.active
            || self.keys.len() >= 16
            || signer.mode() != registration.config().signing_mode
        {
            return Err(Error::policy("signing key rotation"));
        }
        self.keys
            .get_mut(&self.active)
            .ok_or_else(|| Error::malformed("active signing key"))?
            .retired_at = Some(now);
        self.keys.insert(
            generation,
            Slot {
                signer: Arc::new(signer),
                queued: BTreeSet::new(),
                retired_at: None,
            },
        );
        self.active = generation;
        registration.signing_key_rotated();
        Ok(())
    }
    /// The assembly driver obtains this acknowledgment from the sink's authenticated pin-update
    /// exchange; a registrant assertion is not a pin acknowledgment.
    pub fn sink_pinned(&mut self, generation: Generation) -> Result<()> {
        if generation != self.active {
            return Err(Error::policy("pin generation"));
        }
        self.pinned = generation;
        Ok(())
    }
    pub fn signers(
        &self,
        event: &EventId,
        queued_generation: Generation,
    ) -> Result<Vec<Arc<WebhookSigner>>> {
        if !self
            .keys
            .get(&queued_generation)
            .is_some_and(|slot| slot.queued.contains(event))
        {
            return Err(Error::policy("event signing key missing"));
        }
        let generations: BTreeSet<_> = [queued_generation, self.active, self.pinned].into();
        generations
            .into_iter()
            .map(|generation| {
                self.keys
                    .get(&generation)
                    .map(|slot| Arc::clone(&slot.signer))
                    .ok_or_else(|| Error::malformed("retained signing key"))
            })
            .collect()
    }

    pub fn finalized(&mut self, event: &EventId) {
        for slot in self.keys.values_mut() {
            slot.queued.remove(event);
        }
    }
    pub fn retire_ready(&mut self, now: Timestamp) -> Vec<Generation> {
        let removable: Vec<_> = self
            .keys
            .iter()
            .filter_map(|(generation, slot)| {
                (*generation != self.active
                    && self.pinned == self.active
                    && slot.queued.is_empty()
                    && slot
                        .retired_at
                        .is_some_and(|at| now >= at.saturating_add(defaults::RETRY_HORIZON)))
                .then_some(*generation)
            })
            .collect();
        for generation in &removable {
            self.keys.remove(generation);
        }
        removable
    }
}
