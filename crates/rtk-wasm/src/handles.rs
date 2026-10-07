use crate::{Capability, Error, Result};
use rtk_types::{DurationMs, Generation, MeterAxis, RegistrationId, SecretHandleId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Never reused within an instance, including across rollback. The instance and
/// generation prevent cross-instance substitution and stale callback dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Handle {
    pub instance: RegistrationId,
    pub generation: Generation,
    pub serial: u64,
}

/// Resources never include credential values. Buffer contents are erased on release.
pub enum Resource {
    Buffer(Zeroizing<Vec<u8>>),
    Timer(DurationMs),
    Secret(SecretHandleId),
}
struct Entry {
    capability: Capability,
    resource: Resource,
}

/// A generation-scoped table. Dropping it aborts all resources of the invocation.
/// The host uses a shared monotonic serial allocator across invocation tables.
pub struct HandleTable {
    instance: RegistrationId,
    generation: Generation,
    limit: u32,
    next: u64,
    entries: BTreeMap<u64, Entry>,
}
impl HandleTable {
    pub fn new(instance: RegistrationId, generation: Generation, limit: u32) -> Self {
        Self {
            instance,
            generation,
            limit,
            next: 1,
            entries: BTreeMap::new(),
        }
    }
    pub fn insert(&mut self, capability: Capability, resource: Resource) -> Result<Handle> {
        let serial = self.next;
        self.next = self.next.checked_add(1).ok_or(Error::Host)?;
        self.insert_serial(serial, capability, resource)
    }
    pub(crate) fn insert_serial(
        &mut self,
        serial: u64,
        capability: Capability,
        resource: Resource,
    ) -> Result<Handle> {
        if self.entries.len() >= self.limit as usize {
            return Err(Error::budget(MeterAxis::Handles));
        }
        if serial == 0 || self.entries.contains_key(&serial) {
            return Err(Error::StaleHandle);
        }
        self.entries.insert(
            serial,
            Entry {
                capability,
                resource,
            },
        );
        Ok(Handle {
            instance: self.instance,
            generation: self.generation,
            serial,
        })
    }
    fn entry(&self, handle: Handle) -> Result<&Entry> {
        if handle.instance != self.instance || handle.generation != self.generation {
            return Err(Error::StaleHandle);
        }
        self.entries.get(&handle.serial).ok_or(Error::StaleHandle)
    }
    pub fn get(&self, handle: Handle) -> Result<&Resource> {
        Ok(&self.entry(handle)?.resource)
    }
    pub fn capability(&self, handle: Handle) -> Result<&Capability> {
        Ok(&self.entry(handle)?.capability)
    }
    pub fn remove(&mut self, handle: Handle) -> Result<Resource> {
        self.entry(handle)?;
        self.entries
            .remove(&handle.serial)
            .map(|e| e.resource)
            .ok_or(Error::StaleHandle)
    }
    pub fn revoke_capability(&mut self, capability: &Capability) {
        self.entries
            .retain(|_, entry| &entry.capability != capability);
    }
    /// Fresh generations only. Revoked resources never return on rollback.
    pub fn advance(&mut self, generation: Generation) -> Result<()> {
        if generation <= self.generation {
            return Err(Error::StaleHandle);
        }
        self.entries.clear();
        self.generation = generation;
        Ok(())
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
