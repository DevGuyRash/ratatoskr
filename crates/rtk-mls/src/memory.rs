use super::{KvError, MlsKv};
use std::{cell::RefCell, collections::BTreeMap};
use zeroize::Zeroizing;

/// In-memory backend for integration tests. Values are zeroized on overwrite and drop.
#[derive(Default)]
pub struct MemoryKv {
    values: RefCell<BTreeMap<Vec<u8>, Zeroizing<Vec<u8>>>>,
}
impl MemoryKv {
    /// One exclusive transaction. Dropping it rolls back, including KeyPackage consumption.
    pub fn transaction(&mut self) -> MemoryTransaction<'_> {
        let values = self.values.get_mut().clone();
        MemoryTransaction {
            working: MemoryKv {
                values: RefCell::new(values),
            },
            parent: self,
        }
    }

    /// Raw storage keys for integration tests that verify secret deletion.
    pub fn keys(&self) -> Vec<Vec<u8>> {
        self.values.borrow().keys().cloned().collect()
    }
}
impl MlsKv for MemoryKv {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        Ok(self
            .values
            .try_borrow()
            .map_err(|_| KvError::Unavailable)?
            .get(key)
            .map(|v| v.to_vec()))
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.values
            .try_borrow_mut()
            .map_err(|_| KvError::Unavailable)?
            .insert(key.to_vec(), Zeroizing::new(value.to_vec()));
        Ok(())
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.values
            .try_borrow_mut()
            .map_err(|_| KvError::Unavailable)?
            .remove(key);
        Ok(())
    }
}
/// Exclusive memory transaction; commit consumes it, drop rolls it back.
pub struct MemoryTransaction<'a> {
    working: MemoryKv,
    parent: &'a mut MemoryKv,
}
impl MemoryTransaction<'_> {
    pub fn commit(self) {
        *self.parent.values.get_mut() = self.working.values.into_inner();
    }
}
impl MlsKv for MemoryTransaction<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.working.get(key)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.working.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.working.delete(key)
    }
}
