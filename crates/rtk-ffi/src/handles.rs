//! Integer handles never become pointers; stale, wrong-kind and double-freed handles fail.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rtk_identity::EnrollmentToken;
use rtk_sdk::{Endpoint, EndpointConfig, WssConnector};
use rtk_store::EndpointStore;
use rtk_types::Outcome;

use crate::api::{AnswerStream, InProcess};
use crate::{Client, EventStream};

pub(crate) enum Resource {
    Configuration(Mutex<Option<Configuration>>),
    Client(Arc<Client>),
    Connector(Box<Mutex<Option<WssConnector>>>),
    Token(Arc<EnrollmentToken>),
    Stream(Arc<EventStream>),
    Answers(Arc<AnswerStream>),
    Buffer(Vec<u8>),
}

pub(crate) enum Configuration {
    New(Box<(EndpointStore, EndpointConfig)>, bool),
    Attached(Endpoint),
    /// Opened here from its state directory, on the runtime the client will use.
    Opened(Box<InProcess>, tokio::runtime::Runtime),
}

struct Table {
    next: u64,
    entries: BTreeMap<u64, Arc<Resource>>,
}

static TABLE: Mutex<Table> = Mutex::new(Table {
    next: 1,
    entries: BTreeMap::new(),
});

// Bounds all live endpoints, credentials, streams and result allocations together.
pub(crate) const MAX_HANDLES: usize = 1024;

pub(crate) fn insert(value: Resource) -> Result<u64, Outcome> {
    let mut table = TABLE.lock().map_err(|_| Outcome::Failed)?;
    if table.entries.len() >= MAX_HANDLES {
        return Err(Outcome::Overloaded);
    }
    let id = table.next;
    table.next = id.checked_add(1).ok_or(Outcome::Overloaded)?;
    table.entries.insert(id, Arc::new(value));
    Ok(id)
}

pub(crate) fn get(id: u64) -> Result<Arc<Resource>, Outcome> {
    TABLE
        .lock()
        .map_err(|_| Outcome::Failed)?
        .entries
        .get(&id)
        .cloned()
        .ok_or(Outcome::Malformed)
}

pub(crate) fn remove(id: u64) -> Result<(), Outcome> {
    // Drop outside the table lock: shutdown must never hold this global lock.
    let removed = TABLE
        .lock()
        .map_err(|_| Outcome::Failed)?
        .entries
        .remove(&id)
        .ok_or(Outcome::Malformed)?;
    drop(removed);
    Ok(())
}

/// Reserve result capacity before a mutating operation can commit. Dropping an unfinished
/// reservation releases it, including during unwinding.
pub(crate) struct Reservation(Option<u64>);

impl Reservation {
    pub(crate) fn new() -> Result<Self, Outcome> {
        Ok(Self(Some(insert(Resource::Buffer(Vec::new()))?)))
    }

    pub(crate) fn finish(mut self, value: Resource) -> Result<u64, Outcome> {
        let id = self.0.ok_or(Outcome::Failed)?;
        let mut table = TABLE.lock().map_err(|_| Outcome::Failed)?;
        let slot = table.entries.get_mut(&id).ok_or(Outcome::Failed)?;
        *slot = Arc::new(value);
        self.0 = None;
        Ok(id)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(id) = self.0 {
            let _ = remove(id);
        }
    }
}

pub(crate) fn client(id: u64) -> Result<Arc<Client>, Outcome> {
    let resource = get(id)?;
    match &*resource {
        Resource::Client(client) => Ok(client.clone()),
        _ => Err(Outcome::Malformed),
    }
}

pub(crate) fn stream(id: u64) -> Result<Arc<EventStream>, Outcome> {
    let resource = get(id)?;
    match &*resource {
        Resource::Stream(stream) => Ok(stream.clone()),
        _ => Err(Outcome::Malformed),
    }
}
