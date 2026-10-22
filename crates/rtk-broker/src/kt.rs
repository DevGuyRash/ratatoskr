//! Key-transparency serving (§7.6, §13.9): the org's VRF-indexed log, answered by exact match
//! only.
//!
//! The broker hosts the log `rtk-kt` implements and serves three reads: an exact-match lookup
//! (principal ID or normalized handle), the signed checkpoint, and a consistency proof. There is
//! no list, prefix or search operation, and an identifier the log does not hold gets the same
//! uniform not-found as every other unknown identifier (DISC-13.9-NONDISCOVERABLE,
//! SEC-24-T37). Appends come from the org's identity authority through
//! [`crate::Broker::kt_append`]. VRF proofs and checkpoint signatures are CPU-bound and run on
//! the compute pool.

use std::path::Path;
use std::sync::Mutex;

use rtk_kt::{
    CheckpointNote, KtEntry, LogAppend, LogHead, LookupIdentifier, LookupResult, SqliteStore,
    TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_types::{PrincipalId, Timestamp};

use crate::error::{BrokerError, BrokerResult};

/// The hosted log.
pub struct KtLog {
    log: Mutex<TransparencyLog<SqliteStore>>,
    cosigned: Mutex<Option<CheckpointNote>>,
}

impl KtLog {
    /// Open (or create) the log `origin` stored at `path`.
    pub fn open(path: &Path, origin: &str, vrf: VrfKey) -> BrokerResult<Self> {
        let storage = SqliteStore::open(path)?;
        Ok(Self {
            log: Mutex::new(TransparencyLog::open(origin, vrf, storage)?),
            cosigned: Mutex::new(None),
        })
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut TransparencyLog<SqliteStore>) -> BrokerResult<T>,
    ) -> BrokerResult<T> {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut log)
    }

    /// Append a principal's current state (identity authority only).
    pub fn append(
        &self,
        identifier: LookupIdentifier,
        entry: KtEntry,
        at: Timestamp,
    ) -> BrokerResult<LogAppend> {
        self.with(|log| Ok(log.append(identifier, entry, at)?))
    }

    /// Publish `entry` as its principal's new state if the current entry's digest is
    /// `previous` (`None`: no entry yet) and the current entry, if any, belongs to `org`. The
    /// check and the append happen under the log's lock, so concurrent publications serialize
    /// and an older publication cannot replace a newer state (§7.6). VRF work is CPU-bound:
    /// callers run this on the compute pool.
    pub fn publish(
        &self,
        org: rtk_types::OrgId,
        previous: Option<[u8; 32]>,
        entry: KtEntry,
        at: Timestamp,
    ) -> BrokerResult<(LogHead, [u8; 32])> {
        self.with(|log| {
            let current = match log.lookup(LookupIdentifier::Principal(entry.principal))? {
                LookupResult::Found(found) => Some(found.entry),
                LookupResult::NotFound => None,
            };
            let current_digest = current
                .as_ref()
                .map(crate::wire::kt_entry_digest)
                .transpose()?;
            if current_digest != previous {
                return Err(BrokerError::refused(rtk_types::Outcome::CasConflict));
            }
            if current.is_some_and(|current| {
                current
                    .credentials
                    .iter()
                    .any(|credential| credential.org != org)
            }) {
                return Err(BrokerError::refused(rtk_types::Outcome::PolicyDenied));
            }
            let digest = crate::wire::kt_entry_digest(&entry)?;
            log.append(LookupIdentifier::Principal(entry.principal), entry, at)?;
            Ok((log.head(), digest))
        })
    }

    /// An exact-match lookup.
    pub fn lookup(&self, identifier: LookupIdentifier) -> BrokerResult<LookupResult> {
        self.with(|log| Ok(log.lookup(identifier)?))
    }

    /// The principal's current entry, if the log holds one.
    pub fn entry(&self, principal: PrincipalId) -> Option<KtEntry> {
        match self.lookup(LookupIdentifier::Principal(principal)) {
            Ok(LookupResult::Found(found)) => Some(found.entry),
            _ => None,
        }
    }

    /// The current head.
    pub fn head(&self) -> LogHead {
        self.with(|log| Ok(log.head())).unwrap_or_else(|_| LogHead {
            origin: String::new(),
            size: 0,
            root: [0; 32],
        })
    }

    /// The current head as a checkpoint signed by `signer`.
    pub fn checkpoint(&self, signer: &TransparencySigningKey) -> BrokerResult<CheckpointNote> {
        let head = self.with(|log| Ok(log.head()))?;
        if let Some(cosigned) = self
            .cosigned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|note| note.head() == &head)
        {
            return Ok(cosigned.clone());
        }
        Ok(CheckpointNote::sign(head, signer)?)
    }
    pub(crate) fn set_cosigned(&self, note: CheckpointNote) {
        *self.cosigned.lock().unwrap_or_else(|e| e.into_inner()) = Some(note);
    }

    /// A consistency proof from the head of size `size` (with `root`) to the current head.
    pub fn consistency(&self, old: &LogHead) -> BrokerResult<Vec<u8>> {
        self.with(|log| {
            log.consistency_proof(old)
                .map_err(|_| BrokerError::not_found())
        })
    }
}
