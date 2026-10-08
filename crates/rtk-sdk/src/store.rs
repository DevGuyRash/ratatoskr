//! Endpoint-local state over `rtk-store`'s [`EndpointStore`] (§5.1).
//!
//! Every read/decide/write sequence runs in one `BEGIN IMMEDIATE` transaction, and OpenMLS
//! state lives in the same database through [`MlsKv`] over that transaction, so MLS state
//! commits atomically with the outbox and history writes it belongs to and rolls back with them.
//! After a rollback nothing in memory survives: `rtk-mls` reloads its group from storage on
//! every call (docs/notes/openmls.md, reload rule).
//!
//! Records are RCE-encoded under a `kind` and an ordered binary key; payloads that carry key
//! material or plaintext (bodies, seeds) sit in a separate column read into zeroizing buffers.
//! The database is private (`0600`), deletes are secure (`secure_delete=ON`) and the WAL is
//! truncated after every commit, so burned plaintext does not linger.

use rtk_codec::Limits;
use rtk_mls::{KvError, MlsKv};
use rtk_store::{EndpointStore, StoreError};
use rtk_types::{Seq, SpaceId};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::{Result, SdkError};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS mls_kv(k BLOB PRIMARY KEY NOT NULL, v BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS sdk_records(
    kind TEXT NOT NULL,
    key BLOB NOT NULL,
    value BLOB NOT NULL,
    secret BLOB,
    PRIMARY KEY(kind, key)
) WITHOUT ROWID;
";

/// Decoding limits for the endpoint's own records: large, but bounded.
const STORED: Limits = Limits {
    max_size: 256 * 1024 * 1024,
    max_depth: 64,
    max_seq_len: 1 << 20,
};

/// Record kinds. Each names one collection in `sdk_records`.
pub(crate) mod kind {
    pub const SINGLETON: &str = "singleton";
    pub const PEER: &str = "peer";
    pub const ADMISSION: &str = "admission";
    pub const ADMISSION_DATA: &str = "admission-data";
    pub const SPACE: &str = "space";
    pub const THREAD: &str = "thread";
    pub const JOIN: &str = "join";
    pub const AIRLOCK: &str = "airlock";
    pub const WELCOME: &str = "welcome";
    pub const MESSAGE: &str = "message";
    pub const AHEAD: &str = "ahead";
    pub const OUTBOX: &str = "outbox";
    pub const OUTBOX_ID: &str = "outbox-id";
    pub const INBOX: &str = "inbox";
    pub const COPY: &str = "copy";
    pub const CLAIM: &str = "claim";
    pub const RECEIPT_OUT: &str = "receipt-out";
    pub const DENIAL: &str = "denial";
    pub const BURN: &str = "burn";
    pub const BURN_FEED: &str = "burn-feed";
    pub const MANAGED_QUOTES: &str = "managed-quotes";
    pub const REQUEST: &str = "request";
    pub const EFFECT_KEY: &str = "effect-key";
    pub const ATTEMPT: &str = "attempt";
    pub const ATTEMPT_COPY: &str = "attempt-copy";
    pub const OUTCOME_DETAILS: &str = "outcome-details";
    pub const REGISTER: &str = "register";
    pub const APPROVAL: &str = "approval";
    pub const REACTION: &str = "reaction";
    pub const PROGRESS: &str = "progress";
    pub const LOCATOR_KEY: &str = "locator-key";
    pub const LOCATOR_CURRENT: &str = "locator-current";
    pub const AUTO_REPLY: &str = "auto-reply";
    pub const IMPORT_PROGRESS: &str = "import-progress";
    pub const DENIAL_OUT: &str = "denial-out";
    pub const NOTICE: &str = "notice";
    pub const REMINDER: &str = "reminder";
    pub const EQUIVOCATION: &str = "equivocation";
    pub const PROPOSAL: &str = "proposal";
    pub const CEREMONY_EVIDENCE: &str = "ceremony-evidence";
    pub const APPROVAL_CONSUMED: &str = "approval-consumed";
    pub const RECONCILIATION: &str = "reconciliation";
    pub const CONTRADICTION: &str = "contradiction";
    pub const REGISTER_INDEX: &str = "register-index";
    pub const SEQ_GENERATION: &str = "seq-generation";
    pub const SENDER_CHAIN: &str = "sender-chain";
    pub const CHAIN_EVIDENCE: &str = "chain-evidence";
    pub const DENIAL_SENT: &str = "denial-sent";
    pub const THREAD_SUBSCRIPTION: &str = "thread-subscription";
    pub const REPLIED_TO: &str = "replied-to";
    pub const CO_DEVICES: &str = "co-devices";
    pub const MENTION_RESULT: &str = "mention-result";
    pub const SUBSCRIPTION_OFFER: &str = "subscription-offer";
}

/// `space ‖ seq` as an order-preserving key.
pub(crate) fn seq_key(space: SpaceId, seq: Seq) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(&seq.0.to_be_bytes());
    key
}

pub(crate) fn encode<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(value)?)
}

pub(crate) fn decode<T: Serialize + DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    Ok(rtk_codec::from_slice_with_limits(bytes, STORED)?)
}

/// The endpoint database.
#[derive(Clone)]
pub(crate) struct Db {
    store: EndpointStore,
}

impl Db {
    pub(crate) fn new(store: EndpointStore) -> Result<Self> {
        let db = Db { store };
        db.txn(|tx| {
            tx.raw().execute_batch(SCHEMA)?;
            Ok(())
        })?;
        Ok(db)
    }

    /// Run `apply` in one immediate transaction. Any error rolls everything back, MLS state
    /// included, and is returned unchanged.
    pub(crate) fn txn<T>(&self, apply: impl FnOnce(&Tx<'_>) -> Result<T>) -> Result<T> {
        let mut failure = None;
        let result = self.store.with_txn(|tx| match apply(&Tx { tx }) {
            Ok(value) => Ok(value),
            Err(error) => {
                failure = Some(error);
                Err(StoreError::Invalid("transaction rolled back".into()))
            }
        });
        match (result, failure) {
            (Ok(value), _) => Ok(value),
            (Err(_), Some(error)) => Err(error),
            (Err(error), None) => Err(error.into()),
        }
    }
}

/// One live endpoint transaction.
pub(crate) struct Tx<'a> {
    tx: &'a Transaction<'a>,
}

impl Tx<'_> {
    pub(crate) fn raw(&self) -> &Transaction<'_> {
        self.tx
    }

    /// The record of `kind` under `key`.
    pub(crate) fn get<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        key: &[u8],
    ) -> Result<Option<T>> {
        let value: Option<Vec<u8>> = self
            .tx
            .query_row(
                "SELECT value FROM sdk_records WHERE kind=?1 AND key=?2",
                params![kind, key],
                |row| row.get(0),
            )
            .optional()?;
        value.map(|bytes| decode(&bytes)).transpose()
    }

    /// The secret column of the record of `kind` under `key`.
    pub(crate) fn get_secret(&self, kind: &str, key: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let value: Option<Option<Vec<u8>>> = self
            .tx
            .query_row(
                "SELECT secret FROM sdk_records WHERE kind=?1 AND key=?2",
                params![kind, key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(value.flatten().map(Zeroizing::new))
    }

    /// Store `value` under `key`, keeping any secret column already there.
    pub(crate) fn put<T: Serialize + ?Sized>(
        &self,
        kind: &str,
        key: &[u8],
        value: &T,
    ) -> Result<()> {
        self.tx.execute(
            "INSERT INTO sdk_records(kind,key,value,secret) VALUES (?1,?2,?3,NULL)
             ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value",
            params![kind, key, encode(value)?],
        )?;
        Ok(())
    }

    /// Store `value` and its secret column together.
    pub(crate) fn put_with_secret<T: Serialize + ?Sized>(
        &self,
        kind: &str,
        key: &[u8],
        value: &T,
        secret: Option<&[u8]>,
    ) -> Result<()> {
        self.tx.execute(
            "INSERT INTO sdk_records(kind,key,value,secret) VALUES (?1,?2,?3,?4)
             ON CONFLICT(kind,key) DO UPDATE SET value=excluded.value, secret=excluded.secret",
            params![kind, key, encode(value)?, secret],
        )?;
        Ok(())
    }

    /// Delete the secret column only (a burn keeps the metadata row).
    pub(crate) fn clear_secret(&self, kind: &str, key: &[u8]) -> Result<()> {
        self.tx.execute(
            "UPDATE sdk_records SET secret=NULL WHERE kind=?1 AND key=?2",
            params![kind, key],
        )?;
        Ok(())
    }

    /// Whether a record exists.
    pub(crate) fn exists(&self, kind: &str, key: &[u8]) -> Result<bool> {
        Ok(self
            .tx
            .query_row(
                "SELECT 1 FROM sdk_records WHERE kind=?1 AND key=?2",
                params![kind, key],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub(crate) fn delete(&self, kind: &str, key: &[u8]) -> Result<()> {
        self.tx.execute(
            "DELETE FROM sdk_records WHERE kind=?1 AND key=?2",
            params![kind, key],
        )?;
        Ok(())
    }

    /// Delete every record of `kind` whose key starts with `prefix`.
    pub(crate) fn delete_prefix(&self, kind: &str, prefix: &[u8]) -> Result<()> {
        let len = i64::try_from(prefix.len()).map_err(|_| SdkError::Invalid("prefix"))?;
        self.tx.execute(
            "DELETE FROM sdk_records WHERE kind=?1 AND substr(key,1,?2)=?3",
            params![kind, len, prefix],
        )?;
        Ok(())
    }

    /// Every record of `kind` whose key starts with `prefix`, in key order.
    pub(crate) fn scan<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
    ) -> Result<Vec<(Vec<u8>, T)>> {
        let mut statement = self.tx.prepare(
            "SELECT key, value FROM sdk_records WHERE kind=?1 AND substr(key,1,?2)=?3 ORDER BY key",
        )?;
        let len = i64::try_from(prefix.len()).map_err(|_| SdkError::Invalid("prefix"))?;
        let rows = statement.query_map(params![kind, len, prefix], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (key, value) = row?;
            out.push((key, decode(&value)?));
        }
        Ok(out)
    }

    /// The last record of `kind` whose key starts with `prefix`.
    pub(crate) fn last<T: Serialize + DeserializeOwned>(
        &self,
        kind: &str,
        prefix: &[u8],
    ) -> Result<Option<(Vec<u8>, T)>> {
        let len = i64::try_from(prefix.len()).map_err(|_| SdkError::Invalid("prefix"))?;
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .tx
            .query_row(
                "SELECT key, value FROM sdk_records WHERE kind=?1 AND substr(key,1,?2)=?3
                 ORDER BY key DESC LIMIT 1",
                params![kind, len, prefix],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(key, value)| Ok((key, decode(&value)?)))
            .transpose()
    }

    /// Delete every MLS record: a restored endpoint discards its MLS state (§4.6).
    pub(crate) fn discard_mls_state(&self) -> Result<()> {
        self.tx.execute("DELETE FROM mls_kv", [])?;
        Ok(())
    }
}

impl MlsKv for Tx<'_> {
    fn get(&self, key: &[u8]) -> std::result::Result<Option<Vec<u8>>, KvError> {
        self.tx
            .query_row("SELECT v FROM mls_kv WHERE k=?1", [key], |row| row.get(0))
            .optional()
            .map_err(|_| KvError::Unavailable)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> std::result::Result<(), KvError> {
        self.tx
            .execute(
                "INSERT INTO mls_kv(k,v) VALUES (?1,?2) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                params![key, value],
            )
            .map(|_| ())
            .map_err(|_| KvError::Unavailable)
    }

    fn delete(&self, key: &[u8]) -> std::result::Result<(), KvError> {
        self.tx
            .execute("DELETE FROM mls_kv WHERE k=?1", [key])
            .map(|_| ())
            .map_err(|_| KvError::Unavailable)
    }
}
