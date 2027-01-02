//! Private durable operational metadata, using the endpoint's real SQLite transaction API.
use crate::error::{malformed, mapped};
use crate::{Error, Platform, Result};
use rtk_crypto::ComputePool;
use rtk_store::{EndpointStore, StoreError};
use rtk_types::{MessageRef, Outcome, RegistrationId, Timestamp};
use rusqlite::OptionalExtension;
use serde::{Serialize, de::DeserializeOwned};
use std::sync::Arc;

#[derive(Clone)]
pub struct BridgeStore {
    pub(crate) trace: Option<Arc<dyn rtk_env::TraceSink>>,
    db: EndpointStore,
    pool: Arc<ComputePool>,
    gates: Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<RegistrationId, std::sync::Weak<tokio::sync::RwLock<bool>>>,
        >,
    >,
    ingests: Arc<
        std::sync::Mutex<
            std::collections::BTreeMap<RegistrationId, std::sync::Weak<tokio::sync::Mutex<()>>>,
        >,
    >,
}
impl BridgeStore {
    pub fn new(db: EndpointStore, pool: Arc<ComputePool>) -> Self {
        Self {
            trace: None,
            db,
            pool,
            gates: Arc::default(),
            ingests: Arc::default(),
        }
    }
    /// Record decisions by users of this store handle and its clones (§15.4).
    pub fn with_trace(mut self, sink: Arc<dyn rtk_env::TraceSink>) -> Self {
        self.trace = Some(sink);
        self
    }
    pub fn for_endpoint(self, endpoint: &rtk_sdk::Endpoint) -> Self {
        match endpoint.decision_trace() {
            Some(sink) => self.with_trace(sink.clone()),
            None => self,
        }
    }
    /// Attachments this bridge holds, adopted and not yet detached.
    pub async fn attachments(&self) -> Result<Vec<RegistrationId>> {
        Ok(self
            .get(key("bridge-attachments", &())?)
            .await?
            .unwrap_or_default())
    }
    pub(crate) fn gate(
        &self,
        id: RegistrationId,
        removed: bool,
    ) -> Result<Arc<tokio::sync::RwLock<bool>>> {
        let mut gates = self.gates.lock().map_err(|_| Error(Outcome::Failed))?;
        if let Some(gate) = gates.get(&id).and_then(std::sync::Weak::upgrade) {
            return Ok(gate);
        }
        gates.retain(|_, v| v.strong_count() > 0);
        let gate = Arc::new(tokio::sync::RwLock::new(removed));
        gates.insert(id, Arc::downgrade(&gate));
        Ok(gate)
    }
    pub(crate) fn ingest_gate(&self, id: RegistrationId) -> Result<Arc<tokio::sync::Mutex<()>>> {
        let mut gates = self.ingests.lock().map_err(|_| Error(Outcome::Failed))?;
        if let Some(gate) = gates.get(&id).and_then(std::sync::Weak::upgrade) {
            return Ok(gate);
        }
        gates.retain(|_, v| v.strong_count() > 0);
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        gates.insert(id, Arc::downgrade(&gate));
        Ok(gate)
    }
    pub(crate) async fn transaction<T: Send + 'static>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.db.clone();
        self.pool
            .submit(move || {
                db.with_txn(|tx| f(tx).map_err(|e| StoreError::Refused(e.0)))
                    .map_err(mapped)
            })
            .map_err(mapped)?
            .await
            .map_err(mapped)?
    }
    /// Run `work` on the pool the store uses, for a caller that has none of its own.
    #[cfg_attr(not(any(feature = "openpgp", feature = "smime")), allow(dead_code))]
    pub(crate) async fn compute<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        self.pool
            .submit(work)
            .map_err(mapped)?
            .await
            .map_err(mapped)
    }
    /// How often a delivery of `registration` may have reached its platform more than once.
    pub async fn possible_duplicates(&self, registration: RegistrationId) -> Result<u64> {
        let row = key(crate::registration::DUPLICATES, &registration)?;
        let held: Option<(u64, Vec<rtk_types::RequestId>)> = self.get(row).await?;
        Ok(held.map_or(0, |(total, _)| total))
    }
    pub(crate) async fn get<T: DeserializeOwned + Serialize + Send + 'static>(
        &self,
        key: Vec<u8>,
    ) -> Result<Option<T>> {
        self.transaction(move |tx| get(tx, &key)).await
    }
    pub(crate) async fn put<T: Serialize + Send + 'static>(
        &self,
        key: Vec<u8>,
        value: T,
    ) -> Result<()> {
        self.transaction(move |tx| put(tx, &key, &value)).await
    }
    pub(crate) async fn delete(&self, key: Vec<u8>) -> Result<()> {
        self.transaction(move |tx| delete(tx, &key))
        .await
    }
    /// All attachments sharing a platform workspace use the same origin namespace.
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one column of the one record kept"
    )]
    pub async fn remember_post(
        &self,
        platform: Platform,
        namespace: String,
        post: String,
        files: usize,
        registration: RegistrationId,
        message: MessageRef,
        at: Timestamp,
    ) -> Result<()> {
        check_id(&namespace)?;
        check_post(&post)?;
        // The platform tells of a part by its own name, such as Slack of the text alone.
        let origins = post
            .split(' ')
            .chain([post.as_str()])
            .map(|part| key("own", &(platform, &namespace, part)))
            .collect::<Result<Vec<_>>>()?;
        let source = key("post", &(registration, message))?;
        let counted = files_key(registration, message)?;
        self.transaction(move |tx| {
            for origin in &origins {
                put(tx, origin, &at)?;
            }
            // A join announcement belongs to its pair. Other statements, in
            // particular a choice prompt, must never select a conversation.
            if message.seq.0 != 0
                || message == crate::dialogue::joined_statement(message.space, registration)?
            {
                for part in post.split(' ') {
                    put(tx, &crate::routing::post_key(registration, part)?, &true)?;
                }
            }
            put(tx, &counted, &(files as u64))?;
            put(tx, &source, &(post, at))
        })
        .await
    }
    /// How many files the post of `message` was made with; `None` for one made before that was
    /// kept, whose files the bridge cannot name.
    pub(crate) async fn post_files(
        &self,
        registration: RegistrationId,
        message: MessageRef,
    ) -> Result<Option<u64>> {
        self.get(files_key(registration, message)?).await
    }
    pub async fn is_own_post(
        &self,
        platform: Platform,
        namespace: &str,
        post: &str,
    ) -> Result<bool> {
        Ok(self
            .get::<Timestamp>(key("own", &(platform, namespace, post))?)
            .await?
            .is_some())
    }
    pub async fn post_for(
        &self,
        registration: RegistrationId,
        message: MessageRef,
    ) -> Result<Option<(String, Timestamp)>> {
        self.get(key("post", &(registration, message))?).await
    }
    /// Freeze receive time before handing to SDK: retry after a crash produces identical
    /// signed IngestEvent bytes, and SDK commits its dedup record with its sealed outbox.
    pub(crate) async fn receive_time(
        &self,
        source: String,
        id: String,
        digest: [u8; 32],
        now: Timestamp,
    ) -> Result<Timestamp> {
        let key = key("received", &(source, id))?;
        self.transaction(move |tx| {
            if let Some((old, at)) = get::<([u8; 32], Timestamp)>(tx, &key)? {
                if old != digest {
                    return Err(Outcome::TargetMismatch.into());
                }
                return Ok(at);
            }
            put(tx, &key, &(digest, now))?;
            Ok(now)
        })
        .await
    }
}
pub(crate) fn check_id(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
        Err(Outcome::Malformed.into())
    } else {
        Ok(())
    }
}
/// The name of a whole post, which may be several messages of its platform.
pub(crate) fn check_post(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > 18 * 256 || s.chars().any(char::is_control) {
        Err(Outcome::Malformed.into())
    } else {
        Ok(())
    }
}
fn files_key(registration: RegistrationId, message: MessageRef) -> Result<Vec<u8>> {
    key("post-files", &(registration, message))
}
pub(crate) fn key(namespace: &str, value: &impl Serialize) -> Result<Vec<u8>> {
    rtk_codec::to_vec(&("rtk-bridges", namespace, value)).map_err(malformed)
}
pub(crate) fn get<T: DeserializeOwned + Serialize>(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
) -> Result<Option<T>> {
    let bytes: Option<Vec<u8>> = tx
        .query_row("SELECT value FROM endpoint_kv WHERE key=?1", [key], |r| {
            r.get(0)
        })
        .optional()
        .map_err(|_| Error(Outcome::Failed))?;
    bytes
        .map(|v| rtk_codec::from_slice(&v).map_err(malformed))
        .transpose()
}
pub(crate) fn delete(tx: &rusqlite::Transaction<'_>, key: &[u8]) -> Result<()> {
    tx.execute("DELETE FROM endpoint_kv WHERE key=?1", [key])
        .map_err(|_| Error(Outcome::Failed))?;
    Ok(())
}
pub(crate) fn put(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8],
    value: &impl Serialize,
) -> Result<()> {
    let bytes = rtk_codec::to_vec(value).map_err(malformed)?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(Outcome::Overloaded.into());
    }
    tx.execute("INSERT INTO endpoint_kv(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",rusqlite::params![key,bytes]).map_err(|_|Error(Outcome::Failed))?;
    Ok(())
}
/// Up to `limit` records whose keys start with `prefix` and sort after `after`, in key order. A
/// key is its prefix and a fixed-width suffix of at most 32 bytes, so every one sorts below the
/// prefix followed by 32 bytes of `0xFF`.
pub(crate) fn scan_after<T: DeserializeOwned + Serialize>(
    tx: &rusqlite::Transaction<'_>,
    prefix: &[u8],
    after: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<(Vec<u8>, T)>> {
    let upper = [prefix, &[0xFF; 32]].concat();
    let mut statement = tx
        .prepare("SELECT key, value FROM endpoint_kv WHERE key>?1 AND key<?2 ORDER BY key LIMIT ?3")
        .map_err(|_| Error(Outcome::Failed))?;
    let rows = statement
        .query_map(
            rusqlite::params![after.unwrap_or(prefix), upper, limit as i64],
            |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .map_err(|_| Error(Outcome::Failed))?;
    let mut out = Vec::new();
    for row in rows {
        let (key, bytes) = row.map_err(|_| Error(Outcome::Failed))?;
        out.push((key, rtk_codec::from_slice(&bytes).map_err(malformed)?));
    }
    Ok(out)
}
