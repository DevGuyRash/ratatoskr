//! Conditional S3 object protocol. The assembler supplies the transport: it signs each request
//! and sends it over `rtk-net`, which pins the destination and follows no redirect. This crate
//! constructs no outbound connections and stores no credentials. C3 deployment/retention
//! facts come from the installation verifier; the qualified constructor checks C3 resource
//! separation and durability, probes CAS and verifies compliance locks on every write.
//!
//! **The store is somebody else's machine (§4.1, §19).** The journal's hash chain takes no secret,
//! so a chain that is whole does not show who wrote it. Every object therefore starts with a MAC
//! over its own key and its content, under a key the store never sees, and nothing is read
//! without it. An object's key names its scope, and an entry's also its position and hash; its
//! content names the hash before it. So an object that was changed, moved to another place or
//! taken from another journal is refused as [`StoreError::Forged`].
//!
//! An older version put back in its own place still carries its MAC. So each version of the mutable
//! objects (heads, scope registry and recovery record) is counted, and before a write is
//! acknowledged its number is left in the store as an object of its own (`mark`). The writer's
//! credential cannot take such a number away again: a locked version stays, and S3 says when it
//! is hidden behind a delete marker. A version whose successor's number is there is refused
//! (`latest`). What the store itself withholds, only the witnessed heads and the primary reveal.
use crate::{
    AppendOutcome, DedupKey, EntryHash, JournalEntry, JournalHead, JournalKind, JournalStore,
    ObjectJournalIndex, Qualification, Scope, SequencerLease, StoreError, StoreResult,
    encode_scope,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use rtk_proto::BrokerId;
use rtk_types::Generation;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};

/// The largest object the journal writes or reads; a transport may refuse anything larger.
pub const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
/// Objects that only test the store. They say nothing about the journal and carry no MAC.
const PROBE: &str = "_rtk_";
/// The list of scopes, and the numbers of its versions: it only grows, so its length counts them.
const RECOVERY: &str = "recovery/head";
const RECOVERY_SERIES: &str = "recovery/revision";
const SCOPES: &str = "scopes";
const SCOPES_SERIES: &str = "scopes-revision";
/// Holds what lies beside the entries of a scope.
const BESIDE: &str = "/beside/";
const MAC_BYTES: usize = 32;
const REQUESTED_RETENTION: &str = "x-amz-meta-rtk-retain-until";
/// The secret a journal's objects are authenticated with. The authority and the evidence journal
/// have one each; the brokers of a cluster, which share their journals, share it.
#[derive(Clone)]
pub struct ObjectKey(Arc<zeroize::Zeroizing<[u8; 32]>>);
impl ObjectKey {
    pub fn new(key: zeroize::Zeroizing<[u8; 32]>) -> Self {
        Self(Arc::new(key))
    }
    fn covered(name: &str, content: &[u8]) -> Vec<u8> {
        [
            &b"ratatoskr.object-journal/1\0"[..],
            name.as_bytes(),
            &b"\0"[..],
            content,
        ]
        .concat()
    }
    fn seal(&self, name: &str, content: &[u8]) -> Vec<u8> {
        let mac = rtk_crypto::hmac_sha256(self.0.as_slice(), &Self::covered(name, content));
        [&mac[..], content].concat()
    }
    fn open(&self, name: &str, object: &[u8]) -> StoreResult<Vec<u8>> {
        let forged = || StoreError::Forged(name.to_owned());
        let (mac, content) = object.split_at_checked(MAC_BYTES).ok_or_else(forged)?;
        rtk_crypto::verify_hmac_sha256(self.0.as_slice(), &Self::covered(name, content), mac)
            .map_err(|_| forged())?;
        Ok(content.to_vec())
    }
}

/// For independent journals, readers need conditional write access to the head object.
/// A previously unverified retention lock must be repaired and verified before returning
/// the head, including during a dedup retry that may never reach append_cas. The repair
/// preserves the holder and generation and can fence a concurrent writer once.
///
/// `T` signs one request and returns the store's response to exactly that request, or
/// [`StoreError::Unavailable`] when no byte of it was sent and [`StoreError::CommitUnknown`]
/// when the store may have received it.
#[derive(Clone)]
pub struct ObjectJournalStore<T> {
    transport: T,
    endpoint: String,
    key: ObjectKey,
    retention_days: Option<u64>,
    clock: Arc<dyn rtk_env::Clock>,
    known: Arc<Mutex<Known>>,
    registering: Arc<tokio::sync::Mutex<()>>,
    index: Option<(JournalKind, Arc<dyn ObjectJournalIndex>)>,
}

/// Committed heads remembered at every multiple of this position.
const WAYPOINT: u64 = 128;

/// What this process has read from the journal and can never change: the chain only grows.
#[derive(Default)]
struct Known {
    /// Scopes the registry lists.
    registered: BTreeSet<Scope>,
    /// An entry's key names its hash, so a page can only be reached by walking back from a
    /// later head. These heads let the pages of one inspection share a single walk instead of
    /// each starting again from the end of the journal.
    waypoints: BTreeMap<Scope, BTreeMap<u64, JournalHead>>,
    /// Scopes whose last head write may still land.
    unresolved: BTreeSet<Scope>,
    /// By series of numbers, the newest version whose number is known to be in the store.
    marked: BTreeMap<String, u64>,
}
/// A head write without a definite answer. Dropping it, with its caller or after a lost answer,
/// leaves the scope unresolved.
struct OpenWrite<'a> {
    known: &'a Mutex<Known>,
    scope: Option<Scope>,
}
impl Drop for OpenWrite<'_> {
    fn drop(&mut self) {
        if let Some(scope) = self.scope {
            self.known
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .unresolved
                .insert(scope);
        }
    }
}
#[derive(Serialize, Deserialize)]
struct HeadDocument {
    head: JournalHead,
    holder: BrokerId,
    /// Counts this object's writes. S3 derives an ETag from the content, so without it a head
    /// written back unchanged would still satisfy a condition on its earlier version.
    revision: u64,
}
struct Object {
    status: StatusCode,
    tag: Option<String>,
    version_id: Option<String>,
    body: Vec<u8>,
    headers: HeaderMap,
}

impl<T, F> ObjectJournalStore<T>
where
    T: Fn(Request<Vec<u8>>) -> F + Send + Sync,
    F: Future<Output = StoreResult<Response<Vec<u8>>>> + Send,
{
    /// Bind serving writers and recovery readers to the same primary index.
    /// Standalone journal tools without a primary fall back to the scope registry.
    pub fn with_index(mut self, kind: JournalKind, index: Arc<dyn ObjectJournalIndex>) -> Self {
        self.index = Some((kind, index));
        self
    }

    /// HTTPS and a real stale-ETag CAS probe are mandatory. Without deployment evidence
    /// this constructor remains LocalOnly; use `new_independent` for a C3 journal.
    pub async fn new(endpoint: &str, transport: T, key: ObjectKey) -> StoreResult<Self> {
        let uri: http::Uri = endpoint
            .parse()
            .map_err(|_| StoreError::Invalid("object journal endpoint".into()))?;
        if uri.scheme() != Some(&http::uri::Scheme::HTTPS)
            || uri.authority().is_none_or(|a| a.as_str().contains('@'))
            || uri.query().is_some()
            || endpoint.contains('#')
        {
            return Err(StoreError::Invalid(
                "object journal requires a credential-free HTTPS endpoint".into(),
            ));
        }
        let store = Self {
            transport,
            endpoint: endpoint.trim_end_matches('/').into(),
            key,
            retention_days: None,
            clock: Arc::new(rtk_env::SystemClock),
            known: Arc::default(),
            registering: Arc::default(),
            index: None,
        };
        // Each opener tests a fresh object. Sharing it can make another broker's
        // stale ETag current again on stores that derive the tag from the body.
        let probe = probe_name("cas")?;
        let mut old = store.request(Method::GET, &probe, None, None).await?;
        if old.status == StatusCode::NOT_FOUND {
            let created = store
                .request(
                    Method::PUT,
                    &probe,
                    Some(vec![0]),
                    Some(("if-none-match", "*".into())),
                )
                .await?;
            if !created.status.is_success() && created.status != StatusCode::PRECONDITION_FAILED {
                return Err(StoreError::Unavailable);
            }
            old = store.request(Method::GET, &probe, None, None).await?;
        }
        if matches!(old.status, StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED) {
            return Err(StoreError::Invalid(
                "the object store refused the first read: the credential is wrong or lacks a \
                 right. On AWS it needs s3:ListBucket on the bucket, without which a missing \
                 object is refused instead of reported missing"
                    .into(),
            ));
        }
        if !old.status.is_success() {
            // An outage or a missing bucket says nothing about the store's writes.
            return Err(StoreError::Unavailable);
        }
        let tag = old
            .tag
            .ok_or_else(|| StoreError::Invalid("object CAS probe missing ETag".into()))?;
        let changed = if old.body == [0] { vec![1] } else { vec![0] };
        let moved = store
            .request(
                Method::PUT,
                &probe,
                Some(changed),
                Some(("if-match", tag.clone())),
            )
            .await?;
        if !moved.status.is_success() {
            return Err(StoreError::Fenced);
        }
        let stale = store
            .request(Method::PUT, &probe, Some(vec![2]), Some(("if-match", tag)))
            .await?;
        if stale.status != StatusCode::PRECONDITION_FAILED {
            return Err(StoreError::Invalid("object journal requires linearizable conditional head writes; stale If-Match succeeded".into()));
        }
        let duplicate = store
            .request(
                Method::PUT,
                &probe,
                Some(vec![3]),
                Some(("if-none-match", "*".into())),
            )
            .await?;
        if duplicate.status != StatusCode::PRECONDITION_FAILED {
            return Err(StoreError::Invalid(
                "object journal requires atomic put-if-absent".into(),
            ));
        }
        Ok(store)
    }
    /// Installation supplies observed resource identities and the provider's synchronous
    /// acknowledgement contract. Unknown topology cannot qualify. Actual retained versions
    /// are checked here and on every write, including mutable head/registry versions.
    pub async fn new_independent(
        endpoint: &str,
        transport: T,
        key: ObjectKey,
        deployment: crate::ObjectJournalDeployment,
        clock: Arc<dyn rtk_env::Clock>,
    ) -> StoreResult<Self> {
        deployment.validate()?;
        let mut store = Self::new(endpoint, transport, key).await?;
        store.retention_days = Some(deployment.compliance_retention_days);
        store.clock = clock;
        let probe = probe_name("retention")?;
        let old = store.request(Method::GET, &probe, None, None).await?;
        let condition = if old.status == StatusCode::NOT_FOUND {
            ("if-none-match", "*".into())
        } else if old.status.is_success() {
            (
                "if-match",
                old.tag
                    .ok_or_else(|| StoreError::Invalid("retention probe missing ETag".into()))?,
            )
        } else {
            return Err(StoreError::Unavailable);
        };
        let result = store
            .request(Method::PUT, &probe, Some(vec![0]), Some(condition))
            .await?;
        if !result.status.is_success() {
            return Err(StoreError::Unavailable);
        }
        Ok(store)
    }
    fn known(&self) -> std::sync::MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn object(&self, scope: Scope, suffix: &str) -> StoreResult<String> {
        Ok(format!("{}/{}", hex(&encode_scope(scope)?), suffix))
    }
    fn beside_key(&self, scope: Scope, name: crate::Beside) -> StoreResult<String> {
        Ok(format!(
            "{}{BESIDE}{}-{}",
            hex(&encode_scope(scope)?),
            hex(&name.entry.0),
            hex(&name.digest)
        ))
    }
    async fn request(
        &self,
        method: Method,
        key: &str,
        body: Option<Vec<u8>>,
        condition: Option<(&str, String)>,
    ) -> StoreResult<Object> {
        self.request_version(method, key, None, body, condition)
            .await
    }
    async fn request_version(
        &self,
        method: Method,
        key: &str,
        version: Option<&str>,
        body: Option<Vec<u8>>,
        condition: Option<(&str, String)>,
    ) -> StoreResult<Object> {
        let authenticated = !key.starts_with(PROBE);
        let body = match body {
            Some(content) if authenticated => Some(self.key.seal(key, &content)),
            body => body,
        };
        if body.as_ref().is_some_and(|b| b.len() > MAX_OBJECT_BYTES) {
            return Err(StoreError::Invalid(
                "object body exceeds journal limit".into(),
            ));
        }
        // What lies beside an entry has to be able to go, so it takes no lock.
        let retain_until = if method == Method::PUT && !key.contains(BESIDE) {
            self.retention_days
                .map(|days| {
                    time::OffsetDateTime::from_unix_timestamp_nanos(
                        i128::from(self.clock.now().as_millis()) * 1_000_000,
                    )
                    .map_err(|e| StoreError::Invalid(e.to_string()))?
                    .replace_nanosecond(0)
                    .map_err(|e| StoreError::Invalid(e.to_string()))?
                    .checked_add(time::Duration::days(days as i64) + time::Duration::seconds(1))
                    .ok_or_else(|| StoreError::Invalid("object retention date overflow".into()))
                })
                .transpose()?
        } else {
            None
        };
        let mut builder = Request::builder()
            .method(method.clone())
            .uri(match version {
                Some(version) => format!("{}/{key}?versionId={}", self.endpoint, escaped(version)),
                None => format!("{}/{key}", self.endpoint),
            });
        let body = body.unwrap_or_default();
        if let Some(until) = retain_until {
            let until = until
                .format(&time::format_description::well_known::Rfc3339)
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            builder = builder
                .header("x-amz-object-lock-mode", "COMPLIANCE")
                .header("x-amz-object-lock-retain-until-date", &until)
                // S3 refuses a locked upload that carries no payload checksum.
                .header(
                    "x-amz-checksum-sha256",
                    data_encoding::BASE64.encode(&rtk_crypto::sha256(&body)),
                )
                // This signed metadata belongs to the same stored version as its lock.
                // Readers compare the returned retention with this original request,
                // never with the server's Last-Modified or a later client's clock.
                .header(REQUESTED_RETENTION, until);
        }
        if let Some((name, value)) = condition {
            builder = builder.header(name, value);
        }
        let request = builder
            .body(body)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let commit_write = method == Method::PUT && key.ends_with("/head");
        let read = method == Method::GET;
        let response = (self.transport)(request)
            .await
            .map_err(|error| match error {
                // Only the head commits. An entry or index that may have landed is found again by
                // the retry that writes it.
                StoreError::CommitUnknown if !commit_write => StoreError::Unavailable,
                error => error,
            })?;
        let status = response.status();
        if status.is_redirection() {
            return Err(StoreError::Invalid("object redirect refused".into()));
        }
        let response_headers = response.headers().clone();
        let tag = response_headers
            .get(header::ETAG)
            .map(|v| v.to_str().map(str::to_owned))
            .transpose()
            .map_err(|_| StoreError::Invalid("object ETag is not text".into()))?;
        let version_id = response_headers
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let mut body = response.into_body();
        if body.len() > MAX_OBJECT_BYTES {
            return Err(StoreError::Invalid(
                "object response exceeds journal limit".into(),
            ));
        }
        if read && authenticated {
            if status.is_success() {
                body = self.key.open(key, &body)?;
            } else if response_headers
                .get("x-amz-delete-marker")
                .is_some_and(|value| value.as_bytes() == b"true")
            {
                // Nothing is ever deleted this way: what lies beside an entry goes by its version.
                return Err(StoreError::Forged(key.to_owned()));
            }
        }
        if status.is_success()
            && let Some(until) = retain_until
        {
            // GET exposes the retention of the stored version (PUT need not echo it).
            let stored = Box::pin(self.request(Method::GET, key, None, None))
                .await
                .map_err(|error| {
                    if commit_write {
                        StoreError::CommitUnknown
                    } else {
                        error
                    }
                })?;
            let version = stored
                .headers
                .get("x-amz-version-id")
                .and_then(|v| v.to_str().ok());
            let put_tag = tag.as_deref();
            let stored_tag = stored.tag.as_deref();
            let stored_version = stored.version_id.as_deref();
            let mode = stored
                .headers
                .get("x-amz-object-lock-mode")
                .and_then(|v| v.to_str().ok());
            let retained = retention_date(&stored.headers, "x-amz-object-lock-retain-until-date");
            // A competing registration may already have extended our version.
            // Retry against the authenticated, locked registry and check that
            // it actually contains our scope. Never relax a head write this way.
            if key == SCOPES
                && stored.status.is_success()
                && version_id.is_some()
                && stored_version != version_id.as_deref()
                && stored_tag != put_tag
            {
                return Err(StoreError::Fenced);
            }
            if !stored.status.is_success()
                || version.is_none_or(|v| v.is_empty() || v == "null")
                || version_id.is_none()
                || stored_version != version_id.as_deref()
                || put_tag.is_none()
                || stored_tag != put_tag
                || mode != Some("COMPLIANCE")
                || retained.is_none_or(|v| v < until)
                || retention_date(&stored.headers, REQUESTED_RETENTION) != Some(until)
            {
                return Err(if commit_write {
                    StoreError::CommitUnknown
                } else {
                    StoreError::Invalid(
                        "object store did not retain a compliance-locked version".into(),
                    )
                });
            }
        }
        Ok(Object {
            status,
            tag,
            version_id,
            body,
            headers: response_headers,
        })
    }
    fn verify_retention(&self, object: &Object) -> StoreResult<()> {
        if self.retention_days.is_none() {
            return Ok(());
        }
        if !object.status.is_success() {
            return Err(StoreError::CommitUnknown);
        }
        let version = object
            .headers
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok());
        let mode = object
            .headers
            .get("x-amz-object-lock-mode")
            .and_then(|v| v.to_str().ok());
        let retained = retention_date(&object.headers, "x-amz-object-lock-retain-until-date");
        let expected = retention_date(&object.headers, REQUESTED_RETENTION);
        if version.is_none_or(|v| v.is_empty() || v == "null")
            || mode != Some("COMPLIANCE")
            || !matches!((retained, expected), (Some(retained), Some(expected)) if retained >= expected)
        {
            return Err(StoreError::CommitUnknown);
        }
        Ok(())
    }

    /// Whether version `count` of the object with this series is the newest that the store ever
    /// acknowledged. If not, either a writer was faster than this read, or somebody put an older
    /// version back: reading again tells which. The store is asked every time, because another
    /// writer may have gone on since this process last looked.
    ///
    /// The number of the version is there afterwards, before anything rests on it: the writer may
    /// have died in between, and an answer given on what it wrote is an acknowledgment too. So the
    /// numbers have no gap below the newest either.
    async fn latest(&self, series: &str, count: u64) -> StoreResult<bool> {
        let next = count.saturating_add(1);
        let successor = self
            .request(Method::GET, &format!("{series}/{next}"), None, None)
            .await?;
        if successor.status.is_success() {
            return Ok(false);
        }
        if successor.status != StatusCode::NOT_FOUND {
            return Err(StoreError::Unavailable);
        }
        self.mark(series, count).await?;
        Ok(true)
    }
    /// Leave the number of version `count` in the store, for good.
    async fn mark(&self, series: &str, count: u64) -> StoreResult<()> {
        let marked = self.known().marked.get(series).copied();
        if count == 0 || marked.is_some_and(|marked| marked >= count) {
            return Ok(());
        }
        let name = format!("{series}/{count}");
        let write = |condition| self.request(Method::PUT, &name, Some(Vec::new()), Some(condition));
        let mut there = write(("if-none-match", "*".into())).await?;
        if there.status == StatusCode::PRECONDITION_FAILED {
            there = self.request(Method::GET, &name, None, None).await?;
            if self.verify_retention(&there).is_err() {
                // A number without its lock could be deleted for good.
                let tag = there.tag.take().ok_or(StoreError::Unavailable)?;
                there = write(("if-match", tag)).await?;
            }
        }
        if !there.status.is_success() {
            return Err(StoreError::Unavailable);
        }
        self.known().marked.insert(series.to_owned(), count);
        Ok(())
    }
    async fn load_head(&self, scope: Scope) -> StoreResult<(HeadDocument, Option<String>)> {
        let mut outdated = None;
        for _ in 0..8 {
            if let Some(loaded) = self.try_load_head(scope, &mut outdated).await? {
                return Ok(loaded);
            }
        }
        Err(StoreError::Unavailable)
    }
    /// `None` when a newer version than the one read exists, whose number `outdated` keeps.
    async fn try_load_head(
        &self,
        scope: Scope,
        outdated: &mut Option<u64>,
    ) -> StoreResult<Option<(HeadDocument, Option<String>)>> {
        let name = self.object(scope, "head")?;
        let object = self.request(Method::GET, &name, None, None).await?;
        let mut sound = !self.known().unresolved.contains(&scope);
        let mut document = if object.status == StatusCode::NOT_FOUND {
            HeadDocument {
                head: JournalHead::genesis(scope),
                holder: BrokerId::from_bytes([0; 32]),
                revision: 0,
            }
        } else if object.status.is_success() {
            let document: HeadDocument = decode(&object.body)?;
            if document.head.scope != scope || object.tag.is_none() {
                return Err(StoreError::Invalid(
                    "object head scope or ETag mismatch".into(),
                ));
            }
            sound &= self.verify_retention(&object).is_ok();
            document
        } else {
            return Err(StoreError::Unavailable);
        };
        let series = self.object(scope, "revision")?;
        if !self.latest(&series, document.revision).await? {
            if outdated.replace(document.revision) == Some(document.revision) {
                return Err(StoreError::Forged(name));
            }
            return Ok(None);
        }
        if !sound {
            // An earlier write of the head may still be on its way: writing the head again
            // makes that write's condition fail for good, so what is read here stays true.
            // A legacy head or a failed lock verification must not wedge the journal.
            // Re-lock the same head under its ETag; a concurrent successor fences this
            // repair. save_head verifies the newly written version before returning it.
            let tag = self
                .save_head(&document, object.tag)
                .await?
                .ok_or(StoreError::CommitUnknown)?;
            document.revision = document.revision.saturating_add(1);
            return Ok(Some((document, Some(tag))));
        }
        Ok(Some((document, object.tag)))
    }
    async fn entry(&self, head: JournalHead) -> StoreResult<JournalEntry> {
        let key = self.object(
            head.scope,
            &format!("{}-{}", head.position, hex(&head.hash.0)),
        )?;
        let object = self.request(Method::GET, &key, None, None).await?;
        if object.status == StatusCode::NOT_FOUND {
            return Err(StoreError::Invalid("committed object entry missing".into()));
        }
        if !object.status.is_success() {
            return Err(StoreError::Unavailable);
        }
        let entry: JournalEntry = decode(&object.body)?;
        if entry.scope() != head.scope
            || entry.position() != head.position
            || entry.hash() != head.hash
            || entry.generation() > head.generation
        {
            return Err(StoreError::Invalid(
                "committed object entry mismatch".into(),
            ));
        }
        Ok(entry)
    }
    async fn dedup_index(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalHead>> {
        let index_key = self.object(scope, &format!("dedup/{}", hex(&key.0)))?;
        let index = self.request(Method::GET, &index_key, None, None).await?;
        if index.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !index.status.is_success() {
            return Err(StoreError::Unavailable);
        }
        let prior: JournalHead = decode(&index.body)?;
        if prior.scope != scope || prior.position == 0 {
            return Err(StoreError::Invalid("dedup index scope or position".into()));
        }
        Ok(Some(prior))
    }
    async fn committed_dedup(
        &self,
        mut cursor: JournalHead,
        indexed_position: u64,
        key: DedupKey,
    ) -> StoreResult<Option<JournalEntry>> {
        // An append-only index may name an orphan. Only a matching entry reachable from
        // the committed head counts, including a later retry that left the index intact.
        // The immutable index is reserved before writing the first candidate entry.
        // A later winner can only be at that position or above it.
        while cursor.position >= indexed_position {
            let entry = self.entry(cursor).await?;
            if entry.dedup_key() == key {
                return Ok(Some(entry));
            }
            cursor = JournalHead {
                scope: cursor.scope,
                position: entry.position() - 1,
                generation: entry.generation(),
                hash: entry.prev_hash(),
            };
        }
        Ok(None)
    }
    /// Resolve a commit whose answer was lost, so that the caller is not told of an outcome
    /// that a write still on its way changes later.
    async fn resolve_commit(&self, committed: JournalHead) -> StoreResult<AppendOutcome> {
        for _ in 0..4 {
            let head = match self.load_head(committed.scope).await {
                Ok((document, _)) => document.head,
                // Something wrote the head meanwhile, perhaps that very commit.
                Err(StoreError::Fenced) => continue,
                Err(_) => return Err(StoreError::CommitUnknown),
            };
            if head.position < committed.position {
                // It did not land, and no longer can.
                return Err(StoreError::Unavailable);
            }
            // Another holder may have taken over or appended since, so the head alone does not
            // tell whether this entry is in the chain.
            let there = self
                .read_from(committed.scope, committed.position, 1)
                .await
                .map_err(|_| StoreError::CommitUnknown)?;
            return if there
                .first()
                .is_some_and(|entry| entry.hash() == committed.hash)
            {
                Ok(AppendOutcome::Committed(committed))
            } else {
                Err(StoreError::Fenced)
            };
        }
        Err(StoreError::CommitUnknown)
    }
    /// Write the head under its ETag. While the outcome of a write is unknown, because its answer
    /// was lost or its caller was dropped, the next read of the head writes it again first
    /// (`load_head`).
    async fn save_head(
        &self,
        document: &HeadDocument,
        tag: Option<String>,
    ) -> StoreResult<Option<String>> {
        let scope = document.head.scope;
        let mut open = OpenWrite {
            known: &self.known,
            scope: Some(scope),
        };
        let written = self.write_head(document, tag).await;
        if !matches!(written, Err(StoreError::CommitUnknown)) {
            open.scope = None;
        }
        // Either way the head is no longer the one that an earlier write was conditional on.
        if matches!(written, Ok(_) | Err(StoreError::Fenced)) {
            self.known().unresolved.remove(&scope);
        }
        written
    }
    async fn write_head(
        &self,
        document: &HeadDocument,
        tag: Option<String>,
    ) -> StoreResult<Option<String>> {
        let document = HeadDocument {
            head: document.head,
            holder: document.holder,
            revision: document
                .revision
                .checked_add(1)
                .ok_or_else(|| StoreError::Invalid("head revision overflow".into()))?,
        };
        let series = self.object(document.head.scope, "revision")?;
        let condition = tag
            .map(|t| ("if-match", t))
            .unwrap_or(("if-none-match", "*".into()));
        let response = self
            .request(
                Method::PUT,
                &self.object(document.head.scope, "head")?,
                Some(encode(&document)?),
                Some(condition),
            )
            .await?;
        match response.status {
            StatusCode::PRECONDITION_FAILED => Err(StoreError::Fenced),
            s if s.is_success() => {
                // Committed, but not to be acknowledged while an older head could take its place.
                self.mark(&series, document.revision)
                    .await
                    .map_err(|_| StoreError::CommitUnknown)?;
                Ok(response.tag)
            }
            s if s.is_server_error() => Err(StoreError::CommitUnknown),
            _ => Err(StoreError::Unavailable),
        }
    }
    // The two authenticated states are also the only two possible revisions. As with
    // scope heads, repair a missing marker or retention lock before relying on a read.
    async fn load_recovery(&self) -> StoreResult<(Option<crate::Recovery>, Option<String>)> {
        let mut outdated = None;
        for _ in 0..8 {
            let object = self.request(Method::GET, RECOVERY, None, None).await?;
            let record: Option<crate::Recovery> = if object.status == StatusCode::NOT_FOUND {
                None
            } else if object.status.is_success() && object.tag.is_some() {
                Some(decode(&object.body)?)
            } else {
                return Err(StoreError::Unavailable);
            };
            let revision = record.as_ref().map_or(0, |r| 1 + u64::from(r.whole));
            if !self.latest(RECOVERY_SERIES, revision).await? {
                if outdated.replace(revision) == Some(revision) {
                    return Err(StoreError::Forged(RECOVERY.into()));
                }
                continue;
            }
            if record.is_some() && self.verify_retention(&object).is_err() {
                let tag = object.tag.ok_or(StoreError::Unavailable)?;
                let repaired = self
                    .request(
                        Method::PUT,
                        RECOVERY,
                        Some(object.body),
                        Some(("if-match", tag)),
                    )
                    .await?;
                if repaired.status == StatusCode::PRECONDITION_FAILED {
                    continue;
                }
                if !repaired.status.is_success() || repaired.tag.is_none() {
                    return Err(StoreError::Unavailable);
                }
                return Ok((record, repaired.tag));
            }
            return Ok((record, object.tag));
        }
        Err(StoreError::Unavailable)
    }

    async fn load_scopes(&self) -> StoreResult<(BTreeSet<Scope>, Option<String>)> {
        let mut outdated = None;
        for _ in 0..8 {
            let object = self.request(Method::GET, SCOPES, None, None).await?;
            let scopes: BTreeSet<Scope> = if object.status == StatusCode::NOT_FOUND {
                BTreeSet::new()
            } else if object.status.is_success() {
                if object.tag.is_none() {
                    return Err(StoreError::Invalid("scope registry missing ETag".into()));
                }
                self.verify_retention(&object)
                    .map_err(|_| StoreError::Unavailable)?;
                decode(&object.body)?
            } else {
                return Err(StoreError::Unavailable);
            };
            let count = scopes.len() as u64;
            if self.latest(SCOPES_SERIES, count).await? {
                return Ok((scopes, object.tag));
            }
            if outdated.replace(count) == Some(count) {
                return Err(StoreError::Forged(SCOPES.to_owned()));
            }
        }
        Err(StoreError::Unavailable)
    }
    async fn register_scope(&self, scope: Scope) -> StoreResult<()> {
        if self.known().registered.contains(&scope) {
            return Ok(());
        }
        // A burst in this process should not exhaust the CAS retries.
        let _registration = self.registering.lock().await;
        for _ in 0..16 {
            let (mut scopes, tag) = self.load_scopes().await?;
            let count = scopes.len() as u64;
            if !scopes.insert(scope) {
                self.known().registered = scopes;
                return Ok(());
            }
            let condition = tag
                .map(|tag| ("if-match", tag))
                .unwrap_or(("if-none-match", "*".into()));
            let result = match self
                .request(Method::PUT, SCOPES, Some(encode(&scopes)?), Some(condition))
                .await
            {
                Err(StoreError::Fenced) => continue,
                other => other?,
            };
            if result.status.is_success() {
                self.mark(SCOPES_SERIES, count + 1).await?;
                self.known().registered = scopes;
                return Ok(());
            }
            if !matches!(
                result.status,
                StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT
            ) {
                return Err(StoreError::Unavailable);
            }
        }
        Err(StoreError::Fenced)
    }
}
impl<T, F> JournalStore for ObjectJournalStore<T>
where
    T: Fn(Request<Vec<u8>>) -> F + Send + Sync,
    F: Future<Output = StoreResult<Response<Vec<u8>>>> + Send,
{
    async fn recovery(&self) -> StoreResult<Option<crate::Recovery>> {
        Ok(self.load_recovery().await?.0)
    }

    async fn save_recovery(&self, record: &crate::Recovery) -> StoreResult<()> {
        let (current, tag) = self.load_recovery().await?;
        let condition = match (current, tag) {
            (None, None) if !record.whole => ("if-none-match", "*".into()),
            (Some(old), Some(tag))
                if record.whole
                    && !old.whole
                    && old.id == record.id
                    && old.target == record.target =>
            {
                ("if-match", tag)
            }
            _ => return Err(StoreError::Fenced),
        };
        let response = self
            .request(
                Method::PUT,
                RECOVERY,
                Some(encode(record)?),
                Some(condition),
            )
            .await?;
        match response.status {
            StatusCode::PRECONDITION_FAILED => Err(StoreError::Fenced),
            s if s.is_success() => self
                .mark(RECOVERY_SERIES, 1 + u64::from(record.whole))
                .await
                .map_err(|_| StoreError::CommitUnknown),
            s if s.is_server_error() => Err(StoreError::CommitUnknown),
            _ => Err(StoreError::Unavailable),
        }
    }

    async fn holder(&self, scope: Scope) -> StoreResult<Option<BrokerId>> {
        let (doc, tag) = self.load_head(scope).await?;
        Ok(tag.map(|_| doc.holder))
    }

    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        let (scopes, _) = self.load_scopes().await?;
        Ok(scopes.into_iter().collect())
    }
    async fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> StoreResult<Vec<(Scope, Option<u64>)>> {
        let Some((kind, index)) = &self.index else {
            return Ok(crate::scope_page(self.scopes().await?, after, limit));
        };
        Ok(index
            .page(*kind, after, limit)
            .await?
            .into_iter()
            .map(|(scope, position)| (scope, Some(position)))
            .collect())
    }

    async fn acknowledge_applications(&self, applied: &[(Scope, u64)]) -> StoreResult<()> {
        if let Some((kind, index)) = &self.index {
            index.acknowledge(*kind, applied).await?;
        }
        Ok(())
    }

    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        Ok(self.load_head(scope).await?.0.head)
    }
    async fn find_dedup(&self, scope: Scope, key: DedupKey) -> StoreResult<Option<JournalEntry>> {
        let Some(prior) = self.dedup_index(scope, key).await? else {
            return Ok(None);
        };
        self.committed_dedup(self.head(scope).await?, prior.position, key)
            .await
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.read_page(scope, position, max, usize::MAX).await
    }
    async fn read_page(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
        bytes: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        if max == 0 {
            return Ok(Vec::new());
        }
        let mut head = self.head(scope).await?;
        let start = position.max(1);
        let end = start.saturating_add(max as u64 - 1);
        if let Some((_, waypoint)) = self
            .known()
            .waypoints
            .get(&scope)
            // The last page may end beyond the head, and a range must not run backwards.
            .filter(|_| end < head.position)
            .and_then(|heads| heads.range(end..head.position).next())
        {
            head = *waypoint;
        }
        let mut result = std::collections::VecDeque::new();
        let mut size = 0;
        while head.position >= start {
            if head.position.is_multiple_of(WAYPOINT) {
                self.known()
                    .waypoints
                    .entry(scope)
                    .or_default()
                    .insert(head.position, head);
            }
            let entry = self.entry(head).await?;
            head = JournalHead {
                scope,
                position: entry.position() - 1,
                generation: entry.generation(),
                hash: entry.prev_hash(),
            };
            if entry.position() <= end {
                // Walking backwards, evict the newest tail as soon as it cannot fit.
                size += entry.body().len();
                result.push_front(entry);
                while size > bytes && result.len() > 1 {
                    if let Some(last) = result.pop_back() {
                        size -= last.body().len();
                    }
                }
            }
        }
        Ok(result.into())
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        self.advance_with_head(scope, generation, holder)
            .await
            .map(drop)
    }
    async fn advance_with_head(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<Option<JournalHead>> {
        self.register_scope(scope).await?;
        let (mut document, tag) = self.load_head(scope).await?;
        if generation < document.head.generation
            || (generation == document.head.generation
                && tag.is_some()
                && holder != document.holder)
        {
            return Err(StoreError::Fenced);
        }
        if generation == document.head.generation && holder == document.holder && tag.is_some() {
            return Ok(Some(document.head));
        }
        document.head.generation = generation;
        document.holder = holder;
        self.save_head(&document, tag).await?;
        Ok(Some(document.head))
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev_hash: EntryHash,
        key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        self.register_scope(scope).await?;
        let (mut document, tag) = self.load_head(scope).await?;
        if document.head.generation != lease.generation || document.holder != lease.holder {
            return Err(StoreError::Fenced);
        }
        let index_key = self.object(scope, &format!("dedup/{}", hex(&key.0)))?;
        let prior = self.dedup_index(scope, key).await?;
        if let Some(index) = prior
            && let Some(entry) = self
                .committed_dedup(document.head, index.position, key)
                .await?
        {
            return Ok(AppendOutcome::Deduplicated(entry));
        }
        if Some(position) != document.head.position.checked_add(1)
            || prev_hash != document.head.hash
        {
            return Err(StoreError::Fenced);
        }
        let entry = JournalEntry::new(scope, position, lease.generation, prev_hash, key, body)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        if prior.is_none() {
            let written = self
                .request(
                    Method::PUT,
                    &index_key,
                    Some(encode(&entry.head())?),
                    Some(("if-none-match", "*".into())),
                )
                .await?;
            if written.status == StatusCode::PRECONDITION_FAILED {
                return Err(StoreError::Fenced);
            }
            if !written.status.is_success() {
                return Err(StoreError::Unavailable);
            }
        }
        let object_key = self.object(scope, &format!("{position}-{}", hex(&entry.hash().0)))?;
        let response = self
            .request(
                Method::PUT,
                &object_key,
                Some(encode(&entry)?),
                Some(("if-none-match", "*".into())),
            )
            .await?;
        if response.status == StatusCode::PRECONDITION_FAILED {
            self.entry(entry.head()).await?;
        } else if !response.status.is_success() {
            return Err(StoreError::Unavailable);
        }
        rtk_env::failpoint!("object.after_entry_put").map_err(|_| StoreError::Unavailable)?;
        // No head CAS until the primary can remember the work independently
        // of the writer. A failed CAS may leave a redundant hint, never a commit.
        if let Some((kind, index)) = &self.index {
            index
                .record(*kind, scope, position)
                .await
                .map_err(|_| StoreError::Unavailable)?;
        }
        document.head = entry.head();
        match self.save_head(&document, tag).await {
            Ok(_) => Ok(AppendOutcome::Committed(entry.head())),
            Err(StoreError::CommitUnknown) => self.resolve_commit(entry.head()).await,
            Err(error) => Err(error),
        }
    }
    async fn put_beside(
        &self,
        scope: Scope,
        name: crate::Beside,
        bytes: Vec<u8>,
    ) -> StoreResult<()> {
        let key = self.beside_key(scope, name)?;
        let written = self
            .request(
                Method::PUT,
                &key,
                Some(bytes),
                Some(("if-none-match", "*".into())),
            )
            .await?;
        // The name holds the digest, so what is there already is the same.
        if written.status.is_success() || written.status == StatusCode::PRECONDITION_FAILED {
            Ok(())
        } else {
            Err(StoreError::Unavailable)
        }
    }
    async fn beside(
        &self,
        scope: Scope,
        names: Vec<crate::Beside>,
    ) -> StoreResult<Vec<Option<Vec<u8>>>> {
        let mut found = Vec::with_capacity(names.len());
        for name in names {
            let object = self
                .request(Method::GET, &self.beside_key(scope, name)?, None, None)
                .await?;
            found.push(match object.status {
                StatusCode::NOT_FOUND => None,
                status if status.is_success() => Some(object.body),
                _ => return Err(StoreError::Unavailable),
            });
        }
        Ok(found)
    }
    /// A bucket whose default retention locks every object refuses this until the lock lapses.
    async fn forget_beside(&self, scope: Scope, names: Vec<crate::Beside>) -> StoreResult<()> {
        for name in names {
            let key = self.beside_key(scope, name)?;
            // One version is all that was ever written. A deletion without its number would only
            // hide it.
            let object = self.request(Method::GET, &key, None, None).await?;
            if object.status == StatusCode::NOT_FOUND {
                continue;
            }
            let version = object.version_id.as_deref();
            let gone = self
                .request_version(Method::DELETE, &key, version, None, None)
                .await?;
            if !object.status.is_success() || !gone.status.is_success() {
                return Err(StoreError::Unavailable);
            }
        }
        Ok(())
    }
    fn qualification(&self) -> Qualification {
        if self.retention_days.is_some() {
            Qualification::Independent {
                kind: crate::IndependentKind::ObjectStore,
            }
        } else {
            Qualification::LocalOnly
        }
    }
}
fn encode<T: Serialize>(value: &T) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(|e| StoreError::Invalid(e.to_string()))
}
fn retention_date(headers: &HeaderMap, name: &str) -> Option<time::OffsetDateTime> {
    headers.get(name)?.to_str().ok().and_then(|value| {
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
    })
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> StoreResult<T> {
    rtk_codec::from_slice(bytes).map_err(|e| StoreError::unreadable("journal object", &e))
}
fn probe_name(kind: &str) -> StoreResult<String> {
    let mut bytes = [0; 16];
    let rng: &mut dyn rtk_crypto::Rng = &mut rtk_crypto::OsRng;
    rng.try_fill_bytes(&mut bytes)
        .map_err(|_| StoreError::Unavailable)?;
    Ok(format!("{PROBE}{kind}_probe-{}", hex(&bytes)))
}

/// A version's name as a query value.
fn escaped(version: &str) -> String {
    version
        .bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) => char::from(b).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
