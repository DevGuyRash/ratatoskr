//! S3-compatible object journal using a conditional per-scope head CAS.
//!
//! Entries are uploaded with `If-None-Match: *`, but they become committed only after the head
//! object moves from `{position-1,generation}` to `{position,generation}` under `If-Match`.
//! This is the C3 construction; a put-if-absent object alone never counts as a journal commit.

use std::time::Duration;

use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};
use serde::{Deserialize, Serialize};

use rtk_proto::{BrokerId, DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_types::Generation;

use crate::{
    AppendOutcome, IndependentKind, JournalStore, Qualification, StoreError, StoreResult,
    encode_scope,
};

/// Configuration for an S3-compatible object journal.
#[derive(Clone, Debug)]
pub struct ObjectJournalConfig {
    /// Base endpoint, for example `http://127.0.0.1:9000/bucket`.
    pub endpoint: String,
    /// Request timeout.
    pub timeout: Duration,
    /// The operator-declared retention lock has at least B+7 days.
    pub retention_locked: bool,
    /// The endpoint guarantees linearizable conditional head writes.
    pub linearizable_cas: bool,
    /// Whether the endpoint is durable in a second failure domain before acknowledgment.
    pub second_failure_domain: bool,
}

impl ObjectJournalConfig {
    /// Creates a config for a conforming object store. The booleans are explicit operator
    /// declarations because an S3 protocol alone cannot prove these deployment properties.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_owned(),
            timeout: Duration::from_secs(10),
            retention_locked: false,
            linearizable_cas: false,
            second_failure_domain: false,
        }
    }

    /// Marks the endpoint as satisfying the C3 retention and durability declarations.
    pub fn conforming(mut self) -> Self {
        self.retention_locked = true;
        self.linearizable_cas = true;
        self.second_failure_domain = true;
        self
    }

    fn validate(&self) -> StoreResult<()> {
        if self.endpoint.is_empty()
            || !self.retention_locked
            || !self.linearizable_cas
            || !self.second_failure_domain
        {
            return Err(StoreError::BoundViolated {
                parameter: rtk_types::Param::BackupRetention,
            });
        }
        Ok(())
    }
}

/// A journal backed by an S3-compatible fake or service.
#[derive(Clone, Debug)]
pub struct ObjectJournalStore {
    client: reqwest::Client,
    config: ObjectJournalConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HeadDocument {
    position: u64,
    generation: Generation,
    hash: EntryHash,
    holder: Option<BrokerId>,
}

impl ObjectJournalStore {
    /// Constructs a store after checking the C3 declarations.
    pub fn new(config: ObjectJournalConfig) -> StoreResult<Self> {
        config.validate()?;
        let client = reqwest::Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Self { client, config })
    }

    fn key(&self, suffix: &str, scope: Scope) -> StoreResult<String> {
        let encoded = encode_scope(scope)?;
        Ok(format!(
            "{}/{}/{}",
            self.config.endpoint,
            hex(&encoded),
            suffix
        ))
    }

    async fn get_head_with_tag(&self, scope: Scope) -> StoreResult<(JournalHead, Option<String>)> {
        let response = self
            .client
            .get(self.key("head", scope)?)
            .send()
            .await
            .map_err(|_| StoreError::Unavailable)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok((JournalHead::genesis(scope), None));
        }
        if !response.status().is_success() {
            return Err(StoreError::Unavailable);
        }
        let tag = response
            .headers()
            .get(ETAG)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let document: HeadDocument = response
            .json()
            .await
            .map_err(|e| StoreError::Invalid(format!("head document: {e}")))?;
        Ok((
            JournalHead {
                scope,
                position: document.position,
                generation: document.generation,
                hash: document.hash,
            },
            tag,
        ))
    }

    async fn get_entry(&self, scope: Scope, position: u64) -> StoreResult<Option<JournalEntry>> {
        let response = self
            .client
            .get(self.key(&position.to_string(), scope)?)
            .send()
            .await
            .map_err(|_| StoreError::Unavailable)?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(StoreError::Unavailable);
        }
        let body = response
            .bytes()
            .await
            .map_err(|e| StoreError::Invalid(format!("journal entry body: {e}")))?;
        rtk_codec::from_slice(&body)
            .map(Some)
            .map_err(|e| StoreError::Invalid(format!("journal entry decode: {e}")))
    }
}

#[allow(async_fn_in_trait)]
impl JournalStore for ObjectJournalStore {
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.get_head_with_tag(scope).await.map(|(head, _)| head)
    }

    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        let (head, _) = self.get_head_with_tag(scope).await?;
        let end = head
            .position
            .min(position.saturating_add(max.saturating_sub(1) as u64));
        let mut entries = Vec::new();
        for current in position..=end {
            let Some(entry) = self.get_entry(scope, current).await? else {
                break;
            };
            entries.push(entry);
        }
        Ok(entries)
    }

    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> StoreResult<()> {
        let (head, tag) = self.get_head_with_tag(scope).await?;
        if generation.0 < head.generation.0 || (generation == head.generation && tag.is_some()) {
            return Err(StoreError::Fenced);
        }
        let document = HeadDocument {
            position: head.position,
            generation,
            hash: head.hash,
            holder: Some(holder),
        };
        let mut request = self.client.put(self.key("head", scope)?).json(&document);
        if let Some(tag) = tag {
            request = request.header(IF_MATCH, tag);
        } else {
            request = request.header(IF_NONE_MATCH, "*");
        }
        let response = request.send().await.map_err(|_| StoreError::Unavailable)?;
        if response.status().is_success() {
            Ok(())
        } else {
            Err(StoreError::Fenced)
        }
    }

    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        generation: Generation,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        let (head, tag) = self.get_head_with_tag(scope).await?;
        if let Some(entry) = self.get_entry(scope, position).await?
            && entry.dedup_key() == dedup_key
        {
            return Ok(AppendOutcome::Deduplicated(entry));
        }
        if position != head.position.saturating_add(1)
            || generation != head.generation
            || prev_hash != head.hash
        {
            return Err(StoreError::Fenced);
        }
        let entry = JournalEntry::new(scope, position, generation, prev_hash, dedup_key, body)
            .map_err(|e| StoreError::Invalid(e.to_string()))?;
        let encoded = rtk_codec::to_vec(&entry).map_err(|e| StoreError::Invalid(e.to_string()))?;
        let response = self
            .client
            .put(self.key(&position.to_string(), scope)?)
            .body(encoded)
            .header(IF_NONE_MATCH, "*")
            .send()
            .await
            .map_err(|_| StoreError::Unavailable)?;
        if !(response.status().is_success()
            || response.status() == reqwest::StatusCode::PRECONDITION_FAILED)
        {
            return Err(StoreError::Unavailable);
        }
        let new_document = HeadDocument {
            position,
            generation,
            hash: entry.hash(),
            holder: None,
        };
        let mut request = self
            .client
            .put(self.key("head", scope)?)
            .json(&new_document);
        if let Some(tag) = tag {
            request = request.header(IF_MATCH, tag);
        } else {
            request = request.header(IF_NONE_MATCH, "*");
        }
        let response = request.send().await.map_err(|_| StoreError::Unavailable)?;
        if response.status().is_success() {
            Ok(AppendOutcome::Committed(entry.head()))
        } else {
            Err(StoreError::Fenced)
        }
    }

    fn qualification(&self) -> Qualification {
        Qualification::Independent {
            kind: IndependentKind::ObjectStore,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
