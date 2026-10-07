//! Storage contracts and reference local backends for Ratatoskr.
//!
//! This crate owns the §19 journal-first commit protocol, restore decision, SQLite primary and
//! journal stores, endpoint-local SQLite state, and the optional S3-compatible independent
//! journal. The public traits are deliberately small: sequenced state has one write path and
//! journal entries are committed with a position, generation, previous hash, and deduplication
//! key. Callers supply all IDs and timestamps; this crate never creates protocol identity or
//! reads a clock as part of a decision.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;

use rtk_proto::BrokerId;
pub use rtk_proto::{DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_types::{DeviceId, Generation, HasOutcome, Outcome, Param, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod endpoint;
mod journal_sqlite;
#[cfg(feature = "object-journal")]
mod object_journal;
mod primary_sqlite;
mod restore;

pub use endpoint::EndpointStore;
pub use journal_sqlite::{SqliteJournalStore, SqliteJournalStoreBuilder};
#[cfg(feature = "object-journal")]
pub use object_journal::{ObjectJournalConfig, ObjectJournalStore};
pub use primary_sqlite::{SqlitePrimaryStore, SqliteSequencedTxn, WriterConfig, WriterStats};
pub use restore::{
    EvidenceGap, JournalHealth, RestoreDecision, RestoreFailure, RestoreReport, decide_restore,
    evidence_gap_requests, inspect_journal, replay_journal,
};

/// A holder of a sequencer lease. `BrokerId` is the protocol's stable broker identity and is
/// intentionally reused here instead of introducing a second holder identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SequencerLease {
    /// Monotonically increasing lease generation.
    pub generation: Generation,
    /// Unique holder for this generation.
    pub holder: BrokerId,
}

impl SequencerLease {
    /// Constructs a lease from the protocol generation and holder.
    pub const fn new(generation: Generation, holder: BrokerId) -> Self {
        Self { generation, holder }
    }
}

/// Whether a journal can be used as an independent witness outside the primary backup set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Qualification {
    /// An independent store satisfying the C3 construction.
    Independent { kind: IndependentKind },
    /// A local journal. It is useful for development and ordinary durability but never proves
    /// restore completeness for authority or E2/E3 work.
    LocalOnly,
}

/// Independent-store kinds named by C3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndependentKind {
    /// A separately operated PostgreSQL cluster with synchronous quorum commit.
    PostgresSynchronous,
    /// An append-only object store with a linearizable head CAS and retention lock.
    ObjectStore,
    /// A separately operated SQLite file explicitly declared independent by the operator.
    SqliteFile,
}

/// The result of a successful conditional append, or the earlier entry for a retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    /// The entry was committed and the returned head names it.
    Committed(JournalHead),
    /// The same deduplication key already committed; no second entry was created.
    Deduplicated(JournalEntry),
}

/// Errors shared by the storage traits. Backend details are intentionally reduced to a stable
/// typed outcome; callers must never infer success from an unavailable or ambiguous write.
#[derive(Debug, Error)]
pub enum StoreError {
    /// The lease generation or holder is no longer current.
    #[error("fenced")]
    Fenced,
    /// The independent journal or primary could not be reached.
    #[error("journal-unavailable")]
    Unavailable,
    /// A journal or database failed an integrity check.
    #[error("invalid storage state: {0}")]
    Invalid(String),
    /// A bounded configuration was rejected.
    #[error("bound-violated:{parameter}")]
    BoundViolated { parameter: Param },
    /// An operation is refused while restore is fail-closed.
    #[error("restore fail-closed: {0}")]
    FailClosed(String),
    /// A backend returned a non-protocol error. Its text is for diagnostics only.
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl HasOutcome for StoreError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Fenced => Outcome::Fenced,
            Self::Unavailable => Outcome::JournalUnavailable,
            Self::BoundViolated { parameter } => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::FailClosed(_) => Outcome::OutcomeUnknown { reason: None },
            Self::Invalid(_) | Self::Backend(_) => Outcome::Failed,
        }
    }
}

/// A shared result alias used by the storage interfaces.
pub type StoreResult<T> = Result<T, StoreError>;

/// A storage implementation for an authority or execution-evidence journal.
///
/// Implementations must make `append_cas` durable before returning `Committed`. The caller can
/// therefore use the returned append as the commit point and apply it to a derived primary.
pub trait JournalStore: Send + Sync {
    /// Reads the current head, including the fenced generation for an empty journal.
    fn head(&self, scope: Scope) -> impl Future<Output = StoreResult<JournalHead>> + Send;
    /// Reads entries at positions `position..position + max`, inclusive of `position`.
    fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> impl Future<Output = StoreResult<Vec<JournalEntry>>> + Send;
    /// Advances the generation and holder before a new sequencer appends anything.
    fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Appends one entry if the expected position, generation and previous hash still name the
    /// current head. A retry with the same deduplication key returns the original entry.
    fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        generation: Generation,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> impl Future<Output = StoreResult<AppendOutcome>> + Send;
    /// States whether the journal is independent for restore purposes.
    fn qualification(&self) -> Qualification;
}

/// The single write path for state sequenced in a space. All state that affects sequencing goes
/// through these methods; direct table writes are private to each backend.
pub trait PrimaryStore: Send + Sync {
    /// The transaction returned by this backend.
    type Txn: SequencedTxn + Send;

    /// Ensures a space's fence row exists.
    fn ensure_space(&self, space: SpaceId) -> impl Future<Output = StoreResult<()>> + Send;
    /// Advances the generation/holder under the same lock as sequencing.
    fn advance_generation(
        &self,
        space: SpaceId,
        generation: Generation,
        holder: BrokerId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Cursor reads remain available during fail-closed restoration.
    fn read_space_from(
        &self,
        space: SpaceId,
        from: Seq,
        max: usize,
    ) -> impl Future<Output = StoreResult<Vec<SequencedItem>>> + Send;

    /// Locks/checks the space's fence and returns a transaction builder. The final check is
    /// repeated while committing, so a succession racing with a paused writer cannot be passed.
    fn sequenced(
        &self,
        space: SpaceId,
        lease: SequencerLease,
    ) -> impl Future<Output = StoreResult<Self::Txn>> + Send;
}

/// Methods available on a backend's sequenced transaction.
pub trait SequencedTxn: Sized + Send {
    /// Appends one ciphertext to the space log and returns its assigned sequence on commit.
    fn append_ciphertext(
        &mut self,
        dedup_key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> impl Future<Output = StoreResult<SequencedItem>> + Send;
    /// Adds a pointer into the space log for a recipient.
    fn queue_pointer(
        &mut self,
        pointer: QueuePointer,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores a recipient cursor.
    fn set_cursor(
        &mut self,
        recipient: DeviceId,
        cursor: Seq,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores an opaque receipt record.
    fn put_receipt(&mut self, receipt: SeqReceipt) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores an opaque claim/lease record.
    fn put_claim(&mut self, claim: SeqClaim) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores an opaque ledger slice.
    fn put_ledger_slice(
        &mut self,
        slice: SeqLedgerSlice,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores an opaque register value.
    fn put_register(
        &mut self,
        register: SeqRegister,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Stores a deduplication result for an E1 state transition.
    fn put_dedup(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Commits all queued operations under the generation/holder fence.
    fn commit(self) -> impl Future<Output = StoreResult<Vec<SequencedItem>>> + Send;
}

/// One ciphertext in the sequenced space log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequencedItem {
    /// The space.
    pub space: SpaceId,
    /// The assigned total-order sequence.
    pub seq: Seq,
    /// The lease generation that assigned it.
    pub generation: Generation,
    /// The scoped idempotency key.
    pub dedup_key: DedupKey,
    /// Exactly one ciphertext stored per space.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// A generic per-recipient pointer into the space log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuePointer {
    /// Recipient device.
    pub recipient: DeviceId,
    /// Pointed-to space sequence.
    pub seq: Seq,
}

/// A claim/lease state blob keyed by its protocol key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqClaim {
    /// Stable claim key (for example a request ID encoding).
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Claim generation and opaque state.
    pub generation: Generation,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// A ledger slice state blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqLedgerSlice {
    /// Stable ledger key.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// A register value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqRegister {
    /// Register key.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// A receipt value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqReceipt {
    /// Receipt key.
    #[serde(with = "serde_bytes")]
    pub key: Vec<u8>,
    /// Receipt body.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// A small weighted-fair scheduler used by SQLite shard writers. It has no clock or thread of its
/// own; a writer calls `next` whenever it is ready for work.
#[derive(Clone, Debug)]
pub struct WeightedFairQueue<T> {
    queues: BTreeMap<T, FairQueue<T>>,
    cursor: Vec<T>,
    index: usize,
}

#[derive(Clone, Debug)]
struct FairQueue<T> {
    pending: usize,
    _marker: std::marker::PhantomData<T>,
}

impl<T: Ord + Clone> WeightedFairQueue<T> {
    /// Creates an empty scheduler.
    pub fn new() -> Self {
        Self {
            queues: BTreeMap::new(),
            cursor: Vec::new(),
            index: 0,
        }
    }

    /// Registers a space's weight. Zero is normalized to one.
    pub fn set_weight(&mut self, key: T, weight: usize) {
        let weight = weight.max(1);
        let is_new = !self.queues.contains_key(&key);
        self.queues.insert(
            key.clone(),
            FairQueue {
                pending: 0,
                _marker: std::marker::PhantomData,
            },
        );
        if is_new {
            self.cursor.extend(std::iter::repeat_n(key, weight));
        }
    }

    /// Marks one item pending for `key`.
    pub fn push(&mut self, key: &T) {
        if let Some(queue) = self.queues.get_mut(key) {
            queue.pending = queue.pending.saturating_add(1);
        }
    }

    /// Returns the next non-empty key in weighted round-robin order.
    pub fn pop_next(&mut self) -> Option<T> {
        if self.cursor.is_empty() {
            return None;
        }
        for _ in 0..self.cursor.len() {
            let key = self.cursor[self.index % self.cursor.len()].clone();
            self.index = (self.index + 1) % self.cursor.len();
            if let Some(queue) = self.queues.get_mut(&key)
                && queue.pending > 0
            {
                queue.pending -= 1;
                return Some(key);
            }
        }
        None
    }

    /// Number of queued items across all keys.
    pub fn pending(&self) -> usize {
        self.queues.values().map(|q| q.pending).sum()
    }

    /// Whether a key is registered as a separate queue.
    pub fn contains(&self, key: &T) -> bool {
        self.queues.contains_key(key)
    }
}

impl<T: Ord + Clone> Default for WeightedFairQueue<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// A bounded writer configuration. SQLite remains the durable serialization point; queue limits
/// make overload observable rather than allowing unbounded memory growth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterSettings {
    /// Maximum queued batches.
    pub queue_capacity: usize,
    /// Maximum operations in one group commit.
    pub batch_size: usize,
}

impl Default for WriterSettings {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
            batch_size: 64,
        }
    }
}

/// Encodes a protocol scope for SQLite/object keys.
pub(crate) fn encode_scope(scope: Scope) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(&scope).map_err(|e| StoreError::Invalid(format!("scope encoding: {e}")))
}

pub(crate) fn u64_i64(value: u64, field: &'static str) -> StoreResult<i64> {
    i64::try_from(value).map_err(|_| StoreError::Invalid(format!("{field} exceeds SQLite range")))
}

pub(crate) fn i64_u64(value: i64, field: &'static str) -> StoreResult<u64> {
    u64::try_from(value).map_err(|_| StoreError::Invalid(format!("negative {field}")))
}

/// A primary backend which can apply a journal entry and expose its applied-through mark. The
/// public `PrimaryStore` remains the narrow sequencing contract; this extension is what the
/// shared restore/commit protocol uses.
pub trait JournalApplier: PrimaryStore {
    /// Current journal position applied to this primary scope.
    fn applied_through(&self, scope: Scope) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Applies one journal entry and advances `applied_through` in the same transaction.
    fn apply_journal_entry(
        &self,
        entry: &JournalEntry,
    ) -> impl Future<Output = StoreResult<()>> + Send;
}

/// The journal-first commit protocol, shared by all primary and journal backends.
pub async fn commit_journal_first<P, J>(
    primary: &P,
    journal: &J,
    scope: Scope,
    lease: SequencerLease,
    dedup_key: DedupKey,
    body: Vec<u8>,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
{
    if matches!(journal.qualification(), Qualification::LocalOnly) {
        return Err(StoreError::Unavailable);
    }
    replay_journal(primary, journal, scope).await?;
    let head = journal.head(scope).await?;
    let position = head
        .position
        .checked_add(1)
        .ok_or_else(|| StoreError::Invalid("journal position overflow".to_owned()))?;
    let outcome = journal
        .append_cas(
            scope,
            position,
            lease.generation,
            head.hash,
            dedup_key,
            body,
        )
        .await?;
    rtk_env::failpoint!("journal.after_append").map_err(|_| StoreError::Unavailable)?;
    if let AppendOutcome::Committed(new_head) = outcome {
        let entries = journal.read_from(scope, new_head.position, 1).await?;
        let entry = entries
            .into_iter()
            .next()
            .ok_or_else(|| StoreError::Invalid("journal append returned no entry".to_owned()))?;
        primary.apply_journal_entry(&entry).await?;
        rtk_env::failpoint!("journal.after_apply").map_err(|_| StoreError::Unavailable)?;
        Ok(AppendOutcome::Committed(new_head))
    } else {
        Ok(outcome)
    }
}

/// Journal-first authority event helper. The event's protocol scope and stable dedup key are
/// used, so retries return the earlier `AppendOutcome`.
pub async fn commit_authority_event<P, J>(
    primary: &P,
    journal: &J,
    lease: SequencerLease,
    event: &rtk_proto::AuthorityEvent,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
{
    let body = event
        .to_body()
        .map_err(|e| StoreError::Invalid(format!("authority event: {e}")))?;
    let dedup = event
        .dedup_key()
        .map_err(|e| StoreError::Invalid(format!("authority dedup: {e}")))?;
    commit_journal_first(primary, journal, event.scope(), lease, dedup, body).await
}

/// Journal-first evidence helper. Evidence records are deployment-scoped because the journal is
/// the independent execution-evidence authority; callers can still partition primary application
/// by the sealed record's own space/request fields.
pub async fn commit_evidence_event<P, J>(
    primary: &P,
    journal: &J,
    lease: SequencerLease,
    event: &rtk_proto::EvidenceEvent,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
{
    let body = event
        .to_body()
        .map_err(|e| StoreError::Invalid(format!("evidence event: {e}")))?;
    let dedup = event
        .dedup_key()
        .map_err(|e| StoreError::Invalid(format!("evidence dedup: {e}")))?;
    commit_journal_first(primary, journal, Scope::Deployment, lease, dedup, body).await
}

/// A small diagnostic wrapper used by tests and operators to identify a backend.
impl fmt::Display for Qualification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalOnly => f.write_str("local-only"),
            Self::Independent { kind } => write!(f, "independent:{kind:?}"),
        }
    }
}
