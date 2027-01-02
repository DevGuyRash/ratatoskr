//! Storage contracts and reference local backends for Ratatoskr.
//!
//! This crate owns the §19 journal-first commit protocol, restore decision, SQLite primary and
//! journal stores, endpoint-local SQLite state, and the optional S3-compatible independent
//! journal. The public traits are deliberately small: sequenced state has one write path and
//! journal entries are committed with a position, generation, previous hash, and deduplication
//! key. Callers supply all IDs and timestamps; this crate never creates protocol identity or
//! reads a clock as part of a decision.
#![forbid(unsafe_code)]

use std::future::Future;

use rtk_proto::BrokerId;
pub use rtk_proto::{DedupKey, EntryHash, JournalEntry, JournalHead, Scope};
use rtk_types::{DeviceId, Generation, HasOutcome, Outcome, Param, Seq, SpaceId};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod audit;
mod endpoint;
mod journal_sqlite;
mod label_records;
pub mod layout;
#[cfg(feature = "object-journal")]
mod object_journal;
#[cfg(feature = "object-journal")]
mod object_qualification;
mod primary_sqlite;
mod restore;
mod sqlite;

pub use endpoint::EndpointStore;
pub use journal_sqlite::SqliteJournalStore;
pub use label_records::{LabelRecord, LabelRecordKind, LabelRecordStore};
#[cfg(feature = "object-journal")]
pub use object_journal::{MAX_OBJECT_BYTES, ObjectJournalStore, ObjectKey};
#[cfg(feature = "object-journal")]
pub use object_qualification::{ObjectJournalDeployment, StoreResources};
pub use primary_sqlite::{
    SpacePlacement, SqlitePrimaryStore, SqliteSequencedTxn, SqliteShardRouter,
};
pub use restore::{
    EvidenceGap, GapSource, JournalHealth, RestoreDecision, RestoreFailure, RestoreStore,
    apply_evidence_gaps, clear_evidence_gap, closed_after_id, decide_restore, evidence_gap_id,
    evidence_gap_requests, evidence_marks, inspect_journal, locked_evidence_marks,
    mark_evidence_gaps, mark_locked_gaps, restore_refusal_from_record,
};
pub use sqlite::inherit_progress;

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
}

/// The result of a successful conditional append, or the earlier entry for a retry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppendOutcome {
    /// The entry was committed and the returned head names it.
    Committed(JournalHead),
    /// The same deduplication key already committed; no second entry was created.
    Deduplicated(JournalEntry),
}

/// Primary records include signed retention controls. Unmarked development
/// databases predate their current representation (§19).
pub const PRIMARY_LAYOUT: i32 = 1 + layout::PRIMARY_STEPS.len() as i32;
/// Independent journal databases have their own migration history.
pub const JOURNAL_LAYOUT: i32 = 1 + layout::JOURNAL_STEPS.len() as i32;

/// Errors shared by the storage traits. Backend details are intentionally reduced to a stable
/// typed outcome; callers must never infer success from an unavailable or ambiguous write.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Never upgrade an old primary by initializing missing tables.
    #[error(
        "This server comes from an incompatible development build. Set it up anew with an empty primary database and a new state directory."
    )]
    IncompatiblePrimary,
    #[error(
        "This journal has an invalid layout marker. It needs exactly one positive version. Check the journal database and its backup before retrying. Do not edit the marker by hand."
    )]
    IncompatibleJournal,
    /// The lease generation or holder is no longer current.
    #[error("fenced")]
    Fenced,
    /// The independent journal could not be reached before its commit point.
    #[error("journal-unavailable")]
    Unavailable,
    /// A commit may have become durable, but its result was not received. Reconcile or
    /// retry with the same deduplication key; never treat this as a definite failure.
    #[error("outcome-unknown")]
    CommitUnknown,
    /// The endpoint transaction committed; only WAL cleanup failed or was busy. Do not
    /// retry the mutation. A subsequent transaction (including a read) retries the cleanup.
    /// `HasOutcome` reports `outcome-unknown` for the incomplete operation, never `failed`;
    /// matching this variant additionally establishes that the transaction committed.
    #[error("committed; endpoint WAL checkpoint pending")]
    CommittedCheckpointPending,
    /// E1 exactly-once is unavailable on asynchronous replication (§19).
    #[error("E1 unavailable: acknowledged writes may be lost")]
    E1Unavailable,
    #[error("outcome-unknown: evidence-gap")]
    EvidenceGap,
    #[error("policy-input-stale: signed event is older than dedup retention")]
    DedupTooOld,
    /// The bounded crypto worker pool refused or could not complete verification.
    #[error("{0}")]
    Compute(#[from] rtk_crypto::PoolError),
    /// A domain validator's exact typed refusal.
    #[error("{0}")]
    Refused(Outcome),
    #[error("burned-before-delivery")]
    Burned,
    /// A journal or database failed an integrity check.
    #[error("invalid storage state: {0}")]
    Invalid(String),
    /// A record of a build newer than this one, which would misread it.
    #[error("{0} {newer}", newer = rtk_codec::WRITTEN_BY_NEWER)]
    Newer(String),
    /// An object of the journal does not carry the MAC of this broker, or of its cluster, for the
    /// place it was read from.
    #[error("the journal object {0} was not written with this broker's key")]
    Forged(String),
    /// A bounded configuration was rejected.
    #[error("bound-violated:{parameter}")]
    BoundViolated { parameter: Param },
    /// The separate SQLite progress record could not be read or updated (§5.1).
    #[error("progress record {}: {reason}. Check ownership, free space and quota, or repair the damaged record before retrying.", path.display())]
    Progress {
        path: std::path::PathBuf,
        reason: String,
    },
    /// The disk under the store refused. When `sent`, a COMMIT was under way, so the change may
    /// stand: retry with the same deduplication key, as after [`Self::CommitUnknown`].
    #[error("{fault}")]
    Medium { fault: Medium, sent: bool },
    /// A backend returned a non-protocol error. Its text is for diagnostics only.
    #[error("storage backend error: {0}")]
    Backend(String),
}

impl HasOutcome for StoreError {
    fn outcome(&self) -> Outcome {
        match self {
            Self::Fenced => Outcome::Fenced,
            Self::Refused(outcome) => outcome.clone(),
            Self::Burned => Outcome::BurnedBeforeDelivery,
            Self::Compute(error) => error.outcome(),
            Self::IncompatiblePrimary
            | Self::IncompatibleJournal
            | Self::E1Unavailable
            | Self::Newer(_) => Outcome::CapabilityAbsent,
            Self::DedupTooOld => Outcome::PolicyInputStale,
            Self::EvidenceGap => Outcome::OutcomeUnknown {
                reason: Some(rtk_types::UnknownReason::EvidenceGap),
            },
            Self::Unavailable => Outcome::JournalUnavailable,
            Self::CommitUnknown
            | Self::CommittedCheckpointPending
            | Self::Medium { sent: true, .. } => Outcome::OutcomeUnknown { reason: None },
            Self::BoundViolated { parameter } => Outcome::BoundViolated {
                parameter: *parameter,
            },
            Self::Invalid(_)
            | Self::Forged(_)
            | Self::Backend(_)
            | Self::Medium { sent: false, .. }
            | Self::Progress { .. } => Outcome::Failed,
        }
    }

    fn explanation(&self) -> Option<String> {
        match self {
            Self::IncompatiblePrimary | Self::IncompatibleJournal | Self::Newer(_) => {
                Some(self.to_string())
            }
            Self::Medium { fault, sent: false } => Some(format!("{fault} Nothing was changed.")),
            Self::Medium { fault, sent: true } => Some(format!(
                "{fault} The last change may have been kept. Look before you repeat it, and repeat it with the same idempotency key."
            )),
            _ => None,
        }
    }
}

/// What is wrong with the disk that holds a store (§19), for whoever can repair it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Medium {
    #[error("The disk with this data is full, or its quota is used up. Free some space first.")]
    Full,
    #[error(
        "This data cannot be written. Check its owner, and whether the disk is mounted read-only: some systems do that after a fault."
    )]
    ReadOnly,
    #[error(
        "The disk reported a fault while this data was read or written. Check the disk and the system's log before you go on."
    )]
    Failing,
    #[error(
        "The file with this data is damaged. Keep it as it is, check the disk, and restore a backup."
    )]
    Damaged,
}

impl StoreError {
    /// The error of a statement on a SQLite store, with the disk's fault named if it was one.
    pub fn from_sqlite(error: rusqlite::Error) -> Self {
        sqlite::error(error)
    }

    /// Whether the change may have become durable although no answer said so.
    pub fn may_have_committed(&self) -> bool {
        matches!(self, Self::CommitUnknown | Self::Medium { sent: true, .. })
    }

    /// Why the stored record `what` does not decode: a newer build wrote it, or it is damaged.
    pub fn unreadable(what: &str, error: &rtk_codec::Error) -> Self {
        if error.is_from_newer() {
            Self::Newer(format!("stored {what}"))
        } else {
            Self::Invalid(format!("stored {what} does not decode: {error}"))
        }
    }
}

/// A shared result alias used by the storage interfaces.
pub type StoreResult<T> = Result<T, StoreError>;

/// §19. A fresh identifier for each verified import into new stores, even at identical heads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryId(pub [u8; 16]);

/// Verified partner frontier. The log binds the origin, key and witness policy.
/// Each list is ordered by scope and omits signatures, which can change on retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryTarget {
    pub log: [u8; 32],
    pub authority: Vec<JournalHead>,
    pub evidence: Vec<JournalHead>,
}

/// The only transitions in one destination are absent → copying → whole.
/// The primary tracks completion separately, so a different backup can still need marks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recovery {
    pub id: RecoveryId,
    pub target: RecoveryTarget,
    pub whole: bool,
}

impl Recovery {
    /// Canonical SQL values for the new record and its only legal predecessor.
    pub fn transition(&self) -> StoreResult<(Vec<u8>, Option<Vec<u8>>)> {
        let encode =
            |value: &Self| rtk_codec::to_vec(value).map_err(|e| StoreError::Invalid(e.to_string()));
        let next = encode(self)?;
        if next.len() > rtk_codec::Limits::DEFAULT.max_size {
            return Err(StoreError::Invalid("recovery record too large".into()));
        }
        let previous = self
            .whole
            .then(|| {
                encode(&Self {
                    whole: false,
                    ..self.clone()
                })
            })
            .transpose()?;
        Ok((next, previous))
    }
}

/// Live recovery for an object journal (§19). The primary holds one pending
/// position per journal and scope. This index is disposable on restore.
pub trait ObjectJournalIndex: Send + Sync {
    /// Commit the maximum requested position independently of the apply transaction.
    fn record(&self, kind: JournalKind, scope: Scope, position: u64) -> ApplyFuture<'_>;
    fn page(&self, kind: JournalKind, after: Option<Scope>, limit: usize) -> PendingPage<'_>;
    /// Remove only positions covered by observed primary progress.
    fn acknowledge<'a>(&'a self, kind: JournalKind, applied: &'a [(Scope, u64)])
    -> ApplyFuture<'a>;
}

/// A page of pending positions in the index's own scope order.
pub type PendingPage<'a> =
    std::pin::Pin<Box<dyn Future<Output = StoreResult<Vec<(Scope, u64)>>> + Send + 'a>>;

fn scope_page(
    mut scopes: Vec<Scope>,
    after: Option<Scope>,
    limit: usize,
) -> Vec<(Scope, Option<u64>)> {
    scopes.sort_unstable();
    scopes
        .into_iter()
        .filter(|s| after.is_none_or(|a| *s > a))
        .take(limit)
        .map(|scope| (scope, None))
        .collect()
}

/// The name of something that lies beside a journal entry and can go while the entry stays (§8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Beside {
    /// The entry's deduplication key.
    pub entry: DedupKey,
    /// The SHA-256 of the content.
    pub digest: [u8; 32],
}

/// A storage implementation for an authority or execution-evidence journal.
///
/// Implementations must make `append_cas` durable before returning `Committed`. The caller can
/// therefore use the returned append as the commit point and apply it to a derived primary.
pub trait JournalStore: Send + Sync {
    /// Read independently of the scope registry. An unsupported adapter cannot prove absence.
    fn recovery(&self) -> impl Future<Output = StoreResult<Option<Recovery>>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Compare against the sole legal predecessor, returning Fenced on a conflict.
    fn save_recovery(&self, _record: &Recovery) -> impl Future<Output = StoreResult<()>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Check a historical fence without advancing or creating it.
    fn holder(&self, _scope: Scope) -> impl Future<Output = StoreResult<Option<BrokerId>>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Enumerates every recorded scope, including those created after a primary backup.
    fn scopes(&self) -> impl Future<Output = StoreResult<Vec<Scope>>> + Send;
    /// One page of scopes to compare with primary progress (§19). The cursor is
    /// exclusive and local to this store. SQL journals coalesce hints on append.
    /// A registry without hints returns `None` for each position. Read each such
    /// head separately so an unavailable scope cannot hide the rest of a page.
    fn pending_applications(
        &self,
        after: Option<Scope>,
        limit: usize,
    ) -> impl Future<Output = StoreResult<Vec<(Scope, Option<u64>)>>> + Send {
        async move { Ok(scope_page(self.scopes().await?, after, limit)) }
    }
    /// Retire only hints covered by observed primary progress. Startup recovery
    /// always uses the journal itself, including after restoring an older primary.
    fn acknowledge_applications(
        &self,
        _applied: &[(Scope, u64)],
    ) -> impl Future<Output = StoreResult<()>> + Send {
        std::future::ready(Ok(()))
    }
    /// Reads the current head, including the fenced generation for an empty journal.
    fn head(&self, scope: Scope) -> impl Future<Output = StoreResult<JournalHead>> + Send;
    /// Reads entries at positions `position..position + max`, inclusive of `position`.
    fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> impl Future<Output = StoreResult<Vec<JournalEntry>>> + Send;
    /// Read a prefix with at most `max` entries and `bytes` body bytes. An oversized
    /// first entry is returned alone to allow progress.
    fn read_page(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
        _bytes: usize,
    ) -> impl Future<Output = StoreResult<Vec<JournalEntry>>> + Send {
        self.read_from(scope, position, max.min(1))
    }
    /// Finds a committed entry by its deduplication key before validating a retry.
    /// Persistent backends use their dedup index so a fresh key costs O(1) storage reads.
    /// The paged, O(journal length) fallback is for in-memory models only.
    fn find_dedup(
        &self,
        scope: Scope,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<JournalEntry>>> + Send {
        async move {
            let mut position = 1;
            loop {
                let entries = self.read_from(scope, position, 128).await?;
                if entries.is_empty() {
                    return Ok(None);
                }
                for entry in &entries {
                    if entry.dedup_key() == key {
                        return Ok(Some(entry.clone()));
                    }
                }
                let Some(last) = entries.last() else {
                    return Ok(None);
                };
                let next = last
                    .position()
                    .checked_add(1)
                    .ok_or_else(|| StoreError::Invalid("journal position overflow".into()))?;
                if next <= position || entries.len() < 128 {
                    return Ok(None);
                }
                position = next;
            }
        }
    }

    /// Advances the generation and holder before a new sequencer appends anything.
    fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// When the fence write itself observes the exact head it installs, return
    /// that evidence for startup without depending on another remote read.
    fn advance_with_head(
        &self,
        scope: Scope,
        generation: Generation,
        holder: BrokerId,
    ) -> impl Future<Output = StoreResult<Option<JournalHead>>> + Send {
        async move {
            self.advance_generation(scope, generation, holder).await?;
            Ok(None)
        }
    }
    /// Appends one entry if the expected position, generation and previous hash still name the
    /// current head. A retry with the same deduplication key returns the original entry.
    fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: crate::SequencerLease,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> impl Future<Output = StoreResult<AppendOutcome>> + Send;
    /// Keep `bytes` beside the entry they belong to, durable before this returns. Write them before
    /// the entry, which holds their digest: the chain says what they were, and stays whole when
    /// they go. Bytes whose entry never came lie there unread.
    fn put_beside(
        &self,
        _scope: Scope,
        _name: Beside,
        _bytes: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// What lies beside these entries, in this order. None: it is gone, or never came.
    fn beside(
        &self,
        _scope: Scope,
        _names: Vec<Beside>,
    ) -> impl Future<Output = StoreResult<Vec<Option<Vec<u8>>>>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Remove what lies beside these entries. Safe to repeat, and an error says that some may
    /// still be there.
    fn forget_beside(
        &self,
        _scope: Scope,
        _names: Vec<Beside>,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// States whether the journal is independent for restore purposes.
    fn qualification(&self) -> Qualification;
}

/// Durability label for primary storage (§19).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Durability {
    /// Local, single-writer storage.
    Local,
    /// A PostgreSQL primary without observed replication. No failover promise.
    Standalone,
    /// `synchronous_commit=on` with a non-empty synchronous standby quorum.
    SynchronousQuorum,
    /// Acknowledged writes may be lost on failover; E1 is unavailable.
    AsyncOnly,
    /// The server can lose acknowledged writes even without a failover.
    Unflushed,
}

impl Durability {
    /// Whether this deployment can commit transactional internal effects.
    pub const fn supports_e1(self) -> bool {
        !matches!(self, Self::AsyncOnly | Self::Unflushed)
    }

    /// Reject operations that depend on E1 when the deployment cannot provide it.
    pub fn require_e1(self) -> StoreResult<()> {
        if self.supports_e1() {
            Ok(())
        } else {
            Err(StoreError::E1Unavailable)
        }
    }

    /// The exact operator-facing label required by §19.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Local => "local storage",
            Self::Standalone => "no replication observed; local durability only",
            Self::SynchronousQuorum => "synchronous quorum",
            Self::AsyncOnly => "acknowledged writes may be lost on failover",
            Self::Unflushed => "acknowledged writes may be lost on a crash",
        }
    }
}

/// The single write path for state sequenced in a space. All state that affects sequencing goes
/// through these methods; direct table writes are private to each backend.
pub trait PrimaryStore: Send + Sync {
    /// Observe the primary independently of either journal. Replicated stores
    /// must recheck this on the connection committing E1 work.
    fn primary_durability(&self) -> impl Future<Output = StoreResult<Durability>> + Send {
        async { Ok(Durability::Local) }
    }

    /// Reads recorded claim candidates for restore reporting; never inferred from surviving journal entries.
    fn claims_since(
        &self,
        since: rtk_types::Timestamp,
    ) -> impl Future<Output = StoreResult<Vec<(SpaceId, SeqClaim)>>> + Send;
    /// The transaction returned by this backend.
    type Txn: SequencedTxn + Send;

    /// Ensures a space's fence row exists.
    fn ensure_space(&self, space: SpaceId) -> impl Future<Output = StoreResult<()>> + Send;
    /// The last generation that fenced this space here, or zero. A new lease must start above it
    /// even when no journal has seen it (§19).
    fn generation(&self, space: SpaceId) -> impl Future<Output = StoreResult<Generation>> + Send;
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
    /// Read one non-sequenced register without taking the space writer session. This is for
    /// bounded, opaque polling paths whose state is still fenced by the owning actor.
    fn read_register(
        &self,
        _space: SpaceId,
        _key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }

    /// Reads what a recipient acknowledged last, without the space's writer session.
    fn read_cursor(
        &self,
        space: SpaceId,
        recipient: DeviceId,
    ) -> impl Future<Output = StoreResult<Option<Seq>>> + Send;

    /// Locks/checks the space's fence and returns a live transaction. The final check is
    /// repeated while committing, so a succession racing with a paused writer cannot be passed.
    fn sequenced(
        &self,
        space: SpaceId,
        lease: SequencerLease,
    ) -> impl Future<Output = StoreResult<Self::Txn>> + Send;
}

/// Reserved space registers for §18.4. A transfer blocks ordinary leases until
/// authority replay applies the decision and clears the pending appointment.
pub fn pending_transfer() -> DedupKey {
    DedupKey(rtk_crypto::sha256(b"ratatoskr.store.pending-transfer"))
}
pub fn designated_broker() -> DedupKey {
    DedupKey(rtk_crypto::sha256(b"ratatoskr.store.designated-broker"))
}

/// Methods available on a backend's sequenced transaction.
/// Cancelling an in-flight operation invalidates this transaction.
pub trait SequencedTxn: Sized + Send {
    /// If the locked tip is unchanged, commit a pending appointment and advance
    /// the holder by exactly one generation in this transaction (§18.4, §19).
    fn transfer_space(
        self,
        _holder: BrokerId,
        _next: Seq,
        _appointment: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Read applied journal records for this space or a non-space scope without borrowing
    /// another writer or pool connection. The broker settles blocked scopes first.
    fn journal_values(
        &mut self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> impl Future<Output = StoreResult<Vec<Option<Vec<u8>>>>> + Send;

    /// Require E1 through commit. Local transactions already have this property.
    fn require_e1(&mut self) -> impl Future<Output = StoreResult<()>> + Send {
        async { Ok(()) }
    }

    /// Remove expired auxiliary state under the same sequencing fence as its updates.
    fn delete(
        &mut self,
        _table: StateTable,
        _key: DedupKey,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async { Err(StoreError::Refused(Outcome::CapabilityAbsent)) }
    }
    /// Appends inside the locked transaction. Its sequence is stable; durability waits for commit.
    fn append_ciphertext(
        &mut self,
        dedup_key: DedupKey,
        ciphertext: Vec<u8>,
    ) -> impl Future<Output = StoreResult<SequencedItem>> + Send;
    /// Read one live ciphertext on the connection that already owns this space fence.
    fn ciphertext(&mut self, seq: Seq)
    -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    /// Queue at most one pointer per device, subject to the unacknowledged
    /// queue limit under this fence. Return only newly queued devices.
    fn queue_recipients(
        &mut self,
        seq: Seq,
        recipients: Vec<DeviceId>,
        limit: usize,
    ) -> impl Future<Output = StoreResult<Vec<DeviceId>>> + Send;
    /// Stores a recipient cursor.
    fn set_cursor(
        &mut self,
        recipient: DeviceId,
        cursor: Seq,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Reads a cursor under the sequencer lock.
    fn get_cursor(
        &mut self,
        recipient: DeviceId,
    ) -> impl Future<Output = StoreResult<Option<Seq>>> + Send;
    /// Reads the recipient's queued pointers under the lock.
    fn queue(&mut self, recipient: DeviceId) -> impl Future<Output = StoreResult<Vec<Seq>>> + Send;
    /// Clear a single recipient-copy pointer under the space fence, without moving the cursor.
    fn clear_pointer(
        &mut self,
        recipient: DeviceId,
        seq: Seq,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Deletes this recipient's pointers at or below its stored acknowledgement cursor.
    /// Runs under the space fence; cursor advancement and pruning can commit atomically.
    /// Neither ciphertext nor another recipient's pointers are removed. A missing cursor
    /// removes nothing. Backends must implement this before offering queue reclamation.
    fn prune_acknowledged(
        &mut self,
        recipient: DeviceId,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Reads the current claim under the sequencer lock.
    fn get_claim(
        &mut self,
        request: rtk_types::RequestId,
    ) -> impl Future<Output = StoreResult<Option<SeqClaim>>> + Send;
    /// Updates a claim only when its generation does not regress.
    fn put_claim(&mut self, claim: SeqClaim) -> impl Future<Output = StoreResult<()>> + Send;
    /// Reads opaque domain state under the lock before deciding a mutation.
    fn get(
        &mut self,
        table: StateTable,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    /// Writes domain state in this transaction.
    fn put(
        &mut self,
        table: StateTable,
        key: DedupKey,
        value: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Reads the result previously stored under a deduplication key.
    fn get_dedup(
        &mut self,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    /// Stores the first result and returns it; a retry never replaces that result.
    fn put_dedup(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
    ) -> impl Future<Output = StoreResult<Vec<u8>>> + Send;
    /// Accepts an ingest event once within its validated retention window. rtk-webhooks
    /// supplies the signature-covered identity/time and authenticated profile horizon.
    fn ingest_once(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
        created: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
        retention: DedupRetention,
    ) -> impl Future<Output = StoreResult<Vec<u8>>> + Send;
    /// Expires only age-bounded ingest results, under this transaction's fence.
    fn expire_dedup(
        &mut self,
        now: rtk_types::Timestamp,
    ) -> impl Future<Output = StoreResult<u64>> + Send;
    /// Durably commits the locked transaction and returns its appended items.
    fn commit(self) -> impl Future<Output = StoreResult<Vec<SequencedItem>>> + Send;
}

/// One ciphertext or public notice in the sequenced space log.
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

/// A recorded claim; the broker records its admitted executor key under the sequencer fence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeqClaim {
    /// Request this claim controls.
    pub request: rtk_types::RequestId,
    /// Zero is an accepted request awaiting its first lease. Its identity fields
    /// identify the submitter and grant no execution authority.
    pub generation: Generation,
    pub executor: DeviceId,
    pub executor_key: rtk_crypto::VerifyingKey,
    pub effect_class: rtk_types::EffectClass,
    /// The injected acceptance time, retained for restore-gap selection.
    pub claimable_at: rtk_types::Timestamp,
    /// Recorded terminal time, if this request can no longer be claimed.
    pub closed_at: Option<rtk_types::Timestamp>,
}

impl SeqClaim {
    /// Decode recorded inputs and reject a blob whose key or generation disagrees with its row.
    pub fn from_record(
        request: rtk_types::RequestId,
        generation: Generation,
        bytes: &[u8],
    ) -> StoreResult<Self> {
        let claim: Self =
            rtk_codec::from_slice(bytes).map_err(|e| StoreError::unreadable("claim", &e))?;
        if claim.request != request
            || claim.generation != generation
            || claim.closed_at.is_some_and(|t| t < claim.claimable_at)
        {
            return Err(StoreError::Invalid("claim record mismatch".into()));
        }
        Ok(claim)
    }
    pub fn to_record(&self) -> StoreResult<Vec<u8>> {
        if self.closed_at.is_some_and(|at| at < self.claimable_at) {
            return Err(StoreError::Invalid(
                "claim closes before becoming claimable".into(),
            ));
        }
        rtk_codec::to_vec(self).map_err(|e| StoreError::Invalid(e.to_string()))
    }
}

/// Validated §3.9/E4 retention. Unknown provider horizons keep the full deployment default.
#[derive(Clone, Copy, Debug)]
pub struct DedupRetention(rtk_types::DurationMs);
impl DedupRetention {
    pub fn new(
        retention: rtk_types::DurationMs,
        horizon: Option<rtk_types::DurationMs>,
        skew: rtk_types::DurationMs,
    ) -> StoreResult<Self> {
        if horizon.is_none() && retention < rtk_types::defaults::DEDUP_RETENTION {
            return Err(StoreError::BoundViolated {
                parameter: Param::DedupRetention,
            });
        }
        rtk_types::defaults::check_dedup_retention(
            retention,
            horizon.unwrap_or(rtk_types::DurationMs::from_millis(0)),
            skew,
        )
        .map_err(|_| StoreError::BoundViolated {
            parameter: Param::DedupRetention,
        })?;
        Ok(Self(retention))
    }
    pub fn expiry(
        self,
        created: rtk_types::Timestamp,
        now: rtk_types::Timestamp,
    ) -> StoreResult<rtk_types::Timestamp> {
        let expiry = created
            .checked_add(self.0)
            .ok_or_else(|| StoreError::Invalid("dedup expiry overflow".into()))?;
        if now >= expiry {
            Err(StoreError::DedupTooOld)
        } else {
            Ok(expiry)
        }
    }
}
impl Default for DedupRetention {
    fn default() -> Self {
        Self(rtk_types::defaults::DEDUP_RETENTION)
    }
}

/// Opaque domain tables sequenced with claims, cursors and ciphertexts.
#[derive(Clone, Copy, Debug)]
pub enum StateTable {
    Receipts,
    LedgerSlices,
    Registers,
    /// Append-only RCE label history events. A repeated key must carry identical bytes.
    LabelHistory,
    /// Append-only exposure events, including later reconciliation; never replace a mark.
    ExposureMarks,
}
impl StateTable {
    /// Fixed SQL identifier; callers cannot supply arbitrary SQL identifiers.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Receipts => "receipts",
            Self::LedgerSlices => "ledger_slices",
            Self::Registers => "registers",
            Self::LabelHistory => "label_history",
            Self::ExposureMarks => "exposure_marks",
        }
    }
    pub const fn append_only(self) -> bool {
        matches!(self, Self::LabelHistory | Self::ExposureMarks)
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

mod apply;
pub use apply::{
    ApplyFuture, ApplyTxn, JournalApplier, JournalKind, commit_authority_event,
    commit_evidence_event, commit_journal_first, device_key_id, replay_journal, replay_page,
};
