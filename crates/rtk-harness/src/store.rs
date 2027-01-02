//! PRD §21.3. Real primary transactions and the shared rtk-store commit/replay protocol.
//! The independent journal is an in-memory fault-injection boundary, outside primary backups.
use crate::Error;
use rtk_delivery::{
    Claim, QuorumStatus, SendRequest, Sequencer, SequencerConfig, SequencerDecision,
    StoredAcceptance,
};
use rtk_proto::{
    AuthorityEvent, DedupKey, EntryHash, EvidenceEvent, JournalEntry, JournalHead, Scope,
};
use rtk_store::{
    AppendOutcome, ApplyTxn, EvidenceGap, JournalApplier, JournalHealth, JournalKind, JournalStore,
    PrimaryStore, Qualification, RestoreDecision, SeqClaim, SequencedTxn, SequencerLease,
    SqlitePrimaryStore, StateTable, StoreError, StoreResult,
};
use rtk_types::{DeviceId, Generation, Outcome, RequestId, Seq, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    future::Future,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

/// An injected stop, not an OS crash. `DuringApply` discards the entire derived transaction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommitFault {
    #[default]
    None,
    BeforeAppend,
    AfterAppend,
    DuringApply,
    AfterApply,
}

/// Recorded independent-store observation, usable as an input to the real restore evaluator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalImage {
    pub scope: Scope,
    pub lease: SequencerLease,
    pub head: JournalHead,
    pub entries: Vec<JournalEntry>,
    pub available: bool,
    pub qualification: Qualification,
}
impl JournalImage {
    pub fn empty(scope: Scope, lease: SequencerLease) -> Self {
        Self {
            scope,
            lease,
            head: JournalHead {
                generation: lease.generation,
                ..JournalHead::genesis(scope)
            },
            entries: vec![],
            available: true,
            qualification: Qualification::Independent {
                kind: rtk_store::IndependentKind::PostgresSynchronous,
            },
        }
    }
}

/// Synchronous independent-journal fake for the production commit/replay protocol.
/// Only the backend CAS/dedup storage contract and per-run append faults live here.
pub struct MemoryJournal(Mutex<JournalImage>, CommitFault);
impl MemoryJournal {
    pub fn new(image: JournalImage) -> Self {
        Self(Mutex::new(image), CommitFault::None)
    }
    pub fn image(&self) -> StoreResult<JournalImage> {
        self.0
            .lock()
            .map(|v| v.clone())
            .map_err(|_| StoreError::Unavailable)
    }
    fn with<T>(&self, f: impl FnOnce(&mut JournalImage) -> StoreResult<T>) -> StoreResult<T> {
        let mut image = self.0.lock().map_err(|_| StoreError::Unavailable)?;
        if !image.available {
            return Err(StoreError::Unavailable);
        }
        f(&mut image)
    }
}
impl JournalStore for MemoryJournal {
    async fn scopes(&self) -> StoreResult<Vec<Scope>> {
        self.with(|i| Ok(vec![i.scope]))
    }
    async fn head(&self, scope: Scope) -> StoreResult<JournalHead> {
        self.with(|i| {
            if i.scope == scope {
                Ok(i.head)
            } else {
                Err(StoreError::Fenced)
            }
        })
    }
    async fn read_from(
        &self,
        scope: Scope,
        position: u64,
        max: usize,
    ) -> StoreResult<Vec<JournalEntry>> {
        self.with(|i| {
            if i.scope == scope {
                Ok(i.entries
                    .iter()
                    .filter(|e| e.position() >= position)
                    .take(max)
                    .cloned()
                    .collect())
            } else {
                Err(StoreError::Fenced)
            }
        })
    }
    async fn advance_generation(
        &self,
        scope: Scope,
        generation: Generation,
        holder: rtk_proto::BrokerId,
    ) -> StoreResult<()> {
        self.with(|i| {
            if i.scope != scope || generation <= i.lease.generation {
                return Err(StoreError::Fenced);
            }
            i.lease = SequencerLease::new(generation, holder);
            i.head.generation = generation;
            Ok(())
        })
    }
    async fn append_cas(
        &self,
        scope: Scope,
        position: u64,
        lease: SequencerLease,
        prev_hash: EntryHash,
        dedup_key: DedupKey,
        body: Vec<u8>,
    ) -> StoreResult<AppendOutcome> {
        if self.1 == CommitFault::BeforeAppend {
            return Err(StoreError::Unavailable);
        }
        let result =
            self.with(|i| append(i, scope, position, lease, prev_hash, dedup_key, body))?;
        if self.1 == CommitFault::AfterAppend {
            return Err(StoreError::Unavailable);
        }
        Ok(result)
    }
    fn qualification(&self) -> Qualification {
        self.image()
            .map_or(Qualification::LocalOnly, |i| i.qualification)
    }
}
fn append(
    i: &mut JournalImage,
    scope: Scope,
    position: u64,
    lease: SequencerLease,
    previous: EntryHash,
    key: DedupKey,
    body: Vec<u8>,
) -> StoreResult<AppendOutcome> {
    if !i.available {
        return Err(StoreError::Unavailable);
    }
    if i.scope != scope || lease != i.lease {
        return Err(StoreError::Fenced);
    }
    if let Some(prior) = i.entries.iter().find(|e| e.dedup_key() == key) {
        if prior.body() != body {
            return Err(StoreError::Refused(Outcome::HeaderMismatch));
        }
        return Ok(AppendOutcome::Deduplicated(prior.clone()));
    }
    if i.head.position.checked_add(1) != Some(position) || i.head.hash != previous {
        return Err(StoreError::Fenced);
    }
    let entry = JournalEntry::new(scope, position, lease.generation, previous, key, body)
        .map_err(|_| StoreError::Refused(Outcome::Malformed))?;
    i.head = entry.head();
    i.entries.push(entry);
    Ok(AppendOutcome::Committed(i.head))
}
/// Only model futures are polled here: every journal operation completes synchronously.
/// A pending operation is refused; this never polls or sleeps on an external runtime.
pub(crate) fn ready<T>(f: impl Future<Output = T>) -> Result<T, Error> {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(v) => Ok(v),
        Poll::Pending => Err(Error::Refused(Outcome::JournalUnavailable)),
    }
}
pub fn inspect(
    image: JournalImage,
    applied: u64,
    witness: Option<JournalHead>,
) -> Result<JournalHealth, Error> {
    let scope = image.scope;
    ready(rtk_store::inspect_journal(
        &MemoryJournal::new(image),
        scope,
        applied,
        witness,
    ))
}

/// Full restore input is non-secret; journal integrity is checked rather than accepted as a boolean.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreInput {
    pub authority: JournalImage,
    pub evidence: JournalImage,
    pub authority_applied: u64,
    pub evidence_applied: u64,
    pub authority_witness: Option<JournalHead>,
    pub evidence_witness: Option<JournalHead>,
    pub claims: Vec<SeqClaim>,
    pub witnessed_at: Timestamp,
}
pub fn restore_decision(input: &RestoreInput) -> Result<RestoreDecision, Error> {
    let authority = inspect(
        input.authority.clone(),
        input.authority_applied,
        input.authority_witness,
    )?;
    let evidence = inspect(
        input.evidence.clone(),
        input.evidence_applied,
        input.evidence_witness,
    )?;
    let gaps = if evidence.complete() && input.evidence.qualification != Qualification::LocalOnly {
        vec![]
    } else {
        rtk_store::evidence_gap_requests(&input.claims, input.witnessed_at)
            .into_iter()
            .map(EvidenceGap::new)
            .collect()
    };
    Ok(rtk_store::decide_restore(
        &authority,
        &evidence,
        input.authority.qualification,
        input.evidence.qualification,
        gaps,
    ))
}

/// An actual SQLite snapshot. Journals are deliberately not part of this backup.
pub struct Backup {
    file: tempfile::NamedTempFile,
}

/// Only database creation and snapshots differ between the §21.3 backends.
/// The independent journals stay outside the primary snapshot.
pub trait PrimaryFixture {
    type Primary: JournalApplier;
    type Snapshot;

    fn open(&self, runtime: &tokio::runtime::Runtime) -> Result<Self::Primary, Error>;
    fn backup(&self, runtime: &tokio::runtime::Runtime) -> Result<Self::Snapshot, Error>;
    fn restore(
        &self,
        runtime: &tokio::runtime::Runtime,
        snapshot: &Self::Snapshot,
    ) -> Result<(), Error>;
}

pub type SqliteHarnessStore = HarnessStore<tempfile::TempDir>;

/// The shared driver uses production store transactions for every backend.
pub struct HarnessStore<B: PrimaryFixture> {
    primary: B::Primary,
    runtime: tokio::runtime::Runtime,
    compute: Arc<rtk_crypto::ComputePool>,
    database: B,
    authority: JournalImage,
    evidence: JournalImage,
    lease: SequencerLease,
    serving: bool,
    holder: DeviceId,
}
fn storage_io(_: impl std::fmt::Display) -> Error {
    Error::Refused(Outcome::JournalUnavailable)
}
fn key(bytes: &[u8]) -> DedupKey {
    DedupKey(rtk_crypto::sha256(bytes))
}
fn encode(value: &impl Serialize) -> StoreResult<Vec<u8>> {
    rtk_codec::to_vec(value).map_err(|e| StoreError::Invalid(e.to_string()))
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(bytes: &[u8]) -> StoreResult<T> {
    rtk_codec::from_slice(bytes).map_err(|e| StoreError::Invalid(e.to_string()))
}
/// Domain application only. The protocol owns chain verification, progress and transactions.
pub(crate) fn apply_entry<'a, T: ApplyTxn>(
    kind: JournalKind,
    tx: &'a mut T,
    entry: &'a JournalEntry,
) -> rtk_store::ApplyFuture<'a> {
    Box::pin(async move {
        if kind == JournalKind::Evidence {
            let event = EvidenceEvent::from_body(entry.body())
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            let fence = match &event {
                EvidenceEvent::Attempt(a) => Some((
                    a.record().statement.request_id,
                    a.record().statement.executor,
                    a.record().statement.claim_generation,
                )),
                EvidenceEvent::Outcome(o) => Some((
                    o.statement.request_id,
                    o.statement.executor,
                    o.statement.claim_generation,
                )),
                _ => None,
            };
            if let Some((request, executor, generation)) = fence {
                let mut claim = tx.claim(request).await?.ok_or(StoreError::Fenced)?;
                if generation > claim.generation {
                    let bytes = tx
                        .get(rtk_store::device_key_id(executor))
                        .await?
                        .ok_or(StoreError::Fenced)?;
                    claim.executor_key = decode(&bytes)?;
                    claim.executor = executor;
                    claim.generation = generation;
                    tx.put_claim(claim).await?;
                }
            }
        } else {
            AuthorityEvent::from_body(entry.body())
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
        }
        tx.put(entry.dedup_key(), encode(entry)?).await
    })
}
impl PrimaryFixture for tempfile::TempDir {
    type Primary = SqlitePrimaryStore;
    type Snapshot = Backup;

    fn open(&self, _: &tokio::runtime::Runtime) -> Result<Self::Primary, Error> {
        Ok(SqlitePrimaryStore::open(self.path().join("primary.db"))?)
    }
    fn backup(&self, _: &tokio::runtime::Runtime) -> Result<Backup, Error> {
        let file = tempfile::NamedTempFile::new().map_err(storage_io)?;
        rusqlite::Connection::open(self.path().join("primary.db"))
            .map_err(storage_io)?
            .backup("main", file.path(), None::<fn(rusqlite::backup::Progress)>)
            .map_err(storage_io)?;
        Ok(Backup { file })
    }
    fn restore(&self, _: &tokio::runtime::Runtime, backup: &Backup) -> Result<(), Error> {
        rusqlite::Connection::open(self.path().join("primary.db"))
            .map_err(storage_io)?
            .restore(
                "main",
                backup.file.path(),
                None::<fn(rusqlite::backup::Progress)>,
            )
            .map_err(storage_io)?;
        Ok(())
    }
}

impl SqliteHarnessStore {
    pub fn new(
        authority_scope: Scope,
        evidence_scope: Scope,
        lease: SequencerLease,
        holder: DeviceId,
    ) -> Result<Self, Error> {
        Self::with_database(
            tempfile::tempdir().map_err(storage_io)?,
            authority_scope,
            evidence_scope,
            lease,
            holder,
        )
    }
}

impl<B: PrimaryFixture> HarnessStore<B> {
    pub(crate) fn with_database(
        database: B,
        authority_scope: Scope,
        evidence_scope: Scope,
        lease: SequencerLease,
        holder: DeviceId,
    ) -> Result<Self, Error> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(storage_io)?;
        let Scope::Space(space) = evidence_scope else {
            return Err(Error::Malformed);
        };
        let primary = database.open(&runtime)?;
        runtime.block_on(primary.advance_generation(space, lease.generation, lease.holder))?;
        let compute = Arc::new(
            rtk_crypto::ComputePool::new(std::num::NonZeroUsize::MIN, std::num::NonZeroUsize::MIN)
                .map_err(storage_io)?,
        );
        Ok(Self {
            primary,
            runtime,
            compute,
            database,
            authority: JournalImage::empty(authority_scope, lease),
            evidence: JournalImage::empty(evidence_scope, lease),
            lease,
            serving: true,
            holder,
        })
    }
    fn space(&self) -> Result<rtk_types::SpaceId, Error> {
        match self.evidence.scope {
            Scope::Space(s) => Ok(s),
            _ => Err(Error::Malformed),
        }
    }
    fn ensure_serving(&self) -> Result<(), Error> {
        if self.serving {
            Ok(())
        } else {
            Err(Error::Refused(Outcome::JournalUnavailable))
        }
    }
    pub fn lease(&self) -> SequencerLease {
        self.lease
    }
    pub fn serving(&self) -> bool {
        self.serving
    }
    pub fn backup(&self) -> Result<B::Snapshot, Error> {
        self.database.backup(&self.runtime)
    }
    pub fn load_backup(&mut self, backup: &B::Snapshot) -> Result<(), Error> {
        self.crash();
        self.database.restore(&self.runtime, backup)
    }
    pub fn crash(&mut self) {
        self.serving = false;
    }
    pub fn journal(&self, kind: JournalKind) -> &JournalImage {
        match kind {
            JournalKind::Authority => &self.authority,
            JournalKind::Evidence => &self.evidence,
        }
    }
    pub fn set_journal(&mut self, kind: JournalKind, image: JournalImage) -> Result<(), Error> {
        if self.journal(kind).scope != image.scope {
            return Err(Error::Malformed);
        }
        *match kind {
            JournalKind::Authority => &mut self.authority,
            JournalKind::Evidence => &mut self.evidence,
        } = image;
        self.crash();
        Ok(())
    }
    pub fn applied_head(&self, kind: JournalKind) -> Result<JournalHead, Error> {
        Ok(self
            .runtime
            .block_on(self.primary.applied_head(kind, self.journal(kind).scope))?)
    }
    pub fn applied(&self, kind: JournalKind) -> Result<Vec<JournalEntry>, Error> {
        let journal = self.journal(kind);
        let mut entries = Vec::new();
        for entry in &journal.entries {
            if let Some(bytes) =
                self.runtime
                    .block_on(self.primary.state(kind, journal.scope, entry.dedup_key()))?
            {
                entries.push(decode(&bytes)?);
            }
        }
        Ok(entries)
    }
    pub fn commit_authority(
        &mut self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        self.ensure_serving()?;
        let journal = MemoryJournal(Mutex::new(self.authority.clone()), fault);
        let result = self.runtime.block_on(rtk_store::commit_authority_event(
            &self.primary,
            &journal,
            lease,
            event,
            |_| Box::pin(async { Ok(()) }),
            &|tx, entry| {
                Box::pin(async move {
                    apply_entry(JournalKind::Authority, tx, entry).await?;
                    if fault == CommitFault::DuringApply {
                        return Err(StoreError::Unavailable);
                    }
                    Ok(())
                })
            },
        ));
        self.authority = journal.image()?;
        self.committed(result, fault)
    }
    pub fn commit_evidence(
        &mut self,
        lease: SequencerLease,
        event: &EvidenceEvent,
        claim: Claim,
        now: Timestamp,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        self.ensure_serving()?;
        let journal = MemoryJournal(Mutex::new(self.evidence.clone()), fault);
        let result = self.runtime.block_on(rtk_store::commit_evidence_event(
            &self.primary,
            &journal,
            self.space()?,
            lease,
            event,
            self.compute.clone(),
            move |tx| {
                Box::pin(async move {
                    let bytes = tx
                        .get_sequenced(StateTable::Registers, key(claim.request_id.as_bytes()))
                        .await?
                        .ok_or(StoreError::Fenced)?;
                    let current: Claim = decode(&bytes)?;
                    if !current.accepts(claim.holder, claim.claim_generation, now) {
                        return Err(StoreError::Fenced);
                    }
                    Ok(())
                })
            },
            &|tx, entry| {
                Box::pin(async move {
                    apply_entry(JournalKind::Evidence, tx, entry).await?;
                    if fault == CommitFault::DuringApply {
                        return Err(StoreError::Unavailable);
                    }
                    Ok(())
                })
            },
        ));
        self.evidence = journal.image()?;
        self.committed(result, fault)
    }
    fn committed(
        &mut self,
        result: StoreResult<AppendOutcome>,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        if fault != CommitFault::None {
            self.crash();
        }
        if fault == CommitFault::AfterApply {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        Ok(match result? {
            AppendOutcome::Committed(h) => h,
            AppendOutcome::Deduplicated(e) => e.head(),
        })
    }
    pub fn claims(&self, since: Timestamp) -> Result<Vec<SeqClaim>, Error> {
        Ok(self
            .runtime
            .block_on(self.primary.claims_since(since))?
            .into_iter()
            .map(|(_, c)| c)
            .collect())
    }
    pub fn restore_input(
        &self,
        authority_witness: Option<JournalHead>,
        evidence_witness: Option<JournalHead>,
        witnessed_at: Timestamp,
    ) -> Result<RestoreInput, Error> {
        Ok(RestoreInput {
            authority: self.authority.clone(),
            evidence: self.evidence.clone(),
            authority_applied: self.applied_head(JournalKind::Authority)?.position,
            evidence_applied: self.applied_head(JournalKind::Evidence)?.position,
            authority_witness,
            evidence_witness,
            claims: self.claims(witnessed_at)?,
            witnessed_at,
        })
    }
    pub fn restart(&mut self, input: &RestoreInput) -> Result<RestoreDecision, Error> {
        self.serving = false;
        let actual = self.restore_input(
            input.authority_witness,
            input.evidence_witness,
            input.witnessed_at,
        )?;
        let decision = restore_decision(&actual)?;
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            let witness = match kind {
                JournalKind::Authority => input.authority_witness,
                JournalKind::Evidence => input.evidence_witness,
            };
            if inspect(
                self.journal(kind).clone(),
                self.applied_head(kind)?.position,
                witness,
            )?
            .complete()
            {
                self.runtime.block_on(rtk_store::replay_journal(
                    &self.primary,
                    &MemoryJournal::new(self.journal(kind).clone()),
                    kind,
                    self.journal(kind).scope,
                    &|tx, entry| apply_entry(kind, tx, entry),
                ))?;
            }
        }
        if matches!(&decision, RestoreDecision::FailClosed { evidence_gaps, .. } if !evidence_gaps.is_empty())
        {
            self.runtime.block_on(rtk_store::mark_evidence_gaps(
                &self.primary,
                self.space()?,
                input.witnessed_at,
            ))?;
        }
        self.serving = decision == RestoreDecision::Serve;
        Ok(decision)
    }
    pub fn evidence_gap(&self, request: RequestId) -> Result<bool, Error> {
        Ok(self
            .runtime
            .block_on(self.primary.state(
                JournalKind::Evidence,
                self.evidence.scope,
                rtk_store::evidence_gap_id(request),
            ))?
            .is_some())
    }
    pub fn revocations(&self) -> Result<Vec<rtk_proto::RevocationId>, Error> {
        self.applied(JournalKind::Authority)?
            .iter()
            .map(|e| Ok(AuthorityEvent::from_body(e.body())?))
            .filter_map(|v| match v {
                Ok(AuthorityEvent::Revocation { id, .. }) => Some(Ok(id)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect()
    }
    pub fn authorize_principal(&self, principal: rtk_types::PrincipalId) -> Result<(), Error> {
        for entry in self.applied(JournalKind::Authority)? {
            if matches!(AuthorityEvent::from_body(entry.body())?, AuthorityEvent::Revocation { target: rtk_proto::RevocationTarget::Principal(p), .. } if p == principal)
            {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
        }
        Ok(())
    }
    /// Admission is fixture input; verification and fenced claims are the product store's.
    pub fn admit(
        &self,
        device: DeviceId,
        public_key: rtk_crypto::VerifyingKey,
    ) -> Result<(), Error> {
        self.runtime.block_on(async {
            let mut tx = self
                .primary
                .begin_apply(JournalKind::Evidence, self.evidence.scope, Some(self.lease))
                .await?;
            tx.put(rtk_store::device_key_id(device), encode(&public_key)?)
                .await?;
            tx.commit().await
        })?;
        Ok(())
    }
    pub fn current_claim(&self, request: RequestId) -> Result<Option<Claim>, Error> {
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let bytes = tx
                .get(StateTable::Registers, key(request.as_bytes()))
                .await?;
            Ok(bytes.map(|b| decode(&b)).transpose()?)
        })
    }
    pub fn acquire_claim(
        &mut self,
        request: RequestId,
        holder: DeviceId,
        class: rtk_types::EffectClass,
        now: Timestamp,
        duration: rtk_types::DurationMs,
    ) -> Result<Claim, Error> {
        self.ensure_serving()?;
        self.runtime.block_on(async {
            let public_key = self
                .primary
                .state(
                    JournalKind::Evidence,
                    self.evidence.scope,
                    rtk_store::device_key_id(holder),
                )
                .await?
                .ok_or(Error::Refused(Outcome::Fenced))?;
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let prior: Option<Claim> = tx
                .get(StateTable::Registers, key(request.as_bytes()))
                .await?
                .map(|b| decode(&b))
                .transpose()?;
            let stored = tx.get_claim(request).await?;
            let floor = stored.as_ref().map_or(Generation(0), |c| c.generation);
            let mut coordinator = rtk_delivery::ClaimCoordinator::from_stored(
                request,
                floor,
                prior.filter(|c| c.claim_generation == floor),
                BTreeSet::new(),
                BTreeSet::new(),
            )?;
            coordinator.set_quorum(QuorumStatus::Established);
            let next = coordinator.acquire(holder, now, duration)?;
            tx.put_claim(SeqClaim {
                request,
                generation: next.claim_generation,
                executor: holder,
                executor_key: decode(&public_key)?,
                effect_class: class,
                claimable_at: stored.map_or(now, |c| c.claimable_at),
                closed_at: None,
            })
            .await?;
            tx.put(
                StateTable::Registers,
                key(request.as_bytes()),
                encode(&next)?,
            )
            .await?;
            tx.commit().await?;
            Ok(next)
        })
    }
    pub fn close_claim(&mut self, request: RequestId, now: Timestamp) -> Result<(), Error> {
        self.ensure_serving()?;
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let mut claim = tx.get_claim(request).await?.ok_or(StoreError::Fenced)?;
            claim.closed_at = Some(now);
            tx.put_claim(claim).await?;
            tx.commit().await?;
            Ok(())
        })
    }
    pub fn e1(&mut self, dedup: DedupKey, presented: Claim, now: Timestamp) -> Result<bool, Error> {
        self.ensure_serving()?;
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let bytes = tx
                .get(StateTable::Registers, key(presented.request_id.as_bytes()))
                .await?
                .ok_or(Error::Refused(Outcome::Fenced))?;
            let current: Claim = decode(&bytes)?;
            if !current.accepts(presented.holder, presented.claim_generation, now) {
                return Err(Error::Refused(Outcome::Fenced));
            }
            let first = tx.get_dedup(dedup).await?.is_none();
            if first {
                let count: u64 = tx
                    .get(StateTable::Registers, key(b"e1-count"))
                    .await?
                    .map(|b| decode(&b))
                    .transpose()?
                    .unwrap_or(0);
                tx.put(
                    StateTable::Registers,
                    key(b"e1-count"),
                    encode(&(count + 1))?,
                )
                .await?;
                tx.put_dedup(dedup, encode(&now)?).await?;
            }
            tx.commit().await?;
            Ok(first)
        })
    }
    pub(crate) fn e1_committed_at(&self, request: RequestId) -> Result<Timestamp, Error> {
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let bytes = tx
                .get_dedup(key(request.as_bytes()))
                .await?
                .ok_or(Error::Malformed)?;
            Ok(decode(&bytes)?)
        })
    }
    pub fn e1_count(&self) -> Result<usize, Error> {
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            Ok(tx
                .get(StateTable::Registers, key(b"e1-count"))
                .await?
                .map(|b| decode(&b))
                .transpose()?
                .unwrap_or(0))
        })
    }
    pub fn send_rows(&self) -> Result<Vec<StoredAcceptance>, Error> {
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(self.space()?, self.lease).await?;
            let rows: Vec<crate::trace::StoredSend> = tx
                .get(StateTable::Registers, key(b"sends"))
                .await?
                .map(|b| decode(&b))
                .transpose()?
                .unwrap_or_default();
            Ok(rows
                .into_iter()
                .map(|r| StoredAcceptance {
                    key: r.key,
                    accepted: r.accepted,
                    scheduled: r.scheduled,
                })
                .collect())
        })
    }
    pub fn messages(&self) -> Result<Vec<rtk_store::SequencedItem>, Error> {
        Ok(self.runtime.block_on(self.primary.read_space_from(
            self.space()?,
            Seq(1),
            usize::MAX,
        ))?)
    }
    pub fn send(
        &mut self,
        request: SendRequest,
        ciphertext: Vec<u8>,
        now: Timestamp,
    ) -> Result<SequencerDecision, Error> {
        self.ensure_serving()?;
        if self.evidence.scope != Scope::Space(request.space)
            || request.generation != self.lease.generation
            || request.holder != self.holder
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        self.runtime.block_on(async {
            let mut tx = self.primary.sequenced(request.space, self.lease).await?;
            let mut rows: Vec<crate::trace::StoredSend> = tx
                .get(StateTable::Registers, key(b"sends"))
                .await?
                .map(|b| decode(&b))
                .transpose()?
                .unwrap_or_default();
            let next = rows
                .last()
                .map_or(Some(1), |r| r.accepted.seq.0.checked_add(1))
                .ok_or(Error::Malformed)?;
            let mut seq = Sequencer::from_stored(
                request.space,
                self.lease.generation,
                request.holder,
                Seq(next),
                SequencerConfig::default(),
                rows.iter()
                    .map(|r| StoredAcceptance {
                        key: r.key,
                        accepted: r.accepted,
                        scheduled: r.scheduled,
                    })
                    .collect(),
            )?;
            seq.set_quorum(QuorumStatus::Established);
            let result = seq.accept(now, request.clone())?;
            seq.commit(request.clone(), &result)?;
            if let SequencerDecision::Accepted(accepted) = result {
                let item = tx
                    .append_ciphertext(key(&encode(&request.key())?), ciphertext)
                    .await?;
                if item.seq != accepted.seq {
                    return Err(Error::Malformed);
                }
                rows.push(crate::trace::StoredSend {
                    key: request.key(),
                    accepted,
                    scheduled: true,
                });
                tx.put(StateTable::Registers, key(b"sends"), encode(&rows)?)
                    .await?;
            }
            tx.commit().await?;
            Ok(result)
        })
    }
}
