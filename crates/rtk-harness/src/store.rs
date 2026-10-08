//! In-memory §19 storage. SQLite serializes the database writer; PostgreSQL serializes
//! each scope's fence row. Neither model is evidence about either database implementation.
use crate::Error;
use rtk_delivery::{
    Acceptance, Claim, QuorumStatus, SendRequest, Sequencer, SequencerConfig, SequencerDecision,
    StoredAcceptance,
};
use rtk_proto::{
    AuthorityEvent, DedupKey, EntryHash, EvidenceEvent, JournalEntry, JournalHead, Scope,
};
use rtk_store::{
    AppendOutcome, EvidenceGap, JournalHealth, JournalKind, JournalStore, Qualification,
    RestoreDecision, SeqClaim, SequencerLease, StoreError, StoreResult,
};
use rtk_types::{DeviceId, Generation, Outcome, RequestId, Seq, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreModel {
    Sqlite,
    PostgreSql,
}
impl StoreModel {
    pub const ALL: [Self; 2] = [Self::Sqlite, Self::PostgreSql];
}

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

/// Ready-only implementation of the production journal interface, used for restore inspection.
/// Writes enforce the same CAS and dedup contract as the model's commit path.
pub struct MemoryJournal(Mutex<JournalImage>);
impl MemoryJournal {
    pub fn new(image: JournalImage) -> Self {
        Self(Mutex::new(image))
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
        self.with(|i| append(i, scope, position, lease, prev_hash, dedup_key, body))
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

#[derive(Clone, Debug, Default)]
pub struct Backup {
    authority: Vec<JournalEntry>,
    evidence: Vec<JournalEntry>,
    sends: Vec<StoredAcceptance>,
    e1: BTreeSet<DedupKey>,
    claims: BTreeMap<RequestId, Claim>,
}
/// Model store for one canonical space and its authority scope. Journals never enter a backup.
pub struct MemoryStore {
    model: StoreModel,
    primary: Backup,
    authority: JournalImage,
    evidence: JournalImage,
    lease: SequencerLease,
    locks: BTreeSet<Scope>,
    serving: bool,
    holder: DeviceId,
}
impl MemoryStore {
    pub fn new(
        model: StoreModel,
        authority_scope: Scope,
        evidence_scope: Scope,
        lease: SequencerLease,
        holder: DeviceId,
    ) -> Self {
        Self {
            model,
            primary: Backup::default(),
            authority: JournalImage::empty(authority_scope, lease),
            evidence: JournalImage::empty(evidence_scope, lease),
            lease,
            locks: BTreeSet::new(),
            serving: true,
            holder,
        }
    }
    pub fn advance_fence(&mut self, lease: SequencerLease, holder: DeviceId) -> Result<(), Error> {
        if !self.locks.is_empty() {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        if lease.generation <= self.lease.generation {
            return Err(Error::Refused(Outcome::Fenced));
        }
        self.lease = lease;
        self.holder = holder;
        for journal in [&mut self.authority, &mut self.evidence] {
            journal.lease = lease;
            journal.head.generation = lease.generation;
        }
        Ok(())
    }
    pub fn lease(&self) -> SequencerLease {
        self.lease
    }
    pub fn model(&self) -> StoreModel {
        self.model
    }
    pub fn backup(&self) -> Backup {
        self.primary.clone()
    }
    pub fn serving(&self) -> bool {
        self.serving
    }
    /// Models waiting for BEGIN IMMEDIATE or a scope's FOR UPDATE lock. False means queued.
    pub fn lock(&mut self, scope: Scope) -> bool {
        if (self.model == StoreModel::Sqlite && !self.locks.is_empty())
            || self.locks.contains(&scope)
        {
            return false;
        }
        self.locks.insert(scope);
        true
    }
    pub fn unlock(&mut self, scope: Scope) {
        self.locks.remove(&scope);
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
        self.serving = false;
        Ok(())
    }
    pub fn applied(&self, kind: JournalKind) -> &[JournalEntry] {
        match kind {
            JournalKind::Authority => &self.primary.authority,
            JournalKind::Evidence => &self.primary.evidence,
        }
    }
    pub fn applied_head(&self, kind: JournalKind) -> JournalHead {
        self.applied(kind).last().map_or_else(
            || JournalHead::genesis(self.journal(kind).scope),
            JournalEntry::head,
        )
    }
    fn catch_up(&mut self, kind: JournalKind, fault: CommitFault) -> Result<(), Error> {
        let image = self.journal(kind);
        if !image.available {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        let current = self.applied_head(kind);
        let suffix: Vec<_> = image
            .entries
            .iter()
            .filter(|e| e.position() > current.position)
            .cloned()
            .collect();
        let next = rtk_proto::verify_chain(&current, &suffix)?;
        if next.position != image.head.position || next.hash != image.head.hash {
            return Err(Error::Malformed);
        }
        for entry in &suffix {
            match kind {
                JournalKind::Authority => {
                    AuthorityEvent::from_body(entry.body())?;
                }
                JournalKind::Evidence => {
                    EvidenceEvent::from_body(entry.body())?;
                }
            }
        }
        if fault == CommitFault::DuringApply {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        // Rebuild and swap the transaction: both domain records and applied_through advance together.
        match kind {
            JournalKind::Authority => &mut self.primary.authority,
            JournalKind::Evidence => &mut self.primary.evidence,
        }
        .extend(suffix);
        Ok(())
    }
    pub fn commit_authority(
        &mut self,
        lease: SequencerLease,
        event: &AuthorityEvent,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        self.commit(
            JournalKind::Authority,
            lease,
            event.scope(),
            event.dedup_key()?,
            event.to_body()?,
            fault,
        )
    }
    pub fn commit_evidence(
        &mut self,
        lease: SequencerLease,
        event: &EvidenceEvent,
        claim: Claim,
        now: Timestamp,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        let (request, executor, generation) = match event {
            EvidenceEvent::Attempt(a) => {
                let r = &a.record().statement;
                (r.request_id, r.executor, r.claim_generation)
            }
            EvidenceEvent::Outcome(o) => {
                let r = &o.statement;
                (r.request_id, r.executor, r.claim_generation)
            }
            _ => return Err(Error::Refused(Outcome::PolicyDenied)),
        };
        let current = self
            .primary
            .claims
            .get(&request)
            .ok_or(Error::Refused(Outcome::Fenced))?;
        if request != claim.request_id
            || current != &claim
            || !current.accepts(executor, generation, now)
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        self.commit(
            JournalKind::Evidence,
            lease,
            self.evidence.scope,
            event.dedup_key()?,
            event.to_body()?,
            fault,
        )
    }
    fn commit(
        &mut self,
        kind: JournalKind,
        lease: SequencerLease,
        scope: Scope,
        key: DedupKey,
        body: Vec<u8>,
        fault: CommitFault,
    ) -> Result<JournalHead, Error> {
        if !self.serving {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        if lease != self.lease {
            return Err(Error::Refused(Outcome::Fenced));
        }
        if !self.lock(scope) {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        let result = (|| {
            self.catch_up(kind, CommitFault::None)?;
            if fault == CommitFault::BeforeAppend {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            let prior = self.applied_head(kind);
            let position = prior.position.checked_add(1).ok_or(Error::Malformed)?;
            let journal = match kind {
                JournalKind::Authority => &mut self.authority,
                JournalKind::Evidence => &mut self.evidence,
            };
            let result = append(journal, scope, position, lease, prior.hash, key, body)?;
            if fault == CommitFault::AfterAppend {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            self.catch_up(kind, fault)?;
            if fault == CommitFault::AfterApply {
                return Err(Error::Refused(Outcome::JournalUnavailable));
            }
            Ok(match result {
                AppendOutcome::Committed(h) => h,
                AppendOutcome::Deduplicated(e) => e.head(),
            })
        })();
        self.unlock(scope);
        if fault != CommitFault::None {
            self.crash();
        }
        result
    }
    pub fn crash(&mut self) {
        self.serving = false;
        self.locks.clear();
    }
    pub fn load_backup(&mut self, backup: &Backup) {
        self.primary = backup.clone();
        self.crash();
    }
    pub fn restore_input(
        &self,
        claims: Vec<SeqClaim>,
        authority_witness: Option<JournalHead>,
        evidence_witness: Option<JournalHead>,
        witnessed_at: Timestamp,
    ) -> RestoreInput {
        RestoreInput {
            authority: self.authority.clone(),
            evidence: self.evidence.clone(),
            authority_applied: self.applied_head(JournalKind::Authority).position,
            evidence_applied: self.applied_head(JournalKind::Evidence).position,
            authority_witness,
            evidence_witness,
            claims,
            witnessed_at,
        }
    }
    pub fn restart(&mut self, input: &RestoreInput) -> Result<RestoreDecision, Error> {
        // The supplied heads/claims are witnessed observations; the actual journal/primary inputs
        // are always obtained from this store, not from caller assertions of completeness.
        let actual = self.restore_input(
            input.claims.clone(),
            input.authority_witness,
            input.evidence_witness,
            input.witnessed_at,
        );
        let decision = restore_decision(&actual)?;
        self.serving = false;
        for kind in [JournalKind::Authority, JournalKind::Evidence] {
            if inspect(
                self.journal(kind).clone(),
                self.applied_head(kind).position,
                match kind {
                    JournalKind::Authority => input.authority_witness,
                    JournalKind::Evidence => input.evidence_witness,
                },
            )?
            .complete()
            {
                self.catch_up(kind, CommitFault::None)?;
            }
        }
        self.serving = decision == RestoreDecision::Serve;
        Ok(decision)
    }
    pub fn revocations(&self) -> Result<Vec<rtk_proto::RevocationId>, Error> {
        self.primary
            .authority
            .iter()
            .map(|e| Ok(AuthorityEvent::from_body(e.body())?))
            .filter_map(|v| match v {
                Ok(AuthorityEvent::Revocation { id, .. }) => Some(Ok(id)),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect()
    }
    /// E1's effect, dedup key and claim fence are one indivisible primary mutation.
    pub fn e1(&mut self, key: DedupKey, presented: Claim, now: Timestamp) -> Result<bool, Error> {
        if !self.serving {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        let scope = self.evidence.scope;
        if !self.lock(scope) {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        let result = (|| {
            let current = self
                .primary
                .claims
                .get(&presented.request_id)
                .ok_or(Error::Refused(Outcome::Fenced))?;
            if !current.accepts(presented.holder, presented.claim_generation, now) {
                return Err(Error::Refused(Outcome::Fenced));
            }
            Ok(self.primary.e1.insert(key))
        })();
        self.unlock(scope);
        result
    }
    pub fn current_claim(&self, request: RequestId) -> Option<Claim> {
        self.primary.claims.get(&request).copied()
    }
    /// Re-read the stored claim under the modeled writer lock before allocating its next fence.
    pub fn acquire_claim(
        &mut self,
        request: RequestId,
        holder: DeviceId,
        now: Timestamp,
        duration: rtk_types::DurationMs,
    ) -> Result<Claim, Error> {
        if !self.serving {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        let scope = self.evidence.scope;
        if !self.lock(scope) {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        let result = (|| {
            let prior = self.current_claim(request);
            let mut coordinator = rtk_delivery::ClaimCoordinator::from_stored(
                request,
                prior.map_or(Generation(0), |c| c.claim_generation),
                prior,
                BTreeSet::new(),
                BTreeSet::new(),
            )?;
            coordinator.set_quorum(QuorumStatus::Established);
            let next = coordinator.acquire(holder, now, duration)?;
            self.primary.claims.insert(request, next);
            Ok(next)
        })();
        self.unlock(scope);
        result
    }
    pub fn send_rows(&self) -> Vec<StoredAcceptance> {
        self.primary.sends.clone()
    }
    /// Abstract authority evaluation for the modeled revocation; signature and identity admission
    /// remain inputs from the unavailable identity/policy owners.
    pub fn authorize_principal(&self, principal: rtk_types::PrincipalId) -> Result<(), Error> {
        if !self.serving {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        for entry in &self.primary.authority {
            if matches!(AuthorityEvent::from_body(entry.body())?, AuthorityEvent::Revocation { target: rtk_proto::RevocationTarget::Principal(p), .. } if p == principal)
            {
                return Err(Error::Refused(Outcome::PolicyDenied));
            }
        }
        Ok(())
    }
    pub fn e1_count(&self) -> usize {
        self.primary.e1.len()
    }
    /// Decision from rows under the fence, including after duplicate processes submit a send.
    pub fn send(
        &mut self,
        request: SendRequest,
        now: Timestamp,
    ) -> Result<SequencerDecision, Error> {
        if !self.serving {
            return Err(Error::Refused(Outcome::JournalUnavailable));
        }
        if self.evidence.scope != Scope::Space(request.space)
            || request.generation != self.lease.generation
            || request.holder != self.holder
        {
            return Err(Error::Refused(Outcome::Fenced));
        }
        let scope = self.evidence.scope;
        if !self.lock(scope) {
            return Err(Error::Refused(Outcome::Overloaded));
        }
        let result = self.send_locked(request, now);
        self.unlock(scope);
        result
    }
    fn send_locked(
        &mut self,
        request: SendRequest,
        now: Timestamp,
    ) -> Result<SequencerDecision, Error> {
        let next = self
            .primary
            .sends
            .last()
            .map_or(Some(1), |r| r.accepted.seq.0.checked_add(1))
            .ok_or(Error::Malformed)?;
        let mut seq = Sequencer::from_stored(
            request.space,
            self.lease.generation,
            request.holder,
            Seq(next),
            SequencerConfig::default(),
            self.primary.sends.clone(),
        )?;
        seq.set_quorum(QuorumStatus::Established);
        let result = seq.accept(now, request.clone())?;
        seq.commit(request.clone(), &result)?;
        if let SequencerDecision::Accepted(accepted) = result {
            self.primary.sends.push(StoredAcceptance {
                key: request.key(),
                accepted,
                scheduled: true,
            });
        }
        Ok(result)
    }
    pub fn accepted(&self) -> impl Iterator<Item = (RequestId, Acceptance)> + '_ {
        self.primary
            .sends
            .iter()
            .map(|e| (e.key.request, e.accepted))
    }
}
