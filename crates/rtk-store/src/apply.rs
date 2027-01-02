//! One journal commit/replay algorithm for every backend. Domain handlers run inside the
//! primary transaction; rtk-broker supplies authority policy and delivery-state handlers.
use crate::{
    AppendOutcome, DedupKey, JournalEntry, JournalHead, JournalStore, PrimaryStore, Scope,
    SequencerLease, StoreError, StoreResult,
};
use std::future::Future;
use std::pin::Pin;

mod suffix;

/// Authority and evidence have independent counters even when their scopes coincide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum JournalKind {
    Authority,
    Evidence,
}
impl JournalKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Authority => "authority",
            Self::Evidence => "evidence",
        }
    }
}

/// The borrowed future of a domain handler executing in a primary transaction.
pub type ApplyFuture<'a> = Pin<Box<dyn Future<Output = StoreResult<()>> + Send + 'a>>;

/// Cancelling an in-flight operation invalidates this transaction.
pub trait ApplyTxn: Send {
    /// Keep the primary transaction alive while this task drives journal I/O.
    /// The outer error means we lost the transaction and cancelled the I/O.
    /// In particular an append may already have reached the journal.
    fn journal_io<R: Send>(
        &mut self,
        io: impl Future<Output = R> + Send,
    ) -> impl Future<Output = StoreResult<R>> + Send {
        async move { Ok(io.await) }
    }

    /// Before journal I/O, release a shard-wide writer while retaining the scope
    /// fence. Called only before any domain writes. A row lock stays in place.
    fn release_writer(&mut self) -> impl Future<Output = StoreResult<()>> + Send {
        async { Ok(()) }
    }

    /// Resume under the same fence and applied head. SQLite first stages the remote
    /// suffix so even a multi-page replay needs only one local apply transaction.
    fn reacquire_writer(&mut self) -> impl Future<Output = StoreResult<()>> + Send {
        async { Ok(()) }
    }

    /// Shard writers fetch the suffix before reacquisition. Spill long replays on
    /// the primary volume, where the operator's metadata protection applies (§19).
    /// Row-locked transactions can stream directly from the journal.
    fn staging_directory(&self) -> Option<std::path::PathBuf> {
        None
    }

    /// Verify the primary again when a new E1 settlement reacquires the fence
    /// for approval consumption. Replaying committed evidence never invokes this.
    fn require_e1(&mut self) -> impl Future<Output = StoreResult<()>> + Send {
        async { Ok(()) }
    }

    /// Reads this space's recorded claims after acquiring its fence.
    fn claims(&mut self) -> impl Future<Output = StoreResult<Vec<crate::SeqClaim>>> + Send;
    /// Reads and writes the actual sequenced domain tables in the same apply transaction.
    fn get_sequenced(
        &mut self,
        table: crate::StateTable,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    fn put_sequenced(
        &mut self,
        table: crate::StateTable,
        key: DedupKey,
        value: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Removes obsolete domain metadata in the same fenced transaction as its journaled
    /// replacement. An absent key is inert, including during replay.
    fn delete_sequenced(
        &mut self,
        table: crate::StateTable,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn put_claim(&mut self, claim: crate::SeqClaim)
    -> impl Future<Output = StoreResult<()>> + Send;
    /// Read the surviving item under the same scope lock as its replay.
    fn ciphertext(
        &mut self,
        seq: rtk_types::Seq,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    /// Put a smaller record of the same item in the place of a stored one (§8.6). An item that is
    /// not there, or that burned, stays as it is.
    fn replace_ciphertext(
        &mut self,
        seq: rtk_types::Seq,
        item: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Remove only this recipient's queue entry on a local burn (§8.2).
    fn clear_pointer(
        &mut self,
        recipient: rtk_types::DeviceId,
        seq: rtk_types::Seq,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    /// Removes ciphertext and pointers, retaining the dedup tombstone and sequence boundary.
    fn burn_ciphertext(
        &mut self,
        seq: rtk_types::Seq,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Apply a journaled E1 record at its assigned sequence, with its acknowledgement
    /// and unacknowledged recipient pointers. The scope fence is already held. Domain state
    /// and approval consumption written through this transaction commit with the record.
    /// A conflicting position or deduplication result is refused; identical replay is inert.
    /// Restoring an earlier record never regresses the sequence high-water mark.
    fn apply_sequenced(
        &mut self,
        item: crate::SequencedItem,
        recipients: Vec<rtk_types::DeviceId>,
        acknowledgement: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;

    /// Actual progress read under the primary's scope lock, including the recorded hash.
    fn head(&self) -> JournalHead;
    fn claim(
        &mut self,
        request: rtk_types::RequestId,
    ) -> impl Future<Output = StoreResult<Option<crate::SeqClaim>>> + Send;
    fn get(&mut self, key: DedupKey) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;
    /// Read in input order under this transaction's scope lock. Missing and repeated
    /// keys retain their positions.
    fn get_many(
        &mut self,
        keys: &[DedupKey],
    ) -> impl Future<Output = StoreResult<Vec<Option<Vec<u8>>>>> + Send {
        async move {
            let mut values = Vec::with_capacity(keys.len());
            for &key in keys {
                values.push(self.get(key).await?);
            }
            Ok(values)
        }
    }

    /// Write distinct keys together without committing the caller's transaction.
    fn put_many(
        &mut self,
        entries: std::collections::BTreeMap<DedupKey, Vec<u8>>,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async move {
            for (key, value) in entries {
                self.put(key, value).await?;
            }
            Ok(())
        }
    }

    fn put(
        &mut self,
        key: DedupKey,
        value: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn delete(&mut self, key: DedupKey) -> impl Future<Output = StoreResult<()>> + Send;
    /// Index a principal revocation in the same transaction as its application (§19).
    fn index_revocation(&mut self, position: u64) -> impl Future<Output = StoreResult<()>> + Send;
    fn record_applied(
        &mut self,
        entry: &JournalEntry,
    ) -> impl Future<Output = StoreResult<()>> + Send;
    fn commit(self) -> impl Future<Output = StoreResult<()>> + Send;
}

pub trait JournalApplier: PrimaryStore {
    type ApplyTxn: ApplyTxn + 'static;
    /// A visible pending row may be the local half of a commit whose synchronous
    /// wait was interrupted. Make a new, fenced WAL write of that same decision
    /// and wait for its durability before advancing either journal (§18.4, §19).
    fn confirm_transfer(
        &self,
        space: rtk_types::SpaceId,
        lease: SequencerLease,
        decision: Vec<u8>,
    ) -> impl Future<Output = StoreResult<()>> + Send {
        async move {
            let mut tx = self
                .begin_apply(JournalKind::Authority, Scope::Space(space), Some(lease))
                .await?;
            tx.require_e1().await?;
            let table = crate::StateTable::Registers;
            let key = crate::pending_transfer();
            if tx.get_sequenced(table, key).await?.as_ref() != Some(&decision) {
                return Err(StoreError::Fenced);
            }
            tx.put_sequenced(table, key, decision).await?;
            tx.commit().await
        }
    }

    /// §19. Lock the space first, then the deployment's evidence progress through
    /// commit. Read the completion key under that lock, before looking at claims.
    fn begin_gap_mark(
        &self,
        _space: rtk_types::SpaceId,
        _key: DedupKey,
    ) -> impl Future<Output = StoreResult<(Self::ApplyTxn, Option<Vec<u8>>)>> + Send {
        async { Err(StoreError::Refused(rtk_types::Outcome::CapabilityAbsent)) }
    }
    /// A live scope transaction. Commit callers supply a lease; replay takes the scope lock
    /// without impersonating the historical holder. Space transactions lock sequencer first.
    fn begin_apply(
        &self,
        kind: JournalKind,
        scope: Scope,
        lease: Option<SequencerLease>,
    ) -> impl Future<Output = StoreResult<Self::ApplyTxn>> + Send;
    /// Applied revocations in commit order (cursor, authority scope, journal position).
    /// With no cursor, return only the newest row to establish a replay boundary.
    fn revocations(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> impl Future<Output = StoreResult<Vec<(u64, Scope, u64)>>> + Send;
    fn applied_head(
        &self,
        kind: JournalKind,
        scope: Scope,
    ) -> impl Future<Output = StoreResult<JournalHead>> + Send;
    fn state(
        &self,
        kind: JournalKind,
        scope: Scope,
        key: DedupKey,
    ) -> impl Future<Output = StoreResult<Option<Vec<u8>>>> + Send;

    /// Advisory reads in input order, including missing and repeated keys. Recheck
    /// under the scope lock before updating any state.
    fn states(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: &[DedupKey],
    ) -> impl Future<Output = StoreResult<Vec<Option<Vec<u8>>>>> + Send {
        async move {
            let mut values = Vec::with_capacity(keys.len());
            for &key in keys {
                values.push(self.state(kind, scope, key).await?);
            }
            Ok(values)
        }
    }

    /// Look up the two monotonic revocation markers for one authenticated
    /// session. Native stores use one snapshot. The fallback reads each
    /// marker separately, which is sufficient because neither can disappear.
    fn contains_either(
        &self,
        kind: JournalKind,
        scope: Scope,
        keys: [DedupKey; 2],
    ) -> impl Future<Output = StoreResult<bool>> + Send {
        async move {
            Ok(self.state(kind, scope, keys[0]).await?.is_some()
                || self.state(kind, scope, keys[1]).await?.is_some())
        }
    }
}

/// How many journal entries one page of a replay has.
const PAGE: usize = 128;

/// Replays a bounded page at a time, checking the primary's recorded predecessor hash and the
/// actual journal head. The transaction is rolled back if any suffix is missing or corrupt.
pub(crate) async fn apply_to_head<T, J, F>(
    tx: &mut T,
    journal: &J,
    head: JournalHead,
    apply: &F,
) -> StoreResult<()>
where
    T: ApplyTxn,
    J: JournalStore,
    F: for<'a> Fn(&'a mut T, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    if tx.head().scope != head.scope || tx.head().position > head.position {
        return Err(StoreError::Invalid("primary is ahead of journal".into()));
    }
    let mut staged = if tx.head().position < head.position
        && let Some(directory) = tx.staging_directory()
    {
        Some(suffix::fetch(journal, tx.head(), head, directory).await?)
    } else {
        None
    };
    tx.reacquire_writer().await?;
    while tx.head().position < head.position {
        let start = tx.head();
        let entries = match &mut staged {
            Some(suffix) => suffix.next().await?,
            None => {
                tx.journal_io(journal.read_from(head.scope, start.position + 1, PAGE))
                    .await??
            }
        };
        if entries.is_empty() {
            return Err(StoreError::Invalid("journal suffix missing".into()));
        }
        for entry in entries
            .into_iter()
            .take_while(|e| e.position() <= head.position)
        {
            rtk_proto::verify_chain(&tx.head(), std::slice::from_ref(&entry))
                .map_err(|e| StoreError::Invalid(e.to_string()))?;
            apply(tx, &entry).await?;
            rtk_env::failpoint!("journal.after_domain_write")
                .map_err(|_| StoreError::Backend("primary apply interrupted".into()))?;
            tx.record_applied(&entry).await?;
        }
        if tx.head().position == start.position {
            return Err(StoreError::Invalid("journal page made no progress".into()));
        }
    }
    check_head(tx.head(), head)
}

fn check_head(applied: JournalHead, head: JournalHead) -> StoreResult<()> {
    if applied.hash != head.hash || applied.generation > head.generation {
        return Err(StoreError::Invalid("journal head mismatch".into()));
    }
    Ok(())
}

pub async fn replay_journal<P, J, F>(
    primary: &P,
    journal: &J,
    kind: JournalKind,
    scope: Scope,
    apply: &F,
) -> StoreResult<()>
where
    P: JournalApplier,
    J: JournalStore,
    F: for<'a> Fn(&'a mut P::ApplyTxn, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    let mut tx = primary.begin_apply(kind, scope, None).await?;
    tx.release_writer().await?;
    let head = tx.journal_io(journal.head(scope)).await??;
    apply_to_head(&mut tx, journal, head, apply).await?;
    tx.commit().await
}

/// Replay the next page of `scope` and commit it: whether the primary has reached the journal's
/// head. Somebody whose time is short keeps what each page brought. The primary was behind before
/// and only is less so now; [`replay_journal`] is for whoever must not see a part.
pub async fn replay_page<P, J, F>(
    primary: &P,
    journal: &J,
    kind: JournalKind,
    scope: Scope,
    apply: &F,
) -> StoreResult<bool>
where
    P: JournalApplier,
    J: JournalStore,
    F: for<'a> Fn(&'a mut P::ApplyTxn, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    let mut tx = primary.begin_apply(kind, scope, None).await?;
    tx.release_writer().await?;
    let head = tx.journal_io(journal.head(scope)).await??;
    let end = tx.head().position.saturating_add(PAGE as u64);
    let last = end >= head.position;
    let through = if last {
        head
    } else {
        tx.journal_io(journal.read_from(scope, end, 1))
            .await??
            .first()
            .filter(|entry| entry.position() == end)
            .ok_or_else(|| StoreError::Invalid("journal suffix missing".into()))?
            .head()
    };
    apply_to_head(&mut tx, journal, through, apply).await?;
    tx.commit().await?;
    Ok(last)
}

/// Validate recorded primary state (read-only) under the fence, append durably, then apply the domain
/// mutation and progress atomically. Neither handler can be replaced by a caller boolean.
pub async fn commit_journal_first<P, J, V, F>(
    primary: &P,
    journal: &J,
    kind: JournalKind,
    lease: SequencerLease,
    event: (Scope, DedupKey, Vec<u8>),
    validate: V,
    apply: &F,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
    V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send,
    F: for<'a> Fn(&'a mut P::ApplyTxn, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    let (scope, key, body) = event;
    // Catch-up is already committed journal work. Persist it before evaluating the
    // new request, whose refusal/cancellation must not roll that recovery back.
    let (mut tx, head, prior) = loop {
        let mut tx = primary.begin_apply(kind, scope, Some(lease)).await?;
        tx.release_writer().await?;
        let head = tx.journal_io(journal.head(scope)).await??;
        let prior = tx.journal_io(journal.find_dedup(scope, key)).await??;
        let behind = tx.head().position < head.position;
        let catchup_failure = |error| match (prior.is_some(), error) {
            (true, _) => StoreError::CommitUnknown,
            (false, StoreError::CommitUnknown) => StoreError::Unavailable,
            (false, error) => error,
        };
        apply_to_head(&mut tx, journal, head, apply)
            .await
            .map_err(catchup_failure)?;
        if !behind {
            break (tx, head, prior);
        }
        // Only earlier journal work was applied. This request is still uncommitted unless
        // its key was already present; do not report its outcome as ambiguous otherwise.
        tx.commit().await.map_err(catchup_failure)?;
        // Reacquire the fence and re-read the head: another holder may have progressed.
    };
    if let Some(entry) = prior {
        if entry.position() > tx.head().position {
            tx.release_writer()
                .await
                .map_err(|_| StoreError::CommitUnknown)?;
            apply_to_head(&mut tx, journal, entry.head(), apply)
                .await
                .map_err(|_| StoreError::CommitUnknown)?;
        }
        tx.commit().await.map_err(|_| StoreError::CommitUnknown)?;
        return Ok(AppendOutcome::Deduplicated(entry));
    }
    validate(&mut tx).await?;
    tx.release_writer().await?;
    rtk_env::failpoint!("journal.before_append").map_err(|_| StoreError::Unavailable)?;
    let position = head
        .position
        .checked_add(1)
        .ok_or_else(|| StoreError::Invalid("journal position overflow".into()))?;
    let outcome = tx
        .journal_io(journal.append_cas(scope, position, lease, head.hash, key, body))
        .await
        .map_err(|_| StoreError::CommitUnknown)??;
    rtk_env::failpoint!("journal.after_append").map_err(|_| StoreError::CommitUnknown)?;
    let committed_head = match &outcome {
        AppendOutcome::Committed(head) => *head,
        AppendOutcome::Deduplicated(entry) => entry.head(),
    };
    if committed_head.position > tx.head().position {
        apply_to_head(&mut tx, journal, committed_head, apply)
            .await
            .map_err(|_| StoreError::CommitUnknown)?;
    } else {
        tx.reacquire_writer()
            .await
            .map_err(|_| StoreError::CommitUnknown)?;
    }

    tx.commit().await.map_err(|_| StoreError::CommitUnknown)?;
    rtk_env::failpoint!("journal.after_apply").map_err(|_| StoreError::CommitUnknown)?;
    Ok(outcome)
}

pub async fn commit_authority_event<P, J, V, F>(
    primary: &P,
    journal: &J,
    lease: SequencerLease,
    event: &rtk_proto::AuthorityEvent,
    validate: V,
    apply: &F,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
    V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send,
    F: for<'a> Fn(&'a mut P::ApplyTxn, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    let body = event
        .to_body()
        .map_err(|e| StoreError::Invalid(e.to_string()))?;
    let key = event
        .dedup_key()
        .map_err(|e| StoreError::Invalid(e.to_string()))?;
    commit_journal_first(
        primary,
        journal,
        JournalKind::Authority,
        lease,
        (event.scope(), key, body),
        validate,
        apply,
    )
    .await
}

/// Evidence belongs to the request's space. The signed disclosure, when present, must agree.
/// The broker validates executor signatures, current claims and approval rights in `validate`
/// using recorded admission state, then applies its delivery machine with `apply`.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit borrowed compute pool and existing commit inputs"
)]
pub async fn commit_evidence_event<P, J, V, F>(
    primary: &P,
    journal: &J,
    space: rtk_types::SpaceId,
    lease: SequencerLease,
    event: &rtk_proto::EvidenceEvent,
    compute: std::sync::Arc<rtk_crypto::ComputePool>,
    validate: V,
    apply: &F,
) -> StoreResult<AppendOutcome>
where
    P: JournalApplier,
    J: JournalStore,
    V: for<'a> FnOnce(&'a mut P::ApplyTxn) -> ApplyFuture<'a> + Send + 'static,
    F: for<'a> Fn(&'a mut P::ApplyTxn, &'a JournalEntry) -> ApplyFuture<'a> + Sync,
{
    if let rtk_proto::EvidenceEvent::Attempt(attempt) = event
        && let Some(disclosure) = attempt.disclosure()
        && disclosure.statement.space != space
    {
        return Err(StoreError::Invalid("evidence space mismatch".into()));
    }
    if let rtk_proto::EvidenceEvent::Attempt(attempt) = event {
        let request = attempt.record().statement.request_id;
        if primary
            .state(
                JournalKind::Evidence,
                Scope::Space(space),
                crate::evidence_gap_id(request),
            )
            .await?
            .is_some()
        {
            return Err(StoreError::EvidenceGap);
        }
    }
    let body = event
        .to_body()
        .map_err(|e| StoreError::Invalid(e.to_string()))?;
    let key = event
        .dedup_key()
        .map_err(|e| StoreError::Invalid(e.to_string()))?;
    let event = event.clone();
    commit_journal_first(
        primary,
        journal,
        JournalKind::Evidence,
        lease,
        (Scope::Space(space), key, body),
        move |tx| {
            Box::pin(async move {
                verify_evidence(tx, &event, &compute).await?;
                validate(tx).await
            })
        },
        apply,
    )
    .await
}

/// Key of a device's admitted public verification key in this scope's evidence state.
/// rtk-broker records it after admission/reconciler authorization; it contains no private key.
pub fn device_key_id(device: rtk_types::DeviceId) -> DedupKey {
    let mut bytes = b"ratatoskr.store.admitted-device-key".to_vec();
    bytes.extend_from_slice(device.as_bytes());
    DedupKey(rtk_crypto::sha256(&bytes))
}
async fn verify_evidence<T: ApplyTxn>(
    tx: &mut T,
    event: &rtk_proto::EvidenceEvent,
    compute: &rtk_crypto::ComputePool,
) -> StoreResult<()> {
    use rtk_proto::EvidenceEvent;
    let (request, executor, generation) = match event {
        EvidenceEvent::Attempt(a) => (
            a.record().statement.request_id,
            a.record().statement.executor,
            (!a.standalone_disclosure()).then_some(a.record().statement.claim_generation),
        ),
        EvidenceEvent::Outcome(o) => (
            o.statement.request_id,
            o.statement.executor,
            Some(o.statement.claim_generation),
        ),
        EvidenceEvent::Reconciliation(r) => (r.statement.request_id, r.statement.reconciler, None),
        EvidenceEvent::ApprovalConsumption(_) => return Ok(()), // broker-owned E1 decision; validate checks its approval state.
    };
    if matches!(event, EvidenceEvent::Attempt(_))
        && tx.get(crate::evidence_gap_id(request)).await?.is_some()
    {
        return Err(StoreError::EvidenceGap);
    }
    let key = if let Some(generation) = generation {
        let claim = tx.claim(request).await?.ok_or(StoreError::Fenced)?;
        if matches!(event, EvidenceEvent::Attempt(_)) && claim.closed_at.is_some() {
            return Err(StoreError::Fenced);
        }
        if generation.0 == 0 || claim.generation != generation || claim.executor != executor {
            return Err(StoreError::Fenced);
        }
        // §10.2: an external contract may downgrade a registered E2 operation to E3. It cannot
        // upgrade E3 to E2, and E1 uses the broker's internal transaction protocol.
        if let EvidenceEvent::Attempt(a) = event
            && ((a.record().statement.effect_class != claim.effect_class
                && !(claim.effect_class == rtk_types::EffectClass::E2
                    && a.record().statement.effect_class == rtk_types::EffectClass::E3))
                || claim.effect_class == rtk_types::EffectClass::E1)
        {
            return Err(StoreError::Invalid(
                "attempt effect class does not match recorded claim".into(),
            ));
        }
        claim.executor_key
    } else {
        // Standalone disclosures use the admitted device key too.
        // A reconciler holds no claim, and decides about a request nobody claimed too, or whose
        // claim a restore lost (§10.2, §19).
        let bytes = tx
            .get(device_key_id(executor))
            .await?
            .ok_or(StoreError::Fenced)?;
        rtk_crypto::VerifyingKey::from_bytes(
            &bytes
                .try_into()
                .map_err(|_| StoreError::Invalid("device key length".into()))?,
        )
        .map_err(|e| StoreError::Invalid(e.to_string()))?
    };
    let event = event.clone();
    compute
        .submit(move || {
            let result = match event {
                EvidenceEvent::Attempt(a) => {
                    a.record().verify(&key).and_then(|_| match a.disclosure() {
                        Some(d) => d.verify(&key).map(|_| ()),
                        None => Ok(()),
                    })
                }
                EvidenceEvent::Outcome(o) => o.verify(&key).map(|_| ()),
                EvidenceEvent::Reconciliation(r) => r.verify(&key).map(|_| ()),
                EvidenceEvent::ApprovalConsumption(_) => Ok(()),
            };
            result.map_err(|e| StoreError::Invalid(format!("evidence signature: {e}")))
        })
        .map_err(StoreError::Compute)?
        .await
        .map_err(StoreError::Compute)?
}
