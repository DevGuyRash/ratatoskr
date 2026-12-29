//! Restore decisions from observed chains and recorded claims (§19). Witness verification and
//! durable witness-head custody are owned by rtk-kt; the broker supplies its last verified head.
use crate::{JournalKind, JournalStore, Qualification, SeqClaim};
use rtk_proto::{JournalHead, Scope, verify_chain};
use rtk_types::{EffectClass, RequestId, Timestamp, UnknownReason};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreFailure {
    Unavailable,
    HashChainGap,
    /// This object of the journal was not written by the broker, or not for its place.
    Forged(String),
    BehindWitness,
    LocalOnly,
}

/// Created only by inspection; callers cannot assert that a chain is complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalHealth {
    head: Option<JournalHead>,
    verified_witness: Option<u64>,
    failures: Vec<RestoreFailure>,
}
impl JournalHealth {
    pub fn unavailable() -> Self {
        Self {
            head: None,
            verified_witness: None,
            failures: vec![RestoreFailure::Unavailable],
        }
    }
    /// The health of a journal whose read failed with `error`.
    pub fn unreadable(error: &crate::StoreError) -> Self {
        Self {
            head: None,
            verified_witness: None,
            failures: vec![match error {
                crate::StoreError::Forged(object) => RestoreFailure::Forged(object.clone()),
                _ => RestoreFailure::Unavailable,
            }],
        }
    }
    /// The verified prefix remains usable even when the suffix is broken.
    pub fn verified_witness(&self) -> Option<u64> {
        self.verified_witness
    }
    pub fn complete(&self) -> bool {
        self.failures.is_empty()
    }
    pub fn head(&self) -> Option<JournalHead> {
        self.head
    }
    pub fn failures(&self) -> &[RestoreFailure] {
        &self.failures
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceGap {
    pub request_id: RequestId,
    pub outcome: rtk_types::Outcome,
}
impl EvidenceGap {
    pub fn new(request_id: RequestId) -> Self {
        Self {
            request_id,
            outcome: rtk_types::Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap),
            },
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreDecision {
    Serve,
    FailClosed {
        failures: Vec<(JournalKind, RestoreFailure)>,
        evidence_gaps: Vec<EvidenceGap>,
    },
}

impl RestoreDecision {
    /// Whether only the execution evidence is in doubt (§19 step 4): the authority journal is
    /// complete, and the evidence journal is whole as far as it goes and has no independent store
    /// that could show that it goes to the end. Then ordinary messages flow, and only authority
    /// events and E2/E3 work are gated. In every other case nothing but reads is served (step 3):
    /// without a complete authority journal, whoever was removed after the backup is back.
    pub fn evidence_gap_only(&self) -> bool {
        matches!(self, Self::FailClosed { failures, .. } if !failures.is_empty() && failures.iter().all(|failure| *failure == (JournalKind::Evidence, RestoreFailure::LocalOnly)))
    }

    /// Whether the journals are whole as far as they go, and only lack an independent store that
    /// could show that they go to the end. A broker inside its owner's own daemon then lets
    /// messages flow (§5.1).
    pub fn local_only(&self) -> bool {
        matches!(self, Self::FailClosed { failures, .. } if !failures.is_empty() && failures.iter().all(|(_, f)| *f == RestoreFailure::LocalOnly))
    }

    /// Refusal for fresh authority and E2/E3 work; ordinary operations remain available where
    /// [`Self::evidence_gap_only`] holds. Unprovable history, including a restore without an
    /// independent store, is `outcome-unknown: evidence-gap` (spec 03 §8). Only an actual journal outage is
    /// `journal-unavailable`.
    pub fn refusal(&self) -> Option<rtk_types::Outcome> {
        match self {
            Self::Serve => None,
            Self::FailClosed { failures, .. } => Some(
                if failures
                    .iter()
                    .any(|(_, f)| *f == RestoreFailure::Unavailable)
                {
                    rtk_types::Outcome::JournalUnavailable
                } else {
                    rtk_types::Outcome::OutcomeUnknown {
                        reason: Some(UnknownReason::EvidenceGap),
                    }
                },
            ),
        }
    }
}

/// Durable primary-store restore gate. The driver records its decision on every primary
/// shard before serving; service-level gates use the same decision.
/// Changing it serializes with live transactions; clones and reopened stores see the same gate.
/// Only the operator's restore/reconciliation driver may record `Serve`, after inspecting and
/// replaying both journals. Per-request evidence-gap marks still require reconciliation.
pub trait RestoreStore: crate::PrimaryStore {
    fn set_restore_decision(
        &self,
        decision: &RestoreDecision,
    ) -> impl std::future::Future<Output = crate::StoreResult<()>> + Send;
    /// Gates authority and E2/E3 work. This outcome alone does not identify the gate level:
    /// a gap in the execution evidence alone still permits ordinary sends and E1. On every startup, the restore
    /// driver must inspect/replay the journals and record the resulting `RestoreDecision`
    /// before serving. Service dispatch/admission/link/webhook/bridge/notice gates use that
    /// decision's `evidence_gap_only()` distinction, not the refusal alone (§19 steps 3 and 4).
    fn restore_refusal(
        &self,
    ) -> impl std::future::Future<Output = crate::StoreResult<Option<rtk_types::Outcome>>> + Send;
}

/// Decode the closed database representation, never treating corrupt state as permission.
pub fn restore_refusal_from_record(
    value: Option<&str>,
) -> crate::StoreResult<Option<rtk_types::Outcome>> {
    match value {
        None => Ok(None),
        Some("journal-unavailable") => Ok(Some(rtk_types::Outcome::JournalUnavailable)),
        Some("outcome-unknown: evidence-gap") => Ok(Some(rtk_types::Outcome::OutcomeUnknown {
            reason: Some(UnknownReason::EvidenceGap),
        })),
        Some(_) => Err(crate::StoreError::Invalid("invalid restore gate".into())),
    }
}

/// Verify from genesis in bounded pages, including the exact witnessed hash even when the
/// current head is later. An empty or shortened suffix cannot prove a nonempty head complete.
pub async fn inspect_journal<J: JournalStore>(
    journal: &J,
    scope: Scope,
    applied_through: u64,
    witnessed_head: Option<JournalHead>,
) -> JournalHealth {
    let head = match journal.head(scope).await {
        Ok(h) => h,
        Err(error) => return JournalHealth::unreadable(&error),
    };
    let mut failures = Vec::new();
    if head.scope != scope || applied_through > head.position {
        failures.push(RestoreFailure::HashChainGap);
    }
    if let Some(w) = witnessed_head
        && (w.scope != scope || w.position > head.position || w.generation > head.generation)
    {
        failures.push(RestoreFailure::BehindWitness);
    }
    let mut current = JournalHead::genesis(scope);
    let mut witnessed = witnessed_head
        .is_none_or(|w| w.position == 0 && w.hash == current.hash && w.scope == scope);
    while current.position < head.position {
        let entries = match journal.read_from(scope, current.position + 1, 128).await {
            Ok(e) => e,
            Err(crate::StoreError::Unavailable) => {
                failures.push(RestoreFailure::Unavailable);
                break;
            }
            Err(crate::StoreError::Forged(object)) => {
                failures.push(RestoreFailure::Forged(object));
                break;
            }
            Err(_) => {
                failures.push(RestoreFailure::HashChainGap);
                break;
            }
        };
        let before = current.position;
        for entry in entries.iter().take_while(|e| e.position() <= head.position) {
            // A checkpoint also fences the very next entry, even when the
            // current head has since advanced to a still higher generation.
            if witnessed_head.is_some_and(|w| {
                w.position == current.position && entry.generation() < w.generation
            }) {
                witnessed = false;
            }
            match verify_chain(&current, std::slice::from_ref(entry)) {
                Ok(next) => current = next,
                Err(_) => {
                    failures.push(RestoreFailure::HashChainGap);
                    break;
                }
            }
            if let Some(w) = witnessed_head
                && current.position == w.position
            {
                witnessed = current.hash == w.hash && current.generation <= w.generation;
            }
        }
        if current.position == before || failures.contains(&RestoreFailure::HashChainGap) {
            break;
        }
    }
    if !failures.contains(&RestoreFailure::Unavailable)
        && (current.position != head.position
            || current.hash != head.hash
            || current.generation > head.generation
            || (!witnessed && !failures.contains(&RestoreFailure::BehindWitness)))
    {
        failures.push(RestoreFailure::HashChainGap);
    }
    failures.dedup();
    JournalHealth {
        head: Some(head),
        verified_witness: witnessed_head
            .filter(|_| witnessed)
            .map(|head| head.position),
        failures,
    }
}

/// Returns every affected journal and its reason; cursor reads remain available to the broker.
pub fn decide_restore(
    authority: &JournalHealth,
    evidence: &JournalHealth,
    authority_qualification: Qualification,
    evidence_qualification: Qualification,
    evidence_gaps: Vec<EvidenceGap>,
) -> RestoreDecision {
    let mut failures = Vec::new();
    for (kind, health, qualification) in [
        (JournalKind::Authority, authority, authority_qualification),
        (JournalKind::Evidence, evidence, evidence_qualification),
    ] {
        failures.extend(health.failures.iter().cloned().map(|f| (kind, f)));
        if qualification == Qualification::LocalOnly {
            failures.push((kind, RestoreFailure::LocalOnly));
        }
    }
    if failures.is_empty() {
        RestoreDecision::Serve
    } else {
        RestoreDecision::FailClosed {
            failures,
            evidence_gaps,
        }
    }
}

/// Every E2/E3 request that remained claimable at or after the last witness is ambiguous
/// when the suffix is incomplete. A surviving outcome cannot rule out a later lost attempt.
/// In particular an older still-open claim is included; only a request closed before the
/// witness can be excluded using the primary's recorded state (INV-RST-5).
pub fn evidence_gap_requests(claims: &[SeqClaim], since: Timestamp) -> BTreeSet<RequestId> {
    claims
        .iter()
        .filter(|c| c.effect_class != EffectClass::E1 && c.closed_at.is_none_or(|t| t >= since))
        .map(|c| c.request)
        .collect()
}

pub fn evidence_gap_id(request: RequestId) -> crate::DedupKey {
    let mut bytes = b"ratatoskr.store.evidence-gap".to_vec();
    bytes.extend_from_slice(request.as_bytes());
    crate::DedupKey(rtk_crypto::sha256(&bytes))
}
/// Persists every unprovable candidate from actual primary claims of a space whose evidence the
/// caller could not show complete. Whoever inspected the journal decides that: only it knows how
/// far the primary had applied it and what its witnesses hold. Attempt submission checks
/// these marks; a broker's authorized reconciliation handler clears them after resolution.
pub async fn mark_evidence_gaps<P: crate::JournalApplier>(
    primary: &P,
    space: rtk_types::SpaceId,
    since: Timestamp,
) -> crate::StoreResult<Vec<EvidenceGap>> {
    mark_since(primary, space, since, None).await
}

/// Register written under the space fence when a request becomes terminal.
/// Its value is the evidence journal position observed at or after closure, as big-endian u64.
pub fn closed_after_id(request: RequestId) -> crate::DedupKey {
    let mut bytes = b"ratatoskr.store.closed-after".to_vec();
    bytes.extend_from_slice(request.as_bytes());
    crate::DedupKey(rtk_crypto::sha256(&bytes))
}

/// A late cosignature does not move a journal boundary. Only exclude a
/// terminal request when closure is known to precede a verified entry.
pub async fn mark_witnessed_gaps<P: crate::JournalApplier>(
    primary: &P,
    space: rtk_types::SpaceId,
    witness: Option<u64>,
) -> crate::StoreResult<Vec<EvidenceGap>> {
    mark_since(primary, space, Timestamp::UNIX_EPOCH, witness).await
}

async fn mark_since<P: crate::JournalApplier>(
    primary: &P,
    space: rtk_types::SpaceId,
    since: Timestamp,
    witness: Option<u64>,
) -> crate::StoreResult<Vec<EvidenceGap>> {
    use crate::ApplyTxn;
    let scope = Scope::Space(space);
    let mut tx = primary
        .begin_apply(JournalKind::Evidence, scope, None)
        .await?;
    let gaps = mark_locked_gaps(&mut tx, since, witness, None).await?;
    tx.commit().await?;
    Ok(gaps)
}

/// A later reconciliation settles this loss even on an older primary. A later
/// journaled gap still stands, and an independent new failure gets its own scan.
pub async fn mark_locked_gaps(
    tx: &mut impl crate::ApplyTxn,
    since: Timestamp,
    witness: Option<u64>,
    recovered_through: Option<u64>,
) -> crate::StoreResult<Vec<EvidenceGap>> {
    let claims = tx.claims().await?;
    let mut candidates = evidence_gap_requests(&claims, since);
    if let Some(position) = witness {
        for claim in claims.iter().filter(|c| c.closed_at.is_some()) {
            if let Some(bytes) = tx
                .get_sequenced(crate::StateTable::Registers, closed_after_id(claim.request))
                .await?
                && let Ok(raw) = <[u8; 8]>::try_from(bytes)
                && u64::from_be_bytes(raw) < position
            {
                candidates.remove(&claim.request);
            }
        }
    }
    if let Some(frontier) = recovered_through {
        for claim in &claims {
            if candidates.contains(&claim.request)
                && let Some(bytes) = tx.get(reconciled_at(claim.request)).await?
            {
                let raw = bytes
                    .try_into()
                    .map_err(|_| crate::StoreError::Invalid("reconciliation position".into()))?;
                if u64::from_be_bytes(raw) > frontier {
                    candidates.remove(&claim.request);
                }
            }
        }
    }
    let gaps: Vec<_> = candidates.into_iter().map(EvidenceGap::new).collect();
    record_gaps(tx, &gaps, GapSource::Primary).await?;
    Ok(gaps)
}

/// A failed inspection can only mark the primary. Once replay has applied a
/// journal entry for the request, a narrower or repeated inspection cannot
/// undo that mark or require another append. Only reconciliation clears it.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum GapSource {
    Primary,
    Journal,
}

// The point keys checked by executors are hashes. Keep their request IDs in
// the same transaction for restore reports, even on a backup without the claim.
fn gap_index() -> crate::DedupKey {
    crate::DedupKey(rtk_crypto::sha256(b"ratatoskr.store.evidence-gaps"))
}

fn read_index(bytes: Option<Vec<u8>>) -> crate::StoreResult<BTreeMap<RequestId, GapSource>> {
    let Some(bytes) = bytes else {
        return Ok(BTreeMap::new());
    };
    rtk_codec::from_slice_with_limits(
        &bytes,
        rtk_codec::Limits {
            max_size: bytes.len(),
            max_seq_len: bytes.len(),
            ..rtk_codec::Limits::DEFAULT
        },
    )
    .map_err(|e| crate::StoreError::Invalid(e.to_string()))
}

pub async fn evidence_marks<P: crate::JournalApplier>(
    primary: &P,
    space: rtk_types::SpaceId,
) -> crate::StoreResult<BTreeMap<RequestId, GapSource>> {
    read_index(
        primary
            .state(JournalKind::Evidence, Scope::Space(space), gap_index())
            .await?,
    )
}

async fn save_index(
    tx: &mut impl crate::ApplyTxn,
    index: &BTreeMap<RequestId, GapSource>,
) -> crate::StoreResult<()> {
    let bytes = rtk_codec::to_vec(index).map_err(|e| crate::StoreError::Invalid(e.to_string()))?;
    tx.put(gap_index(), bytes).await
}

async fn record_gaps(
    tx: &mut impl crate::ApplyTxn,
    gaps: &[EvidenceGap],
    source: GapSource,
) -> crate::StoreResult<()> {
    if gaps.is_empty() {
        return Ok(());
    }
    let mut index = read_index(tx.get(gap_index()).await?)?;
    let mut marks = BTreeMap::new();
    for gap in gaps {
        let current = index.entry(gap.request_id).or_insert(source);
        if source == GapSource::Journal {
            *current = source;
        }
        marks.insert(
            evidence_gap_id(gap.request_id),
            gap.outcome.to_string().into_bytes(),
        );
    }
    tx.put_many(marks).await?;
    save_index(tx, &index).await
}

/// Project a committed §19 gap batch alongside its applied position.
pub async fn apply_evidence_gaps(
    tx: &mut impl crate::ApplyTxn,
    requests: &[RequestId],
) -> crate::StoreResult<()> {
    let gaps: Vec<_> = requests.iter().copied().map(EvidenceGap::new).collect();
    record_gaps(tx, &gaps, GapSource::Journal).await
}

fn reconciled_at(request: RequestId) -> crate::DedupKey {
    let mut bytes = b"ratatoskr.store.reconciled-at".to_vec();
    bytes.extend_from_slice(request.as_bytes());
    crate::DedupKey(rtk_crypto::sha256(&bytes))
}

/// Project an authorized reconciliation in journal order.
pub async fn clear_evidence_gap(
    tx: &mut impl crate::ApplyTxn,
    request: RequestId,
) -> crate::StoreResult<()> {
    let mut index = read_index(tx.get(gap_index()).await?)?;
    if index.remove(&request).is_some() {
        save_index(tx, &index).await?;
    }
    let position = tx
        .head()
        .position
        .checked_add(1)
        .ok_or(crate::StoreError::Fenced)?;
    tx.put(reconciled_at(request), position.to_be_bytes().to_vec())
        .await?;
    tx.delete(evidence_gap_id(request)).await
}
