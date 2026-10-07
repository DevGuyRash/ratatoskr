//! Pure restore decision and journal replay helpers (§19).

use std::collections::BTreeSet;

use rtk_proto::{EvidenceEvent, JournalEntry, JournalHead, Scope, verify_chain};
use rtk_types::{RequestId, UnknownReason};

use crate::{JournalApplier, JournalStore, Qualification, StoreError, StoreResult};

/// A journal's observed state at restore time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalHealth {
    /// Whether the store answered the inspection.
    pub available: bool,
    /// Whether the entries form a complete chain from the supplied applied head.
    pub chain_complete: bool,
    /// Current store head, when available.
    pub head: Option<JournalHead>,
    /// Last witness-co-signed head, when one exists.
    pub witnessed_head: Option<JournalHead>,
}

impl JournalHealth {
    /// An unavailable journal health value.
    pub const fn unavailable() -> Self {
        Self {
            available: false,
            chain_complete: false,
            head: None,
            witnessed_head: None,
        }
    }

    /// Whether the head is at least the witnessed head in position and generation.
    pub fn reaches_witness(&self) -> bool {
        match (self.head, self.witnessed_head) {
            (_, None) => true,
            (Some(head), Some(witness)) => {
                head.scope == witness.scope
                    && head.position >= witness.position
                    && head.generation >= witness.generation
                    && (head.position != witness.position || head.hash == witness.hash)
            }
            _ => false,
        }
    }

    /// Complete means available, chain intact, and head at or beyond the last witness.
    pub fn complete(&self) -> bool {
        self.available && self.chain_complete && self.reaches_witness()
    }
}

/// The reason a restore is fail-closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreFailure {
    /// The authority journal cannot prove current authority state.
    AuthorityIncomplete,
    /// The evidence journal cannot prove E2/E3 outcomes.
    EvidenceIncomplete,
    /// A journal is local-only and therefore cannot qualify as independent.
    LocalOnly,
    /// A journal's hash chain or witnessed head is invalid.
    JournalGap,
}

/// A request/effect marked ambiguous because evidence after the last witness cannot be proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceGap {
    /// Request whose effect must not be silently retried.
    pub request_id: RequestId,
    /// Exact typed outcome required by the protocol.
    pub outcome: rtk_types::Outcome,
}

impl EvidenceGap {
    /// Creates an evidence-gap mark.
    pub fn new(request_id: RequestId) -> Self {
        Self {
            request_id,
            outcome: rtk_types::Outcome::OutcomeUnknown {
                reason: Some(UnknownReason::EvidenceGap),
            },
        }
    }
}

/// The pure output of the restore decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestoreDecision {
    /// Both journals are complete and serving may begin.
    Serve,
    /// Cursor reads may continue, but all authority and dispatch/effect paths fail closed.
    FailClosed {
        /// Why serving is refused.
        failure: RestoreFailure,
        /// Evidence-gap marks, when the evidence journal was incomplete.
        evidence_gaps: Vec<EvidenceGap>,
    },
}

/// Full restore result, including both journal health values and the decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// Authority journal health.
    pub authority: JournalHealth,
    /// Evidence journal health.
    pub evidence: JournalHealth,
    /// Local-only qualification of authority journal.
    pub authority_qualification: Qualification,
    /// Local-only qualification of evidence journal.
    pub evidence_qualification: Qualification,
    /// Decision.
    pub decision: RestoreDecision,
}

/// Inspects a journal's entries from `applied_through` through its current head.
#[allow(async_fn_in_trait)]
pub async fn inspect_journal<J: JournalStore>(
    journal: &J,
    scope: Scope,
    applied_through: u64,
    witnessed_head: Option<JournalHead>,
) -> JournalHealth {
    let head = match journal.head(scope).await {
        Ok(head) => head,
        Err(_) => return JournalHealth::unavailable(),
    };
    let entries = match journal
        .read_from(scope, applied_through.saturating_add(1), usize::MAX)
        .await
    {
        Ok(entries) => entries,
        Err(_) => {
            return JournalHealth {
                available: true,
                chain_complete: false,
                head: Some(head),
                witnessed_head,
            };
        }
    };
    // The backend head itself is the anchor for a read; verify the returned suffix starting from
    // the first entry's predecessor where possible. Empty suffixes are complete.
    let chain_complete = if entries.is_empty() {
        true
    } else {
        let start = if applied_through == 0 {
            JournalHead::genesis(scope)
        } else {
            match journal.read_from(scope, applied_through, 1).await {
                Ok(previous) => previous
                    .first()
                    .map(JournalEntry::head)
                    .unwrap_or_else(|| JournalHead::genesis(scope)),
                Err(_) => JournalHead::genesis(scope),
            }
        };
        verify_chain(&start, &entries).is_ok()
    };
    JournalHealth {
        available: true,
        chain_complete,
        head: Some(head),
        witnessed_head,
    }
}

/// Pure restore decision. Journal health is an input so the harness can replay it without I/O.
pub fn decide_restore(
    authority: &JournalHealth,
    evidence: &JournalHealth,
    authority_qualification: Qualification,
    evidence_qualification: Qualification,
    evidence_gaps: Vec<EvidenceGap>,
) -> RestoreDecision {
    if !matches!(authority_qualification, Qualification::Independent { .. })
        || !matches!(evidence_qualification, Qualification::Independent { .. })
    {
        return RestoreDecision::FailClosed {
            failure: RestoreFailure::LocalOnly,
            evidence_gaps,
        };
    }
    if !authority.complete() {
        return RestoreDecision::FailClosed {
            failure: if !authority.available || !authority.reaches_witness() {
                RestoreFailure::AuthorityIncomplete
            } else {
                RestoreFailure::JournalGap
            },
            evidence_gaps,
        };
    }
    if !evidence.complete() {
        return RestoreDecision::FailClosed {
            failure: if !evidence.available || !evidence.reaches_witness() {
                RestoreFailure::EvidenceIncomplete
            } else {
                RestoreFailure::JournalGap
            },
            evidence_gaps,
        };
    }
    RestoreDecision::Serve
}

/// Replays every journal entry after the primary's applied-through mark before serving.
#[allow(async_fn_in_trait)]
pub async fn replay_journal<P, J>(primary: &P, journal: &J, scope: Scope) -> StoreResult<()>
where
    P: JournalApplier,
    J: JournalStore,
{
    let applied = primary.applied_through(scope).await?;
    let head = journal.head(scope).await?;
    if applied >= head.position {
        return Ok(());
    }
    let entries = journal
        .read_from(scope, applied.saturating_add(1), usize::MAX)
        .await?;
    let start = if applied == 0 {
        JournalHead::genesis(scope)
    } else {
        let previous = journal.read_from(scope, applied, 1).await?;
        previous
            .first()
            .map(JournalEntry::head)
            .ok_or_else(|| StoreError::Invalid("journal replay predecessor missing".to_owned()))?
    };
    let replay_head = verify_chain(&start, &entries)
        .map_err(|e| StoreError::Invalid(format!("journal replay: {e}")))?;
    if replay_head.position != head.position || replay_head.hash != head.hash {
        return Err(StoreError::Invalid(
            "journal replay head mismatch".to_owned(),
        ));
    }
    for entry in entries {
        primary.apply_journal_entry(&entry).await?;
    }
    Ok(())
}

/// Extracts request IDs from evidence entries after a witnessed position. Corrupt entries are
/// ignored here; the surrounding restore decision remains fail-closed and reports the gap.
pub fn evidence_gap_requests(entries: &[JournalEntry]) -> BTreeSet<RequestId> {
    let mut requests = BTreeSet::new();
    for entry in entries {
        let Ok(event) = EvidenceEvent::from_body(entry.body()) else {
            continue;
        };
        match event {
            EvidenceEvent::Attempt(attempt) => {
                requests.insert(attempt.record().statement.request_id);
            }
            EvidenceEvent::Outcome(outcome) => {
                requests.insert(outcome.statement.request_id);
            }
            EvidenceEvent::Reconciliation(reconciliation) => {
                requests.insert(reconciliation.statement.request_id);
            }
            EvidenceEvent::ApprovalConsumption(approval) => {
                requests.insert(approval.request_id);
            }
        }
    }
    requests.into_iter().collect()
}
