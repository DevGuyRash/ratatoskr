//! PRD §19. The journal store records the verified copy independently of the
//! history it copies. Each primary records which copy it finished processing.
use crate::wire::{decode, encode, state_key};
use crate::{BrokerError, BrokerResult, WitnessedHeads};
use rtk_proto::{DedupKey, JournalHead, Scope};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, Recovery, RecoveryId, RecoveryTarget,
    StoreError,
};

pub(crate) fn target(heads: &WitnessedHeads) -> BrokerResult<RecoveryTarget> {
    let sorted = |list: &[rtk_kt::WitnessedJournalHead]| {
        let mut result = list.iter().map(|h| h.journal_head).collect::<Vec<_>>();
        result.sort_by_key(|h| h.scope);
        result
    };
    Ok(RecoveryTarget {
        log: rtk_crypto::sha256(&encode(&(&heads.origin, &heads.log_key, &heads.policy))?),
        authority: sorted(&heads.authority),
        evidence: sorted(&heads.evidence),
    })
}

fn completion() -> DedupKey {
    state_key("finished-partner-recovery", &[])
}

/// A snapshot to compare again after locking the deployment. A different
/// primary backup can have finished a different return, or none yet.
pub(crate) struct Start {
    pub(crate) note: Option<WitnessedHeads>,
    record: Option<Recovery>,
    completed: Option<RecoveryId>,
}

impl Start {
    pub(crate) async fn read(
        primary: &impl JournalApplier,
        evidence: &impl JournalStore,
    ) -> BrokerResult<Self> {
        let record = evidence.recovery().await?;
        if record.as_ref().is_some_and(|r| !r.whole) {
            return Err(unfinished());
        }
        let completed = primary
            .state(JournalKind::Evidence, Scope::Deployment, completion())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?;
        if record.is_none() && completed.is_some() {
            return Err(BrokerError::Config("the primary records a recovery missing from the journals. Never use an older journal image with a newer database. After journal loss make a new verified copy into empty stores".into()));
        }
        Ok(Self {
            note: None,
            record,
            completed,
        })
    }

    pub(crate) fn pending(&self) -> bool {
        self.record
            .as_ref()
            .is_some_and(|r| Some(r.id) != self.completed)
    }

    pub(crate) fn heads(&self, kind: JournalKind) -> &[JournalHead] {
        match &self.record {
            None => &[],
            Some(r) => match kind {
                JournalKind::Authority => &r.target.authority,
                JournalKind::Evidence => &r.target.evidence,
            },
        }
    }

    pub(crate) fn frontier(&self, scope: Scope) -> u64 {
        let heads = self.heads(JournalKind::Evidence);
        heads
            .binary_search_by_key(&scope, |h| h.scope)
            .map_or(0, |i| heads[i].position)
    }

    async fn check(
        &self,
        evidence: &impl JournalStore,
        completed: Option<Vec<u8>>,
    ) -> BrokerResult<()> {
        if evidence.recovery().await? != self.record
            || completed.as_deref().map(decode::<RecoveryId>).transpose()? != self.completed
        {
            return Err(StoreError::Fenced.into());
        }
        Ok(())
    }

    pub(crate) async fn mark(
        &self,
        primary: &impl JournalApplier,
        evidence: &impl JournalStore,
        space: rtk_types::SpaceId,
        witness: Option<u64>,
        frontier: Option<u64>,
    ) -> BrokerResult<()> {
        let (mut tx, completed) = primary.begin_gap_mark(space, completion()).await?;
        self.check(evidence, completed).await?;
        rtk_store::mark_locked_gaps(&mut tx, rtk_types::Timestamp::UNIX_EPOCH, witness, frontier)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Complete only after every mark has been journaled and applied. An ordinary
    /// start must also exclude a return that began while it inspected the stores.
    pub(crate) async fn check_start(
        &self,
        primary: &impl JournalApplier,
        evidence: &impl JournalStore,
        serving: bool,
    ) -> BrokerResult<()> {
        let mut tx = primary
            .begin_apply(JournalKind::Evidence, Scope::Deployment, None)
            .await?;
        self.check(evidence, tx.get(completion()).await?).await?;
        if serving
            && let Some(record) = &self.record
            && self.pending()
        {
            tx.put(completion(), encode(&record.id)?).await?;
            tx.commit().await?;
        }
        Ok(())
    }
}

pub(crate) fn unfinished() -> BrokerError {
    BrokerError::Config("a return from a partner began to fill these journals and did not finish. Nothing is served. Repeat the verified import with the same target on the machine that began it, using `rtkd server resume --dir DIR --original-is-gone` with --from-peer or --from-mirror, or `rtk-broker --recover-journals` or `--import-journals`. Otherwise preserve these stores and make a new verified copy into empty stores. Never pair an older journal image with a newer database".into())
}

/// Marks are evidence, and a cluster lets nobody write evidence without its majority (§18.3).
pub(crate) fn needs_majority(requests: usize) -> BrokerError {
    BrokerError::Config(format!(
        "this return from a partner leaves {requests} requests with an uncertain outcome, listed in partner-gaps.txt. Their marks need the majority of the cluster, which a member cannot reach before it serves. Nothing is served and nothing is lost, and the start can be repeated, but this version cannot finish such a return in a cluster. Keep every member off, and keep the primary, both journals, this directory and each member's latest Raft state"
    ))
}
