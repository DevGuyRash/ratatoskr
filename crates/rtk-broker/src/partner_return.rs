//! PRD §19. The journal store records the verified copy independently of the
//! history it copies. Each primary records which copy it finished processing.
use std::sync::Arc;
use std::time::Duration;

use crate::context::Shared;
use crate::journal::{ServingMode, Unjournaled};
use crate::wire::{decode, encode, state_key};
use crate::{BrokerError, BrokerResult, WitnessedHeads};
use rtk_env::log::{Step, note};
use rtk_proto::{DedupKey, JournalHead, Scope};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore, Recovery, RecoveryId,
    RecoveryTarget, RestoreFailure, StoreError,
};
use rtk_types::Outcome;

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
    record: Result<Option<Recovery>, RestoreFailure>,
    completed: Option<RecoveryId>,
}

impl Start {
    pub(crate) async fn read(
        primary: &impl JournalApplier,
        evidence: &impl JournalStore,
    ) -> BrokerResult<Self> {
        let completed = primary
            .state(JournalKind::Evidence, Scope::Deployment, completion())
            .await?
            .as_deref()
            .map(decode)
            .transpose()?;
        let record = match evidence.recovery().await {
            Ok(Some(record)) if !record.whole => return Err(unfinished()),
            Ok(None) if completed.is_some() => Err(RestoreFailure::MissingRecovery(
                "recovery/head: the primary records a recovery missing from the journals. Never use an older journal image with a newer database. After journal loss make a new verified copy into empty stores",
            )),
            Err(StoreError::Forged(object)) => Err(RestoreFailure::Forged(object)),
            Err(_) => Err(RestoreFailure::UnavailableObject("recovery/head")),
            Ok(record) => Ok(record),
        };
        Ok(Self {
            note: None,
            record,
            completed,
        })
    }

    pub(crate) fn failure(&self) -> Option<&RestoreFailure> {
        self.record.as_ref().err()
    }

    /// Only ordinary startup can journal outstanding marks and retire the
    /// local recovery note. A successor must never sign the intermediate head.
    pub(crate) fn require_finished(&self, directory: Option<&std::path::Path>) -> BrokerResult<()> {
        if self.pending().is_some()
            || directory
                .map(|dir| dir.join(crate::mirror::PENDING).try_exists())
                .transpose()
                .map_err(|e| BrokerError::Config(e.to_string()))?
                .unwrap_or(false)
        {
            return Err(crate::succession::HistoryGap::PartnerReturn.into());
        }
        if self.failure().is_some() {
            return Err(BrokerError::refused(rtk_types::Outcome::JournalUnavailable));
        }
        Ok(())
    }

    pub(crate) fn pending(&self) -> Option<&Recovery> {
        self.record
            .as_ref()
            .ok()?
            .as_ref()
            .filter(|r| Some(r.id) != self.completed)
    }

    /// Whether another member of the cluster finished this return since [`Self::read`]. Nothing is
    /// pending then.
    async fn finished_elsewhere(&mut self, primary: &impl JournalApplier) -> BrokerResult<bool> {
        let Some(id) = self.pending().map(|record| record.id) else {
            return Ok(false);
        };
        let completed = primary
            .state(JournalKind::Evidence, Scope::Deployment, completion())
            .await?
            .as_deref()
            .map(decode::<RecoveryId>)
            .transpose()?;
        if completed != Some(id) {
            return Ok(false);
        }
        self.completed = completed;
        Ok(true)
    }

    pub(crate) fn boundary(&self, step: &str) -> BrokerResult<()> {
        if let Some(record) = self.pending() {
            let id = data_encoding::HEXLOWER.encode(&record.id.0);
            crate::mirror::boundary(&format!("{step}.{id}"))?;
        }
        Ok(())
    }

    pub(crate) fn heads(&self, kind: JournalKind) -> &[JournalHead] {
        let Some(record) = self.pending() else {
            return &[];
        };
        match kind {
            JournalKind::Authority => &record.target.authority,
            JournalKind::Evidence => &record.target.evidence,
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
        // Without a readable record we can only mark gaps and serve reads.
        // Still exclude a competing completion under the primary lock.
        if completed.as_deref().map(decode::<RecoveryId>).transpose()? != self.completed
            || matches!(&self.record, Ok(record) if evidence.recovery().await? != *record)
        {
            return Err(BrokerError::RecoveryFenced);
        }
        Ok(())
    }

    pub(crate) async fn mark(
        &self,
        primary: &impl JournalApplier,
        evidence: &impl JournalStore,
        space: rtk_types::SpaceId,
        witness: Option<u64>,
    ) -> BrokerResult<()> {
        let (mut tx, completed) = primary.begin_gap_mark(space, completion()).await?;
        self.check(evidence, completed).await?;
        let frontier = self.pending().map(|_| self.frontier(Scope::Space(space)));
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
        finish: bool,
    ) -> BrokerResult<()> {
        let mut tx = primary
            .begin_apply(JournalKind::Evidence, Scope::Deployment, None)
            .await?;
        self.check(evidence, tx.get(completion()).await?).await?;
        if finish && let Some(record) = self.pending() {
            tx.put(completion(), encode(&record.id)?).await?;
            tx.commit().await?;
        }
        Ok(())
    }
}

pub(crate) fn unfinished() -> BrokerError {
    BrokerError::Config("a return from a partner began to fill these journals and did not finish. Nothing is served. Repeat the verified import with the same target on the machine that began it, using `rtkd server resume --dir DIR --original-is-gone` with --from-peer or --from-mirror, or `rtk-broker --recover-journals` or `--import-journals`. Otherwise preserve these stores and make a new verified copy into empty stores. Never pair an older journal image with a newer database".into())
}

/// How often a member asks again for what only the majority grants.
const AGAIN: Duration = Duration::from_millis(250);

/// Take this broker's generation, journal the `marks` that the return left and record it as
/// finished, before anything is served (§19 step 4). `marks` is `None` for a broker that owes none.
///
/// Marks are evidence, and a cluster lets nobody write evidence without its majority (§18.3). So
/// when there are some, its members reach each other first, for their agreement alone, and each
/// waits until the majority lets it write or another member has finished the return.
pub(crate) async fn finish<P, J>(
    shared: &Arc<Shared<P, J>>,
    recovery: &mut Start,
    restored: bool,
    mut marks: Option<Unjournaled>,
    peers: &mut Option<tokio::net::TcpListener>,
) -> BrokerResult<(bool, Option<JournalHead>)>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let serving = shared.journals.mode() == ServingMode::Serving;
    let (primary, evidence) = (&shared.journals.primary, &shared.journals.evidence);
    let waits = shared.leases.is_cluster() && marks.as_ref().is_some_and(|all| !all.is_empty());
    if waits && let Some(listener) = peers.take() {
        crate::federation::link_members(shared, listener);
        note!(
            Refused,
            Step::Broker,
            "requests of a return need marks, so nothing is served until the cluster has its majority",
            spaces = marks.as_ref().map_or(0, |all| all.len())
        );
    }
    // A delayed starter should discover another member's completion before taking its generation.
    // Check again after journaling marks.
    recovery.check_start(primary, evidence, false).await?;
    let mut generation = None;
    loop {
        if waits && marks.is_some() && recovery.finished_elsewhere(primary).await? {
            marks = None;
        }
        match journal(shared, restored, marks.as_ref(), &mut generation).await {
            // Without its majority, or while another member holds a space.
            Err(BrokerError::Refused(
                Outcome::Fenced | Outcome::Overloaded | Outcome::TargetUnavailable,
            )) if waits => tokio::time::sleep(AGAIN).await,
            Err(error) => return Err(error),
            Ok(()) => match recovery.check_start(primary, evidence, serving).await {
                // Two members journaled the same marks, and the other one was first to say so.
                Err(BrokerError::RecoveryFenced) if waits && marks.is_some() => {
                    if !recovery.finished_elsewhere(primary).await? {
                        return Err(BrokerError::RecoveryFenced);
                    }
                    marks = None;
                }
                Err(error) => return Err(error),
                Ok(()) => break,
            },
        }
    }
    if recovery.pending().is_some() && serving {
        crate::mirror::boundary("completed")?;
    }
    Ok(generation.unwrap_or((false, None)))
}

/// One attempt. The `generation` that it takes stands for the next one too.
async fn journal<P, J>(
    shared: &Arc<Shared<P, J>>,
    restored: bool,
    marks: Option<&Unjournaled>,
    generation: &mut Option<(bool, Option<JournalHead>)>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if generation.is_none() {
        let taken = crate::tenure::begin(shared, restored).await?;
        // What is owed here waits for the majority. A broker that owes nothing serves, and takes
        // its generation when there is one.
        if !taken.0 && marks.is_some_and(|all| !all.is_empty()) {
            return Err(BrokerError::refused(Outcome::Fenced));
        }
        *generation = Some(taken);
    }
    let Some(marks) = marks else {
        return Ok(());
    };
    crate::mirror::boundary("reported")?;
    for (space, (position, requests)) in marks {
        let owned = crate::space::acquire_space_lease(shared, *space).await?;
        shared
            .journals
            .journal_gaps(*space, owned.lease, *position, requests)
            .await?;
    }
    // No publisher or client runs until every mark is replayable.
    crate::mirror::boundary("marked")
}
