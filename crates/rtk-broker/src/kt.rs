//! Key-transparency serving (§7.6, §13.9): the org's VRF-indexed log, answered by exact match
//! only.
//!
//! The broker hosts the log `rtk-kt` implements and serves three reads: an exact-match lookup
//! (principal ID or normalized handle), the signed checkpoint, and a consistency proof. There is
//! no list, prefix or search operation, and an identifier the log does not hold gets the same
//! uniform not-found as every other unknown identifier (DISC-13.9-NONDISCOVERABLE,
//! SEC-24-T37). Appends come from the org's identity authority through
//! [`crate::Broker::kt_append`]. VRF proofs and checkpoint signatures are CPU-bound and run on
//! the compute pool.
//!
//! **Publications are journaled (§19).** The authority journal is the log's commit point: a
//! publication is appended there first, in a scope of the log's own whose position is the log's
//! position, and only then to the log, where it can be seen. The log is a function of its
//! publications and the broker's seed, so a log lost with its disk, or restored from a backup,
//! is completed from the journal to the very heads that witnesses and clients have seen. Until
//! that is done the broker serves no part of it, because an older head is what a forked log
//! looks like (§7.6).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use rtk_kt::{
    CheckpointNote, KtEntry, LogAppend, LogHead, LogUpdate, LookupIdentifier, LookupResult,
    SqliteStore, TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_proto::{JournalEntry, JournalHead, Scope};
use rtk_store::{ApplyTxn, JournalApplier, JournalStore, PrimaryStore, Qualification};
use rtk_types::{OrgId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::journal::ServingMode;
use crate::keys::BrokerKeys;
use crate::space::run_compute;
use crate::wire::{decode, encode};

/// The log, in the state directory.
pub(crate) const DATABASE: &str = "kt.db";

/// One publication in the authority journal.
///
/// The journal's store may be somebody else's, and the hash chain takes no secret, so a record is
/// believed only with this broker's MAC (§4.1). It is not the identity authority's signature:
/// an operator's bootstrap entry and an enrollment carry none over the entry, and a signature of
/// the past would have to be judged by the org root and certificates of its time.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KtRecord {
    /// The log position it takes, which is also its position in its journal scope.
    kt_position: u64,
    /// The log's root before it, so that a record settles everything the log held by then.
    before: [u8; 32],
    update: LogUpdate,
    mac: [u8; 32],
}

impl KtRecord {
    /// Only the authenticated log update may supply publication metadata (§9.3).
    pub(crate) fn published(keys: &BrokerKeys, entry: &JournalEntry) -> BrokerResult<LogUpdate> {
        Ok(Self::open(keys, entry)?.update)
    }

    fn covered(
        scope: Scope,
        kt_position: u64,
        before: &[u8; 32],
        update: &LogUpdate,
    ) -> BrokerResult<Vec<u8>> {
        encode(&(
            "ratatoskr.broker.kt-record/1",
            scope,
            kt_position,
            before,
            update,
        ))
    }

    fn seal(
        keys: &BrokerKeys,
        scope: Scope,
        kt_position: u64,
        before: [u8; 32],
        update: LogUpdate,
    ) -> BrokerResult<Self> {
        let covered = Self::covered(scope, kt_position, &before, &update)?;
        Ok(Self {
            kt_position,
            before,
            update,
            mac: rtk_crypto::hmac_sha256(keys.kt_journal(), &covered),
        })
    }

    /// The record in `entry`, if this broker wrote it for that place.
    fn open(keys: &BrokerKeys, entry: &JournalEntry) -> BrokerResult<Self> {
        let record: Self = decode(entry.body())?;
        let covered = Self::covered(
            entry.scope(),
            entry.position(),
            &record.before,
            &record.update,
        )?;
        if record.kt_position != entry.position()
            || rtk_crypto::verify_hmac_sha256(keys.kt_journal(), &covered, &record.mac).is_err()
        {
            return Err(BrokerError::Failed(
                "the journal holds a KT record that this broker did not write",
            ));
        }
        Ok(record)
    }
}

/// How far the log may be believed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// It may lack what its journal holds: nothing is served from it and nobody is admitted by it.
    Incomplete,
    /// Nothing can show whether it is the log that was served: the broker is fail-closed (§19
    /// step 3), or it was restored with an authority journal of its own disk, which is then as old
    /// as the log. The entries held decide who gets in, because there is nothing better; no head,
    /// entry or proof is served, and nothing is published.
    Unproven,
    Complete,
}

/// The hosted log.
pub struct KtLog {
    log: Mutex<TransparencyLog<SqliteStore>>,
    /// Last journal entry verified against this projection, including its chain hash.
    tip: Mutex<Option<JournalHead>>,
    cosigned: Mutex<Option<CheckpointNote>>,
    standing: RwLock<Standing>,
    /// Set from before a journal append until the log holds it.
    behind: AtomicBool,
    /// Told of every entry the log takes on: no witness has signed the head it has then.
    grown: tokio::sync::Notify,
    /// Whether this start loaded a backup.
    restored: bool,
}

/// The handles an entry binds to its principal, retired ones too.
fn handles(entry: &KtEntry) -> impl Iterator<Item = &rtk_kt::HandleBinding> {
    entry
        .attributes
        .iter()
        .filter_map(|attribute| match attribute {
            rtk_kt::KtAttribute::Handle(binding) if binding.principal == entry.principal => {
                Some(binding)
            }
            _ => None,
        })
}

impl KtLog {
    /// Open (or create) the log `origin` stored at `path`.
    pub fn open(path: &Path, origin: &str, vrf: VrfKey, restored: bool) -> BrokerResult<Self> {
        let storage = SqliteStore::open(path)?;
        Ok(Self {
            log: Mutex::new(TransparencyLog::open(origin, vrf, storage)?),
            tip: Mutex::new(None),
            cosigned: Mutex::new(None),
            standing: RwLock::new(Standing::Incomplete),
            behind: AtomicBool::new(true),
            grown: tokio::sync::Notify::new(),
            restored,
        })
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut TransparencyLog<SqliteStore>) -> BrokerResult<T>,
    ) -> BrokerResult<T> {
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut log)
    }

    fn tip(&self, scope: Scope) -> JournalHead {
        self.tip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .unwrap_or_else(|| JournalHead::genesis(scope))
    }

    fn remember(&self, head: JournalHead) {
        *self.tip.lock().unwrap_or_else(|e| e.into_inner()) = Some(head);
    }

    fn standing(&self) -> Standing {
        *self.standing.read().unwrap_or_else(|e| e.into_inner())
    }
    fn stand(&self, standing: Standing) {
        *self.standing.write().unwrap_or_else(|e| e.into_inner()) = standing;
    }

    /// Whether another try at [`recover`] can still find the log whole.
    pub(crate) fn incomplete(&self) -> bool {
        self.standing() == Standing::Incomplete
    }

    /// Refuse to answer from a log that is not known to be whole.
    pub(crate) fn require_complete(&self) -> BrokerResult<()> {
        if self.standing() == Standing::Complete {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        }
    }

    /// An exact-match lookup.
    pub fn lookup(&self, identifier: LookupIdentifier) -> BrokerResult<LookupResult> {
        rtk_env::failpoint!("kt.lookup")
            .map_err(|_| BrokerError::refused(rtk_types::Outcome::TargetUnavailable))?;
        self.with(|log| Ok(log.lookup(identifier)?))
    }

    /// The handles of `entry` that the log does not hold under their own names as it says
    /// (§13.9). One that ever was another principal's is refused: nobody gets it again.
    fn unlisted_names(&self, entry: &KtEntry) -> BrokerResult<Vec<LookupIdentifier>> {
        let mut unlisted = Vec::new();
        for binding in handles(entry) {
            let identifier = LookupIdentifier::Handle(binding.handle.clone());
            match self.lookup(identifier.clone())? {
                LookupResult::Found(found) if found.entry.principal != entry.principal => {
                    return Err(BrokerError::refused(Outcome::HandleUnavailable));
                }
                LookupResult::Found(found) if handles(&found.entry).any(|held| held == binding) => {
                }
                _ => unlisted.push(identifier),
            }
        }
        Ok(unlisted)
    }

    /// The principal's current entry, if there is one. A log that may lack a later entry answers
    /// neither way: a device taken off it since would pass, and so would one that must be listed.
    pub fn entry(&self, principal: PrincipalId) -> BrokerResult<Option<KtEntry>> {
        if self.standing() == Standing::Incomplete {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        match self.lookup(LookupIdentifier::Principal(principal))? {
            LookupResult::Found(found) => Ok(Some(found.entry)),
            LookupResult::NotFound => Ok(None),
        }
    }

    pub(crate) fn link_signer(
        &self,
        certificate: &rtk_proto::DeviceCertificate,
    ) -> BrokerResult<Option<rtk_crypto::VerifyingKey>> {
        self.with(|log| Ok(log.link_signer(certificate)))
    }

    pub(crate) fn device_history(
        &self,
        principal: PrincipalId,
    ) -> BrokerResult<Vec<rtk_proto::DeviceCertificate>> {
        if self.incomplete() {
            return Err(BrokerError::refused(Outcome::JournalUnavailable));
        }
        self.with(|log| Ok(log.device_history(principal).to_vec()))
    }

    /// The current head.
    pub fn head(&self) -> LogHead {
        self.with(|log| Ok(log.head())).unwrap_or_else(|_| LogHead {
            origin: String::new(),
            size: 0,
            root: [0; 32],
        })
    }

    /// The current head as a checkpoint signed by `signer`.
    pub fn checkpoint(&self, signer: &TransparencySigningKey) -> BrokerResult<CheckpointNote> {
        let head = self.with(|log| Ok(log.head()))?;
        if let Some(cosigned) = self
            .cosigned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|note| note.head() == &head)
        {
            return Ok(cosigned.clone());
        }
        Ok(CheckpointNote::sign(head, signer)?)
    }
    /// Waits until the log took on an entry since this was last asked.
    pub(crate) async fn grown(&self) {
        self.grown.notified().await;
    }
    pub(crate) fn set_cosigned(&self, note: CheckpointNote) {
        *self.cosigned.lock().unwrap_or_else(|e| e.into_inner()) = Some(note);
    }

    /// Where each of `changes` stands in the log, with the log's present head. Nothing while one of
    /// them is not entered yet.
    pub(crate) fn key_changes(
        &self,
        changes: &[[u8; 32]],
        signer: &TransparencySigningKey,
    ) -> BrokerResult<(CheckpointNote, Vec<rtk_kt::LoggedKeyChange>)> {
        // The log may grow in between, and then a path leads to another head.
        loop {
            let note = self.checkpoint(signer)?;
            let logged = self.with(|log| {
                if log.head() != *note.head() {
                    return Ok(None);
                }
                changes
                    .iter()
                    .map(|change| Ok(log.logged_key_change(change)?))
                    .collect::<BrokerResult<Option<Vec<_>>>>()
                    .map(|logged| Some(logged.unwrap_or_default()))
            })?;
            if let Some(logged) = logged {
                return Ok((note, logged));
            }
        }
    }

    /// A consistency proof from the head of size `size` (with `root`) to the current head.
    pub fn consistency(&self, old: &LogHead) -> BrokerResult<Vec<u8>> {
        self.with(|log| {
            log.consistency_proof(old)
                .map_err(|_| BrokerError::not_found())
        })
    }
}

/// Every principal ever listed by the stopped broker and whether it still has a device.
/// An ended identity is still taken. Only consult a restored log once a start found it complete.
pub fn logged_principals(
    config: &crate::BrokerConfig,
) -> BrokerResult<std::collections::BTreeMap<PrincipalId, bool>> {
    let directory = &config.state.dir;
    let keys = BrokerKeys::load(directory, crate::KT_KEY_NAME)?;
    let log = KtLog::open(
        &directory.join(DATABASE),
        crate::KT_ORIGIN,
        keys.kt_vrf(),
        false,
    )?;
    let mut listed = std::collections::BTreeMap::new();
    for (_, update) in log.with(|log| Ok(log.updates(1)?))? {
        let LogUpdate::Listing {
            identifier: LookupIdentifier::Principal(principal),
            entry,
            ..
        } = update
        else {
            continue;
        };
        listed.insert(principal, !entry.devices.is_empty());
    }
    Ok(listed)
}

impl KtLog {
    /// One reserved authority scope per deployment, independent of the supplied
    /// seed. A misconfigured node must encounter the other nodes' records.
    pub const CLUSTER_SCOPE: Scope = Scope::Org(OrgId::from_bytes(*b"ratatoskr.kt.v01"));
}

/// A standalone log keeps its original scope. So does an appointed cluster's: the reserved one may
/// hold the log of the cluster that it took the stores over from.
pub(crate) fn scope(keys: &BrokerKeys) -> BrokerResult<Scope> {
    if keys.cluster && !keys.is_shared() {
        return Ok(KtLog::CLUSTER_SCOPE);
    }
    let digest = rtk_proto::tagged_digest("ratatoskr.broker.kt-log", &keys.original_log())?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(Scope::Org(OrgId::from_bytes(id)))
}

/// A remote writer never touches our dirty flag. Read the shared commit point
/// before relying on this node's projection. Only replay needs the writer lock.
pub(crate) async fn refresh<P, J>(shared: &Shared<P, J>) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.keys.cluster {
        return Ok(());
    }
    shared.kt.require_complete()?;
    let scope = scope(&shared.keys)?;
    let head = shared.journals.authority.head(scope).await?;
    let tip = shared.kt.tip(scope);
    if tip.position == head.position && tip.hash == head.hash {
        return Ok(());
    }
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    catch_up(shared, scope).await
}

/// The entry the log holds for `principal`.
pub(crate) async fn held<P, J>(
    shared: &Shared<P, J>,
    principal: PrincipalId,
) -> BrokerResult<Option<KtEntry>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    refresh(shared).await?;
    let kt = shared.kt.clone();
    run_compute(shared, move || kt.entry(principal)).await
}

/// Which entry a publication may replace.
#[derive(Clone, Copy)]
pub(crate) enum Replaces {
    /// Any: the operator's own bootstrap.
    Any,
    /// Exactly the entry with this digest (`None`: no entry yet), of a principal of this org.
    /// The check and the append are serialized, so an older publication cannot replace a newer
    /// state (§7.6).
    Exactly(OrgId, Option<[u8; 32]>),
}

/// Publish `entry`: journal it, then append it to the log. The caller hears of it only when both
/// are done, and nobody sees it before it is journaled. Abandoning the call does not abandon the
/// publication.
pub(crate) async fn publish<P, J>(
    shared: &Arc<Shared<P, J>>,
    replaces: Replaces,
    identifier: LookupIdentifier,
    entry: KtEntry,
    at: Timestamp,
) -> BrokerResult<LogAppend>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let owner = shared.clone();
    shared
        .tracker
        .spawn(async move {
            let scope = scope(&owner.keys)?;
            let lock = owner.scope_lock(scope);
            let _serial = lock.lock().await;
            owner.kt.require_complete()?;
            // Until this server holds the scope's lease, another with the same seed may have
            // published: one that a restored server replaces and that still runs.
            if owner.leases.held(scope).is_none() {
                owner.kt.behind.store(true, Ordering::Release);
            }
            crate::authority::scope_lease(&owner, scope).await?;
            catch_up(&owner, scope).await?;
            if let Replaces::Exactly(org, previous) = replaces {
                let kt = owner.kt.clone();
                let principal = entry.principal;
                run_compute(&owner, move || {
                    let current = kt.entry(principal)?;
                    let digest = current
                        .as_ref()
                        .map(crate::wire::kt_entry_digest)
                        .transpose()?;
                    if digest != previous {
                        return Err(BrokerError::refused(Outcome::CasConflict));
                    }
                    if current.is_some_and(|current| {
                        current
                            .credentials
                            .iter()
                            .any(|credential| credential.org != org)
                    }) {
                        return Err(BrokerError::refused(Outcome::PolicyDenied));
                    }
                    Ok(())
                })
                .await?;
            }
            // Each record is sealed for the place it takes, so it is made when its turn comes.
            let add = async |identifier, entry| {
                let head = owner.kt.head();
                let update = LogUpdate::Listing {
                    identifier,
                    entry: Box::new(entry),
                    recorded_at: at,
                };
                let record = KtRecord::seal(&owner.keys, scope, head.size + 1, head.root, update)?;
                commit(&owner, scope, record)
                    .await?
                    .ok_or(BrokerError::Failed("KT publication"))
            };
            if matches!(identifier, LookupIdentifier::Principal(_)) {
                let (kt, named) = (owner.kt.clone(), entry.clone());
                // The names go first: whoever repeats a publication that stopped in between
                // still replaces the same entry.
                for name in run_compute(&owner, move || kt.unlisted_names(&named)).await? {
                    add(name, entry.clone()).await?;
                }
            }
            add(identifier, entry).await
        })
        .await
        .map_err(|_| BrokerError::Failed("KT publication"))?
}

/// Journal `record` and append it to the log. The answer is there for a listing.
async fn commit<P, J>(
    shared: &Arc<Shared<P, J>>,
    scope: Scope,
    record: KtRecord,
) -> BrokerResult<Option<LogAppend>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let committed = async {
        let tip = journal(shared, scope, &record).await?;
        rtk_env::failpoint!("broker.kt_after_journal")
            .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
        let appended = append(shared, record, tip).await?;
        shared.kt.behind.store(false, Ordering::Release);
        Ok(appended)
    }
    .await;
    if committed.is_err() {
        // Whatever the journal holds now is visible to the next attempt.
        if let Err(error) = catch_up(shared, scope).await {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Journal,
                "the log of keys is not caught up after a failed publication",
                outcome = rtk_types::HasOutcome::outcome(&error)
            );
        }
    }
    committed
}

/// Enter every change of this server's keys into its log (§7.6), once. The witnesses sign the log
/// as a whole, so from then on they vouch for this change and no other. Members of a cluster enter
/// what they know of each other too, because only one node writes the log at a time.
async fn enter_key_changes<P, J>(shared: &Arc<Shared<P, J>>) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut changes: Vec<_> = shared.keys.retired().cloned().collect();
    if let Some(federation) = &shared.federation {
        changes.extend(federation.member_changes());
    }
    let changes = changes
        .iter()
        .map(crate::keys::KeyChange::digest)
        .collect::<BrokerResult<Vec<_>>>()?;
    let missing = |shared: &Shared<P, J>| {
        shared.kt.with(|log| {
            let mut missing = Vec::new();
            for change in &changes {
                if log.logged_key_change(change)?.is_none() {
                    missing.push(*change);
                }
            }
            Ok(missing)
        })
    };
    // Another node may have entered them.
    refresh(shared).await?;
    if missing(shared)?.is_empty() {
        return Ok(());
    }
    let scope = scope(&shared.keys)?;
    let lock = shared.scope_lock(scope);
    let _serial = lock.lock().await;
    shared.kt.require_complete()?;
    let held = shared.leases.held(scope).is_some();
    if !held {
        shared.kt.behind.store(true, Ordering::Release);
    }
    crate::authority::scope_lease(shared, scope).await?;
    let entered = async {
        catch_up(shared, scope).await?;
        for change in missing(shared)? {
            let head = shared.kt.head();
            let update = LogUpdate::KeyChange {
                change,
                recorded_at: shared.now(),
            };
            let record = KtRecord::seal(&shared.keys, scope, head.size + 1, head.root, update)?;
            commit(shared, scope, record).await?;
        }
        Ok(())
    }
    .await;
    // Another node may have a change of its own to enter.
    if shared.keys.cluster && !held {
        shared.leases.release(scope);
    }
    entered
}

/// [`enter_key_changes`] until it is done. Nobody who pins witnesses follows this server before.
pub(crate) fn keep_key_changes<P, J>(shared: &Arc<Shared<P, J>>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let shared = shared.clone();
    shared.tracker.clone().spawn(async move {
        let mut told = false;
        loop {
            match enter_key_changes(&shared).await {
                Ok(()) => return,
                Err(error) if !told => {
                    told = true;
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Broker,
                        "this server's key change is not in its log yet, so whoever pins independent witnesses does not follow it",
                        outcome = rtk_types::HasOutcome::outcome(&error)
                    );
                }
                Err(_) => {}
            }
            tokio::select! {
                () = shared.cancel.cancelled() => return,
                () = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
        }
    });
}

/// Append `record` to the log's journal scope, at the position it names.
async fn journal<P, J>(
    shared: &Arc<Shared<P, J>>,
    scope: Scope,
    record: &KtRecord,
) -> BrokerResult<JournalHead>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let lease = crate::authority::scope_lease(shared, scope).await?;
    let key = rtk_proto::DedupKey(rtk_proto::tagged_digest(
        "ratatoskr.broker.kt-publication",
        record,
    )?);
    shared.kt.behind.store(true, Ordering::Release);
    let position = record.kt_position;
    let outcome = shared
        .journals
        .commit_authority_body(lease, scope, key, encode(record)?, move |tx| {
            // The commit has just applied the whole journal. A record that does not name the next
            // place must not be written: it could never be removed, and no log could follow it.
            let next = tx.head().position.checked_add(1);
            Box::pin(async move {
                if next == Some(position) {
                    Ok(())
                } else {
                    Err(rtk_store::StoreError::Refused(Outcome::CasConflict))
                }
            })
        })
        .await?;
    Ok(match outcome {
        rtk_store::AppendOutcome::Committed(head) => head,
        rtk_store::AppendOutcome::Deduplicated(entry) => entry.head(),
    })
}

async fn append<P, J>(
    shared: &Shared<P, J>,
    record: KtRecord,
    tip: JournalHead,
) -> BrokerResult<Option<LogAppend>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let kt = shared.kt.clone();
    run_compute(shared, move || {
        let update = record.update.clone();
        kt.with(|log| {
            let head = log.head();
            if head.size + 1 != record.kt_position || head.root != record.before {
                return Err(BrokerError::Failed(
                    "the KT log differs from what its journal continues",
                ));
            }
            let result = match update {
                LogUpdate::Listing {
                    identifier,
                    entry,
                    recorded_at,
                } => Some(log.append(identifier, *entry, recorded_at)?),
                LogUpdate::KeyChange {
                    change,
                    recorded_at,
                } => {
                    log.append_key_change(change, recorded_at)?;
                    None
                }
            };
            kt.remember(tip);
            Ok(result)
        })
        .inspect(|_| kt.grown.notify_one())
    })
    .await
}

/// Append every journaled publication the log lacks.
async fn catch_up<P, J>(shared: &Shared<P, J>, scope: Scope) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.keys.cluster && !shared.kt.behind.load(Ordering::Acquire) {
        return Ok(());
    }
    let journal = &shared.journals.authority;
    let target = journal.head(scope).await?;
    let mut tip = shared.kt.tip(scope);
    let unavailable = || BrokerError::refused(Outcome::JournalUnavailable);
    // Stop at a captured head. A short page is not evidence of completion.
    while tip.position < target.position {
        let count = (target.position - tip.position).min(128) as usize;
        let page = journal.read_from(scope, tip.position + 1, count).await?;
        if page.is_empty() {
            return Err(unavailable());
        }
        let last = rtk_proto::verify_chain(&tip, &page)?;
        if last.position > target.position
            || (last.position == target.position && last.hash != target.hash)
        {
            return Err(unavailable());
        }
        for entry in page {
            append(shared, KtRecord::open(&shared.keys, &entry)?, entry.head()).await?;
        }
        tip = last;
    }
    if tip.position != target.position || tip.hash != target.hash {
        return Err(unavailable());
    }
    shared.kt.behind.store(false, Ordering::Release);
    Ok(())
}

pub(crate) fn last_key() -> rtk_proto::DedupKey {
    crate::wire::state_key("kt-latest", &[])
}

/// Bring the log and its journal together before the broker serves anything. Returns whether
/// the log is whole. Retry independently of the witness and audit work.
///
/// A log older than this rule holds publications its journal lacks, which are journaled now. A
/// restored broker does not do that: there the difference is a publication the journal lost, or
/// one it never had, and nothing tells which.
pub(crate) async fn recover<P, J>(
    shared: &Arc<Shared<P, J>>,
    fenced: Option<rtk_proto::JournalHead>,
) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let recovered = async {
        if shared.journals.mode() == ServingMode::FailClosed {
            return Err(BrokerError::refused(shared.journals.restore_refusal()));
        }
        let scope = scope(&shared.keys)?;
        let lock = shared.scope_lock(scope);
        let _serial = lock.lock().await;
        let head = match fenced {
            Some(head) if head.scope == scope => head,
            _ => shared.journals.authority.head(scope).await?,
        };
        let journaled = head.position;
        let held = shared.kt.head().size;
        // A record names the log's root before it, so comparing the last position that both hold
        // compares them all.
        // The journal was replayed and inspected before taking the fence.
        // A local publication is evidence only at the exact hash now fenced.
        // This also repairs a crash between applying it and updating kt.db.
        let latest = if journaled > 0 && held.saturating_add(1) >= journaled {
            shared
                .journals
                .primary
                .state(rtk_store::JournalKind::Authority, scope, last_key())
                .await?
                .map(|bytes| decode::<JournalEntry>(&bytes))
                .transpose()?
                .filter(|entry| {
                    entry.scope() == scope
                        && entry.position() == journaled
                        && entry.hash() == head.hash
                })
        } else {
            None
        };
        if let Some(entry) = &latest
            && held < journaled
        {
            append(shared, KtRecord::open(&shared.keys, entry)?, entry.head()).await?;
        }
        let held = shared.kt.head().size;
        let common = journaled.min(held);
        let kt = shared.kt.clone();
        let updates = run_compute(shared, move || {
            kt.with(|log| Ok(log.updates(common.max(1))?))
        })
        .await?;
        let mut updates = (common.max(1)..).zip(updates).peekable();
        if common > 0 {
            let entry = match latest {
                Some(entry) => entry,
                None => shared
                    .journals
                    .authority
                    .read_from(scope, common, 1)
                    .await?
                    .pop()
                    .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?,
            };
            let record = KtRecord::open(&shared.keys, &entry)?;
            let (_, held) = updates
                .next()
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            if entry.scope() != scope
                || entry.position() != common
                || (record.before, record.update) != held
            {
                return Err(BrokerError::Failed("the KT log differs from its journal"));
            }
            shared.kt.remember(entry.head());
        }
        if (shared.keys.cluster || shared.kt.restored) && updates.peek().is_some() {
            return Err(BrokerError::Failed(
                "the KT log holds publications that its journal does not",
            ));
        }
        for (position, (before, update)) in updates {
            let record = KtRecord::seal(&shared.keys, scope, position, before, update)?;
            shared.kt.remember(journal(shared, scope, &record).await?);
        }
        if held != journaled {
            shared.kt.behind.store(true, Ordering::Release);
            catch_up(shared, scope).await?;
            if shared.kt.head().size < journaled {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
        } else {
            shared.kt.behind.store(false, Ordering::Release);
        }
        Ok(!shared.kt.restored
            || shared.journals.authority.qualification() != Qualification::LocalOnly)
    }
    .await;
    match recovered {
        Ok(true) => {
            shared.kt.stand(Standing::Complete);
            true
        }
        Ok(false) => {
            shared.kt.stand(Standing::Unproven);
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Journal,
                "the KT log was restored with its journal and is not served"
            );
            false
        }
        Err(error) => {
            if shared.journals.mode() == ServingMode::FailClosed {
                shared.kt.stand(Standing::Unproven);
            }
            rtk_env::log::note!(
                Error,
                rtk_env::log::Step::Journal,
                "the KT log is not known to be complete and is not served",
                outcome = rtk_types::HasOutcome::outcome(&error),
                development_detail = rtk_env::log::causes(&error)
            );
            false
        }
    }
}

/// List a principal as the org's own authority names it: under a certificate the org's live root
/// gave the authority, for a device nobody revoked, and after the announcement of every recovery
/// that admitted one of its devices is journaled.
///
/// # How a device that came with a recovery code can be met (§4.6)
///
/// Whoever typed a stolen code would rather nobody heard of it, so its announcement opens the
/// objection window before anyone can meet the device. These are all the ways to it, and each ends
/// at [`crate::identity::require_announced`]:
///
/// - The authority beside this broker names it: in its answer to the recovery itself, to an
///   approved code, to a device's declaration of itself (its own or another device's of the same
///   principal), to this broker's question about a device that connects, or once it read the
///   principal's journal. All of them come here or to [`list_principal`].
/// - A daemon that is its org's authority publishes it:
///   [`crate::identity::publish_kt`], for its own principal and for those it enrolled.
/// - The operator names it in a `bootstrap_kt` file. That is the operator's own word about people
///   whose journals this broker does not have; no recovery passes through it.
/// - It connects without being listed: `verify_certificate` refuses it. A device another broker
///   vouches for was listed by that broker, under this same rule.
/// - Somebody hands its certificate to a member: a space admits a device only on proof that KT
///   lists it.
pub(crate) async fn list<P, J>(
    shared: &Arc<Shared<P, J>>,
    listing: crate::Listing,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let crate::Listing {
        authority,
        device,
        entry,
        recoveries,
    } = listing;
    if shared
        .is_revoked(entry.principal, device)
        .await
        .unwrap_or(true)
    {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    list_principal(shared, authority, entry, recoveries).await
}

/// [`list`] on the authority's own word about a principal, not on behalf of one of its devices: it
/// may have none left.
pub(crate) async fn list_principal<P, J>(
    shared: &Arc<Shared<P, J>>,
    authority: rtk_identity::IdentityAuthorityKeyCertificate,
    entry: KtEntry,
    recoveries: Vec<rtk_identity::IdentityRecord>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let refused = || BrokerError::refused(Outcome::NotAdmitted);
    let org = authority.org;
    let trust = crate::org_root::trust(shared, org).await?;
    let (root, authorities) = trust.current()?;
    // A stored device-code result names the issuing key under the approval
    // root. Only a still-pinned, recertified key can publish it now (§4.2).
    let current = root.certified(&authority);
    if !authorities.contains(current)
        || current.verify(root, shared.now()).is_err()
        || shared.journals.mode() != crate::ServingMode::Serving
    {
        return Err(refused());
    }
    if current != &authority {
        use rtk_env::log::{Step, note};
        note!(
            Info,
            Step::Broker,
            "enrollment issuer was recertified by the current root",
            org
        );
    }
    crate::identity::announce(shared, &entry, recoveries).await?;
    // An entry the authority changed since follows the one held; none held requires absence.
    let current = held(shared, entry.principal).await?;
    if current.as_ref() == Some(&entry) {
        return Ok(());
    }
    let previous = current
        .as_ref()
        .map(crate::wire::kt_entry_digest)
        .transpose()?;
    let published = publish(
        shared,
        Replaces::Exactly(org, previous),
        LookupIdentifier::Principal(entry.principal),
        entry.clone(),
        shared.now(),
    )
    .await;
    match published {
        // A racing retry may have published the very same entry before this attempt.
        Err(BrokerError::Refused(Outcome::CasConflict))
            if held(shared, entry.principal).await?.as_ref() == Some(&entry) =>
        {
            Ok(())
        }
        published => published.map(|_| ()),
    }
}
