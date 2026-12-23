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
use std::sync::{Arc, Mutex};

use rtk_kt::{
    CheckpointNote, KtEntry, LogAppend, LogHead, LogUpdate, LookupIdentifier, LookupResult,
    SqliteStore, TransparencyLog, TransparencySigningKey, VrfKey,
};
use rtk_proto::Scope;
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{OrgId, Outcome, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::journal::ServingMode;
use crate::keys::BrokerKeys;
use crate::space::run_compute;
use crate::wire::{decode, encode};

/// One publication in the authority journal.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KtRecord {
    /// The log position it takes, which is also its position in its journal scope.
    kt_position: u64,
    update: LogUpdate,
}

/// The hosted log.
pub struct KtLog {
    log: Mutex<TransparencyLog<SqliteStore>>,
    cosigned: Mutex<Option<CheckpointNote>>,
    /// Whether the log holds everything its journal does, as far as this process knows.
    complete: AtomicBool,
    /// Set from before a journal append until the log holds it.
    behind: AtomicBool,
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
            cosigned: Mutex::new(None),
            complete: AtomicBool::new(false),
            behind: AtomicBool::new(true),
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

    /// Refuse to answer from a log that is not known to be whole.
    pub(crate) fn require_complete(&self) -> BrokerResult<()> {
        if self.complete.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(BrokerError::refused(Outcome::JournalUnavailable))
        }
    }

    /// An exact-match lookup.
    pub fn lookup(&self, identifier: LookupIdentifier) -> BrokerResult<LookupResult> {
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
                LookupResult::Found(found)
                    if handles(&found.entry).any(|held| held == binding) => {}
                _ => unlisted.push(identifier),
            }
        }
        Ok(unlisted)
    }

    /// The principal's current entry, if the log holds one.
    pub fn entry(&self, principal: PrincipalId) -> Option<KtEntry> {
        match self.lookup(LookupIdentifier::Principal(principal)) {
            Ok(LookupResult::Found(found)) => Some(found.entry),
            _ => None,
        }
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
    pub(crate) fn set_cosigned(&self, note: CheckpointNote) {
        *self.cosigned.lock().unwrap_or_else(|e| e.into_inner()) = Some(note);
    }

    /// A consistency proof from the head of size `size` (with `root`) to the current head.
    pub fn consistency(&self, old: &LogHead) -> BrokerResult<Vec<u8>> {
        self.with(|log| {
            log.consistency_proof(old)
                .map_err(|_| BrokerError::not_found())
        })
    }
}

/// The log's own journal scope. A cluster's brokers share their journals but each hosts its own
/// log, so the scope is named by the log's key, in the form of an org ID.
pub(crate) fn scope(keys: &BrokerKeys) -> BrokerResult<Scope> {
    let digest = rtk_proto::tagged_digest("ratatoskr.broker.kt-log", &keys.transparency_key())?;
    let mut id = [0; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(Scope::Org(OrgId::from_bytes(id)))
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
    let kt = shared.kt.clone();
    run_compute(shared, move || Ok(kt.entry(principal))).await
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
            catch_up(&owner, scope).await?;
            if let Replaces::Exactly(org, previous) = replaces {
                let kt = owner.kt.clone();
                let principal = entry.principal;
                run_compute(&owner, move || {
                    let current = kt.entry(principal);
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
            let record = |identifier, entry| KtRecord {
                kt_position: owner.kt.head().size + 1,
                update: LogUpdate {
                    identifier,
                    entry,
                    recorded_at: at,
                },
            };
            if matches!(identifier, LookupIdentifier::Principal(_)) {
                let (kt, named) = (owner.kt.clone(), entry.clone());
                // The names go first: whoever repeats a publication that stopped in between
                // still replaces the same entry.
                for name in run_compute(&owner, move || kt.unlisted_names(&named)).await? {
                    commit(&owner, scope, record(name, entry.clone())).await?;
                }
            }
            commit(&owner, scope, record(identifier, entry)).await
        })
        .await
        .map_err(|_| BrokerError::Failed("KT publication"))?
}

/// Journal `record` and append it to the log.
async fn commit<P, J>(
    shared: &Arc<Shared<P, J>>,
    scope: Scope,
    record: KtRecord,
) -> BrokerResult<LogAppend>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    journal(shared, scope, &record).await?;
    rtk_env::failpoint!("broker.kt_after_journal")
        .map_err(|_| BrokerError::refused(Outcome::JournalUnavailable))?;
    let appended = append(shared, record).await?;
    shared.kt.behind.store(false, Ordering::Release);
    Ok(appended)
}

/// Append `record` to the log's journal scope, at the position it names.
async fn journal<P, J>(
    shared: &Arc<Shared<P, J>>,
    scope: Scope,
    record: &KtRecord,
) -> BrokerResult<()>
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
    let outcome = shared
        .journals
        .commit_authority_body(lease, scope, key, encode(record)?, |_| {
            Box::pin(async { Ok(()) })
        })
        .await?;
    let position = match outcome {
        rtk_store::AppendOutcome::Committed(head) => head.position,
        rtk_store::AppendOutcome::Deduplicated(entry) => entry.position(),
    };
    if position == record.kt_position {
        Ok(())
    } else {
        // The log and its journal no longer agree; nothing more may be served from it.
        shared.kt.complete.store(false, Ordering::Release);
        Err(BrokerError::refused(Outcome::JournalUnavailable))
    }
}

async fn append<P, J>(shared: &Arc<Shared<P, J>>, record: KtRecord) -> BrokerResult<LogAppend>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let kt = shared.kt.clone();
    run_compute(shared, move || {
        let update = record.update.clone();
        kt.with(|log| {
            if log.head().size + 1 != record.kt_position {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            Ok(log.append(update.identifier, update.entry, update.recorded_at)?)
        })
    })
    .await
}

/// Append every journaled publication the log lacks.
async fn catch_up<P, J>(shared: &Arc<Shared<P, J>>, scope: Scope) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if !shared.kt.behind.load(Ordering::Acquire) {
        return Ok(());
    }
    loop {
        let entries = shared
            .journals
            .authority
            .read_from(scope, shared.kt.head().size + 1, 128)
            .await?;
        if entries.is_empty() {
            break;
        }
        for entry in entries {
            let record: KtRecord = decode(entry.body())?;
            if record.kt_position != entry.position() {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            append(shared, record).await?;
        }
    }
    shared.kt.behind.store(false, Ordering::Release);
    Ok(())
}

/// Bring the log and its journal together before the broker serves anything. Returns whether
/// the log is whole; while it is not, no part of it is served, and the periodic journal work
/// tries again.
///
/// A log older than this rule holds publications its journal lacks, which are journaled now. A
/// restored broker does not do that: there the difference is a publication the journal lost, or
/// one it never had, and nothing tells which.
pub(crate) async fn recover<P, J>(shared: &Arc<Shared<P, J>>) -> bool
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let recovered = async {
        if shared.journals.mode() != ServingMode::Serving {
            return Err(BrokerError::refused(shared.journals.restore_refusal()));
        }
        let scope = scope(&shared.keys)?;
        let lock = shared.scope_lock(scope);
        let _serial = lock.lock().await;
        let journaled = shared.journals.authority.head(scope).await?.position;
        let held = shared.kt.head().size;
        // Every earlier position is fixed by the journal's hash chain, and the log's by its
        // tree: comparing the last one that both hold compares them all.
        let common = journaled.min(held);
        let kt = shared.kt.clone();
        let updates = run_compute(shared, move || {
            kt.with(|log| Ok(log.updates(common.max(1))?))
        })
        .await?;
        let mut updates = (common.max(1)..).zip(updates).peekable();
        if common > 0 {
            let entry = shared
                .journals
                .authority
                .read_from(scope, common, 1)
                .await?
                .pop()
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            let record: KtRecord = decode(entry.body())?;
            let (_, update) = updates
                .next()
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            if record.kt_position != common || record.update != update {
                return Err(BrokerError::Failed("the KT log differs from its journal"));
            }
        }
        if shared.kt.restored && updates.peek().is_some() {
            return Err(BrokerError::Failed(
                "the KT log holds publications that its journal does not",
            ));
        }
        for (kt_position, update) in updates {
            journal(
                shared,
                scope,
                &KtRecord {
                    kt_position,
                    update,
                },
            )
            .await?;
        }
        catch_up(shared, scope).await
    }
    .await;
    match recovered {
        Ok(()) => {
            shared.kt.complete.store(true, Ordering::Release);
            true
        }
        Err(error) => {
            tracing::error!(%error, "the KT log is not known to be complete and is not served");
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
///   principal), or to this broker's question about a device that connects. All of them come here.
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
    let refused = || BrokerError::refused(Outcome::NotAdmitted);
    let crate::Listing {
        authority,
        device,
        entry,
        recoveries,
    } = listing;
    let org = authority.org;
    let trust = crate::org_root::trust(shared, org).await?;
    let (root, authorities) = trust.current()?;
    if !authorities.contains(&authority)
        || authority.verify(root, shared.now()).is_err()
        || shared
            .is_revoked(entry.principal, device)
            .await
            .unwrap_or(true)
        || shared.journals.mode() != crate::ServingMode::Serving
    {
        return Err(refused());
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
