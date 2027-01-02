//! A partner's revocations that this broker cannot prove yet (PRD §3.1, §18.6).
//!
//! Only an org's identity authority ends its people. A revocation whose credential no authority key
//! held here signed takes no effect, but it may be genuine: the org may have replaced its key, and
//! the new one has not come here. It is kept in the primary, apart for each peer, before the
//! checkpoint of the peer's replay may pass it, and the entries behind it apply. Each is judged
//! again when this broker starts, when an org's authority keys change, at whichever node of the
//! deployment, and when the set of waiting entries changes.
//!
//! What is kept for a peer is bounded, and nothing kept gives way: that could drop a genuine one.
//! Past the bound an entry is turned away, and from then on the link moves no checkpoint, so the peer,
//! whose journal has it for good, sends it again with every new link. The link is reset to fetch it
//! once other keys count or others are kept than when it was turned away, and every [`LOOK_AGAIN`].
//! That is remembered with the link, and a new one, also after a restart, has it sent again anyway. The
//! price of the bound is a longer replay.
//!
//! A proven revocation waiting for its writer is an individual request indexed by event key.
//! The bounded deployment index identifies scopes so that only an eligible writer needs the
//! payload. A full index backpressures the sender before its checkpoint. Only application of
//! the journal entry makes the decision visible to sessions and downstream peers.

use rtk_env::log::{Step, note};
use rtk_types::HasOutcome;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rtk_proto::{AuthorityEvent, BrokerId, DedupKey, PrincipalCredential, Scope, Signed};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};

use crate::authority::Foreign;
use crate::context::Shared;
use crate::error::{BrokerError, BrokerResult};
use crate::federation::Federation;
use crate::session::Sessions;
use crate::wire::{decode, encode};

/// The most revocations kept for one peer.
const KEPT: usize = 256;
/// The most bytes they take together.
const KEPT_BYTES: usize = 512 * 1024;
/// When to retry a failed judgment or compare the keys and waiting entries again.
const RETRY: Duration = Duration::from_secs(10);

/// When to judge what is kept, and ask for what was turned away, though nothing seems to have changed.
/// A missed change then costs minutes and not a restart, and a full store has its peer replay so seldom
/// that the link stays useful.
const LOOK_AGAIN: DurationMs = DurationMs::from_mins(5);

/// The certificates of the authority keys that count here for the orgs a peer speaks for.
type Keys = BTreeSet<Vec<u8>>;

/// The keys that counted and what was kept at some time, as a digest. What was found then holds while
/// neither changes, whichever node changes it, and no longer than [`LOOK_AGAIN`].
#[derive(Clone, Copy)]
pub(crate) struct Look {
    seen: DedupKey,
    at: Timestamp,
}

impl Look {
    fn new(keys: &Keys, kept: &[ForeignRevocation], at: Timestamp) -> BrokerResult<Self> {
        let seen = crate::wire::state_key("unproven-look", &encode(&(keys, kept))?);
        Ok(Self { seen, at })
    }

    fn holds(&self, now: &Self) -> bool {
        let passed = now.at.checked_since(self.at);
        self.seen == now.seen && passed.is_some_and(|passed| passed < LOOK_AGAIN)
    }
}

/// A revocation as a peer sent it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct ForeignRevocation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) issuer: Option<Box<rtk_identity::IdentityAuthorityKeyCertificate>>,
    pub(crate) credential: Box<Signed<PrincipalCredential>>,
    pub(crate) event: Box<AuthorityEvent>,
}

/// Where the unproven ones of `peer` are kept.
fn unproven(peer: BrokerId) -> DedupKey {
    crate::wire::state_key("unproven-revocations", peer.as_bytes())
}

/// Where the proven ones wait for the node that may apply them.
fn proven() -> DedupKey {
    crate::wire::state_key("proven-revocations", &[])
}

const MAX_PENDING: usize = 256;
const BATCH: usize = 16;
// Each configured peer can queue at least one maximum-sized frame. The
// fixed-size index is also bounded by the per-peer entry count.
const PENDING_BYTES: u64 = 8 * 1024 * 1024;
type Pending = BTreeMap<DedupKey, (Scope, BrokerId, u64)>;

async fn enqueue<P: JournalApplier>(
    primary: &P,
    peer: BrokerId,
    entry: &ForeignRevocation,
) -> BrokerResult<bool> {
    let payload = encode(entry)?;
    let key = crate::wire::state_key("proven-revocation", &entry.event.dedup_key()?.0);
    let mut tx = primary
        .begin_apply(JournalKind::Authority, Scope::Deployment, None)
        .await?;
    let mut pending: Pending = tx
        .get(proven())
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .unwrap_or_default();
    if pending.contains_key(&key) {
        return Ok(true);
    }
    let mut used = payload.len() as u64;
    let mut count = 0;
    for &(_, source, bytes) in pending.values() {
        if source == peer {
            count += 1;
            used = used.saturating_add(bytes);
        }
    }
    if count >= MAX_PENDING || used > PENDING_BYTES {
        return Ok(false);
    }
    pending.insert(key, (entry.event.scope(), peer, payload.len() as u64));
    tx.put(key, payload).await?;
    tx.put(proven(), encode(&pending)?).await?;
    tx.commit().await?;
    Ok(true)
}

/// Apply `entry` if it is proven, or hand it to the node that may. Whether nothing is left to do about
/// it here: `false` says that it is unproven.
async fn settle<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    entry: &ForeignRevocation,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    match crate::federation::judge(shared, federation, peer, entry).await? {
        Foreign::Unproven => return Ok(false),
        Foreign::Applied | Foreign::Ignored => return Ok(true),
        Foreign::Proven => {}
    }
    let applied = crate::authority::apply_foreign(shared, &federation.sessions, entry).await;
    if !matches!(applied, Ok(true)) {
        // Also after a failure: when it is tried again, the key that proved it may be gone.
        while !enqueue(&shared.journals.primary, peer, entry).await? {
            // Keep this proof while waiting. The peer cannot advance past it if the
            // link or broker stops; a previously unproven entry also stays on disk.
            tokio::select! {
                () = shared.cancel.cancelled() => return Err(BrokerError::refused(rtk_types::Outcome::TargetUnavailable)),
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }
    applied?;
    Ok(true)
}

/// Judge a peer's revocation, and keep it if it cannot be proven. The caller handles the peer's
/// entries in their order, so a checkpoint behind this one finds it applied or kept, or
/// `turned_away` set, which the caller's link holds and which forbids the checkpoint.
pub(crate) async fn take<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    turned_away: &OnceLock<Look>,
    entry: ForeignRevocation,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if settle(shared, federation, peer, &entry).await? {
        return Ok(());
    }
    // The transaction in change serializes inserts with forget on every node.
    // Neither judgment nor a capacity wait may hold that transaction.
    // Read before the judgement, so that keys which change during it differ from these.
    let known = keys(shared, federation, peer).await?;
    if settle(shared, federation, peer, &entry).await? {
        return Ok(());
    }
    let mut full = None;
    change(shared, unproven(peer), |kept| {
        if kept.contains(&entry) {
            return Ok(false);
        }
        kept.push(entry.clone());
        if kept.len() > KEPT || encode(kept)?.len() > KEPT_BYTES {
            kept.pop();
            full = Some(Look::new(&known, kept, shared.now())?);
            return Ok(false);
        }
        let claimed = &entry.credential.statement;
        note!(Refused, Step::Admission, "a peer's revocation is not in force: no authority key this server holds for the organization proves it; kept until those keys change", principal = claimed.principal_id, org = claimed.org, waiting = kept.len(), limit = KEPT);
        Ok(true)
    })
    .await?;
    if let Some(look) = full
        && turned_away.set(look).is_ok()
    {
        let claimed = &entry.credential.statement;
        note!(
            Refused,
            Step::Admission,
            "a peer's revocation is not in force: no authority key this server holds for the organization proves it, and too many wait already; it is asked for again with every link, when those keys change and every few minutes",
            principal = claimed.principal_id,
            org = claimed.org,
            limit = KEPT
        );
    }
    Ok(())
}

async fn keys<P, J>(
    shared: &Shared<P, J>,
    federation: &Federation,
    peer: BrokerId,
) -> BrokerResult<Keys>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut keys = Keys::new();
    for org in federation.orgs_of(peer) {
        // An org without an anchor has none.
        if shared.anchor(org).is_some() {
            for certificate in crate::org_root::trust(shared, org).await?.authorities() {
                keys.insert(encode(certificate)?);
            }
        }
    }
    Ok(keys)
}

/// What is kept at `place`.
async fn waiting<P, J>(
    shared: &Shared<P, J>,
    place: DedupKey,
) -> BrokerResult<Vec<ForeignRevocation>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let kept = shared
        .journals
        .primary
        .state(JournalKind::Authority, Scope::Deployment, place)
        .await?;
    kept.map_or_else(|| Ok(Vec::new()), |bytes| decode(&bytes))
}

/// Change what is kept at `place` in one transaction, because other nodes of this deployment may
/// change it too. `edit` decides on what is kept at that moment, and says whether it changed it.
async fn change<P, J>(
    shared: &Shared<P, J>,
    place: DedupKey,
    edit: impl FnOnce(&mut Vec<ForeignRevocation>) -> BrokerResult<bool> + Send,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut tx = shared
        .journals
        .primary
        .begin_apply(JournalKind::Authority, Scope::Deployment, None)
        .await?;
    let mut kept = match tx.get(place).await? {
        Some(bytes) => decode(&bytes)?,
        None => Vec::new(),
    };
    if !edit(&mut kept)? {
        return Ok(());
    }
    if kept.is_empty() {
        tx.delete(place).await?;
    } else {
        tx.put(place, encode(&kept)?).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Forget `settled` at `place`. Each was applied or handed on before, and doing that twice changes
/// nothing.
async fn forget<P, J>(
    shared: &Shared<P, J>,
    place: DedupKey,
    settled: &[ForeignRevocation],
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if settled.is_empty() {
        return Ok(());
    }
    change(shared, place, |kept| {
        let before = kept.len();
        kept.retain(|held| !settled.contains(held));
        Ok(kept.len() != before)
    })
    .await?;
    note!(
        Info,
        Step::Admission,
        "revocations of peers that waited here are settled",
        settled = settled.len()
    );
    Ok(())
}

/// Judge what is kept for `peer` again.
async fn retry<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut settled = Vec::new();
    let mut failed = Ok(());
    for entry in waiting(shared, unproven(peer)).await? {
        if shared.cancel.is_cancelled() {
            break;
        }
        match settle(shared, federation, peer, &entry).await {
            Ok(true) => settled.push(entry),
            Ok(false) => {}
            Err(error) => {
                failed = Err(error);
                break;
            }
        }
    }
    forget(shared, unproven(peer), &settled).await?;
    failed
}

/// Visit a fair page of eligible requests. On failure, leave the request intact and
/// resume after it so that another scope can still make progress.
async fn apply_proven<P, J>(
    shared: &Arc<Shared<P, J>>,
    sessions: &Sessions,
    after: &mut Option<DedupKey>,
) -> BrokerResult<usize>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let primary = &shared.journals.primary;
    let Some(bytes) = primary
        .state(JournalKind::Authority, Scope::Deployment, proven())
        .await?
    else {
        return Ok(0);
    };
    let pending: Pending = decode(&bytes)?;
    let eligible = shared
        .leases
        .available(pending.values().map(|value| value.0).collect())
        .await?;
    let start = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
    let mut settled = Vec::new();
    for (&key, _) in pending
        .range((start, std::ops::Bound::Unbounded))
        .chain(pending.iter())
        .take(pending.len())
        .filter(|(_, value)| eligible.contains(&value.0))
        .take(BATCH)
    {
        if shared.cancel.is_cancelled() {
            return Ok(pending.len());
        }
        *after = Some(key);
        let Some(bytes) = primary
            .state(JournalKind::Authority, Scope::Deployment, key)
            .await?
        else {
            continue;
        };
        let entry: ForeignRevocation = decode(&bytes)?;
        match crate::authority::apply_foreign(shared, sessions, &entry).await {
            Ok(true) => settled.push(key),
            Ok(false) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "a proven revocation was not applied; tried again at the next pass",
                    outcome = error.outcome()
                )
            }
        }
    }
    if !settled.is_empty() {
        let mut tx = primary
            .begin_apply(JournalKind::Authority, Scope::Deployment, None)
            .await?;
        let Some(bytes) = tx.get(proven()).await? else {
            return Ok(0);
        };
        let mut current: Pending = decode(&bytes)?;
        for key in settled {
            current.remove(&key);
            tx.delete(key).await?;
        }
        if current.is_empty() {
            tx.delete(proven()).await?;
        } else {
            tx.put(proven(), encode(&current)?).await?;
        }
        tx.commit().await?;
        return Ok(current.len());
    }
    Ok(pending.len())
}

/// Judge what is kept for `peer` unless the last look (`judged`) still holds, and have what was turned
/// away sent again unless the look at that time does. Every node looks for itself, because any of them
/// may take new keys or keep another entry.
async fn follow<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    judged: &mut Option<Look>,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let turned_away = federation.turned_away(peer);
    let kept = waiting(shared, unproven(peer)).await?;
    if kept.is_empty() && turned_away.is_none() {
        *judged = None;
        return Ok(());
    }
    // Both are read before the judgement, so that a change during it leads to another.
    let keys = keys(shared, federation, peer).await?;
    let now = Look::new(&keys, &kept, shared.now())?;
    let mut done = Ok(());
    if !judged.is_some_and(|judged| judged.holds(&now)) {
        done = retry(shared, federation, peer).await;
        *judged = done.is_ok().then_some(now);
    }
    if let Some((before, reset)) = turned_away
        && !before.holds(&now)
    {
        reset.cancel();
    }
    done
}

/// Judge what is kept at the start, whenever [`Federation::judge_unproven`] asks for it and when the
/// keys that count or the entries kept are others than before, and every [`LOOK_AGAIN`].
pub(crate) async fn run<P, J>(
    shared: Arc<Shared<P, J>>,
    federation: Arc<Federation>,
    peer: BrokerId,
) where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // This peer's durable list outlives its links. Waiting for room to move
    // one of its proofs must not delay another peer's key changes.
    let mut judged = None;
    loop {
        let changed = federation.keys_changed.notified();
        if let Err(error) = follow(&shared, &federation, peer, &mut judged).await {
            note!(
                Warn,
                Step::Admission,
                "revocations of a peer that wait here could not all be judged; tried again soon",
                retry = RETRY,
                outcome = error.outcome()
            );
        }
        tokio::select! {
            () = shared.cancel.cancelled() => return,
            () = changed => {},
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}

/// Process pending writes even on a node without peer links.
/// Without peers and with stores of its own nothing is added to it, and one that is empty is done.
pub(crate) async fn run_proven<P, J>(shared: Arc<Shared<P, J>>, sessions: Arc<Sessions>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let grows = shared.federation.is_some() || shared.leases.renew_interval().is_some();
    let mut after = None;
    loop {
        match apply_proven(&shared, &sessions, &mut after).await {
            Ok(0) if !grows => return,
            Ok(_) => {}
            Err(error) => {
                note!(
                    Warn,
                    Step::Admission,
                    "proven revocations of peers could not all be applied; tried again soon",
                    outcome = error.outcome()
                );
            }
        }
        tokio::select! {
            () = shared.cancel.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}
