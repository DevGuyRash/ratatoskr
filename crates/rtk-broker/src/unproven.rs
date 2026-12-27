//! A partner's revocations that this broker cannot prove yet (PRD §3.1, §18.6).
//!
//! Only an org's identity authority ends its people. A revocation whose credential no authority key
//! held here signed takes no effect, but it may be genuine: the org may have replaced its key, and
//! the new one has not come here. It is kept in the primary, apart for each peer, before the
//! checkpoint of the peer's replay may pass it, and the entries behind it apply. Each is judged
//! again when this broker starts, when an org's authority keys change, at whichever node of the
//! deployment, when others are kept than were judged last, and when a link comes up.
//!
//! What is kept for a peer is bounded, and nothing kept gives way: that could drop a genuine one.
//! Past the bound an entry is turned away, and from then on the link moves no checkpoint, so the peer,
//! whose journal has it for good, sends it again with every new link. The link is reset to fetch it
//! once other keys count or others are kept than when it was turned away, and every [`LOOK_AGAIN`].
//! That is remembered with the link, and a new one, also after a restart, has it sent again anyway. The
//! price of the bound is a longer replay.
//!
//! A proven revocation is never among them. Where another node of this deployment holds the lease of
//! the person, it goes into one list of the whole deployment, whichever peer it came from, and the node
//! that has or gets the lease applies it. That may be a node without peers, so every node looks at the
//! list. The proof is not asked for again, because the key may be gone. There are no more of these than
//! real revocations.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rtk_proto::{AuthorityEvent, BrokerId, DedupKey, PrincipalCredential, Scope, Signed};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use rtk_types::{DurationMs, Timestamp};
use serde::{Deserialize, Serialize};

use crate::authority::Foreign;
use crate::context::Shared;
use crate::error::BrokerResult;
use crate::federation::{Federation, Route};
use crate::session::Sessions;
use crate::wire::{decode, encode};

/// The most revocations kept for one peer.
const KEPT: usize = 256;
/// The most bytes they take together.
const KEPT_BYTES: usize = 512 * 1024;
/// When to judge again after a passing failure, and how often to compare the keys and to try the
/// proven ones while something waits.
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
    pub(crate) route: Route,
    pub(crate) credential: Box<Signed<PrincipalCredential>>,
    pub(crate) event: Box<AuthorityEvent>,
}

impl ForeignRevocation {
    /// Whether both say the same, whichever way they came.
    fn repeats(&self, other: &Self) -> bool {
        self.credential == other.credential && self.event == other.event
    }
}

/// Where the unproven ones of `peer` are kept.
fn unproven(peer: BrokerId) -> DedupKey {
    crate::wire::state_key("unproven-revocations", peer.as_bytes())
}

/// Where the proven ones wait for the node that may apply them.
fn proven() -> DedupKey {
    crate::wire::state_key("proven-revocations", &[])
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
    let applied = crate::authority::apply_foreign(
        shared,
        &federation.sessions,
        &entry.credential,
        &entry.event,
    )
    .await;
    if !matches!(applied, Ok(true)) {
        // Also after a failure: when it is tried again, the key that proved it may be gone.
        change(shared, proven(), |waiting| {
            let news = !waiting.iter().any(|held| held.repeats(entry));
            if news {
                waiting.push(entry.clone());
            }
            Ok(news)
        })
        .await?;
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
    // Again under the lock: keys that changed in between are seen here, and those that change from
    // now on have a judgement of what is kept after them.
    let _serial = federation.unproven.lock().await;
    // Read before the judgement, so that keys which change during it differ from these.
    let known = keys(shared, federation, peer).await?;
    if settle(shared, federation, peer, &entry).await? {
        return Ok(());
    }
    let mut full = None;
    change(shared, unproven(peer), |kept| {
        if kept.iter().any(|held| held.repeats(&entry)) {
            return Ok(false);
        }
        kept.push(entry.clone());
        if kept.len() > KEPT || encode(kept)?.len() > KEPT_BYTES {
            kept.pop();
            full = Some(Look::new(&known, kept, shared.now())?);
            return Ok(false);
        }
        let claimed = &entry.credential.statement;
        tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, waiting = kept.len(), "a peer's revocation is not in force: no authority key this server holds for the organization proves it; kept until those keys change");
        Ok(true)
    })
    .await?;
    if let Some(look) = full
        && turned_away.set(look).is_ok()
    {
        let claimed = &entry.credential.statement;
        tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, "a peer's revocation is not in force: no authority key this server holds for the organization proves it, and too many wait already; it is asked for again with every link, when those keys change and every few minutes");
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
        kept.retain(|held| !settled.iter().any(|one| one.repeats(held)));
        Ok(kept.len() != before)
    })
    .await?;
    tracing::info!(
        settled = settled.len(),
        "revocations of peers that waited here are settled"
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
    let _serial = federation.unproven.lock().await;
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

/// Apply the proven ones whose lease this node has or gets. Tried in every round, because the node that
/// has it may stop first. Whether none is left.
async fn apply_proven<P, J>(shared: &Arc<Shared<P, J>>, sessions: &Sessions) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut settled = Vec::new();
    let mut failed = Ok(());
    let entries = waiting(shared, proven()).await?;
    let count = entries.len();
    for entry in entries {
        if shared.cancel.is_cancelled() {
            break;
        }
        match crate::authority::apply_foreign(shared, sessions, &entry.credential, &entry.event)
            .await
        {
            Ok(true) => settled.push(entry),
            Ok(false) => {}
            Err(error) => failed = Err(error),
        }
    }
    forget(shared, proven(), &settled).await?;
    failed.map(|()| settled.len() == count)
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
    if turned_away.is_some_and(|before| !before.holds(&now)) {
        federation.fetch_turned_away(peer);
    }
    done
}

/// Judge what is kept at the start, whenever [`Federation::judge_unproven`] asks for it and when the
/// keys that count or the entries kept are others than before, and every [`LOOK_AGAIN`].
pub(crate) async fn run<P, J>(shared: Arc<Shared<P, J>>, federation: Arc<Federation>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    // The last look at each peer's, if that judged all of them.
    let mut judged: BTreeMap<BrokerId, Option<Look>> = BTreeMap::new();
    loop {
        for peer in federation.pinned() {
            let judged = judged.entry(peer).or_default();
            if let Err(error) = follow(&shared, &federation, peer, judged).await {
                tracing::warn!(%error, ?peer, "revocations of a peer that wait here could not all be judged; tried again soon");
            }
        }
        tokio::select! {
            () = shared.cancel.cancelled() => return,
            () = federation.keys_changed.notified() => {},
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}

/// Apply the proven ones that wait in the list of the deployment, whether or not this node has peers.
/// Without peers and with stores of its own nothing is added to it, and one that is empty is done.
pub(crate) async fn run_proven<P, J>(shared: Arc<Shared<P, J>>, sessions: Arc<Sessions>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let grows = shared.federation.is_some() || shared.leases.renew_interval().is_some();
    loop {
        match apply_proven(&shared, &sessions).await {
            Ok(true) if !grows => return,
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(%error, "proven revocations of peers could not all be applied; tried again soon");
            }
        }
        tokio::select! {
            () = shared.cancel.cancelled() => return,
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}
