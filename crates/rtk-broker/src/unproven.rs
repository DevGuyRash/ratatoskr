//! A partner's revocations that this broker cannot prove yet (PRD §3.1, §18.6).
//!
//! Only an org's identity authority ends its people. A revocation whose credential no authority key
//! held here signed takes no effect, but it may be genuine: the org may have replaced its key, and
//! the new one has not come here. It is kept in the primary, apart for each peer, before the
//! checkpoint of the peer's replay may pass it, and the entries behind it apply. So is one that only
//! another node of this deployment may apply, which holds the lease of the person. Each is judged
//! again when this broker starts, when an org's authority keys change, at whichever node of the
//! deployment, when others are kept than were judged last, and when a link comes up.
//!
//! What nobody has proven yet is bounded for each peer, and nothing kept gives way: that could drop a
//! genuine one. Past the bound an entry is turned away, and from then on the link moves no checkpoint,
//! so the peer, whose journal has it for good, sends it again with every new link. The link is reset to
//! fetch it once other keys count or others are kept than when it was turned away, and every
//! [`LOOK_AGAIN`]. That is remembered with the link, and a new one, also after a restart, has it sent
//! again anyway. The price of the bound is a longer replay. A proven entry is always kept: there are no
//! more of them than real revocations.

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
use crate::wire::{decode, encode};

/// The most unproven revocations kept for one peer.
const KEPT: usize = 256;
/// The most bytes they take together.
const KEPT_BYTES: usize = 512 * 1024;
/// When to judge again after a passing failure, and how often to compare the keys while something
/// waits.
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
    fn new(keys: &Keys, kept: &[Kept], at: Timestamp) -> BrokerResult<Self> {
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

/// One that waits here.
#[derive(Serialize, Deserialize)]
struct Kept {
    entry: ForeignRevocation,
    /// A node of this deployment has proven it, and the one with the person's lease has to apply it.
    proven: bool,
}

fn key(peer: BrokerId) -> DedupKey {
    crate::wire::state_key("unproven-revocations", peer.as_bytes())
}

/// Judge a peer's revocation, and keep it if it cannot be applied here now. The caller handles the peer's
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
    let judged = crate::federation::judge(shared, federation, peer, &entry, false).await?;
    if !judged.waits() {
        return Ok(());
    }
    // Again under the lock: keys that changed in between are seen here, and those that change from
    // now on have a judgement of what is kept after them.
    let _serial = federation.unproven.lock().await;
    // Read before the judgement, so that keys which change during it differ from these.
    let known = keys(shared, federation, peer).await?;
    let judged = crate::federation::judge(shared, federation, peer, &entry, false).await?;
    if !judged.waits() {
        return Ok(());
    }
    let proven = judged == Foreign::Elsewhere;
    let claimed = entry.credential.statement.clone();
    let mut added = false;
    let mut full = None;
    change(shared, peer, |kept| {
        if let Some(held) = kept.iter_mut().find(|held| held.entry.repeats(&entry)) {
            let news = proven && !held.proven;
            held.proven |= proven;
            return Ok(news);
        }
        let unproven: Vec<_> = kept.iter().filter(|held| !held.proven).collect();
        let bytes = encode(&unproven)?.len() + encode(&entry)?.len();
        if !proven && (unproven.len() >= KEPT || bytes > KEPT_BYTES) {
            full = Some(Look::new(&known, kept, shared.now())?);
            return Ok(false);
        }
        kept.push(Kept { entry, proven });
        added = true;
        Ok(true)
    })
    .await?;
    if added && proven {
        tracing::info!(?peer, principal = %claimed.principal_id, org = %claimed.org, "a peer's revocation is kept for the node of this deployment that has to apply it");
    } else if let Some(look) = full {
        if turned_away.set(look).is_ok() {
            tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, "a peer's revocation is not in force: no authority key this server holds for the organization proves it, and too many wait already; it is asked for again with every link, when those keys change and every few minutes");
        }
    } else if added {
        tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, "a peer's revocation is not in force: no authority key this server holds for the organization proves it; kept until those keys change");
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

/// What is kept for `peer`.
async fn waiting<P, J>(shared: &Shared<P, J>, peer: BrokerId) -> BrokerResult<Vec<Kept>>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let kept = shared
        .journals
        .primary
        .state(JournalKind::Authority, Scope::Deployment, key(peer))
        .await?;
    kept.map_or_else(|| Ok(Vec::new()), |bytes| decode(&bytes))
}

/// Change what is kept for `peer` in one transaction, because other nodes of this deployment may
/// change it too. `edit` decides on what is kept at that moment, and says whether it changed it.
async fn change<P, J>(
    shared: &Shared<P, J>,
    peer: BrokerId,
    edit: impl FnOnce(&mut Vec<Kept>) -> BrokerResult<bool> + Send,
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
    let mut kept = match tx.get(key(peer)).await? {
        Some(bytes) => decode(&bytes)?,
        None => Vec::new(),
    };
    if !edit(&mut kept)? {
        return Ok(());
    }
    if kept.is_empty() {
        tx.delete(key(peer)).await?;
    } else {
        tx.put(key(peer), encode(&kept)?).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Judge what is kept for `peer` again, and forget what is settled. An entry is applied before it is
/// forgotten, and applying it twice changes nothing. Whether nothing is left for another node to apply.
async fn retry<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let _serial = federation.unproven.lock().await;
    let mut settled = Vec::new();
    let mut elsewhere = Vec::new();
    let mut failed = None;
    for Kept { entry, proven } in waiting(shared, peer).await? {
        if shared.cancel.is_cancelled() {
            break;
        }
        match crate::federation::judge(shared, federation, peer, &entry, proven).await {
            Ok(Foreign::Unproven) => {}
            Ok(Foreign::Elsewhere) => elsewhere.push(entry),
            Ok(Foreign::Applied | Foreign::Ignored) => settled.push(entry),
            Err(error) => {
                failed = Some(error);
                break;
            }
        }
    }
    let among =
        |some: &[ForeignRevocation], held: &Kept| some.iter().any(|one| one.repeats(&held.entry));
    if !settled.is_empty() || !elsewhere.is_empty() {
        change(shared, peer, |kept| {
            let before = kept.len();
            kept.retain(|held| !among(&settled, held));
            let mut changed = kept.len() != before;
            for held in kept.iter_mut() {
                if !held.proven && among(&elsewhere, held) {
                    held.proven = true;
                    changed = true;
                }
            }
            Ok(changed)
        })
        .await?;
    }
    if !settled.is_empty() {
        tracing::info!(
            ?peer,
            settled = settled.len(),
            "revocations of a peer that waited here are settled"
        );
        federation.fetch_turned_away(peer);
    }
    failed.map_or(Ok(elsewhere.is_empty()), Err)
}

/// Judge what is kept for `peer` unless the last look (`judged`) still holds, and have what was turned
/// away sent again unless the look at that time does. Every node looks for itself, because any of them
/// may take new keys or keep another entry, and only the one with the lease may apply it.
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
    let kept = waiting(shared, peer).await?;
    if kept.is_empty() && turned_away.is_none() {
        return Ok(());
    }
    // Both are read before the judgement, so that a change during it leads to another.
    let keys = keys(shared, federation, peer).await?;
    let now = Look::new(&keys, &kept, shared.now())?;
    let mut done = Ok(true);
    if !judged.is_some_and(|judged| judged.holds(&now)) {
        done = retry(shared, federation, peer).await;
        // What another node has to apply is tried again soon, because that node may stop first.
        *judged = matches!(done, Ok(true)).then_some(now);
    }
    if turned_away.is_some_and(|before| !before.holds(&now)) {
        federation.fetch_turned_away(peer);
    }
    done?;
    Ok(())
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
            () = federation.keys_changed.notified() => judged.clear(),
            () = tokio::time::sleep(RETRY) => {}
        }
    }
}
