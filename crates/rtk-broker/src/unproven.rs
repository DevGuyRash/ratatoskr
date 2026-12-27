//! A partner's revocations that this broker cannot prove yet (PRD §3.1, §18.6).
//!
//! Only an org's identity authority ends its people. A revocation whose credential no authority key
//! held here signed takes no effect, but it may be genuine: the org may have replaced its key, and
//! the new one has not come here. It is kept in the primary, apart for each peer, before the
//! checkpoint of the peer's replay may pass it, and the entries behind it apply. Each is judged
//! again when this broker starts, when an org's authority keys change here and when a link comes up.
//!
//! What is kept for a peer is bounded, and nothing kept gives way: that could drop a genuine one.
//! Past the bound an entry is turned away, and from then on the link moves no checkpoint, so the
//! peer, whose journal has it for good, sends it again with every new link. The link is reset to
//! fetch it once a later judgement made room, and once the authority keys known here are others than
//! those it was turned away under, which may prove it whatever is kept. The price of the bound is a
//! longer replay.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rtk_proto::{AuthorityEvent, BrokerId, DedupKey, PrincipalCredential, Scope, Signed};
use rtk_store::{ApplyTxn, JournalApplier, JournalKind, JournalStore, PrimaryStore};
use serde::{Deserialize, Serialize};

use crate::authority::Foreign;
use crate::context::Shared;
use crate::error::BrokerResult;
use crate::federation::{Federation, Route};
use crate::wire::{decode, encode};

/// The most revocations kept for one peer.
const KEPT: usize = 256;
/// The most bytes they take together.
const KEPT_BYTES: usize = 512 * 1024;
/// When to judge again after a passing failure, and how often to compare the keys while something is
/// turned away: another node of this deployment may take new ones.
const RETRY: Duration = Duration::from_secs(10);

/// The certificates of the authority keys that count here for the orgs a peer speaks for.
pub(crate) type Keys = BTreeSet<Vec<u8>>;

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

fn key(peer: BrokerId) -> DedupKey {
    crate::wire::state_key("unproven-revocations", peer.as_bytes())
}

/// Judge a peer's revocation, and keep it if it cannot be proven. The caller handles the peer's
/// entries in their order, so a checkpoint behind this one finds it applied or kept, or
/// `turned_away` set, which the caller's link holds and which forbids the checkpoint.
pub(crate) async fn take<P, J>(
    shared: &Arc<Shared<P, J>>,
    federation: &Arc<Federation>,
    peer: BrokerId,
    turned_away: &OnceLock<Keys>,
    entry: ForeignRevocation,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if crate::federation::judge(shared, federation, peer, &entry).await? != Foreign::Unproven {
        return Ok(());
    }
    // Again under the lock: keys that changed in between are seen here, and those that change from
    // now on have a judgement of what is kept after them.
    let _serial = federation.unproven.lock().await;
    // Read before the judgement, so that keys which change during it differ from these.
    let known = keys(shared, federation, peer).await?;
    if crate::federation::judge(shared, federation, peer, &entry).await? != Foreign::Unproven {
        return Ok(());
    }
    let mut full = false;
    change(shared, peer, |kept| {
        if kept.iter().any(|held| held.repeats(&entry)) {
            return Ok(false);
        }
        let bytes = encode(kept)?.len() + encode(&entry)?.len();
        full = kept.len() >= KEPT || bytes > KEPT_BYTES;
        if !full {
            let claimed = &entry.credential.statement;
            tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, waiting = kept.len() + 1, "a peer's revocation is not in force: no authority key this server holds for the organization proves it; kept until those keys change");
            kept.push(entry.clone());
        }
        Ok(!full)
    })
    .await?;
    if !full {
        // Another node may have taken new keys, and judged what was kept, just before this was.
        if known != keys(shared, federation, peer).await? {
            federation.judge_unproven();
        }
    } else if turned_away.set(known).is_ok() {
        let claimed = &entry.credential.statement;
        tracing::warn!(?peer, principal = %claimed.principal_id, org = %claimed.org, "a peer's revocation is not in force: no authority key this server holds for the organization proves it, and too many wait already; it is asked for again with every link and when those keys change");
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
async fn waiting<P, J>(
    shared: &Shared<P, J>,
    peer: BrokerId,
) -> BrokerResult<Vec<ForeignRevocation>>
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
/// forgotten, and applying it twice changes nothing.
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
    for entry in waiting(shared, peer).await? {
        if shared.cancel.is_cancelled() {
            break;
        }
        match crate::federation::judge(shared, federation, peer, &entry).await {
            Ok(Foreign::Unproven) => {}
            Ok(Foreign::Applied | Foreign::Ignored) => settled.push(entry),
            Err(error) => {
                failed = Err(error);
                break;
            }
        }
    }
    if settled.is_empty() {
        return failed;
    }
    let count = settled.len();
    change(shared, peer, |kept| {
        kept.retain(|held| !settled.contains(held));
        Ok(true)
    })
    .await?;
    tracing::info!(
        ?peer,
        settled = count,
        "revocations of a peer that waited for an authority key are settled"
    );
    federation.fetch_turned_away(peer);
    failed
}

/// Have what was turned away sent again if other authority keys count now than did then. The new link
/// remembers these, so one change asks once.
async fn fetch_provable<P, J>(
    shared: &Shared<P, J>,
    federation: &Federation,
    peer: BrokerId,
) -> BrokerResult<()>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    if let Some(before) = federation.turned_away(peer)
        && before != keys(shared, federation, peer).await?
    {
        federation.fetch_turned_away(peer);
    }
    Ok(())
}

/// Judge what is kept at the start and whenever [`Federation::judge_unproven`] asks for it, and ask
/// again for what was turned away when the authority keys change.
pub(crate) async fn run<P, J>(shared: Arc<Shared<P, J>>, federation: Arc<Federation>)
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let mut judge = true;
    loop {
        let mut failed = false;
        for peer in federation.pinned() {
            let judged = if judge {
                retry(&shared, &federation, peer).await
            } else {
                Ok(())
            };
            let fetched = fetch_provable(&shared, &federation, peer).await;
            if let Err(error) = judged.and(fetched) {
                tracing::warn!(%error, ?peer, "revocations of a peer that wait for a proof could not be judged; tried again soon");
                failed = true;
            }
        }
        judge = tokio::select! {
            () = shared.cancel.cancelled() => return,
            () = federation.keys_changed.notified() => true,
            () = tokio::time::sleep(RETRY) => failed,
        };
    }
}
