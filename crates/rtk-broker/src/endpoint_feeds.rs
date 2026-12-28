//! Native endpoint authority freshness (§4.6, §7.11, §8.5). A signed response binds the caller,
//! fresh challenge, exact space set and the endpoint's durable per-scope cursors to the durable
//! authority heads observed by this broker. Only the entries after each cursor are read, so a
//! refresh costs what was journaled since the last one. Burns are carried as their burn-feed
//! notices; secret revocations as their handles.
use crate::{BrokerError, BrokerResult, context::Shared};
use rtk_crypto::{KeyClass, StatementClass};
use rtk_proto::{
    AuthorityEvent, BurnNotice, EntryHash, FeedHead, Frame, KtTreeHead, Scope, Signed, Statement,
};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_types::{DeviceId, Generation, Outcome, SecretHandleId, Seq, SpaceId, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Journal entries one refresh reads before it answers with a partial snapshot. The endpoint
/// persists the partial cursors and asks again; only a complete snapshot claims fresh heads.
pub const MAX_FEED_ENTRIES: usize = 4096;
const PAGE: usize = 128;

/// One authority-journal scope that an endpoint has applied through `position`, with an opaque
/// broker-keyed entry anchor in `hash`. A scope without a cursor is read from its first entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedCursor {
    pub scope: Scope,
    pub position: u64,
    pub hash: EntryHash,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct FeedQuery {
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
    /// The endpoint's durable cursors, one per scope at most, positions above zero.
    pub cursors: Vec<FeedCursor>,
}
impl Statement for FeedQuery {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-query", KeyClass::Device)
    }
}

/// Wire-compatible with the SDK's existing feed document. Values are never feed data.
#[derive(Clone, Serialize, Deserialize)]
pub struct AuthorityFeeds {
    pub revocation_head: Option<(FeedHead, Timestamp)>,
    pub revoked_tokens: Vec<Vec<u8>>,
    pub burn_head: Option<(FeedHead, Timestamp)>,
    pub tombstones: Vec<Signed<rtk_proto::Tombstone>>,
    pub kt_head: Option<KtTreeHead>,
    pub kt_at: Option<Timestamp>,
}
impl Statement for AuthorityFeeds {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feeds/2", KeyClass::Broker)
    }
}
/// A revocation of a secret as the authority journal holds it. The broker does not know whose
/// secret it is, so it says who asked: a holder counts it only from the creator its policy
/// names, in the space the secret was created in (§7.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RevokedSecret {
    pub space: SpaceId,
    pub handle: SecretHandleId,
    /// The principal whose verified credential the request carried.
    pub issuer: rtk_types::PrincipalId,
    /// Only the generations up to this one ended; none means the secret, for good.
    pub through: Option<Generation>,
}
#[derive(Serialize, Deserialize)]
pub struct FeedSnapshot {
    pub nonce: [u8; 32],
    pub device: DeviceId,
    pub spaces: Vec<SpaceId>,
    /// The query's cursors this snapshot continues from.
    pub after: Vec<FeedCursor>,
    /// Where each scope was read through; the endpoint persists them as its next cursors.
    pub cursors: Vec<FeedCursor>,
    /// Signed heads, present only when every scope was read through its head. A partial
    /// snapshot claims no freshness: the endpoint persists its cursors and asks again.
    pub feeds: Option<Signed<AuthorityFeeds>>,
    /// Secret revocations journaled after the cursors.
    pub revoked_secrets: Vec<RevokedSecret>,
    /// Burn-feed notices journaled in the queried spaces after the cursors (§8.5).
    pub burns: Vec<BurnNotice>,
    /// The last sequenced position of each queried space's log, read after the time the signed
    /// heads carry: who has applied the log up to there has missed no removal and no rotation
    /// sequenced by that time (§3.9, §4.7).
    pub logs: Vec<(SpaceId, Seq)>,
}
impl Statement for FeedSnapshot {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.sdk.authority-feed-snapshot", KeyClass::Broker)
    }
}

/// After settlement, cap both feeds before observing the roster. A removal
/// racing this read must never expose entries committed after the device left.
pub(crate) async fn member_head<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
    caller: &crate::Caller,
) -> BrokerResult<rtk_store::JournalHead>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let head = shared.journals.authority.head(Scope::Space(space)).await?;
    if !is_member(shared, space, caller).await? {
        return Err(BrokerError::not_found());
    }
    rtk_env::failpoints::rendezvous("broker.member_head").await;
    Ok(head)
}

/// How long the identity authority beside this broker may take to state the head of its log.
const HEAD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The head of the log that members pinned (§5.1), which with an identity authority beside this broker is
/// the authority's. The log of this broker is another one then, and its head would look to every
/// endpoint like a step back of the one it follows. `None` while the head cannot be stated.
async fn pinned_log_head<P, J>(shared: &Shared<P, J>) -> Option<rtk_kt::LogHead>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let Some(service) = &shared.enrollment else {
        shared.kt.require_complete().ok()?;
        return Some(shared.kt.head());
    };
    let asked = service.transparency(crate::TransparencyQuery::Checkpoint);
    let note = tokio::time::timeout(HEAD_WAIT, asked).await.ok()?.ok()??;
    let note = rtk_kt::CheckpointNote::from_note(note).ok()?;
    Some(note.head().clone())
}

/// While KT still lists the previous key, the device must sync burns and revocations
/// before processing the space log that confirms its rotation. Give that reader the
/// same time to finish a slow lookup as any other member.
pub(crate) async fn is_member<P, J>(
    shared: &Shared<P, J>,
    space: SpaceId,
    caller: &crate::Caller,
) -> BrokerResult<bool>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let register = crate::space::roster_key();
    let Some(bytes) = shared
        .journals
        .primary
        .read_register(space, register)
        .await?
    else {
        return Ok(false);
    };
    let roster: crate::wire::Roster = crate::wire::decode(&bytes)?;
    Ok(roster.members.get(&caller.device).is_some_and(|entry| {
        entry.matches_caller(caller, crate::wire::MemberKey::CurrentOrPrevious)
    }))
}

pub(crate) async fn handle<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &crate::Caller,
    frame: &Frame,
) -> BrokerResult<Frame>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let signed: Signed<FeedQuery> = crate::wire::decode(&frame.body)?;
    let query = signed.verify(&caller.key)?;
    if query.device != caller.device
        || query.spaces.len() > 1024
        || query.spaces.iter().collect::<BTreeSet<_>>().len() != query.spaces.len()
    {
        return Err(BrokerError::refused(Outcome::PolicyDenied));
    }
    if shared.caller_revoked(caller).await? {
        return Err(BrokerError::refused(Outcome::NotAdmitted));
    }
    // The timestamp precedes all observations: later concurrent commits remain within the
    // PRD freshness bound, and cannot be mislabeled as having preceded this snapshot.
    let mut at = shared.now();
    let mut logs = Vec::with_capacity(query.spaces.len());
    let mut scopes = BTreeMap::from([
        (Scope::Principal(caller.principal), None),
        (Scope::Org(caller.org), None),
        (Scope::Deployment, None),
    ]);
    for space in &query.spaces {
        let scope = Scope::Space(*space);
        shared.journals.settle(scope).await?;
        // Establish the common time before observing any signed head. On rollback
        // a later space may already have witnessed a higher timestamp.
        let state: crate::journal::SpaceState = crate::wire::decode(
            &shared
                .journals
                .primary
                .read_register(*space, crate::journal::space_state_key())
                .await?
                .ok_or_else(BrokerError::not_found)?,
        )?;
        at = state.time(at);
    }
    for space in &query.spaces {
        let head = member_head(shared, *space, caller).await?;
        let (through, _) = crate::space::observe(shared, *space, at).await?;
        logs.push((*space, through));
        scopes.insert(Scope::Space(*space), Some(head));
    }
    let mut after = BTreeMap::new();
    for cursor in &query.cursors {
        if cursor.position == 0
            || !scopes.contains_key(&cursor.scope)
            || after.insert(cursor.scope, *cursor).is_some()
        {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
    }
    let mut budget = MAX_FEED_ENTRIES;
    let mut complete = true;
    let mut position = 0u64;
    let mut heads = Vec::new();
    let mut cursors = Vec::new();
    let mut revoked_secrets = BTreeSet::new();
    let mut burns = Vec::new();
    for (scope, observed) in scopes {
        let head = match observed {
            Some(head) => head,
            None => shared.journals.authority.head(scope).await?,
        };
        position = position
            .checked_add(head.position)
            .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
        heads.push((
            scope,
            head.position,
            shared.keys.member_journal_hash(scope, head.hash)?,
        ));
        let mut through = match after.get(&scope) {
            Some(cursor) => {
                // The endpoint applied entries this journal no longer has: the authority
                // journal is incomplete here, which fails closed (§19).
                if cursor.position > head.position {
                    return Err(BrokerError::refused(Outcome::JournalUnavailable));
                }
                let hash = if cursor.position == head.position {
                    head.hash
                } else {
                    shared
                        .journals
                        .authority
                        .read_from(scope, cursor.position, 1)
                        .await?
                        .first()
                        .filter(|entry| entry.position() == cursor.position)
                        .map(rtk_proto::JournalEntry::hash)
                        .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?
                };
                // A different entry at an applied position is a forked authority history.
                if shared.keys.member_journal_hash(scope, hash)? != cursor.hash {
                    return Err(BrokerError::refused(Outcome::PolicyDenied));
                }
                *cursor
            }
            None => FeedCursor {
                scope,
                position: 0,
                hash: EntryHash::GENESIS,
            },
        };
        while through.position < head.position && budget > 0 {
            let from = through
                .position
                .checked_add(1)
                .ok_or_else(|| BrokerError::refused(Outcome::JournalUnavailable))?;
            let entries = shared
                .journals
                .authority
                .read_from(scope, from, PAGE.min(budget))
                .await?;
            if entries.is_empty() {
                return Err(BrokerError::refused(Outcome::JournalUnavailable));
            }
            for entry in entries {
                if entry.position() > head.position || budget == 0 {
                    break;
                }
                // The hash chain continues from the cursor; a gap is a journal failure.
                if entry.position() != through.position + 1
                    || shared.keys.member_journal_hash(scope, entry.prev_hash())? != through.hash
                {
                    return Err(BrokerError::refused(Outcome::JournalUnavailable));
                }
                budget -= 1;
                through = FeedCursor {
                    scope,
                    position: entry.position(),
                    hash: shared.keys.member_journal_hash(scope, entry.hash())?,
                };
                let Some((event, data)) = crate::journal::recorded_event(entry.body())? else {
                    continue;
                };
                match event {
                    AuthorityEvent::Revocation { target, .. } => {
                        let (space, handle, through) = match target {
                            rtk_proto::RevocationTarget::Secret { space, handle } => {
                                (space, handle, None)
                            }
                            rtk_proto::RevocationTarget::SecretThrough {
                                space,
                                handle,
                                through,
                            } => (space, handle, Some(through)),
                            _ => continue,
                        };
                        if scope == Scope::Space(space)
                            && let Some(credential) = data.credential
                        {
                            revoked_secrets.insert(RevokedSecret {
                                space,
                                handle,
                                issuer: credential.statement.principal_id,
                                through,
                            });
                        }
                    }
                    AuthorityEvent::Burn(notice) if scope == Scope::Space(notice.space) => {
                        burns.push(notice);
                    }
                    _ => {}
                }
            }
        }
        complete &= through.position == head.position;
        if through.position > 0 {
            cursors.push(through);
        }
    }
    let feeds = if complete {
        let head = FeedHead {
            position,
            hash: rtk_proto::tagged_digest("ratatoskr.sdk.authority-head-set-private/2", &heads)?,
        };
        let kt = pinned_log_head(shared).await;
        Some(Signed::sign(
            AuthorityFeeds {
                revocation_head: Some((head, at)),
                revoked_tokens: Vec::new(),
                // Every burn journaled through this head is in `burns`, so the head is complete.
                burn_head: Some((head, at)),
                tombstones: Vec::new(),
                kt_at: kt.as_ref().map(|_| at),
                kt_head: kt.map(|kt| KtTreeHead {
                    tree_size: kt.size,
                    root_hash: kt.root,
                }),
            },
            shared.keys.signing(),
        )?)
    } else {
        None
    };
    let snapshot = Signed::sign(
        FeedSnapshot {
            nonce: query.nonce,
            device: query.device,
            spaces: query.spaces.clone(),
            after: query.cursors.clone(),
            cursors,
            feeds,
            revoked_secrets: revoked_secrets.into_iter().collect(),
            burns,
            logs,
        },
        shared.keys.signing(),
    )?;
    Ok(Frame {
        cap: frame.cap.clone(),
        op: frame.op.clone(),
        corr: frame.corr,
        body: rtk_codec::to_vec(&snapshot)?,
    })
}
