//! What the broker does with the posts of a transparent space, which it can read (§6.2): it
//! searches them for whoever may read them (§6.10, §13.1), counts reactions and ranks posts by
//! them where the space is Listed (§6.9), serves the newest in a feed (§17.5), and leaves out what
//! the operator's moderators hide (§13.1).
//!
//! A sealed space has no posts. Every function here answers for one exactly as for a space that
//! does not exist.
//!
//! Reactions and edits come after the post they are about, so what they add up to is kept beside
//! the log, in the transaction that sequences or burns them: a [`Standing`] for each post, filed
//! under its first version, and one ranking for the space.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rtk_proto::{Card, Payload, ReactionToken, SealedBody, Signed, SignedHeader};
use rtk_store::{
    ApplyTxn, JournalApplier, JournalStore, PrimaryStore, SequencedItem, SequencedTxn, StateTable,
    StoreResult,
};
use rtk_types::{
    Confidentiality, Generation, HeaderDigest, MessageRef, Outcome, PrincipalId, Seq, SpaceId,
    Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};

use crate::context::{Caller, Shared};
use crate::error::{BrokerError, BrokerResult};
use crate::policy::SpacePolicy;
use crate::session::ask;
use crate::space::{Command, handle, run_compute};
use crate::wire::{
    FoundPost, LogRecord, MessageRecord, PostOrder, ShownPost, SpaceSearch, SpaceSearchResults,
    decode, encode, state_key,
};

/// The most posts a feed carries.
const FEED_POSTS: usize = 50;
/// The most posts one search answers with.
const SEARCH_POSTS: usize = 50;
/// The most log positions one search reads; the reader continues from where it stopped.
const SEARCH_WINDOW: u64 = 4096;
/// The most log positions it reads at a time, and about how many bytes in all, whatever it finds.
const SEARCH_PAGE: usize = 16;
const SEARCH_BYTES: usize = 16 * 1024 * 1024;
/// The posts kept at hand for the feed: more than it carries, for those that burn or are hidden.
const RECENT: usize = 2 * FEED_POSTS;
/// About how many bytes a feed reads below those when too many of them are gone, and how many
/// positions at a time.
const REFILL_BYTES: usize = 2 * 1024 * 1024;
const REFILL_PAGE: usize = 4;
/// The most posts a space ranks. A post that drops out returns with its next reaction, because
/// its own standing keeps the count.
const RANKED: usize = 1024;
/// Where a post, an edit or a reaction belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    digest: HeaderDigest,
    /// The first version of the post it is, or is about.
    root: Seq,
}

/// A post as it stands. It is gone once its current version burned: a version that was superseded
/// is history (§6.10), and is never shown again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Standing {
    author: PrincipalId,
    /// The version to show: the post itself, or the last edit of it.
    current: Seq,
    /// A moderator the operator named took it out of what the broker shows.
    hidden: bool,
    /// Each principal's current reaction and where it was sequenced.
    reactions: BTreeMap<PrincipalId, (ReactionToken, Seq)>,
}

impl Standing {
    /// What the post is ranked by: how many principals but its author reacted to it, other than to
    /// disagree. The PRD leaves the formula open (§6.9); nobody lifts their own post, and what
    /// everyone rejects does not come out on top. Who left the space since still counts: they
    /// reacted as members.
    fn rank(&self) -> usize {
        self.reactions
            .iter()
            .filter(|(who, (token, _))| **who != self.author && *token != ReactionToken::Disagree)
            .count()
    }

    fn counts(&self) -> BTreeMap<ReactionToken, u32> {
        let mut counts = BTreeMap::new();
        for (token, _) in self.reactions.values() {
            *counts.entry(*token).or_default() += 1;
        }
        counts
    }
}

fn place_key(seq: Seq) -> rtk_proto::DedupKey {
    state_key("post-place", &seq.0.to_be_bytes())
}

fn standing_key(root: Seq) -> rtk_proto::DedupKey {
    state_key("post-standing", &root.0.to_be_bytes())
}

fn ranking_key() -> rtk_proto::DedupKey {
    state_key("post-ranking", &[])
}

/// The newest posts anyone may read where the space is Listed, in their current versions. A feed
/// reads these first, so what it costs seldom depends on what else is in the space.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Recent {
    posts: BTreeSet<Seq>,
    /// There were more, which are not here.
    older: bool,
}

fn recent_key() -> rtk_proto::DedupKey {
    state_key("post-recent", &[])
}

fn public_key() -> rtk_proto::DedupKey {
    state_key("post-public-since", &[])
}

/// A policy takes effect while `next` is the next position. A space that becomes Listed is public
/// from there on: what was said before was said to the members and the host, and stays with them.
/// Part of the transaction that applies the policy, also on a restore, where a later position than
/// the first time only shows less.
pub(crate) async fn policy_applied<T: ApplyTxn>(
    tx: &mut T,
    before: Option<&SpacePolicy>,
    policy: &SpacePolicy,
    next: Seq,
) -> StoreResult<()> {
    if policy.confidentiality != Confidentiality::Transparent {
        return Ok(());
    }
    let listed = before.is_some_and(SpacePolicy::lists);
    match (listed, policy.lists()) {
        (false, true) => {
            let bytes = rtk_codec::to_vec(&next)
                .map_err(|e| rtk_store::StoreError::Invalid(e.to_string()))?;
            tx.put_sequenced(StateTable::Registers, public_key(), bytes)
                .await
        }
        (true, false) => {
            tx.delete_sequenced(StateTable::Registers, public_key())
                .await
        }
        _ => Ok(()),
    }
}

/// Where the space became Listed, if it is.
pub(crate) async fn public_since<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
) -> BrokerResult<Option<Seq>> {
    primary
        .read_register(space, public_key())
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()
}

/// Put `root` in the ranking with `count` reactions, or out of it without any.
fn rank(ranking: &mut BTreeMap<Seq, u32>, root: Seq, count: usize) {
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    if count == 0 {
        ranking.remove(&root);
        return;
    }
    ranking.insert(root, count);
    if ranking.len() > RANKED
        && let Some(last) = ranking
            .iter()
            .min_by_key(|(seq, count)| (**count, **seq))
            .map(|(seq, _)| *seq)
    {
        ranking.remove(&last);
    }
}

/// A clear message being sequenced.
#[derive(Clone, Copy)]
pub(crate) struct Sequenced<'a> {
    pub(crate) seq: Seq,
    pub(crate) digest: HeaderDigest,
    pub(crate) author: PrincipalId,
    pub(crate) header: &'a rtk_proto::PublicHeader,
}

/// A version of a post at `seq` takes the place of `replaced` among the recent ones, if anyone may
/// read it and it has something to read.
async fn recent<T: SequencedTxn>(
    txn: &mut T,
    message: Sequenced<'_>,
    body: &SealedBody,
    replaced: Option<Seq>,
) -> BrokerResult<()> {
    const TABLE: StateTable = StateTable::Registers;
    let readable = shows(message.header, None)
        && matches!(rtk_delivery::readable_text(&body.payload), Ok(Some(_)));
    if !readable && replaced.is_none() {
        return Ok(());
    }
    let mut recent: Recent = match txn.get(TABLE, recent_key()).await? {
        Some(bytes) => decode(&bytes)?,
        None => Recent::default(),
    };
    if let Some(replaced) = replaced {
        recent.posts.remove(&replaced);
    }
    if readable {
        recent.posts.insert(message.seq);
        if recent.posts.len() > RECENT {
            recent.posts.pop_first();
            recent.older = true;
        }
    }
    txn.put(TABLE, recent_key(), encode(&recent)?).await?;
    Ok(())
}

/// Take a clear message into account, in the transaction that sequences it.
pub(crate) async fn sequenced<T: SequencedTxn>(
    txn: &mut T,
    message: Sequenced<'_>,
    body: &SealedBody,
) -> BrokerResult<()> {
    let Sequenced {
        seq,
        digest,
        author,
        ..
    } = message;
    const TABLE: StateTable = StateTable::Registers;
    let about = match &body.payload {
        Payload::Reaction(reaction) => Some(reaction.target),
        Payload::Text(text) => text.supersedes,
        _ => None,
    };
    let reaction = match &body.payload {
        Payload::Reaction(reaction) => Some(reaction.token),
        _ => None,
    };
    let target = match about.filter(|target| target.space == message.header.space) {
        Some(target) => txn
            .get(TABLE, place_key(target.seq))
            .await?
            .map(|bytes| decode::<Place>(&bytes))
            .transpose()?
            .filter(|place| place.digest == target.header_digest),
        None => None,
    };
    if let Some(target) = target
        && let Some(bytes) = txn.get(TABLE, standing_key(target.root)).await?
    {
        let mut standing: Standing = decode(&bytes)?;
        if let Some(token) = reaction {
            standing.reactions.insert(author, (token, seq));
            let mut ranking = match txn.get(TABLE, ranking_key()).await? {
                Some(bytes) => decode(&bytes)?,
                None => BTreeMap::new(),
            };
            rank(&mut ranking, target.root, standing.rank());
            txn.put(TABLE, ranking_key(), encode(&ranking)?).await?;
        } else if standing.author == author {
            recent(txn, message, body, Some(standing.current)).await?;
            standing.current = seq;
        } else {
            // Only the author's principal supersedes a post (§6.10). The members refuse this one;
            // here it is nothing but a message of its own.
            return first(txn, message, body).await;
        }
        txn.put(TABLE, standing_key(target.root), encode(&standing)?)
            .await?;
        let place = Place {
            digest,
            root: target.root,
        };
        txn.put(TABLE, place_key(seq), encode(&place)?).await?;
        return Ok(());
    }
    if reaction.is_some() {
        return Ok(());
    }
    first(txn, message, body).await
}

/// File a post under itself.
async fn first<T: SequencedTxn>(
    txn: &mut T,
    message: Sequenced<'_>,
    body: &SealedBody,
) -> BrokerResult<()> {
    let Sequenced {
        seq,
        digest,
        author,
        ..
    } = message;
    recent(txn, message, body, None).await?;
    let standing = Standing {
        author,
        current: seq,
        hidden: false,
        reactions: BTreeMap::new(),
    };
    txn.put(
        StateTable::Registers,
        place_key(seq),
        encode(&Place { digest, root: seq })?,
    )
    .await?;
    txn.put(StateTable::Registers, standing_key(seq), encode(&standing)?)
        .await?;
    Ok(())
}

/// Hide a post from what the broker shows, or show it again.
pub(crate) async fn moderate<T: SequencedTxn>(
    txn: &mut T,
    post: MessageRef,
    hidden: bool,
) -> BrokerResult<()> {
    const TABLE: StateTable = StateTable::Registers;
    let place: Place = txn
        .get(TABLE, place_key(post.seq))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .filter(|place: &Place| place.digest == post.header_digest)
        .ok_or_else(BrokerError::not_found)?;
    let mut standing: Standing = txn
        .get(TABLE, standing_key(place.root))
        .await?
        .map(|bytes| decode(&bytes))
        .transpose()?
        .ok_or_else(BrokerError::not_found)?;
    standing.hidden = hidden;
    txn.put(TABLE, standing_key(place.root), encode(&standing)?)
        .await?;
    Ok(())
}

/// The message at `seq` burned: a post whose current version it was goes with its reactions, a
/// version that was superseded changes nothing, and a reaction no longer counts. Part of the
/// transaction that removes its content, whatever burned it.
pub(crate) async fn burned<T: ApplyTxn>(tx: &mut T, seq: Seq) -> StoreResult<()> {
    const TABLE: StateTable = StateTable::Registers;
    let invalid = |e: rtk_codec::Error| rtk_store::StoreError::Invalid(e.to_string());
    let Some(bytes) = tx.get_sequenced(TABLE, place_key(seq)).await? else {
        return Ok(());
    };
    let place: Place = rtk_codec::from_slice(&bytes).map_err(invalid)?;
    tx.delete_sequenced(TABLE, place_key(seq)).await?;
    let Some(bytes) = tx.get_sequenced(TABLE, standing_key(place.root)).await? else {
        return Ok(());
    };
    let mut standing: Standing = rtk_codec::from_slice(&bytes).map_err(invalid)?;
    // Without a standing, nothing the earlier versions are filed under is shown.
    let gone = standing.current == seq;
    if gone {
        tx.delete_sequenced(TABLE, standing_key(place.root)).await?;
        if let Some(bytes) = tx.get_sequenced(TABLE, recent_key()).await? {
            let mut recent: Recent = rtk_codec::from_slice(&bytes).map_err(invalid)?;
            if recent.posts.remove(&seq) {
                let bytes = rtk_codec::to_vec(&recent).map_err(invalid)?;
                tx.put_sequenced(TABLE, recent_key(), bytes).await?;
            }
        }
    } else {
        standing.reactions.retain(|_, (_, at)| *at != seq);
        let bytes = rtk_codec::to_vec(&standing).map_err(invalid)?;
        tx.put_sequenced(TABLE, standing_key(place.root), bytes)
            .await?;
    }
    if let Some(bytes) = tx.get_sequenced(TABLE, ranking_key()).await? {
        let mut ranking: BTreeMap<Seq, u32> = rtk_codec::from_slice(&bytes).map_err(invalid)?;
        let before = ranking.clone();
        rank(
            &mut ranking,
            place.root,
            if gone { 0 } else { standing.rank() },
        );
        if ranking != before {
            let bytes = rtk_codec::to_vec(&ranking).map_err(invalid)?;
            tx.put_sequenced(TABLE, ranking_key(), bytes).await?;
        }
    }
    Ok(())
}

/// What someone may read of a transparent space at the broker, decided by its actor.
#[derive(Clone, Debug)]
pub(crate) struct Reading {
    /// Whether the space is Listed: anyone may read it, and its posts are ranked.
    pub(crate) listed: bool,
    pub(crate) card: Option<Signed<Card>>,
    /// The reader, when it is a member: what is addressed to it counts too.
    pub(crate) member: Option<PrincipalId>,
    /// The first position the reader may see.
    pub(crate) since: Seq,
    /// The first position nothing was sequenced at yet.
    pub(crate) next: Seq,
}

/// A readable post, in its current version.
pub(crate) struct Post {
    pub(crate) seq: Seq,
    pub(crate) generation: Generation,
    pub(crate) record: MessageRecord,
    pub(crate) text: String,
    pub(crate) reactions: BTreeMap<ReactionToken, u32>,
    /// The signed message says no more than the reader may know.
    pub(crate) signed: bool,
}

/// A feed's source: the space's card and its newest posts, newest first.
pub(crate) struct Feed {
    pub(crate) card: Option<Signed<Card>>,
    pub(crate) posts: Vec<FeedPost>,
}

pub(crate) struct FeedPost {
    pub(crate) seq: Seq,
    pub(crate) at: Timestamp,
    pub(crate) header: SignedHeader,
    pub(crate) text: String,
    pub(crate) reactions: BTreeMap<ReactionToken, u32>,
}

/// Whether `member`, or a reader who is none, may see a message with this header in a list. One
/// that burns when it is read, or that its sender hides, is shown only by the endpoints that count
/// its reads (§8.4).
fn shows(header: &rtk_proto::PublicHeader, member: Option<PrincipalId>) -> bool {
    let addressed = match &header.audience {
        rtk_proto::Audience::ThreadSubscribers => true,
        rtk_proto::Audience::Principals(named) => {
            member.is_some_and(|member| named.contains(&member))
        }
    };
    addressed && !header.burn_class.is_per_principal() && !header.burn_class.hide_until_floor
}

impl Reading {
    /// The post `item` is, if the reader may see it and it is its current version.
    async fn post<P: PrimaryStore>(
        &self,
        primary: &P,
        space: SpaceId,
        item: SequencedItem,
        wanted: impl Fn(&str) -> bool,
    ) -> BrokerResult<Option<Post>> {
        let seq = item.seq;
        let Some(post) = self.read(item, wanted)? else {
            return Ok(None);
        };
        Ok(shown(primary, space, seq)
            .await?
            .map(|standing| self.with_standing(post, &standing)))
    }

    fn with_standing(&self, mut post: Post, standing: &Standing) -> Post {
        if self.listed {
            post.reactions = standing.counts();
        }
        post
    }

    /// The post `item` is, if the reader may see such a message; whether it is still shown is for
    /// [`shown`] to say.
    fn read(
        &self,
        item: SequencedItem,
        wanted: impl Fn(&str) -> bool,
    ) -> BrokerResult<Option<Post>> {
        if item.seq < self.since {
            return Ok(None);
        }
        let LogRecord::Message(record) = LogRecord::decode(&item.ciphertext)? else {
            return Ok(None);
        };
        // The space is transparent, or there would be no `Reading` of it.
        let header = &record.header.statement;
        if !rtk_proto::travels_clear(&header.kind) || !shows(header, self.member) {
            return Ok(None);
        }
        let clear = rtk_proto::ClearMessage::decode(&record.mls)?;
        let body = SealedBody::from_plaintext(clear.plaintext())?;
        // A copy that is not what it claims is no post; the members refuse it as well.
        let Ok(Some(text)) = rtk_delivery::readable_text(&body.payload) else {
            return Ok(None);
        };
        if !wanted(&text) {
            return Ok(None);
        }
        let signed = self.member.is_some()
            || header.wake_targets.is_empty() && body.mentions.is_empty() && body.quote.is_none();
        Ok(Some(Post {
            signed,
            seq: item.seq,
            generation: item.generation,
            record,
            text,
            reactions: BTreeMap::new(),
        }))
    }
}

/// How the post at `seq` stands, if that is its current version and no moderator hid it. This
/// reads nothing of what the post says.
async fn shown<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
    seq: Seq,
) -> BrokerResult<Option<Standing>> {
    let Some(place) = primary.read_register(space, place_key(seq)).await? else {
        return Ok(None);
    };
    let root = decode::<Place>(&place)?.root;
    let Some(standing) = primary.read_register(space, standing_key(root)).await? else {
        return Ok(None);
    };
    let standing: Standing = decode(&standing)?;
    Ok((!standing.hidden && standing.current == seq).then_some(standing))
}

/// What a look through a space's log may cost.
#[derive(Clone, Copy)]
struct Bounds {
    /// The most bytes of posts to answer with.
    answer: usize,
    /// About the most bytes to read, whatever is found: one page more at the most.
    read: usize,
    /// How many positions to read at a time.
    page: usize,
}

/// The newest posts below `before` that are `wanted`, newest first, and where the search stopped
/// when it did not reach the reader's first position.
async fn newest<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
    reading: &Reading,
    before: Option<Seq>,
    limit: usize,
    bounds: Bounds,
    wanted: impl Fn(&str) -> bool,
) -> BrokerResult<(Vec<Post>, Option<Seq>)> {
    let first = reading.since.max(Seq(1));
    let mut end = before.map_or(reading.next, |before| before.min(reading.next));
    let stop = Seq(end.0.saturating_sub(SEARCH_WINDOW)).max(first);
    let mut posts = Vec::new();
    let (mut size, mut read) = (0usize, 0usize);
    while end > stop {
        if read >= bounds.read {
            return Ok((posts, Some(end)));
        }
        let from = Seq(end.0.saturating_sub(bounds.page as u64)).max(stop);
        let items = primary.read_space_from(space, from, bounds.page).await?;
        read += items
            .iter()
            .map(|item| item.ciphertext.len())
            .sum::<usize>();
        for item in items.into_iter().rev().filter(|item| item.seq < end) {
            let (seq, bytes) = (item.seq, item.ciphertext.len());
            if let Some(post) = reading.post(primary, space, item, &wanted).await? {
                if !posts.is_empty() && size.saturating_add(bytes) > bounds.answer {
                    return Ok((posts, Some(Seq(seq.0 + 1))));
                }
                size = size.saturating_add(bytes);
                posts.push(post);
                if posts.len() == limit {
                    return Ok((posts, (seq > first).then_some(seq)));
                }
            }
        }
        end = from;
    }
    Ok((posts, (stop > first).then_some(stop)))
}

/// The posts with the highest rank that are `wanted`, highest first; of two alike, the newer.
async fn ranked<P: PrimaryStore>(
    primary: &P,
    space: SpaceId,
    reading: &Reading,
    limit: usize,
    budget: usize,
    wanted: impl Fn(&str) -> bool,
) -> BrokerResult<Vec<Post>> {
    let Some(ranking) = primary.read_register(space, ranking_key()).await? else {
        return Ok(Vec::new());
    };
    let mut order: Vec<(Seq, u32)> = decode::<BTreeMap<Seq, u32>>(&ranking)?
        .into_iter()
        .collect();
    order.sort_by_key(|(seq, count)| std::cmp::Reverse((*count, *seq)));
    let mut posts = Vec::new();
    let mut size = 0usize;
    for (root, _) in order {
        let Some(standing) = primary.read_register(space, standing_key(root)).await? else {
            continue;
        };
        let seq = decode::<Standing>(&standing)?.current;
        let item = primary
            .read_space_from(space, seq, 1)
            .await?
            .into_iter()
            .next();
        let Some(item) = item.filter(|item| item.seq == seq) else {
            continue;
        };
        let bytes = item.ciphertext.len();
        if let Some(post) = reading.post(primary, space, item, &wanted).await? {
            if !posts.is_empty() && size.saturating_add(bytes) > budget {
                break;
            }
            size = size.saturating_add(bytes);
            posts.push(post);
            if posts.len() == limit {
                break;
            }
        }
    }
    Ok(posts)
}

async fn reading<P, J>(
    shared: &Arc<Shared<P, J>>,
    space: SpaceId,
    caller: Option<Caller>,
) -> BrokerResult<Reading>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    shared.journals.require_not_fail_closed()?;
    let retry = rtk_types::DurationMs::from_millis(shared.limits.retry_after_ms);
    ask(retry, handle(shared, space), |reply| Command::Reading {
        caller,
        reply,
    })
    .await
}

/// Search a transparent space (§6.10). Every word of the query occurs in a post it finds; an empty
/// query finds every post.
pub(crate) async fn search<P, J>(
    shared: &Arc<Shared<P, J>>,
    caller: &Caller,
    search: SpaceSearch,
    visibility: &crate::session::Visibility,
) -> BrokerResult<SpaceSearchResults>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let query: BTreeSet<String> = rtk_delivery::words(&search.query).collect();
    if search.query.len() > 1024
        || query.len() > 32
        || (query.is_empty() && !search.query.trim().is_empty())
    {
        return Err(BrokerError::refused(Outcome::Malformed));
    }
    if !shared.limiter.allow_identity(
        "space-search",
        caller,
        shared.rates.space_searches,
        &shared.rates,
        shared.now(),
    ) {
        return Err(BrokerError::Overloaded {
            retry_after: rtk_types::DurationMs::from_millis(shared.rates.space_searches.per_ms),
        });
    }
    let reading = reading(shared, search.space, Some(caller.clone())).await?;
    visibility.established().await;
    let wanted = |text: &str| {
        query.is_empty() || {
            let mut missing = query.clone();
            for word in rtk_delivery::words(text) {
                missing.remove(&word);
            }
            missing.is_empty()
        }
    };
    let limit = usize::try_from(search.limit)
        .unwrap_or(usize::MAX)
        .clamp(1, SEARCH_POSTS);
    // One answer is one frame.
    let budget = shared.limits.max_frame_bytes / 2;
    let primary = &shared.journals.primary;
    let (posts, more) = match search.order {
        PostOrder::Newest => {
            newest(
                primary,
                search.space,
                &reading,
                search.before,
                limit,
                Bounds {
                    answer: budget,
                    read: SEARCH_BYTES,
                    page: SEARCH_PAGE,
                },
                wanted,
            )
            .await?
        }
        // The broker ranks Listed spaces only (§6.9).
        PostOrder::Reactions if !reading.listed => {
            return Err(BrokerError::refused(Outcome::PolicyDenied));
        }
        PostOrder::Reactions => (
            ranked(primary, search.space, &reading, limit, budget, wanted).await?,
            None,
        ),
    };
    let keys = shared.keys.clone();
    let space = search.space;
    let posts = run_compute(shared, move || {
        let signer = keys.signer();
        posts
            .iter()
            .map(|post| {
                let header = &post.record.header;
                let shown = if post.signed {
                    ShownPost::Signed(Box::new(rtk_proto::Deliver {
                        annotation: signer.annotation(
                            space,
                            post.seq,
                            post.generation,
                            &LogRecord::Message(post.record.clone()),
                            WakeLevel::None,
                        )?,
                        header: header.clone(),
                        mls: post.record.mls.clone(),
                    }))
                } else {
                    ShownPost::Told {
                        message: MessageRef {
                            space,
                            seq: post.seq,
                            header_digest: header.digest()?,
                        },
                        thread: header.statement.thread,
                        device: header.statement.sender_device,
                        text: post.text.clone(),
                        at: post.record.accepted_at,
                    }
                };
                Ok(FoundPost {
                    post: shown,
                    reactions: post.reactions.clone(),
                })
            })
            .collect::<BrokerResult<Vec<_>>>()
    })
    .await?;
    Ok(SpaceSearchResults {
        posts,
        continue_before: more,
    })
}

/// A Listed transparent space's newest posts (§17.5), for anyone. Every other space, existing or
/// not, is not found.
pub(crate) async fn feed<P, J>(shared: &Arc<Shared<P, J>>, space: SpaceId) -> BrokerResult<Feed>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    let reading = reading(shared, space, None).await?;
    let primary = &shared.journals.primary;
    let recent: Recent = match primary.read_register(space, recent_key()).await? {
        Some(bytes) => decode(&bytes)?,
        None => Recent::default(),
    };
    let mut posts = Vec::new();
    let most = shared.limits.max_body_bytes;
    let mut read = 0usize;
    for seq in recent.posts.range(reading.since..).rev() {
        // What a moderator hid costs nothing to leave out.
        let Some(standing) = shown(primary, space, *seq).await? else {
            continue;
        };
        let items = primary.read_space_from(space, *seq, 1).await?;
        let Some(item) = items.into_iter().find(|item| item.seq == *seq) else {
            continue;
        };
        // Every byte read counts, whether or not there is a post in it.
        read += item.ciphertext.len();
        if read > most {
            break;
        }
        if let Some(post) = reading.read(item, |_| true)? {
            posts.push(reading.with_standing(post, &standing));
        }
        if posts.len() == FEED_POSTS {
            break;
        }
    }
    // What was burned or hidden must not take the older posts with it.
    if recent.older && posts.len() < FEED_POSTS && read <= most {
        let (older, _) = newest(
            primary,
            space,
            &reading,
            recent.posts.first().copied(),
            FEED_POSTS - posts.len(),
            Bounds {
                answer: most - read,
                read: REFILL_BYTES,
                page: REFILL_PAGE,
            },
            |_| true,
        )
        .await?;
        posts.extend(older);
    }
    Ok(Feed {
        card: reading.card,
        posts: posts
            .into_iter()
            .map(|post| FeedPost {
                seq: post.seq,
                at: post.record.accepted_at,
                header: post.record.header,
                text: post.text,
                reactions: post.reactions,
            })
            .collect(),
    })
}
