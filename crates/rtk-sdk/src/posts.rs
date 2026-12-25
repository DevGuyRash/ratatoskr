//! The broker's search of a transparent space (§6.10, §13.1) and the operator's moderation of what
//! it shows, from the endpoint's side.
//!
//! What the broker finds is not believed. Each post carries what its author signed, and the
//! endpoint names the author only where it could check that. A post that is not even what its own
//! header says fails the search. The broker can still leave posts out, and its counts of reactions
//! are its own.

use std::collections::BTreeMap;
use std::time::Duration;

use rtk_broker::wire::{
    FoundPost, PostModeration, PostOrder, ShownPost, SpaceSearch, SpaceSearchResults,
};
use rtk_proto::{ClearMessage, ReactionToken};
use rtk_types::{DeviceId, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId, Timestamp};

use crate::endpoint::Ctx;
use crate::error::{Result, SdkError};
use crate::{BrokerClient, facts, space};

/// A post of a transparent space, found by its broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Post {
    /// The post.
    pub message: MessageRef,
    /// Its thread.
    pub thread: ThreadId,
    /// The device that sent it.
    pub device: DeviceId,
    /// Its author, once the device's signatures verified under a key this endpoint authenticated.
    /// `None` for a device it knows nothing about, or not that it changed its key, and for a post
    /// whose signed form names members to a reader who is none: who wrote the post, and that it
    /// says this, is then only the broker's word.
    pub author: Option<PrincipalId>,
    /// Its text.
    pub text: String,
    /// When the broker sequenced it.
    pub at: Timestamp,
    /// The broker's count of the reactions to it, in a Listed space.
    pub reactions: BTreeMap<ReactionToken, u32>,
}

/// What a search found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundPosts {
    /// The posts, in the order asked for.
    pub posts: Vec<Post>,
    /// The same search before this position continues this one.
    pub continue_before: Option<Seq>,
}

const PATIENCE: Duration = Duration::from_secs(10);

impl BrokerClient {
    /// Search a transparent space at its broker, which reads the query. A space this endpoint
    /// knows to be sealed is refused before the broker learns anything of the search.
    pub async fn search_posts(
        &self,
        space: SpaceId,
        query: String,
        order: PostOrder,
        before: Option<Seq>,
        limit: u32,
    ) -> Result<FoundPosts> {
        self.endpoint
            .run(move |ctx| {
                if space::known_sealed(ctx, space)? {
                    return Err(Outcome::PolicyDenied.into());
                }
                Ok(())
            })
            .await?;
        let search = SpaceSearch {
            space,
            query,
            order,
            before,
            limit,
        };
        let found: SpaceSearchResults = self.request(&search, PATIENCE).await?;
        self.endpoint
            .run(move |ctx| {
                let mut posts = Vec::new();
                for post in found.posts {
                    posts.extend(check(ctx, space, post)?);
                }
                Ok(FoundPosts {
                    posts,
                    continue_before: found.continue_before,
                })
            })
            .await
    }

    /// Hide a post of a transparent space from its broker's search and feed, or show it again, as
    /// a moderator the operator named. The broker answers everyone else as if there were no post.
    pub async fn moderate_post(&self, post: MessageRef, hidden: bool) -> Result<()> {
        let _: rtk_broker::wire::Accepted = self
            .request(&PostModeration { post, hidden }, PATIENCE)
            .await?;
        Ok(())
    }
}

/// Check a found post against what its author and the broker signed. `None` when this endpoint
/// knows that it burned, or it has no text to show.
fn check(ctx: &Ctx<'_>, space: SpaceId, found: FoundPost) -> Result<Option<Post>> {
    let post = match found.post {
        ShownPost::Signed(post) => post,
        ShownPost::Told {
            message,
            thread,
            device,
            text,
            at,
        } => {
            if message.space != space {
                return Err(Outcome::HeaderMismatch.into());
            }
            return Ok(Some(Post {
                message,
                thread,
                device,
                author: None,
                text,
                at,
                reactions: found.reactions,
            }));
        }
    };
    let header = &post.header;
    let statement = &header.statement;
    let annotation = crate::sequencer::verify_item(ctx, &post.annotation)?;
    let message = annotation.message_ref();
    if message.space != space
        || statement.space != space
        || message.header_digest != header.digest()?
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    let clear = ClearMessage::decode(&post.mls)?;
    let body = clear.body(header)?;
    let mut author = facts::principal_of(ctx.tx, statement.sender_device)?;
    if author.is_some() {
        // The device may have rotated its key since, and this endpoint may not know (§4.5).
        let signer = crate::evidence::historical_signer(ctx, statement.sender_device, header);
        let key = crate::receive::verdict(signer)?;
        if !key.is_ok_and(|key| clear.open(header, &key).is_ok()) {
            author = None;
        }
    }
    if clear.epoch() != annotation.epoch {
        return Err(Outcome::HeaderMismatch.into());
    }
    if facts::burn_notice(ctx.tx, space, message.seq)?.is_some() {
        return Ok(None);
    }
    let text = rtk_delivery::readable_text(&body.payload).map_err(SdkError::from)?;
    Ok(text.map(|text| Post {
        message,
        thread: statement.thread,
        device: statement.sender_device,
        author,
        text,
        at: annotation.delivered_at,
        reactions: found.reactions,
    }))
}
