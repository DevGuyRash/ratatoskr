//! Sealed, ordered role membership and scoped mention lookup (§6.8). A retained epoch is
//! immutable, so changing a role never changes who an earlier mention addressed.
use crate::endpoint::Ctx;
use crate::store::{Tx, kind};
use crate::{Compose, Endpoint, MentionResult, OutboxId, Result, SdkError};
use rtk_proto::{ControlPayload, Mention, MentionTarget, Payload, TextPayload};
use rtk_types::{Outcome, PrincipalId, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.role-membership";
const ROLE: &str = "mention-role";
const CURRENT: &str = "mention-role-current";
const PULL: &str = "mention-pull";
/// The reserved role for a group mention, carried using the core role-mention wire shape.
pub const ALL_MEMBERS_ROLE: &str = "@all";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMembership {
    pub role: String,
    pub epoch: u64,
    pub members: BTreeSet<PrincipalId>,
}
fn key(space: SpaceId, role: &str, epoch: Option<u64>) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, role, epoch))?)
}
pub(crate) fn members(
    tx: &Tx<'_>,
    space: SpaceId,
    target: &MentionTarget,
) -> Result<BTreeSet<PrincipalId>> {
    Ok(match target {
        MentionTarget::Principal(principal) => BTreeSet::from([*principal]),
        MentionTarget::Role {
            role,
            membership_epoch,
        } => tx
            .get::<RoleMembership>(ROLE, &key(space, role, Some(*membership_epoch))?)?
            .map(|r| r.members)
            .unwrap_or_default(),
    })
}
pub(crate) fn apply(
    ctx: &mut Ctx<'_>,
    record: &crate::space::SpaceRecord,
    sender: PrincipalId,
    bytes: &[u8],
) -> Result<()> {
    let value: RoleMembership = rtk_codec::from_slice(bytes)?;
    let allowed = if value.role == ALL_MEMBERS_ROLE {
        "mention:all"
    } else {
        "space:admin"
    };
    if !record.policy.holds(sender, allowed)
        || value.role.is_empty()
        || value.role.len() > 128
        || value.members.len() > 1024
        || value.epoch == 0
    {
        return Err(Outcome::PolicyDenied.into());
    }
    let roster: BTreeSet<_> = crate::space::roster(ctx, record.space)?
        .iter()
        .map(|m| m.principal)
        .collect();
    if !value.members.is_subset(&roster)
        || (value.role == ALL_MEMBERS_ROLE && value.members != roster)
    {
        return Err(Outcome::MentionUnresolved.into());
    }
    let current = key(record.space, &value.role, None)?;
    let previous: u64 = ctx.tx.get(CURRENT, &current)?.unwrap_or(0);
    if value.epoch != previous.saturating_add(1) {
        return Err(Outcome::PolicyInputStale.into());
    }
    ctx.tx.put(
        ROLE,
        &key(record.space, &value.role, Some(value.epoch))?,
        &value,
    )?;
    ctx.tx.put(CURRENT, &current, &value.epoch)
}
pub(crate) fn may_pull(tx: &Tx<'_>, space: SpaceId, sender: PrincipalId) -> Result<bool> {
    Ok(tx
        .get::<bool>(PULL, &rtk_codec::to_vec(&(space, sender))?)?
        .unwrap_or(false))
}
impl Endpoint {
    /// Publish a role epoch. Group mentions use `ALL_MEMBERS_ROLE`, need `mention:all`, and
    /// must name exactly the current roster. Ordinary roles need `space:admin`.
    pub async fn publish_role(
        &self,
        space: SpaceId,
        role: String,
        members: BTreeSet<PrincipalId>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            let epoch: u64 = ctx.tx.get(CURRENT, &key(space, &role, None)?)?.unwrap_or(0);
            let value = RoleMembership {
                role,
                epoch: epoch
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?,
                members,
            };
            let bytes = rtk_codec::to_vec(&value)?;
            // Validate without installing: membership takes effect only when sequenced.
            let me = ctx.principal()?;
            let right = if value.role == ALL_MEMBERS_ROLE {
                "mention:all"
            } else {
                "space:admin"
            };
            if !record.policy.holds(me, right)
                || value.role.is_empty()
                || value.role.len() > 128
                || value.members.len() > 1024
            {
                return Err(Outcome::PolicyDenied.into());
            }
            let roster: BTreeSet<_> = crate::space::roster(ctx, space)?
                .iter()
                .map(|m| m.principal)
                .collect();
            if !value.members.is_subset(&roster)
                || (value.role == ALL_MEMBERS_ROLE && value.members != roster)
            {
                return Err(Outcome::MentionUnresolved.into());
            }
            crate::outbox::queue(
                ctx,
                Compose::new(
                    space,
                    record.main_thread,
                    Payload::Control(ControlPayload::Domain {
                        name: CONTROL.into(),
                        body: bytes,
                    }),
                ),
            )
        })
        .await
    }
    pub async fn role_membership(
        &self,
        space: SpaceId,
        role: String,
        epoch: u64,
    ) -> Result<Option<RoleMembership>> {
        self.run(move |ctx| {
            crate::space::require_sendable(&crate::space::load(ctx.tx, space)?)?;
            ctx.tx.get(ROLE, &key(space, &role, Some(epoch))?)
        })
        .await
    }
    /// Resolve one principal in the threads granted to a gateway/bridge delegate. This lookup
    /// exposes no roster. The surface supplies its verified read scope, never user-selected
    /// thread IDs; a principal must have appeared in that scope to resolve.
    pub async fn resolve_scoped_mention(
        &self,
        space: SpaceId,
        readable_threads: BTreeSet<ThreadId>,
        target: PrincipalId,
    ) -> Result<MentionResult> {
        self.run(move |ctx| {
            if readable_threads.len() > 1024 {
                return Err(Outcome::Overloaded.into());
            }
            if !crate::space::roster(ctx, space)?
                .iter()
                .any(|m| m.principal == target)
            {
                return Ok(MentionResult::Unresolved);
            }
            let mut after = None;
            loop {
                let page = ctx.tx.scan_after::<crate::receive::MessageRecord>(
                    kind::MESSAGE,
                    space.as_bytes(),
                    after.as_deref(),
                    64,
                )?;
                if page.is_empty() {
                    return Ok(MentionResult::Unresolved);
                }
                for (key, held) in page {
                    if held.sender == target
                        && held.has_content()
                        && readable_threads.contains(&held.header.statement.thread)
                    {
                        return Ok(MentionResult::Valid);
                    }
                    after = Some(key);
                }
            }
        })
        .await
    }
    /// Target-side permission to pull this principal into a thread. Ordinary mention consent
    /// still applies; allowing pull grants neither a mention allowance nor a wake right.
    pub async fn allow_mention_pull(
        &self,
        space: SpaceId,
        sender: PrincipalId,
        allow: bool,
    ) -> Result<()> {
        self.run(move |ctx| {
            ctx.tx
                .put(PULL, &rtk_codec::to_vec(&(space, sender))?, &allow)
        })
        .await
    }
    /// Mention an immutable role epoch. The group role is additionally right-checked at send
    /// and receive; role/group flood limiting and target consent apply at each recipient.
    pub async fn send_role_mention(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
        mention: Mention,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let MentionTarget::Role { role, .. } = &mention.target else {
                return Err(Outcome::Malformed.into());
            };
            if mention.start > mention.end
                || !text.is_char_boundary(mention.start as usize)
                || !text.is_char_boundary(mention.end as usize)
            {
                return Err(Outcome::Malformed.into());
            }
            let record = crate::space::load(ctx.tx, space)?;
            if role == ALL_MEMBERS_ROLE && !record.policy.holds(ctx.principal()?, "mention:all") {
                return Err(Outcome::PolicyDenied.into());
            }
            if members(ctx.tx, space, &mention.target)?.is_empty() {
                return Err(Outcome::MentionUnresolved.into());
            }
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text,
                    supersedes: None,
                }),
            );
            compose.mentions.push(mention);
            crate::outbox::queue(ctx, compose)
        })
        .await
    }
}
