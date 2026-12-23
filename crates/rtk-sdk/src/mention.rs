//! Sealed, ordered role membership and scoped mention lookup (§6.8). A retained epoch is
//! immutable, so changing a role never changes who an earlier mention addressed.
use crate::endpoint::Ctx;
use crate::store::Tx;
use crate::{Compose, Endpoint, MentionResult, OutboxId, Result, SdkError};
use rtk_proto::{ControlPayload, Mention, MentionTarget, Payload, TextPayload};
use rtk_types::{MessageRef, Outcome, PrincipalId, SpaceId, ThreadId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(crate) const CONTROL: &str = "rtk-sdk.role-membership";
const ROLE: &str = "mention-role";
const CURRENT: &str = "mention-role-current";
const PULL: &str = "mention-pull";
const PULL_GENERATION: &str = "mention-pull-generation";
const PULL_APPROVAL: &str = "mention-pull-approval";
const APPEARED: &str = "thread-participant";
/// Authenticated author/thread metadata, independent of content or mention text. Retaining
/// this does not retain content after a burn: headers already retain author and thread.
pub(crate) fn track(
    tx: &Tx<'_>,
    space: SpaceId,
    thread: ThreadId,
    sender: PrincipalId,
) -> Result<()> {
    tx.put(APPEARED, &rtk_codec::to_vec(&(space, thread, sender))?, &())
}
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
fn result_key(message: MessageRef, target: PrincipalId) -> Vec<u8> {
    let mut key = crate::store::seq_key(message.space, message.seq);
    key.extend_from_slice(target.as_bytes());
    key
}

/// Record, while the roster is the one the message was sent under, which mentioned principals are
/// outside it: those mentions are plain text for good (§6.8). The entries burn with the message.
pub(crate) fn record_unresolved(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    mentions: &[Mention],
) -> Result<()> {
    let mut named: BTreeSet<PrincipalId> = mentions
        .iter()
        .filter_map(|mention| match mention.target {
            MentionTarget::Principal(principal) => Some(principal),
            MentionTarget::Role { .. } => None,
        })
        .collect();
    if named.is_empty() {
        return Ok(());
    }
    for member in crate::space::roster(ctx, message.space)? {
        named.remove(&member.principal);
    }
    for outsider in named {
        record_result(ctx.tx, message, outsider, MentionResult::Unresolved)?;
    }
    Ok(())
}

pub(crate) fn record_result(
    tx: &Tx<'_>,
    message: MessageRef,
    target: PrincipalId,
    result: MentionResult,
) -> Result<()> {
    tx.put(
        crate::store::kind::MENTION_RESULT,
        &result_key(message, target),
        &result,
    )
}

/// What this endpoint knows of one mention in a message it holds: its own result where one was
/// recorded, else valid for a member, and for a role whose membership at that epoch is known.
pub(crate) fn held_result(
    tx: &Tx<'_>,
    message: MessageRef,
    target: &MentionTarget,
) -> Result<MentionResult> {
    match target {
        MentionTarget::Principal(principal) => Ok(tx
            .get(
                crate::store::kind::MENTION_RESULT,
                &result_key(message, *principal),
            )?
            .unwrap_or(MentionResult::Valid)),
        MentionTarget::Role { .. } => Ok(if members(tx, message.space, target)?.is_empty() {
            MentionResult::Unresolved
        } else {
            MentionResult::Valid
        }),
    }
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
    if !record.policy.holds_at(sender, allowed, ctx.now)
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
pub(crate) fn may_pull(
    tx: &Tx<'_>,
    now: rtk_types::Timestamp,
    space: SpaceId,
    sender: PrincipalId,
) -> Result<bool> {
    let key = rtk_codec::to_vec(&(space, sender))?;
    let approval: Option<(
        rtk_types::Timestamp,
        rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    )> = tx.get(PULL_APPROVAL, &key)?;
    Ok(tx.get::<bool>(PULL, &key)?.unwrap_or(false)
        && approval.is_some_and(|(expires, _)| now < expires))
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
            if !record.policy.holds_at(me, right, ctx.now)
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
            scoped(ctx, space, &readable_threads, target)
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
        self.run_changed(move |ctx| {
            crate::space::load(ctx.tx, space)?;
            let key = rtk_codec::to_vec(&(space, sender))?;
            let generation = ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0);
            if allow {
                if may_pull(ctx.tx, ctx.now, space, sender)? {
                    return Ok(Ok(()));
                }
                let decision = crate::TypedDecision::MentionPull {
                    space,
                    sender,
                    generation,
                    expires: ctx.now.saturating_add(rtk_types::DurationMs::from_days(30)),
                };
                return Ok(Err(crate::ceremony::require(
                    ctx,
                    decision,
                    rtk_types::DurationMs::from_mins(10),
                )?));
            }
            ctx.tx.put(PULL, &key, &false)?;
            ctx.tx.delete(PULL_APPROVAL, &key)?;
            ctx.tx.put(
                PULL_GENERATION,
                &key,
                &generation
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
            )?;
            Ok(Ok(()))
        })
        .await?
    }

    /// Complete the exact rendered pull allowance. Agent devices cannot sign a loosening;
    /// their controller's manifest must authorize it (§12.9). Human devices require CC-1/2.
    pub async fn confirm_mention_pull(
        &self,
        confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human {
                return Err(Outcome::CeremonyRequired.into());
            }
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            let proposal = crate::ceremony::pending(ctx.tx, confirmation.statement.proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            let crate::TypedDecision::MentionPull {
                space,
                sender,
                generation,
                expires,
            } = crate::ceremony::decision(&proposal)?
            else {
                return Err(Outcome::PolicyDenied.into());
            };
            let key = rtk_codec::to_vec(&(space, sender))?;
            if generation != ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0)
                || expires <= ctx.now
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            let facts = crate::facts::load(ctx.tx, ctx.principal()?)?
                .ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
            crate::ceremony::separated_device(
                ctx,
                proposal.principal,
                confirmation.statement.device,
            )?;
            crate::ceremony::complete(
                &proposal,
                &confirmation,
                &facts.device_set_with_trust(ctx.now, &ctx.inner.trust)?,
                crate::ceremony::Separation::Required,
                ctx.now,
            )?;
            ctx.tx.put(PULL, &key, &true)?;
            ctx.tx.put(PULL_APPROVAL, &key, &(expires, confirmation))?;
            ctx.tx.put(
                PULL_GENERATION,
                &key,
                &generation
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
            )?;
            ctx.tx
                .delete(crate::store::kind::PROPOSAL, proposal.id.as_bytes())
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
            if role == ALL_MEMBERS_ROLE
                && !record
                    .policy
                    .holds_at(ctx.principal()?, "mention:all", ctx.now)
            {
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

pub(crate) fn scoped(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    readable_threads: &BTreeSet<ThreadId>,
    target: PrincipalId,
) -> Result<MentionResult> {
    if !crate::space::roster(ctx, space)?
        .iter()
        .any(|m| m.principal == target)
    {
        return Ok(MentionResult::Unresolved);
    }
    for thread in readable_threads {
        if ctx
            .tx
            .exists(APPEARED, &rtk_codec::to_vec(&(space, thread, target))?)?
        {
            return Ok(MentionResult::Valid);
        }
    }
    Ok(MentionResult::Unresolved)
}
