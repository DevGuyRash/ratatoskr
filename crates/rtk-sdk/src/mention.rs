//! Role and group mentions and scoped mention lookup (§6.8). A role is the space's named role
//! (§12.2) and its membership epoch is the role's version, so what a mention addressed is what the
//! role's sequenced document said at that version. Holders of earlier versions are kept, so
//! changing a role never changes who an earlier mention addressed.
use crate::endpoint::Ctx;
use crate::ops::subscribed;
use crate::space::{self, SpacePolicy, SpaceRecord};
use crate::store::{Tx, kind, seq_key};
use crate::{Compose, Endpoint, MentionResult, Result, SdkError};
use rtk_api::dto::{MentionStateView, MentionView};
use rtk_proto::{
    Audience, ControllerStatementBody, Mention, MentionTarget, Payload, SignedControllerStatement,
};
use rtk_types::{MessageRef, Outcome, PrincipalId, SpaceId, ThreadId};
use std::collections::BTreeSet;

/// Who held an earlier version of a role, by space, role and version.
const EARLIER_HOLDERS: &str = "mention-role-holders";
const PULL: &str = "mention-pull";
const PULL_GENERATION: &str = "mention-pull-generation";
const PULL_APPROVAL: &str = "mention-pull-approval";
/// The end of an agent's allowance and what its controllers signed.
const PULL_DECISION: &str = "mention-pull-decision";
/// How long an allowance lasts (§12.9: every one has an end).
pub const PULL_LIFETIME: rtk_types::DurationMs = rtk_types::DurationMs::from_days(30);
const APPEARED: &str = "thread-participant";
/// Local notification decisions by position in the sealed mention list (§6.8).
pub(crate) const LOCAL: &str = "mention-local";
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

/// The threads of `space` this device read or sent a message in.
pub(crate) fn threads(tx: &Tx<'_>, space: SpaceId) -> Result<BTreeSet<ThreadId>> {
    tx.scan::<()>(APPEARED, &rtk_codec::to_vec(&space)?)?
        .into_iter()
        .map(|(key, ())| {
            let (_, thread, _): (SpaceId, ThreadId, PrincipalId) = rtk_codec::from_slice(&key)?;
            Ok(thread)
        })
        .collect()
}

/// Whether this device read or sent a message in `thread`.
pub(crate) fn in_use(tx: &Tx<'_>, space: SpaceId, thread: ThreadId) -> Result<bool> {
    let prefix = rtk_codec::to_vec(&(space, thread))?;
    Ok(!tx.scan_after::<()>(APPEARED, &prefix, None, 1)?.is_empty())
}
/// The reserved role of a group mention: everybody in the roster of the epoch it is sent in.
pub const ALL_MEMBERS_ROLE: &str = "@all";

fn holders_key(space: SpaceId, role: &str, version: u64) -> Result<Vec<u8>> {
    Ok(rtk_codec::to_vec(&(space, role, version))?)
}

/// The version of `role` in force and the principals it names that are still its holders.
pub(crate) fn current_holders(
    policy: &SpacePolicy,
    role: &str,
) -> Option<(u64, BTreeSet<PrincipalId>)> {
    let edit = &policy.roles.get(role)?.statement;
    let holders = edit
        .holders
        .iter()
        .copied()
        .filter(|holder| !policy.lapsed(role, *holder))
        .collect();
    Some((edit.version.0, holders))
}

/// Keep who holds the version of `role` that is about to be replaced.
pub(crate) fn keep_holders(
    tx: &Tx<'_>,
    space: SpaceId,
    policy: &SpacePolicy,
    role: &str,
) -> Result<()> {
    let Some((version, holders)) = current_holders(policy, role) else {
        return Ok(());
    };
    tx.put(
        EARLIER_HOLDERS,
        &holders_key(space, role, version)?,
        &holders,
    )
}

/// Who held `role` at the version `epoch`, as far as this endpoint knows.
fn holders_at(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    role: &str,
    epoch: u64,
) -> Result<BTreeSet<PrincipalId>> {
    match current_holders(&record.policy, role) {
        Some((version, holders)) if version == epoch => Ok(holders),
        _ => Ok(tx
            .get(EARLIER_HOLDERS, &holders_key(record.space, role, epoch)?)?
            .unwrap_or_default()),
    }
}

/// The members a mention addresses, as of the epoch it records. This endpoint takes items in
/// order, so while it processes a message the roster is the one the message was sent under.
pub(crate) fn members(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    target: &MentionTarget,
) -> Result<BTreeSet<PrincipalId>> {
    let mut named = match target {
        MentionTarget::Principal(principal) => BTreeSet::from([*principal]),
        MentionTarget::Role { role, .. } if role == ALL_MEMBERS_ROLE => {
            return roster(ctx, record.space);
        }
        MentionTarget::Role {
            role,
            membership_epoch,
        } => holders_at(ctx.tx, record, role, *membership_epoch)?,
    };
    let roster = roster(ctx, record.space)?;
    named.retain(|principal| roster.contains(principal));
    Ok(named)
}

fn roster(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<BTreeSet<PrincipalId>> {
    Ok(space::roster(ctx, space)?
        .iter()
        .map(|member| member.principal)
        .collect())
}

pub(crate) fn has_group(mentions: &[Mention]) -> bool {
    mentions
        .iter()
        .any(|m| matches!(&m.target, MentionTarget::Role { role, .. } if role == ALL_MEMBERS_ROLE))
}

/// A role routes only within the delivery audience. The sender is not its own worker.
pub(crate) fn eligible(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    mentions: &[Mention],
    audience: &Audience,
    thread: ThreadId,
    sender: PrincipalId,
) -> Result<BTreeSet<PrincipalId>> {
    let mut candidates = BTreeSet::new();
    for mention in mentions {
        if matches!(mention.target, MentionTarget::Role { .. }) {
            for member in members(ctx, record, &mention.target)? {
                if member != sender
                    && match audience {
                        Audience::Principals(set) => set.contains(&member),
                        Audience::ThreadSubscribers => {
                            subscribed(ctx.tx, record.space, thread, member)?
                        }
                    }
                {
                    candidates.insert(member);
                }
            }
        }
    }
    Ok(candidates)
}

/// A follow-up honors the active lease. For new work use the stable first eligible
/// principal, like defect reports. Selecting a wake never creates a claim.
pub(crate) fn claimant(
    ctx: &Ctx<'_>,
    space: SpaceId,
    candidates: &BTreeSet<PrincipalId>,
    parent: Option<rtk_types::RequestId>,
) -> Result<Option<PrincipalId>> {
    if let Some(id) = parent
        && let Some(request) = crate::request::load(ctx.tx, space, id)?
    {
        return Ok(request
            .claim
            .filter(|claim| claim.expires() > ctx.now)
            .map(|claim| claim.principal));
    }
    for &candidate in candidates {
        if !crate::availability::quiet_now(ctx, space, candidate)? {
            return Ok(Some(candidate));
        }
    }
    // Coarse hours are a preference, not a refusal. Only exact policy can deny the grant.
    Ok(candidates.first().copied())
}

fn select(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    candidates: &BTreeSet<PrincipalId>,
    parent: Option<rtk_types::RequestId>,
    multicast: bool,
) -> Result<BTreeSet<PrincipalId>> {
    let rights = crate::dispatch::wake_rights(ctx, record, ctx.principal()?);
    Ok(rtk_wake::resolve_role_wake(
        &candidates.iter().copied().collect::<Vec<_>>(),
        if multicast {
            None
        } else {
            claimant(ctx, record.space, candidates, parent)?
        },
        multicast,
        &rights,
        rtk_wake::MAX_WAKE_TARGETS,
    )?
    .into_iter()
    .collect())
}

pub(crate) fn request_route(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    role: &rtk_api::dto::RoleAddress,
    level: rtk_types::WakeLevel,
) -> Result<(Audience, rtk_wake::WakeRequest)> {
    let record = space::load(ctx.tx, space)?;
    if ctx.delegate.is_some() || role.name == ALL_MEMBERS_ROLE {
        return Err(Outcome::PolicyDenied.into());
    }
    let mut workers = roster(ctx, space)?;
    let me = ctx.principal()?;
    workers.retain(|worker| {
        *worker != me
            && record
                .policy
                .roles_of(*worker, Some(ctx.now))
                .any(|held| held.role == role.name)
    });
    if workers.is_empty() {
        return Err(rtk_wake::WakeError::NoWillingExecutor.into());
    }
    let wake = if level == rtk_types::WakeLevel::None {
        if role.multicast {
            return Err(Outcome::Malformed.into());
        }
        rtk_wake::WakeRequest::none()
    } else {
        rtk_wake::WakeRequest::new(level, select(ctx, &record, &workers, None, role.multicast)?)?
    };
    Ok((Audience::Principals(workers), wake))
}

impl Endpoint {
    /// Preview the same role decision made atomically when queuing a request.
    pub async fn preview_role_request(
        &self,
        space: SpaceId,
        role: rtk_api::dto::RoleAddress,
        level: rtk_types::WakeLevel,
    ) -> Result<(Audience, rtk_wake::WakeRequest)> {
        self.inspect(move |ctx| request_route(ctx, space, &role, level))
            .await
    }
}

/// Check offsets before looking up a principal, including when it is outside the roster.
pub(crate) fn check_range(text: &str, start: u32, end: u32) -> Result<()> {
    if text
        .get(start as usize..end as usize)
        .is_none_or(str::is_empty)
    {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Delivery,
            "mention must cover nonempty UTF-8 text",
            outcome = Outcome::Malformed
        );
        return Err(Outcome::Malformed.into());
    }
    Ok(())
}

pub(crate) fn check_ranges(payload: &Payload, mentions: &[Mention]) -> Result<()> {
    if mentions.is_empty() {
        return Ok(());
    }
    let text = match payload {
        Payload::Text(value) => value.text.as_str(),
        Payload::Notice(value) => value.text.as_str(),
        Payload::Progress(value) => value.note.as_str(),
        Payload::External(value) => {
            std::str::from_utf8(&value.content).map_err(|_| Outcome::Malformed)?
        }
        _ => return Err(Outcome::Malformed.into()),
    };
    for mention in mentions {
        check_range(text, mention.start, mention.end)?;
    }
    Ok(())
}

/// Check the mentions of a message before it is queued: each covers a part of its text, a role
/// is one the space has and is addressed at the version in force, and a group mention needs
/// `mention:all`. The endpoint records the epoch; a caller that names one it read earlier is
/// told when it is no longer in force. A principal outside the roster stays plain text.
pub(crate) fn prepare(ctx: &mut Ctx<'_>, compose: &mut Compose) -> Result<()> {
    if compose.mentions.is_empty() && !compose.multicast {
        return Ok(());
    }
    let record = space::load(ctx.tx, compose.space)?;
    let me = ctx.principal()?;
    check_ranges(&compose.payload, &compose.mentions)?;
    let mut mentions = std::mem::take(&mut compose.mentions);
    for mention in &mut mentions {
        let MentionTarget::Role {
            role,
            membership_epoch,
        } = &mut mention.target
        else {
            continue;
        };
        let current = if role == ALL_MEMBERS_ROLE {
            if !record.policy.holds_at(me, "mention:all", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            space::info(ctx, compose.space)?.epoch
        } else {
            record
                .policy
                .roles
                .get(role)
                .map(|signed| &signed.statement)
                .filter(|edit| edit.expires.is_none_or(|expires| ctx.now < expires))
                .ok_or(SdkError::Outcome(Outcome::MentionUnresolved))?
                .version
                .0
        };
        if *membership_epoch != 0 && *membership_epoch != current {
            return Err(Outcome::PolicyInputStale.into());
        }
        *membership_epoch = current;
    }
    if compose.wake != rtk_types::WakeLevel::None
        && mentions
            .iter()
            .any(|m| matches!(m.target, MentionTarget::Role { .. }))
    {
        let group = has_group(&mentions);
        let multicast = compose.multicast || compose.wake_targets.len() > 1 || group;
        let rights = crate::dispatch::wake_rights(ctx, &record, me);
        if multicast && !rights.multicast {
            return Err(rtk_wake::WakeError::MulticastRightRequired.into());
        }
        let candidates = eligible(
            ctx,
            &record,
            &mentions,
            &compose.audience,
            compose.thread,
            me,
        )?;
        let parent = compose
            .request
            .as_ref()
            .map(|r| r.parent.as_ref().map_or(r.request_id, |p| p.0));
        if compose.wake_targets.is_empty() {
            compose.wake_targets = select(ctx, &record, &candidates, parent, multicast)?;
        } else if compose.multicast
            || !compose.wake_targets.is_subset(&candidates)
            || (!rights.multicast
                && compose.wake_targets != select(ctx, &record, &candidates, parent, false)?)
        {
            return Err(rtk_wake::WakeError::NoWillingExecutor.into());
        }
    } else if compose.multicast {
        return Err(Outcome::Malformed.into());
    }
    compose.mentions = mentions;
    Ok(())
}

fn result_key(message: MessageRef, target: PrincipalId) -> Vec<u8> {
    let mut key = seq_key(message.space, message.seq);
    key.extend_from_slice(target.as_bytes());
    key
}

/// The mentioner's own view of its mentions once the message is sequenced: a principal outside
/// the roster is unresolved, and a member the message does not reach (not in its explicit
/// audience, or not following its thread) is `valid, not delivered` (§6.8). What is recorded
/// here is also who may report on a mention.
pub(crate) fn record_sent(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    header: &rtk_proto::PublicHeader,
    mentions: &[Mention],
    message: MessageRef,
) -> Result<()> {
    for mention in mentions {
        // A role or group names no individual to whom the sender can offer a subscription.
        let MentionTarget::Principal(principal) = mention.target else {
            continue;
        };
        let members = members(ctx, record, &mention.target)?;
        if !members.contains(&principal) {
            record_result(ctx.tx, message, principal, MentionResult::Unresolved)?;
            continue;
        }
        let delivered = match &header.audience {
            Audience::Principals(principals) => principals.contains(&principal),
            Audience::ThreadSubscribers => {
                subscribed(ctx.tx, header.space, header.thread, principal)?
            }
        };
        let result = if delivered {
            MentionResult::Valid
        } else {
            MentionResult::ValidNotDelivered
        };
        record_result(ctx.tx, message, principal, result)?;
    }
    Ok(())
}

/// Record, while the roster is the one the message was sent under, which principals another
/// member mentioned are outside it: those mentions are plain text for good (§6.8). The entries
/// burn with the message.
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
    for member in roster(ctx, message.space)? {
        named.remove(&member);
    }
    for outsider in named {
        record_result(ctx.tx, message, outsider, MentionResult::Unresolved)?;
    }
    Ok(())
}

/// What this endpoint knows of one mention in a message it holds: its own result where one was
/// recorded, else valid for a member, and for a role whose holders at that version are known.
fn held_result(tx: &Tx<'_>, message: MessageRef, target: &MentionTarget) -> Result<MentionResult> {
    let known = match target {
        MentionTarget::Principal(principal) => {
            return Ok(tx
                .get(kind::MENTION_RESULT, &result_key(message, *principal))?
                .unwrap_or(MentionResult::Valid));
        }
        MentionTarget::Role { role, .. } if role == ALL_MEMBERS_ROLE => true,
        MentionTarget::Role {
            role,
            membership_epoch,
        } => {
            let record = space::load(tx, message.space)?;
            !holders_at(tx, &record, role, *membership_epoch)?.is_empty()
        }
    };
    Ok(if known {
        MentionResult::Valid
    } else {
        MentionResult::Unresolved
    })
}

pub(crate) fn record_result(
    tx: &Tx<'_>,
    message: MessageRef,
    target: PrincipalId,
    result: MentionResult,
) -> Result<()> {
    tx.put(kind::MENTION_RESULT, &result_key(message, target), &result)
}

const FEEDBACK: &[u8] = b"ratatoskr.mention-feedback";

/// The space can read a control even when addressed to only one member. Seal the
/// volunteered reason to the mentioning device as for dispatch feedback (§12.9).
pub(crate) fn seal_reason(
    ctx: &Ctx<'_>,
    validated: &rtk_proto::ValidatedMessage,
    consent: &rtk_policy::ConsentResult,
) -> Result<Option<rtk_crypto::HpkeEnvelope>> {
    let rtk_policy::ConsentResult::Deny {
        revealed_rule: Some(rule),
    } = consent
    else {
        return Ok(None);
    };
    let Some(key) = validated.body().mention_feedback else {
        return Ok(None);
    };
    let message = validated.annotation().statement.message_ref();
    let aad = rtk_codec::to_vec(&(message, ctx.principal()?))?;
    // An unusable return key cannot turn the refusal into a failed delivery.
    let sealed = rtk_crypto::hpke_seal(&key, FEEDBACK, &aad, &rtk_codec::to_vec(rule)?).ok();
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Policy,
        "mention rule permits a private explanation to the sending device",
        message
    );
    Ok(sealed)
}

/// Record a target's report on one of this principal's mentions: only a principal the message
/// mentioned reports on it, and only to the message's author.
pub(crate) fn record_report(
    ctx: &Ctx<'_>,
    space: SpaceId,
    reporter: PrincipalId,
    body: &[u8],
) -> Result<()> {
    let (message, mut result, sealed) =
        match rtk_codec::from_slice::<(MessageRef, MentionResult)>(body) {
            // Reasons never travel in clear, including in a transparent space.
            Ok((_, MentionResult::Revealed { .. })) => return Err(Outcome::Malformed.into()),
            Ok((message, result)) => (message, result, None),
            Err(_) => {
                let (message, sealed): (MessageRef, rtk_crypto::HpkeEnvelope) =
                    rtk_codec::from_slice(body)?;
                (message, MentionResult::Unresolved, Some(sealed))
            }
        };
    let me = ctx.principal()?;
    let mine = message.space == space
        && crate::receive::message(ctx.tx, message.space, message.seq)?
            .is_some_and(|held| held.reference() == message && held.sender == me);
    // What `record_sent` recorded burns with the message, and a report on it then says nothing.
    if mine
        && ctx
            .tx
            .exists(kind::MENTION_RESULT, &result_key(message, reporter))?
    {
        if let Some(sealed) = sealed
            && let Some(secret) = ctx
                .inner
                .keystore
                .agreement_key(crate::request::FEEDBACK_KEY)?
            && let Ok(bytes) = rtk_crypto::hpke_open(
                &secret,
                FEEDBACK,
                &rtk_codec::to_vec(&(message, reporter))?,
                &sealed,
            )
            && let Ok(rule) = rtk_codec::from_slice::<rtk_policy::RuleRef>(&bytes)
            && rule.action == rtk_proto::ConsentAction::Mention
        {
            result = MentionResult::Revealed {
                reason: format!("Mention denied for {} ({})", rule.subject, rule.scope),
            };
        }
        record_result(ctx.tx, message, reporter, result)?;
    }
    Ok(())
}

type Stop = (SpaceId, PrincipalId, rtk_types::DeviceId, u64);
const STOPS: &str = "mention-pull-stops";

pub(crate) fn stops(ctx: &Ctx<'_>) -> Result<Vec<Stop>> {
    ctx.tx
        .scan::<u64>(STOPS, &[])?
        .into_iter()
        .map(|(key, count)| {
            let (space, sender, device) = rtk_codec::from_slice(&key)?;
            Ok((space, sender, device, count))
        })
        .collect()
}

pub(crate) fn hear_stop(
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    device: rtk_types::DeviceId,
    count: u64,
) -> Result<bool> {
    let mark = rtk_codec::to_vec(&(space, sender, device))?;
    if count <= ctx.tx.get::<u64>(STOPS, &mark)?.unwrap_or(0) {
        return Ok(false);
    }
    let key = rtk_codec::to_vec(&(space, sender))?;
    let generation = ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0);
    let next = generation.checked_add(1).ok_or(Outcome::PolicyDenied)?;
    ctx.tx.put(STOPS, &mark, &count)?;
    ctx.tx.put(PULL, &key, &false)?;
    ctx.tx.delete(PULL_APPROVAL, &key)?;
    ctx.tx.delete(PULL_DECISION, &key)?;
    ctx.tx.put(PULL_GENERATION, &key, &next)?;
    rtk_env::log::note!(
        Change,
        rtk_env::log::Step::Consent,
        "withdrawal invalidated mention pull and pending approvals",
        from = generation,
        to = next,
        space
    );
    Ok(true)
}

pub(crate) fn may_pull(ctx: &Ctx<'_>, space: SpaceId, sender: PrincipalId) -> Result<bool> {
    let key = rtk_codec::to_vec(&(space, sender))?;
    Ok(pull_expiry(ctx, &key)?.is_some())
}

fn pull_expiry(ctx: &Ctx<'_>, key: &[u8]) -> Result<Option<rtk_types::Timestamp>> {
    let tx = ctx.tx;
    if !tx.get::<bool>(PULL, key)?.unwrap_or(false) {
        return Ok(None);
    }
    let approval: Option<(
        rtk_types::Timestamp,
        rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    )> = tx.get(PULL_APPROVAL, key)?;
    if let Some((expires, approval)) = approval
        && expires > ctx.now
    {
        let Some(facts) = crate::facts::load(tx, ctx.principal()?)? else {
            return Ok(None);
        };
        let devices = facts.device_set_with_trust(tx, ctx.now, &ctx.inner.trust)?;
        if devices
            .device(approval.statement.device)
            .is_some_and(|d| d.is_active() && approval.verify(&d.current_key()).is_ok())
        {
            return Ok(Some(expires));
        }
    }
    let decision: Option<(rtk_types::Timestamp, SignedControllerStatement)> =
        tx.get(PULL_DECISION, key)?;
    if let Some((expires, decision)) = decision
        && expires > ctx.now
        && crate::governance::counts_at_once(ctx, &decision)?
    {
        return Ok(Some(expires));
    }
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Consent,
        "mention pull lacks a live approval from current keys"
    );
    Ok(None)
}

/// A live permission for one sender's mentions to reach this device in one space (§12.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MentionPullAllowance {
    pub space: SpaceId,
    pub sender: PrincipalId,
    pub device: rtk_types::DeviceId,
    pub expiry: rtk_types::Timestamp,
}

impl Endpoint {
    /// The live pull permissions of this device, for the owner's inventory (§12.9).
    pub async fn mention_pull_allowances(&self) -> Result<Vec<MentionPullAllowance>> {
        self.run(|ctx| {
            let mut pulls = Vec::new();
            for (key, _) in ctx.tx.scan::<bool>(PULL, &[])? {
                if let Some(expiry) = pull_expiry(ctx, &key)? {
                    let (space, sender) = rtk_codec::from_slice(&key)?;
                    pulls.push(MentionPullAllowance {
                        space,
                        sender,
                        device: ctx.inner.device,
                        expiry,
                    });
                }
            }
            Ok(pulls)
        })
        .await
    }

    /// Results for explicitly named principals only. Roles and groups never report their
    /// holders or how many of them received a flag (§6.8).
    pub async fn mention_results(
        &self,
        message: MessageRef,
    ) -> Result<Vec<(PrincipalId, MentionResult)>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            crate::receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.sender == me)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Ok(Err(outcome));
            }
            let prefix = seq_key(message.space, message.seq);
            // Older stores also have rows for individual role holders. Only return
            // results whose principal the original message explicitly addressed.
            let Some(bytes) = ctx.tx.get_secret(kind::MESSAGE, &prefix)? else {
                return Ok(Ok(Vec::new()));
            };
            let mut results = std::collections::BTreeMap::new();
            for mention in crate::store::stored_body(&bytes)?.mentions {
                if let MentionTarget::Principal(principal) = mention.target
                    && let Some(result) = ctx
                        .tx
                        .get(kind::MENTION_RESULT, &result_key(message, principal))?
                {
                    results.insert(principal, result);
                }
            }
            Ok(Ok(results.into_iter().collect()))
        })
        .await?
        .map_err(SdkError::Outcome)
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
            if allow && ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human
            {
                // Only an agent's controllers loosen its consent (§12.9).
                if may_pull(ctx, space, sender)? {
                    return Ok(Ok(()));
                }
                return Err(Outcome::SeparationRequired.into());
            }
            if allow {
                if may_pull(ctx, space, sender)? {
                    return Ok(Ok(()));
                }
                let decision = crate::TypedDecision::MentionPull {
                    space,
                    sender,
                    generation,
                    expires: ctx.now.saturating_add(PULL_LIFETIME),
                };
                return Ok(Err(crate::ceremony::require(
                    ctx,
                    decision,
                    rtk_types::DurationMs::from_mins(10),
                )?));
            }
            hear_stop(
                ctx,
                space,
                sender,
                ctx.inner.device,
                generation.checked_add(1).ok_or(Outcome::PolicyDenied)?,
            )?;
            crate::blocks::tell(ctx, None)?;
            Ok(Ok(()))
        })
        .await?
    }

    /// What this agent's controllers have to sign so that `sender`'s mentions reach it in threads of
    /// `space` it does not follow (§6.8, §12.9). A person decides that in a ceremony of their own.
    pub async fn mention_pull_statement(
        &self,
        space: SpaceId,
        sender: PrincipalId,
    ) -> Result<ControllerStatementBody> {
        self.run(move |ctx| {
            space::load(ctx.tx, space)?;
            let key = rtk_codec::to_vec(&(space, sender))?;
            Ok(ControllerStatementBody::MentionPull {
                space,
                sender,
                device: ctx.inner.device,
                base: ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0),
                expiry: ctx.now.saturating_add(PULL_LIFETIME),
            })
        })
        .await
    }

    /// Put in force at this endpoint what this agent's controllers signed about a member's mentions,
    /// with two of their keys as for every loosening (F1). It counts once: a later decision, one that
    /// stopped it included, takes its place.
    pub async fn accept_mention_pull(&self, decision: SignedControllerStatement) -> Result<()> {
        self.run_changed(move |ctx| {
            let ControllerStatementBody::MentionPull {
                space,
                sender,
                device,
                base,
                expiry,
            } = decision.statement.body
            else {
                return Err(Outcome::Malformed.into());
            };
            if decision.statement.principal != ctx.principal()?
                || device != ctx.inner.device
                || ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human
            {
                return Err(Outcome::PolicyDenied.into());
            }
            space::load(ctx.tx, space)?;
            crate::facts::require_fresh_authority(ctx.tx, ctx.now)?;
            crate::identity_journal::require_high_risk(ctx)?;
            let key = rtk_codec::to_vec(&(space, sender))?;
            if base != ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0) || expiry <= ctx.now {
                return Err(Outcome::PolicyInputStale.into());
            }
            if expiry.saturating_since(ctx.now) > PULL_LIFETIME
                || !crate::governance::counts_at_once(ctx, &decision)?
            {
                return Err(Outcome::PolicyDenied.into());
            }
            ctx.tx.put(PULL, &key, &true)?;
            ctx.tx.put(PULL_DECISION, &key, &(expiry, decision))?;
            ctx.tx.put(
                PULL_GENERATION,
                &key,
                &base
                    .checked_add(1)
                    .ok_or(SdkError::Outcome(Outcome::PolicyDenied))?,
            )
        })
        .await
    }

    /// Complete the exact rendered pull allowance on a separated device of the human (CC-1/2).
    pub async fn confirm_mention_pull(
        &self,
        confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human {
                return Err(Outcome::CeremonyRequired.into());
            }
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
            crate::facts::require_fresh_in(ctx, space)?;
            let key = rtk_codec::to_vec(&(space, sender))?;
            if generation != ctx.tx.get::<u64>(PULL_GENERATION, &key)?.unwrap_or(0)
                || expires <= ctx.now
            {
                return Err(Outcome::PolicyInputStale.into());
            }
            crate::ceremony::complete_own(
                ctx,
                &proposal,
                &confirmation,
                crate::ceremony::Separation::Required,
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
}

pub(crate) fn scoped(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    readable_threads: &BTreeSet<ThreadId>,
    target: PrincipalId,
) -> Result<MentionResult> {
    let member = crate::space::roster(ctx, space)?
        .iter()
        .any(|m| m.principal == target);
    rtk_wake::resolve_scoped_mention(member, readable_threads, |thread| {
        ctx.tx
            .exists(APPEARED, &rtk_codec::to_vec(&(space, thread, target))?)
    })
}

/// Resolve only against the membership recorded on receipt (§6.8). Never
/// attribute the organization of an otherwise known outsider.
pub(crate) fn resolve_mentions(
    ctx: &Ctx<'_>,
    message: MessageRef,
    mentions: &mut [MentionView],
) -> Result<()> {
    let local: std::collections::BTreeMap<usize, rtk_wake::MentionStatus> = ctx
        .tx
        .get(LOCAL, &seq_key(message.space, message.seq))?
        .unwrap_or_default();
    for (index, mention) in mentions.iter_mut().enumerate() {
        if local.get(&index) == Some(&rtk_wake::MentionStatus::NotNotified) {
            continue;
        }
        let result = held_result(ctx.tx, message, &mention.target)?;
        if matches!(
            result,
            MentionResult::Unresolved | MentionResult::Revealed { .. }
        ) {
            continue;
        }
        if let rtk_proto::MentionTarget::Principal(principal) = mention.target {
            mention.org = if principal == ctx.principal()? {
                Some(ctx.identity()?.credential.statement.org)
            } else {
                crate::facts::load(ctx.tx, principal)?.map(|facts| facts.credential.statement.org)
            };
            if mention.org.is_none() {
                continue;
            }
        }
        mention.state = match result {
            MentionResult::Valid => MentionStateView::Valid,
            MentionResult::ValidNotDelivered => MentionStateView::ValidNotDelivered,
            MentionResult::Unresolved | MentionResult::Revealed { .. } => {
                MentionStateView::MentionUnresolved
            }
        };
    }
    Ok(())
}
