//! Dispatch gates and injection (§6.4 steps 6–7, §8.4, §11.2): a validated message reaches a
//! model only as a [`DispatchableMessage`], after the burn gate (burned before dispatch means
//! never injected), the per-principal view claim with `dispatch-attempted` recorded durably
//! first, the wake minimum, and the replacement of every secret envelope by its handle.
//!
//! Steps 1–5 run again at dispatch time from the held copy: authority is checked at every
//! action boundary, not only at delivery (§4.10 rule 144).

use std::collections::BTreeMap;

use rtk_env::log::{Step, note};
use rtk_proto::{
    DispatchRecorded, DispatchableMessage, GatesPassed, Payload, ReceiptKind, SealedBody, Signed,
    UnvalidatedMessage, ValidatedMessage,
};
use rtk_retention::copy::{ReadClaims, RecipientCopy};
use rtk_retention::integrity::{DeviceAuthority, DeviceRoster};
use rtk_retention::policy::TriggerFacts;
use rtk_types::{
    HasOutcome, Kind, MessageRef, Outcome, PrincipalId, Seq, SpaceId, ThreadId, WakeLevel,
};
use rtk_wake::{
    DispatchDecision, DispatchGate, DispatchInput, MessageValidation, NotificationFlags,
    WakeRequest, WakeRights, WakeTargetScope,
};
use serde::{Deserialize, Serialize};

use crate::activation::WokenMessage;
use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::receive::{self, MessageStatus};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::{Tx, kind, seq_key};

const PENDING_LOCAL: &str = "pending-local-burn";
const VIEW_PARTS: &str = "view-parts";

/// Where an inbox entry stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxState {
    /// Validated; the dispatch gates have not run yet.
    Pending,
    /// The wake minimum is `none`: an inbox entry and flags only, no model run (§11.2).
    InboxOnly,
    /// A gate holds it: the space is contradicted, or its content is `offline-stale`.
    Held(Outcome),
    /// Dispatched at this level.
    Dispatched(WakeLevel),
    /// Burned before it could be dispatched: never injected (§8.5).
    BurnedBeforeDelivery,
    /// Its one permitted dispatch attempt was recorded but never confirmed (§8.4); it is never
    /// injected again.
    ViewConsumedUnconfirmed,
    /// Accepted from a stale bundle as history only (§5.1).
    HistoryOnly,
}

/// One inbox entry. Content is reached only through [`Endpoint::dispatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxEntry {
    /// The message.
    pub message: MessageRef,
    /// Its sender.
    pub sender: PrincipalId,
    /// Its thread.
    pub thread: ThreadId,
    /// Its kind.
    pub kind: Kind,
    /// Where it stands.
    pub state: InboxState,
    /// Named audience, wake target or reply to this principal (§6.8).
    #[serde(default)]
    addressed: bool,
    /// A verified mention of this principal (§6.8).
    pub mentioned: bool,
    /// A mention can only lower the separate wake, including after a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mention_ceiling: Option<WakeLevel>,
    /// A verified reply to this principal's message (§6.7).
    pub replied_to: bool,
    /// Bundle transport cannot wake, including after a hold or an explicit read (§5.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bundled: bool,
    /// A positive admission stays paid. Only a due handling retry can
    /// reconsider an unpaid decision (`Some(None)`), never an ordinary read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paid_wake: Option<WakeLevel>,
    /// A grant awaiting its first decision keeps this interval alive (§11.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_window: Option<rtk_types::Timestamp>,
}

impl InboxEntry {
    fn dispatched(&mut self, level: WakeLevel) {
        self.state = InboxState::Dispatched(level);
    }
}

/// A message cleared for injection: the typestate value, framed with its provenance. Text is
/// untrusted data with its sender and trust floor; it never carries authority (§6.4).
#[derive(Debug)]
pub struct Dispatched {
    /// The message.
    pub message: MessageRef,
    /// The sender principal.
    pub sender: PrincipalId,
    /// The sender device.
    pub sender_device: rtk_types::DeviceId,
    /// The thread.
    pub thread: ThreadId,
    /// The dispatched level.
    pub level: WakeLevel,
    /// For a reply, how it resolves here (§6.7): a quoted excerpt is injected only from this
    /// rendering, never from the body's raw quote, so a stale burn feed or a burned target
    /// keeps the excerpt out of the context.
    pub reply: Option<crate::ops::ReplyState>,
    /// For a reply, its cross-thread marker and effective depth (§6.7).
    pub reply_meta: Option<crate::ops::ReplyMeta>,
    /// The cleared message: content or, for a secret, its handle only.
    pub message_value: DispatchableMessage,
    /// Active, currently readable notices supplied with this dispatch for the runtime's briefing (§14.7).
    pub active_notices: Vec<crate::NoticeView>,
    /// Accumulated request constraints for the agent's briefing (§14.9).
    pub inherited_constraints: rtk_policy::InheritedConstraints,
}

pub(crate) fn inbox_entry(tx: &Tx<'_>, message: MessageRef) -> Result<Option<InboxEntry>> {
    tx.get(kind::INBOX, &seq_key(message.space, message.seq))
}

pub(crate) const PRIORITY: &str = "inbox-priority";

/// Store an inbox entry; pending entries are indexed, so picking the next dispatch never reads
/// the settled history.
pub(crate) fn store_entry(tx: &Tx<'_>, entry: &InboxEntry) -> Result<()> {
    if entry.state != InboxState::Pending && entry.pending_window.is_some() {
        // A held entry is no longer queued for automatic delivery. A future
        // handling retry must compete in its own interval, like any unpaid retry.
        let mut settled = entry.clone();
        finish_window(tx, &mut settled, false)?;
        settled.paid_wake.get_or_insert(WakeLevel::None);
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Policy,
            "released undecided wake reservation on leaving pending",
            space = entry.message.space,
            seq = entry.message.seq
        );
        return index_entry(tx, &settled, false);
    }
    let priority = entry.state == InboxState::Pending
        && receive::message(tx, entry.message.space, entry.message.seq)?
            .is_some_and(|held| held.annotation.statement.wake_granted >= WakeLevel::Urgent);
    index_entry(tx, entry, priority)
}

fn index_entry(tx: &Tx<'_>, entry: &InboxEntry, priority: bool) -> Result<()> {
    let key = seq_key(entry.message.space, entry.message.seq);
    // A grant orders candidates only. The dispatch gates still decide the actual level.
    for (index, selected) in [(PRIORITY, priority), (kind::INBOX_PENDING, !priority)] {
        // A retry or a released view claim can put a readable entry back in
        // Pending. Only live delivery can put it in the automatic queue.
        if selected && !entry.bundled && entry.state == InboxState::Pending {
            tx.put(index, &key, &())?;
        } else {
            tx.delete(index, &key)?;
        }
    }
    tx.put(kind::INBOX, &key, entry)
}

/// This endpoint's wake limits (§11.5): each sender and this recipient have a wake budget
/// within a window. The PRD fixes no values; the deployment configures them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeLimits {
    /// Wakes one sender may cause at this endpoint per window.
    pub per_sender: u32,
    /// Wakes this endpoint takes per window in all.
    pub per_recipient: u32,
    /// The window.
    pub window: rtk_types::DurationMs,
}

impl Default for WakeLimits {
    fn default() -> Self {
        WakeLimits {
            per_sender: 16,
            per_recipient: 64,
            window: rtk_types::DurationMs::from_secs(60),
        }
    }
}

/// Process settings and traffic limiters. Semantic wake accounting is durable.
pub(crate) struct WakeRuntime {
    pub ceiling: WakeLevel,
    pub pings: rtk_wake::PingLimiter,
    pub limits: WakeLimits,
    /// What each member's group and role mentions have used of a window in each space. One member's
    /// flood takes nothing from what another may still do (§15.2).
    pub mentions: std::collections::BTreeMap<(SpaceId, PrincipalId), rtk_wake::MentionRateLimiter>,
}

impl WakeRuntime {
    pub(crate) fn new(limits: WakeLimits) -> Self {
        WakeRuntime {
            ceiling: DEFAULT_WAKE_CEILING,
            limits,
            pings: rtk_wake::PingLimiter::new(rtk_wake::WakeBudget::new(
                limits.per_recipient,
                limits.window,
            )),
            mentions: Default::default(),
        }
    }
}

/// Kinds that are applied to local state and never offered to a model. Introductions and join
/// requests are airlock content: never injected, never a prompt (§12.9, §13.9).
fn applied_only(header: &rtk_proto::PublicHeader) -> bool {
    // A counted register value can only be opened as an explicit inbox view.
    if header.kind == Kind::State {
        return !header.burn_class.is_per_principal();
    }
    matches!(
        header.kind,
        Kind::Control | Kind::Receipt | Kind::Checkpoint | Kind::Introduction | Kind::JoinRequest
    )
}

/// Whether a control is one that members are told of (§6.14): a call that starts, which may wake
/// them, and a recording of one.
fn announced(payload: &Payload) -> bool {
    #[cfg(feature = "calls")]
    return crate::calls::announcement(payload).is_some();
    #[cfg(not(feature = "calls"))]
    {
        let _ = payload;
        false
    }
}

/// §6.7. Coalesce one sender's replies to the same target for a minute. Across
/// spaces, at most eight distinct badges per sender in that rolling minute.
/// This ledger belongs to the endpoint, independent of wakes and model runs.
fn reply_flag(ctx: &Ctx<'_>, sender: PrincipalId, target: MessageRef) -> Result<bool> {
    const FLAGS: &str = "reply-flags";
    let mut recent: Vec<(rtk_types::Timestamp, MessageRef)> =
        ctx.tx.get(FLAGS, sender.as_bytes())?.unwrap_or_default();
    recent.retain(|(at, _)| ctx.now.saturating_since(*at) < rtk_types::DurationMs::from_mins(1));
    if recent.len() >= 8 || recent.iter().any(|(_, seen)| *seen == target) {
        return Ok(false);
    }
    recent.push((ctx.now, target));
    ctx.tx.put(FLAGS, sender.as_bytes(), &recent)?;
    Ok(true)
}

/// A bridge cannot confer a linked user's rights. It can identify a
/// second principal whose notification restrictions also apply (§17.6).
fn notification_consent(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    message: &ValidatedMessage,
    action: rtk_proto::ConsentAction,
) -> Result<rtk_policy::ConsentResult> {
    let thread = Some(message.header().statement.thread);
    let at = &message.annotation().statement;
    let decide = |world: &rtk_policy::ConsentWorld| {
        let current = crate::consent::evaluate(ctx, action, world)?;
        crate::consent::at_event(ctx, at.message_ref(), action, world, current)
    };
    let direct = decide(&crate::consent::world(ctx, record, sender, thread)?)?;
    let Payload::External(payload) = &message.body().payload else {
        return Ok(direct);
    };
    use crate::external::Voucher;
    let linked =
        match crate::external::read(ctx, at.message_ref(), sender, at.delivered_at, payload)?
            .voucher
        {
            Voucher::LinkedAccount { principal, .. }
            | Voucher::MemberSignature { principal, .. } => principal,
            Voucher::Bridge { .. } => sender,
            _ => return Ok(direct),
        };
    let mut world = crate::consent::world(ctx, record, linked, thread)?;
    world.via_bridge = true;
    use rtk_policy::ConsentResult::Allow;
    let via = decide(&world)?;
    Ok(match (direct, via) {
        (Allow { ceiling: a }, Allow { ceiling: b }) => Allow {
            ceiling: a.into_iter().chain(b).min(),
        },
        (Allow { .. }, other) => other,
        (other, _) => other,
    })
}

/// Add a validated message to the inbox with its flags (§11.9): flags are computed here from
/// the sealed body, spend no wake budget, and never involve the broker.
///
/// - `mentioned`: a mention of this principal, decided by `rtk-wake`'s mention resolution with
///   this principal's mention consent and thread subscription: consent-blocked or flood-limited
///   mentions stay plain text, a mention into a thread this principal does not follow is valid
///   but not delivered. Only directly named recipients report back to the mentioner.
/// - `replied_to`: a reply whose verified target is this principal's own message, under its
///   reply-notification consent; the author's message itself carries the flag (§6.7).
/// - A per-principal (view-once, after-n-reads) message held by more than one device of this
///   principal is marked: only a principal-wide claim may dispatch it (§8.4).
///
/// History imported from a stale bundle notifies no one: it carries no flags and sends no
/// mention results.
pub(crate) fn enqueue(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    validated: &ValidatedMessage,
    sender: PrincipalId,
    bundle_state: Option<InboxState>,
) -> Result<()> {
    let history_only = bundle_state == Some(InboxState::HistoryOnly);
    let header = validated.header().statement.clone();
    if applied_only(&header) && !announced(&validated.body().payload)
        || crate::reshare::announces(validated.body())?
    {
        return Ok(());
    }
    let me = ctx.principal()?;
    let message = validated.annotation().statement.message_ref();
    let body = validated.body();
    let (mentioned, mention_ceiling) = if history_only {
        (false, None)
    } else {
        mention_flag(ctx, record, sender, validated)?
    };
    let (replied_to, reply_to_me) = match body.reply_to {
        Some(target) if target.space == record.space && !history_only => {
            // A tombstone still identifies the author for this reply's notification
            // (§6.7), but neither local flag may outlive the original (§11.9).
            let mine = receive::message(ctx.tx, target.space, target.seq)?
                .filter(|held| held.reference() == target && held.sender == me);
            let live = mine
                .as_ref()
                .is_some_and(receive::MessageRecord::has_content);
            if live && sender != me {
                let key = seq_key(target.space, target.seq);
                ctx.tx.put(kind::ANSWERED, &key, &message)?;
            }
            let consented = mine.is_some()
                && notification_consent(
                    ctx,
                    record,
                    sender,
                    validated,
                    rtk_proto::ConsentAction::ReplyNotification,
                )?
                .is_allow()
                && reply_flag(ctx, sender, target)?;
            if live && consented {
                ctx.tx.put(
                    kind::REPLIED_TO,
                    &crate::burn::reply_key(target, message),
                    &message,
                )?;
            }
            (consented, mine.is_some())
        }
        _ => (false, false),
    };
    let bundled = bundle_state.is_some();
    let state = if let Some(state) = bundle_state {
        state
    } else if header.kind.never_wakes() || header.kind == Kind::State {
        InboxState::InboxOnly
    } else {
        InboxState::Pending
    };
    if header.burn_class.is_per_principal()
        && (header.file_commitment.is_some() || other_own_devices(ctx, record.space, me)?)
    {
        ctx.tx.put(
            kind::CO_DEVICES,
            &seq_key(message.space, message.seq),
            &true,
        )?;
    }
    // The burn state of this principal's copy starts at sequencing (§8.5).
    let copy = RecipientCopy::new(message, me, validated.annotation().statement.delivered_at);
    ctx.tx
        .put(kind::COPY, &seq_key(message.space, message.seq), &copy)?;
    // Coalesce the inbox and unread view, preserving each sequenced report's own
    // retention and receipt state. Late history cannot displace a newer report.
    if let Payload::Progress(report) = &body.payload {
        let key = crate::request::key(message.space, report.request);
        if let Some(previous) = ctx.tx.get::<Seq>("latest-progress", &key)? {
            if previous >= message.seq {
                return Ok(());
            }
            ctx.tx
                .delete(kind::INBOX, &seq_key(message.space, previous))?;
            crate::activation::clear_unread(ctx.tx, message.space, previous)?;
        }
        ctx.tx.put("latest-progress", &key, &message.seq)?;
    }
    if !history_only {
        crate::activation::mark_unread(ctx.tx, message)?;
    }
    let mut entry = InboxEntry {
        message,
        sender,
        thread: header.thread,
        kind: header.kind.clone(),
        state,
        mention_ceiling,
        addressed: reply_to_me
            || header.wake_targets.contains(&me)
            || matches!(&header.audience, rtk_proto::Audience::Principals(names) if names.contains(&me)),
        mentioned,
        replied_to,
        bundled,
        paid_wake: None,
        pending_window: None,
    };
    let annotation = &validated.annotation().statement;
    if !bundled && entry.state == InboxState::Pending && annotation.wake_granted != WakeLevel::None
    {
        register_window(
            ctx,
            record,
            &mut entry,
            annotation.delivered_at,
            annotation.wake_window,
        )?;
    }
    index_entry(
        ctx.tx,
        &entry,
        validated.annotation().statement.wake_granted >= WakeLevel::Urgent,
    )
}

/// Whether another device of this principal is in the space's MLS roster now (this endpoint
/// takes items in order, so now is the epoch the message was sealed in).
fn other_own_devices(ctx: &mut Ctx<'_>, space: SpaceId, me: PrincipalId) -> Result<bool> {
    let device = ctx.inner.device;
    // The group that just decrypted the message: a roster that cannot be read is a fault of this
    // endpoint, and must not read as "no other device" (a per-principal view would then not be
    // coordinated across this principal's devices).
    crate::endpoint::with_space_mls(ctx, space, |p, v| {
        Ok(rtk_mls::Group::from_space(space)
            .info(p, v)?
            .members
            .iter()
            .any(|member| member.principal == me && member.device != device))
    })
}

/// The `mentioned` flag for this principal and, for a mention of it that is not delivered, the
/// private result for a direct mention (§6.8, Appendix C).
fn mention_flag(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    validated: &ValidatedMessage,
) -> Result<(bool, Option<WakeLevel>)> {
    let message = validated.annotation().statement.message_ref();
    let header = &validated.header().statement;
    let mentions = &validated.body().mentions;
    let me = ctx.principal()?;
    let mut mine = Vec::new();
    for (index, mention) in mentions.iter().enumerate() {
        if crate::mention::members(ctx, record, &mention.target)?.contains(&me) {
            mine.push((index, &mention.target));
        }
    }
    if mine.is_empty() {
        return Ok((false, None));
    }
    let claimant = if header.wake_targets.contains(&me)
        && mine
            .iter()
            .any(|(_, target)| matches!(target, rtk_proto::MentionTarget::Role { .. }))
    {
        let candidates = crate::mention::eligible(
            ctx,
            record,
            mentions,
            &header.audience,
            header.thread,
            sender,
        )?;
        crate::mention::claimant(ctx, record.space, &candidates, header.parent_request)?
    } else {
        None
    };
    let consent = notification_consent(
        ctx,
        record,
        sender,
        validated,
        rtk_proto::ConsentAction::Mention,
    )?;
    let max_level = match consent {
        rtk_policy::ConsentResult::Allow {
            ceiling: Some(WakeLevel::None),
        } => rtk_wake::NotificationLevel::Flag,
        rtk_policy::ConsentResult::Allow { ceiling } => {
            rtk_wake::NotificationLevel::Wake(ceiling.unwrap_or(WakeLevel::Normal))
        }
        _ => rtk_wake::NotificationLevel::Delivered,
    };
    let max_level = match &validated.body().payload {
        Payload::External(payload)
            if matches!(max_level, rtk_wake::NotificationLevel::Wake(_))
                && !crate::external::may_wake(&record.policy, payload, ctx.now) =>
        {
            rtk_wake::NotificationLevel::Flag
        }
        _ => max_level,
    };
    let recipient = rtk_wake::MentionRecipient {
        principal: me,
        in_roster: true,
        subscribed: crate::ops::subscribed(ctx.tx, record.space, header.thread, me)?,
        // Permission to pull someone in still needs an explicit audience expansion (§6.8).
        pull_allowed: matches!(&header.audience, rtk_proto::Audience::Principals(named) if named.contains(&me))
            && crate::mention::may_pull(ctx, record.space, sender)?,
        max_level,
        policy_allows: consent.is_allow(),
    };
    let wake = WakeRequest::new(header.wake_requested, header.wake_targets.iter().copied())?;
    let mut notified = false;
    let mut ceiling = header.wake_requested;
    let mut local = BTreeMap::new();
    let mut reported = false;
    for (index, target) in mine {
        let target = match target {
            rtk_proto::MentionTarget::Principal(p) => rtk_wake::MentionTarget::Principal(*p),
            rtk_proto::MentionTarget::Role { role, .. }
                if role == crate::mention::ALL_MEMBERS_ROLE =>
            {
                rtk_wake::MentionTarget::Group
            }
            rtk_proto::MentionTarget::Role {
                membership_epoch, ..
            } => rtk_wake::MentionTarget::Role {
                membership_epoch: rtk_types::Generation(*membership_epoch),
            },
        };
        let resolution = {
            let mut runtime = ctx
                .inner
                .wake
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let limits = runtime.limits;
            // Counted when the space took them: whoever was away reads a week at once, and that is no
            // flood.
            let at = validated.annotation().statement.delivered_at;
            let who = (record.space, sender);
            if !runtime.mentions.contains_key(&who) {
                // A window that ran out counts for nothing any more, and a space's messages come in
                // the order it took them.
                runtime
                    .mentions
                    .retain(|(space, _), held| *space != record.space || held.counts_at(at));
            }
            let limiter = runtime.mentions.entry(who).or_insert_with(|| {
                rtk_wake::MentionRateLimiter::new(rtk_wake::WakeBudget::new(
                    limits.per_sender,
                    limits.window,
                ))
            });
            rtk_wake::resolve_mention(
                at,
                &rtk_wake::MentionRequest {
                    target,
                    recipients: std::slice::from_ref(&recipient),
                    mention_all_right: record.policy.holds_at(sender, "mention:all", ctx.now),
                    multicast_right: record.policy.holds_at(sender, "wake:multicast", ctx.now),
                    wake: &wake,
                    claimant,
                },
                limiter,
                1,
            )
        };
        if let Err(error) = &resolution {
            note!(
                Refused,
                Step::Agent,
                "a mention wakes nobody here",
                space = record.space,
                sender,
                outcome = rtk_types::HasOutcome::outcome(error)
            );
        }
        ceiling = ceiling.min(
            resolution
                .as_ref()
                .ok()
                .and_then(|resolved| resolved.wake_targets.get(&me).copied())
                .unwrap_or(WakeLevel::None),
        );
        let status = resolution
            .ok()
            .as_ref()
            .and_then(|resolution| resolution.statuses.get(&me))
            .copied()
            .unwrap_or(rtk_wake::MentionStatus::NotNotified);
        if status != rtk_wake::MentionStatus::Notified {
            local.insert(index, status);
        }
        // Even an empty report from a role holder would identify them to the sender.
        if !reported
            && matches!(target, rtk_wake::MentionTarget::Principal(_))
            && (status != rtk_wake::MentionStatus::Notified || !recipient.subscribed)
        {
            let reason = crate::mention::seal_reason(ctx, validated, &consent)?;
            crate::ops::report_mention(ctx, record, sender, message, status, reason)?;
            reported = true;
        }
        notified |= status == rtk_wake::MentionStatus::Notified;
    }
    if !local.is_empty() {
        ctx.tx.put(
            crate::mention::LOCAL,
            &seq_key(message.space, message.seq),
            &local,
        )?;
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Delivery,
            "saved local mention decisions for rendering",
            message
        );
    }
    Ok((notified, Some(ceiling)))
}

pub(crate) fn replied_to(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    Ok(!tx
        .scan_after::<MessageRef>(
            kind::REPLIED_TO,
            &seq_key(message.space, message.seq),
            None,
            1,
        )?
        .is_empty())
}

/// A burn removed this message: its entry and flags go with it.
pub(crate) fn burn_entry(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let key = seq_key(space, seq);
    ctx.tx.delete(PENDING_LOCAL, &key)?;
    ctx.tx.delete(VIEW_PARTS, &key)?;
    // More than one outstanding notification can point to this target.
    // Keep each independent reply and clear only its notification flag.
    loop {
        let rows = ctx
            .tx
            .scan_after::<MessageRef>(kind::REPLIED_TO, &key, None, 64)?;
        if rows.is_empty() {
            break;
        }
        for (index, reply) in rows {
            if let Some(mut entry) = inbox_entry(ctx.tx, reply)?
                && entry.replied_to
            {
                entry.replied_to = false;
                store_entry(ctx.tx, &entry)?;
            }
            ctx.tx.delete(kind::REPLIED_TO, &index)?;
        }
    }
    ctx.tx.delete(kind::ANSWERED, &key)?;
    crate::activation::clear_unread(ctx.tx, space, seq)?;
    crate::handling::activation_settled_at(ctx.tx, space, seq)?;
    if let Some(mut entry) = ctx.tx.get::<InboxEntry>(kind::INBOX, &key)? {
        finish_window(ctx.tx, &mut entry, false)?;
        // A progress badge stands for live work only. Keep its signed history,
        // not an empty placeholder in the coalesced inbox (§6.9).
        if entry.kind == Kind::Progress {
            return ctx.tx.delete(kind::INBOX, &key);
        }
        if !matches!(
            entry.state,
            InboxState::Dispatched(_) | InboxState::ViewConsumedUnconfirmed
        ) {
            if matches!(entry.state, InboxState::Pending | InboxState::InboxOnly) && !entry.bundled
            {
                receive::queue_denial(ctx.tx, entry.message, Outcome::BurnedBeforeDelivery)?;
            }
            entry.state = InboxState::BurnedBeforeDelivery;
        }
        entry.mentioned = false;
        entry.mention_ceiling = None;
        entry.replied_to = false;
        store_entry(ctx.tx, &entry)?;
    }
    Ok(())
}

/// The device roster the retention verifiers need, from the recorded chains.
pub(crate) fn roster(
    tx: &Tx<'_>,
    now: rtk_types::Timestamp,
    trust: &crate::endpoint::TrustAnchors,
) -> Result<DeviceRoster> {
    let mut roster = BTreeMap::new();
    let records: Vec<(Vec<u8>, facts::PrincipalFacts)> = tx.scan(kind::PEER, &[])?;
    for (_, facts) in records {
        let principal = facts.principal();
        if let Ok(set) = facts.device_set_with_trust(tx, now, trust) {
            for device in set.active_devices().collect::<Vec<_>>() {
                if let Some(entry) = set.device(device) {
                    rtk_retention::integrity::enroll(
                        &mut roster,
                        device,
                        DeviceAuthority {
                            principal,
                            key: entry.current_key(),
                        },
                    );
                }
            }
        }
    }
    Ok(roster)
}

/// Whether this endpoint recorded that the content of `message` is gone: its record settled as
/// burned, a global burn notice, a recipient copy that was deleted, or an inbox entry settled as
/// burned or as a view consumed.
pub(crate) fn content_gone(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    if receive::message(tx, message.space, message.seq)?
        .is_some_and(|held| held.status == MessageStatus::Burned)
        || facts::burn_notice(tx, message.space, message.seq)?.is_some()
    {
        return Ok(true);
    }
    let copy: Option<RecipientCopy> = tx.get(kind::COPY, &seq_key(message.space, message.seq))?;
    if copy.is_some_and(|copy| copy.is_deleted()) {
        return Ok(true);
    }
    Ok(matches!(
        inbox_entry(tx, message)?.map(|entry| entry.state),
        Some(InboxState::BurnedBeforeDelivery | InboxState::ViewConsumedUnconfirmed)
    ))
}

/// Rebuild steps 1–5 from the held copy (§6.4): the annotation and header signatures and the
/// header binding are verified again, then admission, honesty, request authority and consent.
/// `Ok(Err(_))` is the verdict about the message; `Err(_)` is a fault of this endpoint's own
/// storage or runtime, which says nothing about the message and must not be recorded as one.
/// A held copy that no longer opens is such a fault: this endpoint opened, verified and stored
/// it, so what fails now is its own storage, not what the sender sent.
pub(crate) fn revalidated(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
) -> Result<std::result::Result<ValidatedMessage, Outcome>> {
    revalidate_at(ctx, record, message, false)
}
pub(crate) fn revalidate_execution(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
) -> Result<std::result::Result<ValidatedMessage, Outcome>> {
    if crate::safety::asked_before(ctx, message)? {
        return Ok(Err(Outcome::EpochStale));
    }
    if crate::safety::may_be_constrained(ctx, message)? {
        return Ok(Err(Outcome::PolicyInputStale));
    }
    if let Err(outcome) = receive::verdict(crate::withdrawal::require_mandatory(ctx.tx))? {
        return Ok(Err(outcome));
    }
    // Causal waits also bind direct tool/effect calls, which need not fetch another briefing.
    if !crate::coordination::wait_gate(ctx, message)? {
        return Ok(Err(Outcome::DependencyMissing));
    }
    revalidate_at(ctx, record, message, true)
}
/// Whether this endpoint may still work under a claim it holds: a role change or a restriction that
/// takes `claim` away reaches work in flight at its next boundary (§12.1, §12.2). The broker checks the same at
/// each renewal and attempt.
pub(crate) fn still_claims(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
) -> Result<std::result::Result<(), Outcome>> {
    let right = rtk_policy::Right::new("claim")?;
    let holds = crate::authority::may(ctx, record, ctx.principal()?, &right)?;
    Ok(holds.then_some(()).ok_or(Outcome::PolicyDenied))
}
/// Refuse to begin `held` where it has to be asked again and nothing of it was begun outside. What was
/// begun is settled first (§10.3), and somebody may have to take the request over for that.
pub(crate) fn require_asked_since(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<()> {
    if crate::safety::asked_before(ctx, held.message())?
        && matches!(
            crate::effect::begun(ctx, held)?,
            crate::effect::Begun::Never
        )
    {
        return Err(Outcome::EpochStale.into());
    }
    Ok(())
}
/// Whether this endpoint is an agent's, which works on requests by itself.
pub(crate) fn is_agent(ctx: &Ctx<'_>) -> Result<bool> {
    Ok(ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Human)
}
/// What becomes of `entry` where it is a request that has to be asked again, or nothing where it is
/// none, or over. Whoever asked is told once, by the end of this agent's claim if it holds one. A
/// request of which something may have been begun outside waits until that is settled.
fn ask_again(ctx: &mut Ctx<'_>, entry: &InboxEntry) -> Result<Option<InboxState>> {
    let message = entry.message;
    let Some(held) = to_ask_again(ctx, entry)? else {
        return Ok(None);
    };
    let request = held.request_id();
    match crate::effect::begun(ctx, &held)? {
        crate::effect::Begun::Never => {}
        crate::effect::Begun::Perhaps => return Ok(Some(InboxState::Pending)),
        crate::effect::Begun::Unread => {
            crate::missed::owe_evidence(ctx.tx, message.space)?;
            return Ok(Some(InboxState::Pending));
        }
    }
    // What that means for an effect outside, the device of whoever asked knows ([`crate::request::became`]).
    let own = held
        .claim
        .filter(|claim| claim.is_own(ctx) && claim.expires() > ctx.now);
    let ended = match own {
        Some(claim) => {
            let result = rtk_proto::ResultPayload {
                request,
                status: rtk_proto::ResultStatus::Failed(Outcome::EpochStale),
                output: Vec::new(),
                output_unavailable: false,
                possible_duplicates: 0,
            };
            let thread = held.header.statement.thread;
            let space = message.space;
            receive::verdict(crate::ops::queue_result(
                ctx,
                space,
                thread,
                result,
                Some(claim.generation),
                None,
                None,
            ))?
            .is_ok()
        }
        None => false,
    };
    if !ended {
        receive::queue_denial(ctx.tx, message, Outcome::EpochStale)?;
    }
    Ok(Some(InboxState::Held(Outcome::EpochStale)))
}
/// The request in `entry` where it has to be asked again and something could still come of it.
fn to_ask_again(
    ctx: &Ctx<'_>,
    entry: &InboxEntry,
) -> Result<Option<crate::request::RequestRecord>> {
    let message = entry.message;
    if entry.kind != Kind::Request || !crate::safety::asked_before(ctx, message)? {
        return Ok(None);
    }
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(None);
    };
    let request = held.header.statement.request_id;
    let Some(held) = crate::request::load(ctx.tx, message.space, request)? else {
        return Ok(None);
    };
    let open = held.result.is_none()
        && !held.history_only
        && ctx.now < held.deadline
        && crate::request_lifecycle::load(ctx, &held)?.state()
            == rtk_delivery::RequestState::Submitted;
    Ok(open.then_some(held))
}
/// Whether `entry` is a request from before this device was let in again that has its result by now.
/// It waited only for that ([`returned`]), and is no work any more.
fn answered_before(ctx: &Ctx<'_>, entry: &InboxEntry) -> Result<bool> {
    let message = entry.message;
    if entry.kind != Kind::Request || !crate::safety::asked_before(ctx, message)? {
        return Ok(false);
    }
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(false);
    };
    let request = held.header.statement.request_id;
    Ok(crate::request::load(ctx.tx, message.space, request)?
        .is_some_and(|held| held.result.is_some()))
}
/// This device was let into `space` again. The gate answers for each open request there that has to be
/// asked again, also one its agent had already: nobody waits for what does not go on.
pub(crate) fn returned(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if !is_agent(ctx)? {
        return Ok(());
    }
    for (_, mut entry) in ctx.tx.scan::<InboxEntry>(kind::INBOX, space.as_bytes())? {
        // What came in a file is judged once somebody reads it: nothing of it runs by itself.
        if !entry.bundled
            && matches!(
                entry.state,
                InboxState::InboxOnly | InboxState::Dispatched(_)
            )
            && to_ask_again(ctx, &entry)?.is_some()
        {
            entry.state = InboxState::Pending;
            store_entry(ctx.tx, &entry)?;
        }
    }
    Ok(())
}
fn revalidate_at(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
    executing: bool,
) -> Result<std::result::Result<ValidatedMessage, Outcome>> {
    if let Err(outcome) = receive::verdict(crate::withdrawal::require_usable(
        ctx.tx,
        &record.group.required,
    ))? {
        return Ok(Err(outcome));
    }
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(Err(Outcome::NotFound));
    };
    match held.status {
        MessageStatus::Validated | MessageStatus::Own => {}
        // A stale bundle's content is history only: never dispatched, never executed (§5.1).
        MessageStatus::HistoryOnly => return Ok(Err(Outcome::BundleStale)),
        _ => return Ok(Err(Outcome::NotVisible)),
    }
    // A copy that is gone because it was burned or consumed says so in what this endpoint
    // recorded. Without that record the body is missing from storage that holds the message as
    // valid: a fault of this endpoint, which says nothing about the message, and which its
    // storage may put right.
    let plaintext = match receive::verdict(receive::held_plaintext(ctx.tx, &held))? {
        Ok(plaintext) => plaintext,
        Err(outcome) => return Ok(Err(outcome)),
    };
    let damaged = || crate::store::undecodable("held message");
    let plaintext = receive::as_sent(&held.header.statement, &plaintext).ok_or_else(damaged)?;
    // Every validated or own message is stored with its sender's certificate.
    let sender = held.sender_certificate.clone().ok_or_else(damaged)?;
    let aad = held.header.aad().map_err(|_| damaged())?;
    let unopened = UnvalidatedMessage::new(
        held.annotation.clone(),
        held.header.clone(),
        held.mls.clone(),
    );
    // Where the message it quotes burned, this endpoint took the excerpt out of its own copy.
    let open = if crate::burn::redacted(ctx.tx, message)? {
        UnvalidatedMessage::open_redacted
    } else {
        UnvalidatedMessage::open
    };
    let opened = open(
        unopened,
        &crate::sequencer::key_of(ctx, &held.annotation)?,
        &sender.device_key,
        &aad,
        &plaintext,
    )
    .map_err(|_| damaged())?
    .in_the_clear(crate::transparent::travels(
        record,
        &held.header.statement.kind,
    )?);
    if executing {
        receive::validate_opened_execution(ctx, record, opened, &sender)
    } else {
        receive::validate_opened(ctx, record, opened, &sender)
    }
}

/// The event trigger of `message` that fired, as far as this endpoint has checked it: the space
/// closed, every recipient endpoint acknowledged, or the request it belongs to closed (§8.4).
fn fired(
    ctx: &Ctx<'_>,
    message: MessageRef,
    header: &rtk_proto::PublicHeader,
) -> Result<Option<(rtk_types::BurnTrigger, rtk_types::Timestamp)>> {
    use rtk_types::BurnTrigger;
    let tx = ctx.tx;
    for trigger in header.burn_class.triggers.triggers() {
        let at = match trigger {
            BurnTrigger::OnSpaceClose => {
                crate::space_close::load(tx, message.space)?.map(|closure| closure.at())
            }
            BurnTrigger::AfterAck => {
                crate::acknowledgment::load(tx, message)?.map(|acknowledged| acknowledged.at)
            }
            BurnTrigger::OnOperationalClose | BurnTrigger::OnDisputeClose => {
                crate::request_close::fired_at(tx, header, *trigger, ctx.now)?
            }
            _ => None,
        };
        if let Some(at) = at {
            // The sequencer's clock can be ahead of this one.
            let at = at.min(ctx.now);
            return Ok(Some((*trigger, at)));
        }
    }
    Ok(None)
}

// Keep evidence verification on the live path. Replay receives just the resulting
// event and its time, never a way to deserialize arbitrary trusted TriggerFacts.
fn evaluate_copy(
    ctx: &Ctx<'_>,
    message: MessageRef,
    header: &rtk_proto::PublicHeader,
    copy: &mut RecipientCopy,
    envelope: &rtk_retention::policy::Envelope,
    class: &rtk_proto::HeaderBurnClass,
    deliver: bool,
) -> Result<rtk_retention::copy::CopyDecision> {
    let event = fired(ctx, message, header)?;
    let facts = event.map_or_else(TriggerFacts::default, |(trigger, at)| {
        TriggerFacts::sequenced(message, trigger, at, envelope.generation)
    });
    let trace = ctx
        .inner
        .trace
        .get()
        .filter(|_| ctx.preview.is_none())
        .map(|sink| {
            (
                sink,
                rtk_codec::to_vec(&(&*copy, message, envelope, class, event, deliver)),
            )
        });
    let was_visible = copy.may_deliver();
    let decision = if deliver {
        copy.deliver(envelope, class, ctx.now, facts)?
    } else {
        copy.evaluate(envelope, class, ctx.now, facts)?
    };
    if was_visible && ctx.preview.is_none() {
        record_hide(ctx, message, decision.burn)?;
    }
    if let Some((sink, input)) = trace {
        sink.record(rtk_env::TraceRecord::new(
            "runtime.burn",
            input.unwrap_or_default(),
            rtk_codec::to_vec(&(&*copy, &decision)).unwrap_or_default(),
            ctx.now,
        ));
    }
    Ok(decision)
}

/// Keep a signed observation of the first hide separately from the later deletion.
fn record_hide(
    ctx: &Ctx<'_>,
    message: MessageRef,
    burn: rtk_retention::policy::BurnDecision,
) -> Result<()> {
    let rtk_retention::policy::BurnDecision::Hide { delete_at, .. } = burn else {
        return Ok(());
    };
    retire_later(ctx.tx, message)?;
    let held = receive::held(ctx.tx, message)?;
    if held.has_content() && !receive::ours(ctx, &held.header)? {
        let receipt = rtk_proto::Receipt::new(
            ReceiptKind::Burned,
            rtk_proto::ReceiptSubject::Message(message),
            rtk_proto::Issuer::Device(ctx.inner.device),
            ctx.now,
        )?
        .with_hidden_until(delete_at)?;
        queue_receipt(ctx, Signed::sign(receipt, ctx.inner.keys().signing())?)?;
        rtk_env::log::note!(
            Change,
            rtk_env::log::Step::Delivery,
            "recipient copy hidden under the retention floor",
            from = false,
            to = true,
            seq = message.seq
        );
    }
    Ok(())
}

/// What a reader of the burned message `held` is told: whether this endpoint ever had it to show.
/// A message for others and one it refused were delivered, as far as they were meant to be (§8.5).
fn burned(ctx: &Ctx<'_>, held: &receive::MessageRecord) -> Result<Outcome> {
    let header = &held.header.statement;
    let never_came = held.sender_certificate.is_none()
        && held.refused_at.is_none()
        && !receive::ours(ctx, &held.header)?
        && crate::ops::addressed(
            ctx.tx,
            &space::load(ctx.tx, header.space)?,
            header,
            ctx.principal()?,
        )?;
    Ok(if never_came {
        Outcome::BurnedBeforeDelivery
    } else {
        Outcome::TargetBurned
    })
}

pub(crate) enum LocalBurn {
    Own,
    Source,
    Consumed,
}

/// Persist the recipient machine's decision before erasing anything. Derivative
/// traversal owns its work list, so this step only operates on one copy.
pub(crate) fn retire_one(ctx: &Ctx<'_>, message: MessageRef, cause: LocalBurn) -> Result<bool> {
    use rtk_retention::policy::BurnDecision;
    let held = receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let key = seq_key(message.space, message.seq);
    // A refused message can still have its opening here, kept for a report.
    if !held.has_content() && !ctx.tx.exists(crate::reporting::EVIDENCE, &key)? {
        return Ok(false);
    }
    let me = ctx.principal()?;
    let header = &held.header.statement;
    let record = space::load(ctx.tx, message.space)?;
    let mut copy: RecipientCopy = ctx
        .tx
        .get(kind::COPY, &key)?
        .unwrap_or_else(|| RecipientCopy::new(message, me, held.annotation.statement.delivered_at));
    let was_visible = copy.may_deliver();
    let decision =
        crate::space_management::message_envelope(ctx.tx, &record, header).and_then(|envelope| {
            let facts = match cause {
                LocalBurn::Own => TriggerFacts::own_copy(message, me, ctx.now, envelope.generation),
                LocalBurn::Source => TriggerFacts::source_burn(message, me),
                LocalBurn::Consumed => TriggerFacts::consumed(message, me, &header.burn_class)?,
            };
            Ok(copy
                .evaluate(&envelope, &header.burn_class, ctx.now, facts)?
                .burn)
        });
    // A destination policy conflict must not roll back the original burn
    // and every other destination in the same authenticated feed.
    let burn = match decision {
        Ok(burn) => Some(burn),
        Err(error) if matches!(cause, LocalBurn::Source) && receive::item_error(&error) => {
            copy.defer_source_burn();
            None
        }
        Err(error) => return Err(error),
    };
    ctx.tx.put(kind::COPY, &key, &copy)?;
    match burn {
        Some(BurnDecision::Delete(_)) => {
            receive::burn_copy_only(ctx, message.space, message.seq)?;
            Ok(true)
        }
        Some(BurnDecision::Hide { .. }) | None => {
            let first = !ctx.tx.exists(PENDING_LOCAL, &key)?;
            if was_visible && let Some(burn) = burn {
                record_hide(ctx, message, burn)?;
            } else {
                retire_later(ctx.tx, message)?;
            }
            Ok(first)
        }
        Some(BurnDecision::Keep) => Ok(false),
    }
}

pub(crate) fn retire_local(ctx: &Ctx<'_>, message: MessageRef, cause: LocalBurn) -> Result<()> {
    if retire_one(ctx, message, cause)? {
        crate::derivation::burn_sources(ctx, message)?;
    }
    Ok(())
}

/// Let the next upkeep decide about `message`, even if nobody opens it.
pub(crate) fn retire_later(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    tx.put(
        PENDING_LOCAL,
        &seq_key(message.space, message.seq),
        &message,
    )
}

/// Recheck affected copies through the normal burn gate, including when
/// disconnected. A hold can move the deletion time while the copy waits.
pub(crate) fn schedule_tightening(
    tx: &Tx<'_>,
    space: SpaceId,
    rule: rtk_retention::policy::Tightening,
) -> Result<()> {
    let mut after = None;
    loop {
        let page = tx.scan_after::<receive::MessageRecord>(
            kind::MESSAGE,
            space.as_bytes(),
            after.as_deref(),
            64,
        )?;
        if page.is_empty() {
            return Ok(());
        }
        for (key, held) in page {
            let source = held.reference();
            if source.seq > rule.through {
                return Ok(());
            }
            let header = &held.header.statement;
            if held.has_content()
                && rtk_retention::policy::timed_class(&[rule], source.seq, header)
                    != header.burn_class
            {
                tx.put(PENDING_LOCAL, &key, &source)?;
            }
            after = Some(key);
        }
    }
}

/// A raised floor can change again before deletion. Recheck the current envelope
/// even when the owner never opens the hidden message again.
pub(crate) fn settle_local(ctx: &Ctx<'_>) -> Result<()> {
    let mut after = None;
    loop {
        let page = ctx
            .tx
            .scan_after::<MessageRef>(PENDING_LOCAL, &[], after.as_deref(), 64)?;
        if page.is_empty() {
            return Ok(());
        }
        for (key, message) in page {
            if let Err(error) = retention_gate(ctx, message) {
                if !receive::item_error(&error) {
                    return Err(error);
                }
                note!(
                    Debug,
                    Step::Maintenance,
                    "local deletion deferred",
                    space = message.space,
                    seq = message.seq,
                    outcome = error.outcome()
                );
            }
            after = Some(key);
        }
    }
}

/// A replacement adds a time trigger to the replaced register write (§6.13).
/// Opening a counted view and handing off the comparison base honor it too.
pub(crate) fn effective_burn(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    message: MessageRef,
    header: &rtk_proto::PublicHeader,
) -> Result<rtk_proto::HeaderBurnClass> {
    let mut class =
        rtk_retention::policy::timed_class(&record.policy.tightenings, message.seq, header);
    if header.kind == Kind::State
        && let Some(at) =
            crate::ops::replacement_deadline(ctx, &seq_key(message.space, message.seq))?
    {
        let mut triggers = class.triggers.triggers().to_vec();
        triggers.push(rtk_types::BurnTrigger::AtTime { at });
        class.triggers = rtk_types::BurnClass::new(triggers);
    }
    Ok(class)
}

/// The retention decision in force for a held message now (§8.3–§8.5), at every boundary that
/// shows its content or acts on it: a global burn from the burn feed, the ceiling, and elapsed
/// time triggers burn this endpoint's copy here and now (committed by the caller's
/// transaction); `hide-until-floor` hides it. A per-principal trigger is decided at dispatch.
/// `Ok(Err(_))` means the content is not available.
pub(crate) fn retention_gate(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<std::result::Result<(), Outcome>> {
    check_retention(ctx, message, false)
}

pub(crate) fn report_gate(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<std::result::Result<(), Outcome>> {
    check_retention(ctx, message, true)
}

fn check_retention(
    ctx: &Ctx<'_>,
    message: MessageRef,
    reporting: bool,
) -> Result<std::result::Result<(), Outcome>> {
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(Err(
            match facts::burn_notice(ctx.tx, message.space, message.seq)? {
                Some(notice) if notice.header_digest == message.header_digest => {
                    Outcome::TargetBurned
                }
                Some(_) => Outcome::TargetMismatch,
                None => Outcome::NotVisible,
            },
        ));
    };
    if held.reference() != message {
        return Ok(Err(Outcome::TargetMismatch));
    }
    match held.status {
        MessageStatus::Burned => return Ok(Err(burned(ctx, &held)?)),
        MessageStatus::Denied(_)
            if reporting
                && held.refused_at == Some(3)
                && ctx.tx.exists(
                    crate::reporting::EVIDENCE,
                    &seq_key(message.space, message.seq),
                )? => {}
        MessageStatus::Denied(_) | MessageStatus::Commit => return Ok(Err(Outcome::NotVisible)),
        _ if reporting && !held.has_content() => return Ok(Err(Outcome::NotVisible)),
        _ => {}
    }
    if facts::burn_notice(ctx.tx, message.space, message.seq)?.is_some() {
        if ctx.preview.is_none() {
            receive::burn_copy(ctx, message.space, message.seq)?;
        }
        return Ok(Err(Outcome::TargetBurned));
    }
    if crate::burn_sync::hidden(ctx, message.space, message.seq)? {
        return Ok(Err(Outcome::NotVisible));
    }
    if held.has_content() && crate::lineage::outlived(ctx, message)? {
        if ctx.preview.is_some() {
            return Ok(Err(Outcome::TargetBurned));
        }
        retire_local(ctx, message, LocalBurn::Source)?;
        // A floor or a hold can keep the bytes a while longer.
        let kept = receive::held(ctx.tx, message)?.has_content();
        return Ok(Err(if kept {
            Outcome::NotVisible
        } else {
            Outcome::TargetBurned
        }));
    }
    let Some(record) = space::find(ctx.tx, message.space)? else {
        return Ok(Err(Outcome::NotVisible));
    };
    let key = seq_key(message.space, message.seq);
    let me = ctx.principal()?;
    let mut copy: RecipientCopy = ctx
        .tx
        .get(kind::COPY, &key)?
        .unwrap_or_else(|| RecipientCopy::new(message, me, held.annotation.statement.delivered_at));
    let effective_burn = effective_burn(ctx, &record, message, &held.header.statement)?;
    let envelope =
        crate::space_management::message_envelope(ctx.tx, &record, &held.header.statement)?;
    let decision = evaluate_copy(
        ctx,
        message,
        &held.header.statement,
        &mut copy,
        &envelope,
        &effective_burn,
        false,
    )?;
    // A quote preview evaluates a temporary copy. Only a real boundary advances it.
    if ctx.preview.is_none() {
        ctx.tx.put(kind::COPY, &key, &copy)?;
    }
    match decision.burn {
        rtk_retention::policy::BurnDecision::Keep => Ok(Ok(())),
        rtk_retention::policy::BurnDecision::Hide { .. } => Ok(Err(Outcome::NotVisible)),
        rtk_retention::policy::BurnDecision::Delete(_) => {
            if ctx.preview.is_none() {
                receive::burn_copy(ctx, message.space, message.seq)?;
            }
            Ok(Err(Outcome::TargetBurned))
        }
    }
}

/// The sender's verified wake rights, from its role rights in the space (§11.2). What its roles
/// restrict caps what they grant (§12.2).
pub(crate) fn wake_rights(ctx: &Ctx<'_>, record: &SpaceRecord, sender: PrincipalId) -> WakeRights {
    let holds = |right| record.policy.holds_at(sender, right, ctx.now);
    let held = if holds("wake:urgent") {
        WakeLevel::Urgent
    } else if holds("wake:normal") {
        WakeLevel::Normal
    } else {
        WakeLevel::None
    };
    let mut rights = WakeRights {
        ceiling: held,
        interrupt: holds("interrupt") || holds("wake:interrupt"),
        multicast: holds("wake:multicast"),
        targets: WakeTargetScope::Any,
        sender_limit: None,
        sender_duration: None,
        borrowed: Default::default(),
        valid_from: None,
        valid_until: None,
    };
    crate::authority::wake_limits(&record.policy, sender, ctx.now).apply(&mut rights);
    rights
}

/// The recipient's wake consent ceiling (§12.9).
fn wake_ceiling(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    message: &ValidatedMessage,
) -> Result<WakeLevel> {
    Ok(
        match notification_consent(ctx, record, sender, message, rtk_proto::ConsentAction::Wake)? {
            rtk_policy::ConsentResult::Allow { ceiling } => ceiling.unwrap_or(WakeLevel::Interrupt),
            _ => WakeLevel::None,
        },
    )
}

/// The endpoint's own policy ceiling for wakes.
const DEFAULT_WAKE_CEILING: WakeLevel = WakeLevel::Urgent;

enum Gate {
    Dispatch(Box<Dispatched>),
    /// What a tier outside this process asked for: the wake, with nothing opened.
    Wake(Box<WokenMessage>),
    Settled(InboxState),
}

pub(crate) const CYCLES: &str = "wake-cycles";
const LOCAL_CHARGES: &str = "wake-local-charges";

pub(crate) fn device_cycles(
    ctx: &Ctx<'_>,
    space: SpaceId,
    me: PrincipalId,
) -> Result<rtk_wake::WakeCycleDetector> {
    let mut cycles: rtk_wake::WakeCycleDetector =
        ctx.tx.get(CYCLES, space.as_bytes())?.unwrap_or_default();
    let released = cycles.release_quiet(ctx.now);
    if !released.is_empty() && ctx.preview.is_none() {
        ctx.tx.put(CYCLES, space.as_bytes(), &cycles)?;
        for peer in released.into_iter().filter(|peer| *peer != me) {
            note!(
                Info,
                Step::Policy,
                "device wake loop quarantine ended after quiet",
                space,
                peer
            );
        }
    }
    Ok(cycles)
}

pub(crate) fn observe_wake(
    cycles: &mut rtk_wake::WakeCycleDetector,
    ctx: &Ctx<'_>,
    space: SpaceId,
    sender: PrincipalId,
    recipient: PrincipalId,
) -> Result<bool> {
    let stopped = cycles.is_quarantined(sender) && cycles.is_quarantined(recipient);
    if !cycles.can_track(ctx.clock, sender, recipient) {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Policy,
            "active loop history cannot take another edge",
            space,
            sender,
            recipient
        );
        return Ok(false);
    }
    let looped = matches!(
        cycles.record_edge(ctx.clock, sender, recipient)?,
        rtk_wake::CycleDecision::Quarantine(_)
    );
    if looped && !stopped && ctx.preview.is_none() {
        note!(
            Warn,
            Step::Policy,
            "device wake loop quarantine began",
            space,
            sender,
            recipient
        );
    }
    Ok(looped)
}

pub(crate) fn budgets(tx: &Tx<'_>, limits: WakeLimits) -> Result<rtk_wake::WakeBudgetLedger> {
    let history: rtk_wake::WakeHistory = tx
        .get(kind::SINGLETON, LOCAL_CHARGES.as_bytes())?
        .unwrap_or_default();
    Ok(history
        .restore(
            rtk_wake::WakeBudget::new(limits.per_sender, limits.window),
            rtk_wake::WakeBudget::new(limits.per_recipient, limits.window),
            rtk_types::DurationMs::ZERO,
        )
        .0)
}

const ROLE_CHARGES: &str = "wake-role-charges";

#[derive(Serialize, Deserialize)]
struct Charges {
    window: rtk_wake::DispatchWindow,
    #[serde(default)]
    signed: Option<rtk_types::DurationMs>,
    pending: u64,
}

fn sender_key(space: SpaceId, sender: PrincipalId) -> Vec<u8> {
    [space.as_bytes().as_slice(), sender.as_bytes()].concat()
}

fn window_key(entry: &InboxEntry, start: rtk_types::Timestamp) -> Vec<u8> {
    let mut key = sender_key(entry.message.space, entry.sender);
    key.extend_from_slice(&start.as_millis().to_be_bytes());
    key
}

/// A role or grant can move the end of the active interval. Never move
/// the origin or lose the payments in it (§11.3).
pub(crate) fn realign_windows(ctx: &Ctx<'_>, record: &SpaceRecord) -> Result<()> {
    for &sender in record.policy.rights.keys() {
        if let Some((key, mut charges)) = ctx
            .tx
            .last::<Charges>(ROLE_CHARGES, &sender_key(record.space, sender))?
        {
            let duration = crate::authority::wake_limits(&record.policy, sender, ctx.now).window();
            // Unrelated edits must not undo an extension from the broker.
            if charges.signed != Some(duration) {
                charges.window.realign(ctx.now, duration);
                charges.signed = Some(duration);
                ctx.tx.put(ROLE_CHARGES, &key, &charges)?;
            }
            if charges.pending == 0 && ctx.now >= charges.window.end() {
                ctx.tx.delete(ROLE_CHARGES, &key)?;
            }
        }
    }
    Ok(())
}

/// Delivery is sequenced. Only the latest interval can receive more grants.
/// Older ones live exactly as long as there are undecided inbox items in them.
pub(crate) fn register_window(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    entry: &mut InboxEntry,
    at: rtk_types::Timestamp,
    interval: Option<(rtk_types::Timestamp, rtk_types::DurationMs)>,
) -> Result<()> {
    let Some((start, duration)) = interval else {
        return Ok(());
    };
    // Even on a retry, a grant must have been valid at delivery.
    if at < start || at >= start.saturating_add(duration) {
        return Ok(());
    }
    let tx = ctx.tx;
    let prior = tx.last::<Charges>(ROLE_CHARGES, &sender_key(entry.message.space, entry.sender))?;
    let previous = prior.as_ref().map(|(_, c)| c.window);
    let retry = entry.paid_wake == Some(WakeLevel::None);
    // A sequencer ahead within the clock tolerance must not open several
    // future local intervals. Keep the real stamps for past catch-up deliveries.
    let start = start.min(ctx.clock);
    let at = if retry { ctx.clock } else { at.min(ctx.clock) };
    let signed = crate::authority::wake_limits(&record.policy, entry.sender, at).window();
    let selected = if retry {
        // A due request has no reservation left. Spend in the active interval
        // without extending it, or start a new one at this attempt.
        previous
            .filter(|w| w.contains(at))
            .or_else(|| rtk_wake::DispatchWindow::select(at, at, signed, None))
    } else {
        // Anchor the signed minimum once. Starting it afresh on every shorter
        // broker interval would turn a fixed limit into a sliding one.
        let duration = if previous.is_some_and(|w| start < w.end()) {
            duration
        } else {
            duration.max(signed)
        };
        rtk_wake::DispatchWindow::select(at, start, duration, previous)
    };
    let Some(window) = selected else {
        return Ok(());
    };
    let mut pending = 0;
    if let Some((key, old)) = prior {
        if old.window.start() == window.start() {
            pending = old.pending;
        } else if old.pending == 0 {
            tx.delete(ROLE_CHARGES, &key)?;
        }
    }
    entry.pending_window = Some(window.start());
    tx.put(
        ROLE_CHARGES,
        &window_key(entry, window.start()),
        &Charges {
            window,
            signed: Some(signed),
            pending: pending.saturating_add(1),
        },
    )
}

fn finish_window(tx: &Tx<'_>, entry: &mut InboxEntry, paid: bool) -> Result<()> {
    let Some(start) = entry.pending_window.take() else {
        return Ok(());
    };
    let key = window_key(entry, start);
    let Some(mut charges) = tx.get::<Charges>(ROLE_CHARGES, &key)? else {
        return Err(crate::store::corrupt("missing wake interval"));
    };
    charges.pending = charges
        .pending
        .checked_sub(1)
        .ok_or_else(|| crate::store::corrupt("wake interval"))?;
    if charges.pending == 0
        && !tx
            .scan_after::<Charges>(
                ROLE_CHARGES,
                &sender_key(entry.message.space, entry.sender),
                Some(&key),
                1,
            )?
            .is_empty()
    {
        return tx.delete(ROLE_CHARGES, &key);
    }
    if paid {
        charges.window = charges.window.charged();
    }
    tx.put(ROLE_CHARGES, &key, &charges)
}

/// Share the savepoint boundary between automatic dispatch, explicit reads and
/// claim rehearsals. Reload the entry on rollback, including a failure writing
/// the admission itself. Storage failures in the boundary abort the transaction.
fn attempt(
    ctx: &mut Ctx<'_>,
    entry: &mut InboxEntry,
    explicit: bool,
    part: u64,
    tier: Option<rtk_types::WakeTier>,
) -> Result<std::result::Result<Gate, Outcome>> {
    ctx.tx.raw().execute_batch("SAVEPOINT dispatch_item")?;
    match gate(ctx, entry, explicit, part, tier) {
        Ok(result) => {
            ctx.tx.raw().execute_batch("RELEASE dispatch_item")?;
            if matches!(result, Gate::Settled(InboxState::BurnedBeforeDelivery)) {
                // A burn also retires the pending interval and clears notification flags.
                *entry = inbox_entry(ctx.tx, entry.message)?.ok_or(Outcome::NotFound)?;
            }
            Ok(Ok(result))
        }
        Err(error) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO dispatch_item; RELEASE dispatch_item")?;
            *entry = inbox_entry(ctx.tx, entry.message)?.ok_or(Outcome::NotFound)?;
            Ok(Err(error.outcome()))
        }
    }
}

/// Steps 6 and 7 for one pending entry. `explicit` is a read of this one message; otherwise
/// only a wakeful level dispatches, and an inbox-only message consumes nothing.
/// For automatic dispatch, a named tier receives the wake alone: whether
/// there is room for the content is known only later, so no limited view is spent on it (§8.4).
/// Report a settled refusal on both automatic and explicit dispatch (§6.4).
/// A pending dependency and a quiet inbox are not refusals.
fn gate(
    ctx: &mut Ctx<'_>,
    entry: &mut InboxEntry,
    explicit: bool,
    part: u64,
    tier: Option<rtk_types::WakeTier>,
) -> Result<Gate> {
    let result = evaluate_gate(ctx, entry, explicit, part, tier)?;
    if !entry.bundled
        && let Gate::Settled(state) = &result
    {
        let outcome = match state {
            InboxState::Held(outcome) if *outcome != Outcome::NoWillingExecutor => {
                Some(outcome.clone())
            }
            InboxState::BurnedBeforeDelivery => Some(Outcome::BurnedBeforeDelivery),
            InboxState::ViewConsumedUnconfirmed => Some(Outcome::ViewConsumedUnconfirmed),
            _ => None,
        };
        if let Some(outcome) = outcome {
            receive::queue_denial(ctx.tx, entry.message, outcome)?;
        }
    }
    Ok(result)
}

fn evaluate_gate(
    ctx: &mut Ctx<'_>,
    entry: &mut InboxEntry,
    explicit: bool,
    part: u64,
    tier: Option<rtk_types::WakeTier>,
) -> Result<Gate> {
    if entry.bundled && !explicit {
        return Ok(Gate::Settled(InboxState::InboxOnly));
    }
    // People may still read what they were asked, and decide.
    if is_agent(ctx)? {
        if let Some(state) = ask_again(ctx, entry)? {
            return Ok(Gate::Settled(state));
        }
        if !explicit && answered_before(ctx, entry)? {
            return Ok(Gate::Settled(InboxState::InboxOnly));
        }
    }
    if !explicit {
        if !crate::handling::dispatch_ready(ctx, entry.message)? {
            return Ok(Gate::Settled(InboxState::Pending));
        }
        if !crate::handling::ready(ctx, entry.message)? {
            return Ok(Gate::Settled(
                crate::handling::terminal_outcome(ctx, entry.message)?
                    .map(InboxState::Held)
                    .unwrap_or(InboxState::Pending),
            ));
        }
    }
    let handling_retry = !explicit && crate::handling::retrying(ctx, entry.message)?;
    match crate::coordination::wait_gate(ctx, entry.message) {
        Ok(true) => {}
        Ok(false) => return Ok(Gate::Settled(InboxState::Pending)),
        Err(error) if receive::item_error(&error) => {
            return Ok(Gate::Settled(InboxState::Held(error.outcome())));
        }
        Err(error) => return Err(error),
    }
    let record = space::load(ctx.tx, entry.message.space)?;
    if entry.kind == Kind::Request {
        let held = receive::message(ctx.tx, entry.message.space, entry.message.seq)?
            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
        if !crate::coordination::dispatch_ready(
            ctx,
            entry.message.space,
            held.header.statement.request_id,
        )? {
            return Ok(Gate::Settled(InboxState::Pending));
        }
        // Whoever asked may have narrowed it. The copy may still come, and the request has a deadline.
        if crate::safety::may_be_constrained(ctx, entry.message)? {
            return Ok(Gate::Settled(InboxState::Pending));
        }
    }
    if matches!(
        record.state,
        SpaceState::Contradicted | SpaceState::Leaving | SpaceState::Removed
    ) {
        return Ok(Gate::Settled(InboxState::Held(Outcome::PolicyDenied)));
    }
    // What a closed space holds can still be read. It starts no work: whoever asked cannot be
    // answered any more.
    if record.state == SpaceState::Closed && !explicit {
        return Ok(Gate::Settled(InboxState::InboxOnly));
    }
    // A fault of this endpoint's own storage ends the pass with that error: the entry stays
    // pending and is dispatched again, instead of being held and its sender told `failed`.
    let received_at = receive::held(ctx.tx, entry.message)?.received_at;
    let validated = match revalidated(ctx, &record, entry.message)? {
        Ok(validated) => validated,
        Err(Outcome::TargetBurned | Outcome::NotVisible) => {
            return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
        }
        Err(Outcome::BundleStale) => return Ok(Gate::Settled(InboxState::HistoryOnly)),
        Err(outcome) => {
            // Authority or consent that held at delivery no longer holds at dispatch: the
            // message is not injected, and its sender is told why (§6.4).
            crate::reputation::bounced(ctx, entry.message, &outcome)?;
            return Ok(Gate::Settled(InboxState::Held(outcome)));
        }
    };
    let me = ctx.principal()?;
    let message = entry.message;
    let key = seq_key(message.space, message.seq);
    let header = validated.header().statement.clone();
    let annotation = validated.annotation().statement.clone();
    if !explicit && entry.context_only(addressed_only(ctx, &record)?) {
        return Ok(Gate::Settled(InboxState::InboxOnly));
    }

    // Burn: a global burn from the burn feed, or a trigger that fired before dispatch.
    if facts::burn_notice(ctx.tx, message.space, message.seq)?.is_some() {
        receive::burn_copy(ctx, message.space, message.seq)?;
        return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
    }
    if crate::burn_sync::hidden(ctx, message.space, message.seq)? {
        return Ok(Gate::Settled(InboxState::Pending));
    }
    if crate::lineage::outlived(ctx, message)? {
        retire_local(ctx, message, LocalBurn::Source)?;
        return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
    }
    let mut copy: RecipientCopy = ctx
        .tx
        .get(kind::COPY, &key)?
        .unwrap_or_else(|| RecipientCopy::new(message, me, annotation.delivered_at));
    let envelope = crate::space_management::message_envelope(ctx.tx, &record, &header)?;
    let decision = evaluate_copy(
        ctx,
        message,
        &header,
        &mut copy,
        &envelope,
        &effective_burn(ctx, &record, message, &header)?,
        true,
    )?;
    if let rtk_retention::policy::BurnDecision::Hide { .. } = decision.burn {
        // Hidden from every view now, deleted at the floor (§8.3).
        ctx.tx.put(kind::COPY, &key, &copy)?;
        return Ok(Gate::Settled(InboxState::Held(Outcome::NotVisible)));
    }
    if decision.refusal.is_some() {
        ctx.tx.put(kind::COPY, &key, &copy)?;
        receive::burn_copy(ctx, message.space, message.seq)?;
        return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
    }
    // The wake minimum (§11.2): requested, granted, consent, local policy and the sender's
    // verified role rights, with this endpoint's lasting wake state: message-ID deduplication,
    // the wake-cycle detector and the per-sender and per-recipient wake budgets.
    let request = WakeRequest::new(header.wake_requested, header.wake_targets.iter().copied())?;
    let mut rights = wake_rights(ctx, &record, entry.sender);
    let mut consent_ceiling = wake_ceiling(ctx, &record, entry.sender, &validated)?;
    let (interrupt_request, interrupt_deadline) =
        crate::safety::interrupt_terms(&validated.body().payload, annotation.delivered_at);
    let mut local_ceiling = if entry.bundled {
        WakeLevel::None
    } else {
        crate::quiet_hours::ceiling(ctx)?
    };
    // Reopening a settled copy under a looser policy must not start a new interrupt.
    if interrupt_deadline <= ctx.now
        || !matches!(
            entry.state,
            InboxState::Pending | InboxState::Dispatched(WakeLevel::Interrupt)
        )
        || tier == Some(rtk_types::WakeTier::C)
        || !crate::ops::addressed(ctx.tx, &record, &header, me)?
    {
        local_ceiling = local_ceiling.min(WakeLevel::Urgent);
    }
    if let Some(ceiling) = entry.mention_ceiling {
        let current = match notification_consent(
            ctx,
            &record,
            entry.sender,
            &validated,
            rtk_proto::ConsentAction::Mention,
        )? {
            rtk_policy::ConsentResult::Allow { ceiling } => ceiling.unwrap_or(WakeLevel::Normal),
            _ => WakeLevel::None,
        };
        consent_ceiling = consent_ceiling.min(ceiling).min(current);
    }
    let mentions = &validated.body().mentions;
    if header.wake_targets.contains(&me)
        && mentions
            .iter()
            .any(|m| matches!(m.target, rtk_proto::MentionTarget::Role { .. }))
    {
        let group = crate::mention::has_group(mentions);
        let candidates = crate::mention::eligible(
            ctx,
            &record,
            mentions,
            &header.audience,
            header.thread,
            entry.sender,
        )?;
        if !candidates.contains(&me)
            || (group
                && (!rights.multicast
                    || !record.policy.holds_at(entry.sender, "mention:all", ctx.now)))
            || (!rights.multicast
                && (header.wake_targets.len() != 1
                    || crate::mention::claimant(
                        ctx,
                        record.space,
                        &candidates,
                        header.parent_request,
                    )? != Some(me)))
        {
            consent_ceiling = WakeLevel::None;
        }
    }
    let joined = if explicit || header.wake_requested == WakeLevel::Interrupt {
        None
    } else {
        crate::activation::joined(ctx.tx, message, handling_retry || entry.paid_wake.is_some())?
    };
    let (ceiling, limits) = {
        let wake = ctx
            .inner
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (wake.ceiling, wake.limits)
    };
    let first_decision = entry.paid_wake.is_none();
    let reconsider =
        handling_retry && entry.kind == Kind::Request && entry.paid_wake == Some(WakeLevel::None);
    if reconsider && entry.pending_window.is_none() {
        let interval = joined
            .as_ref()
            .map_or(annotation.wake_window, |join| join.statement.wake_window);
        register_window(ctx, &record, entry, annotation.delivered_at, interval)?;
    }
    let reuse = !first_decision && !reconsider;
    local_ceiling = local_ceiling.min(ceiling);
    if let Some(paid) = entry.paid_wake.filter(|_| reuse) {
        // Only a pending retry may start work again. Opening the same content
        // (including another part of a view) must not restart an interrupt.
        local_ceiling = if explicit && matches!(entry.state, InboxState::Dispatched(_)) {
            WakeLevel::None
        } else {
            local_ceiling.min(paid)
        };
    }
    let window = match entry.pending_window {
        Some(start) => ctx
            .tx
            .get::<Charges>(ROLE_CHARGES, &window_key(entry, start))?
            .map(|c| c.window),
        None => None,
    };
    if !reuse
        && window.is_none()
        && (annotation.wake_granted != WakeLevel::None
            || (joined.is_some() && rights.sender_limit.is_some()))
    {
        local_ceiling = WakeLevel::None;
    }
    rtk_wake::DispatchWindow::limit_dispatch(window, &mut rights, reuse);
    let asked = if request.wake_targets().contains(&me) {
        request.wake_requested()
    } else {
        WakeLevel::None
    };
    let granted = joined
        .as_ref()
        .map_or(annotation.wake_granted, |join| join.statement.level);
    let mut cycles = device_cycles(ctx, message.space, me)?;
    // A fresh attempt between the stopped participants breaks the silence.
    // A read, retry or wake from somebody else cannot keep this pair stopped.
    if first_decision
        && asked != WakeLevel::None
        && granted != WakeLevel::None
        && cycles.is_quarantined(entry.sender)
        && cycles.is_quarantined(me)
    {
        observe_wake(&mut cycles, ctx, message.space, entry.sender, me)?;
        ctx.tx.put(CYCLES, message.space.as_bytes(), &cycles)?;
    }
    let dispatch = rtk_wake::dispatch_inbox(&DispatchInput {
        message_id: validated.digest(),
        request: &request,
        target: me,
        sender: entry.sender,
        cycles: &cycles,
        broker_grant: Some(granted),
        consent_ceiling,
        local_policy_ceiling: local_ceiling,
        role_proof: &rights,
        message_seq: Some(message.seq),
        validation: MessageValidation {
            signature_valid: true,
            sender_admitted: true,
            header_honest: true,
        },
        gate: DispatchGate::Ready,
        flags: NotificationFlags {
            mentioned: entry.mentioned,
            replied_to: entry.replied_to,
        },
        now: ctx.now,
        interrupt_deadline,
        expires_at: ctx.now.saturating_add(rtk_types::DurationMs::from_days(1)),
    })?;
    let mut level = match dispatch {
        DispatchDecision::Discarded { outcome } => {
            ctx.tx.put(kind::COPY, &key, &copy)?;
            return Ok(Gate::Settled(match outcome {
                Outcome::BurnedBeforeDelivery => InboxState::BurnedBeforeDelivery,
                other => InboxState::Held(other),
            }));
        }
        // A wake-loop participant is quarantined (§11.5): its wakes stop, and the message stays
        // readable without one.
        DispatchDecision::Held { .. } => WakeLevel::None,
        DispatchDecision::Duplicate | DispatchDecision::InboxOnly { .. } => WakeLevel::None,
        DispatchDecision::Wake { level, .. } => level,
        DispatchDecision::Interrupt { .. } => WakeLevel::Interrupt,
    };
    let mut looped = false;
    if level != WakeLevel::None && !reuse {
        // Only the first positive admission can spend a token or add a cycle edge (§10.1).
        // Each sender and this recipient have a wake budget (§11.5): past it the message is
        // delivered without a wake (`wake-downgraded: rate-limit`).
        let mut ledger = budgets(ctx.tx, limits)?;
        let choice = ledger.choose_wake(&rights, level, me, ctx.now);
        level = choice.level;
        if !cycles.can_track(ctx.clock, entry.sender, me) {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Policy,
                "loop history full for new wake edge, delivered to inbox only",
                space = message.space,
                sender = entry.sender
            );
            level = WakeLevel::None;
        }
        if level == WakeLevel::None
            || !ledger.try_consume(ctx.now, entry.sender, me, Some(message.space), None)
        {
            level = WakeLevel::None;
        } else {
            looped = observe_wake(&mut cycles, ctx, message.space, entry.sender, me)?;
            ctx.tx.put(CYCLES, message.space.as_bytes(), &cycles)?;
            if looped {
                level = WakeLevel::None;
            } else {
                choice.pay(&mut ledger);
                let history = rtk_wake::WakeHistory::capture(
                    &ledger,
                    &rtk_wake::WakeCoalescer::new(rtk_types::DurationMs::ZERO),
                    &Default::default(),
                    ctx.now,
                );
                ctx.tx
                    .put(kind::SINGLETON, LOCAL_CHARGES.as_bytes(), &history)?;
            }
        }
    }
    if first_decision && asked != WakeLevel::None && granted != WakeLevel::None {
        let receipt = rtk_proto::Receipt::new(
            ReceiptKind::Validated,
            rtk_proto::ReceiptSubject::Message(message),
            rtk_proto::Issuer::Device(ctx.inner.device),
            received_at,
        )?
        .with_wake_decision(me, granted, level)?;
        queue_receipt(ctx, Signed::sign(receipt, ctx.inner.keys().signing())?)?;
    }
    if looped {
        crate::reputation::quarantined(ctx, message)?;
    }
    if !reuse && asked != WakeLevel::None {
        finish_window(ctx.tx, entry, level != WakeLevel::None)?;
        entry.paid_wake = Some(level);
        store_entry(ctx.tx, entry)?;
        // Everything admitted so far belongs to the inbox. A later failure rolls
        // back only the attempt (including any limited view), never half a charge.
        // A rehearsal or an outer transaction rollback still undoes both together.
        ctx.tx
            .raw()
            .execute_batch("RELEASE dispatch_item; SAVEPOINT dispatch_item")?;
    }
    if level == WakeLevel::None && !explicit {
        ctx.tx.put(kind::COPY, &key, &copy)?;
        return Ok(Gate::Settled(InboxState::InboxOnly));
    }
    // The per-principal view claim (§8.4): the one permitted attempt is recorded durably, with
    // its signed `dispatch-attempted` receipt, in this transaction, before anything is returned.
    let active = matches!(entry.state, InboxState::Dispatched(_))
        && ctx
            .tx
            .get::<ReadClaims>(kind::CLAIM, &key)?
            .is_some_and(|claims| claims.open_for(ctx.inner.device));
    let mut parts: std::collections::BTreeSet<u64> = if active {
        ctx.tx.get(VIEW_PARTS, &key)?.unwrap_or_default()
    } else {
        Default::default()
    };
    if validated.requires_dispatch_record() && parts.contains(&part) {
        return Err(Outcome::PolicyDenied.into());
    }
    let limited = validated.requires_dispatch_record();
    let wake_only = !explicit && tier.is_some();
    if wake_only && limited && !view_available(ctx, message)? {
        return Ok(Gate::Settled(InboxState::ViewConsumedUnconfirmed));
    }
    let recorded = if wake_only && limited {
        None
    } else if validated.requires_dispatch_record() && active {
        // Text and attachments are components of the same unacknowledged view. The
        // durable claim belongs to this device; each component is handed out once.
        Some(DispatchRecorded::attest(&validated))
    } else if validated.requires_dispatch_record() {
        let grant = crate::read_claim::take(ctx, message)?;
        // Several devices share one counter. Only a broker's durably recorded grant can
        // produce this device's permit; missing coordination remains fail-closed.
        if ctx.tx.exists(kind::CO_DEVICES, &key)? && grant.is_none() {
            return Ok(Gate::Settled(InboxState::Held(Outcome::CapabilityAbsent)));
        }
        let (mut claims, receipt) = match grant {
            Some(grant) => (grant.prior, grant.receipt),
            None => {
                let mut claims: ReadClaims = match ctx.tx.get(kind::CLAIM, &key)? {
                    Some(claims) => claims,
                    None => ReadClaims::new(message, me, &header.burn_class)?,
                };
                if claims.consumed() {
                    retire_local(ctx, message, LocalBurn::Consumed)?;
                    return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
                }
                claims.claim(ctx.inner.device)?;
                (
                    claims,
                    crate::activation::dispatch_receipt(
                        ctx,
                        ReceiptKind::DispatchAttempted,
                        message,
                        tier.unwrap_or(rtk_types::WakeTier::A),
                    )?,
                )
            }
        };
        if claims.consumed() {
            retire_local(ctx, message, LocalBurn::Consumed)?;
            return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
        }
        let roster = roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
        let permit = claims.record_attempt(&receipt, &roster)?;
        // A recorded view is rollback-sensitive state: the monotonic generation moves with it,
        // so a snapshot restored from before it is detected at startup (§4.6).
        ctx.next_generation()?;
        let decision = copy.dispatch(
            &envelope,
            &header.burn_class,
            ctx.now,
            claims.facts(),
            Some(permit),
        )?;
        if decision.refusal.is_some() {
            ctx.tx.put(kind::COPY, &key, &copy)?;
            if matches!(
                decision.burn,
                rtk_retention::policy::BurnDecision::Hide { .. }
            ) {
                return Ok(Gate::Settled(InboxState::Held(Outcome::NotVisible)));
            }
            receive::burn_copy(ctx, message.space, message.seq)?;
            return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
        }
        ctx.tx.put(kind::CLAIM, &key, &claims)?;
        queue_receipt(ctx, receipt)?;
        Some(DispatchRecorded::attest(&validated))
    } else {
        let decision = copy.dispatch(
            &envelope,
            &header.burn_class,
            ctx.now,
            TriggerFacts::default(),
            None,
        )?;
        if decision.refusal.is_some() {
            ctx.tx.put(kind::COPY, &key, &copy)?;
            if matches!(
                decision.burn,
                rtk_retention::policy::BurnDecision::Hide { .. }
            ) {
                return Ok(Gate::Settled(InboxState::Held(Outcome::NotVisible)));
            }
            receive::burn_copy(ctx, message.space, message.seq)?;
            return Ok(Gate::Settled(InboxState::BurnedBeforeDelivery));
        }
        None
    };
    ctx.tx.put(kind::COPY, &key, &copy)?;
    if recorded.is_some() {
        parts.insert(part);
        ctx.tx.put(VIEW_PARTS, &key, &parts)?;
    }
    let handle = match &validated.body().payload {
        Payload::Secret(secret) => Some(secret.handle.clone()),
        _ => None,
    };
    let (reply, reply_meta) = match validated.body().reply_to {
        Some(_) => (
            Some(crate::ops::reply_state(ctx, message)?),
            Some(crate::ops::reply_meta(ctx.tx, message, validated.body())?),
        ),
        None => (None, None),
    };
    if header.kind == Kind::Request && !explicit && !crate::handling::begin(ctx, message)? {
        return Ok(Gate::Settled(InboxState::Pending));
    }
    if level == WakeLevel::Interrupt {
        crate::safety::start_interrupt(ctx, message, interrupt_request, interrupt_deadline)?;
    }
    let gates = match &joined {
        Some(join) => GatesPassed::attest_joined(
            &validated,
            level,
            me,
            join,
            &crate::sequencer::served_key(ctx, message.space, join)?,
        ),
        None => GatesPassed::attest(&validated, level),
    };
    let inherited_constraints = if header.kind == Kind::Request {
        crate::safety::constraints(ctx, message.space, header.request_id)?
    } else {
        rtk_policy::InheritedConstraints::default()
    };
    if wake_only {
        crate::handling::dispatch_succeeded(ctx, message)?;
        return Ok(Gate::Wake(Box::new(WokenMessage {
            message,
            sender: entry.sender,
            trust: {
                let at = validated.annotation().statement.delivered_at;
                crate::external::floor(ctx, message, entry.sender, at, validated.body())?
            },
            limited_views: limited,
            evidence: rtk_proto::WakeCleared::new(&validated, &gates)?,
            inherited_constraints,
        })));
    }
    let sender_device = header.sender_device;
    let thread = header.thread;
    let told = match &validated.body().payload {
        Payload::Result(result) => Some(crate::request::told(ctx, message.space, result)?),
        _ => None,
    };
    let mut value = DispatchableMessage::new(validated, gates, handle, recorded)?;
    if let Some(status) = told {
        value.tell(status);
    }
    crate::handling::dispatch_succeeded(ctx, message)?;
    Ok(Gate::Dispatch(Box::new(Dispatched {
        message,
        sender: entry.sender,
        sender_device,
        thread,
        level: value.level(),
        reply,
        reply_meta,
        inherited_constraints,
        active_notices: crate::ops::briefing_notices(ctx, message.space)?,
        message_value: value,
    })))
}

/// Queue a receipt for the broker.
pub(crate) fn queue_receipt(ctx: &Ctx<'_>, receipt: Signed<rtk_proto::Receipt>) -> Result<()> {
    let id = rtk_proto::tagged_digest("ratatoskr.sdk.receipt-out", &receipt)?;
    crate::activation::keep_receipt(ctx, &receipt)?;
    ctx.tx.put(kind::RECEIPT_OUT, &id, &receipt)
}

/// All automation entry points use the same live §20 decision, including before
/// the first message that would record a changed label in history.
pub(crate) fn automation_paused(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<bool> {
    Ok(!record.is_operational()
        || crate::contradiction::lost(ctx.tx, record.space)?
        || record.membership_generation > record.acknowledged_generation
        || crate::label_state::lost_protection(ctx, record)?)
}

/// Pending entries one transaction gates at most, and reads per page of the pending index.
const DISPATCH_BATCH: usize = 64;

/// Where one bounded pass over the pending index ended.
pub(crate) enum Pass {
    /// A message cleared every gate.
    Dispatched(Box<Dispatched>),
    /// A wake cleared every gate for the tier that asked.
    Woken(Box<WokenMessage>),
    /// No pending entry is left behind `after`.
    Exhausted,
    /// The pass gated its batch; the next continues behind `after`.
    More((&'static str, Vec<u8>)),
}

/// One bounded pass for the next dispatchable message, settling the pending entries the gates
/// hold or discard on the way: the pending index is read a page at a time behind `after`, and
/// the pass ends after gating [`DISPATCH_BATCH`] entries. Automation skips, without consuming,
/// the entries of a space whose automation is paused, the whole space at once.
pub(crate) fn next(
    ctx: &mut Ctx<'_>,
    cursor: Option<(&'static str, Vec<u8>)>,
    tier: Option<rtk_types::WakeTier>,
) -> Result<Pass> {
    crate::recovery_evidence::require_ready(ctx)?;
    crate::withdrawal::require_mandatory(ctx.tx)?;
    crate::handling::flush_closures(ctx)?;
    let mut gated = 0;
    let (mut index, mut after) = cursor.map_or((PRIORITY, None), |(lane, key)| (lane, Some(key)));
    loop {
        let page: Vec<(Vec<u8>, ())> =
            ctx.tx
                .scan_after(index, &[], after.as_deref(), DISPATCH_BATCH)?;
        if page.is_empty() {
            if index == PRIORITY {
                index = kind::INBOX_PENDING;
                after = None;
                continue;
            }
            return Ok(Pass::Exhausted);
        }
        for (key, ()) in page {
            if after.as_ref().is_some_and(|after| key <= *after) {
                // Behind a skipped space.
                continue;
            }
            after = Some(key.clone());
            let Some(mut entry) = ctx.tx.get::<InboxEntry>(kind::INBOX, &key)? else {
                ctx.tx.delete(index, &key)?;
                continue;
            };
            if entry.state != InboxState::Pending {
                store_entry(ctx.tx, &entry)?;
                continue;
            }
            if let Some(record) = space::find(ctx.tx, entry.message.space)?
                && if record.state == SpaceState::Contradicted {
                    // It may still return, and then goes on with what waits there.
                    crate::contradiction::only_behind(ctx.tx, &record)?
                } else {
                    crate::activation::held_off(ctx, &record)?
                }
            {
                // Past every key of this space.
                let mut skip = entry.message.space.as_bytes().to_vec();
                skip.extend_from_slice(&[u8::MAX; 8]);
                after = Some(skip);
                continue;
            }
            let result = match attempt(ctx, &mut entry, false, 0, tier)? {
                Ok(gated) => gated,
                Err(outcome) => {
                    note!(
                        Warn,
                        Step::Agent,
                        "stored dispatch copy failed",
                        space = entry.message.space,
                        seq = entry.message.seq,
                        outcome
                    );
                    Gate::Settled(crate::handling::dispatch_failed(
                        ctx,
                        entry.message,
                        outcome,
                    )?)
                }
            };
            match result {
                Gate::Dispatch(dispatched) => {
                    entry.dispatched(dispatched.level);
                    crate::activation::take(ctx)?;
                    store_entry(ctx.tx, &entry)?;
                    return Ok(Pass::Dispatched(dispatched));
                }
                Gate::Wake(woken) => {
                    entry.dispatched(woken.evidence.level());
                    crate::activation::take(ctx)?;
                    store_entry(ctx.tx, &entry)?;
                    return Ok(Pass::Woken(woken));
                }
                Gate::Settled(state) => {
                    entry.state = state;
                    store_entry(ctx.tx, &entry)?;
                }
            }
            gated += 1;
            if gated >= DISPATCH_BATCH {
                return Ok(Pass::More((index, key)));
            }
        }
    }
}

pub(crate) fn component(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    part: u64,
) -> Result<std::result::Result<Dispatched, Outcome>> {
    component_for(ctx, message, part, rtk_types::WakeTier::A)
}

pub(crate) fn component_for(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    part: u64,
    tier: rtk_types::WakeTier,
) -> Result<std::result::Result<Dispatched, Outcome>> {
    crate::recovery_evidence::require_ready(ctx)?;
    crate::withdrawal::require_mandatory(ctx.tx)?;
    let mut entry = inbox_entry(ctx.tx, message)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    // An agent reading a message is automation: a warning in the space pauses it
    // (§20), and nothing is consumed meanwhile.
    if is_agent(ctx)?
        && let Some(record) = space::find(ctx.tx, message.space)?
        && (automation_paused(ctx, &record)?
            || crate::andon::on_own_work(ctx, record.space)?.engaged())
    {
        return Ok(Err(Outcome::PolicyDenied));
    }
    // Nor is anything decided, for a person either, while this device may still return to the space.
    if let Some(record) = space::find(ctx.tx, message.space)?
        && crate::contradiction::only_behind(ctx.tx, &record)?
    {
        return Ok(Err(Outcome::PolicyDenied));
    }
    let refused = match entry.state {
        InboxState::Pending | InboxState::InboxOnly | InboxState::Dispatched(_) => None,
        InboxState::BurnedBeforeDelivery => Some(Outcome::BurnedBeforeDelivery),
        // `after-n-reads` counts per attempt: a lost one leaves the others (§8.4).
        InboxState::ViewConsumedUnconfirmed if view_available(ctx, message)? => None,
        InboxState::ViewConsumedUnconfirmed => Some(Outcome::ViewConsumedUnconfirmed),
        InboxState::Held(ref outcome) => Some(outcome.clone()),
        InboxState::HistoryOnly => Some(Outcome::BundleStale),
    };
    if let Some(outcome) = refused {
        return Ok(Err(outcome));
    }
    let gated = match attempt(ctx, &mut entry, true, part, Some(tier))? {
        Ok(gated) => gated,
        Err(outcome) => return Ok(Err(outcome)),
    };
    match gated {
        Gate::Dispatch(dispatched) => {
            entry.dispatched(dispatched.level);
            store_entry(ctx.tx, &entry)?;
            Ok(Ok(*dispatched))
        }
        // Only a tier outside this process is given a wake alone.
        Gate::Wake(_) => Err(Outcome::Failed.into()),
        Gate::Settled(state) => {
            entry.state = state.clone();
            store_entry(ctx.tx, &entry)?;
            Ok(Err(match state {
                InboxState::BurnedBeforeDelivery => Outcome::BurnedBeforeDelivery,
                InboxState::Held(outcome) => outcome,
                _ => Outcome::NotVisible,
            }))
        }
    }
}

/// Whether every gate but the shared claim would let this device show `message` now, so that a
/// view is not counted at the broker for a refusal known beforehand (§8.4). Nothing is kept.
pub(crate) fn claimable(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
) -> Result<std::result::Result<(), Outcome>> {
    ctx.tx.raw().execute_batch("SAVEPOINT view_gates")?;
    let rehearsed = rehearse(ctx, message);
    ctx.tx
        .raw()
        .execute_batch("ROLLBACK TO view_gates; RELEASE view_gates")?;
    rehearsed
}

fn rehearse(ctx: &mut Ctx<'_>, message: MessageRef) -> Result<std::result::Result<(), Outcome>> {
    // The missing claim holds the entry, here and after an automatic pass; every other gate
    // comes before it.
    let missing = Outcome::CapabilityAbsent;
    if let Some(mut entry) = inbox_entry(ctx.tx, message)?
        && entry.state == InboxState::Held(missing.clone())
    {
        entry.state = InboxState::Pending;
        store_entry(ctx.tx, &entry)?;
    }
    Ok(match component(ctx, message, 0)? {
        Err(outcome) if outcome != missing => Err(outcome),
        _ => Ok(()),
    })
}

impl InboxEntry {
    pub(crate) fn context_only(&self, addressed_only: bool) -> bool {
        addressed_only && !self.addressed && !self.mentioned
    }
}

const ADDRESSED_ONLY: &str = "respond-only-when-addressed";

pub(crate) fn addressed_only(ctx: &Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    Ok(
        ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent
            && (record.policy.policy.respond_only_when_addressed
                || ctx.tx.exists(ADDRESSED_ONLY, record.space.as_bytes())?),
    )
}

impl Endpoint {
    /// Set this agent's local preference in one space (§6.8). Clearing it leaves
    /// the shared policy in force.
    pub async fn respond_only_when_addressed(&self, space: SpaceId, enabled: bool) -> Result<()> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Agent
                || !record.policy.holds_at(ctx.principal()?, "read", ctx.now)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if enabled {
                ctx.tx.put(ADDRESSED_ONLY, space.as_bytes(), &true)
            } else {
                ctx.tx.delete(ADDRESSED_ONLY, space.as_bytes())
            }
        })
        .await
    }

    /// The next message whose dispatch level warrants a model run, cleared through every gate.
    /// Entries the gates settle (inbox-only, held, burned) are updated on the way.
    pub async fn next_dispatch(&self) -> Result<Option<Dispatched>> {
        // Each pass is its own bounded transaction; the call continues until one dispatches
        // or nothing pending is left.
        let mut after = None;
        loop {
            let from = after.take();
            match self.run_changed(move |ctx| next(ctx, from, None)).await? {
                Pass::Dispatched(dispatched) => return Ok(Some(*dispatched)),
                // Only a tier outside this process is given a wake alone.
                Pass::Woken(_) => return Err(Outcome::Failed.into()),
                Pass::Exhausted => return Ok(None),
                Pass::More(key) => after = Some(key),
            }
        }
    }

    /// Clear one specific message for reading (a render is a dispatch for view-once purposes).
    /// A gate that settles the entry (burned, held) commits that state before refusing.
    pub async fn dispatch(&self, message: MessageRef) -> Result<Dispatched> {
        self.dispatch_part(message, 0).await
    }

    pub(crate) async fn dispatch_part(&self, message: MessageRef, part: u64) -> Result<Dispatched> {
        self.run_changed(move |ctx| component(ctx, message, part))
            .await?
            .map_err(SdkError::Outcome)
    }

    /// Whether agent automation in `space` is paused until its warning is resolved or the
    /// change is acknowledged (§20): contradicted, unacknowledged growth, or stale KT.
    pub async fn automation_paused(&self, space: SpaceId) -> Result<bool> {
        self.run(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            automation_paused(ctx, &record)
        })
        .await
    }

    /// The tool gate (§6.4, §12.6): a tool call is authorized only by the authority of the typed
    /// request the agent is executing. That request is validated again from the held copy, its
    /// retention decided now, its capability token verified for the tool's operation at the
    /// tool-call boundary, and the approvals the operation needs evaluated; an E1 operation's
    /// approvals are consumed here, at its commit point (§6.9). Text, mentions, replies,
    /// locators and register values carry no authority (P9), so a tool call "authorized" by any
    /// of them is refused with `policy-denied`, as is any tool call while the space's agent
    /// automation is paused (§20).
    pub async fn authorize_tool(
        &self,
        executing: MessageRef,
        op: String,
        args: Vec<u8>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            if crate::safety::pause(ctx)? {
                return Ok(Err(Outcome::PolicyDenied));
            }
            crate::recovery_evidence::require_ready(ctx)?;
            let record = space::load(ctx.tx, executing.space)?;
            // A warning pauses automation; a stop-execution andon interrupts running work at its
            // next tool call (§20, §14.5).
            if automation_paused(ctx, &record)?
                || crate::andon::on_own_work(ctx, record.space)?.stop_execution
            {
                return Ok(Err(Outcome::PolicyDenied));
            }
            if let Err(outcome) = retention_gate(ctx, executing)? {
                // The burn this decided is committed with the refusal.
                return Ok(Err(match outcome {
                    Outcome::TargetBurned => Outcome::BurnedBeforeDelivery,
                    other => other,
                }));
            }
            let validated = match revalidate_execution(ctx, &record, executing)? {
                Ok(validated) => validated,
                Err(outcome) => return Ok(Err(outcome)),
            };
            let Payload::Request(_) = validated.body().payload else {
                return Ok(Err(Outcome::PolicyDenied));
            };
            // Every validated message is stored with its sender's certificate, as the message
            // that was just revalidated from it was.
            let held = receive::held(ctx.tx, executing)?;
            let sender = held
                .sender_certificate
                .ok_or_else(|| crate::store::undecodable("held message"))?;
            let sequenced_at = validated.annotation().statement.delivered_at;
            match receive::no_earlier_than(ctx, sequenced_at, |ctx| {
                receive::authority(
                    ctx,
                    &record,
                    &validated.header().statement,
                    &sender,
                    (&op, &args),
                    rtk_policy::Boundary::ToolCall,
                    &[],
                )
            }) {
                Ok(()) => {}
                Err(error) if receive::item_error(&error) => return Ok(Err(error.outcome())),
                Err(error) => return Err(error),
            }
            let request = crate::request::require(
                ctx.tx,
                executing.space,
                validated.header().statement.request_id,
            )?;
            if let Err(error) =
                crate::coordination::execution_gate(ctx, executing.space, request.request_id())
            {
                return Ok(Err(error.outcome()));
            }
            if request.claim.is_some_and(|claim| claim.is_own(ctx))
                && let Err(outcome) = still_claims(ctx, &record)?
            {
                return Ok(Err(outcome));
            }
            let approvals = crate::approval::plan(ctx, &record, &request, &op, &args)?;
            if ctx.inner.registry.resolve(&op).effect_class == rtk_types::EffectClass::E1 {
                crate::approval::consume(
                    ctx.tx,
                    &approvals,
                    executing.space,
                    request.request_id(),
                )?;
            }
            Ok(Ok(()))
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Every inbox entry, oldest first.
    pub async fn inbox(&self) -> Result<Vec<InboxEntry>> {
        self.run(|ctx| {
            Ok(ctx
                .tx
                .scan::<InboxEntry>(kind::INBOX, &[])?
                .into_iter()
                .map(|(_, entry)| entry)
                .collect())
        })
        .await
    }

    /// One inbox entry.
    pub async fn inbox_entry(&self, message: MessageRef) -> Result<Option<InboxEntry>> {
        self.run(move |ctx| inbox_entry(ctx.tx, message)).await
    }

    /// Report that a dispatched message was injected into the context of the agent this SDK runs
    /// in: the `injected-into-context` claim (§9.2), through tier A (§17.1).
    pub async fn injected(&self, message: MessageRef) -> Result<()> {
        self.run_changed(move |ctx| {
            crate::activation::injected(ctx, message, rtk_types::WakeTier::A)
        })
        .await
    }

    /// The agent acknowledged a dispatched message. For a per-principal trigger this closes the
    /// recorded attempt; once the read limit is reached the local copy burns (§8.4).
    pub async fn acknowledge(&self, message: MessageRef) -> Result<()> {
        self.acknowledge_read(message).await.map(|_| ())
    }

    /// A local-only acknowledgment returns the generation of the message. Otherwise
    /// the signed acknowledgment has been queued for the sender.
    pub async fn acknowledge_read(
        &self,
        message: MessageRef,
    ) -> Result<Option<rtk_types::Generation>> {
        self.run_changed(move |ctx| {
            let held = crate::diagnostics::readable_message(ctx, message)?;
            if !crate::acknowledgment::report_read(ctx, &held)? {
                crate::activation::clear_unread(ctx.tx, message.space, message.seq)?;
                return Ok(Some(held.annotation.statement.generation));
            }
            let mut receipt = acknowledgment(ctx, message)?;
            let key = seq_key(message.space, message.seq);
            if let Some(mut claims) = ctx.tx.get::<ReadClaims>(kind::CLAIM, &key)? {
                receipt = rtk_proto::Signed::sign(
                    receipt.statement.acknowledging_view(claims.attempts())?,
                    ctx.inner.keys().signing(),
                )?;
                let roster = roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let exhausted = claims.acknowledge(&receipt, &roster)?;
                ctx.tx.delete(VIEW_PARTS, &key)?;
                crate::attachment::clear_cache(ctx.tx, message)?;
                ctx.tx.put(kind::CLAIM, &key, &claims)?;
                if exhausted {
                    retire_local(ctx, message, LocalBurn::Consumed)?;
                    if let Some(mut entry) = inbox_entry(ctx.tx, message)? {
                        entry.state = InboxState::Dispatched(WakeLevel::None);
                        store_entry(ctx.tx, &entry)?;
                    }
                }
            }
            crate::activation::clear_unread(ctx.tx, message.space, message.seq)?;
            queue_receipt(ctx, receipt)?;
            Ok(None)
        })
        .await
    }

    /// The agent says it acted on a message it was given (§9.2). A claim of its own: it does not
    /// acknowledge the message, and no receipt implies another.
    pub async fn acted_upon(&self, message: MessageRef) -> Result<()> {
        self.run_changed(move |ctx| {
            inbox_entry(ctx.tx, message)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if ctx.identity()?.credential.statement.kind != rtk_proto::PrincipalKind::Agent {
                return Err(Outcome::PolicyDenied.into());
            }
            let receipt = receive::device_receipt(ctx, ReceiptKind::ActedUpon, message)?;
            queue_receipt(ctx, receipt)
        })
        .await
    }

    /// The body of a held message for local reading by this principal's own surfaces: the
    /// sealed reference structure (reply, quote, mentions), never authority. The retention
    /// decision in force now is applied first: a trigger that elapsed burns the copy here, and
    /// that burn is committed before the refusal.
    pub async fn body(&self, message: MessageRef) -> Result<SealedBodyView> {
        self.run_changed(move |ctx| {
            let (held, body) = match readable(ctx, message)? {
                Ok(read) => read,
                Err(outcome) => return Ok(Err(outcome)),
            };
            if let Err(outcome) = uncounted_read(&held) {
                return Ok(Err(outcome));
            }
            sealed_view(ctx, message, &body).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }
}

/// A held message and its body after the retention decision in force now. The caller still
/// decides whether a limited view ([`views_limited`]) may be shown.
pub(crate) fn readable(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<std::result::Result<(receive::MessageRecord, SealedBody), Outcome>> {
    if let Err(outcome) = retention_gate(ctx, message)? {
        return Ok(Err(outcome));
    }
    let held = receive::message(ctx.tx, message.space, message.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
    if matches!(
        held.status,
        MessageStatus::Burned | MessageStatus::Denied(_)
    ) {
        return Ok(Err(Outcome::NotVisible));
    }
    Ok(receive::verdict(receive::held_body(ctx.tx, &held))?.map(|body| (held, body)))
}

/// Whether each view of this copy is counted (§8.4). The sender is not a recipient: what this
/// device sent itself is not.
pub(crate) fn views_limited(held: &receive::MessageRecord) -> bool {
    held.header.statement.burn_class.is_per_principal() && held.status != MessageStatus::Own
}

/// A projection of a message, including a register value, cannot spend a view on
/// the reader's behalf. The reader opens the message through the counted path.
pub(crate) fn uncounted_read(held: &receive::MessageRecord) -> std::result::Result<(), Outcome> {
    if views_limited(held) {
        rtk_env::log::note!(
            Refused,
            rtk_env::log::Step::Message,
            "reading this message requires a counted view",
            outcome = Outcome::NotVisible
        );
        return Err(Outcome::NotVisible);
    }
    Ok(())
}

/// Whether this device knows of a permitted view that is still to be taken, and none that waits
/// for its acknowledgment (§8.4). There is none of content it gave up, because a restored copy
/// cannot know what was viewed since.
pub(crate) fn view_available(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = seq_key(message.space, message.seq);
    if ctx.tx.get_secret(kind::MESSAGE, &key)?.is_none() {
        return Ok(false);
    }
    let claims: Option<ReadClaims> = ctx.tx.get(kind::CLAIM, &key)?;
    Ok(claims.is_none_or(|claims| claims.available()))
}

/// A file may have started this attempt before the text was shown (§8.4).
#[cfg(feature = "surface")]
pub(crate) fn text_available(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    if view_available(ctx, message)? {
        return Ok(true);
    }
    let key = seq_key(message.space, message.seq);
    Ok(ctx
        .tx
        .get::<ReadClaims>(kind::CLAIM, &key)?
        .is_some_and(|claims| claims.open_for(ctx.inner.device))
        && ctx
            .tx
            .get::<std::collections::BTreeSet<u64>>(VIEW_PARTS, &key)?
            .is_some_and(|parts| !parts.contains(&0)))
}

pub(crate) fn sealed_view(
    ctx: &Ctx<'_>,
    message: MessageRef,
    body: &SealedBody,
) -> Result<SealedBodyView> {
    let (reply, reply_meta) = match body.reply_to {
        Some(_) => (
            Some(crate::ops::reply_state(ctx, message)?),
            Some(crate::ops::reply_meta(ctx.tx, message, body)?),
        ),
        None => (None, None),
    };
    // A shared copy shows what its author wrote, and says where it comes from (§7.3).
    let mut view = match crate::reshare::open(ctx.tx, body)? {
        Some((original, shared)) => {
            let mut view = SealedBodyView::of(&original, None, None);
            view.lineage = body.lineage.clone();
            view.shared = Some(shared);
            view
        }
        None => SealedBodyView::of(body, reply, reply_meta),
    };
    view.offline_stale = crate::bundle::offline_stale(ctx.tx, message)?;
    if let Some(held) = crate::receive::message(ctx.tx, message.space, message.seq)? {
        view.lineage.trust_floor = crate::lineage::floor(ctx, &held, body)?;
    }
    if view.shared.is_none() {
        crate::mention::resolve_mentions(ctx, message, &mut view.mentions)?;
    }
    if !view.attachments.is_empty() {
        let accepted = receive::held(ctx.tx, message)?
            .annotation
            .statement
            .delivered_at;
        for (file, source) in view.attachments.iter_mut().zip(&body.attachments) {
            file.expires_at = source.deadline(accepted);
        }
    }
    for file in &mut view.attachments {
        file.erased = file.expires_at.is_some_and(|end| end <= ctx.clock);
    }
    if let Payload::Result(result) = &mut view.payload {
        result.status = crate::request::told(ctx, message.space, result)?;
    }
    if let Some(held) = receive::message(ctx.tx, message.space, message.seq)?
        && held.header.statement.burn_class.hide_until_floor
    {
        let record = space::load(ctx.tx, message.space)?;
        let floor =
            crate::space_management::message_envelope(ctx.tx, &record, &held.header.statement)?
                .floor_at(held.annotation.statement.delivered_at)?;
        view.burn_label = Some(rtk_retention::derivatives::hide_until_floor_label(floor));
    }
    Ok(view)
}

/// The sealed structure of a held message for local surfaces. A secret shows only its handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBodyView {
    /// Imported before this endpoint synchronized its feeds (§5.1).
    pub offline_stale: bool,
    /// Sender-authenticated derived-from references and trust floor (§14.8).
    pub lineage: rtk_proto::MessageLineage,
    /// Public attachment metadata; keys remain inside the SDK.
    pub attachments: Vec<crate::AttachmentInfo>,
    /// The payload, with a secret's envelopes and policy removed.
    pub payload: Payload,
    /// The replied-to message.
    pub reply_to: Option<MessageRef>,
    /// How the reply resolves here, with its quote's rendering (§6.7). The raw excerpt is never
    /// exposed: it shows only as this rendering allows.
    pub reply: Option<crate::ops::ReplyState>,
    /// For a reply, its cross-thread marker and effective depth (§6.7).
    pub reply_meta: Option<crate::ops::ReplyMeta>,
    /// The claimed reply depth.
    pub reply_depth: u32,
    /// Mentions.
    pub mentions: Vec<rtk_api::dto::MentionView>,
    /// Locators.
    pub refs: Vec<rtk_proto::Locator>,
    /// For a message a member shared with a newcomer: the original it is a copy of (§7.3). The
    /// rest of this view is then the original's.
    pub shared: Option<crate::Provenance>,
    /// What a burn trigger does before the retention floor, for a message whose sender chose
    /// `hide-until-floor` (§8.3).
    pub burn_label: Option<String>,
}

impl SealedBodyView {
    /// Project authenticated local content, omitting secret envelopes and use-policy bytes.
    pub fn of(
        body: &SealedBody,
        reply: Option<crate::ops::ReplyState>,
        reply_meta: Option<crate::ops::ReplyMeta>,
    ) -> Self {
        let payload = match &body.payload {
            Payload::Secret(secret) => Payload::Secret(rtk_proto::SecretPayload {
                handle: secret.handle.clone(),
                envelopes: Vec::new(),
                policy: Vec::new(),
                authority: None,
            }),
            other => other.clone(),
        };
        SealedBodyView {
            offline_stale: false,
            lineage: body.lineage.clone(),
            attachments: body
                .attachments
                .iter()
                .map(crate::AttachmentInfo::of)
                .collect(),
            payload,
            reply_to: body.reply_to,
            reply,
            reply_meta,
            reply_depth: body.reply_depth,
            mentions: body
                .mentions
                .iter()
                .map(|mention| rtk_api::dto::MentionView {
                    target: mention.target.clone(),
                    start: mention.start,
                    end: mention.end,
                    state: rtk_api::dto::MentionStateView::MentionUnresolved,
                    org: None,
                })
                .collect(),
            refs: body.refs.clone(),
            shared: None,
            burn_label: None,
        }
    }
}

/// At startup: an attempt recorded but never confirmed is `view-consumed-unconfirmed` and is
/// never re-injected (§8.4).
pub(crate) fn recover_claims(ctx: &Ctx<'_>) -> Result<()> {
    for (key, claim) in ctx.tx.scan::<ReadClaims>(kind::CLAIM, &[])? {
        unconfirmed(ctx, &key, claim)?;
    }
    Ok(())
}

/// If an agent took a view of `message` and failed before confirming it (§8.4), the view is
/// `view-consumed-unconfirmed`, as after a restart. `false` when no view is out.
pub(crate) fn view_unconfirmed(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let key = seq_key(message.space, message.seq);
    let Some(claim) = ctx.tx.get::<ReadClaims>(kind::CLAIM, &key)? else {
        return Ok(false);
    };
    unconfirmed(ctx, &key, claim)
}

fn unconfirmed(ctx: &Ctx<'_>, key: &[u8], mut claim: ReadClaims) -> Result<bool> {
    let Some(outcome) = claim.recover_unconfirmed() else {
        return Ok(false);
    };
    let tx = ctx.tx;
    let message = claim.target();
    tx.delete(VIEW_PARTS, key)?;
    crate::attachment::clear_cache(tx, message)?;
    tx.put(kind::CLAIM, key, &claim)?;
    // Only the live attempt could use the last view. Retire it in the same
    // transaction as the warning, even if the inbox entry was coalesced away.
    if claim.consumed() {
        retire_local(ctx, message, LocalBurn::Consumed)?;
    }
    if let Some(mut entry) = inbox_entry(tx, message)? {
        entry.state = InboxState::ViewConsumedUnconfirmed;
        store_entry(tx, &entry)?;
    }
    crate::activation::clear_unread(tx, message.space, message.seq)?;
    tx.put(
        kind::DENIAL_OUT,
        key,
        &rtk_proto::Denial {
            message,
            outcome,
            sealed_rule: None,
        },
    )?;
    Ok(true)
}

/// Queued reports by their storage keys: receipts and typed denials.
pub(crate) type PendingReports = (
    Vec<(Vec<u8>, Signed<rtk_proto::Receipt>)>,
    Vec<(Vec<u8>, rtk_proto::Denial)>,
);

/// The space a queued receipt is about.
pub(crate) fn receipt_space(receipt: &Signed<rtk_proto::Receipt>) -> Option<SpaceId> {
    match receipt.statement.subject() {
        rtk_proto::ReceiptSubject::Message(message) => Some(message.space),
        _ => None,
    }
}

/// Up to `limit` receipts and as many typed denials waiting to be reported to the broker, none of them
/// from a space excluded by this session.
pub(crate) fn pending_reports(
    tx: &Tx<'_>,
    limit: usize,
    wanted: impl Fn(Option<SpaceId>) -> bool,
) -> Result<PendingReports> {
    Ok((
        queued(tx, kind::RECEIPT_OUT, limit, |receipt| {
            wanted(receipt_space(receipt))
        })?,
        queued(tx, kind::DENIAL_OUT, limit, |denial: &rtk_proto::Denial| {
            wanted(Some(denial.message.space))
        })?,
    ))
}

/// The first `limit` records of `kind` that `wanted` takes, with their keys.
fn queued<T: serde::Serialize + serde::de::DeserializeOwned>(
    tx: &Tx<'_>,
    kind: &str,
    limit: usize,
    wanted: impl Fn(&T) -> bool,
) -> Result<Vec<(Vec<u8>, T)>> {
    let mut found: Vec<(Vec<u8>, T)> = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page: Vec<(Vec<u8>, T)> = tx.scan_after(kind, &[], after.as_deref(), limit)?;
        let whole = page.len() == limit;
        after = page.last().map(|(key, _)| key.clone());
        found.extend(page.into_iter().filter(|(_, record)| wanted(record)));
        if found.len() >= limit || !whole {
            found.truncate(limit);
            return Ok(found);
        }
    }
}

fn acknowledgment(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<rtk_proto::Signed<rtk_proto::Receipt>> {
    let kind = if ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent {
        ReceiptKind::AcknowledgedByAgent
    } else {
        ReceiptKind::AcknowledgedByEndpoint
    };
    receive::device_receipt(ctx, kind, message)
}
