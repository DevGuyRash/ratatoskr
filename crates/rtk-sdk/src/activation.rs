//! The hand-over of validated wakes to an agent run (§11.5, §11.7, §17.1 tiers B, D and F).
//!
//! A run takes every wake that is due into one durable record, in the transactions that clear
//! those wakes through the dispatch gates. The record outlives the process that launches the
//! agent: a run ends exactly once, as completed, failed, or never started, and what that means
//! for its messages is decided here. A failed run is a failed handling attempt, retried with
//! backoff and quarantined at the bound (§10.1); a run that never started costs its messages
//! nothing.
//!
//! The unread index lists the messages an agent has not acknowledged and the wake tier that
//! presented each one, so a briefing shows a message's content once.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use rtk_proto::{DeliveryAnnotation, Receipt, ReceiptKind, ReceiptSubject, Signed};
use rtk_types::{
    ActivationId, DeviceId, DurationMs, HasOutcome, MessageRef, Outcome, PrincipalId, RequestId,
    Seq, SpaceId, ThreadId, Timestamp, WakeLevel, WakeTier,
};
use serde::{Deserialize, Serialize};

use crate::dispatch::{self, InboxEntry, InboxState, Pass};
use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::receive;
use crate::space;
use crate::store::{Tx, kind, seq_key};

const RUN: &[u8] = b"activation-run";
/// Received messages this principal has not acknowledged, with the tier that presented them.
const UNREAD: &str = "inbox-unread";
/// Wakes handed to a running agent's hook that has not confirmed them, with when.
const HANDED: &str = "wake-handed";
/// A hook that has not confirmed a briefing by now did not deliver it: the harnesses are told
/// to wait half as long.
const HANDED_FOR: DurationMs = DurationMs::from_secs(60);
/// Signed broker decisions and the briefing count at arrival. Ignore legacy time-based guesses.
const JOINED: &str = "wake-joined-signed";
/// How many wakes the agent has taken whose briefing covers a space, by space.
const TAKEN: &str = "wakes-taken";
/// Receipts this device issued about dispatches and the ones recipients returned for its own
/// messages, by message, issuer and kind.
pub(crate) const RECEIPT_SEEN: &str = "receipt-seen";

/// The run an agent has been given wakes for. One endpoint is one agent, so it has at most one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationRun {
    /// The run.
    pub id: ActivationId,
    /// When its first wake was taken.
    pub prepared_at: Timestamp,
    /// Whether the launch was authorized: from then on the agent may have run.
    pub started: bool,
    /// The wakes it carries.
    pub messages: Vec<MessageRef>,
    /// The messages its briefing shows, wakes and others, once it is started.
    pub shown: Vec<MessageRef>,
}

/// A wake that cleared the gates for an agent outside this process. It opens nothing: the
/// message is read like any other, and one with limited views by the agent itself (§8.4).
#[derive(Clone, Debug)]
pub struct WokenMessage {
    /// The message.
    pub message: MessageRef,
    /// Its sender.
    pub sender: PrincipalId,
    /// How far its origin is established (§14.8).
    pub trust: rtk_proto::TrustFloor,
    /// Whether its burn class limits how often it may be shown.
    pub limited_views: bool,
    /// What may start the agent.
    pub evidence: rtk_proto::WakeCleared,
    /// Accumulated constraints of the request it carries (§14.9).
    pub inherited_constraints: rtk_policy::InheritedConstraints,
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivationEnd {
    /// The agent never ran. Its wakes are due again at once and no attempt is counted.
    NotStarted,
    /// The agent took the briefing and ended normally.
    Completed,
    /// The agent could not start, crashed, ran past its limit or was interrupted.
    Failed(Outcome),
}

/// A received message this principal has not acknowledged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread {
    /// Include as background without prompting the agent (§6.8).
    pub context_only: bool,
    /// The inbox entry, with its flags.
    pub entry: InboxEntry,
    /// When the broker delivered it.
    pub at: Timestamp,
    /// Whether its burn class limits how often it may be shown: listing it shows nothing.
    pub limited_views: bool,
}

/// The unread messages no briefing has shown yet, and how many exist besides.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnreadPage {
    /// Oldest first in each space.
    pub messages: Vec<Unread>,
    /// Messages not shown yet beyond the ones listed.
    pub more: usize,
    /// Messages an earlier briefing showed that are still not acknowledged.
    pub presented: usize,
    /// Whether a briefing has something new to show: a message among them whose views are not
    /// limited. A briefing only names the others, which makes them no less new.
    pub fresh: bool,
}

/// A bounded request briefing with counts for the rest (§11.7).
#[derive(Default)]
pub struct OpenRequestPage {
    pub items: Vec<OpenRequest>,
    /// Eligible requests beyond the limit with readable constraints.
    pub omitted: usize,
    /// Restrictions counted once per omitted request they apply to.
    pub omitted_constraints: usize,
    /// Additional omitted requests whose constraints are unknown.
    pub unreadable: usize,
}

/// A request this principal is asked to execute that has not ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenRequest {
    /// Its space.
    pub space: SpaceId,
    /// The request.
    pub request: RequestId,
    /// The message that carries it.
    pub message: MessageRef,
    /// The operation it names.
    pub op: String,
    /// Who asks.
    pub requester: PrincipalId,
    /// Its deadline.
    pub deadline: Timestamp,
    /// Whether this device holds the claim.
    pub claimed: bool,
}

/// The current value of a register in a thread this principal follows (§6.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FollowedRegister {
    /// Its space.
    pub space: SpaceId,
    /// The thread its current value was written in.
    pub thread: ThreadId,
    /// Its name.
    pub register: String,
    /// The write that set the value.
    pub seq: Seq,
    /// A conditional write in this chain compared against a header alone.
    pub unseen_base: bool,
    /// The value as its writer encoded it.
    pub value: Vec<u8>,
}

fn load(tx: &Tx<'_>) -> Result<Option<ActivationRun>> {
    tx.get(kind::SINGLETON, RUN)
}

fn require(tx: &Tx<'_>, id: ActivationId) -> Result<ActivationRun> {
    load(tx)?
        .filter(|run| run.id == id)
        .ok_or(SdkError::Outcome(Outcome::NotFound))
}

/// Whether agent automation holds off from `record`'s space: a warning pauses it (§20), or an
/// andon is engaged (§14.5). Its content then reaches no agent, in a briefing or otherwise.
pub(crate) fn held_off(ctx: &mut Ctx<'_>, record: &space::SpaceRecord) -> Result<bool> {
    Ok(dispatch::automation_paused(ctx, record)?
        || crate::andon::on_own_work(ctx, record.space)?.engaged())
}

/// The same open work for session briefings and fixed-schema notify summaries.
/// Closure need not carry a result, for example when a requester cancels.
pub(crate) fn open_request(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    request: RequestId,
    me: PrincipalId,
) -> Result<Option<crate::request::RequestRecord>> {
    let Some(held) = crate::request::load(ctx.tx, space, request)? else {
        return Ok(None);
    };
    let Some(record) = space::find(ctx.tx, space)? else {
        return Ok(None);
    };
    if held_off(ctx, &record)?
        || held.requester == me
        || !held.dispatch_allowed(ctx, &record)?
        || held.result.is_some()
        || held.deadline <= ctx.now
        || crate::request_lifecycle::load(ctx, &held)?
            .closed_at()
            .is_some()
        || crate::request_close::closed_at(ctx.tx, space, request)?.is_some()
        || crate::safety::asked_before(ctx, held.message())?
        || !crate::ops::addressed(ctx.tx, &record, &held.header.statement, me)?
    {
        return Ok(None);
    }
    Ok(Some(held))
}

/// The spaces whose content may go into a briefing now.
fn briefed_spaces(ctx: &mut Ctx<'_>) -> Result<Vec<space::SpaceRecord>> {
    let me = ctx.principal()?;
    let mut spaces = Vec::new();
    for record in space::all(ctx.tx)? {
        if record.is_operational()
            && record.policy.holds_at(me, "read", ctx.now)
            && !held_off(ctx, &record)?
        {
            spaces.push(record);
        }
    }
    Ok(spaces)
}

/// Whether the open run carries `message`. Its end settles the message, so startup recovery
/// leaves it alone.
pub(crate) fn carries(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    Ok(load(tx)?.is_some_and(|run| run.messages.contains(&message)))
}

/// A received message joins the unread index.
pub(crate) fn mark_unread(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    tx.put(
        UNREAD,
        &seq_key(message.space, message.seq),
        &None::<WakeTier>,
    )
}

/// Keep a broker-confirmed join only for an unread delivery to this principal (§11.5).
pub(crate) fn arrived(
    ctx: &Ctx<'_>,
    header: &rtk_proto::PublicHeader,
    annotation: &DeliveryAnnotation,
    join: &Signed<rtk_proto::WakeJoin>,
) -> Result<()> {
    let key = seq_key(annotation.space, annotation.seq);
    if ctx.tx.exists(UNREAD, &key)?
        && join.covers(
            &crate::sequencer::served_key(ctx, annotation.space, join)?,
            ctx.principal()?,
            header,
            annotation,
        )
    {
        if let Some(mut entry) = dispatch::inbox_entry(ctx.tx, annotation.message_ref())?
            && entry.state == InboxState::Pending
        {
            let record = space::load(ctx.tx, annotation.space)?;
            dispatch::register_window(
                ctx,
                &record,
                &mut entry,
                annotation.delivered_at,
                join.statement.wake_window,
            )?;
            dispatch::store_entry(ctx.tx, &entry)?;
        }
        ctx.tx
            .put(JOINED, &key, &(join, taken(ctx.tx, annotation.space)?))?;
    }
    Ok(())
}

/// The grant that `message` still needs, because its wake joined that one. `None` once a briefing
/// showed the message, or the agent took a wake after it arrived, whose briefing lists it as
/// unread: it starts nothing more. `again` says that the message itself was that wake and is due
/// again.
pub(crate) fn joined(
    tx: &Tx<'_>,
    message: MessageRef,
    again: bool,
) -> Result<Option<Signed<rtk_proto::WakeJoin>>> {
    let key = seq_key(message.space, message.seq);
    let Some((covering, at_arrival)) =
        tx.get::<(Signed<rtk_proto::WakeJoin>, u64)>(JOINED, &key)?
    else {
        return Ok(None);
    };
    // The message remains unread. A withdrawn optional join gives it
    // no extra wake authority, even when it arrived before withdrawal.
    if crate::receive::verdict(crate::withdrawal::require_named(
        tx,
        rtk_types::capabilities::WAKE_JOIN,
    ))?
    .is_err()
    {
        return Ok(None);
    }
    let waits = at_arrival == taken(tx, message.space)?
        && tx.get::<Option<WakeTier>>(UNREAD, &key)? == Some(None)
        && !load(tx)?.is_some_and(|run| run.shown.contains(&message));
    Ok((again || waits).then_some(covering))
}

fn taken(tx: &Tx<'_>, space: SpaceId) -> Result<u64> {
    Ok(tx.get(TAKEN, space.as_bytes())?.unwrap_or_default())
}

/// The agent takes a wake now. Its briefing says nothing of a space that automation holds off
/// from, so what waits there still needs a wake of its own.
pub(crate) fn take(ctx: &mut Ctx<'_>) -> Result<()> {
    for record in briefed_spaces(ctx)? {
        let taken = taken(ctx.tx, record.space)?.wrapping_add(1);
        ctx.tx.put(TAKEN, record.space.as_bytes(), &taken)?;
    }
    Ok(())
}

/// A message left the unread index: acknowledged, burned, or no longer readable.
pub(crate) fn clear_unread(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    tx.delete(HANDED, &seq_key(space, seq))?;
    tx.delete(JOINED, &seq_key(space, seq))?;
    tx.delete(UNREAD, &seq_key(space, seq))
}

/// Give back the wakes a hook took and never confirmed: they are due again.
fn reclaim(ctx: &Ctx<'_>) -> Result<()> {
    for (key, at) in ctx.tx.scan::<Timestamp>(HANDED, &[])? {
        if at.saturating_add(HANDED_FOR) > ctx.now {
            continue;
        }
        ctx.tx.delete(HANDED, &key)?;
        if let Some(entry) = ctx.tx.get::<InboxEntry>(kind::INBOX, &key)? {
            release(ctx, entry.message)?;
        }
    }
    Ok(())
}

fn current_consent(ctx: &Ctx<'_>, message: MessageRef) -> Result<bool> {
    let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
        return Ok(false);
    };
    if held.header.statement.kind != rtk_types::Kind::Request {
        return Ok(true);
    }
    let Some(request) =
        crate::request::load(ctx.tx, message.space, held.header.statement.request_id)?
    else {
        return Ok(false);
    };
    let record = space::load(ctx.tx, message.space)?;
    request.dispatch_allowed(ctx, &record)
}

fn unread_at(
    ctx: &Ctx<'_>,
    key: &[u8],
    addressed_only: impl FnOnce(SpaceId) -> bool,
) -> Result<Option<Unread>> {
    let tx = ctx.tx;
    let Some(entry) = tx.get::<InboxEntry>(kind::INBOX, key)? else {
        return Ok(None);
    };
    if entry.kind == rtk_types::Kind::Request && !current_consent(ctx, entry.message)? {
        return Ok(None);
    }
    Ok(
        receive::message(tx, entry.message.space, entry.message.seq)?.map(|held| Unread {
            context_only: entry.context_only(addressed_only(entry.message.space)),
            at: held.annotation.statement.delivered_at,
            limited_views: held.header.statement.burn_class.is_per_principal(),
            entry,
        }),
    )
}

/// The agent knows of a wake a hook took for it: the wake has done its work.
fn handed_over(tx: &Tx<'_>, message: MessageRef) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    if tx.exists(HANDED, &key)? {
        tx.delete(HANDED, &key)?;
        crate::handling::activation_settled(tx, message)?;
    }
    Ok(())
}

fn mark_presented(tx: &Tx<'_>, message: MessageRef, tier: WakeTier) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    handed_over(tx, message)?;
    // An acknowledged or burned message stays out of the index.
    if tx.exists(UNREAD, &key)? {
        tx.put(UNREAD, &key, &Some(tier))?;
    }
    Ok(())
}

/// This device's receipt about a dispatch through `tier`.
pub(crate) fn dispatch_receipt(
    ctx: &Ctx<'_>,
    kind: ReceiptKind,
    message: MessageRef,
    tier: WakeTier,
) -> Result<Signed<Receipt>> {
    let receipt = Receipt::new(
        kind,
        ReceiptSubject::Message(message),
        rtk_proto::Issuer::Device(ctx.inner.device),
        ctx.now,
    )?;
    let receipt = receipt.delivered_by(tier)?;
    rtk_env::log::note!(
        Debug,
        rtk_env::log::Step::Delivery,
        "signing a dispatch receipt for the adapter that handled this message",
        tier,
        seq = message.seq
    );
    Ok(Signed::sign(receipt, ctx.inner.keys().signing())?)
}

/// Local and forwarded receipts share one row per message, issuer and kind.
/// Use the signed observation time. On a tie keep the first verified observation,
/// since a replay carries no evidence of which attempt came later.
fn newer_receipt_key(
    tx: &Tx<'_>,
    message: MessageRef,
    receipt: &Receipt,
    issuer: Option<PrincipalId>,
) -> Result<Option<Vec<u8>>> {
    let mut key = seq_key(message.space, message.seq);
    match receipt.issuer() {
        // Its place, because two people can have one number.
        rtk_proto::Issuer::Device(device) => {
            let place = match issuer {
                Some(person) => crate::chain::slot(tx, message.space, person, device)?,
                None => device,
            };
            key.extend_from_slice(place.as_bytes());
        }
        rtk_proto::Issuer::Broker(broker) => key.extend_from_slice(broker.as_bytes()),
    }
    // A delayed validation must not overwrite its dispatch update, even at equal times.
    if receipt.wake_decision().is_some() {
        key.push(0xff);
    }
    key.push(
        ReceiptKind::ALL
            .iter()
            .position(|kind| *kind == receipt.kind())
            .and_then(|index| u8::try_from(index).ok())
            .ok_or(SdkError::Outcome(Outcome::Malformed))?,
    );
    if let Some(device) = receipt.queue_device() {
        key.extend_from_slice(device.as_bytes());
    }
    if receipt.hidden_until().is_some() {
        // A later deletion and an earlier hold may arrive in either order.
        key.push(1);
    }
    let held: Option<Signed<Receipt>> = tx.get(RECEIPT_SEEN, &key)?;
    Ok(held
        .is_none_or(|held| held.statement.observed_at() < receipt.observed_at())
        .then_some(key))
}

/// A principal wakes if any of its devices admits the wake. Across principals
/// retain the lowest level and independently report every reduction (§11.2).
pub(crate) fn wake_summary(tx: &Tx<'_>, message: MessageRef) -> Result<(Option<WakeLevel>, bool)> {
    let mut targets = BTreeMap::<PrincipalId, WakeLevel>::new();
    let mut reduced = false;
    for (_, receipt) in
        tx.scan::<Signed<Receipt>>(RECEIPT_SEEN, &seq_key(message.space, message.seq))?
    {
        if *receipt.statement.subject() == ReceiptSubject::Message(message)
            && let Some((target, granted, admitted)) = receipt.statement.wake_decision()
        {
            reduced |= admitted < granted;
            targets
                .entry(target)
                .and_modify(|level| *level = (*level).max(admitted))
                .or_insert(admitted);
        }
    }
    Ok((targets.into_values().min(), reduced))
}

/// Keep a locally issued receipt for `explain`.
pub(crate) fn keep_receipt(ctx: &Ctx<'_>, receipt: &Signed<Receipt>) -> Result<()> {
    if let ReceiptSubject::Message(message) = receipt.statement.subject()
        && let own = Some(ctx.principal()?)
        && let Some(key) = newer_receipt_key(ctx.tx, *message, &receipt.statement, own)?
    {
        ctx.tx.put(RECEIPT_SEEN, &key, receipt)?;
    }
    Ok(())
}

/// Record the receipts a broker forwarded for this principal's own messages (§9.2). Each is
/// checked against the issuing device's certificate; the broker's word for one is not enough.
pub(crate) fn receive_receipts(ctx: &mut Ctx<'_>, receipts: Vec<Signed<Receipt>>) -> Result<()> {
    // Reading a roster loads the space's MLS group, and a page of reports is about one space.
    let mut rosters = BTreeMap::new();
    for receipt in receipts {
        let ReceiptSubject::Message(message) = receipt.statement.subject() else {
            continue;
        };
        let Some(held) = receive::message(ctx.tx, message.space, message.seq)? else {
            continue;
        };
        if held.reference() != *message
            || !matches!(
                held.status,
                receive::MessageStatus::Own | receive::MessageStatus::Burned
            )
            || !receive::ours(ctx, &held.header)?
        {
            continue;
        }
        let device = match receipt.statement.issuer() {
            rtk_proto::Issuer::Broker(id) => {
                let Some(row) = newer_receipt_key(ctx.tx, *message, &receipt.statement, None)?
                else {
                    continue;
                };
                let key = crate::sequencer::key(ctx, message.space)?;
                if receipt.statement.kind() == ReceiptKind::Burned
                    && id == rtk_proto::BrokerId::from_key(&key)
                    && receipt.verify(&key).is_ok()
                {
                    ctx.tx.put(RECEIPT_SEEN, &row, &receipt)?;
                }
                continue;
            }
            rtk_proto::Issuer::Device(device) => device,
        };
        let roster = match rosters.entry(message.space) {
            Entry::Occupied(held) => held.into_mut(),
            Entry::Vacant(open) => open.insert(space::roster(ctx, message.space)?),
        };
        // Of two members with this number, the one whose key signed it. Somebody whose key changed
        // since is found by the keys that are known of them.
        let signer = match roster
            .iter()
            .find(|member| member.device == device && receipt.verify(&member.device_key).is_ok())
        {
            Some(member) => Some(member.principal),
            None => crate::facts::signed_by(ctx.tx, device, &receipt)?,
        };
        let Some(signer) = signer else {
            continue;
        };
        let member = roster
            .iter()
            .find(|member| member.device == device && member.principal == signer);
        let Some(row) = newer_receipt_key(ctx.tx, *message, &receipt.statement, Some(signer))?
        else {
            continue;
        };
        if let Some((named, granted, _)) = receipt.statement.wake_decision() {
            let target = signer;
            if target != named
                || !receive::message(ctx.tx, message.space, message.seq)?.is_some_and(|held| {
                    granted <= held.header.statement.wake_requested
                        && held.header.statement.wake_targets.contains(&target)
                })
            {
                continue;
            }
        }
        if issued_by_member(ctx, *message, (signer, device), member, &receipt)? {
            ctx.tx.put(RECEIPT_SEEN, &row, &receipt)?;
            if matches!(
                receipt.statement.kind(),
                ReceiptKind::AcknowledgedByAgent | ReceiptKind::ActedUpon
            ) && receive::message(ctx.tx, message.space, message.seq)?
                .is_some_and(|held| held.has_content())
            {
                crate::quorum::observe(
                    ctx,
                    message.space,
                    crate::QuorumTarget::Message(*message),
                    signer,
                )?;
            }
            crate::contact::heard(ctx, message.space, (signer, device), message.seq)?;
        } else {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Reception,
                "dropped a receipt no member of its space signed",
                space = message.space,
                seq = message.seq,
                signer,
                device
            );
        }
    }
    Ok(())
}

pub(crate) fn authorized_report(
    ctx: &Ctx<'_>,
    principal: rtk_types::PrincipalId,
    kind: ReceiptKind,
) -> Result<bool> {
    let identity = if kind.acknowledges()
        || matches!(kind, ReceiptKind::ActedUpon | ReceiptKind::WrittenToPty)
    {
        if principal == ctx.principal()? {
            Some(ctx.identity()?.credential.statement.kind)
        } else {
            crate::facts::load(ctx.tx, principal)?.map(|facts| facts.credential.statement.kind)
        }
    } else {
        None
    };
    Ok(rtk_retention::receipts::member_report(kind, identity))
}

/// Whether `device` signed `receipt` as a member who could receive `message`; `member` is what the
/// space has of it now. One that has left since still answers for what was sent before that, and
/// one that changed its key since for what it signed with the earlier one.
fn issued_by_member(
    ctx: &Ctx<'_>,
    message: MessageRef,
    (principal, device): (PrincipalId, DeviceId),
    member: Option<&rtk_proto::DeviceCertificate>,
    receipt: &Signed<Receipt>,
) -> Result<bool> {
    let place = crate::chain::slot(ctx.tx, message.space, principal, device)?;
    if !crate::removal::member_at(ctx.tx, message.space, place, message.seq, member.is_some())? {
        return Ok(false);
    }
    if !authorized_report(ctx, principal, receipt.statement.kind())? {
        return Ok(false);
    }
    if member.is_some_and(|member| receipt.verify(&member.device_key).is_ok()) {
        return Ok(true);
    }
    let (at, trust) = (receipt.statement.observed_at(), &ctx.inner.trust);
    let keys = crate::facts::device_keys_at(ctx.tx, at, trust, principal, device);
    let signed = keys.and_then(|keys| crate::facts::verify_with_one(receipt, &keys));
    Ok(receive::verdict(signed)?.is_ok())
}

/// Report the dispatch of a wake through `tier`. Of a message with limited views the receipt is
/// the record of a view (§8.4), and naming the message to an agent takes none.
fn attempted(ctx: &mut Ctx<'_>, message: MessageRef, tier: WakeTier) -> Result<()> {
    if limited(ctx.tx, message)? {
        return Ok(());
    }
    let receipt = dispatch_receipt(ctx, ReceiptKind::DispatchAttempted, message, tier)?;
    dispatch::queue_receipt(ctx, receipt)
}

/// Put a wake whose agent never ran back where it was.
fn release(ctx: &Ctx<'_>, message: MessageRef) -> Result<()> {
    let Some(mut entry) = dispatch::inbox_entry(ctx.tx, message)? else {
        return Ok(());
    };
    // A view the agent took stays taken (§8.4), and a burned message is gone.
    let taken = limited(ctx.tx, message)? && !dispatch::view_available(ctx, message)?;
    if !matches!(entry.state, InboxState::Dispatched(_)) || taken {
        return Ok(());
    }
    crate::handling::release(ctx, message)?;
    entry.state = InboxState::Pending;
    dispatch::store_entry(ctx.tx, &entry)
}

fn limited(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    Ok(receive::message(tx, message.space, message.seq)?
        .is_some_and(|held| held.header.statement.burn_class.is_per_principal()))
}

fn fail(ctx: &mut Ctx<'_>, message: MessageRef, reason: Outcome) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    let Some(mut entry) = dispatch::inbox_entry(ctx.tx, message)? else {
        return Ok(());
    };
    if !matches!(entry.state, InboxState::Dispatched(_)) {
        return Ok(());
    }
    // The agent acknowledged it before the run failed: it was read, and is not sent again.
    if !ctx.tx.exists(UNREAD, &key)? && !crate::handling::in_handling(ctx, message)? {
        return crate::handling::activation_settled(ctx.tx, message);
    }
    if limited(ctx.tx, message)? && dispatch::view_unconfirmed(ctx, message)? {
        return Ok(());
    }
    entry.state = crate::handling::activation_failed(ctx, message, reason)?;
    if let InboxState::Held(outcome) = &entry.state {
        receive::queue_denial(ctx.tx, message, outcome.clone())?;
    }
    dispatch::store_entry(ctx.tx, &entry)
}

/// The content of `message` reached the agent's context through `tier` (a claim, §9.2).
pub(crate) fn injected(ctx: &mut Ctx<'_>, message: MessageRef, tier: WakeTier) -> Result<()> {
    mark_presented(ctx.tx, message, tier)?;
    let receipt = dispatch_receipt(ctx, ReceiptKind::InjectedIntoContext, message, tier)?;
    dispatch::queue_receipt(ctx, receipt)
}

impl Endpoint {
    /// The highest wake level this endpoint's own policy lets dispatch (§11.2); the operator's
    /// setting. Interrupts require explicit opt-in.
    pub fn set_wake_ceiling(&self, ceiling: WakeLevel) {
        self.inner
            .wake
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ceiling = ceiling;
    }

    /// The run a previous process left open, if any. Its owner settles it with
    /// [`finish_activation`](Self::finish_activation) before preparing another.
    pub async fn open_activation(&self) -> Result<Option<ActivationRun>> {
        self.run(|ctx| load(ctx.tx)).await
    }

    /// Take every wake that is due, at most `limit`, into one new run (§11.5 coalescing).
    /// Entries the gates settle on the way (inbox-only, held, burned) are updated. `None` when
    /// no wake is due; `cas-conflict` while another run is open.
    pub async fn prepare_activation(
        &self,
        limit: usize,
    ) -> Result<Option<(ActivationId, Vec<WokenMessage>)>> {
        let mut run: Option<ActivationId> = None;
        let mut wakes = Vec::new();
        let mut after = None;
        while wakes.len() < limit {
            let from = after.take();
            let pass = self
                .run(move |ctx| {
                    reclaim(ctx)?;
                    let mut open = load(ctx.tx)?;
                    if open.as_ref().map(|open| open.id) != run {
                        return Err(Outcome::CasConflict.into());
                    }
                    let pass = dispatch::next(ctx, from, Some(WakeTier::D))?;
                    if let Pass::Woken(wake) = &pass {
                        let id = ActivationId::from_bytes(ctx.random::<16>());
                        let open = open.get_or_insert(ActivationRun {
                            id,
                            prepared_at: ctx.now,
                            started: false,
                            messages: Vec::new(),
                            shown: Vec::new(),
                        });
                        open.messages.push(wake.message);
                        ctx.tx.put(kind::SINGLETON, RUN, open)?;
                    }
                    Ok((pass, open.map(|open| open.id)))
                })
                .await;
            let (pass, open) = match pass {
                Ok(pass) => pass,
                // What was taken so far is in the open run; the fault meets the next pass again.
                Err(error) if run.is_some() => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Agent,
                        "wake collection stopped early",
                        outcome = error.outcome()
                    );
                    break;
                }
                Err(error) => return Err(error),
            };
            run = open;
            match pass {
                Pass::Woken(wake) => wakes.push(*wake),
                Pass::Dispatched(_) => return Err(Outcome::Failed.into()),
                Pass::Exhausted => break,
                Pass::More(key) => after = Some(key),
            }
        }
        let Some(run) = run else {
            return Ok(None);
        };
        self.notify();
        Ok(Some((run, wakes)))
    }

    /// Authorize the launch with a briefing that shows `shown`: from here on the run may have
    /// reached the agent. Every wake it carries is reported `dispatch-attempted` through tier D.
    pub async fn start_activation(&self, id: ActivationId, shown: Vec<MessageRef>) -> Result<()> {
        self.authorize_briefing(Some(id), shown, Vec::new()).await
    }

    /// Recheck the messages and request metadata supplying a briefing, at launch
    /// or immediately before returning a hook. Metadata alone earns no receipt.
    pub async fn authorize_briefing(
        &self,
        id: Option<ActivationId>,
        shown: Vec<MessageRef>,
        references: Vec<MessageRef>,
    ) -> Result<()> {
        self.run(move |ctx| {
            let run = id.map(|id| require(ctx.tx, id)).transpose()?;
            if run.as_ref().is_some_and(|run| run.started) {
                return Err(Outcome::CasConflict.into());
            }
            let wakes = run.iter().flat_map(|run| &run.messages);
            for &message in wakes.chain(&shown).chain(&references) {
                if !current_consent(ctx, message)? {
                    return Err(Outcome::DeclinedByExecutor.into());
                }
            }
            let Some(mut run) = run else { return Ok(()) };
            run.started = true;
            run.shown = shown;
            ctx.tx.put(kind::SINGLETON, RUN, &run)?;
            for message in run.messages {
                attempted(ctx, message, WakeTier::D)?;
            }
            Ok(())
        })
        .await
    }

    /// Settle a run and what it means for the wakes it carried. A run ends once: a second call
    /// is `not-found`. An authorized run may still end as never started, when its launcher
    /// establishes that the agent did not run.
    pub async fn finish_activation(&self, id: ActivationId, end: ActivationEnd) -> Result<()> {
        self.run_changed(move |ctx| {
            let run = require(ctx.tx, id)?;
            for message in &run.messages {
                match &end {
                    ActivationEnd::NotStarted => release(ctx, *message)?,
                    ActivationEnd::Completed => {
                        crate::handling::handled(ctx, *message)?;
                        crate::handling::activation_settled(ctx.tx, *message)?;
                    }
                    ActivationEnd::Failed(reason) => fail(ctx, *message, reason.clone())?,
                }
            }
            if end == ActivationEnd::Completed {
                for message in run.shown {
                    injected(ctx, message, WakeTier::D)?;
                }
            }
            ctx.tx.delete(kind::SINGLETON, RUN)
        })
        .await
    }

    /// Take the wakes that are due for an agent that is already running, at most `limit`
    /// (tier B, §17.1). The caller hands them to the agent now and reports what it showed with
    /// [`presented`](Self::presented). A wake it does not report is due again a minute later.
    pub async fn take_wakes(&self, limit: usize) -> Result<Vec<WokenMessage>> {
        let mut wakes = Vec::new();
        let mut after = None;
        while wakes.len() < limit {
            let from = after.take();
            match self
                .run(move |ctx| {
                    reclaim(ctx)?;
                    let pass = dispatch::next(ctx, from, Some(WakeTier::B))?;
                    if let Pass::Woken(wake) = &pass {
                        ctx.tx.put(
                            HANDED,
                            &seq_key(wake.message.space, wake.message.seq),
                            &ctx.now,
                        )?;
                        attempted(ctx, wake.message, WakeTier::B)?;
                    }
                    Ok(pass)
                })
                .await?
            {
                Pass::Woken(wake) => wakes.push(*wake),
                Pass::Dispatched(_) => return Err(Outcome::Failed.into()),
                Pass::Exhausted => break,
                Pass::More(key) => after = Some(key),
            }
        }
        if !wakes.is_empty() {
            self.notify();
        }
        Ok(wakes)
    }

    /// Take the next wake that is due for the agent in this process's terminal (tier C, §17.1).
    /// The caller writes it now and says so with [`written_to_terminal`](Self::written_to_terminal)
    /// or [`not_written`](Self::not_written). Without either it is due again a minute later. One
    /// with limited views is left to the agent, who opens it itself (§8.4).
    pub async fn take_terminal_wake(&self) -> Result<Option<WokenMessage>> {
        let mut after = None;
        loop {
            let from = after.take();
            let pass = self
                .run(move |ctx| {
                    reclaim(ctx)?;
                    let pass = dispatch::next(ctx, from, Some(WakeTier::C))?;
                    let Pass::Woken(wake) = &pass else {
                        return Ok(pass);
                    };
                    let key = seq_key(wake.message.space, wake.message.seq);
                    if wake.limited_views {
                        release(ctx, wake.message)?;
                        let lane = if ctx.tx.exists(dispatch::PRIORITY, &key)? {
                            dispatch::PRIORITY
                        } else {
                            kind::INBOX_PENDING
                        };
                        return Ok(Pass::More((lane, key)));
                    }
                    ctx.tx.put(HANDED, &key, &ctx.now)?;
                    attempted(ctx, wake.message, WakeTier::C)?;
                    Ok(pass)
                })
                .await?;
            match pass {
                Pass::Woken(wake) => {
                    self.notify();
                    return Ok(Some(*wake));
                }
                Pass::Dispatched(_) => return Err(Outcome::Failed.into()),
                Pass::Exhausted => return Ok(None),
                Pass::More(key) => after = Some(key),
            }
        }
    }

    /// Report that `message` was written to the agent's terminal. That is no claim that the agent
    /// read it: it stays unread until the agent says so.
    pub async fn written_to_terminal(&self, message: MessageRef) -> Result<()> {
        self.run_changed(move |ctx| {
            handed_over(ctx.tx, message)?;
            let receipt = dispatch_receipt(ctx, ReceiptKind::WrittenToPty, message, WakeTier::C)?;
            dispatch::queue_receipt(ctx, receipt)
        })
        .await
    }

    /// Put back a wake that the terminal did not take, for another tier or a later try.
    pub async fn not_written(&self, message: MessageRef) -> Result<()> {
        self.run_changed(move |ctx| {
            ctx.tx
                .delete(HANDED, &seq_key(message.space, message.seq))?;
            release(ctx, message)
        })
        .await
    }

    /// Report that the content of `messages` reached the agent's context through `tier`, and
    /// that it was told of the wakes `named` without their content. Those stay unread, and are
    /// not due again: the agent reads them itself.
    pub async fn presented(
        &self,
        messages: Vec<MessageRef>,
        named: Vec<MessageRef>,
        tier: WakeTier,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            for message in named {
                handed_over(ctx.tx, message)?;
            }
            for message in messages {
                let held = dispatch::inbox_entry(ctx.tx, message)?
                    .filter(|entry| entry.message == message)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                injected(ctx, held.message, tier)?;
            }
            Ok(())
        })
        .await
    }

    /// Whether an urgent or interrupt grant is waiting for the dispatch gates.
    pub async fn priority_waiting(&self) -> Result<bool> {
        self.run(|ctx| {
            Ok(!ctx
                .tx
                .scan_after::<()>(dispatch::PRIORITY, &[], None, 1)?
                .is_empty())
        })
        .await
    }

    /// Report slot pressure to the senders of pending, broker-granted wakes (§15.2).
    /// This is before dispatch. Taking a wake here could spend a view before a run exists.
    /// A separate outbox key leaves a subsequent refusal deliverable even in flight.
    pub async fn report_activation_overload(&self) -> Result<()> {
        for lane in [dispatch::PRIORITY, kind::INBOX_PENDING] {
            let mut after: Option<Vec<u8>> = None;
            loop {
                let from = after.take();
                let (next, queued) = self
                    .run(move |ctx| {
                        const PAGE: usize = 64;
                        let page = ctx.tx.scan_after::<()>(lane, &[], from.as_deref(), PAGE)?;
                        let me = ctx.principal()?;
                        let mut queued = false;
                        for (key, ()) in &page {
                            let mut notice = key.clone();
                            notice.push(1);
                            if ctx.tx.exists(kind::DENIAL_SENT, &notice)? {
                                continue;
                            }
                            let Some(held) =
                                ctx.tx.get::<receive::MessageRecord>(kind::MESSAGE, key)?
                            else {
                                continue;
                            };
                            let message = held.reference();
                            let header = &held.header.statement;
                            if held.status != receive::MessageStatus::Validated
                                || header.wake_requested == WakeLevel::None
                                || !header.wake_targets.contains(&me)
                                || (held.annotation.statement.wake_granted == WakeLevel::None
                                    && joined(ctx.tx, message, false)?.is_none())
                            {
                                continue;
                            }
                            receive::queue_feedback(ctx.tx, &notice, message, Outcome::Overloaded)?;
                            queued = true;
                        }
                        let next = if page.len() == PAGE {
                            page.into_iter().next_back().map(|(key, ())| key)
                        } else {
                            None
                        };
                        Ok((next, queued))
                    })
                    .await?;
                if queued {
                    self.notify();
                }
                after = next;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Whether any message still waits for the dispatch gates.
    pub async fn dispatch_waiting(&self) -> Result<bool> {
        self.run(|ctx| {
            reclaim(ctx)?;
            Ok(!ctx
                .tx
                .scan_after::<()>(dispatch::PRIORITY, &[], None, 1)?
                .is_empty()
                || !ctx
                    .tx
                    .scan_after::<()>(kind::INBOX_PENDING, &[], None, 1)?
                    .is_empty())
        })
        .await
    }

    /// The unread messages no briefing has shown yet, at most `limit`, with counts of the rest.
    /// What the open run carries or shows is left out: the agent has it.
    pub async fn unread(&self, limit: usize) -> Result<UnreadPage> {
        self.run(move |ctx| {
            let mut page = UnreadPage::default();
            let run = load(ctx.tx)?;
            let given = |message: &MessageRef| {
                run.as_ref().is_some_and(|run| {
                    run.messages.contains(message) || run.shown.contains(message)
                })
            };
            let mut spaces = BTreeMap::new();
            for record in briefed_spaces(ctx)? {
                spaces.insert(record.space, dispatch::addressed_only(ctx, &record)?);
            }
            let mut after: Option<Vec<u8>> = None;
            loop {
                let rows: Vec<(Vec<u8>, Option<WakeTier>)> =
                    ctx.tx.scan_after(UNREAD, &[], after.as_deref(), 256)?;
                let Some((last, _)) = rows.last() else {
                    return Ok(page);
                };
                after = Some(last.clone());
                for (key, presented) in rows {
                    if presented.is_some() {
                        page.presented += 1;
                        continue;
                    }
                    let Some(unread) = unread_at(ctx, &key, |space| {
                        spaces.get(&space).copied().unwrap_or(false)
                    })?
                    else {
                        continue;
                    };
                    let message = unread.entry.message;
                    if given(&message) {
                        continue;
                    }
                    page.fresh |= !unread.context_only
                        && !unread.limited_views
                        && spaces.contains_key(&message.space);
                    if page.messages.len() >= limit || !spaces.contains_key(&message.space) {
                        page.more += 1;
                        continue;
                    }
                    page.messages.push(unread);
                }
            }
        })
        .await
    }

    /// Every message this principal has not acknowledged, shown or not, at most `limit`, in the
    /// spaces whose content may reach an agent now.
    pub async fn unacknowledged(&self, limit: usize) -> Result<Vec<Unread>> {
        self.run(move |ctx| {
            let mut unread = Vec::new();
            for record in briefed_spaces(ctx)? {
                let only = dispatch::addressed_only(ctx, &record)?;
                for (key, _) in ctx
                    .tx
                    .scan::<Option<WakeTier>>(UNREAD, record.space.as_bytes())?
                {
                    if unread.len() >= limit {
                        return Ok(unread);
                    }
                    if let Some(message) = unread_at(ctx, &key, |_| only)? {
                        unread.push(message);
                    }
                }
            }
            Ok(unread)
        })
        .await
    }

    /// Report that `message` was handed to the agent through `tier`, which proves no reading.
    pub async fn dispatch_attempted(&self, message: MessageRef, tier: WakeTier) -> Result<()> {
        self.run(move |ctx| {
            let receipt = dispatch_receipt(ctx, ReceiptKind::DispatchAttempted, message, tier)?;
            dispatch::queue_receipt(ctx, receipt)
        })
        .await
    }

    /// Requests addressed to this principal whose handling has not ended, at most `limit`.
    pub async fn open_requests(&self, limit: usize) -> Result<Vec<OpenRequest>> {
        Ok(self.open_request_page(limit).await?.items)
    }

    /// The bounded briefing rows and the number of eligible rows left out.
    pub async fn open_request_page(&self, limit: usize) -> Result<OpenRequestPage> {
        self.run(move |ctx| {
            let me = ctx.principal()?;
            let mut page = OpenRequestPage::default();
            for (space, request) in crate::handling::unfinished(ctx)? {
                let Some(held) = open_request(ctx, space, request, me)? else {
                    continue;
                };
                if page.items.len() >= limit {
                    match receive::verdict(crate::safety::constraints(ctx, space, request))? {
                        Ok(inherited) => {
                            page.omitted += 1;
                            page.omitted_constraints = page
                                .omitted_constraints
                                .saturating_add(inherited.as_set().len());
                        }
                        Err(_) => page.unreadable += 1,
                    }
                    continue;
                }
                page.items.push(OpenRequest {
                    space,
                    request,
                    message: held.message(),
                    op: held.op.clone(),
                    requester: held.requester,
                    deadline: held.deadline,
                    claimed: held
                        .claim
                        .is_some_and(|claim| claim.is_own(ctx) && claim.expires() > ctx.now),
                });
            }
            Ok(page)
        })
        .await
    }

    /// Current values of the registers written in threads this principal follows, at most
    /// `limit` (§6.13, §11.7).
    pub async fn followed_registers(&self, limit: usize) -> Result<Vec<FollowedRegister>> {
        Ok(self.followed_register_page(limit).await?.0)
    }

    /// The bounded briefing rows and the number of eligible rows left out.
    pub async fn followed_register_page(
        &self,
        limit: usize,
    ) -> Result<(Vec<FollowedRegister>, usize)> {
        self.followed_register_slice(None, 0, limit).await
    }

    /// The same followed rows as the briefing, starting at a caller's page offset.
    pub async fn followed_register_slice(
        &self,
        space: Option<SpaceId>,
        mut offset: usize,
        limit: usize,
    ) -> Result<(Vec<FollowedRegister>, usize)> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let mut omitted = 0;
            let mut followed = Vec::new();
            for record in briefed_spaces(ctx)? {
                if space.is_some_and(|id| id != record.space) {
                    continue;
                }
                for register in crate::ops::register_names(ctx.tx, record.space)? {
                    let Ok(Some(current)) =
                        crate::ops::current_register(ctx, record.space, &register)?
                    else {
                        continue;
                    };
                    let Some(held) = receive::message(ctx.tx, record.space, current.seq)? else {
                        continue;
                    };
                    let thread = held.header.statement.thread;
                    if crate::ops::subscribed(ctx.tx, record.space, thread, me)? {
                        if offset > 0 {
                            offset -= 1;
                            continue;
                        }
                        if followed.len() >= limit {
                            omitted += 1;
                            continue;
                        }
                        followed.push(FollowedRegister {
                            space: record.space,
                            thread,
                            register,
                            seq: current.seq,
                            unseen_base: current.unseen_base,
                            value: current.value,
                        });
                    }
                }
            }
            Ok((followed, omitted))
        })
        .await
    }

    /// The spaces whose content may go into a briefing.
    pub async fn briefed_spaces(&self) -> Result<Vec<SpaceId>> {
        self.run(|ctx| {
            let spaces = briefed_spaces(ctx)?;
            Ok(spaces.into_iter().map(|record| record.space).collect())
        })
        .await
    }

    /// The notices in force in the spaces whose content may go into a briefing (§14.7).
    pub async fn briefing_notices(&self) -> Result<Vec<(SpaceId, crate::NoticeView)>> {
        self.run_changed(|ctx| {
            let mut notices = Vec::new();
            for record in briefed_spaces(ctx)? {
                notices.extend(
                    crate::ops::briefing_notices(ctx, record.space)?
                        .into_iter()
                        .map(|notice| (record.space, notice)),
                );
            }
            notices.sort_by_key(|(_, notice)| !notice.safety);
            Ok(notices)
        })
        .await
    }

    /// The receipts known here for a message: the ones this device issued when it dispatched it,
    /// or, for a message of its own, the ones recipients returned (§9.2).
    pub async fn receipts(&self, message: MessageRef) -> Result<Vec<Receipt>> {
        Ok(self
            .signed_receipts(message)
            .await?
            .into_iter()
            .map(|receipt| receipt.statement)
            .collect())
    }

    /// Export signed observations, including the broker's per-principal expiry outcomes.
    pub async fn signed_receipts(&self, message: MessageRef) -> Result<Vec<Signed<Receipt>>> {
        self.run(move |ctx| {
            let mut receipts: Vec<Signed<Receipt>> = ctx
                .tx
                .scan::<Signed<Receipt>>(RECEIPT_SEEN, &seq_key(message.space, message.seq))?
                .into_iter()
                .map(|(_, receipt)| receipt)
                .filter(|receipt| *receipt.statement.subject() == ReceiptSubject::Message(message))
                .collect();
            if let Some(claims) = ctx.tx.get::<rtk_retention::copy::ReadClaims>(
                crate::store::kind::CLAIM,
                &seq_key(message.space, message.seq),
            )? && claims.target() == message
                && claims.consumed()
            {
                for view in claims.views() {
                    if !receipts.contains(view) {
                        receipts.push(view.clone());
                    }
                }
            }
            receipts
                .sort_by_key(|receipt| (receipt.statement.observed_at(), receipt.statement.kind()));
            Ok(receipts)
        })
        .await
    }
}
