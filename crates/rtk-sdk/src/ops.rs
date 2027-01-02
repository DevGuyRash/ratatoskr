//! Typed operations on spaces (§6.4–§6.13): typed requests and results, replies and their
//! resolution, mentions, edits as supersede, registers with conditional writes, approvals,
//! reactions, progress and claims, locators, and the local effects of every sequenced message.
//!
//! Prose never creates authority: text, mentions, replies, locators and register values add no
//! right to any tool call (§6.4). Only a typed request carrying a capability token that
//! verifies for its operation dispatches one.

use std::collections::BTreeSet;

use rtk_crypto::EffectKey;
use rtk_delivery::Register;
use rtk_env::log::{Step, note};
use rtk_links::locator::{self, LocatorKey};
use rtk_policy::AgentConsentPolicy;
use rtk_proto::{
    Approval, ApprovalDecision, ApprovalRequestPayload, ApprovalScope, Audience, BurnRequest,
    CapabilityRef, ConsentManifest, ControlPayload, DefectReport, Excerpt, Locator, LocatorKeyId,
    LocatorKind, LocatorTarget, Mention, MentionTarget, NoticePayload, Payload, ProgressPayload,
    Quote, Reaction, ReactionToken, RegisterWrite, RequestPayload, ResultPayload, ResultStatus,
    SealedBody, Signed, SignedAnnotation, SignedHeader, StateChange, TextPayload,
};
use rtk_types::{
    BurnTrigger, DeviceId, Generation, HasOutcome, HeaderDigest, Kind, MessageRef, Outcome,
    PrincipalId, RequestId, Seq, SpaceId, ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::{Ctx, Endpoint};
use crate::error::{Result, SdkError};
use crate::outbox::{self, Compose, OutboxId, RequestHeader};
use crate::receive::{self, MessageStatus};
use crate::space::{self, SpaceRecord};
use crate::store::{Tx, kind, seq_key};

const CONSENT: &[u8] = b"consent-manifest";
pub(crate) const AGENT_POLICY: &[u8] = b"agent-consent-policy";
/// The operations that nobody here carries out any more ([`Endpoint::offer_operation`]).
pub(crate) const WITHDRAWN_OPERATIONS: &[u8] = b"withdrawn-operations";

/// The operation of the error-watcher template (PRD §11.8): it reports one [`ObservedError`].
pub const WATCH_OPERATION: &str = "ratatoskr.error-watcher.watch";

/// The arguments of [`WATCH_OPERATION`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedError {
    pub target: String,
    pub steps: Vec<String>,
    pub observed: String,
    pub expected: String,
    pub severity: rtk_proto::Severity,
}

/// Queue a fenced result inside the caller's transaction (PRD §6.5, §10.4).
pub(crate) fn queue_result(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    result: ResultPayload,
    expected: Option<Generation>,
    reply_to: Option<MessageRef>,
    extension: Option<rtk_proto::ExtensionOrigin>,
) -> Result<OutboxId> {
    let request = result.request;
    let held = crate::request::require(ctx.tx, space, request)?;
    let claim = held
        .claim
        .filter(|claim| claim.is_own(ctx) && expected.is_none_or(|g| claim.generation == g))
        .ok_or(SdkError::Outcome(Outcome::Fenced))?;
    let mut compose = Compose::new(space, thread, Payload::Result(result));
    compose.reply_to = reply_to;
    compose.extension = extension;
    if reply_to.is_some() && ctx.delegate.is_some() {
        compose.automatic = Some(true);
    }
    compose.audience = held.audience();
    compose.request = Some(RequestHeader {
        request_id: RequestId::from_bytes(ctx.random()),
        parent: Some((
            request,
            held.header.statement.ancestry_digest,
            held.header.statement.hop_count,
        )),
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    compose.state_change = Some((StateChange::Complete, claim.generation));
    if let Some(id) = crate::delegate::before(ctx, &compose)? {
        return Ok(id);
    }
    if held.result.is_some() {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    outbox::queue(ctx, compose)
}
pub(crate) const LOCATOR_KEY_CONTROL: &str = "rtk-sdk.locator-key";
/// The keys a space used before, for members that can read what was said then.
pub(crate) const EARLIER_LOCATOR_KEYS_CONTROL: &str = "rtk-sdk.locator-keys-earlier";

/// Stored, unfiltered state for review, replication and restrictions. For permission
/// decisions use [`crate::consent::for_decision`] so a withdrawn mechanism cannot grant.
pub(crate) fn consent_config(
    tx: &Tx<'_>,
) -> Result<(Option<ConsentManifest>, Option<AgentConsentPolicy>)> {
    Ok((
        tx.get(kind::SINGLETON, CONSENT)?,
        tx.get(kind::SINGLETON, AGENT_POLICY)?,
    ))
}

pub(crate) fn may_post(
    policy: &crate::SpacePolicy,
    sender: PrincipalId,
    notice: &NoticePayload,
    at: Timestamp,
) -> bool {
    rtk_delivery::NoticeBoard::may_post(
        notice,
        policy.holds_at(sender, "notice:post", at),
        policy.holds_at(sender, "space:admin", at),
    )
}

fn keep_notice(
    tx: &Tx<'_>,
    message: MessageRef,
    author: PrincipalId,
    notice: &NoticePayload,
) -> Result<()> {
    tx.put_with_secret(
        kind::NOTICE,
        &seq_key(message.space, message.seq),
        &NoticeRecord {
            message,
            author,
            safety: notice.safety,
            scope: notice.scope.clone(),
            expiry: notice.expiry,
            cancelled: false,
        },
        Some(notice.text.as_bytes()),
    )
}

/// Scopes select briefings, not access to the space's notice board. An unqualified
/// description such as "build" still addresses everyone in the space.
pub(crate) fn briefing_notices(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<NoticeView>> {
    let me = ctx.principal()?;
    let policy = space::load(ctx.tx, space)?.policy;
    let mut notices = active_notices(ctx, space)?;
    notices.retain(|notice| match notice.scope.split_once(':') {
        Some(("role", name)) => policy
            .roles_of(me, Some(ctx.now))
            .any(|role| role.role == name),
        Some(("principal", id)) => id == me.to_string(),
        Some(_) => false,
        None => true,
    });
    Ok(notices)
}

/// The welcome carries only the standing notice itself, never ordinary conversation,
/// quoted history or attachment keys. Keep its original signatures
/// and dates so all subsequent reads and burns use the ordinary message path.
#[derive(Serialize, Deserialize)]
pub(crate) struct StandingNotice {
    pub author: PrincipalId,
    header: SignedHeader,
    annotation: SignedAnnotation,
    #[serde(with = "serde_bytes")]
    plaintext: Vec<u8>,
}

impl Drop for StandingNotice {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.plaintext);
    }
}

/// Whether a notice can be handed to somebody who comes later. What it names beside its text goes
/// along: other messages by their references, which open nothing, and files by their keys, whose bytes
/// the server gives only to whoever was there. A quote would show what was said before, and the key of
/// a file with an end of its own would outlast that end (§7.9).
fn can_be_handed(header: &rtk_proto::PublicHeader, body: &SealedBody) -> bool {
    header.kind == Kind::Notice
        && matches!(body.payload, Payload::Notice(_))
        && body.quote.is_none()
        && body.effect_key.is_none()
        && !body.has_timed_attachments()
}

fn is_addressed(header: &rtk_proto::PublicHeader, to: PrincipalId) -> bool {
    match &header.audience {
        rtk_proto::Audience::ThreadSubscribers => true,
        rtk_proto::Audience::Principals(named) => named.contains(&to),
    }
}

/// How many notices that are in force a newcomer was not given, and until when the last one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeftOut {
    count: u32,
    until: Timestamp,
}

/// [`LeftOut`] of this device, by space.
const LEFT_OUT: &str = "standing-notices-left-out";

/// The notices in force that `to` is addressed by, and what of them cannot be handed over.
pub(crate) fn standing_notices(
    ctx: &Ctx<'_>,
    space: SpaceId,
    to: PrincipalId,
) -> Result<(Vec<StandingNotice>, Option<LeftOut>)> {
    let mut notices = Vec::new();
    let mut left_out: Option<LeftOut> = None;
    for notice in active_notices(ctx, space)? {
        let held = receive::held(ctx.tx, notice.message)?;
        let plaintext = receive::held_plaintext(ctx.tx, &held)?;
        let body = crate::store::stored_body(&plaintext)?;
        if !is_addressed(&held.header.statement, to) {
            continue;
        }
        if crate::burn::redacted(ctx.tx, notice.message)?
            || !can_be_handed(&held.header.statement, &body)
        {
            let before = left_out.unwrap_or(LeftOut {
                count: 0,
                until: notice.expiry,
            });
            left_out = Some(LeftOut {
                count: before.count.saturating_add(1),
                until: before.until.max(notice.expiry),
            });
        } else {
            notices.push(StandingNotice {
                author: held.sender,
                header: held.header,
                annotation: held.annotation,
                plaintext: plaintext.to_vec(),
            });
        }
    }
    Ok((notices, left_out))
}

/// Keep how many notices this device was not given, to say so (§14.7).
pub(crate) fn keep_left_out(tx: &Tx<'_>, space: SpaceId, left_out: Option<LeftOut>) -> Result<()> {
    match left_out {
        Some(left_out) => {
            rtk_env::log::note!(
                Info,
                rtk_env::log::Step::Admission,
                "some standing notices were not handed to this device",
                space,
                count = u64::from(left_out.count)
            );
            tx.put(LEFT_OUT, space.as_bytes(), &left_out)
        }
        None => tx.delete(LEFT_OUT, space.as_bytes()),
    }
}

pub(crate) fn install_notices(
    ctx: &Ctx<'_>,
    space: SpaceId,
    commit: Seq,
    notices: &[StandingNotice],
) -> Result<()> {
    let me = ctx.principal()?;
    let mut active = BTreeSet::new();
    for notice in notices {
        let at = crate::sequencer::verify_item(ctx, &notice.annotation)?;
        let message = at.message_ref();
        let header = &notice.header.statement;
        let body = SealedBody::from_plaintext(&notice.plaintext)?;
        if at.space != space
            || header.space != space
            || at.seq >= commit
            || !active.insert(message)
            || notice.header.digest()? != at.header_digest
            || !can_be_handed(header, &body)
            || !is_addressed(header, me)
            || !crate::facts::load(ctx.tx, notice.author)?.is_some_and(|facts| {
                facts
                    .keys_of(header.sender_device)
                    .any(|key| notice.header.verify(key).is_ok())
            })
            || rtk_crypto::verify_opening(
                &header.content_commitment,
                &body.franking_key,
                &header.commitment_input()?,
                &body.encode()?,
            )
            .is_err()
        {
            return Err(Outcome::HeaderMismatch.into());
        }
        let Payload::Notice(payload) = &body.payload else {
            return Err(Outcome::HeaderMismatch.into());
        };
        let held = receive::MessageRecord {
            header: notice.header.clone(),
            annotation: notice.annotation.clone(),
            sender: notice.author,
            sender_certificate: None,
            mls: Vec::new(),
            bundled: Vec::new(),
            joined: 0,
            authority_generation: None,
            status: MessageStatus::HistoryOnly,
            received_at: ctx.now,
            superseded_by: None,
            refused_at: None,
            roles: None,
        };
        if receive::message(ctx.tx, space, at.seq)?.is_some()
            || crate::facts::burn_notice(ctx.tx, space, at.seq)?.is_some()
            || crate::dispatch::views_limited(&held)
            || payload.expiry <= ctx.now
        {
            continue;
        }
        ctx.tx.put_with_secret(
            kind::MESSAGE,
            &seq_key(space, at.seq),
            &held,
            Some(&notice.plaintext),
        )?;
        keep_notice(ctx.tx, message, notice.author, payload)?;
    }
    // A returning device may have missed a cancellation.
    for (key, mut old) in ctx
        .tx
        .scan::<NoticeRecord>(kind::NOTICE, space.as_bytes())?
    {
        if old.message.seq < commit && !old.cancelled && !active.contains(&old.message) {
            old.cancelled = true;
            ctx.tx.put(kind::NOTICE, &key, &old)?;
        }
    }
    Ok(())
}

pub(crate) fn active_notices(ctx: &Ctx<'_>, space: SpaceId) -> Result<Vec<NoticeView>> {
    let all: Vec<(Vec<u8>, NoticeRecord)> = ctx.tx.scan(kind::NOTICE, space.as_bytes())?;
    let mut active = Vec::new();
    for (key, notice) in all {
        if notice.cancelled || notice.expiry <= ctx.now {
            continue;
        }
        // Each notice message's retention decision now; a burn removes the notice.
        if crate::dispatch::retention_gate(ctx, notice.message)?.is_err() {
            continue;
        }
        // Only a read takes a counted view (§8.4).
        if receive::message(ctx.tx, space, notice.message.seq)?
            .is_some_and(|held| crate::dispatch::views_limited(&held))
        {
            continue;
        }
        let Some(text) = ctx.tx.get_secret(kind::NOTICE, &key)? else {
            continue;
        };
        active.push(NoticeView {
            message: notice.message,
            author: notice.author,
            text: String::from_utf8_lossy(&text).into_owned(),
            safety: notice.safety,
            scope: notice.scope,
            expiry: notice.expiry,
        });
    }
    Ok(active)
}

/// Additional terms bound to an idempotent submission (§6.8, §8.4, §14.3).
#[derive(Default)]
pub struct RequestTerms {
    pub role: Option<rtk_api::dto::RoleAddress>,
    pub budget: Option<rtk_proto::BudgetClaim>,
    pub independently_reproducible_evidence: bool,
}

/// A typed request to send (§6.4): `request{op, args, capability_ref, parent_request}`.
#[derive(Clone, Debug)]
pub struct RequestSpec {
    /// The space.
    pub space: SpaceId,
    /// The thread.
    pub thread: ThreadId,
    /// The registry operation.
    pub op: String,
    /// Its RCE-encoded arguments.
    pub args: Vec<u8>,
    /// The capability token authorizing it.
    pub capability: CapabilityRef,
    /// Its deadline; past it the outcome is `timed-out (state unknown)`.
    pub deadline: Timestamp,
    /// The parent request; none makes it a root request (`request:root`).
    pub parent: Option<RequestId>,
    /// Who should receive it.
    pub audience: Audience,
    /// The wake level asked for.
    pub wake: WakeLevel,
    /// Whom to wake.
    pub wake_targets: BTreeSet<PrincipalId>,
}

/// The authenticated, local projection needed by a surface to render request lifecycle state.
/// Arguments and effect keys are intentionally absent; they remain in the endpoint's secret
/// column and are never exposed as an API read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSnapshot {
    pub space: SpaceId,
    /// Absent until a sequencer has assigned the submission a position.
    pub message: Option<MessageRef>,
    pub request: RequestId,
    pub thread: ThreadId,
    pub deadline: Timestamp,
    pub state: rtk_delivery::RequestState,
    pub accepted: bool,
    /// While evidence is held by an open dispute, the principals who may resolve it.
    pub dispute_resolvers: BTreeSet<PrincipalId>,
    pub outcome: Option<Outcome>,
    pub result: Option<(ResultStatus, MessageRef)>,
    pub claim: Option<(DeviceId, Generation, Timestamp)>,
    /// A decline releases the device but never resets the fence.
    pub last_generation: Generation,
    /// Sequencer deadline, including earlier renewals that extended it further.
    pub claim_expires_at: Option<Timestamp>,
}

/// A request for approval of a typed operation (§6.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// The message it was read from, for a question somebody asked: whoever that was put to hears
    /// the answer. `None` for one this endpoint made itself.
    pub question: Option<MessageRef>,
    /// The space.
    pub space: SpaceId,
    /// The thread.
    pub thread: ThreadId,
    /// The request to approve.
    pub request: RequestId,
    /// Its generation.
    pub request_generation: Generation,
    /// The registry operation.
    pub op: String,
    /// Its typed arguments.
    pub args: Vec<u8>,
    /// The resolved immutable scope, or a standing scope.
    pub scope: ApprovalScope,
}

impl ApprovalRequest {
    pub(crate) fn payload(&self) -> ApprovalRequestPayload {
        ApprovalRequestPayload {
            op: self.op.clone(),
            args: self.args.clone(),
            scope: self.scope.clone(),
            request_id: self.request,
            request_generation: self.request_generation,
        }
    }
}

/// How a reply resolves at this endpoint (§6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplyState {
    /// The target is held and matches; with the quote rendering when there is one.
    Resolved(Option<Quoted>),
    /// "Replying to a message you cannot see." With the quote's rendering, if any.
    TargetUnavailable(Option<Quoted>),
    /// The target was burned: the excerpt is gone and a redaction marker kept.
    TargetBurned,
    /// The reference does not match the held target: flagged, nothing quoted.
    TargetMismatch,
}

impl ReplyState {
    /// Withhold the excerpt, if there is one, and say why.
    #[cfg(feature = "gateway")]
    pub(crate) fn hide_quote(&mut self, outcome: Outcome) {
        if let ReplyState::Resolved(Some(quote)) | ReplyState::TargetUnavailable(Some(quote)) = self
        {
            *quote = Quoted::Hidden(outcome);
        }
    }
}

/// What a reply's verified structure says at this endpoint (§6.7): whether it answers a message
/// in another thread (rendered with a cross-thread marker), and its effective depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyMeta {
    /// The held target is in another thread than the reply.
    pub cross_thread: bool,
    /// The effective reply depth: the greater of the claimed and the derived depth when every
    /// ancestor is held, the claimed depth otherwise. A bounded walk contributes only its
    /// lower bound and leaves `depth_verified` false.
    pub depth: u32,
    /// False when an ancestor is missing or the walk is truncated: `depth-unverified`.
    pub depth_verified: bool,
}

/// How a quote renders (§6.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Quoted {
    /// Checked against the held target.
    Verified(String),
    /// The sender's claim, with the reply sender's trust floor: `unverified-quote`.
    Unverified(String),
    /// Hidden with its outcome: `quote-hidden: sync-required`, `quote-denied-by-author`.
    Hidden(Outcome),
}

/// The current value of a register (§6.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterValue {
    /// The sequence of the latest valid write.
    pub seq: Seq,
    /// Its value.
    pub value: Vec<u8>,
    /// A conditional write in this chain compared against a header alone.
    pub unseen_base: bool,
}

pub use rtk_wake::MentionResult;

pub(crate) const MENTION_RESULT_CONTROL: &str = "rtk-sdk.mention-result";
/// A member's thread subscription changed: `(thread, subscribed)`. Every member holds every
/// member's subscriptions, so a mentioner can tell `valid` from `valid, not delivered` (§6.8);
/// the host sees that a subscription changed, not which (§6.8 metadata).
pub(crate) const SUBSCRIPTION_CONTROL: &str = "rtk-sdk.subscription";
/// An offer to subscribe to a thread, addressed to one unsubscribed member: not a mention,
/// and it grants nothing (§6.8).
pub(crate) const SUBSCRIPTION_OFFER_CONTROL: &str = "rtk-sdk.subscription-offer";

/// Tell a mentioner, sealed and addressed to it alone, how its mention of this principal ended:
/// a uniform refusal unless the target explicitly revealed its rule (§12.9).
pub(crate) fn report_mention(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    mentioner: PrincipalId,
    message: MessageRef,
    status: rtk_wake::MentionStatus,
    reason: Option<rtk_crypto::HpkeEnvelope>,
) -> Result<()> {
    let body = match reason {
        Some(sealed) => rtk_codec::to_vec(&(message, sealed))?,
        None => rtk_codec::to_vec(&(message, MentionResult::from(status)))?,
    };
    let mut compose = Compose::new(
        record.space,
        record.main_thread,
        Payload::Control(ControlPayload::Domain {
            name: MENTION_RESULT_CONTROL.into(),
            body,
        }),
    );
    compose.audience = Audience::Principals(BTreeSet::from([mentioner]));
    outbox::queue(ctx, compose)?;
    Ok(())
}

/// The persisted register writes of one space and name, replayed in sequence order.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RegisterLog {
    writes: Vec<(Seq, RegisterWrite, bool)>,
}

// Original logs included void CAS writes. Migrate once, recording accepted writes
// before applying present-day burns; later replay must never re-evaluate their CAS (§6.13).
fn register_log(tx: &Tx<'_>, key: &[u8]) -> Result<RegisterLog> {
    let mut log: RegisterLog = tx.get(kind::REGISTER, key)?.unwrap_or_default();
    if tx.get::<bool>("register-log-accepted-v1", key)? != Some(true) {
        let mut latest = None;
        log.writes.retain(|(seq, write, _)| {
            if seq.0 == 0
                || latest.is_some_and(|last| *seq <= last)
                || write
                    .if_seq
                    .is_some_and(|expected| latest != Some(expected))
            {
                return false;
            }
            latest = Some(*seq);
            true
        });
        tx.put(kind::REGISTER, key, &log)?;
        tx.put("register-log-accepted-v1", key, &true)?;
    }
    Ok(log)
}

/// Whether a register may have this name.
pub(crate) fn is_register_name(name: &str) -> bool {
    (1..=256).contains(&name.len())
}

fn register_key(space: SpaceId, name: &str) -> Vec<u8> {
    let mut key = space.as_bytes().to_vec();
    key.extend_from_slice(name.as_bytes());
    key
}

// §6.13. A newcomer can check a predecessor without receiving its payload or
// inserting it in local history. Each live fallback matters if a newer write burns.
// The space-scoped digest allows matching a later name without listing old names.
pub(crate) type RegisterSnapshot = std::collections::BTreeMap<[u8; 32], BTreeSet<Seq>>;
const INHERITED: &str = "register-inherited";
pub(crate) const STATE_HEADER: &str = "register-header-only";
const UNSEEN: &str = "register-unseen-base";
const INHERITED_ENDS: &str = "register-inherited-ends";
pub(crate) type RegisterEnds = std::collections::BTreeMap<Seq, Timestamp>;

fn inherited(tx: &Tx<'_>, space: SpaceId) -> Result<RegisterSnapshot> {
    Ok(tx.get(INHERITED, space.as_bytes())?.unwrap_or_default())
}

pub(crate) fn register_snapshot(
    ctx: &Ctx<'_>,
    space: SpaceId,
) -> Result<(RegisterSnapshot, RegisterEnds, BTreeSet<Seq>)> {
    let tx = ctx.tx;
    let mut snapshot = inherited(tx, space)?;
    let mut ends: RegisterEnds = tx
        .get(INHERITED_ENDS, space.as_bytes())?
        .unwrap_or_default();
    let record = space::load(tx, space)?;
    for &seq in snapshot.values().flatten() {
        if let Some(end) = replacement_deadline(ctx, &seq_key(space, seq))? {
            ends.entry(seq)
                .and_modify(|at| *at = (*at).min(end))
                .or_insert(end);
        }
    }
    for name in register_names(tx, space)? {
        let key = register_key(space, &name);
        let tag = rtk_crypto::sha256(&key);
        for (seq, _, burned) in register_log(tx, &key)?.writes {
            if !burned {
                snapshot.entry(tag).or_default().insert(seq);
                if let Some(held) = receive::message(tx, space, seq)? {
                    let header = &held.header.statement;
                    let envelope = crate::space_management::message_envelope(tx, &record, header)?;
                    let class =
                        crate::dispatch::effective_burn(ctx, &record, held.reference(), header)?;
                    if let Some(at) = rtk_retention::policy::next_deadline(
                        &envelope,
                        &class,
                        held.annotation.statement.delivered_at,
                        None,
                        None,
                    )? {
                        ends.insert(seq, at);
                    }
                }
            }
        }
    }
    let mut unseen = BTreeSet::new();
    for &seq in snapshot.values().flatten() {
        if tx.exists(UNSEEN, &seq_key(space, seq))? {
            unseen.insert(seq);
        }
    }
    Ok((snapshot, ends, unseen))
}

pub(crate) fn inherit_registers(
    tx: &Tx<'_>,
    space: SpaceId,
    commit: Seq,
    mut snapshot: RegisterSnapshot,
    mut ends: RegisterEnds,
    unseen: &BTreeSet<Seq>,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    for versions in snapshot.values() {
        for &seq in versions {
            if seq.0 == 0 || seq >= commit || !seen.insert(seq) {
                return Err(Outcome::HeaderMismatch.into());
            }
        }
    }
    if !unseen.is_subset(&seen) {
        return Err(Outcome::HeaderMismatch.into());
    }
    // On readmission keep the values we already hold. Never turn a locally
    // erased version back into a readable write.
    for name in register_names(tx, space)? {
        let key = register_key(space, &name);
        if let Some(versions) = snapshot.get_mut(&rtk_crypto::sha256(&key)) {
            for (seq, _, _) in register_log(tx, &key)?.writes {
                if versions.remove(&seq) && !unseen.contains(&seq) {
                    // A holder with a checked chain confirms this very version.
                    tx.delete(UNSEEN, &seq_key(space, seq))?;
                }
                ends.remove(&seq);
            }
        }
    }
    snapshot.retain(|_, versions| !versions.is_empty());
    if !ends.keys().all(|seq| seen.contains(seq)) {
        return Err(Outcome::HeaderMismatch.into());
    }
    for &seq in snapshot.values().flatten() {
        let key = seq_key(space, seq);
        // Its register is now known. It can no longer stand in for
        // an opaque base of some other name.
        tx.delete(STATE_HEADER, &key)?;
        if unseen.contains(&seq) {
            tx.put(UNSEEN, &key, &())?;
        } else {
            tx.delete(UNSEEN, &key)?;
        }
    }
    tx.put(INHERITED_ENDS, space.as_bytes(), &ends)?;
    tx.put(INHERITED, space.as_bytes(), &snapshot)
}

pub(crate) fn forget_inherited(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let mut snapshot = inherited(tx, space)?;
    if snapshot.values_mut().any(|versions| versions.remove(&seq)) {
        if let Some(mut ends) = tx.get::<RegisterEnds>(INHERITED_ENDS, space.as_bytes())?
            && ends.remove(&seq).is_some()
        {
            tx.put(INHERITED_ENDS, space.as_bytes(), &ends)?;
        }
        snapshot.retain(|_, versions| !versions.is_empty());
        tx.put(INHERITED, space.as_bytes(), &snapshot)?;
    }
    Ok(())
}

// This comparison can establish only a possibility. The name and the old
// condition were sealed. Use sequencing time here even during late catch-up.
fn possible_base(ctx: &Ctx<'_>, record: &SpaceRecord, seq: Seq, at: Timestamp) -> Result<bool> {
    let key = seq_key(record.space, seq);
    if !ctx.tx.exists(STATE_HEADER, &key)? {
        return Ok(false);
    }
    let Some(held) = receive::message(ctx.tx, record.space, seq)? else {
        return Ok(false);
    };
    if crate::facts::burn_notice(ctx.tx, record.space, seq)?.is_some() {
        // The burn feed may already have passed the ordered receiver.
        let proof = ctx
            .tx
            .get::<Signed<rtk_proto::Tombstone>>("burn-tombstone", &key)?;
        if proof.is_none_or(|p| p.statement.time <= at) {
            return Ok(false);
        }
    }
    let header = &held.header.statement;
    let envelope = crate::space_management::message_envelope(ctx.tx, record, header)?;
    let class = crate::dispatch::effective_burn(ctx, record, held.reference(), header)?;
    Ok(rtk_retention::policy::next_deadline(
        &envelope,
        &class,
        held.annotation.statement.delivered_at,
        None,
        None,
    )?
    .is_none_or(|end| end > at))
}

fn inherited_head(ctx: &Ctx<'_>, space: SpaceId, key: &[u8]) -> Result<Option<Seq>> {
    let snapshot = inherited(ctx.tx, space)?;
    if let Some(versions) = snapshot.get(&rtk_crypto::sha256(key)) {
        let ends: RegisterEnds = ctx
            .tx
            .get(INHERITED_ENDS, space.as_bytes())?
            .unwrap_or_default();
        for &seq in versions.iter().rev() {
            // There is no local message for the usual retention gate to expire.
            if ends.get(&seq).is_none_or(|end| *end > ctx.now)
                && replacement_deadline(ctx, &seq_key(space, seq))?.is_none_or(|end| end > ctx.now)
            {
                return Ok(Some(seq));
            }
            rtk_env::log::note!(
                Debug,
                rtk_env::log::Step::Message,
                "the retention deadline for an inherited register position passed",
                space,
                seq
            );
        }
    }
    Ok(None)
}

// A fallback can be replaced repeatedly (§6.13). Keep the earliest known deadline
// in the existing row format. Older rows may still name an acknowledgment directly.
pub(crate) fn replacement_deadline(ctx: &Ctx<'_>, key: &[u8]) -> Result<Option<Timestamp>> {
    let Some((trigger, start, replacement)) = ctx
        .tx
        .get::<(BurnTrigger, Timestamp, MessageRef)>("register-replacement-burn", key)?
    else {
        return Ok(None);
    };
    Ok(match trigger {
        BurnTrigger::AtTime { at } => Some(at),
        BurnTrigger::AfterDuration { after } => Some(start.saturating_add(after)),
        BurnTrigger::AfterAck => {
            crate::acknowledgment::load(ctx.tx, replacement)?.map(|ack| ack.at.min(ctx.now))
        }
        _ => None,
    })
}

pub(crate) fn retire_by(
    ctx: &Ctx<'_>,
    prior: Seq,
    replacement: MessageRef,
    deadline: Timestamp,
) -> Result<()> {
    let key = seq_key(replacement.space, prior);
    if replacement_deadline(ctx, &key)?.is_none_or(|old| deadline < old) {
        ctx.tx.put(
            "register-replacement-burn",
            &key,
            &(BurnTrigger::AtTime { at: deadline }, deadline, replacement),
        )?;
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Message,
            "a replacement set an earlier deadline for the previous register write",
            space = replacement.space,
            seq = prior
        );
    }
    Ok(())
}

/// The register's current value under the retention decision in force now: a write whose
/// trigger elapsed burns here, and the register falls back to the write before it.
pub(crate) fn current_register(
    ctx: &Ctx<'_>,
    space: SpaceId,
    register: &str,
) -> Result<std::result::Result<Option<RegisterValue>, Outcome>> {
    register_through(ctx, space, register, None)
}

// Only accepted writes appear in this log. Replay the checked prefix
// with all subsequent burns still in force, including for older values.
fn register_through(
    ctx: &Ctx<'_>,
    space: SpaceId,
    register: &str,
    mut through: Option<Seq>,
) -> Result<std::result::Result<Option<RegisterValue>, Outcome>> {
    if let Err(outcome) = receive::verdict(crate::withdrawal::require_named(ctx.tx, "register"))? {
        return Ok(Err(outcome));
    }
    let key = register_key(space, register);
    loop {
        let mut log = register_log(ctx.tx, &key)?;
        if let Some(end) = through {
            log.writes.retain(|(seq, _, _)| *seq <= end);
        }
        let current = register_state(&log, register).current().cloned();
        if let Some(sink) = ctx.inner.trace.get() {
            let input = rtk_delivery::trace::Input::Register(
                log.writes
                    .iter()
                    .map(|(seq, _, burned)| (*seq, *burned))
                    .collect(),
            );
            sink.record(rtk_env::TraceRecord::new(
                input.machine(),
                rtk_codec::to_vec(&input).unwrap_or_default(),
                rtk_delivery::trace::encode(&Ok(current.as_ref().map(|v| v.seq)))
                    .unwrap_or_default(),
                ctx.now,
            ));
        }
        let Some(current) = current else {
            return Ok(Ok(None));
        };
        if inherited_head(ctx, space, &key)?.is_some_and(|seq| seq > current.seq) {
            return Ok(Ok(None));
        }
        let decision = match receive::message(ctx.tx, space, current.seq)? {
            Some(held) => crate::dispatch::retention_gate(ctx, held.reference())?
                .and_then(|()| crate::dispatch::uncounted_read(&held)),
            // Original register logs could stand alone. An indexed write must
            // still have its message to establish the applicable burn class.
            None if ctx
                .tx
                .exists(kind::REGISTER_INDEX, &seq_key(space, current.seq))? =>
            {
                Err(Outcome::NotVisible)
            }
            None => Ok(()),
        };
        match decision {
            Ok(()) => {
                return Ok(Ok(Some(RegisterValue {
                    seq: current.seq,
                    value: current.value,
                    unseen_base: ctx.tx.exists(UNSEEN, &seq_key(space, current.seq))?,
                })));
            }
            // A preview evaluates expiry without changing the stored log.
            Err(Outcome::TargetBurned) => through = Some(Seq(current.seq.0.saturating_sub(1))),
            Err(outcome) => return Ok(Err(outcome)),
        }
    }
}

/// The names of the registers ever written in `space`.
pub(crate) fn register_names(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<std::collections::BTreeSet<String>> {
    Ok(tx
        .scan::<String>(kind::REGISTER_INDEX, space.as_bytes())?
        .into_iter()
        .map(|(_, name)| name)
        .collect())
}

/// A register write's message burned: the write is marked burned and its value cleared, so the
/// register falls back to its previous valid write, or unset (§6.13).
pub(crate) fn burn_register_write(tx: &Tx<'_>, space: SpaceId, name: &str, seq: Seq) -> Result<()> {
    let key = register_key(space, name);
    let mut log = register_log(tx, &key)?;
    for (at, write, burned) in &mut log.writes {
        if *at == seq {
            *burned = true;
            write.value.clear();
        }
    }
    tx.put(kind::REGISTER, &key, &log)
}

/// Replay a register's writes into `rtk-delivery`'s register machine: the current value is the
/// latest valid write in sequence order, and a conditional write against a stale sequence is
/// void (§6.13).
fn register_state(log: &RegisterLog, name: &str) -> Register {
    let mut register = Register::new(name);
    for (seq, write, burned) in &log.writes {
        if register.write(*seq, write.value.clone(), None).is_ok() && *burned {
            let _ = register.burn(*seq);
        }
    }
    register
}

/// Why a control's effect is void: it does not verify, names what is not there, or is not its
/// sender's to make. The message stays in the history without effect, and the outcome goes to the
/// sender's own entry. A fault of this endpoint's own storage or runtime is no such reason: it
/// says nothing about the control, so it comes back as the error, the delivery rolls back whole,
/// and the item comes again.
fn void(error: SdkError) -> Result<Outcome> {
    if receive::item_error(&error) {
        Ok(error.outcome())
    } else {
        Err(error)
    }
}

/// Apply a control that is no part of the space's state and by which somebody takes back an approval,
/// restricts or cancels a request, or orders the steps of a workflow.
fn settle_work(
    ctx: &mut Ctx<'_>,
    (message, at): (MessageRef, Timestamp),
    (sender, header): (PrincipalId, &rtk_proto::PublicHeader),
    name: &str,
    bytes: &[u8],
) -> Result<()> {
    let space = message.space;
    let device = header.sender_device;
    match name {
        crate::approval::REVOKE_CONTROL => {
            crate::approval::record_revocation(ctx, space, sender, device, bytes)
        }
        crate::safety::CONTROL => crate::safety::receive(ctx, space, sender, device, bytes, at),
        crate::safety::CONSTRAINT_CONTROL => {
            crate::safety::receive_constraints(ctx, space, sender, bytes)
        }
        crate::coordination::CONTROL => {
            crate::coordination::receive(ctx, message, sender, header, bytes, at)
        }
        _ => Err(Outcome::Malformed.into()),
    }
}

/// Apply the local effects of a sequenced message that passed validation (or this device's own
/// accepted message). Returns a typed outcome for the sender's own entry when the effect was
/// void (a lost conditional register write is `cas-conflict`).
///
/// A message imported from a stale bundle is history only (§5.1): it joins the history and the
/// order-dependent state every member derives alike (threads, edits, registers, notices,
/// reactions, locator keys, admission data), but nothing executable or authority-bearing comes
/// of it: its request is never runnable, and no approval, claim, result, reconciliation or
/// ceremony evidence in it counts. The space's own state is order-dependent state like the rest:
/// it applies. So does what takes something away ([`crate::state_control::takes_away`]): nobody sends
/// it again, and what it restricts may be live here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_sequenced(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    sender: PrincipalId,
    body: &SealedBody,
    own: bool,
    history_only: bool,
) -> Result<Option<Outcome>> {
    let message = annotation.statement.message_ref();
    let at = annotation.statement.delivered_at;
    if matches!(
        header.statement.claimed_state_change,
        Some(StateChange::RoleChange | StateChange::AuthorityChange)
    ) {
        let key = message.space.as_bytes();
        let kind = crate::local_broker::SPENDING_CHANGE;
        if ctx.tx.get::<Seq>(kind, key)? < Some(message.seq) {
            ctx.tx.put(kind, key, &message.seq)?;
        }
    }
    // Of the space's own state this is judged where that is. A close counts by its header alone.
    if crate::state_control::lasts(&body.payload)
        && crate::state_control::of(&body.payload).is_none()
        && !crate::space_close::closes(header, &body.payload)
        && crate::state_control::names_its_end(&header.statement)
    {
        return Ok(Some(Outcome::HeaderMismatch));
    }
    if matches!(&body.payload, Payload::Control(rtk_proto::ControlPayload::Domain {name, ..}) if name == crate::SUMMARY_CONTROL)
        && !crate::summary::declared(ctx, &record.policy, sender, at)?
    {
        return Ok(Some(Outcome::PolicyDenied));
    }
    // Only cache a structural count proved here. An author's higher claim
    // applies to that reply alone and cannot certify the ancestry of another.
    if let Some(parent) = body.reply_to {
        let depth = derived_depth(ctx.tx, 0, Some(parent))?;
        if depth.verified {
            ctx.tx.put(
                VERIFIED_DEPTH,
                &seq_key(message.space, message.seq),
                &depth.depth,
            )?;
        }
    }
    crate::mention::track(ctx.tx, record.space, header.statement.thread, sender)?;
    crate::custody_evidence::listed(ctx, record.space, message.seq, &body.payload)?;
    crate::derivation::record(ctx, message, sender, body)?;
    crate::lineage::record(ctx, message, at, &header.statement, body)?;
    if own && !history_only {
        // The copy is sequenced whatever becomes of the note about it, and has to be known here
        // for as long as it is held anywhere.
        let told = crate::derivation::tell_members(ctx, message, body);
        if let Err(outcome) = receive::verdict(told)? {
            note!(
                Warn,
                Step::Reception,
                "no note about where a copy came from",
                space = message.space,
                seq = message.seq,
                outcome
            );
        }
    }
    crate::reshare::record(ctx, annotation, header, body)?;
    crate::attachment::record(ctx, message, body)?;
    crate::burn::track_quote(ctx.tx, message, body)?;
    if own && !history_only {
        crate::mention::record_sent(ctx, record, &header.statement, &body.mentions, message)?;
    } else {
        crate::mention::record_unresolved(ctx, message, &body.mentions)?;
    }
    if !history_only
        && header.statement.wake_requested == rtk_types::WakeLevel::Interrupt
        && let Err(error) = crate::safety::notify(ctx, message, sender, &body.payload)
    {
        return Ok(Some(void(error)?));
    }
    if matches!(&body.payload, Payload::Secret(_)) {
        crate::custody_evidence::wanted(ctx, record.space)?;
    }
    match &body.payload {
        Payload::Introduction(bytes) if !own && !history_only => {
            crate::introduction::hold(ctx, record, message, sender, bytes)?;
        }
        Payload::Secret(payload) if own && !history_only => {
            crate::secret_delivery::sent(ctx, message, payload)?;
        }
        Payload::Secret(_) if !own => {
            crate::secret_consent::hold(ctx, message)?;
        }
        Payload::Control(ControlPayload::Domain { name, body: bytes }) => match name.as_str() {
            crate::custody_evidence::CONTROL => {
                crate::custody_evidence::received(ctx, record.space, bytes)?;
            }
            crate::secret_audit::CONTROL => {
                crate::secret_audit::receive(
                    ctx,
                    message,
                    sender,
                    &header.statement.audience,
                    bytes,
                )?;
            }
            crate::secret_proof::CONTROL if !own && !history_only => {
                crate::secret_proof::receive(
                    ctx,
                    record.space,
                    (sender, header.statement.sender_device),
                    at,
                    bytes,
                )?;
            }
            crate::secret_delivery::CONTROL if !own && !history_only => {
                crate::secret_delivery::receive(
                    ctx,
                    record.space,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            crate::secret_consent::OFFER_CONTROL if !own && !history_only => {
                crate::secret_consent::answer(ctx, record, annotation, sender, bytes)?;
            }
            crate::secret_consent::ANSWER_CONTROL if !own && !history_only => {
                crate::secret_consent::answered(
                    ctx,
                    record.space,
                    annotation,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            // A control of the space's own state applies whatever way it arrived: it is the next
            // step of the state this device holds, so taking it can only bring that state
            // forward (§5.1), and leaving it out would part it from every other member's.
            _ if crate::state_control::of(&body.payload).is_some() => {
                ctx.tx.raw().execute_batch("SAVEPOINT state_control")?;
                let applied = crate::state_control::apply(ctx, annotation, header, body);
                if applied.is_err() {
                    ctx.tx.raw().execute_batch("ROLLBACK TO state_control")?;
                }
                ctx.tx.raw().execute_batch("RELEASE state_control")?;
                // A projection that is not newer than the one held, or wider without its author's
                // controllers, is refused alike at every member, the author's own devices included:
                // a void effect, not a fault. Refused under a generation of its own, it takes away as
                // it is. Where another projection of the author's took its generation first, a
                // tightening is carried to the next generation by every device of its author, and its
                // decision stands (§12.9). The device that sent it may not know that it lost: one
                // linked just now held nothing, and took it for the first. A loosening fails with
                // `cas-conflict`, as a lost conditional register write does, also where what it took
                // back is carried.
                if let Err(error @ SdkError::Policy(rtk_policy::PolicyError::ProjectionRegressed)) =
                    &applied
                {
                    let carried = !history_only
                        && crate::derivation::refused(ctx, sender, header, (name, bytes), error)?;
                    // Elsewhere the refusal would undo what was carried.
                    if carried && (!own || name == crate::derivation::CONSENT_CONTROL) {
                        return Ok(None);
                    }
                    return Ok(Some(Outcome::CasConflict));
                }
                if let Err(error) = applied {
                    return Ok(Some(void(error)?));
                }
                if own
                    && name == crate::derivation::WIDENING_CONTROL
                    && crate::derivation::waits_for_confirmation(ctx, name, bytes)?
                {
                    return Ok(Some(Outcome::CasConflict));
                }
            }
            crate::missed::QUESTION_CONTROL if !own && !history_only => {
                let device = header.statement.sender_device;
                if let Err(error) = crate::missed::asked(ctx, record.space, (sender, device), bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::missed::COPY_CONTROL => {
                if let Err(error) = crate::missed::given(
                    ctx,
                    message,
                    own,
                    (sender, header.statement.sender_device),
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::acceptance::CONTROL if !history_only => {
                if let Err(error) = crate::acceptance::receive(
                    ctx,
                    message,
                    sender,
                    header.statement.sender_device,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::consent::PUBLISHED_CONTROL => {
                if let Err(outcome) = receive::verdict(crate::consent::apply_published(
                    ctx,
                    record.space,
                    sender,
                    bytes,
                ))? {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Consent,
                        "ignored invalid or superseded contact rules",
                        sender,
                        outcome
                    );
                    return Ok(Some(outcome));
                }
            }
            crate::approval::REVOKE_CONTROL
            | crate::safety::CONTROL
            | crate::safety::CONSTRAINT_CONTROL
            | crate::coordination::CONTROL => {
                let from = (sender, &header.statement);
                if !history_only {
                    if let Err(error) = settle_work(ctx, (message, at), from, name, bytes) {
                        return Ok(Some(void(error)?));
                    }
                } else if crate::state_control::takes_away(&body.payload) {
                    ctx.tx.raw().execute_batch("SAVEPOINT old_control")?;
                    let settled = settle_work(ctx, (message, at), from, name, bytes);
                    if settled.is_err() {
                        ctx.tx.raw().execute_batch("ROLLBACK TO old_control")?;
                    }
                    ctx.tx.raw().execute_batch("RELEASE old_control")?;
                    // What it names may be history here as well. Nobody is told that it was refused.
                    if let Err(outcome) = receive::verdict(settled)? {
                        note!(
                            Info,
                            Step::Reception,
                            "nothing here for an old control to take away",
                            space = message.space,
                            seq = message.seq,
                            sender,
                            outcome
                        );
                    }
                }
            }
            crate::reputation::REPUTATION_RESPONSE_CONTROL if !history_only => {
                if let Err(error) = crate::reputation::apply_response(
                    ctx,
                    message,
                    sender,
                    header.statement.sender_device,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::reputation::SHARED_CONTROL if !own && !history_only => {
                if let Err(error) = crate::reputation::receive_shared(
                    ctx,
                    record,
                    sender,
                    header.statement.sender_device,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::reputation::SIGNAL_CONTROL if !own && !history_only => {
                if let Err(error) = crate::reputation::apply_signal(
                    ctx,
                    record.space,
                    sender,
                    header.statement.sender_device,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::egress::LINK_CREATED_CONTROL if !history_only => {
                crate::egress::record_link_declaration(
                    ctx,
                    record.space,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            crate::bridge_support::PAIR_LINK_CONTROL if !history_only => {
                if let Err(error) =
                    crate::bridge_support::receive_pair_link(ctx, record, sender, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::external::INGEST_DECLARED_CONTROL => {
                crate::external::record_ingest(
                    ctx,
                    record,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            crate::registrations::NOTIFY_CONTROL => {
                crate::registrations::notify(
                    ctx,
                    record.space,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            crate::links::REVOKED_CONTROL => {
                if let Err(error) =
                    crate::links::receive_revocation(ctx, record.space, sender, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::derivation::RELAX_CONTROL if !history_only => {
                if let Err(error) = crate::derivation::receive_relaxation(
                    ctx,
                    message,
                    sender,
                    annotation.statement.delivered_at,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::derivation::PROVENANCE_CONTROL => {
                if let Err(error) =
                    crate::derivation::receive_provenance(ctx, message, sender, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::egress::REATTEST_CONTROL => {
                crate::egress::apply_reattestation(ctx, record.space, sender, bytes)?;
            }
            crate::gateway_inventory::CONTROL => {
                crate::gateway_inventory::apply(
                    ctx,
                    record.space,
                    sender,
                    annotation.statement.seq,
                    bytes,
                )?;
            }
            crate::delegate::CONTROL => {
                crate::delegate::receive(ctx, record.space, sender, bytes)?;
            }
            crate::admission_key::RECEIVER_CONTROL | crate::admission_key::KEY_CONTROL
                if !history_only =>
            {
                if let Err(error) =
                    crate::admission_key::apply(ctx, record.space, sender, name, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::admission_key::REQUESTS_CONTROL if !own && !history_only => {
                if let Err(error) =
                    crate::admission_key::receive_requests(ctx, record.space, sender, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::reporting::OFFER_CONTROL if !history_only => {
                crate::reporting::receive_offer(ctx, record.space, sender, bytes)?;
            }
            crate::succession::late::CONTROL if !history_only => {
                let by = (sender, header.statement.sender_device);
                if !crate::state_control::is_for_all(
                    &header.statement.audience,
                    &crate::space::roster(ctx, record.space)?,
                ) {
                    return Ok(Some(Outcome::PolicyDenied));
                }
                if let Err(error) =
                    crate::succession::late::receive(ctx, record, message, by, at, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::space_archive::REQUEST_CONTROL if !own && !history_only => {
                crate::space_archive::receive_request(
                    ctx,
                    record,
                    annotation.statement.seq,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            crate::space_archive::PAGE_CONTROL if !own && !history_only => {
                let device = header.statement.sender_device;
                crate::space_archive::receive_page(ctx, record, (device, sender), bytes)?;
            }
            crate::effect::EXTENSION_TARGET_CONTROL => {
                crate::effect::replay::receive_extension_target(
                    ctx,
                    message,
                    header.statement.sender_device,
                    bytes,
                    history_only,
                )?;
            }
            crate::effect::DISCLOSURE_CONTROL => {
                crate::effect::receive_disclosure(ctx, record.space, sender, bytes)?;
            }
            // Also from a stale bundle: it proves itself, and a commit behind it is judged by it.
            crate::departure::CONTROL if !own => {
                if let Err(error) = crate::departure::receive(
                    ctx,
                    record,
                    crate::chain::slot(
                        ctx.tx,
                        record.space,
                        sender,
                        header.statement.sender_device,
                    )?,
                    at,
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::verification::CONTROL if !history_only => {
                crate::verification::receive(
                    ctx,
                    record.space,
                    (sender, header.statement.sender_device),
                    (message.seq, at),
                    bytes,
                )?;
            }
            space::THREAD_CONTROL | space::RETAINED_THREAD_CONTROL => {
                if let Err(error) = crate::space_management::apply_thread(
                    ctx,
                    record,
                    sender,
                    name,
                    bytes,
                    message,
                    history_only,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::consent::BOUNDARY_CONTROL if bytes.is_empty() => {}
            crate::governance::LIFT_CONTROL if !history_only => {
                if !crate::state_control::is_for_all(
                    &header.statement.audience,
                    &crate::space::roster(ctx, record.space)?,
                ) {
                    return Ok(Some(Outcome::PolicyDenied));
                }
                if let Err(error) =
                    crate::governance::apply_lift(ctx, record, sender, message.seq, at, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::governance::NARROWING_CONTROL => {
                if !crate::state_control::is_for_all(
                    &header.statement.audience,
                    &crate::space::roster(ctx, record.space)?,
                ) {
                    return Ok(Some(Outcome::PolicyDenied));
                }
                let device = header.statement.sender_device;
                match crate::governance::apply_narrowing(
                    ctx,
                    message,
                    sender,
                    &header.statement,
                    bytes,
                ) {
                    Err(error) => return Ok(Some(void(error)?)),
                    // A late earlier position can change which four count. Keep
                    // the valid publication for replay even if it has no effect.
                    Ok(false) => return Ok(own.then_some(Outcome::Overloaded)),
                    Ok(true) => {}
                }
                let said = crate::governance::Said::Narrowing;
                crate::governance::consent_said(ctx.tx, message, sender, device, said)?;
            }
            crate::identity_journal::IDENTITY_CONTROL if !own => {
                if let Err(error) =
                    crate::identity_journal::receive(ctx, record.space, sender, bytes)
                {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored an identity notice",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome = error.outcome()
                    );
                }
            }
            crate::identity_link::DEVICE_SET_CONTROL if !own => {
                if let Err(error) = crate::identity_link::receive(ctx, sender, bytes) {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored a device-set notice",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome = error.outcome()
                    );
                }
            }
            // Also from a stale bundle: the statement authenticates itself and only adds to the
            // device's history, and the commit that installs the new key waits for it.
            crate::device_rotation::DEVICE_ROTATION_CONTROL if !own => {
                if let Err(error) = crate::device_rotation::receive(ctx, sender, bytes) {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored a device-key rotation",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome = error.outcome()
                    );
                }
            }
            // Also from a stale bundle: it authenticates itself, only ever moves the root on, and a
            // control behind it may be signed under the new root.
            crate::trust::ORG_ROOT_CONTROL if !own => {
                if let Err(error) = crate::trust::receive(ctx, record.space, bytes) {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored an org-root statement",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome = error.outcome()
                    );
                }
            }
            crate::join_flow::DECISION_CONTROL if !history_only => {
                let device = header.statement.sender_device;
                if device != ctx.inner.device
                    && let Err(error) =
                        crate::join_flow::apply_decision(ctx, record.space, (sender, device), bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::org_handles::LOCAL_RENAME_CONTROL => {
                if let Err(error) =
                    crate::org_handles::receive_local(ctx, record.space, sender, bytes)
                {
                    return Ok(Some(void(error)?));
                }
            }
            crate::availability::CONTROL => {
                if let Err(error) = crate::availability::receive(ctx, record.space, bytes) {
                    return Ok(Some(void(error)?));
                }
            }
            // Also from a stale bundle: the later decision holds, whichever arrives first.
            crate::blocks::CONTROL | crate::blocks::CHANGES_CONTROL if !own => {
                let heard = crate::blocks::receive(ctx, record, sender, name, bytes);
                if let Err(outcome) = receive::verdict(heard)? {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored a word on blocks",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome
                    );
                }
            }
            // What fits a commitment in the journal fits it whenever it is read.
            crate::openings::CONTROL if !own => {
                let heard = crate::openings::receive(ctx, record, sender, bytes);
                if let Err(outcome) = receive::verdict(heard)? {
                    note!(
                        Info,
                        Step::Reception,
                        "ignored a word on consent statements",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome
                    );
                }
            }
            // A withdrawal's authority is its release signature and it only ever refuses more,
            // so one read from history applies as a live one does (§23.4).
            crate::withdrawal::CONTROL => {
                if let Err(error) = crate::withdrawal::receive(ctx, bytes) {
                    return Ok(Some(void(error)?));
                }
            }
            // What the Add it precedes is checked against: a commit applies from history too.
            space::ADMISSION_CONTROL => {
                if let Err(error) = space::record_admission_data(
                    ctx,
                    record.space,
                    header.statement.sender_device,
                    (annotation.statement.seq, at),
                    bytes,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            LOCATOR_KEY_CONTROL if locators_enabled(ctx.tx)? => {
                // Every key is kept; a key becomes the one new locators use when it is the
                // space's first, or a `space:admin` holder rotated to it (§6.12).
                let first = current_locator_key(ctx.tx, record.space)?.is_none();
                let rotation = record.policy.holds_at(sender, "space:admin", at);
                record_locator_key(ctx.tx, record.space, bytes, first || rotation)?;
            }
            EARLIER_LOCATOR_KEYS_CONTROL if locators_enabled(ctx.tx)? => {
                let (keys, []) = bytes.as_chunks::<EARLIER_KEY>() else {
                    return Err(Outcome::Malformed.into());
                };
                for key in keys {
                    let (id, key) = key.split_at(16);
                    let id = LocatorKeyId(crate::store::exact(id, "locator key ID")?);
                    let key = Zeroizing::new(crate::store::exact(key, "locator key")?);
                    keep_locator_key(ctx.tx, record.space, id, &key, false)?;
                }
            }
            crate::request_lifecycle::CONTROL if !history_only => {
                if let Err(error) = crate::request_lifecycle::receive(
                    ctx,
                    &header.statement,
                    sender,
                    bytes,
                    annotation.statement.delivered_at,
                ) {
                    return Ok(Some(void(error)?));
                }
            }
            crate::approval::CEREMONY_CONTROL if !history_only => {
                crate::approval::record_ceremony(
                    ctx,
                    record.space,
                    sender,
                    header.statement.sender_device,
                    bytes,
                )?;
            }
            MENTION_RESULT_CONTROL => {
                crate::mention::record_report(ctx, record.space, sender, bytes)?;
            }
            // This principal's own changes are written when made, so a late copy never
            // overwrites a newer choice.
            SUBSCRIPTION_CONTROL if !own && !history_only => {
                let (thread, subscribed): (ThreadId, bool) = rtk_codec::from_slice(bytes)?;
                ctx.tx.put(
                    kind::THREAD_SUBSCRIPTION,
                    &subscription_key(record.space, thread, sender),
                    &subscribed,
                )?;
            }
            SUBSCRIPTION_OFFER_CONTROL if !own && !history_only => {
                let thread: ThreadId = rtk_codec::from_slice(bytes)?;
                let me = ctx.principal()?;
                let to_me = matches!(&header.statement.audience,
                    Audience::Principals(principals) if principals.contains(&me));
                if to_me && !subscribed(ctx.tx, record.space, thread, me)? {
                    ctx.tx.put(
                        kind::SUBSCRIPTION_OFFER,
                        &space::thread_key(record.space, thread),
                        &(sender, message),
                    )?;
                }
            }
            crate::effect::RECONCILIATION_CONTROL if !history_only => {
                // A resolution that does not verify is not one; the message stays history.
                if let Err(error) = crate::effect::record_reconciliation(ctx, record.space, bytes) {
                    let outcome = void(error)?;
                    note!(
                        Info,
                        Step::Reception,
                        "ignored a reconciliation",
                        space = message.space,
                        seq = message.seq,
                        sender,
                        outcome
                    );
                }
            }
            _ => {}
        },
        Payload::Checkpoint(checkpoint) if !history_only => {
            crate::verification::observe(
                ctx,
                rtk_kt::ComparisonArtifacts {
                    checkpoint: checkpoint.clone(),
                    kt_checkpoint: crate::verification::note_for(
                        ctx,
                        crate::facts::signed_by(ctx.tx, checkpoint.statement.signer, checkpoint)?,
                    )?,
                },
                Some(at),
            )?;
        }
        Payload::Control(ControlPayload::Attempt(attempt)) if !history_only => {
            // The executor's sealed attempt copy (§10.3): non-authoritative, but what a
            // replacement executor consults when the journal is in doubt.
            crate::effect::receive_attempt_copy(
                ctx,
                record.space,
                (sender, header.statement.sender_device),
                attempt,
            )?;
        }
        Payload::Control(ControlPayload::OutcomeDetails { attempt_id, .. }) => {
            // By sender, so that nobody else's message takes the place of the executor's.
            let device = header.statement.sender_device;
            let sender = crate::chain::slot(ctx.tx, record.space, sender, device)?;
            ctx.tx.put(
                kind::OUTCOME_DETAILS,
                &crate::effect::details_key(*attempt_id, sender),
                &message,
            )?;
        }
        Payload::DefectReport(_) if own && !history_only => {
            crate::reputation::defect_reported(ctx, message, &header.statement.audience)?;
        }
        Payload::State(write) => {
            if let Err(outcome) =
                receive::verdict(crate::withdrawal::require_named(ctx.tx, "register"))?
            {
                return Ok(own.then_some(outcome));
            }
            let key = register_key(record.space, &write.register);
            let mut log = register_log(ctx.tx, &key)?;
            let mut register = register_state(&log, &write.register);
            // Expiry does not depend on whether somebody read the register
            // between the deadline and this conditional write.
            while let Some(prior) = register.current()
                && let Some(held) = receive::message(ctx.tx, record.space, prior.seq)?
                && let Err(Outcome::TargetBurned) =
                    crate::dispatch::retention_gate(ctx, held.reference())?
            {
                register.burn(prior.seq)?;
                log = register_log(ctx.tx, &key)?;
            }
            let mut head = inherited_head(ctx, record.space, &key)?
                .max(register.current().map(|current| current.seq));
            let mut unseen = false;
            if let Some(base) = write.if_seq {
                if base < message.seq && Some(base) > head && possible_base(ctx, record, base, at)?
                {
                    head = Some(base);
                    unseen = true;
                } else if Some(base) == head {
                    unseen = ctx.tx.exists(UNSEEN, &seq_key(record.space, base))?;
                }
            }
            if let Some(seq) = head
                && register.current().is_none_or(|current| seq > current.seq)
            {
                // A comparison base only. Never persist or expose a synthetic value.
                register = Register::new(&write.register);
                register
                    .write(seq, Vec::new(), None)
                    .map_err(|err| err.outcome())?;
            }
            let entitled = record
                .policy
                .may_write_register(&write.register, sender, at);
            let prior = register.current().map(|value| value.seq);
            let result = register.apply(
                message.seq,
                write.clone(),
                if entitled {
                    Ok(())
                } else {
                    Err(Outcome::PolicyDenied)
                },
            );
            if let Err(error) = result {
                return Ok(own.then(|| error.outcome()));
            }
            if unseen {
                ctx.tx
                    .put(UNSEEN, &seq_key(record.space, message.seq), &())?;
                rtk_env::log::note!(
                    Change,
                    rtk_env::log::Step::Message,
                    "conditional register write rests on an unseen base",
                    from = false,
                    to = true,
                    space = record.space,
                    seq = message.seq
                );
            }
            log.writes.push((message.seq, write.clone(), false));
            let mode: rtk_delivery::RegisterHistory = ctx
                .tx
                .get(
                    crate::coordination::HISTORY,
                    &rtk_codec::to_vec(&(record.space, &write.register))?,
                )?
                .unwrap_or(rtk_delivery::RegisterHistory::All);
            if let (rtk_delivery::RegisterHistory::LatestOnly(trigger), Some(seq)) = (mode, prior) {
                // Each acknowledgment waits independently. Only verified evidence
                // supplies a deadline, even if this replacement itself burns first.
                match trigger {
                    BurnTrigger::AfterAck => ctx.tx.put(
                        crate::acknowledgment::REPLACED,
                        &seq_key(record.space, message.seq),
                        &seq,
                    )?,
                    BurnTrigger::AtTime { at } => retire_by(ctx, seq, message, at)?,
                    BurnTrigger::AfterDuration { after } => retire_by(
                        ctx,
                        seq,
                        message,
                        annotation.statement.delivered_at.saturating_add(after),
                    )?,
                    _ => return Err(Outcome::PolicyDenied.into()),
                }
            }
            ctx.tx.put(kind::REGISTER, &key, &log)?;
            ctx.tx.put(
                kind::REGISTER_INDEX,
                &seq_key(record.space, message.seq),
                &write.register,
            )?;
        }
        Payload::Text(TextPayload {
            supersedes: Some(target),
            ..
        }) => {
            // An edit supersedes only its author's own text message (§6.5, §6.10).
            if target.space == record.space
                && let Some(mut held) = receive::message(ctx.tx, target.space, target.seq)?
                && held.reference() == *target
                && held.sender == sender
                && held.header.statement.kind == Kind::Text
                && target.seq < message.seq
            {
                // Concurrent edits can name any earlier version. Append to the
                // sequenced tail, keeping the signed target in the body (§6.10).
                let root = edit_root(ctx.tx, *target)?;
                let key = seq_key(record.space, root);
                if let Some(tail) = ctx.tx.get::<Seq>(EDIT_TAIL, &key)? {
                    if tail >= message.seq {
                        return Ok(None);
                    }
                    held =
                        ctx.tx
                            .require(kind::MESSAGE, &seq_key(record.space, tail), "edit tail")?;
                }
                let previous = held.reference().seq;
                held.superseded_by = Some(message.seq);
                ctx.tx
                    .put(kind::MESSAGE, &seq_key(record.space, previous), &held)?;
                ctx.tx
                    .put(EDIT_ROOT, &seq_key(record.space, message.seq), &root)?;
                ctx.tx.put(EDIT_TAIL, &key, &message.seq)?;
            } else if target.space == record.space
                && target.seq < record.joined_at
                && receive::message(ctx.tx, target.space, target.seq)?.is_none()
            {
                // What this member can read of that time is in its archive (§7.3).
                ctx.tx.put(
                    EDIT_OF_ARCHIVED,
                    &archived_edit(*target, sender),
                    &message.seq,
                )?;
            }
        }
        Payload::Request(request) => {
            if let Err(error) =
                crate::request::record(ctx.tx, annotation, header, sender, request, history_only)
            {
                // A request ID already held for another message is a conflicting identity:
                // the first stands and this one is not executable.
                let outcome = void(error)?;
                note!(
                    Refused,
                    Step::Reception,
                    "refused a conflicting request identity",
                    space = message.space,
                    seq = message.seq,
                    sender,
                    request = header.statement.request_id,
                    outcome
                );
                return Ok(own.then_some(outcome));
            }
            let held_request =
                crate::request::require(ctx.tx, record.space, header.statement.request_id)?;
            crate::safety::record_request(ctx, &held_request, &body.lineage.parent_constraints)?;
            crate::handling::enqueue(ctx, &held_request)?;
            if let Some(key) = &body.effect_key
                && !history_only
            {
                ctx.tx.put_with_secret(
                    kind::EFFECT_KEY,
                    &crate::request::key(record.space, header.statement.request_id),
                    &message,
                    Some(key.expose_secret()),
                )?;
            }
        }
        Payload::Result(result) if !history_only => {
            crate::request::close(
                ctx,
                &header.statement,
                result,
                (message, sender),
                annotation.statement.delivered_at,
            )?;
        }
        Payload::ApprovalRequest(ask) if !history_only => {
            crate::bridge_approval::record_ask(ctx.tx, record.space, message, sender, ask)?;
        }
        Payload::Approval(approval) if !history_only => {
            crate::approval::record(
                ctx.tx,
                record.space,
                message,
                header.statement.sender_device,
                sender,
                approval,
            )?;
        }
        Payload::Reaction(reaction) => {
            // Reactions coalesce per principal and carry no authority (§6.9).
            let mut key = reaction_key(reaction.target);
            key.extend_from_slice(sender.as_bytes());
            if receive::message(ctx.tx, reaction.target.space, reaction.target.seq)?
                .is_none_or(|held| held.status != MessageStatus::Burned)
                && ctx
                    .tx
                    .get::<(Seq, ReactionToken)>(kind::REACTION, &key)?
                    .is_none_or(|(seq, _)| seq < message.seq)
            {
                ctx.tx
                    .put(kind::REACTION, &key, &(message.seq, reaction.token))?;
            }
        }
        Payload::Notice(notice) => {
            let allowed = may_post(&record.policy, sender, notice, at);
            if notice.safety && !allowed {
                return Ok(Some(Outcome::PolicyDenied));
            }
            match notice.supersedes {
                // A cancellation: only by the notice's author or a holder of `space:admin`.
                Some(target) if target.space == record.space => {
                    let key = seq_key(target.space, target.seq);
                    if let Some(mut pinned) = ctx.tx.get::<NoticeRecord>(kind::NOTICE, &key)?
                        && pinned.message == target
                        && (pinned.author == sender
                            || record.policy.holds_at(sender, "space:admin", at))
                    {
                        pinned.cancelled = true;
                        ctx.tx.put(kind::NOTICE, &key, &pinned)?;
                        ctx.tx
                            .put(kind::TOOK_EFFECT, &seq_key(record.space, message.seq), &())?;
                        // Cancellation is encoded by an empty payload, independent of clock skew.
                        if !notice.text.is_empty() && allowed {
                            keep_notice(ctx.tx, message, sender, notice)?;
                        }
                    }
                }
                Some(_) => {}
                None if allowed => {
                    keep_notice(ctx.tx, message, sender, notice)?;
                }
                None => {}
            }
        }
        // Progress renews its sender's claim; its note stays in the message alone.
        Payload::Progress(_) if !history_only => {
            if header
                .statement
                .claimed_state_change
                .is_some_and(|change| change.is_claim())
            {
                crate::quorum::touch(ctx);
            }
            crate::request::apply_claim(
                ctx,
                &header.statement,
                sender,
                annotation.statement.delivered_at,
            )?;
        }
        _ => {}
    }
    if !header.statement.burn_class.is_per_principal() {
        crate::search::index(ctx.tx, message, body)?;
    }
    Ok(None)
}

/// Whether this endpoint's principal is in a message's audience (§6.3): named in an explicit
/// audience, or subscribed to the message's thread.
pub(crate) fn addressed(
    tx: &Tx<'_>,
    record: &SpaceRecord,
    header: &rtk_proto::PublicHeader,
    me: PrincipalId,
) -> Result<bool> {
    Ok(match &header.audience {
        Audience::Principals(principals) => principals.contains(&me),
        Audience::ThreadSubscribers => subscribed(tx, record.space, header.thread, me)?,
    })
}

pub(crate) fn reaction_key(target: MessageRef) -> Vec<u8> {
    let mut key = seq_key(target.space, target.seq);
    key.extend_from_slice(target.header_digest.as_bytes());
    key
}

fn subscription_key(space: SpaceId, thread: ThreadId, principal: PrincipalId) -> Vec<u8> {
    let mut key = space::thread_key(space, thread);
    key.extend_from_slice(principal.as_bytes());
    key
}

/// Whether a member subscribes to a thread. Every member subscribes to every thread until it
/// unsubscribes (§6.1: a thread is a subscription scope, not a read boundary).
pub(crate) fn subscribed(
    tx: &Tx<'_>,
    space: SpaceId,
    thread: ThreadId,
    principal: PrincipalId,
) -> Result<bool> {
    Ok(tx
        .get::<bool>(
            kind::THREAD_SUBSCRIPTION,
            &subscription_key(space, thread, principal),
        )?
        .unwrap_or(true))
}

/// The approval statement this endpoint signs for `request` (§6.9). Requires `approval:sign`.
fn approval_statement(
    ctx: &Ctx<'_>,
    request: &ApprovalRequest,
    decision: ApprovalDecision,
    expiry: Timestamp,
) -> Result<Approval> {
    let record = space::load(ctx.tx, request.space)?;
    let principal = ctx.principal()?;
    if !record.policy.holds_at(principal, "approval:sign", ctx.now) {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    Ok(Approval {
        space_id: request.space,
        policy_generation: record.policy.generation,
        op_id: request.op.clone(),
        op_digest: rtk_proto::operation_digest(&request.op, &request.args)?,
        args_digest: rtk_proto::args_digest(&request.args)?,
        scope_digest: request.scope.digest()?,
        request_id: request.request,
        request_generation: request.request_generation,
        approver_principal: principal,
        decision,
        not_before: ctx.now,
        expiry,
    })
}

/// The human's decision on `request`, as a ceremony shows it.
pub(crate) fn human_approval(
    ctx: &Ctx<'_>,
    request: &ApprovalRequest,
    decision: ApprovalDecision,
    expiry: Timestamp,
) -> Result<crate::ceremony::HumanApprovalDecision> {
    Ok(crate::ceremony::HumanApprovalDecision {
        approval: approval_statement(ctx, request, decision, expiry)?,
        schema: ctx.inner.registry.resolve(&request.op).args_schema_id,
        args: request.args.clone(),
        scope: request.scope.clone(),
    })
}

fn record_locator_key(tx: &Tx<'_>, space: SpaceId, bytes: &[u8], current: bool) -> Result<()> {
    let (id, key): (LocatorKeyId, [u8; 32]) = rtk_codec::from_slice(bytes)?;
    keep_locator_key(tx, space, id, &Zeroizing::new(key), current)
}

fn keep_locator_key(
    tx: &Tx<'_>,
    space: SpaceId,
    id: LocatorKeyId,
    key: &Zeroizing<[u8; 32]>,
    current: bool,
) -> Result<()> {
    let mut storage_key = space.as_bytes().to_vec();
    storage_key.extend_from_slice(&id.0);
    let keep = |at: &[u8], key: &[u8]| tx.put_with_secret(kind::LOCATOR_KEY, at, &id, Some(key));
    // Members keep every locator key the space has had (append-only, §6.12). Any member can send
    // another key under an ID that is in use, and a newcomer can't tell which one came first. It
    // keeps both, and only the right one opens a locator.
    match tx.get_secret(kind::LOCATOR_KEY, &storage_key)? {
        None => keep(&storage_key, key.as_slice())?,
        Some(held) if held.as_slice() == key.as_slice() => {}
        Some(held) => {
            let further = |key: &[u8]| [storage_key.as_slice(), &rtk_crypto::sha256(key)].concat();
            if current {
                keep(&further(&held), &held)?;
                keep(&storage_key, key.as_slice())?;
            } else {
                keep(&further(key.as_slice()), key.as_slice())?;
            }
        }
    }
    if current {
        tx.put(kind::LOCATOR_CURRENT, space.as_bytes(), &id)?;
    }
    Ok(())
}

/// The derived reply depth: the claimed depth checked against held ancestors (§6.7 rule 6).
/// A reply's verified structure here (§6.7 rules 4 and 8).
pub(crate) fn reply_meta(tx: &Tx<'_>, reply: MessageRef, body: &SealedBody) -> Result<ReplyMeta> {
    let Some(target) = body.reply_to else {
        return Ok(ReplyMeta {
            cross_thread: false,
            depth: 0,
            depth_verified: true,
        });
    };
    let thread =
        receive::message(tx, reply.space, reply.seq)?.map(|held| held.header.statement.thread);
    let cross_thread = receive::message(tx, target.space, target.seq)?
        .filter(|held| held.reference() == target)
        .is_some_and(|held| Some(held.header.statement.thread) != thread);
    let derived = derived_depth(tx, body.reply_depth, Some(target))?;
    Ok(ReplyMeta {
        cross_thread,
        depth: derived.depth,
        depth_verified: derived.verified,
    })
}

pub(crate) const VERIFIED_DEPTH: &str = "reply-verified-depth";

fn derived_depth(
    tx: &Tx<'_>,
    claimed: u32,
    parent: Option<MessageRef>,
) -> Result<rtk_wake::ReplyDepth> {
    if let Some(target) = parent
        && let Some(depth) = tx.get::<u32>(VERIFIED_DEPTH, &seq_key(target.space, target.seq))?
        && receive::message(tx, target.space, target.seq)?
            .is_some_and(|held| held.reference() == target && held.has_content())
    {
        return Ok(rtk_wake::ReplyDepth {
            depth: claimed.max(depth.saturating_add(1)),
            verified: true,
        });
    }
    rtk_wake::reply_depth(claimed, parent, |target| {
        let Some(held) = receive::message(tx, target.space, target.seq)? else {
            return Ok(None);
        };
        if held.reference() != target {
            return Ok(None);
        }
        let Some(plaintext) = receive::message_body(tx, target.space, target.seq)? else {
            return Ok(None);
        };
        Ok(Some((
            held.reference(),
            crate::store::stored_body(&plaintext)?.reply_to,
        )))
    })
}

/// When something made now from the message `held` ends at the latest, and how long it is kept at
/// least: as the message itself, by the clock that began when that was sequenced (§8.8).
pub(crate) fn limits_of(
    ctx: &Ctx<'_>,
    space: &SpaceRecord,
    held: &receive::MessageRecord,
) -> Result<(rtk_proto::HeaderBurnClass, rtk_types::RetentionClass)> {
    // This device's clock may run behind the sequencer's.
    let now = ctx.now.max(held.annotation.statement.delivered_at);
    let (triggers, retention) = rtk_retention::derivatives::inherit(
        &[crate::space_management::source_class(ctx.tx, space, held)?],
        now,
    )?;
    let mut triggers = triggers.triggers().to_vec();
    if let Some(ceiling) = retention.ceiling() {
        triggers.push(rtk_types::BurnTrigger::AtTime {
            at: now.checked_add(ceiling).ok_or(Outcome::Malformed)?,
        });
    }
    let burn = rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(triggers),
        hide_until_floor: false,
    };
    Ok((burn, retention))
}

/// Prepare a managed quote through the same checks for every composition surface
/// (PRD §6.7, §8.8). Absolute deadlines prevent an outbox wait from renewing its source.
pub(crate) fn prepare_quote(ctx: &mut Ctx<'_>, compose: &mut Compose) -> Result<()> {
    let Some(quote) = &compose.quote else {
        return Ok(());
    };
    let target = compose.reply_to.ok_or(Outcome::HeaderMismatch)?;
    if target.space != compose.space {
        return Err(Outcome::HeaderMismatch.into());
    }
    let held = receive::message(ctx.tx, target.space, target.seq)?
        .filter(|held| held.reference() == target && held.has_content())
        .ok_or(SdkError::Outcome(Outcome::TargetUnavailable))?;
    if let Err(outcome) = crate::dispatch::retention_gate(ctx, target)? {
        return Err(outcome.into());
    }
    let body = crate::receive::held_body(ctx.tx, &held)?;
    let member = match (&body.payload, &quote.excerpt) {
        (Payload::Text(text), Excerpt::Text(excerpt)) => text.text.contains(excerpt),
        (Payload::Secret(secret), Excerpt::SecretHandle(handle)) => secret.handle.id() == *handle,
        _ => false,
    };
    if !member
        || quote.excerpt_digest != rtk_retention::derivatives::excerpt_digest(&quote.excerpt)?
    {
        return Err(Outcome::QuoteNotInTarget.into());
    }
    crate::derivation::quote_consent(ctx, target, held.sender, &body)?;
    let policy = space::load(ctx.tx, compose.space)?;
    let (inherited, retention) = limits_of(ctx, &policy, &held)?;
    let default = crate::request_close::without_request(crate::space_management::default_burn(
        ctx.tx,
        &policy,
        compose.thread,
    )?);
    let requested = compose.burn.as_ref().unwrap_or(&default);
    compose.burn = Some(rtk_retention::policy::tighten(requested, &inherited));
    compose.inherited = inherited.triggers;
    compose.retention = Some(rtk_retention::policy::tighten_retention(
        compose.retention.unwrap_or(retention),
        retention,
    )?);
    Ok(())
}

/// Check a reply before it is queued and return the depth it claims (§6.7 rules 2, 3 and 6):
/// its target is a message of the same space that this endpoint holds, its depth is one more
/// than the chain it answers, and an automatic reply stops where rule 6 stops it.
pub(crate) fn prepare_reply(ctx: &mut Ctx<'_>, compose: &Compose) -> Result<u32> {
    if let Payload::Text(TextPayload {
        supersedes: Some(original),
        ..
    }) = &compose.payload
    {
        return prepare_edit(ctx, *original, compose);
    }
    let Some(target) = compose.reply_to else {
        return if compose.automatic.is_some() {
            Err(Outcome::Malformed.into())
        } else {
            Ok(0)
        };
    };
    if target.space != compose.space {
        return Err(Outcome::HeaderMismatch.into());
    }
    let held = receive::message(ctx.tx, target.space, target.seq)?
        .filter(|held| held.reference() == target)
        .ok_or(SdkError::Outcome(Outcome::DependencyMissing))?;
    if held.status == MessageStatus::Burned {
        return Err(Outcome::TargetBurned.into());
    }
    if !held.has_content() {
        return Err(Outcome::NotVisible.into());
    }
    let chain = chain_of(ctx.tx, target)?;
    let automatic = match compose.automatic {
        Some(stated) => stated,
        None => replies_automatically(ctx, held.sender)?,
    };
    if automatic {
        automatic_reply(ctx, &held, chain)?;
    } else {
        directed(ctx, target)?;
    }
    Ok(chain.depth.saturating_add(1))
}

/// How deep in its chain a held message stands, whose text may be gone.
fn chain_of(tx: &Tx<'_>, message: MessageRef) -> Result<rtk_wake::ReplyDepth> {
    match receive::message_body(tx, message.space, message.seq)? {
        Some(plaintext) => {
            let body = crate::store::stored_body(&plaintext)?;
            derived_depth(tx, body.reply_depth, body.reply_to)
        }
        None => Ok(rtk_wake::ReplyDepth {
            depth: 0,
            verified: false,
        }),
    }
}

const EDIT_ROOT: &str = "edit-root";
const EDIT_TAIL: &str = "edit-tail";
/// A member's latest edit that names a message from before this device joined, by
/// `space ‖ seq ‖ editor`: whether the editor wrote that message shows once it is opened.
const EDIT_OF_ARCHIVED: &str = "edit-of-archived";

fn archived_edit(target: MessageRef, editor: PrincipalId) -> Vec<u8> {
    [&seq_key(target.space, target.seq)[..], editor.as_bytes()].concat()
}

fn edit_root(tx: &Tx<'_>, message: MessageRef) -> Result<Seq> {
    Ok(tx
        .get(EDIT_ROOT, &seq_key(message.space, message.seq))?
        .unwrap_or(message.seq))
}

/// The message at `seq` and the edits that replaced it, oldest first.
fn versions(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Vec<receive::MessageRecord>> {
    /// More edits in a row than this are not followed.
    const MOST: usize = 64;
    let mut versions = Vec::new();
    let mut next = Some(seq);
    while let Some(seq) = next.filter(|_| versions.len() < MOST) {
        let Some(held) = receive::message(tx, space, seq)? else {
            break;
        };
        // A later message replaces an earlier one, so this ends.
        next = held.superseded_by.filter(|later| *later > seq);
        versions.push(held);
    }
    Ok(versions)
}

/// The depth an edit claims (§6.7 rule 6). It stands where the message it replaces does, unless
/// another member has answered that message since, or edited what it answers: the edit then
/// answers them, and two agents that edit what they said in turn stop like two that reply. As
/// for a reply, `automatic` is what its sender says, and one that a person asked for is not
/// stopped.
fn prepare_edit(ctx: &mut Ctx<'_>, original: MessageRef, compose: &Compose) -> Result<u32> {
    let automatic = compose.automatic;
    let body = receive::message_body(ctx.tx, original.space, original.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let answers = crate::store::stored_body(&body)?.reply_to;
    // Editing an existing reply may preserve a since-burned target, never add a new one.
    if answers != compose.reply_to || original.space != compose.space {
        return Err(Outcome::HeaderMismatch.into());
    }
    let mine = versions(ctx.tx, original.space, original.seq)?;
    let mut depth = 0;
    let mut heard: Vec<_> = answers.into_iter().collect();
    for version in &mine {
        let message = version.reference();
        depth = depth.max(chain_of(ctx.tx, message)?.depth);
        let key = seq_key(message.space, message.seq);
        heard.extend(ctx.tx.get::<MessageRef>(kind::ANSWERED, &key)?);
    }
    let last = mine
        .last()
        .map_or(original.seq, |held| held.reference().seq);
    let mut newest: Option<receive::MessageRecord> = None;
    for message in heard {
        if let Some(held) = versions(ctx.tx, message.space, message.seq)?.pop()
            && held.reference().seq > last
            && newest
                .as_ref()
                .is_none_or(|newest| newest.reference().seq < held.reference().seq)
        {
            newest = Some(held);
        }
    }
    if let Some(held) = newest
        && (automatic == Some(true) || replies_automatically(ctx, held.sender)?)
    {
        let chain = chain_of(ctx.tx, held.reference())?;
        if automatic != Some(false) {
            automatic_reply(ctx, &held, chain)?;
        } else {
            directed(ctx, held.reference())?;
        }
        depth = depth.max(chain.depth.saturating_add(1));
    }
    Ok(depth)
}

/// What a reply is when its sender does not say. An agent answers on its own, so its reply is
/// automatic unless it answers a human: two agents that answer each other then stop, whatever
/// started them, and a person can talk with an agent for as long as they like.
fn replies_automatically(ctx: &mut Ctx<'_>, author: PrincipalId) -> Result<bool> {
    use rtk_proto::PrincipalKind::{Agent, ExtensionHost, Human};
    let agent = ctx.delegate.is_some()
        || matches!(
            ctx.identity()?.credential.statement.kind,
            Agent | ExtensionHost
        );
    Ok(agent
        && crate::facts::load(ctx.tx, author)?
            .is_none_or(|facts| facts.credential.statement.kind != Human))
}

const REVIEWS: &str = "controller-reply-reviews";
const REVIEW_ORDER: &[u8] = b"controller-reply-order";

fn reviews(ctx: &Ctx<'_>) -> Result<Vec<MessageRef>> {
    let mut rows = ctx.tx.scan::<(u64, MessageRef)>(REVIEWS, &[])?;
    rows.sort_unstable_by_key(|(_, (order, _))| *order);
    Ok(rows.into_iter().map(|(_, (_, target))| target).collect())
}

pub(crate) fn ask_controller(ctx: &Ctx<'_>, target: MessageRef) -> Result<()> {
    let key = rtk_codec::to_vec(&target)?;
    if ctx.tx.exists(REVIEWS, &key)?
        || !receive::message(ctx.tx, target.space, target.seq)?
            .is_some_and(|held| held.reference() == target && held.has_content())
    {
        return Ok(());
    }
    let order = ctx
        .tx
        .get::<u64>(kind::SINGLETON, REVIEW_ORDER)?
        .unwrap_or_default()
        .saturating_add(1);
    ctx.tx.put(kind::SINGLETON, REVIEW_ORDER, &order)?;
    ctx.tx.put(REVIEWS, &key, &(order, target))
}

pub(crate) fn directed(ctx: &Ctx<'_>, target: MessageRef) -> Result<()> {
    if ctx.preview.is_none() {
        ctx.tx.delete(REVIEWS, &rtk_codec::to_vec(&target)?)?;
    }
    Ok(())
}

/// §6.7 rule 6 and §25 C1: automatic replies stop at the depth cap, and in a chain whose depth
/// cannot be verified each sender gets a few in each thread and window. Past either the agent
/// asks its controller. The count is kept in the transaction that queues the reply, so only a
/// reply that is queued counts.
fn automatic_reply(
    ctx: &mut Ctx<'_>,
    target: &receive::MessageRecord,
    chain: rtk_wake::ReplyDepth,
) -> Result<()> {
    let limits = ctx.operational()?;
    rtk_wake::check_auto_reply_depth(u64::from(chain.depth), None, limits.max_auto_reply_depth)
        .map_err(|_| SdkError::ReplyStopped(target.reference()))?;
    if chain.verified {
        return Ok(());
    }
    let header = &target.header.statement;
    let mut key = header.space.as_bytes().to_vec();
    key.extend_from_slice(target.sender.as_bytes());
    key.extend_from_slice(header.thread.as_bytes());
    let budget = limits.unverified_depth_auto_replies;
    let mut times: Vec<Timestamp> = ctx.tx.get(kind::AUTO_REPLY, &key)?.unwrap_or_default();
    times.retain(|at| ctx.now.saturating_since(*at) < budget.per);
    if times.len() as u64 >= budget.count {
        return Err(SdkError::ReplyStopped(target.reference()));
    }
    if ctx.preview.is_some() {
        return Ok(());
    }
    times.push(ctx.now);
    ctx.tx.put(kind::AUTO_REPLY, &key, &times)
}

impl Endpoint {
    /// Latest automatic reply awaiting the local controller's direction (§6.7).
    pub async fn reply_review(&self) -> Result<Option<MessageRef>> {
        Ok(self.reply_reviews().await?.pop())
    }

    /// Distinct stopped chains waiting for direction, oldest first.
    pub async fn reply_reviews(&self) -> Result<Vec<MessageRef>> {
        self.run(|ctx| reviews(ctx)).await
    }

    /// Configure this principal's consent manifest and operator allow-lists (§12.9, F3). A
    /// later manifest must narrow the previous one; loosening needs a controller statement.
    pub async fn configure_consent(
        &self,
        manifest: Option<ConsentManifest>,
        policy: Option<AgentConsentPolicy>,
    ) -> Result<()> {
        self.run_changed(move |ctx| {
            let principal = ctx.principal()?;
            let (old, _) = consent_config(ctx.tx)?;
            crate::consent::changing(ctx)?;
            if let Some(new) = &manifest {
                if new.principal != principal {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
                }
                if old.is_none()
                    && ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Agent
                    && new.rules.iter().any(|rule| {
                        rule.bridge().is_some()
                            && rule.decision() == rtk_proto::ConsentDecision::Allow
                    })
                {
                    return Err(Outcome::SeparationRequired.into());
                }
                if old.is_some() {
                    crate::governance::install_narrowing(ctx, new)?;
                    crate::blocks::tell(ctx, None)?;
                } else {
                    ctx.tx.put(kind::SINGLETON, CONSENT, new)?;
                }
            }
            if let Some(policy) = &policy {
                ctx.tx.put(kind::SINGLETON, AGENT_POLICY, policy)?;
            }
            Ok(())
        })
        .await
    }

    /// Send a text message: injected at recipients as untrusted data, never as authority.
    pub async fn send_text(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
    ) -> Result<OutboxId> {
        self.send_derived(space, thread, text, Vec::new()).await
    }

    /// Send a text message made from `sources` (§14.8), which its lineage names. It says of its author's
    /// decision only what that refuses: these are others' words too, so an opt-in to a bridge does not
    /// carry them across.
    pub async fn send_derived(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
        sources: Vec<MessageRef>,
    ) -> Result<OutboxId> {
        let mut compose = Compose::new(
            space,
            thread,
            Payload::Text(TextPayload {
                text,
                supersedes: None,
            }),
        );
        compose.derived_from.extend(sources);
        self.send(compose).await
    }

    /// Reply to a message in the same space (§6.7), quoting `excerpt` from it when given. The
    /// quote is checked here against the held target. A quoting reply's header takes the target's burn class so it is never weaker.
    pub async fn reply(
        &self,
        target: MessageRef,
        thread: ThreadId,
        text: String,
        excerpt: Option<String>,
    ) -> Result<OutboxId> {
        self.reply_stating(target, thread, text, excerpt, None)
            .await
    }

    /// [`reply`](Self::reply), with whether it is automatic where the caller says so (§6.7 rule 6).
    pub(crate) async fn reply_stating(
        &self,
        target: MessageRef,
        thread: ThreadId,
        text: String,
        excerpt: Option<String>,
        automatic: Option<bool>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let held = receive::message(ctx.tx, target.space, target.seq)?
                .filter(|held| held.reference() == target)
                .ok_or(SdkError::Outcome(Outcome::DependencyMissing))?;
            if held.status == MessageStatus::Burned {
                return Ok(Err(Outcome::TargetBurned));
            }
            // The target's retention decision now: an elapsed trigger burns it here first.
            if held.has_content()
                && let Err(outcome) = crate::dispatch::retention_gate(ctx, target)?
            {
                return Ok(Err(outcome));
            }
            let mut compose = Compose::new(
                target.space,
                thread,
                Payload::Text(TextPayload {
                    text,
                    supersedes: None,
                }),
            );
            compose.reply_to = Some(target);
            compose.automatic = automatic;
            if let Some(excerpt) = excerpt {
                let body = receive::held_body(ctx.tx, &held)?;
                let excerpt = match &body.payload {
                    // A secret envelope is never quoted: only its handle.
                    Payload::Secret(secret) => Excerpt::SecretHandle(secret.handle.id()),
                    _ => Excerpt::Text(excerpt),
                };
                let excerpt_digest = rtk_retention::derivatives::excerpt_digest(&excerpt)?;
                compose.quote = Some(Quote {
                    excerpt,
                    excerpt_digest,
                });
            }
            outbox::queue(ctx, compose).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Resolve a held reply against its target (§6.7): resolved, target-unavailable,
    /// target-burned or target-mismatch, with the quote's rendering decided by `rtk-retention`.
    pub async fn reply_state(&self, reply: MessageRef) -> Result<ReplyState> {
        self.run_changed(move |ctx| {
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, reply)? {
                return Ok(Err(outcome));
            }
            reply_state(ctx, reply).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Edit a text message by superseding it (§6.5): only the author, only text. A typed
    /// request is never edited; a changed request is a new request.
    pub async fn edit(
        &self,
        target: MessageRef,
        thread: ThreadId,
        text: String,
    ) -> Result<OutboxId> {
        self.edit_submission(target, thread, text, None, None).await
    }

    /// Supersede text with a stable surface retry key, using the same author and retention
    /// checks as `edit`. `intent` hashes the full canonical surface request; `automatic` is as in
    /// [`Compose::automatic`].
    pub async fn edit_idempotent(
        &self,
        target: MessageRef,
        thread: ThreadId,
        text: String,
        automatic: Option<bool>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.edit_submission(target, thread, text, automatic, Some((key, intent)))
            .await
    }

    async fn edit_submission(
        &self,
        target: MessageRef,
        thread: ThreadId,
        text: String,
        automatic: Option<bool>,
        submission: Option<(RequestId, [u8; 32])>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let held = receive::message(ctx.tx, target.space, target.seq)?
                .filter(|held| held.reference() == target)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.sender != ctx.principal()? || held.header.statement.kind != Kind::Text {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, target)? {
                return Ok(Err(outcome));
            }
            let mut compose = Compose::new(
                target.space,
                thread,
                Payload::Text(TextPayload {
                    text,
                    supersedes: Some(target),
                }),
            );
            // An edit changes what the message says. When it burns, who gets it and what may be
            // made of it stay what its author chose, unless they decided for less since: its words are
            // new.
            let record = space::load(ctx.tx, target.space)?;
            let (mut burn, retention) = limits_of(ctx, &record, &held)?;
            let header = &held.header.statement;
            burn.hide_until_floor = header.burn_class.hide_until_floor;
            if crate::request_close::burns_with_request(header)
                && crate::request_close::known(ctx.tx, target.space, header.subject_request())?
            {
                compose.request = Some(RequestHeader {
                    request_id: header.subject_request(),
                    parent: None,
                    op_class: rtk_types::OpClass::Inform,
                    effect_class: None,
                    capability: None,
                    effect_key: None,
                });
            }
            compose.inherit(burn);
            compose.retention = Some(retention);
            compose.audience = header.audience.clone();
            let body = receive::held_body(ctx.tx, &held)?;
            compose.derivative_policy = body.derivative_policy;
            compose.reply_to = body.reply_to;
            compose.automatic = automatic;
            match submission {
                Some((key, intent)) => {
                    outbox::submit_idempotent(ctx, target.space, key, intent, |ctx| {
                        outbox::queue(ctx, compose)
                    })
                }
                None => outbox::queue(ctx, compose),
            }
            .map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// The later message that superseded `message`, if any.
    pub async fn superseded_by(&self, message: MessageRef) -> Result<Option<Seq>> {
        self.run(move |ctx| {
            Ok(receive::message(ctx.tx, message.space, message.seq)?.and_then(|m| m.superseded_by))
        })
        .await
    }

    /// Resolve a mention against the roster at the current epoch (§6.8): a principal outside
    /// it is `mention-unresolved`, plain text that never notifies and never admits.
    pub async fn resolve_mention(
        &self,
        space: SpaceId,
        target: PrincipalId,
    ) -> Result<MentionResult> {
        let info = self.space_info(space).await?;
        Ok(if info.members.contains(&target) {
            MentionResult::Valid
        } else {
            MentionResult::Unresolved
        })
    }

    /// Follow or stop following a thread (§6.1, §6.8). The change is this principal's at once
    /// and reaches every member as a control with the choice in its signed header. A message to the thread's subscribers is
    /// not addressed to an unsubscribed member, and a mention of it there is `valid, not
    /// delivered`. Either choice settles an open offer to subscribe.
    pub async fn set_subscription(
        &self,
        space: SpaceId,
        thread: ThreadId,
        subscribed: bool,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            space::require_sendable(&record)?;
            if !record.policy.holds_at(me, "read", ctx.now) {
                return Err(Outcome::PolicyDenied.into());
            }
            ctx.tx.put(
                kind::THREAD_SUBSCRIPTION,
                &subscription_key(space, thread, me),
                &subscribed,
            )?;
            ctx.tx
                .delete(kind::SUBSCRIPTION_OFFER, &space::thread_key(space, thread))?;
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: SUBSCRIPTION_CONTROL.into(),
                    body: rtk_codec::to_vec(&(thread, subscribed))?,
                }),
            );
            compose.state_change = Some((StateChange::Subscription(subscribed), Generation(0)));
            outbox::queue(ctx, compose)
        })
        .await
    }

    /// Offer a member who does not follow `thread` a subscription to it (§6.8): a separate
    /// act from the mention, sent to that member alone (the delivery audience grows by it).
    /// It is not a mention, and it grants nothing.
    pub async fn offer_subscription(
        &self,
        space: SpaceId,
        thread: ThreadId,
        principal: PrincipalId,
    ) -> Result<OutboxId> {
        let info = self.space_info(space).await?;
        if !info.members.contains(&principal) {
            return Err(SdkError::Outcome(Outcome::MentionUnresolved));
        }
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let mut compose = Compose::new(
                space,
                record.main_thread,
                Payload::Control(ControlPayload::Domain {
                    name: SUBSCRIPTION_OFFER_CONTROL.into(),
                    body: rtk_codec::to_vec(&thread)?,
                }),
            );
            compose.audience = Audience::Principals(BTreeSet::from([principal]));
            outbox::queue(ctx, compose)
        })
        .await
    }

    /// The open offers to subscribe to a thread of `space`, with who offered each.
    pub async fn subscription_offers(
        &self,
        space: SpaceId,
    ) -> Result<Vec<(ThreadId, PrincipalId)>> {
        self.run(move |ctx| {
            let offers: Vec<(Vec<u8>, (PrincipalId, MessageRef))> =
                ctx.tx.scan(kind::SUBSCRIPTION_OFFER, space.as_bytes())?;
            let mut open = Vec::new();
            for (key, (offerer, _)) in offers {
                let thread: [u8; 16] = crate::store::exact(
                    key.get(16..32).unwrap_or_default(),
                    "subscription offer key",
                )?;
                open.push((ThreadId::from_bytes(thread), offerer));
            }
            Ok(open)
        })
        .await
    }

    /// Whether a reply's verified target is this one of this principal's own messages: the
    /// author's `replied-to` flag (§6.7), gone when the message burns.
    pub async fn replied_to(&self, message: MessageRef) -> Result<bool> {
        self.run(move |ctx| crate::dispatch::replied_to(ctx.tx, message))
            .await
    }

    /// Send text that mentions principals at the given byte ranges (§6.8). Mentions are sealed
    /// in the body and resolved against the roster at this epoch; one that does not resolve
    /// stays plain text and its result is `mention-unresolved`. A roster member who does not
    /// follow the thread is `valid, not delivered` (offer it a subscription with
    /// [`offer_subscription`](Self::offer_subscription)). A target whose consent blocks the
    /// mention reports `mention-unresolved` unless its denying rule opts into disclosure, through
    /// [`mention_results`](Self::mention_results). A mention never grants wake.
    pub async fn send_mentions(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
        mentions: Vec<(PrincipalId, u32, u32)>,
    ) -> Result<(OutboxId, Vec<MentionResult>)> {
        let info = self.space_info(space).await?;
        self.run_changed(move |ctx| {
            let mut sealed = Vec::new();
            let mut results = Vec::new();
            for (principal, start, end) in mentions {
                crate::mention::check_range(&text, start, end)?;
                if !info.members.contains(&principal) {
                    results.push(MentionResult::Unresolved);
                    continue;
                }
                sealed.push(Mention {
                    target: MentionTarget::Principal(principal),
                    start,
                    end,
                });
                results.push(if subscribed(ctx.tx, space, thread, principal)? {
                    MentionResult::Valid
                } else {
                    MentionResult::ValidNotDelivered
                });
            }
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Text(TextPayload {
                    text,
                    supersedes: None,
                }),
            );
            compose.mentions = sealed;
            Ok((outbox::queue(ctx, compose)?, results))
        })
        .await
    }

    /// Send a typed request (§6.4): the registry's classes go in the header, a fresh 256-bit
    /// `effect_key` in the sealed body for E2/E3 operations, the capability token in
    /// `capability_ref`, and the lineage (hop count, ancestry) from the parent this endpoint
    /// holds.
    pub async fn request(&self, spec: RequestSpec) -> Result<(OutboxId, RequestId)> {
        self.request_with_budget(spec, None).await
    }

    /// Submit a request with a caller-selected idempotency identity. Surface adapters use this
    /// when the API request carries its own `RequestId`; library callers that do not need that
    /// contract continue to use [`Self::request`], which generates a fresh id.
    pub async fn request_with_id(
        &self,
        spec: RequestSpec,
        request_id: RequestId,
    ) -> Result<(OutboxId, RequestId)> {
        self.run_changed(move |ctx| queue_request(ctx, spec, None, Some(request_id), false))
            .await
    }

    /// Claim the named budget in the header. A sender claim is not authority: every receiver
    /// requires the matching broker-signed reservation before validating this request.
    pub async fn request_with_budget(
        &self,
        spec: RequestSpec,
        budget: Option<rtk_proto::BudgetClaim>,
    ) -> Result<(OutboxId, RequestId)> {
        self.run_changed(move |ctx| queue_request(ctx, spec, budget, None, false))
            .await
    }

    /// Bind a typed request to a surface retry key in the same transaction as its outbox row.
    pub async fn request_idempotent(
        &self,
        spec: RequestSpec,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<(OutboxId, RequestId)> {
        self.request_with_id_idempotent(spec, None, key, intent)
            .await
    }

    /// Resolve a request retry before minting a fresh capability or checking its deadline
    /// (§10.1). Replays keep their first request; changed intent is always `cas-conflict`.
    pub async fn request_submission(
        &self,
        space: SpaceId,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<Option<(OutboxId, RequestId)>> {
        self.run(move |ctx| {
            let Some(id) = outbox::replay_idempotent(ctx, space, key, intent)? else {
                return Ok(None);
            };
            let entry = outbox::load(ctx.tx, id)?
                .ok_or_else(|| crate::store::missing("submitted outbox entry"))?;
            Ok(Some((id, entry.meta.request_id)))
        })
        .await
    }

    /// Bind a surface retry key atomically while preserving its first caller-selected request
    /// ID (§10.1). A replay returns that original ID even if the retry suggests another one;
    /// changed intent is refused with `cas-conflict` before another request can be queued.
    pub async fn request_with_id_idempotent(
        &self,
        spec: RequestSpec,
        requested_id: Option<RequestId>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<(OutboxId, RequestId)> {
        self.request_with_contract_idempotent(spec, requested_id, key, intent, false)
            .await
    }

    /// Persist the PRD §8.4 evidence contract inside the signed, sealed request, with the
    /// same atomic admission and idempotency decision as an ordinary request.
    pub async fn request_with_contract_idempotent(
        &self,
        spec: RequestSpec,
        requested_id: Option<RequestId>,
        key: RequestId,
        intent: [u8; 32],
        independently_reproducible_evidence: bool,
    ) -> Result<(OutboxId, RequestId)> {
        self.request_addressed_idempotent(
            spec,
            requested_id,
            key,
            intent,
            RequestTerms {
                independently_reproducible_evidence,
                ..Default::default()
            },
        )
        .await
    }

    /// Resolve a role once, in the same transaction that binds the submission key.
    pub async fn request_addressed_idempotent(
        &self,
        mut spec: RequestSpec,
        requested_id: Option<RequestId>,
        key: RequestId,
        intent: [u8; 32],
        terms: RequestTerms,
    ) -> Result<(OutboxId, RequestId)> {
        self.run_changed(move |ctx| {
            let id = outbox::submit_idempotent(ctx, spec.space, key, intent, |ctx| {
                if let Some(role) = terms.role {
                    if !spec.wake_targets.is_empty() || spec.audience != Audience::ThreadSubscribers
                    {
                        return Err(Outcome::Malformed.into());
                    }
                    let (audience, wake) =
                        crate::mention::request_route(ctx, spec.space, &role, spec.wake)?;
                    spec.audience = audience;
                    spec.wake_targets = wake.wake_targets().clone();
                }
                queue_request(
                    ctx,
                    spec,
                    terms.budget,
                    requested_id,
                    terms.independently_reproducible_evidence,
                )
                .map(|(id, _)| id)
            })?;
            let entry = outbox::load(ctx.tx, id)?.ok_or(SdkError::Outcome(Outcome::NotFound))?;
            Ok((id, entry.meta.request_id))
        })
        .await
    }

    /// Report a request's result (§6.5, §6.7, §10.4): a sealed `result` message that names its
    /// request through the public `parent_request` lineage and closes it with the `complete`
    /// transition at the claim generation this device holds, so the broker and every member
    /// fence it. Only the device holding the request's current claim can send it.
    pub async fn send_result(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        status: ResultStatus,
        output: Vec<u8>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            queue_result(
                ctx,
                space,
                thread,
                ResultPayload {
                    request,
                    status,
                    output,
                    possible_duplicates: 0,
                    output_unavailable: false,
                },
                None,
                None,
                None,
            )
        })
        .await
    }

    /// Complete the named generation, optionally replying to an independent message (§6.7).
    pub async fn result_at(
        &self,
        space: SpaceId,
        thread: ThreadId,
        result: ResultPayload,
        generation: Generation,
        reply_to: Option<MessageRef>,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            queue_result(ctx, space, thread, result, Some(generation), reply_to, None)
        })
        .await
    }

    /// The result a held request received, if any.
    pub async fn request_result(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<ResultStatus>> {
        self.run(move |ctx| {
            Ok(crate::request::load(ctx.tx, space, request)?
                .and_then(|record| record.result.map(|(status, _)| status)))
        })
        .await
    }

    /// The result that closed a held request, if it says that the request was done and that its
    /// answer is not available.
    pub async fn result_without_answer(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<MessageRef>> {
        self.run(move |ctx| {
            let Some((_, reference)) =
                crate::request::load(ctx.tx, space, request)?.and_then(|record| record.result)
            else {
                return Ok(None);
            };
            let Some(message) = crate::receive::message(ctx.tx, space, reference.seq)?
                .filter(crate::receive::MessageRecord::has_content)
            else {
                return Ok(None);
            };
            Ok(match crate::receive::held_body(ctx.tx, &message)?.payload {
                rtk_proto::Payload::Result(result) if result.output_unavailable => Some(reference),
                _ => None,
            })
        })
        .await
    }

    /// Read the value-free request projection held by this endpoint.
    pub async fn request_snapshot(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<Option<RequestSnapshot>> {
        self.run_changed(move |ctx| {
            let Some(record) = crate::request::load(ctx.tx, space, request)? else {
                return queued_request(ctx, space, request);
            };
            snapshot(ctx, record, true).map(Some)
        })
        .await
    }

    /// Write a register (§6.13): a `state` message whose name and value are sealed; with
    /// `if_seq` the write is valid only if the register's current write is at that sequence.
    /// The writer learns `cas-conflict` once the write is sequenced.
    pub async fn write_register(
        &self,
        space: SpaceId,
        thread: ThreadId,
        register: String,
        value: Vec<u8>,
        if_seq: Option<Seq>,
    ) -> Result<OutboxId> {
        if !is_register_name(&register) {
            return Err(SdkError::Outcome(Outcome::Malformed));
        }
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if !record
                .policy
                .may_write_register(&register, ctx.principal()?, ctx.now)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            outbox::queue(
                ctx,
                Compose::new(
                    space,
                    thread,
                    Payload::State(RegisterWrite {
                        register,
                        value,
                        if_seq,
                    }),
                ),
            )
        })
        .await
    }

    /// The registers of a space that only some members may write, and who (§6.13).
    pub async fn register_writers(
        &self,
        space: SpaceId,
    ) -> Result<std::collections::BTreeMap<String, crate::RegisterWriters>> {
        self.run(move |ctx| Ok(space::load(ctx.tx, space)?.policy.register_writers))
            .await
    }

    /// The register's current value: its latest valid write in sequence order.
    pub async fn register(
        &self,
        space: SpaceId,
        register: String,
    ) -> Result<Option<RegisterValue>> {
        self.run_changed(move |ctx| {
            let (source, through) = crate::succession::read_prefix(ctx, space)?;
            register_through(ctx, source, &register, through)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Read a register's sequenced write references without decrypting unrelated history.
    /// Each returned reference still requires the current retention and read gates at use.
    pub async fn register_history_refs(
        &self,
        space: SpaceId,
        register: String,
        after: Option<Seq>,
        limit: usize,
    ) -> Result<Vec<MessageRef>> {
        Ok(self
            .register_versions(space, register, after, limit)
            .await?
            .into_iter()
            .map(|(reference, _)| reference)
            .collect())
    }

    /// History references paired with whether each write rests on an unseen base.
    pub async fn register_versions(
        &self,
        space: SpaceId,
        register: String,
        after: Option<Seq>,
        limit: usize,
    ) -> Result<Vec<(MessageRef, bool)>> {
        if !is_register_name(&register) || !(1..=257).contains(&limit) {
            return Err(Outcome::Malformed.into());
        }
        self.run(move |ctx| {
            let (space, through) = crate::succession::read_prefix(ctx, space)?;
            let record = space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            crate::withdrawal::require_named(ctx.tx, "register")?;
            let mut cursor = after.map(|seq| seq_key(space, seq));
            let mut refs = Vec::new();
            loop {
                let rows = ctx.tx.scan_after::<String>(
                    kind::REGISTER_INDEX,
                    space.as_bytes(),
                    cursor.as_deref(),
                    256,
                )?;
                if rows.is_empty() {
                    return Ok(refs);
                }
                for (key, name) in rows {
                    cursor = Some(key.clone());
                    if name != register {
                        continue;
                    }
                    let seq = Seq(u64::from_be_bytes(crate::store::exact(
                        key.get(16..24).unwrap_or_default(),
                        "register index key",
                    )?));
                    if through.is_some_and(|end| seq > end) {
                        return Ok(refs);
                    }
                    if let Some(held) = receive::message(ctx.tx, space, seq)? {
                        refs.push((held.reference(), ctx.tx.exists(UNSEEN, &key)?));
                        if refs.len() == limit {
                            return Ok(refs);
                        }
                    }
                }
            }
        })
        .await
    }

    /// Ask for approval of a typed operation (§6.9): the approver renders the operation from
    /// its typed arguments and the resolved scope, never from prose. It goes to the parties of the
    /// request and to whoever may approve it. `not-found` for a request this endpoint does not hold,
    /// and `target-mismatch` for anything else than what that request asks.
    pub async fn request_approval(&self, request: ApprovalRequest) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let asked = request.payload();
            let audience = crate::approval::asked_of(ctx, request.space, &asked)?;
            queue_question(ctx, request.space, request.thread, asked, audience)
        })
        .await
    }

    /// The approval request for a held request (§6.9): its operation and typed arguments, and the
    /// resolved immutable scope naming exactly the request message.
    pub async fn approval_request(
        &self,
        space: SpaceId,
        request: RequestId,
    ) -> Result<ApprovalRequest> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, held.message())? {
                return Ok(Err(outcome));
            }
            held_question(ctx, &held).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Approve (or reject) a typed operation (§6.9): the normative signed statement, bound to
    /// the exact operation, arguments and resolved scope. An operation whose registry entry
    /// requires a human decision gets `ceremony-required` with the proposal a conforming
    /// ceremony client completes (§20.1); see [`approve_with_ceremony`](Self::approve_with_ceremony).
    /// Where this principal's controllers have to sign, `expiry` is put off by the time their
    /// objection window may take. A yes to one change of authority holds for as long as its question
    /// is open. The answer goes to whoever the question was put to, or without one as
    /// [`request_approval`](Self::request_approval) does.
    pub async fn approve(
        &self,
        request: ApprovalRequest,
        decision: ApprovalDecision,
        expiry: Timestamp,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let audience = crate::approval::answered_to(ctx, &request)?;
            let human = ctx.inner.registry.resolve(&request.op).ceremony_required;
            let controllers = !human
                && decision == ApprovalDecision::Approve
                && crate::approval::controller_required(ctx, &request)?;
            let expiry = if let ApprovalScope::Standing { expiry, .. } = &request.scope
                && request.op == crate::bridge_approval::CHANGE_OP
            {
                // A yes counts for as long as the question is open, also when the run that asked
                // has ended.
                *expiry
            } else if controllers {
                expiry.saturating_add(crate::approval::settling_time(ctx)?)
            } else {
                expiry
            };
            let approval = approval_statement(ctx, &request, decision, expiry)?;
            let resumed = if controllers {
                crate::approval::pending_decision(ctx, &approval, &audience)?
            } else {
                None
            };
            let approval = if let Some(held) = resumed {
                held
            } else if human || controllers {
                // Proposed and kept; the machine path refuses (committed, so the proposal stays).
                let value = crate::ceremony::HumanApprovalDecision {
                    approval,
                    schema: ctx.inner.registry.resolve(&request.op).args_schema_id,
                    args: request.args,
                    scope: request.scope,
                };
                let refused = crate::ceremony::require(
                    ctx,
                    crate::ceremony::TypedDecision::HumanApproval(value),
                    expiry.saturating_since(ctx.now),
                )?;
                if let SdkError::CeremonyRequired(proposal) = &refused {
                    // Identical decisions in one clock tick have the same proposal ID.
                    // Roll back the proposal write too if confirmation would be redirected.
                    if let Some(previous) = ctx
                        .tx
                        .get::<Audience>(crate::approval::PROPOSED_AUDIENCE, proposal.as_bytes())?
                        && previous != audience
                    {
                        return Err(Outcome::CasConflict.into());
                    }
                    ctx.tx.put(
                        crate::approval::PROPOSED_AUDIENCE,
                        proposal.as_bytes(),
                        &audience,
                    )?;
                }
                return Ok(Err(refused));
            } else {
                approval
            };
            let signed = Signed::sign(approval, ctx.inner.keys().signing())?;
            let mut compose =
                Compose::new(request.space, request.thread, Payload::Approval(signed));
            compose.audience = audience;
            Ok(Ok(outbox::queue(ctx, compose)?))
        })
        .await?
    }

    /// Complete a human-required approval with the human's ceremony confirmation (§20.1, F1):
    /// the confirmation must sign the digest of exactly this library's rendering of the
    /// proposal, come from an active device of this principal on a separated channel (a CC-3
    /// shell gets `separation-required`), within the proposal's lifetime. The approval and the
    /// ceremony evidence go out together, to the same members, so the executor can check both.
    pub async fn approve_with_ceremony(
        &self,
        proposal: rtk_types::ProposalId,
        confirmation: Signed<rtk_proto::CeremonyConfirmation>,
    ) -> Result<OutboxId> {
        self.change_disclosing(move |ctx| {
            let pending = crate::ceremony::pending(ctx.tx, proposal)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            #[cfg(feature = "calls")]
            if let crate::TypedDecision::CallRecording(decision) =
                crate::ceremony::decision(&pending)?
            {
                return crate::calls::confirm_recording(ctx, pending, confirmation, decision);
            }
            if let crate::TypedDecision::EgressExpansion { space, changes } =
                crate::ceremony::decision(&pending)?
            {
                crate::ceremony::complete_own(
                    ctx,
                    &pending,
                    &confirmation,
                    crate::ceremony::Separation::Required,
                )?;
                crate::egress::acknowledge(ctx, space, &changes)?;
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                let record = space::load(ctx.tx, space)?;
                return outbox::queue(
                    ctx,
                    Compose::new(
                        space,
                        record.main_thread,
                        Payload::Control(ControlPayload::Domain {
                            name: crate::egress::ACKNOWLEDGED_CONTROL.into(),
                            body: rtk_codec::to_vec(&confirmation)?,
                        }),
                    ),
                );
            }
            if let crate::TypedDecision::SpaceFork {
                sources,
                destination,
                policy,
                group,
            } = crate::ceremony::decision(&pending)?
            {
                crate::ceremony::complete_own(
                    ctx,
                    &pending,
                    &confirmation,
                    crate::ceremony::Separation::Required,
                )?;
                let planned: space::ProposedSpace = ctx
                    .tx
                    .get("prepared-space-fork", proposal.as_bytes())?
                    .ok_or(Outcome::NotFound)?;
                if planned.space != destination
                    || planned.policy != *policy
                    || planned.group != group
                {
                    return Err(Outcome::TargetMismatch.into());
                }
                space::materialize(ctx, planned)?;
                let id = crate::derivation::seed_fork(ctx, sources, destination)?;
                if ctx
                    .tx
                    .get::<bool>("prepared-fork-publication", proposal.as_bytes())?
                    .unwrap_or(false)
                {
                    let mut record = space::load(ctx.tx, destination)?;
                    record.state = crate::SpaceState::PendingPublication;
                    space::store(ctx.tx, &record)?;
                }
                ctx.tx
                    .delete("prepared-fork-publication", proposal.as_bytes())?;
                ctx.tx.delete("prepared-space-fork", proposal.as_bytes())?;
                ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                return Ok(id);
            }
            let crate::ceremony::TypedDecision::HumanApproval(decision) =
                crate::ceremony::decision(&pending)?
            else {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            };
            // A device confirmation cannot substitute for the controller signatures on a managed decision.
            if !ctx
                .inner
                .registry
                .resolve(&decision.approval.op_id)
                .ceremony_required
            {
                return Err(Outcome::PolicyDenied.into());
            }
            crate::ceremony::complete_own(
                ctx,
                &pending,
                &confirmation,
                crate::ceremony::Separation::Required,
            )?;
            // One proposed by a build that kept no audience has to be proposed again.
            let audience: Audience = ctx
                .tx
                .get(crate::approval::PROPOSED_AUDIENCE, proposal.as_bytes())?
                .ok_or(Outcome::NotFound)?;
            let approval = decision.approval;
            let space = approval.space_id;
            let thread = space::load(ctx.tx, space)?.main_thread;
            let signed = Signed::sign(approval, ctx.inner.keys().signing())?;
            let evidence = crate::approval::CeremonyEvidence {
                approval: signed.digest()?,
                signed_approval: signed.clone(),
                proposal: crate::ceremony::compact_approval(&pending)?,
                confirmation,
            };
            let mut proof = Compose::new(
                space,
                thread,
                Payload::Control(ControlPayload::Domain {
                    name: crate::approval::CEREMONY_CONTROL.into(),
                    body: rtk_codec::to_vec(&evidence)?,
                }),
            );
            proof.audience = audience.clone();
            let proof = outbox::queue(ctx, proof)?;
            let mut answer = Compose::new(space, thread, Payload::Approval(signed));
            answer.audience = audience;
            let id = outbox::queue(ctx, answer)?;
            ctx.tx.put(crate::approval::REQUIRED_PROOF, &id.0, &proof)?;
            ctx.tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
            ctx.tx
                .delete(crate::approval::PROPOSED_AUDIENCE, proposal.as_bytes())?;
            Ok(id)
        })
        .await
    }

    /// React to a message (§6.9): no authority, no wake; per principal the latest token counts.
    pub async fn react(
        &self,
        target: MessageRef,
        thread: ThreadId,
        token: ReactionToken,
    ) -> Result<OutboxId> {
        let mut compose = Compose::new(
            target.space,
            thread,
            Payload::Reaction(Reaction { target, token }),
        );
        compose.wake = WakeLevel::None;
        self.send(compose).await
    }

    /// How many principals reacted to `target` with `token`.
    pub async fn reactions(&self, target: MessageRef, token: ReactionToken) -> Result<usize> {
        self.run(move |ctx| {
            let all = ctx
                .tx
                .scan::<(Seq, ReactionToken)>(kind::REACTION, &reaction_key(target))?;
            Ok(all.into_iter().filter(|(_, (_, t))| *t == token).count())
        })
        .await
    }

    /// Claim a role-addressed request under a lease with fencing generation `generation`
    /// (§6.6, §14.2): a `progress` message carrying the `claim` state change.
    pub async fn claim(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.claim_for(space, thread, request, generation, crate::CLAIM_LEASE)
            .await
    }

    /// Claim a request for a bounded interval from sequencing (§14.2).
    pub async fn claim_for(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
        lease: rtk_types::DurationMs,
    ) -> Result<OutboxId> {
        let change = if lease == crate::CLAIM_LEASE {
            StateChange::Claim
        } else {
            StateChange::ClaimFor(lease)
        };
        self.progress_change(space, thread, request, "claimed".into(), change, generation)
            .await
    }

    /// Release a claim by an authenticated, fenced decline (§6.6, §14.2). Whoever may have begun an effect
    /// outside keeps it: `outcome-unknown`.
    pub async fn release_claim(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.progress_change(
            space,
            thread,
            request,
            "declined-by-executor".into(),
            StateChange::Decline,
            generation,
        )
        .await
    }

    /// Report progress on a claimed request; it renews the claim's lease and never wakes.
    pub async fn progress(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        note: String,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.renew_for(space, thread, request, note, generation, crate::CLAIM_LEASE)
            .await
    }

    /// Renew without shortening a lease that is already valid further into the future.
    pub async fn renew_for(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        note: String,
        generation: Generation,
        lease: rtk_types::DurationMs,
    ) -> Result<OutboxId> {
        let change = if lease == crate::CLAIM_LEASE {
            StateChange::Renew
        } else {
            StateChange::RenewFor(lease)
        };
        self.progress_change(space, thread, request, note, change, generation)
            .await
    }

    /// Report progress using the request's currently held claim. The daemon surface must not
    /// accept a caller supplied fencing generation: it is read from the authenticated request
    /// record immediately before the sealed progress message is queued.
    pub async fn progress_for_request(
        &self,
        space: SpaceId,
        request: RequestId,
        note: String,
    ) -> Result<OutboxId> {
        let (thread, generation) = self
            .run(move |ctx| {
                let held = crate::request::require(ctx.tx, space, request)?;
                let claim = held.claim.ok_or(SdkError::Outcome(Outcome::Fenced))?;
                Ok((held.header.statement.thread, claim.generation))
            })
            .await?;
        self.progress(space, thread, request, note, generation)
            .await
    }

    async fn progress_change(
        &self,
        space: SpaceId,
        thread: ThreadId,
        request: RequestId,
        note: String,
        change: StateChange,
        generation: Generation,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let held = crate::request::require(ctx.tx, space, request)?;
            if held.history_only {
                return Err(SdkError::Outcome(Outcome::BundleStale));
            }
            if change.is_claim() && crate::request::refused(ctx.tx, &held)? {
                return Err(Outcome::NotVisible.into());
            }
            if change.is_claim() && crate::dispatch::is_agent(ctx)? {
                crate::dispatch::require_asked_since(ctx, &held)?;
            }
            let andon = crate::andon::on_own_work(ctx, space)?;
            if change.lease().is_some_and(|lease| {
                lease == rtk_types::DurationMs::ZERO || ctx.now.checked_add(lease).is_none()
            }) {
                return Err(Outcome::Malformed.into());
            }
            if (change.is_claim() && andon.engaged())
                || (change.is_renewal() && andon.stop_execution)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            if change.is_renewal() {
                let claim = held.claim.ok_or(SdkError::Outcome(Outcome::Fenced))?;
                if !claim.is_own(ctx)
                    || claim.generation != generation
                    || claim.expires() <= ctx.now
                    || held.deadline <= ctx.now
                    || held.result.is_some()
                {
                    return Err(Outcome::Fenced.into());
                }
                if !space::load(ctx.tx, space)?
                    .policy
                    .holds_at(ctx.principal()?, "claim", ctx.now)
                {
                    return Err(Outcome::PolicyDenied.into());
                }
            }
            // A claim is the first step toward executing: never on a request whose content
            // is burned, or whose trigger elapsed (it burns here first).
            if change.is_claim()
                && let Err(outcome) = crate::dispatch::retention_gate(ctx, held.message())?
            {
                return Ok(Err(outcome));
            }
            let mut compose = Compose::new(
                space,
                thread,
                Payload::Progress(ProgressPayload { request, note }),
            );
            compose.audience = held.audience();
            compose.state_change = Some((change, generation));
            compose.request = Some(RequestHeader {
                request_id: request,
                parent: None,
                op_class: rtk_types::OpClass::Inform,
                effect_class: None,
                capability: None,
                effect_key: None,
            });
            outbox::queue(ctx, compose).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Burn this endpoint's own copy of a message because its user chose to (§8.2). Everybody else
    /// keeps theirs. Inside the retention floor the copy has to stay
    /// (`burn-conflicts-retention-floor`), or is only hidden until then when its sender chose
    /// `hide-until-floor` (§8.3). Returns until when it stays hidden, if it is not gone yet.
    pub async fn burn_own_copy(&self, message: MessageRef) -> Result<Option<Timestamp>> {
        self.run_changed(move |ctx| {
            crate::dispatch::retire_local(ctx, message, crate::dispatch::LocalBurn::Own)?;
            let held = crate::receive::held(ctx.tx, message)?;
            if !held.has_content() {
                return Ok(None);
            }
            let record = crate::space::load(ctx.tx, message.space)?;
            let header = &held.header.statement;
            let envelope = crate::space_management::message_envelope(ctx.tx, &record, header)?;
            Ok(Some(
                envelope.floor_at(held.annotation.statement.delivered_at)?,
            ))
        })
        .await
    }

    /// Burn this endpoint's own copy of a message (§8.2): its plaintext, flags and index
    /// entries go here and nowhere else.
    pub async fn burn_local(&self, message: MessageRef) -> Result<()> {
        self.burn_own_copy(message).await.map(drop)
    }

    /// Create a locator for a held message (§6.12): `AEAD(locator_key, {space, kind, seq,
    /// header_digest})` with the key ID as associated data, in its native form
    /// `ratatoskr:loc/<key-id>.<sealed>` (see [`web_locator`] for the web form). It carries no
    /// content and no authority. A typed request's message makes a `request` locator.
    pub async fn create_locator(&self, message: MessageRef) -> Result<String> {
        rtk_env::failpoint!("locator.create")?;
        self.run_changed(move |ctx| {
            let held = receive::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.has_content()
                && let Err(outcome) = crate::dispatch::retention_gate(ctx, message)?
            {
                return Ok(Err(outcome));
            }
            let kind = if held.header.statement.kind == Kind::Request {
                LocatorKind::Request
            } else {
                LocatorKind::Message
            };
            seal_locator(ctx, message.space, kind, message.seq, message.header_digest).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Create the canonical locator artifact for a visible object (§6.12).
    ///
    /// The daemon/API surface carries this artifact as an RCE value. Keeping the construction
    /// here means callers cannot reimplement the locator key lookup, retention gate, or AEAD
    /// envelope when translating the text-oriented helper above.
    pub async fn create_locator_artifact(&self, target: LocatorTarget) -> Result<Locator> {
        self.run_changed(move |ctx| {
            match target.kind {
                LocatorKind::Message | LocatorKind::Request => {
                    let held = receive::message(ctx.tx, target.space, target.seq)?
                        .filter(|held| held.reference().header_digest == target.header_digest)
                        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                    if held.has_content()
                        && let Err(outcome) =
                            crate::dispatch::retention_gate(ctx, held.reference())?
                    {
                        return Err(SdkError::Outcome(outcome));
                    }
                    if (target.kind == LocatorKind::Request)
                        != (held.header.statement.kind == Kind::Request)
                    {
                        return Err(SdkError::Outcome(Outcome::TargetMismatch));
                    }
                }
                LocatorKind::Thread => {
                    space::load(ctx.tx, target.space)?;
                    let zero = HeaderDigest::from_bytes([0; 32]);
                    if target.seq == Seq(0) && target.header_digest == zero {
                        // The zero target names the space's main thread.
                    } else {
                        let held = receive::message(ctx.tx, target.space, target.seq)?
                            .filter(|held| held.reference().header_digest == target.header_digest)
                            .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                        if let Err(outcome) =
                            crate::dispatch::retention_gate(ctx, held.reference())?
                        {
                            return Err(SdkError::Outcome(outcome));
                        }
                        let body = receive::held_body(ctx.tx, &held)?;
                        if !matches!(
                            body.payload,
                            Payload::Control(ControlPayload::Domain { ref name, .. })
                                if name == space::THREAD_CONTROL || name == space::RETAINED_THREAD_CONTROL
                        ) {
                            return Err(SdkError::Outcome(Outcome::TargetMismatch));
                        }
                    }
                }
                LocatorKind::Space => {
                    space::load(ctx.tx, target.space)?;
                    let zero = HeaderDigest::from_bytes([0; 32]);
                    if target.seq != Seq(0) || target.header_digest != zero {
                        return Err(SdkError::Outcome(Outcome::TargetMismatch));
                    }
                }
            }
            seal_locator_artifact(ctx, target)
        })
        .await
    }

    /// A locator to a thread (§6.12): its announcement message, or the space's main thread.
    pub async fn create_thread_locator(&self, space: SpaceId, thread: ThreadId) -> Result<String> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let (seq, digest) = if thread == record.main_thread {
                (Seq(0), HeaderDigest::from_bytes([0; 32]))
            } else {
                let origin: MessageRef = ctx
                    .tx
                    .get(kind::THREAD_ORIGIN, &space::thread_key(space, thread))?
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                (origin.seq, origin.header_digest)
            };
            seal_locator(ctx, space, LocatorKind::Thread, seq, digest)
        })
        .await
    }

    /// A locator to the space itself (§6.12).
    pub async fn create_space_locator(&self, space: SpaceId) -> Result<String> {
        self.run_changed(move |ctx| {
            space::load(ctx.tx, space)?;
            seal_locator(
                ctx,
                space,
                LocatorKind::Space,
                Seq(0),
                HeaderDigest::from_bytes([0; 32]),
            )
        })
        .await
    }

    /// Resolve a locator locally (§6.12): `resolved`, `superseded` (open the latest version,
    /// marked edited), or the refusals `target-burned`, `target-mismatch` and the uniform
    /// `not-visible`. It never wakes, fetches, consumes or authorizes anything.
    pub async fn resolve_locator(&self, locator: String) -> Result<LocatorResolution> {
        self.run_changed(move |ctx| match resolve_locator(ctx, &locator) {
            // A burn the gate decided is committed before the refusal.
            Err(SdkError::Outcome(outcome)) => Ok(Err(outcome)),
            other => other.map(Ok),
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Resolve a canonical locator artifact without making callers reconstruct the native text
    /// encoding. Resolution remains local and read-only; it never fetches or authorizes content.
    pub async fn resolve_locator_artifact(&self, locator: Locator) -> Result<LocatorResolution> {
        self.resolve_locator(native_locator(&locator)).await
    }

    /// Rotate a space's locator key (§6.12): requires `space:admin`. New locators use the new
    /// key; members keep every key the space has had, so old locators still resolve.
    pub async fn rotate_locator_key(&self, space: SpaceId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            if !record
                .policy
                .holds_at(ctx.principal()?, "space:admin", ctx.now)
            {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            new_locator_key(ctx, &record)
        })
        .await
    }

    /// Post a notice (§14.7), the specified derivation behind a pin (§6.10): scoped, expiring,
    /// retained like any notice and burned with its class. Requires `notice:post`.
    pub async fn post_notice(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
        scope: String,
        expiry: Timestamp,
    ) -> Result<OutboxId> {
        self.post_notice_payload(
            space,
            thread,
            NoticePayload {
                safety: false,
                text,
                scope,
                expiry,
                supersedes: None,
            },
        )
        .await
    }

    /// Post a new notice that explicitly supersedes an existing notice. The pin and the
    /// superseding message are created in one endpoint transaction, preserving the notice
    /// operation's author/admin gate.
    pub async fn post_notice_superseding(
        &self,
        space: SpaceId,
        thread: ThreadId,
        text: String,
        scope: String,
        expiry: Timestamp,
        supersedes: MessageRef,
    ) -> Result<OutboxId> {
        self.post_notice_payload(
            space,
            thread,
            NoticePayload {
                safety: false,
                text,
                scope,
                expiry,
                supersedes: Some(supersedes),
            },
        )
        .await
    }

    /// Post or replace an ordinary or safety-class notice (§12.9, §14.7).
    pub async fn post_notice_payload(
        &self,
        space: SpaceId,
        thread: ThreadId,
        notice: NoticePayload,
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            if !may_post(&record.policy, me, &notice, ctx.now) {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            if let Some(target) = notice.supersedes {
                let pinned = ctx
                    .tx
                    .get::<NoticeRecord>(kind::NOTICE, &seq_key(target.space, target.seq))?
                    .filter(|pinned| pinned.message == target)
                    .ok_or(SdkError::Outcome(Outcome::NotFound))?;
                if target.space != space
                    || (pinned.author != me && !record.policy.holds_at(me, "space:admin", ctx.now))
                {
                    return Err(SdkError::Outcome(Outcome::PolicyDenied));
                }
            }
            outbox::queue(ctx, Compose::new(space, thread, Payload::Notice(notice)))
        })
        .await
    }

    /// Unpin: cancel a notice. Only its author or a holder of `space:admin` can (§6.10).
    pub async fn cancel_notice(&self, notice: MessageRef, thread: ThreadId) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            let record = space::load(ctx.tx, notice.space)?;
            let me = ctx.principal()?;
            let pinned = ctx
                .tx
                .get::<NoticeRecord>(kind::NOTICE, &seq_key(notice.space, notice.seq))?
                .filter(|pinned| pinned.message == notice)
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if pinned.author != me && !record.policy.holds_at(me, "space:admin", ctx.now) {
                return Err(SdkError::Outcome(Outcome::PolicyDenied));
            }
            outbox::queue(
                ctx,
                Compose::new(
                    notice.space,
                    thread,
                    Payload::Notice(NoticePayload {
                        safety: false,
                        text: String::new(),
                        scope: pinned.scope,
                        expiry: ctx.now,
                        supersedes: Some(notice),
                    }),
                ),
            )
        })
        .await
    }

    /// How many notices in force in `space` this device was not given when it came, because they quote
    /// what was said before or have a file that ends by itself. Whoever posted one can post it again.
    pub async fn notices_left_out(&self, space: SpaceId) -> Result<u32> {
        self.run(move |ctx| {
            let left_out = ctx.tx.get::<LeftOut>(LEFT_OUT, space.as_bytes())?;
            Ok(left_out
                .filter(|left_out| left_out.until > ctx.now)
                .map_or(0, |left_out| left_out.count))
        })
        .await
    }

    /// The notices in force in a space: not expired, not cancelled, not burned.
    pub async fn notices(&self, space: SpaceId) -> Result<Vec<NoticeView>> {
        self.run_changed(move |ctx| active_notices(ctx, space))
            .await
    }

    /// Delete a message: an author-initiated burn (§6.10, §8.4). The author holds `burn` on its
    /// own messages; others need `burn` in the space. The signed request goes to the space's
    /// sequencer, which decides the burn and publishes it in the burn feed; every endpoint,
    /// this one included, deletes its copy when it applies the feed.
    pub async fn request_burn(&self, message: MessageRef) -> Result<Signed<BurnRequest>> {
        self.run(move |ctx| {
            crate::succession::retention_route(ctx.tx, message)?;
            let sequenced_at = check_burn(ctx, message)?;
            // Members hold it against the sequencer when a burn was asked for before the message or
            // after the burn, by the sequencer's own time. Whatever this device's clock says (§3.9),
            // what it read last in the space came between the two.
            let cursor = space::load(ctx.tx, message.space)?.cursor;
            let latest = receive::shown(ctx.tx, message.space, cursor)?
                .map_or(sequenced_at, |item| item.statement.delivered_at);
            Ok(Signed::sign(
                BurnRequest {
                    target: message,
                    requester: ctx.inner.device,
                    requested_at: ctx.now.min(latest).max(sequenced_at),
                },
                ctx.inner.keys().signing(),
            )?)
        })
        .await
    }

    /// Send a `defect-report` (§11.8) to the space's owner role, once for `key` and `intent`
    /// as [`send_idempotent`](Self::send_idempotent) reads them. A defect that keeps recurring
    /// escalates: it asks for an urgent wake of that role instead of a normal one.
    pub async fn report_defect(
        &self,
        space: SpaceId,
        thread: Option<ThreadId>,
        report: DefectReport,
        recurring: bool,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.report_defect_by(space, thread, report, recurring, None, key, intent)
            .await
    }

    /// [`Self::report_defect`] of what an extension found, tagged as that extension's (§16.2c).
    #[allow(clippy::too_many_arguments)]
    pub async fn report_defect_by(
        &self,
        space: SpaceId,
        thread: Option<ThreadId>,
        report: DefectReport,
        recurring: bool,
        extension: Option<rtk_proto::ExtensionOrigin>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<OutboxId> {
        self.run_changed(move |ctx| {
            crate::outbox::submit_idempotent(ctx, space, key, intent, |ctx| {
                let record = space::load(ctx.tx, space)?;
                let owners = owner_role(ctx, &record)?;
                let mut compose = Compose::new(
                    space,
                    thread.unwrap_or(record.main_thread),
                    Payload::DefectReport(report),
                );
                compose.extension = extension;
                // Defects have no request lease. Pick one stable owner other than
                // the reporter, keeping the full role as the report's audience.
                let me = ctx.principal()?;
                if let Some(owner) = owners.iter().find(|owner| **owner != me) {
                    compose.wake_targets.insert(*owner);
                    compose.wake = if recurring {
                        WakeLevel::Urgent
                    } else {
                        WakeLevel::Normal
                    };
                }
                compose.audience = Audience::Principals(owners);
                crate::outbox::queue(ctx, compose)
            })
        })
        .await
    }
}

/// The role a defect report goes to: the current members the space's `owner` role names, or its
/// creator, who holds the owner's rights, where nobody published one (§6.1, §11.8).
pub(crate) fn owner_role(
    ctx: &mut Ctx<'_>,
    record: &space::SpaceRecord,
) -> Result<BTreeSet<PrincipalId>> {
    let mut owners = crate::mention::current_holders(&record.policy, "owner").map_or_else(
        || BTreeSet::from([record.policy.creator]),
        |(_, holders)| holders,
    );
    let members = space::info(ctx, record.space)?.members;
    owners.retain(|owner| members.contains(owner));
    if owners.is_empty() {
        return Err(Outcome::UnregisteredTarget.into());
    }
    Ok(owners)
}

/// Whether this principal may burn `message` now: its own, or any with `burn` in the space, once
/// the retention floor of the space and of the message has passed (§6.10, §8.3). Returns when the
/// sequencer took the message; this device's clock may be behind that (§3.9).
pub(crate) fn check_burn(ctx: &Ctx<'_>, message: MessageRef) -> Result<Timestamp> {
    let record = space::load(ctx.tx, message.space)?;
    let held = receive::message(ctx.tx, message.space, message.seq)?
        .filter(|held| held.reference() == message)
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let me = ctx.principal()?;
    let header = &held.header.statement;
    if held.sender != me && !crate::reporting::burns_as_reader(&record.policy, header, me, ctx.now)
    {
        return Err(SdkError::Outcome(Outcome::PolicyDenied));
    }
    // The notice of a burn takes a position, too.
    crate::contradiction::require_whole(ctx.tx, message.space)?;
    let sequenced_at = held.annotation.statement.delivered_at;
    if ctx.now.max(sequenced_at) < burn_floor(ctx, &record, &held)? {
        return Err(Outcome::BurnConflictsRetentionFloor.into());
    }
    Ok(sequenced_at)
}

pub(crate) fn burn_floor(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    held: &receive::MessageRecord,
) -> Result<Timestamp> {
    let envelope =
        crate::space_management::message_envelope(ctx.tx, record, &held.header.statement)?;
    Ok(envelope.floor_at(held.annotation.statement.delivered_at)?)
}

/// A notice as members hold it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct NoticeRecord {
    safety: bool,
    message: MessageRef,
    author: PrincipalId,
    scope: String,
    expiry: Timestamp,
    cancelled: bool,
}

/// Whether the alarm or the cancellation in this message was applied when it was sequenced.
#[cfg(feature = "surface")]
pub(crate) fn took_effect(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    tx.exists(kind::TOOK_EFFECT, &seq_key(message.space, message.seq))
}

/// Whether this message posted a notice its author had the right to post (§14.7).
pub(crate) fn notice_posted(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    Ok(tx
        .get::<NoticeRecord>(kind::NOTICE, &seq_key(message.space, message.seq))?
        .is_some_and(|posted| posted.message == message))
}

/// A notice in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeView {
    /// Non-waivable administrator notice (§12.9).
    pub safety: bool,
    /// The notice message.
    pub message: MessageRef,
    /// Its author.
    pub author: PrincipalId,
    /// The notice.
    pub text: String,
    /// Where it applies.
    pub scope: String,
    /// When it expires.
    pub expiry: Timestamp,
}

/// How a locator resolved (§6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocatorResolution {
    /// The holder can see the target and the digest matches: open it in place. A message from
    /// before the holder joined, as any version of it, may be in its archive (§7.3).
    Resolved(MessageRef),
    /// The target was edited: open the latest version, marked as edited.
    Superseded {
        /// The located message.
        original: MessageRef,
        /// The latest valid version: the end of its edit chain.
        latest: MessageRef,
    },
    /// A thread locator: open the thread.
    Thread {
        /// The space.
        space: SpaceId,
        /// The thread.
        thread: ThreadId,
    },
    /// A space locator: open the space.
    Space(SpaceId),
}

// Optional key maintenance must not prevent unrelated space creation or admission.
fn locators_enabled(tx: &Tx<'_>) -> Result<bool> {
    match crate::withdrawal::require_named(tx, "locator") {
        Ok(()) => Ok(true),
        Err(SdkError::Outcome(Outcome::CapabilityWithdrawn { .. })) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Create and distribute a new locator key for a space; members keep every key it has had.
fn new_locator_key(ctx: &mut Ctx<'_>, record: &SpaceRecord) -> Result<OutboxId> {
    crate::withdrawal::require_named(ctx.tx, "locator")?;
    let body = new_locator_key_body(ctx, record.space)?;
    queue_locator_keys(ctx, record, LOCATOR_KEY_CONTROL, &body)
}

/// A fresh locator key recorded as the space's current one; the encoded `(id, key)`.
fn new_locator_key_body(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<Zeroizing<Vec<u8>>> {
    let id = LocatorKeyId(ctx.random());
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(ctx.random());
    let body = Zeroizing::new(rtk_codec::to_vec(&(id, *key))?);
    record_locator_key(ctx.tx, space, &body, true)?;
    Ok(body)
}

/// The locator key a space is created with (§6.12): its members receive it with their
/// admission, so every member seals locators under one current key.
pub(crate) fn initial_locator_key(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if locators_enabled(ctx.tx)? {
        new_locator_key_body(ctx, space)?;
    }
    Ok(())
}

/// After an admission, send the current locator key again so the newcomer holds it (§6.12).
pub(crate) fn redistribute_locator_key(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    if !locators_enabled(ctx.tx)? {
        return Ok(());
    }
    let Some((id, key)) = current_locator_key(ctx.tx, space)? else {
        return Ok(());
    };
    let record = space::load(ctx.tx, space)?;
    let key: [u8; 32] = crate::store::exact(&key, "locator key")?;
    let body = Zeroizing::new(rtk_codec::to_vec(&(id, key))?);
    queue_locator_keys(ctx, &record, LOCATOR_KEY_CONTROL, &body)?;
    // Who may read what was said before also opens the references made then. Anybody else would
    // only learn from the earlier keys which positions such references name.
    if !matches!(record.group.history, rtk_mls::HistoryPolicy::Archive { .. }) {
        return Ok(());
    }
    let now = [space.as_bytes().as_slice(), &id.0].concat();
    let mut earlier = Zeroizing::new(Vec::new());
    for (at, other) in ctx
        .tx
        .scan::<LocatorKeyId>(kind::LOCATOR_KEY, space.as_bytes())?
    {
        if at != now
            && let Some(key) = ctx.tx.get_secret(kind::LOCATOR_KEY, &at)?
        {
            earlier.extend_from_slice(&other.0);
            earlier.extend_from_slice(&key);
        }
    }
    for keys in earlier.chunks(EARLIER_KEYS * EARLIER_KEY) {
        queue_locator_keys(ctx, &record, EARLIER_LOCATOR_KEYS_CONTROL, keys)?;
    }
    Ok(())
}

/// An earlier locator key as that control carries it: its ID, then the key.
const EARLIER_KEY: usize = 16 + 32;
/// How many earlier locator keys one control carries.
const EARLIER_KEYS: usize = 128;

fn queue_locator_keys(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    name: &str,
    body: &[u8],
) -> Result<OutboxId> {
    outbox::queue(
        ctx,
        Compose::new(
            record.space,
            record.main_thread,
            Payload::Control(ControlPayload::Domain {
                name: name.into(),
                body: body.to_vec(),
            }),
        ),
    )
}

fn current_locator_key(
    tx: &Tx<'_>,
    space: SpaceId,
) -> Result<Option<(LocatorKeyId, Zeroizing<Vec<u8>>)>> {
    let Some(id) = tx.get::<LocatorKeyId>(kind::LOCATOR_CURRENT, space.as_bytes())? else {
        return Ok(None);
    };
    let mut storage_key = space.as_bytes().to_vec();
    storage_key.extend_from_slice(&id.0);
    Ok(tx
        .get_secret(kind::LOCATOR_KEY, &storage_key)?
        .map(|key| (id, key)))
}

/// Seal `{space, kind, seq, header_digest}` under the space's current locator key. A member
/// that has not received the key yet waits for it (`policy-input-stale`); no member mints a
/// key of its own, so concurrent first uses agree.
fn seal_locator(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    kind: LocatorKind,
    seq: Seq,
    header_digest: HeaderDigest,
) -> Result<String> {
    Ok(native_locator(&seal_locator_artifact(
        ctx,
        LocatorTarget {
            space,
            kind,
            seq,
            header_digest,
        },
    )?))
}

fn seal_locator_artifact(ctx: &mut Ctx<'_>, target: LocatorTarget) -> Result<Locator> {
    crate::withdrawal::require_named(ctx.tx, "locator")?;
    let (id, key) = current_locator_key(ctx.tx, target.space)?
        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?;
    let key = Zeroizing::new(crate::store::exact(&key, "locator key")?);
    LocatorKey::from_sealed_control(id, key)
        .seal(&target, ctx.rng)
        .map_err(|error| SdkError::Outcome(error.outcome()))
}

/// Encode a canonical locator in its native, fragment-safe form.
pub use rtk_links::locator::native as native_locator;

/// Parse a native or web locator without attempting local resolution.
pub fn parse_locator(text: &str) -> Result<Locator> {
    locator::parse(text).map_err(|_| SdkError::Outcome(Outcome::Malformed))
}

/// The whole locator rides in the fragment, which never reaches the server (§6.12, §13.4).
pub fn web_locator(text: &str, home_broker: &str) -> Result<String> {
    let locator = parse_locator(text)?;
    let origin =
        rtk_net::Origin::parse(home_broker).map_err(|_| SdkError::Outcome(Outcome::Malformed))?;
    locator::web(&locator, &origin).map_err(|_| SdkError::Outcome(Outcome::Malformed))
}

pub(crate) fn open_locator(ctx: &Ctx<'_>, locator: &Locator) -> Result<LocatorTarget> {
    crate::withdrawal::require_named(ctx.tx, "locator")?;
    let not_visible = || SdkError::Outcome(Outcome::NotVisible);
    // Whoever sees a locator sees its key's ID, and any member of another space can send a key
    // under that ID there. Such a key opens nothing, and must not hide the one that does.
    let keys: Vec<(Vec<u8>, LocatorKeyId)> = ctx.tx.scan(kind::LOCATOR_KEY, &[])?;
    for (storage_key, _) in keys.into_iter().filter(|(_, id)| *id == locator.key_id) {
        let Some(key) = ctx.tx.get_secret(kind::LOCATOR_KEY, &storage_key)? else {
            continue;
        };
        let key = Zeroizing::new(crate::store::exact(&key, "locator key")?);
        if let Ok(target) = LocatorKey::from_sealed_control(locator.key_id, key).open(locator)
            && storage_key.starts_with(target.space.as_bytes())
        {
            return Ok(target);
        }
    }
    Err(not_visible())
}

fn resolve_locator(ctx: &mut Ctx<'_>, text: &str) -> Result<LocatorResolution> {
    let not_visible = || SdkError::Outcome(Outcome::NotVisible);
    let locator = locator::parse(text).map_err(|_| not_visible())?;
    let target = open_locator(ctx, &locator)?;
    // A member who received the target: the space is held, and not left.
    let record = space::find(ctx.tx, target.space)?
        .filter(|record| record.state != space::SpaceState::Removed)
        .ok_or_else(not_visible)?;
    let zero = HeaderDigest::from_bytes([0; 32]);
    match target.kind {
        LocatorKind::Space if target.seq == Seq(0) && target.header_digest == zero => {
            return Ok(LocatorResolution::Space(target.space));
        }
        LocatorKind::Thread if target.seq == Seq(0) && target.header_digest == zero => {
            return Ok(LocatorResolution::Thread {
                space: target.space,
                thread: record.main_thread,
            });
        }
        LocatorKind::Space => return Err(SdkError::Outcome(Outcome::TargetMismatch)),
        _ => {}
    }
    let Some(held) = receive::message(ctx.tx, target.space, target.seq)? else {
        if target.kind == LocatorKind::Thread
            && let Some(thread) = crate::derivation::shared_thread(
                ctx,
                MessageRef {
                    space: target.space,
                    seq: target.seq,
                    header_digest: target.header_digest,
                },
            )?
        {
            return Ok(LocatorResolution::Thread {
                space: target.space,
                thread,
            });
        }
        return archived_target(ctx, &record, &target)?.ok_or_else(not_visible);
    };
    // Header possession is not receipt of the target (§6.12). A burned body retains its
    // authenticated sender certificate; metadata-only burn notices never acquire one.
    if !(held.has_content()
        || (held.status == MessageStatus::Burned && held.sender_certificate.is_some()))
    {
        return Err(not_visible());
    }
    if held.status == MessageStatus::Burned {
        return Err(SdkError::Outcome(Outcome::TargetBurned));
    }
    if held.reference().header_digest != target.header_digest {
        return Err(SdkError::Outcome(Outcome::TargetMismatch));
    }
    if held.has_content() {
        crate::dispatch::retention_gate(ctx, held.reference())?.map_err(SdkError::Outcome)?;
    }
    if target.kind == LocatorKind::Thread {
        // A thread's locator names its announcement.
        let thread = match receive::held_body(ctx.tx, &held)?.payload {
            Payload::Control(ControlPayload::Domain { name, body })
                if name == space::THREAD_CONTROL || name == space::RETAINED_THREAD_CONTROL =>
            {
                space::decode_thread(&name, &body)?.thread
            }
            _ => return Err(SdkError::Outcome(Outcome::TargetMismatch)),
        };
        return Ok(LocatorResolution::Thread {
            space: target.space,
            thread,
        });
    }
    Ok(match latest_version(ctx, &held)? {
        Some(latest) => LocatorResolution::Superseded {
            original: held.reference(),
            latest,
        },
        None => LocatorResolution::Resolved(held.reference()),
    })
}

/// The same for a message from before this member joined, which it holds in its archive (§7.3).
fn archived_target(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    target: &LocatorTarget,
) -> Result<Option<LocatorResolution>> {
    let Some(held) = crate::space_archive::held(ctx, record, target.seq)? else {
        return Ok(None);
    };
    if held.message.header_digest != target.header_digest {
        return Err(SdkError::Outcome(Outcome::TargetMismatch));
    }
    let versions = crate::space_archive::versions(ctx, record, held.message, held.sender)?;
    // An edit made since is among the messages this member received.
    let mut since = None;
    for version in &versions {
        since = since.max(
            ctx.tx
                .get::<Seq>(EDIT_OF_ARCHIVED, &archived_edit(*version, held.sender))?,
        );
    }
    let mut latest = versions.last().copied();
    if let Some(seq) = since
        && let Some(edit) = receive::message(ctx.tx, target.space, seq)?
    {
        if edit.has_content() && crate::dispatch::retention_gate(ctx, edit.reference())?.is_ok() {
            latest = Some(edit.reference());
        }
        latest = latest_version(ctx, &edit)?.or(latest);
    }
    Ok(Some(match latest {
        Some(latest) if latest != held.message => LocatorResolution::Superseded {
            original: held.message,
            latest,
        },
        _ => LocatorResolution::Resolved(held.message),
    }))
}

/// Edit chains followed at most this far (each step is one keyed read).
const MAX_EDIT_CHAIN: usize = 10_000;

/// The latest valid version of an edited message (§6.10, §6.12): its supersede chain followed
/// to the end, passing over versions burned or hidden here (their metadata rows keep the
/// chain). None when no later version is valid.
fn latest_version(ctx: &Ctx<'_>, held: &receive::MessageRecord) -> Result<Option<MessageRef>> {
    let space = held.reference().space;
    if held.superseded_by.is_none() {
        return Ok(None);
    }
    let root = edit_root(ctx.tx, held.reference())?;
    if let Some(seq) = ctx.tx.get::<Seq>(EDIT_TAIL, &seq_key(space, root))?
        && let Some(tail) = receive::message(ctx.tx, space, seq)?
        && tail.has_content()
        && crate::dispatch::retention_gate(ctx, tail.reference())?.is_ok()
    {
        return Ok(Some(tail.reference()));
    }
    let mut latest = None;
    let mut next = held.superseded_by;
    for _ in 0..MAX_EDIT_CHAIN {
        let Some(seq) = next else {
            break;
        };
        let Some(version) = receive::message(ctx.tx, space, seq)? else {
            break;
        };
        if version.sender != held.sender {
            break;
        }
        if version.has_content()
            && crate::dispatch::retention_gate(ctx, version.reference())?.is_ok()
        {
            latest = Some(version.reference());
        }
        next = version.superseded_by;
    }
    Ok(latest)
}

pub(crate) fn reply_state(ctx: &Ctx<'_>, reply: MessageRef) -> Result<ReplyState> {
    let held = receive::message(ctx.tx, reply.space, reply.seq)?
        .ok_or(SdkError::Outcome(Outcome::NotFound))?;
    let body = receive::held_body(ctx.tx, &held)?;
    let target = body.reply_to.ok_or(SdkError::Outcome(Outcome::NotFound))?;
    if target.space != reply.space {
        return Ok(ReplyState::TargetMismatch);
    }
    // The excerpt was dropped when its target burned; the marker is checked before anything
    // else, so nothing re-materializes it (spec 04 rules 16–17).
    if crate::burn::redacted(ctx.tx, reply)? {
        return Ok(ReplyState::TargetBurned);
    }
    let record = space::load(ctx.tx, reply.space)?;
    let feed: rtk_retention::feed::BurnFeed = ctx
        .tx
        .get(kind::BURN_FEED, reply.space.as_bytes())?
        .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(reply.space));
    // Redaction markers live in this endpoint's store and were checked above.
    let managed = rtk_retention::derivatives::ManagedQuotes::default();
    let roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let target_held = receive::message(ctx.tx, target.space, target.seq)?;
    if let Some(held_target) = &target_held {
        if held_target.reference().header_digest != target.header_digest {
            return Ok(ReplyState::TargetMismatch);
        }
        if held_target.status == MessageStatus::Burned {
            return Ok(ReplyState::TargetBurned);
        }
        // The target's own retention decision now: an elapsed trigger burns it here (and with
        // it this reply's excerpt); a hidden target lends no excerpt.
        if held_target.has_content() {
            if body.quote.is_some()
                && let Err(reason) =
                    crate::receive::verdict(crate::derivation::source_gate(ctx, held_target))?
            {
                return Ok(ReplyState::TargetUnavailable(Some(Quoted::Hidden(reason))));
            }
            match crate::dispatch::retention_gate(ctx, target)? {
                Ok(()) => {}
                Err(Outcome::TargetBurned) => return Ok(ReplyState::TargetBurned),
                Err(_) => return Ok(ReplyState::TargetUnavailable(None)),
            }
        }
    }
    let target_body = match &target_held {
        Some(_) => receive::message_body(ctx.tx, target.space, target.seq)?
            .map(|p| crate::store::stored_body(&p))
            .transpose()?,
        None => None,
    };
    let reply_class = rtk_retention::derivatives::SourceClass {
        source: held.reference(),
        sequenced_at: held.annotation.statement.delivered_at,
        burn: held.header.statement.burn_class.clone(),
        retention: held.header.statement.retention_class,
    };
    let held_target = match (&target_held, &target_body) {
        (Some(message), Some(body)) => Some(rtk_retention::derivatives::HeldTarget {
            message: rtk_retention::integrity::SequencedHeader {
                header: &message.header,
                annotation: &message.annotation,
            },
            body,
            local_copy: None,
        }),
        _ => None,
    };
    let sequencer = match &target_held {
        Some(held) => crate::sequencer::key_of(ctx, &held.annotation)?,
        None => crate::sequencer::key(ctx, target.space)?,
    };
    let relaxed = match (&target_held, &target_body) {
        (Some(source), Some(body)) => {
            let author = crate::reshare::decides(body, source.sender)?;
            crate::derivation::relaxed(ctx, target, author, Some(reply.seq))?
                .map(|policy| policy.quote)
        }
        _ => None,
    };
    let rendering = rtk_retention::derivatives::render_quote_with_relaxation(
        rtk_retention::derivatives::QuoteContext {
            reply: &reply_class,
            target,
            quote: body.quote.as_ref(),
            held: held_target,
            feed: &feed,
            managed: &managed,
            max_staleness: ctx.bounds()?.burn_sync_max_staleness(),
            devices: &roster,
            broker_key: &sequencer,
        },
        ctx.now,
        relaxed,
    );
    let _ = record;
    let text = body.quote.as_ref().map(|q| match &q.excerpt {
        Excerpt::Text(text) => text.clone(),
        Excerpt::SecretHandle(id) => format!("[secret {}]", id.to_bare_string()),
    });
    Ok(match rendering {
        Ok(rtk_retention::derivatives::QuoteRendering::Bare) => ReplyState::Resolved(None),
        Ok(rtk_retention::derivatives::QuoteRendering::Verified) => {
            ReplyState::Resolved(text.map(Quoted::Verified))
        }
        Ok(rtk_retention::derivatives::QuoteRendering::Unverified) => {
            ReplyState::TargetUnavailable(text.map(Quoted::Unverified))
        }
        Ok(rtk_retention::derivatives::QuoteRendering::Hidden(Outcome::TargetBurned)) => {
            ReplyState::TargetBurned
        }
        // A reply that names a later message than itself is refused by the check, not hidden.
        Ok(rtk_retention::derivatives::QuoteRendering::Hidden(Outcome::TargetMismatch))
        | Err(rtk_retention::Error::Refused(Outcome::TargetMismatch)) => ReplyState::TargetMismatch,
        Ok(rtk_retention::derivatives::QuoteRendering::Hidden(Outcome::TargetUnavailable)) => {
            ReplyState::TargetUnavailable(None)
        }
        Ok(rtk_retention::derivatives::QuoteRendering::Hidden(outcome)) => {
            if outcome == Outcome::QuoteHiddenSyncRequired {
                crate::burn_sync::schedule(ctx, reply.space)?;
            }
            if target_held.is_some() {
                ReplyState::Resolved(Some(Quoted::Hidden(outcome)))
            } else {
                ReplyState::TargetUnavailable(Some(Quoted::Hidden(outcome)))
            }
        }
        // The target arrived after the reply and does not bear the quote out: the quote is dropped
        // and the reply stays readable (§6.7 rule 8).
        Err(rtk_retention::Error::Refused(
            outcome @ (Outcome::QuoteNotInTarget | Outcome::QuoteWeakensClass),
        )) => ReplyState::Resolved(Some(Quoted::Hidden(outcome))),
        Err(error) => return Err(error.into()),
    })
}

pub(crate) fn snapshot(
    ctx: &Ctx<'_>,
    record: crate::request::RequestRecord,
    retire: bool,
) -> Result<RequestSnapshot> {
    let space = record.space;
    let mut lifecycle = crate::request_lifecycle::load(ctx, &record)?;
    lifecycle.tick(ctx.now.max(lifecycle.observed_at()))?;
    if retire {
        crate::safety::retire(ctx, space, &lifecycle)?;
    }
    // While nobody has the request, an executor's refusal is what became of it.
    let taken = record.claim.is_some_and(|claim| claim.expires() > ctx.now);
    let open = !taken && record.result.is_none();
    let last_generation = record.last_generation(ctx.tx)?;
    let mut outcome = lifecycle.outcome_at(ctx.now);
    if open && outcome == Some(Outcome::DurablyQueued) {
        if record.claim.is_none() && last_generation != Generation(0) {
            outcome = Some(Outcome::DeclinedByExecutor);
        }
        if record.requester == ctx.principal()? {
            // An exhaustion report can arrive ahead of the signed declines.
            // Only the ordered history establishes closure and authorizes erasure.
            outcome = crate::client::denial(ctx, record.message())?
                .filter(|o| *o != Outcome::NoWillingExecutor)
                // Of those that came before somebody took it, only that of a device that was let
                // in again still counts: it asks whoever asked to do something.
                .filter(|o| {
                    let returned =
                        matches!(o, Outcome::EpochStale | Outcome::OutcomeUnknown { .. });
                    record.claim.is_none() || returned
                })
                .or(outcome);
        }
    }
    let outcome = outcome.map(|outcome| crate::request::became(&record, outcome));
    Ok(RequestSnapshot {
        space: record.space,
        message: Some(record.message()),
        request: record.request_id(),
        thread: record.header.statement.thread,
        deadline: record.deadline,
        state: lifecycle.state(),
        accepted: lifecycle.accepted(),
        dispute_resolvers: crate::request_lifecycle::dispute_resolvers(ctx, &record)?,
        last_generation,
        outcome,
        result: record.result,
        claim_expires_at: record.claim.map(|claim| claim.expires()),
        claim: record
            .claim
            .map(|claim| (claim.device, claim.generation, claim.at)),
    })
}

const SUBMITTED: &str = "submitted-request";

/// A durable submission has a deadline before it has a sequenced header (§6.5).
pub(crate) fn queued_request(
    ctx: &Ctx<'_>,
    space: SpaceId,
    request: RequestId,
) -> Result<Option<RequestSnapshot>> {
    let Some((id, deadline)) = ctx
        .tx
        .get::<(OutboxId, Timestamp)>(SUBMITTED, &crate::request::key(space, request))?
    else {
        return Ok(None);
    };
    let entry =
        outbox::load(ctx.tx, id)?.ok_or_else(|| crate::store::missing("submitted request"))?;
    let lifecycle =
        rtk_delivery::RequestLifecycle::submit(request, Generation(1), entry.created_at, deadline)?;
    let outcome = match outbox::status(ctx, id)? {
        outbox::OutboxStatus::Failed(outcome)
            if !matches!(outcome, Outcome::OutcomeUnknown { .. }) =>
        {
            Some(outcome)
        }
        _ if ctx.now >= deadline => lifecycle.outcome_at(ctx.now),
        outbox::OutboxStatus::Held(outcome) | outbox::OutboxStatus::Failed(outcome) => {
            Some(outcome)
        }
        _ => lifecycle.outcome_at(ctx.now),
    };
    Ok(Some(RequestSnapshot {
        space,
        request,
        thread: entry.meta.thread,
        deadline,
        outcome,
        message: None,
        state: lifecycle.state(),
        accepted: false,
        dispute_resolvers: BTreeSet::new(),
        result: None,
        claim: None,
        last_generation: Generation(0),
        claim_expires_at: None,
    }))
}

pub(crate) const FOREIGN_PARENT: &str = "outbox-parent-space";

/// The target broker resolves a local parent first. Else require one
/// authenticated, readable origin. A delegate never borrows the host's read
/// authority, and an inaccessible origin looks just like an absent one.
pub(crate) fn parent_record(
    ctx: &Ctx<'_>,
    space: SpaceId,
    parent: RequestId,
) -> Result<crate::request::RequestRecord> {
    let held = if let Some(local) = crate::request::load(ctx.tx, space, parent)? {
        local
    } else {
        let me = ctx.principal()?;
        let mut found = None;
        for origin in crate::request::origins(ctx.tx, parent)? {
            let Some(record) = crate::space::find(ctx.tx, origin)? else {
                continue;
            };
            if !record.policy.holds_at(me, "read", ctx.now) || !record.is_operational() {
                continue;
            }
            let held = crate::request::require(ctx.tx, origin, parent)?;
            if held.history_only || crate::request::refused(ctx.tx, &held)? {
                continue;
            }
            if ctx.delegate.is_some() {
                let read = rtk_policy::OperationRequest {
                    space: Some(origin),
                    thread: Some(held.header.statement.thread),
                    ..rtk_policy::OperationRequest::new(crate::GATEWAY_READ, Vec::new())
                };
                if crate::receive::verdict(crate::delegate::require(ctx, &read))?.is_err() {
                    continue;
                }
            }
            crate::sequencer::verify_item(ctx, &held.annotation)?;
            if found.replace(held).is_some() {
                return Err(Outcome::TargetMismatch.into());
            }
        }
        found.ok_or(Outcome::DependencyMissing)?
    };
    crate::safety::require_current(ctx, &held)?;
    Ok(held)
}

pub(crate) fn queue_request(
    ctx: &mut Ctx<'_>,
    spec: RequestSpec,
    budget: Option<rtk_proto::BudgetClaim>,
    requested_id: Option<RequestId>,
    independently_reproducible_evidence: bool,
) -> Result<(OutboxId, RequestId)> {
    let descriptor = ctx.inner.registry.resolve(&spec.op);
    if spec.deadline <= ctx.now {
        return Err(SdkError::Outcome(Outcome::TimedOut));
    }
    crate::acceptance::check_creation(
        ctx,
        spec.space,
        spec.thread,
        spec.deadline,
        independently_reproducible_evidence,
    )?;
    let request_id = requested_id
        .or_else(|| ctx.delegate.as_ref().and_then(|d| d.typed_request))
        .unwrap_or_else(|| RequestId::from_bytes(ctx.random()));
    let mut foreign = None;
    let parent = match spec.parent {
        None => None,
        Some(parent) => {
            let held = parent_record(ctx, spec.space, parent)?;
            if crate::request::refused(ctx.tx, &held)? {
                return Err(Outcome::DependencyMissing.into());
            }
            if held.space != spec.space {
                foreign = Some((
                    held.space,
                    crate::safety::constraints(ctx, held.space, parent)?,
                ));
            }
            // An agent that has a part done goes on with the whole.
            if crate::dispatch::is_agent(ctx)? && crate::safety::asked_before(ctx, held.message())?
            {
                return Err(Outcome::EpochStale.into());
            }
            Some((
                parent,
                held.header.statement.ancestry_digest,
                held.header.statement.hop_count,
            ))
        }
    };
    let external = matches!(
        descriptor.effect_class,
        rtk_types::EffectClass::E2 | rtk_types::EffectClass::E3
    );
    let effect_key = external.then(|| EffectKey::generate(&mut *ctx.rng));
    outbox::check_effect_key(Some(descriptor.effect_class), effect_key.is_some())?;
    let mut compose = Compose::new(
        spec.space,
        spec.thread,
        Payload::Request(RequestPayload {
            feedback_key: None,
            op: spec.op.clone(),
            args: spec.args,
            deadline: spec.deadline,
            independently_reproducible_evidence,
        }),
    );
    // A request states nothing about derivatives, so what its author decided for the space holds.
    compose.derivative_policy = crate::derivation::standing_policy(ctx, spec.space)?;
    compose.budget_claim = budget;
    if let Some((_, constraints)) = &foreign {
        compose.parent_constraints = rtk_codec::to_vec(constraints)?;
    }
    compose.audience = spec.audience;
    compose.wake = spec.wake;
    compose.wake_targets = spec.wake_targets;
    compose.request = Some(RequestHeader {
        request_id,
        parent,
        op_class: descriptor.op_class,
        effect_class: Some(descriptor.effect_class),
        capability: Some(spec.capability),
        effect_key,
    });
    let id = outbox::queue(ctx, compose)?;
    if let Some((origin, _)) = foreign {
        ctx.tx.put(FOREIGN_PARENT, &id.0, &origin)?;
    }
    let key = crate::request::key(spec.space, request_id);
    if !ctx.tx.exists(SUBMITTED, &key)? {
        ctx.tx.put(SUBMITTED, &key, &(id, spec.deadline))?;
    }
    Ok((id, request_id))
}

pub(crate) fn held_question(
    ctx: &Ctx<'_>,
    held: &crate::request::RequestRecord,
) -> Result<ApprovalRequest> {
    let space = held.space;
    let request = held.request_id();
    let args = crate::request::args(ctx.tx, space, request)?;
    Ok(ApprovalRequest {
        question: None,
        space,
        thread: held.header.statement.thread,
        request,
        request_generation: crate::ceremony::REQUEST_GENERATION,
        op: held.op.clone(),
        args: args.to_vec(),
        scope: crate::ceremony::operation_scope(&held.op, &args, held.message())?,
    })
}
pub(crate) fn queue_question(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    thread: ThreadId,
    asked: ApprovalRequestPayload,
    audience: rtk_proto::Audience,
) -> Result<OutboxId> {
    let mut compose = Compose::new(space, thread, Payload::ApprovalRequest(asked));
    compose.audience = audience;
    outbox::queue(ctx, compose)
}
