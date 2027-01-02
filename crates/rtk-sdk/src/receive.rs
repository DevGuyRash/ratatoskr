//! The receive path (§6.4): a delivered message is authenticated, decrypted, and run through
//! steps 1–5 of the validation pipeline before anything about it is kept as content; a
//! commit is checked (§4.3) before its epoch is merged. A failure at any step keeps the message
//! out of every inbox and produces a typed denial back to the sender.
//!
//! MLS processing runs inside a savepoint of the endpoint transaction: a refused message rolls
//! back every MLS state write it caused (rtk-mls reloads its group from storage on each call),
//! while the denial and the cursor are still recorded in the same transaction. A failure of the
//! endpoint's own storage or runtime is not a refusal of the message: nothing is denied or
//! contradicted, the whole delivery rolls back with the cursor where it was, and the item comes
//! again.

use std::borrow::Cow;
use std::collections::BTreeMap;

use rtk_mls::Group;
use rtk_policy::{Boundary, ConsentResult, OperationRequest, verify_capability_within};
use rtk_proto::{
    AdmissionChecked, BurnNotice, ConsentApplied, Deliver, Denial, DeviceCertificate, HeaderHonest,
    Issuer, Opened, OperationClasses, Payload, Receipt, ReceiptKind, ReceiptSubject,
    RequestChecked, SealedBody, Signed, SignedAnnotation, SignedHeader, UnvalidatedMessage,
    ValidatedMessage,
};
use rtk_types::{
    DurationMs, HasOutcome, MessageRef, OpClass, Outcome, PrincipalId, Seq, SpaceId, Timestamp,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::endpoint::{Ctx, Endpoint, with_mls};
use crate::error::{Result, SdkError};
use crate::facts;
use crate::outbox::{self, EntryKind, EntryState};
use crate::space::{self, SpaceRecord, SpaceState};
use crate::store::{Tx, kind, seq_key};

/// What processing one delivery produced: the receipts this endpoint issues and, when the
/// message was refused, the typed denial for its sender (§6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryReport {
    /// The delivered message.
    pub message: MessageRef,
    /// Receipts to report: `delivered-to-endpoint` after step 1, `validated` after step 5.
    pub receipts: Vec<Signed<Receipt>>,
    /// The typed denial, forwarded to the sender by the broker.
    pub denial: Option<Denial>,
    /// Local bundle outcome only. Expiry is not a denial sent to the author.
    pub expired_undelivered: bool,
}

/// How a held message stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MessageStatus {
    /// Passed steps 1–5.
    Validated,
    /// Refused at a step. Only a separate report may use retained evidence.
    Denied(Outcome),
    /// This device's own message.
    Own,
    /// An MLS commit.
    Commit,
    /// Burned: plaintext deleted, the metadata row kept for references.
    Burned,
    /// Accepted from a stale bundle as history only.
    HistoryOnly,
    /// Its header only: the message was not addressed to this endpoint (§6.3 audience).
    NotAddressed,
    /// Its header only: the message was addressed here but its content was not delivered.
    Withheld,
}

/// One message this endpoint holds. The padded body plaintext is in the secret column.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct MessageRecord {
    pub annotation: SignedAnnotation,
    pub header: SignedHeader,
    /// The original broker frame.
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    /// Only broker-readable frames need a separate ciphertext for transport (§5.1).
    #[serde(with = "serde_bytes", default, skip_serializing_if = "Vec::is_empty")]
    pub bundled: Vec<u8>,
    pub sender: PrincipalId,
    /// The sender device's certificate as MLS authenticated it.
    pub sender_certificate: Option<DeviceCertificate>,
    pub status: MessageStatus,
    pub received_at: Timestamp,
    /// The later message that superseded this one (an edit).
    pub superseded_by: Option<Seq>,
    /// For a refused message, the pipeline step that refused it (§6.4), kept for explain.
    pub refused_at: Option<u8>,
    /// New principals, counted against the roster immediately before this commit (§17.6).
    #[serde(default)]
    pub joined: u64,
    /// Sender's live named roles before applying this position (§12.2, §21.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<(String, rtk_types::Generation)>>,
    /// Authority in force before this position, independent of sequencer succession.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_generation: Option<rtk_types::Generation>,
}

fn sender_roles(
    policy: &crate::SpacePolicy,
    sender: PrincipalId,
    at: rtk_types::Timestamp,
) -> Vec<(String, rtk_types::Generation)> {
    if !policy.rights.contains_key(&sender)
        || policy.is_guest(sender)
        || policy.rules(sender).is_some_and(|rules| rules.revoked)
    {
        return vec![];
    }
    policy
        .roles_of(sender, Some(at))
        .map(|role| (role.role.clone(), role.version))
        .collect()
}

impl MessageRecord {
    pub(crate) fn erase_frame(&mut self) {
        self.mls.clear();
        self.bundled.clear();
    }

    pub fn reference(&self) -> MessageRef {
        self.annotation.statement.message_ref()
    }

    /// Whether this endpoint held the message's content (sent, validated, or history).
    pub fn has_content(&self) -> bool {
        matches!(
            self.status,
            MessageStatus::Validated | MessageStatus::Own | MessageStatus::HistoryOnly
        )
    }
}

pub(crate) fn message(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Option<MessageRecord>> {
    tx.get(kind::MESSAGE, &seq_key(space, seq))
}

/// The record of a message that another record of this endpoint's own (a request it holds, an
/// entry of its inbox) names as held. Where that record is missing the storage failed: a fault of
/// this endpoint, not the `not-found` that answers a message a caller names without this
/// endpoint ever holding it ([`message`]).
pub(crate) fn held(tx: &Tx<'_>, message: MessageRef) -> Result<MessageRecord> {
    tx.require(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        "message record",
    )
}

/// The plaintext column of a message, as stored. A reader that needs the body goes through the
/// ones below, which tell an absent body that was burned from one that was lost. The two that read
/// it raw can do without it and say so: the walk up a reply chain whose ancestors are not held
/// yields no depth bound, and a reply's rendering reports its target as unavailable.
pub(crate) fn message_body(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    tx.get_secret(kind::MESSAGE, &seq_key(space, seq))
}

/// The plaintext of a message, by what its record says of it. A record that holds the content
/// (`has_content`) says the body is there, so storage that does not return it has failed: a fault
/// of this endpoint that says nothing about the message, unless this endpoint recorded that the
/// content is gone ([`crate::dispatch::content_gone`]), which is the burn. A record settled as
/// burned says so itself; any other kept a header only, and has no body to read.
pub(crate) fn held_plaintext(tx: &Tx<'_>, held: &MessageRecord) -> Result<Zeroizing<Vec<u8>>> {
    let message = held.reference();
    match held.status {
        MessageStatus::Validated | MessageStatus::Own | MessageStatus::HistoryOnly => {
            crate::store::kept(
                message_body(tx, message.space, message.seq)?,
                "message body",
                || crate::dispatch::content_gone(tx, message),
            )
        }
        MessageStatus::Burned => Err(SdkError::Outcome(Outcome::TargetBurned)),
        _ => Err(SdkError::Outcome(Outcome::NotVisible)),
    }
}

/// A held body padded again to the size its signed header names. A sent message keeps its body
/// unpadded, so whoever checks it again restores the zero padding that the signed size was taken
/// over. A body that arrived is stored padded and stays as it is. `None` for a body longer than
/// the header names.
pub(crate) fn as_sent(header: &rtk_proto::PublicHeader, body: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let size = usize::try_from(header.size_bucket.0).ok()?;
    if body.len() > size {
        return None;
    }
    let mut padded = Zeroizing::new(Vec::with_capacity(size));
    padded.extend_from_slice(body);
    padded.resize(size, 0);
    Some(padded)
}

/// The sealed body of a message this endpoint holds, as it stored it: it decoded when the
/// endpoint composed or opened it, so what no longer decodes is a fault of its own storage.
pub(crate) fn held_body(tx: &Tx<'_>, held: &MessageRecord) -> Result<SealedBody> {
    crate::store::stored_body(&held_plaintext(tx, held)?)
}

/// [`held_body`], checked again against the commitment of the header that was verified when the
/// message was stored. A body that no longer opens its commitment was damaged in storage: a fault
/// of this endpoint, not a signature that is wrong. A reply whose quoted message burned lost its
/// excerpt here, so nobody else could check this copy: `target-burned`.
pub(crate) fn held_opened(
    tx: &Tx<'_>,
    held: &MessageRecord,
) -> Result<(Zeroizing<Vec<u8>>, SealedBody)> {
    let bytes = held_plaintext(tx, held)?;
    if crate::burn::redacted(tx, held.reference())? {
        return Err(Outcome::TargetBurned.into());
    }
    let body = crate::store::stored_body(&bytes)?;
    let opening = body
        .encode()
        .map_err(|_| crate::store::corrupt("message body"))?;
    verify_held(held, &body, &opening)?;
    Ok((bytes, body))
}

pub(crate) fn verify_held(held: &MessageRecord, body: &SealedBody, opening: &[u8]) -> Result<()> {
    let header = &held.header.statement;
    fn damaged<E>(_: E) -> SdkError {
        crate::store::corrupt("message body")
    }
    rtk_crypto::verify_opening(
        &header.content_commitment,
        &body.franking_key,
        &header.commitment_input().map_err(damaged)?,
        opening,
    )
    .map_err(damaged)
}

pub(crate) fn device_receipt(
    ctx: &Ctx<'_>,
    kind: ReceiptKind,
    message: MessageRef,
) -> Result<Signed<Receipt>> {
    let receipt = Receipt::new(
        kind,
        ReceiptSubject::Message(message),
        Issuer::Device(ctx.inner.device),
        ctx.now,
    )?;
    Ok(Signed::sign(receipt, ctx.inner.keys().signing())?)
}

/// A step failed: record the denial row (with the step, for explain) and report it to the
/// sender. The caller queues the report durably with the rest of the item's effects.
#[allow(clippy::too_many_arguments)]
fn deny(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    mls: &[u8],
    sender: PrincipalId,
    policy: Option<&crate::SpacePolicy>,
    step: u8,
    outcome: Outcome,
    receipts: Vec<Signed<Receipt>>,
) -> Result<DeliveryReport> {
    let message = annotation.statement.message_ref();
    rtk_env::log::note!(
        Refused,
        rtk_env::log::Step::Reception,
        "refused a delivered message before injection",
        space = message.space,
        seq = message.seq,
        sender,
        check = step,
        outcome
    );
    ctx.tx.put(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation: annotation.clone(),
            header: header.clone(),
            bundled: if annotation.statement.space == header.statement.space {
                crate::bundle::protect(ctx, header, mls)?
            } else {
                Vec::new()
            },
            mls: mls.to_vec(),
            sender,
            sender_certificate: None,
            status: MessageStatus::Denied(outcome.clone()),
            received_at: ctx.now,
            superseded_by: None,
            refused_at: Some(step),
            joined: 0,
            authority_generation: policy.map(crate::SpacePolicy::authority_generation),
            roles: policy
                .map(|policy| sender_roles(policy, sender, annotation.statement.delivered_at)),
        },
    )?;
    Ok(DeliveryReport {
        message,
        receipts,
        denial: Some(feedback(ctx.tx, message, outcome)?),
        expired_undelivered: false,
    })
}

/// Queue an item's receipts and denial for the broker in the item's own transaction, so a
/// connection lost after processing never loses them (they are sent and deleted by the session).
pub(crate) fn queue_report(ctx: &mut Ctx<'_>, report: &DeliveryReport) -> Result<()> {
    for receipt in &report.receipts {
        crate::dispatch::queue_receipt(ctx, receipt.clone())?;
    }
    if let Some(denial) = &report.denial {
        queue_denial(ctx.tx, denial.message, denial.outcome.clone())?;
        crate::reputation::bounced(ctx, denial.message, &denial.outcome)?;
    }
    Ok(())
}

/// Queue a typed denial to a message's sender (once per message).
pub(crate) fn queue_denial(tx: &Tx<'_>, message: MessageRef, outcome: Outcome) -> Result<()> {
    let key = seq_key(message.space, message.seq);
    if tx.exists(kind::DENIAL_SENT, &key)? {
        return Ok(());
    }
    queue_feedback(tx, &key, message, outcome)
}

/// Record the deduplication marker and the feedback awaiting broker acknowledgement together.
pub(crate) fn queue_feedback(
    tx: &Tx<'_>,
    key: &[u8],
    message: MessageRef,
    outcome: Outcome,
) -> Result<()> {
    tx.put(kind::DENIAL_SENT, key, &())?;
    tx.put(kind::DENIAL_OUT, key, &feedback(tx, message, outcome)?)
}

fn feedback(tx: &Tx<'_>, message: MessageRef, outcome: Outcome) -> Result<Denial> {
    let mut denial = Denial {
        message,
        outcome,
        sealed_rule: None,
    };
    if denial.outcome == Outcome::DeclinedByExecutor
        || denial.outcome == Outcome::DeclinedByRecipientPolicy
    {
        denial.outcome = Outcome::DeclinedByRecipientPolicy;
        denial.sealed_rule = crate::request::disclosure(tx, &seq_key(message.space, message.seq))?
            .and_then(|(_, sealed)| sealed);
    }
    Ok(denial)
}

/// Steps 2–5 for an opened message (§6.4), as checked again at every action boundary.
/// `Ok(Err(_))` is the verdict about the message; `Err(_)` is a fault of this endpoint's own
/// storage or runtime, which says nothing about the message.
pub(crate) fn validate_opened_execution(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
) -> Result<std::result::Result<ValidatedMessage, Outcome>> {
    match validate_steps(ctx, record, opened, sender, Boundary::ToolCall) {
        Ok(validated) => Ok(Ok(validated)),
        Err(Rejection::Step(_, outcome)) => Ok(Err(outcome)),
        Err(Rejection::Local(error)) => Err(error),
    }
}

pub(crate) fn validate_opened(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
) -> Result<std::result::Result<ValidatedMessage, Outcome>> {
    match validate_steps(ctx, record, opened, sender, Boundary::Dispatch) {
        Ok(validated) => Ok(Ok(validated)),
        Err(Rejection::Step(_, outcome)) => Ok(Err(outcome)),
        Err(Rejection::Local(error)) => Err(error),
    }
}

/// Why steps 2–5 did not validate a message.
enum Rejection {
    /// The message failed this step with this outcome.
    Step(u8, Outcome),
    /// This endpoint's own storage or runtime failed during the check, so nothing is known about
    /// the message: the delivery rolls back instead of being denied.
    Local(SdkError),
}

impl From<(u8, Outcome)> for Rejection {
    fn from((step, outcome): (u8, Outcome)) -> Self {
        Rejection::Step(step, outcome)
    }
}

/// The rejection of `step` for an error of its check: the error's outcome, unless the error is
/// this endpoint's own fault.
fn at_step(step: u8) -> impl Fn(SdkError) -> Rejection {
    move |error| {
        if item_error(&error) {
            Rejection::Step(step, error.outcome())
        } else {
            Rejection::Local(error)
        }
    }
}

/// Steps 2–5 for an opened message (§6.4), naming the step that refused. Each step's evidence
/// is produced only by its check.
fn validate_steps(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
    boundary: Boundary,
) -> std::result::Result<ValidatedMessage, Rejection> {
    let sequenced_at = opened.annotation().statement.delivered_at;
    let judged = no_earlier_than(ctx, sequenced_at, |ctx| {
        judge_item(ctx, record, opened, sender, boundary)
    })?;
    apply_consent(ctx, record, sender, judged)
}

/// A message that passed steps 2–4.
struct Judged {
    opened: Opened,
    admission: AdmissionChecked,
    honesty: HeaderHonest,
    request: RequestChecked,
}

/// Steps 2–4: whether the sender could send this. They are asked at `ctx.now`. When an item arrives
/// that is the time the sequencer gave it, or a member that reads it late, when the sender has
/// replaced its device, its role has run out or a deadline has passed, would hold another history
/// than one that was there (§6.13). Before the item is acted on they are asked again, now.
fn judge_item(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
    boundary: Boundary,
) -> std::result::Result<Judged, Rejection> {
    let header = &opened.header().statement;
    record
        .check_thread(header.thread, &opened.body().payload)
        .map_err(at_step(3))?;
    crate::mention::check_ranges(&opened.body().payload, &opened.body().mentions)
        .map_err(at_step(3))?;
    if crate::state_control::hides_what_it_takes(header, &opened.body().payload) {
        return Err(Rejection::Step(3, Outcome::HeaderMismatch));
    }
    if let Some(rtk_proto::StateChange::Subscription(follow)) = header.claimed_state_change
        && !matches!(&opened.body().payload,
            Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
                if name == crate::ops::SUBSCRIPTION_CONTROL
                    && rtk_codec::from_slice(body).ok() == Some((header.thread, follow)))
    {
        return Err(Rejection::Step(3, Outcome::HeaderMismatch));
    }
    // A control of the space's own state is judged where it is applied, by the control and the
    // sequence alone. What the steps below read of this endpoint's own history, identity facts,
    // delegations or consents differs between members, and must not decide it.
    if crate::state_control::of(&opened.body().payload).is_some() {
        let admission = AdmissionChecked::attest(&opened);
        let honesty = HeaderHonest::check(&opened, None, false).map_err(|e| (3, e.outcome()))?;
        let request = RequestChecked::not_a_request(&opened).map_err(|e| (4, e.outcome()))?;
        return Ok(Judged {
            opened,
            admission,
            honesty,
            request,
        });
    }
    // Step 2: the sender device was validly admitted (§4.3): its certificate is the recorded,
    // active certificate in its principal's authenticated chain.
    facts::check_certificate(ctx.tx, ctx.now, &ctx.inner.trust, sender).map_err(
        |error| match error {
            rtk_mls::Error::Storage(_) => Rejection::Local(error.into()),
            _ => Rejection::Step(2, Outcome::NotAdmitted),
        },
    )?;
    let admission = AdmissionChecked::attest(&opened);
    // Step 3: header honesty, including the quote rules: a quote names a target in this space
    // and carries its excerpt's own digest, and never weakens the target's class.
    let header = opened.header().statement.clone();
    check_quote(ctx, record, &opened).map_err(at_step(3))?;
    crate::lineage::check(ctx, &opened, sender).map_err(at_step(3))?;
    let registry = match &opened.body().payload {
        Payload::Request(request) => {
            let descriptor = ctx.inner.registry.resolve(&request.op);
            Some(OperationClasses {
                op_class: descriptor.op_class,
                effect_class: descriptor.effect_class,
            })
        }
        _ => None,
    };
    let weakens = quote_weakens_target(ctx, record, &opened).map_err(at_step(3))?;
    let honesty = HeaderHonest::check(&opened, registry, weakens).map_err(|e| (3, e.outcome()))?;
    // Step 4: the sender's right to post this kind in the space; for a request, the capability
    // token, ancestry and hop limit, and the budget; for a result, its lineage and the claim's
    // fence.
    if !record
        .policy
        .posts(sender.principal, &header.kind, header.thread, ctx.now)
    {
        return Err(Rejection::Step(4, Outcome::PolicyDenied));
    }
    // A report goes to the declared moderator and nobody else: whoever it is made to is all that
    // can burn it besides its author.
    if header.kind == rtk_types::Kind::Report
        && !crate::reporting::addressed_to_moderator(&record.policy, &header)
    {
        return Err(Rejection::Step(4, Outcome::PolicyDenied));
    }
    if record.policy.is_guest(sender.principal) {
        crate::join_link::guest_says(&opened.body().payload).map_err(at_step(4))?;
    }
    if let Payload::Control(rtk_proto::ControlPayload::Domain { name, body }) =
        &opened.body().payload
        && name == space::ADMISSION_CONTROL
    {
        let at = opened.annotation().statement.delivered_at;
        space::check_admission_data(ctx, record.space, sender.device, at, body)
            .map_err(at_step(4))?;
    }
    let attribution = crate::delegate::recorded_attribution(
        ctx,
        record.space,
        sender.device,
        header.idempotency_key,
    )
    .map_err(at_step(4))?
    .map(|signed| signed.statement);
    crate::delegate::check_received(
        ctx,
        record,
        &header,
        sender,
        &opened.body().payload,
        attribution,
    )
    .map_err(at_step(4))?;
    let request = match &opened.body().payload {
        Payload::Request(payload) => {
            check_request(ctx, record, &opened, sender, payload, boundary).map_err(at_step(4))?;
            RequestChecked::attest(&opened)
        }
        Payload::Result(payload) => {
            crate::request::check_result(
                ctx.tx,
                &header,
                payload,
                opened.annotation().statement.message_ref(),
                sender.principal,
            )
            .map_err(at_step(4))?;
            RequestChecked::not_a_request(&opened).map_err(|e| (4, e.outcome()))?
        }
        _ => RequestChecked::not_a_request(&opened).map_err(|e| (4, e.outcome()))?,
    };
    Ok(Judged {
        opened,
        admission,
        honesty,
        request,
    })
}

/// Step 5: what this principal consents to is its own choice, so it is asked now.
fn apply_consent(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: &DeviceCertificate,
    judged: Judged,
) -> std::result::Result<ValidatedMessage, Rejection> {
    let Judged {
        opened,
        admission,
        honesty,
        request,
    } = judged;
    let header = opened.header().statement.clone();
    // Step 5: the recipient's consent (§12.9). Requests are dispatch actions; secrets need the
    // recipient's consent to receive them; mentions and wakes are decided by the dispatch gates.
    match &opened.body().payload {
        Payload::Request(payload) => {
            let result = dispatch_consent(
                ctx,
                record,
                sender.principal,
                &header,
                &payload.op,
                opened.annotation().statement.message_ref(),
            )
            .map_err(at_step(5))?;
            if !result.is_allow() {
                if crate::extension::withdrawn(ctx.tx, &payload.op).map_err(Rejection::Local)? {
                    return Err(Rejection::Step(5, Outcome::CapabilityAbsent));
                }
                crate::request::record_refusal_rule(
                    ctx,
                    opened.annotation().statement.message_ref(),
                    payload,
                    &result,
                    record,
                    sender.principal,
                    header.thread,
                )
                .map_err(Rejection::Local)?;
                return Err(Rejection::Step(5, Outcome::DeclinedByExecutor));
            }
        }
        Payload::Secret(secret) => {
            crate::secret_consent::receive(
                ctx,
                record,
                sender.principal,
                header.thread,
                opened.annotation().statement.message_ref(),
                secret,
            )
            .map_err(at_step(5))?;
        }
        _ => {}
    }
    let consent = ConsentApplied::attest(&opened);
    ValidatedMessage::new(opened, admission, honesty, request, consent)
        .map_err(|e| Rejection::Step(5, e.outcome()))
}

/// Step 3's quote shape (§6.7): a quote rides on a reply to a message of the same space, and its
/// digest is its own excerpt's (redaction markers are keyed by it).
///
/// What the check reads from this endpoint's own storage is not evidence about the message: a
/// failed read, or a stored record that does not decode, is this endpoint's fault and comes back
/// as such, apart from the verdicts it reaches about the quote itself.
fn check_quote(ctx: &Ctx<'_>, record: &SpaceRecord, opened: &Opened) -> Result<()> {
    let body = opened.body();
    if let Some(target) = body.reply_to
        && target.space != record.space
    {
        return Err(Outcome::HeaderMismatch.into());
    }
    if let Some(quote) = &body.quote {
        if body.reply_to.is_none() {
            return Err(Outcome::HeaderMismatch.into());
        }
        let digest = rtk_retention::derivatives::excerpt_digest(&quote.excerpt)?;
        if digest != quote.excerpt_digest {
            return Err(Outcome::QuoteNotInTarget.into());
        }
        if let Some(target) = body.reply_to {
            // A reference to some other message than the one held at this position, or to a later
            // one: the reply stays readable, flagged and without its quote (§6.7 rule 7).
            let reply = opened.annotation().statement.seq;
            let held = message(ctx.tx, target.space, target.seq)?
                .filter(|held| held.reference() == target && target.seq < reply);
            // A target whose content burned has no body to check the quote against, and its
            // excerpt is not shown. One that this endpoint holds and cannot read is a fault of
            // its storage: the quote is not taken as valid for want of a body.
            let target_body = match &held {
                Some(held) if held.has_content() => verdict(held_body(ctx.tx, held))?.ok(),
                _ => None,
            };
            if let (Some(held), Some(target_body)) = (&held, &target_body) {
                let feed = ctx
                    .tx
                    .get::<rtk_retention::feed::BurnFeed>(kind::BURN_FEED, record.space.as_bytes())?
                    .unwrap_or_else(|| rtk_retention::feed::BurnFeed::new(record.space));
                let roster = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
                let source = rtk_retention::derivatives::SourceClass {
                    source: opened.annotation().statement.message_ref(),
                    sequenced_at: opened.annotation().statement.delivered_at,
                    burn: opened.header().statement.burn_class.clone(),
                    retention: opened.header().statement.retention_class,
                };
                // Rendering and validation share the same membership/digest/retention checks.
                // A stale burn feed can hide a valid quote but cannot make a fabricated one valid.
                rtk_retention::derivatives::render_quote(
                    rtk_retention::derivatives::QuoteContext {
                        reply: &source,
                        target,
                        quote: Some(quote),
                        held: Some(rtk_retention::derivatives::HeldTarget {
                            message: rtk_retention::integrity::SequencedHeader {
                                header: &held.header,
                                annotation: &held.annotation,
                            },
                            body: target_body,
                            local_copy: None,
                        }),
                        feed: &feed,
                        managed: &rtk_retention::derivatives::ManagedQuotes::default(),
                        max_staleness: ctx.bounds()?.burn_sync_max_staleness(),
                        devices: &roster,
                        broker_key: &crate::sequencer::key_of(ctx, &held.annotation)?,
                    },
                    ctx.now,
                )?;
            }
        }
    }
    Ok(())
}

/// Public operation facts shared by dispatch and its published-consent preview.
pub(crate) fn dispatch_world(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    thread: rtk_types::ThreadId,
    op: &str,
) -> Result<rtk_policy::ConsentWorld> {
    Ok(rtk_policy::ConsentWorld {
        operation: Some(op.to_owned()),
        operation_effect_class: Some(ctx.inner.registry.resolve(op).effect_class),
        ..crate::consent::world(ctx, record, sender, Some(thread))?
    })
}

/// This principal's consent to execute `op` for `sender`.
pub(crate) fn dispatch_consent(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    header: &rtk_proto::PublicHeader,
    op: &str,
    message: MessageRef,
) -> Result<ConsentResult> {
    let identity = ctx.identity()?;
    let mut world = dispatch_world(ctx, record, sender, header.thread, op)?;
    let mut rules = crate::consent::for_decision(ctx)?;
    // Consent is what a principal accepts from others (§12.9), and the operator's allow-list says
    // what its endpoint executes for them. A request of its own, such as the use of a secret, a
    // notice or a link it creates, is its own act: authority, approvals and its executor's checks
    // decide it, and a rule it published that denies the operation still does. What its gateway
    // sends for a delegate is the delegate's request, whoever signs the message. A use of a secret
    // it handed to a delegate on its own machine is its own act: its gate carries that out.
    let delegated = match crate::delegate::writer(ctx, header)? {
        None => false,
        Some(_) if header.sender_device != ctx.inner.device => true,
        Some(delegate) if op == "secret.use" && header.capability_ref.as_ref().is_some() => {
            let admitted = ctx
                .tx
                .get::<(PrincipalId, [u8; 32])>("gateway-use", &header.idempotency_key.0)?;
            let own = admitted.is_some_and(|(who, digest)| {
                who == delegate
                    && header
                        .capability_ref
                        .as_ref()
                        .is_some_and(|token| rtk_crypto::sha256(&token.0) == digest)
            });
            !own && !crate::local_delegate::may_use_secrets(ctx, delegate, op)?
        }
        Some(delegate) => !crate::local_delegate::may_use_secrets(ctx, delegate, op)?,
    };
    let own = sender == ctx.principal()? && !delegated;
    if own {
        // The principal is its own org, whether or not an agent policy names one: an
        // external (E3) act of its own is not another org's.
        let own = identity.credential.statement.org;
        let policy = rules.policy.get_or_insert_with(Default::default);
        policy.operation_allow_list.insert(op.to_owned());
        policy.own_org = Some(own);
        world.sender_org = Some(own);
    }
    let action = rtk_proto::ConsentAction::Dispatch;
    let current = rules.evaluate(ctx, action, &world, own)?;
    let result = if own {
        current
    } else {
        crate::consent::at_event(ctx, message, action, &world, current)?
    };
    if matches!(result, ConsentResult::Ask) && crate::consent_ask::granted(ctx, message)? {
        return Ok(ConsentResult::Allow { ceiling: None });
    }
    Ok(result)
}

/// Step 4 (§6.4): the capability token against effective authority for this operation and
/// executor, the ancestry and hop limit, and the budget reservation. An error of this
/// endpoint's own storage is returned as such, not as a verdict about the request.
fn check_request(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    opened: &Opened,
    sender: &DeviceCertificate,
    payload: &rtk_proto::RequestPayload,
    boundary: Boundary,
) -> Result<()> {
    let header = &opened.header().statement;
    let annotation = &opened.annotation().statement;
    let sequenced_at = annotation.delivered_at;
    if payload.deadline <= ctx.now {
        return Err(Outcome::TimedOut.into());
    }
    if payload.args.len() > rtk_policy_args_limit() {
        return Err(Outcome::Malformed.into());
    }
    // The child sequencer attests only the parent digest and depth it verified.
    let inherited = &opened.body().lineage.parent_constraints;
    let parent = match (header.parent_request, annotation.proven_parent) {
        (Some(request), Some((digest, hop_count))) if !inherited.is_empty() => {
            Some(rtk_delivery::ParentAncestry {
                request,
                digest,
                hop_count,
            })
        }
        (_, Some(_)) => return Err(Outcome::HeaderMismatch.into()),
        (_, None) if !inherited.is_empty() => return Err(Outcome::HeaderMismatch.into()),
        (None, None) => None,
        (Some(parent), None) => Some(
            crate::safety::parent_ancestry(ctx, record.space, parent)?
                .ok_or(Outcome::DependencyMissing)?,
        ),
    };
    let root_authorized = record
        .policy
        .holds_at(sender.principal, "request:root", ctx.now);
    crate::budget::check(
        ctx,
        record,
        opened.header(),
        opened.annotation(),
        payload.deadline,
    )?;
    let limit = annotation
        .request_hop_limit
        .unwrap_or(rtk_broker::config::DEFAULT_MAX_HOPS);
    let limit = ctx
        .tx
        .get::<rtk_broker::SpacePolicy>(crate::join::BROKER_POLICY, record.space.as_bytes())?
        .map_or(limit, |policy| limit.min(policy.max_hops));
    rtk_delivery::validate_header_ancestry(header, parent, root_authorized, limit)?;
    // The policy generation the sender acted under is newer than this endpoint's: the
    // decision would use a stale policy input, so it fails closed (§4.10 rule 141).
    if header.policy_generation > space::header_generation(ctx.tx, record)? {
        return Err(Outcome::PolicyInputStale.into());
    }
    authority(
        ctx,
        record,
        header,
        sender,
        (&payload.op, &payload.args),
        boundary,
        inherited,
    )?;
    if payload.independently_reproducible_evidence {
        // Admission uses the actual parent envelope and original sequencing time, before
        // validation receipts or request records can attest the contract (PRD §8.4).
        let envelope = crate::space_management::message_envelope(ctx.tx, record, header)?;
        rtk_retention::policy::AcceptanceContract::evidence(
            payload.deadline,
            header.closing_windows(),
        )
        .check_evidence(
            &envelope,
            &header.burn_class,
            sequenced_at,
            opened.body().first_file_end(sequenced_at),
        )?;
    }
    Ok(())
}

/// The authority of a typed request at one action boundary (§4.10 rule 144, §12.1): its
/// capability token, holder-bound to the sender's device key and scoped to this space, verified
/// for `op` and `args` now, against effective authority. The same check runs at dispatch and
/// again at every tool call the request's execution makes.
pub(crate) fn authority(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    header: &rtk_proto::PublicHeader,
    sender: &DeviceCertificate,
    (op, args): (&str, &[u8]),
    boundary: Boundary,
    parent_constraints: &[u8],
) -> Result<()> {
    let operation = OperationRequest {
        space: Some(record.space),
        thread: Some(header.thread),
        target: header.audience.sole_target(),
        wake_requested: header.wake_requested,
        budget: header.budget_claim.as_ref().map(|c| c.ledger.clone()),
        ..OperationRequest::new(op.to_owned(), args.to_vec())
    };
    let request_id = if header.kind == rtk_types::Kind::Request {
        Some(header.request_id)
    } else {
        header.parent_request
    };
    if let Some(request) = request_id {
        crate::safety::boundary(ctx, record.space, request)?;
        let inherited = if crate::request::load(ctx.tx, record.space, request)?.is_some() {
            crate::safety::constraints(ctx, record.space, request)?
        } else if !parent_constraints.is_empty() {
            rtk_codec::from_slice(parent_constraints)?
        } else if let Some(parent) = header.parent_request {
            crate::safety::boundary(ctx, record.space, parent)?;
            crate::safety::constraints(ctx, record.space, parent)?
        } else {
            rtk_policy::InheritedConstraints::default()
        };
        let member = crate::posture::current(
            ctx.tx,
            &ctx.inner.trust,
            (sender.principal, sender.device),
            ctx.now,
        )?
        .map(|p| p.declaration);
        if !inherited.permits(
            &operation,
            member.as_ref(),
            ctx.inner.registry.resolve(op).effect_class,
        ) {
            return Err(Outcome::PolicyDenied.into());
        }
    }
    let attribution = crate::delegate::recorded_attribution(
        ctx,
        record.space,
        sender.device,
        header.idempotency_key,
    )?
    .map(|signed| signed.statement);
    operation_authority_constraints(
        ctx,
        record,
        sender,
        &operation,
        header
            .capability_ref
            .as_ref()
            .ok_or(Outcome::PolicyDenied)?,
        attribution.as_ref().map_or(sender.device_key, |a| a.holder),
        boundary,
        attribution.is_some(),
        request_id,
        // At receipt the sender is judged at the sequenced time. Only the
        // recipient can apply consent now (step 5), including holding an Ask.
        // Tool calls revalidate the held request through both steps first.
        rtk_policy::check_request_sender,
    )
    .and_then(|(rights, inherited)| {
        let _ = rights;
        if header.kind == rtk_types::Kind::Request {
            ctx.tx.put(
                "validated-request-constraints",
                &crate::request::key(record.space, header.request_id),
                &inherited,
            )?;
        }
        Ok(())
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn operation_authority(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: &DeviceCertificate,
    operation: &OperationRequest,
    capability: &rtk_proto::CapabilityRef,
    holder: rtk_crypto::VerifyingKey,
    boundary: Boundary,
    intersect_member: bool,
) -> Result<std::collections::BTreeSet<rtk_policy::Right>> {
    operation_authority_constraints(
        ctx,
        record,
        sender,
        operation,
        capability,
        holder,
        boundary,
        intersect_member,
        None,
        |input| {
            let decision = rtk_policy::effective_authority(input);
            if decision.allowed {
                Ok(())
            } else {
                Err(decision.outcome.unwrap_or(Outcome::PolicyDenied))
            }
        },
    )
    .map(|(rights, _)| rights)
}

#[allow(clippy::too_many_arguments)]
fn operation_authority_constraints(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: &DeviceCertificate,
    operation: &OperationRequest,
    capability: &rtk_proto::CapabilityRef,
    holder: rtk_crypto::VerifyingKey,
    boundary: Boundary,
    intersect_member: bool,
    request: Option<rtk_types::RequestId>,
    check: fn(&rtk_policy::AuthorityInput<'_>) -> std::result::Result<(), Outcome>,
) -> Result<(
    std::collections::BTreeSet<rtk_policy::Right>,
    rtk_policy::InheritedConstraints,
)> {
    let mut registry = if intersect_member {
        Cow::Owned(crate::delegate::authority_registry(ctx, &operation.op)?)
    } else {
        Cow::Borrowed(&ctx.inner.registry)
    };
    crate::links::amend_registry(&mut registry, operation);
    let registry: &rtk_policy::OperationRegistry = &registry;
    if record.policy.kind == crate::SpaceKind::Group {
        crate::posture::floor(
            ctx.tx,
            ctx.now,
            &ctx.inner.trust,
            &record.policy.policy,
            sender.principal,
            sender.device,
            &ctx.inner.registry.resolve(&operation.op).required_rights,
        )?;
    }
    let (session, token) = crate::capability::request_token(capability, sender.device)?;
    if intersect_member && session.is_some() {
        return Err(Outcome::PolicyDenied.into());
    }
    let holder = session.unwrap_or(holder);
    let marks = facts::marks_in(ctx, record.space)?;
    let (_, mut revocation_as_of) = marks.revocation.ok_or(Outcome::PolicyInputStale)?;
    // What is known up to a later moment covers an earlier one: a device that was away has read the
    // feeds up to now before it reads what was sent meanwhile. A mark further ahead of this device's
    // own clock than two clocks may differ stays as it is, for the check of the token to judge.
    if !revocation_as_of.is_ahead_of(ctx.clock) {
        revocation_as_of = revocation_as_of.min(ctx.now);
    }
    let revoked: Vec<Vec<u8>> = marks.revoked.iter().cloned().collect();
    let audience = format!("space:{}", record.space.to_bare_string());
    // The authenticated sender (or the proxy's signed attribution) fixes the presenting
    // key. Only the token's own delegation proofs may extend its set of holders (§4.10).
    let issuer = crate::capability::issuer(ctx, record, &token)?;
    let verification = verify_capability_within(
        registry,
        &token,
        issuer.root,
        ctx.now,
        operation,
        &audience,
        holder.to_bytes(),
        &revoked,
        revocation_as_of,
        ctx.bounds()?.revocation_feed_freshness(),
    )
    .map_err(|error| error.outcome())?;
    crate::capability::require_lifetime(
        ctx,
        &verification.rights,
        verification.issued_at,
        verification.expires,
    )?;
    crate::governance::require_generation(ctx, record, verification.authority_generation, request)?;
    let role_rights = record.policy.rights_at(sender.principal, ctx.now);
    let rules = record.policy.rules(sender.principal).unwrap_or_default();
    let declared = crate::authority::device_member(ctx, sender.principal, sender.device, &rules)?;
    crate::capability::check_issuer(
        ctx,
        record,
        issuer,
        &token,
        (sender.principal, declared.as_ref()),
        &verification.rights,
        operation,
        boundary,
    )?;
    let restrictions = crate::authority::restrictions_on(ctx, record, sender.principal, boundary)?;
    let grants = crate::authority::grants_for(
        ctx,
        record,
        sender.principal,
        operation,
        boundary,
        declared.as_ref(),
    )?;
    let inherited = rtk_policy::InheritedConstraints::new(crate::authority::constraints_on(
        record,
        sender.principal,
        ctx.now,
    ));
    let mut input = rtk_policy::AuthorityInput {
        registry,
        principal: sender.principal,
        operation,
        role_rights: &role_rights,
        grants: &grants,
        token: Some(&verification),
        inherited: &inherited,
        restrictions: &restrictions,
        member: declared.as_ref(),
        space_minimums: Some(&rules.minimums),
        consent: None,
        revoked: rules.revoked,
        boundary,
        now: ctx.now,
    };
    let decision = check(&input);
    if intersect_member {
        input.token = None;
        check(&input)?;
    }
    decision?;
    if let Some(policy) = ctx
        .tx
        .get::<rtk_broker::SpacePolicy>("native-broker-policy", record.space.as_bytes())?
    {
        // For a right enforced at both places the stricter result governs (§4.10). The
        // sequencer enforces only the rights a header shows; the rest are this endpoint's alone.
        let mut both = policy.rights_of(sender.principal);
        both.extend(
            role_rights
                .iter()
                .chain(&verification.rights)
                .filter(|right| !rtk_broker::policy::enforces(right))
                .cloned(),
        );
        input.token = None;
        input.role_rights = &both;
        input.grants = &[];
        check(&input)?;
    }
    Ok((
        verification.rights,
        inherited.attenuate(verification.constraints),
    ))
}

pub(crate) const fn rtk_policy_args_limit() -> usize {
    64 * 1024
}

/// Step 3's quote rule: a quoting reply's header must be at least as strict as the target's
/// (§6.7 rule 8), decided by `rtk-retention` where the target is held.
fn quote_weakens_target(ctx: &Ctx<'_>, record: &SpaceRecord, opened: &Opened) -> Result<bool> {
    let body = opened.body();
    let (Some(target), Some(_)) = (body.reply_to, body.quote.as_ref()) else {
        return Ok(false);
    };
    if target.space != record.space {
        return Ok(false);
    }
    let Some(held) =
        message(ctx.tx, target.space, target.seq)?.filter(|held| held.reference() == target)
    else {
        return Ok(false);
    };
    // As the sender knew the rules: a lower ceiling since then makes no honest quote a weaker one.
    let header = &opened.header().statement;
    let rules = space::rules_at(ctx.tx, record, header.policy_generation)?;
    let retention = |header: &rtk_proto::PublicHeader| -> Result<_> {
        Ok(match rules.clone() {
            Some(rules) => {
                crate::space_management::envelope_under(ctx.tx, rules, header)?.retention
            }
            None => header.retention_class,
        })
    };
    let reply = rtk_retention::derivatives::SourceClass {
        source: opened.annotation().statement.message_ref(),
        sequenced_at: opened.annotation().statement.delivered_at,
        burn: header.burn_class.clone(),
        retention: retention(header)?,
    };
    let target_class = rtk_retention::derivatives::SourceClass {
        source: held.reference(),
        sequenced_at: held.annotation.statement.delivered_at,
        burn: held.header.statement.burn_class.clone(),
        retention: retention(&held.header.statement)?,
    };
    let envelope = match rules {
        Some(rules) => rules,
        None => record.policy.envelope()?,
    };
    Ok(matches!(
        rtk_retention::derivatives::check_quote_class(&reply, &target_class, &envelope),
        Err(rtk_retention::Error::Refused(Outcome::QuoteWeakensClass))
    ))
}

/// How far past the cursor an item is held while an earlier one is missing. Anything further
/// ahead is dropped, and read again once the cursor gets there ([`short`]).
const MAX_AHEAD: u64 = 1024;
/// The spaces of which an item was dropped for being too far ahead.
const DROPPED: &str = "dropped-ahead";
/// The spaces whose cursor stands before an item that was dropped, with that cursor. Nobody sends
/// it again unasked, so whoever drives the session reads on from there; each is returned once.
pub(crate) fn short(ctx: &Ctx<'_>) -> Result<Vec<(SpaceId, Seq)>> {
    let mut short = Vec::new();
    for (key, ()) in ctx.tx.scan::<()>(DROPPED, &[])? {
        let space = SpaceId::from_bytes(crate::store::exact(&key, "dropped item's space")?);
        let Some(record) = space::find(ctx.tx, space)? else {
            ctx.tx.delete(DROPPED, &key)?;
            continue;
        };
        let next = seq_key(space, Seq(record.cursor.0.saturating_add(1)));
        // An item that waits for something holds up those behind it still.
        if !ctx.tx.exists(kind::AHEAD, &next)? {
            ctx.tx.delete(DROPPED, &key)?;
            short.push((space, record.cursor));
        }
    }
    Ok(short)
}
/// The furthest position of a space that a verified item showed this device to exist, by space. It stays
/// where the item itself is dropped for being too far ahead.
const SEEN: &str = "seen-ahead";
#[derive(Default, Serialize, Deserialize)]
struct Seen {
    /// By a delivery. The broker delivers in order, so what is missing before it is missing.
    delivered: Seq,
    /// By the acceptance of an own send, or by a notice. Those overtake deliveries that are on their
    /// way: with the position that was missing then, and since when.
    announced: Option<(Seq, Seq, Timestamp)>,
}
/// How long a delivery may take that an acceptance or a notice overtook.
const OVERTAKEN: rtk_types::DurationMs = rtk_types::DurationMs::from_secs(5);

fn note_seen(ctx: &Ctx<'_>, cursor: Seq, seq: Seq, item: &Sequenced) -> Result<()> {
    let key = item.annotation().statement.space;
    let mut seen: Seen = ctx.tx.get(SEEN, key.as_bytes())?.unwrap_or_default();
    if matches!(item, Sequenced::Delivery { .. }) {
        seen.delivered = seen.delivered.max(seq);
    } else {
        let missing = Seq(cursor.0.saturating_add(1));
        seen.announced = Some(match seen.announced {
            Some((furthest, before, since)) if before == missing => {
                (furthest.max(seq), missing, since)
            }
            Some((furthest, ..)) => (furthest.max(seq), missing, ctx.now),
            None => (seq, missing, ctx.now),
        });
    }
    ctx.tx.put(SEEN, key.as_bytes(), &seen)
}
/// Whether this device knows of a position in `space` that it did not come to yet. What it lacks before
/// that may be a stop. Not asked while an item is applied, which is itself such a position.
pub(crate) fn behind(ctx: &Ctx<'_>, space: SpaceId) -> Result<bool> {
    if ctx.waiting.get() != Waiting::Free {
        return Ok(false);
    }
    let (Some(record), Some(seen)) = (
        space::find(ctx.tx, space)?,
        ctx.tx.get::<Seen>(SEEN, space.as_bytes())?,
    ) else {
        return Ok(false);
    };
    Ok(seen.delivered > record.cursor
        || seen.announced.is_some_and(|(furthest, _, since)| {
            furthest > record.cursor && ctx.now.saturating_since(since) >= OVERTAKEN
        }))
}

/// A verified item at the next position may hold a later withdrawal
/// behind it even after the initial resume, or after a bundle import.
pub(crate) fn waiting_at_cursor(tx: &Tx<'_>, space: SpaceId) -> Result<bool> {
    let Some(record) = space::find(tx, space)? else {
        return Ok(false);
    };
    let next = Seq(record.cursor.0.saturating_add(1));
    tx.exists(kind::AHEAD, &seq_key(space, next))
}

/// The position of the notice, still ahead of the cursor, that says a position still ahead burned.
const BURNED_AHEAD: &str = "burned-ahead";

/// A sequenced item: a delivery (from the broker or a bundle) or the broker's acceptance of
/// one of this device's own sends.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Sequenced {
    BrokerNotice(Box<rtk_broker::wire::NoticeDeliver>),
    /// An opaque future notice, kept in order across gaps and restarts.
    UnknownNotice {
        annotation: SignedAnnotation,
        frame: Box<rtk_proto::Frame>,
    },
    /// A delivered item; a bundle import also says how fresh it is.
    Delivery {
        deliver: Box<Deliver>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        join: Option<Box<Signed<rtk_proto::WakeJoin>>>,
        freshness: Option<Outcome>,
        // A current bundle and the network both have no freshness refusal.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bundled: bool,
    },
    /// The acceptance of an outbox entry.
    Accepted {
        id: outbox::OutboxId,
        annotation: SignedAnnotation,
    },
}

impl Sequenced {
    fn annotation(&self) -> &SignedAnnotation {
        match self {
            Sequenced::BrokerNotice(notice) => &notice.annotation,
            Sequenced::Delivery { deliver, .. } => &deliver.annotation,
            Sequenced::Accepted { annotation, .. }
            | Sequenced::UnknownNotice { annotation, .. } => annotation,
        }
    }
}

/// Only original, authenticated items already buffered on import can
/// complete a follower's comparison. Membership changes require the
/// ordinary startup and rejoin path, not a carried same-epoch tail.
pub(crate) fn carried_at(
    ctx: &Ctx<'_>,
    space: SpaceId,
    seq: Seq,
    policy: &mut rtk_broker::SpacePolicy,
) -> Result<Option<SignedAnnotation>> {
    use rtk_broker::wire::Notice;
    let item = ctx.tx.get::<Sequenced>(kind::AHEAD, &seq_key(space, seq))?;
    Ok(match item {
        Some(Sequenced::Delivery {
            deliver,
            bundled: true,
            freshness: None,
            ..
        }) if deliver.header.statement.op_class != OpClass::Membership => Some(deliver.annotation),
        Some(Sequenced::BrokerNotice(notice)) => {
            crate::native_broker::verify_notice(ctx, &notice)?;
            // Votes bind the final policy, including floor generations.
            // Never learn a new electorate or admission lock this way.
            if let Notice::Policy(next) | Notice::Floor { policy: next, .. } = notice.notice {
                crate::native_broker::check_policy_notice(space, Some(policy), &next)?;
                if next.succession != policy.succession || next.lock != policy.lock {
                    return Err(Outcome::Fenced.into());
                }
                *policy = *next;
            }
            Some(notice.annotation)
        }
        _ => None,
    })
}

/// Retry only the space whose quorum and live comparison were checked.
/// The caller rechecks the applied history before this transaction commits.
pub(crate) fn apply_carried(ctx: &mut Ctx<'_>, space: SpaceId) -> Result<()> {
    ctx.recovery_start = Some(space);
    let result = drain_space(ctx, space, &mut Vec::new());
    ctx.recovery_start = None;
    result.map(drop)
}

/// What taking one sequenced item did.
pub(crate) enum Taken {
    /// Applied, followed by any held items it unblocked; the item's own report comes first
    /// (none for an acceptance).
    Applied(Vec<DeliveryReport>),
    /// Held until the earlier items arrive, or waiting at the cursor for an input it needs.
    Held,
    /// Already applied.
    Already,
}

/// What applying the next item did.
enum Step {
    /// Applied; the cursor moved past it.
    Applied,
    /// It waits at the cursor for an input it needs (identity facts for a commit, or the
    /// commit's content); the cursor stays before it and every later item waits too.
    Waiting,
}

/// What processing one delivery produced.
enum Processed {
    Done(DeliveryReport),
    /// An addressed progress or dispute header whose body is already gone.
    /// The signed transition still counts in sequence order.
    RetiredTransition(DeliveryReport),
    Wait,
    WaitUntil(Timestamp),
    /// A commit that replaces this device's leaf, as it had asked. What follows is for the new leaf,
    /// which its Welcome brings.
    Readmitted,
}

// A request that needs a fresher authority input cannot keep its space
// waiting after its own deadline (§6.5, §10.1). One head per space.
const REQUEST_WAIT: &str = "request-wait-deadline";

/// Take one sequenced item. Everything that depends on order (MLS epochs, registers, edits,
/// sender chains, the resume cursor) is applied strictly in sequence order: the next item is
/// applied, an item past a gap is held until the gap closes, and an item at or below the cursor
/// was already applied. The cursor only ever names a prefix of the log this endpoint holds.
pub(crate) fn take(ctx: &mut Ctx<'_>, item: Sequenced) -> Result<Taken> {
    let statement = crate::sequencer::verify_item(ctx, item.annotation())?.clone();
    let Some(record) = space::find(ctx.tx, statement.space)? else {
        return Err(SdkError::Outcome(Outcome::NotFound));
    };
    // A session can outlive the vote. Preserve the signed evidence outside
    // the ordered buffer, including notices and replies to earlier sends.
    if crate::succession::frozen(ctx.tx, statement.space)? {
        let evidence = item.annotation();
        let key = rtk_proto::tagged_digest("ratatoskr.succession.late/1", evidence)?;
        ctx.tx.put("succession-late", &key, evidence)?;
        return Ok(Taken::Held);
    }
    if statement.seq <= record.cursor {
        again(ctx, item.annotation())?;
        // The broker's acceptance of this device's own entry at a position already applied: the
        // entry is settled now if the item applied there was not, so that nothing an earlier
        // pass could not settle stays pending and holds up the space's later sends.
        if let Sequenced::Accepted { id, annotation } = &item
            && let Some(entry) = outbox::load(ctx.tx, *id)?
            && matches!(entry.state, EntryState::Prepared { .. })
            && message(ctx.tx, statement.space, statement.seq)?.is_some_and(|held| {
                held.annotation.statement.header_digest == statement.header_digest
            })
        {
            settle_own(ctx, entry, annotation.clone())?;
        }
        return Ok(Taken::Already);
    }
    if !crate::contradiction::lost(ctx.tx, statement.space)? {
        note_seen(ctx, record.cursor, statement.seq, &item)?;
    }
    match &item {
        // The broker sends what the space's authority decided ahead of the messages and only once,
        // however far ahead it is.
        Sequenced::BrokerNotice(notice) if notice.notice.is_authority() => {
            // A committed end only takes authority away. Apply it even ahead
            // of a log gap, without advancing the cursor or feed freshness.
            // verify_item above checked this space's pinned sequencer.
            if let rtk_broker::wire::Notice::SecretRevoked(end) = &notice.notice {
                if end.space != statement.space
                    || notice.notice.digest().map_err(|_| Outcome::Malformed)?
                        != statement.header_digest
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                crate::secret_standing::revoked(
                    ctx,
                    end.space,
                    end.handle,
                    end.issuer,
                    end.through,
                )?;
            }
            if let rtk_broker::wire::Notice::Burn(burn) = &notice.notice
                && burn.space == statement.space
                && burn.seq > record.cursor
                && burn.seq < statement.seq
            {
                ctx.tx
                    .put(BURNED_AHEAD, &seq_key(burn.space, burn.seq), &statement.seq)?;
            }
        }
        // While the broker's record is short, what it sequences next follows a history this device
        // may not share. It is read once the two are found to be one.
        _ if crate::contradiction::short(ctx.tx, statement.space)? => return Ok(Taken::Held),
        _ if statement.seq.0 - record.cursor.0 > MAX_AHEAD => {
            ctx.tx.put(DROPPED, statement.space.as_bytes(), &())?;
            return Ok(Taken::Held);
        }
        _ => {}
    }
    buffer(ctx, &statement, &item)?;
    let mut reports = Vec::new();
    if drain(ctx, statement.space, &mut reports)? {
        Ok(Taken::Applied(reports))
    } else {
        Ok(Taken::Held)
    }
}

/// The broker's word for a position this device passed. It must be the item it was shown there,
/// whatever kind that was, with the time it had then: two broker-signed items at one position, or
/// two times of one item, are sequencer equivocation, detected here, not prevented (§18.5, §7.7).
pub(crate) fn again(ctx: &mut Ctx<'_>, annotation: &SignedAnnotation) -> Result<()> {
    let statement = crate::sequencer::verify_item(ctx, annotation)?;
    if let Some(held) = shown(ctx.tx, statement.space, statement.seq)?
        && !held.statement.same_item(statement)
    {
        equivocation(ctx, &held, annotation)?;
    }
    Ok(())
}

/// What a burn notice says of the item this device was shown at the burned position.
pub(crate) enum BurnedItem {
    /// It is the one that burned.
    Same,
    /// This device was shown nothing there.
    NotShown,
    /// The broker signed another one for that position, or another time for that one, and the
    /// notice proves it: the space is contradicted.
    Another,
    /// The notice names another one and proves nothing.
    Unproven,
}
pub(crate) fn burned_item(
    ctx: &mut Ctx<'_>,
    notice: &rtk_broker::wire::NoticeDeliver,
    burn: &BurnNotice,
) -> Result<BurnedItem> {
    let Some(held) = shown(ctx.tx, burn.space, burn.seq)? else {
        return Ok(BurnedItem::NotShown);
    };
    let named = MessageRef {
        space: burn.space,
        seq: burn.seq,
        header_digest: burn.header_digest,
    };
    if let Some((_, annotation)) = notice.burn_proof.as_deref()
        && annotation
            .verify(&crate::sequencer::key_of(ctx, annotation)?)
            .is_ok_and(|statement| {
                statement.message_ref() == named && !held.statement.same_item(statement)
            })
    {
        equivocation(ctx, &held, annotation)?;
        return Ok(BurnedItem::Another);
    }
    Ok(if held.statement.message_ref() == named {
        BurnedItem::Same
    } else {
        BurnedItem::Unproven
    })
}

/// The notices of burned positions of `space` from `from` on: those applied, and those held ahead
/// of the cursor.
pub(crate) fn burns_from(
    tx: &Tx<'_>,
    space: SpaceId,
    from: Seq,
) -> Result<BTreeMap<Seq, (BurnNotice, rtk_broker::wire::NoticeDeliver)>> {
    let after = seq_key(space, from);
    let prefix = space.as_bytes();
    let applied = tx
        .scan_after::<rtk_broker::wire::NoticeDeliver>(
            crate::native_broker::NOTICE,
            prefix,
            Some(&after),
            usize::MAX,
        )?
        .into_iter()
        .map(|(_, notice)| notice);
    let ahead = tx
        .scan_after::<Sequenced>(kind::AHEAD, prefix, Some(&after), usize::MAX)?
        .into_iter()
        .filter_map(|(_, item)| match item {
            Sequenced::BrokerNotice(notice) => Some(*notice),
            _ => None,
        });
    let mut burns = BTreeMap::new();
    for notice in applied.chain(ahead) {
        if let rtk_broker::wire::Notice::Burn(burn) = &notice.notice
            && burn.space == space
            && burn.seq >= from
            && burn.seq < notice.annotation.statement.seq
        {
            burns.insert(burn.seq, (burn.clone(), notice));
        }
    }
    Ok(burns)
}

/// Two broker-signed items, or times of one item, for one position: keep both as evidence,
/// contradict the space.
fn equivocation(
    ctx: &mut Ctx<'_>,
    first: &SignedAnnotation,
    second: &SignedAnnotation,
) -> Result<()> {
    let statement = &first.statement;
    let state = space::load(ctx.tx, statement.space)?.state;
    if matches!(state, SpaceState::Leaving | SpaceState::Removed) {
        return Ok(());
    }
    let key = seq_key(statement.space, statement.seq);
    if ctx.tx.exists(kind::EQUIVOCATION, &key)? {
        return Ok(());
    }
    first
        .verify(&crate::sequencer::key_of(ctx, first)?)
        .map_err(|_| crate::store::corrupt("sequenced annotation"))?;
    // Kept also where the space stopped for something else: on a broker that signed two histories
    // no other way out holds.
    rtk_env::log::note!(
        Warn,
        rtk_env::log::Step::Reception,
        "two sequenced items at one position: equivocation",
        space = statement.space,
        seq = statement.seq
    );
    ctx.tx
        .put(kind::EQUIVOCATION, &key, &(first.clone(), second.clone()))?;
    space::contradict_with(ctx, statement.space, "broker-signed-sequence-conflict")
}

/// Hold an item at its position until the cursor reaches it. A different item already held at
/// that position is equivocation evidence: the first is kept, both are preserved (§18.5).
fn buffer(
    ctx: &mut Ctx<'_>,
    statement: &rtk_proto::DeliveryAnnotation,
    item: &Sequenced,
) -> Result<()> {
    let key = seq_key(statement.space, statement.seq);
    match ctx.tx.get::<Sequenced>(kind::AHEAD, &key)? {
        Some(mut existing) => {
            if !existing.annotation().statement.same_item(statement) {
                let first = existing.annotation().clone();
                equivocation(ctx, &first, item.annotation())?;
            } else if let (
                Sequenced::Delivery {
                    deliver: held,
                    bundled: true,
                    ..
                },
                Sequenced::Delivery {
                    deliver: live,
                    bundled: false,
                    freshness: None,
                    ..
                },
            ) = (&existing, item)
                && held.mls.is_empty()
                && live.mls.is_empty()
                && live.header.statement.kind == rtk_types::Kind::Progress
                && live.header.digest()? == statement.header_digest
                && held.header.digest()? == statement.header_digest
            {
                // The sequencer itself has now withheld this exact progress
                // item. Use its authenticated delivery, never a file's wake.
                ctx.tx.put(kind::AHEAD, &key, item)?;
            } else if let (
                Sequenced::Delivery { deliver: held, .. },
                Sequenced::Delivery {
                    deliver: incoming, ..
                },
            ) = (&mut existing, item)
                && held.mls.is_empty()
                && !incoming.mls.is_empty()
                && held.header.digest()? == statement.header_digest
                && incoming.header.digest()? == statement.header_digest
            {
                // A membership commit cannot advance without its ciphertext. Fill the
                // matching placeholder, retaining its authenticated position and freshness;
                // drain still authenticates and validates the complete MLS delivery.
                held.mls.clone_from(&incoming.mls);
                ctx.tx.put(kind::AHEAD, &key, &existing)?;
            } else if matches!(
                (&existing, item),
                (Sequenced::BrokerNotice(_), Sequenced::BrokerNotice(_))
            ) {
                // The same notice, sent again: the digest covers what it says, not the proof
                // beside it, which may be missing or of no use in the one held.
                if !proves(ctx, &existing)? {
                    ctx.tx.put(kind::AHEAD, &key, item)?;
                }
            }
            Ok(())
        }
        None => ctx.tx.put(kind::AHEAD, &key, item),
    }
}

/// Whether `item`, held ahead of the cursor, is the notice of a burn with a proof that fills the
/// burned position.
fn proves(ctx: &mut Ctx<'_>, item: &Sequenced) -> Result<bool> {
    let Sequenced::BrokerNotice(notice) = item else {
        return Ok(false);
    };
    let rtk_broker::wire::Notice::Burn(burn) = &notice.notice else {
        return Ok(true);
    };
    Ok(matches!(
        burned_ahead(ctx, burn.space, burn.seq)?,
        Some(Ok(_))
    ))
}

/// When the item at the cursor of `space` was sequenced.
pub(crate) fn applied_until(tx: &Tx<'_>, space: SpaceId) -> Result<Option<Timestamp>> {
    let cursor = space::load(tx, space)?.cursor;
    Ok(shown(tx, space, cursor)?.map(|annotation| annotation.statement.delivered_at))
}

/// What stands at a position whose message burned before it reached this endpoint: the broker has
/// nothing left to send there, and the burn's notice, which comes later in the log, carries the
/// signed header and its annotation (§8.6). They fill the position like any message whose content
/// was not delivered, so that everything after it applies.
///
/// This decides nothing about the burn. The notice is judged at its own position, with everything
/// before it applied, and one that nothing authorizes contradicts the space there. A notice whose
/// proof does not name exactly this position, or whose header its sender did not sign, leaves the
/// gap as it is, with the reason ([`Endpoint::unproven_burn`]).
///
/// None: no notice says that anything burned at `position`.
fn burned_ahead(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    position: Seq,
) -> Result<Option<std::result::Result<Sequenced, Outcome>>> {
    let Some(noticed_at) = ctx.tx.get::<Seq>(BURNED_AHEAD, &seq_key(space, position))? else {
        return Ok(None);
    };
    let Some(Sequenced::BrokerNotice(notice)) =
        ctx.tx.get(kind::AHEAD, &seq_key(space, noticed_at))?
    else {
        return Ok(None);
    };
    let Some((tombstone, annotation)) = notice.burn_proof.as_deref() else {
        return Ok(Some(Err(Outcome::SignatureInvalid)));
    };
    // The message can be older than the last move of the space, and its burn newer.
    let sequencer = crate::sequencer::key(ctx, space)?;
    let (Ok(burned), Ok(annotated)) = (
        tombstone.verify(&sequencer),
        crate::sequencer::verify_item(ctx, annotation),
    ) else {
        return Ok(Some(Err(Outcome::SignatureInvalid)));
    };
    let named = burned.message_ref()?;
    let rtk_broker::wire::Notice::Burn(burn) = &notice.notice else {
        return Ok(None);
    };
    if (named.space, named.seq) != (space, position)
        || annotated.message_ref() != named
        || burned.notice()? != *burn
    {
        return Ok(Some(Err(Outcome::HeaderMismatch)));
    }
    let header = burned.signed_header.clone();
    let device = header.statement.sender_device;
    if !ours(ctx, &header)? {
        let Some(sender) = author(ctx, &header)? else {
            return Ok(Some(Err(Outcome::PolicyInputStale)));
        };
        if !sender_signed(ctx, &header, sender, device, None)? {
            return Ok(Some(Err(Outcome::SignatureInvalid)));
        }
    }
    Ok(Some(Ok(Sequenced::Delivery {
        deliver: Box::new(Deliver {
            annotation: annotation.clone(),
            header,
            mls: Vec::new(),
        }),
        freshness: None,
        bundled: false,
        join: None,
    })))
}

/// Whether the items that wait at a cursor may be tried now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Waiting {
    /// No item is being applied.
    #[default]
    Free,
    /// An item is being applied. The cursor is still before it, so trying again now would apply it a
    /// second time, inside itself.
    Applying,
    /// An item is being applied, and what it taught may let others go on.
    Asked,
}

/// [`drain_space`], and then the items of any space that wait for what the applied ones taught.
fn drain(ctx: &mut Ctx<'_>, space: SpaceId, reports: &mut Vec<DeliveryReport>) -> Result<bool> {
    let (applied, learned) = drain_space(ctx, space, reports)?;
    if learned {
        retry_waiting(ctx)?;
    }
    Ok(applied)
}

/// Apply every held item from the cursor on, in order, until a gap or an item that must wait.
/// Returns whether anything was applied, and whether that may let items of other spaces go on.
fn drain_space(
    ctx: &mut Ctx<'_>,
    space: SpaceId,
    reports: &mut Vec<DeliveryReport>,
) -> Result<(bool, bool)> {
    let (mut applied, mut learned) = (false, false);
    // Nothing is applied on a record of the broker's that may be of another history.
    if crate::contradiction::short(ctx.tx, space)? {
        return Ok((applied, learned));
    }
    loop {
        let record = space::load(ctx.tx, space)?;
        if crate::contradiction::only_behind(ctx.tx, &record)? {
            return Ok((applied, learned));
        }
        let position = Seq(record.cursor.0.saturating_add(1));
        let key = seq_key(space, position);
        let next = match ctx.tx.get::<Sequenced>(kind::AHEAD, &key)? {
            Some(next) => Some(next),
            None => match burned_ahead(ctx, space, position)? {
                Some(Ok(item)) => Some(item),
                Some(Err(outcome)) => {
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Reception,
                        "a burn notice without a valid proof leaves a gap in the space",
                        space,
                        seq = position,
                        outcome
                    );
                    None
                }
                None => None,
            },
        };
        let Some(next) = next else {
            return Ok((applied, learned));
        };
        crate::burn_sync::catch_up(ctx, space, next.annotation().statement.delivered_at)?;
        ctx.waiting.set(Waiting::Applying);
        let step = apply(ctx, next, reports);
        let asked = ctx.waiting.take() == Waiting::Asked;
        match step? {
            Step::Applied => {
                learned |= asked;
                ctx.tx.delete(kind::AHEAD, &key)?;
                ctx.tx.delete(BURNED_AHEAD, &key)?;
                if ctx.tx.exists(REQUEST_WAIT, space.as_bytes())? {
                    ctx.tx.delete(REQUEST_WAIT, space.as_bytes())?;
                }
                applied = true;
            }
            Step::Waiting => return Ok((applied, learned)),
        }
    }
}

/// Retry every item waiting at a cursor for an input that may now be here (identity facts, a
/// committer's admission, a fresh KT view). What an item teaches while it is applied is tried once
/// that item and those after it in its space are done ([`drain`]).
pub(crate) fn retry_waiting(ctx: &mut Ctx<'_>) -> Result<()> {
    if ctx.waiting.get() != Waiting::Free {
        ctx.waiting.set(Waiting::Asked);
        return Ok(());
    }
    loop {
        let mut again = false;
        for record in space::all(ctx.tx)? {
            // A space that cannot go on keeps its items. It costs neither the others theirs, nor the
            // item that asked for this.
            ctx.tx.raw().execute_batch("SAVEPOINT rtk_retry")?;
            match drain_space(ctx, record.space, &mut Vec::new()) {
                Ok((_, learned)) => {
                    ctx.tx.raw().execute_batch("RELEASE rtk_retry")?;
                    again |= learned;
                }
                Err(error) => {
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_retry; RELEASE rtk_retry")?;
                    if !item_error(&error) {
                        return Err(error);
                    }
                    rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Reception,
                        "the items that wait in a space were not applied",
                        space = record.space,
                        outcome = error.outcome()
                    );
                }
            }
        }
        crate::native_broker::retry_notices(ctx)?;
        // Each further round follows an item that was applied, so it ends with the held items.
        if !again {
            return Ok(());
        }
    }
}

/// Whether an error is about the item (it is refused and the log moves on) rather than this
/// endpoint's storage or runtime (the transaction rolls back and the item comes again). An MLS
/// state that cannot be read or written is the endpoint's, whatever the message was, and so is a
/// stored record that does not decode ([`crate::store::undecodable`]), one that is missing
/// ([`crate::store::missing`]) or one that fails its integrity check
/// ([`crate::store::corrupt`]), and a local invariant that fails ([`SdkError::Invalid`]); a
/// decoding error of wire input is the item's.
pub fn item_error(error: &SdkError) -> bool {
    !matches!(
        error,
        SdkError::Store(_)
            | SdkError::Invalid(_)
            | SdkError::Mls(rtk_mls::Error::Storage(_))
            | SdkError::Pool(_)
            | SdkError::KeyStore(_)
            | SdkError::Failpoint(_)
            | SdkError::Transport(_)
            | SdkError::Net(_)
    )
}

/// A check's result as a verdict on what it checked: `Ok(Ok(_))` when it holds, `Ok(Err(_))` with
/// its outcome when it refuses, and `Err(_)` when the check itself failed because of this
/// endpoint's own storage or runtime ([`item_error`] tells which). That says nothing about the
/// subject, so it comes back as the error, for the transaction to roll back, instead of being
/// recorded as a refusal.
pub(crate) fn verdict<T>(check: Result<T>) -> Result<std::result::Result<T, Outcome>> {
    match check {
        Ok(value) => Ok(Ok(value)),
        Err(error) if item_error(&error) => Ok(Err(error.outcome())),
        Err(error) => Err(error),
    }
}

/// Whether a fault of this endpoint's own storage recurs on every attempt: a stored record that
/// does not decode, or MLS state that is corrupt, reads the same bytes again.
pub(crate) fn permanent_fault(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Store(rtk_store::StoreError::Invalid(_) | rtk_store::StoreError::Newer(_))
            | SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Corrupt))
    )
}

/// How far a broker's clock may run ahead of this device's before it waits with what the broker
/// dated. It has to cover devices nobody set the clock of, and nothing is gained by dating ahead.
const CLOCK_AHEAD: DurationMs = DurationMs::from_hours(1);
/// The broker's annotation of the item this device passed at each position, by space and position.
/// It stands for every kind of item, also one that left no other row: a notice, the commit this
/// device joined with, what it read while it left, a message compacted since.
const SHOWN: &str = "sequenced-annotation";
/// Two annotations of the broker, by space: the later item is dated before the earlier.
pub(crate) const MISDATED: &str = "misdated-item";
/// The spaces that wait with an item dated ahead of this device's clock.
const EARLY: &str = "early-item";

/// Whether the time the broker gave the next item can be the one it is judged by. Members judge a
/// sender's rights, credentials and devices at that time, and it is the broker's word alone: dated
/// back, an item would count for a right or a device that is gone.
///
/// * *Before the item it follows.* The broker takes care that this never happens, whatever its clock
///   does, so its two signatures are evidence against it (§18.5), and the space stops here.
/// * *Ahead of this device's clock.* Either clock may be wrong, and nothing is evidence. The item
///   waits until its time has come.
///
/// A time that is only late says nothing: a broker may deliver late, and this device may have been
/// away. What it can hide is bounded by the last item of the space, which every member has.
fn well_dated(ctx: &mut Ctx<'_>, annotation: &SignedAnnotation) -> Result<bool> {
    let (space, at) = (
        annotation.statement.space,
        annotation.statement.delivered_at,
    );
    let cursor = space::load(ctx.tx, space)?.cursor;
    if let Some(latest) = shown(ctx.tx, space, cursor)?
        && at < latest.statement.delivered_at
    {
        if space::load(ctx.tx, space)?.state == SpaceState::Active {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "the broker dated an item before the one it follows",
                space,
                seq = annotation.statement.seq
            );
            ctx.tx
                .put(MISDATED, space.as_bytes(), &(latest, annotation))?;
            space::contradict_with(ctx, space, "broker-signed-time-regression")?;
        }
        return Ok(false);
    }
    if at > ctx.now.saturating_add(CLOCK_AHEAD) {
        ctx.tx.put(EARLY, space.as_bytes(), &())?;
        return Ok(false);
    }
    Ok(true)
}
/// The space's cursor passes the item `annotation` names: every later one follows it, and nothing
/// else may ever stand at its position.
pub(crate) fn dated(tx: &Tx<'_>, annotation: &SignedAnnotation) -> Result<()> {
    let statement = &annotation.statement;
    tx.put(SHOWN, &seq_key(statement.space, statement.seq), annotation)
}
/// What this device was shown at a position it passed.
pub(crate) fn shown(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Option<SignedAnnotation>> {
    tx.get(SHOWN, &seq_key(space, seq))
}
/// Try again the items that waited for their time. A driver calls this periodically.
pub(crate) fn retry_early(ctx: &mut Ctx<'_>) -> Result<()> {
    crate::consent_ask::settle(ctx)?;
    crate::set_aside::settle(ctx)?;
    for (key, (position, deadline)) in ctx.tx.scan::<(Seq, Timestamp)>(REQUEST_WAIT, &[])? {
        if deadline <= ctx.clock {
            let space = SpaceId::from_bytes(crate::store::exact(&key, "waiting request space")?);
            if space::find(ctx.tx, space)?
                .is_some_and(|r| r.cursor.0.checked_add(1) == Some(position.0))
            {
                drain(ctx, space, &mut Vec::new())?;
            } else {
                ctx.tx.delete(REQUEST_WAIT, &key)?;
            }
        }
    }
    for (key, ()) in ctx.tx.scan::<()>(EARLY, &[])? {
        ctx.tx.delete(EARLY, &key)?;
        let space = SpaceId::from_bytes(crate::store::exact(&key, "early item's space")?);
        if space::find(ctx.tx, space)?.is_some() {
            drain(ctx, space, &mut Vec::new())?;
        }
    }
    Ok(())
}

/// Apply the next item and move the cursor past it, or leave it waiting.
fn apply(ctx: &mut Ctx<'_>, item: Sequenced, reports: &mut Vec<DeliveryReport>) -> Result<Step> {
    let sequenced = item.annotation().clone();
    if !well_dated(ctx, &sequenced)? {
        return Ok(Step::Waiting);
    }
    let statement = sequenced.statement.clone();
    let message = statement.message_ref();
    match item {
        Sequenced::BrokerNotice(notice) => crate::native_broker::apply_notice(ctx, *notice)?,
        Sequenced::UnknownNotice { annotation, frame } => {
            // This row may have waited behind a gap across a software update.
            // Bind the decoded notice to the exact position we buffered.
            if let Ok(notice) = frame.open::<rtk_broker::wire::NoticeDeliver>() {
                if notice.annotation != annotation {
                    return Err(Outcome::SignatureInvalid.into());
                }
                crate::native_broker::apply_notice(ctx, notice)?;
            } else {
                if rtk_broker::wire::NoticeDeliver::unknown_position(&frame).as_ref()
                    != Some(&annotation)
                {
                    return Err(Outcome::SignatureInvalid.into());
                }
                crate::sequencer::verify_item(ctx, &annotation)?;
                observe_generation(ctx.tx, statement.space, statement.generation)?;
                rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Reception,
                    "skipped an authenticated broker notice of an unknown kind",
                    space = statement.space,
                    seq = statement.seq
                );
            }
        }
        Sequenced::Delivery {
            deliver,
            freshness,
            bundled,
            join,
        } => {
            let annotation = deliver.annotation.clone();
            let header = deliver.header.clone();
            let mls = deliver.mls.clone();
            // Whether the item came as the broker describes it and in its order, and with its content.
            let as_described = statement.space == header.statement.space
                && header
                    .digest()
                    .is_ok_and(|digest| digest == statement.header_digest)
                && facts::sequencer_generation(ctx.tx, statement.space)?
                    .is_none_or(|high| statement.generation >= high);
            let mut received = as_described && !mls.is_empty();
            // A commit is signed with the key its sender's leaf holds before it, also when the
            // commit installs a rotated key there (§4.5).
            let before = (header.statement.op_class == OpClass::Membership)
                .then(|| signed_leaf(ctx, &header).map(|leaf| leaf.map(|m| m.device_key)))
                .transpose()?
                .flatten();
            // Keep the signed grant as evidence. It never schedules work from a file,
            // even when this delivery waited behind a gap across a restart (§5.1).
            // A gap can outlast the missing feeds. Check before this item
            // advances the generation, and never promote history to live work.
            let bundle_state = match crate::InboxState::bundle_hold(freshness.as_ref()) {
                Some(crate::InboxState::Held(Outcome::OfflineStale))
                    if crate::bundle::synchronized(ctx, statement.space)? =>
                {
                    Some(crate::InboxState::InboxOnly)
                }
                state => state.or_else(|| bundled.then_some(crate::InboxState::InboxOnly)),
            };
            let live = bundle_state.is_none();
            ctx.tx.raw().execute_batch("SAVEPOINT rtk_item")?;
            ctx.unjudged.set(false);
            let mut expired = false;
            let processed = process_delivery(ctx, *deliver, bundle_state, &mut expired);
            // Erasure evidence comes from the sequencer even when the matching
            // header arrived by file. Its transport still cannot grant a wake.
            let retired_transition = matches!(&processed, Ok(Processed::RetiredTransition(_)));
            let mut report = match processed {
                Ok(Processed::Done(report) | Processed::RetiredTransition(report)) => {
                    ctx.tx.raw().execute_batch("RELEASE rtk_item")?;
                    // The delivery's MLS state, history and cursor commit together or not at all.
                    rtk_env::failpoint!("endpoint.apply_delivery")?;
                    report
                }
                Ok(wait @ (Processed::Wait | Processed::WaitUntil(_))) => {
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    if let Processed::WaitUntil(deadline) = wait {
                        ctx.tx.put(
                            REQUEST_WAIT,
                            statement.space.as_bytes(),
                            &(statement.seq, deadline),
                        )?;
                    }
                    return Ok(Step::Waiting);
                }
                // This device stops here, not before: until now its people wrote and read. The cursor
                // stays before the commit, whose Welcome begins the new stay.
                Ok(Processed::Readmitted) => {
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    crate::missed::let_in_again(ctx, statement.space, statement.seq)?;
                    space::contradict_with(ctx, statement.space, crate::missed::BEHIND)?;
                    return Ok(Step::Waiting);
                }
                Err(error) if item_error(&error) => {
                    // A delivery that cannot be processed at all is refused like any other
                    // step failure, so one bad item never stalls the space.
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    let sender = author(ctx, &header)?.unwrap_or(PrincipalId::from_bytes([0; 16]));
                    deny(
                        ctx,
                        &annotation,
                        &header,
                        if expired { &[] } else { &mls },
                        sender,
                        None,
                        1,
                        error.outcome(),
                        Vec::new(),
                    )?
                }
                Err(error) => {
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    return Err(error);
                }
            };
            report.expired_undelivered = expired;
            if header.statement.kind == rtk_types::Kind::External {
                crate::bridge_approval::note_external(ctx.tx, message)?;
            }
            if ctx.unjudged.take() {
                let device = header.statement.sender_device;
                let signed = as_described
                    && match author(ctx, &header)? {
                        Some(sender) => sender_signed(ctx, &header, sender, device, before)?,
                        None => false,
                    };
                if signed && received && header.binds_ciphertext() {
                    received = signed_leaf(ctx, &header)?
                        .is_some_and(|leaf| header.verify_frame(&leaf.device_key, &mls).is_ok());
                    if !received {
                        rtk_env::log::note!(
                            Refused,
                            rtk_env::log::Step::Control,
                            "control ciphertext lacks the device signature",
                            message
                        );
                    }
                }
                let at = (message.space, message.seq, statement.delivered_at);
                crate::missed::note(ctx, at, &header, (signed, received))?;
                crate::secret_word::unread(ctx, &header.statement)?;
            }
            queue_report(ctx, &report)?;
            reports.push(report);
            if live
                && !retired_transition
                && let Some(join) = join
            {
                crate::activation::arrived(ctx, &header.statement, &statement, &join)?;
            }
            follow_chain(ctx, &annotation, &header, before)?;
            // What a signed header states holds for every member, whoever may read the body.
            // An own delivery settled through the outbox already recorded it and advanced the cursor.
            let device = header.statement.sender_device;
            if (header.statement.claimed_state_change.is_some()
                || header.statement.kind == rtk_types::Kind::Request
                || crate::request_close::burns_with_request(&header.statement))
                && (!ours(ctx, &header)?
                    || space::load(ctx.tx, message.space)?.cursor < message.seq)
                && let Some(sender) = author(ctx, &header)?
                && sender_signed(ctx, &header, sender, device, before)?
            {
                crate::space_close::apply(ctx, &annotation, &header, sender)?;
                crate::request_close::record(ctx, &annotation, &header, sender)?;
                crate::space_management::floor_claimed(
                    ctx.tx,
                    message,
                    header.statement.claimed_state_change,
                )?;
            }
        }
        Sequenced::Accepted { id, annotation } => {
            if let Some(entry) = outbox::load(ctx.tx, id)? {
                if entry.meta.kind == rtk_types::Kind::External {
                    crate::bridge_approval::note_external(ctx.tx, message)?;
                }
                crate::space_management::floor_claimed(
                    ctx.tx,
                    message,
                    entry.meta.claimed_state_change,
                )?;
                settle_own(ctx, entry, annotation)?;
            }
        }
    }
    let mut record = space::load(ctx.tx, statement.space)?;
    record.cursor = record.cursor.max(statement.seq);
    space::store(ctx.tx, &record)?;
    dated(ctx.tx, &sequenced)?;
    crate::label_state::advance(ctx, statement.space)?;
    crate::newcomer::after_item(ctx, statement.space)?;
    crate::succession::late::settle(ctx, statement.space)?;
    crate::acknowledgment::settle(ctx, statement.space)?;
    crate::request_close::settle(ctx, statement.space)?;
    crate::derivation::finish_item(ctx, message)?;
    crate::verification::after_item(ctx, statement.space)?;
    Ok(Step::Applied)
}

/// A device number alone cannot select the author (§4.1). Preserve
/// the fast path for a known signer and check the actual MLS leaves
/// when an independently certified device has the same number.
fn signed_leaf(ctx: &mut Ctx<'_>, header: &SignedHeader) -> Result<Option<DeviceCertificate>> {
    Ok(space::shown_roster(ctx, header.statement.space)?
        .into_iter()
        .find(|member| {
            member.device == header.statement.sender_device
                && header.verify(&member.device_key).is_ok()
        }))
}

fn author(ctx: &mut Ctx<'_>, header: &SignedHeader) -> Result<Option<PrincipalId>> {
    let device = header.statement.sender_device;
    facts::signer(ctx.tx, device, |key| header.verify(key).is_ok())
}

pub(crate) fn ours(ctx: &Ctx<'_>, header: &SignedHeader) -> Result<bool> {
    Ok(header.statement.sender_device == ctx.inner.device
        && crate::device_rotation::own_keys(ctx)?
            .iter()
            .any(|key| header.verify(key).is_ok()))
}

/// Whether `header` is signed by its sender `device` of `principal`: with the device's current
/// key, or, for a device that rotated its key (§4.5), with the key its leaf held when it sent
/// the header (`before`, for a commit, or the leaf's key at this endpoint's epoch).
pub(crate) fn sender_signed(
    ctx: &mut Ctx<'_>,
    header: &SignedHeader,
    principal: PrincipalId,
    device: rtk_types::DeviceId,
    before: Option<rtk_crypto::VerifyingKey>,
) -> Result<bool> {
    if verdict(facts::device_key(
        ctx.tx,
        ctx.now,
        &ctx.inner.trust,
        principal,
        device,
    ))?
    .is_ok_and(|key| header.verify(&key).is_ok())
    {
        return Ok(true);
    }
    let key = match before {
        Some(key) => Some(key),
        None => signed_leaf(ctx, header)?
            .filter(|leaf| leaf.principal == principal)
            .map(|leaf| leaf.device_key),
    };
    Ok(key.is_some_and(|key| header.verify(&key).is_ok()))
}

/// This device goes on without having read what `header` announces. If that may have been a control
/// for it, it may have been one of the space's own state, which others hold ([`Ctx::unjudged`]): its
/// name is sealed, so any control counts. A header its sender did not sign says nothing reliable.
fn unread(ctx: &mut Ctx<'_>, header: &SignedHeader) -> Result<()> {
    let device = header.statement.sender_device;
    let sender = author(ctx, header)?.unwrap_or(PrincipalId::from_bytes([0; 16]));
    let for_me = match &header.statement.audience {
        rtk_proto::Audience::ThreadSubscribers => true,
        rtk_proto::Audience::Principals(named) => named.contains(&ctx.principal()?),
    };
    if !sender_signed(ctx, header, sender, device, None)?
        || (header.statement.kind == rtk_types::Kind::Control && for_me)
    {
        ctx.unjudged.set(true);
    }
    Ok(())
}

/// Follow the sender chain of another device across an item whose header is authentic: signed
/// by its sender's certified device key, whatever became of its content (§8.6).
fn follow_chain(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    before: Option<rtk_crypto::VerifyingKey>,
) -> Result<()> {
    let sender = header.statement.sender_device;
    if ours(ctx, header)? {
        return Ok(());
    }
    let record = space::load(ctx.tx, header.statement.space)?;
    if record.state == SpaceState::Rejoining {
        // The Welcome that readmits this device carries every chain head.
        return Ok(());
    }
    let Some(principal) = author(ctx, header)? else {
        return Ok(());
    };
    if !sender_signed(ctx, header, principal, sender, before)? {
        // Not the sender's header: nothing of its chain is learned from it.
        return Ok(());
    }
    crate::chain::append(ctx, annotation.statement.seq, header, principal)
}

impl crate::dispatch::InboxState {
    /// A bundle item's freshness decides how its inbox entry is held (§5.1).
    pub fn bundle_hold(freshness: Option<&Outcome>) -> Option<Self> {
        match freshness {
            Some(Outcome::BundleStale) => Some(Self::HistoryOnly),
            Some(Outcome::OfflineStale) => Some(Self::Held(Outcome::OfflineStale)),
            _ => None,
        }
    }
}

/// Process the next delivery: check that the annotation names this header, fence an older
/// sequencer generation, and route it as this device's own message, a header-only item, a
/// commit, or an application message through steps 1–5.
fn process_delivery(
    ctx: &mut Ctx<'_>,
    mut deliver: Deliver,
    bundle_state: Option<crate::InboxState>,
    expired: &mut bool,
) -> Result<Processed> {
    if crate::succession::require_ready(ctx, deliver.annotation.statement.space).is_err() {
        return Ok(Processed::Wait);
    }
    let annotation = deliver.annotation.clone();
    let header = deliver.header.clone();
    let statement = annotation.statement.clone();
    let message = statement.message_ref();
    let digest = header.digest()?;
    let record = space::load(ctx.tx, statement.space)?;
    // Refused for what the broker says about it, whatever was sequenced there never reached this
    // device: neither the header nor the position it came with says what it was.
    ctx.unjudged.set(true);
    if statement.space != header.statement.space || statement.header_digest != digest {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    observe_generation(ctx.tx, statement.space, statement.generation)?;
    ctx.unjudged.set(false);
    let quiet = DeliveryReport {
        message,
        receipts: Vec::new(),
        denial: None,
        expired_undelivered: false,
    };
    if ours(ctx, &header)? {
        if bundle_state.is_some() && record.state != SpaceState::Rejoining {
            crate::bundle::uncover(ctx, &header, &mut deliver.mls)?;
        }
        own_delivery(ctx, &record, &annotation, &header, deliver.mls)?;
        return Ok(Processed::Done(quiet));
    }
    // An Add before our removal needs its admission control even while leaving.
    let possible_admission = record.state == SpaceState::Leaving
        && header.statement.kind == rtk_types::Kind::Control
        && header.statement.op_class == OpClass::Inform
        && !deliver.mls.is_empty();
    if matches!(record.state, SpaceState::Leaving | SpaceState::Removed)
        && header.statement.op_class != OpClass::Membership
        && !possible_admission
    {
        crate::missed::passed_over(ctx.tx, statement.space, statement.seq)?;
        return Ok(Processed::Done(quiet));
    }
    if record.state == SpaceState::Rejoining {
        // MLS state was discarded: nothing can be decrypted until this device rejoins.
        crate::missed::passed_over(ctx.tx, statement.space, statement.seq)?;
        return Ok(Processed::Done(quiet));
    }
    // Only here is the preceding policy in force and the header bound to
    // its annotation. Never open expired content, even after a buffered wait.
    // Membership commits are controls needed to reach the next epoch.
    if bundle_state.is_some() && header.statement.op_class != OpClass::Membership {
        let envelope =
            crate::space_management::message_envelope(ctx.tx, &record, &header.statement)?;
        *expired = envelope
            .retention
            .ceiling()
            .is_some_and(|ceiling| statement.delivered_at.saturating_add(ceiling) <= ctx.now);
    }
    if deliver.mls.is_empty() || *expired {
        return header_only(ctx, &record, &annotation, &header, bundle_state.is_some());
    }
    // Only now have preceding membership commits established the frame's epoch.
    if bundle_state.is_some() {
        crate::bundle::uncover(ctx, &header, &mut deliver.mls)?;
    }
    foreign_delivery(ctx, &record, deliver, bundle_state)
}

/// An item delivered as its header alone (§6.3, §8.5): a message not addressed to this
/// endpoint, one burned before it could be delivered, or one the broker withheld. Its
/// authenticated header still moves the cursor and the sender's chain, so later items are never
/// blocked by what this endpoint was not meant to receive. A membership change cannot be taken
/// without its content: it waits for it.
fn header_only(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    bundled: bool,
) -> Result<Processed> {
    let message = annotation.statement.message_ref();
    if header.statement.op_class == OpClass::Membership {
        return Ok(Processed::Wait);
    }
    crate::secret_word::unread(ctx, &header.statement)?;
    let burned = facts::proven(ctx.tx, message)?;
    // A notice counts here only with the proof that names this very message: anybody at the
    // broker can say that something burned.
    let proven = matches!(
        burned_ahead(ctx, message.space, message.seq)?,
        Some(Ok(item)) if item.annotation().statement.same_item(&annotation.statement)
    );
    let device = header.statement.sender_device;
    // Nor does a header say anything before its sender's signature holds.
    let signed = match author(ctx, header)? {
        Some(sender) => sender_signed(ctx, header, sender, device, None)?,
        None => false,
    };
    unread(ctx, header)?;
    let sender = author(ctx, header)?.ok_or(SdkError::Outcome(Outcome::NotAdmitted))?;
    facts::device_key(ctx.tx, ctx.now, &ctx.inner.trust, sender, device)?;
    if !signed {
        return Err(Outcome::SignatureInvalid.into());
    }
    let me = ctx.principal()?;
    let addressed = crate::ops::addressed(ctx.tx, record, &header.statement, me)?;
    let progress = addressed
        && header.statement.kind == rtk_types::Kind::Progress
        && header.statement.parent_request.is_none();
    // A courier can omit the body. Do not pass an unverified claim transition:
    // the next result needs its fence, and reconnect resumes after the cursor.
    // The ordered receiver retries this position when the broker supplies the
    // missing delivery or a matching signed burn proof.
    if bundled && progress && header.statement.claimed_state_change.is_some() && !(burned || proven)
    {
        return Ok(Processed::Wait);
    }
    let status = if burned {
        MessageStatus::Burned
    } else if !addressed {
        MessageStatus::NotAddressed
    } else {
        if !proven {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "an addressed message arrived without its content",
                space = annotation.statement.space,
                seq = annotation.statement.seq,
                sender
            );
        }
        MessageStatus::Withheld
    };
    ctx.tx.put(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation: annotation.clone(),
            header: header.clone(),
            mls: Vec::new(),
            bundled: Vec::new(),
            sender,
            sender_certificate: None,
            status,
            received_at: ctx.now,
            superseded_by: None,
            refused_at: None,
            joined: 0,
            authority_generation: None,
            roles: None,
        },
    )?;
    if header.statement.kind == rtk_types::Kind::State {
        // Keep this distinction even after erasure. A rejected or previously
        // opened write must never become an unknown comparison base.
        ctx.tx.put(
            crate::ops::STATE_HEADER,
            &seq_key(message.space, message.seq),
            &(),
        )?;
    }
    if header.statement.kind == rtk_types::Kind::Request {
        if !space::roster(ctx, record.space)?.iter().any(|member| {
            (member.principal, member.device) == (sender, header.statement.sender_device)
        }) {
            return Err(Outcome::NotAdmitted.into());
        }
        crate::safety::record_header(ctx, header, annotation, sender, None)?;
    }
    let report = DeliveryReport {
        message,
        receipts: Vec::new(),
        denial: None,
        expired_undelivered: false,
    };
    // A live sequencer withholds expired progress under a retention floor.
    // No erasure proof exists yet. Project only the signed transition, after
    // the same party, generation and lease checks as an erased progress item.
    let withheld = !bundled
        && header
            .statement
            .burn_class
            .triggers
            .triggers()
            .contains(&rtk_types::BurnTrigger::OnOperationalClose);
    let dispute = addressed
        && header.statement.kind == rtk_types::Kind::Control
        && matches!(
            header.statement.claimed_state_change,
            Some(
                rtk_proto::StateChange::Dispute
                    | rtk_proto::StateChange::ResolveDispute
                    | rtk_proto::StateChange::AppointedResolve(_)
            )
        );
    Ok(
        if ((burned || proven || withheld) && progress) || ((burned || proven) && dispute) {
            Processed::RetiredTransition(report)
        } else {
            Processed::Done(report)
        },
    )
}

/// This device's own message came back (a redelivery after a lost acceptance, or catch-up):
/// complete the outbox entry it belongs to. A message this device sent that its outbox does not
/// know proves this endpoint's state is older than what it already sent (restored from a
/// snapshot, or copied): it takes the safe-rejoin path (§4.6). Either way this device's own
/// chain follows its own authenticated headers, so after a restore it continues from the last
/// one the space saw.
fn own_delivery(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    mls: Vec<u8>,
) -> Result<()> {
    // Signed with this device's key then, which a rotation may have replaced since (§4.5).
    if !crate::device_rotation::own_keys(ctx)?
        .iter()
        .any(|key| header.verify(key).is_ok())
    {
        // What stands there is not this device's. It may be anything ([`unread`]).
        ctx.unjudged.set(true);
        return Err(Outcome::SignatureInvalid.into());
    }
    let id = outbox::OutboxId(header.statement.idempotency_key.0);
    let entry = outbox::load(ctx.tx, id)?;
    let known = entry.is_some();
    match entry {
        Some(entry)
            if record.state != SpaceState::Rejoining
                || (crate::rejoin::external_pending(record)
                    && record.pending_commit == Some(id)) =>
        {
            let entry = outbox::restore_sequenced(ctx, entry, header, mls)?;
            settle_own(ctx, entry, annotation.clone())?;
        }
        Some(_) => {}
        None if record.state != SpaceState::Rejoining => {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "a message this device sent is unknown here: restored state",
                space = annotation.statement.space,
                seq = annotation.statement.seq
            );
            crate::rejoin::restored_by_evidence(ctx)?;
        }
        None => {}
    }
    if !known {
        // What this device did there itself, the older copy of its state does not say either.
        crate::missed::passed_over(ctx.tx, record.space, annotation.statement.seq)?;
    }
    let mut record = space::load(ctx.tx, record.space)?;
    if header.statement.prev_link == record.chain_link {
        let position = record
            .chain_position
            .checked_add(1)
            .ok_or_else(|| crate::store::corrupt("sender chain position"))?;
        record.chain_link = record.chain_link.next(position, header)?;
        record.chain_position = position;
        space::store(ctx.tx, &record)?;
    }
    Ok(())
}

/// A sequenced item from an older generation of its space's sequencer than this endpoint has
/// seen is fenced; a newer one raises that space's high-water mark (§18.2, §5.1). Generations
/// are per space: each space has its own sequencer.
pub(crate) fn observe_generation(
    tx: &Tx<'_>,
    space: SpaceId,
    generation: rtk_types::Generation,
) -> Result<()> {
    let high = facts::sequencer_generation(tx, space)?;
    if let Some(high) = high {
        rtk_delivery::accept_generation(high, generation)
            .map_err(|e| SdkError::Outcome(e.outcome()))?;
    }
    facts::put_sequencer_generation(tx, space, high.map_or(generation, |g| g.max(generation)))
}

/// Settle this device's own entry once the broker has sequenced it. A sequenced entry never
/// goes back to the queue: when settling it is refused here, it fails with that outcome by the
/// same rule as a refused local effect ([`refuse_own`]), instead of staying pending and holding
/// up every later send in its space. A header that is not the entry's is not this entry's
/// acceptance, and is still an error.
fn settle_own(
    ctx: &mut Ctx<'_>,
    entry: outbox::OutboxEntry,
    annotation: SignedAnnotation,
) -> Result<()> {
    crate::sequencer::verify_item(ctx, &annotation)?;
    ctx.tx.raw().execute_batch("SAVEPOINT rtk_settle")?;
    let refused = entry.clone();
    let sequenced = annotation.clone();
    match verdict(accept_entry(ctx, entry, annotation)) {
        Ok(Ok(())) => {
            ctx.tx.raw().execute_batch("RELEASE rtk_settle")?;
            Ok(())
        }
        Ok(Err(outcome)) if outcome != Outcome::HeaderMismatch => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO rtk_settle; RELEASE rtk_settle")?;
            let EntryState::Prepared { header, mls, .. } = refused.state.clone() else {
                return Err(SdkError::Outcome(outcome));
            };
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Reception,
                "a sequenced entry of this device was refused here",
                space = sequenced.statement.space,
                seq = sequenced.statement.seq,
                outcome
            );
            // The history keeps the position as every other member's does: a denied row, so
            // nothing else can later be accepted there.
            let message = sequenced.statement.message_ref();
            let key = seq_key(message.space, message.seq);
            if ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)?.is_none() {
                let identity = ctx.identity()?;
                let principal = identity.certificate.statement.principal;
                let at = sequenced.statement.delivered_at;
                let current = space::find(ctx.tx, message.space)?;
                ctx.tx.put(
                    kind::MESSAGE,
                    &key,
                    &MessageRecord {
                        annotation: sequenced.clone(),
                        header: header.clone(),
                        bundled: crate::bundle::protect(ctx, &header, &mls)?,
                        mls,
                        sender: identity.certificate.statement.principal,
                        sender_certificate: Some(identity.certificate.statement),
                        status: MessageStatus::Denied(outcome.clone()),
                        received_at: ctx.now,
                        superseded_by: None,
                        refused_at: None,
                        joined: 0,
                        authority_generation: current
                            .as_ref()
                            .map(|record| record.policy.authority_generation()),
                        roles: current.map(|record| sender_roles(&record.policy, principal, at)),
                    },
                )?;
            }
            refuse_own(ctx, refused, &sequenced, &header, outcome)
        }
        Ok(Err(outcome)) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO rtk_settle; RELEASE rtk_settle")?;
            Err(SdkError::Outcome(outcome))
        }
        Err(error) => {
            ctx.tx
                .raw()
                .execute_batch("ROLLBACK TO rtk_settle; RELEASE rtk_settle")?;
            Err(error)
        }
    }
}

/// This device's own entry was sequenced, and its local effect is refused here as at every other
/// member. Every member took the item, so it stays in this device's sender chain (§8.6, §9.1):
/// the chain is appended, never stepped back, the entry fails with the refusal, and the cursor
/// moves past it. Its checked header still counts for space and request closure.
fn refuse_own(
    ctx: &mut Ctx<'_>,
    mut entry: outbox::OutboxEntry,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    outcome: Outcome,
) -> Result<()> {
    let seq = annotation.statement.seq;
    crate::chain::append(ctx, seq, header, ctx.principal()?)?;
    entry.state = EntryState::Failed(outcome);
    outbox::store(ctx.tx, &entry)?;
    let me = ctx.principal()?;
    crate::space_close::apply(ctx, annotation, header, me)?;
    crate::request_close::record(ctx, annotation, header, me)?;
    let mut record = space::load(ctx.tx, entry.space)?;
    record.cursor = record.cursor.max(seq);
    space::store(ctx.tx, &record)
}

/// Record the broker's acceptance of an outbox entry: the message joins the history, a commit
/// is merged, a register write is resolved. Idempotent.
pub(crate) fn accept_entry(
    ctx: &mut Ctx<'_>,
    mut entry: outbox::OutboxEntry,
    annotation: SignedAnnotation,
) -> Result<()> {
    let statement = crate::sequencer::verify_item(ctx, &annotation)?.clone();
    let (header, generation) = match &entry.state {
        EntryState::Prepared {
            header, generation, ..
        } => (header.clone(), *generation),
        EntryState::Accepted { .. } => return Ok(()),
        EntryState::Queued | EntryState::Failed(_) => {
            return Err(SdkError::Outcome(Outcome::HeaderMismatch));
        }
    };
    if statement.header_digest != header.digest()? || statement.space != entry.space {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    observe_generation(ctx.tx, statement.space, statement.generation)?;
    // The broker records it with everything it accepts (§4.6). A partner's does so for itself, and
    // the own one hears nothing of it (§18.1).
    if crate::pair_service::space(ctx.tx)? == Some(statement.space) {
        crate::pair_service::record(ctx.tx, statement.space, generation)?;
    } else if crate::sequencer::partner(ctx.tx, statement.space)?.is_none() {
        crate::recovery_evidence::confirmed(ctx.tx, generation)?;
    }
    let message = statement.message_ref();
    let identity = ctx.identity()?;
    let mls = match &entry.state {
        EntryState::Prepared { mls, .. } => mls.clone(),
        _ => Vec::new(),
    };
    match &entry.kind {
        EntryKind::Commit(_) => {
            let joined = space::commit_accepted(ctx, &entry, &annotation, &header)?;
            ctx.tx.put(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls: mls.clone(),
                    bundled: Vec::new(),
                    sender: identity.certificate.statement.principal,
                    sender_certificate: Some(identity.certificate.statement.clone()),
                    status: MessageStatus::Commit,
                    received_at: ctx.now,
                    superseded_by: None,
                    refused_at: None,
                    joined,
                    authority_generation: None,
                    roles: None,
                },
            )?;
        }
        EntryKind::Message => {
            // The entry kept its body for sending until now. Where the draft's source burned
            // while it was in flight, the message is accepted and its content is gone; a body
            // that is missing otherwise is a fault of this endpoint's storage, and the
            // acceptance waits for it instead of recording a message without its content.
            let body = match outbox::pending_body(ctx.tx, &entry) {
                Ok(body) => Some(body),
                Err(SdkError::Outcome(Outcome::TargetBurned)) => None,
                Err(fault) => return Err(fault),
            };
            let record = space::load(ctx.tx, entry.space)?;
            if let Some(bytes) = &body {
                let original = crate::store::stored_body(bytes)?;
                if original.file_commitment()? != header.statement.file_commitment {
                    return Err(Outcome::HeaderMismatch.into());
                }
                rtk_retention::policy::check_attachment_floor(
                    header.statement.retention_class,
                    statement.delivered_at,
                    original.first_file_end(statement.delivered_at),
                    header.statement.burn_class.hide_until_floor,
                )?;
            }
            ctx.tx.put_with_secret(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls: mls.clone(),
                    bundled: crate::bundle::protect(ctx, &header, &mls)?,
                    sender: identity.certificate.statement.principal,
                    sender_certificate: Some(identity.certificate.statement.clone()),
                    status: MessageStatus::Own,
                    received_at: ctx.now,
                    superseded_by: None,
                    refused_at: None,
                    joined: 0,
                    authority_generation: Some(record.policy.authority_generation()),
                    roles: Some(sender_roles(
                        &record.policy,
                        identity.certificate.statement.principal,
                        statement.delivered_at,
                    )),
                },
                body.as_deref().map(|b| b.as_slice()),
            )?;
            // From here the history holds the only plaintext copy.
            outbox::forget_body(ctx.tx, header.statement.idempotency_key)?;
            if body.is_none() {
                let made_of = outbox::made_of(ctx.tx, entry.id)?;
                crate::derivation::copy_without_words(ctx, entry.id, message, made_of)?;
                // As with any copy here whose source burned (§8.5, §8.8).
                crate::dispatch::retire_local(ctx, message, crate::dispatch::LocalBurn::Source)?;
            }
            if let Some(body) = body {
                let body = crate::store::stored_body(&body)?;
                if let Some((target, digest)) = outbox::lost_quote(ctx.tx, &entry, &header, &body)?
                {
                    crate::burn::sent_with_quote(ctx.tx, message, target, digest)?;
                }
                if let Payload::Secret(secret) = &body.payload {
                    let (me, device) = (identity.certificate.statement.principal, ctx.inner.device);
                    crate::secret_standing::given(ctx, message, me, device, secret)?;
                    crate::secret_word::give(ctx, message.space)?;
                }
                ctx.unjudged.set(false);
                let outcome = at_sequenced_time(ctx, &annotation, &body, |ctx| {
                    crate::ops::apply_sequenced(
                        ctx,
                        &record,
                        &annotation,
                        &header,
                        identity.certificate.statement.principal,
                        &body,
                        true,
                        false,
                    )
                })?;
                // An acceptance may arrive before any delivery of this
                // device's own frame. Record uncertainty on either path once.
                if ctx.unjudged.take()
                    && crate::state_control::of(&body.payload)
                        .is_some_and(|(name, _)| crate::state_control::changes_authority(name))
                {
                    crate::missed::note(
                        ctx,
                        (message.space, message.seq, statement.delivered_at),
                        &header,
                        (true, true),
                    )?;
                }
                if let Some(outcome) = outcome {
                    let me = identity.certificate.statement.principal;
                    at_sequenced_time(ctx, &annotation, &body, |ctx| {
                        crate::derivation::generation_seen(ctx, entry.space, me, &header, &body)
                    })?;
                    // The same denied row as every other member keeps. Of a change of the space's state
                    // the content stays, for the reason that [`take_opened`] gives.
                    let key = seq_key(message.space, message.seq);
                    if let Some(mut row) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)? {
                        row.status = MessageStatus::Denied(outcome.clone());
                        ctx.tx.put(kind::MESSAGE, &key, &row)?;
                        if crate::state_control::of(&body.payload).is_none() {
                            ctx.tx.clear_secret(kind::MESSAGE, &key)?;
                        }
                    }
                    return refuse_own(ctx, entry, &annotation, &header, outcome);
                }
            }
        }
    }
    crate::chain::append(ctx, statement.seq, &header, ctx.principal()?)?;
    if let EntryKind::Commit(purpose) = &entry.kind
        && let space::CommitPurpose::Add { consent, .. } = &**purpose
    {
        space::release_admission(ctx.tx, consent)?;
    }
    entry.state = EntryState::Accepted {
        seq: statement.seq,
        annotation: Box::new(annotation.clone()),
        header: header.clone(),
    };
    outbox::store(ctx.tx, &entry)?;
    crate::space_close::apply(
        ctx,
        &annotation,
        &header,
        identity.certificate.statement.principal,
    )?;
    crate::request_close::record(
        ctx,
        &annotation,
        &header,
        identity.certificate.statement.principal,
    )?;
    let mut record = space::load(ctx.tx, entry.space)?;
    record.cursor = record.cursor.max(statement.seq);
    space::store(ctx.tx, &record)?;
    if record.state == SpaceState::Removed {
        outbox::removed(ctx, entry.space)?;
    }
    Ok(())
}

/// Whether what `payload` does is the same at every member, so that it is judged at the time the
/// sequencer gave it wherever and whenever it is applied (§6.13, §12.2). The rest either says
/// something about its receiver, or asks for no time at all.
fn applies_in_order(payload: &Payload) -> bool {
    if crate::state_control::of(payload).is_some() {
        return true;
    }
    match payload {
        Payload::State(_) | Payload::Control(rtk_proto::ControlPayload::Attempt(_)) => true,
        Payload::Control(rtk_proto::ControlPayload::Domain { name, .. }) => [
            crate::acceptance::CONTROL,
            crate::admission_key::KEY_CONTROL,
            crate::admission_key::RECEIVER_CONTROL,
            crate::approval::CEREMONY_CONTROL,
            crate::approval::REVOKE_CONTROL,
            crate::coordination::CONTROL,
            crate::delegate::CONTROL,
            crate::derivation::RELAX_CONTROL,
            crate::effect::DISCLOSURE_CONTROL,
            crate::effect::RECONCILIATION_CONTROL,
            crate::egress::LINK_CREATED_CONTROL,
            crate::egress::REATTEST_CONTROL,
            crate::bridge_support::PAIR_LINK_CONTROL,
            crate::external::INGEST_DECLARED_CONTROL,
            crate::registrations::NOTIFY_CONTROL,
            crate::gateway_inventory::CONTROL,
            crate::consent::BOUNDARY_CONTROL,
            crate::governance::LIFT_CONTROL,
            crate::governance::NARROWING_CONTROL,
            crate::links::REVOKED_CONTROL,
            crate::request_lifecycle::CONTROL,
            crate::safety::CONSTRAINT_CONTROL,
            crate::safety::CONTROL,
            space::RETAINED_THREAD_CONTROL,
            space::THREAD_CONTROL,
        ]
        .contains(&name.as_str()),
        _ => false,
    }
}

/// Run `ask` with `at` as the time.
fn at_time<T>(ctx: &mut Ctx<'_>, at: Timestamp, ask: impl FnOnce(&mut Ctx<'_>) -> T) -> T {
    let local_now = std::mem::replace(&mut ctx.now, at);
    let result = ask(ctx);
    ctx.now = local_now;
    result
}

/// Run `ask`, which asks again about an item the sequencer took at `sequenced_at`, no earlier than
/// then: that time has come, whatever a clock says that is up to a minute behind. What had begun by
/// then has begun, and whatever ends, ends no later for it. A clock further behind stays as it is.
pub(crate) fn no_earlier_than<T>(
    ctx: &mut Ctx<'_>,
    sequenced_at: Timestamp,
    ask: impl FnOnce(&mut Ctx<'_>) -> T,
) -> T {
    let at = if sequenced_at.is_ahead_of(ctx.now) {
        ctx.now
    } else {
        ctx.now.max(sequenced_at)
    };
    at_time(ctx, at, ask)
}

/// Run `apply` for a sequenced message, at its own time if that decides what it does.
fn at_sequenced_time<T>(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    body: &SealedBody,
    apply: impl FnOnce(&mut Ctx<'_>) -> Result<T>,
) -> Result<T> {
    if !applies_in_order(&body.payload) {
        return apply(ctx);
    }
    at_time(ctx, annotation.statement.delivered_at, apply)
}

/// Apply something inside a savepoint; on any failure undo its writes, as with MLS state.
fn with_savepoint<T>(tx: &Tx<'_>, apply: impl FnOnce() -> Result<T>) -> Result<T> {
    tx.raw().execute_batch("SAVEPOINT rtk_mls")?;
    match apply() {
        Ok(value) => {
            tx.raw().execute_batch("RELEASE rtk_mls")?;
            Ok(value)
        }
        Err(error) => {
            tx.raw()
                .execute_batch("ROLLBACK TO rtk_mls; RELEASE rtk_mls")?;
            Err(error)
        }
    }
}

enum Decrypted {
    Application(Box<(Zeroizing<Vec<u8>>, Vec<u8>, DeviceCertificate)>),
    Commit(Box<rtk_mls::CommitSummary>, u64),
    Readmitted,
}

fn foreign_delivery(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    deliver: Deliver,
    bundle_state: Option<crate::InboxState>,
) -> Result<Processed> {
    let annotation = deliver.annotation.clone();
    let header = deliver.header.clone();
    let message = annotation.statement.message_ref();
    let space_id = record.space;
    let seq = annotation.statement.seq;
    let mls = deliver.mls.clone();
    // A commit travels under a membership header. MLS says which one it really is, and the two
    // must agree. Each delivery is processed once: decrypting consumes its ratchet key.
    let labeled_commit = header.statement.op_class == OpClass::Membership;
    // Whether it is in the clear is the group's and the kind's to say (§6.2), before anything is
    // read of it. A commit is a control, which never is.
    let clear = crate::transparent::travels(record, &header.statement.kind)?;
    let mut is_commit = None;
    let tx = ctx.tx;
    let inner = ctx.inner;
    let me = (ctx.principal()?, inner.device);
    // MLS judges the item, and the devices in it, by the time the broker sequenced it (§4.3).
    let at = annotation.statement.delivered_at;
    let now = std::mem::replace(&mut ctx.now, at);
    let processed = with_savepoint(tx, || {
        if clear {
            is_commit = Some(false);
            if labeled_commit {
                return Err(SdkError::Outcome(Outcome::HeaderMismatch));
            }
            let (plaintext, sender) = crate::transparent::open(ctx, space_id, &header, &mls)?;
            return Ok(Decrypted::Application(Box::new((
                Zeroizing::new(plaintext),
                header.aad()?,
                sender,
            ))));
        }
        crate::succession::require_ready(ctx, space_id)?;
        let frame = if header.binds_ciphertext() {
            let key = signed_leaf(ctx, &header)?
                .map(|leaf| leaf.device_key)
                .ok_or(Outcome::NotAdmitted)?;
            header.verify_frame(&key, &mls)?
        } else {
            &mls
        };
        if !labeled_commit
            && let Some(opening) = ctx.opening.take()
            && let Some(app) = opening.apply(tx, &deliver)?
        {
            is_commit = Some(false);
            return Ok(Decrypted::Application(Box::new((
                app.plaintext,
                app.aad,
                app.sender,
            ))));
        }
        // Use the pre-commit roster at the sequenced time. The proposed leaf must
        // never be able to lower the very label deciding whether it may enter.
        let label = if labeled_commit {
            crate::label_state::live_label(ctx, record)?
        } else {
            record.policy.policy.min_label
        };
        crate::endpoint::with_space_mls_judged(ctx, space_id, |ctx, p, v| {
            let group = Group::from_space(space_id);
            match group.process(p, frame, &header, v)? {
                rtk_mls::Processed::Application(app) => {
                    is_commit = Some(false);
                    if labeled_commit {
                        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
                    }
                    Ok(Decrypted::Application(Box::new((
                        app.plaintext,
                        app.aad,
                        app.sender,
                    ))))
                }
                rtk_mls::Processed::Commit(staged) => {
                    // Authenticate the commit and run the admission checks; a rejected commit
                    // leaves the epoch where it was.
                    is_commit = Some(true);
                    if !labeled_commit {
                        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
                    }
                    let summary = staged.summary().clone();
                    let before = group.info(p, v)?.members;
                    let joined = summary
                        .adds
                        .iter()
                        .map(|a| a.certificate.principal)
                        .filter(|id| !before.iter().any(|m| m.principal == *id))
                        .collect::<std::collections::BTreeSet<_>>()
                        .len() as u64;
                    let consents = space::process_commit(
                        ctx,
                        (now, at),
                        (record, label),
                        header.statement.policy_generation,
                        &before,
                        &summary,
                    )?;
                    if record.state == SpaceState::Active && space::readmits(&summary, me) {
                        return Ok(Decrypted::Readmitted);
                    }
                    group.merge(p, *staged, &consents, v, |_| Ok(()))?;
                    Ok(Decrypted::Commit(Box::new(summary), joined))
                }
            }
        })
    });
    ctx.now = now;
    let (plaintext, aad, sender) = match processed {
        Ok(Decrypted::Application(parts)) => *parts,
        Ok(Decrypted::Readmitted) => return Ok(Processed::Readmitted),
        Ok(Decrypted::Commit(summary, joined)) => {
            crate::recovery_evidence::merged(ctx, space_id, summary.to_epoch)?;
            space::record_commit(
                ctx,
                space_id,
                &summary,
                seq,
                annotation.statement.delivered_at,
            )?;
            ctx.tx.put(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls,
                    bundled: Vec::new(),
                    sender: summary.committer.principal,
                    sender_certificate: Some(summary.committer.clone()),
                    status: MessageStatus::Commit,
                    received_at: ctx.now,
                    superseded_by: None,
                    refused_at: None,
                    joined,
                    authority_generation: None,
                    roles: None,
                },
            )?;
            return Ok(Processed::Done(DeliveryReport {
                message,
                receipts: Vec::new(),
                denial: None,
                expired_undelivered: false,
            }));
        }
        // The endpoint's own storage or runtime failed while the message was processed: nothing
        // is known about the message, so it is neither denied nor does it contradict the space.
        // The delivery rolls back whole and the item comes again.
        Err(error) if !item_error(&error) => return Err(error),
        Err(error) => {
            let outcome = error.outcome();
            let commit = is_commit.unwrap_or(labeled_commit);
            // A commit whose admission inputs are not here yet (identity facts, a committer's
            // admission, a fresh KT view) waits at the cursor instead of being skipped: the
            // epoch must advance through it (spec 05 open question 3).
            if commit && outcome == Outcome::PolicyInputStale {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Reception,
                    "a commit waits for its admission inputs",
                    space = annotation.statement.space,
                    seq = annotation.statement.seq
                );
                return Ok(Processed::Wait);
            }
            // A rejected commit contradicts the space (§7.7); a commit from an epoch this
            // device has already left does not.
            if commit && record.state == SpaceState::Active && outcome != Outcome::EpochStale {
                let breaks_lock = matches!(error, SdkError::Mls(rtk_mls::Error::MembershipLock));
                rtk_env::log::note!(
                    Refused,
                    rtk_env::log::Step::Admission,
                    "rejected commit stops the space",
                    space = space_id,
                    breaks_lock,
                    outcome
                );
                crate::contradiction::reject_commit(
                    ctx,
                    space_id,
                    (&annotation, &header),
                    breaks_lock,
                )?;
            }
            if !commit {
                unread(ctx, &header)?;
            }
            // The header's device is unauthenticated until MLS verifies it; the denial row
            // names whoever the roster says holds it.
            let sender = author(ctx, &header)?.unwrap_or(PrincipalId::from_bytes([0; 16]));
            let step = if commit { 2 } else { 1 };
            return Ok(Processed::Done(deny(
                ctx,
                &annotation,
                &header,
                // An invalid clear frame can itself contain a key. Keep only the denial.
                if clear { &[] } else { &mls },
                sender,
                None,
                step,
                outcome,
                Vec::new(),
            )?));
        }
    };
    // Step 1: annotation and header signatures, the header bound to the ciphertext, the body
    // decoded. Only then is `delivered-to-endpoint` issued.
    let mls = deliver.mls.clone();
    let unvalidated = UnvalidatedMessage::from(deliver);
    let opened = match unvalidated.open(
        &crate::sequencer::key_of(ctx, &annotation)?,
        &sender.device_key,
        &aad,
        &plaintext,
    ) {
        Ok(opened) => opened.in_the_clear(clear),
        Err(error) => {
            // A body its sender sealed under this header and that does not decode does so nowhere.
            if header.verify(&sender.device_key).is_err()
                || header.aad().is_ok_and(|expected| expected != aad)
            {
                ctx.unjudged.set(true);
            }
            return Ok(Processed::Done(deny(
                ctx,
                &annotation,
                &header,
                &mls,
                sender.principal,
                None,
                1,
                error.outcome(),
                Vec::new(),
            )?));
        }
    };
    if record.state == SpaceState::Leaving {
        // Keep only the checked evidence for the following commit. Leave
        // the control out of history, dispatch and receipts.
        if brings_admission(&opened.body().payload) {
            match at_time(ctx, at, |ctx| validate_opened(ctx, record, opened, &sender))? {
                Ok(validated) => {
                    if let Payload::Control(rtk_proto::ControlPayload::Domain { body, .. }) =
                        &validated.body().payload
                    {
                        space::record_admission_data(
                            ctx,
                            space_id,
                            sender.device,
                            (seq, at),
                            body,
                        )?;
                    }
                }
                Err(Outcome::PolicyInputStale) => return Ok(Processed::Wait),
                Err(_) => {}
            }
        }
        return Ok(Processed::Done(DeliveryReport {
            message,
            receipts: Vec::new(),
            denial: None,
            expired_undelivered: false,
        }));
    }
    take_opened(ctx, record, opened, &sender, mls, &plaintext, bundle_state)
}

/// Reopen only the exact quarantined delivery. All checks, including a subsequent denial, still apply.
pub(crate) fn finish_ask(
    ctx: &mut Ctx<'_>,
    held: MessageRecord,
    plaintext: &[u8],
    bundle: Option<crate::InboxState>,
    answer: rtk_proto::AskAnswer,
) -> Result<()> {
    if held.status != MessageStatus::Withheld {
        return Err(Outcome::NotVisible.into());
    }
    let record = space::load(ctx.tx, held.reference().space)?;
    if answer == rtk_proto::AskAnswer::Deny || !record.is_operational() {
        let report = deny(
            ctx,
            &held.annotation,
            &held.header,
            &held.mls,
            held.sender,
            Some(&record.policy),
            5,
            Outcome::DeclinedByExecutor,
            Vec::new(),
        )?;
        return queue_report(ctx, &report);
    }
    judge_withheld(ctx, held, plaintext, bundle)
}

/// Judge a message that was withheld until now, as if it had just come.
pub(crate) fn judge_withheld(
    ctx: &mut Ctx<'_>,
    held: MessageRecord,
    plaintext: &[u8],
    bundle: Option<crate::InboxState>,
) -> Result<()> {
    if held.status != MessageStatus::Withheld {
        return Err(Outcome::NotVisible.into());
    }
    let record = space::load(ctx.tx, held.reference().space)?;
    let sender = held.sender_certificate.ok_or(Outcome::NotAdmitted)?;
    let sequencer = crate::sequencer::key_of(ctx, &held.annotation)?;
    let deliver = Deliver {
        annotation: held.annotation,
        header: held.header,
        mls: held.mls,
    };
    let aad = deliver.header.aad()?;
    let clear = crate::transparent::travels(&record, &deliver.header.statement.kind)?;
    let mls = deliver.mls.clone();
    let opened = UnvalidatedMessage::from(deliver)
        .open(&sequencer, &sender.device_key, &aad, plaintext)?
        .in_the_clear(clear);
    let Processed::Done(mut report) =
        take_opened(ctx, &record, opened, &sender, mls, plaintext, bundle)?
    else {
        return Err(Outcome::PolicyInputStale.into());
    };
    // The first receipt was sent when the authenticated request entered the airlock.
    report.receipts = report.receipts.into_iter().skip(1).collect();
    queue_report(ctx, &report)
}

/// Whether `payload` brings what an Add is checked against.
fn brings_admission(payload: &Payload) -> bool {
    matches!(payload, Payload::Control(rtk_proto::ControlPayload::Domain { name, .. })
        if name == space::ADMISSION_CONTROL)
}

/// Keep the place of a message whose content waits elsewhere, for an answer or for what this device
/// has to learn first. [`judge_withheld`] goes on with it.
fn withhold(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    annotation: SignedAnnotation,
    header: SignedHeader,
    mls: Vec<u8>,
    sender: &DeviceCertificate,
    receipts: Vec<Signed<Receipt>>,
) -> Result<Processed> {
    let message = annotation.statement.message_ref();
    let at = annotation.statement.delivered_at;
    ctx.tx.put(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation,
            bundled: crate::bundle::protect(ctx, &header, &mls)?,
            joined: 0,
            header,
            mls,
            sender: sender.principal,
            sender_certificate: Some(sender.clone()),
            status: MessageStatus::Withheld,
            authority_generation: Some(record.policy.authority_generation()),
            received_at: ctx.now,
            superseded_by: None,
            refused_at: None,
            roles: Some(sender_roles(&record.policy, sender.principal, at)),
        },
    )?;
    Ok(Processed::Done(DeliveryReport {
        message,
        receipts,
        denial: None,
        expired_undelivered: false,
    }))
}

/// Steps 2–5 for an opened message, and its effects: it joins the history, or is refused.
fn take_opened(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
    mls: Vec<u8>,
    plaintext: &[u8],
    bundle_state: Option<crate::InboxState>,
) -> Result<Processed> {
    let history_only = bundle_state == Some(crate::InboxState::HistoryOnly);
    let clear = crate::transparent::travels(record, &opened.header().statement.kind)?;
    let annotation = opened.annotation().clone();
    let header = opened.header().clone();
    let message = annotation.statement.message_ref();
    let waiting_control = brings_admission(&opened.body().payload);
    let mut receipts = vec![device_receipt(
        ctx,
        ReceiptKind::DeliveredToEndpoint,
        message,
    )?];
    // Before this member's own rules judge the message: a generation they refuse still ends the
    // one before it, and a creator they refuse still takes its secret back.
    match &opened.body().payload {
        Payload::Secret(secret) => {
            crate::secret_standing::given(ctx, message, sender.principal, sender.device, secret)?;
        }
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == crate::secret_word::CONTROL && sender.device != ctx.inner.device =>
        {
            let (from, at) = (
                (sender.principal, sender.device),
                annotation.statement.delivered_at,
            );
            let heard = crate::secret_word::receive(ctx, message.space, from, at, body);
            if let Err(outcome) = verdict(heard)? {
                rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Reception,
                    "ignored a word on secrets",
                    space = message.space,
                    seq = message.seq,
                    sender = sender.principal,
                    outcome
                );
            }
        }
        _ => {}
    }
    // Whoever belongs to an org that is a partner no longer is a stranger again, in a space this
    // endpoint's own broker sequences as well (§18.1). What changes the space itself applies all the
    // same: it has to be one space for every member, and others may trust that org still.
    let parted = !matches!(&opened.body().payload, Payload::Control(_))
        && crate::state_control::of(&opened.body().payload).is_none()
        && crate::partner::parted(ctx, sender.principal)?;
    if parted && !matches!(&opened.body().payload, Payload::Request(_)) {
        return Ok(Processed::Done(deny(
            ctx,
            &annotation,
            &header,
            &mls,
            sender.principal,
            (!history_only).then_some(&record.policy),
            2,
            Outcome::NotAdmitted,
            receipts,
        )?));
    }
    // Local trust, time and consent can each stop delivery. They cannot erase a
    // sequenced request from the history needed to follow its later transitions.
    let deadline = match &opened.body().payload {
        Payload::Request(request) => Some(request.deadline),
        _ => None,
    };
    let reproducible = matches!(&opened.body().payload, Payload::Request(r) if r.independently_reproducible_evidence);
    let inherited = annotation
        .statement
        .proven_parent
        .map(|_| opened.body().lineage.parent_constraints.clone())
        .unwrap_or_default();
    let remember_refusal = |ctx: &Ctx<'_>| -> Result<()> {
        if let Some(deadline) = deadline
            && header.statement.kind == rtk_types::Kind::Request
        {
            let recorded = with_savepoint(ctx.tx, || {
                crate::request::record_refused(
                    ctx,
                    &annotation,
                    &header,
                    sender.principal,
                    deadline,
                    history_only,
                    &inherited,
                )?;
                if reproducible {
                    ctx.tx.put(
                        "request-evidence-contract",
                        &crate::request::key(message.space, header.statement.request_id),
                        &true,
                    )?;
                }
                Ok(())
            });
            match verdict(recorded)? {
                Ok(()) => rtk_env::log::note!(
                    Info,
                    rtk_env::log::Step::Policy,
                    "kept refused request metadata for subsequent transitions",
                    request = header.statement.request_id
                ),
                Err(outcome) => rtk_env::log::note!(
                    Warn,
                    rtk_env::log::Step::Policy,
                    "could not establish refused request lineage",
                    outcome
                ),
            }
        }
        Ok(())
    };
    // The signed item was opened and its historical sender checked.
    // A request already waiting on local input has a local cutoff too,
    // whether it is a feed, a replay or maintenance that wakes it.
    let expired_here = if let Some(deadline) = deadline {
        ctx.clock >= deadline
            && ctx
                .tx
                .get::<(Seq, Timestamp)>(REQUEST_WAIT, record.space.as_bytes())?
                == Some((message.seq, deadline))
    } else {
        false
    };
    let at = annotation.statement.delivered_at;
    let judged = at_time(ctx, at, |ctx| {
        let retention = header.statement.retention_class;
        if opened.body().file_commitment().ok() != Some(header.statement.file_commitment) {
            return Err(Rejection::Step(3, Outcome::HeaderMismatch));
        }
        for deadline in opened
            .body()
            .attachments
            .iter()
            .filter_map(|file| file.deadline(at))
        {
            if clear {
                return Err(Rejection::Step(3, Outcome::PolicyDenied));
            }
            crate::attachment::check_deadline(
                record,
                retention,
                deadline,
                at,
                header.statement.burn_class.hide_until_floor,
            )
            .map_err(at_step(3))?;
        }
        judge_item(ctx, record, opened, sender, Boundary::Dispatch)
    });
    let revocations = ctx.bounds()?.revocation_feed_freshness();
    if !parted
        && !expired_here
        && let Ok(checked) = &judged
        && let Payload::Request(request) = &checked.opened.body().payload
        && !history_only
        && ctx.clock < request.deadline
        && matches!(
            dispatch_consent(
                ctx,
                record,
                sender.principal,
                &header.statement,
                &request.op,
                message
            )?,
            ConsentResult::Ask
        )
    {
        let facts = facts::load(ctx.tx, ctx.principal()?)?.ok_or(Outcome::NotAdmitted)?;
        let high_risk = crate::approval::managed(&facts)
            && rtk_policy::ApprovalRequirement::high_risk_operation(
                &ctx.inner.registry.resolve(&request.op),
            );
        let inquiry = crate::Inquiry {
            message,
            sender: sender.principal,
            incoming: crate::Incoming::Dispatch {
                op: request.op.clone(),
                args: request.args.clone(),
                high_risk,
            },
        };
        let until = request
            .deadline
            .min(at.saturating_add(ctx.operational()?.airlock_window));
        if ctx.clock < until {
            crate::consent_ask::hold(ctx, inquiry, until, bundle_state, Some(plaintext))?;
            return withhold(ctx, record, annotation, header, mls, sender, receipts);
        }
    }
    let judged = judged.and_then(|checked| {
        if parted {
            Err(Rejection::Step(2, Outcome::NotAdmitted))
        } else if expired_here {
            Err(Rejection::Step(4, Outcome::TimedOut))
        } else {
            apply_consent(ctx, record, sender, checked)
        }
    });
    let validated = match judged {
        Ok(validated) => validated,
        Err(Rejection::Local(error)) => return Err(error),
        Err(Rejection::Step(4, Outcome::PolicyInputStale)) if waiting_control => {
            return Ok(Processed::Wait);
        }
        Err(Rejection::Step(4, Outcome::PolicyInputStale))
            if let Some(deadline) = deadline
                && (facts::marks_in(ctx, record.space)?
                    .revocation
                    .is_none_or(|(_, read)| at.saturating_since(read) > revocations)
                    || (header.statement.budget_claim.is_some()
                        && header.statement.policy_generation
                            <= space::header_generation(ctx.tx, record)?
                        && matches!(
                            crate::budget::check(ctx, record, &header, &annotation, deadline),
                            Err(SdkError::Outcome(Outcome::PolicyInputStale))
                        ))) =>
        {
            // A delayed feed may still validate this request. Roll back
            // the ratchet too so that a fresh signed feed can retry it.
            if ctx.clock < deadline {
                return Ok(Processed::WaitUntil(deadline));
            }
            let report = deny(
                ctx,
                &annotation,
                &header,
                &mls,
                sender.principal,
                (!history_only).then_some(&record.policy),
                4,
                Outcome::TimedOut,
                receipts,
            )?;
            remember_refusal(ctx)?;
            return Ok(Processed::Done(report));
        }
        // The quote may keep to rules that this device has not seen (§6.7 rule 8, §8.3).
        Err(Rejection::Step(3, Outcome::QuoteWeakensClass))
            if crate::missed::any(ctx.tx, record.space)? =>
        {
            crate::set_aside::put(
                ctx,
                message,
                crate::set_aside::Awaits::Changes,
                bundle_state,
                plaintext,
            )?;
            let body = crate::store::stored_body(plaintext)?;
            let taken = withhold(ctx, record, annotation, header, mls, sender, receipts)?;
            crate::burn::track_quote(ctx.tx, message, &body)?;
            return Ok(taken);
        }
        Err(Rejection::Step(step, outcome)) => {
            // Step 1 already verified the opening. Keep evidence away from all normal
            // body readers, including those that read the raw message column.
            if step == 3
                && matches!(
                    outcome,
                    Outcome::HeaderMismatch
                        | Outcome::QuoteWeakensClass
                        | Outcome::QuoteNotInTarget
                )
                && !matches!(record.policy.reporting(), crate::Reporting::Off)
            {
                let body = crate::store::stored_body(plaintext)?;
                let mut evidence = Zeroizing::new(Vec::with_capacity(plaintext.len()));
                rtk_codec::write_bytes(&mut evidence, &body.encode()?);
                ctx.tx.put_with_secret(
                    crate::reporting::EVIDENCE,
                    &seq_key(message.space, message.seq),
                    &body.reply_to,
                    Some(&evidence),
                )?;
                crate::burn::track_quote(ctx.tx, message, &body)?;
            }
            // A contract that outlives its evidence is invalid at sequencing
            // for everyone (§8.4). Only local refusals need a request record
            // to follow transitions accepted by other members.
            let follow =
                matches!(step, 2 | 4 | 5) && outcome != Outcome::BurnConflictsAcceptanceContract;
            let denied = deny(
                ctx,
                &annotation,
                &header,
                &mls,
                sender.principal,
                (!history_only).then_some(&record.policy),
                step,
                outcome,
                receipts,
            )?;
            if follow {
                remember_refusal(ctx)?;
            }
            return Ok(Processed::Done(denied));
        }
    };
    // §7.3, §8.6: a member who joined mid-request may never have seen even
    // its signed header. It cannot judge who may terminate a dependent copy.
    // Keep the chain position but neither plaintext nor recoverable ciphertext.
    // A quote follows the target's burn feed independently of request parties (§6.7).
    let subject = &header.statement;
    if crate::request_close::needs_authority(subject, validated.body())?
        && !crate::request_close::known(ctx.tx, subject.space, subject.subject_request())?
    {
        return Ok(Processed::Done(deny(
            ctx,
            &annotation,
            &header,
            &[],
            sender.principal,
            (!history_only).then_some(&record.policy),
            4,
            Outcome::DependencyMissing,
            receipts,
        )?));
    }
    if let Some(device) = crate::reshare::unknown_author(ctx, &annotation, validated.body())? {
        crate::set_aside::put(
            ctx,
            message,
            crate::set_aside::Awaits::Device(device),
            bundle_state,
            plaintext,
        )?;
        return withhold(ctx, record, annotation, header, mls, sender, receipts);
    }
    ctx.tx.raw().execute_batch("SAVEPOINT received_apply")?;
    ctx.tx.put_with_secret(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation: annotation.clone(),
            header: header.clone(),
            mls: mls.clone(),
            bundled: crate::bundle::protect(ctx, &header, &mls)?,
            sender: sender.principal,
            sender_certificate: Some(sender.clone()),
            status: if history_only {
                MessageStatus::HistoryOnly
            } else {
                MessageStatus::Validated
            },
            received_at: ctx.now,
            superseded_by: None,
            refused_at: None,
            joined: 0,
            authority_generation: (!history_only).then(|| record.policy.authority_generation()),
            roles: (!history_only).then(|| {
                sender_roles(
                    &record.policy,
                    sender.principal,
                    annotation.statement.delivered_at,
                )
            }),
        },
        Some(plaintext),
    )?;
    let refused = at_sequenced_time(ctx, &annotation, validated.body(), |ctx| {
        crate::ops::apply_sequenced(
            ctx,
            record,
            &annotation,
            &header,
            sender.principal,
            validated.body(),
            false,
            history_only,
        )
    })?;
    if let Some(outcome) = refused {
        ctx.tx
            .raw()
            .execute_batch("ROLLBACK TO received_apply; RELEASE received_apply")?;
        let (space, body) = (record.space, validated.body());
        at_sequenced_time(ctx, &annotation, body, |ctx| {
            crate::derivation::generation_seen(ctx, space, sender.principal, &header, body)
        })?;
        let refused = deny(
            ctx,
            &annotation,
            &header,
            &mls,
            sender.principal,
            (!history_only).then_some(&record.policy),
            4,
            outcome,
            receipts,
        )?;
        // A change of the space's state that was void keeps its content, as long as any message does:
        // a member that lacks it learns only from a copy that it changed nothing, and it is judged
        // once more where one before it turns up ([`crate::missed`]).
        if crate::state_control::of(&validated.body().payload).is_some() {
            let key = seq_key(message.space, message.seq);
            if let Some(held) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)? {
                ctx.tx
                    .put_with_secret(kind::MESSAGE, &key, &held, Some(plaintext))?;
            }
        }
        return Ok(Processed::Done(refused));
    }
    ctx.tx.raw().execute_batch("RELEASE received_apply")?;
    // Keys and the room left in the shared state can depend on earlier missing controls.
    if crate::state_control::of(&validated.body().payload)
        .is_none_or(|(name, _)| !crate::state_control::changes_authority(name))
    {
        ctx.unjudged.set(false);
    }
    receipts.push(device_receipt(ctx, ReceiptKind::Validated, message)?);
    if bundle_state == Some(crate::InboxState::Held(Outcome::OfflineStale)) {
        ctx.tx.put(
            crate::bundle::OFFLINE,
            &seq_key(message.space, message.seq),
            &message,
        )?;
    }
    crate::dispatch::enqueue(ctx, record, &validated, sender.principal, bundle_state)?;
    Ok(Processed::Done(DeliveryReport {
        message,
        receipts,
        denial: None,
        expired_undelivered: false,
    }))
}

/// A copy of a control this device went on without, checked against what it holds of it. Only
/// [`open_copy`] makes one.
pub(crate) struct HeldCopy {
    opened: Opened,
    sender: DeviceCertificate,
    plaintext: Zeroizing<Vec<u8>>,
}
impl HeldCopy {
    pub(crate) fn payload(&self) -> &Payload {
        &self.opened.body().payload
    }
}
/// Open `body` as what the item `annotation` names carried: its sender signed `header`, which commits
/// to the body (§9.4), so it is the sender's whoever hands it over.
pub(crate) fn open_copy(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: Vec<u8>,
) -> Result<HeldCopy> {
    let statement = &header.statement;
    let plaintext = Zeroizing::new(body);
    // The key its leaf holds, or one it held before, also of a member that left since.
    let mut signers = space::roster(ctx, statement.space)?;
    if let Some(principal) = author(ctx, header)?
        && let Some(facts) = facts::load(ctx.tx, principal)?
        && let Some(entry) = facts.entry(statement.sender_device)
        && let Some(key) = facts
            .keys_of(statement.sender_device)
            .find(|key| header.verify(key).is_ok())
    {
        let mut certificate = entry.certificate.statement.clone();
        certificate.device_key = *key;
        signers.push(certificate);
    }
    let sender = signers
        .into_iter()
        .filter(|signer| signer.device == statement.sender_device)
        .find(|signer| header.verify(&signer.device_key).is_ok())
        .ok_or(Outcome::SignatureInvalid)?;
    let copy = Deliver {
        annotation: annotation.clone(),
        header: header.clone(),
        mls: Vec::new(),
    };
    let opened = UnvalidatedMessage::from(copy).open(
        &crate::sequencer::key_of(ctx, annotation)?,
        &sender.device_key,
        &header.aad()?,
        &plaintext,
    )?;
    Ok(HeldCopy {
        opened,
        sender,
        plaintext,
    })
}
/// Take what `copy` carries as if it had come in its place. False if this device cannot judge it, or
/// not yet.
pub(crate) fn take_copy(ctx: &mut Ctx<'_>, copy: HeldCopy) -> Result<bool> {
    let record = space::load(ctx.tx, copy.opened.header().statement.space)?;
    let (sender, plaintext) = (&copy.sender, &copy.plaintext);
    ctx.unjudged.set(false);
    let taken = take_opened(
        ctx,
        &record,
        copy.opened,
        sender,
        Vec::new(),
        plaintext,
        None,
    )?;
    let Processed::Done(report) = taken else {
        return Ok(false);
    };
    queue_report(ctx, &report)?;
    Ok(!ctx.unjudged.take())
}
/// Judge a control of the space's state that this device holds once more on the state as it is now.
pub(crate) fn judge_again(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<std::result::Result<(), Outcome>> {
    // What it did when it was judged before says nothing now.
    let at = &annotation.statement;
    ctx.tx
        .delete(kind::TOOK_EFFECT, &seq_key(at.space, at.seq))?;
    ctx.tx
        .delete_prefix(kind::GRANT_REVOKED_AT, &seq_key(at.space, at.seq))?;
    ctx.tx.raw().execute_batch("SAVEPOINT judged_again")?;
    let judged = at_time(ctx, annotation.statement.delivered_at, |ctx| {
        crate::state_control::apply(ctx, annotation, header, body)
    });
    if judged.is_err() {
        ctx.tx.raw().execute_batch("ROLLBACK TO judged_again")?;
    }
    ctx.tx.raw().execute_batch("RELEASE judged_again")?;
    let judged = verdict(judged)?;
    if let Err(outcome) = &judged {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Reception,
            "a control judged again has no effect now",
            space = at.space,
            seq = at.seq,
            outcome = outcome.clone()
        );
        let statement = &header.statement;
        if let Some(sender) = author(ctx, header)? {
            at_time(ctx, annotation.statement.delivered_at, |ctx| {
                crate::derivation::generation_seen(ctx, statement.space, sender, header, body)
            })?;
        }
    }
    Ok(judged)
}

/// Burn a held copy: its plaintext, its ciphertext, every flag and everything derived from its
/// content go, and quoting replies held here lose their excerpt of it; the metadata row stays
/// for references (§8.5, §8.10, §6.7).
pub(crate) fn burn_copy_only(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    erase_copy(ctx, space, seq, true)
}

/// §8.1. Expiring an internal retry buffer is local housekeeping. Only
/// message burns issue a signed deletion claim and drive an epoch update.
pub(crate) fn retire_retry(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    erase_copy(ctx, space, seq, false)
}

fn erase_copy(ctx: &Ctx<'_>, space: SpaceId, seq: Seq, burn: bool) -> Result<()> {
    let key = seq_key(space, seq);
    if let Some(mut record) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)?
        && record.status != MessageStatus::Burned
    {
        let body = ctx
            .tx
            .get_secret(kind::MESSAGE, &key)?
            .and_then(|plaintext| SealedBody::from_plaintext(&plaintext).ok());
        if let Some(body) = &body {
            crate::missed::burned(ctx.tx, space, seq, body)?;
        }
        ctx.tx.delete(crate::bundle::OFFLINE, &key)?;
        let original = record.clone();
        record.status = MessageStatus::Burned;
        record.erase_frame();
        ctx.tx.put(kind::MESSAGE, &key, &record)?;
        ctx.tx.clear_secret(kind::MESSAGE, &key)?;
        crate::ops::directed(ctx, record.reference())?;
        crate::quorum::forget(ctx, record.reference())?;
        crate::burn::derived(ctx.tx, &original, body.as_ref())?;
        crate::burn::redact_quotes_of(ctx.tx, record.reference())?;
        if burn && original.has_content() && !ours(ctx, &original.header)? {
            let claim = device_receipt(ctx, ReceiptKind::Burned, record.reference())?;
            if let Some(views) = ctx
                .tx
                .get::<rtk_retention::copy::ReadClaims>(kind::CLAIM, &key)?
                && views.consumed()
            {
                ctx.tx.put(crate::read_claim::DELETION, &key, &claim)?;
            }
            crate::dispatch::queue_receipt(ctx, claim)?;
        }
        // A burn is rollback-sensitive: a snapshot from before it is detected at startup.
        ctx.next_generation()?;
        // One update ends the epoch for every member (§8.1, §8.5). For a global burn,
        // its explicit requester (otherwise the original sender) drives that update;
        // recipients only erase their copies. A recipient-local burn is driven here.
        let initiates_update = match ctx
            .tx
            .get::<rtk_proto::Signed<rtk_proto::Tombstone>>("burn-tombstone", &key)?
        {
            Some(tombstone) => match tombstone.statement.burn_authorization {
                rtk_proto::BurnAuthorization::Explicit(request) => {
                    request.statement.requester == ctx.inner.device
                }
                _ => ours(ctx, &record.header)?,
            },
            // The trigger of a global burn can fire here before its tombstone arrives.
            None => {
                ours(ctx, &record.header)?
                    || !ctx
                        .tx
                        .get::<rtk_retention::copy::RecipientCopy>(kind::COPY, &key)?
                        .is_some_and(|copy| copy.burned_globally())
            }
        };
        if burn
            && initiates_update
            && let Some(mut space_record) = space::find(ctx.tx, space)?
            && space_record.is_followed()
            && space_record
                .policy
                .retention_options
                .as_ref()
                .is_none_or(|options| options.force_mls_update)
        {
            space_record.erasure_pending = true;
            space::store(ctx.tx, &space_record)?;
        }
    }
    crate::dispatch::burn_entry(ctx, space, seq)?;
    Ok(())
}

pub(crate) fn burn_copy(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    burn_copy_only(ctx, space, seq)?;
    if let Some(record) = message(ctx.tx, space, seq)? {
        crate::derivation::burn_sources(ctx, record.reference())?;
    }
    Ok(())
}

/// Where a burned message's cryptographic erasure stands at this endpoint (§8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Erasure {
    /// Not burned here.
    Held,
    /// Burned: plaintext, flags and index entries are gone, but the epoch it was sealed under
    /// is still current, so its epoch keys may remain until the forced update lands.
    Burned,
    /// Burned, and the epoch has advanced past the one it was sealed under: erased.
    Erased,
}

/// The state behind [`Endpoint::erasure`].
pub(crate) fn erasure_of(ctx: &mut Ctx<'_>, held: &MessageRecord) -> Result<Erasure> {
    if held.status != MessageStatus::Burned {
        return Ok(Erasure::Held);
    }
    // Erased only when nothing derived from it is left here either.
    if crate::burn::remaining(ctx.tx, held)? {
        return Ok(Erasure::Burned);
    }
    let sealed_in = held.annotation.statement.epoch;
    // A group that is gone has no epoch left to hold the keys; one that cannot be read
    // is a fault of this endpoint's storage, and says nothing about the erasure.
    let current = with_mls(ctx, |p, v| {
        match Group::from_space(held.header.statement.space).info(p, v) {
            Ok(snapshot) => Ok(Some(snapshot).filter(|snapshot| snapshot.active)),
            Err(error @ rtk_mls::Error::Storage(_)) => Err(error.into()),
            Err(_) => Ok(None),
        }
        .map(|snapshot| snapshot.map(|snapshot| snapshot.epoch))
    })?;
    Ok(match current {
        Some(epoch) if epoch <= sealed_in => Erasure::Burned,
        _ => Erasure::Erased,
    })
}

/// A verified global burn of a message applies to every local copy, and to the excerpts that
/// quoting replies held here carry of it, whether or not this endpoint held the target. It is stored
/// first, because what is erased with the message depends on whether it burned for everybody. Whoever
/// has a proof of it stores that before.
pub(crate) fn apply_burn_notice(ctx: &Ctx<'_>, notice: &BurnNotice) -> Result<()> {
    ctx.tx
        .put(kind::BURN, &seq_key(notice.space, notice.seq), notice)?;
    crate::ops::forget_inherited(ctx.tx, notice.space, notice.seq)?;
    let target = MessageRef {
        space: notice.space,
        seq: notice.seq,
        header_digest: notice.header_digest,
    };
    crate::derivation::burn_elsewhere(ctx, target)?;
    match message(ctx.tx, notice.space, notice.seq)? {
        Some(record) if record.reference() == target => {
            burn_copy(ctx, notice.space, notice.seq)?;
        }
        Some(_) => {}
        // Never held here, but a copy of it may be: one shared with this newcomer (§7.3).
        None => crate::derivation::burn_sources(ctx, target)?,
    }
    // An archived copy of a message sent before this endpoint joined has no row of its own.
    crate::archive::burn(ctx.tx, target)?;
    crate::backup::burn(ctx.tx, target)?;
    crate::burn::redact_quotes_of(ctx.tx, target)
}

/// How a held message stands in this endpoint's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryStatus {
    /// Validated offline while awaiting authoritative feeds (§5.1).
    OfflineStale,
    /// Passed validation steps 1–5.
    Validated,
    /// Refused before injection with this typed outcome; only a metadata row is kept.
    Denied(Outcome),
    /// This device's own message.
    Own,
    /// An MLS commit.
    Commit,
    /// Burned: the plaintext is gone.
    Burned,
    /// Held as history only.
    HistoryOnly,
    /// Its header only: not addressed to this endpoint.
    NotAddressed,
    /// Its header only: addressed here, but its content was not delivered.
    Withheld,
}

/// One entry of a space's history at this endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The message.
    pub message: MessageRef,
    /// Its sender.
    pub sender: PrincipalId,
    /// Its kind.
    pub kind: rtk_types::Kind,
    /// The sequencer timestamp carried by the authenticated annotation.
    pub at: Timestamp,
    /// The thread named by the authenticated header.
    pub thread: rtk_types::ThreadId,
    /// Where it stands.
    pub status: HistoryStatus,
    /// It travelled in the clear: its space's host can read it (§3.5).
    pub host_readable: bool,
}

impl HistoryEntry {
    /// The row of `record`, a message of `space`.
    pub(crate) fn of(
        tx: &Tx<'_>,
        record: MessageRecord,
        space: Option<&SpaceRecord>,
    ) -> Result<Self> {
        let host_readable = match space {
            Some(space) => crate::transparent::travels(space, &record.header.statement.kind)?,
            None => false,
        };
        Ok(HistoryEntry {
            message: record.reference(),
            sender: record.sender,
            kind: record.header.statement.kind.clone(),
            at: record.annotation.statement.delivered_at,
            thread: record.header.statement.thread,
            host_readable,
            status: match record.status {
                MessageStatus::Validated
                    if crate::bundle::offline_stale(tx, record.reference())? =>
                {
                    HistoryStatus::OfflineStale
                }
                MessageStatus::Validated => HistoryStatus::Validated,
                MessageStatus::Denied(outcome) => HistoryStatus::Denied(outcome),
                MessageStatus::Own => HistoryStatus::Own,
                MessageStatus::Commit => HistoryStatus::Commit,
                MessageStatus::Burned => HistoryStatus::Burned,
                MessageStatus::HistoryOnly => HistoryStatus::HistoryOnly,
                MessageStatus::NotAddressed => HistoryStatus::NotAddressed,
                MessageStatus::Withheld => HistoryStatus::Withheld,
            },
        })
    }
}

/// Shared projection for the native and bridge content readers (§7.11).
pub(crate) fn visible_payload(ctx: &Ctx<'_>, space: SpaceId, payload: &Payload) -> Result<Payload> {
    let Payload::Secret(secret) = payload else {
        return Ok(payload.clone());
    };
    crate::bridge_approval::check_secret_reader(ctx, space)?;
    Ok(Payload::Secret(rtk_proto::SecretPayload {
        handle: secret.handle.clone(),
        envelopes: Vec::new(),
        policy: Vec::new(),
        authority: None,
    }))
}

/// A caller-visible message projection used by local API surfaces. The endpoint applies the
/// retention and visibility gates before returning it; secret payloads are already reduced to
/// their handle for native readers. A bridge can read only the message facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VisibleMessage {
    pub message: MessageRef,
    pub author: PrincipalId,
    pub thread: rtk_types::ThreadId,
    pub kind: rtk_types::Kind,
    pub payload: Payload,
    /// Attachment metadata with its stable zero-based body index.
    pub attachments: Vec<(u32, crate::AttachmentInfo)>,
    pub reply_to: Option<MessageRef>,
    pub refs: Vec<rtk_proto::Locator>,
    pub at: Timestamp,
}

/// Why this endpoint refused a message before injection: the pipeline step and the typed
/// outcome (§6.4, §21.1: explain names the step).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The step that refused it: 1 decrypt, signature and binding; 2 admission; 3 header honesty;
    /// 4 request authority (or a result's lineage and fence); 5 consent.
    pub step: u8,
    /// The typed outcome.
    pub outcome: Outcome,
}

impl Endpoint {
    /// A position the broker says burned without proving it, and why the proof fails (§8.6). The
    /// message there may have been kept from this device, so nothing after it in the space is
    /// applied until the broker proves the burn or delivers the message. Or a burn of a message held
    /// here that this endpoint cannot judge although the log has passed it.
    pub async fn unproven_burn(&self) -> Result<Option<(SpaceId, Seq, Outcome)>> {
        self.run(|ctx| {
            for record in space::all(ctx.tx)? {
                let position = Seq(record.cursor.0.saturating_add(1));
                if !ctx
                    .tx
                    .exists(kind::AHEAD, &seq_key(record.space, position))?
                    && let Some(Err(outcome)) = burned_ahead(ctx, record.space, position)?
                {
                    return Ok(Some((record.space, position, outcome)));
                }
                if let Some((seq, outcome)) = crate::burn_sync::unjudged(ctx, record.space)? {
                    return Ok(Some((record.space, seq, outcome)));
                }
            }
            Ok(None)
        })
        .await
    }

    /// Read one visible message after the same burn and local-content gates used by the inbox.
    pub async fn visible_message(&self, message: MessageRef) -> Result<VisibleMessage> {
        self.run_changed(move |ctx| {
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, message)? {
                return Ok(Err(outcome));
            }
            let held = self::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message && held.has_content())
                .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
            if let Err(outcome) = crate::dispatch::uncounted_read(&held) {
                return Ok(Err(outcome));
            }
            let body = held_body(ctx.tx, &held)?;
            let payload = visible_payload(ctx, message.space, &body.payload)?;
            Ok(Ok(VisibleMessage {
                message,
                author: held.sender,
                thread: held.header.statement.thread,
                kind: held.header.statement.kind.clone(),
                payload,
                attachments: body
                    .attachments
                    .iter()
                    .enumerate()
                    .map(|(index, attachment)| {
                        (index as u32, crate::AttachmentInfo::of(attachment))
                    })
                    .collect(),
                reply_to: body.reply_to,
                refs: body.refs,
                at: held.received_at,
            }))
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Why a message was refused before injection, if it was (§21.1 `rtk explain`).
    pub async fn refusal(&self, message: MessageRef) -> Result<Option<Refusal>> {
        self.run(move |ctx| {
            Ok(self::message(ctx.tx, message.space, message.seq)?
                .filter(|held| held.reference() == message)
                .and_then(|held| match (held.status, held.refused_at) {
                    (MessageStatus::Denied(outcome), Some(step)) => Some(Refusal { step, outcome }),
                    _ => None,
                }))
        })
        .await
    }

    /// This endpoint's history of a space, in sequence order: its own decrypted messages and
    /// the metadata rows of everything it refused or burned (§5.1).
    pub async fn history(&self, space: SpaceId) -> Result<Vec<HistoryEntry>> {
        self.run(move |ctx| {
            let rows: Vec<(Vec<u8>, MessageRecord)> =
                ctx.tx.scan(kind::MESSAGE, space.as_bytes())?;
            let space = space::find(ctx.tx, space)?;
            rows.into_iter()
                .map(|(_, record)| HistoryEntry::of(ctx.tx, record, space.as_ref()))
                .collect()
        })
        .await
    }

    /// One history row selected by its full authenticated reference. This reads metadata only;
    /// content still requires `body` or the dispatch gates.
    pub async fn history_entry(&self, reference: MessageRef) -> Result<Option<HistoryEntry>> {
        self.run(move |ctx| {
            let space = space::find(ctx.tx, reference.space)?;
            self::message(ctx.tx, reference.space, reference.seq)?
                .filter(|record| record.reference() == reference)
                .map(|record| HistoryEntry::of(ctx.tx, record, space.as_ref()))
                .transpose()
        })
        .await
    }

    /// The cryptographic erasure of a message at this endpoint: reported erased only once the
    /// epoch has advanced past the one it was sealed under (§8.1).
    pub async fn erasure(&self, message: MessageRef) -> Result<Erasure> {
        self.run(move |ctx| {
            let held = self::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            erasure_of(ctx, &held)
        })
        .await
    }

    /// Take one delivered item (the broker client calls this for every `deliver` frame) and
    /// return the reports of everything it let this endpoint apply, in sequence order: an item
    /// past a gap is held until the gap closes.
    pub async fn process_delivery(&self, deliver: Deliver) -> Result<Vec<DeliveryReport>> {
        let opening = self.prepare_opening(&deliver).await;
        self.apply_delivery(deliver, opening, None).await
    }

    pub(crate) async fn apply_delivery(
        &self,
        deliver: Deliver,
        opening: Option<crate::opening::Opening>,
        join: Option<Signed<rtk_proto::WakeJoin>>,
    ) -> Result<Vec<DeliveryReport>> {
        self.run_changed(move |ctx| {
            ctx.opening = opening;
            Ok(
                match take(
                    ctx,
                    Sequenced::Delivery {
                        deliver: Box::new(deliver),
                        join: join.map(Box::new),
                        freshness: None,
                        bundled: false,
                    },
                )? {
                    Taken::Applied(reports) => reports,
                    Taken::Held | Taken::Already => Vec::new(),
                },
            )
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fault of this endpoint's own storage or runtime is never a verdict about a message, in
    /// any step; a refusal or a malformed message is, with the outcome it carries.
    #[test]
    fn faults_of_this_endpoint_are_told_from_verdicts_about_the_message() {
        let faults = [
            SdkError::Store(rtk_store::StoreError::Backend("medium".into())),
            SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Unavailable)),
            SdkError::Mls(rtk_mls::Error::Storage(rtk_mls::KvError::Corrupt)),
            SdkError::Pool(rtk_crypto::PoolError::Saturated),
            SdkError::Failpoint("endpoint.apply_delivery".into()),
            SdkError::Invalid("a local invariant"),
            crate::store::missing("record"),
            crate::store::corrupt("record"),
        ];
        for fault in faults {
            assert!(!item_error(&fault), "{fault}");
            assert!(matches!(at_step(3)(fault), Rejection::Local(_)));
        }
        let verdicts = [
            (
                SdkError::Outcome(Outcome::PolicyDenied),
                Outcome::PolicyDenied,
            ),
            (SdkError::Mls(rtk_mls::Error::Malformed), Outcome::Malformed),
            (
                SdkError::Mls(rtk_mls::Error::Authentication),
                Outcome::DecryptFailed,
            ),
        ];
        for (error, outcome) in verdicts {
            assert!(item_error(&error));
            assert!(matches!(at_step(4)(error), Rejection::Step(4, got) if got == outcome));
        }
    }
}
