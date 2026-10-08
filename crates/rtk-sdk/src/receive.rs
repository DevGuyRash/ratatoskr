//! The receive path (§6.4): a delivered message is authenticated, decrypted, and run through
//! steps 1–5 of the validation pipeline before anything about it is kept as content; a
//! commit is checked (§4.3) before its epoch is merged. A failure at any step keeps the message
//! out of every inbox and produces a typed denial back to the sender.
//!
//! MLS processing runs inside a savepoint of the endpoint transaction: a refused message rolls
//! back every MLS state write it caused (rtk-mls reloads its group from storage on each call),
//! while the denial and the cursor are still recorded in the same transaction.

use std::collections::BTreeSet;

use rtk_mls::{Group, Processed};
use rtk_policy::{
    Boundary, CapabilityToken, ConsentResult, InheritedConstraints, MandatoryRestrictions,
    OperationRequest, verify_capability,
};
use rtk_proto::{
    AdmissionChecked, BurnNotice, ConsentApplied, Deliver, Denial, DeviceCertificate, HeaderHonest,
    Issuer, Opened, OperationClasses, Payload, Receipt, ReceiptKind, ReceiptSubject,
    RequestChecked, SealedBody, Signed, SignedAnnotation, SignedHeader, UnvalidatedMessage,
    ValidatedMessage,
};
use rtk_types::{HasOutcome, MessageRef, OpClass, Outcome, PrincipalId, Seq, SpaceId, Timestamp};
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
}

/// How a held message stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MessageStatus {
    /// Passed steps 1–5.
    Validated,
    /// Refused at a step; kept as a metadata row only.
    Denied(Outcome),
    /// This device's own message.
    Own,
    /// An MLS commit.
    Commit,
    /// Burned: plaintext deleted, the metadata row kept for references.
    Burned,
    /// Accepted from a stale bundle as history only.
    HistoryOnly,
}

/// One message this endpoint holds. The padded body plaintext is in the secret column.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct MessageRecord {
    pub annotation: SignedAnnotation,
    pub header: SignedHeader,
    /// The MLS ciphertext as delivered (bundle export carries it).
    #[serde(with = "serde_bytes")]
    pub mls: Vec<u8>,
    pub sender: PrincipalId,
    /// The sender device's certificate as MLS authenticated it.
    pub sender_certificate: Option<DeviceCertificate>,
    pub status: MessageStatus,
    pub received_at: Timestamp,
    /// The later message that superseded this one (an edit).
    pub superseded_by: Option<Seq>,
}

impl MessageRecord {
    pub fn reference(&self) -> MessageRef {
        self.annotation.statement.message_ref()
    }
}

pub(crate) fn message(tx: &Tx<'_>, space: SpaceId, seq: Seq) -> Result<Option<MessageRecord>> {
    tx.get(kind::MESSAGE, &seq_key(space, seq))
}

pub(crate) fn message_body(
    tx: &Tx<'_>,
    space: SpaceId,
    seq: Seq,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    tx.get_secret(kind::MESSAGE, &seq_key(space, seq))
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
    Ok(Signed::sign(receipt, ctx.inner.keys.signing())?)
}

/// A step failed: record the denial row and report it to the sender.
fn deny(
    ctx: &Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    mls: &[u8],
    sender: PrincipalId,
    outcome: Outcome,
    receipts: Vec<Signed<Receipt>>,
) -> Result<DeliveryReport> {
    let message = annotation.statement.message_ref();
    tracing::info!(target: "rtk_sdk", outcome = %outcome, "refused a delivered message before injection");
    ctx.tx.put(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation: annotation.clone(),
            header: header.clone(),
            mls: mls.to_vec(),
            sender,
            sender_certificate: None,
            status: MessageStatus::Denied(outcome.clone()),
            received_at: ctx.now,
            superseded_by: None,
        },
    )?;
    Ok(DeliveryReport {
        message,
        receipts,
        denial: Some(Denial { message, outcome }),
    })
}

/// Steps 2–5 for an opened message (§6.4). Each step's evidence is produced only by its check.
pub(crate) fn validate_opened(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    opened: Opened,
    sender: &DeviceCertificate,
) -> std::result::Result<ValidatedMessage, Outcome> {
    // Step 2: the sender device was validly admitted (§4.3): its certificate is the recorded,
    // active certificate in its principal's authenticated chain.
    facts::check_certificate(ctx.tx, ctx.now, &ctx.inner.trust, sender)
        .map_err(|_| Outcome::NotAdmitted)?;
    let admission = AdmissionChecked::attest(&opened);
    // Step 3: header honesty, including the quote-class rule against a held target.
    let header = opened.header().statement.clone();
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
    let weakens = quote_weakens_target(ctx, record, &opened).map_err(|e| e.outcome())?;
    let honesty = HeaderHonest::check(&opened, registry, weakens).map_err(|e| e.outcome())?;
    // Step 4: for a request, the capability token, ancestry and hop limit, and the budget.
    let request = match &opened.body().payload {
        Payload::Request(payload) => {
            check_request(ctx, record, &header, sender, payload)?;
            RequestChecked::attest(&opened)
        }
        Payload::Result(payload) => {
            // A result closes its request only through its lineage and the claim's fence.
            crate::request::check_result(
                ctx.tx,
                &header,
                payload,
                opened.annotation().statement.message_ref(),
            )?;
            RequestChecked::not_a_request(&opened).map_err(|e| e.outcome())?
        }
        _ => RequestChecked::not_a_request(&opened).map_err(|e| e.outcome())?,
    };
    // Step 5: the recipient's consent (§12.9). Requests are dispatch actions; mentions and
    // wakes are applied by the dispatch gates.
    if let Payload::Request(payload) = &opened.body().payload {
        let result = dispatch_consent(ctx, record, sender.principal, &header, &payload.op)
            .map_err(|e| e.outcome())?;
        if !result.is_allow() {
            return Err(Outcome::DeclinedByRecipientPolicy);
        }
    }
    let consent = ConsentApplied::attest(&opened);
    ValidatedMessage::new(opened, admission, honesty, request, consent).map_err(|e| e.outcome())
}

fn dispatch_consent(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    sender: PrincipalId,
    header: &rtk_proto::PublicHeader,
    op: &str,
) -> Result<ConsentResult> {
    let identity = ctx.identity()?;
    let sender_org = facts::load(ctx.tx, sender)?.map(|f| f.credential.statement.org);
    let descriptor = ctx.inner.registry.resolve(op);
    let world = rtk_policy::ConsentWorld {
        sender: Some(sender),
        sender_org,
        space: Some(record.space),
        thread: Some(header.thread),
        operation: Some(op.to_owned()),
        operation_effect_class: Some(descriptor.effect_class),
        shared_space: true,
        sender_rights: record.policy.rights_of(sender),
        space_confidentiality: Some(record.policy.policy.confidentiality),
        ..Default::default()
    };
    let (manifest, policy) = crate::ops::consent_config(ctx.tx)?;
    Ok(rtk_policy::evaluate_private_consent(
        ctx.now,
        manifest.as_ref(),
        rtk_proto::ConsentAction::Dispatch,
        &world,
        identity.credential.statement.kind,
        policy.as_ref(),
    ))
}

/// Step 4 (§6.4): the capability token against effective authority for this operation and
/// executor, the ancestry and hop limit, and the budget reservation.
fn check_request(
    ctx: &Ctx<'_>,
    record: &SpaceRecord,
    header: &rtk_proto::PublicHeader,
    sender: &DeviceCertificate,
    payload: &rtk_proto::RequestPayload,
) -> std::result::Result<(), Outcome> {
    if payload.deadline <= ctx.now {
        return Err(Outcome::TimedOut);
    }
    if payload.args.len() > rtk_policy_args_limit() {
        return Err(Outcome::Malformed);
    }
    // Ancestry: a root needs `request:root`; a child names a parent this endpoint holds.
    let parent = match header.parent_request {
        None => None,
        Some(parent) => {
            let held =
                crate::request::load(ctx.tx, record.space, parent).map_err(|e| e.outcome())?;
            let held = held.ok_or(Outcome::PolicyDenied)?;
            Some(rtk_delivery::ParentAncestry {
                request: parent,
                digest: held.header.statement.ancestry_digest,
                hop_count: held.header.statement.hop_count,
            })
        }
    };
    let root_authorized = record.policy.holds(sender.principal, "request:root");
    rtk_delivery::validate_header_ancestry(header, parent, root_authorized, MAX_HOPS)
        .map_err(|e| e.outcome())?;
    if header.budget_claim.is_some() {
        // No budget ledger is configured for this space: a claimed spend cannot be reserved.
        return Err(Outcome::BudgetDenied);
    }
    // The policy generation the sender acted under is newer than this endpoint's: the
    // decision would use a stale policy input, so it fails closed (§4.10 rule 141).
    if header.policy_generation > record.policy.generation {
        return Err(Outcome::PolicyInputStale);
    }
    authority(
        ctx,
        record,
        header,
        sender,
        &payload.op,
        &payload.args,
        Boundary::Dispatch,
    )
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
    op: &str,
    args: &[u8],
    boundary: Boundary,
) -> std::result::Result<(), Outcome> {
    let token_bytes = header
        .capability_ref
        .as_ref()
        .ok_or(Outcome::PolicyDenied)?;
    let token = CapabilityToken::from_bytes(token_bytes.0.clone()).map_err(|e| e.outcome())?;
    let marks = facts::marks(ctx.tx).map_err(|e| e.outcome())?;
    let (_, revocation_as_of) = marks.revocation.ok_or(Outcome::PolicyInputStale)?;
    let revoked: Vec<Vec<u8>> = marks.revoked.iter().cloned().collect();
    let operation = OperationRequest {
        space: Some(record.space),
        thread: Some(header.thread),
        wake_requested: header.wake_requested,
        ..OperationRequest::new(op.to_owned(), args.to_vec())
    };
    let audience = format!("space:{}", record.space.to_bare_string());
    let verification = verify_capability(
        &ctx.inner.registry,
        &token,
        record.policy.capability_root,
        ctx.now,
        &operation,
        &audience,
        sender.device_key.to_bytes(),
        &revoked,
        revocation_as_of,
    )
    .map_err(|e| e.outcome())?;
    let role_rights = record.policy.rights_of(sender.principal);
    let decision = rtk_policy::effective_authority(&rtk_policy::AuthorityInput {
        registry: &ctx.inner.registry,
        principal: sender.principal,
        operation: &operation,
        role_rights: &role_rights,
        grants: &[],
        token: Some(&verification),
        inherited: &InheritedConstraints::new(BTreeSet::new()),
        restrictions: &MandatoryRestrictions {
            denied_rights: BTreeSet::new(),
            denied_operations: BTreeSet::new(),
            pause_dispatch: false,
            stop_execution: false,
            authority_generation: record.policy.generation,
        },
        member: None,
        space_minimums: None,
        consent: None,
        revoked: false,
        boundary,
        now: ctx.now,
    });
    if !decision.allowed {
        return Err(decision.outcome.unwrap_or(Outcome::PolicyDenied));
    }
    Ok(())
}

/// The hop limit for request lineage (§6.4; policy-defined, the PRD gives no number).
pub(crate) const MAX_HOPS: u32 = 16;

const fn rtk_policy_args_limit() -> usize {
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
    let Some(held) = message(ctx.tx, target.space, target.seq)? else {
        return Ok(false);
    };
    let reply = rtk_retention::derivatives::SourceClass {
        source: opened.annotation().statement.message_ref(),
        sequenced_at: opened.annotation().statement.delivered_at,
        burn: opened.header().statement.burn_class.clone(),
        retention: opened.header().statement.retention_class,
    };
    let target_class = rtk_retention::derivatives::SourceClass {
        source: held.reference(),
        sequenced_at: held.annotation.statement.delivered_at,
        burn: held.header.statement.burn_class.clone(),
        retention: held.header.statement.retention_class,
    };
    let envelope = record.policy.envelope()?;
    Ok(matches!(
        rtk_retention::derivatives::check_quote_class(&reply, &target_class, &envelope),
        Err(rtk_retention::Error::Refused(Outcome::QuoteWeakensClass))
    ))
}

/// How far past the cursor an item is held while an earlier one is missing. Anything further
/// ahead is dropped; the broker sends it again when the space is resumed from its cursor.
const MAX_AHEAD: u64 = 1024;

/// A sequenced item: a delivery (from the broker or a bundle) or the broker's acceptance of
/// one of this device's own sends.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) enum Sequenced {
    /// A delivered item; a bundle import also says how fresh it is.
    Delivery {
        deliver: Box<Deliver>,
        freshness: Option<Outcome>,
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
            Sequenced::Delivery { deliver, .. } => &deliver.annotation,
            Sequenced::Accepted { annotation, .. } => annotation,
        }
    }
}

/// What taking one sequenced item did.
pub(crate) enum Taken {
    /// Applied, followed by any held items it unblocked; the item's own report comes first
    /// (none for an acceptance).
    Applied(Vec<DeliveryReport>),
    /// Held until the earlier items arrive.
    Held,
    /// Already applied.
    Already,
}

/// Take one sequenced item. Everything that depends on order (MLS epochs, registers, edits,
/// the resume cursor) is applied strictly in sequence order: the next item is applied, an
/// item past a gap is held until the gap closes, and an item at or below the cursor was
/// already applied. The cursor only ever names a prefix of the log this endpoint holds.
pub(crate) fn take(ctx: &mut Ctx<'_>, item: Sequenced) -> Result<Taken> {
    let statement = item.annotation().verify(&ctx.inner.trust.broker)?.clone();
    let Some(record) = space::find(ctx.tx, statement.space)? else {
        return Err(SdkError::Outcome(Outcome::NotFound));
    };
    if statement.seq <= record.cursor {
        // The same position again must be the same item. Two broker-signed items at one
        // position are sequencer equivocation: detected here, not prevented (§18.5, §7.7).
        if let Some(held) = message(ctx.tx, statement.space, statement.seq)?
            && held.annotation.statement.header_digest != statement.header_digest
            && record.state != SpaceState::Contradicted
        {
            tracing::warn!(target: "rtk_sdk", "two sequenced items at one position: equivocation");
            ctx.tx.put(
                kind::EQUIVOCATION,
                &seq_key(statement.space, statement.seq),
                &(held.annotation.clone(), item.annotation().clone()),
            )?;
            space::contradict(ctx, statement.space)?;
        }
        return Ok(Taken::Already);
    }
    let key = seq_key(statement.space, statement.seq);
    if statement.seq.0 > record.cursor.0.saturating_add(1) {
        if statement.seq.0 - record.cursor.0 <= MAX_AHEAD {
            ctx.tx.put(kind::AHEAD, &key, &item)?;
        }
        return Ok(Taken::Held);
    }
    let mut reports = Vec::new();
    apply(ctx, item, &mut reports)?;
    loop {
        let record = space::load(ctx.tx, statement.space)?;
        let key = seq_key(statement.space, Seq(record.cursor.0.saturating_add(1)));
        let Some(next) = ctx.tx.get::<Sequenced>(kind::AHEAD, &key)? else {
            break;
        };
        ctx.tx.delete(kind::AHEAD, &key)?;
        apply(ctx, next, &mut reports)?;
    }
    Ok(Taken::Applied(reports))
}

/// Whether an error is about the item (it is refused and the log moves on) rather than this
/// endpoint's storage or runtime (the transaction rolls back and the item comes again).
pub(crate) fn item_error(error: &SdkError) -> bool {
    !matches!(
        error,
        SdkError::Store(_)
            | SdkError::Pool(_)
            | SdkError::KeyStore(_)
            | SdkError::Failpoint(_)
            | SdkError::Transport(_)
            | SdkError::Net(_)
    )
}

/// Apply the next item and move the cursor past it.
fn apply(ctx: &mut Ctx<'_>, item: Sequenced, reports: &mut Vec<DeliveryReport>) -> Result<()> {
    let statement = item.annotation().statement.clone();
    let message = statement.message_ref();
    match item {
        Sequenced::Delivery { deliver, freshness } => {
            let annotation = deliver.annotation.clone();
            let header = deliver.header.clone();
            let mls = deliver.mls.clone();
            ctx.tx.raw().execute_batch("SAVEPOINT rtk_item")?;
            let history_only = freshness == Some(Outcome::BundleStale);
            match process_delivery(ctx, *deliver, history_only) {
                Ok(report) => {
                    ctx.tx.raw().execute_batch("RELEASE rtk_item")?;
                    // The delivery's MLS state, history and cursor commit together or not at all.
                    rtk_env::failpoint!("endpoint.apply_delivery")?;
                    if report.denial.is_none() {
                        hold_as(ctx, message, freshness.as_ref())?;
                    }
                    reports.push(report);
                }
                Err(error) if item_error(&error) => {
                    // A delivery that cannot be processed at all is refused like any other
                    // step failure, so one bad item never stalls the space.
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    let sender = facts::principal_of(ctx.tx, header.statement.sender_device)
                        .unwrap_or(PrincipalId::from_bytes([0; 16]));
                    reports.push(deny(
                        ctx,
                        &annotation,
                        &header,
                        &mls,
                        sender,
                        error.outcome(),
                        Vec::new(),
                    )?);
                }
                Err(error) => {
                    ctx.tx
                        .raw()
                        .execute_batch("ROLLBACK TO rtk_item; RELEASE rtk_item")?;
                    return Err(error);
                }
            }
        }
        Sequenced::Accepted { id, annotation } => {
            if let Some(entry) = outbox::load(ctx.tx, id)? {
                accept_entry(ctx, entry, annotation)?;
            }
        }
    }
    let mut record = space::load(ctx.tx, statement.space)?;
    record.cursor = record.cursor.max(statement.seq);
    space::store(ctx.tx, &record)
}

/// A bundle item's freshness decides how its inbox entry is held (§5.1).
fn hold_as(ctx: &Ctx<'_>, message: MessageRef, freshness: Option<&Outcome>) -> Result<()> {
    let state = match freshness {
        Some(Outcome::BundleStale) => crate::dispatch::InboxState::HistoryOnly,
        Some(Outcome::OfflineStale) => crate::dispatch::InboxState::Held(Outcome::OfflineStale),
        _ => return Ok(()),
    };
    if let Some(mut entry) = crate::dispatch::inbox_entry(ctx.tx, message)? {
        entry.state = state;
        ctx.tx
            .put(kind::INBOX, &seq_key(message.space, message.seq), &entry)?;
    }
    Ok(())
}

/// Process the next delivery: check that the annotation names this header, fence an older
/// sequencer generation, and route it as this device's own message, a commit, or an
/// application message through steps 1–5.
fn process_delivery(
    ctx: &mut Ctx<'_>,
    deliver: Deliver,
    history_only: bool,
) -> Result<DeliveryReport> {
    let annotation = deliver.annotation.clone();
    let header = deliver.header.clone();
    let statement = annotation.statement.clone();
    let message = statement.message_ref();
    let digest = header.digest()?;
    if statement.space != header.statement.space || statement.header_digest != digest {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    let record = space::load(ctx.tx, statement.space)?;
    observe_generation(ctx.tx, statement.space, statement.generation)?;
    let quiet = DeliveryReport {
        message,
        receipts: Vec::new(),
        denial: None,
    };
    if record.state == SpaceState::Rejoining {
        // MLS state was discarded: nothing can be decrypted until this device rejoins.
        return Ok(quiet);
    }
    if header.statement.sender_device == ctx.inner.device {
        own_delivery(ctx, &annotation, &header)?;
        return Ok(quiet);
    }
    foreign_delivery(ctx, &record, deliver, history_only)
}

/// This device's own message came back (a redelivery after a lost acceptance, or catch-up):
/// complete the outbox entry it belongs to.
fn own_delivery(
    ctx: &mut Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
) -> Result<()> {
    let id = outbox::OutboxId(header.statement.idempotency_key.0);
    if let Some(entry) = outbox::load(ctx.tx, id)? {
        accept_entry(ctx, entry, annotation.clone())?;
    }
    Ok(())
}

/// A sequenced item from an older generation of its space's sequencer than this endpoint has
/// seen is fenced; a newer one raises that space's high-water mark (§18.2, §5.1). Generations
/// are per space: each space has its own sequencer.
fn observe_generation(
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

/// Record the broker's acceptance of an outbox entry: the message joins the history, a commit
/// is merged, a register write is resolved. Idempotent.
pub(crate) fn accept_entry(
    ctx: &mut Ctx<'_>,
    mut entry: outbox::OutboxEntry,
    annotation: SignedAnnotation,
) -> Result<()> {
    let statement = annotation.verify(&ctx.inner.trust.broker)?.clone();
    let header = match &entry.state {
        EntryState::Prepared { header, .. } => header.clone(),
        EntryState::Accepted { .. } => return Ok(()),
        EntryState::Queued | EntryState::Failed(_) => {
            return Err(SdkError::Outcome(Outcome::HeaderMismatch));
        }
    };
    if statement.header_digest != header.digest()? || statement.space != entry.space {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    observe_generation(ctx.tx, statement.space, statement.generation)?;
    let message = statement.message_ref();
    let identity = ctx.identity()?;
    let mls = match &entry.state {
        EntryState::Prepared { mls, .. } => mls.clone(),
        _ => Vec::new(),
    };
    match &entry.kind {
        EntryKind::Commit(_) => {
            space::commit_accepted(ctx, &entry, &annotation, &header)?;
            ctx.tx.put(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls: mls.clone(),
                    sender: identity.certificate.statement.principal,
                    sender_certificate: Some(identity.certificate.statement.clone()),
                    status: MessageStatus::Commit,
                    received_at: ctx.now,
                    superseded_by: None,
                },
            )?;
        }
        EntryKind::Message => {
            let body = outbox::body(ctx.tx, &entry)?;
            ctx.tx.put_with_secret(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls: mls.clone(),
                    sender: identity.certificate.statement.principal,
                    sender_certificate: Some(identity.certificate.statement.clone()),
                    status: MessageStatus::Own,
                    received_at: ctx.now,
                    superseded_by: None,
                },
                body.as_deref().map(|b| b.as_slice()),
            )?;
            if let Some(body) = body {
                let body = SealedBody::from_plaintext(&body)?;
                let record = space::load(ctx.tx, entry.space)?;
                let outcome = crate::ops::apply_sequenced(
                    ctx,
                    &record,
                    &annotation,
                    &header,
                    identity.certificate.statement.principal,
                    &body,
                    true,
                    false,
                )?;
                if let Some(outcome) = outcome {
                    entry.state = EntryState::Failed(outcome);
                    outbox::store(ctx.tx, &entry)?;
                    let mut record = space::load(ctx.tx, entry.space)?;
                    record.cursor = record.cursor.max(statement.seq);
                    space::store(ctx.tx, &record)?;
                    return Ok(());
                }
            }
        }
    }
    entry.state = EntryState::Accepted {
        seq: statement.seq,
        annotation,
        header,
    };
    outbox::store(ctx.tx, &entry)?;
    let mut record = space::load(ctx.tx, entry.space)?;
    record.cursor = record.cursor.max(statement.seq);
    space::store(ctx.tx, &record)?;
    Ok(())
}

/// Decrypt inside a savepoint; on any MLS failure undo its state writes.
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
    Commit(Box<rtk_mls::CommitSummary>),
}

fn foreign_delivery(
    ctx: &mut Ctx<'_>,
    record: &SpaceRecord,
    deliver: Deliver,
    history_only: bool,
) -> Result<DeliveryReport> {
    let annotation = deliver.annotation.clone();
    let header = deliver.header.clone();
    let message = annotation.statement.message_ref();
    let space_id = record.space;
    let seq = annotation.statement.seq;
    let mls = deliver.mls.clone();
    // A commit travels under a membership header. MLS says which one it really is, and the two
    // must agree. Each delivery is processed once: decrypting consumes its ratchet key.
    let labeled_commit = header.statement.op_class == OpClass::Membership;
    let mut is_commit = None;
    let tx = ctx.tx;
    let now = ctx.now;
    let inner = ctx.inner;
    let processed = with_savepoint(tx, || {
        with_mls(ctx, |p, v| {
            let group = Group::from_space(space_id);
            match group.process(p, &mls, &header, v)? {
                Processed::Application(app) => {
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
                Processed::Commit(staged) => {
                    // Authenticate the commit and run the admission checks; a rejected commit
                    // leaves the epoch where it was.
                    is_commit = Some(true);
                    if !labeled_commit {
                        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
                    }
                    let summary = staged.summary().clone();
                    let consents = space::process_commit(tx, now, &inner.trust, record, &summary)?;
                    group.merge(p, *staged, &consents, v, |_| Ok(()))?;
                    Ok(Decrypted::Commit(Box::new(summary)))
                }
            }
        })
    });
    let (plaintext, aad, sender) = match processed {
        Ok(Decrypted::Application(parts)) => *parts,
        Ok(Decrypted::Commit(summary)) => {
            space::record_commit(ctx, space_id, &summary, seq)?;
            ctx.tx.put(
                kind::MESSAGE,
                &seq_key(message.space, message.seq),
                &MessageRecord {
                    annotation: annotation.clone(),
                    header: header.clone(),
                    mls,
                    sender: summary.committer.principal,
                    sender_certificate: Some(summary.committer.clone()),
                    status: MessageStatus::Commit,
                    received_at: ctx.now,
                    superseded_by: None,
                },
            )?;
            return Ok(DeliveryReport {
                message,
                receipts: Vec::new(),
                denial: None,
            });
        }
        Err(error) => {
            let outcome = error.outcome();
            // A rejected commit contradicts the space (§7.7); a commit from an epoch this
            // device has already left, or one that waits for fresher policy, does not.
            if is_commit.unwrap_or(labeled_commit)
                && record.state == SpaceState::Active
                && !matches!(outcome, Outcome::EpochStale | Outcome::PolicyInputStale)
            {
                space::contradict(ctx, space_id)?;
            }
            // The header's device is unauthenticated until MLS verifies it; the denial row
            // names whoever the roster says holds it.
            let sender = facts::principal_of(ctx.tx, header.statement.sender_device)
                .unwrap_or(PrincipalId::from_bytes([0; 16]));
            return deny(ctx, &annotation, &header, &mls, sender, outcome, Vec::new());
        }
    };
    // Step 1: annotation and header signatures, the header bound to the ciphertext, the body
    // decoded. Only then is `delivered-to-endpoint` issued.
    let mls = deliver.mls.clone();
    let unvalidated = UnvalidatedMessage::from(deliver);
    let opened = match unvalidated.open(
        &ctx.inner.trust.broker,
        &sender.device_key,
        &aad,
        &plaintext,
    ) {
        Ok(opened) => opened,
        Err(error) => {
            return deny(
                ctx,
                &annotation,
                &header,
                &mls,
                sender.principal,
                error.outcome(),
                Vec::new(),
            );
        }
    };
    let mut receipts = vec![device_receipt(
        ctx,
        ReceiptKind::DeliveredToEndpoint,
        message,
    )?];
    let validated = match validate_opened(ctx, record, opened, &sender) {
        Ok(validated) => validated,
        Err(outcome) => {
            return deny(
                ctx,
                &annotation,
                &header,
                &mls,
                sender.principal,
                outcome,
                receipts,
            );
        }
    };
    receipts.push(device_receipt(ctx, ReceiptKind::Validated, message)?);
    ctx.tx.put_with_secret(
        kind::MESSAGE,
        &seq_key(message.space, message.seq),
        &MessageRecord {
            annotation: annotation.clone(),
            header: header.clone(),
            mls: mls.clone(),
            sender: sender.principal,
            sender_certificate: Some(sender.clone()),
            status: if history_only {
                MessageStatus::HistoryOnly
            } else {
                MessageStatus::Validated
            },
            received_at: ctx.now,
            superseded_by: None,
        },
        Some(&plaintext),
    )?;
    crate::ops::apply_sequenced(
        ctx,
        record,
        &annotation,
        &header,
        sender.principal,
        validated.body(),
        false,
        history_only,
    )?;
    crate::dispatch::enqueue(ctx, record, &validated, sender.principal)?;
    Ok(DeliveryReport {
        message,
        receipts,
        denial: None,
    })
}

/// Burn a held copy: its plaintext and every flag go; the metadata row stays for references
/// (§8.5, §8.10).
pub(crate) fn burn_copy(ctx: &Ctx<'_>, space: SpaceId, seq: Seq) -> Result<()> {
    let key = seq_key(space, seq);
    if let Some(mut record) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)?
        && record.status != MessageStatus::Burned
    {
        record.status = MessageStatus::Burned;
        ctx.tx.put(kind::MESSAGE, &key, &record)?;
        ctx.tx.clear_secret(kind::MESSAGE, &key)?;
        // The epoch keys it was sealed under go only when the epoch advances (§8.1).
        if let Some(mut space_record) = space::find(ctx.tx, space)?
            && space_record.is_operational()
        {
            space_record.erasure_pending = true;
            space::store(ctx.tx, &space_record)?;
        }
    }
    crate::dispatch::burn_entry(ctx, space, seq)?;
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

/// A verified global burn of a message applies to every local copy.
pub(crate) fn apply_burn_notice(ctx: &Ctx<'_>, notice: &BurnNotice) -> Result<()> {
    if let Some(record) = message(ctx.tx, notice.space, notice.seq)?
        && record.reference().header_digest == notice.header_digest
    {
        burn_copy(ctx, notice.space, notice.seq)?;
    }
    Ok(())
}

/// How a held message stands in this endpoint's history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryStatus {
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
    /// Where it stands.
    pub status: HistoryStatus,
}

impl Endpoint {
    /// This endpoint's history of a space, in sequence order: its own decrypted messages and
    /// the metadata rows of everything it refused or burned (§5.1).
    pub async fn history(&self, space: SpaceId) -> Result<Vec<HistoryEntry>> {
        self.run(move |ctx| {
            let rows: Vec<(Vec<u8>, MessageRecord)> =
                ctx.tx.scan(kind::MESSAGE, space.as_bytes())?;
            Ok(rows
                .into_iter()
                .map(|(_, record)| HistoryEntry {
                    message: record.reference(),
                    sender: record.sender,
                    kind: record.header.statement.kind.clone(),
                    status: match record.status {
                        MessageStatus::Validated => HistoryStatus::Validated,
                        MessageStatus::Denied(outcome) => HistoryStatus::Denied(outcome),
                        MessageStatus::Own => HistoryStatus::Own,
                        MessageStatus::Commit => HistoryStatus::Commit,
                        MessageStatus::Burned => HistoryStatus::Burned,
                        MessageStatus::HistoryOnly => HistoryStatus::HistoryOnly,
                    },
                })
                .collect())
        })
        .await
    }

    /// The cryptographic erasure of a message at this endpoint: reported erased only once the
    /// epoch has advanced past the one it was sealed under (§8.1).
    pub async fn erasure(&self, message: MessageRef) -> Result<Erasure> {
        self.run(move |ctx| {
            let held = self::message(ctx.tx, message.space, message.seq)?
                .ok_or(SdkError::Outcome(Outcome::NotFound))?;
            if held.status != MessageStatus::Burned {
                return Ok(Erasure::Held);
            }
            let sealed_in = held.annotation.statement.epoch;
            let current = with_mls(ctx, |p, v| {
                Ok(Group::from_space(message.space)
                    .info(p, v)
                    .ok()
                    .filter(|snapshot| snapshot.active)
                    .map(|snapshot| snapshot.epoch))
            })?;
            Ok(match current {
                Some(epoch) if epoch <= sealed_in => Erasure::Burned,
                _ => Erasure::Erased,
            })
        })
        .await
    }

    /// Take one delivered item (the broker client calls this for every `deliver` frame) and
    /// return the reports of everything it let this endpoint apply, in sequence order: an item
    /// past a gap is held until the gap closes.
    pub async fn process_delivery(&self, deliver: Deliver) -> Result<Vec<DeliveryReport>> {
        self.run_changed(move |ctx| {
            Ok(
                match take(
                    ctx,
                    Sequenced::Delivery {
                        deliver: Box::new(deliver),
                        freshness: None,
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
