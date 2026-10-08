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
            let held: Option<crate::ops::RequestRecord> = ctx
                .tx
                .get(kind::REQUEST, parent.as_bytes())
                .map_err(|e| e.outcome())?;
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
    // The capability token: holder-bound to the sender's device key, scoped to this space.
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
        ..OperationRequest::new(payload.op.clone(), payload.args.clone())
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
        boundary: Boundary::Dispatch,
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

/// Process one delivery: verify the annotation, skip what is already held, and route it as
/// this device's own message, a commit, or an application message through steps 1–5.
pub(crate) fn process_delivery(ctx: &mut Ctx<'_>, deliver: Deliver) -> Result<DeliveryReport> {
    let annotation = deliver.annotation.clone();
    let header = deliver.header.clone();
    let statement = annotation.verify(&ctx.inner.trust.broker)?.clone();
    let message = statement.message_ref();
    let digest = header.digest()?;
    if statement.space != header.statement.space || statement.header_digest != digest {
        return Err(SdkError::Outcome(Outcome::HeaderMismatch));
    }
    let Some(mut record) = space::find(ctx.tx, statement.space)? else {
        return Err(SdkError::Outcome(Outcome::NotFound));
    };
    if statement.seq <= record.cursor || message_known(ctx.tx, message)? {
        return Ok(DeliveryReport {
            message,
            receipts: Vec::new(),
            denial: None,
        });
    }
    // A sequenced item from an older sequencer generation than this space has seen is fenced.
    let mut marks = facts::marks(ctx.tx)?;
    if let Some(high) = marks.sequencer_generation {
        rtk_delivery::accept_generation(high, statement.generation)
            .map_err(|e| SdkError::Outcome(e.outcome()))?;
    }
    marks.sequencer_generation = Some(
        marks
            .sequencer_generation
            .map_or(statement.generation, |g| g.max(statement.generation)),
    );
    facts::put_marks(ctx.tx, &marks)?;
    if record.state == SpaceState::Rejoining {
        // MLS state was discarded: nothing can be decrypted until this device rejoins.
        return Ok(DeliveryReport {
            message,
            receipts: Vec::new(),
            denial: None,
        });
    }
    let report = if header.statement.sender_device == ctx.inner.device {
        own_delivery(ctx, &annotation, &header)?;
        DeliveryReport {
            message,
            receipts: Vec::new(),
            denial: None,
        }
    } else {
        foreign_delivery(ctx, &record, deliver)?
    };
    record = space::load(ctx.tx, statement.space)?;
    record.cursor = record.cursor.max(statement.seq);
    space::store(ctx.tx, &record)?;
    Ok(report)
}

fn message_known(tx: &Tx<'_>, message: MessageRef) -> Result<bool> {
    tx.exists(kind::MESSAGE, &seq_key(message.space, message.seq))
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
    let message = statement.message_ref();
    let identity = ctx.identity()?;
    let mls = match &entry.state {
        EntryState::Prepared { mls, .. } => mls.clone(),
        _ => Vec::new(),
    };
    match &entry.kind {
        EntryKind::Commit(_) => {
            space::commit_accepted(ctx, &entry, statement.seq)?;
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
            status: MessageStatus::Validated,
            received_at: ctx.now,
            superseded_by: None,
        },
        Some(&plaintext),
    )?;
    let outcome = crate::ops::apply_sequenced(
        ctx,
        record,
        &annotation,
        &header,
        sender.principal,
        validated.body(),
        false,
    )?;
    crate::dispatch::enqueue(ctx, record, &validated, sender.principal)?;
    let _ = outcome;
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
    if let Some(mut record) = ctx.tx.get::<MessageRecord>(kind::MESSAGE, &key)? {
        record.status = MessageStatus::Burned;
        ctx.tx.put(kind::MESSAGE, &key, &record)?;
        ctx.tx.clear_secret(kind::MESSAGE, &key)?;
    }
    crate::dispatch::burn_entry(ctx, space, seq)?;
    Ok(())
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

    /// Process one delivered message through the pipeline (the broker client calls this for
    /// every `deliver` frame; bundle import calls it for every sequenced item).
    pub async fn process_delivery(&self, deliver: Deliver) -> Result<DeliveryReport> {
        self.run_changed(move |ctx| process_delivery(ctx, deliver))
            .await
    }
}
