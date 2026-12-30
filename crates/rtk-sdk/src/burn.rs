//! What a burn removes at this endpoint besides the message's own plaintext (§8.5, §8.10,
//! §6.7): every copy derived from its content, in the same transaction, and the quoted
//! excerpts other messages carry of it.
//!
//! - A burned request loses its arguments, its operation name and its `effect_key`; its
//!   metadata row stays for lineage and results.
//! - A burned register write is marked burned and its value cleared: the register falls back to
//!   its previous valid write, or unset (§6.13).
//! - A burned notice is gone; mention results, reactions and the `replied-to` flag that point
//!   at a burned message go with it.
//! - A quoting reply whose target burns (globally from the burn feed, or this endpoint's own
//!   copy) loses its excerpt from the stored body, and a redaction marker keyed by the reply and
//!   the excerpt digest is recorded; rendering checks the marker first, so the excerpt cannot be
//!   re-materialized (spec 04 rules 11, 16–18). The rest of the reply stays valid.
//!
//! [`remaining`] is the inventory `erasure()` checks before it reports a burn as erased.

use rtk_proto::SealedBody;
use rtk_types::{Kind, MessageRef};

use crate::error::Result;
use crate::receive::{MessageRecord, MessageStatus};
use crate::store::{Tx, kind, seq_key};

/// One quoting reply of a target: `(reply, quoted target, excerpt digest)`.
type QuoteEntry = (MessageRef, MessageRef, [u8; 32]);

pub(crate) fn reply_key(target: MessageRef, reply: MessageRef) -> Vec<u8> {
    let mut key = seq_key(target.space, target.seq);
    key.extend_from_slice(&reply.seq.0.to_be_bytes());
    key
}

fn pending_key(target: MessageRef, id: crate::OutboxId) -> Vec<u8> {
    let mut key = seq_key(target.space, target.seq);
    key.extend_from_slice(&id.0);
    key
}
/// Drafts are controlled copies too: track their structured excerpt before it is sequenced.
pub(crate) fn track_pending(tx: &Tx<'_>, id: crate::OutboxId, body: &mut SealedBody) -> Result<()> {
    let (Some(target), Some(_)) = (body.reply_to, &body.quote) else {
        return Ok(());
    };
    let burned = crate::facts::burn_notice(tx, target.space, target.seq)?
        .is_some_and(|n| n.header_digest == target.header_digest)
        || crate::receive::message(tx, target.space, target.seq)?
            .is_some_and(|m| m.reference() == target && m.status == MessageStatus::Burned);
    if burned {
        body.quote = None;
    } else {
        tx.put(kind::OUTBOX_QUOTE, &pending_key(target, id), &(target, id))?;
    }
    Ok(())
}
pub(crate) fn forget_pending(tx: &Tx<'_>, id: crate::OutboxId, body: &SealedBody) -> Result<()> {
    if let Some(target) = body.reply_to {
        tx.delete(kind::OUTBOX_QUOTE, &pending_key(target, id))?;
    }
    Ok(())
}

/// Remove what was derived from a burning message's content. `body` is its plaintext body, when
/// this endpoint held one.
pub(crate) fn derived(
    tx: &Tx<'_>,
    record: &MessageRecord,
    body: Option<&SealedBody>,
) -> Result<()> {
    let message = record.reference();
    if let Some(body) = body {
        crate::effect::replay::burned(tx, &body.payload);
    }
    crate::consent_ask::forget(tx, message)?;
    crate::attachment::clear_cache(tx, message)?;
    crate::search::remove(tx, message)?;
    crate::archive::burn(tx, message)?;
    crate::backup::burn(tx, message)?;
    crate::derivation::burn_manifest(tx, message)?;
    crate::reinitialize::burned(tx, message)?;
    let key = seq_key(message.space, message.seq);
    let header = &record.header.statement;
    // A title is a controlled plaintext projection of its announcement. The origin used
    // by thread locators is independent of the announcement supplying the current title.
    let thread = tx.get::<rtk_types::ThreadId>(kind::THREAD_TITLE_INDEX, &key)?;
    if let Some(thread) = thread {
        let title_key = crate::space::thread_key(message.space, thread);
        tx.delete(kind::THREAD, &title_key)?;
        tx.delete(kind::THREAD_TITLE_SOURCE, &title_key)?;
        tx.delete(kind::THREAD_TITLE_INDEX, &key)?;
    } else if let Some(SealedBody {
        payload: rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain { name, body }),
        ..
    }) = body
        && (name == crate::space::THREAD_CONTROL || name == crate::space::RETAINED_THREAD_CONTROL)
    {
        // Titles written before the source index existed still participate in erasure.
        let announcement = crate::space::decode_thread(name, body)?;
        let title_key = crate::space::thread_key(message.space, announcement.thread);
        if !tx.exists(kind::THREAD_TITLE_SOURCE, &title_key)? {
            tx.delete(kind::THREAD, &title_key)?;
        }
    }
    if header.kind == Kind::Request
        && let Some(mut request) = crate::request::load(tx, message.space, header.request_id)?
        && request.message() == message
    {
        let prefix = crate::request::key(message.space, header.request_id);
        loop {
            let page =
                tx.scan_after::<rtk_types::ProposalId>("proposal-request", &prefix, None, 64)?;
            if page.is_empty() {
                break;
            }
            for (key, proposal) in page {
                tx.delete(kind::PROPOSAL, proposal.as_bytes())?;
                tx.delete(crate::approval::PROPOSED_AUDIENCE, proposal.as_bytes())?;
                tx.delete("proposal-request", &key)?;
            }
        }
        crate::effect::replay::changed(tx, message.space, header.request_id);
        request.op.clear();
        crate::request::store(tx, &request)?;
        tx.clear_secret(
            kind::REQUEST,
            &crate::request::key(message.space, header.request_id),
        )?;
        tx.delete(
            kind::EFFECT_KEY,
            &crate::request::key(message.space, header.request_id),
        )?;
    }
    if let Some(register) = tx.get::<String>(kind::REGISTER_INDEX, &key)? {
        crate::ops::burn_register_write(tx, message.space, &register, message.seq)?;
        tx.delete(kind::REGISTER_INDEX, &key)?;
    }
    tx.delete(kind::NOTICE, &key)?;
    tx.delete(kind::TOOK_EFFECT, &key)?;
    tx.delete(crate::ops::VERIFIED_DEPTH, &key)?;
    tx.delete_prefix(kind::MENTION_RESULT, &key)?;
    tx.delete_prefix(kind::REACTION, &key)?;
    if let Some(rtk_proto::Payload::Reaction(reaction)) = body.map(|b| &b.payload) {
        let mut slot = seq_key(reaction.target.space, reaction.target.seq);
        slot.extend_from_slice(record.sender.as_bytes());
        if tx
            .get::<(rtk_types::Seq, rtk_proto::ReactionToken)>(kind::REACTION, &slot)?
            .is_some_and(|(seq, _)| seq == message.seq)
        {
            tx.delete(kind::REACTION, &slot)?;
        }
    }
    tx.delete(kind::CO_DEVICES, &key)?;
    if record.status == MessageStatus::Own {
        crate::outbox::forget_body(tx, header.idempotency_key)?;
    }
    // A burning quoting reply takes its own quote entry with it.
    let evidence = tx.get::<Option<MessageRef>>(crate::reporting::EVIDENCE, &key)?;
    if evidence.is_some() {
        tx.delete(crate::reporting::EVIDENCE, &key)?;
    }
    if let Some(target) = body.and_then(|b| b.reply_to).or(evidence.flatten())
        && target.space == message.space
    {
        tx.delete(kind::QUOTE, &reply_key(target, message))?;
        tx.delete(kind::REPLIED_TO, &reply_key(target, message))?;
    }
    tx.delete(kind::REDACTION, &key)?;
    tx.delete(crate::attachment::ERASED, &key)?;
    Ok(())
}

/// Before timed bodies were excluded from reporting, a denied message could leave
/// its whole opening outside the attachment expiry index. Remove those copies once
/// on upgrade, preserving the openings that moderators can actually verify (§9.4).
pub(crate) fn discard_timed_evidence(tx: &Tx<'_>) -> Result<()> {
    const DONE: &[u8] = b"timed-evidence-removed";
    if tx.exists(kind::SINGLETON, DONE)? {
        return Ok(());
    }
    let mut after = None;
    loop {
        let page = tx.scan_after::<Option<MessageRef>>(
            crate::reporting::EVIDENCE,
            &[],
            after.as_deref(),
            64,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, target) in page {
            if let Some(bytes) = tx.get_secret(crate::reporting::EVIDENCE, &key)?
                && crate::store::stored_body(&bytes)?.has_timed_attachments()
            {
                tx.delete(crate::reporting::EVIDENCE, &key)?;
                if let Some(mut held) = tx.get::<MessageRecord>(kind::MESSAGE, &key)? {
                    if let Some(target) =
                        target.filter(|target| target.space == held.reference().space)
                    {
                        tx.delete(kind::QUOTE, &reply_key(target, held.reference()))?;
                    }
                    if matches!(held.status, MessageStatus::Denied(_)) && in_the_clear(&held) {
                        held.erase_frame();
                        tx.put(kind::MESSAGE, &key, &held)?;
                    }
                }
            }
            after = Some(key);
        }
    }
    tx.put(kind::SINGLETON, DONE, &())
}

/// Index a quoting reply by its target. A target already burned here never leaves its excerpt
/// in the reply (spec 04 rule 11).
pub(crate) fn track_quote(tx: &Tx<'_>, reply: MessageRef, body: &SealedBody) -> Result<()> {
    let (Some(target), Some(quote)) = (body.reply_to, &body.quote) else {
        return Ok(());
    };
    if target.space != reply.space || target.seq >= reply.seq {
        return Ok(());
    }
    index_quote(tx, reply, target, quote.excerpt_digest)?;
    let burned_globally = crate::facts::burn_notice(tx, target.space, target.seq)?
        .is_some_and(|notice| notice.header_digest == target.header_digest);
    let burned_here = crate::receive::message(tx, target.space, target.seq)?
        .is_some_and(|held| held.reference() == target && held.status == MessageStatus::Burned);
    if burned_globally || burned_here {
        redact(tx, reply, target, quote.excerpt_digest)?;
    }
    Ok(())
}

fn index_quote(tx: &Tx<'_>, reply: MessageRef, target: MessageRef, digest: [u8; 32]) -> Result<()> {
    let entry: QuoteEntry = (reply, target, digest);
    tx.put(kind::QUOTE, &reply_key(target, reply), &entry)
}

/// This device's own `reply` was sequenced with an excerpt of `target` that its copy here lost while it
/// waited: it is marked like any other reply whose target burned.
pub(crate) fn sent_with_quote(
    tx: &Tx<'_>,
    reply: MessageRef,
    target: MessageRef,
    digest: [u8; 32],
) -> Result<()> {
    index_quote(tx, reply, target, digest)?;
    redact(tx, reply, target, digest)
}

/// A reply once carried an excerpt of this message, even if already redacted here.
pub(crate) fn quoted(tx: &Tx<'_>, target: MessageRef) -> Result<bool> {
    Ok(tx
        .scan_after::<QuoteEntry>(kind::QUOTE, &seq_key(target.space, target.seq), None, 1)?
        .iter()
        .any(|(_, (_, quoted, _))| *quoted == target))
}

/// The target burned: every quoting reply held here loses its excerpt.
pub(crate) fn redact_quotes_of(tx: &Tx<'_>, target: MessageRef) -> Result<()> {
    let prefix = seq_key(target.space, target.seq);
    let mut after = None;
    loop {
        let quotes = tx.scan_after::<QuoteEntry>(kind::QUOTE, &prefix, after.as_deref(), 64)?;
        if quotes.is_empty() {
            break;
        }
        for (key, (reply, quoted, digest)) in quotes {
            if quoted == target {
                redact(tx, reply, quoted, digest)?;
            }
            after = Some(key);
        }
    }
    let mut after = None;
    loop {
        let quotes = tx.scan_after::<(MessageRef, crate::OutboxId)>(
            kind::OUTBOX_QUOTE,
            &prefix,
            after.as_deref(),
            64,
        )?;
        if quotes.is_empty() {
            break;
        }
        for (key, (quoted, id)) in quotes {
            if quoted == target {
                crate::outbox::redact_quote(tx, id, target)?;
                tx.delete(kind::OUTBOX_QUOTE, &key)?;
            }
            after = Some(key);
        }
    }
    Ok(())
}

/// Whether the message is held as its sender framed it for a host that may read it, which is its
/// content once more.
fn in_the_clear(held: &MessageRecord) -> bool {
    rtk_proto::ClearMessage::decode(&held.mls).is_ok()
}

/// Whether the message as its sender framed it still says what was taken out of its body here. A
/// frame that an earlier version left in place is not handed out either.
pub(crate) fn frame_quotes(tx: &Tx<'_>, held: &MessageRecord) -> Result<bool> {
    Ok(redacted(tx, held.reference())? && in_the_clear(held))
}

/// Drop a reply's excerpt from its stored body, padded back to its signed size bucket, and
/// record the redaction marker. A clear frame cannot lose a part of what was signed, so it goes.
fn redact(tx: &Tx<'_>, reply: MessageRef, target: MessageRef, digest: [u8; 32]) -> Result<()> {
    let key = seq_key(reply.space, reply.seq);
    // A redacted opening cannot be reported. Discard the entire quarantined copy.
    tx.delete(crate::reporting::EVIDENCE, &key)?;
    let mut record = tx.get::<MessageRecord>(kind::MESSAGE, &key)?;
    if let Some(record) = &mut record
        && in_the_clear(record)
    {
        record.erase_frame();
        tx.put(kind::MESSAGE, &key, record)?;
    }
    if let Some(record) = record
        && let Some(plaintext) = tx.get_secret(kind::MESSAGE, &key)?
    {
        let mut body = crate::store::stored_body(&plaintext)?;
        if body.quote.take().is_some() {
            let (_, mut redacted) = body.to_plaintext(&[])?;
            if redacted.len() <= plaintext.len() {
                redacted.resize(plaintext.len(), 0);
                tx.put_with_secret(kind::MESSAGE, &key, &record, Some(&redacted))?;
            } else {
                // Cannot happen (the body only shrank); never keep the excerpt regardless.
                tx.clear_secret(kind::MESSAGE, &key)?;
            }
        }
    }
    tx.put(kind::REDACTION, &key, &(target, digest))
}

/// Whether a reply's excerpt was redacted here because its target burned.
pub(crate) fn redacted(tx: &Tx<'_>, reply: MessageRef) -> Result<bool> {
    tx.exists(kind::REDACTION, &seq_key(reply.space, reply.seq))
}

/// Whether any copy of a burned message's content, or anything derived from it, is still held
/// here: the inventory behind `erasure()`.
pub(crate) fn remaining(tx: &Tx<'_>, record: &MessageRecord) -> Result<bool> {
    let message = record.reference();
    let key = seq_key(message.space, message.seq);
    let header = &record.header.statement;
    let request = if header.kind == Kind::Request {
        crate::request::load(tx, message.space, header.request_id)?
            .filter(|request| request.message() == message)
    } else {
        None
    };
    let request_left = match &request {
        Some(request) => {
            let at = crate::request::key(message.space, request.request_id());
            !request.op.is_empty()
                || tx.get_secret(kind::REQUEST, &at)?.is_some()
                || tx.exists(kind::EFFECT_KEY, &at)?
        }
        None => false,
    };
    let outbox_left = record.status == MessageStatus::Own
        && crate::outbox::holds_body(tx, header.idempotency_key)?;
    Ok(crate::archive::remaining(tx, message)?
        || tx.get_secret(kind::MESSAGE, &key)?.is_some()
        || tx.exists(crate::reporting::EVIDENCE, &key)?
        || !record.mls.is_empty()
        || !record.bundled.is_empty()
        || request_left
        || outbox_left
        || tx.exists(kind::THREAD_TITLE_INDEX, &key)?
        || !tx
            .scan_after::<(MessageRef, crate::OutboxId)>(kind::OUTBOX_QUOTE, &key, None, 1)?
            .is_empty()
        || tx.exists(kind::REGISTER_INDEX, &key)?
        || tx.exists(kind::NOTICE, &key)?
        || crate::dispatch::replied_to(tx, message)?
        || tx.exists(kind::ANSWERED, &key)?
        || !tx
            .scan::<crate::ops::MentionResult>(kind::MENTION_RESULT, &key)?
            .is_empty()
        || !tx
            .scan::<(rtk_types::Seq, rtk_proto::ReactionToken)>(kind::REACTION, &key)?
            .is_empty())
}
