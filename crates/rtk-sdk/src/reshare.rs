//! Re-sharing history with a newcomer (PRD §7.3 "Re-share by a member", §8.8, §12.9).
//!
//! In a space whose history policy is `re-share`, a member selects messages and sends each one
//! again, addressed to the newcomers it names. The copy carries its provenance whole: the author's
//! signed header, the sequencer's annotation and the exact body the author's header commits to
//! (§9.4). The newcomer checks all of it, so the member who shares can neither change what was
//! said nor say that somebody else said it.
//!
//! What may be shared is the author's decision, and the message's own:
//! - an author's `deny`, in the message or in its published consent, refuses it. While an author's
//!   decision is unknown it counts as `within-space`, which covers a newcomer to the same space;
//! - a message addressed to named members stays with them, unless its author shares it;
//! - a view-once or read-limited message is not shared: a copy would be one more view;
//! - secrets are never shared. They are relayed under their own policy (§7.11);
//! - a message that burns with a request, or hides once everybody acknowledged it, is not shared:
//!   its copy could not follow it;
//! - a typed request is not shared either: it is something to execute, not history. Of the controls,
//!   only the announcement of a thread is: it holds the thread's title;
//! - a copy inherits every remaining limit of the original, and burns with it. If the original
//!   quotes a message, the copy burns with that one too.
use std::collections::BTreeSet;

use rtk_delivery::{RESHARE_SOURCE, Reshared};
use rtk_proto::{
    Audience, ControlPayload, DerivativeValue, ExternalPayload, Payload, SealedBody,
    SignedAnnotation, SignedHeader,
};
use rtk_types::{
    DeviceId, Kind, MessageRef, Outcome, PrincipalId, RequestId, RetentionClass, SpaceId, Timestamp,
};

use crate::endpoint::{Ctx, Endpoint};
use crate::outbox::{self, Compose, OutboxId};
use crate::receive;
use crate::space;
use crate::store::Tx;
use crate::{PreparedAttachment, Result, SdkError};

const MAX_SHARED: usize = 64;

/// Where a shared message came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    pub original: MessageRef,
    pub author: PrincipalId,
    /// When the sequencer took the original.
    pub sent_at: Timestamp,
    /// Whether this endpoint knows the author's device and checked its signature. Otherwise the
    /// sequencer's word and the member who shared it name the author.
    pub author_verified: bool,
}

/// The thread a message announces with its title and its own retention (§6.1). Sharing that message is how a newcomer
/// learns the title of a thread older than its admission.
fn announced(
    body: &SealedBody,
) -> Result<Option<(space::ThreadAnnouncement, Option<RetentionClass>)>> {
    match &body.payload {
        Payload::Control(ControlPayload::Domain { name, body })
            if name == space::THREAD_CONTROL || name == space::RETAINED_THREAD_CONTROL =>
        {
            space::decode_retained_thread(name, body).map(Some)
        }
        _ => Ok(None),
    }
}

/// Whether the message is a shared copy of a thread's announcement: state, and nothing to read.
pub(crate) fn announces(body: &SealedBody) -> Result<bool> {
    let Some(original) = original(body)? else {
        return Ok(false);
    };
    let inner = original
        .committed()
        .map_err(|_| SdkError::Outcome(Outcome::TargetMismatch))?;
    Ok(announced(&inner)?.is_some())
}

fn quoted(space: SpaceId, body: &SealedBody) -> Option<MessageRef> {
    body.reply_to
        .filter(|target| body.quote.is_some() && target.space == space)
}

/// Whether the message is history that can be shared at all, whoever asks.
fn shareable(
    policy: &rtk_mls::HistoryPolicy,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let header = &header.statement;
    policy
        .check_reshare(header)
        .map_err(|error| SdkError::Outcome(rtk_types::HasOutcome::outcome(&error)))?;
    let copy = matches!(&body.payload, Payload::External(value) if value.source == RESHARE_SOURCE);
    if !can_follow(header)
        || copy
        || !(matches!(
            header.kind,
            Kind::Text
                | Kind::Notice
                | Kind::Progress
                | Kind::Result
                | Kind::DefectReport
                | Kind::External
        ) || announced(body)?.is_some())
    {
        return Err(Outcome::PolicyDenied.into());
    }
    Ok(())
}

fn can_follow(header: &rtk_proto::PublicHeader) -> bool {
    // The copy belongs to no request, and its readers are not told of the original's
    // acknowledgments, so it could not follow an original that burns or hides by either.
    let unfollowed = crate::request_close::burns_with_request(header)
        || (header.burn_class.hide_until_floor
            && header
                .burn_class
                .triggers
                .triggers()
                .contains(&rtk_types::BurnTrigger::AfterAck));
    !header.burn_class.is_per_principal() && !unfollowed
}

/// The author's decision about a copy for somebody who may read the space (§12.9).
fn author_allows(
    ctx: &Ctx<'_>,
    reference: MessageRef,
    sender: PrincipalId,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let header = &header.statement;
    if sender == ctx.principal()? {
        return Ok(());
    }
    let exception = crate::derivation::relaxed(ctx, reference, sender, None)?;
    if (body.bridge_only && exception.is_none()) || header.audience != Audience::ThreadSubscribers {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    let record = space::load(ctx.tx, header.space)?;
    crate::governance::derivative_narrowing_gate(ctx, &record, sender, header.thread, false)?;
    // A tightening stands however old it is. Without one the author's default applies.
    let published = crate::derivation::projection(ctx, header.space, sender)?
        .map_or(DerivativeValue::WithinSpace, |projection| projection.value);
    if rtk_policy::evaluate_within_space_derivative(
        exception
            .as_ref()
            .unwrap_or(&body.derivative_policy)
            .cross_post,
        published,
    ) != rtk_policy::DerivativeExportDecision::Allowed
    {
        return Err(Outcome::DeclinedByRecipientPolicy.into());
    }
    Ok(())
}

fn compose(ctx: &mut Ctx<'_>, source: MessageRef, to: &BTreeSet<PrincipalId>) -> Result<Compose> {
    crate::dispatch::retention_gate(ctx, source)?.map_err(SdkError::Outcome)?;
    let held = receive::held(ctx.tx, source)?;
    if !held.has_content() || held.reference() != source {
        return Err(Outcome::NotVisible.into());
    }
    let body = receive::held_body(ctx.tx, &held)?;
    let record = space::load(ctx.tx, source.space)?;
    let original = if let Some(original) = original(&body)? {
        // Forward only a title. The addressed wrapper stays here as the local
        // retention and lineage source. The next reader checks the same signed
        // announcement, and its author still decides who may share it.
        let inner = original.committed()?;
        if !can_follow(&held.header.statement)
            || announced(&inner)?.is_none()
            || !inner.attachments.is_empty()
            || inner.quote.is_some()
        {
            return Err(Outcome::PolicyDenied.into());
        }
        shareable(&record.group.history, &original.header, &inner)?;
        author(ctx.tx, &original)?;
        author_allows(
            ctx,
            original.annotation.statement.message_ref(),
            original.author,
            &original.header,
            &inner,
        )?;
        original
    } else {
        shareable(&record.group.history, &held.header, &body)?;
        author_allows(ctx, source, held.sender, &held.header, &body)?;
        // A quote removed after burn no longer opens the author's commitment.
        let original = Reshared {
            author: held.sender,
            header: held.header.clone(),
            annotation: held.annotation.clone(),
            body: body.encode()?.to_vec(),
        };
        if original.committed().is_err() {
            return Err(Outcome::TargetBurned.into());
        }
        original
    };
    let mut compose = Compose::new(
        source.space,
        held.header.statement.thread,
        Payload::External(ExternalPayload {
            source: RESHARE_SOURCE.into(),
            event_id: original.annotation.statement.seq.0.to_string(),
            content: rtk_codec::to_vec(&original)?,
            received_at: ctx.now,
        }),
    );
    compose.audience = Audience::Principals(to.clone());
    compose.derived_from.insert(source);
    // Without a trigger or class of its own, the copy takes the original's (§8.8).
    compose.burn = Some(rtk_proto::HeaderBurnClass {
        triggers: Default::default(),
        hide_until_floor: held.header.statement.burn_class.hide_until_floor,
    });
    compose.derivative_policy = body.derivative_policy.clone();
    // Same space, same readers: the attachments keep their keys and their stored ciphertext.
    for attachment in &body.attachments {
        let mut prepared = PreparedAttachment::shared(source, attachment);
        let end = attachment.deadline(held.annotation.statement.delivered_at);
        if end.is_some_and(|at| at <= ctx.clock) {
            return Err(Outcome::TargetBurned.into());
        }
        prepared.attachment.expires_after = None;
        prepared.attachment.expires_at = end;
        compose.attachments.push(prepared);
    }
    Ok(compose)
}

fn original(body: &SealedBody) -> Result<Option<Reshared>> {
    match &body.payload {
        Payload::External(value) if value.source == RESHARE_SOURCE => {
            Ok(Some(rtk_codec::from_slice(&value.content)?))
        }
        _ => Ok(None),
    }
}

/// Check a shared message as it arrives, and tie its copy to what it burns with. A copy that
/// fails is refused like any other message.
pub(crate) fn record(
    ctx: &Ctx<'_>,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: &SealedBody,
) -> Result<()> {
    let Some(original) = original(body)? else {
        return Ok(());
    };
    let copy = annotation.statement.message_ref();
    let annotated = crate::sequencer::verify_item(ctx, &original.annotation)?;
    let source = annotated.message_ref();
    if source.space != copy.space
        || original.header.statement.space != copy.space
        || source.header_digest != original.header.digest()?
        || source.seq >= copy.seq
    {
        return Err(Outcome::TargetMismatch.into());
    }
    let inner = original
        .committed()
        .map_err(|_| SdkError::Outcome(Outcome::TargetMismatch))?;
    let record = space::load(ctx.tx, copy.space)?;
    shareable(&record.group.history, &original.header, &inner)?;
    follows(ctx, &record, annotation, header, body, &original, &inner)?;
    author(ctx.tx, &original)?;
    for source in std::iter::once(source).chain(quoted(copy.space, &inner)) {
        if crate::facts::withdrawn(ctx, source.space, source.seq)? {
            return Err(Outcome::TargetBurned.into());
        }
        crate::derivation::record_copy(ctx, source, copy)?;
    }
    if let Some(announcement) = announced(&inner)? {
        crate::space_management::record_shared_thread(
            ctx.tx,
            copy.space,
            &announcement,
            source,
            copy,
        )?;
    }
    Ok(())
}

/// The device that a shared message is signed with, if this endpoint knows its author and not yet the
/// device. Nothing tells a forgery from a device that is only new here, so the copy waits until the
/// device is known. It goes with what it is a copy of meanwhile.
pub(crate) fn unknown_author(
    ctx: &Ctx<'_>,
    annotation: &SignedAnnotation,
    body: &SealedBody,
) -> Result<Option<DeviceId>> {
    let Some(original) = original(body)? else {
        return Ok(None);
    };
    let device = original.header.statement.sender_device;
    if crate::facts::principal_of(ctx.tx, device)?.is_some()
        || crate::facts::load(ctx.tx, original.author)?.is_none()
    {
        return Ok(None);
    }
    let copy = annotation.statement.message_ref();
    let source = original.annotation.statement.message_ref();
    let Ok(inner) = original.committed() else {
        return Ok(None);
    };
    let mut sources = vec![source];
    sources.extend(quoted(copy.space, &inner));
    for source in &sources {
        // [`record`] refuses it now.
        if source.space != copy.space
            || source.seq >= copy.seq
            || crate::facts::withdrawn(ctx, source.space, source.seq)?
        {
            return Ok(None);
        }
    }
    for source in sources {
        crate::derivation::record_copy(ctx, source, copy)?;
    }
    Ok(Some(device))
}

/// Whether the copy keeps every limit its author set. The member who shares it writes its header
/// and its policy, so it could drop an expiry or a `deny` that the original carries.
fn follows(
    ctx: &Ctx<'_>,
    record: &space::SpaceRecord,
    annotation: &SignedAnnotation,
    header: &SignedHeader,
    body: &SealedBody,
    original: &Reshared,
    inner: &SealedBody,
) -> Result<()> {
    let (copied, source) = (&header.statement, &original.header.statement);
    if inner.file_commitment()? != source.file_commitment
        || body.attachments.len() != inner.attachments.len()
        || body
            .attachments
            .iter()
            .zip(&inner.attachments)
            .any(|(copy, file)| {
                let end = file.deadline(original.annotation.statement.delivered_at);
                file.sealed.ciphertext_hash != copy.sealed.ciphertext_hash
                    || file.sealed.key.expose_secret() != copy.sealed.key.expose_secret()
                    || file.size != copy.size
                    || end.is_some_and(|limit| {
                        copy.deadline(annotation.statement.delivered_at)
                            .is_none_or(|at| at > limit)
                    })
            })
        || copied.thread != source.thread
        || matches!(copied.audience, Audience::ThreadSubscribers)
        || body.derivative_policy != inner.derivative_policy
        || copied.burn_class.hide_until_floor != source.burn_class.hide_until_floor
    {
        return Err(Outcome::TargetMismatch.into());
    }
    let class = |annotation: &SignedAnnotation, header: &rtk_proto::PublicHeader| {
        rtk_retention::derivatives::SourceClass {
            source: annotation.statement.message_ref(),
            sequenced_at: annotation.statement.delivered_at,
            burn: header.burn_class.clone(),
            retention: header.retention_class,
        }
    };
    let envelope = crate::space_management::thread_envelope(ctx.tx, record, copied.thread)?;
    rtk_retention::derivatives::check_quote_class(
        &class(annotation, copied),
        &class(&original.annotation, source),
        &envelope,
    )?;
    Ok(())
}

/// Whether this endpoint knows the author's device and the header is that device's. A device it
/// knows as somebody else's, a signature that fails, or a device it does not know for an author
/// whose devices it knows, refuses the copy.
fn author(tx: &Tx<'_>, original: &Reshared) -> Result<bool> {
    let device = original.header.statement.sender_device;
    match crate::facts::principal_of(tx, device)? {
        None if crate::facts::load(tx, original.author)?.is_some() => {
            Err(Outcome::SignatureInvalid.into())
        }
        None => Ok(false),
        Some(known) if known != original.author => Err(Outcome::SignatureInvalid.into()),
        Some(_) => match crate::facts::historical_key(tx, device, &original.header)? {
            Some(_) => Ok(true),
            None => Err(Outcome::SignatureInvalid.into()),
        },
    }
}

/// Whose decision about derivatives a message carries: the author's, also for a shared copy.
pub(crate) fn decides(body: &SealedBody, sender: PrincipalId) -> Result<PrincipalId> {
    Ok(original(body)?.map_or(sender, |original| original.author))
}

/// The original behind a shared copy, for the surfaces that show it.
pub(crate) fn open(tx: &Tx<'_>, body: &SealedBody) -> Result<Option<(SealedBody, Provenance)>> {
    let Some(original) = original(body)? else {
        return Ok(None);
    };
    let annotated = &original.annotation.statement;
    let provenance = Provenance {
        original: annotated.message_ref(),
        author: original.author,
        sent_at: annotated.delivered_at,
        author_verified: author(tx, &original)?,
    };
    Ok(Some((original.committed()?, provenance)))
}

impl Endpoint {
    /// Share `messages` of one space with `newcomers`, who are members of it. Either every
    /// message is queued or none is. A retry under the same `key` and `intent` returns the copies
    /// of the first call.
    pub async fn reshare(
        &self,
        messages: Vec<MessageRef>,
        newcomers: BTreeSet<PrincipalId>,
        key: RequestId,
        intent: [u8; 32],
    ) -> Result<Vec<OutboxId>> {
        self.run_changed(move |ctx| {
            let me = ctx.principal()?;
            let Some(space) = messages.first().map(|message| message.space) else {
                return Err(Outcome::Malformed.into());
            };
            if messages.len() > MAX_SHARED
                || messages.iter().any(|message| message.space != space)
                || newcomers.is_empty()
                || newcomers.contains(&me)
            {
                return Err(Outcome::Malformed.into());
            }
            let members = space::roster(ctx, space)?;
            if newcomers
                .iter()
                .any(|newcomer| members.iter().all(|member| member.principal != *newcomer))
            {
                return Err(Outcome::NotAdmitted.into());
            }
            messages
                .into_iter()
                .map(|message| {
                    let digest =
                        rtk_proto::tagged_digest("ratatoskr.sdk.re-share", &(key, message))?;
                    let mut each = [0; 16];
                    each.copy_from_slice(&digest[..16]);
                    let each = RequestId::from_bytes(each);
                    outbox::submit_idempotent(ctx, space, each, intent, |ctx| {
                        let compose = compose(ctx, message, &newcomers)?;
                        let id = outbox::queue(ctx, compose)?;
                        // A burn that comes before the copy leaves takes the copy with it.
                        crate::derivation::track_draft(ctx, id, message)?;
                        Ok(id)
                    })
                })
                .collect()
        })
        .await
    }
}
