//! The one projection of a held message into the surface contract (PRD §6.3–§6.9, §14.8, §17.2):
//! the daemon's local API (and so the CLI and MCP) and the gateway return what this module builds,
//! so a kind reads the same on each. It runs behind the caller's gates and shows no secret
//! envelope, attachment key or control body.
use crate::arguments::{self, DecodedValue};
use crate::dispatch::{InboxState, inbox_entry, readable, sealed_view, views_limited};
use crate::endpoint::Ctx;
use crate::receive::{MessageRecord, MessageStatus};
use crate::{Endpoint, Quoted, ReplyMeta, ReplyState, Result, SdkError};
use crate::{SealedBodyView, receive};
use rtk_api::dto::{
    self, ApprovalRequestCheck, ControlView, MessageContent, MessageStateView, MessageView,
    QuoteView, ReplyTargetState, ReplyView, ReportedMessage, TrustFloorView, ValueView,
};
use rtk_proto::{ControlPayload, ExternalPayload, Payload, PublicHeader};
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId, WakeTier};
use serde::{Serialize, de::DeserializeOwned};

/// The source of content derived from another space, which carries its own manifest.
const DERIVED: &str = "ratatoskr:space/";

/// A message's prose, typed content and secret handle.
#[derive(Default)]
struct Content {
    text: Option<String>,
    provenance: Option<String>,
    content: Option<MessageContent>,
    secret: Option<dto::Rce<rtk_types::SecretHandle>>,
}

impl Content {
    fn typed(content: MessageContent) -> Self {
        Content {
            content: Some(content),
            ..Content::default()
        }
    }

    fn with_text(text: String, content: MessageContent) -> Self {
        Content {
            text: Some(text),
            ..Content::typed(content)
        }
    }
}

/// A message as an archive or a restored backup returns it.
pub struct HistoricalMessage {
    pub message: MessageRef,
    pub author: PrincipalId,
    /// The author's delegate that wrote it, where this endpoint knows of one (§12.5).
    pub on_behalf_of: Option<PrincipalId>,
    pub thread: rtk_types::ThreadId,
    pub kind: rtk_types::Kind,
    pub at: rtk_types::Timestamp,
    /// Whether the space's host can read it, where this endpoint knows (§3.5).
    pub host_readable: Option<bool>,
    pub body: SealedBodyView,
}

impl From<crate::ArchivedMessage> for HistoricalMessage {
    fn from(held: crate::ArchivedMessage) -> Self {
        Self {
            message: held.message,
            author: held.sender,
            on_behalf_of: held.on_behalf_of,
            thread: held.thread,
            kind: held.kind,
            at: held.at,
            host_readable: Some(held.host_readable),
            body: held.body,
        }
    }
}

impl From<crate::RestoredMessage> for HistoricalMessage {
    fn from(held: crate::RestoredMessage) -> Self {
        Self {
            message: held.message,
            author: held.sender,
            on_behalf_of: held.on_behalf_of,
            thread: held.thread,
            kind: held.kind,
            at: held.at,
            host_readable: held.host_readable,
            body: held.body,
        }
    }
}

impl From<DecodedValue> for ValueView {
    fn from(value: DecodedValue) -> Self {
        match value {
            DecodedValue::Typed { schema, value } => ValueView::Typed { schema, value },
            DecodedValue::Json(value) => ValueView::Unvalidated { value },
            DecodedValue::Opaque(bytes) => ValueView::Opaque { bytes },
        }
    }
}

fn artifact<T: Serialize + DeserializeOwned>(value: &T) -> Result<dto::Rce<T>> {
    dto::Rce::new(value).map_err(|error| SdkError::Outcome(error.outcome()))
}

impl Endpoint {
    /// What a listing or a read may show of a held message, after the retention decision in force
    /// now. A message whose views are counted (§8.4) shows that it waits, and nothing it carries:
    /// taking a view is [`Endpoint::take_view`].
    pub async fn message_view(&self, message: MessageRef) -> Result<MessageView> {
        self.run_changed(move |ctx| local_view(ctx, message))
            .await?
            .map_err(SdkError::Outcome)
    }

    /// Take one permitted view of a `view-once` or `after-n-reads` message (§8.4): the attempt is
    /// recorded durably before the content is returned, and the content is never returned again.
    /// Where the broker counts the views, [`crate::BrokerClient::claim_view`] comes first.
    pub async fn take_view(&self, message: MessageRef) -> Result<MessageView> {
        self.view_for(message, WakeTier::A).await
    }

    /// A tool explicitly opening a message (§17.1 tier E), even when a hook
    /// or an activation told it that the message was waiting. The shared grant
    /// binds the receipt before the view, so name the tier there too.
    pub async fn take_inbox_view(
        &self,
        message: MessageRef,
        client: Option<&crate::BrokerClient>,
    ) -> Result<MessageView> {
        if let Some(client) = client {
            client.claim_view_for(message, WakeTier::E).await?;
        }
        self.view_for(message, WakeTier::E).await
    }

    async fn view_for(&self, message: MessageRef, tier: WakeTier) -> Result<MessageView> {
        self.run_changed(move |ctx| {
            let (held, view) = match taken(ctx, message, tier)? {
                Ok(view) => view,
                Err(outcome) => return Ok(Err(outcome)),
            };
            member_view(ctx, &held, view).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// [`Self::take_view`] for a surface that shows the body itself, as [`Self::body`] returns it.
    pub async fn take_body(&self, message: MessageRef) -> Result<SealedBodyView> {
        self.run_changed(move |ctx| Ok(taken(ctx, message, WakeTier::A)?.map(|(_, view)| view)))
            .await?
            .map_err(SdkError::Outcome)
    }

    /// Where a message whose views are counted stands (§8.4): `awaiting-view` or
    /// `view-consumed-unconfirmed`. `None` when its views are not counted. Asking takes no view.
    pub async fn counted_view(&self, message: MessageRef) -> Result<Option<MessageStateView>> {
        self.run_changed(move |ctx| match readable(ctx, message)? {
            Ok((held, _)) => counted(ctx, &held).map(Ok),
            Err(outcome) => Ok(Err(outcome)),
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// A message read from this endpoint's archive of a space or from a restored backup (§7.3,
    /// §7.9). It is history: a request in it is not a request, and what only the live store can
    /// establish (how a reply resolves, who was mentioned, later edits) is not claimed.
    /// Pass only SDK history or verified report data. This projection relies on the signed
    /// attribution checked when reading that data and cannot verify a caller-supplied name.
    pub fn archived_view(&self, held: HistoricalMessage) -> Result<MessageView> {
        let content = content(&self.inner.registry, None, held.body.payload)?;
        Ok(MessageView {
            disclosures: None,
            message: held.message,
            author: held.author,
            on_behalf_of: held.on_behalf_of,
            copy_attribution: Some(match held.on_behalf_of {
                Some(_) => dto::CopyAttribution::AuthorSigned,
                None => dto::CopyAttribution::Unknown,
            }),
            thread: held.thread,
            kind: held.kind,
            state: MessageStateView::Archived,
            trust: held.body.lineage.trust_floor.into(),
            text: content.text,
            provenance: content.provenance,
            content: content.content,
            secret: content.secret,
            reply_to: held.body.reply_to,
            reply: None,
            mentions: Vec::new(),
            links: held.body.refs.iter().map(crate::native_locator).collect(),
            refs: held.body.refs.iter().map(artifact).collect::<Result<_>>()?,
            attachments: attachments(held.body.attachments),
            supersedes: None,
            superseded_by: None,
            at: held.at,
            shared: None,
            burn_label: None,
            host_readable: held.host_readable,
            conversation: None,
        })
    }

    /// A message of a link's snapshot (§13.4). The link's creator vouches for it; nothing here was
    /// validated by this endpoint.
    pub fn snapshot_view(
        &self,
        message: rtk_links::snapshot::SnapshotMessage,
    ) -> Result<MessageView> {
        // A secret is never a snapshot's content (§13.5).
        if matches!(message.payload, Payload::Secret(_)) {
            return Err(Outcome::PolicyDenied.into());
        }
        let kind = message.payload.kind();
        let content = content(&self.inner.registry, None, message.payload)?;
        Ok(MessageView {
            disclosures: None,
            message: message.message,
            author: message.author,
            on_behalf_of: message.on_behalf_of,
            copy_attribution: Some(match message.on_behalf_of {
                Some(_) => dto::CopyAttribution::LinkCreator,
                None => dto::CopyAttribution::Unknown,
            }),
            thread: message.thread,
            kind,
            state: MessageStateView::LinkSnapshot,
            // A snapshot does not carry its messages' lineage, so it claims none for them.
            trust: TrustFloorView::External,
            text: content.text,
            provenance: content.provenance,
            content: content.content,
            secret: None,
            reply_to: message.reply_to,
            reply: None,
            mentions: Vec::new(),
            links: message.refs.iter().map(crate::native_locator).collect(),
            refs: message.refs.iter().map(artifact).collect::<Result<_>>()?,
            attachments: message
                .attachments
                .into_iter()
                .enumerate()
                .map(|(index, attachment)| dto::AttachmentInfo {
                    expires_at: None,
                    erased: false,
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    name: attachment.name,
                    media_type: attachment.media_type,
                    size: attachment.size,
                })
                .collect(),
            supersedes: None,
            superseded_by: None,
            at: message.at,
            shared: None,
            burn_label: None,
            host_readable: None,
            conversation: None,
        })
    }
}

/// Record one permitted view and return what it shows.
fn taken(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    tier: WakeTier,
) -> Result<std::result::Result<(MessageRecord, SealedBodyView), Outcome>> {
    if !crate::dispatch::view_available(ctx, message)? {
        return Ok(Err(Outcome::ViewConsumedUnconfirmed));
    }
    if let Err(outcome) = crate::dispatch::component_for(ctx, message, 0, tier)? {
        return Ok(Err(outcome));
    }
    let (held, body) = match readable(ctx, message)? {
        Ok(read) => read,
        Err(outcome) => return Ok(Err(outcome)),
    };
    let view = sealed_view(ctx, message, &body)?;
    Ok(Ok((held, view)))
}

/// See [`Endpoint::counted_view`].
fn counted(ctx: &Ctx<'_>, held: &MessageRecord) -> Result<Option<MessageStateView>> {
    if !views_limited(held) {
        return Ok(None);
    }
    let message = held.reference();
    if crate::bundle::offline_stale(ctx.tx, message)? {
        return Ok(Some(MessageStateView::OfflineStale));
    }
    let taken = inbox_entry(ctx.tx, message)?.is_some_and(|entry| {
        matches!(
            entry.state,
            InboxState::ViewConsumedUnconfirmed | InboxState::Dispatched(_)
        )
    });
    Ok(Some(
        if taken && !crate::dispatch::view_available(ctx, message)? {
            MessageStateView::ViewConsumedUnconfirmed
        } else {
            MessageStateView::AwaitingView
        },
    ))
}

/// [`Endpoint::message_view`] inside a transaction. A burn the retention decision makes is kept
/// only when the caller commits, so a refusal is returned as a value.
pub(crate) fn local_view(
    ctx: &Ctx<'_>,
    message: MessageRef,
) -> Result<std::result::Result<MessageView, Outcome>> {
    let (held, body) = match readable(ctx, message)? {
        Ok(read) => read,
        Err(outcome) => return Ok(Err(outcome)),
    };
    if let Some(state) = counted(ctx, &held)? {
        let trust = crate::lineage::floor(ctx, &held, &body)?;
        return withheld(ctx, &held, state, trust.into()).map(Ok);
    }
    let view = sealed_view(ctx, message, &body)?;
    member_view(ctx, &held, view).map(Ok)
}

/// The full view of a held message whose content the caller may show.
fn member_view(ctx: &Ctx<'_>, held: &MessageRecord, view: SealedBodyView) -> Result<MessageView> {
    let mut rendered = held_view(ctx, held, view)?;
    if ctx.delegate.is_none() {
        rendered.disclosures = Some(Box::new(crate::security_answers::disclosures(ctx, held)?));
    }
    Ok(rendered)
}

pub(crate) fn held_view(
    ctx: &Ctx<'_>,
    held: &MessageRecord,
    view: SealedBodyView,
) -> Result<MessageView> {
    let message = held.reference();
    let header = &held.header.statement;
    let superseded_by = match held.superseded_by {
        Some(seq) => receive::message(ctx.tx, message.space, seq)?.map(|later| later.reference()),
        None => None,
    };
    let supersedes = edited(ctx, held, &view.payload)?;
    let content = match view.payload {
        Payload::Report(bytes) => report(ctx, &bytes)?,
        payload if !established(ctx, held, &payload)? => Content::typed(MessageContent::Unverified),
        Payload::ApprovalRequest(asked) => {
            let check = approval_check(ctx, held, &asked)?;
            approval_request(&ctx.inner.registry, asked, check)
        }
        Payload::Notice(mut notice) => {
            if !crate::ops::took_effect(ctx.tx, message)? {
                notice.supersedes = None;
            }
            // Who may cancel a notice may still not post one in its place.
            if !crate::ops::notice_posted(ctx.tx, message)? {
                notice.text.clear();
            }
            content(&ctx.inner.registry, Some(header), Payload::Notice(notice))?
        }
        // A copy that everyone can read does not say what it was made from (§6.2). Its members were
        // told.
        Payload::External(external) if external.source == rtk_delivery::UNNAMED_SOURCE => {
            let mut copy = derived(&external.content);
            let told = receive::verdict(crate::derivation::held_manifest(ctx, message))?;
            if let (Some(MessageContent::Derived { sources }), Ok(told)) = (&mut copy.content, told)
            {
                *sources = told.statement.selection.sources;
            }
            copy
        }
        // A derived message says itself what it was made from.
        Payload::External(external) if !external.source.starts_with(DERIVED) => {
            let told = crate::external::read(
                ctx,
                message,
                held.sender,
                held.annotation.statement.delivered_at,
                &external,
            )?;
            from_outside(external, told)
        }
        payload => content(&ctx.inner.registry, Some(header), payload)?,
    };
    let made_by = view.lineage.extension.as_ref().map(by_extension);
    let state = match held.status {
        MessageStatus::Own => MessageStateView::Own,
        MessageStatus::HistoryOnly => MessageStateView::HistoryOnly,
        _ if view.offline_stale => MessageStateView::OfflineStale,
        _ => MessageStateView::Validated,
    };
    Ok(MessageView {
        text: content.text,
        provenance: content.provenance.or(made_by),
        content: content.content,
        secret: content.secret,
        reply_to: view.reply_to,
        reply: view
            .reply
            .zip(view.reply_meta)
            .map(|(state, meta)| reply(state, meta)),
        links: view.refs.iter().map(crate::native_locator).collect(),
        mentions: view.mentions,
        refs: view.refs.iter().map(artifact).collect::<Result<_>>()?,
        attachments: attachments(view.attachments),
        supersedes,
        superseded_by,
        shared: view.shared.map(|shared| dto::SharedFrom {
            original: shared.original,
            author: shared.author,
            sent_at: shared.sent_at,
            author_verified: shared.author_verified,
        }),
        burn_label: view.burn_label,
        ..withheld(ctx, held, state, view.lineage.trust_floor.into())?
    })
}

/// Bytes whose operation or kind names no schema here.
fn untyped(bytes: &[u8]) -> ValueView {
    arguments::decode_untyped(bytes).into()
}

/// What came from outside the space, as `told` says who vouches for it (§17.3, §17.6).
fn from_outside(payload: ExternalPayload, told: crate::external::External) -> Content {
    let provenance = Some(told.statement());
    let (text, value) = match String::from_utf8(told.body) {
        Ok(text) => (Some(text), None),
        Err(error) => (None, Some(untyped(error.as_bytes()))),
    };
    Content {
        text,
        provenance,
        ..Content::typed(MessageContent::External {
            source: payload.source,
            event_id: payload.event_id,
            received_at: payload.received_at,
            value,
        })
    }
}

/// What the signed header, its author's attribution and the broker's annotation say, and nothing
/// the body carries.
fn withheld(
    ctx: &Ctx<'_>,
    held: &MessageRecord,
    state: MessageStateView,
    trust: TrustFloorView,
) -> Result<MessageView> {
    let header = &held.header.statement;
    let space = crate::space::load(ctx.tx, header.space)?;
    Ok(MessageView {
        disclosures: None,
        message: held.reference(),
        author: held.sender,
        on_behalf_of: crate::delegate::writer(ctx, header)?,
        copy_attribution: None,
        thread: header.thread,
        kind: header.kind.clone(),
        state,
        trust,
        text: None,
        provenance: None,
        content: None,
        secret: None,
        reply_to: None,
        reply: None,
        mentions: Vec::new(),
        refs: Vec::new(),
        links: Vec::new(),
        attachments: Vec::new(),
        supersedes: None,
        superseded_by: None,
        at: held.annotation.statement.delivered_at,
        shared: None,
        burn_label: None,
        host_readable: Some(crate::transparent::travels(&space, &header.kind)?),
        conversation: crate::space::bridged_label(&space.group.membership).map(|(_, text)| text),
    })
}

fn attachments(held: Vec<crate::AttachmentInfo>) -> Vec<dto::AttachmentInfo> {
    held.into_iter()
        .enumerate()
        .map(|(index, attachment)| dto::AttachmentInfo {
            expires_at: attachment.expires_at,
            erased: attachment.erased,
            index: u32::try_from(index).unwrap_or(u32::MAX),
            name: attachment.name,
            media_type: attachment.media_type,
            size: attachment.size,
        })
        .collect()
}

/// The message a text edit replaces, by the rule that applies one (§6.5, §6.10): its author's own
/// earlier text.
fn edited(ctx: &Ctx<'_>, held: &MessageRecord, payload: &Payload) -> Result<Option<MessageRef>> {
    let Payload::Text(rtk_proto::TextPayload {
        supersedes: Some(target),
        ..
    }) = payload
    else {
        return Ok(None);
    };
    let message = held.reference();
    if target.space != message.space || target.seq >= message.seq {
        return Ok(None);
    }
    Ok(receive::message(ctx.tx, target.space, target.seq)?
        .filter(|original| {
            original.reference() == *target
                && original.sender == held.sender
                && original.header.statement.kind == rtk_types::Kind::Text
        })
        .map(|_| *target))
}

/// Whether what a message of these kinds claims holds at this endpoint. Validation admits an
/// approval, a notice or a control that then takes no effect, because its author did not sign it
/// or lacks the right; a reader must not take one for real (§6.9, §14.5, §14.7).
fn established(ctx: &Ctx<'_>, held: &MessageRecord, payload: &Payload) -> Result<bool> {
    let header = &held.header.statement;
    let space = header.space;
    match payload {
        Payload::Approval(approval) => {
            if approval.statement.space_id != space
                || approval.statement.approver_principal != held.sender
            {
                return Ok(false);
            }
            let signer = receive::verdict(crate::evidence::historical_signer(
                ctx,
                header.sender_device,
                approval,
            ))?;
            Ok(signer.is_ok_and(|key| approval.verify(&key).is_ok()))
        }
        Payload::Notice(_) => Ok(crate::ops::notice_posted(ctx.tx, held.reference())?
            || crate::ops::took_effect(ctx.tx, held.reference())?),
        // The library's own controls carry these; it acts on neither of the two bare forms.
        Payload::Control(ControlPayload::Cancel { .. } | ControlPayload::Andon { .. }) => Ok(false),
        Payload::Control(ControlPayload::Domain { name, body }) => match name.as_str() {
            crate::andon::ANDON_CONTROL => crate::ops::took_effect(ctx.tx, held.reference()),
            // The statement is signed by the key it names itself: only the device set says
            // whether that key was the device's.
            crate::DEVICE_ROTATION_CONTROL => {
                let Ok(notice) = rtk_codec::from_slice::<crate::DeviceRotationNotice>(body) else {
                    return Ok(false);
                };
                Ok(notice.principal == held.sender
                    && crate::facts::load(ctx.tx, held.sender)?.is_some_and(|facts| {
                        facts
                            .rotations
                            .iter()
                            .any(|record| record.rotation == notice.rotation)
                    }))
            }
            _ => Ok(true),
        },
        _ => Ok(true),
    }
}

/// Whether an approval request asks for the operation of the request it names (§6.9).
fn approval_check(
    ctx: &Ctx<'_>,
    held: &MessageRecord,
    asked: &rtk_proto::ApprovalRequestPayload,
) -> Result<ApprovalRequestCheck> {
    let space = held.header.statement.space;
    if let Some(same) = crate::bridge_approval::states_itself(space, held.sender, asked) {
        return Ok(if same {
            ApprovalRequestCheck::MatchesRequest
        } else {
            ApprovalRequestCheck::DiffersFromRequest
        });
    }
    let Some(request) = crate::request::load(ctx.tx, space, asked.request_id)? else {
        return Ok(ApprovalRequestCheck::RequestNotHeld);
    };
    let Ok(args) = receive::verdict(crate::request::args(ctx.tx, space, asked.request_id))? else {
        return Ok(ApprovalRequestCheck::RequestNotHeld);
    };
    Ok(if crate::approval::asks_for(&request, &args, asked)? {
        ApprovalRequestCheck::MatchesRequest
    } else {
        ApprovalRequestCheck::DiffersFromRequest
    })
}

fn approval_request(
    registry: &rtk_policy::OperationRegistry,
    asked: rtk_proto::ApprovalRequestPayload,
    check: ApprovalRequestCheck,
) -> Content {
    Content::typed(MessageContent::ApprovalRequest {
        check,
        request: asked.request_id,
        request_generation: asked.request_generation,
        arguments: arguments::decode(registry, &asked.op, &asked.args).into(),
        operation: asked.op,
        scope: match asked.scope {
            rtk_proto::ApprovalScope::Resolved(messages) => dto::ApprovalScopeView::Resolved {
                messages: messages
                    .into_iter()
                    .map(|(seq, header_digest)| dto::ScopedMessage { seq, header_digest })
                    .collect(),
            },
            rtk_proto::ApprovalScope::Standing {
                selector,
                reach_bound,
                expiry,
            } => dto::ApprovalScopeView::Standing {
                selector,
                reach_bound,
                expiry,
            },
        },
    })
}

fn reply(state: ReplyState, meta: ReplyMeta) -> ReplyView {
    let (target, quote) = match state {
        ReplyState::Resolved(quote) => (ReplyTargetState::Resolved, quote),
        ReplyState::TargetUnavailable(quote) => (ReplyTargetState::TargetUnavailable, quote),
        ReplyState::TargetBurned => (ReplyTargetState::TargetBurned, None),
        ReplyState::TargetMismatch => (ReplyTargetState::TargetMismatch, None),
    };
    ReplyView {
        target,
        quote: quote.map(|quote| match quote {
            Quoted::Verified(text) => QuoteView::Verified { text },
            Quoted::Unverified(text) => QuoteView::UnverifiedQuote { text },
            Quoted::Hidden(outcome) => QuoteView::Hidden { outcome },
        }),
        cross_thread: meta.cross_thread,
        depth: meta.depth,
        depth_verified: meta.depth_verified,
    }
}

/// Every kind, one by one. `header` is absent for a copy that is not the message itself, and a
/// copied request then names no request. Content that does not decode as its kind declares is
/// `malformed`, not an error: one sender's bytes never stop a reader's whole page.
fn content(
    registry: &rtk_policy::OperationRegistry,
    header: Option<&PublicHeader>,
    payload: Payload,
) -> Result<Content> {
    // A call that starts and a recording of one are told to everyone in the space (§6.14).
    #[cfg(feature = "calls")]
    let announced = crate::calls::announcement(&payload).map(std::borrow::Cow::into_owned);
    #[cfg(not(feature = "calls"))]
    let announced = None;
    let arguments = |op: &str, bytes: &[u8]| arguments::decode(registry, op, bytes).into();
    Ok(match payload {
        Payload::Text(text) => Content {
            text: Some(text.text),
            ..Content::default()
        },
        Payload::Request(request) => Content::typed(MessageContent::Request {
            request: header.map(|header| header.request_id),
            parent_request: header.and_then(|header| header.parent_request),
            arguments: arguments(&request.op, &request.args),
            operation: request.op,
            deadline: request.deadline,
            independently_reproducible_evidence: request.independently_reproducible_evidence,
        }),
        Payload::Result(result) => Content::typed(MessageContent::Result {
            request: result.request,
            status: result.status,
            possible_duplicates: result.possible_duplicates,
            output_unavailable: result.output_unavailable,
            output: untyped(&result.output),
        }),
        Payload::Progress(progress) => Content::with_text(
            progress.note,
            MessageContent::Progress {
                request: progress.request,
            },
        ),
        Payload::Notice(notice) => Content::with_text(
            notice.text,
            MessageContent::Notice {
                safety: notice.safety,
                scope: notice.scope,
                expiry: notice.expiry,
                supersedes: notice.supersedes.filter(|_| header.is_some()),
            },
        ),
        Payload::DefectReport(defect) => Content::typed(MessageContent::DefectReport {
            target: defect.target,
            steps: defect.steps,
            observed: defect.observed,
            expected: defect.expected,
            severity: defect.severity.into(),
            fingerprint: defect.fingerprint,
        }),
        Payload::Interrupt(interrupt) => Content::typed(MessageContent::Interrupt {
            request: interrupt.request,
            reason: interrupt.reason,
            deadline: interrupt.deadline,
        }),
        Payload::Control(control) if header.is_none() && !summary(&control) => {
            Content::typed(MessageContent::Unverified)
        }
        Payload::Control(control) => {
            let content = controlled(control)?;
            Content {
                text: content.text.or(announced),
                ..content
            }
        }
        Payload::Checkpoint(checkpoint) => Content::typed(MessageContent::Checkpoint {
            checkpoint: artifact(&checkpoint)?,
        }),
        Payload::Receipt(receipt) => Content::typed(MessageContent::Receipt {
            receipt: artifact(&receipt)?,
        }),
        Payload::Reaction(reaction) => Content::typed(MessageContent::Reaction {
            target: reaction.target,
            token: reaction.token,
        }),
        Payload::ApprovalRequest(asked) => {
            approval_request(registry, asked, ApprovalRequestCheck::RequestNotHeld)
        }
        // What only the live message can establish, a copy does not claim.
        Payload::Approval(_) if header.is_none() => Content::typed(MessageContent::Unverified),
        Payload::Approval(approval) => {
            let approval = approval.statement;
            Content::typed(MessageContent::Approval {
                request: approval.request_id,
                request_generation: approval.request_generation,
                operation: approval.op_id,
                approver: approval.approver_principal,
                decision: approval.decision.into(),
                not_before: approval.not_before,
                expiry: approval.expiry,
            })
        }
        Payload::JoinRequest(_) => Content::typed(MessageContent::JoinRequest),
        Payload::Secret(secret) => Content {
            secret: Some(artifact(&secret.handle)?),
            ..Content::typed(MessageContent::Secret)
        },
        Payload::State(write) => Content::typed(MessageContent::State {
            register: write.register,
            value: untyped(&write.value),
            if_seq: write.if_seq,
        }),
        Payload::External(external) if external.source.starts_with(DERIVED) => {
            derived(&external.content)
        }
        // `held_view` knows who sealed a held one. A copy does not show it.
        Payload::External(external) => {
            let told = crate::external::copied(&external);
            from_outside(external, told)
        }
        Payload::Extension { body, .. } => Content::typed(MessageContent::Extension {
            body: untyped(&body),
        }),
        // A report needs the moderator's key: `held_view` opens the one it holds, and a copy claims
        // nothing about what was reported.
        Payload::Report(bytes) => match rtk_codec::from_slice::<crate::ReportBundle>(&bytes) {
            Ok(bundle) => Content::typed(MessageContent::Report {
                reported: bundle
                    .reported
                    .iter()
                    .map(|packet| ReportedMessage::Unverified {
                        source: packet.source,
                        outcome: Outcome::NotVisible,
                    })
                    .collect(),
            }),
            Err(_) => Content::typed(MessageContent::Malformed),
        },
        Payload::Introduction(bytes) => introduced(&bytes),
    })
}

/// What a reader is told of content an extension made (§16.2c).
fn by_extension(origin: &rtk_proto::ExtensionOrigin) -> String {
    let module = origin
        .module
        .map_or_else(String::new, |(hash, generation)| {
            format!(
                " (module {}, generation {})",
                data_encoding::HEXLOWER.encode(&hash),
                generation.0
            )
        });
    format!(
        "made by the extension {}{module}, which the sender ran; the sender did not write it",
        origin.operation.namespace()
    )
}

fn derived(bytes: &[u8]) -> Content {
    let read = || -> Option<Content> {
        let content: crate::DerivedContent = rtk_codec::from_slice(bytes).ok()?;
        Some(Content {
            text: content
                .text_with(|outside| crate::external::copied(outside).body)
                .ok()?,
            provenance: content
                .outside()
                .map(|payload| crate::external::copied(&payload).statement()),
            ..Content::typed(MessageContent::Derived {
                sources: content.manifest.statement.selection.sources,
            })
        })
    };
    read().unwrap_or_else(|| Content::typed(MessageContent::Malformed))
}

fn controlled(control: ControlPayload) -> Result<Content> {
    let mut text = None;
    let control = match control {
        // `established` admits neither; the library's own controls below carry them.
        ControlPayload::Cancel { .. } | ControlPayload::Andon { .. } => {
            return Ok(Content::typed(MessageContent::Unverified));
        }
        ControlPayload::Attempt(record) => ControlView::Attempt {
            record: artifact(&record)?,
        },
        ControlPayload::OutcomeDetails {
            attempt_id,
            details,
        } => ControlView::OutcomeDetails {
            attempt: attempt_id,
            details: untyped(&details),
        },
        ControlPayload::Domain { name, body } => match name.as_str() {
            crate::SUMMARY_CONTROL => {
                let Ok(summary) = rtk_codec::from_slice::<crate::SummaryContent>(&body) else {
                    return Ok(Content::typed(MessageContent::Malformed));
                };
                text = Some(summary.text);
                ControlView::Summary {
                    sources: summary.lineage.derived_from.into_iter().collect(),
                }
            }
            crate::andon::ANDON_CONTROL => {
                let Ok((scope, control, raised)) = rtk_codec::from_slice(&body) else {
                    return Ok(Content::typed(MessageContent::Malformed));
                };
                ControlView::Andon {
                    scope: match scope {
                        crate::AndonScope::Space => rtk_proto::AndonScope::Space,
                        crate::AndonScope::Principal(principal) => {
                            rtk_proto::AndonScope::Principal(principal)
                        }
                    },
                    control,
                    raised,
                }
            }
            crate::safety::CONTROL => match rtk_codec::from_slice(&body) {
                Ok(rtk_delivery::SafetyCommand::Cancel {
                    request, reason, ..
                }) => ControlView::Cancel { request, reason },
                _ => ControlView::Internal { name },
            },
            _ => {
                text = domain_text(&name, &body);
                ControlView::Internal { name }
            }
        },
    };
    Ok(Content {
        text,
        ..Content::typed(MessageContent::Control { control })
    })
}

/// What a person is told by a control of the endpoint library, where it tells one anything.
fn domain_text(name: &str, body: &[u8]) -> Option<String> {
    match name {
        crate::REPUTATION_RESPONSE_CONTROL => rtk_codec::from_slice::<(
            MessageRef,
            rtk_proto::Signed<crate::ReputationResponse>,
        )>(body)
        .ok()
        .map(|(_, response)| response.statement.text),
        // A device-key rotation is shown as a low-key event (§4.5).
        crate::DEVICE_ROTATION_CONTROL => {
            rtk_codec::from_slice::<crate::DeviceRotationNotice>(body)
                .ok()
                .map(|notice| {
                    rtk_identity::rotation_text(&notice.principal.to_string(), &notice.rotation)
                })
        }
        crate::effect::RECONCILIATION_NOTE_CONTROL => {
            rtk_codec::from_slice::<(rtk_types::RequestId, String)>(body)
                .ok()
                .map(|(request, note)| {
                    format!("The reason given for reconciling {request}: {note}")
                })
        }
        _ => None,
    }
}

/// An introduction is airlock content: its note never enters a model context (§12.9), and a read
/// can end in one whoever owns the endpoint. The controller reads it in the airlock.
fn introduced(bytes: &[u8]) -> Content {
    Content::typed(
        match rtk_codec::from_slice::<rtk_proto::IntroductionPayload>(bytes) {
            Ok(introduction) => MessageContent::Introduction {
                subject: introduction.subject,
                proposed_space: introduction.proposed_space,
                note_withheld: true,
            },
            Err(_) => MessageContent::Malformed,
        },
    )
}

/// The one control whose content is a member's words.
fn summary(control: &ControlPayload) -> bool {
    matches!(control, ControlPayload::Domain { name, .. } if name == crate::SUMMARY_CONTROL)
}

/// A report as its moderator reads it (§9.4): what each reported message says, once it is proved.
/// One that is not proved is named with its outcome and claims nothing. The messages given for
/// context are not reported, and only `report.read` shows them.
fn report(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<Content> {
    let Ok(bundle) = rtk_codec::from_slice::<crate::ReportBundle>(bytes) else {
        return Ok(Content::typed(MessageContent::Malformed));
    };
    // The reporter's own words are for the moderator's device alone.
    let reason = match bundle.reported.first() {
        Some(packet) => crate::receive::verdict(bundle.reason(ctx, packet.source.space))?.ok(),
        None => return Ok(Content::typed(MessageContent::Malformed)),
    };
    let reported = bundle
        .reported
        .iter()
        .map(|packet| {
            reported(ctx, packet).unwrap_or_else(|error| ReportedMessage::Unverified {
                source: packet.source,
                outcome: error.outcome(),
            })
        })
        .collect();
    Ok(Content {
        text: reason,
        ..Content::typed(MessageContent::Report { reported })
    })
}

fn reported(ctx: &Ctx<'_>, packet: &crate::EncryptedReport) -> Result<ReportedMessage> {
    let proved = crate::reporting::verify(ctx, packet)?;
    let content = match proved.body {
        // The body is what the sender committed to; a secret still shows only its handle.
        Some(body) => content(&ctx.inner.registry, None, body.payload)?,
        None => Content::typed(MessageContent::Malformed),
    };
    Ok(ReportedMessage::Verified {
        source: proved.entry.message,
        sender: proved.sender_device,
        kind: proved.entry.kind,
        text: content.text,
        content: content.content.map(Box::new),
        secret: content.secret,
        use_policy: proved.use_policy,
    })
}

/// Mentions as a gateway delegate may resolve them (§6.8): only principals that appear in the
/// thread it reads, and anyone else exactly as someone who is not a member.
#[cfg(feature = "gateway")]
pub(crate) fn scoped_mentions(
    ctx: &mut Ctx<'_>,
    held: &MessageRecord,
    view: &mut SealedBodyView,
) -> Result<()> {
    let threads = [held.header.statement.thread].into();
    for mention in &mut view.mentions {
        if let rtk_proto::MentionTarget::Principal(principal) = mention.target
            && mention.state != dto::MentionStateView::MentionUnresolved
            && crate::mention::scoped(ctx, held.reference().space, &threads, principal)?
                == crate::MentionResult::Unresolved
        {
            mention.org = None;
            mention.state = dto::MentionStateView::MentionUnresolved;
        }
    }
    Ok(())
}

/// The same audience calculation serves both preview and queueing (§6.9).
fn preview(
    ctx: &mut Ctx<'_>,
    held: &crate::request::RequestRecord,
    question: &crate::ApprovalRequest,
    record: &crate::space::SpaceRecord,
) -> Result<(dto::ApprovalAskRequest, rtk_proto::Audience)> {
    let route = crate::approval::asked_of(ctx, held.space, &question.payload())?;
    let audience = match &route {
        rtk_proto::Audience::ThreadSubscribers => {
            let members = crate::space::shown_roster(ctx, held.space)?
                .into_iter()
                .map(|member| member.principal)
                .collect::<std::collections::BTreeSet<_>>();
            if members.is_empty() {
                return Err(Outcome::TargetUnavailable.into());
            }
            dto::ApprovalAudience::ThreadSubscribers(members.into_iter().collect())
        }
        rtk_proto::Audience::Principals(ids) => {
            dto::ApprovalAudience::Principals(ids.iter().copied().collect())
        }
    };
    Ok((
        dto::ApprovalAskRequest {
            target: dto::RequestRef {
                space: held.space,
                request: held.request_id(),
            },
            original: held.message(),
            generation: record.policy.generation,
            audience,
        },
        route,
    ))
}

impl Endpoint {
    /// Inspect before asking and poll afterwards. Observations are never execution authority (§6.9).
    pub async fn approval_status(
        &self,
        target: dto::RequestRef,
    ) -> Result<dto::ApprovalStatusView> {
        self.run_changed(move |ctx| {
            let dto::RequestRef { space, request } = target;
            let held = crate::request::require(ctx.tx, space, request)?;
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, held.message())? {
                return Ok(Err(outcome));
            }
            let record = crate::space::load(ctx.tx, space)?;
            let question = crate::ops::held_question(ctx, &held)?;
            let (ask, _) = preview(ctx, &held, &question, &record)?;
            let ceremony_required = ctx.inner.registry.resolve(&question.op).ceremony_required;
            let requester = crate::approval::excluded_requester(&record, &held);
            let excluded = requester.as_slice();
            let approvers = if ceremony_required {
                crate::approval::named_people(ctx, &record, excluded)?
            } else {
                crate::approval::named_approvers(&record, excluded, ctx.now)
            };
            let (questions, answers) = observed_answers(ctx, &question, ask.generation)?;
            Ok(Ok(dto::ApprovalStatusView {
                ask,
                operation: question.op,
                ceremony_required,
                threshold: u32::try_from(record.policy.approval_threshold.max(1))
                    .map_err(|_| SdkError::Outcome(Outcome::Failed))?,
                approvers: approvers.into_iter().collect(),
                questions,
                answers,
            }))
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Recheck the preview in the outbox transaction. No caller supplies arguments or routing.
    pub async fn ask_approval(&self, input: dto::ApprovalAskRequest) -> Result<crate::OutboxId> {
        self.run_changed(move |ctx| {
            let space = input.target.space;
            let held = crate::request::require(ctx.tx, space, input.target.request)?;
            if let Err(outcome) = crate::dispatch::retention_gate(ctx, held.message())? {
                return Ok(Err(outcome));
            }
            if held.history_only || held.result.is_some() || ctx.now >= held.deadline {
                return Err(Outcome::PolicyDenied.into());
            }
            let record = crate::space::load(ctx.tx, space)?;
            let question = crate::ops::held_question(ctx, &held)?;
            let (current, audience) = preview(ctx, &held, &question, &record)?;
            if current != input {
                return Err(Outcome::CasConflict.into());
            }
            let asked = question.payload();
            crate::ops::queue_question(ctx, space, question.thread, asked, audience).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Sign only questions that do not require a person (§6.9, §20.1).
    pub async fn decide_approval(
        &self,
        input: dto::ApprovalDecisionRequest,
    ) -> Result<crate::OutboxId> {
        let (ask, controllers) = self
            .run_changed(move |ctx| {
                let (message, ask) = crate::bridge_approval::read_question(ctx, input.message)?;
                if ctx.inner.registry.resolve(&ask.op).ceremony_required
                    || !crate::bridge_approval::can_answer(
                        ctx,
                        &ask,
                        message.sender,
                        ctx.principal()?,
                    )?
                {
                    return Err(Outcome::PolicyDenied.into());
                }
                let controllers = crate::approval::controller_required(ctx, &ask)?;
                Ok((ask, controllers))
            })
            .await?;
        let decision = match input.decision {
            dto::ApprovalDecisionView::Approve => rtk_proto::ApprovalDecision::Approve,
            dto::ApprovalDecisionView::Reject => rtk_proto::ApprovalDecision::Reject,
        };
        let mut until = self
            .now()
            .saturating_add(rtk_types::DurationMs::from_mins(10));
        if controllers && decision == rtk_proto::ApprovalDecision::Approve {
            until = until.saturating_add(rtk_types::defaults::CONTROLLER_OBJECTION_WINDOW);
        }
        self.approve(ask, decision, until).await
    }
}

fn observed_answers(
    ctx: &Ctx<'_>,
    question: &crate::ApprovalRequest,
    generation: rtk_types::Generation,
) -> Result<(Vec<MessageRef>, Vec<dto::ApprovalAnswer>)> {
    let space = question.space;
    let request = question.request;
    let payload = question.payload();
    let rows: Vec<(Vec<u8>, crate::bridge_approval::Ask)> = ctx.tx.scan(
        crate::store::kind::APPROVAL_ASK,
        &crate::request::key(space, request),
    )?;
    let mut questions = Vec::new();
    for (_, row) in rows {
        if let Ok((_, other)) =
            receive::verdict(crate::bridge_approval::read_question(ctx, row.message))?
            && other.payload() == payload
        {
            questions.push(row.message);
        }
    }
    let mut answers = Vec::new();
    let scope = question.scope.digest()?;
    let operation = rtk_proto::operation_digest(&question.op, &question.args)?;
    let args = rtk_proto::args_digest(&question.args)?;
    for (answer, _) in crate::approval::held_for(ctx, space, request, None, |_| true)? {
        let signed = &answer.approval.statement;
        if signed.policy_generation == generation
            && signed.request_generation == question.request_generation
            && signed.op_id == question.op
            && signed.op_digest == operation
            && signed.args_digest == args
            && signed.scope_digest == scope
            && let Ok((message, body)) = readable(ctx, answer.message)?
            && !views_limited(&message)
            && established(ctx, &message, &body.payload)?
            && matches!(body.payload,Payload::Approval(ref value) if value==&answer.approval)
        {
            answers.push(dto::ApprovalAnswer {
                message: answer.message,
                approver: answer.principal,
                decision: signed.decision.into(),
                expiry: signed.expiry,
            });
        }
    }

    Ok((questions, answers))
}
