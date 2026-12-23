//! The one projection of a held message into the surface contract (PRD §6.3–§6.9, §14.8, §17.2):
//! the daemon's local API (and so the CLI and MCP) and the gateway return what this module builds,
//! so a kind reads the same on each. It runs behind the caller's gates and shows no secret
//! envelope, attachment key or control body.
use crate::arguments::{self, DecodedValue};
use crate::dispatch::{InboxState, inbox_entry, readable, sealed_view, views_limited};
use crate::endpoint::Ctx;
use crate::receive::{MessageRecord, MessageStatus};
use crate::{Endpoint, MentionResult, Quoted, ReplyMeta, ReplyState, Result, SdkError};
use crate::{SealedBodyView, receive};
use rtk_api::dto::{
    self, ApprovalRequestCheck, ControlView, MentionStateView, MentionView, MessageContent,
    MessageStateView, MessageView, QuoteView, ReplyTargetState, ReplyView, ReportedMessage,
    TrustFloorView, ValueView,
};
use rtk_proto::{ControlPayload, Payload, PublicHeader};
use rtk_types::{HasOutcome, MessageRef, Outcome, PrincipalId};
use serde::{Serialize, de::DeserializeOwned};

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
    pub thread: rtk_types::ThreadId,
    pub kind: rtk_types::Kind,
    pub at: rtk_types::Timestamp,
    pub body: SealedBodyView,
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
        self.run_changed(move |ctx| {
            let (held, body) = match readable(ctx, message)? {
                Ok(read) => read,
                Err(outcome) => return Ok(Err(outcome)),
            };
            if views_limited(&held) {
                let taken = inbox_entry(ctx.tx, message)?.is_some_and(|entry| {
                    matches!(
                        entry.state,
                        InboxState::ViewConsumedUnconfirmed | InboxState::Dispatched(_)
                    )
                });
                let state = if taken && !crate::dispatch::view_available(ctx, message)? {
                    MessageStateView::ViewConsumedUnconfirmed
                } else {
                    MessageStateView::AwaitingView
                };
                return Ok(Ok(withheld(&held, state, body.lineage.trust_floor.into())));
            }
            let view = sealed_view(ctx, message, &body)?;
            let mentions = mentions(&view, |target| {
                crate::mention::held_result(ctx.tx, message, target)
            })?;
            held_view(ctx, &held, view, mentions).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// Take one permitted view of a `view-once` or `after-n-reads` message (§8.4): the attempt is
    /// recorded durably before the content is returned, and the content is never returned again.
    /// Where this principal's devices share the count, [`crate::BrokerClient::claim_view`] comes
    /// first.
    pub async fn take_view(&self, message: MessageRef) -> Result<MessageView> {
        self.run_changed(move |ctx| {
            if !crate::dispatch::view_available(ctx, message)? {
                return Ok(Err(Outcome::ViewConsumedUnconfirmed));
            }
            if let Err(outcome) = crate::dispatch::component(ctx, message, 0)? {
                return Ok(Err(outcome));
            }
            let (held, body) = match readable(ctx, message)? {
                Ok(read) => read,
                Err(outcome) => return Ok(Err(outcome)),
            };
            let view = sealed_view(ctx, message, &body)?;
            let mentions = mentions(&view, |target| {
                crate::mention::held_result(ctx.tx, message, target)
            })?;
            held_view(ctx, &held, view, mentions).map(Ok)
        })
        .await?
        .map_err(SdkError::Outcome)
    }

    /// A message read from this endpoint's archive of a space or from a restored backup (§7.3,
    /// §7.9). It is history: a request in it is not a request, and what only the live store can
    /// establish (how a reply resolves, who was mentioned, later edits) is not claimed.
    pub fn archived_view(&self, held: HistoricalMessage) -> Result<MessageView> {
        let content = content(&self.inner.registry, None, held.body.payload)?;
        Ok(MessageView {
            message: held.message,
            author: held.author,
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
            refs: held.body.refs.iter().map(artifact).collect::<Result<_>>()?,
            attachments: attachments(held.body.attachments),
            supersedes: None,
            superseded_by: None,
            at: held.at,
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
            message: message.message,
            author: message.author,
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
            refs: message.refs.iter().map(artifact).collect::<Result<_>>()?,
            attachments: message
                .attachments
                .into_iter()
                .enumerate()
                .map(|(index, attachment)| dto::AttachmentInfo {
                    index: u32::try_from(index).unwrap_or(u32::MAX),
                    name: attachment.name,
                    media_type: attachment.media_type,
                    size: attachment.size,
                })
                .collect(),
            supersedes: None,
            superseded_by: None,
            at: message.at,
        })
    }
}

/// The mentions of a view, each with the result `resolve` gives its target.
pub(crate) fn mentions(
    view: &SealedBodyView,
    mut resolve: impl FnMut(&rtk_proto::MentionTarget) -> Result<MentionResult>,
) -> Result<Vec<MentionView>> {
    view.mentions
        .iter()
        .map(|mention| {
            Ok(MentionView {
                target: mention.target.clone(),
                start: mention.start,
                end: mention.end,
                state: match resolve(&mention.target)? {
                    MentionResult::Valid => MentionStateView::Valid,
                    MentionResult::ValidNotDelivered => MentionStateView::ValidNotDelivered,
                    MentionResult::Unresolved => MentionStateView::MentionUnresolved,
                },
            })
        })
        .collect()
}

/// The full view of a held message whose content the caller may show.
pub(crate) fn held_view(
    ctx: &Ctx<'_>,
    held: &MessageRecord,
    view: SealedBodyView,
    mentions: Vec<MentionView>,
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
            let check = approval_check(ctx, message.space, &asked)?;
            approval_request(&ctx.inner.registry, asked, check)
        }
        Payload::Notice(mut notice) => {
            if !supersedes_notice(ctx, held, notice.supersedes)? {
                notice.supersedes = None;
            }
            content(&ctx.inner.registry, Some(header), Payload::Notice(notice))?
        }
        payload => content(&ctx.inner.registry, Some(header), payload)?,
    };
    let state = match held.status {
        MessageStatus::Own => MessageStateView::Own,
        MessageStatus::HistoryOnly => MessageStateView::HistoryOnly,
        _ => MessageStateView::Validated,
    };
    Ok(MessageView {
        text: content.text,
        provenance: content.provenance,
        content: content.content,
        secret: content.secret,
        reply_to: view.reply_to,
        reply: view
            .reply
            .zip(view.reply_meta)
            .map(|(state, meta)| reply(state, meta)),
        mentions,
        refs: view.refs.iter().map(artifact).collect::<Result<_>>()?,
        attachments: attachments(view.attachments),
        supersedes,
        superseded_by,
        ..withheld(held, state, view.lineage.trust_floor.into())
    })
}

/// What the signed header and the broker's annotation say, and nothing the body carries.
fn withheld(held: &MessageRecord, state: MessageStateView, trust: TrustFloorView) -> MessageView {
    let header = &held.header.statement;
    MessageView {
        message: held.reference(),
        author: held.sender,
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
        attachments: Vec::new(),
        supersedes: None,
        superseded_by: None,
        at: held.annotation.statement.delivered_at,
    }
}

fn attachments(held: Vec<crate::AttachmentInfo>) -> Vec<dto::AttachmentInfo> {
    held.into_iter()
        .enumerate()
        .map(|(index, attachment)| dto::AttachmentInfo {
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
    let at = held.annotation.statement.delivered_at;
    let holds = |right: &str| -> Result<bool> {
        Ok(crate::space::load(ctx.tx, space)?
            .policy
            .holds_at(held.sender, right, at))
    };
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
        Payload::Notice(notice) => Ok(crate::ops::notice_posted(ctx.tx, held.reference())?
            || (notice.text.is_empty() && supersedes_notice(ctx, held, notice.supersedes)?)),
        // The library's own controls carry these; it acts on neither of the two bare forms.
        Payload::Control(ControlPayload::Cancel { .. } | ControlPayload::Andon { .. }) => Ok(false),
        Payload::Control(ControlPayload::Domain { name, body }) => match name.as_str() {
            crate::andon::ANDON_CONTROL => holds("andon"),
            crate::DEVICE_ROTATION_CONTROL => Ok(rtk_codec::from_slice::<
                crate::DeviceRotationNotice,
            >(body)
            .is_ok_and(|notice| {
                notice.principal == held.sender && notice.rotation.verify().is_ok()
            })),
            _ => Ok(true),
        },
        _ => Ok(true),
    }
}

/// Whether the notice names one its author may replace or cancel (§14.7).
fn supersedes_notice(
    ctx: &Ctx<'_>,
    held: &MessageRecord,
    target: Option<MessageRef>,
) -> Result<bool> {
    let space = held.header.statement.space;
    let Some(target) = target.filter(|target| target.space == space) else {
        return Ok(false);
    };
    let Some(original) = receive::message(ctx.tx, space, target.seq)?.filter(|original| {
        original.reference() == target && original.header.statement.kind == rtk_types::Kind::Notice
    }) else {
        return Ok(false);
    };
    Ok(original.sender == held.sender
        || crate::space::load(ctx.tx, space)?.policy.holds_at(
            held.sender,
            "space:admin",
            held.annotation.statement.delivered_at,
        ))
}

/// Whether an approval request asks for the operation of the request it names (§6.9).
fn approval_check(
    ctx: &Ctx<'_>,
    space: rtk_types::SpaceId,
    asked: &rtk_proto::ApprovalRequestPayload,
) -> Result<ApprovalRequestCheck> {
    let Some(request) = crate::request::load(ctx.tx, space, asked.request_id)? else {
        return Ok(ApprovalRequestCheck::RequestNotHeld);
    };
    let Ok(args) = receive::verdict(crate::request::args(ctx.tx, space, asked.request_id))? else {
        return Ok(ApprovalRequestCheck::RequestNotHeld);
    };
    let same = request.op == asked.op
        && *args == asked.args
        && asked.request_generation == crate::ceremony::REQUEST_GENERATION
        && receive::verdict(crate::ceremony::operation_scope(
            &request.op,
            &args,
            request.message(),
        ))?
        .is_ok_and(|scope| scope == asked.scope);
    Ok(if same {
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
    let announced = crate::calls::announcement(&payload).map(str::to_owned);
    #[cfg(not(feature = "calls"))]
    let announced = None;
    let arguments = |op: &str, bytes: &[u8]| arguments::decode(registry, op, bytes).into();
    let untyped = |bytes: &[u8]| ValueView::from(arguments::decode_untyped(bytes));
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
        Payload::External(external) if external.source.starts_with("ratatoskr:space/") => {
            derived(&external.content)
        }
        Payload::External(external) => {
            let (words, provenance) = match outside(&external) {
                Some((words, statement)) => (words, Some(statement)),
                None => (external.content, None),
            };
            let (text, value) = match String::from_utf8(words) {
                Ok(text) => (Some(text), None),
                Err(error) => (None, Some(untyped(error.as_bytes()))),
            };
            Content {
                text,
                provenance,
                ..Content::typed(MessageContent::External {
                    source: external.source,
                    event_id: external.event_id,
                    received_at: external.received_at,
                    value,
                })
            }
        }
        Payload::Extension { body, .. } => Content::typed(MessageContent::Extension {
            body: untyped(&body),
        }),
        // A report needs the moderator's key: `held_view` opens the one it holds, and a copy claims
        // nothing about what was reported.
        Payload::Report(bytes) => {
            match rtk_codec::from_slice::<(String, Vec<crate::EncryptedReport>)>(&bytes) {
                Ok((reason, packets)) => Content::with_text(
                    reason,
                    MessageContent::Report {
                        reported: packets
                            .iter()
                            .map(|packet| ReportedMessage::Unverified {
                                source: packet.source,
                                outcome: Outcome::NotVisible,
                            })
                            .collect(),
                    },
                ),
                Err(_) => Content::typed(MessageContent::Malformed),
            }
        }
        Payload::Introduction(bytes) => introduced(&bytes),
    })
}

/// What an external message carries, and who vouches for it (PRD §17.3 "Who can forge each ingest
/// mode", §17.6). `None` is content this build cannot read.
pub fn outside(external: &rtk_proto::ExternalPayload) -> Option<(Vec<u8>, String)> {
    if rtk_webhooks::ingest::Sender::records(&external.source) {
        let sealed = rtk_webhooks::ingest::Sealed::open(&external.content).ok()?;
        let statement = sealed.statement();
        return Some((sealed.body, statement));
    }
    // A deposit's bytes are its depositor's (§13.5), so an author named in them is no bridge's
    // word.
    if rtk_links::dropbox::deposited(&external.source) {
        return Some((
            external.content.clone(),
            "left in a drop box by whoever held its link, not by a member".into(),
        ));
    }
    // A bridge seals what someone wrote with the account it came from.
    if let Ok(said) = serde_json::from_slice::<serde_json::Value>(&external.content)
        && let Some(text) = said.get("text").and_then(serde_json::Value::as_str)
        && let Some(user) = said
            .pointer("/account/user")
            .and_then(serde_json::Value::as_str)
    {
        return Some((
            text.as_bytes().to_vec(),
            format!("asserted by its bridge: {user} on {}", external.source),
        ));
    }
    Some((
        external.content.clone(),
        "asserted by the member that brought it in, not by its author".into(),
    ))
}

fn derived(bytes: &[u8]) -> Content {
    let read = || -> Option<Content> {
        let content: crate::DerivedContent = rtk_codec::from_slice(bytes).ok()?;
        Some(Content {
            text: content.text().ok()?,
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
            details: arguments::decode_untyped(&details).into(),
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
            },
            Err(_) => MessageContent::Malformed,
        },
    )
}

/// The one control whose content is a member's words.
fn summary(control: &ControlPayload) -> bool {
    matches!(control, ControlPayload::Domain { name, .. } if name == crate::SUMMARY_CONTROL)
}

/// A report as its moderator reads it (§9.4): each packet sealed to this device is opened and
/// checked. What cannot be checked is named with its outcome and claims nothing.
fn report(ctx: &Ctx<'_>, bytes: &[u8]) -> Result<Content> {
    let Ok((reason, packets)) =
        rtk_codec::from_slice::<(String, Vec<crate::EncryptedReport>)>(bytes)
    else {
        return Ok(Content::typed(MessageContent::Malformed));
    };
    let devices = crate::dispatch::roster(ctx.tx, ctx.now, &ctx.inner.trust)?;
    let reported = packets
        .iter()
        .map(|packet| {
            reported(ctx, &devices, packet).unwrap_or_else(|error| ReportedMessage::Unverified {
                source: packet.source,
                outcome: error.outcome(),
            })
        })
        .collect();
    Ok(Content::with_text(
        reason,
        MessageContent::Report { reported },
    ))
}

fn reported(
    ctx: &Ctx<'_>,
    devices: &rtk_retention::integrity::DeviceRoster,
    packet: &crate::EncryptedReport,
) -> Result<ReportedMessage> {
    let report = crate::reporting::open(ctx, packet)?;
    let verified =
        rtk_retention::report::verify_report_opening(&report, devices, &ctx.inner.trust.broker)?;
    // A report carries the unpadded encoding; the plaintext form is that, length-prefixed.
    let mut framed = zeroize::Zeroizing::new(Vec::new());
    rtk_codec::write_bytes(&mut framed, report.plaintext());
    let body = rtk_proto::SealedBody::from_plaintext(&framed)?;
    let kind = report.header().statement.kind.clone();
    // The opened body is what the sender committed to; a secret still shows only its handle.
    let content = content(
        &ctx.inner.registry,
        None,
        SealedBodyView::of(&body, None, None).payload,
    )?;
    Ok(ReportedMessage::Verified {
        source: verified.message,
        sender: verified.sender,
        kind,
        text: content.text,
        content: content.content.map(Box::new),
        secret: content.secret,
    })
}

/// Mentions as a gateway delegate may resolve them (§6.8): only principals that appear in the
/// thread it reads, and anyone else exactly as someone who is not a member.
#[cfg(feature = "gateway")]
pub(crate) fn scoped_mentions(
    ctx: &mut Ctx<'_>,
    held: &MessageRecord,
    view: &SealedBodyView,
) -> Result<Vec<MentionView>> {
    let message = held.reference();
    let threads = [held.header.statement.thread].into();
    mentions(view, |target| match target {
        rtk_proto::MentionTarget::Principal(principal) => {
            scoped_mention(ctx, message, &threads, *principal)
        }
        rtk_proto::MentionTarget::Role { .. } => {
            crate::mention::held_result(ctx.tx, message, target)
        }
    })
}

#[cfg(feature = "gateway")]
fn scoped_mention(
    ctx: &mut Ctx<'_>,
    message: MessageRef,
    threads: &std::collections::BTreeSet<rtk_types::ThreadId>,
    principal: PrincipalId,
) -> Result<MentionResult> {
    let held = crate::mention::held_result(
        ctx.tx,
        message,
        &rtk_proto::MentionTarget::Principal(principal),
    )?;
    if held == MentionResult::Unresolved {
        return Ok(held);
    }
    crate::mention::scoped(ctx, message.space, threads, principal)
}
