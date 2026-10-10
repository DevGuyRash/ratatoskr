use super::*;
use rtk_proto::{Payload, TextPayload};
use rtk_sdk::{Compose, HistoryEntry, SealedBodyView};

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("message operation mismatch"));
    }
    if matches!(
        operation,
        OperationId::NoticePost
            | OperationId::NoticeList
            | OperationId::SubscriptionRequest
            | OperationId::ReputationInspect
            | OperationId::ReputationRespond
    ) {
        return super::notification::dispatch(operation, request, context).await;
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::MessageSend, Request::MessageSend(input)) => {
            if !input.attachments.is_empty() {
                return unavailable(
                    operation,
                    "authenticated SDK blob transport is not assembled",
                );
            }
            if input.retention.is_some() || input.quote.is_some() {
                return unavailable(
                    operation,
                    "SDK composed quote and retention overrides are not assembled",
                );
            }
            let intent = intent_digest(operation, &input)?;
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            let mut compose = Compose::new(
                input.space,
                input.thread.unwrap_or(info.main_thread),
                Payload::Text(TextPayload {
                    text: input.text,
                    supersedes: None,
                }),
            );
            compose.reply_to = input.reply_to;
            compose.mentions = input.mentions;
            compose.refs = input
                .refs
                .into_iter()
                .map(|reference| reference.decode().map_err(|_| Error::malformed("locator")))
                .collect::<Result<Vec<_>>>()?;
            compose.wake = input.wake;
            compose.wake_targets = input.wake_targets.into_iter().collect();
            compose.derivative_policy = input.derivative_policy.unwrap_or_default();
            compose.burn = input.burn.map(|triggers| rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new(triggers),
                hide_until_floor: false,
            });
            let outbox = endpoint
                .endpoint()
                .send_idempotent(compose, input.idempotency_key, intent)
                .await
                .map_err(domain)?;
            if let Ok(client) = endpoint.sequencer().await {
                let _seq = client
                    .wait_accepted(outbox, std::time::Duration::from_secs(30))
                    .await
                    .map_err(domain)?;
                let message = endpoint.endpoint().sent_ref(outbox).await.map_err(domain)?;
                crate::api::completed(
                    operation,
                    rtk_api::dto::SendResult {
                        message,
                        requested: input.wake,
                        granted: input.wake,
                        wake_outcome: None,
                    },
                )
            } else {
                crate::api::reported(
                    operation,
                    Outcome::DurablyQueued,
                    None,
                    Some("sequencer unavailable"),
                )
            }
        }
        (OperationId::MessageRead, Request::MessageRead(input)) => {
            crate::api::completed(operation, read(&endpoint, input.message).await?)
        }
        (OperationId::MessageEdit, Request::MessageEdit(input)) => {
            let intent = intent_digest(operation, &input)?;
            let entry = entry(&endpoint, input.message).await?;
            queued(
                operation,
                endpoint
                    .endpoint()
                    .edit_idempotent(
                        input.message,
                        entry.thread,
                        input.text,
                        input.idempotency_key,
                        intent,
                    )
                    .await,
                &context,
            )
        }
        (OperationId::MessageSearch, Request::MessageSearch(input)) => {
            search(operation, &endpoint, input).await
        }
        (OperationId::Inbox, Request::Inbox(input))
        | (OperationId::InboxWatch, Request::InboxWatch(input)) => {
            let mut changes = context.changes.subscribe();
            let deadline = tokio::time::Instant::now()
                .checked_add(std::time::Duration::from_millis(input.wait.as_millis()))
                .ok_or_else(|| Error::malformed("inbox wait"))?;
            loop {
                let page = inbox_page(&endpoint, &input).await?;
                if operation == OperationId::InboxWatch
                    || !page.messages.is_empty()
                    || input.wait == rtk_types::DurationMs::ZERO
                    || tokio::time::Instant::now() >= deadline
                {
                    return crate::api::completed(operation, page);
                }
                tokio::select! {
                    changed = changes.changed() => { if changed.is_err() { return crate::api::completed(operation, page); } },
                    _ = tokio::time::sleep_until(deadline) => return crate::api::completed(operation, page),
                }
            }
        }
        (OperationId::Ack, Request::Ack(input)) => {
            entry(&endpoint, input.message).await?;
            endpoint
                .endpoint()
                .acknowledge(input.message)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ReactionSend, Request::ReactionSend(input)) => {
            if input.space != input.reaction.target.space {
                return Err(Error::malformed("reaction space mismatch"));
            }
            let entry = entry(&endpoint, input.reaction.target).await?;
            queued(
                operation,
                endpoint
                    .endpoint()
                    .react(input.reaction.target, entry.thread, input.reaction.token)
                    .await,
                &context,
            )
        }
        (OperationId::Checkpoint, Request::Checkpoint(input)) => {
            let checkpoint = endpoint
                .endpoint()
                .chain_checkpoint(input.space)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::CheckpointResult {
                    checkpoint: rtk_api::dto::Rce::new(&checkpoint)
                        .map_err(|_| Error::malformed("checkpoint"))?,
                },
            )
        }
        (OperationId::Burn, Request::Burn(input)) => {
            let signed = endpoint
                .endpoint()
                .request_burn(input.message)
                .await
                .map_err(domain)?;
            let client = endpoint.sequencer().await?;
            let accepted = client.burn(signed).await.map_err(domain)?;
            let seq = accepted.seq.ok_or_else(|| {
                Error::refused(Outcome::OutcomeUnknown { reason: None }, "burn sequence")
            })?;
            let state = endpoint.endpoint().device_state().await.map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: rtk_types::Generation(state.statement.generation),
                    seq,
                },
            )
        }
        // These require assembled broker control, effect journaling, blob I/O or admission.
        // In particular, a signed burn request is not a submitted authoritative burn, and a
        // franked abuse report must never be replaced with a defect-report message.
        _ => unavailable(
            operation,
            "message broker control, admission and effect assembly",
        ),
    }
}

pub(super) fn intent_digest<T: serde::Serialize>(
    operation: OperationId,
    input: &T,
) -> Result<[u8; 32]> {
    let bytes =
        serde_json::to_vec(&(operation, input)).map_err(|_| Error::malformed("message intent"))?;
    Ok(rtk_crypto::sha256(&bytes))
}

pub(super) fn queued(
    operation: OperationId,
    result: rtk_sdk::Result<rtk_sdk::OutboxId>,
    context: &DispatchContext,
) -> Result<Value> {
    match result {
        Ok(_) => {
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
            crate::api::reported(operation, Outcome::CeremonyRequired, Some(proposal), None)
        }
        Err(error) => Err(domain(error)),
    }
}

pub(super) async fn entry(
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<HistoryEntry> {
    endpoint
        .endpoint()
        .history_entry(message)
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "message history"))
}

pub(super) async fn read(
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::MessageView> {
    let body = endpoint.endpoint().body(message).await.map_err(domain)?;
    message_view(&entry(endpoint, message).await?, body)
}

async fn inbox_page(
    endpoint: &EndpointRuntime,
    input: &rtk_api::dto::InboxRequest,
) -> Result<rtk_api::dto::InboxPage> {
    let offset = super::thread::offset(&input.page)?;
    let entries = endpoint.endpoint().inbox().await.map_err(domain)?;
    let mut messages = Vec::new();
    let mut seen = 0usize;
    let mut more = false;
    for entry in entries
        .into_iter()
        .filter(|entry| {
            input
                .page
                .space
                .is_none_or(|space| entry.message.space == space)
        })
        .filter(|entry| !input.mentioned || entry.mentioned)
        .filter(|entry| !input.replied_to || entry.replied_to)
    {
        let message = match read(endpoint, entry.message).await {
            Ok(message) => message,
            Err(error) if hidden(&error.outcome()) => continue,
            Err(error) => return Err(error),
        };
        if seen >= offset {
            if messages.len() == input.page.limit as usize {
                more = true;
                break;
            }
            messages.push(message);
        }
        seen = seen.saturating_add(1);
    }
    Ok(rtk_api::dto::InboxPage {
        messages,
        next_cursor: more.then(|| seen.to_string()),
    })
}

pub(super) fn hidden(outcome: &Outcome) -> bool {
    matches!(
        outcome,
        Outcome::NotVisible | Outcome::TargetBurned | Outcome::BurnedBeforeDelivery
    )
}

async fn search(
    operation: OperationId,
    endpoint: &EndpointRuntime,
    input: rtk_api::dto::SearchRequest,
) -> Result<Value> {
    if input
        .space
        .zip(input.page.space)
        .is_some_and(|(first, second)| first != second)
    {
        return Err(Error::malformed("search space mismatch"));
    }
    let cursor: Option<rtk_types::MessageRef> = input
        .page
        .cursor
        .as_deref()
        .map(|cursor| serde_json::from_str(cursor).map_err(|_| Error::malformed("search cursor")))
        .transpose()?;
    let selected = input.space.or(input.page.space);
    if selected
        .zip(cursor)
        .is_some_and(|(space, cursor)| space != cursor.space)
    {
        return Err(Error::malformed("search cursor space"));
    }
    let spaces = match selected {
        Some(space) => vec![space],
        None => endpoint.endpoint().spaces().await.map_err(domain)?,
    };
    let mut items = Vec::new();
    let mut next_cursor = None;
    for space in spaces
        .into_iter()
        .filter(|space| cursor.is_none_or(|cursor| *space >= cursor.space))
    {
        let mut after = cursor
            .filter(|cursor| cursor.space == space)
            .map(|cursor| cursor.seq);
        loop {
            let found = endpoint
                .endpoint()
                .search_after(space, input.query.clone(), after, 256)
                .await
                .map_err(domain)?;
            if found.is_empty() {
                break;
            }
            for reference in found {
                after = Some(reference.seq);
                let message = match read(endpoint, reference).await {
                    Ok(message) => message,
                    Err(error) if hidden(&error.outcome()) => continue,
                    Err(error) => return Err(error),
                };
                if items.len() == input.page.limit as usize {
                    return crate::api::completed(
                        operation,
                        rtk_api::dto::Page { items, next_cursor },
                    );
                }
                next_cursor = Some(
                    serde_json::to_string(&reference)
                        .map_err(|_| Error::malformed("search cursor"))?,
                );
                items.push(message);
            }
        }
    }
    crate::api::completed(
        operation,
        rtk_api::dto::Page {
            items,
            next_cursor: None,
        },
    )
}

fn message_view(entry: &HistoryEntry, body: SealedBodyView) -> Result<rtk_api::dto::MessageView> {
    let SealedBodyView {
        payload,
        reply_to,
        refs,
        attachments,
        ..
    } = body;
    let (text, secret) = match payload {
        Payload::Text(text) => (Some(text.text), None),
        Payload::Notice(notice) => (Some(notice.text), None),
        Payload::Progress(progress) => (Some(progress.note), None),
        Payload::Secret(secret) => (
            None,
            Some(
                rtk_api::dto::Rce::new(&secret.handle)
                    .map_err(|_| Error::malformed("secret handle"))?,
            ),
        ),
        _ => (None, None),
    };
    Ok(rtk_api::dto::MessageView {
        message: entry.message,
        author: entry.sender,
        thread: entry.thread,
        kind: entry.kind.clone(),
        text,
        secret,
        reply_to,
        refs: refs
            .iter()
            .map(|reference| {
                rtk_api::dto::Rce::new(reference).map_err(|_| Error::malformed("locator"))
            })
            .collect::<Result<Vec<_>>>()?,
        attachments: attachments
            .into_iter()
            .enumerate()
            .map(|(index, attachment)| rtk_api::dto::AttachmentInfo {
                index: index as u32,
                name: attachment.name,
                media_type: attachment.media_type,
                size: attachment.size,
            })
            .collect(),
        at: entry.at,
    })
}
