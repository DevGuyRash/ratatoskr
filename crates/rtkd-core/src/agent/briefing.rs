//! What a briefing says (PRD §11.7): gathered from the endpoint's own state, with each message
//! shown as the local API shows it.
use super::domain;
use crate::endpoint::EndpointRuntime;
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::briefing::{
    Briefing, BriefingMessage, Occasion, Quoted, Rendered, SecretHandleInfo,
};
use rtk_sdk::Dispatched;
use rtk_types::{HasOutcome, Outcome};
use rtk_wake::NotificationFlags;
use std::collections::BTreeSet;
use std::path::Path;

/// Items of one part a briefing considers. Its length bounds it further.
const MAX_ITEMS: usize = 64;

/// The briefing for the agent of `runtime`, answering `wakes`.
pub(crate) async fn assemble(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    state_dir: &Path,
    occasion: Occasion,
    wakes: &[Dispatched],
    limit: usize,
) -> Result<Rendered> {
    let endpoint = runtime.endpoint();
    let mut messages = Vec::new();
    // A message with limited views was opened for this briefing and for nothing else: it goes
    // first, so that it is never left out for length.
    let limited = |wake: &&Dispatched| {
        wake.message_value
            .message()
            .header()
            .statement
            .burn_class
            .is_per_principal()
    };
    let (first, rest): (Vec<_>, Vec<_>) = wakes.iter().partition(limited);
    for wake in first.into_iter().chain(rest) {
        let entry = endpoint
            .inbox_entry(wake.message)
            .await
            .map_err(domain)?
            .ok_or_else(|| Error::refused(Outcome::NotFound, "woken message"))?;
        let content = if limited(&wake) {
            opened(wake)?
        } else {
            match content(runtime, wake.message).await? {
                Some(content) => content,
                // Burned between the gate and here.
                None => continue,
            }
        };
        messages.push(BriefingMessage {
            message: wake.message,
            sender: wake.sender,
            kind: entry.kind.to_string(),
            wake: true,
            flags: NotificationFlags {
                mentioned: entry.mentioned,
                replied_to: entry.replied_to,
            },
            content: Some(content),
        });
    }
    let woken: BTreeSet<_> = wakes.iter().map(|wake| wake.message).collect();
    let unread = endpoint.unread(MAX_ITEMS).await.map_err(domain)?;
    for unread in unread.messages {
        let entry = unread.entry;
        if woken.contains(&entry.message) {
            continue;
        }
        let content = if unread.limited_views {
            None
        } else {
            match content(runtime, entry.message).await? {
                Some(content) => Some(content),
                None => continue,
            }
        };
        messages.push(BriefingMessage {
            message: entry.message,
            sender: entry.sender,
            kind: entry.kind.to_string(),
            wake: false,
            flags: NotificationFlags {
                mentioned: entry.mentioned,
                replied_to: entry.replied_to,
            },
            content,
        });
    }

    let now = endpoint.now();
    let mut constraints: BTreeSet<_> = wakes
        .iter()
        .flat_map(|wake| wake.inherited_constraints.as_set().iter().cloned())
        .collect();
    let mut open_requests = Vec::new();
    for request in endpoint.open_requests(MAX_ITEMS).await.map_err(domain)? {
        let inherited = endpoint
            .inherited_constraints(request.space, request.request)
            .await
            .map_err(domain)?;
        constraints.extend(inherited.as_set().iter().cloned());
        open_requests.push(Quoted {
            label: format!(
                "{} in {} from {}, due in {}{}; the operation it asks for",
                request.request,
                request.space,
                request.requester,
                remaining(now, request.deadline),
                if request.claimed {
                    ", claimed by you"
                } else {
                    ""
                },
            ),
            text: request.op,
        });
    }
    let active_notices = endpoint
        .briefing_notices()
        .await
        .map_err(domain)?
        .into_iter()
        .take(MAX_ITEMS)
        .map(|(space, notice)| Quoted {
            label: format!(
                "from {} in {space}, in force for {}",
                notice.author,
                remaining(now, notice.expiry)
            ),
            text: format!("{}: {}", notice.scope, notice.text),
        })
        .collect();
    let followed_registers = endpoint
        .followed_registers(MAX_ITEMS)
        .await
        .map_err(domain)?
        .into_iter()
        .map(|register| Quoted {
            label: format!("in {}, set at sequence {}", register.space, register.seq.0),
            text: format!("{} = {}", register.register, register_text(&register.value)),
        })
        .collect();
    Ok(Briefing {
        agent: runtime.principal(),
        occasion,
        unread_messages: messages,
        more_unread: unread.more,
        unacknowledged: unread.presented,
        active_notices,
        open_requests,
        followed_registers,
        secret_handles: secret_handles(context, runtime, state_dir).await,
        inherited_constraints: constraints
            .iter()
            .map(|constraint| {
                serde_json::to_string(constraint)
                    .map_err(|_| Error::malformed("inherited constraint"))
            })
            .collect::<Result<_>>()?,
    }
    .render(limit))
}

fn remaining(now: rtk_types::Timestamp, until: rtk_types::Timestamp) -> String {
    match until.saturating_since(now).as_millis() / 60_000 {
        0 => "less than a minute".into(),
        minutes @ 1..120 => format!("{minutes} min"),
        minutes => format!("{} h", minutes / 60),
    }
}

/// A register's value as text, where its bytes are a text or a number in RCE or plain text.
fn register_text(value: &[u8]) -> String {
    if let Ok(text) = rtk_codec::from_slice::<String>(value) {
        return text;
    }
    match std::str::from_utf8(value) {
        Ok(text) if !text.chars().any(|c| c.is_control() && c != '\n') => text.to_owned(),
        _ => format!("{} bytes; `rtk state read` returns them", value.len()),
    }
}

/// A message as the local API shows it, or `None` when it is gone.
pub(super) async fn content(
    runtime: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<Option<String>> {
    let view = match crate::ops::message::read_endpoint(runtime.endpoint(), message).await {
        Ok(view) => view,
        Err(error) if crate::ops::message::hidden(&error.outcome()) => return Ok(None),
        Err(error) => return Err(error),
    };
    let secret = view
        .secret
        .as_ref()
        .map(|handle| handle.decode())
        .transpose()
        .map_err(|_| Error::malformed("secret handle"))?
        .map(|handle| format!("secret handle: {}", handle.id()));
    let attachments: Vec<_> = view
        .attachments
        .iter()
        .map(|attachment| {
            format!(
                "attachment {}: {} ({}, {} bytes)",
                attachment.index, attachment.name, attachment.media_type, attachment.size
            )
        })
        .collect();
    // What the view holds beyond text belongs to its kind: a request's operation and arguments,
    // a result's output. It is shown as the view names it.
    let mut other = serde_json::to_value(&view).map_err(|_| Error::malformed("message view"))?;
    if let Some(fields) = other.as_object_mut() {
        for shown in [
            "message",
            "author",
            "thread",
            "kind",
            "text",
            "secret",
            "reply_to",
            "refs",
            "attachments",
            "at",
        ] {
            fields.remove(shown);
        }
        fields.retain(|_, value| !value.is_null());
    }
    let other = other
        .as_object()
        .filter(|fields| !fields.is_empty())
        .map(|fields| serde_json::Value::Object(fields.clone()).to_string());
    Ok(Some(
        view.text
            .into_iter()
            .chain(secret)
            .chain(other)
            .chain(attachments)
            .collect::<Vec<_>>()
            .join("\n"),
    ))
}

/// The content the dispatch gate opened, for a message that may be shown only so often.
pub(super) fn opened(wake: &Dispatched) -> Result<String> {
    use rtk_proto::{DispatchPayload, Payload};
    match wake.message_value.payload() {
        DispatchPayload::Secret(handle) => Ok(format!("secret handle: {}", handle.id())),
        DispatchPayload::Content(Payload::Text(text)) => Ok(text.text.clone()),
        DispatchPayload::Content(payload) => {
            serde_json::to_string(payload).map_err(|_| Error::malformed("message content"))
        }
    }
}

/// Handles of the secrets available to the agent, with their use classes (§7.11).
async fn secret_handles(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    state_dir: &Path,
) -> Vec<SecretHandleInfo> {
    use rtk_custodian::protocol::{GateAnswer, GateCall};
    let Some(peer) = &context.custodian else {
        return Vec::new();
    };
    let inventory = peer
        .gate(GateCall::Inventory {
            principal: runtime.principal(),
            space: None,
        })
        .await;
    let handles = match inventory {
        Ok(GateAnswer::Inventory(handles)) => handles,
        // A custodian that is down withholds no message from the agent.
        Ok(_) => return Vec::new(),
        Err(error) => {
            tracing::warn!(outcome = %error.outcome(), "secret handles are missing from a briefing");
            return Vec::new();
        }
    };
    handles
        .into_iter()
        .take(MAX_ITEMS)
        .map(|handle| SecretHandleInfo {
            uses: crate::secret_state::load(state_dir, handle.id())
                .map(|record| {
                    record
                        .policy
                        .uses
                        .iter()
                        .map(|clause| (clause.name.clone(), clause.class))
                        .collect()
                })
                .unwrap_or_default(),
            handle,
        })
        .collect()
}
