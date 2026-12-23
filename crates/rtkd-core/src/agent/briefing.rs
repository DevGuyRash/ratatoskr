//! What a briefing says (PRD §11.7): gathered from the endpoint's own state, with each message
//! shown as the local API shows it.
use super::domain;
use crate::endpoint::EndpointRuntime;
use crate::ops::DispatchContext;
use crate::{Error, Result};
use rtk_adapters::briefing::{
    Body, Briefing, BriefingMessage, Item, Occasion, Own, Rendered, SecretHandleInfo, Trust,
};
use rtk_api::dto::TrustFloorView;
use rtk_policy::Constraint;
use rtk_sdk::{Dispatched, InboxEntry};
use rtk_types::{HasOutcome, Outcome, SpaceId};
use rtk_wake::NotificationFlags;
use std::collections::{BTreeMap, BTreeSet};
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
        let read = content(runtime, wake.message).await;
        // What the gate verified holds whatever else can be learned of the message now.
        let known = Content {
            text: String::new(),
            trust: wake
                .message_value
                .message()
                .body()
                .lineage
                .trust_floor
                .into(),
            origin: None,
            host_readable: None,
        };
        let (content, body) = if limited(&wake) {
            // Its view was taken for this briefing.
            let text = opened(wake)?;
            (
                read.ok().flatten().unwrap_or(known),
                Body::Text(text.into()),
            )
        } else {
            match read {
                Ok(Some(mut content)) => {
                    let text = std::mem::take(&mut content.text);
                    (content, Body::Text(text.into()))
                }
                // Burned between the gate and here.
                Ok(None) => continue,
                Err(error) => {
                    unreadable(&error);
                    (known, Body::Unreadable)
                }
            }
        };
        messages.push(content.shown(&entry, true, body));
    }
    let woken: BTreeSet<_> = wakes.iter().map(|wake| wake.message).collect();
    let unread = endpoint.unread(MAX_ITEMS).await.map_err(domain)?;
    let mut skipped = 0;
    for unread in unread.messages {
        if woken.contains(&unread.entry.message) {
            continue;
        }
        // One message that cannot be read costs the others nothing.
        let mut content = match content(runtime, unread.entry.message).await {
            Ok(Some(content)) => content,
            Ok(None) => continue,
            Err(error) => {
                unreadable(&error);
                skipped += 1;
                continue;
            }
        };
        let body = if unread.limited_views {
            Body::Limited
        } else {
            Body::Text(std::mem::take(&mut content.text).into())
        };
        messages.push(content.shown(&unread.entry, false, body));
    }

    let now = endpoint.now();
    let mut transparent = Transparent {
        runtime,
        known: BTreeMap::new(),
    };
    let mut constraints: BTreeMap<Constraint, Own> = BTreeMap::new();
    let mut open_requests = Vec::new();
    for request in endpoint.open_requests(MAX_ITEMS).await.map_err(domain)? {
        let inherited = endpoint
            .inherited_constraints(request.space, request.request)
            .await
            .map_err(domain)?;
        for constraint in inherited.as_set() {
            constraints.entry(constraint.clone()).or_insert_with(|| {
                Own::new("with request ")
                    .fact(&request.request)
                    .say(" of ")
                    .fact(&request.requester)
            });
        }
        let own = Own::new("")
            .fact(&request.request)
            .say(" in ")
            .fact(&request.space);
        let own = transparent
            .name(request.space, own)
            .await?
            .say(" from ")
            .fact(&request.requester)
            .say(", due in ")
            .fact(&request.deadline.saturating_since(now))
            .say(if request.claimed {
                ", claimed by you"
            } else {
                ""
            })
            .say("; the operation it asks for:");
        open_requests.push(Item::new(own).quote(request.op));
    }
    for wake in wakes {
        for constraint in wake.inherited_constraints.as_set() {
            constraints.entry(constraint.clone()).or_insert_with(|| {
                Own::new("with the message ")
                    .fact(&wake.message)
                    .say(" of ")
                    .fact(&wake.sender)
            });
        }
    }
    let mut active_notices = Vec::new();
    for (space, notice) in endpoint
        .briefing_notices()
        .await
        .map_err(domain)?
        .into_iter()
        .take(MAX_ITEMS)
    {
        let own = Own::new("from ")
            .fact(&notice.author)
            .say(" in ")
            .fact(&space);
        let own = transparent
            .name(space, own)
            .await?
            .say(", in force for ")
            .fact(&notice.expiry.saturating_since(now));
        active_notices.push(Item::new(own).quote(format!("{}: {}", notice.scope, notice.text)));
    }
    let mut followed_registers = Vec::new();
    for register in endpoint
        .followed_registers(MAX_ITEMS)
        .await
        .map_err(domain)?
    {
        let own = Own::new("in ").fact(&register.space);
        let own = transparent
            .name(register.space, own)
            .await?
            .say(", set at sequence ")
            .fact(&register.seq);
        followed_registers.push(Item::new(own).quote(format!(
            "{} = {}",
            register.register,
            register_text(&register.value)
        )));
    }
    Ok(Briefing {
        agent: runtime.principal(),
        occasion,
        unread_messages: messages,
        more_unread: unread.more + skipped,
        unacknowledged: unread.presented,
        active_notices,
        open_requests,
        followed_registers,
        secret_handles: secret_handles(context, runtime, state_dir).await,
        inherited_constraints: constraints
            .into_iter()
            .map(|(constraint, source)| constraint_item(constraint, source))
            .collect(),
    }
    .render(limit))
}

fn unreadable(error: &Error) {
    tracing::warn!(outcome = %error.outcome(), "a message could not be read for a briefing");
}

/// A constraint that arrived with `source`. The ones with words of their own are quoted: whoever
/// asks for something may add one to it, and chooses the words.
fn constraint_item(constraint: Constraint, source: Own) -> Item {
    let own = source.say(": ");
    match constraint {
        Constraint::Space(space) => Item::new(own.say("stay in ").fact(&space)),
        Constraint::Thread(space, thread) => {
            Item::new(own.say("stay in ").fact(&thread).say(" of ").fact(&space))
        }
        Constraint::Operation(name) => Item::new(own.say("only this operation:")).quote(name),
        Constraint::Target(principal) => Item::new(own.say("act only on ").fact(&principal)),
        Constraint::WakeCeiling(level) => Item::new(own.say("wake at most ").fact(&level)),
        Constraint::RateLimit { maximum, window } => Item::new(
            own.say("at most ")
                .fact(&maximum)
                .say(" requests in ")
                .fact(&window),
        ),
        Constraint::MinimumEnforcement(class) => {
            Item::new(own.say("enforcement at least ").fact(&class))
        }
        Constraint::MinimumControllerSeparation(class) => {
            Item::new(own.say("controller separation at least ").fact(&class))
        }
        Constraint::NoExternalEffects => Item::new(own.say("no effects outside")),
        Constraint::Named(text) => Item::new(own.say("a restriction in its words:")).quote(text),
    }
}

/// Says of a space that its host can read it, wherever the space is named (§6.2).
struct Transparent<'a> {
    runtime: &'a EndpointRuntime,
    known: BTreeMap<SpaceId, bool>,
}
impl Transparent<'_> {
    async fn name(&mut self, space: SpaceId, own: Own) -> Result<Own> {
        let transparent = match self.known.get(&space) {
            Some(known) => *known,
            None => {
                let info = self
                    .runtime
                    .endpoint()
                    .space_info(space)
                    .await
                    .map_err(domain)?;
                let transparent = info.confidentiality == rtk_types::Confidentiality::Transparent;
                self.known.insert(space, transparent);
                transparent
            }
        };
        Ok(if transparent {
            own.say(" (transparent: its host can read it)")
        } else {
            own
        })
    }
}

/// A register's value as the local API reads it.
fn register_text(value: &[u8]) -> String {
    match rtk_sdk::decode_untyped(value) {
        rtk_sdk::DecodedValue::Typed { value, .. } | rtk_sdk::DecodedValue::Json(value) => {
            value.to_string()
        }
        rtk_sdk::DecodedValue::Opaque(bytes) => {
            format!("{} bytes this build cannot interpret", bytes.len())
        }
    }
}

/// A message as an agent is shown it: its sender's text, and what the endpoint says about it.
pub(super) struct Content {
    /// Everything somebody else wrote. Empty for a message with limited views, which is not
    /// opened here.
    pub text: String,
    pub trust: Trust,
    /// Where content from outside the space came from.
    pub origin: Option<String>,
    pub host_readable: Option<bool>,
}

impl Content {
    fn shown(self, entry: &InboxEntry, wake: bool, body: Body) -> BriefingMessage {
        BriefingMessage {
            message: entry.message,
            sender: entry.sender,
            kind: entry.kind.clone(),
            trust: self.trust,
            host_readable: self.host_readable == Some(true),
            wake,
            flags: NotificationFlags {
                mentioned: entry.mentioned,
                replied_to: entry.replied_to,
            },
            origin: self.origin.map(Into::into),
            body,
        }
    }
}

/// A message as the local API shows it, or `None` when it is gone.
pub(super) async fn content(
    runtime: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<Option<Content>> {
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
    let json = |name: &str, value: serde_json::Result<String>| {
        value
            .map(|value| format!("{name}: {value}"))
            .map_err(|_| Error::malformed("message view"))
    };
    let content = view
        .content
        .as_ref()
        .map(|content| json("content", serde_json::to_string(content)))
        .transpose()?;
    let reply = view
        .reply
        .as_ref()
        .map(|reply| json("in reply to", serde_json::to_string(reply)))
        .transpose()?;
    let superseded = view
        .superseded_by
        .map(|_| "A later message of its author replaced this one.".to_owned());
    Ok(Some(Content {
        text: view
            .text
            .into_iter()
            .chain(secret)
            .chain(content)
            .chain(attachments)
            .chain(reply)
            .chain(superseded)
            .collect::<Vec<_>>()
            .join("\n"),
        trust: match view.trust {
            TrustFloorView::MemberVerified => Trust::MemberVerified,
            TrustFloorView::HostAsserted => Trust::HostAsserted,
            TrustFloorView::BridgeAsserted => Trust::BridgeAsserted,
            TrustFloorView::External => Trust::External,
        },
        origin: view.provenance,
        host_readable: view.host_readable,
    }))
}

/// The content the dispatch gate opened, for a message that may be shown only so often.
fn opened(wake: &Dispatched) -> Result<String> {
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
