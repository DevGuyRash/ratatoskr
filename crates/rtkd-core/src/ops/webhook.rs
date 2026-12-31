//! Authenticated webhook inventory for get, list and explain (PRD §17.3, §21.1).
use super::*;
use rtk_api::dto::{
    ExternalEffectScope, Page, PageRequest, WebhookKind, WebhookStance, WebhookState, WebhookView,
};
use rtk_api::dto::{WebhookChallenge, WebhookRegisterRequest, WebhookSigning};
use rtk_broker::wire::{MemberHook, MemberHookAction, MemberHookStatus};
use rtk_types::{MessageRef, RegistrationId, SpaceId, Timestamp};
use rtk_webhooks::registration::{EffectScope, Kind, Stance};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

pub(super) fn stance(stance: &WebhookStance) -> Stance {
    match stance {
        WebhookStance::E3AtMostOnce => Stance::AtMostOnce,
        WebhookStance::DuplicateTolerant => Stance::DuplicateTolerant,
        WebhookStance::E2 {
            outcome_lookup_url,
            idempotency_window,
        } => Stance::E2 {
            lookup_url: outcome_lookup_url.clone(),
            idempotency_window: *idempotency_window,
        },
    }
}

pub(super) struct Observed {
    pub message: Option<MessageRef>,
    pub view: WebhookView,
    pub deliveries: Vec<rtk_api::dto::TraceStep>,
    pub origin: String,
    pub downgrade: Option<String>,
    pub expires: Timestamp,
    pub revoked: bool,
    own_transport: bool,
}

pub(super) async fn get(context: &DispatchContext, id: RegistrationId) -> Result<Observed> {
    let runtime = context.endpoint()?;
    let [mut entry]: [Observed; 1] = declarations(&runtime, None, Some(id))
        .await?
        .try_into()
        .map_err(|_| Error::refused(Outcome::NotFound, "webhook registration"))?;
    // The ID-only request has no space for the dispatcher's frontend check.
    if let Some(frontend) = context.caller.and_then(|caller| caller.frontend) {
        let info = runtime
            .endpoint()
            .space_info(entry.view.space)
            .await
            .map_err(domain)?;
        frontend.require_space(info.label)?;
    }
    removals(&runtime, std::slice::from_mut(&mut entry)).await?;
    own(context, &runtime, &mut entry).await?;
    Ok(entry)
}

pub(super) async fn remove(
    context: &DispatchContext,
    registration: RegistrationId,
) -> Result<rtk_api::dto::Committed> {
    let entry = get(context, registration).await?;
    let runtime = context.endpoint()?;
    let client = runtime.sequencer().await?;
    let committed: rtk_broker::wire::WebhookRemoved = client
        .request(
            &rtk_broker::wire::WebhookRemove {
                space: entry.view.space,
                registration,
            },
            std::time::Duration::from_secs(30),
        )
        .await
        .map_err(domain)?;
    // The journal has ended it; what this endpoint keeps of it goes too, now or in the next round.
    #[cfg(all(any(unix, windows), feature = "notify"))]
    own::retired(context, &runtime, &client, registration).await?;
    Ok(rtk_api::dto::Committed {
        generation: committed.head.generation,
        seq: rtk_types::Seq(committed.head.position),
    })
}

pub(super) async fn list(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    request: &PageRequest,
) -> Result<Page<WebhookView>> {
    super::thread::offset(request)?;
    let mut page = super::thread::page(declarations(runtime, request.space, None).await?, request)?;
    removals(runtime, &mut page.items).await?;
    for entry in &mut page.items {
        own(context, runtime, entry).await?;
    }
    Ok(Page {
        items: page.items.into_iter().map(|entry| entry.view).collect(),
        next_cursor: page.next_cursor,
    })
}

// A declaration contains no proof that a challenge succeeded. Only the verified registration
// driver may assert Verified. Expiry and authoritative removal both end delivery.
async fn declarations(
    runtime: &EndpointRuntime,
    space: Option<SpaceId>,
    id: Option<RegistrationId>,
) -> Result<Vec<Observed>> {
    let endpoint = runtime.endpoint();
    let mut entries = BTreeMap::new();
    for (message, sender, device, bytes) in endpoint
        .diagnostic_controls("webhook-declared".into())
        .await
        .map_err(domain)?
    {
        if space.is_some_and(|space| space != message.space) {
            continue;
        }
        let Ok(declaration) = rtk_codec::from_slice::<rtk_webhooks::records::Declared>(&bytes)
        else {
            continue;
        };
        let config = declaration.registration;
        if config.registrant != sender
            || config.device != device
            || config.space != message.space
            || id.is_some_and(|id| id != config.id)
        {
            continue;
        }
        let Ok(destination) = rtk_net::Destination::parse(&config.sink_url) else {
            continue;
        };
        if destination.protocol() != rtk_net::Protocol::Https {
            continue;
        }
        let owner = config.registrant == runtime.principal();
        // What an egress webhook is asked and told is read from its typed facts, whatever text
        // its registrant sent beside them (§6.9). Every member is told the whole sink, which the
        // declaration is for: it receives their words.
        let declared = if config.kind == Kind::Egress {
            match config.approval_text() {
                Ok(text) => text,
                Err(_) => continue,
            }
        } else {
            declaration.approval_text
        };
        let downgrade = config.stance.downgrade_reason();
        let stance = match config.stance {
            Stance::AtMostOnce | Stance::ShortWindow { .. } => WebhookStance::E3AtMostOnce,
            Stance::DuplicateTolerant => WebhookStance::DuplicateTolerant,
            Stance::E2 {
                lookup_url,
                idempotency_window,
            } => {
                let Ok(lookup) = rtk_net::Destination::parse(&lookup_url) else {
                    continue;
                };
                if lookup.protocol() != rtk_net::Protocol::Https {
                    continue;
                }
                WebhookStance::E2 {
                    outcome_lookup_url: if owner {
                        lookup_url
                    } else {
                        lookup.origin().as_str().to_owned()
                    },
                    idempotency_window,
                }
            }
        };
        let view = WebhookView {
            last_ping_delivery: None,
            last_ping_possible_duplicates: None,
            challenge: None,
            internal_exception: declaration.internal_exception,
            registration: config.id,
            space: config.space,
            kind: match config.kind {
                Kind::MemberDelivery => WebhookKind::MemberDelivery,
                Kind::Egress => WebhookKind::Egress,
                Kind::Ping => WebhookKind::Ping,
                Kind::Ingest => WebhookKind::Ingest,
            },
            sink_url: owner.then(|| config.sink_url.clone()),
            generation: config.sink_generation,
            state: if endpoint.now() >= config.expires {
                WebhookState::Removed
            } else {
                WebhookState::PendingChallenge
            },
            scope: match config.scope {
                EffectScope::Notify => ExternalEffectScope::Notify,
                EffectScope::Page => ExternalEffectScope::Page,
                EffectScope::Deploy => ExternalEffectScope::Deploy,
                EffectScope::Billing => ExternalEffectScope::Billing,
                EffectScope::Unknown => ExternalEffectScope::Unknown,
            },
            stance,
            signing_keys: Vec::new(),
            callback_url: None,
            declaration: Some(declared),
            secret: None,
            undelivered: Vec::new(),
        };
        let key = (config.space, config.id, sender);
        if entries.get(&key).is_some_and(|old: &Observed| {
            (
                old.view.generation,
                old.message.map_or(rtk_types::Seq(0), |m| m.seq),
            ) >= (view.generation, message.seq)
        }) {
            continue;
        }
        entries.insert(
            key,
            Observed {
                downgrade,
                message: Some(message),
                view,
                origin: destination.origin().as_str().to_owned(),
                expires: config.expires,
                revoked: false,
                deliveries: Vec::new(),
                own_transport: false,
            },
        );
    }
    // Member transports are private to their registering device. Resolve
    // from durable broker state, independently of MLS history and burns.
    let spaces = match space {
        Some(s) => vec![s],
        None => endpoint.spaces().await.map_err(domain)?,
    };
    if !spaces.is_empty() {
        let client = runtime.sequencer().await?;
        for space in spaces {
            let journal =
                super::diagnostics::authority_pages(&client, rtk_proto::Scope::Space(space))
                    .await?;
            if !journal.iter().any(|(_,event)|matches!(event,Some(rtk_proto::AuthorityEvent::RegistrationDeclared{registrant,registration,kind:rtk_proto::RegistrationKind::Webhook,..}) if *registrant==runtime.principal() && id.is_none_or(|i|i==*registration))) {
                continue;
            }
            match client
                .request::<_, MemberHookStatus>(
                    &MemberHook {
                        space,
                        action: MemberHookAction::Inspect,
                    },
                    Duration::from_secs(30),
                )
                .await
            {
                Ok(status) if id.is_none_or(|i| i == status.registration) => {
                    let entry = transport(space, status)?;
                    entries.insert((space, entry.view.registration, runtime.principal()), entry);
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.outcome(),
                        Outcome::NotFound
                            | Outcome::CapabilityAbsent
                            | Outcome::NotAdmitted
                            | Outcome::PolicyDenied
                    ) => {}
                Err(error) => return Err(domain(error)),
            }
        }
    }
    Ok(entries.into_values().collect())
}

async fn removals(runtime: &EndpointRuntime, entries: &mut [Observed]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let client = runtime.sequencer().await?;
    for group in entries.chunk_by_mut(|a, b| a.view.space == b.view.space) {
        let space = group[0].view.space;
        let events =
            super::diagnostics::authority_pages(&client, rtk_proto::Scope::Space(space)).await?;
        let removed: BTreeSet<_> = events
            .into_iter()
            .filter_map(|(_, event)| match event {
                Some(rtk_proto::AuthorityEvent::RegistrationRemoved {
                    space: observed,
                    registration,
                    kind: rtk_proto::RegistrationKind::Webhook,
                }) if observed == space => Some(registration),
                _ => None,
            })
            .collect();
        for entry in group {
            if removed.contains(&entry.view.registration) {
                entry.revoked = true;
                entry.view.state = WebhookState::Removed;
                entry.view.challenge = None;
            }
        }
    }
    Ok(())
}

fn transport(space: SpaceId, status: MemberHookStatus) -> Result<Observed> {
    use rtk_webhooks::registration::State;
    let origin = rtk_net::Destination::parse(&status.sink_url)
        .map_err(domain)?
        .origin()
        .as_str()
        .to_owned();
    let id = status.registration;
    let state = match status.state {
        State::Proposed => WebhookState::Proposed,
        State::PendingChallenge => WebhookState::PendingChallenge,
        State::Verified => WebhookState::Verified,
        State::Lapsed => WebhookState::Lapsed,
        State::Removed => WebhookState::Removed,
    };
    let challenge = match status.challenge {
        Some(rtk_broker::wire::OriginChallenge { url, token }) => {
            if url != format!("{origin}/.well-known/ratatoskr-sink/{id}")
                || token.is_empty()
                || token.len() > 8192
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(Error::malformed("member transport challenge"));
            }
            Some(WebhookChallenge { url, token })
        }
        None => None,
    };
    let view = WebhookView {
        last_ping_delivery: None,
        last_ping_possible_duplicates: None,
        registration: id,
        space,
        kind: WebhookKind::MemberDelivery,
        sink_url: Some(status.sink_url),
        generation: rtk_types::Generation(1),
        state,
        challenge,
        scope: ExternalEffectScope::Notify,
        stance: WebhookStance::E3AtMostOnce,
        internal_exception: status.internal_exception,
        signing_keys: Vec::new(),
        callback_url: None,
        declaration: None,
        secret: None,
        undelivered: Vec::new(),
    };
    Ok(Observed {
        downgrade: None,
        message: None,
        view,
        origin,
        expires: status.expires,
        revoked: false,
        deliveries: Vec::new(),
        own_transport: true,
    })
}

async fn require_kind(endpoint: &rtk_sdk::Endpoint, kind: &WebhookKind) -> Result<()> {
    if *kind == WebhookKind::Ping {
        endpoint
            .require_mechanism("webhook.ping")
            .await
            .map_err(domain)?;
    }
    Ok(())
}

pub(super) async fn check_registration<'a>(
    input: &'a WebhookRegisterRequest,
    rights: &BTreeSet<rtk_policy::Right>,
    endpoint: &rtk_sdk::Endpoint,
) -> Result<Option<&'a str>> {
    require_kind(endpoint, &input.kind).await?;
    let right = match input.kind {
        WebhookKind::Ping => Kind::Ping.right(),
        WebhookKind::Egress => Kind::Egress.right(),
        WebhookKind::Ingest => Kind::Ingest.right(),
        WebhookKind::MemberDelivery => "read",
    };
    let required = rtk_policy::Right::new(right).map_err(domain)?;
    if !rights.iter().any(|held| held.covers(&required)) {
        return Err(Error::denied("webhook registration authority"));
    }
    // A registration starts on authority that is known to be current, or not at all (PRD §5.1).
    endpoint
        .require_fresh_authority_in(input.space)
        .await
        .map_err(domain)?;
    if input.kind == WebhookKind::MemberDelivery {
        return member_destination(input, endpoint.device(), endpoint.now()).map(Some);
    }
    if let Some(url) = &input.sink_url
        && rtk_net::Destination::parse(url).map_err(domain)?.protocol() != rtk_net::Protocol::Https
    {
        return Err(Error::denied("webhook HTTPS origin"));
    }
    Ok(None)
}

fn member_destination(
    input: &WebhookRegisterRequest,
    device: rtk_types::DeviceId,
    now: Timestamp,
) -> Result<&str> {
    if input.device.is_some_and(|id| id != device)
        || input.expiry.is_some_and(|expires| expires <= now)
        || input.approval.is_some()
        || input.age_recipient.is_some()
        || input.ingest.is_some()
        || input
            .selector
            .as_deref()
            .is_some_and(|value| value != "all")
        || input.scope != ExternalEffectScope::Notify
        || input.stance != WebhookStance::E3AtMostOnce
        || input.signing != WebhookSigning::Ed25519
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "member transport profile",
        ));
    }
    let url = input
        .sink_url
        .as_deref()
        .ok_or_else(|| Error::malformed("member transport URL"))?;
    let destination = rtk_net::Destination::parse(url).map_err(domain)?;
    if destination.protocol() != rtk_net::Protocol::Https {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "member transport requires HTTPS",
        ));
    }
    Ok(url)
}

pub(super) async fn register(
    operation: OperationId,
    context: &DispatchContext,
    input: WebhookRegisterRequest,
) -> Result<Value> {
    let runtime = context.endpoint()?;
    let endpoint = runtime.endpoint();
    let view = endpoint
        .authority_view(input.space, runtime.principal())
        .await
        .map_err(domain)?;
    let Some(url) = check_registration(&input, &view.rights, endpoint).await? else {
        #[cfg(all(any(unix, windows), feature = "notify"))]
        return own::register(operation, context, &runtime, input).await;
        #[cfg(not(all(any(unix, windows), feature = "notify")))]
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("notify feature disabled in this build (PRD §22.8)"),
        );
    };
    let now = endpoint.now();
    let sink_url = url.to_owned();
    let space = input.space;
    let expires = input
        .expiry
        .unwrap_or_else(|| now.saturating_add(rtk_types::DurationMs::from_days(30)));
    let client = runtime.sequencer().await?;
    let status: MemberHookStatus = client
        .request(
            &MemberHook {
                space,
                action: MemberHookAction::Declare {
                    sink_url: sink_url.clone(),
                    expires,
                },
            },
            Duration::from_secs(30),
        )
        .await
        .map_err(domain)?;
    if status.sink_url != sink_url || status.expires != expires {
        return Err(Error::malformed("member transport mismatch"));
    }
    crate::api::completed(operation, transport(space, status)?.view)
}

pub(super) async fn verify(context: &DispatchContext, id: RegistrationId) -> Result<WebhookView> {
    let entry = get(context, id).await?;
    require_kind(context.endpoint()?.endpoint(), &entry.view.kind).await?;
    if entry.revoked || entry.view.state == WebhookState::Removed {
        return Err(Error::refused(Outcome::PolicyDenied, "webhook removed"));
    }
    if !entry.own_transport {
        #[cfg(all(any(unix, windows), feature = "notify"))]
        return own::verify(context, entry).await;
        #[cfg(not(all(any(unix, windows), feature = "notify")))]
        return Err(Error::refused(Outcome::PolicyDenied, "webhook owner"));
    }
    let space = entry.view.space;
    let client = context.endpoint()?.sequencer().await?;
    let status: MemberHookStatus = client
        .request(
            &MemberHook {
                space,
                action: MemberHookAction::Verify(id),
            },
            Duration::from_secs(30),
        )
        .await
        .map_err(domain)?;
    if status.registration != id || entry.view.sink_url.as_ref() != Some(&status.sink_url) {
        return Err(Error::malformed("member transport mismatch"));
    }
    Ok(transport(space, status)?.view)
}

pub(super) async fn rotate(
    context: &DispatchContext,
    input: rtk_api::dto::WebhookRotateRequest,
) -> Result<WebhookView> {
    let entry = get(context, input.registration).await?;
    require_kind(context.endpoint()?.endpoint(), &entry.view.kind).await?;
    if entry.own_transport || entry.revoked || entry.view.state == WebhookState::Removed {
        // A member transport is authenticated by the broker's own identity, which its device pins.
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "no signing key of this registration rotates",
        ));
    }
    #[cfg(all(any(unix, windows), feature = "notify"))]
    {
        own::rotate(context, entry, input).await
    }
    #[cfg(not(all(any(unix, windows), feature = "notify")))]
    {
        let _ = input;
        Err(Error::refused(Outcome::PolicyDenied, "webhook owner"))
    }
}

pub(super) async fn redrive(
    context: &DispatchContext,
    input: rtk_api::dto::WebhookRedriveRequest,
) -> Result<rtk_api::dto::Committed> {
    let entry = get(context, input.registration).await?;
    require_kind(context.endpoint()?.endpoint(), &entry.view.kind).await?;
    if entry.view.kind != WebhookKind::Egress || entry.revoked {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "only an egress event is redriven",
        ));
    }
    #[cfg(all(any(unix, windows), feature = "notify"))]
    crate::webhooks::redrive(context, input.registration, input.message).await?;
    Ok(rtk_api::dto::Committed {
        generation: entry.view.generation,
        seq: input.message.seq,
    })
}

/// What only the endpoint or broker that serves a registration knows of it: its real state, the
/// proof its owner is to serve, its keys and what did not arrive.
async fn own(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    entry: &mut Observed,
) -> Result<()> {
    #[cfg(all(any(unix, windows), feature = "notify"))]
    own::fill(context, runtime, entry).await?;
    #[cfg(not(all(any(unix, windows), feature = "notify")))]
    let _ = (context, runtime, entry);
    Ok(())
}

#[cfg(all(any(unix, windows), feature = "notify"))]
#[path = "webhook_own.rs"]
mod own;
