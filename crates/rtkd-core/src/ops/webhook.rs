//! Authenticated webhook inventory for get, list and explain (PRD §17.3, §21.1).
use super::*;
use rtk_api::dto::{
    ExternalEffectScope, Page, PageRequest, WebhookKind, WebhookStance, WebhookState, WebhookView,
};
use rtk_types::{MessageRef, RegistrationId, SpaceId, Timestamp};
use rtk_webhooks::registration::{EffectScope, Kind, Stance};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct Observed {
    pub message: MessageRef,
    pub view: WebhookView,
    pub origin: String,
    pub expires: Timestamp,
    pub revoked: bool,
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
            .space_info(entry.message.space)
            .await
            .map_err(domain)?;
        frontend.require_space(info.label)?;
    }
    removals(&runtime, std::slice::from_mut(&mut entry)).await?;
    Ok(entry)
}

pub(super) async fn remove(
    context: &DispatchContext,
    registration: RegistrationId,
) -> Result<rtk_api::dto::Committed> {
    let entry = get(context, registration).await?;
    let client = context.endpoint()?.sequencer().await?;
    let committed: rtk_broker::wire::WebhookRemoved = client
        .request(
            &rtk_broker::wire::WebhookRemove {
                space: entry.message.space,
                registration,
            },
            std::time::Duration::from_secs(30),
        )
        .await
        .map_err(domain)?;
    Ok(rtk_api::dto::Committed {
        generation: committed.head.generation,
        seq: rtk_types::Seq(committed.head.position),
    })
}

pub(super) async fn list(
    runtime: &EndpointRuntime,
    request: &PageRequest,
) -> Result<Page<WebhookView>> {
    super::thread::offset(request)?;
    let mut page = super::thread::page(declarations(runtime, request.space, None).await?, request)?;
    removals(runtime, &mut page.items).await?;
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
        let stance = match config.stance {
            Stance::AtMostOnce => WebhookStance::E3AtMostOnce,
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
            registration: config.id,
            space: config.space,
            kind: match config.kind {
                Kind::MemberDelivery => WebhookKind::MemberDelivery,
                Kind::Egress => WebhookKind::Egress,
                Kind::Ping => WebhookKind::Ping,
                Kind::Ingest => WebhookKind::Ingest,
            },
            sink_url: owner.then_some(config.sink_url),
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
        };
        let key = (config.space, config.id, sender);
        if entries.get(&key).is_some_and(|old: &Observed| {
            (old.view.generation, old.message.seq) >= (view.generation, message.seq)
        }) {
            continue;
        }
        entries.insert(
            key,
            Observed {
                message,
                view,
                origin: destination.origin().as_str().to_owned(),
                expires: config.expires,
                revoked: false,
            },
        );
    }
    Ok(entries.into_values().collect())
}

async fn removals(runtime: &EndpointRuntime, entries: &mut [Observed]) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let client = runtime.sequencer().await?;
    for group in entries.chunk_by_mut(|a, b| a.message.space == b.message.space) {
        let space = group[0].message.space;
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
            }
        }
    }
    Ok(())
}
