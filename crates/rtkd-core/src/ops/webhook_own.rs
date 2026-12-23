//! The registrant's side of ping, egress and ingest webhooks (PRD §17.3 "Registration rights",
//! "Origin challenge", "Key rotation"). A ping is delivered by the broker, which holds its sink;
//! egress and ingest are served by this endpoint (`crate::webhooks`), and the broker learns only
//! that they exist.
use super::super::*;
use super::Observed;
use crate::webhooks::{
    self, Egress, Hook, JobState, Key,
    ingest::{Ingest, Provider, ProviderKey, ProviderKeyKind},
};
use rtk_api::dto::{
    ExternalEffectScope, IngestPlacement, WebhookChallenge, WebhookKind, WebhookPublicKey,
    WebhookRegisterRequest, WebhookRotateRequest, WebhookSigning, WebhookStance, WebhookState,
    WebhookUndelivered, WebhookUndeliveredState, WebhookView,
};
use rtk_broker::wire::{PingHook, PingHookAction, PingHookStatus, WebhookDeclare, WebhookRemove};
use rtk_proto::{ControlPayload, Payload};
use rtk_sdk::{BrokerClient, Compose};
use rtk_types::{Generation, ProposalId, RegistrationId, SpaceId, Timestamp};
use rtk_webhooks::{
    SigningMode,
    records::Declared,
    registration::{Config, EffectScope, Kind, Registration, RegistrationChecks, Stance, State},
};
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(30);

fn state(state: State) -> WebhookState {
    match state {
        State::Proposed => WebhookState::Proposed,
        State::PendingChallenge => WebhookState::PendingChallenge,
        State::Verified => WebhookState::Verified,
        State::Lapsed => WebhookState::Lapsed,
        State::Removed => WebhookState::Removed,
    }
}
fn public(key: [u8; 32]) -> WebhookPublicKey {
    WebhookPublicKey::Ed25519 { hex: key }
}

pub(super) async fn fill(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    entry: &mut Observed,
) -> Result<()> {
    let id = entry.view.registration;
    match webhooks::load(&context.state_dir, id)? {
        Some(Hook::Egress(hook)) => {
            let now = runtime.endpoint().now();
            let view = &mut entry.view;
            view.generation = hook
                .keys
                .first()
                .map_or(Generation(1), |key| key.generation);
            view.signing_keys = hook.keys.iter().map(|key| public(key.public)).collect();
            view.undelivered = hook
                .jobs
                .iter()
                .map(|job| {
                    WebhookUndelivered {
                        event: job.event.as_str().to_owned(),
                        message: Some(job.message),
                        state: match job.state {
                            JobState::Waiting => WebhookUndeliveredState::Retrying,
                            JobState::Unknown => WebhookUndeliveredState::OutcomeUnknown,
                            JobState::Rejected => WebhookUndeliveredState::Rejected,
                            JobState::Skipped => WebhookUndeliveredState::Skipped,
                            JobState::Dead => WebhookUndeliveredState::DeadLettered,
                        },
                        reason: job.reason.clone(),
                        // A reconciler names the effect by the request that carried it.
                        request: (job.state == JobState::Unknown)
                            .then(|| job.request.map(|(request, _)| request))
                            .flatten(),
                        at: job.at,
                    }
                })
                .collect();
            if !entry.revoked {
                entry.view.state = state(hook.registration.state(now));
                entry.view.challenge =
                    hook.registration
                        .pending_challenge(now)
                        .map(|challenge| WebhookChallenge {
                            url: challenge.url(),
                            token: challenge.token().to_owned(),
                        });
            }
        }
        Some(Hook::Ingest(ingest)) => {
            let now = runtime.endpoint().now();
            entry.view.callback_url = Some(ingest.registration(now)?.url());
            entry.view.signing_keys = ingest
                .keys
                .iter()
                .filter_map(|key| match key.key {
                    ProviderKeyKind::Ed25519(key) => Some(public(key)),
                    ProviderKeyKind::Secret(_) => None,
                })
                .collect();
            if !entry.revoked {
                // Nothing proves an ingest URL but the provider's own signature on each event.
                entry.view.state = if now < ingest.expires {
                    WebhookState::Verified
                } else {
                    WebhookState::Removed
                };
            }
        }
        // A ping registration is the broker's to describe, to its registrant alone.
        None if entry.view.kind == WebhookKind::Ping
            && entry.view.sink_url.is_some()
            && !entry.revoked =>
        {
            let client = runtime.sequencer().await?;
            let status = ping(&client, entry.view.space, PingHookAction::Inspect(id)).await?;
            described(&mut entry.view, status);
        }
        None => {}
    }
    Ok(())
}
fn described(view: &mut WebhookView, status: PingHookStatus) {
    view.generation = status.generation;
    view.state = state(status.state);
    view.internal_exception = status.internal_exception;
    view.challenge = status.challenge.map(|challenge| WebhookChallenge {
        url: challenge.url,
        token: challenge.token,
    });
    view.signing_keys = status.keys.into_iter().map(public).collect();
    view.undelivered = status
        .dead
        .into_iter()
        .map(|dead| WebhookUndelivered {
            event: dead.event.as_str().to_owned(),
            message: None,
            state: WebhookUndeliveredState::DeadLettered,
            reason: None,
            request: None,
            at: dead.at,
        })
        .collect();
}
async fn ping(
    client: &BrokerClient,
    space: SpaceId,
    action: PingHookAction,
) -> Result<PingHookStatus> {
    client
        .request(&PingHook { space, action }, WAIT)
        .await
        .map_err(domain)
}

pub(super) async fn register(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: WebhookRegisterRequest,
) -> Result<Value> {
    if input.signing == WebhookSigning::CompatHmac {
        // A shared key may be used only inside a custodian (§17.3), and no reviewed adapter signs
        // a whole event with one yet.
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no custodian adapter signs a complete event with a shared secret; use ed25519"),
        );
    }
    match input.kind {
        WebhookKind::Ping => register_ping(operation, context, runtime, input).await,
        WebhookKind::Egress => register_egress(operation, context, runtime, input).await,
        WebhookKind::Ingest => register_ingest(operation, context, runtime, input).await,
        WebhookKind::MemberDelivery => Err(Error::malformed("webhook kind")),
    }
}

fn fresh() -> RegistrationId {
    let mut bytes = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    RegistrationId::from_bytes(bytes)
}
fn sink(input: &WebhookRegisterRequest) -> Result<String> {
    input
        .sink_url
        .clone()
        .ok_or_else(|| Error::malformed("webhook sink URL"))
}
fn expiry(input: &WebhookRegisterRequest, now: Timestamp) -> Result<Timestamp> {
    let expires = input
        .expiry
        .unwrap_or_else(|| now.saturating_add(rtk_types::DurationMs::from_days(30)));
    if expires <= now {
        return Err(Error::refused(Outcome::PolicyDenied, "webhook expiry"));
    }
    Ok(expires)
}
fn scope(scope: &ExternalEffectScope) -> EffectScope {
    match scope {
        ExternalEffectScope::Notify => EffectScope::Notify,
        ExternalEffectScope::Page => EffectScope::Page,
        ExternalEffectScope::Deploy => EffectScope::Deploy,
        ExternalEffectScope::Billing => EffectScope::Billing,
        ExternalEffectScope::Unknown => EffectScope::Unknown,
    }
}
fn stance(stance: &WebhookStance) -> Stance {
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
/// The registration as its registrant's endpoint and every reader of its declaration know it.
fn config(
    runtime: &EndpointRuntime,
    input: &WebhookRegisterRequest,
    id: RegistrationId,
    kind: Kind,
    sink_url: String,
    now: Timestamp,
) -> Result<Config> {
    Ok(Config {
        id,
        kind,
        registrant: runtime.principal(),
        device: runtime.endpoint().device(),
        space: input.space,
        space_handle: id.to_string(),
        sink_url,
        sink_generation: Generation(1),
        capability: rtk_proto::CapabilityRef(Vec::new()),
        scope: scope(&input.scope),
        stance: stance(&input.stance),
        selector: input.selector.clone().unwrap_or_else(|| "all".into()),
        expires: expiry(input, now)?,
        signing_mode: SigningMode::Ed25519,
    })
}

/// Publishes a declaration as the sealed control every member sees, and removals through the
/// broker's authority journal.
struct Publisher<'a> {
    runtime: &'a EndpointRuntime,
    client: &'a BrokerClient,
    space: SpaceId,
}
impl Publisher<'_> {
    async fn announce(&self, control: ControlPayload) -> Result<()> {
        let endpoint = self.runtime.endpoint();
        let info = endpoint.space_info(self.space).await.map_err(domain)?;
        let sent = endpoint
            .send(Compose::new(
                self.space,
                info.main_thread,
                Payload::Control(control),
            ))
            .await
            .map_err(domain)?;
        self.client
            .wait_accepted(sent, WAIT)
            .await
            .map(drop)
            .map_err(domain)
    }
    async fn withdraw(&self, registration: RegistrationId) -> Result<()> {
        let _: rtk_broker::wire::WebhookRemoved = self
            .client
            .request(
                &WebhookRemove {
                    space: self.space,
                    registration,
                },
                WAIT,
            )
            .await
            .map_err(domain)?;
        Ok(())
    }
}
fn control(declared: &Declared) -> Result<ControlPayload> {
    Ok(ControlPayload::Domain {
        name: "webhook-declared".into(),
        body: rtk_codec::to_vec(declared).map_err(domain)?,
    })
}
impl rtk_webhooks::registration::RegistrationJournal for Publisher<'_> {
    async fn declare(&self, declaration: &ControlPayload) -> rtk_webhooks::Result<()> {
        self.announce(declaration.clone())
            .await
            .map_err(|error| rtk_webhooks::Error::new(error.outcome(), "webhook declaration"))
    }
    async fn remove(&self, event: &rtk_proto::AuthorityEvent) -> rtk_webhooks::Result<()> {
        let refused = |outcome| rtk_webhooks::Error::new(outcome, "webhook removal");
        let rtk_proto::AuthorityEvent::RegistrationRemoved { registration, .. } = event else {
            return Err(refused(Outcome::Malformed));
        };
        self.withdraw(*registration)
            .await
            .map_err(|error| refused(error.outcome()))
    }
}

async fn register_ping(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: WebhookRegisterRequest,
) -> Result<Value> {
    // A ping carries nothing to select, encrypt or approve, and says the same thing twice
    // harmlessly.
    if input.stance != WebhookStance::DuplicateTolerant
        || input.scope != ExternalEffectScope::Notify
        || input
            .selector
            .as_deref()
            .is_some_and(|value| value != "all")
        || input.approval.is_some()
        || input.age_recipient.is_some()
        || input.ingest.is_some()
        || input.device.is_some()
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a ping is a duplicate-tolerant notify webhook for all activity",
        ));
    }
    let client = runtime.sequencer().await?;
    let id = fresh();
    let now = runtime.endpoint().now();
    let config = config(runtime, &input, id, Kind::Ping, sink(&input)?, now)?;
    let status = ping(
        &client,
        input.space,
        PingHookAction::Declare {
            registration: id,
            sink_url: config.sink_url.clone(),
            expires: config.expires,
        },
    )
    .await?;
    let publisher = Publisher {
        runtime,
        client: &client,
        space: input.space,
    };
    let declared = Declared {
        registration: config,
        approval_text: "Tells its sink that something happened in this space, when, and a cursor; never what. A sink's own retention cannot be controlled.".into(),
        internal_exception: status.internal_exception.clone(),
    };
    // Nothing is delivered to a sink the space has not been told of.
    if let Err(error) = publisher.announce(control(&declared)?).await {
        publisher.withdraw(id).await?;
        return Err(error);
    }
    let entry = super::get(context, id).await?;
    crate::api::completed(operation, entry.view)
}

async fn register_egress(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: WebhookRegisterRequest,
) -> Result<Value> {
    if input.ingest.is_some() || input.device.is_some() {
        return Err(Error::malformed("egress webhook"));
    }
    let endpoint = runtime.endpoint();
    let client = runtime.sequencer().await?;
    let Some(proposal) = input.approval else {
        let now = endpoint.now();
        let id = fresh();
        let config = config(runtime, &input, id, Kind::Egress, sink(&input)?, now)?;
        let _: webhooks::Selector = config.selector.parse()?;
        if let Some(recipient) = &input.age_recipient {
            rtk_webhooks::event::recipient(recipient).map_err(domain)?;
        }
        let rights = endpoint
            .authority_view(input.space, runtime.principal())
            .await
            .map_err(domain)?
            .rights;
        let scoped = config
            .scope
            .required_right()
            .is_none_or(|right| webhooks::holds(&rights, right));
        // Everything but the approval is decided before the space is asked for one.
        let registration = Registration::propose(
            config,
            RegistrationChecks {
                right: Ok(()),
                space_allows: Ok(()),
                standing_approval: Ok(()),
                scope_right_and_approval: scoped.then_some(()).ok_or(Outcome::PolicyDenied),
                own_device: true,
            },
            &webhooks::network(context)?,
            now,
        )
        .await
        .map_err(domain)?;
        let config = registration.config();
        let approval = rtk_sdk::EgressWebhook {
            registration: id,
            registrant: config.registrant,
            selector: config.selector.clone(),
            statement: registration.approval_text().map_err(domain)?,
            digest: rtk_crypto::sha256(
                &rtk_codec::to_vec(&(config, &input.age_recipient)).map_err(domain)?,
            ),
            reach_bound: webhooks::REACH,
            expires: config.expires,
        };
        let request = endpoint
            .egress_webhook_request(input.space, &approval)
            .await
            .map_err(domain)?;
        // The space's approvers see the ask; the registrant's own human confirms the intent, which
        // counts toward nothing (PRD §6.9: a requester never approves its own request).
        let ask = endpoint
            .request_approval(request.clone())
            .await
            .map_err(domain)?;
        client.wait_accepted(ask, WAIT).await.map_err(domain)?;
        let proposal = match endpoint
            .approve(
                request,
                rtk_proto::ApprovalDecision::Approve,
                now.saturating_add(rtk_types::DurationMs::from_mins(10)),
            )
            .await
        {
            Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => proposal,
            Err(error) => return Err(domain(error)),
            Ok(_) => {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "an egress webhook is approved in a ceremony",
                ));
            }
        };
        webhooks::store(
            &context.state_dir,
            &Egress {
                registration,
                approval,
                proposal,
                declared: false,
                removed: false,
                keys: Vec::new(),
                age_recipient: input.age_recipient,
                cursor: rtk_types::Seq(0),
                spent: 0,
                jobs: Vec::new(),
            },
        )?;
        return crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(rtk_webhooks::registration::RETENTION_NOTICE),
        );
    };
    let id = proposed(context, proposal)?;
    let _guard = webhooks::exclusive(&context.state_dir, id).await;
    let Some(Hook::Egress(mut hook)) = webhooks::load(&context.state_dir, id)? else {
        return Err(Error::refused(Outcome::NotFound, "webhook approval"));
    };
    // The approval is for exactly what was rendered, and this call asks for nothing else.
    let asked = config(
        runtime,
        &WebhookRegisterRequest {
            expiry: Some(hook.registration.config().expires),
            ..input.clone()
        },
        id,
        Kind::Egress,
        sink(&input)?,
        endpoint.now(),
    )?;
    let held = hook.registration.config();
    if input.expiry.is_some_and(|expires| expires != held.expires)
        || asked.space != held.space
        || asked.sink_url != held.sink_url
        || asked.selector != held.selector
        || asked.scope != held.scope
        || (asked.stance != held.stance && held.stance != Stance::AtMostOnce)
        || input.age_recipient != hook.age_recipient
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the approval is for another webhook",
        ));
    }
    if !hook.declared {
        let standing = match endpoint
            .egress_webhook_approval(input.space, &hook.approval)
            .await
        {
            Ok(standing) => standing,
            // The space's approvers have not all decided, or not on a separated channel: the
            // same proposal stays open for them.
            Err(rtk_sdk::SdkError::Outcome(
                outcome @ (Outcome::CeremonyRequired | Outcome::SeparationRequired),
            )) => {
                return crate::api::reported(
                    operation,
                    outcome,
                    Some(proposal),
                    Some(rtk_webhooks::registration::RETENTION_NOTICE),
                );
            }
            Err(error) => return Err(domain(error)),
        };
        endpoint
            .consume_egress_webhook_approval(input.space, &hook.approval, &standing)
            .await
            .map_err(domain)?;
        declare(&client, input.space, id, false).await?;
        if hook.keys.is_empty() {
            hook.keys = vec![Key::generate(runtime, id, Generation(1)).await?];
        }
        let publisher = Publisher {
            runtime,
            client: &client,
            space: input.space,
        };
        hook.registration
            .publish(&publisher, endpoint.now())
            .await
            .map_err(domain)?;
        // The endpoint becomes a declared plaintext recipient of the space (§7.5).
        let destination = endpoint
            .publish_bridge_destination(
                input.space,
                webhooks::destination(&hook.registration)?,
                false,
            )
            .await
            .map_err(domain)?;
        client
            .wait_accepted(destination, WAIT)
            .await
            .map_err(domain)?;
        webhooks::challenge(runtime, &mut hook.registration, endpoint.now())?;
        // Only what is said from here on was approved to leave.
        let mut cursor = hook.cursor;
        loop {
            let rows = endpoint
                .deliverable_after(input.space, cursor, 256)
                .await
                .map_err(domain)?;
            match rows.last() {
                Some(row) => cursor = row.message.seq,
                None => break,
            }
        }
        hook.cursor = cursor;
        hook.declared = true;
        webhooks::store(&context.state_dir, &hook)?;
    }
    let entry = super::get(context, id).await?;
    crate::api::completed(operation, entry.view)
}
/// The registration waiting for the decision `proposal` asks for.
fn proposed(context: &DispatchContext, proposal: ProposalId) -> Result<RegistrationId> {
    for id in webhooks::registrations(&context.state_dir)? {
        if let Some(Hook::Egress(hook)) = webhooks::load(&context.state_dir, id)?
            && hook.proposal == proposal
        {
            return Ok(id);
        }
    }
    Err(Error::refused(Outcome::NotFound, "webhook approval"))
}
async fn declare(
    client: &BrokerClient,
    space: SpaceId,
    registration: RegistrationId,
    ingest: bool,
) -> Result<()> {
    let _: rtk_broker::wire::AuthorityAck = client
        .request(
            &WebhookDeclare {
                space,
                registration,
                ingest,
            },
            WAIT,
        )
        .await
        .map_err(domain)?;
    Ok(())
}

async fn register_ingest(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: WebhookRegisterRequest,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let profile = input
        .ingest
        .clone()
        .ok_or_else(|| Error::malformed("ingest profile"))?;
    // The callback names the registration and nothing else: a secret in a URL is refused, as is
    // any other part of a request that sends something out.
    if input.sink_url.is_some()
        || input.selector.is_some()
        || input.approval.is_some()
        || input.age_recipient.is_some()
        || input.device.is_some()
    {
        return Err(Error::refused(Outcome::PolicyDenied, "ingest webhook"));
    }
    if profile.placement == IngestPlacement::I2 {
        let info = endpoint.space_info(input.space).await.map_err(domain)?;
        if info.label == rtk_types::ConfidentialityLabel::HostConfidential {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "PC-75: a host-confidential space takes no host-terminated ingest",
            ));
        }
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("host-terminated ingest (I-2) is not in this build; use I-1"),
        );
    }
    let Some(provider) = Provider::from_capability(profile.profile.as_str()) else {
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no reviewed record of this sender (PRD §25 E4)"),
        );
    };
    let Some(listener) = context.config.webhooks()?.ingest else {
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("this daemon has no [webhooks.ingest] listener on a name its member controls"),
        );
    };
    let origin = rtk_net::Destination::parse(&listener.origin).map_err(domain)?;
    if origin.host() != profile.domain {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the domain is not the one this daemon's listener serves",
        ));
    }
    // The host could obtain a certificate for a name of its own (§17.3 I-1).
    let (broker, _, _) = runtime.broker_http_parameters().await?;
    if rtk_net::Destination::parse(&broker).is_ok_and(|broker| broker.host() == origin.host()) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "I-1 needs a name that is not the broker's",
        ));
    }
    let key = provider_key(context, provider, profile.key, profile.verification_handle)?;
    let now = endpoint.now();
    let id = fresh();
    let ingest = Ingest {
        id,
        registrant: runtime.principal(),
        device: endpoint.device(),
        space: input.space,
        provider,
        origin: listener.origin,
        keys: vec![ProviderKey { key, retired: None }],
        expires: expiry(&input, now)?,
        removed: false,
    };
    let verifier = ingest.registration(now)?;
    let client = runtime.sequencer().await?;
    declare(&client, input.space, id, true).await?;
    let info = endpoint.space_info(input.space).await.map_err(domain)?;
    endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration: id,
            space: input.space,
            thread: info.main_thread,
            verifier: runtime.bridge_signer()?.verifying_key(),
            source: ingest.source(),
            host_operated: false,
        })
        .await
        .map_err(domain)?;
    let mut declared = config(runtime, &input, id, Kind::Ingest, verifier.url(), now)?;
    declared.scope = EffectScope::Notify;
    declared.stance = Stance::AtMostOnce;
    Publisher {
        runtime,
        client: &client,
        space: input.space,
    }
    .announce(control(&Declared {
        registration: declared,
        approval_text: verifier.declaration_text(),
        internal_exception: None,
    })?)
    .await?;
    webhooks::save(&context.state_dir, id, &Hook::Ingest(Box::new(ingest)))?;
    let entry = super::get(context, id).await?;
    crate::api::completed(operation, entry.view)
}
/// What the provider's signature is judged with: its public key, or a handle whose secret only
/// the custodian sees.
fn provider_key(
    context: &DispatchContext,
    provider: Provider,
    key: Option<WebhookPublicKey>,
    handle: Option<rtk_types::SecretHandleId>,
) -> Result<ProviderKeyKind> {
    match (provider.shares_secret(), key, handle) {
        (false, Some(WebhookPublicKey::Ed25519 { hex }), None) => {
            rtk_webhooks::Ed25519VerifyingKey::from_bytes(&hex).map_err(domain)?;
            Ok(ProviderKeyKind::Ed25519(hex))
        }
        (true, None, Some(handle)) => {
            // The credential must be one this endpoint may use to verify, before anyone is told
            // where to send events.
            let record = crate::secret_state::load(&context.state_dir, handle)?;
            crate::notify_worker::profile(&record, "verify")?;
            Ok(ProviderKeyKind::Secret(handle))
        }
        (false, ..) => Err(Error::malformed("this provider signs with a public key")),
        (true, ..) => Err(Error::malformed(
            "this provider shares a secret, named by its custodian handle",
        )),
    }
}

pub(super) async fn verify(context: &DispatchContext, entry: Observed) -> Result<WebhookView> {
    let runtime = context.endpoint()?;
    let id = entry.view.registration;
    match webhooks::load(&context.state_dir, id)? {
        Some(Hook::Egress(_)) => {
            let _guard = webhooks::exclusive(&context.state_dir, id).await;
            let Some(Hook::Egress(mut hook)) = webhooks::load(&context.state_dir, id)? else {
                return Err(Error::refused(Outcome::NotFound, "egress webhook"));
            };
            let now = runtime.endpoint().now();
            if hook.registration.pending_challenge(now).is_some() {
                hook.registration
                    .verify_challenge(
                        &webhooks::network(context)?,
                        &webhooks::single_worker()?,
                        &webhooks::EndpointClock(runtime.endpoint()),
                    )
                    .await
                    .map_err(domain)?;
            } else if hook.registration.challenge_due(now) {
                webhooks::challenge(&runtime, &mut hook.registration, now)?;
            }
            webhooks::store(&context.state_dir, &hook)?;
        }
        Some(Hook::Ingest(_)) => {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "an ingest webhook has no sink to verify",
            ));
        }
        None if entry.view.kind == WebhookKind::Ping && entry.view.sink_url.is_some() => {
            let client = runtime.sequencer().await?;
            ping(&client, entry.view.space, PingHookAction::Verify(id)).await?;
        }
        None => return Err(Error::refused(Outcome::NotFound, "webhook registration")),
    }
    Ok(super::get(context, id).await?.view)
}

pub(super) async fn rotate(
    context: &DispatchContext,
    entry: Observed,
    input: WebhookRotateRequest,
) -> Result<WebhookView> {
    let runtime = context.endpoint()?;
    let id = entry.view.registration;
    let now = runtime.endpoint().now();
    let generated = || {
        if input.key.is_some() || input.signing_handle.is_some() {
            Err(Error::malformed(
                "a signing key is generated where it signs, never supplied",
            ))
        } else {
            Ok(())
        }
    };
    match webhooks::load(&context.state_dir, id)? {
        Some(Hook::Egress(_)) => {
            generated()?;
            let _guard = webhooks::exclusive(&context.state_dir, id).await;
            let Some(Hook::Egress(mut hook)) = webhooks::load(&context.state_dir, id)? else {
                return Err(Error::refused(Outcome::NotFound, "egress webhook"));
            };
            if hook.keys.len() >= rtk_webhooks::signing::MAX_SIGNATURE_ENTRIES {
                return Err(Error::refused(Outcome::Overloaded, "webhook keys retiring"));
            }
            let current = hook
                .keys
                .first_mut()
                .ok_or_else(|| Error::malformed("webhook signing key"))?;
            current.retired = Some(now);
            let next = Generation(current.generation.0 + 1);
            hook.keys
                .insert(0, Key::generate(&runtime, id, next).await?);
            hook.registration.signing_key_rotated();
            webhooks::challenge(&runtime, &mut hook.registration, now)?;
            webhooks::store(&context.state_dir, &hook)?;
        }
        Some(Hook::Ingest(_)) => {
            let _guard = webhooks::exclusive(&context.state_dir, id).await;
            let Some(Hook::Ingest(mut ingest)) = webhooks::load(&context.state_dir, id)? else {
                return Err(Error::refused(Outcome::NotFound, "ingest webhook"));
            };
            let key = provider_key(context, ingest.provider, input.key, input.signing_handle)?;
            if ingest.keys.iter().any(|held| held.key == key) {
                return Err(Error::refused(Outcome::CasConflict, "provider key"));
            }
            ingest.keys.retain(|held| {
                held.retired.is_none_or(|retired| {
                    now < retired.saturating_add(rtk_types::defaults::RETRY_HORIZON)
                })
            });
            if ingest.keys.len() >= 8 {
                return Err(Error::refused(
                    Outcome::Overloaded,
                    "provider keys retiring",
                ));
            }
            for held in &mut ingest.keys {
                held.retired.get_or_insert(now);
            }
            ingest.keys.insert(0, ProviderKey { key, retired: None });
            webhooks::save(&context.state_dir, id, &Hook::Ingest(ingest))?;
        }
        None if entry.view.kind == WebhookKind::Ping && entry.view.sink_url.is_some() => {
            generated()?;
            let client = runtime.sequencer().await?;
            ping(&client, entry.view.space, PingHookAction::Rotate(id)).await?;
        }
        None => return Err(Error::refused(Outcome::NotFound, "webhook registration")),
    }
    Ok(super::get(context, id).await?.view)
}

/// Let go of a registration the journal has just ended.
pub(super) async fn retired(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    client: &BrokerClient,
    id: RegistrationId,
) -> Result<()> {
    let _guard = webhooks::exclusive(&context.state_dir, id).await;
    match webhooks::load(&context.state_dir, id)? {
        Some(Hook::Egress(hook)) if !hook.removed => {
            webhooks::retire(context, runtime, client, *hook).await
        }
        Some(Hook::Ingest(mut ingest)) if !ingest.removed => {
            ingest.removed = true;
            webhooks::save(&context.state_dir, id, &Hook::Ingest(ingest))
        }
        _ => Ok(()),
    }
}
