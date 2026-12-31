//! The registrant's side of ping, egress and ingest webhooks (PRD §17.3 "Registration rights",
//! "Origin challenge", "Key rotation"). A ping is delivered by the broker, which holds its sink;
//! egress and ingest are served by this endpoint (`crate::webhooks`), and the broker learns only
//! that they exist.
use super::super::*;
use super::Observed;
use crate::webhooks::{
    self, Egress, Hook, JobState, Key,
    ingest::{Ingest, ProviderKey, ProviderKeyKind},
};
use rtk_api::dto::{
    ExternalEffectScope, IngestPlacement, PingField, WebhookChallenge, WebhookKind,
    WebhookPublicKey, WebhookRegisterRequest, WebhookRotateRequest, WebhookSenderProfile,
    WebhookSigning, WebhookStance, WebhookState, WebhookUndelivered, WebhookUndeliveredState,
    WebhookView,
};
use rtk_broker::wire::{
    IngestHook, IngestHookAction, IngestHookStatus, PingHook, PingHookAction, PingHookStatus,
    WebhookDeclare, WebhookRemove,
};
use rtk_proto::{ControlPayload, Payload};
use rtk_sdk::{BrokerClient, Compose};
use rtk_types::{Generation, ProposalId, RegistrationId, SpaceId, Timestamp};
use rtk_webhooks::{
    SigningMode,
    ingest::Sender,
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
fn published(sender: WebhookSenderProfile) -> rtk_webhooks::ingest::Published {
    let WebhookPublicKey::Ed25519 { hex: signer } = sender.signer;
    rtk_webhooks::ingest::Published {
        signed: sender.signed,
        signer,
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
            entry.deliveries = hook
                .delivered
                .iter()
                .map(|(at, _, _)| super::super::diagnostics::delivered(*at))
                .collect();
            let view = &mut entry.view;
            view.possible_duplicates = hook
                .delivered
                .iter()
                .filter(|(_, _, count)| *count > 0)
                .map(|(_, id, count)| (id.as_str().to_owned(), *count))
                .collect();
            view.generation = hook
                .keys
                .first()
                .map_or(Generation(1), |key| key.generation);
            view.signing_keys = hook
                .keys
                .iter()
                .filter_map(Key::public)
                .map(public)
                .collect();
            view.sender_profile =
                hook.sender_profile(runtime.bridge_signer()?.as_ref())?
                    .map(|published| WebhookSenderProfile {
                        signed: published.signed,
                        signer: public(published.signer),
                    });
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
            entry.view.callback_url = Some(ingest.callback(
                &runtime.endpoint().security_bounds().await.map_err(domain)?,
                now,
            )?);
            entry.view.generation = ingest.generation;
            entry.view.signing_keys = ingest
                .keys
                .iter()
                .filter_map(|key| match key.key {
                    ProviderKeyKind::Ed25519(key) => Some(public(key)),
                    ProviderKeyKind::Secret(_) | ProviderKeyKind::Host => None,
                })
                .collect();
            entry.view.undelivered = ingest
                .dropped
                .iter()
                .map(|(event, reason, at)| WebhookUndelivered {
                    event: event.clone(),
                    message: None,
                    state: WebhookUndeliveredState::Skipped,
                    reason: Some(reason.clone()),
                    request: None,
                    at: *at,
                })
                .collect();
            if !entry.revoked {
                // Nothing proves an ingest URL but the provider's own signature on each event.
                let right = [rtk_webhooks::registration::Kind::Ingest.right()];
                entry.view.state = if now >= ingest.expires {
                    WebhookState::Removed
                } else if webhooks::authorized(runtime, ingest.space, right)
                    .await
                    .is_ok()
                {
                    WebhookState::Verified
                } else {
                    // Its registrant's right is gone, or cannot be shown to hold now, and nothing
                    // is taken in meanwhile.
                    WebhookState::Lapsed
                };
            }
        }
        // A ping registration is the broker's to describe, to its registrant alone.
        None if entry.view.kind == WebhookKind::Ping
            && entry.view.sink_url.is_some()
            && !entry.revoked =>
        {
            let client = runtime.sequencer_for(entry.view.space).await?;
            let status = ping(&client, entry.view.space, PingHookAction::Inspect(id)).await?;
            entry.view.last_ping_possible_duplicates =
                status
                    .last_delivery
                    .as_ref()
                    .and_then(|signed| match signed.statement.subject() {
                        rtk_proto::ReceiptSubject::Ping {
                            possible_duplicates,
                            ..
                        } => *possible_duplicates,
                        _ => None,
                    });
            entry.view.last_ping_delivery = status
                .last_delivery
                .as_ref()
                .map(rtk_api::dto::Rce::new)
                .transpose()
                .map_err(domain)?;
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
    view.secret = status.secret;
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
    if !input.include.is_empty() && input.kind != WebhookKind::Ping
        || input.signing_handle.is_some() && input.kind != WebhookKind::Egress
        || input.signing != WebhookSigning::Ed25519 && input.kind == WebhookKind::Ingest
        || (input.operator.is_some() || input.infrastructure.is_some())
            && input.kind != WebhookKind::Egress
    {
        return Err(Error::malformed("webhook kind and options"));
    }
    // Asked before anything of a registration exists, whatever its kind (§17.3).
    if !runtime
        .endpoint()
        .webhooks_allowed(input.space)
        .await
        .map_err(domain)?
    {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "the space's policy allows no webhooks",
        ));
    }
    // Serialize admission through the durable registration write. Pending
    // approvals also consume a slot, so an offline approver cannot fill the disk.
    let _admission = if (input.kind == WebhookKind::Egress && input.approval.is_none())
        || input.kind == WebhookKind::Ingest
    {
        let guard = runtime.webhook_admission.lock().await;
        let now = runtime.endpoint().now();
        let mut live = 0;
        for id in webhooks::registrations(&context.state_dir)? {
            let counts = match webhooks::load(&context.state_dir, id)? {
                Some(Hook::Egress(h)) => {
                    !h.removed
                        && h.registration.config().expires > now
                        && h.registration.config().registrant == runtime.principal()
                }
                Some(Hook::Ingest(h)) => {
                    !h.removed && h.expires > now && h.registrant == runtime.principal()
                }
                None => false,
            };
            if counts {
                live += 1;
            }
            if live >= 16 {
                return Err(Error::refused(
                    Outcome::Overloaded,
                    "webhook registration quota",
                ));
            }
        }
        Some(guard)
    } else {
        None
    };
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
/// 128 random bits, as a segment of a URL.
fn secret_address() -> String {
    let mut bytes = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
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
/// The registration as its registrant's endpoint and every reader of its declaration know it.
fn config(
    runtime: &EndpointRuntime,
    input: &WebhookRegisterRequest,
    id: RegistrationId,
    kind: Kind,
    sink_url: String,
    now: Timestamp,
) -> Result<Config> {
    let party = |name: &Option<String>| -> Result<Option<rtk_types::OperatingParty>> {
        name.as_deref()
            .map(|name| {
                name.parse()
                    .map_err(|_| Error::malformed("the operator or infrastructure of a sink"))
            })
            .transpose()
    };
    Ok(Config {
        operator: party(&input.operator)?,
        infrastructure: party(&input.infrastructure)?,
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
        stance: super::stance(&input.stance),
        selector: input.selector.clone().unwrap_or_else(|| "all".into()),
        expires: expiry(input, now)?,
        signing_mode: match input.signing {
            WebhookSigning::Ed25519 => SigningMode::Ed25519,
            WebhookSigning::CompatHmac => SigningMode::CompatHmac,
        },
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
    let client = runtime.sequencer_for(input.space).await?;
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
            signing: config.signing_mode,
            kind: input.include.contains(&PingField::Kind),
            wake_granted: input.include.contains(&PingField::WakeGranted),
        },
    )
    .await?;
    let publisher = Publisher {
        runtime,
        client: &client,
        space: input.space,
    };
    let declared = Declared {
        approval_text: format!(
            "Tells its sink that something happened in this space, when, and a cursor{}{}; never what. Signing: {}. {} {}",
            if input.include.contains(&PingField::Kind) {
                ", what kind of message it was"
            } else {
                ""
            },
            if input.include.contains(&PingField::WakeGranted) {
                ", the wake level it was granted"
            } else {
                ""
            },
            config.signing_mode.label(),
            rtk_webhooks::registration::PING_NOTICE,
            rtk_webhooks::registration::RETENTION_NOTICE,
        ),
        registration: config,
        internal_exception: status.internal_exception,
    };
    // Nothing is delivered to a sink the space has not been told of.
    if let Err(error) = publisher.announce(control(&declared)?).await {
        publisher.withdraw(id).await?;
        return Err(error);
    }
    let mut entry = super::get(context, id).await?;
    entry.view.secret = status.secret;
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
    let client = runtime.sequencer_for(input.space).await?;
    // One's own approval of what one registers never counts, nor an agent's (PRD §6.9).
    let approvable = endpoint
        .people_can_approve(input.space, vec![runtime.principal()])
        .await
        .map_err(domain)?;
    let unapprovable = || {
        crate::api::reported(
            operation,
            Outcome::PolicyDenied,
            None,
            Some(super::NO_PERSON_APPROVES),
        )
    };
    let Some(proposal) = input.approval else {
        let now = endpoint.now();
        let id = fresh();
        let config = config(runtime, &input, id, Kind::Egress, sink(&input)?, now)?;
        let _: rtk_webhooks::selector::Selector = config.selector.parse().map_err(domain)?;
        // The host may be the one that runs it, by what its own statement says it operates, and
        // then the space's rules decide (§3.4, §3.5).
        runtime.refresh_operator_labels(config.space).await?;
        endpoint
            .host_disclosure(config.space, config.placement())
            .await
            .map_err(domain)?;
        match (config.signing_mode, input.signing_handle) {
            (SigningMode::Ed25519, None) => {}
            (SigningMode::CompatHmac, Some(handle)) => {
                webhooks::shared_secret(context, &config, handle).await?;
            }
            _ => {
                return Err(Error::malformed(
                    "compat-hmac, and only it, signs with a secret in custody",
                ));
            }
        }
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
                // Asked above.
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
        // Last: whoever cannot register for another reason need not look for an approver.
        if !approvable {
            return unapprovable();
        }
        let approval = rtk_sdk::EgressWebhook {
            config: registration.config().clone(),
            age_recipient: input.age_recipient.clone(),
            reach_bound: webhooks::REACH,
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
                signing_handle: input.signing_handle,
                age_recipient: input.age_recipient,
                cursor: rtk_types::Seq(0),
                spent: 0,
                jobs: Vec::new(),
                delivered: Vec::new(),
                authored: Vec::new(),
                told: Default::default(),
            },
        )?;
        return crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(&format!(
                "{} A different human with approval:sign must inspect rtk approval list and confirm on their own device. Repeat rtk webhook register with approval set to this proposal ID.",
                rtk_webhooks::registration::RETENTION_NOTICE
            )),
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
        || asked
            .stance
            .qualified(hook.registration.operational_defaults())
            != held.stance
        || input.age_recipient != hook.age_recipient
        || asked.signing_mode != held.signing_mode
        || asked.operator != held.operator
        || asked.infrastructure != held.infrastructure
        || input.signing_handle != hook.signing_handle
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
            Err(rtk_sdk::SdkError::Outcome(
                Outcome::CeremonyRequired | Outcome::SeparationRequired | Outcome::PolicyDenied,
            )) if !approvable => return unapprovable(),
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
            hook.keys = vec![
                Key::next(
                    context,
                    runtime,
                    hook.registration.config(),
                    Generation(1),
                    hook.signing_handle,
                )
                .await?,
            ];
        }
        let publisher = Publisher {
            runtime,
            client: &client,
            space: input.space,
        };
        // Read first: whoever joins while it goes out is told again.
        hook.told = endpoint.member_devices(input.space).await.map_err(domain)?;
        hook.registration
            .publish(&publisher, endpoint.now())
            .await
            .map_err(domain)?;
        // The endpoint becomes a declared plaintext recipient of the space (§7.5).
        let destination = endpoint
            .publish_bridge_destination(
                input.space,
                hook.registration.inventory_destination().map_err(domain)?,
                false,
            )
            .await
            .map_err(domain)?;
        client
            .wait_accepted(destination, WAIT)
            .await
            .map_err(domain)?;
        webhooks::challenge(runtime, &mut hook, endpoint.now())?;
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
    let Some(provider) = Sender::from_capability(profile.profile.as_str()) else {
        return crate::api::reported(
            operation,
            Outcome::CapabilityAbsent,
            None,
            Some("no reviewed record of this sender (PRD §25 E4)"),
        );
    };
    let broker = runtime.broker_origin().await?;
    let broker = rtk_net::Destination::parse(&broker).map_err(domain)?;
    if profile.placement == IngestPlacement::I2 {
        return register_host_ingest(
            operation, context, runtime, input, provider, profile, &broker,
        )
        .await;
    }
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
    if broker.shares_domain(&origin) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "I-1 needs a name outside the broker's own domain",
        ));
    }
    let key = provider_key(context, provider, profile.key, profile.verification_handle).await?;
    let sender = profile.sender.map(published);
    let now = endpoint.now();
    let id = fresh();
    let ingest = Ingest {
        id,
        registrant: runtime.principal(),
        device: endpoint.device(),
        space: input.space,
        provider,
        host: false,
        generation: Generation(1),
        origin: listener.origin,
        address: Some(secret_address()),
        keys: vec![ProviderKey { key, retired: None }],
        sender,
        expires: expiry(&input, now)?,
        removed: false,
        declared: None,
        told: Default::default(),
        dropped: Vec::new(),
    };
    ingest.registration(
        &runtime.endpoint().security_bounds().await.map_err(domain)?,
        now,
    )?;
    let client = runtime.sequencer_for(input.space).await?;
    route_ingest(runtime, input.space, id, provider, false).await?;
    declare(&client, input.space, id, true).await?;
    announce_ingest(context, runtime, &client, &input, ingest).await?;
    let entry = super::get(context, id).await?;
    crate::api::completed(operation, entry.view)
}
/// I-2: the broker ends TLS and judges the signature, so it is given what judges it. The member
/// holds nothing that could tell a real event from one the host made up, and is told so.
async fn register_host_ingest(
    operation: OperationId,
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: WebhookRegisterRequest,
    provider: Sender,
    profile: rtk_api::dto::IngestProfile,
    broker: &rtk_net::Destination,
) -> Result<Value> {
    let endpoint = runtime.endpoint();
    let info = endpoint.space_info(input.space).await.map_err(domain)?;
    if info.label == rtk_types::ConfidentialityLabel::HostConfidential {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "PC-75: a host-confidential space takes no host-terminated ingest",
        ));
    }
    if profile.verification_handle.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a secret in custody never goes to the host; it makes the one its provider is given",
        ));
    }
    if provider.makes_secret() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this sender shows a secret of its own, which no host may be given: use i1",
        ));
    }
    if broker.host() != profile.domain {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "host-terminated ingest is served under the broker's own name",
        ));
    }
    let now = endpoint.now();
    let id = fresh();
    let origin = format!(
        "https://{}",
        broker
            .origin()
            .as_str()
            .split_once("://")
            .map_or("", |(_, authority)| authority)
    );
    let key = profile.key.map(|WebhookPublicKey::Ed25519 { hex }| hex);
    let sender = profile.sender.map(published);
    // Refused here, before the space has a route for it.
    provider
        .declared(provider.source(id), sender.as_ref())
        .map_err(domain)?;
    let expires = expiry(&input, now)?;
    let client = runtime.sequencer_for(input.space).await?;
    route_ingest(runtime, input.space, id, provider, true).await?;
    let status = host_ingest(
        &client,
        input.space,
        IngestHookAction::Declare {
            registration: id,
            sender: provider,
            origin: origin.clone(),
            key,
            expires,
            published: sender.clone(),
        },
    )
    .await?;
    let ingest = Ingest {
        id,
        registrant: runtime.principal(),
        device: endpoint.device(),
        space: input.space,
        provider,
        host: true,
        generation: status.generation,
        origin,
        address: None,
        keys: host_keys(&status),
        sender,
        expires,
        removed: false,
        declared: None,
        told: Default::default(),
        dropped: Vec::new(),
    };
    // Nothing is taken in for a space that has not been told the host sees it.
    if let Err(error) = announce_ingest(context, runtime, &client, &input, ingest).await {
        Publisher {
            runtime,
            client: &client,
            space: input.space,
        }
        .withdraw(id)
        .await?;
        return Err(error);
    }
    let mut entry = super::get(context, id).await?;
    entry.view.secret = status.secret;
    crate::api::completed(operation, entry.view)
}
async fn host_ingest(
    client: &BrokerClient,
    space: SpaceId,
    action: IngestHookAction,
) -> Result<IngestHookStatus> {
    client
        .request(&IngestHook { space, action }, WAIT)
        .await
        .map_err(domain)
}
/// What the broker judges with, as far as a member can be shown it.
fn host_keys(status: &IngestHookStatus) -> Vec<ProviderKey> {
    if status.keys.is_empty() {
        return vec![ProviderKey {
            key: ProviderKeyKind::Host,
            retired: None,
        }];
    }
    status
        .keys
        .iter()
        .map(|key| ProviderKey {
            key: ProviderKeyKind::Ed25519(*key),
            retired: None,
        })
        .collect()
}
/// Where a registration's events are sealed. The space's own rules decide whether a host may be
/// their source, so this is asked before anything of the registration exists.
async fn route_ingest(
    runtime: &EndpointRuntime,
    space: SpaceId,
    id: RegistrationId,
    provider: Sender,
    host: bool,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let info = endpoint.space_info(space).await.map_err(domain)?;
    endpoint
        .register_ingest_route(rtk_sdk::IngestRoute {
            registration: id,
            space,
            thread: info.main_thread,
            verifier: runtime.bridge_signer()?.verifying_key(),
            source: provider.source(id),
            host_operated: host,
        })
        .await
        .map_err(domain)
}
/// Tell the space of a declared ingest registration, and serve it.
async fn announce_ingest(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    client: &BrokerClient,
    input: &WebhookRegisterRequest,
    mut ingest: Ingest,
) -> Result<()> {
    let endpoint = runtime.endpoint();
    let now = endpoint.now();
    let id = ingest.id;
    let verifier = ingest.registration(
        &runtime.endpoint().security_bounds().await.map_err(domain)?,
        now,
    )?;
    let mut declared = config(runtime, input, id, Kind::Ingest, verifier.url(), now)?;
    declared.scope = EffectScope::Notify;
    declared.stance = Stance::AtMostOnce;
    let declared = Declared {
        registration: declared,
        approval_text: verifier.declaration_text(),
        internal_exception: None,
    };
    // Read first: whoever joins while it goes out is told again.
    ingest.told = endpoint.member_devices(input.space).await.map_err(domain)?;
    Publisher {
        runtime,
        client,
        space: input.space,
    }
    .announce(control(&declared)?)
    .await?;
    ingest.declared = Some(declared);
    webhooks::save(&context.state_dir, id, &Hook::Ingest(Box::new(ingest)))
}
/// What the provider's signature is judged with: its public key, or a handle whose secret only
/// the custodian sees.
async fn provider_key(
    context: &DispatchContext,
    provider: Sender,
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
            let record = crate::bound_use::usable(context, handle).await?;
            if let Some(verdict) = crate::bridge_callback::verdict_of(provider) {
                crate::notify_worker::permitted(&record, "webhook-verify", verdict)?;
            } else {
                crate::notify_worker::profile(&record, "verify")?;
            }
            webhooks::usable_custody(context).await?;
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
                        &runtime.webhook_workers,
                        &webhooks::EndpointClock(runtime.endpoint()),
                    )
                    .await
                    .map_err(domain)?;
            } else if hook.registration.challenge_due(now) {
                webhooks::challenge(&runtime, &mut hook, now)?;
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
            let client = runtime.sequencer_for(entry.view.space).await?;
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
            if input.key.is_some() {
                return Err(Error::malformed("a signing key is never supplied"));
            }
            let _guard = webhooks::exclusive(&context.state_dir, id).await;
            let Some(Hook::Egress(mut hook)) = webhooks::load(&context.state_dir, id)? else {
                return Err(Error::refused(Outcome::NotFound, "egress webhook"));
            };
            // One rotation at a time: a sink that has not yet proven it took the last secret would
            // be sent one it was never given.
            if hook.registration.rotation_pending()
                && hook.registration.config().signing_mode == SigningMode::CompatHmac
            {
                return Err(Error::refused(
                    Outcome::CasConflict,
                    "the last rotation waits for the origin's proof",
                ));
            }
            if input
                .signing_handle
                .is_some_and(|handle| hook.signs_with(handle))
            {
                return Err(Error::refused(Outcome::CasConflict, "webhook secret"));
            }
            if hook.keys.len() >= rtk_webhooks::signing::MAX_SIGNATURE_ENTRIES {
                return Err(Error::refused(Outcome::Overloaded, "webhook keys retiring"));
            }
            let current = hook
                .keys
                .first_mut()
                .ok_or_else(|| Error::malformed("webhook signing key"))?;
            current.retired = Some(now);
            let next = Generation(current.generation.0 + 1);
            let key = Key::next(
                context,
                &runtime,
                hook.registration.config(),
                next,
                input.signing_handle,
            )
            .await?;
            hook.keys.insert(0, key);
            hook.registration.signing_key_rotated();
            webhooks::challenge(&runtime, &mut hook, now)?;
            webhooks::store(&context.state_dir, &hook)?;
        }
        Some(Hook::Ingest(_)) => {
            let _guard = webhooks::exclusive(&context.state_dir, id).await;
            let Some(Hook::Ingest(mut ingest)) = webhooks::load(&context.state_dir, id)? else {
                return Err(Error::refused(Outcome::NotFound, "ingest webhook"));
            };
            if ingest.host {
                if input.signing_handle.is_some() {
                    return Err(Error::malformed(
                        "a secret in custody never goes to the host",
                    ));
                }
                let key = input.key.map(|WebhookPublicKey::Ed25519 { hex }| hex);
                let client = runtime.sequencer_for(ingest.space).await?;
                let status = host_ingest(
                    &client,
                    ingest.space,
                    IngestHookAction::Rotate {
                        registration: id,
                        key,
                    },
                )
                .await?;
                ingest.generation = status.generation;
                ingest.keys = host_keys(&status);
                webhooks::save(&context.state_dir, id, &Hook::Ingest(ingest))?;
                let mut view = super::get(context, id).await?.view;
                view.secret = status.secret;
                return Ok(view);
            }
            let key =
                provider_key(context, ingest.provider, input.key, input.signing_handle).await?;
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
            ingest.generation = Generation(ingest.generation.0 + 1);
            webhooks::save(&context.state_dir, id, &Hook::Ingest(ingest))?;
        }
        None if entry.view.kind == WebhookKind::Ping && entry.view.sink_url.is_some() => {
            generated()?;
            let client = runtime.sequencer_for(entry.view.space).await?;
            let status = ping(&client, entry.view.space, PingHookAction::Rotate(id)).await?;
            let mut view = super::get(context, id).await?.view;
            view.secret = status.secret;
            return Ok(view);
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
