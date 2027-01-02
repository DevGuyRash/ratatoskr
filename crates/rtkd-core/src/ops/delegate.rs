//! PRD §12.5: a caller hands threads and rights of its own to a delegate, and what that delegate
//! can do with them. The SDK decides every use of the scope; this module adds nothing to it.
use super::*;
use crate::delegates::{Live, Plan};
use rtk_api::dto;
use rtk_sdk::{DelegateEnd, DelegateScope, LocalDelegate};
use rtk_types::{DelegateClass, DurationMs, Generation, RequestId, Seq, ThreadId, WakeLevel};
use std::time::Duration;

const BROKER_WAIT: Duration = Duration::from_secs(30);

/// Whether the request is for a remote delegate of the gateway, which only the daemon's owner
/// administers.
pub(super) fn for_gateway(request: &Request) -> bool {
    matches!(request, Request::DelegateCreate(input) if input.class == Some(DelegateClass::Gd))
}

pub(super) async fn dispatch(request: Request, context: Arc<DispatchContext>) -> Result<Value> {
    let operation = request.operation();
    let endpoint = context.endpoint()?;
    match request {
        Request::DelegateCreate(input) if input.class != Some(DelegateClass::Gd) => {
            // A page in a browser starts no program and mints no credential on this machine.
            if context
                .caller
                .is_some_and(|caller| caller.frontend.is_some())
            {
                return Err(Error::denied("delegate creation from a browser"));
            }
            create(input, context).await
        }
        Request::DelegateList(_) => {
            let delegates = endpoint
                .endpoint()
                .local_delegates()
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                dto::DelegateListing {
                    delegates: delegates
                        .into_iter()
                        .map(|delegate| view(&context, &endpoint, delegate))
                        .collect(),
                },
            )
        }
        Request::DelegateRevoke(input) => {
            let reason = if input.exited {
                DelegateEnd::Exited
            } else {
                DelegateEnd::Revoked
            };
            let ended = match context.delegates.of(&endpoint, input.principal) {
                Some(live) => context.delegates.stop(&live, reason).await,
                None => endpoint
                    .endpoint()
                    .end_local_delegate(input.principal, reason)
                    .await
                    .map_err(domain),
            };
            match ended {
                Ok(delegate) => {
                    crate::api::completed(operation, view(&context, &endpoint, delegate))
                }
                Err(error) if error.outcome() == Outcome::NotFound => {
                    if let Some(caller) = context.caller
                        && context.agents.is_managed().await
                        && !context.agents.is_owner(caller.token).await
                    {
                        return Err(error);
                    }
                    gateway::dispatch(Request::DelegateRevoke(input), context).await
                }
                Err(error) => Err(error),
            }
        }
        request => gateway::dispatch(request, context).await,
    }
}

async fn create(input: dto::DelegateCreateRequest, context: Arc<DispatchContext>) -> Result<Value> {
    if input.principal.is_some() {
        return Err(Error::malformed("a local delegate is named after its key"));
    }
    if !input.services.is_empty() || input.assistant.is_some() {
        return Err(Error::malformed(
            "services and a hosted assistant belong to a gateway delegate",
        ));
    }
    if input.class == Some(DelegateClass::D3) {
        return crate::api::reported(
            OperationId::DelegateCreate,
            Outcome::UnsupportedForReachClass,
            None,
            Some("a D3 subagent is a member with its own device: give it an agent token"),
        );
    }
    if !input.secrets.is_empty() {
        let endpoint = context.endpoint()?;
        if context.custodian.is_none() {
            return Err(Error::absent("this daemon has no custodian"));
        }
        for handle in &input.secrets {
            let record = crate::secret_state::Usable::load(
                &context.state_dir,
                *handle,
                endpoint.principal(),
                endpoint.endpoint(),
            )
            .await?;
            if record.space != input.space {
                return Err(Error::refused(
                    Outcome::NotFound,
                    "the secret is not of this space",
                ));
            }
        }
    }
    let program = input
        .program
        .filter(|_| input.class != Some(DelegateClass::D2));
    let live = context
        .delegates
        .create(
            context.clone(),
            Plan {
                scope: DelegateScope {
                    space: input.space,
                    threads: input.threads.into_iter().collect(),
                    rights: input.rights.into_iter().collect(),
                    expires: input.expiry,
                    secrets: input.secrets.into_iter().collect(),
                },
                program,
            },
        )
        .await?;
    crate::api::completed(
        OperationId::DelegateCreate,
        view(&context, &live.endpoint, live.delegate.clone()),
    )
}

fn view(
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    delegate: LocalDelegate,
) -> dto::DelegateView {
    let live = context.delegates.of(endpoint, delegate.principal);
    let finished = context.delegates.finished(delegate.principal);
    let state = match delegate.ended {
        None => dto::DelegateState::Active,
        Some((DelegateEnd::Exited, _)) => dto::DelegateState::Exited,
        Some((DelegateEnd::Expired, _)) => dto::DelegateState::Expired,
        Some((DelegateEnd::Revoked, _)) => dto::DelegateState::Revoked,
        Some((DelegateEnd::Stopped, _)) => dto::DelegateState::DaemonStopped,
        Some((DelegateEnd::Halted, _)) => dto::DelegateState::WorkStopped,
    };
    dto::DelegateView {
        principal: delegate.principal,
        class: delegate.class,
        space: delegate.scope.space,
        threads: delegate.scope.threads.into_iter().collect(),
        rights: delegate.scope.rights.into_iter().collect(),
        secrets: delegate.scope.secrets.into_iter().collect(),
        expires: delegate.scope.expires,
        state,
        credential_proposal: None,
        credential_file: live
            .as_ref()
            .and_then(|live| live.credential_file.as_ref())
            .map(|path| path.display().to_string()),
        started: delegate.class == DelegateClass::D1,
        isolation: crate::platform::delegate_isolation(delegate.class).into(),
        isolation_unavailable: live.and_then(|live| live.isolation_unavailable.clone()),
        proof: None,
        exit: finished.as_ref().and_then(|finished| finished.exit),
        output: finished.map(|finished| finished.output),
    }
}

/// Carry out one operation of a delegate, within its scope and never beyond it.
pub async fn serve(live: &Arc<Live>, request: Request) -> Result<Value> {
    let operation = request.operation();
    match act(live, request).await {
        Ok(value) => Ok(value),
        Err(error) => {
            crate::api::reported(operation, error.outcome(), error.proposal(), error.reason())
        }
    }
}

async fn act(live: &Arc<Live>, request: Request) -> Result<Value> {
    let operation = request.operation();
    let context = &live.parent;
    if !live.is_confined() {
        context.unconfined_agent(
            context.endpoint()?.principal(),
            &live.delegate.principal.to_string(),
        );
    }
    // The daemon may have stopped the endpoint since this delegate was created.
    let endpoint = context.endpoint()?;
    let sdk = endpoint.endpoint();
    let scope = &live.delegate.scope;
    let space = |space: rtk_types::SpaceId| {
        (space == scope.space)
            .then_some(space)
            .ok_or_else(|| Error::refused(Outcome::NotFound, "space"))
    };
    match request {
        Request::DelegateList(_) => {
            let mut own = view(context, &endpoint, live.delegate.clone());
            // Its parent's files are none of its business.
            own.credential_file = None;
            crate::api::completed(
                operation,
                dto::DelegateListing {
                    delegates: vec![own],
                },
            )
        }
        Request::MessageRead(input) => {
            space(input.message.space)?;
            crate::api::completed(operation, read(live, input.message).await?)
        }
        Request::Inbox(input) | Request::InboxWatch(input) => {
            if let Some(named) = input.page.space {
                space(named)?;
            }
            let wait = operation == OperationId::Inbox;
            crate::api::completed(operation, inbox(live, input, wait).await?)
        }
        Request::MessageSend(input) => {
            space(input.space)?;
            if input.wake != WakeLevel::None
                || !input.wake_targets.is_empty()
                || input.quote.is_some()
                || !input.attachments.is_empty()
                || !input.refs.is_empty()
                || !input.mentions.is_empty()
                || !input.role_mentions.is_empty()
                || !input.audience.is_empty()
                || input.burn.is_some()
                || input.retention.is_some()
                || input.derivative_policy.is_some()
                || input.automatic == Some(false)
            {
                return Err(Error::refused(
                    Outcome::UnsupportedForReachClass,
                    "a delegate sends text and replies",
                ));
            }
            let info = sdk.space_info(scope.space).await.map_err(domain)?;
            let thread = match (input.thread, scope.threads.len()) {
                (Some(thread), _) => thread,
                (None, 1) => scope
                    .threads
                    .iter()
                    .copied()
                    .next()
                    .unwrap_or(info.main_thread),
                (None, _) => info.main_thread,
            };
            let delegated = acting(live, input.idempotency_key).await?;
            let id = match input.reply_to {
                Some(target) => {
                    // A reply says whether its target exists and how it stands.
                    space(target.space)?;
                    let entry = sdk.history_entry(target).await.map_err(domain)?;
                    if entry.is_none_or(|entry| !scope.threads.contains(&entry.thread)) {
                        return Err(Error::refused(Outcome::NotFound, "reply target"));
                    }
                    delegated
                        // No person stands behind a delegate (§6.7 rule 6).
                        .reply(scope.space, thread, target, input.text, Some(true))
                        .await
                }
                None => delegated.send_text(scope.space, thread, input.text).await,
            }
            .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(
                operation,
                dto::SendResult {
                    idempotency_key: Some(input.idempotency_key),
                    message: sdk.sent_ref(id).await.map_err(domain)?,
                    requested: WakeLevel::None,
                    granted: WakeLevel::None,
                    wake_outcome: None,
                },
            )
        }
        Request::RequestSubmit(input) => {
            space(input.space)?;
            if input.wake != WakeLevel::None
                || !input.targets.is_empty()
                || input.capability_ref.is_some()
                || input.budget_claim.is_some()
                || input.independently_reproducible_evidence
            {
                return Err(Error::refused(
                    Outcome::UnsupportedForReachClass,
                    "a delegate submits plain requests under its own capability",
                ));
            }
            let args = sdk
                .encode_arguments(&input.operation, &input.args)
                .map_err(domain)?;
            let (id, request) = acting(live, input.idempotency_key)
                .await?
                .request(
                    input.request,
                    rtk_sdk::RequestSpec {
                        space: scope.space,
                        thread: input.thread,
                        op: input.operation,
                        args,
                        capability: rtk_proto::CapabilityRef(Vec::new()),
                        deadline: input.deadline,
                        parent: input.parent_request,
                        audience: rtk_proto::Audience::ThreadSubscribers,
                        wake: WakeLevel::None,
                        wake_targets: Default::default(),
                    },
                )
                .await
                .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(operation, request_view(live, request).await?)
        }
        Request::RequestGet(input) => {
            space(input.space)?;
            request_thread(live, input.request).await?;
            let snapshot = snapshot(live, input.request).await?;
            let request = match snapshot.message {
                Some(message) => Some(readable(live, message).await?),
                None => None,
            };
            let result = match &snapshot.result {
                Some((_, message)) => Some(readable(live, *message).await?),
                None => None,
            };
            crate::api::completed(
                operation,
                dto::RequestDetail {
                    claim: super::request::claim_view(&snapshot),
                    status: super::request::view(snapshot),
                    request,
                    result,
                },
            )
        }
        Request::Claim(input) => {
            space(input.space)?;
            let thread = request_thread(live, input.request).await?;
            let snapshot = snapshot(live, input.request).await?;
            let generation = input
                .generation
                .or_else(|| snapshot.last_generation.next())
                .ok_or_else(|| Error::refused(Outcome::Fenced, super::request::FENCED))?;
            let id = acting(live, input.request)
                .await?
                .claim_for(scope.space, thread, input.request, generation, input.lease)
                .await
                .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(operation, claimed(live, input.request, generation).await?)
        }
        Request::ClaimRenew(input) => {
            space(input.space)?;
            let thread = request_thread(live, input.request).await?;
            let generation = held_generation(live, input.request, input.generation).await?;
            let id = acting(live, random_request())
                .await?
                .renew_for(
                    scope.space,
                    thread,
                    input.request,
                    "renewed".into(),
                    generation,
                    input.lease,
                )
                .await
                .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(operation, claimed(live, input.request, generation).await?)
        }
        Request::ClaimRelease(input) => {
            space(input.space)?;
            let thread = request_thread(live, input.request).await?;
            let generation = held_generation(live, input.request, input.generation).await?;
            let id = acting(live, input.request)
                .await?
                .release_claim(scope.space, thread, input.request, generation)
                .await
                .map_err(domain)?;
            let seq = accepted(live, id).await?;
            crate::api::completed(operation, dto::Committed { generation, seq })
        }
        Request::ProgressSend(input) => {
            space(input.space)?;
            let request = input.progress.request;
            let thread = request_thread(live, request).await?;
            let generation = held_generation(live, request, None).await?;
            let id = acting(live, random_request())
                .await?
                .renew_for(
                    scope.space,
                    thread,
                    request,
                    input.progress.note,
                    generation,
                    rtk_sdk::CLAIM_LEASE,
                )
                .await
                .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(
                operation,
                dto::SendResult {
                    idempotency_key: None,
                    message: sdk.sent_ref(id).await.map_err(domain)?,
                    requested: WakeLevel::None,
                    granted: WakeLevel::None,
                    wake_outcome: None,
                },
            )
        }
        Request::Result(input) => {
            space(input.space)?;
            let request = input.result.request;
            let thread = request_thread(live, request).await?;
            if held_generation(live, request, None).await? != input.generation {
                return Err(Error::refused(Outcome::Fenced, super::request::FENCED));
            }
            if let Some(target) = input.reply_to {
                space(target.space)?;
                if sdk
                    .history_entry(target)
                    .await
                    .map_err(domain)?
                    .is_none_or(|entry| !scope.threads.contains(&entry.thread))
                {
                    return Err(Error::refused(Outcome::NotFound, "reply target"));
                }
            }
            let output = rtk_sdk::encode_json(&input.result.output).map_err(domain)?;
            let id = acting(live, request)
                .await?
                .result_at(
                    input.space,
                    thread,
                    rtk_proto::ResultPayload {
                        request: input.result.request,
                        status: input.result.status,
                        output,
                        possible_duplicates: 0,
                        output_unavailable: false,
                    },
                    input.generation,
                    input.reply_to,
                )
                .await
                .map_err(domain)?;
            accepted(live, id).await?;
            crate::api::completed(operation, request_view(live, request).await?)
        }
        Request::SecretUse(input) => {
            space(input.space)?;
            handed(live, input.handle)?;
            let context = live.asking(context.clone());
            let using = super::secret::use_secret(input, context.clone(), Some(live.clone()), None);
            context.delegates.carry_through(live, using).await
        }
        Request::Run(input) => {
            for mount in &input.secrets {
                handed(live, mount.handle)?;
            }
            if input.budget.is_some() {
                return Err(Error::refused(
                    Outcome::UnsupportedForReachClass,
                    "a delegate spends no budget of its parent",
                ));
            }
            // The daemon opens the program for it, and could read what a confined delegate cannot.
            if input
                .command
                .first()
                .is_none_or(|name| name.is_empty() || name.contains(['/', '\\']) || name == "..")
            {
                return Err(Error::denied(
                    "a delegate names a program of /usr/bin or /bin without its path",
                ));
            }
            let using = crate::secret_run::run(input, context.clone(), Some(live.clone()));
            context.delegates.carry_through(live, using).await
        }
        _ => Err(Error::denied("an operation outside a delegate's reach")),
    }
}

/// Refuse a secret the delegate was not handed like one that does not exist.
fn handed(live: &Live, secret: rtk_types::SecretHandleId) -> Result<()> {
    if live.delegate.scope.secrets.contains(&secret) {
        Ok(())
    } else {
        Err(Error::refused(Outcome::NotFound, "secret"))
    }
}

/// The parent's endpoint under a capability for this delegate's one use of `secret`, on current
/// authority.
#[cfg(any(feature = "notify", all(any(unix, windows), feature = "egress-proxy")))]
pub(crate) async fn using(
    live: &Live,
    secret: rtk_types::SecretHandleId,
    request: RequestId,
) -> Result<rtk_sdk::DelegatedEndpoint> {
    refresh(live).await?;
    live.endpoint
        .endpoint()
        .as_local_delegate_using(live.delegate.principal, secret, request)
        .await
        .map_err(domain)
}

/// The parent's endpoint under this delegate's capability, on current authority.
async fn acting(live: &Live, request: RequestId) -> Result<rtk_sdk::DelegatedEndpoint> {
    refresh(live).await?;
    live.endpoint
        .endpoint()
        .as_local_delegate(live.delegate.principal, request)
        .await
        .map_err(domain)
}

async fn refresh(live: &Live) -> Result<()> {
    let sdk = live.endpoint.endpoint();
    if sdk.require_fresh_authority().await.is_err() {
        live.endpoint
            .sequencer()
            .await?
            .refresh_authority()
            .await
            .map_err(domain)?;
    }
    Ok(())
}

async fn accepted(live: &Live, id: rtk_sdk::OutboxId) -> Result<Seq> {
    live.parent
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    live.endpoint
        .sequencer()
        .await?
        .wait_accepted(id, BROKER_WAIT)
        .await
        .map_err(domain)
}

/// What a delegate may not see looks like what does not exist.
fn unseen(error: Error) -> Error {
    if error.outcome() == Outcome::PolicyDenied {
        Error::refused(Outcome::NotFound, "outside the delegate's threads")
    } else {
        error
    }
}

async fn read(live: &Live, message: rtk_types::MessageRef) -> Result<dto::MessageView> {
    acting(live, random_request())
        .await?
        .message_view(message)
        .await
        .map_err(domain)
        .map_err(unseen)
}

/// A message a request's record names, or why it cannot be shown (§8.7).
async fn readable(live: &Live, message: rtk_types::MessageRef) -> Result<dto::ReadableMessage> {
    match read(live, message).await {
        Ok(view) => Ok(dto::ReadableMessage::Readable {
            message: Box::new(view),
        }),
        Err(error)
            if super::message::hidden(&error.outcome()) || error.outcome() == Outcome::NotFound =>
        {
            Ok(dto::ReadableMessage::Unavailable {
                message,
                outcome: error.outcome(),
            })
        }
        Err(error) => Err(error),
    }
}

/// The messages others wrote in the delegate's threads. The cursor is a position in the space.
async fn inbox(live: &Live, input: dto::InboxRequest, wait: bool) -> Result<dto::InboxPage> {
    if input.mentioned || input.replied_to {
        // Mentions and replies are addressed to the parent, never to its delegate.
        return Err(Error::refused(
            Outcome::UnsupportedForReachClass,
            "a delegate is not mentioned or replied to",
        ));
    }
    if input.wait > DurationMs::from_secs(30) {
        return Err(Error::malformed("inbox wait"));
    }
    let after = match input.page.cursor.as_deref() {
        Some(cursor) => Seq(cursor
            .parse()
            .map_err(|_| Error::malformed("inbox cursor"))?),
        None => Seq(0),
    };
    let mut changes = live.endpoint.endpoint().changes();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(input.wait.as_millis());
    loop {
        let page = page(live, after, input.page.limit.min(128) as usize).await?;
        if !wait || !page.messages.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(page);
        }
        let _ = tokio::time::timeout_at(deadline, changes.changed()).await;
    }
}

async fn page(live: &Live, after: Seq, limit: usize) -> Result<dto::InboxPage> {
    let scope = &live.delegate.scope;
    let (references, mut next) = acting(live, random_request())
        .await?
        .thread_page(scope.space, scope.threads.clone(), after, limit)
        .await
        .map_err(domain)?;
    let mut messages = Vec::new();
    // The envelope and the cursor have to fit beside the messages.
    let mut left = dto::MAX_JSON_BYTES - 4096;
    let mut consumed = after;
    for reference in references {
        match read(live, reference).await {
            Ok(view) => {
                let size = serde_json::to_vec(&view)
                    .map_err(|_| Error::malformed("message view"))?
                    .len()
                    + 1;
                if size > left {
                    if messages.is_empty() {
                        return Err(Error::refused(Outcome::Overloaded, "message size"));
                    }
                    next = consumed;
                    break;
                }
                left -= size;
                messages.push(view);
            }
            Err(error)
                if super::message::hidden(&error.outcome())
                    || error.outcome() == Outcome::NotFound => {}
            Err(error) => return Err(error),
        }
        consumed = reference.seq;
    }
    Ok(dto::InboxPage {
        admission_notice: None,
        messages,
        next_cursor: Some(next.0.to_string()),
    })
}

/// The thread of a request the delegate may read.
async fn request_thread(live: &Live, request: RequestId) -> Result<ThreadId> {
    acting(live, random_request())
        .await?
        .request_info(live.delegate.scope.space, request)
        .await
        .map(|info| info.thread)
        .map_err(domain)
        .map_err(unseen)
}

async fn snapshot(live: &Live, request: RequestId) -> Result<rtk_sdk::RequestSnapshot> {
    live.endpoint
        .endpoint()
        .request_snapshot(live.delegate.scope.space, request)
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "request"))
}

async fn request_view(live: &Live, request: RequestId) -> Result<dto::RequestView> {
    snapshot(live, request).await.map(super::request::view)
}

async fn held_generation(
    live: &Live,
    request: RequestId,
    named: Option<Generation>,
) -> Result<Generation> {
    let held = snapshot(live, request)
        .await?
        .claim
        .ok_or_else(|| Error::refused(Outcome::Fenced, "claim"))?;
    Ok(named.unwrap_or(held.1))
}

async fn claimed(
    live: &Live,
    request: RequestId,
    generation: Generation,
) -> Result<dto::ClaimResult> {
    let current = snapshot(live, request).await?;
    if current
        .claim
        .is_none_or(|claim| claim.0 != live.endpoint.device() || claim.1 != generation)
    {
        return Err(Error::refused(Outcome::Fenced, "claim generation"));
    }
    Ok(dto::ClaimResult {
        request,
        executor: live.delegate.principal,
        generation,
        expires: current
            .claim_expires_at
            .ok_or_else(|| Error::refused(Outcome::Fenced, "claim lease"))?,
    })
}

fn random_request() -> RequestId {
    let mut bytes = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    RequestId::from_bytes(bytes)
}
