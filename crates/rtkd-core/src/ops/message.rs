use super::*;
use rtk_proto::{Payload, TextPayload};
use rtk_sdk::{Compose, HistoryEntry};

pub(super) enum Submission {
    Replay(rtk_sdk::OutboxId),
    New(Box<Draft>),
}

pub(super) struct Draft {
    pub compose: Compose,
    pub intent: [u8; 32],
    pub deadlines: Vec<rtk_types::Timestamp>,
    pub copies: Vec<(rtk_types::MessageRef, usize, bool)>,
    pub has_attachments: bool,
}

/// Convert every send field here. Only a real submission can acquire an upload transport.
pub(super) async fn draft(
    context: &DispatchContext,
    runtime: &EndpointRuntime,
    input: rtk_api::dto::MessageSendRequest,
    preview: bool,
) -> Result<Submission> {
    let intent = intent_digest(OperationId::MessageSend, &input)?;
    let endpoint = runtime.endpoint();
    if let Some(id) = endpoint
        .message_submission(input.space, input.idempotency_key, intent)
        .await
        .map_err(domain)?
    {
        return Ok(Submission::Replay(id));
    }
    let rtk_api::dto::MessageSendRequest {
        space,
        thread,
        text,
        idempotency_key: _,
        reply_to,
        automatic,
        quote: excerpt,
        mentions: direct,
        role_mentions,
        audience,
        refs,
        attachments,
        wake,
        wake_targets,
        retention,
        burn,
        derivative_policy,
    } = input;
    let info = endpoint.space_position(space).await.map_err(domain)?;
    let mut compose = Compose::new(
        space,
        thread.unwrap_or(info.main_thread),
        Payload::Text(TextPayload {
            text,
            supersedes: None,
        }),
    );
    compose.reply_to = reply_to;
    compose.automatic = automatic;
    compose.quote = excerpt.map(quote).transpose()?;
    compose.retention = retention;
    if attachments.len() > rtk_proto::MAX_ATTACHMENTS {
        return Err(Error::malformed("attachments"));
    }
    compose.multicast = role_mentions.iter().any(|m| m.multicast);
    if compose.multicast
        && (role_mentions.len() != 1
            || direct
                .iter()
                .any(|m| matches!(m.target, rtk_proto::MentionTarget::Role { .. })))
    {
        return Err(Error::malformed("multicast names one role"));
    }
    compose.mentions = mentions(direct, role_mentions);
    if !audience.is_empty() {
        compose.audience = rtk_proto::Audience::Principals(audience.into_iter().collect());
    }
    compose.refs = refs
        .into_iter()
        .map(|reference| reference.decode().map_err(|_| Error::malformed("locator")))
        .collect::<Result<Vec<_>>>()?;
    compose.wake = wake;
    compose.wake_targets = wake_targets.into_iter().collect();
    compose.derivative_policy = match derivative_policy {
        Some(stated) => stated,
        None => endpoint
            .default_derivative_policy(space, Some(compose.thread))
            .await
            .map_err(domain)?,
    };
    let needs_request = burn.as_ref().is_some_and(|burn| {
        burn.triggers.iter().any(|trigger| {
            matches!(
                trigger,
                rtk_types::BurnTrigger::OnOperationalClose | rtk_types::BurnTrigger::OnDisputeClose
            )
        })
    });
    let request = burn.as_ref().and_then(|burn| burn.request);
    if needs_request != request.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "name a request exactly when choosing a request closure trigger",
        ));
    }
    compose.request = request.map(|request_id| rtk_sdk::RequestHeader {
        request_id,
        parent: None,
        op_class: rtk_types::OpClass::Inform,
        effect_class: None,
        capability: None,
        effect_key: None,
    });
    compose.burn = burn.map(|burn| rtk_proto::HeaderBurnClass {
        triggers: rtk_types::BurnClass::new(burn.triggers),
        hide_until_floor: burn.hide_until_floor,
    });

    let has_attachments = !attachments.is_empty();
    let blobs = if !preview && has_attachments {
        match runtime.sequencer_for(input.space).await {
            Ok(client) => Some(client),
            // Local files wait on this device until it is back (§5.1).
            Err(error) if error.outcome() == Outcome::TargetUnavailable => None,
            Err(error) => return Err(error),
        }
    } else {
        None
    };
    let mut deadlines = Vec::new();
    let mut copies = Vec::new();
    for attachment in attachments {
        rtk_sdk::validate_attachment_metadata(&attachment.name, &attachment.media_type)
            .map_err(domain)?;
        if attachment.expires_at.is_some() && attachment.expires_after.is_some() {
            return Err(Error::malformed("attachments"));
        }
        deadlines.extend(attachment.expires_at);
        deadlines.extend(
            attachment
                .expires_after
                .map(|life| endpoint.now().saturating_add(life)),
        );
        let prepared = match attachment.source {
            source @ (rtk_api::dto::AttachmentSource::Inline { .. }
            | rtk_api::dto::AttachmentSource::Staged { .. }) => {
                let reader = super::transfer::reader(context, source, MAX_ATTACHMENT_BYTES).await?;
                if preview {
                    continue;
                }
                endpoint
                    .prepare_or_queue_attachment(
                        space,
                        reader,
                        attachment.name,
                        attachment.media_type,
                        MAX_ATTACHMENT_BYTES,
                        blobs.as_deref(),
                    )
                    .await
            }
            rtk_api::dto::AttachmentSource::Stored { message, index } => {
                if preview {
                    let sets_end =
                        attachment.expires_at.is_some() || attachment.expires_after.is_some();
                    copies.push((message, index as usize, sets_end));
                    continue;
                }
                // Its bytes have to come from the server first.
                let blobs = runtime.sequencer_for(space).await?;
                endpoint
                    .copy_stored_attachment(
                        message,
                        index as usize,
                        space,
                        attachment.name,
                        attachment.media_type,
                        MAX_ATTACHMENT_BYTES,
                        blobs.as_ref(),
                    )
                    .await
            }
        };
        let prepared = prepared.map_err(domain)?;
        compose
            .attachments
            .push(match (attachment.expires_at, attachment.expires_after) {
                (Some(at), _) => prepared.expire_at(at).map_err(domain)?,
                (None, Some(life)) => prepared.expire_after(life).map_err(domain)?,
                (None, None) => prepared,
            });
    }
    Ok(Submission::New(Box::new(Draft {
        compose,
        intent,
        deadlines,
        copies,
        has_attachments,
    })))
}

// Two concurrent calls must not both pass the early lookup and consume a view.
// Hold only this device/space/key through enqueue, never through broker acknowledgement.
async fn submission_guard(
    device: rtk_types::DeviceId,
    space: rtk_types::SpaceId,
    key: rtk_types::RequestId,
) -> tokio::sync::OwnedMutexGuard<()> {
    use std::collections::BTreeMap;
    use std::sync::Weak;
    use tokio::sync::Mutex;
    type Scope = (
        rtk_types::DeviceId,
        rtk_types::SpaceId,
        rtk_types::RequestId,
    );
    static PENDING: Mutex<BTreeMap<Scope, Weak<Mutex<()>>>> = Mutex::const_new(BTreeMap::new());
    let lock = {
        let mut pending = PENDING.lock().await;
        pending.retain(|_, lock| lock.strong_count() != 0);
        let entry = pending.entry((device, space, key)).or_default();
        let lock = entry.upgrade().unwrap_or_default();
        *entry = Arc::downgrade(&lock);
        lock
    };
    lock.lock_owned().await
}

async fn accepted_send(
    sent: &rtk_sdk::Endpoint,
    id: rtk_sdk::OutboxId,
    idempotency_key: rtk_types::RequestId,
    requested: rtk_types::WakeLevel,
) -> Result<Value> {
    crate::api::completed(
        OperationId::MessageSend,
        rtk_api::dto::SendResult {
            idempotency_key: Some(idempotency_key),
            message: sent.sent_ref(id).await.map_err(domain)?,
            requested,
            granted: sent.wake_granted(id).await.map_err(domain)?,
            wake_outcome: sent.wake_outcome(id).await.map_err(domain)?,
        },
    )
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::MessageSend, Request::MessageSend(input)) => {
            let space = input.space;
            let wake = input.wake;
            let idempotency_key = input.idempotency_key;
            let sent = endpoint.endpoint();
            let guard = submission_guard(endpoint.device(), space, idempotency_key).await;
            let queued_send = match draft(&context, &endpoint, input, false).await? {
                Submission::Replay(id) => {
                    drop(guard);
                    if matches!(
                        sent.outbox_status(id).await.map_err(domain)?,
                        rtk_sdk::OutboxStatus::Accepted { .. }
                    ) {
                        return accepted_send(sent, id, idempotency_key, wake).await;
                    }
                    Ok(id)
                }
                Submission::New(draft) => {
                    let result = sent
                        .send_idempotent(draft.compose, idempotency_key, draft.intent)
                        .await;
                    drop(guard);
                    result
                }
            };
            if let Err(error) = &queued_send
                && error.outcome() == Outcome::PolicyDenied
                && let Some(reason) = stopped(&endpoint, space).await
            {
                return Err(Error::refused(Outcome::PolicyDenied, reason));
            }
            // A one-command client shuts its daemon down as soon as we reply. Let the
            // resumed local sequencer acknowledge the message while it is still running. Whoever
            // asks to wake somebody waits as long for a remote one: only its answer says whether it
            // did (§11.2). A remote one that is reached answers any other message at once, and only
            // what it did not answer is reported as still to go out. One that is known to be away
            // is not waited for.
            let must_hear = context.embedded_broker || wake != rtk_types::WakeLevel::None;
            let patience = match must_hear {
                true => std::time::Duration::from_secs(10),
                false => std::time::Duration::from_secs(2),
            };
            let route = endpoint.sequencer_for(space).await;
            let reached = route
                .as_ref()
                .is_ok_and(|client| client.status().borrow().in_session());
            if let Ok(id) = &queued_send
                && (must_hear || reached)
                && let Ok(client) = route
            {
                match client.wait_accepted(*id, patience).await {
                    Ok(_) => {
                        context
                            .changes
                            .send_modify(|value| *value = value.wrapping_add(1));
                        return accepted_send(sent, *id, idempotency_key, wake).await;
                    }
                    Err(error) if error.outcome() != Outcome::DurablyQueued => {
                        let status = endpoint.endpoint().outbox_status(*id).await;
                        // What a held message waits for is told below, as for any queued one.
                        if !matches!(status, Ok(rtk_sdk::OutboxStatus::Held(_))) {
                            return Err(domain(error));
                        }
                    }
                    _ => {}
                }
            }
            let saved = queued_send.is_ok();
            let mut reply = queued(operation, queued_send, &context).await?;
            if saved {
                reply["reply"]["result"] =
                    serde_json::json!(rtk_api::dto::MessageSendResult::Queued { idempotency_key });
            }
            Ok(reply)
        }
        (OperationId::MessageRead, Request::MessageRead(input)) => {
            let missing = super::security::synchronize(&endpoint, &[input.message.space]).await;
            let mut view = read_for_view(&endpoint, input.message).await?;
            if view.kind == rtk_types::Kind::External
                && let Ok(client) = endpoint.sequencer().await
            {
                // An offline or incomplete read leaves the conservative member attribution.
                let _ = client.confirm_bridge_messages(input.message.space).await;
                view = read_for_view(&endpoint, input.message).await?;
            }
            // Only this operation takes a view. A listing, a search or a locator never does.
            match view.state {
                rtk_api::dto::MessageStateView::AwaitingView => {
                    let client = if endpoint
                        .endpoint()
                        .view_shared(input.message)
                        .await
                        .map_err(domain)?
                    {
                        Some(endpoint.retention_client(input.message.space).await?)
                    } else {
                        None
                    };
                    view = endpoint
                        .endpoint()
                        .take_inbox_view(input.message, client.as_deref())
                        .await
                        .map_err(domain)?;
                    context
                        .changes
                        .send_modify(|value| *value = value.wrapping_add(1));
                }
                rtk_api::dto::MessageStateView::ViewConsumedUnconfirmed => {
                    return Err(unconfirmed_view());
                }
                _ => {}
            }
            if let Some(answer) = &mut view.disclosures {
                answer.limits.extend(missing);
            }
            crate::api::completed(operation, view)
        }
        (OperationId::MessageEdit, Request::MessageEdit(input)) => {
            let intent = intent_digest(operation, &input)?;
            let entry = entry(&endpoint, input.message).await?;
            let edited = endpoint
                .endpoint()
                .edit_idempotent(
                    input.message,
                    entry.thread,
                    input.text,
                    input.automatic,
                    input.idempotency_key,
                    intent,
                )
                .await;
            if let Err(error) = &edited
                && error.outcome() == Outcome::BurnConflictsRetentionFloor
            {
                return crate::api::reported(operation, error.outcome(), None, Some(ENDS_TOO_SOON));
            }
            queued(operation, edited, &context).await
        }
        (OperationId::MessageCrossPost, Request::MessageCrossPost(input)) => {
            cross_post(operation, input, &endpoint, &context).await
        }
        (OperationId::MessageReshare, Request::MessageReshare(input)) => {
            reshare(operation, input, &endpoint, &context).await
        }
        (OperationId::BurnOwnCopy, Request::BurnOwnCopy(input)) => {
            entry(&endpoint, input.message).await?;
            if let Some(answer) = super::reports::before_burn(
                operation,
                &endpoint,
                &[input.message],
                input.preserve_for_report,
            )
            .await?
            {
                return Ok(answer);
            }
            let hidden = endpoint
                .endpoint()
                .burn_own_copy(input.message)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            // Hidden is not deleted, and the answer may not claim it is (§8.1).
            if let Some(until) = hidden {
                return crate::api::reported(
                    operation,
                    Outcome::DurablyQueued,
                    None,
                    Some(&format!(
                        "This copy is hidden from now on, and not deleted yet: the space keeps messages until {}. It is deleted then.",
                        until.rfc3339()
                    )),
                );
            }
            crate::api::completed(
                operation,
                rtk_api::dto::MessageRequest {
                    message: input.message,
                },
            )
        }
        (OperationId::AttachmentRead, Request::AttachmentRead(input)) => {
            let blobs = endpoint.retention_client(input.message.space).await?;
            attachment_read(input, endpoint.endpoint(), blobs.as_ref()).await
        }
        (OperationId::MessageSearch, Request::MessageSearch(input)) => {
            search(operation, &endpoint, input).await
        }
        (OperationId::MessageModerate, Request::MessageModerate(input)) => {
            endpoint
                .sequencer_for(input.message.space)
                .await?
                .moderate_post(input.message, input.hidden)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, rtk_api::dto::Empty {})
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
                    || page.admission_notice.is_some()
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
            let burns = endpoint
                .endpoint()
                .acknowledgment_burns(input.message)
                .await
                .map_err(domain)?;
            if !input.acted_upon
                && let Some(answer) = super::reports::before_burn(
                    operation,
                    &endpoint,
                    &burns,
                    input.preserve_for_report,
                )
                .await?
            {
                return Ok(answer);
            }
            let local = if input.acted_upon {
                endpoint
                    .endpoint()
                    .acted_upon(input.message)
                    .await
                    .map_err(domain)?;
                None
            } else {
                endpoint
                    .endpoint()
                    .acknowledge_read(input.message)
                    .await
                    .map_err(domain)?
            };
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            if let Some(generation) = local {
                return crate::api::completed(
                    operation,
                    rtk_api::dto::Committed {
                        generation,
                        seq: input.message.seq,
                    },
                );
            }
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
            .await
        }
        (OperationId::ProgressSend, Request::ProgressSend(input)) => {
            progress_send(input, endpoint.endpoint(), &context.changes).await
        }
        (OperationId::IntroductionSend, Request::IntroductionSend(input)) => {
            queued(
                operation,
                endpoint
                    .endpoint()
                    .send_introduction(input.space, input.recipient, input.subject, input.text)
                    .await,
                &context,
            )
            .await
        }
        (OperationId::ApprovalList, Request::ApprovalList(page)) => {
            super::thread::offset(&page)?;
            let mut items = Vec::new();
            let local = endpoint.endpoint();
            let spaces = match page.space {
                Some(space) => vec![space],
                None => local.spaces().await.map_err(domain)?,
            };
            for space in spaces {
                items.extend(super::recovery::waiting(local, space).await?);
                let asks = local.approval_asks(space).await.map_err(domain)?;
                items.extend(asks.into_iter().map(|ask| rtk_api::dto::ApprovalAskView {
                    reply_review: false,
                    later_changes: false,
                    message: ask.message,
                    requester: ask.requester,
                    operation: ask.request.op,
                    rendered: ask.rendered,
                }));
            }
            let controller = match context.caller {
                Some(caller) if context.agents.is_managed().await => {
                    context.agents.is_owner(caller.token).await
                }
                _ => true,
            };
            if controller {
                let mut seen = std::collections::BTreeSet::new();
                // A frontend's label checks covered only its own endpoint.
                let mut agents = vec![endpoint.clone()];
                if let Some(caller) = context.caller
                    && caller.frontend.is_none()
                    && context.agents.is_owner(caller.token).await
                {
                    agents.extend(context.agents.endpoints().await);
                }
                for agent in agents {
                    if !seen.insert(agent.principal()) {
                        continue;
                    }
                    for message in agent.endpoint().reply_reviews().await.map_err(domain)? {
                        if page.space.is_none_or(|space| space == message.space) {
                            items.push(rtk_api::dto::ApprovalAskView {
                                reply_review: true, later_changes: false, message, requester: agent.principal(),
                                operation: "reply-review".into(),
                                rendered: "Automatic replies stopped. Inspect the message and send a directed reply as this principal to continue. To dismiss by deleting your local copy, use rtk burn-own-copy.".into(),
                            });
                        }
                    }
                }
            }
            crate::api::completed(operation, super::thread::page(items, &page)?)
        }
        (OperationId::ApprovalStatus, Request::ApprovalStatus(input)) => crate::api::completed(
            operation,
            endpoint
                .endpoint()
                .approval_status(input)
                .await
                .map_err(domain)?,
        ),
        (OperationId::ApprovalAsk, Request::ApprovalAsk(input)) => {
            queued(
                operation,
                endpoint.endpoint().ask_approval(input).await,
                &context,
            )
            .await
        }
        (OperationId::ApprovalDecide, Request::ApprovalDecide(input)) => {
            queued(
                operation,
                endpoint.endpoint().decide_approval(input).await,
                &context,
            )
            .await
        }
        (OperationId::ApprovalPropose, Request::ApprovalPropose(input))
        | (OperationId::ApprovalReject, Request::ApprovalReject(input)) => {
            let decision = if operation == OperationId::ApprovalReject {
                rtk_proto::ApprovalDecision::Reject
            } else {
                rtk_proto::ApprovalDecision::Approve
            };
            // The request's typed arguments decide what the human is shown; the ask itself may
            // have been written by anyone in the space.
            let ask = endpoint
                .endpoint()
                .approval_ask(input.message)
                .await
                .map_err(|error| match error.outcome() {
                    // A device of the agent's operator would not help either.
                    outcome @ (Outcome::SeparationRequired | Outcome::PolicyDenied) => {
                        Error::refused(
                            outcome,
                            "Choose a person with `approval:sign` in this space. When an independent decision is required, the original requester cannot approve. Another member may have asked on their behalf.",
                        )
                    }
                    _ => domain(error),
                })?;
            if let Some(refusal) = super::needs_device(operation, &endpoint).await? {
                return Ok(refusal);
            }
            let expiry = rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_mins(10));
            match endpoint.endpoint().approve(ask, decision, expiry).await {
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                    let held = endpoint
                        .endpoint()
                        .proposal(proposal)
                        .await
                        .map_err(domain)?;
                    crate::api::completed(
                        operation,
                        rtk_api::dto::ProposalView {
                            proposal: rtk_api::dto::Rce::new(&held.proposal)
                                .map_err(|_| Error::malformed("proposal"))?,
                        },
                    )
                }
                Err(error) => Err(domain(error)),
                Ok(_) => Err(Error::refused(
                    Outcome::PolicyDenied,
                    "this request needs no human decision",
                )),
            }
        }
        (OperationId::ApprovalRevoke, Request::ApprovalRevoke(input)) => {
            let client = endpoint.sequencer_for(input.message.space).await?;
            let stopped = endpoint
                .endpoint()
                .revoke_approval(input.message, &client)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(
                operation,
                rtk_api::dto::ApprovalRevocationResult { stopped },
            )
        }
        (OperationId::Checkpoint, Request::Checkpoint(input)) => {
            let checkpoint = endpoint
                .endpoint()
                .request_checkpoint(input.space)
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
            let ends_secret = endpoint
                .endpoint()
                .secret_ended_by_burning(input.message)
                .await
                .map_err(domain)?
                .is_some();
            if ends_secret {
                context.require_secret_owner().await?;
            }
            if let Some(answer) = super::reports::before_burn(
                operation,
                &endpoint,
                &[input.message],
                input.preserve_for_report,
            )
            .await?
            {
                return Ok(answer);
            }
            // Refused here where the message may not be burned, before anything ends.
            let signed = endpoint
                .endpoint()
                .request_burn(input.message)
                .await
                .map_err(domain)?;
            let client = endpoint.retention_client(input.message.space).await?;
            let accepted = client.burn(signed).await.map_err(domain)?;
            // Only a verified burn ends a gift. If the answer is lost, the same
            // journal notice drives secret_ends::settle_created on replay.
            let unconfirmed = match crate::secret_ends::burning(&context, &endpoint, input.message)
                .await
            {
                Ok(gift) => gift,
                Err(_) => {
                    return crate::api::reported(
                        operation,
                        Outcome::DurablyQueued,
                        None,
                        Some(&format!(
                            "The message is burned. The daemon is still confirming the end of its secret. {}",
                            super::secret::END_ADVICE
                        )),
                    );
                }
            };
            // The burn has committed. A failed read cannot turn it into a refusal or grant
            // access to ledger entries the caller could not read before the burn.
            let missing = super::security::synchronize(&endpoint, &[input.message.space]).await;
            let disclosures = endpoint
                .endpoint()
                .message_disclosures(input.message)
                .await
                .ok()
                .map(|mut answer| {
                    answer.limits.extend(missing);
                    answer
                });
            if let Some(gift) = unconfirmed {
                return crate::api::reported(
                    operation,
                    Outcome::DurablyQueued,
                    None,
                    Some(&format!(
                        "The message is burned, and the secret it gave is over on this device. {} {}\n{}",
                        super::secret::END_ADVICE,
                        crate::secret_ends::unconfirmed(&gift),
                        disclosures
                            .as_ref()
                            .map(|d| d.summary())
                            .unwrap_or_else(|| "Disclosure history unavailable.".into())
                    )),
                );
            }
            crate::api::completed(
                operation,
                rtk_api::dto::BurnResult {
                    advice: ends_secret.then(|| super::secret::END_ADVICE.into()),
                    disclosures,
                    generation: accepted.statement.generation,
                    seq: accepted.statement.seq,
                    #[cfg(feature = "notify")]
                    copies: super::bridge::enabled::copies(&endpoint, input.message).await,
                    #[cfg(not(feature = "notify"))]
                    copies: Vec::new(),
                },
            )
        }
        _ => unavailable(
            operation,
            "message broker control, admission and effect assembly",
        ),
    }
}

/// The largest attachment a local API send encrypts.
pub(super) const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Open an attachment range only through the SDK's current read and burn gates.
async fn attachment_read(
    input: rtk_api::dto::AttachmentReadRequest,
    endpoint: &rtk_sdk::Endpoint,
    blobs: &impl rtk_sdk::BlobTransport,
) -> Result<Value> {
    require_attachment_read(endpoint, input.message.space).await?;
    let (bytes, size) = endpoint
        .read_attachment_range(
            input.message,
            input.index as usize,
            input.offset,
            input.length,
            blobs,
        )
        .await
        .map_err(domain)?;
    require_attachment_read(endpoint, input.message.space).await?;
    let end = input
        .offset
        .checked_add(input.length as u64)
        .ok_or_else(|| Error::malformed("attachment range"))?;
    crate::api::completed(
        OperationId::AttachmentRead,
        rtk_api::dto::AttachmentChunk {
            offset: input.offset,
            data: bytes.to_vec(),
            complete: end == size,
        },
    )
}

async fn require_attachment_read(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<()> {
    let principal = endpoint
        .identity()
        .await
        .map_err(domain)?
        .credential
        .statement
        .principal_id;
    let authority = endpoint
        .authority_view(space, principal)
        .await
        .map_err(domain)?;
    let read = rtk_policy::Right::new("read").map_err(domain)?;
    if !authority.rights.iter().any(|right| right.covers(&read)) {
        return Err(Error::refused(Outcome::NotVisible, "attachment read right"));
    }
    Ok(())
}

/// Queue the copies for the newcomers and wait for the broker to sequence them.
async fn reshare(
    operation: OperationId,
    input: rtk_api::dto::ReshareRequest,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Value> {
    let intent = intent_digest(operation, &input)?;
    let mut messages = input.messages;
    for named in input.threads {
        let announcement = endpoint
            .endpoint()
            .thread_announcement(named.space, named.thread)
            .await
            .map_err(domain)?;
        messages.push(announcement);
    }
    let space = messages
        .first()
        .ok_or_else(|| Error::malformed("reshare messages"))?
        .space;
    let queued = endpoint
        .endpoint()
        .reshare(
            messages,
            input.to.into_iter().collect(),
            input.idempotency_key,
            intent,
        )
        .await
        .map_err(domain)?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    let pending = || {
        crate::api::reported(
            operation,
            Outcome::DurablyQueued,
            None,
            Some("the copies are queued; they are sent when the broker is reachable"),
        )
    };
    let Ok(client) = endpoint.sequencer_for(space).await else {
        return pending();
    };
    client.flush();
    let mut results = Vec::new();
    for id in queued {
        match client
            .wait_accepted(id, std::time::Duration::from_secs(20))
            .await
        {
            Ok(_) => {}
            Err(error) if error.outcome() == Outcome::DurablyQueued => return pending(),
            Err(error) => return Err(domain(error)),
        }
        results.push(rtk_api::dto::SendResult {
            idempotency_key: None,
            message: endpoint.endpoint().sent_ref(id).await.map_err(domain)?,
            requested: rtk_types::WakeLevel::None,
            granted: rtk_types::WakeLevel::None,
            wake_outcome: None,
        });
    }
    crate::api::completed(operation, results)
}

async fn cross_post(
    operation: OperationId,
    input: rtk_api::dto::MessageCopyRequest,
    runtime: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Value> {
    let source = input
        .sources
        .first()
        .ok_or_else(|| Error::malformed("cross-post sources"))?
        .space;
    let client = runtime.sequencer_for(source).await?;
    cross_post_endpoint(
        operation,
        input,
        runtime.endpoint(),
        client,
        &context.changes,
    )
    .await
}

/// Endpoint-owned managed cross-post driver used by the daemon's local API.
async fn cross_post_endpoint(
    operation: OperationId,
    input: rtk_api::dto::MessageCopyRequest,
    endpoint: &rtk_sdk::Endpoint,
    client: Arc<rtk_sdk::BrokerClient>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    if operation != OperationId::MessageCrossPost {
        return Err(Error::malformed("cross-post operation"));
    }
    let source = input
        .sources
        .first()
        .copied()
        .ok_or_else(|| Error::malformed("cross-post sources"))?;
    let intent = intent_digest(operation, &input)?;
    let destination = endpoint
        .space_info(input.destination)
        .await
        .map_err(domain)?;
    let selection = rtk_sdk::ExportSelection {
        separate_export: input.separate_export,
        sources: input.sources,
        destination: input.destination,
        thread: input.thread.unwrap_or(destination.main_thread),
        selection_rule: "explicit message selection".into(),
        audience: destination.members,
        projection: false,
    };
    // Author opt-in, scoped declassify authority, read gates and inherited retention are
    // checked before any typed request or external attempt is created.
    let system = match endpoint.export_system(selection.clone()).await {
        Ok(system) => system,
        Err(error) if error.outcome() == Outcome::CapabilityAbsent => {
            let blobs = client.clone();
            endpoint
                .export_system_with_blobs(
                    selection.clone(),
                    rtk_proto::MAX_BUNDLE_LEN as u64,
                    blobs.as_ref(),
                )
                .await
                .map_err(domain)?
        }
        Err(error) => return Err(domain(error)),
    };
    let capability = endpoint
        .grant_capability(
            source.space,
            endpoint.device_key(),
            [rtk_policy::Right::new("declassify").map_err(domain)?].into(),
            rtk_types::DurationMs::from_mins(10),
        )
        .await
        .map_err(domain)?;
    let source_info = endpoint.space_info(source.space).await.map_err(domain)?;
    let (id, request) = endpoint
        .request_idempotent(
            rtk_sdk::RequestSpec {
                space: source.space,
                thread: source_info.main_thread,
                op: "cross-post".into(),
                args: rtk_codec::to_vec(&selection)
                    .map_err(|_| Error::malformed("cross-post selection"))?,
                capability,
                deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                    .saturating_add(rtk_types::DurationMs::from_mins(10)),
                parent: None,
                audience: rtk_proto::Audience::ThreadSubscribers,
                wake: rtk_types::WakeLevel::None,
                wake_targets: Default::default(),
            },
            input.idempotency_key,
            intent,
        )
        .await
        .map_err(domain)?;
    client
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
        .map_err(domain)?;
    let runner = rtk_sdk::EffectRunner::new(endpoint.clone());
    if endpoint
        .owned_claim_generation(source.space, request)
        .await
        .map_err(domain)?
        .is_none()
    {
        runner
            .claim(&client, source.space, request, rtk_types::Generation(1))
            .await
            .map_err(domain)?;
    }
    match runner.run(&client, source.space, request, &system).await {
        Ok(rtk_sdk::EffectOutcome::Done { response, .. }) => {
            let id: rtk_sdk::OutboxId = rtk_codec::from_slice(&response.body)
                .map_err(|_| Error::malformed("cross-post result"))?;
            client
                .wait_accepted(id, std::time::Duration::from_secs(20))
                .await
                .map_err(domain)?;
            let message = endpoint.sent_ref(id).await.map_err(domain)?;
            changes.send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(
                operation,
                vec![rtk_api::dto::SendResult {
                    idempotency_key: None,
                    message,
                    requested: rtk_types::WakeLevel::None,
                    granted: rtk_types::WakeLevel::None,
                    wake_outcome: None,
                }],
            )
        }
        Err(error) if error.outcome() == Outcome::PolicyDenied => {
            // Cross-post export is ceremony-gated. This call only creates the human approval
            // proposal; `Endpoint::approve` returns `ceremony-required` until a separated
            // ceremony client confirms it, so the daemon never self-authorizes the export.
            let approval = endpoint
                .approval_request(source.space, request)
                .await
                .map_err(domain)?;
            queued_changes(
                operation,
                endpoint
                    .approve(
                        approval,
                        rtk_proto::ApprovalDecision::Approve,
                        rtk_env::Clock::now(&rtk_env::SystemClock)
                            .saturating_add(rtk_types::DurationMs::from_mins(10)),
                    )
                    .await,
                endpoint,
                changes,
            )
            .await
        }
        Ok(rtk_sdk::EffectOutcome::OutcomeUnknown { reason }) => {
            crate::api::reported(operation, Outcome::OutcomeUnknown { reason }, None, None)
        }
        Ok(rtk_sdk::EffectOutcome::Abandoned) => crate::api::reported(
            operation,
            Outcome::Failed,
            None,
            Some("abandoned by reconciler"),
        ),
        Ok(rtk_sdk::EffectOutcome::FailedDefinite { earlier_open, .. }) => {
            let outcome = if earlier_open {
                Outcome::OutcomeUnknown { reason: None }
            } else {
                Outcome::Failed
            };
            crate::api::reported(operation, outcome, None, None)
        }
        Ok(
            rtk_sdk::EffectOutcome::DoneWithoutAnswer { .. }
            | rtk_sdk::EffectOutcome::Recovered { .. },
        ) => crate::api::reported(
            operation,
            Outcome::OutcomeUnknown { reason: None },
            None,
            Some("it was sent; the message it became is not known here, so do not send it again"),
        ),
        Err(error) => Err(domain(error)),
    }
}

/// Renew progress only under the endpoint's own currently held claim.
async fn progress_send(
    input: rtk_api::dto::ProgressRequest,
    endpoint: &rtk_sdk::Endpoint,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    queued_changes(
        OperationId::ProgressSend,
        endpoint
            .progress_for_request(input.space, input.progress.request, input.progress.note)
            .await,
        endpoint,
        changes,
    )
    .await
}

/// Why nothing can be sent to `space` from here, where its state says so.
async fn stopped(endpoint: &EndpointRuntime, space: rtk_types::SpaceId) -> Option<&'static str> {
    use rtk_sdk::SpaceState;
    match endpoint.endpoint().space_info(space).await.ok()?.state {
        SpaceState::Removed | SpaceState::Leaving => {
            Some("you left this space or were removed from it. A member has to invite you again")
        }
        SpaceState::Closed => Some("this space was closed for good"),
        SpaceState::Contradicted => Some(
            "this space stopped, because what this device received of it does not fit together. `rtk space recovery SPACE` shows the evidence and how to go on",
        ),
        SpaceState::Rejoining => {
            Some("this device was restored and waits until a member lets it into the space again")
        }
        SpaceState::Active | SpaceState::PendingPublication => None,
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

/// Report a queued send. One that waits for a comparison (§7.7) is queued like any other and says
/// so: it leaves by itself once the space is verified again.
pub(super) async fn queued(
    operation: OperationId,
    result: rtk_sdk::Result<rtk_sdk::OutboxId>,
    context: &DispatchContext,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    queued_changes(operation, result, endpoint.endpoint(), &context.changes).await
}

pub(super) async fn queued_changes(
    operation: OperationId,
    result: rtk_sdk::Result<rtk_sdk::OutboxId>,
    endpoint: &rtk_sdk::Endpoint,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    match result {
        Ok(id) => {
            changes.send_modify(|value| *value = value.wrapping_add(1));
            let status = endpoint.outbox_status(id).await.map_err(domain)?;
            if let rtk_sdk::OutboxStatus::Failed(outcome) = &status {
                let refusal = endpoint.send_refusal(id, outcome.clone()).await;
                if refusal.explanation().is_some() {
                    return Err(domain(refusal));
                }
            }
            if let rtk_sdk::OutboxStatus::Held(outcome) = status {
                return crate::api::reported(
                    operation,
                    outcome,
                    None,
                    Some("PRD §7.7: queued; it is sent once a comparison verifies the space"),
                );
            }
            let reason = match endpoint.loss_holding(id).await.map_err(domain)? {
                None => {
                    "saved here, and it goes out by itself: do not send it again. `rtk daemon status` shows whether the broker runs"
                }
                Some(rtk_sdk::Regression { space: Some(_), .. }) => {
                    "saved here, and nobody gets it: the server lost part of its record of this space, so nothing goes out in it. `rtk space recovery SPACE` says how to go on"
                }
                Some(_) => super::recovery::DEVICE_LOSS,
            };
            crate::api::reported(operation, Outcome::DurablyQueued, None, Some(reason))
        }
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(super::plainly(&Outcome::CeremonyRequired)),
        ),
        Err(rtk_sdk::SdkError::SpaceIsPublic) => crate::api::reported(
            operation,
            Outcome::PolicyDenied,
            None,
            Some(SPACE_IS_PUBLIC),
        ),
        Err(error @ rtk_sdk::SdkError::ReplyStopped(_)) => {
            crate::api::reported(operation, error.outcome(), None, Some(REPLIES_STOPPED))
        }
        Err(error) => Err(domain(error)),
    }
}

/// What an agent is told once, before it writes to a transparent space that is public (§6.2).
const SPACE_IS_PUBLIC: &str = "PRD §6.2: this space is public now. Anyone can search what is said in it and read it in a feed. Nothing was sent; send it again if everyone may read it.";

/// What an agent is told when its automatic replies stop (§6.7 rule 6).
pub(super) const REPLIES_STOPPED: &str = "PRD §6.7: automatic replies in this conversation have reached \
    their limit, and so have edits of answered messages. Ask your controller to inspect `rtk approval list`. For a result, omit reply_to. Otherwise send what a person \
    asked for with `rtk send --directed`, or edit with `\"automatic\": false` in the `--args` of \
    `rtk message edit`";

/// What the author is told whose message ends too soon to be edited (§8.3).
const ENDS_TOO_SOON: &str = "PRD §8.3: an edit ends when the message it replaces does, and that is \
    sooner than this conversation has to keep a message. Write a new message instead";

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

fn unconfirmed_view() -> Error {
    Error::refused(
        Outcome::ViewConsumedUnconfirmed,
        "a view was taken and not acknowledged",
    )
}

/// Listings omit burned content. An explicit read still tells the reader why
/// the last attempt cannot be repeated after an interruption (§8.4).
async fn read_for_view(
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::MessageView> {
    match read(endpoint, message).await {
        Err(error) if error.outcome() == Outcome::TargetBurned => {
            let entry = endpoint
                .endpoint()
                .inbox_entry(message)
                .await
                .map_err(domain)?;
            if entry.is_some_and(|entry| {
                entry.message == message
                    && entry.state == rtk_sdk::InboxState::ViewConsumedUnconfirmed
            }) {
                return Err(unconfirmed_view());
            }
            Err(error)
        }
        result => result,
    }
}

/// Messages from an archive or a restored backup. One of a conversation through a bridge says who
/// else read it, as a live one does (PRD §6.11).
pub(super) async fn archived<M: Into<rtk_sdk::HistoricalMessage>>(
    endpoint: &rtk_sdk::Endpoint,
    held: Vec<M>,
) -> Result<Vec<rtk_api::dto::MessageView>> {
    let mut views = Vec::with_capacity(held.len());
    for message in held {
        let mut view = endpoint.archived_view(message.into()).map_err(domain)?;
        view.conversation = endpoint
            .bridged_statement(view.message.space)
            .await
            .map_err(domain)?;
        views.push(view);
    }
    Ok(views)
}

pub(super) async fn read(
    endpoint: &EndpointRuntime,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::MessageView> {
    read_endpoint(endpoint.endpoint(), message).await
}

pub(crate) async fn read_endpoint(
    endpoint: &rtk_sdk::Endpoint,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::MessageView> {
    endpoint.message_view(message).await.map_err(domain)
}

async fn inbox_page(
    endpoint: &EndpointRuntime,
    input: &rtk_api::dto::InboxRequest,
) -> Result<rtk_api::dto::InboxPage> {
    // Recheck on each long-poll pass and watch page.
    endpoint
        .endpoint()
        .require_mechanism("cli.json.inbox")
        .await
        .map_err(domain)?;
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
        // The cursor counts filtered inbox metadata. Only the requested page's candidates
        // need to open bodies; reading a later page must not re-decrypt earlier pages.
        if seen < offset {
            seen = seen.saturating_add(1);
            continue;
        }
        seen = seen.saturating_add(1);
        let message = match read(endpoint, entry.message).await {
            Ok(message) => message,
            Err(error) if hidden(&error.outcome()) => continue,
            Err(error) => return Err(error),
        };
        if messages.len() == input.page.limit as usize {
            more = true;
            seen = seen.saturating_sub(1);
            break;
        }
        messages.push(message);
    }
    let admission_notice = if offset == 0 && !input.mentioned && !input.replied_to {
        endpoint
            .endpoint()
            .admission_notice(input.page.space)
            .await
            .map_err(domain)?
    } else {
        None
    };
    Ok(rtk_api::dto::InboxPage {
        admission_notice,
        messages,
        next_cursor: more.then(|| seen.to_string()),
    })
}

pub(crate) fn hidden(outcome: &Outcome) -> bool {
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
    if !(1..=rtk_api::dto::MAX_PAGE_ITEMS).contains(&input.page.limit) {
        return Err(Error::malformed("search page limit"));
    }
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
    // Resolve an explicitly selected archive only. Search cursors and
    // results continue to name the source and retain its view accounting.
    let (selected, through) = match input.space.or(input.page.space) {
        Some(id) => {
            let (source, through) = endpoint
                .endpoint()
                .recovery_prefix(id)
                .await
                .map_err(domain)?;
            (Some(source), through)
        }
        None => (None, None),
    };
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
        'pages: loop {
            let found = endpoint
                .endpoint()
                .search_after(space, input.query.clone(), after, 256)
                .await
                .map_err(domain)?;
            if found.is_empty() {
                break;
            }
            for reference in found {
                if through.is_some_and(|end| reference.seq > end) {
                    break 'pages;
                }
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

pub(super) fn mentions(
    mut mentions: Vec<rtk_proto::Mention>,
    roles: Vec<rtk_api::dto::RoleMention>,
) -> Vec<rtk_proto::Mention> {
    mentions.extend(roles.into_iter().map(|mention| {
        rtk_proto::Mention {
            target: rtk_proto::MentionTarget::Role {
                role: mention.role,
                // Zero asks the endpoint for the epoch in force when it queues this.
                membership_epoch: 0,
            },
            start: mention.start,
            end: mention.end,
        }
    }));
    mentions
}

pub(super) fn quote(input: rtk_api::dto::QuoteInput) -> Result<rtk_proto::Quote> {
    Ok(rtk_proto::Quote {
        excerpt_digest: rtk_sdk::excerpt_digest(&input.excerpt).map_err(domain)?,
        excerpt: input.excerpt,
    })
}
