use super::*;
use rtk_proto::{Payload, TextPayload};
use rtk_sdk::{Compose, HistoryEntry, SealedBodyView};

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::MessageSend, Request::MessageSend(input)) => {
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
            compose.quote = input
                .quote
                .map(|quote| {
                    Ok::<_, Error>(rtk_proto::Quote {
                        excerpt_digest: rtk_sdk::excerpt_digest(&quote.excerpt).map_err(domain)?,
                        excerpt: quote.excerpt,
                    })
                })
                .transpose()?;
            compose.retention = input.retention;
            if input.attachments.len() > MAX_ATTACHMENTS {
                return Err(Error::malformed("attachments"));
            }
            if !input.attachments.is_empty() {
                let blobs = endpoint.sequencer().await?;
                for attachment in input.attachments {
                    let prepared = match attachment.source {
                        source @ (rtk_api::dto::AttachmentSource::Inline { .. }
                        | rtk_api::dto::AttachmentSource::Staged { .. }) => {
                            let reader =
                                super::transfer::reader(&context, source, MAX_ATTACHMENT_BYTES)
                                    .await?;
                            endpoint
                                .endpoint()
                                .prepare_attachment(
                                    input.space,
                                    reader,
                                    attachment.name,
                                    attachment.media_type,
                                    MAX_ATTACHMENT_BYTES,
                                    blobs.as_ref(),
                                )
                                .await
                        }
                        rtk_api::dto::AttachmentSource::Stored { message, index } => {
                            endpoint
                                .endpoint()
                                .copy_stored_attachment(
                                    message,
                                    index as usize,
                                    input.space,
                                    attachment.name,
                                    attachment.media_type,
                                    MAX_ATTACHMENT_BYTES,
                                    blobs.as_ref(),
                                )
                                .await
                        }
                    };
                    compose.attachments.push(prepared.map_err(domain)?);
                }
            }
            compose.mentions = input.mentions;
            compose.refs = input
                .refs
                .into_iter()
                .map(|reference| reference.decode().map_err(|_| Error::malformed("locator")))
                .collect::<Result<Vec<_>>>()?;
            compose.wake = input.wake;
            compose.wake_targets = input.wake_targets.into_iter().collect();
            compose.derivative_policy = input.derivative_policy.unwrap_or_default();
            compose.burn = input.burn.map(|burn| rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new(burn.triggers),
                hide_until_floor: burn.hide_until_floor,
            });
            let queued_send = endpoint
                .endpoint()
                .send_idempotent(compose, input.idempotency_key, intent)
                .await;
            // A one-command client shuts its daemon down as soon as we reply. Let the
            // resumed local sequencer acknowledge the message while it is still running.
            if context.embedded_broker
                && let Ok(id) = &queued_send
                && let Ok(client) = endpoint.sequencer().await
            {
                match client
                    .wait_accepted(*id, std::time::Duration::from_secs(10))
                    .await
                {
                    Ok(_) if input.wake == rtk_types::WakeLevel::None => {
                        let message = endpoint.endpoint().sent_ref(*id).await.map_err(domain)?;
                        context
                            .changes
                            .send_modify(|value| *value = value.wrapping_add(1));
                        return crate::api::completed(
                            operation,
                            rtk_api::dto::SendResult {
                                message,
                                requested: input.wake,
                                granted: input.wake,
                                wake_outcome: None,
                            },
                        );
                    }
                    Err(error) if error.outcome() != Outcome::DurablyQueued => {
                        return Err(domain(error));
                    }
                    _ => {}
                }
            }
            queued(operation, queued_send, &context).await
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
            .await
        }
        (OperationId::MessageCrossPost, Request::MessageCrossPost(input)) => {
            cross_post(operation, input, &endpoint, &context).await
        }
        (OperationId::MessageReshare, Request::MessageReshare(input)) => {
            reshare(operation, input, &endpoint, &context).await
        }
        (OperationId::BurnOwnCopy, Request::BurnOwnCopy(input)) => {
            entry(&endpoint, input.message).await?;
            endpoint
                .endpoint()
                .burn_own_copy(input.message)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(operation, input)
        }
        (OperationId::AttachmentRead, Request::AttachmentRead(input)) => {
            let blobs = endpoint.sequencer().await?;
            attachment_read(input, endpoint.endpoint(), blobs.as_ref()).await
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
        (OperationId::ApprovalPropose, Request::ApprovalPropose(input)) => {
            // The request's typed arguments decide what the human is shown; the ask itself may
            // have been written by anyone in the space.
            let ask = endpoint
                .endpoint()
                .approval_ask(input.message)
                .await
                .map_err(domain)?;
            let expiry = rtk_env::Clock::now(&rtk_env::SystemClock)
                .saturating_add(rtk_types::DurationMs::from_mins(10));
            match endpoint
                .endpoint()
                .approve(ask, rtk_proto::ApprovalDecision::Approve, expiry)
                .await
            {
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
                // An operation no human must decide is approved by asking for it.
                Ok(_) => Err(Error::refused(
                    Outcome::PolicyDenied,
                    "this request needs no human decision",
                )),
            }
        }
        (OperationId::ApprovalRevoke, Request::ApprovalRevoke(input)) => {
            let client = endpoint.sequencer().await?;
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
        (OperationId::Report, Request::Report(input)) => {
            report_endpoint(
                input,
                endpoint.endpoint(),
                endpoint.sequencer().await?,
                &context.changes,
            )
            .await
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
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: accepted.statement.generation,
                    seq: accepted.statement.seq,
                },
            )
        }
        _ => unavailable(
            operation,
            "message broker control, admission and effect assembly",
        ),
    }
}

/// The most attachments one message carries.
const MAX_ATTACHMENTS: usize = 64;
/// The largest attachment a local API send encrypts.
const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;

/// Journal and deliver a franked report only to its declared moderator.
async fn report_endpoint(
    input: rtk_api::dto::ReportRequest,
    endpoint: &rtk_sdk::Endpoint,
    client: Arc<rtk_sdk::BrokerClient>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    match report_impl(input, endpoint, client, changes).await {
        Err(error) if error.outcome() == Outcome::TargetBurned => Err(Error::refused(
            Outcome::BurnedBeforeDelivery,
            "report source burned before delivery",
        )),
        other => other,
    }
}

async fn report_impl(
    input: rtk_api::dto::ReportRequest,
    endpoint: &rtk_sdk::Endpoint,
    client: Arc<rtk_sdk::BrokerClient>,
    changes: &tokio::sync::watch::Sender<u64>,
) -> Result<Value> {
    let source = *input
        .messages
        .first()
        .ok_or_else(|| Error::malformed("report messages"))?;
    if input.messages.len() > 64
        || input
            .messages
            .iter()
            .any(|message| message.space != source.space)
        || input.reason.len() > 4096
    {
        return Err(Error::malformed("report selection"));
    }
    let intent = intent_digest(OperationId::Report, &input)?;
    let info = endpoint.space_info(source.space).await.map_err(domain)?;
    let mut packets = Vec::new();
    for message in input.messages {
        let plan = rtk_sdk::ReportPlan {
            source: message,
            preserve: false,
            audit: None,
        };
        let system = endpoint
            .report_system_to(plan.clone(), input.moderator)
            .await
            .map_err(domain)?;
        let item_intent = rtk_crypto::sha256(
            &rtk_codec::to_vec(&(intent, message))
                .map_err(|_| Error::malformed("report intent"))?,
        );
        let key = rtk_types::RequestId::from_bytes(
            item_intent[..16]
                .try_into()
                .map_err(|_| Error::malformed("report key"))?,
        );
        let capability = endpoint
            .grant_capability(
                source.space,
                endpoint.device_key(),
                [rtk_policy::Right::new("report").map_err(domain)?].into(),
                rtk_types::DurationMs::from_mins(10),
            )
            .await
            .map_err(domain)?;
        let (id, request) = endpoint
            .request_idempotent(
                rtk_sdk::RequestSpec {
                    space: source.space,
                    thread: info.main_thread,
                    op: rtk_sdk::REPORT_OPERATION.into(),
                    args: rtk_codec::to_vec(&plan).map_err(|_| Error::malformed("report plan"))?,
                    capability,
                    deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                        .saturating_add(rtk_types::DurationMs::from_mins(10)),
                    parent: None,
                    audience: rtk_proto::Audience::ThreadSubscribers,
                    wake: rtk_types::WakeLevel::None,
                    wake_targets: Default::default(),
                },
                key,
                item_intent,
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
        match runner
            .run(&client, source.space, request, &system)
            .await
            .map_err(domain)?
        {
            rtk_sdk::EffectOutcome::Done { response, .. } => packets.push(
                rtk_codec::from_slice::<rtk_sdk::EncryptedReport>(&response.body)
                    .map_err(|_| Error::malformed("report packet"))?,
            ),
            rtk_sdk::EffectOutcome::OutcomeUnknown { reason } => {
                return crate::api::reported(
                    OperationId::Report,
                    Outcome::OutcomeUnknown { reason },
                    None,
                    None,
                );
            }
            _ => {
                return crate::api::reported(
                    OperationId::Report,
                    Outcome::Failed,
                    None,
                    Some("report effect did not complete"),
                );
            }
        }
    }
    let key = rtk_types::RequestId::from_bytes(
        intent[..16]
            .try_into()
            .map_err(|_| Error::malformed("report key"))?,
    );
    let id = endpoint
        .send_report_packets(
            source.space,
            input.moderator,
            packets,
            input.reason,
            key,
            intent,
        )
        .await
        .map_err(domain)?;
    client
        .wait_accepted(id, std::time::Duration::from_secs(20))
        .await
        .map_err(domain)?;
    let message = endpoint.sent_ref(id).await.map_err(domain)?;
    changes.send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        OperationId::Report,
        rtk_api::dto::SendResult {
            message,
            requested: rtk_types::WakeLevel::None,
            granted: rtk_types::WakeLevel::None,
            wake_outcome: None,
        },
    )
}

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
    let queued = endpoint
        .endpoint()
        .reshare(
            input.messages,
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
    let Ok(client) = endpoint.sequencer().await else {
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
    cross_post_endpoint(
        operation,
        input,
        runtime.endpoint(),
        runtime.sequencer().await?,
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
        Ok(rtk_sdk::EffectOutcome::FailedDefinite { .. }) => {
            crate::api::reported(operation, Outcome::Failed, None, None)
        }
        Ok(rtk_sdk::EffectOutcome::Recovered { .. }) => crate::api::reported(
            operation,
            Outcome::OutcomeUnknown { reason: None },
            None,
            Some("effect recovered; response details unavailable"),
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
            if let rtk_sdk::OutboxStatus::Held(outcome) =
                endpoint.outbox_status(id).await.map_err(domain)?
            {
                return crate::api::reported(
                    operation,
                    outcome,
                    None,
                    Some("PRD §7.7: queued; it is sent once a comparison verifies the space"),
                );
            }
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
    read_endpoint(endpoint.endpoint(), message).await
}

pub(super) async fn read_endpoint(
    endpoint: &rtk_sdk::Endpoint,
    message: rtk_types::MessageRef,
) -> Result<rtk_api::dto::MessageView> {
    let body = endpoint.body(message).await.map_err(domain)?;
    let entry = endpoint
        .history_entry(message)
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "message history"))?;
    view(
        Shown {
            message: entry.message,
            author: entry.sender,
            thread: entry.thread,
            kind: entry.kind,
            at: entry.at,
        },
        body,
    )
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

/// What an external message carries, and who vouches for it (PRD §17.3 "Who can forge each ingest
/// mode", §17.6). `None` is content this build cannot read.
pub(crate) fn outside(external: &rtk_proto::ExternalPayload) -> Option<(Vec<u8>, String)> {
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

/// The public facts of a message a read shows beside its content.
pub(super) struct Shown {
    pub message: rtk_types::MessageRef,
    pub author: rtk_types::PrincipalId,
    pub thread: rtk_types::ThreadId,
    pub kind: rtk_types::Kind,
    pub at: rtk_types::Timestamp,
}

pub(super) fn view(shown: Shown, body: SealedBodyView) -> Result<rtk_api::dto::MessageView> {
    let SealedBodyView {
        payload,
        reply_to,
        refs,
        attachments,
        shared,
        burn_label,
        ..
    } = body;
    let mut provenance = None;
    let (text, secret) = match payload {
        Payload::Text(text) => (Some(text.text), None),
        Payload::Notice(notice) => (Some(notice.text), None),
        Payload::Progress(progress) => (Some(progress.note), None),
        Payload::External(value) if value.source.starts_with("ratatoskr:space/") => {
            let content: rtk_sdk::DerivedContent = rtk_codec::from_slice(&value.content)
                .map_err(|_| Error::malformed("derived content"))?;
            (content.text().map_err(domain)?, None)
        }
        Payload::External(value) => {
            let text = outside(&value).and_then(|(content, statement)| {
                provenance = Some(statement);
                String::from_utf8(content).ok()
            });
            (text, None)
        }
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == rtk_sdk::SUMMARY_CONTROL =>
        {
            let summary: rtk_sdk::SummaryContent =
                rtk_codec::from_slice(&body).map_err(|_| Error::malformed("summary"))?;
            (Some(summary.text), None)
        }
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == rtk_sdk::REPUTATION_RESPONSE_CONTROL =>
        {
            let (_, response): (
                rtk_types::MessageRef,
                rtk_proto::Signed<rtk_sdk::ReputationResponse>,
            ) = rtk_codec::from_slice(&body)
                .map_err(|_| Error::malformed("reputation response"))?;
            (Some(response.statement.text), None)
        }
        // A call that starts and a recording of one are told to everyone in the space (§6.14).
        #[cfg(feature = "calls")]
        payload if rtk_sdk::calls::announcement(&payload).is_some() => (
            rtk_sdk::calls::announcement(&payload).map(str::to_owned),
            None,
        ),
        // A device-key rotation is shown as a low-key event (§4.5).
        Payload::Control(rtk_proto::ControlPayload::Domain { name, body })
            if name == rtk_sdk::DEVICE_ROTATION_CONTROL =>
        {
            let text = rtk_codec::from_slice::<rtk_sdk::DeviceRotationNotice>(&body)
                .ok()
                .map(|notice| {
                    rtk_identity::rotation_text(&notice.principal.to_string(), &notice.rotation)
                });
            (text, None)
        }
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
        message: shown.message,
        author: shown.author,
        thread: shown.thread,
        kind: shown.kind,
        text,
        provenance,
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
        at: shown.at,
        shared: shared.map(|shared| rtk_api::dto::SharedFrom {
            original: shared.original,
            author: shared.author,
            sent_at: shared.sent_at,
            author_verified: shared.author_verified,
        }),
        burn_label,
    })
}
