use super::*;

pub async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    if request.operation() != operation {
        return Err(Error::malformed("link operation mismatch"));
    }
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::Locate, Request::Locate(input)) => {
            let locator = endpoint
                .endpoint()
                .create_locator_artifact(input.target)
                .await
                .map_err(domain)?;
            let url = if input.web {
                let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
                let origin = match config.broker_endpoint() {
                    Some(origin) => Some(origin.to_owned()),
                    None => endpoint.embedded_broker_origin().await?,
                };
                origin
                    .as_deref()
                    .map(|origin| {
                        let destination = rtk_net::Destination::parse(origin).map_err(domain)?;
                        let origin = destination.origin().as_str();
                        let web_origin = origin
                            .strip_prefix("wss://")
                            .map_or_else(|| origin.to_owned(), |host| format!("https://{host}"));
                        let web_origin = url::Url::parse(&web_origin)
                            .map_err(|_| Error::malformed("locator broker origin"))?
                            .origin()
                            .ascii_serialization();
                        rtk_sdk::web_locator(&rtk_sdk::native_locator(&locator), &web_origin)
                            .map_err(domain)
                    })
                    .transpose()?
            } else {
                None
            };
            crate::api::completed(
                operation,
                rtk_api::dto::LocateResult {
                    locator: rtk_api::dto::Rce::new(&locator)
                        .map_err(|_| Error::malformed("locator"))?,
                    url,
                },
            )
        }
        (OperationId::LocatorResolve, Request::LocatorResolve(input)) => {
            let locator = input
                .locator
                .decode()
                .map_err(|_| Error::malformed("locator"))?;
            let resolution = endpoint
                .endpoint()
                .resolve_locator_artifact(locator)
                .await
                .map_err(domain)?;
            let message = match resolution {
                rtk_sdk::LocatorResolution::Resolved(message)
                | rtk_sdk::LocatorResolution::Superseded {
                    latest: message, ..
                } => message,
                rtk_sdk::LocatorResolution::Thread { .. }
                | rtk_sdk::LocatorResolution::Space(_) => {
                    return crate::api::reported(
                        operation,
                        Outcome::TargetMismatch,
                        None,
                        Some("locator does not name a message"),
                    );
                }
            };
            let visible = endpoint
                .endpoint()
                .visible_message(message)
                .await
                .map_err(domain)?;
            let text = match &visible.payload {
                rtk_proto::Payload::Text(payload) => Some(payload.text.clone()),
                _ => None,
            };
            let secret = match &visible.payload {
                rtk_proto::Payload::Secret(payload) => Some(
                    rtk_api::dto::Rce::new(&payload.handle)
                        .map_err(|_| Error::malformed("secret handle"))?,
                ),
                _ => None,
            };
            let refs = visible
                .refs
                .iter()
                .map(|locator| {
                    rtk_api::dto::Rce::new(locator).map_err(|_| Error::malformed("message locator"))
                })
                .collect::<Result<Vec<_>>>()?;
            crate::api::completed(
                operation,
                rtk_api::dto::MessageView {
                    message: visible.message,
                    author: visible.author,
                    thread: visible.thread,
                    kind: visible.kind,
                    text,
                    secret,
                    reply_to: visible.reply_to,
                    refs,
                    attachments: visible
                        .attachments
                        .into_iter()
                        .map(|(index, attachment)| rtk_api::dto::AttachmentInfo {
                            index,
                            name: attachment.name,
                            media_type: attachment.media_type,
                            size: attachment.size,
                        })
                        .collect(),
                    at: visible.at,
                },
            )
        }
        (OperationId::LinkCreate, Request::LinkCreate(input)) => {
            create(operation, input, &endpoint, &context).await
        }
        (OperationId::LinkGet, Request::LinkGet(input)) => {
            let client = endpoint.sequencer().await?;
            let space = link_scope(&endpoint, input.link).await?;
            let summary = client
                .link_get(space, input.link, broker_origin(&endpoint, &context).await?)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, link_view(summary, None))
        }
        (OperationId::LinkList, Request::LinkList(input)) => {
            let mut spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            spaces.sort();
            let cursor: Option<(rtk_types::SpaceId, rtk_types::LinkId)> = input
                .cursor
                .as_deref()
                .map(|cursor| {
                    let (space, link) = cursor
                        .split_once('/')
                        .ok_or_else(|| Error::malformed("link cursor"))?;
                    Ok::<_, Error>((
                        space.parse().map_err(|_| Error::malformed("link cursor"))?,
                        link.parse().map_err(|_| Error::malformed("link cursor"))?,
                    ))
                })
                .transpose()?;
            if cursor.is_some_and(|(space, _)| !spaces.contains(&space)) {
                return Err(Error::malformed("link cursor scope"));
            }
            let client = endpoint.sequencer().await?;
            let origin = broker_origin(&endpoint, &context).await?;
            let mut items = Vec::new();
            let mut next_cursor = None;
            for space in spaces {
                if cursor.is_some_and(|(after, _)| space < after) {
                    continue;
                }
                let after = cursor
                    .filter(|(after, _)| *after == space)
                    .map(|(_, link)| link);
                let remaining = (input.limit as usize).saturating_sub(items.len());
                if remaining == 0 {
                    break;
                }
                let limit = u16::try_from(remaining.min(256))
                    .map_err(|_| Error::malformed("link limit"))?;
                let rows = match client.link_list(space, after, limit, origin.clone()).await {
                    Ok(rows) => rows,
                    // A space the broker does not know (a local-only one) has no links.
                    Err(error) if error.outcome() == Outcome::NotFound => continue,
                    Err(error) => return Err(domain(error)),
                };
                for row in rows {
                    next_cursor = Some(format!("{}/{}", space, row.declaration.link));
                    items.push(link_view(row, None));
                }
                if items.len() == input.limit as usize {
                    break;
                }
            }
            if items.len() < input.limit as usize {
                next_cursor = None;
            }
            crate::api::completed(operation, rtk_api::dto::Page { items, next_cursor })
        }
        (OperationId::LinkRevoke, Request::LinkRevoke(input)) => {
            let client = endpoint.sequencer().await?;
            let space = link_scope(&endpoint, input.link).await?;
            let committed = client
                .revoke_link(space, input.link)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: committed.generation,
                    seq: rtk_types::Seq(committed.position),
                },
            )
        }
        (OperationId::Paste, Request::Paste(input)) => {
            paste(operation, input, &endpoint, &context).await
        }
        (OperationId::LinkOpen | OperationId::LinkRedeem | OperationId::LinkPost, _) => {
            unavailable(
                operation,
                "broker link service is not connected to the local API",
            )
        }
        _ => unavailable(operation, "link operation mismatch"),
    }
}

/// The HTTPS origin of the attached sequencer, which serves the link pages.
async fn broker_origin(endpoint: &EndpointRuntime, context: &DispatchContext) -> Result<String> {
    let config = crate::config::DaemonConfig::from_toml(&context.config.get()?.toml)?;
    let origin = match config.broker_endpoint() {
        Some(origin) => origin.to_owned(),
        None => endpoint
            .embedded_broker_origin()
            .await?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "broker HTTPS origin"))?,
    };
    let origin = origin
        .strip_prefix("wss://")
        .map_or_else(|| origin.clone(), |host| format!("https://{host}"));
    let destination = rtk_net::Destination::parse(&origin).map_err(domain)?;
    Ok(destination.origin().as_str().into())
}

/// A host-trusting surface may not reach a host-confidential space (§3.4 path 3b).
fn frontend(context: &DispatchContext, label: rtk_types::ConfidentialityLabel) -> Result<()> {
    if let Some(frontend) = context.caller.and_then(|caller| caller.frontend) {
        frontend.require_space(label)?;
    }
    Ok(())
}

/// The space of a link this endpoint created.
async fn link_scope(
    endpoint: &EndpointRuntime,
    link: rtk_types::LinkId,
) -> Result<rtk_types::SpaceId> {
    endpoint
        .endpoint()
        .link_scope(link)
        .await
        .map_err(domain)?
        .ok_or_else(|| Error::refused(Outcome::NotFound, "link"))
}

fn link_view(
    summary: rtk_sdk::links::LinkSummary,
    transfer: Option<(rtk_api::dto::TransferId, u32)>,
) -> rtk_api::dto::LinkView {
    let d = summary.declaration;
    rtk_api::dto::LinkView {
        credential_transfer: transfer.map(|(id, _)| id),
        credential_size: transfer.map(|(_, size)| size),
        link: d.link,
        level: d.level,
        verb: d.verb,
        mode: d.mode,
        public_url: summary.public_url,
        expiry: d.expiry,
        credential_proposal: None,
        revoked: matches!(
            summary.state,
            rtk_links::machine::State::Revoked | rtk_links::machine::State::ServingRevoked
        ),
    }
}

async fn create(
    operation: OperationId,
    input: rtk_api::dto::LinkCreateRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    if input.gateway.is_some()
        || input.shortener.is_some()
        || input.approval.is_some()
        || input.verb != rtk_policy::LinkVerb::View
        || !matches!(
            input.level,
            rtk_types::LinkLevel::L1 | rtk_types::LinkLevel::L2
        )
    {
        return Err(Error::refused(
            Outcome::CapabilityAbsent,
            "this link form is not available yet",
        ));
    }
    let pass = match input.passphrase_transfer {
        Some(transfer) => Some(super::transfer::read_completed(context, transfer, 4096).await?),
        None => None,
    };
    create_native(
        operation,
        rtk_sdk::links::LinkCreate {
            space: input.space,
            level: input.level,
            verb: input.verb,
            mode: input.mode,
            messages: input.messages,
            expiry: input.expiry,
            rights: input.rights.into_iter().collect(),
            paste: false,
        },
        pass,
        endpoint,
        context,
    )
    .await
}

/// Plan, run and report one creation, staging the creator's private factor for the caller.
async fn create_native(
    operation: OperationId,
    native: rtk_sdk::links::LinkCreate,
    pass: Option<zeroize::Zeroizing<Vec<u8>>>,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    let info = endpoint
        .endpoint()
        .space_info(native.space)
        .await
        .map_err(domain)?;
    frontend(context, info.label)?;
    let origin = broker_origin(endpoint, context).await?;
    let prepared = endpoint
        .endpoint()
        .prepare_link(native, origin, pass)
        .await
        .map_err(domain)?;
    let client = endpoint.sequencer().await?;
    let created = match client.create_link(prepared.link).await {
        Ok(created) => created,
        Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                None,
            );
        }
        Err(error) => return Err(domain(error)),
    };
    // The creation is durable; what follows only hands the creator its factor, and its failure
    // is never reported as a failed creation.
    let continuation = async {
        let transfer = match &created.credential {
            Some(bytes) => Some((
                super::transfer::stage_bytes(context, bytes).await?,
                u32::try_from(bytes.len()).map_err(|_| Error::malformed("link credential"))?,
            )),
            None => None,
        };
        context
            .changes
            .send_modify(|value| *value = value.wrapping_add(1));
        crate::api::completed(operation, link_view(created.summary.clone(), transfer))
    };
    continuation.await.map_err(|_| {
        Error::refused(
            Outcome::OutcomeUnknown { reason: None },
            "link created; local continuation unavailable",
        )
    })
}

/// The one-off share (§13.10): the content is a message in a transient note-to-self space of
/// the creator, and the link is an ordinary L1 (L2 with a passphrase) `view` of it.
async fn paste(
    operation: OperationId,
    input: rtk_api::dto::PasteRequest,
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
) -> Result<Value> {
    if input.passphrase_proposal.is_some() {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "a passphrase proposal is not a decryption factor; use the private passphrase handoff",
        ));
    }
    const LIMIT: u64 = 700 * 1024;
    let intent = rtk_proto::tagged_digest(
        "ratatoskr.daemon.paste-intent/1",
        &(endpoint.device(), &input),
    )
    .map_err(domain)?;
    let pass = match input.passphrase_transfer {
        Some(transfer) => Some(super::transfer::read_completed(context, transfer, 4096).await?),
        None => None,
    };
    let template = endpoint.release_template(rtk_policy::SpaceTemplate::Solo)?;
    let space = endpoint
        .endpoint()
        .prepare_paste(intent, input.expiry, template)
        .await
        .map_err(domain)?;
    frontend(
        context,
        endpoint
            .endpoint()
            .space_info(space)
            .await
            .map_err(domain)?
            .label,
    )?;
    endpoint.publish_space(space).await?;
    let client = endpoint.sequencer().await?;
    let outbox = match endpoint
        .endpoint()
        .paste_note(intent)
        .await
        .map_err(domain)?
    {
        // A retry: the first attempt queued the note, whose attachment is not prepared again.
        Some(outbox) => outbox,
        None => {
            let reader: Box<dyn std::io::Read + Send> = match input.content.source {
                rtk_api::dto::AttachmentSource::Inline { data } => {
                    if data.len() as u64 > LIMIT {
                        return Err(Error::refused(Outcome::Overloaded, "paste size bound"));
                    }
                    Box::new(std::io::Cursor::new(zeroize::Zeroizing::new(data)))
                }
                rtk_api::dto::AttachmentSource::Staged { upload } => {
                    let file = super::transfer::open_completed(context, upload).await?;
                    if file.metadata().await?.len() > LIMIT {
                        return Err(Error::refused(Outcome::Overloaded, "paste size bound"));
                    }
                    Box::new(file.into_std().await)
                }
                rtk_api::dto::AttachmentSource::Stored { .. } => {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "a paste is new content, not a stored attachment",
                    ));
                }
            };
            let attachment = endpoint
                .endpoint()
                .prepare_attachment(
                    space,
                    reader,
                    input.content.name,
                    input.content.media_type,
                    LIMIT,
                    client.as_ref(),
                )
                .await
                .map_err(domain)?;
            endpoint
                .endpoint()
                .queue_paste(intent, attachment)
                .await
                .map_err(domain)?
        }
    };
    client
        .wait_accepted(outbox, std::time::Duration::from_secs(30))
        .await
        .map_err(domain)?;
    let message = endpoint
        .endpoint()
        .paste_message(intent)
        .await
        .map_err(domain)?;
    create_native(
        operation,
        rtk_sdk::links::LinkCreate {
            space,
            level: if pass.is_some() {
                rtk_types::LinkLevel::L2
            } else {
                rtk_types::LinkLevel::L1
            },
            verb: rtk_policy::LinkVerb::View,
            mode: if input.once {
                rtk_policy::RetrievalMode::Once
            } else {
                rtk_policy::RetrievalMode::Repeatable
            },
            messages: vec![message],
            expiry: input.expiry,
            rights: Default::default(),
            paste: true,
        },
        pass,
        endpoint,
        context,
    )
    .await
}
