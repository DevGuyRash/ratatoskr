use super::*;
use rtk_env::log::{Step, note};
use rtk_policy::SpaceTemplate;
use rtk_sdk::SpaceKind;

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::SpaceList, Request::SpaceList(input)) => {
            let mut items = Vec::new();
            for space in endpoint.endpoint().spaces().await.map_err(domain)? {
                if input.space.is_some_and(|selected| selected != space) {
                    continue;
                }
                items.push(held(&endpoint, space).await?);
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::SpaceGet, Request::SpaceGet(input)) => {
            let sdk = endpoint.endpoint();
            let (source, through) = sdk.recovery_prefix(input.space).await.map_err(domain)?;
            let mut view = held(&endpoint, source).await?;
            if let Some(through) = through {
                view.agents_held = Some(if source == input.space {
                    format!(
                        "This space is closed. Its agreed history ends at position {}. Use the new group for messages.",
                        through.0
                    )
                } else {
                    format!(
                        "This read-only archive shows the original policy through position {}. The new group is not serving.",
                        through.0
                    )
                });
                return crate::api::completed(operation, view);
            }
            let holds = sdk.introduction_holds(input.space).await.map_err(domain)?;
            view.introductions_held = holds.into_iter().map(introduction_hold).collect();
            if view.closed.is_none() && !view.removed {
                let missing = sdk.undeclared_egress(input.space).await.map_err(domain)?;
                view.undeclared = missing.map(|missing| undeclared(input.space, &missing));
                super::labels::check_secret_destinations(&context, &mut view).await;
            }
            crate::api::completed(operation, view)
        }
        (OperationId::SpaceCreate, Request::SpaceCreate(input)) => {
            guided(
                operation,
                create(operation, input, &endpoint, &context).await,
                &endpoint,
            )
            .await
        }
        (OperationId::TemplateApply, Request::TemplateApply(input)) => {
            guided(
                operation,
                create(operation, input.create, &endpoint, &context).await,
                &endpoint,
            )
            .await
        }
        (OperationId::TemplateList, Request::TemplateList(input)) => {
            let verified = endpoint
                .endpoint()
                .release_verified()
                .await
                .map_err(domain)?;
            let mut items = SpaceTemplate::ALL
                .into_iter()
                .map(|template| {
                    template_view(&rtk_policy::TemplateDocument::builtin(template), verified)
                })
                .collect::<Result<Vec<_>>>()?;
            for document in crate::templates::installed(endpoint.state_directory()).await? {
                // One that no longer stands, as after its root's rotation, does not hide the rest.
                match endpoint
                    .endpoint()
                    .check_template_publisher(document.clone())
                    .await
                {
                    Ok(()) => items.push(template_view(&document, verified)?),
                    Err(error) => rtk_env::log::note!(
                        Warn,
                        rtk_env::log::Step::Policy,
                        "installed space template left out of the list",
                        outcome = error.outcome()
                    ),
                }
            }
            crate::api::completed(operation, super::thread::page(items, &input)?)
        }
        (OperationId::TemplateGet, Request::TemplateGet(input)) => {
            let template = template_for(&endpoint, &input.template).await?;
            let verified = endpoint
                .endpoint()
                .release_verified()
                .await
                .map_err(domain)?;
            crate::api::completed(operation, template_view(&template, verified)?)
        }
        (OperationId::SpaceUpdate, Request::SpaceUpdate(input)) => {
            let current = endpoint
                .endpoint()
                .managed_group_policy(input.space)
                .await
                .map_err(domain)?;
            let mut group = current.clone();
            if let Some(required) = input.required_capabilities {
                group.required = required.into_iter().collect();
            }
            group.required_proven.extend(input.required_proven);
            if let Some(profile) = input.profile {
                group.profile = profile.into();
            }
            if let Some(history) = input.history_policy {
                group.history = history_for(
                    history,
                    input.archive_custodians.unwrap_or_default(),
                    input.retention,
                    endpoint
                        .endpoint()
                        .operational_defaults()
                        .await
                        .map_err(domain)?
                        .burn_ceiling,
                )?;
            }
            let witness_k = if let Some(witnesses) = input.witnesses {
                group.witness_keys = endpoint
                    .endpoint()
                    .management_witnesses(
                        witnesses.witnesses.into_iter().map(|id| id.0).collect(),
                        witnesses.threshold.into(),
                    )
                    .await
                    .map_err(domain)?;
                Some(witnesses.threshold.into())
            } else {
                None
            };
            let change = rtk_sdk::space_management::PolicyChange {
                policy: input.policy,
                confidentiality: input.confidentiality,
                discoverability: input.discoverability,
                retention: input.retention,
                group: (group != current).then_some(group),
                kt_max_staleness: input.kt_max_staleness,
                verified_within: input.verified_within.map(verified_within),
                witness_k,
                goes_public: input.goes_public,
                register_writers: input.register_writers.map(register_writers),
                linked_ceiling: input
                    .linked_ceiling
                    .map(|names| {
                        names
                            .iter()
                            .map(rtk_policy::Right::new)
                            .collect::<std::result::Result<_, _>>()
                    })
                    .transpose()
                    .map_err(|_| Error::malformed("a right in linked_ceiling"))?,
                ..Default::default()
            };
            commit_policy(
                operation,
                input.space,
                input.if_generation,
                change,
                &endpoint,
            )
            .await
        }
        (OperationId::SpaceAutoAdmit, Request::SpaceAutoAdmit(input)) => {
            auto_admit(operation, input, &endpoint).await
        }
        (OperationId::SpacePolicySetEnvelope, Request::SpacePolicySetEnvelope(input)) => {
            endpoint
                .endpoint()
                .check_space_administration(input.space)
                .await
                .map_err(domain)?;
            use rtk_api::dto::ExistingMessages;
            if input.existing_messages == Some(ExistingMessages::Preview) {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "This time limit affects existing chat messages through the current position. It can shorten their lifetime and cannot be undone. To proceed set existing_messages to confirm-irreversible.",
                ));
            }
            // Complete envelope edits include trigger/auditor options and therefore use the
            // SDK's freshness gate. The dedicated protective legal-hold path remains usable
            // before feeds are available (PRD §8.3).
            endpoint
                .sequencer()
                .await?
                .refresh_authority()
                .await
                .map_err(domain)?;
            use rtk_sdk::space_management::{RetentionOptions, TriggerKind};
            let allowed_triggers = input
                .allowed_triggers
                .into_iter()
                .map(|kind| match kind {
                    rtk_api::dto::BurnTriggerKind::ViewOnce => TriggerKind::ViewOnce,
                    rtk_api::dto::BurnTriggerKind::AfterNReads => TriggerKind::AfterNReads,
                    rtk_api::dto::BurnTriggerKind::AtTime => TriggerKind::AtTime,
                    rtk_api::dto::BurnTriggerKind::AfterDuration => TriggerKind::AfterDuration,
                    rtk_api::dto::BurnTriggerKind::AfterAck => TriggerKind::AfterAck,
                    rtk_api::dto::BurnTriggerKind::OnOperationalClose => {
                        TriggerKind::OnOperationalClose
                    }
                    rtk_api::dto::BurnTriggerKind::OnDisputeClose => TriggerKind::OnDisputeClose,
                    rtk_api::dto::BurnTriggerKind::OnSpaceClose => TriggerKind::OnSpaceClose,
                })
                .collect();
            let default_burn = rtk_proto::HeaderBurnClass {
                triggers: rtk_types::BurnClass::new(input.default_burn),
                hide_until_floor: false,
            };
            let change = rtk_sdk::space_management::PolicyChange {
                tighten_existing: input.existing_messages
                    == Some(ExistingMessages::ConfirmIrreversible),
                retention: Some(input.retention),
                retention_options: Some(RetentionOptions {
                    allowed_triggers,
                    compact_tombstones: input.compact_tombstones,
                    force_mls_update: input.force_mls_update,
                    reporting: input.reporting,
                }),
                default_burn: Some(default_burn),
                auditor: Some(input.auditor),
                ..Default::default()
            };
            commit_policy(
                operation,
                input.space,
                input.if_generation,
                change,
                &endpoint,
            )
            .await
        }
        (OperationId::SpacePolicySetThreshold, Request::SpacePolicySetThreshold(input)) => {
            let change = rtk_sdk::space_management::PolicyChange {
                approval_threshold: Some(input.threshold as usize),
                ..Default::default()
            };
            commit_policy(
                operation,
                input.space,
                input.if_generation,
                change,
                &endpoint,
            )
            .await
        }
        (OperationId::SpacePolicySetPadding, Request::SpacePolicySetPadding(input)) => {
            let change = rtk_sdk::space_management::PolicyChange {
                size_buckets: Some(input.size_buckets.unwrap_or_default()),
                ..Default::default()
            };
            commit_policy(
                operation,
                input.space,
                input.if_generation,
                change,
                &endpoint,
            )
            .await
        }
        (OperationId::SpaceLegalHoldApply, Request::SpaceLegalHoldApply(input)) => {
            let policy = endpoint
                .endpoint()
                .managed_policy(input.space)
                .await
                .map_err(domain)?;
            if input.floor < policy.retention_floor {
                return Err(Error::refused(
                    Outcome::PolicyDenied,
                    "legal hold cannot lower the floor",
                ));
            }
            let ceiling = match (input.ceiling, policy.retention_ceiling) {
                (Some(value), old) if old.is_none_or(|previous| value >= previous) => {
                    Some(value.max(input.floor))
                }
                (None, Some(old)) => Some(old.max(input.floor)),
                (None, None) => None,
                _ => {
                    return Err(Error::refused(
                        Outcome::PolicyDenied,
                        "legal hold cannot lower the ceiling",
                    ));
                }
            };
            let retention = rtk_types::RetentionClass::new(input.floor, ceiling)
                .ok_or_else(|| Error::malformed("retention envelope"))?;
            commit_policy(
                operation,
                input.space,
                input.if_generation,
                rtk_sdk::space_management::PolicyChange {
                    retention: Some(retention),
                    ..Default::default()
                },
                &endpoint,
            )
            .await
        }
        (OperationId::SpaceInvite, Request::SpaceInvite(input)) => {
            let principal = super::handle::target(&context, &endpoint, input.target).await?;
            context.introducible(principal).await;
            endpoint
                .endpoint()
                .invite_member(input.space, principal, input.note)
                .await
                .map_err(domain)?;
            let elsewhere = std::time::Duration::ZERO;
            let sent = context
                .decided(&endpoint, principal, input.space, elsewhere)
                .await?;
            crate::api::completed(operation, super::airlock::sent_view(sent))
        }
        (OperationId::SpaceInviteWithdraw, Request::SpaceInviteWithdraw(input)) => {
            let withdrawn = endpoint
                .endpoint()
                .withdraw_invitation(input.space, input.principal)
                .await
                .map_err(domain)?;
            context.lifecycle.introductions.notify_one();
            if withdrawn == rtk_sdk::Withdrawn::OnItsWay {
                return crate::api::reported(operation, Outcome::DurablyQueued, None, None);
            }
            crate::api::completed(operation, rtk_api::dto::Empty {})
        }
        (OperationId::SpaceSearch, Request::SpaceSearch(input)) => {
            search(operation, input, &endpoint).await
        }
        (OperationId::SpaceRemove, Request::SpaceRemove(input)) => {
            if input.device.is_some() != input.since.is_some() {
                return Err(Error::malformed(
                    "supply device and since together from space.get",
                ));
            }
            let member = (
                input.principal,
                input.device.zip(input.since.map(rtk_types::Seq)),
            );
            remove(operation, input.space, member, &context, &endpoint).await
        }
        (OperationId::SpaceLeave, Request::SpaceLeave(input)) => {
            let sdk = endpoint.endpoint();
            if !input.leave_unadministered
                && sdk.administers_alone(input.space).await.map_err(domain)?
            {
                return crate::api::reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some(
                        "nothing changed: you are the only one who administers this space, and once you left nobody could invite, remove members or change roles there. Give somebody a role with the right `space:admin` first (`rtk role create`), or leave all the same with `rtk space leave SPACE --unadministered`",
                    ),
                );
            }
            remove(
                operation,
                input.space,
                (endpoint.principal(), None),
                &context,
                &endpoint,
            )
            .await
        }
        (OperationId::SpaceClose, Request::SpaceClose(input)) => {
            close(operation, input.space, &endpoint).await
        }
        (OperationId::Dm, Request::Dm(input)) => {
            use rtk_api::dto::DmRequest;
            let template = rtk_policy::TemplateDocument::builtin(SpaceTemplate::Direct);
            let mut choosing = None;
            let direct = match input {
                DmRequest::FromBridged { from_bridged } => {
                    endpoint
                        .endpoint()
                        .open_direct_from_bridged(from_bridged, template)
                        .await
                }
                DmRequest::Direct { target, new, note } => {
                    let peer = super::handle::target(&context, &endpoint, target).await?;
                    context.introducible(peer).await;
                    let sdk = endpoint.endpoint();
                    if !new {
                        choosing = Some(endpoint.direct_opens.lock().await);
                    }
                    if !new && sdk.direct_space(peer).await.map_err(domain)?.is_none() {
                        if let Some(incoming) = sdk.incoming_direct(peer).await.map_err(domain)? {
                            drop(choosing);
                            return incoming_conversation(
                                operation, &context, &endpoint, peer, incoming,
                            )
                            .await;
                        }
                        // Asked again, the same introduction goes on waiting.
                        let waiting = sdk.waiting_introduction(peer).await.map_err(domain)?;
                        if let Some((space, proposal)) = waiting {
                            drop(choosing);
                            return introduced(
                                operation, &context, &endpoint, peer, space, proposal,
                            )
                            .await;
                        }
                    }
                    sdk.open_direct(template, peer, new, note).await
                }
            }
            .map_err(domain)?;
            match direct {
                rtk_sdk::DirectSpace::Existing(space) => crate::api::completed(
                    operation,
                    space_view(
                        &endpoint
                            .endpoint()
                            .space_info(space)
                            .await
                            .map_err(domain)?,
                    ),
                ),
                rtk_sdk::DirectSpace::Proposed { space, invitation } => {
                    // The daemon seals it to the peer's devices and opens the space when the
                    // peer's controller accepts; the proposal carries the same invitation for a
                    // peer that is reached another way.
                    endpoint
                        .endpoint()
                        .introduce((*invitation).clone())
                        .await
                        .map_err(domain)?;
                    let peer = invitation.statement.invitee;
                    let proposal = endpoint
                        .endpoint()
                        .prepare_outgoing_invitation(*invitation)
                        .await
                        .map_err(domain)?;
                    drop(choosing);
                    introduced(operation, &context, &endpoint, peer, space, proposal.id).await
                }
            }
        }
        (OperationId::SpaceFork, Request::SpaceFork(input)) => {
            let template = template_for(&endpoint, &input.create.template).await?;
            let options = creation_options(&endpoint, input.create).await?;
            let client = endpoint.sequencer().await.ok();
            let space = match endpoint
                .endpoint()
                .fork_space(input.sources, template, options, client.is_some())
                .await
            {
                Ok(space) => space,
                Err(rtk_sdk::SdkError::CeremonyRequired(proposal)) => {
                    return crate::api::reported(
                        operation,
                        Outcome::CeremonyRequired,
                        Some(proposal),
                        Some(
                            "PRD §6.6, §6.9, §20.1 CER-4: approve declassification to the weaker destination",
                        ),
                    );
                }
                Err(error) => return Err(domain(error)),
            };
            if let Some(client) = client {
                endpoint
                    .endpoint()
                    .publish_space(&client, space)
                    .await
                    .map_err(domain)?;
                endpoint
                    .endpoint()
                    .complete_held_files(space, rtk_proto::MAX_BUNDLE_LEN as u64, client.as_ref())
                    .await
                    .map_err(domain)?;
                client.flush();
            }
            crate::api::completed(
                operation,
                space_view(
                    &endpoint
                        .endpoint()
                        .space_info(space)
                        .await
                        .map_err(domain)?,
                ),
            )
        }
        _ => Err(Error::malformed("space operation mismatch")),
    }
}

async fn template_for(
    endpoint: &EndpointRuntime,
    id: &rtk_types::CapabilityId,
) -> Result<rtk_policy::TemplateDocument> {
    if let Some(template) = SpaceTemplate::named(id.as_str()) {
        return Ok(rtk_policy::TemplateDocument::builtin(template));
    }
    let document = crate::templates::installed(endpoint.state_directory())
        .await?
        .into_iter()
        .find(|document| document.id() == id.as_str())
        .ok_or_else(|| Error::refused(Outcome::NotFound, "Unknown template."))?;
    endpoint
        .endpoint()
        .check_template_publisher(document.clone())
        .await
        .map_err(domain)?;
    Ok(document)
}

fn template_view(
    template: &rtk_policy::TemplateDocument,
    release_verified: bool,
) -> Result<rtk_api::dto::TemplateView> {
    Ok(rtk_api::dto::TemplateView {
        id: template
            .id()
            .parse()
            .map_err(|_| Error::malformed("template id"))?,
        description: match template.publisher {
            rtk_policy::TemplatePublisher::Release => template.template.description().to_owned(),
            rtk_policy::TemplatePublisher::Org(org) => {
                format!(
                    "Published by {org}. Based on {}: {}",
                    template.template.id(),
                    template.template.description()
                )
            }
        },
        publisher: match template.publisher {
            rtk_policy::TemplatePublisher::Release if release_verified => {
                rtk_api::dto::TemplateSource::Release
            }
            rtk_policy::TemplatePublisher::Release => rtk_api::dto::TemplateSource::Program,
            rtk_policy::TemplatePublisher::Org(org) => {
                rtk_api::dto::TemplateSource::Organization { org }
            }
        },
        confidentiality: template.policy.confidentiality,
        discoverability: template.policy.discoverability,
        required_capabilities: match template.template {
            SpaceTemplate::Direct => Some("space.direct"),
            _ if template.policy.confidentiality == rtk_types::Confidentiality::Transparent => {
                Some(rtk_types::capabilities::SPACE_TRANSPARENT)
            }
            _ => None,
        }
        .map(|id| {
            id.parse()
                .map_err(|_| Error::malformed("template capability"))
        })
        .into_iter()
        .collect::<Result<_>>()?,
        document: rtk_api::dto::Rce::new(template).map_err(|_| Error::malformed("template"))?,
    })
}

/// A member nobody new can be introduced to, and what ends that.
fn introduction_hold(
    (principal, why): (rtk_types::PrincipalId, rtk_sdk::HoldReason),
) -> rtk_api::dto::IntroductionHoldView {
    use rtk_api::dto::IntroductionHoldReason as Reason;
    let (reason, way_out) = match why {
        rtk_sdk::HoldReason::DeviceNotListed => (
            Reason::DeviceNotListed,
            "it ends when the key-transparency log lists the member's devices, or when an \
             administrator removes from the space the device it does not list",
        ),
        rtk_sdk::HoldReason::LogNotRead => (
            Reason::LogNotRead,
            "it ends when this daemon reaches the key-transparency log; the next request to join \
             asks it",
        ),
        rtk_sdk::HoldReason::OrgNotTrusted => (
            Reason::OrgNotTrusted,
            "it ends when the member's organization is pinned again under a root nobody stole",
        ),
    };
    rtk_api::dto::IntroductionHoldView {
        principal,
        reason,
        way_out: way_out.into(),
    }
}

/// What a creator without controller separation is told: both ways to a group space (§25 F1).
const SEPARATE_OR_ACCEPT: &str = "whoever administers this space needs a controller its agents \
    cannot reach: run `rtk enroll --add-device` here and `rtkd device join` on another machine of \
    yours, or create the space with `rtk space create --name NAME --without-separation`, which its \
    label and every invitation to it then say";

/// Search a transparent space's posts at its broker (PRD §6.10, §13.1).
async fn search(
    operation: OperationId,
    input: rtk_api::dto::SpaceSearchRequest,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    use rtk_api::dto::{PostOrderView, PostView};
    if !(1..=50).contains(&input.limit) {
        return Err(Error::malformed("search limit"));
    }
    let before = input
        .cursor
        .map(|cursor| cursor.parse().map(rtk_types::Seq))
        .transpose()
        .map_err(|_| Error::malformed("search cursor"))?;
    let found = endpoint
        .sequencer_for(input.space)
        .await?
        .search_posts(
            input.space,
            input.query,
            match input.order {
                PostOrderView::Newest => rtk_sdk::PostOrder::Newest,
                PostOrderView::Reactions => rtk_sdk::PostOrder::Reactions,
            },
            before,
            input.limit,
        )
        .await
        .map_err(domain)?;
    let items = found
        .posts
        .into_iter()
        .map(|post| {
            Ok(PostView {
                message: post.message,
                thread: post.thread,
                device: post.device,
                author: post.author,
                text: post.text,
                at: post.at,
                reactions: post
                    .reactions
                    .into_iter()
                    .map(|(token, count)| match serde_json::to_value(token) {
                        Ok(Value::String(name)) => Ok((name, count)),
                        _ => Err(Error::malformed("reaction token")),
                    })
                    .collect::<Result<_>>()?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    crate::api::completed(
        operation,
        rtk_api::dto::Page {
            items,
            next_cursor: found.continue_before.map(|seq| seq.0.to_string()),
        },
    )
}

async fn create(
    operation: OperationId,
    input: rtk_api::dto::SpaceCreateRequest,
    endpoint: &EndpointRuntime,
    context: &DispatchContext,
) -> Result<Value> {
    let (template, kind, options) = creation_plan(endpoint, input).await?;
    let sdk = endpoint.endpoint();
    let client = endpoint.sequencer().await.ok();
    let created = match &client {
        Some(_) => {
            sdk.create_pending_named_space(template, kind, options)
                .await
        }
        None => sdk.create_named_space(template, kind, options).await,
    };
    let space = match created {
        Err(error) if error.outcome() == Outcome::SeparationRequired => {
            let reason = format!("{SEPARATE_OR_ACCEPT}.{}", reachable_keys(endpoint).await);
            return crate::api::reported(
                operation,
                Outcome::SeparationRequired,
                None,
                Some(&reason),
            );
        }
        created => created.map_err(domain)?,
    };
    if let Some(client) = client {
        sdk.publish_space(&client, space).await.map_err(domain)?;
        client.flush();
    }
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        operation,
        space_view(
            &endpoint
                .endpoint()
                .space_info(space)
                .await
                .map_err(domain)?,
        ),
    )
}

/// A crossing proposal can arrive before the command or while it waits.
async fn incoming_conversation(
    operation: OperationId,
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    peer: rtk_types::PrincipalId,
    incoming: rtk_sdk::IncomingDirect,
) -> Result<Value> {
    match incoming {
        rtk_sdk::IncomingDirect::Held(proposal) => crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(
                "they already introduced themselves: read it with `rtk confirm PROPOSAL` and decide",
            ),
        ),
        rtk_sdk::IncomingDirect::Opening(space) => {
            context.opened(endpoint, peer).await?;
            let info = endpoint
                .endpoint()
                .space_info(space)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, space_view(&info))
        }
    }
}

/// What `dm` answers about an introduction on its way: the open space, or that it waits.
async fn introduced(
    operation: OperationId,
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
    peer: rtk_types::PrincipalId,
    space: rtk_types::SpaceId,
    proposal: rtk_types::ProposalId,
) -> Result<Value> {
    let elsewhere = std::time::Duration::from_secs(10);
    let sent = context.decided(endpoint, peer, space, elsewhere).await?;
    if sent.status == rtk_sdk::IntroductionStatus::Accepted {
        let info = endpoint.endpoint().space_info(space).await;
        return crate::api::completed(operation, space_view(&info.map_err(domain)?));
    }
    if sent.reuse_direct && sent.status == rtk_sdk::IntroductionStatus::Ended(Outcome::NotAdmitted)
    {
        let sdk = endpoint.endpoint();
        if let Some(incoming) = sdk.incoming_direct(peer).await.map_err(domain)? {
            return incoming_conversation(operation, context, endpoint, peer, incoming).await;
        }
        if let Some(open) = sdk.direct_space(peer).await.map_err(domain)? {
            let info = sdk.space_info(open).await.map_err(domain)?;
            return crate::api::completed(operation, space_view(&info));
        }
    }
    // The broker knows nobody to hold it for, so it waits for no person (§12.9, §18.1).
    if sent.status == rtk_sdk::IntroductionStatus::Ended(Outcome::NotFound) {
        return crate::api::reported(
            operation,
            Outcome::NotFound,
            Some(proposal),
            Some(
                "nobody with this identity takes introductions at your server or at a partner organization's. If their server is another organization's, whoever runs yours can list it as a partner with `rtkd org-root partners`",
            ),
        );
    }
    if let rtk_sdk::IntroductionStatus::Ended(outcome) = sent.status {
        if outcome == Outcome::SignatureInvalid {
            return crate::api::reported(operation, outcome, None, Some(super::airlock::MISMATCH));
        }
        return crate::api::reported(
            operation,
            outcome,
            None,
            Some(
                "the introduction ended without a conversation. Who or what ended it is not told. Repeat this command with `--new` to ask again",
            ),
        );
    }
    // Nobody thinks about what never left this machine (§12.9).
    if !sent.submitted {
        if endpoint
            .endpoint()
            .who(peer)
            .await
            .map_err(domain)?
            .credential
            .is_none()
        {
            return crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(proposal),
                Some(
                    "Their home organization is not known yet. Nobody was asked. This device will check again and send the introduction once it can verify who they are.",
                ),
            );
        }
        return crate::api::reported(
            operation,
            Outcome::CeremonyRequired,
            Some(proposal),
            Some(
                "nobody was asked yet: the introduction has not left this machine. It goes out by itself once your server can be reached and your organization's key-transparency log shows this device. Repeat this command to see what came of it",
            ),
        );
    }
    crate::api::reported(
        operation,
        Outcome::CeremonyRequired,
        Some(proposal),
        Some(
            "they are asked first, and nothing tells their silence from a no. The conversation opens by itself once they accept: `rtk airlock list` shows whether they did, and repeating this command opens it or goes on waiting",
        ),
    )
}

/// A space refused for where this principal's controller keys are (§12.9, §25 F1) says where they
/// are and what a person can do about it.
pub(super) async fn guided(
    operation: OperationId,
    result: Result<Value>,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    let Err(error) = result else { return result };
    if error.outcome() != Outcome::SeparationRequired {
        return Err(error);
    }
    let reason = format!(
        "PRD §12.9: this principal's controller keys must be where its agents cannot reach them. Run `rtk enroll --add-device` here and `rtkd device join` on another machine of yours.{}",
        reachable_keys(endpoint).await
    );
    crate::api::reported(operation, Outcome::SeparationRequired, None, Some(&reason))
}

/// Which of this principal's controller keys its agents can reach, and where each is.
async fn reachable_keys(endpoint: &EndpointRuntime) -> String {
    let mut reason = String::new();
    if let Ok(custody) = endpoint
        .endpoint()
        .controller_custody(endpoint.principal(), endpoint.device())
        .await
    {
        for key in custody
            .iter()
            .filter(|key| key.basis.separation() == rtk_types::ControllerSeparation::Cc3)
        {
            reason.push_str(" A controller key is ");
            reason.push_str(&key.basis.label());
            reason.push('.');
        }
    }
    reason
}

pub(super) fn history_choice(history: &rtk_mls::HistoryPolicy) -> rtk_api::dto::HistoryPolicy {
    match history {
        rtk_mls::HistoryPolicy::None => rtk_api::dto::HistoryPolicy::None,
        rtk_mls::HistoryPolicy::ReShare => rtk_api::dto::HistoryPolicy::ReShare,
        rtk_mls::HistoryPolicy::Archive { .. } => rtk_api::dto::HistoryPolicy::Archive,
    }
}
fn history_for(
    history: rtk_api::dto::HistoryPolicy,
    custodians: Vec<rtk_types::PrincipalId>,
    retention: Option<rtk_types::RetentionClass>,
    burn_ceiling: rtk_types::DurationMs,
) -> Result<rtk_mls::HistoryPolicy> {
    Ok(match history {
        rtk_api::dto::HistoryPolicy::None => rtk_mls::HistoryPolicy::None,
        rtk_api::dto::HistoryPolicy::ReShare => rtk_mls::HistoryPolicy::ReShare,
        rtk_api::dto::HistoryPolicy::Archive => rtk_mls::HistoryPolicy::Archive {
            custodians: custodians.into_iter().collect(),
            retention: retention
                .and_then(|value| value.ceiling())
                .unwrap_or(burn_ceiling),
        },
    })
}
pub(super) async fn commit_policy(
    operation: OperationId,
    space: rtk_types::SpaceId,
    base: rtk_types::Generation,
    change: rtk_sdk::space_management::PolicyChange,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    let committed = apply_policy(space, base, change, endpoint).await?;
    if matches!(
        operation,
        OperationId::SpaceUpdate | OperationId::SpaceAutoAdmit
    ) {
        crate::api::completed(
            operation,
            space_view(
                &endpoint
                    .endpoint()
                    .space_info(space)
                    .await
                    .map_err(domain)?,
            ),
        )
    } else {
        crate::api::completed(operation, committed)
    }
}
/// What a person reads before a transparent space becomes Listed (PRD §6.2, §17.5).
const GOES_PUBLIC: &str = "Listing this transparent space makes public everything said in it from now on: anyone can search it and read it in a feed. What was said before stays with the members and the host. To list it, repeat the change with \"goes_public\": true.";
/// Sequence one policy change of a space and bring the broker in line with it.
pub(super) async fn apply_policy(
    space: rtk_types::SpaceId,
    base: rtk_types::Generation,
    change: rtk_sdk::space_management::PolicyChange,
    endpoint: &EndpointRuntime,
) -> Result<rtk_api::dto::Committed> {
    if !change.goes_public
        && endpoint
            .endpoint()
            .goes_public(space, &change)
            .await
            .map_err(domain)?
    {
        return Err(Error::refused(Outcome::PolicyDenied, GOES_PUBLIC));
    }
    // `list` alone may change whether a space is listed, and its card (§13.9), which the SDK
    // decides. Whoever may not make another change is told so, whether or not a broker answers.
    if change.successors.is_none()
        && change.policy.is_none()
        && change.discoverability.is_none()
        && change.card.is_none()
    {
        endpoint
            .endpoint()
            .check_space_administration(space)
            .await
            .map_err(domain)?;
    }
    let client = endpoint.sequencer_for(space).await?;
    let (outbox, generation) = endpoint
        .endpoint()
        .change_space_policy(space, base, change)
        .await
        .map_err(domain)?;
    client.flush();
    let sdk = endpoint.endpoint();
    let seq = match sdk.commit_native_change(&client, outbox).await {
        Ok(seq) => seq,
        Err(error) => return Err(not_done(sdk, outbox, error).await),
    };
    // The members have the change. The broker decides by a policy of its own what it shows and to whom.
    if let Err(error) = sdk.publish_managed_policy(&client, space).await {
        let outcome = error.outcome();
        return Err(
            match rtk_sdk::space_management::publication_refused(&outcome) {
                true => Error::refused(
                    outcome,
                    "the members have this change, but the broker refused to go by it in what it shows and to whom. Look at the space before you change it again",
                ),
                false => Error::refused(
                    Outcome::OutcomeUnknown { reason: None },
                    "the members have this change. The broker has not confirmed yet that it goes by it in what it shows and to whom, and this daemon sees to that by itself. You need not repeat the change",
                ),
            },
        );
    }
    Ok(rtk_api::dto::Committed { generation, seq })
}
/// Set or end a space's auto-admission (PRD §13.2). The label the rule produces is computed here
/// and stated back: a caller that does not repeat it has not seen it, whatever surface it used.
async fn auto_admit(
    operation: OperationId,
    input: rtk_api::dto::AutoAdmitRequest,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    let mut change = rtk_sdk::space_management::PolicyChange::default();
    if let Some(rule) = input.rule {
        let rule = rtk_sdk::AutoAdmitRule {
            agent: rule.agent,
            agent_operator: rule.agent_operator,
            orgs: rule
                .orgs
                .into_iter()
                .map(|accepted| (accepted.org, accepted.operator))
                .collect(),
        };
        endpoint
            .endpoint()
            .check_space_administration(input.space)
            .await
            .map_err(domain)?;
        let (label, meaning) = endpoint
            .endpoint()
            .auto_admit_label(input.space, rule.clone())
            .await
            .map_err(domain)?;
        if input.label != Some(label) {
            return crate::api::reported(
                operation,
                Outcome::PolicyDenied,
                None,
                Some(&format!(
                    "PRD §13.2: with this admission rule the space is {label}. {meaning} A member that is removed can come straight back while the rule covers it. To choose it, repeat the change with \"label\": \"{label}\"."
                )),
            );
        }
        change.auto_admit = Some((rule, label));
    } else {
        let mut policy = endpoint
            .endpoint()
            .managed_policy(input.space)
            .await
            .map_err(domain)?
            .policy;
        if policy.join_mode != rtk_proto::JoinMode::AutoAdmit {
            return Err(Error::refused(Outcome::NotFound, "no auto-admit rule"));
        }
        policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
        change.policy = Some(policy);
    }
    commit_policy(
        operation,
        input.space,
        input.if_generation,
        change,
        endpoint,
    )
    .await
}
/// A space as it is held here, with the members that have to leave and are still in it.
async fn held(
    endpoint: &EndpointRuntime,
    space: rtk_types::SpaceId,
) -> Result<rtk_api::dto::SpaceView> {
    use rtk_api::dto::{RevokedMember, RevokedReason};
    let sdk = endpoint.endpoint();
    let observed = endpoint.refresh_forwarders(space).await;
    let mut view = space_view(&sdk.space_info(space).await.map_err(domain)?);
    if observed.is_err() {
        view.label_text
            .push_str("\nCurrent forwarding brokers could not be checked.");
    }
    let leaving = sdk.departures(space).await.map_err(domain)?;
    view.leaving = leaving
        .into_iter()
        .map(|member| RevokedMember {
            principal: member.principal,
            device: member.device,
            reason: match member.reason {
                rtk_sdk::DepartureReason::DeviceRemoved => RevokedReason::DeviceRemoved,
                rtk_sdk::DepartureReason::Expelled => RevokedReason::Expelled,
                rtk_sdk::DepartureReason::AttachmentEnded => RevokedReason::AttachmentEnded,
            },
        })
        .collect();
    Ok(view)
}

fn register_writers(
    table: std::collections::BTreeMap<String, rtk_api::dto::RegisterWriters>,
) -> std::collections::BTreeMap<String, rtk_sdk::RegisterWriters> {
    table
        .into_iter()
        .map(|(register, writers)| {
            (
                register,
                rtk_sdk::RegisterWriters {
                    roles: writers.roles.into_iter().collect(),
                    principals: writers.principals.into_iter().collect(),
                },
            )
        })
        .collect()
}

/// Ask the other members to take this principal out of `space`, and give the broker a moment to
/// take that.
async fn ask_to_leave(endpoint: &EndpointRuntime, space: rtk_types::SpaceId) -> Result<()> {
    let outbox = endpoint
        .endpoint()
        .request_space_leave(space)
        .await
        .map_err(domain)?;
    let Ok(client) = endpoint.sequencer_for(space).await else {
        return Ok(());
    };
    client.flush();
    match client
        .wait_accepted(outbox, std::time::Duration::from_secs(20))
        .await
    {
        Err(error) if error.outcome() != Outcome::DurablyQueued => Err(domain(error)),
        _ => Ok(()),
    }
}

/// Take `principal` out of a space, or only `device` of it. This principal itself leaves.
async fn remove(
    operation: OperationId,
    space: rtk_types::SpaceId,
    (principal, admission): (
        rtk_types::PrincipalId,
        Option<(rtk_types::DeviceId, rtk_types::Seq)>,
    ),
    context: &DispatchContext,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    let device = admission.map(|(device, _)| device);
    if principal == endpoint.principal() {
        context.require_secret_owner().await?;
    }
    if device == Some(endpoint.device()) {
        return Err(Error::refused(
            Outcome::PolicyDenied,
            "this is the device you are using, and it cannot take itself out. To leave the space, use `rtk space leave`",
        ));
    }
    let leaves = principal == endpoint.principal() && device.is_none();
    // Counted before anything is taken away here, with what an earlier try could not publish.
    let ending = if leaves {
        crate::secret_ends::ending_in(context, space)?
    } else {
        Default::default()
    };
    let shared = async |device| {
        let shared = endpoint
            .endpoint()
            .shared_secrets(space, principal, device, ending.clone())
            .await;
        shared.map_err(domain)
    };
    let ended_secrets = shared(device).await?;
    if leaves {
        let from_here = shared(Some(endpoint.device())).await?;
        let info = endpoint
            .endpoint()
            .space_info(space)
            .await
            .map_err(domain)?;
        if info.state == rtk_sdk::SpaceState::Removed {
            return crate::api::completed(
                operation,
                rtk_api::dto::Departure {
                    generation: info.policy_generation,
                    seq: info.cursor,
                    ended_secrets,
                },
            );
        }
        if endpoint
            .endpoint()
            .awaits_return(space)
            .await
            .map_err(domain)?
        {
            // Nothing can be signed into the space without a fresh leaf (PRD §4.6). The ends of what
            // this device knows it gave are written now, and the daemon goes on publishing them.
            let published = crate::secret_ends::end_all_in(context, endpoint, space)
                .await?
                .is_ok();
            let alone = endpoint
                .endpoint()
                .abandon_rejoin(space)
                .await
                .map_err(domain)?;
            if !alone {
                let known = if published {
                    "have ended for everybody"
                } else {
                    "are stopped here, and the daemon goes on publishing that"
                };
                return crate::api::reported(
                    operation,
                    Outcome::LeavePending,
                    None,
                    Some(&if info.state == rtk_sdk::SpaceState::Contradicted {
                        format!(
                            "This device gave the space up. It had stopped there because it missed a change, and cannot sign a leave. If it still has a place there, that stays until a member removes it. {ended_secrets} secrets it shared {known}."
                        )
                    } else {
                        format!(
                            "This device gave the space up. It was restored from a backup, so its old place there, if it still has one, stays until a member removes it. {ended_secrets} secrets it knows it shared {known}. What it shared after the backup it does not know: that can be used until it expires, or until this device is removed or revoked."
                        )
                    }),
                );
            }
            return crate::api::completed(
                operation,
                rtk_api::dto::Departure {
                    generation: info.policy_generation,
                    seq: info.cursor,
                    // Nobody else was there.
                    ended_secrets: 0,
                },
            );
        }
        // While this principal is still in the space, its journal takes the ends of what it gave.
        crate::secret_ends::end_all_in(context, endpoint, space).await??;
        if info.state != rtk_sdk::SpaceState::Leaving
            && let Err(refusal) = ask_to_leave(endpoint, space).await
        {
            // Somebody may have taken this device out since the look above, and a space that it is
            // out of takes no leave. With that, what this device gave ended for everybody. What
            // another device of this principal gave may go on, so then the refusal stands.
            let sdk = endpoint.endpoint();
            let mut changes = sdk.changes();
            let mut current = sdk.space_info(space).await;
            if refusal.outcome() == Outcome::NotFound && from_here == ended_secrets {
                // Subscribe before reading. The broker can refuse this request
                // while its earlier Remove is still waiting for fan-out.
                let started = tokio::time::Instant::now();
                let limit = std::time::Duration::from_secs(5);
                let result = tokio::time::timeout(limit, async {
                    while current
                        .as_ref()
                        .is_ok_and(|info| info.state != rtk_sdk::SpaceState::Removed)
                    {
                        if changes.changed().await.is_err() {
                            break;
                        }
                        current = sdk.space_info(space).await;
                    }
                })
                .await;
                rtk_env::log::note!(
                    Wait,
                    rtk_env::log::Step::Admission,
                    "waited for the removal after the broker could not find our membership",
                    limit = limit,
                    elapsed = started.elapsed(),
                    space,
                    timed_out = result.is_err(),
                    removed = current
                        .as_ref()
                        .is_ok_and(|info| info.state == rtk_sdk::SpaceState::Removed)
                );
            }
            return match current {
                Ok(info)
                    if info.state == rtk_sdk::SpaceState::Removed && from_here == ended_secrets =>
                {
                    crate::api::completed(
                        operation,
                        rtk_api::dto::Departure {
                            generation: info.policy_generation,
                            seq: info.cursor,
                            ended_secrets,
                        },
                    )
                }
                _ => Err(refusal),
            };
        }
        let current = endpoint
            .endpoint()
            .space_info(space)
            .await
            .map_err(domain)?;
        if current.state == rtk_sdk::SpaceState::Removed {
            return crate::api::completed(
                operation,
                rtk_api::dto::Departure {
                    generation: current.policy_generation,
                    seq: current.cursor,
                    ended_secrets,
                },
            );
        }
        let deadline = match current.pending_leaves.get(&principal) {
            Some((at, true)) => format!(
                "Removal is overdue since {}. Ask another member to come online.",
                at.rfc3339()
            ),
            Some((at, false)) => format!("Members must commit your removal by {}.", at.rfc3339()),
            None => "Removal is pending.".to_owned(),
        };
        return crate::api::reported(
            operation,
            Outcome::LeavePending,
            None,
            Some(&format!(
                "{deadline} You left: nothing is sent or read here any more. Another member's device takes you off the list when it is online. {ended_secrets} secrets you shared in the space have ended for everybody, since nobody else could revoke them. To come back you need a new invitation"
            )),
        );
    }
    let sdk = endpoint.endpoint();
    // Who may not remove anybody hears that, whether or not the sequencer can be reached. An order
    // is kept only where it can be: it goes on by itself once it is written down.
    match sdk.managed_member_devices(space, principal, true).await {
        Err(error) if error.outcome() != Outcome::NotFound => return Err(domain(error)),
        _ => {}
    }
    let client = endpoint.sequencer_for(space).await?;
    let members = sdk
        .order_removal(space, principal, admission)
        .await
        .map_err(domain)?;
    if members.is_empty() {
        // A later admission is a new decision. Check absence against the sequencer,
        // without silently extending the operator's order to a stay they never saw.
        client
            .read_through(space, std::time::Duration::from_secs(10))
            .await
            .map_err(domain)?;
        match sdk.managed_member_devices(space, principal, true).await {
            Ok(devices) if devices.iter().any(|d| device.is_none_or(|only| *d == only)) => {
                return Err(domain(Outcome::CasConflict));
            }
            Err(error) if error.outcome() != Outcome::NotFound => return Err(domain(error)),
            _ => {
                return Err(Error::refused(
                    Outcome::NotFound,
                    "no matching device is in the space",
                ));
            }
        }
    }
    let generation = endpoint
        .endpoint()
        .space_info(space)
        .await
        .map_err(domain)?
        .policy_generation;
    rtk_env::failpoint!("space.removal.ordered").map_err(domain)?;
    // Only one commit can be outstanding. The other admissions are durable already.
    let mut refused = None;
    for (device, since) in &members {
        match take_out(sdk, &client, space, principal, *device, *since).await {
            Ok(()) => {}
            Err(NotOut::Unanswered) => break,
            Err(NotOut::Refused(error)) => {
                refused.get_or_insert(error);
            }
        }
    }
    // An order without a device is about all of theirs that are in now, also one that came back.
    let left = async || {
        let seq = sdk.space_info(space).await.map_err(domain)?.cursor;
        let mut left = match sdk.managed_member_devices(space, principal, false).await {
            Err(error) if error.outcome() == Outcome::NotFound => Vec::new(),
            theirs => theirs.map_err(domain)?,
        };
        left.retain(|member| device.is_none_or(|device| device == *member));
        Ok::<_, Error>((left, seq))
    };
    let (mut inside, mut seq) = left().await?;
    if inside.is_empty() {
        // Somebody may have let one in again, and the notice of it is on its way here.
        let read = client.read_through(space, std::time::Duration::from_secs(10));
        if read.await.is_err() {
            return Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "they were taken out, but the broker did not say in time whether somebody let them in again since. Look at the space again",
            ));
        }
        (inside, seq) = left().await?;
    }
    if !inside.is_empty() {
        if sdk.removal_pending(space, inside).await.map_err(domain)? {
            return Err(Error::refused(
                Outcome::OutcomeUnknown { reason: None },
                "the removal has not finished. This daemon continues with the original admissions only. Check the space again before repeating the order",
            ));
        }
        return Err(refused.unwrap_or_else(|| domain(Outcome::CasConflict)));
    }
    let returns = endpoint
        .endpoint()
        .rule_readmits(space, principal)
        .await
        .map_err(domain)?;
    let returns_by_rule = returns.then(|| {
        "The space's admission rule covers this principal, so it can come straight back. End the rule or take its org out of it with space.auto_admit, and remove the principal again if it is back already.".to_owned()
    });
    crate::api::completed(
        operation,
        rtk_api::dto::Removal {
            generation,
            seq,
            ended_secrets,
            returns_by_rule,
        },
    )
}

/// Why a member's device is not known to be out of a space.
enum NotOut {
    /// The broker gave no answer for good, and this daemon goes on trying.
    Unanswered,
    Refused(Error),
}
/// Take `device`, which was let in at `since`, out of a space. Somebody else's removal may come first.
async fn take_out(
    sdk: &rtk_sdk::Endpoint,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
    principal: rtk_types::PrincipalId,
    device: rtk_types::DeviceId,
    since: Option<rtk_types::Seq>,
) -> std::result::Result<(), NotOut> {
    let mut tries = 0;
    loop {
        let queued = sdk
            .queue_member_removal(space, Some(principal), device, since)
            .await;
        let Some(outbox) = queued.map_err(|error| NotOut::Refused(domain(error)))? else {
            return Ok(());
        };
        client.flush();
        match sdk.commit_native_change(client, outbox).await {
            Ok(_) => return Ok(()),
            // The space's policy or its members changed a moment ago, and the notice of it is on its
            // way here.
            Err(error)
                if matches!(
                    error.outcome(),
                    Outcome::PolicyInputStale | Outcome::EpochStale
                ) && tries < 20 =>
            {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            Err(error) => {
                return Err(match sdk.is_undecided(outbox).await {
                    Ok(true) => NotOut::Unanswered,
                    _ => NotOut::Refused(not_done(sdk, outbox, error).await),
                });
            }
        }
    }
}

/// Queue the signed close statement and wait for the broker to sequence it. A closed space
/// answers with the statement that closed it, so a retry is safe.
async fn close(
    operation: OperationId,
    space: rtk_types::SpaceId,
    endpoint: &EndpointRuntime,
) -> Result<Value> {
    let sdk = endpoint.endpoint();
    if sdk
        .space_info(space)
        .await
        .map_err(domain)?
        .closed
        .is_none()
    {
        let outbox = sdk.close_space(space).await.map_err(domain)?;
        if let Ok(client) = endpoint.sequencer_for(space).await {
            client.flush();
            match client
                .wait_accepted(outbox, std::time::Duration::from_secs(20))
                .await
            {
                Ok(_) => {}
                Err(error) if error.outcome() == Outcome::DurablyQueued => {}
                Err(error) => return Err(domain(error)),
            }
        }
    }
    let info = sdk.space_info(space).await.map_err(domain)?;
    match info.closed {
        Some(closed) => crate::api::completed(
            operation,
            rtk_api::dto::Committed {
                generation: info.policy_generation,
                seq: closed.seq,
            },
        ),
        None => crate::api::reported(
            operation,
            Outcome::DurablyQueued,
            None,
            Some("the close statement is queued; the space closes when the broker sequences it"),
        ),
    }
}

/// The broker gave no answer for good about a change, which this daemon sends again until it does.
fn unknown() -> Error {
    Error::refused(
        Outcome::OutcomeUnknown { reason: None },
        "the broker has not confirmed this, so whether it happened is not known yet. This daemon goes on trying by itself. Look at the space again in a minute or two before you repeat it",
    )
}

/// What a person is told when the change that `commit` makes in a space did not go through.
async fn not_done(
    sdk: &rtk_sdk::Endpoint,
    commit: rtk_sdk::OutboxId,
    error: rtk_sdk::SdkError,
) -> Error {
    // A change that needs no commit is a message, which stays queued until the broker answers.
    let queued = error.outcome() == Outcome::DurablyQueued;
    match sdk.is_undecided(commit).await.map(|open| open || queued) {
        Ok(true) => unknown(),
        Ok(false) if error.outcome() == Outcome::EpochStale => Error::refused(
            Outcome::EpochStale,
            "somebody else changed this space at the same moment, so this was not carried out to the end. Repeat it in a few seconds",
        ),
        Ok(false) => domain(error),
        Err(error) => domain(error),
    }
}

pub(super) async fn creation_plan(
    endpoint: &EndpointRuntime,
    input: rtk_api::dto::SpaceCreateRequest,
) -> Result<(
    rtk_policy::TemplateDocument,
    SpaceKind,
    rtk_sdk::space_management::CreationOptions,
)> {
    let template = template_for(endpoint, &input.template).await?;
    let options = creation_options(endpoint, input).await?;
    let kind = match template.template {
        SpaceTemplate::Solo | SpaceTemplate::Paste => SpaceKind::Solo,
        SpaceTemplate::Direct => return Err(Error::malformed("direct template requires dm")),
        _ => SpaceKind::Group,
    };
    Ok((template, kind, options))
}

async fn creation_options(
    endpoint: &EndpointRuntime,
    mut input: rtk_api::dto::SpaceCreateRequest,
) -> Result<rtk_sdk::space_management::CreationOptions> {
    let mut default_burn = input.default_burn.map(rtk_proto::HeaderBurnClass::from);
    if input.keep_little {
        let retention = rtk_types::RetentionClass::new(
            rtk_types::DurationMs::ZERO,
            Some(rtk_types::DurationMs::from_days(7)),
        );
        let preset = rtk_proto::HeaderBurnClass {
            triggers: rtk_types::BurnClass::new([
                rtk_types::BurnTrigger::AfterAck,
                rtk_types::BurnTrigger::AfterDuration {
                    after: rtk_types::DurationMs::from_days(1),
                },
            ]),
            hide_until_floor: false,
        };
        if input.template.as_str() != SpaceTemplate::Team.id()
            || input.confidentiality != rtk_types::Confidentiality::Sealed
            || input.discoverability != rtk_types::Discoverability::Private
            || input.history_policy != rtk_api::dto::HistoryPolicy::None
            || !input.archive_custodians.is_empty()
            || input.policy.as_ref().is_some_and(|p| {
                !p.history_none
                    || p.incident_auditor
                    || p.incident_retention_floor_days.is_some()
                    || p.community_reporting
                    || p.join_mode != rtk_proto::JoinMode::InviteOnly
                    || p.confidentiality != input.confidentiality
                    || p.discoverability != input.discoverability
            })
            || input.retention.is_some() && input.retention != retention
            || default_burn.as_ref().is_some_and(|burn| *burn != preset)
        {
            return Err(Error::refused(
                Outcome::PolicyDenied,
                "Keep little needs a private, sealed, invite-only team with no history, archive, reporting or auditor, zero floor, a seven-day ceiling and deletion on acknowledgment or after one day. Use preflight and edit the expanded policy for other settings.",
            ));
        }
        input.retention = retention;
        default_burn = Some(preset);
    }
    let (witness_k, witness_keys) = if let Some(witnesses) = input.witnesses {
        let keys = endpoint
            .endpoint()
            .management_witnesses(
                witnesses.witnesses.into_iter().map(|id| id.0).collect(),
                witnesses.threshold.into(),
            )
            .await
            .map_err(domain)?;
        (Some(witnesses.threshold.into()), keys)
    } else {
        (None, Vec::new())
    };
    let group = rtk_mls::GroupPolicy {
        external_rejoin: input.external_rejoin,
        profile: input.profile.into(),
        history: history_for(
            input.history_policy,
            input.archive_custodians,
            input.retention,
            endpoint
                .endpoint()
                .operational_defaults()
                .await
                .map_err(domain)?
                .burn_ceiling,
        )?,
        required: input.required_capabilities.into_iter().collect(),
        required_proven: input.required_proven.into_iter().collect(),
        witness_keys,
        ..Default::default()
    };
    Ok(rtk_sdk::space_management::CreationOptions {
        name: input.name,
        policy: input.policy,
        confidentiality: input.confidentiality,
        discoverability: input.discoverability,
        default_burn,
        retention: input.retention,
        group,
        witness_k,
        kt_max_staleness: input.kt_max_staleness,
        verified_within: input.verified_within.map(verified_within),
    })
}

fn verified_within(policy: rtk_api::dto::VerifiedWithinPolicy) -> rtk_sdk::VerifiedWithin {
    use rtk_api::dto::VerifiedWithinPolicy as Policy;
    match policy {
        Policy::ByLabel => rtk_sdk::VerifiedWithin::ByLabel,
        Policy::Off => rtk_sdk::VerifiedWithin::Off,
        Policy::Within(within) => rtk_sdk::VerifiedWithin::Within(within),
    }
}

/// How often the upkeep looks whether a declaration has to be renewed.
const DECLARATIONS: std::time::Duration = std::time::Duration::from_secs(60);

/// What the members are not told of this device, what follows, and the command that tells them with
/// everything this device knows already in it (PRD §7.5).
fn undeclared(space: rtk_types::SpaceId, missing: &rtk_sdk::Undeclared) -> String {
    if !missing.never {
        return "This device's statement of where the content of this space goes is out of date. It renews it by itself, at the latest before it next says something here. Until then the space's label says that a member's declaration is missing.".into();
    }
    let known = if missing.known.is_empty() {
        String::new()
    } else {
        format!(
            " It adds what it knows itself: {}.",
            missing.known.join(", ")
        )
    };
    format!(
        "The members are not told where the content of this space goes from this device. So the space's label says that a member's declaration is missing, and whether the server's operator can read here stays unknown. Only you know which model reads here. Run `rtk egress declare --space {space} --model PROVIDER`, with `local` for a model on this machine and `none` if no model reads here.{known} Afterwards this device keeps the statement current by itself."
    )
}

impl DispatchContext {
    /// Drive admission-key rotation (§13.9) for the owner and managed agents.
    pub async fn run_admission(self: Arc<Self>) {
        let stop = &self.lifecycle.shutdown;
        let mut beat = tokio::time::interval(std::time::Duration::from_secs(2));
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut declared = None::<tokio::time::Instant>;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                _ = beat.tick() => {}
            }
            // Declarations get old by the hour (§7.5).
            let declare = declared.is_none_or(|at| at.elapsed() >= DECLARATIONS);
            if declare {
                declared = Some(tokio::time::Instant::now());
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                // An admission agent answers requests whether or not anybody calls it (§13.2).
                self.resume_joins_of(runtime.clone()).await;
                if let Ok(client) = runtime.sequencer().await {
                    tokio::select! {
                        () = stop.cancelled() => return,
                        result = runtime.endpoint().maintain_admission_keys(&client) => {
                            if let Err(error) = result {
                                note!(Warn, Step::Admission, "admission key upkeep deferred to the next pass", principal = runtime.principal(), outcome = error.outcome());
                            }
                        }
                    }
                    // Only while the device is connected anyway.
                    if declare && client.status().borrow().in_session() {
                        tokio::select! {
                            () = stop.cancelled() => return,
                            result = runtime.endpoint().maintain_declarations() => {
                                if let Err(error) = result {
                                    note!(Warn, Step::Admission, "declaration upkeep deferred", principal = runtime.principal(), retry = DECLARATIONS, outcome = rtk_types::HasOutcome::outcome(&error));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Drive safe rejoin and readmission (§4.6) for the owner and managed agents: a restored
    /// endpoint asks to be readmitted with fresh leaves and then resynchronizes, and an `invite`
    /// holder readmits the restored devices that asked it. This has its own task, because a
    /// readmission waits for its commits.
    pub async fn run_readmission(self: Arc<Self>) {
        let stop = &self.lifecycle.shutdown;
        let mut beat = tokio::time::interval(std::time::Duration::from_secs(2));
        beat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let pass = async |runtime: &crate::endpoint::EndpointRuntime| {
            let Ok(client) = runtime.sequencer().await else {
                return;
            };
            if let Err(error) = runtime.endpoint().drive_rejoin(&client).await {
                note!(
                    Warn,
                    Step::Readmission,
                    "safe rejoin continues at the next pass",
                    principal = runtime.principal(),
                    outcome = error.outcome()
                );
            }
            if let Err(error) = runtime.endpoint().drive_readmissions(&client).await {
                note!(
                    Warn,
                    Step::Readmission,
                    "readmission continues at the next pass",
                    principal = runtime.principal(),
                    outcome = error.outcome()
                );
            }
        };
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                _ = beat.tick() => {}
            }
            let agents = self.agents.endpoints().await;
            for runtime in self.endpoint.iter().chain(&agents) {
                // A stop ends a pass midway: every step it interrupts is committed or not.
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = pass(runtime) => {}
                }
            }
        }
    }
}
