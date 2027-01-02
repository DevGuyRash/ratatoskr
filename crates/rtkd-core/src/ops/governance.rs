use super::*;
use rand_core::RngCore;

fn statement_matches(operation: OperationId, body: &rtk_proto::ControllerStatementBody) -> bool {
    use rtk_proto::ControllerStatementBody;
    matches!(
        (operation, body.opened()),
        (
            OperationId::ConsentLoosen,
            ControllerStatementBody::ConsentLoosen(_)
                | ControllerStatementBody::DerivativeLoosen { .. }
                | ControllerStatementBody::LiftThread { .. }
                | ControllerStatementBody::MentionPull { .. }
        ) | (
            OperationId::ConsentReplace,
            ControllerStatementBody::ConsentReplace(_)
                | ControllerStatementBody::ConsentReset { .. }
        ) | (
            OperationId::ConsentBridgeOptIn,
            ControllerStatementBody::BridgeOptIn { .. }
        ) | (
            OperationId::ConsentAnswer,
            ControllerStatementBody::AskAnswer { .. }
                | ControllerStatementBody::DispatchAllow { .. }
                | ControllerStatementBody::Approval { .. }
                | ControllerStatementBody::RevealAllow { .. }
        ) | (
            OperationId::ConsentDerivativeRelax,
            ControllerStatementBody::DerivativeRelax { .. }
        ) | (
            OperationId::ControllerChange,
            ControllerStatementBody::ControllerChange { .. }
        ) | (
            OperationId::ControllerVeto,
            ControllerStatementBody::Veto { .. }
        ) | (
            OperationId::ControllerRevert,
            ControllerStatementBody::ControllerChange { .. }
        )
    )
}

/// A statement nobody signed is a decision for the principal's controllers (§20.1): the caller hears
/// under which ID it waits, and where it is signed.
pub(super) async fn ask_controllers(
    operation: OperationId,
    endpoint: &crate::endpoint::EndpointRuntime,
    statement: rtk_proto::ControllerStatement,
) -> Result<Value> {
    use rtk_proto::ControllerStatementBody as Body;
    if statement.principal != endpoint.principal() {
        return crate::api::reported(operation, Outcome::NotAdmitted, None, None);
    }
    let sdk = endpoint.endpoint();
    let (proposal, how) = match statement.body.opened().clone() {
        // These are about something that waits already, and that is what a person has to read.
        Body::AskAnswer { proposal, .. } | Body::DispatchAllow { proposal } => {
            sdk.proposal(proposal).await.map_err(domain)?;
            (
                proposal,
                "Read it with `rtk proposal get`. On the deciding device, give `rtkd device sign` an object with that text as `proposal` and \"allow\" or \"deny\" as `answer`, and bring back what it prints.",
            )
        }
        Body::Veto { change } => (
            rtk_sdk::proposal_id(&change),
            crate::appeal::STATEMENT_OBJECTION,
        ),
        body => {
            if let Some(elsewhere) = crate::second_device::decided_elsewhere(&body) {
                return Err(Error::refused(Outcome::CapabilityAbsent, elsewhere));
            }
            (
                sdk.ask_controllers(body).await.map_err(domain)?,
                "The controllers sign this. Give `rtkd device sign` on the device that holds their keys the text that `rtk proposal get` prints as `proposal`, bring back what it prints, and run this command again with it.",
            )
        }
    };
    crate::api::reported(
        operation,
        Outcome::CeremonyRequired,
        Some(proposal),
        Some(how),
    )
}

pub(super) async fn dispatch(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let endpoint = context.endpoint()?;
    match (operation, request) {
        (OperationId::ProposalGet, Request::ProposalGet(input)) => {
            let held = endpoint.endpoint().proposal(input.proposal).await;
            let proposal = match held.map(|rendered| rendered.proposal).map_err(domain) {
                // What a bridge proposed waits in the space, not in this endpoint's own store.
                #[cfg(feature = "notify")]
                Err(error) if error.outcome() == Outcome::NotFound => {
                    super::bridge::enabled::proposal(&context, &endpoint, input.proposal)
                        .await?
                        .ok_or(error)?
                }
                held => held?,
            };
            crate::api::completed(
                operation,
                rtk_api::dto::ProposalView {
                    proposal: rtk_api::dto::Rce::new(&proposal)
                        .map_err(|_| Error::malformed("proposal"))?,
                },
            )
        }
        (OperationId::ControllerGet, Request::ControllerGet(input)) => {
            if input.principal != endpoint.principal() {
                return crate::api::reported(operation, Outcome::NotVisible, None, None);
            }
            // Learn of proposals and vetoes other devices journaled since the last round. A read
            // still answers from the journal entries held here when the sequencer cannot.
            if let Ok(client) = endpoint.sequencer().await {
                let _ = endpoint.endpoint().sync_identity(&client).await;
            }
            if !endpoint
                .endpoint()
                .controller_activity()
                .await
                .map_err(domain)?
            {
                return crate::api::reported(operation, Outcome::NotFound, None, None);
            }
            let controller_set = endpoint.endpoint().controller_set().await.map_err(domain)?;
            let pending = endpoint
                .endpoint()
                .pending_controller_changes()
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::ControllerView {
                    controller_set: rtk_api::dto::Rce::new(&controller_set)
                        .map_err(|_| Error::malformed("controller set"))?,
                    pending,
                    unread_consent: endpoint.endpoint().unread_consent().await.map_err(domain)?,
                    custody: endpoint
                        .endpoint()
                        .controller_custody(endpoint.principal(), endpoint.device())
                        .await
                        .map_err(domain)?
                        .into_iter()
                        .map(|key| {
                            Ok(rtk_api::dto::ControllerCustodyView {
                                key: key.key.id().map_err(domain)?.into(),
                                separation: key.basis.separation(),
                                basis: key.basis.label(),
                            })
                        })
                        .collect::<Result<Vec<_>>>()?,
                },
            )
        }
        (OperationId::Andon, Request::Andon(input)) => {
            use rtk_api::dto::AndonTarget;
            let (role, target) = match input.scope {
                AndonTarget::Space => (false, rtk_sdk::AndonTarget::Space),
                AndonTarget::Principal(principal) => {
                    (false, rtk_sdk::AndonTarget::Principals([principal].into()))
                }
                AndonTarget::Principals(principals) if principals.len() > 256 => {
                    return Err(Error::malformed("an andon names at most 256 members"));
                }
                AndonTarget::Principals(principals) => (
                    false,
                    rtk_sdk::AndonTarget::Principals(principals.into_iter().collect()),
                ),
                AndonTarget::Role(role) => (true, rtk_sdk::AndonTarget::Role(role)),
            };
            // The two controls are independent: the message names only the addressed control,
            // and every member merges it into what it holds in sequence order. Computing the
            // new record here from what this endpoint has applied so far would let a control
            // issued before the previous one is applied overwrite it at every member.
            let sent = endpoint
                .endpoint()
                .andon_for(input.space, target, input.control, input.raised)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            let reason = match (role, input.raised) {
                (false, _) => "It holds once `andon.list` shows it.",
                (true, true) => {
                    "It holds these members, who have the role now. Whoever gets the role later is not held; `andon.list` names them."
                }
                (true, false) => "It is lifted for the members named here and for nobody else.",
            };
            crate::api::done_but(
                operation,
                rtk_api::dto::AndonSent {
                    scopes: sent.into_iter().map(andon_scope).collect(),
                },
                reason,
            )
        }
        (OperationId::AndonList, Request::AndonList(input)) => crate::api::completed(
            operation,
            rtk_api::dto::AndonsInForce {
                andons: andons(endpoint.endpoint(), input.space).await?,
                joined_later: endpoint
                    .endpoint()
                    .andons_joined_later(input.space)
                    .await
                    .map_err(domain)?
                    .into_iter()
                    .map(|later| rtk_api::dto::AndonJoinedLater {
                        role: later.role,
                        control: later.control,
                        principals: later.principals.into_iter().collect(),
                    })
                    .collect(),
            },
        ),
        (OperationId::Interrupt, Request::Interrupt(input)) => {
            let info = endpoint
                .endpoint()
                .space_info(input.space)
                .await
                .map_err(domain)?;
            let mut compose = rtk_sdk::Compose::new(
                input.space,
                info.main_thread,
                rtk_proto::Payload::Interrupt(input.interrupt),
            );
            compose.wake = rtk_types::WakeLevel::Interrupt;
            compose.audience = rtk_proto::Audience::Principals([input.target].into());
            compose.wake_targets.insert(input.target);
            let client = endpoint.sequencer_for(input.space).await?;
            let sdk = endpoint.endpoint();
            let id = sdk.send(compose).await.map_err(domain)?;
            client
                .wait_accepted(id, std::time::Duration::from_secs(20))
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::SendResult {
                    idempotency_key: None,
                    message: sdk.sent_ref(id).await.map_err(domain)?,
                    requested: rtk_types::WakeLevel::Interrupt,
                    granted: sdk.wake_granted(id).await.map_err(domain)?,
                    wake_outcome: sdk.wake_outcome(id).await.map_err(domain)?,
                },
            )
        }
        (OperationId::Approve, Request::Approve(input)) => {
            // The machine path can only carry a proposal forward. A signed approval is
            // produced by the endpoint after the separate ceremony confirmation; accepting an
            // arbitrary JSON boolean or detached approval here would bypass that authority.
            endpoint
                .endpoint()
                .proposal(input.proposal)
                .await
                .map_err(domain)?;
            if let Some(approval) = input.approval {
                // Decode the canonical artifact so malformed RCE never reaches the SDK seam.
                let _: rtk_proto::Signed<rtk_proto::Approval> = approval
                    .decode()
                    .map_err(|_| Error::malformed("approval"))?;
            }
            crate::api::reported(
                operation,
                Outcome::CeremonyRequired,
                Some(input.proposal),
                None,
            )
        }
        (OperationId::Confirm, Request::Confirm(input)) => {
            let Some(confirmation) = input.confirmation else {
                endpoint
                    .endpoint()
                    .proposal(input.proposal)
                    .await
                    .map_err(domain)?;
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(input.proposal),
                    None,
                );
            };
            let confirmation = confirmation
                .decode()
                .map_err(|_| Error::malformed("ceremony confirmation"))?;
            // The space the decision is about, to say where it stands once the approval is
            // sequenced.
            let held = endpoint
                .endpoint()
                .proposal(input.proposal)
                .await
                .map_err(domain)?;
            let decision = rtk_sdk::proposal_decision(&held.proposal).map_err(domain)?;
            if let rtk_sdk::TypedDecision::ControllerStatement(_) = decision {
                return Err(Error::refused(
                    Outcome::CeremonyRequired,
                    crate::ceremony::CONTROLLERS_SIGN,
                ));
            }
            if let rtk_sdk::TypedDecision::Identity(identity) = decision {
                let answer =
                    crate::identity::confirm(&endpoint, input.proposal, &identity, confirmation)
                        .await;
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return answer;
            }
            // What becomes of a request without evidence is recorded only as a person decided it.
            if let rtk_sdk::TypedDecision::ReconcileEvidenceGap(gap) = &decision {
                let client = endpoint
                    .sequencer_for(gap.destination.unwrap_or(gap.space))
                    .await?;
                let settled = rtk_sdk::EffectRunner::new(endpoint.endpoint().clone())
                    .reconcile_evidence_gap(&client, input.proposal, confirmation)
                    .await;
                if let Err(error) = settled {
                    return match error.outcome() {
                        outcome @ Outcome::SeparationRequired => crate::api::reported(
                            operation,
                            outcome,
                            None,
                            Some(super::request::OWN_DEVICE_DECIDES),
                        ),
                        Outcome::PolicyInputStale => Err(Error::refused(
                            Outcome::PolicyInputStale,
                            "a later attempt is on record than the one this decision is about; ask again",
                        )),
                        _ => Err(domain(error)),
                    };
                }
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return crate::api::reported(operation, Outcome::DurablyQueued, None, None);
            }
            // An allowance for mentions is this endpoint's own (§6.8): nothing is sequenced.
            if let rtk_sdk::TypedDecision::MentionPull { space, .. } = decision {
                endpoint
                    .endpoint()
                    .confirm_mention_pull(confirmation)
                    .await
                    .map_err(domain)?;
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return stands(operation, &endpoint, space).await;
            }
            // An invitation held in the airlock is accepted here, and nowhere else (§12.9, §20.1).
            if let rtk_sdk::TypedDecision::IntroductionAccept(_)
            | rtk_sdk::TypedDecision::AirlockAsk(_) = decision
            {
                return accept_invitation(operation, &endpoint, input.proposal, confirmation).await;
            }
            // Accepting a larger audience (§4.3) sends nothing: it releases what was held for it.
            if let rtk_sdk::TypedDecision::DestinationGrowth(growth) = &decision {
                endpoint
                    .endpoint()
                    .acknowledge_membership(growth.space, Some(confirmation))
                    .await
                    .map_err(domain)?;
                if let Ok(client) = endpoint.sequencer_for(growth.space).await {
                    client.flush();
                }
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return stands(operation, &endpoint, growth.space).await;
            }
            if let Some(answer) = super::recovery::confirm(
                operation,
                &endpoint,
                &held.proposal,
                &confirmation,
                &context.config,
            )
            .await?
            {
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return Ok(answer);
            }
            // Codes were compared with a device that redeemed a join link or asked to join: its
            // admission runs in the exchange that opened with it (§13.8, §13.9).
            if let rtk_sdk::TypedDecision::Admission(_) = decision {
                let confirmed = endpoint
                    .endpoint()
                    .confirm_redemption(input.proposal, confirmation)
                    .await;
                if let Err(error) = confirmed {
                    return match error.outcome() {
                        outcome @ Outcome::SeparationRequired => crate::api::reported(
                            operation,
                            outcome,
                            None,
                            Some(super::request::OWN_DEVICE_DECIDES),
                        ),
                        _ => Err(domain(error)),
                    };
                }
                context
                    .changes
                    .send_modify(|value| *value = value.wrapping_add(1));
                return crate::api::reported(operation, Outcome::DurablyQueued, None, None);
            }
            let space = match decision {
                rtk_sdk::TypedDecision::HumanApproval(decision) => Some(decision.approval.space_id),
                rtk_sdk::TypedDecision::EgressExpansion { space, .. } => Some(space),
                _ => None,
            };
            let queued = endpoint
                .endpoint()
                .approve_with_ceremony(input.proposal, confirmation)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            let Some(space) = space else {
                return crate::api::reported(operation, Outcome::DurablyQueued, None, None);
            };
            // The decision is durable in the outbox; the answer is where the space stands once
            // the broker has sequenced it.
            let accepted = endpoint
                .sequencer_for(space)
                .await?
                .wait_accepted(queued, std::time::Duration::from_secs(30))
                .await;
            // Releasing a bridge announcement can itself declare a new
            // destination before the acknowledgment reaches the broker.
            if let Err(rtk_sdk::SdkError::CeremonyRequired(next)) = &accepted {
                return crate::api::reported(
                    operation,
                    Outcome::CeremonyRequired,
                    Some(*next),
                    Some(&format!(
                        "Your decision was recorded. {}",
                        super::audience_confirmation(*next)
                    )),
                );
            }
            let seq = accepted.map_err(domain)?;
            let info = endpoint
                .endpoint()
                .space_info(space)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::Committed {
                    generation: info.policy_generation,
                    seq,
                },
            )
        }
        (OperationId::RoleList, Request::RoleList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![
                    endpoint
                        .endpoint()
                        .recovery_prefix(space)
                        .await
                        .map_err(domain)?
                        .0,
                ],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            let mut roles = Vec::new();
            for space in spaces {
                for role in endpoint
                    .endpoint()
                    .role_records(space)
                    .await
                    .map_err(domain)?
                {
                    roles.push(role_view(role)?);
                }
            }
            crate::api::completed(operation, super::thread::page(roles, &input)?)
        }
        (OperationId::RoleGet, Request::RoleGet(input)) => {
            let (source, _) = endpoint
                .endpoint()
                .recovery_prefix(input.space)
                .await
                .map_err(domain)?;
            let role = endpoint
                .endpoint()
                .role_record(source, input.role)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, role_view(role)?)
        }
        (OperationId::AuthorityGet, Request::AuthorityGet(input)) => {
            let thread = input.thread;
            let view = endpoint
                .endpoint()
                .authority(
                    input.space,
                    input.principal,
                    input
                        .operation
                        .map(|operation| rtk_sdk::AuthorityAction { operation, thread }),
                )
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::AuthorityView {
                    space: input.space,
                    principal: input.principal,
                    policy_generation: view.generation,
                    authority_generation: view.authority_generation,
                    rights: view.rights.into_iter().collect(),
                    guest: view.guest.map(|guest| rtk_api::dto::GuestView {
                        link: guest.link,
                        creator: guest.creator,
                        approved: guest.approved,
                        threads: guest.threads.into_iter().collect(),
                    }),
                    roles: view
                        .roles
                        .into_iter()
                        .map(|(role, version)| rtk_api::dto::HeldRoleView { role, version })
                        .collect(),
                    grants: view.grants.into_iter().filter_map(grant_view).collect(),
                    stated: stated(view.rules, endpoint.endpoint().now()),
                    decision: view.decision.map(|(operation, outcome)| {
                        rtk_api::dto::AuthorityDecisionView {
                            operation,
                            thread,
                            allowed: outcome.is_none(),
                            outcome,
                        }
                    }),
                },
            )
        }
        (OperationId::AuthoritySet, Request::AuthoritySet(input)) => {
            let queued = endpoint
                .endpoint()
                .change_authority(
                    input.space,
                    input.principal,
                    input.if_generation,
                    move |rules, now| state(rules, input.authority, now),
                )
                .await
                .map_err(domain)?;
            change_answer(operation, &endpoint, input.space, queued).await
        }
        (OperationId::GrantIssue, Request::GrantIssue(input)) => {
            let holder = if input.principal == endpoint.principal() {
                endpoint.endpoint().device_key()
            } else {
                endpoint
                    .endpoint()
                    .member_device_key(input.space, input.principal)
                    .await
                    .map_err(domain)?
            };
            let (capability, pending) = endpoint
                .sequencer_for(input.space)
                .await?
                .issue_grant_with_publication(
                    input.space,
                    input.principal,
                    holder,
                    input.rights.iter().cloned().collect(),
                    input.expiry,
                    input.thread,
                )
                .await
                .map_err(domain)?;
            let result = rtk_api::dto::GrantView {
                principal: input.principal,
                rights: input.rights,
                expiry: input.expiry,
                capability_ref: rtk_api::dto::Rce::new(&capability)
                    .map_err(|_| Error::malformed("capability reference"))?,
            };
            match pending {
                rtk_sdk::GrantPublication::Unconfirmed(outcome) => crate::api::reported_result(
                    operation,
                    outcome,
                    result,
                    "Space acceptance is unknown. Keep the reference and do not issue the grant again.",
                ),
                rtk_sdk::GrantPublication::Queued => crate::api::done_but(
                    operation,
                    result,
                    "Grant queued. Space acceptance is pending. Keep the reference and do not issue it again.",
                ),
                rtk_sdk::GrantPublication::BrokerPending(error) => {
                    crate::api::done_but(operation, result, &publication_pending(&error))
                }
                rtk_sdk::GrantPublication::Published | rtk_sdk::GrantPublication::NoProjection => {
                    crate::api::completed(operation, result)
                }
            }
        }
        (OperationId::ConsentList, Request::ConsentList(input)) => {
            let principal = input.principal.unwrap_or(endpoint.principal());
            let projection = if let Some(space) = input.space {
                endpoint
                    .endpoint()
                    .derivative_narrowing(space, principal)
                    .await
                    .map_err(domain)?
            } else {
                None
            };
            let (manifest, allowances) = if let Some(projection) = projection {
                (projection, None)
            } else {
                let Some(manifest) = endpoint
                    .endpoint()
                    .consent_manifest(principal)
                    .await
                    .map_err(domain)?
                else {
                    return crate::api::reported(operation, Outcome::NotFound, None, None);
                };
                let allowances = endpoint
                    .endpoint()
                    .standing_allowances()
                    .await
                    .map_err(domain)?;
                (
                    manifest,
                    Some(
                        allowances
                            .into_iter()
                            .map(allowance_view)
                            .collect::<Result<Vec<_>>>()?,
                    ),
                )
            };
            crate::api::completed(
                operation,
                rtk_api::dto::ConsentView {
                    version: manifest.statement.version,
                    manifest: rtk_api::dto::Rce::new(&manifest)
                        .map_err(|_| Error::malformed("consent manifest"))?,
                    mention_pulls: if allowances.is_some() {
                        Some(
                            endpoint
                                .endpoint()
                                .mention_pull_allowances()
                                .await
                                .map_err(domain)?
                                .into_iter()
                                .map(|pull| rtk_api::dto::MentionPullAllowance {
                                    space: pull.space,
                                    sender: pull.sender,
                                    device: pull.device,
                                    expiry: pull.expiry,
                                })
                                .collect(),
                        )
                    } else {
                        None
                    },
                    allowances,
                },
            )
        }
        (OperationId::GrantList, Request::GrantList(input)) => {
            let spaces = match input.space {
                Some(space) => vec![space],
                None => endpoint.endpoint().spaces().await.map_err(domain)?,
            };
            let mut views = Vec::new();
            for space in spaces {
                for record in endpoint
                    .endpoint()
                    .grant_records(space)
                    .await
                    .map_err(domain)?
                {
                    views.push(rtk_api::dto::GrantView {
                        principal: record.principal,
                        rights: record.rights.into_iter().collect(),
                        expiry: record.expiry,
                        capability_ref: rtk_api::dto::Rce::new(&record.capability)
                            .map_err(|_| Error::malformed("capability reference"))?,
                    });
                }
            }
            crate::api::completed(operation, super::thread::page(views, &input)?)
        }
        (OperationId::Join, Request::Join(input)) => join(&endpoint, &context, input).await,
        (OperationId::JoinList, Request::JoinList(input)) => {
            let sdk = endpoint.endpoint();
            let mut requests = sdk.join_requests(input.space).await.map_err(domain)?;
            // A request may have waited since yesterday, and a name counts only while the log's word
            // on it is recent. Without an answer in time it is shown as unverified.
            if let Ok(kt) = endpoint.kt_reader().await {
                let asking = requests.iter().map(|asked| asked.requester).collect();
                let again = sdk.refresh_old_lookups(&kt, asking);
                let _ = tokio::time::timeout(std::time::Duration::from_secs(5), again).await;
                requests = sdk.join_requests(input.space).await.map_err(domain)?;
            }
            let items = requests.into_iter().map(join_request_view).collect();
            let page = super::thread::page(items, &input)?;
            let unread = sdk
                .unread_join_requests(input.space)
                .await
                .map_err(domain)?;
            crate::api::completed(
                operation,
                rtk_api::dto::JoinRequestPage {
                    items: page.items,
                    next_cursor: page.next_cursor,
                    unread,
                },
            )
        }
        (OperationId::JoinGet, Request::JoinGet(input)) => {
            let request = endpoint
                .endpoint()
                .join_request(input.request)
                .await
                .map_err(domain)?;
            crate::api::completed(operation, join_request_view(request))
        }
        (OperationId::JoinApprove, Request::JoinApprove(input)) => {
            join_approve(&endpoint, input).await
        }
        (OperationId::RoleCreate, Request::RoleCreate(input)) => {
            role_write(&endpoint, operation, input, rtk_sdk::RoleMutation::Create).await
        }
        (OperationId::RoleEdit, Request::RoleEdit(input)) => {
            role_write(&endpoint, operation, input, rtk_sdk::RoleMutation::Edit).await
        }
        (OperationId::RoleReplaceAuthority, Request::RoleReplaceAuthority(input)) => {
            role_write(
                &endpoint,
                operation,
                input,
                rtk_sdk::RoleMutation::ReplaceAuthority,
            )
            .await
        }
        (OperationId::GrantRevoke, Request::GrantRevoke(input)) => {
            let capability = input
                .capability_ref
                .decode()
                .map_err(|_| Error::malformed("capability reference"))?;
            let queued = endpoint
                .endpoint()
                .queue_grant_revocation(input.space, capability)
                .await
                .map_err(domain)?;
            change_answer(operation, &endpoint, input.space, queued).await
        }
        (OperationId::ConsentNarrow, Request::ConsentNarrow(input)) => {
            let manifest = narrow_manifest(&endpoint, &input).await?;
            endpoint
                .endpoint()
                .narrow_consent(manifest)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ConsentWithdraw, Request::ConsentWithdraw(input)) => {
            let manifest = narrow_manifest(&endpoint, &input).await?;
            endpoint
                .endpoint()
                .narrow_consent(manifest)
                .await
                .map_err(domain)?;
            crate::api::reported(operation, Outcome::DurablyQueued, None, None)
        }
        (OperationId::ConsentLoosen, Request::ConsentLoosen(input))
        | (OperationId::ConsentReplace, Request::ConsentReplace(input))
        | (OperationId::ConsentBridgeOptIn, Request::ConsentBridgeOptIn(input))
        | (OperationId::ConsentAnswer, Request::ConsentAnswer(input))
        | (OperationId::ConsentDerivativeRelax, Request::ConsentDerivativeRelax(input))
        | (OperationId::ControllerChange, Request::ControllerChange(input))
        | (OperationId::ControllerVeto, Request::ControllerVeto(input))
        | (OperationId::ControllerRevert, Request::ControllerRevert(input)) => {
            let statement = input
                .statement
                .decode()
                .map_err(|_| Error::malformed("controller statement"))?;
            if !statement_matches(operation, &statement.statement.body) {
                return crate::api::reported(operation, Outcome::Malformed, None, None);
            }
            if statement.signatures.is_empty() {
                return ask_controllers(operation, &endpoint, statement.statement).await;
            }
            if crate::consent::decided_here(&statement.statement.body) {
                let body = statement.statement.body.clone();
                let said = crate::consent::loosen(&endpoint, statement).await?;
                endpoint
                    .endpoint()
                    .controllers_answered(&body)
                    .await
                    .map_err(domain)?;
                return crate::api::reported(operation, Outcome::DurablyQueued, None, Some(said));
            }
            let sdk = endpoint.endpoint();
            let lifts = sdk.denials_lifted(&statement).await.map_err(domain)?;
            let submitted = statement.clone();
            // Set changes, vetoes and high-risk statements are authority events of the
            // principal's identity journal; routine statements apply at this endpoint, and only
            // they can without the sequencer.
            let result = match endpoint.sequencer().await {
                Ok(client) => {
                    endpoint
                        .endpoint()
                        .submit_controller_statement(&client, statement)
                        .await
                }
                Err(_) => {
                    endpoint
                        .endpoint()
                        .apply_controller_statement(statement)
                        .await
                }
            }
            .map_err(|error| {
                if matches!(operation, OperationId::ConsentReplace | OperationId::ConsentLoosen)
                    && error.outcome() == Outcome::CasConflict
                {
                    Error::refused(Outcome::CasConflict, "Consent changed. Run `rtk consent ls`, review the current rules and sign the edit against that version.")
                } else {
                    domain(error)
                }
            })?;
            sdk.controllers_answered(&submitted.statement.body)
                .await
                .map_err(domain)?;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            // Whoever signed this has to hear what else it does on this device.
            let first = sdk.first_submitted_here(&submitted).await.map_err(domain)?;
            let lifted = lifts
                .iter()
                .filter(|_| first)
                .map(|rule| {
                    let rule = rtk_policy::RuleRef::from_rule(rule);
                    format!("{:?} by {}", rule.action, rule.subject)
                })
                .collect::<Vec<_>>();
            let lifted = (!lifted.is_empty()).then(|| {
                format!(
                    "It lifts what was blocked on this device: {}.",
                    lifted.join(", ")
                )
            });
            let reach = if matches!(
                operation,
                OperationId::ConsentLoosen | OperationId::ConsentReplace
            ) {
                crate::consent::unreached(sdk).await
            } else {
                None
            };
            let notices = [lifted, reach]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(" ");
            let notices = (!notices.is_empty()).then_some(notices.as_str());
            match result {
                rtk_sdk::ControllerWrite::Applied => {
                    crate::api::reported(operation, Outcome::DurablyQueued, None, notices)
                }
                rtk_sdk::ControllerWrite::Pending(change) => {
                    let window =
                        "PRD §12.9: the change takes effect after an unvetoed objection window.";
                    let reason = [Some(window), notices];
                    let reason: Vec<_> = reason.into_iter().flatten().collect();
                    crate::api::reported(
                        operation,
                        Outcome::DurablyQueued,
                        Some(rtk_sdk::proposal_id(&change.digest)),
                        Some(&reason.join(" ")),
                    )
                }
                rtk_sdk::ControllerWrite::Vetoed => {
                    crate::api::reported(operation, Outcome::PolicyDenied, None, None)
                }
                rtk_sdk::ControllerWrite::Contested => crate::api::reported(
                    operation,
                    Outcome::PolicyDenied,
                    None,
                    Some(
                        "PRD §12.9: contested controller change; only the identity authority's re-identification resolves it",
                    ),
                ),
            }
        }
        (OperationId::IdentityVeto, Request::IdentityVeto(input)) => {
            let answer = crate::identity::veto(&endpoint, input.proposal, input.recovery).await;
            context
                .changes
                .send_modify(|value| *value = value.wrapping_add(1));
            answer
        }
        _ => unavailable(operation, "governance operation mismatch"),
    }
}

fn allowance_view(
    allowance: rtk_explain::consent::StandingAllowance,
) -> Result<rtk_api::dto::StandingAllowance> {
    let rule = allowance.rule;
    Ok(rtk_api::dto::StandingAllowance {
        rule: u32::try_from(allowance.index).map_err(|_| Error::malformed("consent rule index"))?,
        subject: rule.subject().clone(),
        action: rule.action(),
        scope: rule.scope(),
        ceiling: rule.ceiling(),
        bridge: rule.bridge().cloned(),
        expiry: rule
            .expiry()
            .ok_or_else(|| Error::malformed("standing allowance expiry"))?,
        since: allowance.since,
        older_than_30_days: allowance.older_than_30_days,
        grows_with_membership: allowance.grows_with_membership,
    })
}

fn role_view(role: rtk_sdk::RoleRecord) -> Result<rtk_api::dto::RoleView> {
    Ok(rtk_api::dto::RoleView {
        space: role.space,
        role: role.role,
        version: role.version,
        rights: role.rights.into_iter().collect(),
        constraints: role.constraints.into_iter().collect(),
        parents: role.parents,
        expires: role.expires,
        holders: role.holders.into_iter().collect(),
        edit: role
            .edit
            .map(|edit| rtk_api::dto::Rce::new(&edit))
            .transpose()
            .map_err(|_| Error::malformed("role edit record"))?,
        authority_generation: role.authority_generation,
    })
}

fn grant_view(grant: rtk_policy::ScopedGrant) -> Option<rtk_api::dto::ScopedGrantView> {
    let (thread, operation) = match grant.target {
        rtk_policy::GrantTarget::TemplatePublisher { .. } => return None,
        rtk_policy::GrantTarget::Space(_) => (None, None),
        rtk_policy::GrantTarget::Thread(_, thread) => (Some(thread), None),
        rtk_policy::GrantTarget::Operation { op, .. } => (None, Some(op)),
        rtk_policy::GrantTarget::OperationThread { thread, op, .. } => (Some(thread), Some(op)),
    };
    Some(rtk_api::dto::ScopedGrantView {
        right: grant.right,
        thread,
        operation,
        issued_at: grant.issued_at,
        expiry: grant.expiry,
        authority_generation: grant.authority_generation,
    })
}

async fn role_write(
    endpoint: &Arc<EndpointRuntime>,
    operation: OperationId,
    input: rtk_api::dto::RoleWriteRequest,
    mutation: rtk_sdk::RoleMutation,
) -> Result<Value> {
    let space = input.space;
    let queued = endpoint
        .endpoint()
        .write_role(
            space,
            rtk_sdk::RoleWrite {
                role: input.role,
                expected: input.if_generation,
                rights: input.rights.into_iter().collect(),
                constraints: input.constraints.into_iter().collect(),
                holders: input.holders.into_iter().collect(),
                parents: input.parents,
                expires: input.expires,
                reason: input.reason,
                stop: input.stop.into_iter().collect(),
            },
            mutation,
        )
        .await
        .map_err(domain)?;
    change_answer(operation, endpoint, space, queued).await
}

/// Make `rules` say what `authority` states. The rest of the snapshot stays.
fn state(
    rules: &mut rtk_sdk::AuthorityRules,
    authority: rtk_api::dto::MemberAuthority,
    now: rtk_types::Timestamp,
) {
    rules.restrictions.denied_rights = authority.withheld_rights.into_iter().collect();
    rules.restrictions.denied_operations = authority.withheld_operations.into_iter().collect();
    rules.minimums = rtk_policy::SpaceMinimums::default();
    for minimum in authority.minimum_enforcement {
        rules.minimums.require(minimum.right, minimum.enforcement);
    }
    rules.host_exports = authority.host_exports;
    rules.export_grants = authority
        .exports
        .into_iter()
        .map(|export| rtk_sdk::ExportGrant {
            right: export.right,
            source_thread: export.thread,
            destination: export.destination,
            audience: export.audience.into_iter().collect(),
            issued_at: now,
            expiry: export.expiry,
        })
        .collect();
    rules.contained_secret_uses = authority.contained_secret_uses.into_iter().collect();
}

/// The inverse of [`state`]: what the snapshot says now. An export that has run out says nothing.
fn stated(
    rules: rtk_sdk::AuthorityRules,
    now: rtk_types::Timestamp,
) -> rtk_api::dto::MemberAuthority {
    rtk_api::dto::MemberAuthority {
        withheld_rights: rules.restrictions.denied_rights.into_iter().collect(),
        withheld_operations: rules.restrictions.denied_operations.into_iter().collect(),
        minimum_enforcement: rules
            .minimums
            .requirements()
            .map(|(right, enforcement)| rtk_api::dto::RightMinimum {
                right: right.clone(),
                enforcement,
            })
            .collect(),
        host_exports: rules.host_exports,
        exports: rules
            .export_grants
            .into_iter()
            .filter(|grant| now < grant.expiry)
            .map(|grant| rtk_api::dto::ExportPermission {
                right: grant.right,
                thread: grant.source_thread,
                destination: grant.destination,
                audience: grant.audience.into_iter().collect(),
                expiry: grant.expiry,
            })
            .collect(),
        contained_secret_uses: rules.contained_secret_uses.into_iter().collect(),
    }
}

fn publication_pending(error: &rtk_sdk::SdkError) -> String {
    let next = match error {
        rtk_sdk::SdkError::PublisherNeeded =>
            "A role editor’s or administrator’s device will update the broker when it next synchronizes.".to_owned(),
        rtk_sdk::SdkError::AdministratorNeeded =>
            "An administrator’s device must publish the looser wake limits.".to_owned(),
        _ => format!("Broker update unconfirmed ({}). An authorized device will retry on synchronization.", error.outcome()),
    };
    format!("The space accepted the change. Devices apply it as they receive it. {next}")
}

/// Wait for `queued`, a change of `space`'s authority, to be sequenced, and bring the rights the
/// sequencer enforces in line with it (PRD §11.3). Offline, or where this member may not align
/// them, the next maintenance round of a member that may does.
///
/// The change is durable either way. The answer says which of these it is: in effect, still
/// waiting, and for what, not sent yet, or not confirmed. One that was refused is that refusal.
pub(super) async fn change_answer(
    operation: OperationId,
    endpoint: &EndpointRuntime,
    space: rtk_types::SpaceId,
    queued: rtk_sdk::OutboxId,
) -> Result<Value> {
    // Unlike a role edit, a revocation takes effect here in the transaction
    // that queues publication, even when the broker never accepts it.
    let revoked = operation == OperationId::GrantRevoke;
    const LOCAL: &str = "Revoked on this device. Publication to the space is unconfirmed.";
    let Ok(client) = endpoint.sequencer_for(space).await else {
        if revoked {
            return waiting(operation, LOCAL);
        }
        return waiting(
            operation,
            "Not sent yet: there is no connection to the broker. It goes out when there is one, and nothing has changed until then.",
        );
    };
    let sent = client.wait_accepted(queued, SEQUENCED).await;
    // What it waits for is no refusal: it goes out by itself once that is settled.
    let stands = endpoint.endpoint().outbox_status(queued).await;
    match (sent, stands.map_err(domain)?) {
        (_, rtk_sdk::OutboxStatus::Accepted { seq }) => {
            if let Err(error) = endpoint
                .endpoint()
                .align_broker_rights(&client, space)
                .await
            {
                return waiting(operation, &publication_pending(&error));
            }
            waiting(
                operation,
                &format!("In effect since position {} of the space.", seq.0),
            )
        }
        (_, rtk_sdk::OutboxStatus::Failed(outcome)) if revoked => {
            let reason = if matches!(outcome, Outcome::OutcomeUnknown { .. }) {
                LOCAL
            } else {
                "Revoked on this device. Publication to the space failed."
            };
            crate::api::reported(operation, outcome, None, Some(reason))
        }
        (_, rtk_sdk::OutboxStatus::Held(outcome)) if revoked => waiting(
            operation,
            &format!("Revoked on this device. Publication to the space is waiting for {outcome}."),
        ),
        (_, rtk_sdk::OutboxStatus::Queued) if revoked => waiting(operation, LOCAL),
        (_, rtk_sdk::OutboxStatus::Failed(outcome @ Outcome::OutcomeUnknown { .. })) => {
            crate::api::reported(operation, outcome, None, Some(UNCONFIRMED))
        }
        (_, rtk_sdk::OutboxStatus::Failed(outcome)) => crate::api::reported(
            operation,
            outcome,
            None,
            Some("The change was refused. Nothing has changed."),
        ),
        (_, rtk_sdk::OutboxStatus::Held(outcome)) => waiting(
            operation,
            &format!("Waiting, not refused: {outcome}. Nothing has changed until then."),
        ),
        (Err(error), rtk_sdk::OutboxStatus::Queued)
            if error.outcome() != Outcome::DurablyQueued =>
        {
            Err(domain(error))
        }
        (_, rtk_sdk::OutboxStatus::Queued) => waiting(operation, UNCONFIRMED),
    }
}

/// The broker's answer is missing, and that alone does not say whether it took the change.
const UNCONFIRMED: &str = "Not confirmed: the broker has not answered. The change may be in effect already, or take effect later without another word.";

/// How long a change of a space's authority may take to be sequenced before the answer says that
/// it still waits.
const SEQUENCED: std::time::Duration = std::time::Duration::from_secs(20);

/// The change is kept, and `how` says where it stands.
fn waiting(operation: OperationId, how: &str) -> Result<Value> {
    crate::api::reported(operation, Outcome::DurablyQueued, None, Some(how))
}

async fn narrow_manifest(
    endpoint: &Arc<EndpointRuntime>,
    input: &rtk_api::dto::ConsentNarrowRequest,
) -> Result<rtk_proto::ConsentManifest> {
    let principal = endpoint.principal();
    let current = endpoint
        .endpoint()
        .consent_for_narrowing()
        .await
        .map_err(domain)?;
    if current.version != input.base_version {
        return Err(Error::refused(
            Outcome::PolicyInputStale,
            "consent generation",
        ));
    }
    let mut rules = current.rules.clone();
    for change in &input.changes {
        use rtk_api::dto::ConsentNarrowChange;
        match change {
            ConsentNarrowChange::AddDeny {
                subject,
                action,
                scope,
                bridge,
            } => rules.push(
                rtk_proto::ConsentRule::new(
                    subject.clone(),
                    *action,
                    rtk_proto::ConsentDecision::Deny,
                    None,
                    *scope,
                    None,
                    false,
                    bridge.clone(),
                    None,
                )
                .map_err(domain)?,
            ),
            ConsentNarrowChange::ChangeDecision { rule, decision } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                let decision = match decision {
                    rtk_api::dto::NarrowDecision::Ask => rtk_proto::ConsentDecision::Ask,
                    rtk_api::dto::NarrowDecision::Deny => rtk_proto::ConsentDecision::Deny,
                };
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    decision,
                    old.ceiling(),
                    old.scope(),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::LowerCeiling { rule, ceiling } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    old.decision(),
                    Some(old.ceiling().map_or(*ceiling, |old| old.min(*ceiling))),
                    old.scope(),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::ShortenExpiry { rule, expiry } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                let expiry = old.expiry().map_or(*expiry, |old| old.min(*expiry));
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    old.subject().clone(),
                    old.action(),
                    old.decision(),
                    old.ceiling(),
                    old.scope(),
                    Some(expiry),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::RestrictAllow {
                rule,
                subject,
                scope,
            } => {
                let Some(old) = rules.get(*rule as usize) else {
                    return Err(Error::malformed("consent rule index"));
                };
                if old.decision() != rtk_proto::ConsentDecision::Allow {
                    return Err(Error::refused(Outcome::PolicyDenied, "consent restriction"));
                }
                rules[*rule as usize] = rtk_proto::ConsentRule::new(
                    subject.clone().unwrap_or_else(|| old.subject().clone()),
                    old.action(),
                    old.decision(),
                    old.ceiling(),
                    scope.unwrap_or_else(|| old.scope()),
                    old.expiry(),
                    old.reveal(),
                    old.bridge().cloned(),
                    old.derivative().cloned(),
                )
                .map_err(domain)?;
            }
            ConsentNarrowChange::WithdrawBridge { target, scope } => rules.push(
                rtk_proto::ConsentRule::new(
                    rtk_proto::ConsentSubject::ViaBridge,
                    rtk_proto::ConsentAction::Derivatives,
                    rtk_proto::ConsentDecision::Deny,
                    None,
                    *scope,
                    None,
                    false,
                    Some(target.clone()),
                    None,
                )
                .map_err(domain)?,
            ),
        }
    }
    Ok(rtk_proto::ConsentManifest {
        principal,
        version: current.version.saturating_add(1),
        base_version: Some(current.version),
        rules,
        issued_at: endpoint.endpoint().now(),
    })
}

async fn join(
    endpoint: &Arc<EndpointRuntime>,
    context: &Arc<DispatchContext>,
    input: rtk_api::dto::JoinRequest,
) -> Result<Value> {
    let (space, handle_key) = match (input.space, input.link) {
        (Some(space), None) => (space, None),
        (None, Some(link)) if input.introduction.is_none() => {
            let agreed = input.accept_disclosure;
            if let Some(handle) = super::link::handle(&link, agreed, endpoint, context).await? {
                (handle.space, Some(handle.key))
            } else {
                if !input.note.is_empty() {
                    return Err(Error::malformed("a guest ticket takes no join note"));
                }
                let joined = super::link::join(link, agreed, endpoint, context).await?;
                return crate::api::completed(
                    OperationId::Join,
                    rtk_api::dto::JoinView {
                        next_step: joined.next_step(),
                        ..join_view(joined.progress, Some(joined.redemption))
                    },
                );
            }
        }
        _ => {
            return Err(Error::malformed(
                "a join names a space to ask or a link to redeem",
            ));
        }
    };
    let mut bytes = [0; 16];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let request = rtk_types::RequestId::from_bytes(bytes);
    let client = endpoint.sequencer().await?;
    let kt = endpoint.kt_reader().await.ok();
    let key = client
        .space_join_key(endpoint.endpoint(), space, kt.as_ref())
        .await
        .map_err(|error| match rtk_types::HasOutcome::outcome(&error) {
            // Neither the own log nor a partner's knows the space's owner (§18.1).
            Outcome::NotAdmitted => Error::refused(
                Outcome::NotAdmitted,
                "this space is run by an organization that yours does not list as a partner: whoever runs your organization can add it with `rtkd org-root partners`",
            ),
            _ => domain(error),
        })?;
    if let Some(expected) = handle_key {
        if expected != key.public {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Admission,
                "handle key differs from the verified space card",
                space
            );
            return Err(Error::refused(
                Outcome::PolicyInputStale,
                "admission key changed",
            ));
        }
        rtk_env::log::note!(
            Debug,
            rtk_env::log::Step::Admission,
            "verified handle against signed space card",
            space
        );
    }
    // The request introduces this principal to an approver that may never have met it.
    if let Some(kt) = &kt {
        endpoint
            .endpoint()
            .refresh_own_lookup(kt)
            .await
            .map_err(domain)?;
    }
    let sealed = endpoint
        .endpoint()
        .prepare_join_request_with_key(space, request, key, input.note)
        .await
        .map_err(domain)?;
    let asked = endpoint.endpoint().join_request(request).await;
    let code = asked.map_err(domain)?.code;
    let progress = endpoint
        .endpoint()
        .queue_join_submission(sealed)
        .await
        .map_err(domain)?;
    let view = rtk_api::dto::JoinView {
        code,
        ..join_view(progress, None)
    };
    crate::api::completed(OperationId::Join, view)
}

fn join_view(
    progress: rtk_sdk::JoinProgress,
    redemption: Option<rtk_sdk::LinkRedemption>,
) -> rtk_api::dto::JoinView {
    let (code, guest_of) = redemption
        .map(|redemption| {
            let guest_of = rtk_api::dto::GuestOfView {
                space_name: redemption.space_name.unwrap_or_default(),
                creator: redemption.party.map(super::link::party_view),
            };
            (redemption.code, guest_of)
        })
        .unzip();
    let request = exchange_view(progress);
    rtk_api::dto::JoinView {
        next_step: rtk_api::dto::JoinView::next_step(&request.state),
        space: request.space,
        request: request.request,
        state: request.state,
        deadline: request.deadline,
        outcome: request.outcome,
        accepted: request.accepted,
        code,
        guest_of,
    }
}

pub(super) fn requester_kind(kind: rtk_proto::PrincipalKind) -> rtk_api::dto::RequesterKind {
    use rtk_api::dto::RequesterKind;
    match kind {
        rtk_proto::PrincipalKind::Human => RequesterKind::Human,
        rtk_proto::PrincipalKind::Agent => RequesterKind::Agent,
        rtk_proto::PrincipalKind::Service => RequesterKind::Service,
        rtk_proto::PrincipalKind::ExtensionHost => RequesterKind::ExtensionHost,
    }
}

fn join_request_view(request: rtk_sdk::JoinRequestInfo) -> rtk_api::dto::JoinRequestView {
    use rtk_labels::inventory::Placement;
    rtk_api::dto::JoinRequestView {
        request: request.request,
        space: request.space,
        requester: request.requester,
        who: request.who.to_string(),
        org: request.org,
        device: request.device,
        client_class: request.client_class,
        principal_kind: requester_kind(request.kind),
        key_custody: request.key_custody.to_string(),
        destinations: request
            .destinations
            .into_iter()
            .map(|(declared, host_operated)| {
                let (endpoint_local, operator, infrastructure) = match &declared.placement {
                    Placement::EndpointLocal => (true, None, None),
                    Placement::Service {
                        operator,
                        infrastructure,
                    } => (false, operator.clone(), infrastructure.clone()),
                };
                rtk_api::dto::DeclaredDestination {
                    destination: declared.display_name(),
                    endpoint_local,
                    host_operated,
                    operator: operator.map(|party| party.as_str().to_owned()),
                    infrastructure: infrastructure.map(|party| party.as_str().to_owned()),
                }
            })
            .collect(),
        untrusted_note: request.note,
        trust_floor: request.trust_floor.into(),
        expires: request.expires,
        approved: request.approved,
        approved_by: request
            .approved_by
            .map(|(principal, device)| rtk_api::dto::JoinApprover { principal, device }),
        comparison_code: request.code,
        proposal: request.proposal,
    }
}

pub(super) fn exchange_view(progress: rtk_sdk::JoinProgress) -> rtk_api::dto::RequestView {
    use rtk_sdk::JoinStatus;
    rtk_api::dto::RequestView {
        space: progress.space,
        request: progress.request,
        deadline: progress.expires,
        state: if progress.status == JoinStatus::Pending {
            rtk_api::dto::RequestStateView::Submitted
        } else {
            rtk_api::dto::RequestStateView::OperationallyClosed
        },
        outcome: match progress.status.clone() {
            JoinStatus::Pending | JoinStatus::Admitted => None,
            JoinStatus::NotAdmitted => Some(Outcome::NotAdmitted),
            JoinStatus::Failed(outcome) => Some(outcome),
        },
        result: None,
        accepted: progress.status == JoinStatus::Admitted,
        wake: None,
        waiting: progress.waiting,
    }
}

pub async fn join_read(
    context: &DispatchContext,
    input: &rtk_api::dto::RequestRef,
) -> Result<Option<Value>> {
    let endpoint = context.endpoint()?;
    let Some(progress) = endpoint
        .endpoint()
        .join_progress(input.request)
        .await
        .map_err(domain)?
    else {
        return Ok(None);
    };
    if progress.space != input.space {
        return Err(Error::refused(Outcome::NotFound, "join request scope"));
    }
    Ok(Some(crate::api::completed(
        OperationId::RequestGet,
        rtk_api::dto::RequestDetail {
            claim: None,
            status: exchange_view(progress),
            request: None,
            result: None,
        },
    )?))
}

/// Where a space stands at this endpoint, once a decision that sequences nothing took effect.
async fn stands(
    operation: OperationId,
    endpoint: &EndpointRuntime,
    space: rtk_types::SpaceId,
) -> Result<Value> {
    let info = endpoint
        .endpoint()
        .space_info(space)
        .await
        .map_err(domain)?;
    crate::api::completed(
        operation,
        rtk_api::dto::Committed {
            generation: info.policy_generation,
            seq: info.cursor,
        },
    )
}

/// The answer reaches the inviter through the exchange the invitation came by.
async fn accept_invitation(
    operation: OperationId,
    endpoint: &Arc<EndpointRuntime>,
    proposal: rtk_types::ProposalId,
    confirmation: rtk_proto::Signed<rtk_proto::CeremonyConfirmation>,
) -> Result<Value> {
    let sdk = endpoint.endpoint();
    let space = sdk
        .airlock()
        .await
        .map_err(domain)?
        .into_iter()
        .find(|item| item.proposal == proposal)
        .ok_or_else(|| Error::refused(Outcome::NotFound, "airlock"))?
        .space;
    let channel = crate::ceremony::label(endpoint, &confirmation.statement).await?;
    if confirmation.statement.decision == rtk_proto::CeremonyDecision::Decline {
        sdk.decline_invitation(space, proposal)
            .await
            .map_err(domain)?;
        return crate::api::reported(operation, Outcome::NotAdmitted, None, None);
    }
    match sdk
        .accept_from_airlock(space, confirmation)
        .await
        .map_err(domain)?
    {
        rtk_sdk::JoinDecision::Offer(_) => crate::api::reported(
            operation,
            Outcome::DurablyQueued,
            None,
            Some(&format!(
                "accepted{channel}. The space opens here in a moment, once their device admitted yours: `rtk inbox` then shows what they write",
            )),
        ),
        _ => Err(Error::refused(
            Outcome::DeclinedByRecipientPolicy,
            "contact consent",
        )),
    }
}

async fn join_approve(
    endpoint: &Arc<EndpointRuntime>,
    input: rtk_api::dto::JoinDecisionRequest,
) -> Result<Value> {
    // The request may be a redeemed join link's, which this endpoint created.
    let redemption = endpoint
        .endpoint()
        .decide_redemption(input.request, input.approve)
        .await
        .map_err(domain)?;
    if redemption {
        return crate::api::reported(OperationId::JoinApprove, Outcome::DurablyQueued, None, None);
    }
    if input.proposal.is_some() {
        let waiting = endpoint.endpoint().join_requests(input.space).await;
        let waiting = waiting.map_err(domain)?;
        if !waiting
            .iter()
            .any(|asked| asked.request == input.request && asked.proposal == input.proposal)
        {
            return Err(Error::refused(
                Outcome::NotFound,
                "ceremony of this request",
            ));
        }
    }
    endpoint
        .endpoint()
        .decide_join(input.space, input.request, input.approve)
        .await
        .map_err(domain)?;
    // Somebody else, or another device of this person, may have decided first. The broker knows,
    // and a decision that changes nothing must not read as one that does.
    if endpoint.sequencer().await.is_ok() {
        let sent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match endpoint.endpoint().sent_join_decision(input.request).await {
                    Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                    sent => return sent,
                }
            }
        });
        if let Ok(Ok(Some(rtk_sdk::JoinStatus::Failed(outcome)))) = sent.await {
            return Err(Error::refused(outcome, "decided elsewhere"));
        }
    }
    crate::api::reported(OperationId::JoinApprove, Outcome::DurablyQueued, None, None)
}

/// The andons in force in `space` at this endpoint; only a member's endpoint can say.
pub(super) async fn andons(
    endpoint: &rtk_sdk::Endpoint,
    space: rtk_types::SpaceId,
) -> Result<Vec<rtk_api::dto::AndonView>> {
    endpoint.space_info(space).await.map_err(domain)?;
    Ok(andon_views(endpoint.andons(space).await.map_err(domain)?))
}

fn andon_scope(scope: rtk_sdk::AndonScope) -> rtk_api::dto::AndonScope {
    match scope {
        rtk_sdk::AndonScope::Space => rtk_api::dto::AndonScope::Space,
        rtk_sdk::AndonScope::Principal(principal) => rtk_api::dto::AndonScope::Principal(principal),
    }
}

pub(super) fn andon_views(
    andons: Vec<(rtk_sdk::AndonScope, rtk_sdk::Andon)>,
) -> Vec<rtk_api::dto::AndonView> {
    andons
        .into_iter()
        .map(|(scope, andon)| rtk_api::dto::AndonView {
            scope: andon_scope(scope),
            pause_dispatch: andon.pause_dispatch,
            stop_execution: andon.stop_execution,
        })
        .collect()
}

/// Publish the caller's broker-enforced consent subset (§12.9): the chosen manifest rules, each
/// disclosed to host, journaled by the broker.
pub async fn broker_consent(
    operation: OperationId,
    request: Request,
    context: Arc<DispatchContext>,
) -> Result<Value> {
    let Request::ConsentBrokerFilter(input) = request else {
        return Err(Error::malformed("consent operation mismatch"));
    };
    let endpoint = context.endpoint()?;
    let client = endpoint.sequencer().await?;
    let disclosure = endpoint
        .endpoint()
        .publish_broker_consent(
            &client,
            input
                .rules
                .iter()
                .map(|rule| usize::try_from(*rule).map_err(|_| Error::malformed("rule")))
                .collect::<Result<_>>()?,
            input.rate_limit.map(|rate| (rate.maximum, rate.window)),
        )
        .await
        .map_err(domain)?;
    context
        .changes
        .send_modify(|value| *value = value.wrapping_add(1));
    crate::api::completed(
        operation,
        rtk_api::dto::BrokerConsentView {
            version: disclosure.version,
            manifest_version: disclosure.manifest_version,
            disclosed_to_host: disclosure
                .rules
                .iter()
                .map(rtk_api::dto::Rce::new)
                .collect::<std::result::Result<_, _>>()
                .map_err(|_| Error::malformed("disclosed rule"))?,
            rate_limit: disclosure
                .rate_limit
                .map(|(maximum, window)| rtk_api::dto::BrokerConsentRate { maximum, window }),
        },
    )
}
