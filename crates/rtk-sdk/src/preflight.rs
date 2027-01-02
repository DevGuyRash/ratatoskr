//! Read-only send previews over authenticated endpoint state (PRD §21.5).
use crate::{Endpoint, Result, SdkError, SpaceInfo};
use rtk_proto::HeaderBurnClass;
use rtk_types::{MessageRef, Outcome, SpaceId, ThreadId, WakeLevel};
use std::collections::BTreeSet;

/// Metadata needed by the daemon's send preflight; no body, token or private recipient rule.
pub struct SendPreview {
    pub snapshot: [u8; 32],
    pub info: SpaceInfo,
    pub destinations: Vec<String>,
    pub open_paths: Vec<String>,
    pub burn_conflicts: Vec<Outcome>,
    pub ceremony_required: bool,
}

/// Additional local controls observed in the evaluator transaction.
pub struct EndpointPreview {
    pub report: rtk_explain::preflight::PreflightReport,
    pub andons: Vec<(crate::AndonScope, crate::Andon)>,
    /// Recipients who show this space that they have quiet hours now (§13.1). What still gets
    /// through stays with them, so how far a wake reaches them is unknown.
    pub quiet: BTreeSet<rtk_types::PrincipalId>,
}

pub struct SendPreviewInput {
    /// Independent at-time triggers for attachments on this send (§8.2).
    pub attachment_deadlines: Vec<rtk_types::Timestamp>,
    pub space: SpaceId,
    pub thread: Option<ThreadId>,
    pub wake: WakeLevel,
    pub wake_targets: BTreeSet<rtk_types::PrincipalId>,
    pub burn: Option<HeaderBurnClass>,
    pub reply_to: Option<MessageRef>,
    pub quote: Option<rtk_proto::Quote>,
}

fn policy_snapshot(
    ctx: &crate::endpoint::Ctx<'_>,
    record: &crate::space::SpaceRecord,
    info: &SpaceInfo,
) -> Result<[u8; 32]> {
    Ok(rtk_crypto::sha256(&rtk_codec::to_vec(&(
        &record.policy,
        ctx.now,
        info.epoch,
        info.cursor,
    ))?))
}

impl Endpoint {
    /// The readable policy when a retry or an early refusal has no new delivery to evaluate.
    pub async fn preflight_space_snapshot(
        &self,
        space: SpaceId,
    ) -> Result<([u8; 32], rtk_types::ConfidentialityLabel)> {
        self.inspect(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let info = crate::space::info(ctx, space)?;
            Ok((policy_snapshot(ctx, &record, &info)?, info.label))
        })
        .await
    }

    /// Source metadata is read without claiming a view, creating a disclosure, or exporting.
    pub async fn preflight_link_inputs(
        &self,
        space: SpaceId,
        references: Vec<MessageRef>,
        input: rtk_policy::LinkRequest,
    ) -> Result<rtk_policy::LinkRequest> {
        // The single-source consent probe also serves callers checking if any content can leave.
        let mut refused = input.clone();
        match self.preview_link(space, references, input).await {
            Ok((request, _)) => Ok(request),
            Err(error)
                if matches!(
                    rtk_types::HasOutcome::outcome(&error),
                    Outcome::PolicyInputStale | Outcome::PolicyStaleSyncRequired
                ) =>
            {
                refused.author_allows = false;
                Ok(refused)
            }
            Err(error) => Err(error),
        }
    }

    /// Resolve the exact snapshot sources creation would retain and the authors of skipped messages.
    pub async fn preview_link(
        &self,
        space: SpaceId,
        references: Vec<MessageRef>,
        mut input: rtk_policy::LinkRequest,
    ) -> Result<(rtk_policy::LinkRequest, BTreeSet<rtk_types::PrincipalId>)> {
        self.inspect(move |ctx| {
            crate::links::require_level(ctx.tx, input.level)?;
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let info = crate::space::info(ctx, space)?;
            if record
                .policy
                .policy
                .disabled_link_levels
                .contains(&input.level)
            {
                return Err(Outcome::PolicyDenied.into());
            }
            input.target_confidentiality = info.confidentiality;
            input.target_host_confidential =
                info.label == rtk_types::ConfidentialityLabel::HostConfidential;
            input.target_locked = info.kind != crate::SpaceKind::Group;
            input.now = ctx.now;
            let resolved = crate::links::resolve_sources(ctx, space, &references)?;
            input.author_allows =
                references.is_empty() || resolved.sources.iter().any(|s| s.derivative_allowed);
            input.earliest_trigger = record
                .policy
                .retention_ceiling
                .map(|duration| ctx.now.saturating_add(duration));
            for source in resolved
                .sources
                .into_iter()
                .filter(|s| s.derivative_allowed)
            {
                for cap in [source.burn_at, source.ceiling_at].into_iter().flatten() {
                    input.earliest_trigger =
                        Some(input.earliest_trigger.map_or(cap, |old| old.min(cap)));
                }
            }
            if let Some(cap) = input.earliest_trigger {
                input.expiry = input.expiry.map(|expiry| expiry.min(cap));
            }
            Ok((input, resolved.withheld))
        })
        .await
    }

    /// Recipient classes are authenticated deployments, never caller-asserted success.
    pub async fn preflight_recipient_classes(
        &self,
        space: SpaceId,
        principals: Vec<rtk_types::PrincipalId>,
    ) -> Result<
        Vec<(
            rtk_types::PrincipalId,
            rtk_proto::PrincipalKind,
            Option<rtk_policy::MemberDeclaration>,
        )>,
    > {
        self.inspect(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds_at(ctx.principal()?, "read", ctx.now) {
                return Err(Outcome::NotVisible.into());
            }
            let info = crate::space::info(ctx, space)?;
            principals
                .into_iter()
                .map(|principal| {
                    if !info.members.contains(&principal) {
                        return Err(Outcome::NotVisible.into());
                    }
                    let facts = crate::facts::load(ctx.tx, principal)?
                        .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                    let mut declaration = None;
                    for entry in &facts.chain {
                        if info.devices.contains(&entry.certificate.statement.device) {
                            declaration = crate::posture::current(
                                ctx.tx,
                                &ctx.inner.trust,
                                (principal, entry.certificate.statement.device),
                                ctx.now,
                            )?
                            .map(|posture| posture.declaration);
                            if declaration.is_none() {
                                break;
                            }
                        }
                    }
                    Ok((principal, facts.credential.statement.kind, declaration))
                })
                .collect()
        })
        .await
    }
    /// Evaluate send's space, posting-right, wake-shape and retention gates without queuing,
    /// allocating identifiers, consuming a view or recording a disclosure. Quoted excerpts
    /// are checked against the held body without returning its contents.
    /// Recipient-local consent is deliberately absent: the surface must report it unknown.
    pub async fn preflight_send(&self, input: SendPreviewInput) -> Result<SendPreview> {
        self.inspect(move |ctx| {
            let (compose, deadlines) = input.compose(ctx, String::new())?;
            send_in(ctx, compose, deadlines).map(|(preview, _, _)| preview)
        })
        .await
    }

    /// Both the posting gates and the recipient evaluator see one transaction and clock.
    pub async fn preview_message(
        &self,
        input: SendPreviewInput,
        text: String,
        mentions: Vec<rtk_proto::Mention>,
        automatic: Option<bool>,
        retention: Option<rtk_types::RetentionClass>,
    ) -> Result<(SendPreview, EndpointPreview)> {
        self.inspect(move |ctx| {
            let (mut compose, deadlines) = input.compose(ctx, text)?;
            compose.mentions = mentions;
            compose.automatic = automatic;
            compose.retention = retention;
            preview_in(ctx, compose, deadlines)
        })
        .await
    }

    /// Inspect the actual text submission before uploading its attachments. An identical
    /// retry reuses the previous entry, so there is no new delivery to predict.
    /// Each stored source names its message, file index and whether the draft sets a new end.
    pub async fn preview_submission(
        &self,
        mut compose: crate::Compose,
        copies: Vec<(MessageRef, usize, bool)>,
        max_bytes: u64,
        mut deadlines: Vec<rtk_types::Timestamp>,
        key: rtk_types::RequestId,
        intent: [u8; 32],
    ) -> Result<Option<(SendPreview, EndpointPreview)>> {
        self.inspect(move |ctx| {
            if crate::outbox::replay_idempotent(ctx, compose.space, key, intent)?.is_some() {
                return Ok(None);
            }
            for (source, index, sets_end) in copies {
                let copy =
                    crate::attachment::copy_source(ctx, source, index, compose.space, max_bytes)?
                        .map_err(SdkError::Outcome)?;
                if sets_end {
                    crate::attachment::require_unset_end(&copy)?;
                }
                deadlines.extend(copy.expires_at);
                compose.derived_from.insert(source);
            }
            preview_in(ctx, compose, deadlines).map(Some)
        })
        .await
    }
}

impl SendPreviewInput {
    fn compose(
        self,
        ctx: &crate::endpoint::Ctx<'_>,
        text: String,
    ) -> Result<(crate::Compose, Vec<rtk_types::Timestamp>)> {
        let thread = match self.thread {
            Some(thread) => thread,
            None => crate::space::load(ctx.tx, self.space)?.main_thread,
        };
        let mut compose = crate::Compose::new(
            self.space,
            thread,
            rtk_proto::Payload::Text(rtk_proto::TextPayload {
                text,
                supersedes: None,
            }),
        );
        compose.wake = self.wake;
        compose.wake_targets = self.wake_targets;
        compose.reply_to = self.reply_to;
        compose.quote = self.quote;
        compose.burn = self.burn;
        Ok((compose, self.attachment_deadlines))
    }
}

fn preview_in(
    ctx: &mut crate::endpoint::Ctx<'_>,
    compose: crate::Compose,
    deadlines: Vec<rtk_types::Timestamp>,
) -> Result<(SendPreview, EndpointPreview)> {
    let rtk_proto::Payload::Text(rtk_proto::TextPayload {
        text,
        supersedes: None,
    }) = &compose.payload
    else {
        return Err(Outcome::Malformed.into());
    };
    let space = compose.space;
    let mut operation = rtk_policy::OperationRequest::new("send", rtk_codec::to_vec(text)?);
    operation.thread = Some(compose.thread);
    operation.wake_requested = compose.wake;
    let (mut preview, delivery, wake) = send_in(ctx, compose, deadlines)?;
    let evaluated = evaluate_in(
        ctx,
        space,
        operation,
        rtk_explain::preflight::ActionKind::Text(wake),
        None,
        delivery,
    )?;
    preview.snapshot = evaluated.report.snapshot_id.0;
    Ok((preview, evaluated))
}

fn send_in(
    ctx: &mut crate::endpoint::Ctx<'_>,
    mut compose: crate::Compose,
    attachment_deadlines: Vec<rtk_types::Timestamp>,
) -> Result<(SendPreview, Delivery, rtk_wake::WakeRequest)> {
    if compose.attachments.len().max(attachment_deadlines.len()) > rtk_proto::MAX_ATTACHMENTS {
        return Err(Outcome::Malformed.into());
    }
    let space = compose.space;
    let to = compose.thread;
    let record = crate::space::load(ctx.tx, space)?;
    crate::space::require_sendable(&record)?;
    crate::outbox::check_mechanisms(
        ctx,
        &record,
        compose.thread,
        &compose.payload,
        &compose.refs,
    )?;
    let kind = rtk_types::Kind::Text;
    if !record.policy.posts(ctx.principal()?, &kind, to, ctx.now) {
        return Err(Outcome::PolicyDenied.into());
    }
    let info = crate::space::info(ctx, space)?;
    // Only the public roster is needed to display the cached label. This
    // preview neither signs nor dispatches while startup comparison is pending.
    let roster = crate::space::shown_roster(ctx, space)?;
    let open_paths = crate::space::earned_label(
        ctx,
        space,
        &record.policy,
        &record.group,
        &roster,
        info.epoch,
    )?
    .open_paths
    .into_iter()
    .map(|path| path.description)
    .collect();
    let membership_grew = record.membership_generation > record.acknowledged_generation;
    let human = ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
    if !crate::egress::posture_allows(ctx, &record, Some(to))? {
        return Err(Outcome::PolicyDenied.into());
    }
    let ceremony_required = (membership_grew && human && record.policy.policy.expansion_hold)
        || crate::egress::held(ctx, space)?;
    if !crate::space::knows_thread(ctx.tx, &record, to)? {
        return Err(Outcome::NotFound.into());
    }
    crate::outbox::check_wake_targets(ctx, space, &compose.wake_targets)?;
    crate::ops::prepare_quote(ctx, &mut compose)?;
    crate::ops::prepare_reply(ctx, &compose)?;
    crate::mention::prepare(ctx, &mut compose)?;
    let wake = rtk_wake::WakeRequest::new(compose.wake, compose.wake_targets.iter().copied())?;
    let (class, _) = crate::outbox::inherited_burn(ctx, &record, &mut compose)?;
    let envelope = crate::outbox::send_envelope(ctx.tx, &record, to, compose.retention)?;
    let delivery = Delivery {
        mentions: compose.mentions,
        reply_to: compose.reply_to,
        burn: Some(class.clone()),
        retention: compose.retention,
        ..Default::default()
    };
    let mut conflicts = Vec::new();
    for at in attachment_deadlines {
        if crate::transparent::travels(&record, &kind)? {
            return Err(Outcome::PolicyDenied.into());
        }
        if let Err(error) = crate::attachment::check_deadline(
            &record,
            envelope.retention,
            at,
            ctx.now,
            class.hide_until_floor,
        ) {
            let outcome = rtk_types::HasOutcome::outcome(&error);
            if !conflicts.contains(&outcome) {
                conflicts.push(outcome);
            }
        }
    }
    if let Err(error) = rtk_retention::policy::check_send(&envelope, &class, ctx.now) {
        conflicts.push(rtk_types::HasOutcome::outcome(&error));
    }
    let destinations = crate::gateway_inventory::records(ctx, space)?
        .into_iter()
        .flat_map(|record| {
            record
                .statement
                .declaration
                .statement
                .destinations
                .into_iter()
                .map(|destination| destination.name)
        })
        .collect();
    let snapshot = policy_snapshot(ctx, &record, &info)?;
    Ok((
        SendPreview {
            snapshot,
            info,
            destinations,
            open_paths,
            burn_conflicts: conflicts,
            ceremony_required,
        },
        delivery,
        wake,
    ))
}

impl Endpoint {
    /// Gather immutable execution inputs and compose them through the diagnostic evaluator.
    pub async fn evaluate_preflight(
        &self,
        space: SpaceId,
        operation: rtk_policy::OperationRequest,
        kind: rtk_explain::preflight::ActionKind,
        _cached_only: bool,
        capability: Option<rtk_proto::CapabilityRef>,
    ) -> Result<rtk_explain::preflight::PreflightReport> {
        Ok(self
            .preview_operation(space, operation, kind, capability, None)
            .await?
            .report)
    }

    /// The label is for the primary space. Bind every destination's registration
    /// decision to the same read transaction without recording a growth proposal.
    pub async fn preview_notify(
        &self,
        spaces: Vec<SpaceId>,
        platform: String,
        operation: rtk_policy::OperationRequest,
        kind: rtk_explain::preflight::ActionKind,
    ) -> Result<EndpointPreview> {
        self.inspect(move |ctx| {
            let primary = *spaces.first().ok_or(Outcome::Malformed)?;
            let mut positions = Vec::with_capacity(spaces.len());
            for space in spaces {
                let record = crate::space::load(ctx.tx, space)?;
                crate::consent::check_notify(ctx, &record, platform.clone())?;
                if let Some(proposal) = crate::space::changes(ctx, &record)?.proposal {
                    return Err(SdkError::CeremonyRequired(proposal.id));
                }
                positions.push((
                    space,
                    record.cursor,
                    record.membership_generation,
                    record.acknowledged_generation,
                    rtk_crypto::sha256(&rtk_codec::to_vec(&record.policy)?),
                ));
            }
            let mut preview =
                evaluate_in(ctx, primary, operation, kind, None, Delivery::default())?;
            preview.report.snapshot_id.0 = rtk_crypto::sha256(&rtk_codec::to_vec(&(
                preview.report.snapshot_id.0,
                positions,
            ))?);
            Ok(preview)
        })
        .await
    }

    /// A new request has an intended audience and acceptance contract, but no signed
    /// approvals tied to its future sequenced message reference.
    pub async fn preview_operation(
        &self,
        space: SpaceId,
        operation: rtk_policy::OperationRequest,
        kind: rtk_explain::preflight::ActionKind,
        capability: Option<rtk_proto::CapabilityRef>,
        request: Option<RequestPreviewInput>,
    ) -> Result<EndpointPreview> {
        self.inspect(move |ctx| {
            let mut delivery = Delivery::default();
            if let Some(RequestPreviewInput {
                audience,
                deadline,
                reproducible,
                parent,
                claim,
            }) = request
            {
                if deadline <= ctx.now {
                    return Err(Outcome::TimedOut.into());
                }
                let record = crate::space::load(ctx.tx, space)?;
                crate::space::require_sendable(&record)?;
                crate::withdrawal::require_usable(ctx.tx, &record.group.required)?;
                let thread = operation
                    .thread
                    .ok_or(SdkError::Outcome(Outcome::Malformed))?;
                if !record.policy.posts(
                    ctx.principal()?,
                    &rtk_types::Kind::Request,
                    thread,
                    ctx.now,
                ) {
                    return Err(Outcome::PolicyDenied.into());
                }
                crate::budget::check_claim(
                    ctx,
                    &record,
                    true,
                    &audience,
                    thread,
                    parent,
                    claim.as_ref(),
                )?;
                delivery.audience = audience;
                delivery.acceptance =
                    Some(crate::acceptance::contract(ctx, deadline, reproducible)?);
            }
            evaluate_in(ctx, space, operation, kind, capability, delivery)
        })
        .await
    }
}

/// Proposed request routing, acceptance and spending facts (§6.5, §14.3).
pub struct RequestPreviewInput {
    pub audience: rtk_proto::Audience,
    pub deadline: rtk_types::Timestamp,
    pub reproducible: bool,
    pub parent: Option<rtk_types::RequestId>,
    pub claim: Option<rtk_proto::BudgetClaim>,
}

#[derive(Default)]
struct Delivery {
    acceptance: Option<rtk_retention::policy::AcceptanceContract>,
    audience: rtk_proto::Audience,
    mentions: Vec<rtk_proto::Mention>,
    reply_to: Option<MessageRef>,
    burn: Option<HeaderBurnClass>,
    retention: Option<rtk_types::RetentionClass>,
}

fn evaluate_in(
    ctx: &mut crate::endpoint::Ctx<'_>,
    space: SpaceId,
    mut operation: rtk_policy::OperationRequest,
    kind: rtk_explain::preflight::ActionKind,
    capability: Option<rtk_proto::CapabilityRef>,
    delivery: Delivery,
) -> Result<EndpointPreview> {
    use rtk_explain::preflight::*;
    let record = crate::space::load(ctx.tx, space)?;
    let me = ctx.principal()?;
    let info = crate::space::info(ctx, space)?;
    if let Some(thread) = operation.thread
        && !crate::space::knows_thread(ctx.tx, &record, thread)?
    {
        return Err(Outcome::NotFound.into());
    }
    let roster = crate::space::roster(ctx, space)?;
    let assessed = crate::label_state::assess(
        ctx,
        record.space,
        &record.policy,
        &record.group,
        &roster,
        info.epoch,
    )?;
    let rules = record.policy.rules(me).unwrap_or_default().into_owned();
    let rights = record.policy.rights_at(me, ctx.now);
    let member = crate::posture::current(
        ctx.tx,
        &ctx.inner.trust,
        (ctx.principal()?, ctx.inner.device),
        ctx.now,
    )?
    .map(|posture| posture.declaration);
    if rules
        .member
        .as_ref()
        .is_some_and(|expected| Some(expected) != member.as_ref())
    {
        return Err(Outcome::PolicyDenied.into());
    }
    operation.space = Some(space);
    let marks = crate::facts::marks_in(ctx, space)?;
    let capability_id = capability
        .as_ref()
        .map(|value| rtk_crypto::sha256(&value.0));
    let token = if let Some(capability) = capability {
        let (session, token) = crate::capability::request_token(&capability, ctx.inner.device)?;
        if session.is_some() && session != ctx.inner.live_key().map(|key| key.verifying_key()) {
            return Err(Outcome::PolicyDenied.into());
        }
        Some(rtk_policy::verify_capability_within(
            &ctx.inner.registry,
            &token,
            crate::capability::issuer(ctx, &record, &token)?.root,
            ctx.now,
            &operation,
            &format!("space:{}", space.to_bare_string()),
            session
                .unwrap_or_else(|| ctx.inner.keys().verifying_key())
                .to_bytes(),
            &marks.revoked.iter().cloned().collect::<Vec<_>>(),
            marks
                .revocation
                .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?
                .1,
            ctx.bounds()?.revocation_feed_freshness(),
        )?)
    } else {
        None
    };
    let boundary = rtk_policy::Boundary::Dispatch;
    let grants =
        crate::authority::grants_for(ctx, &record, me, &operation, boundary, member.as_ref())?;
    let restrictions = crate::authority::restrictions_on(ctx, &record, me, boundary)?;
    let actual_inventory = crate::label_state::inventories(ctx, space)?;
    let thread = operation.thread.unwrap_or(record.main_thread);
    let mut recipients = std::collections::BTreeMap::new();
    if matches!(kind, ActionKind::Send(_) | ActionKind::Text(_)) {
        let mut mentioned = BTreeSet::new();
        for mention in &delivery.mentions {
            mentioned.extend(crate::mention::members(ctx, &record, &mention.target)?);
        }
        let reply = if let Some(reference) = delivery.reply_to {
            Some(
                crate::receive::message(ctx.tx, space, reference.seq)?
                    .filter(|held| held.reference() == reference)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?
                    .sender,
            )
        } else {
            None
        };
        let world = if matches!(kind, ActionKind::Text(_)) {
            crate::consent::world(ctx, &record, me, Some(thread))?
        } else {
            crate::receive::dispatch_world(ctx, &record, me, thread, &operation.op)?
        };
        for &principal in &info.members {
            let targeted = match &delivery.audience {
                rtk_proto::Audience::Principals(targets) => targets.contains(&principal),
                _ => crate::ops::subscribed(ctx.tx, space, thread, principal)?,
            };
            if targeted {
                recipients.insert(
                    principal,
                    RecipientAction {
                        action: rtk_proto::ConsentAction::Dispatch,
                        world: world.clone(),
                        flags: rtk_wake::NotificationFlags {
                            mentioned: mentioned.contains(&principal),
                            replied_to: reply == Some(principal),
                        },
                    },
                );
            }
        }
    }
    let mut quiet = BTreeSet::new();
    for &principal in recipients.keys() {
        if principal != me && crate::availability::quiet_now(ctx, space, principal)? {
            quiet.insert(principal);
        }
    }
    let own_quiet_hours = crate::quiet_hours::ceiling(ctx)?;
    let identity = ctx.identity()?;
    let controllers = crate::identity_journal::state_of(ctx, me)?.controller_set;
    let controllers =
        controllers
            .as_ref()
            .or(identity.credential.statement.controller_set.as_ref());
    let separation = member
        .as_ref()
        .map_or(rtk_types::ControllerSeparation::Cc3, |m| {
            m.controller_separation
        });
    let wake = ctx
        .inner
        .wake
        .lock()
        .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
    let (source, e1_available) = match ctx.preview {
        Some(crate::endpoint::Preview::Current(head)) => {
            if head.space != space || info.cursor < head.through {
                return Err(Outcome::PolicyInputStale.into());
            }
            (SnapshotSource::ReadOnlyRefresh, head.e1_available)
        }
        _ => (SnapshotSource::CacheOnly, None),
    };
    let observations = crate::security_answers::observe(ctx, &record, &assessed, info.epoch)?;
    let mut snapshot = PolicySnapshot {
        id: rtk_explain::SnapshotId(rtk_crypto::sha256(&rtk_codec::to_vec(&(
            space,
            thread,
            &record.policy,
            record.membership_generation,
            record.acknowledged_generation,
            info.epoch,
            info.cursor,
        ))?)),
        now: ctx.now,
        source,
        registry: ctx.inner.registry.clone(),
        authority: AuthoritySnapshot {
            principal: me,
            role_rights: rights,
            grants,
            token,
            inherited: rtk_policy::InheritedConstraints::new(crate::authority::constraints_on(
                &record, me, ctx.now,
            )),
            restrictions,
            member,
            minimums: Some(rules.minimums),
            revoked: rules.revoked,
            approval_profile: rtk_policy::ApprovalProfile {
                controller_keys: controllers
                    .map_or(0, |set| u8::try_from(set.keys().len()).unwrap_or(u8::MAX)),
                separation,
                ceremony_completed: false,
                service_key: identity.credential.statement.kind
                    == rtk_proto::PrincipalKind::Service,
            },
        },
        recipients: info
            .members
            .iter()
            .map(|principal| {
                let kind = crate::facts::load(ctx.tx, *principal)?
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?
                    .credential
                    .statement
                    .kind;
                let published = crate::consent::published_rules(ctx, space, *principal)?;
                if let Some(recipient) = recipients.get_mut(principal) {
                    recipient.world.sender_roles = crate::consent::roles_for(
                        ctx,
                        me,
                        published.as_ref().and_then(|rules| rules.manifest()),
                    )?;
                }
                Ok((
                    *principal,
                    RecipientPolicy {
                        kind,
                        published,
                        quiet_hours_ceiling: if *principal == me {
                            own_quiet_hours
                        } else {
                            WakeLevel::Interrupt
                        },
                        local_policy_ceiling: if *principal == me {
                            wake.ceiling
                        } else {
                            WakeLevel::Interrupt
                        },
                    },
                ))
            })
            .collect::<Result<_>>()?,
        wake: WakeSnapshot {
            budgets: crate::dispatch::budgets(ctx.tx, wake.limits)?,
            coalescer: rtk_wake::WakeCoalescer::new(rtk_types::DurationMs::from_secs(5)),
            cycles: crate::dispatch::device_cycles(ctx, space, me)?,
            rights: crate::dispatch::wake_rights(ctx, &record, me),
            group: Some(space),
            role: None,
            message_seq: None,
        },
        labels: LabelSnapshot {
            inventory: actual_inventory.plaintext.clone(),
            inputs: assessed.input,
            history: actual_inventory.history,
            exported_objects: actual_inventory.exported,
        },
        combinations: assessed.facts,
        bounds: observations.bounds(),
        observations,
        approvals: rtk_delivery::ApprovalBook::default(),
        projections: Default::default(),
        claims: Default::default(),
        budgets: Default::default(),
        admission_policy: None,
    };
    drop(wake);
    let descriptor = crate::links::request_descriptor(ctx, &record, &operation.op, &operation.args);
    let threshold = if crate::approval::required(&record, &descriptor) {
        record.policy.approval_threshold.max(1)
    } else {
        0
    };
    let mut effect = crate::handling::delivery_effect(&descriptor);
    let settings = ctx.operational()?;
    effect.retry_horizon = settings.retry_horizon;
    effect.redrive_horizon = settings.redrive_window;
    effect.clock_skew = settings.signature_freshness;
    let action = Action {
        operation,
        boundary: rtk_policy::Boundary::Dispatch,
        recipients,
        kind,
        burn: Some(BurnInput {
            envelope: crate::outbox::send_envelope(ctx.tx, &record, thread, delivery.retention)?,
            class: delivery
                .burn
                .unwrap_or(crate::space_management::default_burn(
                    ctx.tx, &record, thread,
                )?),
            acceptance: delivery.acceptance,
            quote: None,
            secret_expiry: None,
        }),
        effect,
        approval: None,
        registration: None,
        authors: vec![],
    };

    let published = snapshot
        .recipients
        .iter()
        .map(|(id, policy)| {
            (
                *id,
                policy.kind,
                &policy.published,
                policy.local_policy_ceiling,
            )
        })
        .collect::<Vec<_>>();
    let andons = crate::andon::held(ctx.tx, space)?
        .into_iter()
        .collect::<Vec<_>>();
    // Identify observed inputs, not the verdict or the refresh transport. Never include
    // a raw token, message body, or private recipient policy.
    let worlds = action
        .recipients
        .iter()
        .map(|(id, recipient)| (*id, &recipient.world))
        .collect::<Vec<_>>();
    snapshot.id = rtk_explain::SnapshotId(rtk_crypto::sha256(&rtk_codec::to_vec(&(
        (
            snapshot.id,
            snapshot.now,
            me,
            &marks,
            &descriptor,
            (
                effect.retry_horizon,
                effect.redrive_horizon,
                effect.clock_skew,
            ),
            capability_id,
            e1_available,
        ),
        (
            &snapshot.wake.budgets,
            &snapshot.wake.cycles,
            &snapshot.wake.rights,
        ),
        (
            &snapshot.labels.inputs,
            &snapshot.labels.history,
            &snapshot.labels.inventory,
            &snapshot.combinations,
        ),
        (
            &snapshot.authority.restrictions,
            &snapshot.authority.role_rights,
            &snapshot.authority.grants,
            &snapshot.authority.inherited,
            &snapshot.authority.member,
            &snapshot.authority.approval_profile,
        ),
        (
            published,
            worlds,
            &snapshot.observations.conditions,
            &snapshot.observations.parameters,
            &andons,
            (&quiet, own_quiet_hours),
        ),
    ))?));
    let mut report = evaluate_operation(&snapshot, &action, &descriptor, threshold, e1_available);
    crate::runtime_facts::scope_to_space(&mut report.combinations);
    Ok(EndpointPreview {
        report,
        andons,
        quiet,
    })
}
