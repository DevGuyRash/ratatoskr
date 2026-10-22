//! Read-only send previews over authenticated endpoint state (PRD §21.5).
use crate::{Endpoint, Result, SdkError, SpaceInfo};
use rtk_proto::HeaderBurnClass;
use rtk_types::{HasOutcome, MessageRef, Outcome, SpaceId, ThreadId, WakeLevel};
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

pub struct SendPreviewInput {
    pub space: SpaceId,
    pub thread: Option<ThreadId>,
    pub wake: WakeLevel,
    pub wake_targets: BTreeSet<rtk_types::PrincipalId>,
    pub burn: Option<HeaderBurnClass>,
    pub quote: Option<MessageRef>,
}

impl Endpoint {
    /// Source metadata is read without claiming a view, creating a disclosure, or exporting.
    pub async fn preflight_link_inputs(
        &self,
        space: SpaceId,
        references: Vec<MessageRef>,
        mut input: rtk_policy::LinkRequest,
    ) -> Result<rtk_policy::LinkRequest> {
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds(ctx.principal()?, "read") {
                return Err(Outcome::NotVisible.into());
            }
            let info = crate::space::info(ctx, space)?;
            input.target_confidentiality = info.confidentiality;
            input.target_host_confidential =
                info.label == rtk_types::ConfidentialityLabel::HostConfidential;
            input.target_locked = info.kind != crate::SpaceKind::Group;
            input.now = ctx.now;
            input.author_allows = true;
            for reference in references {
                if reference.space != space {
                    return Err(Outcome::TargetMismatch.into());
                }
                let held = crate::receive::message(ctx.tx, space, reference.seq)?
                    .filter(|held| held.reference() == reference)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                input.contains_view_once |= held
                    .header
                    .statement
                    .burn_class
                    .triggers
                    .triggers()
                    .iter()
                    .any(rtk_types::BurnTrigger::is_per_principal);
                input.contains_secret |= held.header.statement.kind == rtk_types::Kind::Secret;
                for trigger in held.header.statement.burn_class.triggers.triggers() {
                    let time = match trigger {
                        rtk_types::BurnTrigger::AtTime { at } => Some(*at),
                        rtk_types::BurnTrigger::AfterDuration { after } => Some(
                            held.annotation
                                .statement
                                .delivered_at
                                .saturating_add(*after),
                        ),
                        _ => None,
                    };
                    if let Some(time) = time {
                        input.earliest_trigger =
                            Some(input.earliest_trigger.map_or(time, |old| old.min(time)));
                    }
                }
                if input.contains_view_once || input.contains_secret {
                    continue;
                }
                let body = crate::receive::held_body(ctx.tx, &held)?;
                // The author's consent is a verdict; a fault of this endpoint's own storage in
                // reading it is not the author's refusal.
                input.author_allows &= crate::receive::verdict(crate::derivation::author_consent(
                    ctx,
                    reference,
                    held.sender,
                    &body,
                    rtk_policy::DerivativeKind::Snapshot,
                ))?
                .is_ok();
            }
            Ok(input)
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
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            if !record.policy.holds(ctx.principal()?, "read") {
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
                                entry.certificate.statement.device,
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
    /// allocating identifiers, making a claim, opening content or recording a disclosure.
    /// Recipient-local consent is deliberately absent: the surface must report it unknown.
    pub async fn preflight_send(&self, input: SendPreviewInput) -> Result<SendPreview> {
        let SendPreviewInput {
            space,
            thread,
            wake,
            wake_targets,
            burn,
            quote,
        } = input;
        self.run(move |ctx| {
            let record = crate::space::load(ctx.tx, space)?;
            crate::space::require_sendable(&record)?;
            if !record.policy.holds(ctx.principal()?, "send") {
                return Err(Outcome::PolicyDenied.into());
            }
            let info = crate::space::info(ctx, space)?;
            let roster = crate::space::roster(ctx, space)?;
            let open_paths =
                crate::space::earned_label(ctx, space, &record.policy, &roster, info.epoch)?
                    .open_paths
                    .into_iter()
                    .map(|path| path.description)
                    .collect();
            let membership_grew = record.membership_generation > record.acknowledged_generation;
            let human =
                ctx.identity()?.credential.statement.kind == rtk_proto::PrincipalKind::Human;
            if membership_grew && !human && !crate::space::agent_policy_validates(ctx, &record)? {
                return Err(Outcome::PolicyDenied.into());
            }
            let ceremony_required = membership_grew && human && record.policy.policy.expansion_hold;
            if let Some(thread) = thread
                && thread != record.main_thread
                && !ctx.tx.exists(
                    crate::store::kind::THREAD,
                    &crate::space::thread_key(space, thread),
                )?
            {
                return Err(Outcome::NotFound.into());
            }
            let request = rtk_wake::WakeRequest::new(wake, wake_targets)?;
            request.validate_audience(&info.members)?;
            let class = burn.unwrap_or_else(|| record.policy.default_burn.clone());
            let mut conflicts = Vec::new();
            if let Err(error) =
                rtk_retention::policy::check_send(&record.policy.envelope()?, &class, ctx.now)
            {
                conflicts.push(rtk_types::HasOutcome::outcome(&error));
            }
            if let Some(quote) = quote {
                let held = crate::receive::message(ctx.tx, quote.space, quote.seq)?
                    .filter(|held| held.reference() == quote)
                    .ok_or(SdkError::Outcome(Outcome::NotVisible))?;
                let reply = rtk_retention::derivatives::SourceClass {
                    source: quote,
                    sequenced_at: ctx.now,
                    burn: class,
                    retention: record.policy.envelope()?.retention,
                };
                let source = rtk_retention::derivatives::SourceClass {
                    source: quote,
                    sequenced_at: held.annotation.statement.delivered_at,
                    burn: held.header.statement.burn_class.clone(),
                    retention: held.header.statement.retention_class,
                };
                if let Err(error) = rtk_retention::derivatives::check_quote_class(
                    &reply,
                    &source,
                    &record.policy.envelope()?,
                ) {
                    conflicts.push(rtk_types::HasOutcome::outcome(&error));
                }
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
            let snapshot = rtk_crypto::sha256(&rtk_codec::to_vec(&(
                &record.policy,
                info.epoch,
                info.cursor,
            ))?);
            Ok(SendPreview {
                snapshot,
                info,
                destinations,
                open_paths,
                burn_conflicts: conflicts,
                ceremony_required,
            })
        })
        .await
    }
}

impl Endpoint {
    /// Gather immutable execution inputs and compose them through the diagnostic evaluator.
    pub async fn evaluate_preflight(
        &self,
        space: SpaceId,
        mut operation: rtk_policy::OperationRequest,
        kind: rtk_explain::preflight::ActionKind,
        cached_only: bool,
        capability: Option<rtk_proto::CapabilityRef>,
    ) -> Result<rtk_explain::preflight::PreflightReport> {
        self.run(move |ctx| {
            use rtk_explain::preflight::*;
            let record = crate::space::load(ctx.tx, space)?;
            let me = ctx.principal()?;
            let info = crate::space::info(ctx, space)?;
            if let Some(thread) = operation.thread
                && thread != record.main_thread
                && !ctx.tx.exists(
                    crate::store::kind::THREAD,
                    &crate::space::thread_key(space, thread),
                )?
            {
                return Err(Outcome::NotFound.into());
            }
            let roster = crate::space::roster(ctx, space)?;
            let labels =
                crate::space::label_inputs(ctx, record.space, &record.policy, &roster, info.epoch)?;
            let rules = record
                .policy
                .authority
                .get(&me)
                .map(|snapshot| snapshot.statement.rules.clone())
                .unwrap_or_default();
            let wake = ctx
                .inner
                .wake
                .lock()
                .map_err(|_| SdkError::Outcome(Outcome::TargetUnavailable))?;
            let rights = record.policy.rights_of(me);
            let member =
                crate::posture::current(ctx.tx, &ctx.inner.trust, ctx.inner.device, ctx.now)?
                    .map(|posture| posture.declaration);
            if rules
                .member
                .as_ref()
                .is_some_and(|expected| Some(expected) != member.as_ref())
            {
                return Err(Outcome::PolicyDenied.into());
            }
            operation.space = Some(space);
            let marks = crate::facts::marks(ctx.tx)?;
            let token = if let Some(capability) = capability {
                let token = rtk_policy::CapabilityToken::from_bytes(capability.0)?;
                Some(rtk_policy::verify_capability(
                    &ctx.inner.registry,
                    &token,
                    record.policy.capability_root,
                    ctx.now,
                    &operation,
                    &format!("space:{}", space.to_bare_string()),
                    ctx.inner.keys.signing().verifying_key().to_bytes(),
                    &marks.revoked.iter().cloned().collect::<Vec<_>>(),
                    marks
                        .revocation
                        .ok_or(SdkError::Outcome(Outcome::PolicyInputStale))?
                        .1,
                )?)
            } else {
                None
            };
            let mut inventories = Vec::new();
            for (_, (seq, declaration)) in
                ctx.tx.scan::<(
                    rtk_types::Seq,
                    rtk_proto::Signed<rtk_labels::inventory::EgressDeclaration>,
                )>("egress-sequenced", space.as_bytes())?
            {
                if !info.devices.contains(&declaration.statement.device) {
                    continue;
                }
                let key = crate::facts::device_key(
                    ctx.tx,
                    ctx.now,
                    declaration.statement.member,
                    declaration.statement.device,
                )?;
                inventories.push(
                    rtk_labels::inventory::SequencedDeclaration::verify(
                        declaration,
                        &key,
                        seq,
                        None,
                    )
                    .map_err(|error| SdkError::Outcome(error.outcome()))?,
                );
            }
            let mut history: rtk_labels::LabelHistory = ctx
                .tx
                .get("label-history", space.as_bytes())?
                .unwrap_or_default();
            if history.current().is_none() {
                history
                    .advance(
                        rtk_labels::labels::Position {
                            epoch: rtk_labels::Epoch(info.epoch),
                            seq: info.cursor,
                        },
                        record.policy.generation,
                        &labels,
                        ctx.now,
                    )
                    .map_err(|error| SdkError::Outcome(error.outcome()))?;
            }
            let snapshot = PolicySnapshot {
                id: rtk_explain::SnapshotId(rtk_crypto::sha256(&rtk_codec::to_vec(&(
                    &record.policy,
                    info.epoch,
                    info.cursor,
                ))?)),
                now: ctx.now,
                source: if cached_only {
                    SnapshotSource::CacheOnly
                } else {
                    SnapshotSource::ReadOnlyRefresh
                },
                registry: ctx.inner.registry.clone(),
                authority: AuthoritySnapshot {
                    principal: me,
                    role_rights: rights.clone(),
                    grants: rules.grants,
                    token,
                    inherited: rules.inherited,
                    restrictions: rules.restrictions,
                    member,
                    minimums: Some(rules.minimums),
                    revoked: rules.revoked,
                    approval_profile: rtk_policy::ApprovalProfile {
                        controller_keys: 0,
                        separation: rtk_types::ControllerSeparation::Cc3,
                        ceremony_completed: false,
                        service_key: false,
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
                        Ok((
                            *principal,
                            RecipientPolicy {
                                kind,
                                published: None,
                                quiet_hours_ceiling: WakeLevel::Interrupt,
                                local_policy_ceiling: WakeLevel::Interrupt,
                            },
                        ))
                    })
                    .collect::<Result<_>>()?,
                wake: WakeSnapshot {
                    budgets: wake.budgets.clone(),
                    coalescer: rtk_wake::WakeCoalescer::new(rtk_types::DurationMs::from_secs(5)),
                    cycles: wake.cycles.get(&space).cloned().unwrap_or_else(|| {
                        rtk_wake::WakeCycleDetector::new(
                            rtk_types::DurationMs::from_secs(60),
                            100,
                            3,
                        )
                    }),
                    rights: rtk_wake::WakeRights {
                        ceiling: if rights.iter().any(|right| right.as_str() == "wake:urgent") {
                            WakeLevel::Urgent
                        } else {
                            WakeLevel::Normal
                        },
                        interrupt: rights
                            .iter()
                            .any(|right| right.as_str() == "wake:interrupt"),
                        multicast: rights
                            .iter()
                            .any(|right| right.as_str() == "wake:multicast"),
                        targets: rtk_wake::WakeTargetScope::Any,
                        valid_from: None,
                        valid_until: None,
                    },
                    group: Some(space),
                    role: None,
                    message_seq: None,
                },
                labels: LabelSnapshot {
                    inventory: rtk_labels::inventory::plaintext_inventory(
                        space,
                        &labels.roster,
                        &inventories,
                        &Default::default(),
                        ctx.now,
                    ),
                    inputs: labels,
                    history,
                    exported_objects: rtk_labels::ledger::ExportedObjects {
                        live: Default::default(),
                        historical: Default::default(),
                        revoked: Default::default(),
                        host_readable_disclosures: 0,
                    },
                },
                combinations: Default::default(),
                bounds: rtk_labels::Bounds::ok(),
                unmet_conditions: Default::default(),
                approvals: rtk_delivery::ApprovalBook::default(),
                projections: Default::default(),
                claims: Default::default(),
                budgets: Default::default(),
                admission_policy: None,
            };
            let recipients = if matches!(kind, ActionKind::Send(_)) {
                info.members
                    .into_iter()
                    .map(|principal| {
                        Ok((
                            principal,
                            RecipientAction {
                                action: rtk_proto::ConsentAction::Dispatch,
                                world: crate::consent::world(
                                    ctx,
                                    &record,
                                    me,
                                    Some(record.main_thread),
                                )?,
                                flags: rtk_wake::NotificationFlags::default(),
                            },
                        ))
                    })
                    .collect::<Result<_>>()?
            } else {
                Default::default()
            };
            let action = Action {
                operation,
                boundary: rtk_policy::Boundary::Dispatch,
                recipients,
                kind,
                burn: Some(BurnInput {
                    envelope: record.policy.envelope()?,
                    class: record.policy.default_burn.clone(),
                    acceptance: None,
                    quote: None,
                    secret_expiry: None,
                }),
                effect: rtk_delivery::EffectDeclaration {
                    class: None,
                    stance: Default::default(),
                    duplicate_tolerant: false,
                    internal_transaction_dedup_fence: true,
                    synchronous_durability: true,
                    durable_external_keys: false,
                    external_lookup: false,
                    external_retention: rtk_types::DurationMs::ZERO,
                    retry_horizon: rtk_types::DurationMs::ZERO,
                    redrive_horizon: rtk_types::DurationMs::ZERO,
                    clock_skew: rtk_types::DurationMs::ZERO,
                },
                approval: None,
                registration: None,
                authors: vec![],
            };
            Ok(rtk_explain::preflight::evaluate(&snapshot, &action))
        })
        .await
    }
}
