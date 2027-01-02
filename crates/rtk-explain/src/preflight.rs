//! Advisory evaluation on an immutable, explicitly named snapshot (§21.5).
//!
//! Drivers use the same domain functions at execution boundaries and re-evaluate there.
//! This is not an authorization token or reservation. All facts here must be authenticated
//! and visible to the caller. Recipient consent is only its published projection; the recipient
//! may additionally preview its own private local notification ceiling, never another's.
use crate::{
    SnapshotId,
    consent::{self, PublishedRules},
};
use rtk_delivery::{ApprovalBook, ApprovalCandidate, EffectClassification, EffectDeclaration};
use rtk_labels::{Bounds, ConfigFacts, LabelHistory, LabelInputs, PlaintextInventory};
use rtk_policy::{ConsentResult, ConsentWorld, OperationRegistry, OperationRequest, Right};
use rtk_proto::{ConsentAction, PrincipalKind};
use rtk_types::{HasOutcome, Outcome, PrincipalId, Timestamp, WakeLevel};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SnapshotSource {
    ReadOnlyRefresh,
    CacheOnly,
}

/// Missing observations remain distinct from permission denial.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum NotEvaluatedReason {
    UnpublishedConsent,
    SecretEvaluatorNotWired,
    MissingPrimaryDurability,
    MissingClaimSnapshot,
    MissingBudgetSnapshot,
    MissingAdmissionSnapshot,
    EvaluatorUnknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    Allowed,
    /// Execution waits for fresh inputs before attempting this action.
    Deferred(Outcome),
    /// The bridge emits a placeholder while withholding content.
    Placeholder(Outcome),
    /// A controller statement is pending; the policy evaluator defines no refusal outcome.
    ObjectionWindow {
        proposal: rtk_types::ProposalId,
    },
    Refused(Outcome),
    Unknown(NotEvaluatedReason),
}
impl Decision {
    /// The shared outcome, when one exists. `None` is not sufficient to establish Allowed:
    /// a pending objection window has a proposal instead of a typed refusal.
    pub fn outcome(&self) -> Option<Outcome> {
        match self {
            Self::Allowed | Self::ObjectionWindow { .. } => None,
            Self::Refused(o) | Self::Deferred(o) | Self::Placeholder(o) => Some(o.clone()),
            Self::Unknown(_) => Some(Outcome::Unknown),
        }
    }
    fn from_outcome(outcome: Option<Outcome>) -> Self {
        match outcome {
            None => Self::Allowed,
            Some(Outcome::Unknown) => Self::Unknown(NotEvaluatedReason::UnpublishedConsent),
            Some(o) => Self::Refused(o),
        }
    }
    fn result<E: HasOutcome>(result: Result<(), E>) -> Self {
        match result.err().map(|e| e.outcome()) {
            Some(Outcome::Unknown) => Self::Unknown(NotEvaluatedReason::EvaluatorUnknown),
            other => Self::from_outcome(other),
        }
    }
    fn include(&mut self, other: &Self) {
        let priority = |decision: &Self| match decision {
            Self::Allowed => 0,
            Self::Placeholder(_) => 1,
            Self::Deferred(_) | Self::ObjectionWindow { .. } => 2,
            Self::Unknown(_) => 3,
            Self::Refused(_) => 4,
        };
        if priority(other) > priority(self) {
            *self = other.clone();
        }
    }
}

/// Verified authority state. This contains a token verification, never the bearer token.
#[derive(Clone, Debug)]
pub struct AuthoritySnapshot {
    pub principal: PrincipalId,
    pub role_rights: BTreeSet<Right>,
    pub grants: Vec<rtk_policy::ScopedGrant>,
    pub token: Option<rtk_policy::TokenVerification>,
    pub inherited: rtk_policy::InheritedConstraints,
    pub restrictions: rtk_policy::MandatoryRestrictions,
    pub member: Option<rtk_policy::MemberDeclaration>,
    pub minimums: Option<rtk_policy::SpaceMinimums>,
    pub revoked: bool,
    pub approval_profile: rtk_policy::ApprovalProfile,
}

#[derive(Clone, Debug)]
pub struct RecipientPolicy {
    pub kind: PrincipalKind,
    pub published: Option<PublishedRules>,
    pub quiet_hours_ceiling: WakeLevel,
    /// Private endpoint input, permitted only when the report is for that recipient.
    /// Sender-side snapshots MUST use Interrupt, so notification previews cannot expose
    /// another principal's unpublished local policy.
    pub local_policy_ceiling: WakeLevel,
}

#[derive(Clone, Debug)]
pub struct WakeSnapshot {
    pub budgets: rtk_wake::WakeBudgetLedger,
    pub coalescer: rtk_wake::WakeCoalescer,
    pub cycles: rtk_wake::WakeCycleDetector,
    pub rights: rtk_wake::WakeRights,
    pub group: Option<rtk_types::SpaceId>,
    pub role: Option<rtk_wake::RoleId>,
    pub message_seq: Option<rtk_types::Seq>,
}

#[derive(Clone, Debug)]
pub struct LabelSnapshot {
    pub inputs: LabelInputs,
    pub history: LabelHistory,
    pub inventory: PlaintextInventory,
    pub exported_objects: rtk_labels::ledger::ExportedObjects,
}

/// No persistence handles, clocks, private manifests or mutation ports are accepted.
#[derive(Clone, Debug)]
pub struct PolicySnapshot {
    pub id: SnapshotId,
    pub now: Timestamp,
    pub source: SnapshotSource,
    pub registry: OperationRegistry,
    pub authority: AuthoritySnapshot,
    pub recipients: BTreeMap<PrincipalId, RecipientPolicy>,
    pub wake: WakeSnapshot,
    pub labels: LabelSnapshot,
    pub combinations: ConfigFacts,
    pub bounds: Bounds,
    pub observations: rtk_labels::guarantees::Observations,
    pub approvals: ApprovalBook,
    pub projections: rtk_policy::ProjectionStore,
    pub claims: BTreeMap<rtk_types::RequestId, rtk_delivery::ClaimCoordinator>,
    pub budgets: BTreeMap<rtk_delivery::BudgetId, rtk_delivery::BudgetLedger>,
    /// Authenticated endpoint roles and join policy, gathered separately from the Add request.
    pub admission_policy: Option<rtk_identity::EndpointAdmissionPolicy>,
}

#[derive(Clone, Debug)]
pub struct RecipientAction {
    pub action: ConsentAction,
    pub world: ConsentWorld,
    pub flags: rtk_wake::NotificationFlags,
}

#[derive(Clone, Debug)]
pub struct BurnInput {
    pub envelope: rtk_retention::policy::Envelope,
    pub class: rtk_proto::HeaderBurnClass,
    pub acceptance: Option<rtk_retention::policy::AcceptanceContract>,
    /// The source classes have already been authenticated by the driver's header validation.
    pub quote: Option<(
        rtk_retention::derivatives::SourceClass,
        rtk_retention::derivatives::SourceClass,
    )>,
    pub secret_expiry: Option<Timestamp>,
}

#[derive(Clone, Debug)]
pub struct ApprovalInput {
    pub context: rtk_delivery::ApprovalContext,
    pub candidates: Vec<ApprovalCandidate>,
    pub policy_context: rtk_policy::ApprovalContext,
    /// Canonical proposal digest, not raw operation arguments.
    pub decision_digest: [u8; 32],
}

/// Labels/declarations are metadata prepared by the gathering service, not payloads or URLs
/// containing credentials. They describe potential readers, not a promise of delivery.
/// `evaluate` copies these observations; it does not derive or independently validate the
/// reader set or disclosure path. The gathering service must derive them from the actual
/// registration and labels inventory. Author withholding and forbidding rules are evaluated.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RegistrationPreview {
    pub form: RegistrationForm,
    pub readers: Vec<rtk_labels::inventory::Destination>,
    pub disclosure: rtk_proto::DisclosurePath,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub enum RegistrationForm {
    Link {
        level: rtk_types::LinkLevel,
        verb: rtk_policy::LinkVerb,
        retrieval: rtk_policy::RetrievalMode,
    },
    Webhook(WebhookKind),
    Bridge(rtk_proto::BridgeMode),
    Notify,
}
/// Kind vocabulary from §17.3 (no registration type is provided by a lower tier).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WebhookKind {
    Ping,
    MemberDelivery,
    Egress,
    Ingest,
}

#[derive(Clone, Debug)]
pub struct AuthorInput {
    pub author: PrincipalId,
    pub space: rtk_types::SpaceId,
    pub message_policy: rtk_proto::DerivativePolicy,
    pub kind: rtk_policy::DerivativeKind,
    pub attachment: Option<rtk_types::RegistrationId>,
    pub freshness: rtk_types::DurationMs,
}

/// What a secret would be used for, as metadata. This crate cannot reach a custodian and answers
/// `unknown`; the daemon evaluates a secret's preflight itself (`rtkd-core/src/ops/diagnostics.rs`).
/// No secret value, policy token or caller-supplied successful verdict can enter here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecretInput {
    pub handle: rtk_types::SecretHandleId,
    pub recipients: BTreeMap<PrincipalId, SecretRecipient>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecretRecipient {
    pub mode: SecretMode,
    pub uses: BTreeSet<rtk_types::UseClass>,
    pub enforcement: rtk_types::EnforcementClass,
    pub custodian: rtk_types::CustodianClass,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum SecretMode {
    S1,
    S2Bound,
    S2Contained,
    S3,
}

#[derive(Clone, Debug)]
pub enum ActionKind {
    /// Authority-only diagnostic for a registry operation. Specialized decisions require
    /// the corresponding variant; this does not simulate unspecified service-side checks.
    Operation,
    Claim {
        request: rtk_types::RequestId,
        holder: rtk_types::DeviceId,
        lease: rtk_types::DurationMs,
    },
    ReserveBudget {
        ledger: rtk_delivery::BudgetId,
        attempt: rtk_types::AttemptId,
        effect: rtk_types::EffectId,
        maximum: rtk_delivery::DefensibleCost,
    },
    Pairing,
    /// Ordinary text has no request-dispatch gate (§6.4 step 5).
    Text(rtk_wake::WakeRequest),
    Send(rtk_wake::WakeRequest),
    Link(rtk_policy::LinkRequest),
    Webhook(rtk_delivery::EgressAuthorization),
    Bridge {
        authorization: rtk_delivery::BridgeAuthorization,
        relay_sealed: bool,
    },
    Notify(rtk_delivery::NotifyAuthorization),
    Secret(SecretInput),
    Admission(Box<rtk_identity::AdmissionRequest>),
    Template {
        document: Box<rtk_policy::TemplateDocument>,
        publisher_key: rtk_crypto::VerifyingKey,
        rights: BTreeSet<Right>,
        controller: rtk_policy::ControllerProfile,
    },
}

/// The action's real evaluator inputs. Schemas/signatures are checked by the owning API;
/// this crate does not parse command arguments. Class and stance come from the registry.
#[derive(Clone, Debug)]
pub struct Action {
    pub operation: OperationRequest,
    pub boundary: rtk_policy::Boundary,
    pub recipients: BTreeMap<PrincipalId, RecipientAction>,
    pub kind: ActionKind,
    pub burn: Option<BurnInput>,
    pub effect: EffectDeclaration,
    pub approval: Option<ApprovalInput>,
    pub registration: Option<RegistrationPreview>,
    pub authors: Vec<AuthorInput>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RecipientReport {
    pub principal: PrincipalId,
    pub decision: Decision,
    pub consent_outcome: Option<Outcome>,
    pub consent_decision: Option<rtk_proto::ConsentDecision>,
    pub revealed_rule: Option<rtk_policy::RuleRef>,
    pub wake: Option<rtk_wake::WakeGrant>,
    pub notification: Option<rtk_wake::NotificationLevel>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuthorReport {
    pub author: PrincipalId,
    pub verdict: Result<rtk_policy::DerivativeExportDecision, Outcome>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SecretReport {
    pub requested: SecretInput,
    pub recipients: BTreeMap<PrincipalId, Decision>,
    pub reveal_equivalence: Decision,
    /// `None` means not evaluated, never zero or unlimited.
    pub aggregate_rate: Option<crate::UseRate>,
    pub decision: Decision,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EffectReport {
    /// What the operation requires, even if the deployment cannot provide it.
    pub declared: rtk_types::EffectClass,
    pub classification: Result<EffectClassification, Outcome>,
    /// Registry floor. The effective space threshold is `required_approvers`.
    pub approval_requirement: rtk_policy::ApprovalRequirement,
    pub required_approvers: usize,
    pub ceremony_required: bool,
    pub approval: Decision,
}
#[derive(Clone, Debug, Serialize)]
pub struct PreflightReport {
    pub conditions: rtk_labels::guarantees::GuaranteeStates,
    pub snapshot_id: SnapshotId,
    pub at: Timestamp,
    pub source: SnapshotSource,
    pub advisory: bool,
    /// Conjunction of the required gates; wake downgrade is separate from message delivery.
    pub decision: Decision,
    pub authority: Decision,
    pub labels: crate::explain::LabelTrace,
    pub destinations: PlaintextInventory,
    pub recipients: Vec<RecipientReport>,
    pub burn_conflicts: Vec<Outcome>,
    pub effect: EffectReport,
    pub action: Decision,
    pub link: Option<LinkReport>,
    pub registration: Option<RegistrationPreview>,
    pub authors: Vec<AuthorReport>,
    pub secret: Option<SecretReport>,
    pub template: Option<rtk_policy::TemplatePreview>,
    pub combinations: rtk_labels::CombinationReport,
    pub unavailable_guarantees: Vec<Result<rtk_labels::GuaranteeView, Outcome>>,
}

fn authority(
    snapshot: &PolicySnapshot,
    action: &Action,
    operation: &OperationRequest,
    consent: Option<&ConsentResult>,
) -> Decision {
    let mut operation = operation.clone();
    if let ActionKind::Send(request) | ActionKind::Text(request) = &action.kind {
        operation.wake_requested = request.wake_requested();
        if action
            .operation
            .target
            .is_some_and(|id| !action.recipients.contains_key(&id))
        {
            return Decision::Refused(Outcome::HeaderMismatch);
        }
        if let Err(error) = request.validate_audience(&action.recipients.keys().copied().collect())
        {
            return Decision::Refused(error.outcome());
        }
    }
    let a = &snapshot.authority;
    let d = rtk_policy::effective_authority(&rtk_policy::AuthorityInput {
        registry: &snapshot.registry,
        principal: a.principal,
        operation: &operation,
        role_rights: &a.role_rights,
        grants: &a.grants,
        token: a.token.as_ref(),
        inherited: &a.inherited,
        restrictions: &a.restrictions,
        member: a.member.as_ref(),
        space_minimums: a.minimums.as_ref(),
        consent,
        revoked: a.revoked,
        boundary: action.boundary,
        now: snapshot.now,
    });
    Decision::from_outcome(d.outcome)
}

/// Pure composition; mutable wake APIs operate only on discarded local clones. The shared
/// references expose no ability to spend, claim, consume approvals, read once or write journals.
pub fn evaluate(snapshot: &PolicySnapshot, action: &Action) -> PreflightReport {
    let descriptor = snapshot.registry.resolve(&action.operation.op);
    evaluate_operation(
        snapshot,
        action,
        &descriptor,
        0,
        Some(action.effect.synchronous_durability),
    )
}

/// The owning driver can refine the registry floor with the space's operation policy.
pub fn evaluate_operation(
    snapshot: &PolicySnapshot,
    action: &Action,
    descriptor: &rtk_policy::OperationDescriptor,
    threshold: usize,
    e1_available: Option<bool>,
) -> PreflightReport {
    let mut declaration = action.effect;
    declaration.class = Some(descriptor.effect_class);
    declaration.stance = descriptor.e3_stance;
    declaration.external_retention = descriptor
        .external_retention_window
        .unwrap_or(rtk_types::DurationMs::ZERO);
    declaration.synchronous_durability = e1_available == Some(true);
    if descriptor.keyed_lookup {
        declaration.durable_external_keys = true;
        declaration.external_lookup = true;
    }
    let classification =
        if descriptor.effect_class == rtk_types::EffectClass::E1 && e1_available.is_none() {
            Err(Outcome::Unknown)
        } else {
            rtk_delivery::classify_operation(Some(declaration))
                .map_err(|e| e.outcome())
                .and_then(|classified| {
                    // A keyed extension rejects a weaker guarantee at the effect boundary.
                    if descriptor.keyed_lookup && classified.class() != descriptor.effect_class {
                        Err(Outcome::BoundViolated {
                            parameter: rtk_types::Param::DedupRetention,
                        })
                    } else {
                        Ok(classified)
                    }
                })
        };
    let requirement = rtk_policy::ApprovalRequirement::for_operation(descriptor);
    let required_approvers =
        action
            .approval
            .as_ref()
            .map_or(usize::from(requirement.threshold), |a| {
                a.context
                    .threshold
                    .max(usize::from(requirement.threshold))
                    .max(1)
            });
    let required_approvers = required_approvers.max(threshold);
    let ceremony_required = requirement.human_required
        || action
            .approval
            .as_ref()
            .is_some_and(|a| a.context.human_required);
    let approval = evaluate_approval(
        snapshot,
        action,
        requirement,
        required_approvers,
        ceremony_required,
    );

    // Recipient authority is evaluated below with that recipient's own published result.
    let target_consent = action.operation.target.and_then(|id| {
        action
            .recipients
            .get(&id)
            .map(|r| recipient_consent(snapshot, id, r))
    });
    let authority = authority(snapshot, action, &action.operation, target_consent.as_ref());
    let recipients = evaluate_recipients(snapshot, action);
    let mut burn_conflicts = Vec::new();
    if let Some(burn) = &action.burn {
        push_error(
            &mut burn_conflicts,
            rtk_retention::policy::check_send(&burn.envelope, &burn.class, snapshot.now),
        );
        if let Some(contract) = burn.acceptance {
            push_error(
                &mut burn_conflicts,
                contract.check(&burn.envelope, &burn.class, snapshot.now),
            );
        }
        if let Some((reply, target)) = &burn.quote {
            push_error(
                &mut burn_conflicts,
                rtk_retention::derivatives::check_quote_class(reply, target, &burn.envelope),
            );
        }
        if let Some(expiry) = burn.secret_expiry {
            push_error(
                &mut burn_conflicts,
                rtk_retention::policy::check_secret_expiry(&burn.envelope, snapshot.now, expiry),
            );
        }
    }
    let authors: Vec<_> = action
        .authors
        .iter()
        .map(|a| AuthorReport {
            author: a.author,
            verdict: rtk_policy::evaluate_derivative_export_kind(
                snapshot.now,
                a.author,
                a.space,
                &a.message_policy,
                &snapshot.projections,
                a.kind.clone(),
                a.attachment,
                a.freshness,
            )
            .map_err(|e| e.outcome()),
        })
        .collect();
    let (action_decision, link, secret, template) = evaluate_kind(snapshot, action);
    let combinations = rtk_labels::combinations::validate(&snapshot.combinations);
    let labels = crate::explain::LabelTrace::evaluate(snapshot);
    let mut bounds = snapshot.bounds.clone();
    bounds
        .violated
        .extend(labels.decision.unavailable_bounds.iter().copied());
    let mut observed = snapshot.observations.clone();
    for parameter in bounds.violated {
        observed.parameters.insert(parameter, false);
    }
    let mut conditions = BTreeMap::new();
    let mut unavailable_guarantees = Vec::new();
    for entry in rtk_labels::guarantees::catalog() {
        match observed.view(entry.id, None) {
            Ok(view) => {
                conditions.insert(entry.id.to_owned(), view.states());
                if view.failed_bound().is_some() {
                    unavailable_guarantees.push(Ok(view));
                }
            }
            Err(error) => unavailable_guarantees.push(Err(error.outcome())),
        }
    }
    let mut decision = authority.clone();
    for recipient in &recipients {
        decision.include(&recipient.decision);
    }
    for outcome in &burn_conflicts {
        decision.include(&Decision::Refused(outcome.clone()));
    }
    // Ordinary text remains sendable on asynchronous stores (§19). It loses
    // the guarantee, whereas an explicit E1 request cannot proceed.
    if let Err(outcome) = &classification
        && !matches!(action.kind, ActionKind::Text(_))
    {
        if *outcome == Outcome::Unknown {
            decision.include(&Decision::Unknown(
                NotEvaluatedReason::MissingPrimaryDurability,
            ));
        } else {
            decision.include(&Decision::Refused(outcome.clone()));
        }
    }
    decision.include(&approval);
    decision.include(&action_decision);
    // The preview names authors whose content would be withheld. Creating a registration
    // does not require those authors to opt in; delivery authorization checks each crossing.
    for violation in &combinations.prohibited {
        decision.include(&Decision::Refused(violation.outcome.clone()));
    }
    // Availability is diagnostic, not an unrelated permission gate. Domain evaluators refuse
    // only the bounds that the particular operation actually requires.
    PreflightReport {
        snapshot_id: snapshot.id,
        at: snapshot.now,
        source: snapshot.source,
        advisory: true,
        decision,
        authority,
        labels,
        destinations: snapshot.labels.inventory.clone(),
        recipients,
        burn_conflicts,
        effect: EffectReport {
            declared: descriptor.effect_class,
            classification,
            approval_requirement: requirement,
            required_approvers,
            ceremony_required,
            approval,
        },
        action: action_decision,
        link,
        registration: action.registration.clone(),
        authors,
        secret,
        template,
        combinations,
        conditions,
        unavailable_guarantees,
    }
}

fn push_error<E: HasOutcome>(outcomes: &mut Vec<Outcome>, result: Result<(), E>) {
    if let Err(error) = result {
        let outcome = error.outcome();
        if !outcomes.contains(&outcome) {
            outcomes.push(outcome);
        }
    }
}

fn recipient_consent(
    snapshot: &PolicySnapshot,
    id: PrincipalId,
    recipient: &RecipientAction,
) -> ConsentResult {
    let Some(policy) = snapshot.recipients.get(&id) else {
        return ConsentResult::Unknown;
    };
    consent::evaluate(
        snapshot.now,
        policy.published.as_ref(),
        recipient.action,
        &recipient.world,
        policy.kind,
    )
}

fn evaluate_recipients(snapshot: &PolicySnapshot, action: &Action) -> Vec<RecipientReport> {
    let mut budgets = snapshot.wake.budgets.clone();
    let mut coalescer = snapshot.wake.coalescer.clone();
    action
        .recipients
        .iter()
        .map(|(id, r)| {
            let consent = if matches!(action.kind, ActionKind::Text(_)) {
                if snapshot
                    .recipients
                    .get(id)
                    .is_some_and(|policy| policy.published.is_some())
                {
                    ConsentResult::Allow { ceiling: None }
                } else {
                    ConsentResult::Unknown
                }
            } else {
                recipient_consent(snapshot, *id, r)
            };
            let consent_outcome = consent.sender_outcome(r.action);
            let consent_decision = consent::published_decision(&consent);
            let revealed_rule = match &consent {
                ConsentResult::Deny { revealed_rule } => revealed_rule.clone(),
                _ => None,
            };
            let mut operation = action.operation.clone();
            operation.target = Some(*id);
            let mut decision = authority(snapshot, action, &operation, Some(&consent));
            // Never predict reach from an absent publication, including governance exemptions.
            if matches!(consent, ConsentResult::Unknown) {
                decision = Decision::Unknown(NotEvaluatedReason::UnpublishedConsent);
            }
            let mut wake = None;
            let mut notification = None;
            if decision == Decision::Allowed {
                if let (ActionKind::Send(request) | ActionKind::Text(request), Some(policy)) =
                    (&action.kind, snapshot.recipients.get(id))
                {
                    let wake_consent = consent::evaluate(
                        snapshot.now,
                        policy.published.as_ref(),
                        ConsentAction::Wake,
                        &r.world,
                        policy.kind,
                    );
                    let ceiling = match wake_consent {
                        ConsentResult::Allow { ceiling } => ceiling.unwrap_or(WakeLevel::Interrupt),
                        _ => WakeLevel::None,
                    };
                    match rtk_wake::grant_wake(rtk_wake::WakeGrantInput {
                        now: snapshot.now,
                        sender: snapshot.authority.principal,
                        recipient: *id,
                        request,
                        rights: &snapshot.wake.rights,
                        consent_ceiling: ceiling,
                        quiet_hours_ceiling: policy.quiet_hours_ceiling,
                        budgets: &mut budgets,
                        coalescer: &mut coalescer,
                        group: snapshot.wake.group,
                        role: snapshot.wake.role.as_ref(),
                        message_seq: snapshot.wake.message_seq,
                        cycles: &snapshot.wake.cycles,
                    }) {
                        Ok(grant) => {
                            let dispatched = rtk_wake::minimum_dispatch_level(
                                grant.requested,
                                Some(grant.granted),
                                ceiling,
                                policy.local_policy_ceiling,
                                &snapshot.wake.rights,
                                *id,
                                snapshot.wake.message_seq,
                            );
                            let mut flags = r.flags;
                            flags.mentioned &= consent::evaluate(
                                snapshot.now,
                                policy.published.as_ref(),
                                ConsentAction::Mention,
                                &r.world,
                                policy.kind,
                            )
                            .is_allow();
                            flags.replied_to &= consent::evaluate(
                                snapshot.now,
                                policy.published.as_ref(),
                                ConsentAction::ReplyNotification,
                                &r.world,
                                policy.kind,
                            )
                            .is_allow();
                            notification = Some(rtk_wake::notification_level(dispatched, flags));
                            wake = Some(grant);
                        }
                        Err(e) => decision = Decision::Refused(e.outcome()),
                    }
                } else {
                    notification = Some(rtk_wake::NotificationLevel::Delivered);
                }
            }
            RecipientReport {
                principal: *id,
                decision,
                consent_outcome,
                consent_decision,
                revealed_rule,
                wake,
                notification,
            }
        })
        .collect()
}

fn evaluate_approval(
    snapshot: &PolicySnapshot,
    action: &Action,
    requirement: rtk_policy::ApprovalRequirement,
    required_approvers: usize,
    ceremony_required: bool,
) -> Decision {
    if required_approvers == 0 && !requirement.human_required && action.approval.is_none() {
        return Decision::Allowed;
    }
    let Some(input) = &action.approval else {
        return Decision::Refused(if requirement.human_required {
            Outcome::CeremonyRequired
        } else {
            Outcome::PolicyDenied
        });
    };
    let mut context = input.context.clone();
    context.op = action.operation.op.clone();
    context.args = action.operation.args.clone();
    context.threshold = required_approvers;
    context.human_required = ceremony_required;
    let plan = snapshot
        .approvals
        .evaluate(&context, &input.candidates, snapshot.now);
    let mut policy_context = input.policy_context;
    policy_context.distinct_approvers = plan.as_ref().map_or(0, |plan| {
        input
            .candidates
            .iter()
            .filter(|candidate| {
                candidate
                    .approval
                    .digest()
                    .is_ok_and(|digest| plan.digests().contains(&digest))
            })
            .map(|candidate| candidate.approval.statement.approver_principal)
            .collect::<BTreeSet<_>>()
            .len()
            .try_into()
            .unwrap_or(u8::MAX)
    });
    let policy = rtk_policy::evaluate_approval(
        requirement,
        snapshot.authority.approval_profile,
        policy_context,
        &input.decision_digest,
    );
    match policy {
        rtk_policy::ApprovalDecision::Approved => Decision::result(plan.map(|_| ())),
        rtk_policy::ApprovalDecision::CeremonyRequired { .. } => {
            Decision::Refused(Outcome::CeremonyRequired)
        }
        rtk_policy::ApprovalDecision::ObjectionWindow { proposal } => {
            Decision::ObjectionWindow { proposal }
        }
        rtk_policy::ApprovalDecision::SeparationRequired => {
            Decision::Refused(Outcome::SeparationRequired)
        }
        rtk_policy::ApprovalDecision::Denied(rtk_policy::PolicyError::InvalidApproval)
            if plan.is_err() =>
        {
            Decision::result(plan.map(|_| ()))
        }
        rtk_policy::ApprovalDecision::Denied(error) => Decision::Refused(error.outcome()),
    }
}

/// Retains the evaluator's verdict and its published refusal rule, including non-executable
/// verdicts returned as `Ok` by rtk-policy. Translation to a coarse outcome adds no rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LinkReport {
    pub result: Result<rtk_policy::LinkDecision, Outcome>,
    pub forbidden_reason: Option<rtk_policy::LinkForbiddenReason>,
}

type KindResult = (
    Decision,
    Option<LinkReport>,
    Option<SecretReport>,
    Option<rtk_policy::TemplatePreview>,
);
fn evaluate_kind(snapshot: &PolicySnapshot, action: &Action) -> KindResult {
    let mut link = None;
    let mut secret = None;
    let mut template = None;
    let decision = match &action.kind {
        ActionKind::Operation | ActionKind::Send(_) | ActionKind::Text(_) => Decision::Allowed,
        ActionKind::Claim {
            request,
            holder,
            lease,
        } => match snapshot.claims.get(request) {
            Some(coordinator) => Decision::result(
                coordinator
                    .clone()
                    .acquire(*holder, snapshot.now, *lease)
                    .map(|_| ()),
            ),
            None => Decision::Unknown(NotEvaluatedReason::MissingClaimSnapshot),
        },
        ActionKind::ReserveBudget {
            ledger,
            attempt,
            effect,
            maximum,
        } => match snapshot.budgets.get(ledger) {
            Some(budget) => Decision::result(
                budget
                    .clone()
                    .reserve(*attempt, *effect, *maximum, Ok(()), snapshot.now)
                    .map(|_| ()),
            ),
            None => Decision::Unknown(NotEvaluatedReason::MissingBudgetSnapshot),
        },
        ActionKind::Pairing => Decision::result(rtk_identity::pairing()),
        ActionKind::Link(request) => {
            let mut request = request.clone();
            request.now = snapshot.now;
            let evaluated = rtk_policy::evaluate_link(&snapshot.registry, &request);
            let forbidden_reason = match &evaluated {
                Err(rtk_policy::PolicyError::LinkForbidden(reason)) => Some(*reason),
                _ => None,
            };
            let result = evaluated.map_err(|e| e.outcome());
            let decision = match &result {
                Ok(v) => match &v.verdict {
                    // L3 requires a named gateway regardless of the reader's abilities.
                    rtk_policy::LinkVerdict::NotHostProof
                        if request.level == rtk_types::LinkLevel::L3 =>
                    {
                        Decision::Refused(Outcome::PolicyDenied)
                    }
                    rtk_policy::LinkVerdict::NotAvailable
                    | rtk_policy::LinkVerdict::NotHostProof => {
                        Decision::Refused(Outcome::UnsupportedForReachClass)
                    }
                    rtk_policy::LinkVerdict::PreferredHolderBound
                    | rtk_policy::LinkVerdict::NotProvided
                    | rtk_policy::LinkVerdict::Impossible
                    | rtk_policy::LinkVerdict::Forbidden(_) => {
                        Decision::Refused(Outcome::PolicyDenied)
                    }
                    rtk_policy::LinkVerdict::SafeOnOpeningPath
                    | rtk_policy::LinkVerdict::LabeledDowngrade(_) => Decision::Allowed,
                },
                Err(o) => Decision::Refused(o.clone()),
            };
            link = Some(LinkReport {
                result,
                forbidden_reason,
            });
            decision
        }
        ActionKind::Webhook(a) => match rtk_delivery::authorize_egress(a) {
            rtk_delivery::AuthorizationDecision::Authorized => Decision::Allowed,
            rtk_delivery::AuthorizationDecision::Deferred(o) => Decision::Deferred(o),
            rtk_delivery::AuthorizationDecision::Rejected(o) => Decision::Refused(o),
        },
        ActionKind::Bridge {
            authorization,
            relay_sealed,
        } => match rtk_delivery::bridge_route(authorization, *relay_sealed) {
            rtk_delivery::BridgeRoute::Content => Decision::Allowed,
            rtk_delivery::BridgeRoute::NotBridged(o) => Decision::Refused(o),
            rtk_delivery::BridgeRoute::Placeholder(o) => Decision::Placeholder(o),
        },
        ActionKind::Notify(a) => Decision::result(rtk_delivery::authorize_notify(a)),
        ActionKind::Secret(input) => {
            let unknown = Decision::Unknown(NotEvaluatedReason::SecretEvaluatorNotWired);
            secret = Some(SecretReport {
                requested: input.clone(),
                recipients: input
                    .recipients
                    .keys()
                    .map(|p| (*p, unknown.clone()))
                    .collect(),
                reveal_equivalence: unknown.clone(),
                aggregate_rate: None,
                decision: unknown.clone(),
            });
            unknown
        }
        ActionKind::Admission(request) => match &snapshot.admission_policy {
            Some(policy) => Decision::result(
                rtk_identity::validate_add_commit(request, policy, snapshot.now).map(|_| ()),
            ),
            None => Decision::Unknown(NotEvaluatedReason::MissingAdmissionSnapshot),
        },
        ActionKind::Template {
            document,
            publisher_key,
            rights,
            controller,
        } => {
            let result = document.load(publisher_key, snapshot.now).and_then(|doc| {
                doc.permits_member_rights(rights, *controller)?;
                template = Some(doc.preview());
                Ok(())
            });
            Decision::result(result)
        }
    };
    (decision, link, secret, template)
}

/// Every affected guarantee comes from the labels registry; bounds and condition logic are
/// never reimplemented here. Unknown condition names return the registry's typed failure.
pub fn evaluate_bounds(
    bounds: &Bounds,
    unmet: &BTreeMap<String, BTreeSet<rtk_labels::ConditionId>>,
) -> Vec<Result<rtk_labels::GuaranteeView, Outcome>> {
    let mut ids: BTreeSet<String> = unmet.keys().cloned().collect();
    ids.extend(
        rtk_labels::guarantees::catalog()
            .filter(|g| g.bounds.iter().any(|p| bounds.violated.contains(p)))
            .map(|g| g.id.to_owned()),
    );
    let empty = BTreeSet::new();
    ids.into_iter()
        .map(|id| {
            rtk_labels::guarantees::evaluate(&id, bounds, unmet.get(&id).unwrap_or(&empty), None)
                .map_err(|e| e.outcome())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_overrides_a_deferral_in_either_order() {
        let unknown = Decision::Unknown(NotEvaluatedReason::UnpublishedConsent);
        let deferred = Decision::Deferred(Outcome::PolicyInputStale);
        let mut decision = deferred.clone();
        decision.include(&unknown);
        assert_eq!(decision, unknown);
        decision.include(&deferred);
        assert_eq!(decision, unknown);
    }

    #[test]
    fn pending_decisions_override_placeholders_in_either_order() {
        let placeholder = Decision::Placeholder(Outcome::PolicyInputStale);
        for pending in [
            Decision::Deferred(Outcome::PolicyInputStale),
            Decision::ObjectionWindow {
                proposal: rtk_types::ProposalId::from_bytes([1; 16]),
            },
        ] {
            let mut decision = placeholder.clone();
            decision.include(&pending);
            assert_eq!(decision, pending);

            let mut decision = pending.clone();
            decision.include(&placeholder);
            assert_eq!(decision, pending);
        }
    }
}
