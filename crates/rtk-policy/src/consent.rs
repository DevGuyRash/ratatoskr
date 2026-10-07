use crate::error::PolicyError;
use rtk_proto::{
    BridgeTarget, ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope,
    ConsentSubject, DerivativePolicy, DerivativeValue, PrincipalKind,
};
use rtk_types::{
    ControllerSeparation, OrgId, PrincipalId, RegistrationId, SpaceId, ThreadId, Timestamp,
    WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The consent lattice result. `Unknown` is used for an unpublished projection and is never
/// treated as allow by a preflight or export boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsentResult {
    /// The action is accepted, optionally with a wake ceiling.
    Allow {
        ceiling: Option<WakeLevel>,
        reveal: bool,
    },
    /// The action waits in the airlock for a controller ceremony.
    Ask,
    /// The action is declined; `reveal` is internal explain permission and is never sent to a
    /// remote party unless explicitly requested by the caller.
    Deny { reveal: bool },
    /// No published consent projection exists.
    Unknown,
}

impl ConsentResult {
    /// Whether the result permits an action.
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }

    /// Uniform outcome surfaced to an inbound sender.
    pub fn sender_outcome(&self, action: ConsentAction) -> Option<rtk_types::Outcome> {
        match self {
            Self::Allow { .. } => None,
            Self::Ask | Self::Deny { .. } => Some(match action {
                ConsentAction::Wake => rtk_types::Outcome::WakeDenied {
                    reason: Some(rtk_types::WakeReason::RecipientPolicy),
                },
                ConsentAction::Mention => rtk_types::Outcome::NotNotifiedRecipientPolicy,
                _ => rtk_types::Outcome::DeclinedByRecipientPolicy,
            }),
            Self::Unknown => Some(rtk_types::Outcome::Unknown),
        }
    }
}

/// World facts used to match consent subjects and scopes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentWorld {
    /// Sender principal, if known.
    pub sender: Option<PrincipalId>,
    /// Sender org, if known.
    pub sender_org: Option<OrgId>,
    /// Sender roles in each space.
    pub sender_roles: BTreeSet<(SpaceId, String)>,
    /// Whether delivery is through a bridge.
    pub via_bridge: bool,
    /// Whether the sender is unknown to the roster.
    pub unknown_sender: bool,
    /// Space scope.
    pub space: Option<SpaceId>,
    /// Thread scope.
    pub thread: Option<ThreadId>,
    /// Bridge attachment for derivative rules.
    pub bridge_attachment: Option<RegistrationId>,
    /// Bridge platform/operator for platform rules.
    pub bridge_platform: Option<(String, String)>,
}

/// Principal defaults and operator allow-lists for the reference agent manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConsentPolicy {
    /// Organization the agent belongs to.
    pub own_org: Option<OrgId>,
    /// Roles in which another principal's membership is trusted for contact/admission.
    pub allowed_org_roles: BTreeSet<(OrgId, String)>,
    /// Explicitly allowed principals for contained secret delivery.
    pub contained_secret_principals: BTreeSet<PrincipalId>,
    /// Operation allow-list for dispatch.
    pub operation_allow_list: BTreeSet<String>,
    /// Approved egress destinations for space posture.
    pub approved_destinations: BTreeSet<String>,
}

/// Evaluate a published manifest. Matching is order-independent and uses deny > ask > allow.
pub fn evaluate_consent(
    now: Timestamp,
    manifest: Option<&ConsentManifest>,
    published: bool,
    action: ConsentAction,
    world: &ConsentWorld,
    principal_kind: PrincipalKind,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    if !published {
        return ConsentResult::Unknown;
    }
    let Some(manifest) = manifest else {
        return ConsentResult::Allow {
            ceiling: None,
            reveal: false,
        };
    };
    let mut deny = false;
    let mut ask = false;
    let mut allow = false;
    let mut ceiling: Option<WakeLevel> = None;
    let mut reveal = false;
    for rule in &manifest.rules {
        if rule.action() != action
            || !scope_matches(rule.scope(), world)
            || !subject_matches(rule.subject(), world)
        {
            continue;
        }
        if !rule_live(rule, now) {
            continue;
        }
        reveal |= rule.reveal();
        match rule.decision() {
            ConsentDecision::Deny => deny = true,
            ConsentDecision::Ask => ask = true,
            ConsentDecision::Allow => {
                allow = true;
                if let Some(rule_ceiling) = rule.ceiling() {
                    ceiling = Some(ceiling.map_or(rule_ceiling, |old| old.min(rule_ceiling)));
                }
            }
        }
    }
    if deny {
        return ConsentResult::Deny { reveal };
    }
    if ask {
        return ConsentResult::Ask;
    }
    if allow {
        return ConsentResult::Allow { ceiling, reveal };
    }
    default_consent(action, principal_kind, world, policy)
}

/// Evaluate a manifest held privately at the recipient endpoint. This path may use unpublished
/// rules; preflight callers use [`evaluate_consent`] and receive `Unknown` until a projection is
/// published.
pub fn evaluate_private_consent(
    now: Timestamp,
    manifest: Option<&ConsentManifest>,
    action: ConsentAction,
    world: &ConsentWorld,
    principal_kind: PrincipalKind,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    evaluate_consent(now, manifest, true, action, world, principal_kind, policy)
}

/// Apply the action defaults from §12.9 and F3.
pub fn default_consent(
    action: ConsentAction,
    principal_kind: PrincipalKind,
    world: &ConsentWorld,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    let agent = principal_kind == PrincipalKind::Agent;
    let own_org_allow = policy
        .and_then(|p| {
            let org = world.sender_org?;
            Some(
                p.own_org == Some(org)
                    && world.sender_roles.iter().any(|(space, role)| {
                        world.space == Some(*space)
                            && p.allowed_org_roles.contains(&(org, role.clone()))
                    }),
            )
        })
        .unwrap_or(false);
    match action {
        ConsentAction::Contact => {
            if agent && (world.via_bridge || !own_org_allow) {
                ConsentResult::Deny { reveal: false }
            } else if agent || principal_kind == PrincipalKind::Human {
                if own_org_allow {
                    ConsentResult::Allow {
                        ceiling: None,
                        reveal: false,
                    }
                } else if agent {
                    ConsentResult::Deny { reveal: false }
                } else {
                    ConsentResult::Ask
                }
            } else {
                ConsentResult::Deny { reveal: false }
            }
        }
        ConsentAction::Admission => {
            if agent {
                if own_org_allow {
                    ConsentResult::Allow {
                        ceiling: None,
                        reveal: false,
                    }
                } else {
                    ConsentResult::Deny { reveal: false }
                }
            } else {
                ConsentResult::Ask
            }
        }
        ConsentAction::Wake => ConsentResult::Allow {
            ceiling: None,
            reveal: false,
        },
        ConsentAction::Mention | ConsentAction::ReplyNotification => ConsentResult::Allow {
            ceiling: Some(WakeLevel::Normal),
            reveal: false,
        },
        ConsentAction::Dispatch => {
            if let Some(policy) = policy {
                if policy.operation_allow_list.is_empty() {
                    ConsentResult::Deny { reveal: false }
                } else {
                    ConsentResult::Allow {
                        ceiling: None,
                        reveal: false,
                    }
                }
            } else {
                ConsentResult::Deny { reveal: false }
            }
        }
        ConsentAction::Secrets => {
            if agent {
                ConsentResult::Deny { reveal: false }
            } else {
                ConsentResult::Ask
            }
        }
        ConsentAction::Derivatives => ConsentResult::Allow {
            ceiling: None,
            reveal: false,
        },
        ConsentAction::Observation => ConsentResult::Allow {
            ceiling: Some(WakeLevel::None),
            reveal: false,
        },
        ConsentAction::SpacePosture => ConsentResult::Allow {
            ceiling: None,
            reveal: false,
        },
    }
}

fn rule_live(rule: &ConsentRule, now: Timestamp) -> bool {
    match rule.expiry() {
        Some(expiry) => now <= expiry,
        None => rule.decision() != ConsentDecision::Allow,
    }
}

fn scope_matches(scope: ConsentScope, world: &ConsentWorld) -> bool {
    match scope {
        ConsentScope::Global => true,
        ConsentScope::Space(space) => world.space == Some(space),
        ConsentScope::Thread(space, thread) => {
            world.space == Some(space) && world.thread == Some(thread)
        }
    }
}

fn subject_matches(subject: &ConsentSubject, world: &ConsentWorld) -> bool {
    match subject {
        ConsentSubject::Principal(principal) => world.sender == Some(*principal),
        ConsentSubject::Role { space, role } => {
            world.sender_roles.contains(&(*space, role.clone()))
        }
        ConsentSubject::Org(org) => world.sender_org == Some(*org),
        ConsentSubject::Anyone => true,
        ConsentSubject::ViaBridge => world.via_bridge,
        ConsentSubject::Unknown => world.unknown_sender || world.sender.is_none(),
    }
}

/// Construct the signed-release reference manifest for an agent (F3). Every allow expires in 30
/// days; no bridge opt-in is included.
pub fn reference_agent_manifest(
    now: Timestamp,
    principal: PrincipalId,
    policy: &AgentConsentPolicy,
) -> Result<ConsentManifest, PolicyError> {
    let expiry = now.saturating_add(rtk_types::DurationMs::from_days(30));
    let mut rules = Vec::new();
    rules.push(ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )?);
    rules.push(ConsentRule::new(
        ConsentSubject::ViaBridge,
        ConsentAction::Contact,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )?);
    if let Some(own_org) = policy.own_org {
        rules.push(ConsentRule::new(
            ConsentSubject::Org(own_org),
            ConsentAction::Admission,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(expiry),
            false,
            None,
            None,
        )?);
    }
    rules.push(ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Secrets,
        ConsentDecision::Deny,
        None,
        ConsentScope::Global,
        None,
        false,
        None,
        None,
    )?);
    rules.push(ConsentRule::new(
        ConsentSubject::Anyone,
        ConsentAction::Derivatives,
        ConsentDecision::Allow,
        None,
        ConsentScope::Global,
        Some(expiry),
        false,
        None,
        Some(DerivativePolicy {
            quote: DerivativeValue::WithinSpace,
            cross_post: DerivativeValue::WithinSpace,
            snapshot: DerivativeValue::WithinSpace,
            webhook: DerivativeValue::WithinSpace,
            project: DerivativeValue::WithinSpace,
            bridge_platforms: BTreeSet::new(),
        }),
    )?);
    for operation in &policy.operation_allow_list {
        rules.push(ConsentRule::new(
            ConsentSubject::Org(policy.own_org.unwrap_or(OrgId::from_bytes([0; 16]))),
            ConsentAction::Dispatch,
            ConsentDecision::Allow,
            None,
            ConsentScope::Global,
            Some(expiry),
            false,
            None,
            Some(DerivativePolicy {
                quote: DerivativeValue::WithinSpace,
                cross_post: DerivativeValue::WithinSpace,
                snapshot: DerivativeValue::WithinSpace,
                webhook: DerivativeValue::WithinSpace,
                project: DerivativeValue::WithinSpace,
                bridge_platforms: BTreeSet::new(),
            }),
        )?);
        let _ = operation;
    }
    Ok(ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules,
        issued_at: now,
    })
}

/// Renew one F3 allowance. The approval service may renew from a version reviewed no more than
/// 90 days ago; every renewed rule receives its own 30-day expiry.
pub fn renew_allow_rule(
    rule: &ConsentRule,
    now: Timestamp,
    reviewed_at: Timestamp,
) -> Result<ConsentRule, PolicyError> {
    if rule.decision() != ConsentDecision::Allow
        || now.saturating_since(reviewed_at) > rtk_types::DurationMs::from_days(90)
    {
        return Err(PolicyError::PolicyDenied);
    }
    ConsentRule::new(
        rule.subject().clone(),
        rule.action(),
        ConsentDecision::Allow,
        rule.ceiling(),
        rule.scope(),
        Some(now.saturating_add(rtk_types::DurationMs::from_days(30))),
        rule.reveal(),
        rule.bridge().cloned(),
        rule.derivative().cloned(),
    )
    .map_err(PolicyError::from)
}

/// Validate a device-signed `consent:narrow` change. The accepted set is closed and monotone:
/// deny > ask > allow, lower ceilings, shorter expiries, and additional restrictions only.
pub fn validate_narrowing(old: &ConsentManifest, new: &ConsentManifest) -> Result<(), PolicyError> {
    if old.principal != new.principal
        || new.base_version != Some(old.version)
        || new.version <= old.version
    {
        return Err(PolicyError::NonMonotoneConsent);
    }
    for old_rule in &old.rules {
        let matches = new
            .rules
            .iter()
            .filter(|candidate| same_rule_key(old_rule, candidate));
        let Some(new_rule) = matches.max_by_key(|candidate| decision_rank(candidate.decision()))
        else {
            return Err(PolicyError::NonMonotoneConsent);
        };
        if decision_rank(new_rule.decision()) < decision_rank(old_rule.decision())
            || ceiling_widens(old_rule.ceiling(), new_rule.ceiling())
            || expiry_widens(old_rule.expiry(), new_rule.expiry())
        {
            return Err(PolicyError::NonMonotoneConsent);
        }
    }
    for rule in &new.rules {
        if !old
            .rules
            .iter()
            .any(|old_rule| same_rule_key(old_rule, rule))
            && rule.decision() != ConsentDecision::Deny
        {
            return Err(PolicyError::NonMonotoneConsent);
        }
    }
    Ok(())
}

/// Merge concurrent narrowings from one base by taking the strictest value per rule.
pub fn merge_narrowings(
    base: &ConsentManifest,
    left: &ConsentManifest,
    right: &ConsentManifest,
) -> Result<ConsentManifest, PolicyError> {
    validate_narrowing(base, left)?;
    validate_narrowing(base, right)?;
    let mut by_key: BTreeMap<RuleKey, ConsentRule> = BTreeMap::new();
    for rule in base
        .rules
        .iter()
        .chain(left.rules.iter())
        .chain(right.rules.iter())
    {
        let key = RuleKey::from_rule(rule);
        match by_key.get(&key) {
            Some(current)
                if decision_rank(current.decision()) >= decision_rank(rule.decision()) => {}
            _ => {
                by_key.insert(key, rule.clone());
            }
        }
    }
    let mut merged = base.clone();
    merged.version = left.version.max(right.version).saturating_add(1);
    merged.base_version = Some(base.version);
    merged.rules = by_key.into_values().collect();
    Ok(merged)
}

fn same_rule_key(left: &ConsentRule, right: &ConsentRule) -> bool {
    RuleKey::from_rule(left) == RuleKey::from_rule(right)
}

fn decision_rank(decision: ConsentDecision) -> u8 {
    match decision {
        ConsentDecision::Allow => 0,
        ConsentDecision::Ask => 1,
        ConsentDecision::Deny => 2,
    }
}

fn ceiling_widens(old: Option<WakeLevel>, new: Option<WakeLevel>) -> bool {
    match (old, new) {
        (Some(old), Some(new)) => new > old,
        (Some(_), None) => true,
        _ => false,
    }
}

fn expiry_widens(old: Option<Timestamp>, new: Option<Timestamp>) -> bool {
    match (old, new) {
        (Some(old), Some(new)) => new > old,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RuleKey(String);

impl RuleKey {
    fn from_rule(rule: &ConsentRule) -> Self {
        Self(format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}",
            rule.subject(),
            rule.action(),
            rule.scope(),
            rule.bridge(),
            rule.derivative()
        ))
    }
}

/// A space projection carrying only derivative decisions and a monotone consent generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentProjection {
    /// Author principal.
    pub principal: PrincipalId,
    /// Space in which it is published.
    pub space: SpaceId,
    /// Monotone generation.
    pub cg: u64,
    /// Projection decision.
    pub value: DerivativeValue,
    /// Attachments explicitly allowed.
    pub bridge_attachments: BTreeSet<RegistrationId>,
    /// Publication time.
    pub published_at: Timestamp,
}

/// Highest-generation memory for projections at a deriving endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectionStore {
    entries: BTreeMap<(PrincipalId, SpaceId), ConsentProjection>,
}

impl ProjectionStore {
    /// Accept a projection, rejecting rollback to a lower `cg`.
    pub fn accept(&mut self, projection: ConsentProjection) -> Result<(), PolicyError> {
        let key = (projection.principal, projection.space);
        if self
            .entries
            .get(&key)
            .is_some_and(|old| projection.cg < old.cg)
        {
            return Err(PolicyError::ProjectionRegressed);
        }
        self.entries.insert(key, projection);
        Ok(())
    }

    /// Return a fresh projection, or `None` for unknown/stale policy.
    pub fn fresh(
        &self,
        principal: PrincipalId,
        space: SpaceId,
        now: Timestamp,
        freshness: rtk_types::DurationMs,
    ) -> Option<&ConsentProjection> {
        self.entries
            .get(&(principal, space))
            .filter(|projection| now.saturating_since(projection.published_at) <= freshness)
    }

    /// Highest generation seen for an author in a space.
    pub fn highest_cg(&self, principal: PrincipalId, space: SpaceId) -> Option<u64> {
        self.entries.get(&(principal, space)).map(|p| p.cg)
    }
}

/// Check whether a derivative may cross an export boundary.
pub fn evaluate_derivative_export(
    now: Timestamp,
    author: PrincipalId,
    space: SpaceId,
    message_policy: &DerivativePolicy,
    projection_store: &ProjectionStore,
    attachment: Option<RegistrationId>,
    freshness: rtk_types::DurationMs,
) -> Result<DerivativeExportDecision, PolicyError> {
    let Some(projection) = projection_store.fresh(author, space, now, freshness) else {
        return Err(PolicyError::PolicyInputStale);
    };
    let message_value = message_policy.cross_post;
    let effective = stricter_derivative(message_value, projection.value);
    if effective != DerivativeValue::Allow {
        return Ok(DerivativeExportDecision::Denied);
    }
    if let Some(attachment) = attachment
        && (!projection.bridge_attachments.contains(&attachment)
            || message_policy.bridge_platforms.is_empty())
    {
        return Ok(DerivativeExportDecision::Withheld);
    }
    Ok(DerivativeExportDecision::Allowed)
}

/// Export result at the effect boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DerivativeExportDecision {
    /// Fresh policy allows the effect.
    Allowed,
    /// Author policy declines it.
    Denied,
    /// Bridge lacks the author-specific opt-in.
    Withheld,
}

fn stricter_derivative(left: DerivativeValue, right: DerivativeValue) -> DerivativeValue {
    match (left, right) {
        (DerivativeValue::Deny, _) | (_, DerivativeValue::Deny) => DerivativeValue::Deny,
        (DerivativeValue::WithinSpace, _) | (_, DerivativeValue::WithinSpace) => {
            DerivativeValue::WithinSpace
        }
        (DerivativeValue::Allow, DerivativeValue::Allow) => DerivativeValue::Allow,
    }
}

/// Validate a controller-signed bridge opt-in against the F3 product floor.
pub fn validate_agent_bridge_opt_in(
    target: &BridgeTarget,
    expiry: Timestamp,
    now: Timestamp,
    separation: ControllerSeparation,
    ceremony_completed: bool,
) -> Result<(), PolicyError> {
    if matches!(target, BridgeTarget::Platform { .. })
        || expiry.saturating_since(now) > rtk_types::DurationMs::from_days(30)
    {
        return Err(PolicyError::PolicyDenied);
    }
    if separation > ControllerSeparation::Cc2 {
        return Err(PolicyError::SeparationRequired);
    }
    if !ceremony_completed {
        return Err(PolicyError::CeremonyRequired {
            proposal: crate::authority::proposal_id(b"bridge-opt-in"),
        });
    }
    Ok(())
}

/// Whether an action is a non-waivable governance/safety duty.
pub fn is_non_waivable(action: ConsentAction) -> bool {
    matches!(
        action,
        ConsentAction::SpacePosture | ConsentAction::Observation
    )
}

/// Bridge rules are keyed by one attachment or by platform and declared operator.
pub fn bridge_target_matches(
    target: &BridgeTarget,
    attachment: Option<RegistrationId>,
    platform: Option<(&str, &str)>,
) -> bool {
    match target {
        BridgeTarget::Attachment(id) => attachment == Some(*id),
        BridgeTarget::Platform {
            platform: p,
            operator,
        } => platform
            .map(|(candidate, candidate_operator)| p == candidate && operator == candidate_operator)
            .unwrap_or(false),
    }
}
