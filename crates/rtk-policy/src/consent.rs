use crate::authority::OperationRequest;
use crate::authority::Right;
use crate::error::PolicyError;
use crate::operation::OperationRegistry;
use crate::token::{
    CapabilityClaims, CapabilityIssuer, CapabilityRoot, CapabilityToken, verify_capability,
};
use rtk_proto::{
    BridgeTarget, ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope,
    ConsentSubject, DerivativePolicy, DerivativeValue, PrincipalKind,
};
use rtk_types::{
    Confidentiality, ControllerSeparation, EffectClass, OrgId, PrincipalId, RegistrationId,
    SpaceId, ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The consent lattice result. `Unknown` is used for an unpublished projection and is never
/// treated as allow by a preflight or export boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsentResult {
    /// The action is accepted, optionally with a wake ceiling.
    Allow { ceiling: Option<WakeLevel> },
    /// The action waits in the airlock for a controller ceremony.
    Ask,
    /// The action is declined; `reveal` is internal explain permission and is never sent to a
    /// remote party unless explicitly requested by the caller.
    Deny {
        /// The matching denying rule, only when that rule opted into reveal.
        revealed_rule: Option<RuleRef>,
    },
    /// No published consent projection exists.
    Unknown,
}

/// A stable, non-sensitive reference to a consent rule for explain output.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuleRef {
    /// Action named by the rule.
    pub action: ConsentAction,
    /// Canonical subject description.
    pub subject: String,
    /// Canonical scope description.
    pub scope: String,
    /// Optional bridge target description.
    pub bridge: Option<String>,
}

impl RuleRef {
    /// Name a rule for explicit selection in a broker-visible projection.
    pub fn from_rule(rule: &ConsentRule) -> Self {
        Self {
            action: rule.action(),
            subject: format_subject(rule.subject()),
            scope: format_scope(rule.scope()),
            bridge: rule.bridge().map(|target| format!("{target:?}")),
        }
    }
}

impl ConsentResult {
    /// Withdrawal blocks grants to others, including defaults, but preserves our own posture.
    pub fn after_withdrawal(self, withdrawn: bool, own: bool) -> Self {
        if withdrawn && !own && self.is_allow() {
            Self::Deny {
                revealed_rule: None,
            }
        } else {
            self
        }
    }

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
    /// What the sender's org certifies it to be. It is the sender's role in its org, which is
    /// all a recipient that shares no space with it can know of its roles (F3).
    pub sender_kind: Option<PrincipalKind>,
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
    /// Operation name for dispatch consent.
    pub operation: Option<String>,
    /// Secret use class (for example `S1`, `S2`, or `S3`).
    pub secret_class: Option<String>,
    /// Whether the requested secret use is contained (`env`, `file`, or `stdin`).
    pub secret_contained: bool,
    /// One use under consideration. Every use must be accepted.
    pub secret_use: Option<(String, rtk_types::UseClass)>,
    /// Whether the offer or delivery is a relay.
    pub relayed: bool,
    /// Whether the sender and recipient share a space for secret defaults.
    pub shared_space: bool,
    /// Rights held by the sender for admission decisions.
    pub sender_rights: BTreeSet<Right>,
    /// Target space confidentiality for admission/posture defaults.
    pub space_confidentiality: Option<Confidentiality>,
    /// Destination named by a space-posture request.
    pub destination: Option<String>,
    /// Whether the space permits notice registrations.
    pub notify_allowed: bool,
    /// Whether the destination is a peer's notice registration.
    pub peer_notify: bool,
    /// Effective enforcement of a peer device, absent for a space-wide fact.
    pub peer_enforcement: Option<rtk_types::EnforcementClass>,
    /// Current earned label when available.
    pub space_label: Option<rtk_types::ConfidentialityLabel>,
    /// Window and prior-request count from the broker's atomic rate-limit counter.
    pub rate_usage: Option<(rtk_types::DurationMs, u64)>,
    /// Effect class supplied by the operation registry for dispatch.
    pub operation_effect_class: Option<EffectClass>,
}

/// Principal defaults and operator allow-lists for the reference agent manifest.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConsentPolicy {
    /// Organization the agent belongs to.
    pub own_org: Option<OrgId>,
    /// Include an explicit direct-introduction opt-in in the first version for review.
    #[serde(default)]
    pub initial_direct_introductions: bool,
    /// Roles in which another principal's membership is trusted for contact/admission: a role
    /// name in a space, or [`org_role`], the role an org gives a principal by its credential.
    pub allowed_org_roles: BTreeSet<(OrgId, String)>,
    /// Explicitly allowed principals for contained secret delivery.
    pub contained_secret_principals: BTreeSet<PrincipalId>,
    /// Operation allow-list for dispatch.
    pub operation_allow_list: BTreeSet<String>,
    /// Approved egress destinations for space posture.
    pub approved_destinations: BTreeSet<String>,
    /// The highest level at which anybody may wake the agent, whatever its controller allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wake_ceiling: Option<WakeLevel>,
    /// What the agent's controller can allow nobody.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub refused: BTreeSet<ConsentAction>,
    /// The most the agent may decide for derivatives of its messages, apart from bridges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derivatives: Option<DerivativeValue>,
    /// The only platforms whose bridges the agent may opt in to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_platforms: Option<BTreeSet<String>>,
}

const KINDS: [PrincipalKind; 4] = [
    PrincipalKind::Human,
    PrincipalKind::Agent,
    PrincipalKind::Service,
    PrincipalKind::ExtensionHost,
];

/// The role a principal holds in its org by the kind its credential certifies (F3).
pub fn org_role(kind: PrincipalKind) -> &'static str {
    match kind {
        PrincipalKind::Human => "human",
        PrincipalKind::Agent => "agent",
        PrincipalKind::Service => "service",
        PrincipalKind::ExtensionHost => "extension-host",
    }
}

impl AgentConsentPolicy {
    /// Whether the operator lets nobody do this to the agent, whatever its controller allows.
    pub fn refuses(&self, action: ConsentAction) -> bool {
        self.refused.contains(&action)
    }

    /// The widest decision about derivatives of its messages that counts for the agent.
    pub fn derivative_ceiling(&self) -> DerivativeValue {
        if self.refuses(ConsentAction::Derivatives) {
            DerivativeValue::Deny
        } else {
            self.derivatives.unwrap_or(DerivativeValue::Allow)
        }
    }

    /// Whether the agent may opt in to a bridge to `platform`, or to one whose platform is unknown.
    pub fn allows_bridge(&self, platform: Option<&str>) -> bool {
        !self.refuses(ConsentAction::Derivatives)
            && self
                .bridge_platforms
                .as_ref()
                .is_none_or(|allowed| platform.is_some_and(|platform| allowed.contains(platform)))
    }

    /// Whether the operator lists a role the sender holds in its org. A role in a space that
    /// somebody named like a kind of principal says nothing about the kind its org certified.
    fn lists(&self, world: &ConsentWorld) -> bool {
        let Some(org) = world.sender_org else {
            return false;
        };
        world
            .sender_kind
            .map(org_role)
            .into_iter()
            .chain(
                world
                    .sender_roles
                    .iter()
                    .map(|(_, role)| role.as_str())
                    .filter(|role| !KINDS.map(org_role).contains(role)),
            )
            .any(|role| self.allowed_org_roles.contains(&(org, role.to_owned())))
    }
}

/// The opt-in coarse consent subset disclosed to a broker. It is itself a Biscuit token and is
/// evaluated through the same capability verifier as endpoint decisions.
pub struct BrokerConsentFilter {
    /// Principal whose filter is disclosed.
    pub principal: PrincipalId,
    /// Actions represented by the coarse filter.
    pub actions: BTreeSet<ConsentAction>,
    /// Whether the host-visible disclosure marker is present.
    pub disclosed_to_host: bool,
    /// Closed-to-introductions marker.
    pub closed_to_introductions: bool,
    /// Optional wake ceiling.
    pub wake_ceiling: Option<WakeLevel>,
    manifest: ConsentManifest,
    token: CapabilityToken,
    root: CapabilityRoot,
    holder: [u8; 32],
    audience: String,
    expires: Timestamp,
    rate_limit: Option<(u64, rtk_types::DurationMs)>,
}

/// A manifest projection explicitly marked for publication by the caller.
///
/// This marker does not filter rules: publication selection belongs to the endpoint that owns
/// the private manifest (§12.9, spec 10 invariant 82). `reveal` controls denial explanations,
/// not publication, so this crate cannot infer which rules the principal chose to publish.
#[derive(Clone, Copy)]
pub struct PublishedConsent<'a>(Option<&'a ConsentManifest>);

impl<'a> PublishedConsent<'a> {
    /// Mark an already-filtered manifest projection as published. The caller must exclude every
    /// unpublished rule before calling this constructor; passing the full private manifest would
    /// disclose its decisions through preflight. Use [`evaluate_private_consent`] for private
    /// endpoint evaluation. `None` marks an explicitly published empty projection, using defaults;
    /// an absent `PublishedConsent` means unpublished and evaluates to `Unknown`.
    pub fn new(manifest: Option<&'a ConsentManifest>) -> Self {
        Self(manifest)
    }
}

/// Evaluate only a typed published projection.
pub fn evaluate_published_consent(
    now: Timestamp,
    published: Option<PublishedConsent<'_>>,
    action: ConsentAction,
    world: &ConsentWorld,
    principal_kind: PrincipalKind,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    evaluate_consent(now, published, action, world, principal_kind, policy)
}

struct BrokerProjection {
    actions: BTreeSet<ConsentAction>,
    closed_to_introductions: bool,
    wake_ceiling: Option<WakeLevel>,
}
fn broker_projection(manifest: &ConsentManifest) -> Result<BrokerProjection, PolicyError> {
    if manifest.rules.iter().any(|rule| {
        rule.bridge().is_some()
            || rule.derivative().is_some()
            || matches!(
                rule.subject(),
                ConsentSubject::Operation { .. }
                    | ConsentSubject::Secret { .. }
                    | ConsentSubject::DirectIntroduction { .. }
            )
    }) {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(BrokerProjection {
        actions: manifest.rules.iter().map(ConsentRule::action).collect(),
        closed_to_introductions: manifest.rules.iter().any(closes_introductions),
        wake_ceiling: manifest
            .rules
            .iter()
            .filter(|rule| {
                rule.action() == ConsentAction::Wake
                    && *rule.subject() == ConsentSubject::Anyone
                    && rule.scope() == ConsentScope::Global
            })
            .filter_map(ConsentRule::ceiling)
            .min(),
    })
}

impl BrokerConsentFilter {
    /// Issue a broker filter for explicitly opted-in coarse rules. Named allow-lists remain
    /// endpoint-only unless their individual rule is deliberately selected by the caller.
    /// An optional (maximum, window) rate limit is enforced using injected counter observations.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        manifest: &ConsentManifest,
        opt_in: &BTreeSet<RuleRef>,
        issuer: &CapabilityIssuer,
        now: Timestamp,
        audience: impl Into<String>,
        holder: [u8; 32],
        rate_limit: Option<(u64, rtk_types::DurationMs)>,
        rng: &mut dyn rtk_crypto::Rng,
    ) -> Result<Self, PolicyError> {
        let audience = audience.into();
        let mut selected = manifest.clone();
        selected
            .rules
            .retain(|rule| opt_in.contains(&RuleRef::from_rule(rule)));
        // Refuse an unsupported or misspelled opt-in rather than silently leaving it unenforced.
        if opt_in.iter().any(|reference| {
            !selected
                .rules
                .iter()
                .any(|rule| RuleRef::from_rule(rule) == *reference)
        }) {
            return Err(PolicyError::PolicyDenied);
        }
        let BrokerProjection {
            actions,
            closed_to_introductions,
            wake_ceiling,
        } = broker_projection(&selected)?;
        let mut rights = actions
            .iter()
            .map(|action| action_right(*action))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let mut constraints = BTreeSet::new();
        if let Some((maximum, window)) = rate_limit {
            if maximum == 0 || window.as_millis() == 0 || actions.is_empty() {
                return Err(PolicyError::PolicyDenied);
            }
            constraints.insert(crate::authority::Constraint::RateLimit { maximum, window });
        }
        if rights.is_empty() {
            rights.insert(Right::literal("consent:filter"));
        }
        let claims = CapabilityClaims::new(
            manifest.principal.to_string(),
            audience.clone(),
            holder,
            rights,
            now,
            now.saturating_add(rtk_types::DurationMs::from_hours(1)),
        );
        let root = issuer.root()?;
        let token = issuer.mint_bound(
            &OperationRegistry::core(),
            now,
            &CapabilityClaims {
                constraints,
                ..claims
            },
            rng,
            Some(rtk_proto::tagged_digest(
                "ratatoskr.broker-consent",
                &selected,
            )?),
        )?;
        Ok(Self {
            principal: manifest.principal,
            actions,
            disclosed_to_host: true,
            closed_to_introductions,
            wake_ceiling,
            manifest: selected,
            token,
            root,
            holder,
            audience,
            expires: claims.expires,
            rate_limit,
        })
    }

    /// Export only the selected projection, with its cryptographic binding in the Biscuit.
    pub fn to_wire(&self) -> rtk_proto::BrokerConsentFilter {
        rtk_proto::BrokerConsentFilter {
            manifest: self.manifest.clone(),
            token: self.token.to_bytes(),
            root: *self.root.as_bytes(),
            holder: self.holder,
            audience: self.audience.clone(),
        }
    }

    /// Authenticate the transported binding. The publisher's principal and holder must also
    /// be authenticated by the caller; these parameters must not come from untrusted wire data.
    pub fn from_wire(
        wire: &rtk_proto::BrokerConsentFilter,
        principal: PrincipalId,
        audience: &str,
        holder: [u8; 32],
    ) -> Result<Self, PolicyError> {
        if wire.manifest.principal != principal
            || wire.holder != holder
            || wire.audience != audience
        {
            return Err(PolicyError::PolicyDenied);
        }
        let root = CapabilityRoot::from_bytes(wire.root);
        let token = CapabilityToken::from_bytes(wire.token.clone())?;
        let digest = rtk_proto::tagged_digest("ratatoskr.broker-consent", &wire.manifest)?;
        let claims = token.consent_claims(root, digest)?;
        if claims.issuer != principal.to_string()
            || claims.audience != audience
            || claims.holder != holder
        {
            return Err(PolicyError::PolicyDenied);
        }
        let manifest = wire.manifest.clone();
        let BrokerProjection {
            actions,
            closed_to_introductions,
            wake_ceiling,
        } = broker_projection(&manifest)?;
        for action in &actions {
            if !claims.rights.contains(&action_right(*action)?) {
                return Err(PolicyError::PolicyDenied);
            }
        }
        let rate_limits: Vec<_> = claims
            .constraints
            .iter()
            .filter_map(|c| match c {
                crate::authority::Constraint::RateLimit { maximum, window } => {
                    Some((*maximum, *window))
                }
                _ => None,
            })
            .collect();
        // Issuance has at most one window; refuse attenuations requiring counters we cannot supply.
        if rate_limits.len() > 1 {
            return Err(PolicyError::PolicyDenied);
        }
        Ok(Self {
            principal,
            actions,
            disclosed_to_host: true,
            closed_to_introductions,
            wake_ceiling,
            manifest,
            token,
            root,
            holder,
            audience: audience.into(),
            expires: claims.expires,
            rate_limit: rate_limits.first().copied(),
        })
    }

    /// The signed limit whose observations the broker injects into `ConsentWorld`.
    pub fn rate_limit(&self) -> Option<(u64, rtk_types::DurationMs)> {
        self.rate_limit
    }

    /// Whether the coarse filter can drop an inbound action before endpoint delivery.
    pub fn applies(&self, action: ConsentAction) -> bool {
        self.actions.contains(&action)
    }

    /// A lapsed opt-in leaves the decision to the endpoint (spec 10 invariant 92).
    pub fn applies_at(&self, now: Timestamp, action: ConsentAction) -> bool {
        now <= self.expires && self.applies(action)
    }

    /// Evaluate an opted-in coarse action at the broker boundary. Unselected actions remain
    /// endpoint-only and are therefore accepted for delivery to the endpoint.
    #[allow(clippy::too_many_arguments)]
    pub fn permits(
        &self,
        now: Timestamp,
        action: ConsentAction,
        wake: WakeLevel,
        world: &ConsentWorld,
        revoked: &[Vec<u8>],
        revocation_as_of: Timestamp,
    ) -> Result<bool, PolicyError> {
        if !self.applies_at(now, action) {
            return Ok(true);
        }
        let mut operation = OperationRequest::new(action_operation(action)?, Vec::new());
        operation.wake_requested = wake;
        operation.rate_usage = world.rate_usage;
        match verify_capability(
            &OperationRegistry::core(),
            &self.token,
            self.root,
            now,
            &operation,
            &self.audience,
            self.holder,
            revoked,
            revocation_as_of,
        ) {
            Ok(_) => {}
            Err(PolicyError::PolicyDenied) => return Ok(false),
            Err(error) => return Err(error),
        }
        // The broker has checked both memberships. A blanket closure to
        // introductions concerns strangers. Named refusals and rates still apply.
        let mut member_rules;
        let manifest = if action == ConsentAction::Contact
            && world.shared_space
            && self.closed_to_introductions
        {
            member_rules = self.manifest.clone();
            member_rules
                .rules
                .retain(|rule| !closes_introductions(rule));
            &member_rules
        } else {
            &self.manifest
        };
        let action_rules: Vec<_> = manifest
            .rules
            .iter()
            .filter(|rule| rule.action() == action)
            .collect();
        let matches = |rule: &&ConsentRule| {
            scope_matches(rule.scope(), world) && subject_matches(rule.subject(), world)
        };
        let has_allow_list = action_rules
            .iter()
            .any(|rule| rule.decision() == ConsentDecision::Allow);
        // A named allow-list may reject unlisted senders, but a matching ask (including a
        // lapsed restriction) still needs endpoint delivery for the controller's decision.
        if has_allow_list
            && !action_rules
                .iter()
                .filter(|rule| matches(rule))
                .any(|rule| {
                    rule_live(rule, now)
                        || rule.decision() != ConsentDecision::Allow
                        || rule.ceiling().is_some()
                })
        {
            return Ok(false);
        }
        if !action_rules.iter().any(matches) {
            return Ok(true);
        }
        Ok(
            match evaluate_private_consent(
                now,
                Some(manifest),
                action,
                world,
                PrincipalKind::Human,
                None,
            ) {
                ConsentResult::Allow { ceiling } => ceiling.is_none_or(|ceiling| wake <= ceiling),
                ConsentResult::Ask => true,
                _ => false,
            },
        )
    }
}

fn action_right(action: ConsentAction) -> Result<Right, PolicyError> {
    Right::new(action_operation(action)?)
}

fn action_operation(action: ConsentAction) -> Result<String, PolicyError> {
    Ok(format!(
        "consent:{}",
        match action {
            ConsentAction::Contact => "contact",
            ConsentAction::Admission => "admission",
            ConsentAction::Wake => "wake",
            ConsentAction::Mention => "mention",
            ConsentAction::ReplyNotification => "reply-notification",
            ConsentAction::Dispatch => "dispatch",
            ConsentAction::Secrets => "secrets",
            ConsentAction::Derivatives => "derivatives",
            ConsentAction::Observation => "observation",
            ConsentAction::SpacePosture => "space-posture",
        }
    ))
}

/// Evaluate a published manifest. Matching is order-independent and uses deny > ask > allow.
pub fn evaluate_consent(
    now: Timestamp,
    published: Option<PublishedConsent<'_>>,
    action: ConsentAction,
    world: &ConsentWorld,
    principal_kind: PrincipalKind,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    let Some(published) = published else {
        return ConsentResult::Unknown;
    };
    // F3 is a ceiling on agent egress, including an explicit blanket allowance.
    if action == ConsentAction::SpacePosture
        && principal_kind == PrincipalKind::Agent
        && !approved_destination(world, policy)
    {
        return ConsentResult::Deny {
            revealed_rule: None,
        };
    }
    let accepted = published
        .0
        .and_then(|manifest| ruled_consent(now, manifest, action, world, principal_kind, policy))
        .unwrap_or_else(|| default_consent(action, principal_kind, world, policy));
    // An organization's ceiling on the agents it operates only lowers what they accept (§12.9).
    match (accepted, policy.and_then(|policy| policy.wake_ceiling)) {
        (ConsentResult::Allow { ceiling }, Some(most))
            if matches!(action, ConsentAction::Wake | ConsentAction::Mention) =>
        {
            ConsentResult::Allow {
                ceiling: Some(ceiling.map_or(most, |ceiling| ceiling.min(most))),
            }
        }
        (accepted, _) => accepted,
    }
}

/// What the rules of `manifest` say. `None` when none of them decides this and the default does.
pub fn ruled_consent(
    now: Timestamp,
    manifest: &ConsentManifest,
    action: ConsentAction,
    world: &ConsentWorld,
    principal_kind: PrincipalKind,
    policy: Option<&AgentConsentPolicy>,
) -> Option<ConsentResult> {
    if policy.is_some_and(|policy| policy.refuses(action)) {
        return Some(ConsentResult::Deny {
            revealed_rule: None,
        });
    }
    let mut deny = false;
    let mut ask = false;
    let mut allow = false;
    let mut ceiling: Option<WakeLevel> = None;
    let mut revealed_rule = None;
    for rule in &manifest.rules {
        if rule.action() != action
            || !scope_matches(rule.scope(), world)
            || !subject_matches(rule.subject(), world)
        {
            continue;
        }
        if principal_kind == PrincipalKind::Agent
            && rule.decision() == ConsentDecision::Allow
            && matches!(action, ConsentAction::Dispatch | ConsentAction::Secrets)
            && !default_consent(action, principal_kind, world, policy).is_allow()
        {
            continue;
        }
        if principal_kind == PrincipalKind::Agent
            && rule.decision() == ConsentDecision::Allow
            && matches!(action, ConsentAction::Contact | ConsentAction::Admission)
            && !agent_allow_matches(action, world, policy)
        {
            continue;
        }
        if !rule_live(rule, now) {
            if rule.decision() != ConsentDecision::Allow || rule.ceiling().is_some() {
                ask = true;
            }
            continue;
        }
        match rule.decision() {
            ConsentDecision::Deny => {
                deny = true;
                if rule.reveal() {
                    let candidate = RuleRef::from_rule(rule);
                    if revealed_rule.as_ref().is_none_or(|old| &candidate < old) {
                        revealed_rule = Some(candidate);
                    }
                }
            }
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
        return Some(ConsentResult::Deny { revealed_rule });
    }
    if ask {
        return Some(ConsentResult::Ask);
    }
    allow.then_some(ConsentResult::Allow { ceiling })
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
    evaluate_consent(
        now,
        Some(PublishedConsent::new(manifest)),
        action,
        world,
        principal_kind,
        policy,
    )
}

fn approved_destination(world: &ConsentWorld, policy: Option<&AgentConsentPolicy>) -> bool {
    world
        .destination
        .as_ref()
        .is_none_or(|name| policy.is_some_and(|p| p.approved_destinations.contains(name)))
}

// F3 operator policy gates live allowances; it must not itself grant an expired allowance.
fn agent_allow_matches(
    action: ConsentAction,
    world: &ConsentWorld,
    policy: Option<&AgentConsentPolicy>,
) -> bool {
    let Some(policy) = policy else { return false };
    if policy.own_org.is_none() || world.sender_org != policy.own_org {
        return false;
    }
    match action {
        ConsentAction::Contact => {
            !world.via_bridge
                && !world.unknown_sender
                && world.sender.is_some()
                && policy.lists(world)
        }
        ConsentAction::Admission => {
            world.space_confidentiality == Some(Confidentiality::Sealed)
                && world.sender_rights.iter().any(|right| {
                    right.covers(&Right::literal("invite"))
                        || right.covers(&Right::literal("admit"))
                })
        }
        _ => true,
    }
}

/// Apply the action defaults from §12.9 and F3.
pub fn default_consent(
    action: ConsentAction,
    principal_kind: PrincipalKind,
    world: &ConsentWorld,
    policy: Option<&AgentConsentPolicy>,
) -> ConsentResult {
    if policy.is_some_and(|policy| policy.refuses(action)) {
        return ConsentResult::Deny {
            revealed_rule: None,
        };
    }
    let agent = principal_kind == PrincipalKind::Agent;
    let sender_is_own_org = policy
        .and_then(|p| p.own_org)
        .zip(world.sender_org)
        .is_some_and(|(own, sender)| own == sender);
    let listed_org_role = policy.is_some_and(|p| p.lists(world));
    let own_org_or_listed = sender_is_own_org || listed_org_role;
    match action {
        ConsentAction::Contact => {
            // A person is asked about a platform user too, whose bridge is the sender (PRD §6.11).
            if world.unknown_sender || world.sender.is_none() || agent {
                ConsentResult::Deny {
                    revealed_rule: None,
                }
            } else if principal_kind == PrincipalKind::Human {
                ConsentResult::Ask
            } else {
                ConsentResult::Deny {
                    revealed_rule: None,
                }
            }
        }
        ConsentAction::Admission => {
            if agent {
                if listed_org_role && !sender_is_own_org {
                    ConsentResult::Ask
                } else {
                    ConsentResult::Deny {
                        revealed_rule: None,
                    }
                }
            } else {
                ConsentResult::Ask
            }
        }
        ConsentAction::Wake => ConsentResult::Allow { ceiling: None },
        ConsentAction::Mention | ConsentAction::ReplyNotification => ConsentResult::Allow {
            ceiling: Some(WakeLevel::Normal),
        },
        ConsentAction::Dispatch => {
            let operation = world.operation.as_deref();
            let allowed = policy.is_some_and(|p| {
                operation.is_some_and(|operation| p.operation_allow_list.contains(operation))
            });
            let other_org_e3 = world.operation.is_some()
                && world.operation_effect_class.unwrap_or(EffectClass::E3) == EffectClass::E3
                && !sender_is_own_org;
            if other_org_e3 {
                ConsentResult::Ask
            } else if allowed {
                ConsentResult::Allow { ceiling: None }
            } else {
                ConsentResult::Deny {
                    revealed_rule: None,
                }
            }
        }
        ConsentAction::Secrets => {
            if agent {
                let contained_sender_listed = policy.is_some_and(|p| {
                    world
                        .sender
                        .is_some_and(|sender| p.contained_secret_principals.contains(&sender))
                });
                let class_allowed = match world.secret_class.as_deref() {
                    Some("S1") => world.shared_space,
                    Some("S2") if world.secret_contained => contained_sender_listed,
                    Some("S2") => world.shared_space && own_org_or_listed,
                    _ => false,
                };
                if class_allowed {
                    ConsentResult::Allow { ceiling: None }
                } else {
                    ConsentResult::Deny {
                        revealed_rule: None,
                    }
                }
            } else if principal_kind == PrincipalKind::Service
                && world.secret_class.as_deref() == Some("S1")
                && world.shared_space
            {
                // It only carries what is sealed to somebody else. A bridge has to receive it to
                // say on its platform that a secret was shared (§7.11, §17.6).
                ConsentResult::Allow { ceiling: None }
            } else {
                ConsentResult::Ask
            }
        }
        ConsentAction::Derivatives => ConsentResult::Allow { ceiling: None },
        ConsentAction::Observation => ConsentResult::Allow {
            ceiling: Some(WakeLevel::None),
        },
        ConsentAction::SpacePosture => {
            if !agent
                || world.space_label.map_or(
                    world.space_confidentiality == Some(Confidentiality::Sealed),
                    |label| label <= rtk_types::ConfidentialityLabel::Sealed,
                ) && approved_destination(world, policy)
            {
                ConsentResult::Allow { ceiling: None }
            } else {
                ConsentResult::Deny {
                    revealed_rule: None,
                }
            }
        }
    }
}

/// Whether the rule is in force at the decision time, including its final instant.
pub fn rule_live(rule: &ConsentRule, now: Timestamp) -> bool {
    match rule.expiry() {
        Some(expiry) => now <= expiry,
        None => rule.decision() != ConsentDecision::Allow,
    }
}

/// Whether a live deny in `manifest` covers `world`. No join happens under a deny, so for a space
/// this principal is already in it is the controller's later word, and withdraws what was
/// accepted at the join (§4.6, §12.9). An ask, a default or a lapsed allow withdraws nothing.
pub fn withdraws(
    now: Timestamp,
    manifest: &ConsentManifest,
    action: ConsentAction,
    world: &ConsentWorld,
) -> bool {
    denial_rule(now, manifest, action, world).is_some()
}

/// A matching denial for the recipient's private record. Only the rule selected
/// by `ConsentResult::Deny` may be disclosed to a sender.
pub fn denial_rule<'a>(
    now: Timestamp,
    manifest: &'a ConsentManifest,
    action: ConsentAction,
    world: &ConsentWorld,
) -> Option<&'a ConsentRule> {
    manifest.rules.iter().find(|rule| {
        rule.action() == action
            && rule.decision() == ConsentDecision::Deny
            && rule_live(rule, now)
            && scope_matches(rule.scope(), world)
            && subject_matches(rule.subject(), world)
    })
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
        ConsentSubject::Secret {
            principal,
            sealed,
            relay,
            class,
            name,
        } => {
            principal.is_none_or(|p| world.sender == Some(p))
                && sealed.is_none_or(|yes| {
                    world.secret_class.as_deref() == Some(if yes { "S2" } else { "S1" })
                })
                && relay.is_none_or(|yes| world.relayed == yes)
                && class.is_none_or(|c| {
                    world
                        .secret_use
                        .as_ref()
                        .is_some_and(|(_, used)| c == *used)
                })
                && name
                    .as_ref()
                    .is_none_or(|n| world.secret_use.as_ref().is_some_and(|(used, _)| n == used))
        }
        ConsentSubject::Operation { name, principal } => {
            world.operation.as_ref() == Some(name)
                && principal.is_none_or(|p| world.sender == Some(p))
        }
        ConsentSubject::DirectIntroduction { org, principal } => {
            !world.via_bridge
                && !world.shared_space
                && world.sender_org == Some(*org)
                && world
                    .sender
                    .is_some_and(|sender| principal.is_none_or(|named| named == sender))
        }
        ConsentSubject::NotifyAllowed => world.notify_allowed,
        ConsentSubject::PeerNotify => world.peer_notify,
        ConsentSubject::DestinationOutside(list) => world
            .destination
            .as_ref()
            .is_some_and(|name| !list.contains(name)),
        ConsentSubject::PeerBelow(floor) => {
            world.peer_enforcement.is_some_and(|class| class < *floor)
        }
        // Confidentiality labels are ordered strongest first.
        ConsentSubject::LabelBelow(floor) => world.space_label.is_some_and(|label| label > *floor),
    }
}

/// Text identifying a rule subject, including the limits of a posture restriction.
pub fn format_subject(subject: &ConsentSubject) -> String {
    match subject {
        ConsentSubject::Principal(principal) => principal.to_string(),
        ConsentSubject::Role { space, role } => format!("role:{space}:{role}"),
        ConsentSubject::Org(org) => org.to_string(),
        ConsentSubject::Anyone => "anyone".to_owned(),
        ConsentSubject::ViaBridge => "via-bridge".to_owned(),
        ConsentSubject::Unknown => "unknown".to_owned(),
        ConsentSubject::Secret {
            principal,
            sealed,
            relay,
            class,
            name,
        } => {
            let mut text = String::from("secrets");
            if let Some(p) = principal {
                text.push_str(&format!(" from {p}"));
            }
            if let Some(yes) = sealed {
                text.push_str(if *yes { " S2" } else { " S1" });
            }
            if let Some(yes) = relay {
                text.push_str(if *yes { " relayed" } else { " direct" });
            }
            if let Some(class) = class {
                text.push_str(&format!(" {class}"));
            }
            if let Some(name) = name {
                text.push_str(&format!(" use {name:?}"));
            }
            text
        }
        ConsentSubject::Operation { name, principal } => format!(
            "operation {name:?} from {}",
            principal.map_or_else(|| "anyone".into(), |p| p.to_string())
        ),
        ConsentSubject::DirectIntroduction { org, principal } => {
            let who = principal.map_or_else(|| "listed members".to_owned(), |p| p.to_string());
            format!("accept direct introductions from {who} of {org} without asking")
        }
        ConsentSubject::NotifyAllowed => "spaces permitting notify".into(),
        ConsentSubject::PeerNotify => "peers with notify registrations".into(),
        ConsentSubject::DestinationOutside(list) => format!("destinations outside {list:?}"),
        ConsentSubject::PeerBelow(class) => format!("peers below {class}"),
        ConsentSubject::LabelBelow(label) => format!("spaces below {label}"),
    }
}

fn format_scope(scope: ConsentScope) -> String {
    match scope {
        ConsentScope::Global => "global".to_owned(),
        ConsentScope::Space(space) => space.to_string(),
        ConsentScope::Thread(space, thread) => format!("{space}:{thread}"),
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
    if let Some(org) = policy.own_org {
        for action in [ConsentAction::Contact, ConsentAction::Admission] {
            rules.push(ConsentRule::new(
                ConsentSubject::Org(org),
                action,
                ConsentDecision::Allow,
                None,
                ConsentScope::Global,
                Some(expiry),
                false,
                None,
                None,
            )?);
        }
    }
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
    Ok(ConsentManifest {
        principal,
        version: 1,
        base_version: None,
        rules,
        issued_at: now,
    })
}

/// The rules of `manifest` that accept more than `reference` does (F3): what its reviewer has to
/// see before approving it.
pub fn loosenings<'a>(
    reference: &ConsentManifest,
    manifest: &'a ConsentManifest,
) -> Vec<&'a ConsentRule> {
    manifest
        .rules
        .iter()
        .filter(|rule| {
            let mut candidate = reference.clone();
            candidate.version = reference.version + 1;
            candidate.base_version = Some(reference.version);
            candidate.rules.retain(|old| {
                old.subject() != rule.subject()
                    || old.action() != rule.action()
                    || old.scope() != rule.scope()
            });
            candidate.rules.push((*rule).clone());
            validate_narrowing(reference, &candidate).is_err()
        })
        .collect()
}

/// Renew one F3 allowance. The approval service may renew from a version reviewed no more than
/// 90 days ago; every renewed rule receives its own 30-day expiry.
pub fn renew_allow_rule(
    rule: &ConsentRule,
    now: Timestamp,
    reviewed_at: Timestamp,
) -> Result<ConsentRule, PolicyError> {
    if rule.decision() != ConsentDecision::Allow
        || reviewed_at > now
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
    // Rules have no identity, so accept when some one-to-one pairing exists in which every old
    // rule has its own narrowed counterpart and every unpaired new rule is a deny. Both sides
    // must be coverable (Mendelsohn-Dulmage), and the answer never depends on rule order.
    let narrows = |old_index: usize, new_index: usize| {
        narrowing_candidate(&old.rules[old_index], &new.rules[new_index])
    };
    let new_non_deny: Vec<usize> = (0..new.rules.len())
        .filter(|&index| new.rules[index].decision() != ConsentDecision::Deny)
        .collect();
    let old_all: Vec<usize> = (0..old.rules.len()).collect();
    if covers(&old_all, new.rules.len(), &narrows)
        && covers(&new_non_deny, old.rules.len(), &|n, o| narrows(o, n))
    {
        Ok(())
    } else {
        Err(PolicyError::NonMonotoneConsent)
    }
}

/// Whether every node in `left` can get its own distinct node among `0..right_len`.
/// Hopcroft-Karp over candidate lists built once: a crafted manifest costs one `adjacent`
/// call per pair plus O(E * sqrt(V)) list steps, never a cubic path search.
fn covers(left: &[usize], right_len: usize, adjacent: &dyn Fn(usize, usize) -> bool) -> bool {
    if left.len() > right_len {
        return false;
    }
    let lists: Vec<Vec<usize>> = left
        .iter()
        .map(|&node| {
            (0..right_len)
                .filter(|&candidate| adjacent(node, candidate))
                .collect()
        })
        .collect();
    let mut matched: Vec<Option<usize>> = vec![None; left.len()];
    let mut owner: Vec<Option<usize>> = vec![None; right_len];
    loop {
        // Layer the nodes by their shortest alternating distance from an unmatched node.
        let mut layer = vec![usize::MAX; left.len()];
        let mut queue: Vec<usize> = (0..left.len()).filter(|&n| matched[n].is_none()).collect();
        for &node in &queue {
            layer[node] = 0;
        }
        let mut shortest = usize::MAX;
        let mut head = 0;
        while head < queue.len() {
            let node = queue[head];
            head += 1;
            if layer[node] >= shortest {
                continue;
            }
            for &candidate in &lists[node] {
                match owner[candidate] {
                    None => shortest = shortest.min(layer[node] + 1),
                    Some(holder) if layer[holder] == usize::MAX => {
                        layer[holder] = layer[node] + 1;
                        queue.push(holder);
                    }
                    Some(_) => {}
                }
            }
        }
        if shortest == usize::MAX {
            break;
        }
        // Augment along vertex-disjoint shortest paths without recursion: manifests do not
        // bound the rule count. `next` resumes each node's candidate list.
        let mut next = vec![0; left.len()];
        for start in 0..left.len() {
            if matched[start].is_some() {
                continue;
            }
            let mut path: Vec<(usize, usize)> = Vec::new();
            let mut node = start;
            loop {
                let Some(&candidate) = lists[node].get(next[node]) else {
                    // A dead end: retire the node for this phase and step back.
                    layer[node] = usize::MAX;
                    match path.pop() {
                        Some((previous, _)) => {
                            node = previous;
                            continue;
                        }
                        None => break,
                    }
                };
                next[node] += 1;
                match owner[candidate] {
                    None if layer[node] + 1 == shortest => {
                        path.push((node, candidate));
                        for &(n, c) in &path {
                            matched[n] = Some(c);
                            owner[c] = Some(n);
                        }
                        break;
                    }
                    Some(holder) if layer[holder] == layer[node].saturating_add(1) => {
                        path.push((node, candidate));
                        node = holder;
                    }
                    _ => {}
                }
            }
        }
    }
    matched.iter().all(Option::is_some)
}

/// The manifest in force after a backup's one is restored over `held` (§7.9, §12.9): `held`, and
/// what the backup restricts beyond it. A backup proves neither who wrote it nor that nothing was
/// changed since, and only a controller's signature loosens. So the result allows nothing that
/// `held`, or this principal's default where it holds no manifest, does not:
///
/// - A deny stands, for good where the default denies what its end would let ask.
/// - An ask stands where the default allows, takes an allow's place where it covers that whole
///   rule, and denies where neither says what it would otherwise loosen.
/// - A deny that has ended says to ask, as it did where it was made.
/// - An allow stands only where it caps a default allow.
///
/// The controller loosens it again with a signed statement. The version follows `held`, the
/// backup's and `seen`, the highest one sequenced. `None` when the backup restricts nothing more.
pub fn restrictions_of(
    held: Option<&ConsentManifest>,
    backed_up: &ConsentManifest,
    kind: PrincipalKind,
    seen: u64,
    now: Timestamp,
) -> Result<Option<ConsentManifest>, PolicyError> {
    // No controller counts this far, and a forged version may not use up those that follow.
    if backed_up.version > u64::MAX / 2 {
        return Err(PolicyError::NonMonotoneConsent);
    }
    let in_force = held.map_or(&[][..], |held| &held.rules);
    let mut rules = in_force.to_vec();
    let human = kind == PrincipalKind::Human;
    for rule in backed_up.rules.iter().filter(|r| !in_force.contains(r)) {
        let ended = rule.decision() == ConsentDecision::Deny && !rule_live(rule, now);
        let decision = if ended {
            ConsentDecision::Ask
        } else {
            rule.decision()
        };
        let joins = matches!(
            rule.action(),
            ConsentAction::Contact | ConsentAction::Admission
        );
        let added = match (rule.action(), decision) {
            // The default asks or denies here, or an operator's own list allows. Only a rule in
            // force can allow more than an ask would.
            (
                ConsentAction::Contact
                | ConsentAction::Admission
                | ConsentAction::Dispatch
                | ConsentAction::Secrets
                | ConsentAction::SpacePosture,
                ConsentDecision::Ask,
            ) if joins || ended => {
                let mut partly = false;
                for allow in &mut rules {
                    if allow.action() != rule.action() || allow.decision() != ConsentDecision::Allow
                    {
                        continue;
                    }
                    if allow.bridge() == rule.bridge()
                        && subject_narrows(rule.subject(), allow.subject())
                        && scope_narrows(rule.scope(), allow.scope())
                    {
                        let (ceiling, expiry) = (allow.ceiling(), allow.expiry());
                        *allow = decided(allow, ConsentDecision::Ask, ceiling, expiry)?;
                    } else {
                        partly = true;
                    }
                }
                if !partly {
                    continue;
                }
                if ended || human {
                    decided(rule, ConsentDecision::Ask, None, None)?
                } else {
                    denial(rule)?
                }
            }
            // Where the default asks a person, that is what the end of the deny brings.
            (ConsentAction::Contact | ConsentAction::Admission, ConsentDecision::Deny) if human => {
                rule.clone()
            }
            // The default may deny here, or allow only what the operator's own policy lists.
            (
                ConsentAction::Contact
                | ConsentAction::Admission
                | ConsentAction::Dispatch
                | ConsentAction::Secrets
                | ConsentAction::SpacePosture,
                ConsentDecision::Ask | ConsentDecision::Deny,
            ) => denial(rule)?,
            // The other members check that a published projection only gained denies.
            (ConsentAction::Derivatives, ConsentDecision::Ask) if !ended => denial(rule)?,
            (_, ConsentDecision::Ask | ConsentDecision::Deny) => rule.clone(),
            (action, ConsentDecision::Allow) => {
                let default_cap = match action {
                    ConsentAction::Wake => WakeLevel::Interrupt,
                    ConsentAction::Mention | ConsentAction::ReplyNotification => WakeLevel::Normal,
                    ConsentAction::Observation => WakeLevel::None,
                    _ => continue,
                };
                if rule.bridge().is_some()
                    || rule.derivative().is_some()
                    || rule.ceiling().is_none_or(|ceiling| ceiling > default_cap)
                {
                    continue;
                }
                rule.clone()
            }
        };
        if !rules.contains(&added) {
            rules.push(added);
        }
    }
    if held.is_some() && rules == in_force {
        return Ok(None);
    }
    let version = held
        .map_or(0, |held| held.version)
        .max(backed_up.version)
        .max(seen);
    Ok(Some(ConsentManifest {
        principal: backed_up.principal,
        version: version
            .checked_add(1)
            .ok_or(PolicyError::NonMonotoneConsent)?,
        base_version: Some(held.map_or(version, |held| held.version)),
        rules,
        issued_at: now,
    }))
}

/// A standing deny of `rule`'s domain.
fn denial(rule: &ConsentRule) -> Result<ConsentRule, PolicyError> {
    decided(rule, ConsentDecision::Deny, None, None)
}

/// `rule`'s domain with another decision.
fn decided(
    rule: &ConsentRule,
    decision: ConsentDecision,
    ceiling: Option<WakeLevel>,
    expiry: Option<Timestamp>,
) -> Result<ConsentRule, PolicyError> {
    ConsentRule::new(
        rule.subject().clone(),
        rule.action(),
        decision,
        ceiling,
        rule.scope(),
        expiry,
        false,
        rule.bridge().cloned(),
        rule.derivative().cloned(),
    )
    .map_err(|_| PolicyError::NonMonotoneConsent)
}

/// The manifest a compromised controller key's suspect range reverts `current` to (§4.11,
/// P11). `floor` is the manifest in force when the range began. The result is no more
/// permissive than `current`, so every later restriction survives, and no more permissive than
/// `floor`, so every loosening in the range is undone: the deny and ask rules of both stand, an
/// allow of either stands where it narrows an allow of the other, and any other allow that
/// carries a ceiling becomes a deny of its domain, because dropping it could restore an
/// unbounded default. The version advances past `current`'s, so no earlier version becomes a
/// compare-and-set base again.
pub fn revert_consent_to_floor(
    current: &ConsentManifest,
    floor: &ConsentManifest,
    now: Timestamp,
) -> Result<ConsentManifest, PolicyError> {
    if current.principal != floor.principal {
        return Err(PolicyError::NonMonotoneConsent);
    }
    let mut rules: Vec<ConsentRule> = Vec::new();
    let mut keep = |rule: ConsentRule| {
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    };
    for rule in current.rules.iter().chain(&floor.rules) {
        if rule.decision() != ConsentDecision::Allow {
            keep(rule.clone());
        }
    }
    let allows = |manifest: &ConsentManifest| -> Vec<ConsentRule> {
        manifest
            .rules
            .iter()
            .filter(|rule| rule.decision() == ConsentDecision::Allow)
            .cloned()
            .collect()
    };
    let (current_allows, floor_allows) = (allows(current), allows(floor));
    for (mine, other) in [
        (&current_allows, &floor_allows),
        (&floor_allows, &current_allows),
    ] {
        for rule in mine {
            if other.iter().any(|wider| narrowing_candidate(wider, rule)) {
                keep(rule.clone());
            } else if rule.ceiling().is_some()
                && !other
                    .iter()
                    .any(|narrower| narrowing_candidate(rule, narrower))
            {
                keep(denial(rule)?);
            }
        }
    }
    Ok(ConsentManifest {
        principal: current.principal,
        version: current.version.saturating_add(1),
        base_version: Some(current.version),
        rules,
        issued_at: now,
    })
}

/// Combine executor responses for anycast dispatch.
pub fn combine_executor_results(results: &[ConsentResult]) -> Result<(), PolicyError> {
    if results.iter().any(ConsentResult::is_allow) {
        Ok(())
    } else {
        Err(PolicyError::NoWillingExecutor)
    }
}

/// Merge concurrent narrowings from one base by taking the strictest value per rule.
/// Invalid narrowings return `policy-denied` before merge pairing. Valid rules have no stable
/// identity: ambiguous or incomplete merge pairings, unmatched non-denies, or incomparable
/// replacements return `cas-conflict` so the caller can re-narrow against one base.
/// Repairing greedy pairing dead ends is limited to the work of one 64-by-64 group of candidate
/// pairs; unrelated rules never count toward the limit.
pub fn merge_narrowings(
    base: &ConsentManifest,
    left: &ConsentManifest,
    right: &ConsentManifest,
) -> Result<ConsentManifest, PolicyError> {
    validate_narrowing(base, left)?;
    validate_narrowing(base, right)?;
    if left.rules == right.rules {
        // Idempotent: no pairing is needed to merge a narrowing with itself.
        let mut merged = base.clone();
        merged.version = left.version.max(right.version).saturating_add(1);
        merged.base_version = Some(base.version);
        merged.rules = left.rules.clone();
        return Ok(merged);
    }
    let left_pairs = side_pairing(base, left).ok_or(PolicyError::CasConflict)?;
    let right_pairs = side_pairing(base, right).ok_or(PolicyError::CasConflict)?;
    let mut rules = Vec::new();
    for (position, old) in base.rules.iter().enumerate() {
        let left_rule = &left.rules[left_pairs[position]];
        let right_rule = &right.rules[right_pairs[position]];
        // An edit is ambiguous when a different-valued same-key base rule could have taken
        // this rule's counterpart while this rule takes that one's: a swap that changes values.
        let swappable = |side: &ConsentManifest, pairs: &[usize]| {
            let chosen = &side.rules[pairs[position]];
            base.rules.iter().enumerate().any(|(index, other)| {
                let theirs = &side.rules[pairs[index]];
                other != old
                    && same_key(old, other)
                    && theirs != chosen
                    && narrowing_candidate(other, chosen)
                    && narrowing_candidate(old, theirs)
            })
        };
        if (left_rule != old || right_rule != old)
            && (swappable(left, &left_pairs) || swappable(right, &right_pairs))
        {
            return Err(PolicyError::CasConflict);
        }
        let could_narrow_another = base.rules.iter().any(|other| {
            old != other
                && (narrowing_candidate(other, left_rule) || narrowing_candidate(other, right_rule))
        });
        if same_key(left_rule, right_rule) {
            rules.push(merge_rule(left_rule, right_rule)?);
        } else if narrowing_candidate(left_rule, right_rule) {
            rules.push(right_rule.clone());
        } else if narrowing_candidate(right_rule, left_rule) {
            rules.push(left_rule.clone());
        } else if [left_rule, right_rule]
            .iter()
            .all(|rule| rule.decision() == ConsentDecision::Allow && rule.ceiling().is_none())
            && !could_narrow_another
        {
            // Independent subject and scope restrictions can intersect without removing a cap.
            rules.push(merge_rule(left_rule, right_rule)?);
        } else {
            // Incomparable conditions cannot be expressed as one subject in this vocabulary.
            return Err(PolicyError::CasConflict);
        }
    }
    let mut left_used = vec![false; left.rules.len()];
    let mut right_used = vec![false; right.rules.len()];
    for (&l, &r) in left_pairs.iter().zip(&right_pairs) {
        left_used[l] = true;
        right_used[r] = true;
    }
    // An unmatched allowance could restore a domain the other side removed. Only independent
    // denies may be added. Keep matched denies too: a concurrent shorter allowance must not
    // make a deny lapse to ask early. A matched ask already stays ask after its merged expiry.
    for (used, rule) in left_used
        .iter()
        .zip(&left.rules)
        .chain(right_used.iter().zip(&right.rules))
    {
        if !used && rule.decision() != ConsentDecision::Deny {
            return Err(PolicyError::CasConflict);
        }
        if rule.decision() == ConsentDecision::Deny && !rules.contains(rule) {
            rules.push(rule.clone());
        }
    }
    let mut merged = base.clone();
    merged.version = left.version.max(right.version).saturating_add(1);
    merged.base_version = Some(base.version);
    merged.rules = rules;
    // Overlapping rewrites can make the resulting rule identities ambiguous too. Do not
    // publish a result that cannot be validated or used in another merge from this base.
    validate_narrowing(base, &merged).map_err(|_| PolicyError::CasConflict)?;
    Ok(merged)
}

/// Pair every base rule with its own side rule. Take the preferred candidate as long as the
/// rest can still be paired; only a greedy dead end pays for the coverage lookahead.
fn side_pairing(base: &ConsentManifest, side: &ConsentManifest) -> Option<Vec<usize>> {
    let mut used = vec![false; side.rules.len()];
    let greedy: Vec<Option<usize>> = base
        .rules
        .iter()
        .map(|old| {
            let index = side_rule_index(old, side, &used)?;
            used[index] = true;
            Some(index)
        })
        .collect();
    if greedy.iter().all(Option::is_some) {
        return greedy.into_iter().collect();
    }
    // Rules pair only inside a connected group of candidate pairs, and groups are independent,
    // so the lookahead repairs only groups whose greedy pairing misses a base rule or an allow
    // or ask. Elsewhere the greedy choice is already the lookahead's choice.
    let offset = base.rules.len();
    let mut parent: Vec<usize> = (0..offset + side.rules.len()).collect();
    fn root(parent: &mut [usize], mut node: usize) -> usize {
        while parent[node] != node {
            parent[node] = parent[parent[node]];
            node = parent[node];
        }
        node
    }
    for (o, old) in base.rules.iter().enumerate() {
        for (n, new) in side.rules.iter().enumerate() {
            if narrowing_candidate(old, new) {
                let (a, b) = (root(&mut parent, o), root(&mut parent, offset + n));
                parent[a] = b;
            }
        }
    }
    let group: Vec<usize> = (0..parent.len())
        .map(|node| root(&mut parent, node))
        .collect();
    let mut broken = vec![false; parent.len()];
    for (o, choice) in greedy.iter().enumerate() {
        broken[group[o]] |= choice.is_none();
    }
    for (n, rule) in side.rules.iter().enumerate() {
        broken[group[offset + n]] |= !used[n] && rule.decision() != ConsentDecision::Deny;
    }
    // The lookahead costs about (base rules x side rules)^2 coverage steps per repaired group.
    // Bound the total to one group of 64 rules a side: unrelated rules and complete groups are
    // free, so only crafted or unusually dense dead ends return `cas-conflict`.
    const MAX_LOOKAHEAD_RULES: usize = 64;
    let mut sizes = vec![(0usize, 0usize); parent.len()];
    for node in 0..parent.len() {
        if node < offset {
            sizes[group[node]].0 += 1;
        } else {
            sizes[group[node]].1 += 1;
        }
    }
    let work = (0..parent.len())
        .filter(|&g| broken[g])
        .fold(0usize, |total, g| {
            let pairs = sizes[g].0.saturating_mul(sizes[g].1);
            total.saturating_add(pairs.saturating_mul(pairs))
        });
    if work > (MAX_LOOKAHEAD_RULES * MAX_LOOKAHEAD_RULES).pow(2) {
        return None;
    }
    let mut used = vec![false; side.rules.len()];
    for (o, choice) in greedy.iter().enumerate() {
        if let (false, Some(index)) = (broken[group[o]], choice) {
            used[*index] = true;
        }
    }
    let mut pairs = Vec::with_capacity(base.rules.len());
    for (position, old) in base.rules.iter().enumerate() {
        let g = group[position];
        if !broken[g] {
            pairs.push(greedy[position]?);
            continue;
        }
        let rest: Vec<usize> = (position + 1..offset).filter(|&o| group[o] == g).collect();
        let mut candidates: Vec<usize> = (0..side.rules.len())
            .filter(|&index| !used[index] && narrowing_candidate(old, &side.rules[index]))
            .collect();
        candidates.sort_by_key(|&index| {
            let rule = &side.rules[index];
            (
                rule != old,
                rule.decision() == ConsentDecision::Deny,
                !same_key(rule, old),
            )
        });
        let chosen = candidates.into_iter().find(|&chosen| {
            let free: Vec<usize> = (0..side.rules.len())
                .filter(|&index| index != chosen && !used[index] && group[offset + index] == g)
                .collect();
            let free_non_deny: Vec<usize> = (0..free.len())
                .filter(|&k| side.rules[free[k]].decision() != ConsentDecision::Deny)
                .collect();
            covers(&rest, free.len(), &|o, k| {
                narrowing_candidate(&base.rules[o], &side.rules[free[k]])
            }) && covers(&free_non_deny, rest.len(), &|k, o| {
                narrowing_candidate(&base.rules[rest[o]], &side.rules[free[k]])
            })
        })?;
        used[chosen] = true;
        pairs.push(chosen);
    }
    Some(pairs)
}

fn side_rule_index(old: &ConsentRule, side: &ConsentManifest, used: &[bool]) -> Option<usize> {
    side.rules
        .iter()
        .enumerate()
        .filter(|(index, rule)| !used[*index] && narrowing_candidate(old, rule))
        .min_by_key(|(_, rule)| {
            // Only denies may be added independently; leave them unmatched before an allow
            // or ask that must account for an existing rule. Exact matches still come first.
            (
                *rule != old,
                rule.decision() == ConsentDecision::Deny,
                !same_key(rule, old),
            )
        })
        .map(|(index, _)| index)
}

fn same_key(left: &ConsentRule, right: &ConsentRule) -> bool {
    left.subject() == right.subject()
        && left.action() == right.action()
        && left.scope() == right.scope()
        && left.bridge() == right.bridge()
}

fn narrowing_candidate(old: &ConsentRule, new: &ConsentRule) -> bool {
    if old.action() != new.action()
        || old.bridge() != new.bridge()
        || (new.reveal() && !old.reveal())
    {
        return false;
    }
    let subject_narrow = subject_narrows(old.subject(), new.subject());
    let scope_narrow = scope_narrows(old.scope(), new.scope());
    if !subject_narrow || !scope_narrow {
        return false;
    }
    // A ceiling restricts even a default-allow action. Removing its matching domain would
    // restore the unbounded default outside the new subject or scope.
    if (old.decision() != ConsentDecision::Allow || old.ceiling().is_some())
        && (old.subject() != new.subject() || old.scope() != new.scope())
    {
        return false;
    }
    if decision_rank(new.decision()) < decision_rank(old.decision())
        || ceiling_widens(old.ceiling(), new.ceiling())
        || (old.decision() == ConsentDecision::Allow && expiry_widens(old.expiry(), new.expiry()))
        || (old.decision() != ConsentDecision::Allow && old.expiry() != new.expiry())
        || derivative_widens(old.derivative(), new.derivative())
    {
        return false;
    }
    true
}

fn subject_narrows(old: &ConsentSubject, new: &ConsentSubject) -> bool {
    if old == new {
        return true;
    }
    match old {
        ConsentSubject::Anyone => !matches!(new, ConsentSubject::DirectIntroduction { .. }),
        ConsentSubject::Principal(p) => {
            matches!(new, ConsentSubject::Operation { principal: Some(sender), .. } | ConsentSubject::Secret { principal: Some(sender), .. } if p == sender)
        }
        ConsentSubject::Unknown => matches!(new, ConsentSubject::Unknown),
        _ => false,
    }
}

fn scope_narrows(old: ConsentScope, new: ConsentScope) -> bool {
    match (old, new) {
        (a, b) if a == b => true,
        (ConsentScope::Global, ConsentScope::Space(_) | ConsentScope::Thread(_, _)) => true,
        (ConsentScope::Space(space), ConsentScope::Thread(new_space, _)) => space == new_space,
        _ => false,
    }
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

fn derivative_widens(old: Option<&DerivativePolicy>, new: Option<&DerivativePolicy>) -> bool {
    let Some(old) = old else {
        return false;
    };
    let Some(new) = new else {
        return true;
    };
    derivative_value_widens(old.quote, new.quote)
        || derivative_value_widens(old.cross_post, new.cross_post)
        || derivative_value_widens(old.snapshot, new.snapshot)
        || derivative_value_widens(old.webhook, new.webhook)
        || derivative_value_widens(old.project, new.project)
        || !new.bridge_platforms.is_subset(&old.bridge_platforms)
}

fn derivative_value_widens(old: DerivativeValue, new: DerivativeValue) -> bool {
    new > old
}

fn merge_rule(left: &ConsentRule, right: &ConsentRule) -> Result<ConsentRule, PolicyError> {
    let subject = if subject_narrows(left.subject(), right.subject()) {
        right.subject()
    } else if subject_narrows(right.subject(), left.subject()) {
        left.subject()
    } else {
        return Err(PolicyError::CasConflict);
    };
    let scope = if scope_narrows(left.scope(), right.scope()) {
        right.scope()
    } else if scope_narrows(right.scope(), left.scope()) {
        left.scope()
    } else {
        return Err(PolicyError::CasConflict);
    };
    let decision = if decision_rank(left.decision()) >= decision_rank(right.decision()) {
        left.decision()
    } else {
        right.decision()
    };
    let ceiling = match (left.ceiling(), right.ceiling()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (None, other) | (other, None) => other,
    };
    let expiry = match (left.expiry(), right.expiry()) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (None, other) | (other, None) => other,
    };
    let derivative = merge_derivative(left.derivative(), right.derivative());
    ConsentRule::new(
        subject.clone(),
        left.action(),
        decision,
        ceiling,
        scope,
        expiry,
        left.reveal() && right.reveal(),
        left.bridge().cloned(),
        derivative,
    )
    .map_err(PolicyError::from)
}

fn merge_derivative(
    left: Option<&DerivativePolicy>,
    right: Option<&DerivativePolicy>,
) -> Option<DerivativePolicy> {
    let (Some(left), Some(right)) = (left, right) else {
        return left.or(right).cloned();
    };
    Some(DerivativePolicy {
        quote: left.quote.min(right.quote),
        cross_post: left.cross_post.min(right.cross_post),
        snapshot: left.snapshot.min(right.snapshot),
        webhook: left.webhook.min(right.webhook),
        project: left.project.min(right.project),
        bridge_platforms: left
            .bridge_platforms
            .intersection(&right.bridge_platforms)
            .cloned()
            .collect(),
    })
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
    /// Attachments explicitly allowed, in every thread that `bridge_threads` does not name.
    pub bridge_attachments: BTreeSet<RegistrationId>,
    /// Publication time.
    pub published_at: Timestamp,
    /// The attachments allowed in each thread whose decision differs (PRD §12.9: "per scope and per
    /// attachment"). A thread is listed with its whole set.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bridge_threads: BTreeMap<ThreadId, BTreeSet<RegistrationId>>,
}

impl ConsentProjection {
    /// The attachments allowed in `thread`, or in every thread without a decision of its own.
    pub fn bridges_in(&self, thread: Option<ThreadId>) -> &BTreeSet<RegistrationId> {
        thread
            .and_then(|thread| self.bridge_threads.get(&thread))
            .unwrap_or(&self.bridge_attachments)
    }

    /// Whether any attachment is allowed in any thread.
    pub fn names_a_bridge(&self) -> bool {
        self.bridge_scopes()
            .any(|scope| !self.bridges_in(scope).is_empty())
    }

    /// Whether there is no thread in which this allows an attachment that `other` does not.
    pub fn names_no_bridge_beyond(&self, other: &Self) -> bool {
        self.bridge_scopes()
            .chain(other.bridge_scopes())
            .all(|scope| self.bridges_in(scope).is_subset(other.bridges_in(scope)))
    }

    /// Every scope with a set of its own: the space, and each listed thread.
    pub fn bridge_scopes(&self) -> impl Iterator<Item = Option<ThreadId>> + '_ {
        std::iter::once(None).chain(self.bridge_threads.keys().copied().map(Some))
    }

    /// Allow the attachments `named` gives for the space, and for each of `threads`.
    pub fn name_bridges(
        &mut self,
        threads: impl IntoIterator<Item = ThreadId>,
        named: impl Fn(Option<ThreadId>) -> BTreeSet<RegistrationId>,
    ) {
        let whole = named(None);
        self.bridge_threads = threads
            .into_iter()
            .map(|thread| (thread, named(Some(thread))))
            .filter(|(_, set)| *set != whole)
            .collect();
        self.bridge_attachments = whole;
    }

    /// Take back every attachment that `other` does not allow, thread by thread.
    pub fn keep_bridges_of(&mut self, other: &Self) {
        let held = self.clone();
        let threads = held.bridge_scopes().chain(other.bridge_scopes()).flatten();
        self.name_bridges(threads, |scope| {
            held.bridges_in(scope)
                .intersection(other.bridges_in(scope))
                .copied()
                .collect()
        });
    }

    /// Take back every attachment, everywhere.
    pub fn withdraw_bridges(&mut self) {
        self.bridge_attachments.clear();
        self.bridge_threads.clear();
    }

    /// Whether this decision, which the members took, still counts at `now` (§3.9, §12.9). It counts
    /// from when it was taken. Its date may lie ahead by [`SIGNER_LEAD`](rtk_types::defaults::SIGNER_LEAD),
    /// and the sequencer's clock, by which that was judged, ahead of the reader's by
    /// [`CLOCK_LEAD`](rtk_types::defaults::CLOCK_LEAD).
    pub fn is_fresh(&self, now: Timestamp, freshness: rtk_types::DurationMs) -> bool {
        projection_fresh(self.published_at, now, freshness)
    }
}

fn projection_fresh(
    published: Timestamp,
    now: Timestamp,
    freshness: rtk_types::DurationMs,
) -> bool {
    let latest = now
        .saturating_add(rtk_types::defaults::SIGNER_LEAD)
        .saturating_add(rtk_types::defaults::CLOCK_LEAD);
    published <= latest && now.saturating_since(published) <= freshness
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
        if let Some(old) = self.entries.get(&key) {
            if projection.cg < old.cg || (projection.cg == old.cg && projection != *old) {
                return Err(PolicyError::ProjectionRegressed);
            }
            if projection == *old {
                return Ok(());
            }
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
            .filter(|projection| projection.is_fresh(now, freshness))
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
    evaluate_derivative_export_kind(
        now,
        author,
        space,
        message_policy,
        projection_store,
        DerivativeKind::CrossPost,
        attachment,
        freshness,
    )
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

/// Derivative class at an export boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DerivativeKind {
    Quote,
    CrossPost,
    Snapshot,
    Webhook,
    Project,
    /// To `platform`, from `thread`. Without a thread, the decision for the space counts.
    Bridge {
        platform: String,
        thread: Option<ThreadId>,
    },
}

/// Evaluate a selected derivative class and, for bridges, the target platform.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_derivative_export_kind(
    now: Timestamp,
    author: PrincipalId,
    space: SpaceId,
    message_policy: &DerivativePolicy,
    projection_store: &ProjectionStore,
    kind: DerivativeKind,
    attachment: Option<RegistrationId>,
    freshness: rtk_types::DurationMs,
) -> Result<DerivativeExportDecision, PolicyError> {
    if let DerivativeKind::Bridge { platform, thread } = &kind {
        return BridgeConsent::read(
            projection_store,
            author,
            space,
            message_policy,
            platform,
            *thread,
            attachment,
            freshness,
        )
        .decide(now);
    }
    check_freshness(freshness)?;
    let Some(projection) = projection_store.fresh(author, space, now, freshness) else {
        return Err(PolicyError::PolicyStaleSyncRequired);
    };
    let message_value = match &kind {
        DerivativeKind::Quote => message_policy.quote,
        DerivativeKind::CrossPost => message_policy.cross_post,
        DerivativeKind::Snapshot => message_policy.snapshot,
        DerivativeKind::Webhook => message_policy.webhook,
        DerivativeKind::Project => message_policy.project,
        DerivativeKind::Bridge { .. } => message_policy.cross_post,
    };
    if stricter_derivative(message_value, projection.value) != DerivativeValue::Allow {
        return Ok(DerivativeExportDecision::Denied);
    }
    Ok(DerivativeExportDecision::Allowed)
}

fn check_freshness(freshness: rtk_types::DurationMs) -> Result<(), PolicyError> {
    if rtk_types::Param::ConsentFreshness
        .check(rtk_types::defaults::Value::Duration(freshness))
        .is_err()
    {
        return Err(PolicyError::BoundViolated(
            rtk_types::Param::ConsentFreshness,
        ));
    }
    Ok(())
}

/// Per-attachment and thread opt-in facts (§12.9). Replay needs neither the other
/// attachments in the projection nor any author, thread or platform names.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct BridgeConsent {
    published: Option<Timestamp>,
    freshness: rtk_types::DurationMs,
    cross_post: DerivativeValue,
    platform: bool,
    attachment: bool,
}

impl BridgeConsent {
    #[allow(clippy::too_many_arguments)]
    pub fn read(
        store: &ProjectionStore,
        author: PrincipalId,
        space: SpaceId,
        policy: &DerivativePolicy,
        platform: &str,
        thread: Option<ThreadId>,
        attachment: Option<RegistrationId>,
        freshness: rtk_types::DurationMs,
    ) -> Self {
        let projection = store.entries.get(&(author, space));
        Self {
            published: projection.map(|p| p.published_at),
            freshness,
            cross_post: policy.cross_post,
            platform: policy.bridge_platforms.contains(platform),
            attachment: projection
                .is_some_and(|p| attachment.is_some_and(|id| p.bridges_in(thread).contains(&id))),
        }
    }

    pub fn decide(self, now: Timestamp) -> Result<DerivativeExportDecision, PolicyError> {
        check_freshness(self.freshness)?;
        if !self
            .published
            .is_some_and(|at| projection_fresh(at, now, self.freshness))
        {
            return Err(PolicyError::PolicyStaleSyncRequired);
        }
        // General derivative consent does not grant or deny a bridge. Only
        // an outright message prohibition overrides the two specific opt-ins.
        Ok(if self.cross_post == DerivativeValue::Deny {
            DerivativeExportDecision::Denied
        } else if !self.attachment || !self.platform {
            DerivativeExportDecision::Withheld
        } else {
            DerivativeExportDecision::Allowed
        })
    }
}

/// An in-group derivative may use either `within-space` or `allow`; an export still requires `allow` (§6.6, §8.8, §12.9).
pub fn evaluate_within_space_derivative(
    message: DerivativeValue,
    published: DerivativeValue,
) -> DerivativeExportDecision {
    if stricter_derivative(message, published) == DerivativeValue::Deny {
        DerivativeExportDecision::Denied
    } else {
        DerivativeExportDecision::Allowed
    }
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

/// F3: an agent's bridge opt-in names one attachment, never a whole platform, and ends within 30
/// days.
pub fn agent_opt_in_bounded(target: &BridgeTarget, expiry: Timestamp, now: Timestamp) -> bool {
    !matches!(target, BridgeTarget::Platform { .. })
        && expiry.saturating_since(now) <= rtk_types::DurationMs::from_days(30)
}

/// Validate a controller-signed bridge opt-in against the F3 product floor.
pub fn validate_agent_bridge_opt_in(
    target: &BridgeTarget,
    expiry: Timestamp,
    now: Timestamp,
    separation: ControllerSeparation,
    ceremony_completed: bool,
) -> Result<(), PolicyError> {
    if !agent_opt_in_bounded(target, expiry, now) {
        return Err(PolicyError::PolicyDenied);
    }
    if separation > ControllerSeparation::Cc2 {
        return Err(PolicyError::SeparationRequired);
    }
    if !ceremony_completed {
        return Err(PolicyError::CeremonyRequired {
            proposal: crate::authority::proposal_id(
                format!("bridge-opt-in:{target:?}:{}", expiry.as_millis()).as_bytes(),
            ),
        });
    }
    Ok(())
}

/// The only replacement the organization can issue automatically (§25 F3). A bridge
/// opt-in stays at its original end and requires its own ceremony to extend.
pub fn org_reissue(
    manifest: &ConsentManifest,
    base_version: u64,
    at: Timestamp,
    reviewed_at: Timestamp,
) -> Result<rtk_proto::ControllerStatement, PolicyError> {
    if base_version < manifest.version {
        return Err(PolicyError::PolicyDenied);
    }
    let mut next = manifest.clone();
    next.base_version = Some(base_version);
    next.version = base_version
        .checked_add(1)
        .ok_or(PolicyError::PolicyDenied)?;
    next.issued_at = at;
    let mut any = false;
    for rule in &mut next.rules {
        if rule.decision() == ConsentDecision::Allow && rule.bridge().is_none() {
            *rule = renew_allow_rule(rule, at, reviewed_at)?;
            any = true;
        }
    }
    if !any {
        return Err(PolicyError::PolicyDenied);
    }
    Ok(rtk_proto::ControllerStatement {
        principal: manifest.principal,
        signed_at: at,
        body: rtk_proto::ControllerStatementBody::ConsentReplace(next),
    })
}

fn closes_introductions(rule: &ConsentRule) -> bool {
    rule.action() == ConsentAction::Contact
        && *rule.subject() == ConsentSubject::Anyone
        && rule.scope() == ConsentScope::Global
        && rule.decision() == ConsentDecision::Deny
}

#[cfg(test)]
mod coverage_tests {
    use super::covers;
    use std::cell::Cell;

    #[test]
    fn dense_2000_rule_coverage_bounds_candidate_evaluations() {
        let count = 2_000;
        let left: Vec<usize> = (0..count).collect();
        let evaluations = Cell::new(0);
        assert!(covers(&left, count, &|old, new| {
            evaluations.set(evaluations.get() + 1);
            assert!(
                evaluations.get() <= count * count,
                "coverage must evaluate each candidate at most once"
            );
            // The public regression's staircase: descending base expiries, ascending
            // principal-specific replacements. Repeated augmenting searches are cubic.
            old + new < count
        }));
    }
}
