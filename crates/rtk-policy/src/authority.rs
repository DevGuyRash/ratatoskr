use crate::consent::ConsentResult;
use crate::error::PolicyError;
use crate::operation::MAX_OPERATION_ARGS;
use crate::operation::OperationDescriptor;
use crate::token::TokenVerification;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{
    ControllerSeparation, EffectClass, EnforcementClass, Generation, Outcome, PrincipalId, SpaceId,
    ThreadId, Timestamp, WakeLevel,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

/// Domain-separated role-document statement class.
pub const ROLE_DOCUMENT: StatementClass =
    StatementClass::new("ratatoskr.role-document", KeyClass::Controller);

/// A single right in the open policy vocabulary (`send`, `spend:<ledger>`, ...).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Right(String);

impl Right {
    /// Construct a validated right. Rights are ASCII namespaced strings and are deliberately
    /// opaque to this crate so extensions can add rights without editing a central enum.
    pub fn new(value: impl Into<String>) -> Result<Self, PolicyError> {
        let value = value.into();
        let valid = !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'.' | b'*')
            });
        if valid {
            Ok(Self(value))
        } else {
            Err(PolicyError::Malformed)
        }
    }

    /// The canonical right string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this granted right covers a required vocabulary entry, including a parameterized
    /// namespace such as `spend:<ledger>` or `webhook:register:<kind>`.
    pub fn covers(&self, required: &Right) -> bool {
        if self == required {
            return true;
        }
        let granted = self.as_str();
        let required = required.as_str();
        (granted == "spend" && required.starts_with("spend:") && !required.ends_with(":*"))
            || granted
                .strip_suffix(":*")
                .is_some_and(|prefix| required.starts_with(&format!("{prefix}:")))
            || (!required.ends_with(":*") && granted.starts_with(&format!("{required}:")))
    }
}

impl fmt::Display for Right {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Right {
    type Err = PolicyError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<String> for Right {
    type Error = PolicyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl Right {
    pub(crate) fn literal(value: &str) -> Self {
        debug_assert!(Self::new(value).is_ok());
        Self(value.to_owned())
    }
}

impl From<Right> for String {
    fn from(value: Right) -> Self {
        value.0
    }
}

/// A versioned, signed role document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDocument {
    /// Stable role name within its space or authority.
    pub role_id: String,
    /// Monotone role version.
    pub version: u64,
    /// Rights granted by this version.
    pub rights: BTreeSet<Right>,
    /// Restrictions inherited by holders of this role.
    pub constraints: BTreeSet<Constraint>,
    /// Space scope, when the role is space-local.
    pub space: Option<SpaceId>,
    /// Authority generation that issued this document.
    pub authority_generation: Generation,
    /// The editor/issuer recorded for auditability.
    pub issuer: Option<PrincipalId>,
    /// Organization that issued a foreign role binding, when applicable.
    #[serde(default)]
    pub issuer_org: Option<rtk_types::OrgId>,
    /// Human-readable reason is mandatory for an edit; the document carries it for explain.
    pub reason: String,
    /// Domain-separated signature bytes. The authority service supplies the verifying key.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl RoleDocument {
    /// Build an unsigned document. `sign_role` is used by the authority after recording the
    /// editor and reason.
    #[allow(clippy::too_many_arguments)]
    pub fn unsigned(
        role_id: impl Into<String>,
        version: u64,
        rights: BTreeSet<Right>,
        constraints: BTreeSet<Constraint>,
        space: Option<SpaceId>,
        authority_generation: Generation,
        issuer: Option<PrincipalId>,
        reason: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let role_id = role_id.into();
        let reason = reason.into();
        if role_id.is_empty() || role_id.len() > 128 || reason.trim().is_empty() {
            return Err(PolicyError::Malformed);
        }
        Ok(Self {
            role_id,
            version,
            rights,
            constraints,
            space,
            authority_generation,
            issuer,
            issuer_org: None,
            reason,
            signature: Vec::new(),
        })
    }

    /// A role grants a right only if the current version carries it.
    pub fn has_right(&self, right: &Right) -> bool {
        self.rights.contains(right)
    }

    /// Whether this role is foreign to the named organization and therefore requires an explicit
    /// scope constraint before it can be delegated.
    pub fn is_foreign_to(&self, local_org: rtk_types::OrgId) -> bool {
        self.issuer_org.is_some_and(|issuer| issuer != local_org)
    }

    /// Foreign roles may only cross an organization boundary with a concrete scope constraint.
    pub fn permits_foreign_delegation(
        &self,
        local_org: rtk_types::OrgId,
        constraints: &BTreeSet<Constraint>,
    ) -> bool {
        !self.is_foreign_to(local_org)
            || constraints.iter().any(|constraint| {
                matches!(
                    constraint,
                    Constraint::Space(_)
                        | Constraint::Thread(_, _)
                        | Constraint::Operation(_)
                        | Constraint::Target(_)
                )
            })
    }

    /// Whether this version is signed.
    pub fn is_signed(&self) -> bool {
        !self.signature.is_empty()
    }

    /// Sign this role document with a controller key. The signature covers the document with its
    /// signature field empty, so changing any policy field invalidates it.
    pub fn sign(mut self, key: &SigningKey) -> Result<Self, PolicyError> {
        self.signature.clear();
        let signature = key
            .sign(ROLE_DOCUMENT, &self)
            .map_err(|_| PolicyError::SignatureInvalid)?;
        self.signature = signature.to_bytes().to_vec();
        Ok(self)
    }

    /// Verify the role-document signature under the expected controller key.
    pub fn verify(&self, key: &VerifyingKey) -> Result<(), PolicyError> {
        let bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| PolicyError::SignatureInvalid)?;
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        key.verify(ROLE_DOCUMENT, &unsigned, &Signature::from_bytes(&bytes))
            .map_err(|_| PolicyError::SignatureInvalid)
    }
}

/// A monotone inherited constraint. Constraints are represented as data so they can be shown in
/// a briefing and checked again at every boundary.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Constraint {
    /// Restrict to one space.
    Space(SpaceId),
    /// Restrict to one thread.
    Thread(SpaceId, ThreadId),
    /// Restrict to one operation.
    Operation(String),
    /// Restrict to one target principal.
    Target(PrincipalId),
    /// Restrict the highest permitted wake level.
    WakeCeiling(WakeLevel),
    /// Limit requests in an externally maintained window; the boundary supplies its counter.
    RateLimit {
        maximum: u64,
        window: rtk_types::DurationMs,
    },
    /// Require a minimum enforcement class.
    MinimumEnforcement(EnforcementClass),
    /// Require separated controller material.
    MinimumControllerSeparation(ControllerSeparation),
    /// Do not permit external effects.
    NoExternalEffects,
    /// A free-form, signed restriction for a future registry operation.
    Named(String),
    /// Role-only restriction on wake grants, independent of delivery (§11.3).
    WakeTargets(BTreeSet<PrincipalId>),
    /// Maximum grants per holder in one minute (§11.5).
    WakeBudget(u32),
    /// A signed sender limit with its own counting interval (§11.3).
    WakeBudgetOver {
        maximum: u32,
        window: rtk_types::DurationMs,
    },
}

/// Constraints accumulated over a delegation chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InheritedConstraints {
    constraints: BTreeSet<Constraint>,
}

impl InheritedConstraints {
    /// Construct from a set of constraints.
    pub fn new(constraints: BTreeSet<Constraint>) -> Self {
        Self { constraints }
    }

    /// The accumulated set; callers cannot remove an inherited item in place.
    pub fn as_set(&self) -> &BTreeSet<Constraint> {
        &self.constraints
    }

    /// Add an attenuation. Existing constraints remain present.
    pub fn attenuate(&self, additional: impl IntoIterator<Item = Constraint>) -> Self {
        let mut constraints = self.constraints.clone();
        constraints.extend(additional);
        Self { constraints }
    }

    /// Check whether an operation is inside every inherited constraint.
    pub fn permits(
        &self,
        operation: &OperationRequest,
        member: Option<&MemberDeclaration>,
        effect_class: EffectClass,
    ) -> bool {
        self.constraints.iter().all(|constraint| match constraint {
            Constraint::Space(space) => operation.space == Some(*space),
            Constraint::Thread(space, thread) => {
                operation.space == Some(*space) && operation.thread == Some(*thread)
            }
            Constraint::Operation(op) => operation.op == *op,
            Constraint::Target(target) => operation.target == Some(*target),
            Constraint::WakeCeiling(ceiling) => operation.wake_requested <= *ceiling,
            Constraint::MinimumEnforcement(minimum) => {
                member.map(|m| m.enforcement >= *minimum).unwrap_or(false)
            }
            Constraint::MinimumControllerSeparation(minimum) => member
                .map(|m| m.controller_separation <= *minimum)
                .unwrap_or(false),
            Constraint::RateLimit { maximum, window } => {
                operation.rate_usage.is_some_and(|(observed_window, used)| {
                    observed_window == *window && used < *maximum
                })
            }
            Constraint::NoExternalEffects => effect_class == EffectClass::E1,
            // A free-form constraint has no policy handler in this crate. Unknown constraints
            // therefore deny until a named operation-specific handler is added at the boundary.
            Constraint::Named(_)
            | Constraint::WakeTargets(_)
            | Constraint::WakeBudget(_)
            | Constraint::WakeBudgetOver { .. } => false,
        })
    }

    /// Check only constraints that can be evaluated without a member declaration.
    pub fn permits_without_member(
        &self,
        operation: &OperationRequest,
        effect_class: EffectClass,
    ) -> bool {
        self.constraints
            .iter()
            .filter(|constraint| {
                !matches!(
                    constraint,
                    Constraint::MinimumEnforcement(_) | Constraint::MinimumControllerSeparation(_)
                )
            })
            .all(|constraint| match constraint {
                Constraint::Space(space) => operation.space == Some(*space),
                Constraint::Thread(space, thread) => {
                    operation.space == Some(*space) && operation.thread == Some(*thread)
                }
                Constraint::Operation(op) => operation.op == *op,
                Constraint::Target(target) => operation.target == Some(*target),
                Constraint::WakeCeiling(ceiling) => operation.wake_requested <= *ceiling,
                Constraint::RateLimit { maximum, window } => {
                    operation.rate_usage.is_some_and(|(observed_window, used)| {
                        observed_window == *window && used < *maximum
                    })
                }
                Constraint::NoExternalEffects => effect_class == EffectClass::E1,
                Constraint::MinimumEnforcement(_) | Constraint::MinimumControllerSeparation(_) => {
                    true
                }
                Constraint::Named(_)
                | Constraint::WakeTargets(_)
                | Constraint::WakeBudget(_)
                | Constraint::WakeBudgetOver { .. } => false,
            })
    }
}

/// A grant that authorizes one right for one target until an expiry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedGrant {
    /// The grantee.
    pub grantee: PrincipalId,
    /// Exactly one right.
    pub right: Right,
    /// Scope of the grant.
    pub target: GrantTarget,
    /// Issuance time.
    pub issued_at: Timestamp,
    /// Expiry, required for all grants.
    pub expiry: Timestamp,
    /// Authority generation at issuance.
    pub authority_generation: Generation,
}

impl rtk_proto::Statement for ScopedGrant {
    fn statement_class(&self) -> StatementClass {
        StatementClass::new("ratatoskr.template.apply/1", KeyClass::OrgRoot)
    }
}

impl ScopedGrant {
    /// Construct a grant after enforcing its lifetime bound.
    pub fn new(
        registry: &crate::operation::OperationRegistry,
        grantee: PrincipalId,
        right: Right,
        target: GrantTarget,
        issued_at: Timestamp,
        expiry: Timestamp,
        authority_generation: Generation,
    ) -> Result<Self, PolicyError> {
        let grant = Self {
            grantee,
            right,
            target,
            issued_at,
            expiry,
            authority_generation,
        };
        grant.validate_lifetime(registry)?;
        Ok(grant)
    }

    fn validate_lifetime(
        &self,
        registry: &crate::operation::OperationRegistry,
    ) -> Result<(), PolicyError> {
        if self.expiry < self.issued_at {
            return Err(PolicyError::PolicyDenied);
        }
        let sensitive = registry.right_requires_sensitive_lifetime(&self.right);
        let max = if sensitive {
            rtk_types::defaults::CAPABILITY_TOKEN_LIFETIME
        } else {
            rtk_types::DurationMs::from_hours(24)
        };
        if self.expiry.saturating_since(self.issued_at) > max {
            return Err(PolicyError::BoundViolated(if sensitive {
                rtk_types::Param::CapabilityTokenLifetimeSensitive
            } else {
                rtk_types::Param::CapabilityTokenLifetime
            }));
        }
        Ok(())
    }

    /// Whether this grant covers a request at `now`.
    pub fn permits(
        &self,
        registry: &crate::operation::OperationRegistry,
        now: Timestamp,
        principal: PrincipalId,
        operation: &OperationRequest,
    ) -> bool {
        self.active_for(registry, now, principal) && self.target.matches(operation)
    }

    pub(crate) fn active_for(
        &self,
        registry: &crate::OperationRegistry,
        now: Timestamp,
        principal: PrincipalId,
    ) -> bool {
        self.validate_lifetime(registry).is_ok()
            && self.grantee == principal
            && !self.issued_at.is_ahead_of(now)
            && now <= self.expiry
    }
}

/// The target part of a scoped grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantTarget {
    /// Applying templates before the space exists (§6.15). Never a right within a space.
    TemplatePublisher {
        issuer: rtk_types::OrgId,
        publisher: rtk_types::OrgId,
    },
    /// One space.
    Space(SpaceId),
    /// One thread in one space.
    Thread(SpaceId, ThreadId),
    /// One operation in one space.
    Operation { space: SpaceId, op: String },
    /// One operation and thread.
    OperationThread {
        space: SpaceId,
        thread: ThreadId,
        op: String,
    },
}

impl GrantTarget {
    pub fn matches(&self, operation: &OperationRequest) -> bool {
        match self {
            Self::TemplatePublisher { .. } => false,
            Self::Space(space) => operation.space == Some(*space),
            Self::Thread(space, thread) => {
                operation.space == Some(*space) && operation.thread == Some(*thread)
            }
            Self::Operation { space, op } => operation.space == Some(*space) && operation.op == *op,
            Self::OperationThread { space, thread, op } => {
                operation.space == Some(*space)
                    && operation.thread == Some(*thread)
                    && operation.op == *op
            }
        }
    }
}

/// The three read-grant forms in §12.4.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReadGrant {
    /// Scoped plaintext passed over a delegate IPC channel.
    Delegate { target: GrantTarget },
    /// Separately keyed projection selected by a declassification authority.
    Projection {
        space: SpaceId,
        thread: Option<ThreadId>,
    },
    /// Full MLS membership; threads do not narrow the read boundary.
    FullMembership { space: SpaceId },
}

impl ReadGrant {
    /// Whether this grant form covers the requested read scope.
    pub fn permits(&self, operation: &OperationRequest) -> bool {
        match self {
            Self::Delegate { target } => target.matches(operation),
            Self::Projection { space, thread } => {
                operation.space == Some(*space)
                    && thread.is_none_or(|expected| operation.thread == Some(expected))
            }
            Self::FullMembership { space } => operation.space == Some(*space),
        }
    }
}

/// A delegate's declaration and lifecycle state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegate {
    /// Delegated principal.
    pub principal: PrincipalId,
    /// Parent principal.
    pub parent: PrincipalId,
    /// What the environment actually enforces.
    pub class: rtk_types::DelegateClass,
    /// Delegated token revocation identifiers.
    pub token_ids: Vec<Vec<u8>>,
    /// Whether its IPC handle remains live.
    pub active: bool,
}

impl Delegate {
    /// Teardown is a pure state transition; the driver closes the socket and publishes revocation
    /// events after receiving this decision.
    pub fn teardown(&mut self) -> Vec<Vec<u8>> {
        self.active = false;
        std::mem::take(&mut self.token_ids)
    }
}

/// A member's independently reported enforcement properties.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberDeclaration {
    /// Endpoint enforcement.
    pub enforcement: EnforcementClass,
    /// Custodian separation.
    pub custodian: rtk_types::CustodianClass,
    /// Controller separation.
    pub controller_separation: ControllerSeparation,
    /// Wake tier.
    pub wake_tier: rtk_types::WakeTier,
    /// X1 paths outside the gate.
    pub unmediated_paths: BTreeSet<String>,
}

/// Space-level minimum enforcement requirements per right.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceMinimums {
    requirements: BTreeMap<Right, EnforcementClass>,
}

impl SpaceMinimums {
    /// Set a minimum class for a right.
    pub fn require(&mut self, right: Right, class: EnforcementClass) {
        self.requirements
            .entry(right)
            .and_modify(|old| {
                if class > *old {
                    *old = class;
                }
            })
            .or_insert(class);
    }

    /// Each right with a minimum, and that class.
    pub fn requirements(&self) -> impl Iterator<Item = (&Right, EnforcementClass)> {
        self.requirements
            .iter()
            .map(|(right, class)| (right, *class))
    }

    /// Check a declaration against all requirements it tries to exercise.
    pub fn permits(&self, rights: &BTreeSet<Right>, member: &MemberDeclaration) -> bool {
        rights.iter().all(|right| {
            self.requirements.iter().all(|(restricted, minimum)| {
                !(restricted.covers(right) || right.covers(restricted))
                    || member.enforcement >= *minimum
            })
        })
    }

    /// Read-only requirements.
    pub fn as_map(&self) -> &BTreeMap<Right, EnforcementClass> {
        &self.requirements
    }
}

/// Mandatory restrictions outside consent (role tightening, space policy, org policy, andon).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MandatoryRestrictions {
    /// Rights explicitly removed at the current boundary.
    pub denied_rights: BTreeSet<Right>,
    /// Operations explicitly denied by the current policy generation.
    pub denied_operations: BTreeSet<String>,
    /// Andon pauses dispatch and/or stops execution.
    pub pause_dispatch: bool,
    /// A stop-execution andon is a mandatory restriction for every effect.
    pub stop_execution: bool,
    /// Current authority generation.
    pub authority_generation: Generation,
}

impl MandatoryRestrictions {
    /// Whether these restrictions stop `op` whatever rights it needs: an andon in force, or the
    /// operation denied by name.
    pub fn stops(&self, op: &str) -> bool {
        self.pause_dispatch || self.stop_execution || self.denied_operations.contains(op)
    }

    /// Whether `right` overlaps one denied here: neither it nor a part of it is left to use or
    /// to confer.
    pub fn denies(&self, right: &Right) -> bool {
        self.denied_rights
            .iter()
            .any(|denied| denied.covers(right) || right.covers(denied))
    }

    fn permits(&self, operation: &OperationRequest, required: &BTreeSet<Right>) -> bool {
        !self.stops(&operation.op) && !required.iter().any(|right| self.denies(right))
    }
}

/// A request as seen by the pure authority evaluator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    /// Registry operation name.
    pub op: String,
    /// Canonical argument bytes, decoded and schema-validated by the owning API before evaluation.
    #[serde(with = "serde_bytes")]
    pub args: Vec<u8>,
    /// Optional target principal.
    pub target: Option<PrincipalId>,
    /// Space scope.
    pub space: Option<SpaceId>,
    /// Thread scope.
    pub thread: Option<ThreadId>,
    /// Requested wake level.
    pub wake_requested: WakeLevel,
    /// Window and count observed atomically at the boundary, before admitting this request.
    /// The broker owns counter storage and must include every prior admitted request.
    pub rate_usage: Option<(rtk_types::DurationMs, u64)>,
    /// Budget name, when the operation spends.
    pub budget: Option<String>,
}

impl OperationRequest {
    /// Bind the parameterized spend right to the ledger named by this request.
    pub(crate) fn required_rights(
        &self,
        descriptor: &OperationDescriptor,
    ) -> Result<BTreeSet<Right>, PolicyError> {
        descriptor
            .required_rights
            .iter()
            .map(|right| {
                if right.as_str() == "spend"
                    && let Some(budget) = &self.budget
                {
                    Right::new(format!("spend:{budget}"))
                } else {
                    Ok(right.clone())
                }
            })
            .collect()
    }

    /// Minimal request for tests and callers that have already looked up a descriptor.
    pub fn new(op: impl Into<String>, args: Vec<u8>) -> Self {
        Self {
            op: op.into(),
            args,
            target: None,
            space: None,
            thread: None,
            wake_requested: WakeLevel::None,
            rate_usage: None,
            budget: None,
        }
    }
}

/// Where a controllable authority check occurs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Boundary {
    Dispatch,
    Injection,
    ToolCall,
    SecretUse,
    AttemptJournal,
    BudgetReservation,
    ExternalCall,
    EgressDelivery,
}

/// The six conjuncts in §12.1, retained in the result for explain and harness checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthorityConjunct {
    TokenOrGrantScope,
    DelegationConstraints,
    MandatoryRestrictions,
    NotRevoked,
    OperationScope,
    RecipientConsent,
}

/// A pure input snapshot for `effective_authority`.
#[derive(Clone, Debug)]
pub struct AuthorityInput<'a> {
    /// Registry governing token and grant rights at this boundary.
    pub registry: &'a crate::operation::OperationRegistry,
    /// Principal performing the operation.
    pub principal: PrincipalId,
    /// Request.
    pub operation: &'a OperationRequest,
    /// Rights from current role versions.
    pub role_rights: &'a BTreeSet<Right>,
    /// Scoped grants held by the principal.
    pub grants: &'a [ScopedGrant],
    /// Verified token, if a token was presented.
    pub token: Option<&'a TokenVerification>,
    /// Delegation constraints accumulated along the chain.
    pub inherited: &'a InheritedConstraints,
    /// Current mandatory restrictions.
    pub restrictions: &'a MandatoryRestrictions,
    /// Current member declaration for class floors.
    pub member: Option<&'a MemberDeclaration>,
    /// Space minimum class requirements.
    pub space_minimums: Option<&'a SpaceMinimums>,
    /// Recipient consent, when this action is directed at a principal.
    pub consent: Option<&'a ConsentResult>,
    /// Current revocation result for principal, device, token and ancestors.
    pub revoked: bool,
    /// Boundary being checked.
    pub boundary: Boundary,
    /// Injected decision time.
    pub now: Timestamp,
}

/// Result of an authority evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationDecision {
    /// Whether the action can proceed.
    pub allowed: bool,
    /// The first failed conjunct, if any.
    pub denied_by: Option<AuthorityConjunct>,
    /// Shared typed outcome.
    pub outcome: Option<Outcome>,
    /// Which boundary was checked.
    pub boundary: Boundary,
}

impl AuthorizationDecision {
    fn allow(boundary: Boundary) -> Self {
        Self {
            allowed: true,
            denied_by: None,
            outcome: None,
            boundary,
        }
    }

    fn deny(boundary: Boundary, conjunct: AuthorityConjunct, outcome: Outcome) -> Self {
        Self {
            allowed: false,
            denied_by: Some(conjunct),
            outcome: Some(outcome),
            boundary,
        }
    }

    /// Combine broker and endpoint decisions. A denial or stale input always wins over allow.
    pub fn stricter(left: Self, right: Self) -> Self {
        if !left.allowed {
            left
        } else if !right.allowed {
            right
        } else {
            left
        }
    }
}

/// Check only the sender's part of a typed request (§6.4 step 4). The target still
/// scopes the token, grants and restrictions. Success permits proceeding to the
/// recipient's consent check (step 5), never dispatch or execution on its own.
pub fn check_request_sender(input: &AuthorityInput<'_>) -> Result<(), Outcome> {
    sender_scope(input)
        .map(|_| ())
        .map_err(|denial| denial.outcome.unwrap_or(Outcome::PolicyDenied))
}

fn sender_scope(input: &AuthorityInput<'_>) -> Result<OperationDescriptor, AuthorizationDecision> {
    let descriptor = input.registry.resolve(&input.operation.op);
    let Ok(required) = input.operation.required_rights(&descriptor) else {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::PolicyDenied,
        ));
    };
    let granted: BTreeSet<Right> = match input.token {
        Some(token) => token.rights.clone(),
        None if required.iter().all(|right| {
            input
                .role_rights
                .iter()
                .any(|granted| granted.covers(right))
        }) =>
        {
            input.role_rights.clone()
        }
        None => input
            .grants
            .iter()
            .filter(|grant| {
                grant.permits(input.registry, input.now, input.principal, input.operation)
            })
            .map(|grant| grant.right.clone())
            .collect(),
    };
    let token_or_grant = required
        .iter()
        .all(|right| granted.iter().any(|granted| granted.covers(right)))
        && input.token.is_none_or(|token| {
            token.issued_at <= input.now
                && input.now <= token.expires
                && token.scopes_operation(input.operation)
        });
    if !token_or_grant {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::TokenOrGrantScope,
            Outcome::PolicyDenied,
        ));
    }

    // Restrictions apply to the authority actually exercised, including its parameters, not
    // just the descriptor's bare vocabulary entry (for example spend:ci versus spend).
    let exercised: BTreeSet<Right> = granted
        .iter()
        .flat_map(|granted| {
            required
                .iter()
                .filter(move |required| granted.covers(required))
                .map(move |required| {
                    if granted
                        .as_str()
                        .strip_prefix(required.as_str())
                        .is_some_and(|suffix| suffix.starts_with(':'))
                    {
                        granted.clone()
                    } else {
                        required.clone()
                    }
                })
        })
        .collect();
    let inherited = input.inherited.attenuate(
        input
            .token
            .into_iter()
            .flat_map(|token| token.constraints.iter().cloned()),
    );
    if !inherited.permits(input.operation, input.member, descriptor.effect_class) {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::DelegationConstraints,
            Outcome::PolicyDenied,
        ));
    }

    if !input.restrictions.permits(input.operation, &exercised) {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::MandatoryRestrictions,
            Outcome::PolicyDenied,
        ));
    }

    if input.revoked {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::NotRevoked,
            Outcome::PolicyDenied,
        ));
    }

    if input.operation.args.len() > MAX_OPERATION_ARGS {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::PolicyDenied,
        ));
    }
    if descriptor.op_class == rtk_types::OpClass::Spend && input.operation.budget.is_none() {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::BudgetUnboundable,
        ));
    }

    if let Some(minimums) = input.space_minimums {
        let member = input.member.cloned().unwrap_or_default();
        if !minimums.permits(&exercised, &member) {
            return Err(AuthorizationDecision::deny(
                input.boundary,
                AuthorityConjunct::OperationScope,
                Outcome::PolicyDenied,
            ));
        }
    }

    if let Some(token) = input.token
        && !token.scopes_operation(input.operation)
    {
        return Err(AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::PolicyDenied,
        ));
    }

    Ok(descriptor)
}

/// Compute effective authority as the intersection of exactly six terms.
pub fn effective_authority(input: &AuthorityInput<'_>) -> AuthorizationDecision {
    let descriptor = match sender_scope(input) {
        Ok(descriptor) => descriptor,
        Err(denial) => return denial,
    };
    if input.operation.target.is_some() && input.consent.is_none() && !descriptor.consent_exempt {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::RecipientConsent,
            Outcome::Unknown,
        );
    }

    if let Some(consent) = input.consent
        && !descriptor.consent_exempt
    {
        match consent {
            ConsentResult::Allow { .. } => {}
            ConsentResult::Ask => {
                return AuthorizationDecision::deny(
                    input.boundary,
                    AuthorityConjunct::RecipientConsent,
                    Outcome::DeclinedByRecipientPolicy,
                );
            }
            ConsentResult::Deny { .. } => {
                return AuthorizationDecision::deny(
                    input.boundary,
                    AuthorityConjunct::RecipientConsent,
                    Outcome::DeclinedByRecipientPolicy,
                );
            }
            ConsentResult::Unknown => {
                return AuthorizationDecision::deny(
                    input.boundary,
                    AuthorityConjunct::RecipientConsent,
                    Outcome::Unknown,
                );
            }
        }
    }

    AuthorizationDecision::allow(input.boundary)
}

/// A safe default member declaration used when no class floor is configured. It is intentionally
/// X0/SC-3/CC-3, so a caller must provide a declaration to earn a stronger guarantee.
impl Default for MemberDeclaration {
    fn default() -> Self {
        Self {
            enforcement: EnforcementClass::X0,
            custodian: rtk_types::CustodianClass::Sc3,
            controller_separation: ControllerSeparation::Cc3,
            wake_tier: rtk_types::WakeTier::E,
            unmediated_paths: BTreeSet::new(),
        }
    }
}

/// A digest suitable for a ceremony proposal ID. It is deterministic and contains no secret
/// material beyond the canonical decision bytes supplied by the caller.
pub fn proposal_digest(decision_bytes: &[u8]) -> [u8; 32] {
    rtk_proto::tagged_digest(
        "ratatoskr.ceremony.proposal",
        &serde_bytes::Bytes::new(decision_bytes),
    )
    .unwrap_or([0; 32])
}

/// Convert the first 16 bytes of a decision digest into the shared proposal ID type.
pub fn proposal_id(decision_bytes: &[u8]) -> rtk_types::ProposalId {
    let digest = proposal_digest(decision_bytes);
    rtk_types::ProposalId::from_bytes(digest[..16].try_into().unwrap_or([0; 16]))
}
