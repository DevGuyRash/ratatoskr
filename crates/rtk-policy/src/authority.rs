use crate::consent::ConsentResult;
use crate::error::PolicyError;
use crate::operation::OperationDescriptor;
use crate::token::TokenVerification;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey, sha256};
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
#[serde(transparent)]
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

    /// Whether this right starts an effect or handles a secret and therefore has the one-hour
    /// capability-token lifetime bound.
    pub fn requires_sensitive_token_lifetime(&self) -> bool {
        let value = self.as_str();
        value.starts_with("spend")
            || value.starts_with("secret")
            || value.starts_with("relay")
            || value.starts_with("declassify")
            || value.starts_with("admit")
            || value.starts_with("invite")
            || value.starts_with("bridge:attach")
            || value.starts_with("webhook:register")
            || value.starts_with("effect:e2")
            || value.starts_with("effect:e3")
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

impl From<&str> for Right {
    fn from(value: &str) -> Self {
        // Core call sites use validated literals. Keeping this conversion infallible avoids a
        // panic when an extension operation name came from an untrusted frame; the registry's
        // fallible validation remains the authority boundary.
        Self(value.to_owned())
    }
}

impl From<String> for Right {
    fn from(value: String) -> Self {
        Self(value)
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
            reason,
            signature: Vec::new(),
        })
    }

    /// A role grants a right only if the current version carries it.
    pub fn has_right(&self, right: &Right) -> bool {
        self.rights.contains(right)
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
    /// Require a minimum enforcement class.
    MinimumEnforcement(EnforcementClass),
    /// Require separated controller material.
    MinimumControllerSeparation(ControllerSeparation),
    /// Do not permit external effects.
    NoExternalEffects,
    /// A free-form, signed restriction for a future registry operation.
    Named(String),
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
            Constraint::NoExternalEffects => operation.effect_class == EffectClass::E1,
            Constraint::Named(_) => true,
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

impl ScopedGrant {
    /// Whether this grant covers a request at `now`.
    pub fn permits(
        &self,
        now: Timestamp,
        principal: PrincipalId,
        operation: &OperationRequest,
    ) -> bool {
        self.grantee == principal && now <= self.expiry && self.target.matches(operation)
    }
}

/// The target part of a scoped grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantTarget {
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
    fn matches(&self, operation: &OperationRequest) -> bool {
        match self {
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
    pub fn teardown(&mut self) {
        self.active = false;
        self.token_ids.clear();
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

    /// Check a declaration against all requirements it tries to exercise.
    pub fn permits(&self, rights: &BTreeSet<Right>, member: &MemberDeclaration) -> bool {
        rights.iter().all(|right| {
            self.requirements
                .get(right)
                .map(|minimum| member.enforcement >= *minimum)
                .unwrap_or(true)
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
    fn permits(&self, operation: &OperationRequest, required: &BTreeSet<Right>) -> bool {
        !self.pause_dispatch
            && !self.stop_execution
            && !self.denied_operations.contains(&operation.op)
            && required
                .iter()
                .all(|right| !self.denied_rights.contains(right))
    }
}

/// A request as seen by the pure authority evaluator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRequest {
    /// Registry operation name.
    pub op: String,
    /// Canonical argument bytes (the registry validates them before authority evaluation).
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
    /// Effect class of the operation.
    pub effect_class: EffectClass,
    /// Budget name, when the operation spends.
    pub budget: Option<String>,
}

impl OperationRequest {
    /// Minimal request for tests and callers that have already looked up a descriptor.
    pub fn new(op: impl Into<String>, args: Vec<u8>) -> Self {
        Self {
            op: op.into(),
            args,
            target: None,
            space: None,
            thread: None,
            wake_requested: WakeLevel::None,
            effect_class: EffectClass::E1,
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
    /// Principal performing the operation.
    pub principal: PrincipalId,
    /// Request.
    pub operation: &'a OperationRequest,
    /// Descriptor selected from the registry.
    pub descriptor: &'a OperationDescriptor,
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
    /// Snapshot generation carried by the request.
    pub policy_generation: Generation,
    /// Generation currently required by the authority snapshot.
    pub current_policy_generation: Generation,
    /// Boundary being checked.
    pub boundary: Boundary,
    /// Injected decision time.
    pub now: Timestamp,
}

/// Result of an authority evaluation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
}

/// Compute effective authority as the intersection of exactly six terms.
pub fn effective_authority(input: &AuthorityInput<'_>) -> AuthorizationDecision {
    let required = &input.descriptor.required_rights;
    let token_or_grant = input
        .token
        .map(|token| token.allows_all(required, input.operation))
        .unwrap_or(false)
        || required
            .iter()
            .all(|right| input.role_rights.contains(right))
        || required.iter().all(|right| {
            input.grants.iter().any(|grant| {
                grant.permits(input.now, input.principal, input.operation) && grant.right == *right
            })
        });
    if !token_or_grant {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::TokenOrGrantScope,
            Outcome::PolicyDenied,
        );
    }

    if !input.inherited.permits(input.operation, input.member) {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::DelegationConstraints,
            Outcome::PolicyDenied,
        );
    }

    if !input.restrictions.permits(input.operation, required) {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::MandatoryRestrictions,
            Outcome::PolicyDenied,
        );
    }

    if input.revoked {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::NotRevoked,
            Outcome::PolicyDenied,
        );
    }

    if input.policy_generation < input.current_policy_generation {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::PolicyInputStale,
        );
    }

    if let Some(minimums) = input.space_minimums {
        let member = input.member.expect_or_default();
        if !minimums.permits(required, &member) {
            return AuthorizationDecision::deny(
                input.boundary,
                AuthorityConjunct::OperationScope,
                Outcome::PolicyDenied,
            );
        }
    }

    if let Some(token) = input.token
        && !token.scopes_operation(input.operation)
    {
        return AuthorizationDecision::deny(
            input.boundary,
            AuthorityConjunct::OperationScope,
            Outcome::PolicyDenied,
        );
    }

    if let Some(consent) = input.consent {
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

trait MemberDefault {
    fn expect_or_default(&self) -> MemberDeclaration;
}

impl MemberDefault for Option<&MemberDeclaration> {
    fn expect_or_default(&self) -> MemberDeclaration {
        self.map(Clone::clone).unwrap_or_default()
    }
}

/// Class comparison for controller separation: CC-1 is strongest, therefore lower enum order is
/// better. This helper keeps that unusual ordering explicit at call sites.
pub fn controller_separation_satisfies(
    actual: ControllerSeparation,
    minimum: ControllerSeparation,
) -> bool {
    actual <= minimum
}

/// A digest suitable for a ceremony proposal ID. It is deterministic and contains no secret
/// material beyond the canonical decision bytes supplied by the caller.
pub fn proposal_digest(decision_bytes: &[u8]) -> [u8; 32] {
    sha256(decision_bytes)
}

/// Convert the first 16 bytes of a decision digest into the shared proposal ID type.
pub fn proposal_id(decision_bytes: &[u8]) -> rtk_types::ProposalId {
    let digest = proposal_digest(decision_bytes);
    rtk_types::ProposalId::from_bytes(digest[..16].try_into().unwrap_or([0; 16]))
}
