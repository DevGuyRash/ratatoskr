//! Controller key classes, F1 thresholds, objection windows and change evaluation.

use std::collections::BTreeSet;

use rtk_crypto::KeyClass;
use rtk_proto::{
    ControllerSet as WireControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatementBody, KeyMaterial, SignedControllerStatement,
};
use rtk_types::{ControllerSeparation, DurationMs, Param, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// The controller statement classes already fixed by `rtk-proto`.  This enum is a closed,
/// ergonomic view used to classify F1 routine versus high-risk signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatementKind {
    /// A device/controller manifest narrowing.
    ConsentNarrow,
    /// A controller manifest loosening.
    ConsentLoosen,
    /// A full manifest replacement.
    ConsentReplace,
    /// A controller-set change.
    ControllerChange,
    /// A veto.
    Veto,
    /// A derivative relaxation.
    DerivativeRelax,
    /// An author's bridge opt-in.
    BridgeOptIn,
    /// An airlock answer.
    AskAnswer,
    /// A reveal to a controller.
    Reveal,
    /// An external-key role binding.
    RoleBinding,
}

/// Routine statements may use one controller; high-risk statements need two or an objection
/// window, as required by F1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatementRisk {
    /// Reviewed re-issues and ordinary approvals.
    Routine,
    /// Reveals, bridge opt-ins, bindings, loosenings and other high-risk actions.
    HighRisk,
}

/// Classifies a wire controller statement for F1.
pub fn statement_kind(statement: &rtk_proto::ControllerStatement) -> StatementKind {
    match statement.body {
        ControllerStatementBody::ConsentNarrow(_) => StatementKind::ConsentNarrow,
        ControllerStatementBody::ConsentLoosen(_) => StatementKind::ConsentLoosen,
        ControllerStatementBody::ConsentReplace(_) => StatementKind::ConsentReplace,
        ControllerStatementBody::ControllerChange { .. } => StatementKind::ControllerChange,
        ControllerStatementBody::Veto { .. } => StatementKind::Veto,
        ControllerStatementBody::DerivativeRelax { .. } => StatementKind::DerivativeRelax,
        ControllerStatementBody::BridgeOptIn { .. } => StatementKind::BridgeOptIn,
        ControllerStatementBody::AskAnswer { .. } => StatementKind::AskAnswer,
        ControllerStatementBody::Reveal { .. } => StatementKind::Reveal,
        ControllerStatementBody::RoleBinding(_) => StatementKind::RoleBinding,
    }
}

/// F1 high-risk classification.  `ConsentNarrow`, vetoes and ordinary approvals are routine;
/// every loosening/replacement, reveal, bridge opt-in, role binding and ask is high-risk.
pub fn statement_risk(statement: &rtk_proto::ControllerStatement) -> StatementRisk {
    match statement_kind(statement) {
        StatementKind::ConsentNarrow | StatementKind::Veto => StatementRisk::Routine,
        StatementKind::ConsentLoosen
        | StatementKind::ConsentReplace
        | StatementKind::ControllerChange
        | StatementKind::DerivativeRelax
        | StatementKind::BridgeOptIn
        | StatementKind::AskAnswer
        | StatementKind::Reveal
        | StatementKind::RoleBinding => StatementRisk::HighRisk,
    }
}

/// A pending one-signature change or high-risk statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingChange {
    /// Principal whose set is pending.
    pub principal: PrincipalId,
    /// Digest used by veto statements.
    pub digest: [u8; 32],
    /// Base controller-set version.
    pub base_version: u64,
    /// Proposed-at time.
    pub proposed_at: Timestamp,
    /// Window end.
    pub window_ends: Timestamp,
}

/// Result of evaluating a threshold or objection-window change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControllerEvaluation {
    /// Applied immediately at the new version.
    Applied(WireControllerSet),
    /// Broadcast and held; the pending key has no authority while open.
    Pending(PendingChange),
    /// A veto arrived during the window.
    Vetoed,
    /// Two pending changes vetoed one another; only identity-authority re-identification can
    /// resolve it.
    Deadlocked,
}

/// Evaluation of a high-risk controller statement that does not change the controller set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StatementEvaluation {
    /// Two or more valid controller signatures made the statement effective immediately.
    Applied,
    /// One signature opened a broadcast objection window; the statement has no effect yet.
    Pending(PendingChange),
    /// A veto cancelled the pending statement.
    Vetoed,
}

/// Checks the objection-window security bound and returns its end time.
pub fn objection_window_end(
    proposed_at: Timestamp,
    window: DurationMs,
) -> Result<Timestamp, IdentityError> {
    if window < DurationMs::from_hours(24) {
        return Err(IdentityError::BoundViolated(
            Param::ControllerObjectionWindow,
        ));
    }
    proposed_at
        .checked_add(window)
        .ok_or(IdentityError::Invalid("objection window end"))
}

/// Verifies native Ed25519 signatures and counts distinct controller keys in a statement.
/// External signatures are not guessed at this layer; their adapters must produce an equivalent
/// verified key identifier before they can count.
pub fn valid_controller_signature_count(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
) -> usize {
    let mut counted = BTreeSet::new();
    for key in set.keys() {
        let Ok(id) = key.id() else { continue };
        if !statement.signatures.iter().any(|(candidate, signature)| {
            *candidate == id
                && match (key, signature) {
                    (KeyMaterial::Ed25519(verifying), ControllerSignature::Ed25519(_)) => {
                        statement.verify_ed25519(verifying).unwrap_or(false)
                    }
                    _ => false,
                }
        }) {
            continue;
        }
        counted.insert(id);
    }
    counted.len()
}

/// Applies a validated set change and bumps the version.  Signatures and threshold policy are
/// checked by the caller before invoking this pure transformation.
pub fn apply_controller_change(
    set: &WireControllerSet,
    change: &ControllerSetChange,
) -> Result<WireControllerSet, IdentityError> {
    let mut keys = set.keys().to_vec();
    match change {
        ControllerSetChange::AddKey(key) => {
            if keys
                .iter()
                .any(|candidate| candidate.id().ok() == key.id().ok())
            {
                return Err(IdentityError::DeviceSetConflict);
            }
            keys.push(key.clone());
        }
        ControllerSetChange::RemoveKey(id) => {
            let before = keys.len();
            keys.retain(|key| key.id().ok().as_ref() != Some(id));
            if keys.len() == before {
                return Err(IdentityError::Invalid("controller key not present"));
            }
        }
        ControllerSetChange::ReplaceKey { old, new } => {
            let Some(slot) = keys
                .iter_mut()
                .find(|key| key.id().ok().as_ref() == Some(old))
            else {
                return Err(IdentityError::Invalid("controller key not present"));
            };
            *slot = new.clone();
        }
        ControllerSetChange::SetThresholds {
            use_threshold,
            change_threshold,
        } => {
            return WireControllerSet::new(
                set.version().saturating_add(1),
                keys,
                *use_threshold,
                *change_threshold,
            )
            .map_err(|_| IdentityError::Invalid("controller thresholds"));
        }
    }
    WireControllerSet::new(
        set.version().saturating_add(1),
        keys,
        set.use_threshold(),
        set.change_threshold(),
    )
    .map_err(|_| IdentityError::Invalid("controller set"))
}

/// Evaluates a signed controller-set change under path 1 (threshold) or path 2 (one key plus
/// objection window).  For path 2, `vetoed` is the set of independently observed vetoes.
pub fn evaluate_controller_change(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    now: Timestamp,
    objection_window: DurationMs,
    vetoed: bool,
) -> Result<ControllerEvaluation, IdentityError> {
    let ControllerStatementBody::ControllerChange {
        base_version,
        change,
        proposed_at,
    } = &statement.statement.body
    else {
        return Err(IdentityError::Invalid("not a controller change"));
    };
    if *base_version != set.version() {
        return Err(IdentityError::PolicyDenied);
    }
    let count = valid_controller_signature_count(set, statement);
    if count >= usize::from(set.change_threshold()) {
        return Ok(ControllerEvaluation::Applied(apply_controller_change(
            set, change,
        )?));
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let window_ends = objection_window_end(*proposed_at, objection_window)?;
    if vetoed {
        return Ok(ControllerEvaluation::Vetoed);
    }
    if now >= window_ends {
        return Ok(ControllerEvaluation::Applied(apply_controller_change(
            set, change,
        )?));
    }
    Ok(ControllerEvaluation::Pending(PendingChange {
        principal: statement.statement.principal,
        digest: statement
            .digest()
            .map_err(|_| IdentityError::Invalid("statement digest"))?,
        base_version: *base_version,
        proposed_at: *proposed_at,
        window_ends,
    }))
}

/// Applies F1 to a high-risk statement (reveal, bridge opt-in, binding, loosening, high-risk
/// approval or ask answer).  A routine statement may use the ordinary use threshold; this helper
/// is deliberately strict and requires two keys for immediate effect, or one key plus an
/// unvetoed objection window.
pub fn evaluate_high_risk_statement(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    now: Timestamp,
    objection_window: DurationMs,
    vetoed: bool,
) -> Result<StatementEvaluation, IdentityError> {
    if statement_risk(&statement.statement) != StatementRisk::HighRisk {
        return Err(IdentityError::Invalid("statement is not high-risk"));
    }
    let count = valid_controller_signature_count(set, statement);
    if count >= 2 {
        return Ok(StatementEvaluation::Applied);
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let proposed_at = statement.statement.signed_at;
    let window_ends = objection_window_end(proposed_at, objection_window)?;
    if vetoed {
        return Ok(StatementEvaluation::Vetoed);
    }
    if now >= window_ends {
        return Ok(StatementEvaluation::Applied);
    }
    Ok(StatementEvaluation::Pending(PendingChange {
        principal: statement.statement.principal,
        digest: statement
            .digest()
            .map_err(|_| IdentityError::Invalid("statement digest"))?,
        base_version: set.version(),
        proposed_at,
        window_ends,
    }))
}

/// Whether a pending key may sign another statement while its change is open.  It never may.
pub fn pending_key_can_sign(_pending: &PendingChange) -> bool {
    false
}

/// A controller key plus its separation provenance used by F1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerKeyInfo {
    /// Key material identifier.
    pub key: KeyMaterial,
    /// Deployment separation class.
    pub separation: ControllerSeparation,
    /// Whether it was generated/imported on the agent host.
    pub on_agent_host: bool,
}

/// Built-in templates whose product floor applies to chosen rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ControllerTemplate {
    /// Team, swarm, incident, community, forum and announce all share this floor.
    MultiParty,
    /// A custom space may raise but not lower the product floor.
    Custom,
}

/// Rights whose holder must have CC-1/CC-2 and at least two controller keys under F1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FloorRight {
    /// Invite or admit members.
    Invite,
    /// Explicit admit right.
    Admit,
    /// Declassify content.
    Declassify,
    /// Spend.
    Spend,
    /// Share a secret.
    SecretShare,
    /// Attach a bridge.
    BridgeAttach,
    /// Register a webhook.
    WebhookRegister,
    /// Create a link above L0.
    LinkCreate,
    /// Create/edit roles.
    RoleCreate,
    /// Edit roles.
    RoleEdit,
    /// Administer the space.
    SpaceAdmin,
}

impl FloorRight {
    fn requires_floor(self) -> bool {
        let _ = self;
        true
    }
}

/// Computes the weakest (worst) class among the subset that can meet `use_threshold`.
pub fn controller_set_class(
    keys: &[ControllerKeyInfo],
    use_threshold: u8,
) -> Option<ControllerSeparation> {
    let n = usize::from(use_threshold);
    if n == 0 || n > keys.len() {
        return None;
    }
    // To find the weakest qualifying subset, sort by strength and inspect the n weakest keys.
    let mut classes: Vec<_> = keys.iter().map(|key| key.separation).collect();
    classes.sort();
    classes.into_iter().rev().take(n).max()
}

/// Enforces the F1 product/template floor for a right held by a controller set.
pub fn check_template_floor(
    template: ControllerTemplate,
    right: FloorRight,
    keys: &[ControllerKeyInfo],
    use_threshold: u8,
) -> Result<ControllerSeparation, IdentityError> {
    let Some(class) = controller_set_class(keys, use_threshold) else {
        return Err(IdentityError::PolicyDenied);
    };
    if template == ControllerTemplate::MultiParty && right.requires_floor() {
        if keys.len() < 2 {
            return Err(IdentityError::PolicyDenied);
        }
        if class == ControllerSeparation::Cc3 {
            return Err(IdentityError::SeparationRequired);
        }
    }
    if keys.iter().any(|key| key.on_agent_host) {
        return Err(IdentityError::PolicyDenied);
    }
    Ok(class)
}

/// The default F1 org-managed agent set: three externally held keys, change threshold 2,
/// routine use threshold 1.  The caller supplies the actual key material and provenance.
pub fn default_org_managed_set(
    keys: [ControllerKeyInfo; 3],
) -> Result<(WireControllerSet, [ControllerKeyInfo; 3]), IdentityError> {
    let wire_keys = keys.iter().map(|key| key.key.clone()).collect();
    let set = WireControllerSet::new(1, wire_keys, 1, 2)
        .map_err(|_| IdentityError::Invalid("org controller set"))?;
    if keys.iter().any(|key| key.on_agent_host) {
        return Err(IdentityError::PolicyDenied);
    }
    Ok((set, keys))
}

/// Returns the typed F1 result for a human-required approval by one key.
pub fn require_human_separation(
    class: ControllerSeparation,
    ceremony: bool,
    proposal: ProposalId,
) -> Result<(), IdentityError> {
    if !ceremony {
        return Err(IdentityError::CeremonyRequired { proposal });
    }
    if class == ControllerSeparation::Cc3 {
        return Err(IdentityError::SeparationRequired);
    }
    Ok(())
}

/// Whether a key is allowed to sign a controller statement at all.  Device and session classes
/// are rejected before signature verification, preserving domain separation.
pub fn controller_key_class_allowed(class: KeyClass) -> bool {
    class == KeyClass::Controller
}
