//! Controller key classes, F1 thresholds, objection windows and change evaluation.

use std::collections::BTreeSet;

use rtk_crypto::{KeyClass, VerifyingKey};
use rtk_proto::{
    CeremonyClass, CeremonyConfirmation, CeremonyDecision, ControllerKeyId,
    ControllerSet as WireControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatementBody, KeyMaterial, Signed, SignedControllerStatement, Statement,
};
use rtk_types::{ControllerSeparation, DurationMs, Param, PrincipalId, ProposalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// Routine statements may use one controller; high-risk statements need two or an objection
/// window, as required by F1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatementRisk {
    /// Reviewed re-issues and ordinary approvals.
    Routine,
    /// Reveals, bridge opt-ins, bindings, loosenings and other high-risk actions.
    HighRisk,
}

/// Domain-separated identity-authority veto for the one-key controller-set path.
pub const IDENTITY_AUTHORITY_CONTROLLER_VETO: rtk_crypto::StatementClass =
    rtk_crypto::StatementClass::new(
        "ratatoskr.identity.controller-authority-veto",
        KeyClass::IdentityAuthority,
    );
/// Device veto over a pending controller change.
pub const DEVICE_CONTROLLER_VETO: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.identity.device-controller-veto",
    KeyClass::Device,
);
/// Recovery-signer veto over a pending controller change.
pub const RECOVERY_CONTROLLER_VETO: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.identity.recovery-controller-veto",
    KeyClass::RecoverySigner,
);

/// A veto signed by the identity authority. One-key sets have no other controller key that can
/// veto their proposal, so this evidence must be a real authority signature rather than a flag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuthorityVeto {
    /// Principal whose pending change is vetoed.
    pub principal: PrincipalId,
    /// Digest of the signed controller-change statement.
    pub change: [u8; 32],
}

impl Statement for IdentityAuthorityVeto {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        IDENTITY_AUTHORITY_CONTROLLER_VETO
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceControllerVeto {
    /// Principal whose pending change is vetoed.
    pub principal: PrincipalId,
    /// Digest of the change.
    pub change: [u8; 32],
}

impl Statement for DeviceControllerVeto {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        DEVICE_CONTROLLER_VETO
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryControllerVeto {
    /// Principal whose pending change is vetoed.
    pub principal: PrincipalId,
    /// Digest of the change.
    pub change: [u8; 32],
}

impl Statement for RecoveryControllerVeto {
    fn statement_class(&self) -> rtk_crypto::StatementClass {
        RECOVERY_CONTROLLER_VETO
    }
}

/// F1 high-risk classification. `AskAnswer` is a routine airlock decision; high-risk treatment
/// applies to loosenings/replacements, set changes, reveals, bridge opt-ins, derivative relaxations
/// and external role bindings.
pub fn statement_risk(statement: &rtk_proto::ControllerStatement) -> StatementRisk {
    match statement.body {
        ControllerStatementBody::ConsentNarrow(_)
        | ControllerStatementBody::Veto { .. }
        | ControllerStatementBody::AskAnswer { .. } => StatementRisk::Routine,
        ControllerStatementBody::ConsentLoosen(_)
        | ControllerStatementBody::ConsentReplace(_)
        | ControllerStatementBody::ControllerChange { .. }
        | ControllerStatementBody::DerivativeRelax { .. }
        | ControllerStatementBody::BridgeOptIn { .. }
        | ControllerStatementBody::Reveal { .. }
        | ControllerStatementBody::RoleBinding(_) => StatementRisk::HighRisk,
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
    /// Controller keys that signed the pending proposal. They cannot sign while it is open.
    pub signers: Vec<ControllerKeyId>,
}

/// A sequenced controller-set version used to restore the last version before a compromised
/// suspect range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControllerSetHistory {
    /// KT/journal sequencing time.
    pub sequenced_at: Timestamp,
    /// Authenticated set at that position.
    pub set: WireControllerSet,
}

/// Reverts a controller set to the most recent version sequenced before `compromised_since`.
pub fn revert_suspect_range(
    history: &[ControllerSetHistory],
    compromised_since: Timestamp,
) -> Option<WireControllerSet> {
    history
        .iter()
        .filter(|entry| entry.sequenced_at < compromised_since)
        .max_by_key(|entry| entry.sequenced_at)
        .map(|entry| entry.set.clone())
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
    rtk_types::defaults::Param::ControllerObjectionWindow
        .check(rtk_types::defaults::Value::Duration(window))
        .map_err(|_| IdentityError::BoundViolated(Param::ControllerObjectionWindow))?;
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
                    (KeyMaterial::Ssh(public), ControllerSignature::Sshsig(armored)) => {
                        let Ok(public) = rtk_crypto::SshPublicKey::from_openssh(public) else {
                            return false;
                        };
                        rtk_crypto::verify_sshsig(
                            &public,
                            rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                            statement.statement.statement_class(),
                            &statement.statement,
                            armored,
                            false,
                        )
                        .is_ok()
                    }
                    (KeyMaterial::Passkey { .. }, ControllerSignature::WebAuthn { .. }) => false,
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
    device_keys: &[VerifyingKey],
) -> Result<WireControllerSet, IdentityError> {
    let mut keys = set.keys().to_vec();
    match change {
        ControllerSetChange::AddKey(key) => {
            if let KeyMaterial::Ed25519(candidate) = key
                && device_keys.iter().any(|device| device == candidate)
            {
                return Err(IdentityError::PolicyDenied);
            }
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
            if let KeyMaterial::Ed25519(candidate) = new
                && device_keys.iter().any(|device| device == candidate)
            {
                return Err(IdentityError::PolicyDenied);
            }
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
    let use_threshold = set.use_threshold().min(keys.len() as u8).max(1);
    let change_threshold = set.change_threshold().min(keys.len() as u8).max(1);
    WireControllerSet::new(
        set.version().saturating_add(1),
        keys,
        use_threshold,
        change_threshold,
    )
    .map_err(|_| IdentityError::Invalid("controller set"))
}

fn has_controller_veto(
    set: &WireControllerSet,
    proposal: &SignedControllerStatement,
    change_digest: [u8; 32],
    vetoes: &[SignedControllerStatement],
) -> bool {
    let proposer_ids = proposal
        .signatures
        .iter()
        .map(|(id, _)| *id)
        .collect::<BTreeSet<_>>();
    vetoes.iter().any(|veto| {
        let ControllerStatementBody::Veto { change } = veto.statement.body else {
            return false;
        };
        if change != change_digest || veto.statement.principal != proposal.statement.principal {
            return false;
        }
        veto.signatures
            .iter()
            .filter(|(id, _)| !proposer_ids.contains(id))
            .any(|(id, _)| {
                set.keys()
                    .iter()
                    .filter_map(|key| key.id().ok().map(|key_id| (key_id, key)))
                    .find(|(key_id, _)| key_id == id)
                    .is_some_and(|(_, key)| {
                        let one = SignedControllerStatement {
                            statement: veto.statement.clone(),
                            signatures: veto
                                .signatures
                                .iter()
                                .filter(|(candidate, _)| candidate == id)
                                .cloned()
                                .collect(),
                        };
                        match key {
                            KeyMaterial::Ed25519(verifying) => {
                                one.verify_ed25519(verifying).unwrap_or(false)
                            }
                            KeyMaterial::Ssh(public) => one
                                .signatures
                                .first()
                                .and_then(|(_, signature)| match signature {
                                    ControllerSignature::Sshsig(armored) => {
                                        let public =
                                            rtk_crypto::SshPublicKey::from_openssh(public).ok()?;
                                        rtk_crypto::verify_sshsig(
                                            &public,
                                            rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                                            one.statement.statement_class(),
                                            &one.statement,
                                            armored,
                                            false,
                                        )
                                        .ok()
                                    }
                                    _ => None,
                                })
                                .is_some(),
                            _ => false,
                        }
                    })
            })
    })
}

fn has_authority_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    authority_veto: Option<(&Signed<IdentityAuthorityVeto>, &VerifyingKey)>,
) -> bool {
    authority_veto.is_some_and(|(signed, key)| {
        signed.statement.principal == principal
            && signed.statement.change == change_digest
            && signed.verify(key).is_ok()
    })
}

fn has_device_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    veto: Option<(&Signed<DeviceControllerVeto>, &VerifyingKey)>,
) -> bool {
    veto.is_some_and(|(signed, key)| {
        signed.statement.principal == principal
            && signed.statement.change == change_digest
            && signed.verify(key).is_ok()
    })
}

fn has_recovery_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    veto: Option<(&Signed<RecoveryControllerVeto>, &VerifyingKey)>,
) -> bool {
    veto.is_some_and(|(signed, key)| {
        signed.statement.principal == principal
            && signed.statement.change == change_digest
            && signed.verify(key).is_ok()
    })
}

/// Evaluates a signed controller-set change under path 1 (threshold) or path 2 (one key plus
/// objection window).  For path 2, `vetoed` is the set of independently observed vetoes.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_controller_change(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    owner: PrincipalId,
    now: Timestamp,
    sequenced_at: Timestamp,
    objection_window: DurationMs,
    vetoes: &[SignedControllerStatement],
    authority_veto: Option<(&Signed<IdentityAuthorityVeto>, &VerifyingKey)>,
    device_veto: Option<(&Signed<DeviceControllerVeto>, &VerifyingKey)>,
    recovery_veto: Option<(&Signed<RecoveryControllerVeto>, &VerifyingKey)>,
    device_keys: &[VerifyingKey],
    pending: &[PendingChange],
) -> Result<ControllerEvaluation, IdentityError> {
    let ControllerStatementBody::ControllerChange {
        base_version,
        change,
        proposed_at,
    } = &statement.statement.body
    else {
        return Err(IdentityError::Invalid("not a controller change"));
    };
    if statement.statement.principal != owner
        || *base_version != set.version()
        || *proposed_at > sequenced_at
        || statement.statement.signed_at > sequenced_at
    {
        return Err(IdentityError::PolicyDenied);
    }
    let count = valid_controller_signature_count(set, statement);
    let signer_ids = statement
        .signatures
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| {
            set.keys()
                .iter()
                .any(|key| key.id().ok().as_ref() == Some(id))
        })
        .collect::<Vec<_>>();
    if pending.iter().any(|open| {
        open.principal == owner
            && open
                .signers
                .iter()
                .any(|signer| signer_ids.contains(signer))
    }) {
        return Err(IdentityError::PolicyDenied);
    }
    // A one-key set is deliberately never eligible for path 1. Its sole key can only open the
    // objection window, even though the wire threshold remains one.
    if !set.is_single_key() && count >= usize::from(set.change_threshold()) {
        return Ok(ControllerEvaluation::Applied(apply_controller_change(
            set,
            change,
            device_keys,
        )?));
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let window_ends = objection_window_end(sequenced_at, objection_window)?;
    let change_digest = statement
        .digest()
        .map_err(|_| IdentityError::Invalid("statement digest"))?;
    let current_veto = has_controller_veto(set, statement, change_digest, vetoes)
        || has_authority_veto(owner, change_digest, authority_veto)
        || has_device_veto(owner, change_digest, device_veto)
        || has_recovery_veto(owner, change_digest, recovery_veto);
    let competing_veto = pending.iter().any(|open| {
        open.principal == owner
            && open.digest != change_digest
            && vetoes.iter().any(|veto| {
                matches!(veto.statement.body, ControllerStatementBody::Veto { change } if change == open.digest)
            })
    });
    if current_veto && competing_veto {
        return Ok(ControllerEvaluation::Deadlocked);
    }
    if current_veto {
        return Ok(ControllerEvaluation::Vetoed);
    }
    if now >= window_ends {
        return Ok(ControllerEvaluation::Applied(apply_controller_change(
            set,
            change,
            device_keys,
        )?));
    }
    Ok(ControllerEvaluation::Pending(PendingChange {
        principal: statement.statement.principal,
        digest: statement
            .digest()
            .map_err(|_| IdentityError::Invalid("statement digest"))?,
        base_version: *base_version,
        proposed_at: sequenced_at,
        window_ends,
        signers: signer_ids,
    }))
}

/// Applies F1 to a high-risk statement (reveal, bridge opt-in, binding, loosening, high-risk
/// approval or ask answer).  A routine statement may use the ordinary use threshold; this helper
/// is deliberately strict and requires two keys for immediate effect, or one key plus an
/// unvetoed objection window.
pub fn evaluate_high_risk_statement(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    owner: PrincipalId,
    now: Timestamp,
    sequenced_at: Timestamp,
    objection_window: DurationMs,
    vetoes: &[SignedControllerStatement],
) -> Result<StatementEvaluation, IdentityError> {
    if statement_risk(&statement.statement) != StatementRisk::HighRisk {
        return Err(IdentityError::Invalid("statement is not high-risk"));
    }
    if statement.statement.principal != owner || statement.statement.signed_at > sequenced_at {
        return Err(IdentityError::PolicyDenied);
    }
    let count = valid_controller_signature_count(set, statement);
    if count >= usize::from(set.use_threshold().max(2)) {
        return Ok(StatementEvaluation::Applied);
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let window_ends = objection_window_end(sequenced_at, objection_window)?;
    let change_digest = statement
        .digest()
        .map_err(|_| IdentityError::Invalid("statement digest"))?;
    if has_controller_veto(set, statement, change_digest, vetoes) {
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
        proposed_at: sequenced_at,
        window_ends,
        signers: statement.signatures.iter().map(|(id, _)| *id).collect(),
    }))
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

/// Enforces the F1 product floor for a controller set. Which right/template is being checked is
/// policy-owned; identity only supplies the minimum set and separation invariant.
pub fn check_template_floor(
    keys: &[ControllerKeyInfo],
    use_threshold: u8,
) -> Result<ControllerSeparation, IdentityError> {
    let Some(class) = controller_set_class(keys, use_threshold) else {
        return Err(IdentityError::PolicyDenied);
    };
    if keys.len() < 2 {
        return Err(IdentityError::PolicyDenied);
    }
    if class == ControllerSeparation::Cc3 {
        return Err(IdentityError::SeparationRequired);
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
    let mut ids = BTreeSet::new();
    for key in &keys {
        let id = key
            .key
            .id()
            .map_err(|_| IdentityError::Invalid("org controller key"))?;
        if !ids.insert(id) {
            return Err(IdentityError::DeviceSetConflict);
        }
    }
    if keys[1].separation != ControllerSeparation::Cc1 {
        return Err(IdentityError::SeparationRequired);
    }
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
    confirmation: Option<(&Signed<CeremonyConfirmation>, &VerifyingKey)>,
    proposal: ProposalId,
) -> Result<(), IdentityError> {
    let Some((signed, key)) = confirmation else {
        return Err(IdentityError::CeremonyRequired { proposal });
    };
    let confirmed = signed
        .verify(key)
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if confirmed.proposal != proposal
        || confirmed.class != CeremonyClass::HumanApproval
        || confirmed.decision != CeremonyDecision::Confirm
    {
        return Err(IdentityError::PolicyDenied);
    }
    if class == ControllerSeparation::Cc3 {
        return Err(IdentityError::SeparationRequired);
    }
    Ok(())
}
