//! Controller key classes, F1 thresholds, objection windows and change evaluation.

use std::{collections::BTreeSet, ops::Range};

use rtk_crypto::{KeyClass, VerifyingKey};
use rtk_proto::{
    CeremonyChannel, CeremonyClass, CeremonyConfirmation, CeremonyDecision, ControllerKeyId,
    ControllerSet as WireControllerSet, ControllerSetChange, ControllerSignature,
    ControllerStatementBody, KeyMaterial, Proposal, Signed, SignedControllerStatement, Statement,
    rendered_digest,
};
use rtk_types::{ControllerSeparation, DeviceId, DurationMs, Param, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::core::{DeviceSet, JournalPoint, KeySince};
use crate::error::IdentityError;
use crate::handles::ExternalRoleBinding;
use crate::org::{IdentityAuthorityKeyCertificate, OrgRoot};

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
/// Device veto over a pending controller operation or recovery event.
pub const DEVICE_CONTROLLER_VETO: rtk_crypto::StatementClass = rtk_crypto::StatementClass::new(
    "ratatoskr.identity.device-controller-veto",
    KeyClass::Device,
);
/// Recovery-signer veto over a pending controller operation or recovery event.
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
    /// The exact device key to check, including on a historical appeal.
    pub signer: VerifyingKey,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Box<crate::RecoveryRoleUse>>,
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
        ControllerStatementBody::ConsentSealed(_)
        | ControllerStatementBody::ConsentReset { .. }
        | ControllerStatementBody::ConsentLoosen(_)
        | ControllerStatementBody::ConsentReplace(_)
        | ControllerStatementBody::ControllerChange { .. }
        | ControllerStatementBody::DerivativeRelax { .. }
        | ControllerStatementBody::DerivativeLoosen { .. }
        | ControllerStatementBody::LiftThread { .. }
        | ControllerStatementBody::MentionPull { .. }
        | ControllerStatementBody::BridgeOptIn { .. }
        | ControllerStatementBody::RevealAllow { .. }
        | ControllerStatementBody::DispatchAllow { .. }
        | ControllerStatementBody::Approval { .. }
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
    /// Where the journal put it in force: after the change that made it, or from the end of
    /// that change's objection window. What the journal holds after this point is decided
    /// under it, ties of time included (§4.11).
    pub point: JournalPoint,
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

/// Whether this external controller still holds its role at the given journal position (§4.11).
pub fn external_binding_is_live(
    principal: PrincipalId,
    key: &KeyMaterial,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced: JournalPoint,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
) -> Result<bool, IdentityError> {
    let mut matching = bindings
        .iter()
        .filter(|binding| {
            binding.principal() == principal
                && binding.role() == rtk_proto::BindingRole::Controller
                && binding.key() == key
        })
        .peekable();
    if matching.peek().is_none() {
        return Ok(false);
    }
    if sequenced.at > now || !kt_head_at.is_fresh(now, kt_max_staleness) {
        return Err(IdentityError::PolicyInputStale);
    }
    // The key holds its role while any of its bindings is live: a key bound again after an
    // earlier binding of it expired signs through the new one. Liveness is that of the
    // statement's sequencing position (§4.11): a statement sequenced while its binding was live,
    // also just before its revocation in the same instant, keeps its effect after the binding
    // expires or is revoked; only a declared compromise range reverts it, and the replay applies
    // that separately.
    for binding in matching {
        if matches!(
            binding.state(
                now,
                rtk_types::defaults::EXTERNAL_KEY_STATUS_POLLING,
                sequenced,
                kt_head_at,
                kt_max_staleness,
            )?,
            crate::handles::BindingState::Live | crate::handles::BindingState::ExternalStatusStale
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn verify_controller_signature(
    key: &KeyMaterial,
    signature: &ControllerSignature,
    statement: &SignedControllerStatement,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced: JournalPoint,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<bool, IdentityError> {
    verify_controller_material(
        key,
        signature,
        statement.statement.principal,
        statement.statement.statement_class(),
        &*statement.statement.closed(),
        bindings,
        now,
        sequenced,
        kt_head_at,
        kt_max_staleness,
        verifier,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_controller_material<T: serde::Serialize>(
    key: &KeyMaterial,
    signature: &ControllerSignature,
    principal: PrincipalId,
    class: rtk_crypto::StatementClass,
    value: &T,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced: JournalPoint,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<bool, IdentityError> {
    let binding = bindings.iter().find(|binding| {
        binding.principal() == principal
            && binding.key() == key
            && binding.role() == rtk_proto::BindingRole::Controller
    });
    if (!matches!(key, KeyMaterial::Ed25519(_)) || binding.is_some())
        && !external_binding_is_live(
            principal,
            key,
            bindings,
            now,
            sequenced,
            kt_head_at,
            kt_max_staleness,
        )?
    {
        return Ok(false);
    }
    verify_material_signature(
        key,
        signature,
        class,
        value,
        binding.and_then(|b| b.openpgp_certificate.as_deref()),
        verifier,
    )
}

/// Caller has established the role and liveness of this exact key.
pub(crate) fn verify_material_signature<T: serde::Serialize>(
    key: &KeyMaterial,
    signature: &ControllerSignature,
    class: rtk_crypto::StatementClass,
    value: &T,
    certificate: Option<&str>,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<bool, IdentityError> {
    #[cfg(not(feature = "openpgp"))]
    let _ = certificate;
    match (key, signature) {
        (
            KeyMaterial::Ed25519(key)
            | KeyMaterial::ExternalEd25519(key)
            | KeyMaterial::CloudKms { key, .. },
            ControllerSignature::Ed25519(signature),
        ) => Ok(key.verify(class, value, signature).is_ok()),
        (KeyMaterial::Ssh(public), ControllerSignature::Sshsig(armored)) => {
            let public = rtk_crypto::SshPublicKey::from_openssh(public)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            Ok(rtk_crypto::verify_sshsig(
                &public,
                rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                class,
                value,
                armored,
                false,
            )
            .is_ok())
        }
        #[cfg(not(feature = "openpgp"))]
        (KeyMaterial::OpenPgp { .. }, ControllerSignature::OpenPgp(_)) => {
            Err(IdentityError::ExternalKeyUnavailable)
        }
        #[cfg(feature = "openpgp")]
        (
            KeyMaterial::OpenPgp {
                fingerprint,
                primary,
            },
            ControllerSignature::OpenPgp(bytes),
        ) => {
            let Some(armored) = certificate else {
                return Err(IdentityError::PolicyInputStale);
            };
            let cert = crate::OpenPgpCert::from_armored(armored)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            if cert.fingerprint() != *primary {
                return Ok(false);
            }
            let Ok(signature) = std::str::from_utf8(bytes) else {
                return Ok(false);
            };
            Ok(
                rtk_crypto::verify_openpgp_detached(&cert, fingerprint, class, value, signature)
                    .is_ok(),
            )
        }
        (KeyMaterial::Passkey { .. }, ControllerSignature::WebAuthn { .. }) => {
            match crate::external::verify_webauthn(verifier, key, class, value, signature) {
                Err(IdentityError::WebAuthnUnavailable) => Err(IdentityError::PolicyInputStale),
                verified => Ok(verified.is_ok()),
            }
        }
        _ => Ok(false),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn count_controller_proof<T: serde::Serialize>(
    set: &WireControllerSet,
    principal: PrincipalId,
    class: rtk_crypto::StatementClass,
    value: &T,
    signatures: &[(ControllerKeyId, ControllerSignature)],
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced: JournalPoint,
    head: Timestamp,
    max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<usize, IdentityError> {
    let mut counted = BTreeSet::new();
    for key in set.keys() {
        let id = key
            .id()
            .map_err(|_| IdentityError::Invalid("controller key"))?;
        for (signer, signature) in signatures {
            if *signer == id
                && verify_controller_material(
                    key,
                    signature,
                    principal,
                    class,
                    value,
                    bindings,
                    now,
                    sequenced,
                    head,
                    max_staleness,
                    verifier,
                )?
            {
                counted.insert(id);
                break;
            }
        }
    }
    Ok(counted.len())
}

/// Verifies controller signatures and counts distinct keys. External keys count only through a
/// role binding live where the statement was sequenced (`sequenced_at`, a journal point or a
/// time alone) at a fresh KT head; native Ed25519 keys remain directly verifiable.
/// Supply the adopted WebAuthn verifier for passkey assertions. Missing verification input
/// yields `policy-input-stale`; each assertion is checked independently without a binding cache.
#[allow(clippy::too_many_arguments)]
pub fn valid_controller_signature_count(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced_at: impl Into<JournalPoint>,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<usize, IdentityError> {
    Ok(valid_controller_signers(
        set,
        statement,
        bindings,
        now,
        sequenced_at,
        kt_head_at,
        kt_max_staleness,
        verifier,
    )?
    .len())
}

/// Whether `count` valid signatures from `set` make a statement effective at its sequencing
/// position, without an objection window: the change threshold for a set change (never for a
/// one-key set, whose only path is the window), and two keys (or the use threshold, if higher)
/// for a high-risk statement (§12.9 path 1, F1).
pub fn effective_without_window(
    set: &WireControllerSet,
    body: &ControllerStatementBody,
    count: usize,
) -> bool {
    match body {
        ControllerStatementBody::ControllerChange { .. } => {
            !set.is_single_key() && count >= usize::from(set.change_threshold())
        }
        _ => {
            count
                >= usize::from(
                    set.use_threshold()
                        .max(rtk_types::defaults::HIGH_RISK_CONTROLLER_KEYS),
                )
        }
    }
}

/// The distinct keys of `set` whose signatures on `statement` verify, in key-ID order. External
/// keys count only through a role binding live where the statement was sequenced
/// (`sequenced_at`, a journal point or a time alone) at a fresh KT head (§4.11).
#[allow(clippy::too_many_arguments)]
pub fn valid_controller_signers(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced_at: impl Into<JournalPoint>,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<Vec<ControllerKeyId>, IdentityError> {
    let sequenced = sequenced_at.into();
    let mut counted = BTreeSet::new();
    for key in set.keys() {
        let Ok(id) = key.id() else { continue };
        let mut valid = false;
        for (candidate, signature) in &statement.signatures {
            if *candidate == id
                && verify_controller_signature(
                    key,
                    signature,
                    statement,
                    bindings,
                    now,
                    sequenced,
                    kt_head_at,
                    kt_max_staleness,
                    verifier,
                )?
            {
                valid = true;
                break;
            }
        }
        if !valid {
            continue;
        }
        counted.insert(id);
    }
    Ok(counted.into_iter().collect())
}

/// Applies a validated set change and bumps the version.  Signatures and threshold policy are
/// checked by the caller before invoking this pure transformation.
pub fn apply_controller_change(
    set: &WireControllerSet,
    change: &ControllerSetChange,
    device_keys: &[VerifyingKey],
) -> Result<WireControllerSet, IdentityError> {
    // Role membership alone grants nothing: external signatures additionally require a live
    // binding and verified material. All §4.11 controller formats may be enrolled.
    let mut keys = set.keys().to_vec();
    match change {
        ControllerSetChange::AddKey(key) => {
            if let KeyMaterial::Ed25519(candidate)
            | KeyMaterial::ExternalEd25519(candidate)
            | KeyMaterial::CloudKms { key: candidate, .. } = key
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
            if let KeyMaterial::Ed25519(candidate)
            | KeyMaterial::ExternalEd25519(candidate)
            | KeyMaterial::CloudKms { key: candidate, .. } = new
                && device_keys.iter().any(|device| device == candidate)
            {
                return Err(IdentityError::PolicyDenied);
            }
            let new_id = new
                .id()
                .map_err(|_| IdentityError::Invalid("controller key"))?;
            if keys
                .iter()
                .any(|key| key.id().is_ok_and(|id| id == new_id && id != *old))
            {
                return Err(IdentityError::DeviceSetConflict);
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
    let key_count =
        u8::try_from(keys.len()).map_err(|_| IdentityError::Invalid("controller key count"))?;
    let use_threshold = set.use_threshold().min(key_count).max(1);
    let change_threshold = set.change_threshold().min(key_count).max(1);
    WireControllerSet::new(
        set.version().saturating_add(1),
        keys,
        use_threshold,
        change_threshold,
    )
    .map_err(|_| IdentityError::Invalid("controller set"))
}

#[allow(clippy::too_many_arguments)]
fn has_controller_veto(
    set: &WireControllerSet,
    principal: PrincipalId,
    change_digest: [u8; 32],
    excluded_signers: &[ControllerKeyId],
    allowed_signers: Option<&[ControllerKeyId]>,
    vetoes: &[(SignedControllerStatement, JournalPoint)],
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    window: &Range<Timestamp>,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<bool, IdentityError> {
    for (veto, veto_at) in vetoes {
        if !window.contains(&veto_at.at) || veto_at.at > now {
            continue;
        }
        let ControllerStatementBody::Veto { change } = veto.statement.body else {
            continue;
        };
        if change != change_digest || veto.statement.principal != principal {
            continue;
        }
        for (id, signature) in &veto.signatures {
            if excluded_signers.contains(id)
                || allowed_signers.is_some_and(|allowed| !allowed.contains(id))
            {
                continue;
            }
            let Some(key) = set
                .keys()
                .iter()
                .find(|key| key.id().ok().as_ref() == Some(id))
            else {
                continue;
            };
            let one = SignedControllerStatement {
                statement: veto.statement.clone(),
                signatures: vec![(*id, signature.clone())],
            };
            if verify_controller_signature(
                key,
                signature,
                &one,
                bindings,
                now,
                *veto_at,
                kt_head_at,
                kt_max_staleness,
                verifier,
            )? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn objection_interval(sequenced: JournalPoint, end: Timestamp) -> Range<Timestamp> {
    // Replay already excludes earlier journal positions. The broker may have
    // corrected its clock between the proposal and the objection.
    let start = if sequenced.position == u64::MAX {
        sequenced.at
    } else {
        Timestamp::UNIX_EPOCH
    };
    start..end
}

fn has_authority_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    authority_veto: Option<(
        &Signed<IdentityAuthorityVeto>,
        &IdentityAuthorityKeyCertificate,
        &OrgRoot,
        Timestamp,
    )>,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> bool {
    let Some((signed, certificate, root, veto_at)) = authority_veto else {
        return false;
    };
    if !window.contains(&veto_at)
        || veto_at > now
        || signed.statement.principal != principal
        || signed.statement.change != change_digest
    {
        return false;
    }
    if root.vouched(certificate, veto_at).is_err() {
        return false;
    }
    signed.verify(&certificate.key).is_ok()
}

/// Whether any of `vetoes` is a device veto of `change_digest`, sequenced inside `window` and
/// signed by a device that was a member of the authenticated set where the veto was sequenced.
/// Every candidate is checked, so a forged or late veto never masks a valid one, and a later
/// removal of the vetoing device never takes the veto back.
fn has_device_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    vetoes: &[(Signed<DeviceControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> bool {
    first_device_veto(principal, change_digest, vetoes, device_set, now, window).is_some()
}

/// Where the first of them is, as [`has_device_veto`] says.
pub(crate) fn first_device_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    vetoes: &[(Signed<DeviceControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> Option<JournalPoint> {
    let mut vetoes = vetoes.iter();
    let first = vetoes.find(|(signed, veto_at)| {
        window.contains(&veto_at.at)
            && veto_at.at <= now
            && signed.statement.principal == principal
            && signed.statement.change == change_digest
            && {
                let key = &signed.statement.signer;
                device_set
                    .active_device_keys_at(*veto_at)
                    .any(|k| k == *key)
                    && crate::known::verify(signed, key).is_ok()
            }
    });
    first.map(|(_, veto_at)| *veto_at)
}

/// Where the first of `vetoes` is, which are in journal order, that objects to the recovery `digest`. The
/// journal holds that first at `announced`, and it brought the device `recovered` (§4.6). Whoever was in
/// the set immediately before may object until `window` ends, also once a device of that recovery removed
/// it: otherwise whoever holds a stolen code could silence everybody before they read of it. A
/// device that was removed earlier has no voice, and neither has whom the recovery brought.
#[allow(clippy::too_many_arguments)]
pub(crate) fn first_objection(
    principal: PrincipalId,
    digest: [u8; 32],
    vetoes: &[(Signed<DeviceControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    announced: JournalPoint,
    recovered: DeviceId,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> Option<JournalPoint> {
    let named = vetoes.iter().filter(|(signed, veto_at)| {
        window.contains(&veto_at.at)
            && veto_at.at <= now
            && signed.statement.principal == principal
            && signed.statement.change == digest
    });
    let mut named = named.peekable();
    named.peek()?;
    let devices = device_set.members_before(announced);
    let keys: Vec<_> = devices
        .flat_map(|device| objects_with(device_set, device, announced, recovered))
        .collect();
    for (signed, veto_at) in named {
        if eligible_objection(device_set, signed, *veto_at, &keys) {
            return Some(*veto_at);
        }
    }
    None
}

/// A claimed key costs at most one signature check in either replay.
pub(crate) fn eligible_objection(
    set: &DeviceSet,
    veto: &Signed<DeviceControllerVeto>,
    at: JournalPoint,
    keys: &[KeySince],
) -> bool {
    let signer = &veto.statement.signer;
    keys.iter()
        .any(|key| key.key == *signer && set.held_by(key, at))
        && crate::known::verify(veto, signer).is_ok()
}

/// The keys `device` can object with to the recovery that brought `recovered`, which the journal holds at
/// `announced`: the one it had then, and each it rotated to until the journal held the objection. The
/// broker takes an objection by the same rule (`rtk-broker` `identity.rs`).
pub(crate) fn objects_with(
    device_set: &DeviceSet,
    device: DeviceId,
    announced: JournalPoint,
    recovered: DeviceId,
) -> Vec<KeySince> {
    if !device_set.member_before(device, announced)
        || device_set.recovered_through(device) == Some(recovered)
    {
        return Vec::new();
    }
    device_set.keys_from(device, announced)
}

/// Whether any of `vetoes` is a veto of `change_digest` by the recovery signer in force where the
/// veto was sequenced, inside `window`; a later rotation of the signer never takes it back.
fn has_recovery_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    vetoes: &[(Signed<RecoveryControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> bool {
    first_recovery_veto(principal, change_digest, vetoes, device_set, now, window).is_some()
}

pub(crate) fn recovery_objection(
    set: &DeviceSet,
    signed: &Signed<RecoveryControllerVeto>,
    at: JournalPoint,
    code: Option<VerifyingKey>,
) -> bool {
    if signed.statement.role.is_some() {
        return set.role_vetoes.get(&at.position) == Some(&signed.signature.to_bytes());
    }
    code.is_some_and(|key| crate::known::verify(signed, &key).is_ok())
}

/// Where the first of them is, as [`has_recovery_veto`] says.
pub(crate) fn first_recovery_veto(
    principal: PrincipalId,
    change_digest: [u8; 32],
    vetoes: &[(Signed<RecoveryControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    now: Timestamp,
    window: &Range<Timestamp>,
) -> Option<JournalPoint> {
    let mut vetoes = vetoes.iter();
    let first = vetoes.find(|(signed, veto_at)| {
        window.contains(&veto_at.at)
            && veto_at.at <= now
            && signed.statement.principal == principal
            && signed.statement.change == change_digest
            && recovery_objection(
                device_set,
                signed,
                *veto_at,
                device_set.recovery_key_at(*veto_at),
            )
    });
    first.map(|(_, veto_at)| *veto_at)
}

/// Evaluates a signed controller-set change under path 1 (threshold) or path 2 (one key plus
/// objection window). Veto times come from the authenticated journal/KT position, never the
/// signer. Callers supply the device set and controller set at the evaluated sequence.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_controller_change(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    owner: PrincipalId,
    now: Timestamp,
    sequenced_at: impl Into<JournalPoint>,
    objection_window: DurationMs,
    vetoes: &[(SignedControllerStatement, JournalPoint)],
    authority_veto: Option<(
        &Signed<IdentityAuthorityVeto>,
        &IdentityAuthorityKeyCertificate,
        &OrgRoot,
        Timestamp,
    )>,
    device_vetoes: &[(Signed<DeviceControllerVeto>, JournalPoint)],
    recovery_vetoes: &[(Signed<RecoveryControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    pending: &[PendingChange],
    bindings: &[ExternalRoleBinding],
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<ControllerEvaluation, IdentityError> {
    let ControllerStatementBody::ControllerChange {
        base_version,
        change,
        proposed_at,
    } = &statement.statement.body
    else {
        return Err(IdentityError::Invalid("not a controller change"));
    };
    let sequenced = sequenced_at.into();
    let sequenced_at = sequenced.at;
    if statement.statement.principal != owner
        || *base_version != set.version()
        || proposed_at.is_ahead_of(sequenced_at)
        || statement.statement.signed_at.is_ahead_of(sequenced_at)
    {
        return Err(IdentityError::PolicyDenied);
    }
    if device_set.principal() != owner {
        return Err(IdentityError::NotAdmitted);
    }
    let signer_ids = valid_controller_signers(
        set,
        statement,
        bindings,
        now,
        sequenced,
        kt_head_at,
        kt_max_staleness,
        verifier,
    )?;
    let count = signer_ids.len();
    let change_digest = statement
        .digest()
        .map_err(|_| IdentityError::Invalid("statement digest"))?;

    if pending.iter().any(|open| {
        open.digest != change_digest
            && open.principal == owner
            && open
                .signers
                .iter()
                .any(|signer| signer_ids.contains(signer))
    }) {
        return Err(IdentityError::PolicyDenied);
    }
    // A one-key set is deliberately never eligible for path 1. Its sole key can only open the
    // objection window, even though the wire threshold remains one.
    if effective_without_window(set, &statement.statement.body, count) {
        return Ok(ControllerEvaluation::Applied(apply_controller_change(
            set,
            change,
            &device_set.active_device_keys().collect::<Vec<_>>(),
        )?));
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let window_ends = objection_window_end(sequenced_at, objection_window)?;
    let window = objection_interval(sequenced, window_ends);
    let current_veto = if set.is_single_key() {
        has_authority_veto(owner, change_digest, authority_veto, now, &window)
    } else {
        has_controller_veto(
            set,
            owner,
            change_digest,
            &signer_ids,
            None,
            vetoes,
            bindings,
            now,
            &window,
            kt_head_at,
            kt_max_staleness,
            verifier,
        )? || has_device_veto(
            owner,
            change_digest,
            device_vetoes,
            device_set,
            now,
            &window,
        ) || has_recovery_veto(
            owner,
            change_digest,
            recovery_vetoes,
            device_set,
            now,
            &window,
        )
    };
    let mut competing_veto = false;
    for open in pending {
        if open.principal == owner
            && open.digest != change_digest
            && has_controller_veto(
                set,
                owner,
                change_digest,
                &signer_ids,
                Some(&open.signers),
                vetoes,
                bindings,
                now,
                &window,
                kt_head_at,
                kt_max_staleness,
                verifier,
            )?
            && has_controller_veto(
                set,
                owner,
                open.digest,
                &open.signers,
                Some(&signer_ids),
                vetoes,
                bindings,
                now,
                &(open.proposed_at..open.window_ends),
                kt_head_at,
                kt_max_staleness,
                verifier,
            )?
        {
            competing_veto = true;
            break;
        }
    }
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
            &device_set.active_device_keys().collect::<Vec<_>>(),
        )?));
    }
    Ok(ControllerEvaluation::Pending(PendingChange {
        principal: statement.statement.principal,
        digest: change_digest,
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
#[allow(clippy::too_many_arguments)]
pub fn evaluate_high_risk_statement(
    set: &WireControllerSet,
    statement: &SignedControllerStatement,
    owner: PrincipalId,
    now: Timestamp,
    sequenced_at: impl Into<JournalPoint>,
    objection_window: DurationMs,
    vetoes: &[(SignedControllerStatement, JournalPoint)],
    authority_veto: Option<(
        &Signed<IdentityAuthorityVeto>,
        &IdentityAuthorityKeyCertificate,
        &OrgRoot,
        Timestamp,
    )>,
    device_vetoes: &[(Signed<DeviceControllerVeto>, JournalPoint)],
    recovery_vetoes: &[(Signed<RecoveryControllerVeto>, JournalPoint)],
    device_set: &DeviceSet,
    pending: &[PendingChange],
    bindings: &[ExternalRoleBinding],
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<StatementEvaluation, IdentityError> {
    if device_set.principal() != owner {
        return Err(IdentityError::NotAdmitted);
    }
    if statement_risk(&statement.statement) != StatementRisk::HighRisk {
        return Err(IdentityError::Invalid("statement is not high-risk"));
    }
    let sequenced = sequenced_at.into();
    let sequenced_at = sequenced.at;
    if statement.statement.principal != owner
        || statement.statement.signed_at.is_ahead_of(sequenced_at)
    {
        return Err(IdentityError::PolicyDenied);
    }
    let signer_ids = valid_controller_signers(
        set,
        statement,
        bindings,
        now,
        sequenced,
        kt_head_at,
        kt_max_staleness,
        verifier,
    )?;

    let count = signer_ids.len();
    let digest = statement
        .digest()
        .map_err(|_| IdentityError::Invalid("statement digest"))?;
    if pending.iter().any(|open| {
        open.digest != digest
            && open.principal == owner
            && open
                .signers
                .iter()
                .any(|signer| signer_ids.contains(signer))
    }) {
        return Err(IdentityError::PolicyDenied);
    }
    if effective_without_window(set, &statement.statement.body, count) {
        return Ok(StatementEvaluation::Applied);
    }
    if count != 1 {
        return Err(IdentityError::PolicyDenied);
    }
    let window_ends = objection_window_end(sequenced_at, objection_window)?;
    let window = objection_interval(sequenced, window_ends);
    let vetoed = if set.is_single_key() {
        has_authority_veto(owner, digest, authority_veto, now, &window)
    } else {
        has_controller_veto(
            set,
            owner,
            digest,
            &signer_ids,
            None,
            vetoes,
            bindings,
            now,
            &window,
            kt_head_at,
            kt_max_staleness,
            verifier,
        )? || has_device_veto(owner, digest, device_vetoes, device_set, now, &window)
            || has_recovery_veto(owner, digest, recovery_vetoes, device_set, now, &window)
    };
    if vetoed {
        return Ok(StatementEvaluation::Vetoed);
    }
    if now >= window_ends {
        return Ok(StatementEvaluation::Applied);
    }
    Ok(StatementEvaluation::Pending(PendingChange {
        principal: statement.statement.principal,
        digest,
        base_version: set.version(),
        proposed_at: sequenced_at,
        window_ends,
        signers: signer_ids,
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
) -> Result<WireControllerSet, IdentityError> {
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
    Ok(set)
}

/// Check that the authenticator which `confirmed` names signed exactly that confirmation (§20.1
/// condition 1): it holds a key of `set`, the controllers of `principal` in force, bound to that role
/// and of a kind that signs only with a person at it. It proves somebody was there, and nothing
/// about what they were shown ([`crate::CustodyRecords::touch_separation`]).
#[allow(clippy::too_many_arguments)]
pub fn verify_presence(
    set: &WireControllerSet,
    principal: PrincipalId,
    confirmed: &CeremonyConfirmation,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    sequenced: impl Into<JournalPoint>,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<(), IdentityError> {
    let CeremonyChannel::HardwareAuthenticator(presence) = &confirmed.channel else {
        return Err(IdentityError::SeparationRequired);
    };
    let key = set
        .keys()
        .iter()
        .find(|key| key.id().is_ok_and(|id| id == presence.key))
        .filter(|key| crate::separation::needs_a_person(key))
        .ok_or(IdentityError::PolicyDenied)?;
    if verify_controller_material(
        key,
        &presence.signature,
        principal,
        rtk_proto::sign::classes::CEREMONY_PRESENCE,
        &confirmed.presence_statement(),
        bindings,
        now,
        sequenced.into(),
        kt_head_at,
        kt_max_staleness,
        verifier,
    )? {
        Ok(())
    } else {
        Err(IdentityError::SignatureInvalid)
    }
}

/// [`verify_presence`] for whoever knows `key` from its person's current entry in the log
/// (`rtk_kt::KtEntry::touch_key`), which says that it is their controller and in force.
pub fn verify_listed_presence(
    key: &KeyMaterial,
    confirmed: &CeremonyConfirmation,
) -> Result<(), IdentityError> {
    let CeremonyChannel::HardwareAuthenticator(presence) = &confirmed.channel else {
        return Err(IdentityError::SeparationRequired);
    };
    if !crate::separation::needs_a_person(key) || !key.id().is_ok_and(|id| id == presence.key) {
        return Err(IdentityError::PolicyDenied);
    }
    if verify_material_signature(
        key,
        &presence.signature,
        rtk_proto::sign::classes::CEREMONY_PRESENCE,
        &confirmed.presence_statement(),
        None,
        Some(&crate::SecurityKeysOnly),
    )? {
        Ok(())
    } else {
        Err(IdentityError::SignatureInvalid)
    }
}

/// Returns the typed F1 result for a human-required approval by one key. A touch of a security key is
/// not judged here: this caller has neither the person's controllers nor where their agents run.
pub fn require_human_separation(
    confirmation: Option<&Signed<CeremonyConfirmation>>,
    device_set: Option<&DeviceSet>,
    proposal: &Proposal,
    rendered: &str,
) -> Result<ControllerSeparation, IdentityError> {
    let Some(signed) = confirmation else {
        return Err(IdentityError::CeremonyRequired {
            proposal: proposal.id,
        });
    };
    let Some(device_set) = device_set else {
        return Err(IdentityError::SignatureInvalid);
    };
    let confirmed = &signed.statement;
    let device = device_set
        .device(confirmed.device)
        .filter(|device| device.is_active())
        .ok_or(IdentityError::NotAdmitted)?;
    signed
        .verify(&device.current_key())
        .map_err(|_| IdentityError::SignatureInvalid)?;
    if confirmed.proposal != proposal.id
        || proposal.principal != device_set.principal()
        || proposal.class != CeremonyClass::HumanApproval
        || confirmed.class != proposal.class
        || confirmed.decision != CeremonyDecision::Confirm
        || confirmed.confirmed_at < proposal.created_at
        || confirmed.confirmed_at >= proposal.expiry
        || confirmed.rendered
            != rendered_digest(proposal, rendered)
                .map_err(|_| IdentityError::Invalid("ceremony digest"))?
    {
        return Err(IdentityError::PolicyDenied);
    }
    match confirmed.channel {
        CeremonyChannel::SeparateDevice => Ok(ControllerSeparation::Cc1),
        CeremonyChannel::HardwareAuthenticator(_) | CeremonyChannel::SharedShell => {
            Err(IdentityError::SeparationRequired)
        }
    }
}
