//! Expiring recovery roles (§4.6, §4.11). An external key signs a detached authorization
//! for one action and a fresh, local signing key. The latter signs the existing typed
//! certificate, controller nomination and handover, or the veto or removal. Nothing outside
//! that action accepts the local key.

use crate::{
    BindingEvidence, BindingState, DeviceSet, ExternalRoleBinding, IdentityAttestation,
    IdentityError, IdentityEvent, IdentityRecord, JournaledIdentity, KeyMaterial,
};
use rtk_crypto::{KeyClass, StatementClass, VerifyingKey};
use rtk_proto::{
    BindingRole, ControllerSet, ControllerSignature, ControllerStatementBody, DeviceCertificate,
    SignedControllerStatement,
};
use rtk_types::{DeviceId, PrincipalId, Timestamp, defaults};
use serde::{Deserialize, Serialize};

pub const RECOVERY_MANDATE: StatementClass =
    StatementClass::new("ratatoskr.identity.external-recovery", KeyClass::Controller);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryAction {
    Admit(Box<DeviceCertificate>),
    Remove(DeviceId),
    Object([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryMandate {
    pub authorization: SignedControllerStatement,
    pub evidence: BindingEvidence,
    pub action: RecoveryAction,
    pub delegate: VerifyingKey,
    pub next: Option<VerifyingKey>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRoleUse {
    pub mandate: RecoveryMandate,
    pub signature: ControllerSignature,
}

impl RecoveryRoleUse {
    pub fn key(&self) -> Result<&KeyMaterial, IdentityError> {
        match &self.mandate.authorization.statement.body {
            ControllerStatementBody::RoleBinding(role)
                if role.role == BindingRole::RecoverySigner =>
            {
                Ok(&role.key)
            }
            _ => Err(IdentityError::PolicyDenied),
        }
    }

    /// Recheck both directions of the grant and the role signature. The grant's own
    /// authorization cannot be inferred from a signature over a new action. `enrolled` is the set of
    /// the credential, and `root` checks the authority's word on a later one.
    pub fn verify(
        &self,
        principal: PrincipalId,
        action: &RecoveryAction,
        at: Timestamp,
        enrolled: &ControllerSet,
        root: Option<&crate::OrgRoot>,
    ) -> Result<ExternalRoleBinding, IdentityError> {
        let m = &self.mandate;
        let signed = &m.authorization;
        let ControllerStatementBody::RoleBinding(role) = &signed.statement.body else {
            return Err(IdentityError::PolicyDenied);
        };
        let key = self.key()?;
        if &m.action != action
            || signed.statement.principal != principal
            || at < role.validity_start
            || at >= role.expiry
            || matches!(action, RecoveryAction::Object(_)) != m.next.is_none()
        {
            return Err(IdentityError::PolicyDenied);
        }
        let evidence = &m.evidence;
        let set = Self::granted_by(signed, evidence, enrolled, root)?;
        let binding = Self::grant(signed, evidence, set)?;
        if !crate::controller::verify_material_signature(
            key,
            &self.signature,
            RECOVERY_MANDATE,
            m,
            evidence.openpgp_certificate.as_deref(),
            None,
        )? {
            return Err(IdentityError::SignatureInvalid);
        }
        Ok(binding)
    }

    /// The controller set that every later use of the recovery role in `signed` is checked against.
    fn granted_by<'a>(
        signed: &SignedControllerStatement,
        evidence: &'a BindingEvidence,
        enrolled: &'a ControllerSet,
        root: Option<&crate::OrgRoot>,
    ) -> Result<&'a ControllerSet, IdentityError> {
        let Some(status) = &evidence.status else {
            return Ok(enrolled);
        };
        let status = crate::ControllerStatus::verify(
            status,
            signed.statement.principal,
            root.ok_or(IdentityError::PolicyInputStale)?,
            signed.statement.signed_at.max(status.statement.at),
        )?;
        Ok(&status.set)
    }

    /// A recovery role counts only if the set in force where the journal holds it is the one that
    /// its uses will be checked against. Otherwise it would be shown and refused when it is needed.
    pub fn require_usable(
        signed: &SignedControllerStatement,
        evidence: &BindingEvidence,
        in_force: &ControllerSet,
        enrolled: &ControllerSet,
        root: Option<&crate::OrgRoot>,
    ) -> Result<(), IdentityError> {
        let recovers = matches!(&signed.statement.body, ControllerStatementBody::RoleBinding(role)
            if role.role == BindingRole::RecoverySigner);
        if recovers && Self::granted_by(signed, evidence, enrolled, root)? != in_force {
            return Err(IdentityError::PolicyInputStale);
        }
        Ok(())
    }

    /// Only the exact signed use that the issuer accepted survives loss of a live grant.
    pub fn receipt(&self) -> Result<[u8; 32], IdentityError> {
        rtk_proto::tagged_digest("ratatoskr.identity.completed-recovery", self)
            .map_err(|_| IdentityError::SignatureInvalid)
    }

    /// Verify the two directions independently of any later use of this role.
    pub fn grant(
        signed: &SignedControllerStatement,
        evidence: &BindingEvidence,
        set: &ControllerSet,
    ) -> Result<ExternalRoleBinding, IdentityError> {
        Self::verified_grant(signed, evidence, set, BindingRole::RecoverySigner)
    }

    /// A detached controller or recovery grant, checked against its authorizing set.
    pub fn verified_grant(
        signed: &SignedControllerStatement,
        evidence: &BindingEvidence,
        set: &ControllerSet,
        expected: BindingRole,
    ) -> Result<ExternalRoleBinding, IdentityError> {
        let principal = signed.statement.principal;
        let ControllerStatementBody::RoleBinding(role) = &signed.statement.body else {
            return Err(IdentityError::PolicyDenied);
        };
        if role.role != expected
            || !matches!(
                expected,
                BindingRole::Controller | BindingRole::RecoverySigner
            )
        {
            return Err(IdentityError::PolicyDenied);
        }
        let key = &role.key;

        let attestation = IdentityAttestation::from_signatures(
            principal,
            key.clone(),
            role.validity_start,
            role.expiry,
            evidence.controller_signature.clone(),
            evidence.external_signature.clone(),
            evidence.external_key_expiry,
        )?;
        let max = defaults::KT_MAX_STALENESS;
        let issued = signed.statement.signed_at;
        let count = crate::valid_controller_signature_count(
            set,
            signed,
            &[],
            issued,
            issued,
            issued,
            max,
            None,
        )?;
        if count < usize::from(set.change_threshold()) {
            return Err(IdentityError::PolicyDenied);
        }
        let binding = match key {
            KeyMaterial::ExternalEd25519(key) | KeyMaterial::CloudKms { key, .. } => {
                ExternalRoleBinding::new_verified_ed25519(
                    principal,
                    role.role,
                    attestation,
                    set,
                    &[],
                    signed,
                    key,
                    issued,
                    Some(issued.into()),
                    issued,
                    max,
                    evidence.external_key_expiry,
                    None,
                )?
            }
            KeyMaterial::Ssh(_) if expected == BindingRole::Controller => {
                ExternalRoleBinding::new_verified_external(
                    principal,
                    role.role,
                    attestation,
                    set,
                    &[],
                    signed,
                    None,
                    issued,
                    Some(issued.into()),
                    issued,
                    max,
                    evidence.external_key_expiry,
                    None,
                )?
            }
            #[cfg(feature = "openpgp")]
            KeyMaterial::OpenPgp { fingerprint, .. } => {
                let armor = evidence
                    .openpgp_certificate
                    .as_deref()
                    .ok_or(IdentityError::SignatureInvalid)?;
                let cert = crate::OpenPgpCert::from_armored(armor)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                let mut binding = ExternalRoleBinding::new_verified_external(
                    principal,
                    role.role,
                    attestation,
                    set,
                    &[],
                    signed,
                    Some((&cert, fingerprint)),
                    issued,
                    Some(issued.into()),
                    issued,
                    max,
                    evidence.external_key_expiry,
                    None,
                )?;
                binding.attach_openpgp_certificate(armor)?;
                binding
            }
            _ => return Err(IdentityError::ExternalKeyUnavailable),
        };
        Ok(binding)
    }

    /// The public role that the home authority must have recorded before accepting this action.
    pub fn required_role(
        &self,
        principal: PrincipalId,
        action: &RecoveryAction,
        at: Timestamp,
        enrolled: &ControllerSet,
        root: Option<&crate::OrgRoot>,
    ) -> Result<rtk_proto::CredentialRole, IdentityError> {
        let binding = self.verify(principal, action, at, enrolled, root)?;
        Self::credential_role(&binding)
    }

    fn credential_role(
        binding: &ExternalRoleBinding,
    ) -> Result<rtk_proto::CredentialRole, IdentityError> {
        Ok(rtk_proto::CredentialRole {
            key: binding
                .key()
                .id()
                .map_err(|_| IdentityError::SignatureInvalid)?,
            role: BindingRole::RecoverySigner,
            valid_from: binding.validity_start(),
            expires: binding.expiry(),
        })
    }

    /// A policy decision at a new head must additionally find this exact grant in force.
    pub fn live(
        &self,
        bindings: &[ExternalRoleBinding],
        now: Timestamp,
        head: Timestamp,
        bounds: &rtk_types::SecurityBounds,
    ) -> Result<(), IdentityError> {
        let m = &self.mandate;
        let key = self.key()?;
        let ControllerStatementBody::RoleBinding(role) = &m.authorization.statement.body else {
            return Err(IdentityError::PolicyDenied);
        };
        for b in bindings {
            if b.principal() == m.authorization.statement.principal
                && b.key() == key
                && b.role() == BindingRole::RecoverySigner
                && b.validity_start() == role.validity_start
                && b.expiry() == role.expiry
                && matches!(
                    b.state(
                        now,
                        bounds.external_key_status_polling(),
                        now,
                        head,
                        bounds.kt_max_staleness()
                    )?,
                    BindingState::Live | BindingState::ExternalStatusStale
                )
            {
                return Ok(());
            }
        }
        Err(IdentityError::PolicyDenied)
    }

    pub(crate) fn recorded<'a>(
        &self,
        set: &DeviceSet,
        prefix: impl Iterator<Item = &'a JournaledIdentity>,
        at: Timestamp,
    ) -> bool {
        let Some(initial) = set.enrolled_controllers.as_ref() else {
            return false;
        };
        let root = set.history_root();
        let Ok(binding) = self.verify(set.principal(), &self.mandate.action, at, initial, root)
        else {
            return false;
        };
        let Ok(id) = binding.binding_id() else {
            return false;
        };
        let Ok(digest) = self.mandate.authorization.digest() else {
            return false;
        };
        let mut evidence = false;
        let mut grant_position = None;
        let certified =
            Self::credential_role(&binding).is_ok_and(|role| set.certified_roles.contains(&role));
        let prefix: Vec<_> = prefix.collect();
        let cx = crate::IdentityContext::for_history(set, initial, root, at);
        // Whoever controls the identity where the revocation stands, whatever set granted the role.
        let revoked = |proof, revocation, entry: &JournaledIdentity| {
            let point = entry.point();
            crate::journal::controllers_at(&prefix, &cx, at, point).is_some_and(|controllers| {
                binding
                    .authorizes(
                        proof,
                        revocation,
                        &controllers,
                        &[],
                        set,
                        point,
                        at,
                        at,
                        defaults::KT_MAX_STALENESS,
                        None,
                    )
                    .is_ok()
            })
        };
        for entry in &prefix {
            match &entry.event {
                IdentityEvent::Record(IdentityRecord::BindingEvidence {
                    principal,
                    statement,
                    evidence: held,
                }) if *principal == set.principal()
                    && *statement == digest
                    && held == &self.mandate.evidence =>
                {
                    evidence = true
                }
                IdentityEvent::Statement(signed)
                    if evidence && signed == &self.mandate.authorization =>
                {
                    grant_position.get_or_insert(entry.position);
                }
                IdentityEvent::Record(IdentityRecord::BindingRevocation { proof, revocation })
                    if revocation.binding == id && revoked(proof, revocation, entry) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        certified
            || self
                .receipt()
                .is_ok_and(|digest| set.recovery_receipts.contains(&digest))
            || grant_position
                .is_some_and(|position| crate::journal::grant_applied(&prefix, &cx, at, position))
    }
}
