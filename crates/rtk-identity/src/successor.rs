//! F4 successor attestations are statements of linkage, never carried-over authority.
use crate::{ExternalRoleBinding, IdentityError, KeyMaterial, Principal, normalize_handle};
use rtk_crypto::{KeyClass, SigningKey, StatementClass};
use rtk_proto::{ControllerKeyId, ControllerSignature};
use rtk_types::{DurationMs, OrgId, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

pub const SUCCESSOR_FROM: StatementClass =
    StatementClass::new("ratatoskr.identity.successor.from", KeyClass::Controller);
pub const SUCCESSOR_TO: StatementClass =
    StatementClass::new("ratatoskr.identity.successor.to", KeyClass::Controller);

/// Names two distinct principals in distinct organizations. The optional absolute deadline is
/// the old principal's explicit opt-in to forwarding, bounded to 90 days from issuance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessorAttestation {
    pub from_principal: PrincipalId,
    pub from_org: OrgId,
    pub from_handle: String,
    pub to_principal: PrincipalId,
    pub to_org: OrgId,
    pub to_handle: String,
    pub issued_at: Timestamp,
    pub expiry: Timestamp,
    pub forward_until: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSuccessorAttestation {
    pub statement: SuccessorAttestation,
    /// Public certificates for detached signatures. The two fingerprints come from KT.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub certificates: std::collections::BTreeMap<ControllerKeyId, String>,
    pub from_signatures: Vec<(ControllerKeyId, ControllerSignature)>,
    pub to_signatures: Vec<(ControllerKeyId, ControllerSignature)>,
}

/// Only verification of both directions constructs this data. It contains no grant, role or
/// membership token; consumers may render it or publish the expressly authorized forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSuccessorAttestation {
    statement: SuccessorAttestation,
    verified_at: Timestamp,
}
impl VerifiedSuccessorAttestation {
    pub fn statement(&self) -> &SuccessorAttestation {
        &self.statement
    }
    pub fn verified_at(&self) -> Timestamp {
        self.verified_at
    }
}

impl SignedSuccessorAttestation {
    fn side(&self, principal: PrincipalId) -> Result<StatementClass, IdentityError> {
        if principal == self.statement.from_principal {
            Ok(SUCCESSOR_FROM)
        } else if principal == self.statement.to_principal {
            Ok(SUCCESSOR_TO)
        } else {
            Err(IdentityError::PolicyDenied)
        }
    }

    /// Bytes for the selected controller's detached signature. WebAuthn uses their SHA-256.
    pub fn signing_bytes(&self, principal: PrincipalId) -> Result<Vec<u8>, IdentityError> {
        rtk_crypto::signed_bytes(self.side(principal)?, &self.statement)
            .map_err(|_| IdentityError::Invalid("successor statement"))
    }

    /// Accumulate one signature without replacing another controller's contribution.
    /// Untrusted until both use thresholds have been checked.
    pub fn contribute(
        &mut self,
        principal: PrincipalId,
        key: &KeyMaterial,
        signature: ControllerSignature,
        certificate: Option<String>,
    ) -> Result<(), IdentityError> {
        self.side(principal)?;
        let id = key
            .id()
            .map_err(|_| IdentityError::Invalid("controller id"))?;
        let signatures = if principal == self.statement.from_principal {
            &mut self.from_signatures
        } else {
            &mut self.to_signatures
        };
        signatures.retain(|(held, _)| *held != id);
        signatures.push((id, signature));
        if let Some(cert) = certificate {
            self.certificates.insert(id, cert);
        }
        Ok(())
    }

    pub fn sign_ed25519(
        statement: SuccessorAttestation,
        from: &[&SigningKey],
        to: &[&SigningKey],
    ) -> Result<Self, IdentityError> {
        let sign = |keys: &[&SigningKey], class| {
            keys.iter()
                .map(|key| {
                    Ok((
                        KeyMaterial::Ed25519(key.verifying_key())
                            .id()
                            .map_err(|_| IdentityError::Invalid("controller id"))?,
                        ControllerSignature::Ed25519(
                            key.sign(class, &statement)
                                .map_err(|_| IdentityError::SignatureInvalid)?,
                        ),
                    ))
                })
                .collect::<Result<Vec<_>, IdentityError>>()
        };
        let from_signatures = sign(from, SUCCESSOR_FROM)?;
        let to_signatures = sign(to, SUCCESSOR_TO)?;
        Ok(Self {
            statement,
            certificates: Default::default(),
            from_signatures,
            to_signatures,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        &self,
        from: &Principal,
        to: &Principal,
        from_bindings: &[ExternalRoleBinding],
        to_bindings: &[ExternalRoleBinding],
        now: Timestamp,
        head: Timestamp,
        max_staleness: DurationMs,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<VerifiedSuccessorAttestation, IdentityError> {
        self.verify_credentials(
            from.credential(),
            to.credential(),
            from_bindings,
            to_bindings,
            now,
            head,
            max_staleness,
            verifier,
        )?;
        Ok(VerifiedSuccessorAttestation {
            statement: self.statement.clone(),
            verified_at: now,
        })
    }

    /// Verify against the current credentials, handle attributes and controller sets
    /// authenticated by the caller at both home logs (§13.9). No authority is returned.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_credentials(
        &self,
        from: &rtk_proto::PrincipalCredential,
        to: &rtk_proto::PrincipalCredential,
        from_bindings: &[ExternalRoleBinding],
        to_bindings: &[ExternalRoleBinding],
        now: Timestamp,
        head: Timestamp,
        max_staleness: DurationMs,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<(), IdentityError> {
        self.check_parties(from, to, now)?;
        let statement = &self.statement;
        for (principal, bindings, signatures, class) in [
            (from, from_bindings, &self.from_signatures, SUCCESSOR_FROM),
            (to, to_bindings, &self.to_signatures, SUCCESSOR_TO),
        ] {
            let set = principal
                .controller_set
                .as_ref()
                .ok_or(IdentityError::PolicyDenied)?;
            // Each set's use threshold signs this informational statement. It does not change
            // either controller set, carry authority, or satisfy an admission policy.
            if crate::controller::count_controller_proof(
                set,
                principal.principal_id,
                class,
                statement,
                signatures,
                bindings,
                now,
                now.into(),
                head,
                max_staleness,
                verifier,
            )? < usize::from(set.use_threshold())
            {
                return Err(IdentityError::PolicyDenied);
            }
        }
        Ok(())
    }
}

impl SignedSuccessorAttestation {
    fn check_parties(
        &self,
        from: &rtk_proto::PrincipalCredential,
        to: &rtk_proto::PrincipalCredential,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        let statement = &self.statement;
        let old = normalize_handle(&statement.from_handle)?;
        let new = normalize_handle(&statement.to_handle)?;
        if statement.from_principal != from.principal_id
            || statement.from_org != from.org
            || statement.to_principal != to.principal_id
            || statement.to_org != to.org
            || from.principal_id == to.principal_id
            || from.org == to.org
            || old.org == new.org
            || from.handle.as_deref() != Some(statement.from_handle.as_str())
            || to.handle.as_deref() != Some(statement.to_handle.as_str())
            || old.as_str() != statement.from_handle
            || new.as_str() != statement.to_handle
            || now < statement.issued_at
            || now >= statement.expiry
            || now >= from.expiry
            || now >= to.expiry
            || statement.forward_until.is_some_and(|until| {
                until <= statement.issued_at
                    || until > statement.expiry
                    || until.saturating_since(statement.issued_at) > DurationMs::from_days(90)
            })
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }

    /// Check a partial or complete proof against the two current home-log lookups. The driver
    /// supplies only external roles live at the authenticated head of the respective log.
    pub fn complete_at_heads(
        &self,
        from: &rtk_proto::PrincipalCredential,
        to: &rtk_proto::PrincipalCredential,
        now: Timestamp,
        live: impl Fn(PrincipalId, ControllerKeyId) -> bool,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<bool, IdentityError> {
        self.check_parties(from, to, now)?;
        let mut complete = true;
        for (principal, signatures) in [(from, &self.from_signatures), (to, &self.to_signatures)] {
            let set = principal
                .controller_set
                .as_ref()
                .ok_or(IdentityError::PolicyDenied)?;
            let mut seen = std::collections::BTreeSet::new();
            for (id, signature) in signatures {
                let key = set
                    .keys()
                    .iter()
                    .find(|key| key.id().ok() == Some(*id))
                    .ok_or(IdentityError::PolicyDenied)?;
                if !seen.insert(*id)
                    || (!matches!(key, KeyMaterial::Ed25519(_))
                        && !live(principal.principal_id, *id))
                    || !crate::controller::verify_material_signature(
                        key,
                        signature,
                        self.side(principal.principal_id)?,
                        &self.statement,
                        self.certificates.get(id).map(String::as_str),
                        verifier,
                    )?
                {
                    return Err(IdentityError::SignatureInvalid);
                }
            }
            complete &= seen.len() >= usize::from(set.use_threshold());
        }
        Ok(complete)
    }
}
