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
        let statement = &self.statement;
        let old = normalize_handle(&statement.from_handle)?;
        let new = normalize_handle(&statement.to_handle)?;
        if statement.from_principal != from.id()
            || statement.from_org != from.org()
            || statement.to_principal != to.id()
            || statement.to_org != to.org()
            || from.id() == to.id()
            || from.org() == to.org()
            || old.org == new.org
            || from.credential().handle.as_deref() != Some(statement.from_handle.as_str())
            || to.credential().handle.as_deref() != Some(statement.to_handle.as_str())
            || old.as_str() != statement.from_handle
            || new.as_str() != statement.to_handle
            || now < statement.issued_at
            || now >= statement.expiry
            || now >= from.credential().expiry
            || now >= to.credential().expiry
            || statement.forward_until.is_some_and(|until| {
                until <= statement.issued_at
                    || until > statement.expiry
                    || until.saturating_since(statement.issued_at) > DurationMs::from_days(90)
            })
        {
            return Err(IdentityError::PolicyDenied);
        }
        for (principal, bindings, signatures, class) in [
            (from, from_bindings, &self.from_signatures, SUCCESSOR_FROM),
            (to, to_bindings, &self.to_signatures, SUCCESSOR_TO),
        ] {
            let set = principal
                .credential()
                .controller_set
                .as_ref()
                .ok_or(IdentityError::PolicyDenied)?;
            // Each set's use threshold signs this informational statement. It does not change
            // either controller set, carry authority, or satisfy an admission policy.
            if crate::controller::count_controller_proof(
                set,
                principal.id(),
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
        Ok(VerifiedSuccessorAttestation {
            statement: statement.clone(),
            verified_at: now,
        })
    }
}
