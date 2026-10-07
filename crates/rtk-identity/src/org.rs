//! Pinned organization roots, identity-authority key chains and foreign-authority freshness.

use std::collections::BTreeMap;

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_types::{DurationMs, OrgId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::error::IdentityError;

/// Domain class for a root rotation signed by the old root.
pub const ORG_ROOT_ROTATION: StatementClass =
    StatementClass::new("ratatoskr.identity.org-root-rotation", KeyClass::OrgRoot);
/// Domain class for the threshold signatures of the organization's signers.
pub const ORG_ROOT_ROTATION_SIGNER: StatementClass = StatementClass::new(
    "ratatoskr.identity.org-root-rotation-signer",
    KeyClass::IdentityAuthority,
);
/// Domain class for an identity-authority key certificate.
pub const IDENTITY_AUTHORITY_KEY: StatementClass =
    StatementClass::new("ratatoskr.identity.authority-key", KeyClass::OrgRoot);

/// A pinned organization root.  Root compromise is represented explicitly; it makes foreign
/// admissions stale until an out-of-band re-pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrgRoot {
    org: OrgId,
    key: VerifyingKey,
    generation: u64,
    compromised: bool,
}

impl OrgRoot {
    /// A newly pinned root.
    pub fn new(org: OrgId, key: VerifyingKey) -> Self {
        Self {
            org,
            key,
            generation: 0,
            compromised: false,
        }
    }

    /// Organization identifier.
    pub fn org(&self) -> OrgId {
        self.org
    }

    /// Pinned public key.
    pub fn key(&self) -> VerifyingKey {
        self.key
    }

    /// Root generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this root is marked compromised.
    pub fn is_compromised(&self) -> bool {
        self.compromised
    }

    /// Marks a pinned root compromised.  This is a local decision until a new root is pinned
    /// out-of-band.
    pub fn mark_compromised(&mut self) {
        self.compromised = true;
    }

    /// Re-pins a witnessed replacement root out of band.
    pub fn repin(&mut self, replacement: VerifyingKey) {
        self.key = replacement;
        self.generation = self.generation.saturating_add(1);
        self.compromised = false;
    }

    /// Validates and applies a root rotation requiring the old root and signer threshold.
    pub fn apply_rotation(
        &mut self,
        statement: &SignedOrgRootRotation,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if self.compromised
            || statement.org != self.org
            || statement.old_root != self.key
            || now < statement.issued_at
        {
            return Err(IdentityError::PolicyDenied);
        }
        statement.verify(self, now)?;
        self.key = statement.new_root;
        self.generation = self.generation.saturating_add(1);
        self.compromised = false;
        Ok(())
    }
}

/// A root rotation record.  The old root signature and threshold signer signatures cover the
/// same canonical record under distinct domain-separated classes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOrgRootRotation {
    /// Organization.
    pub org: OrgId,
    /// Root key being replaced.
    pub old_root: VerifyingKey,
    /// New pinned root key.
    pub new_root: VerifyingKey,
    /// When the rotation was proposed.
    pub issued_at: Timestamp,
    /// Required signer threshold.
    pub threshold: u8,
    /// Signer keys and their signatures.
    pub signer_signatures: Vec<(VerifyingKey, Signature)>,
    /// Old-root signature.
    pub old_root_signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct RootRotationBody {
    org: OrgId,
    old_root: VerifyingKey,
    new_root: VerifyingKey,
    issued_at: Timestamp,
    threshold: u8,
}

impl SignedOrgRootRotation {
    /// Builds a rotation with an old-root signature and a threshold of org signer signatures.
    pub fn sign(
        org: OrgId,
        old_root: &SigningKey,
        new_root: VerifyingKey,
        org_signers: &[&SigningKey],
        threshold: u8,
        issued_at: Timestamp,
    ) -> Result<Self, IdentityError> {
        if old_root.class() != KeyClass::OrgRoot
            || threshold == 0
            || usize::from(threshold) > org_signers.len()
        {
            return Err(IdentityError::PolicyDenied);
        }
        if org_signers
            .iter()
            .any(|signer| signer.class() != KeyClass::IdentityAuthority)
        {
            return Err(IdentityError::PolicyDenied);
        }
        let body = RootRotationBody {
            org,
            old_root: old_root.verifying_key(),
            new_root,
            issued_at,
            threshold,
        };
        let old_root_signature = old_root
            .sign(ORG_ROOT_ROTATION, &body)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let signer_signatures = org_signers
            .iter()
            .map(|signer| {
                Ok((
                    signer.verifying_key(),
                    signer
                        .sign(ORG_ROOT_ROTATION_SIGNER, &body)
                        .map_err(|_| IdentityError::SignatureInvalid)?,
                ))
            })
            .collect::<Result<Vec<_>, IdentityError>>()?;
        Ok(Self {
            org,
            old_root: body.old_root,
            new_root,
            issued_at,
            threshold,
            signer_signatures,
            old_root_signature,
        })
    }

    /// Verifies both required signature classes and distinct signer count.
    pub fn verify(&self, current: &OrgRoot, _now: Timestamp) -> Result<(), IdentityError> {
        if self.old_root != current.key || self.org != current.org || self.threshold == 0 {
            return Err(IdentityError::SignatureInvalid);
        }
        let body = RootRotationBody {
            org: self.org,
            old_root: self.old_root,
            new_root: self.new_root,
            issued_at: self.issued_at,
            threshold: self.threshold,
        };
        current
            .key
            .verify(ORG_ROOT_ROTATION, &body, &self.old_root_signature)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let mut seen = std::collections::BTreeSet::new();
        for (key, signature) in &self.signer_signatures {
            if key
                .verify(ORG_ROOT_ROTATION_SIGNER, &body, signature)
                .is_ok()
            {
                seen.insert(key.to_bytes());
            }
        }
        if seen.len() < usize::from(self.threshold) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }
}

/// An online identity-authority signing key certified by the pinned root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuthorityKeyCertificate {
    /// Organization.
    pub org: OrgId,
    /// Online authority key.
    pub key: VerifyingKey,
    /// Validity interval.
    pub issued_at: Timestamp,
    /// Expiry.
    pub expiry: Timestamp,
    /// Root signature over the certificate body.
    pub root_signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AuthorityKeyBody {
    org: OrgId,
    key: VerifyingKey,
    issued_at: Timestamp,
    expiry: Timestamp,
}

impl IdentityAuthorityKeyCertificate {
    /// Signs a short-lived online authority certificate with an org root key.
    pub fn sign(
        org: OrgId,
        key: VerifyingKey,
        issued_at: Timestamp,
        expiry: Timestamp,
        root: &SigningKey,
    ) -> Result<Self, IdentityError> {
        if root.class() != KeyClass::OrgRoot || expiry <= issued_at {
            return Err(IdentityError::PolicyDenied);
        }
        let body = AuthorityKeyBody {
            org,
            key,
            issued_at,
            expiry,
        };
        let root_signature = root
            .sign(IDENTITY_AUTHORITY_KEY, &body)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Ok(Self {
            org,
            key,
            issued_at,
            expiry,
            root_signature,
        })
    }

    /// Verifies root certification and validity at `now`.
    pub fn verify(&self, root: &OrgRoot, now: Timestamp) -> Result<(), IdentityError> {
        if self.org != root.org || now < self.issued_at || now >= self.expiry || root.compromised {
            return Err(IdentityError::PolicyInputStale);
        }
        let body = AuthorityKeyBody {
            org: self.org,
            key: self.key,
            issued_at: self.issued_at,
            expiry: self.expiry,
        };
        root.key
            .verify(IDENTITY_AUTHORITY_KEY, &body, &self.root_signature)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// Status of a foreign org's admission evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ForeignAdmissionStatus {
    /// Root is pinned and healthy.
    Fresh,
    /// Root was compromised and needs out-of-band repinning.
    Stale,
    /// No root is pinned.
    Unknown,
}

/// Pinned roots used to evaluate foreign authorities.  It deliberately grants no authority by
/// itself; space policy must still delegate a scope to the foreign org.
#[derive(Clone, Debug, Default)]
pub struct ForeignAuthorityStore {
    roots: BTreeMap<OrgId, OrgRoot>,
}

impl ForeignAuthorityStore {
    /// Pins a root.
    pub fn pin(&mut self, root: OrgRoot) {
        self.roots.insert(root.org(), root);
    }

    /// Marks a root compromised.
    pub fn mark_compromised(&mut self, org: OrgId) -> Result<(), IdentityError> {
        self.roots
            .get_mut(&org)
            .ok_or(IdentityError::PolicyDenied)?
            .mark_compromised();
        Ok(())
    }

    /// Re-pins a root out-of-band.
    pub fn repin(&mut self, org: OrgId, key: VerifyingKey) -> Result<(), IdentityError> {
        self.roots
            .get_mut(&org)
            .ok_or(IdentityError::PolicyDenied)?
            .repin(key);
        Ok(())
    }

    /// Current freshness state.
    pub fn status(&self, org: OrgId) -> ForeignAdmissionStatus {
        match self.roots.get(&org) {
            Some(root) if root.is_compromised() => ForeignAdmissionStatus::Stale,
            Some(_) => ForeignAdmissionStatus::Fresh,
            None => ForeignAdmissionStatus::Unknown,
        }
    }

    /// Returns a pinned root.
    pub fn root(&self, org: OrgId) -> Option<&OrgRoot> {
        self.roots.get(&org)
    }
}

/// Ensures a foreign role is used only in a scope explicitly delegated by the space policy.
pub fn foreign_scope_allowed(delegated_scopes: &[String], requested_scope: &str) -> bool {
    delegated_scopes
        .iter()
        .any(|scope| scope == requested_scope)
}

/// Validates a role-binding lifetime against the one-year registry ceiling and the external key's
/// own expiry.
pub fn check_external_binding_lifetime(
    start: Timestamp,
    expiry: Timestamp,
    external_key_expiry: Option<Timestamp>,
) -> Result<(), IdentityError> {
    if expiry <= start
        || expiry.saturating_since(start) > DurationMs::from_days(365)
        || external_key_expiry.is_some_and(|key_expiry| expiry > key_expiry)
    {
        return Err(IdentityError::BoundViolated(
            rtk_types::Param::ExternalKeyRoleBindingLifetime,
        ));
    }
    Ok(())
}
