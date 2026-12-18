//! Pinned organization roots, identity-authority key chains and foreign-authority freshness.

use std::collections::BTreeMap;

use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{Signed, Statement};
use rtk_types::{OrgId, Timestamp};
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
/// Root-signed compromise statement. The suspect range is sequenced separately from the signer
/// timestamp and causes controller/consent changes in that range to be reverted.
pub const ORG_ROOT_COMPROMISE: StatementClass =
    StatementClass::new("ratatoskr.identity.org-root-compromise", KeyClass::OrgRoot);

/// A pinned organization root.  Root compromise is represented explicitly; it makes foreign
/// admissions stale until an out-of-band re-pin.
///
/// It serializes so a client can persist its live pinned state (rotations and compromise
/// applied since installation, §18.6); only the client's own store may supply that state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRoot {
    org: OrgId,
    key: VerifyingKey,
    generation: u64,
    compromised: bool,
    compromised_since: Option<Timestamp>,
    signer_threshold: u8,
    identity_authorities: BTreeMap<[u8; 32], IdentityAuthorityKeyCertificate>,
    namespace: Option<String>,
}

impl OrgRoot {
    /// A newly pinned root.
    pub fn new(org: OrgId, key: VerifyingKey) -> Self {
        Self {
            org,
            key,
            generation: 0,
            compromised: false,
            compromised_since: None,
            signer_threshold: 1,
            identity_authorities: BTreeMap::new(),
            namespace: None,
        }
    }

    /// Organization identifier.
    pub fn org(&self) -> OrgId {
        self.org
    }

    /// Namespace cryptographically bound to this pinned org root (F4).
    pub fn namespace(&self) -> Option<&str> {
        self.namespace.as_deref()
    }

    /// Pins an org's domain assertion under its already pinned root. A domain cannot be
    /// relabeled by an online authority or a broker; changing orgs requires a new principal.
    pub fn pin_namespace(
        &mut self,
        signed: &rtk_proto::Signed<OrgNamespace>,
    ) -> Result<(), IdentityError> {
        let binding = signed
            .verify(&self.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let normalized = crate::normalize_handle(&format!("namespace@{}", binding.domain))?;
        if self.compromised
            || binding.org != self.org
            || binding.root_generation != self.generation
            || normalized.org != binding.domain
            || self
                .namespace
                .as_ref()
                .is_some_and(|domain| *domain != binding.domain)
        {
            return Err(IdentityError::PolicyDenied);
        }
        self.namespace = Some(binding.domain.clone());
        Ok(())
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

    /// Sequencing time from the signed root-compromise statement, when one was recorded.
    pub fn compromised_since(&self) -> Option<Timestamp> {
        self.compromised_since
    }

    /// Whether a record sequenced at `sequenced_at` falls in the signed suspect range.
    pub fn statement_is_suspect(&self, sequenced_at: Timestamp) -> bool {
        self.compromised_since
            .is_some_and(|since| sequenced_at >= since)
    }

    /// Re-pins a witnessed replacement root out of band.
    pub fn repin(&mut self, replacement: VerifyingKey) {
        self.key = replacement;
        self.generation = self.generation.saturating_add(1);
        self.compromised = false;
        self.compromised_since = None;
        self.identity_authorities.clear();
    }

    /// Pins an identity-authority certificate under this root. The certificate is the only source
    /// of keys that may satisfy a later root-rotation threshold.
    pub fn pin_identity_authority(
        &mut self,
        certificate: IdentityAuthorityKeyCertificate,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        certificate.verify(self, now)?;
        self.identity_authorities
            .insert(certificate.key.to_bytes(), certificate);
        Ok(())
    }

    /// The identity-authority certificate this root pinned for `key`, if any: after a rotation,
    /// the org re-certifies its online keys under the new root and clients pin them here.
    pub fn authority(&self, key: &VerifyingKey) -> Option<&IdentityAuthorityKeyCertificate> {
        self.identity_authorities.get(&key.to_bytes())
    }

    /// Sets the org's rotation signer threshold, enforcing the registry's non-zero count.
    pub fn set_signer_threshold(&mut self, threshold: u8) -> Result<(), IdentityError> {
        if threshold == 0 {
            return Err(IdentityError::PolicyDenied);
        }
        self.signer_threshold = threshold;
        Ok(())
    }

    /// Applies a signed compromise statement at the current root.
    pub fn apply_compromise(
        &mut self,
        statement: &Signed<RootCompromiseStatement>,
    ) -> Result<(), IdentityError> {
        if statement.statement.org != self.org || statement.statement.root != self.key {
            return Err(IdentityError::PolicyDenied);
        }
        statement
            .verify(&self.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        self.compromised = true;
        let since = statement.statement.compromised_since;
        self.compromised_since = Some(self.compromised_since.map_or(since, |old| old.min(since)));
        Ok(())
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
            || statement.generation != self.generation.saturating_add(1)
        {
            return Err(IdentityError::PolicyDenied);
        }
        statement.verify(self, now)?;
        self.key = statement.new_root;
        self.generation = self.generation.saturating_add(1);
        self.compromised = false;
        self.compromised_since = None;
        self.identity_authorities.clear();
        Ok(())
    }
}

pub const ORG_NAMESPACE: StatementClass =
    StatementClass::new("ratatoskr.identity.org-namespace", KeyClass::OrgRoot);

/// The org-ID/domain association verified against a client's pinned root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgNamespace {
    pub org: OrgId,
    pub domain: String,
    pub root_generation: u64,
}
impl Statement for OrgNamespace {
    fn statement_class(&self) -> StatementClass {
        ORG_NAMESPACE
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
    /// Expected next root generation.
    pub generation: u64,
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
    generation: u64,
    threshold: u8,
}

/// Root compromise declaration carrying the KT suspect-range start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCompromiseStatement {
    /// Organization.
    pub org: OrgId,
    /// Root being compromised.
    pub root: VerifyingKey,
    /// Sequencing-time suspect range start.
    pub compromised_since: Timestamp,
}

impl Statement for RootCompromiseStatement {
    fn statement_class(&self) -> StatementClass {
        ORG_ROOT_COMPROMISE
    }
}

impl SignedOrgRootRotation {
    /// Builds a rotation with an old-root signature and a threshold of org signer signatures.
    pub fn sign(
        org: OrgId,
        old_root: &SigningKey,
        new_root: VerifyingKey,
        org_signers: &[&SigningKey],
        threshold: u8,
        generation: u64,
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
            generation,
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
            generation: body.generation,
            threshold,
            signer_signatures,
            old_root_signature,
        })
    }

    /// Verifies both required signature classes and distinct signer count.
    pub fn verify(&self, current: &OrgRoot, now: Timestamp) -> Result<(), IdentityError> {
        if self.old_root != current.key
            || self.org != current.org
            || self.threshold != current.signer_threshold
            || self.generation != current.generation.saturating_add(1)
            || self.threshold == 0
        {
            return Err(IdentityError::SignatureInvalid);
        }
        let body = RootRotationBody {
            org: self.org,
            old_root: self.old_root,
            new_root: self.new_root,
            issued_at: self.issued_at,
            generation: self.generation,
            threshold: self.threshold,
        };
        current
            .key
            .verify(ORG_ROOT_ROTATION, &body, &self.old_root_signature)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let mut seen = std::collections::BTreeSet::new();
        for (key, signature) in &self.signer_signatures {
            let Some(pinned) = current.identity_authorities.get(&key.to_bytes()) else {
                continue;
            };
            if now < pinned.issued_at || now >= pinned.expiry {
                continue;
            }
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
        if self.org != root.org || now < self.issued_at || now >= self.expiry {
            return Err(IdentityError::NotAdmitted);
        }
        if root.compromised {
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

/// Validates a role-binding lifetime against the one-year registry ceiling and the external key's
/// own expiry.
pub fn check_external_binding_lifetime(
    start: Timestamp,
    expiry: Timestamp,
    external_key_expiry: Option<Timestamp>,
) -> Result<(), IdentityError> {
    if expiry <= start {
        return Err(IdentityError::BoundViolated(
            rtk_types::Param::ExternalKeyRoleBindingLifetime,
        ));
    }
    rtk_types::defaults::Param::ExternalKeyRoleBindingLifetime
        .check(rtk_types::defaults::Value::Duration(
            expiry.saturating_since(start),
        ))
        .map_err(|_| {
            IdentityError::BoundViolated(rtk_types::Param::ExternalKeyRoleBindingLifetime)
        })?;
    if external_key_expiry.is_some_and(|key_expiry| expiry > key_expiry) {
        return Err(IdentityError::BoundViolated(
            rtk_types::Param::ExternalKeyRoleBindingLifetime,
        ));
    }
    Ok(())
}
