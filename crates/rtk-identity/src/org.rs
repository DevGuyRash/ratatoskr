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
/// Domain class for the new root's signature over the rotation that ends in it.
pub const ORG_ROOT_ROTATION_NEW: StatementClass = StatementClass::new(
    "ratatoskr.identity.org-root-rotation-new",
    KeyClass::OrgRoot,
);
/// Domain class for an identity-authority key certificate.
pub const IDENTITY_AUTHORITY_KEY: StatementClass =
    StatementClass::new("ratatoskr.identity.authority-key", KeyClass::OrgRoot);
/// Root-signed compromise statement. The suspect range is sequenced separately from the signer
/// timestamp and causes controller/consent changes in that range to be reverted.
pub const ORG_ROOT_COMPROMISE: StatementClass =
    StatementClass::new("ratatoskr.identity.org-root-compromise", KeyClass::OrgRoot);

/// The org's signers: who must agree, beside the old root, before the org's root changes (§18.6).
///
/// A client pins them with the root. They are never learned from anything the root alone signed,
/// so whoever steals the root key cannot name signers of its own; only a rotation the present
/// signers agreed to replaces them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSigners {
    /// Their keys.
    pub keys: Vec<VerifyingKey>,
    /// How many of them a rotation needs.
    pub threshold: u8,
    /// Commitment to the quorum that authorized the last change of signer set.
    /// A broker pinned ahead can authenticate a transition in reverse (§18.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<[u8; 32]>,
}

impl OrgSigners {
    /// A set of distinct keys whose threshold it can meet, of at most 32.
    pub fn new(keys: Vec<VerifyingKey>, threshold: u8) -> Result<Self, IdentityError> {
        let set = Self {
            keys,
            threshold,
            previous: None,
        };
        set.check()?;
        Ok(set)
    }

    /// Pin the predecessor whenever the signers themselves change.
    pub fn after(mut self, present: &Self) -> Result<Self, IdentityError> {
        if self.keys == present.keys && self.threshold == present.threshold {
            return Ok(present.clone());
        }
        let bytes = rtk_codec::to_vec(&("ratatoskr.identity.previous-signers", present))
            .map_err(|_| IdentityError::Invalid("organization signers"))?;
        self.previous = Some(rtk_crypto::sha256(&bytes));
        Ok(self)
    }

    /// Whether the set can stand beside `root`. The root is no signer of its own rotation: whoever
    /// stole it would then hold one signature of the threshold already.
    fn check_beside(&self, root: &VerifyingKey) -> Result<(), IdentityError> {
        if self.keys.contains(root) {
            return Err(IdentityError::PolicyDenied);
        }
        self.check()
    }

    fn check(&self) -> Result<(), IdentityError> {
        let distinct: std::collections::BTreeSet<_> =
            self.keys.iter().map(VerifyingKey::to_bytes).collect();
        if self.threshold == 0
            || self.keys.len() > 32
            || distinct.len() != self.keys.len()
            || usize::from(self.threshold) > distinct.len()
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }
}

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
    signers: Option<OrgSigners>,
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
            signers: None,
            identity_authorities: BTreeMap::new(),
            namespace: None,
        }
    }

    /// This root as pinned at `generation`, with the signers its rotation needs. Without signers
    /// it changes only by re-pinning.
    pub fn pinned(
        mut self,
        generation: u64,
        signers: Option<OrgSigners>,
    ) -> Result<Self, IdentityError> {
        if let Some(signers) = &signers {
            signers.check_beside(&self.key)?;
        }
        self.generation = generation;
        self.signers = signers;
        Ok(self)
    }

    /// The signers a rotation of this root needs, where they are pinned.
    pub fn signers(&self) -> Option<&OrgSigners> {
        self.signers.as_ref()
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

    /// Pins an identity-authority certificate under this root.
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

    /// Pin a certificate of a key the org certified under an earlier root and again under this
    /// one. It may have lapsed: what the key signed while it was valid still verifies.
    pub fn recertify(
        &mut self,
        certificate: IdentityAuthorityKeyCertificate,
    ) -> Result<(), IdentityError> {
        let at = certificate.issued_at;
        self.pin_identity_authority(certificate, at)
    }

    /// `certificate`, or this root's own certificate for the same key: after a root is replaced,
    /// what was signed under an earlier certificate is read with the new one.
    pub fn certified<'a>(
        &'a self,
        certificate: &'a IdentityAuthorityKeyCertificate,
    ) -> &'a IdentityAuthorityKeyCertificate {
        // A certificate this root did sign may be newer than the one pinned here.
        if certificate.verify(self, certificate.issued_at) == Err(IdentityError::SignatureInvalid) {
            self.authority(&certificate.key).unwrap_or(certificate)
        } else {
            certificate
        }
    }

    /// Whether the org vouched at `at`, when something was journaled, for the key `certificate` names,
    /// as this root tells it now. A later root certified the org's keys again, and one declared stolen
    /// since then still vouches for what came before the theft: neither takes back what the org said.
    /// `at` has to be the sequencer's time, because a thief dates what they sign as they like.
    pub fn vouched(
        &self,
        certificate: &IdentityAuthorityKeyCertificate,
        at: Timestamp,
    ) -> Result<(), IdentityError> {
        let root = if self.statement_is_suspect(at) {
            self.clone()
        } else {
            self.clone().for_history()
        };
        root.certified(certificate).verify(&root, at)
    }

    /// This root for reading what it certified, whether or not it was declared compromised since.
    /// Admissions are decided with the root itself.
    pub fn for_history(mut self) -> Self {
        self.compromised = false;
        self
    }

    /// The root `rotation` replaced on the way to this one, for reading what the org said while it
    /// was in force. The caller holds the rotation because it followed it.
    pub fn before(&self, rotation: &SignedOrgRootRotation) -> Self {
        Self {
            key: rotation.rotation.old_root,
            signers: Some(rotation.rotation.agreed_by.clone()),
            generation: rotation.rotation.generation.saturating_sub(1),
            identity_authorities: BTreeMap::new(),
            ..self.clone()
        }
    }

    /// The org's online keys certified again under this root since it was rotated to.
    pub fn authorities(&self) -> impl Iterator<Item = &IdentityAuthorityKeyCertificate> {
        self.identity_authorities.values()
    }

    /// The identity-authority certificate this root pinned for `key`, if any: after a rotation,
    /// the org re-certifies its online keys under the new root and clients pin them here.
    pub fn authority(&self, key: &VerifyingKey) -> Option<&IdentityAuthorityKeyCertificate> {
        self.identity_authorities.get(&key.to_bytes())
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

    /// Validates and applies a rotation: the old root and the threshold of the signers pinned with
    /// it signed the new root, its signers and the org's online keys under it.
    pub fn apply_rotation(
        &mut self,
        signed: &SignedOrgRootRotation,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        let rotation = &signed.rotation;
        if self.statement_is_suspect(rotation.issued_at)
            || rotation.org != self.org
            || rotation.old_root != self.key
            || rotation.new_root == self.key
            || now < rotation.issued_at
            || self.generation.checked_add(1) != Some(rotation.generation)
        {
            return Err(IdentityError::PolicyDenied);
        }
        rotation.check()?;
        signed.verify(self)?;
        let mut next = self.clone();
        // A late reader may have heard the retired key declare itself
        // compromised first. Its suspect interval belongs to that key alone.
        next.compromised = false;
        next.compromised_since = None;
        next.key = rotation.new_root;
        next.generation = rotation.generation;
        next.signers = Some(rotation.signers.clone());
        next.identity_authorities.clear();
        for authority in &rotation.authorities {
            // One that has lapsed must not keep a late reader from the new root.
            next.recertify(authority.clone())?;
        }
        *self = next;
        Ok(())
    }

    /// Whether `statement` is the rotation that ended in this root, as its own signature says: what
    /// somebody who already pins this root hands to those who still pin the one before.
    pub fn ends_here(&self, statement: &OrgRootStatement) -> bool {
        let OrgRootStatement::Rotation { rotation: signed } = statement else {
            return false;
        };
        let rotation = &signed.rotation;
        rotation.org == self.org
            && rotation.new_root == self.key
            && rotation.generation == self.generation
            && self.signers.as_ref() == Some(&rotation.signers)
            && rotation.check().is_ok()
            && signed.complete().is_ok()
    }

    /// Both statements are authentic, but the declared interval covers
    /// this successor. Keep the current pin and explain the conflict (§18.6).
    pub fn covered_rotation(
        &self,
        statement: &OrgRootStatement,
        now: Timestamp,
    ) -> Option<(Timestamp, u64, Timestamp)> {
        let OrgRootStatement::Rotation { rotation } = statement else {
            return None;
        };
        let since = self.compromised_since?;
        let step = &rotation.rotation;
        if step.issued_at < since {
            return None;
        }
        let mut healthy = self.clone().for_history();
        healthy.compromised_since = None;
        healthy.apply_rotation(rotation, now).ok()?;
        Some((since, step.generation, step.issued_at))
    }

    /// Apply a relayed statement; `true` when it changed this root. A rotation already applied,
    /// or older than the state held, changes nothing.
    pub fn apply(
        &mut self,
        statement: &OrgRootStatement,
        now: Timestamp,
    ) -> Result<bool, IdentityError> {
        let before = self.clone();
        match statement {
            OrgRootStatement::Rotation { rotation } => {
                if rotation.rotation.org == self.org
                    && rotation.rotation.generation <= self.generation
                {
                    return Ok(false);
                }
                self.apply_rotation(rotation, now)?;
            }
            OrgRootStatement::Compromise(compromise) => self.apply_compromise(compromise)?,
        }
        Ok(*self != before)
    }
}

/// A self-authenticating change to an org's pinned root (§18.6). Anyone may relay one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum OrgRootStatement {
    /// A rotation.
    Rotation {
        /// The rotation.
        rotation: SignedOrgRootRotation,
    },
    /// A compromise declaration signed by the root itself.
    Compromise(Signed<RootCompromiseStatement>),
}

impl OrgRootStatement {
    /// The org whose root it changes.
    pub fn org(&self) -> OrgId {
        match self {
            Self::Rotation { rotation, .. } => rotation.rotation.org,
            Self::Compromise(statement) => statement.statement.org,
        }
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

/// What a root rotation says. The old root and the org's signers sign it under distinct
/// domain-separated classes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRootRotation {
    /// Organization.
    pub org: OrgId,
    /// Root key being replaced.
    pub old_root: VerifyingKey,
    /// New root key.
    pub new_root: VerifyingKey,
    /// The new root's generation: one more than the old root's.
    pub generation: u64,
    /// When the rotation was proposed.
    pub issued_at: Timestamp,
    /// The signers pinned with the root it replaces, who had to agree. Said here, so whoever pins
    /// only the new root can still tell that they did.
    pub agreed_by: OrgSigners,
    /// The signers the next rotation needs.
    pub signers: OrgSigners,
    /// The org's identity-authority keys, certified again under the new root. Everyone who signs
    /// the rotation signs them, so nobody can pass it on without them.
    pub authorities: Vec<IdentityAuthorityKeyCertificate>,
}

impl OrgRootRotation {
    fn check(&self) -> Result<(), IdentityError> {
        self.signers.check_beside(&self.new_root)?;
        self.agreed_by.check_beside(&self.old_root)?;
        // An org's first root replaced none.
        if self.generation == 0
            || self.authorities.len() > 32
            || self.signers.clone().after(&self.agreed_by)? != self.signers
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }
}

/// A rotation with the signatures collected for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedOrgRootRotation {
    /// What is signed.
    pub rotation: OrgRootRotation,
    /// The old root's signature.
    pub old_root_signature: Signature,
    /// The new root's own signature.
    pub new_root_signature: Signature,
    /// The org signers' signatures.
    pub signer_signatures: Vec<(VerifyingKey, Signature)>,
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
    /// Sign `rotation` with the root it replaces and the one it ends in. The org's signers add
    /// theirs with [`Self::add_signer`].
    pub fn sign(
        rotation: OrgRootRotation,
        old_root: &SigningKey,
        new_root: &SigningKey,
    ) -> Result<Self, IdentityError> {
        rotation.check()?;
        if [old_root, new_root].map(SigningKey::class) != [KeyClass::OrgRoot; 2]
            || old_root.verifying_key() != rotation.old_root
            || new_root.verifying_key() != rotation.new_root
        {
            return Err(IdentityError::PolicyDenied);
        }
        let sign = |root: &SigningKey, class| {
            root.sign(class, &rotation)
                .map_err(|_| IdentityError::SignatureInvalid)
        };
        let old_root_signature = sign(old_root, ORG_ROOT_ROTATION)?;
        let new_root_signature = sign(new_root, ORG_ROOT_ROTATION_NEW)?;
        Ok(Self {
            rotation,
            old_root_signature,
            new_root_signature,
            signer_signatures: Vec::new(),
        })
    }

    /// Add one org signer's signature; signing again changes nothing.
    pub fn add_signer(&mut self, signer: &SigningKey) -> Result<(), IdentityError> {
        if signer.class() != KeyClass::IdentityAuthority {
            return Err(IdentityError::PolicyDenied);
        }
        let key = signer.verifying_key();
        if self.signer_signatures.iter().any(|(held, _)| *held == key) {
            return Ok(());
        }
        let signature = signer
            .sign(ORG_ROOT_ROTATION_SIGNER, &self.rotation)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        self.signer_signatures.push((key, signature));
        Ok(())
    }

    /// Verifies this against the root it replaces, as pinned: the signers it names are the ones
    /// pinned with that root.
    pub fn verify(&self, current: &OrgRoot) -> Result<(), IdentityError> {
        // Nobody can agree to a rotation of a root pinned without signers.
        if self.rotation.old_root != current.key
            || current.signers.as_ref() != Some(&self.rotation.agreed_by)
        {
            return Err(IdentityError::PolicyDenied);
        }
        self.complete()
    }

    /// Verifies every signature the rotation carries by its own words: both roots', and those of at
    /// least the threshold of the signers it names. A signature that nobody named made, or that one
    /// of them made twice, is refused with the whole: whoever passes a rotation on could otherwise
    /// swell it until its readers refuse it.
    fn complete(&self) -> Result<(), IdentityError> {
        let rotation = &self.rotation;
        for (root, class, signature) in [
            (
                rotation.old_root,
                ORG_ROOT_ROTATION,
                &self.old_root_signature,
            ),
            (
                rotation.new_root,
                ORG_ROOT_ROTATION_NEW,
                &self.new_root_signature,
            ),
        ] {
            root.verify(class, rotation, signature)
                .map_err(|_| IdentityError::SignatureInvalid)?;
        }
        let signers = &rotation.agreed_by;
        let mut agreed = std::collections::BTreeSet::new();
        for (key, signature) in &self.signer_signatures {
            // The named keys are few, so this ends before a long list costs anything.
            if !signers.keys.contains(key) || !agreed.insert(key.to_bytes()) {
                return Err(IdentityError::PolicyDenied);
            }
            key.verify(ORG_ROOT_ROTATION_SIGNER, rotation, signature)
                .map_err(|_| IdentityError::SignatureInvalid)?;
        }
        if agreed.len() < usize::from(signers.threshold) {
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
