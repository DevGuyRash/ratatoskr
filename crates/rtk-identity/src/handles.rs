//! F4 handle normalization, confusable-skeleton namespace rules, retirement and bindings.

use std::collections::{BTreeMap, BTreeSet};

use precis_profiles::UsernameCaseMapped;
use precis_profiles::precis_core::profile::Profile;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{BindingRole, KeyMaterial};
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use unicode_security::skeleton;

use crate::error::IdentityError;
use crate::org::OrgRoot;
use crate::org::check_external_binding_lifetime;

const IDENTITY_ATTESTATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.identity-attestation",
    KeyClass::Controller,
);

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct IdentityAttestationBody<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: Timestamp,
    expiry: Timestamp,
    direction: &'static str,
}

/// A normalized `name@org` handle and its UTS #39 skeleton.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Handle {
    /// PRECIS UsernameCaseMapped local part.
    pub local: String,
    /// Organization namespace.
    pub org: String,
    /// UTS #39 skeleton computed over the normalized local part.
    pub skeleton: String,
}

impl Handle {
    /// Canonical wire/display form.
    pub fn as_str(&self) -> String {
        format!("{}@{}", self.local, self.org)
    }
}

/// Normalizes a handle with PRECIS UsernameCaseMapped and computes its confusable skeleton.
pub fn normalize_handle(input: &str) -> Result<Handle, IdentityError> {
    if input.len() > 256 {
        return Err(IdentityError::Invalid("handle length"));
    }
    let Some((local, org)) = input.rsplit_once('@') else {
        return Err(IdentityError::Invalid("handle"));
    };
    if local.is_empty() || org.is_empty() || org.contains('@') || local.contains('@') {
        return Err(IdentityError::Invalid("handle"));
    }
    let local = UsernameCaseMapped::new()
        .enforce(local)
        .map_err(|_| IdentityError::Invalid("handle local part"))?
        .into_owned();
    let skeleton = skeleton(&local).collect::<String>();
    if skeleton.is_empty() {
        return Err(IdentityError::Invalid("handle skeleton"));
    }
    let org = org.to_ascii_lowercase();
    if org.is_empty()
        || !org
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
    {
        return Err(IdentityError::Invalid("handle org"));
    }
    Ok(Handle {
        local,
        org: org.to_owned(),
        skeleton,
    })
}

/// A principal's handle status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleStatus {
    /// Reserved by the identity authority, but not visible in KT.
    Reserved,
    /// Bound to a principal.
    Issued(PrincipalId),
    /// Permanently retired, optionally forwarding during a bounded opt-in window.
    Retired {
        former_principal: Option<PrincipalId>,
        forward: Option<HandleForward>,
    },
}

/// A temporary old-handle forward.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleForward {
    /// Successor principal.
    pub principal: PrincipalId,
    /// Successor organization. Cross-org forwards carry the destination namespace explicitly.
    pub org: String,
    /// Forward expiry.
    pub until: Timestamp,
}

/// Exact-match resolution.  Reserved and unissued both return `NotFound` to prevent enumeration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleResolution {
    /// Uniform response for unissued/reserved/invalid names.
    NotFound,
    /// Exact current binding.
    Principal(PrincipalId),
    /// Retired old binding; a live opt-in forward may be included.
    Retired { forward: Option<HandleForward> },
}

#[derive(Clone, Debug)]
struct HandleRecord {
    handle: Handle,
    status: HandleStatus,
}

/// A per-org, non-enumerable handle namespace.
#[derive(Clone, Debug)]
pub struct HandleNamespace {
    org: String,
    records: BTreeMap<String, HandleRecord>,
    skeletons: BTreeSet<String>,
    org_root: OrgRoot,
}

impl HandleNamespace {
    /// Creates a namespace after the caller has verified the org against its pinned root.
    pub fn new(org: impl Into<String>, org_root: &OrgRoot) -> Result<Self, IdentityError> {
        let org = org.into();
        if org.is_empty() || org.contains('@') || org != org.to_ascii_lowercase() {
            return Err(IdentityError::Invalid("handle org"));
        }
        if org_root.is_compromised() {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            org,
            records: BTreeMap::new(),
            skeletons: BTreeSet::new(),
            org_root: org_root.clone(),
        })
    }

    /// Namespace org.
    pub fn org(&self) -> &str {
        &self.org
    }

    /// Reserves a name in this org's own namespace.  Reservations are not written to KT.
    pub fn reserve(&mut self, raw: &str) -> Result<Handle, IdentityError> {
        let handle = self.parse_own(raw)?;
        if self.skeletons.contains(&handle.skeleton) {
            return Err(IdentityError::HandleUnavailable);
        }
        self.skeletons.insert(handle.skeleton.clone());
        self.records.insert(
            handle.as_str(),
            HandleRecord {
                handle: handle.clone(),
                status: HandleStatus::Reserved,
            },
        );
        Ok(handle)
    }

    /// Issues a normalized handle to a principal, rejecting any confusable collision with an
    /// issued, reserved or retired name using the single F4 outcome.
    pub fn issue(&mut self, raw: &str, principal: PrincipalId) -> Result<Handle, IdentityError> {
        let handle = self.parse_own(raw)?;
        if self.skeletons.contains(&handle.skeleton) || self.records.contains_key(&handle.as_str())
        {
            return Err(IdentityError::HandleUnavailable);
        }
        self.skeletons.insert(handle.skeleton.clone());
        self.records.insert(
            handle.as_str(),
            HandleRecord {
                handle: handle.clone(),
                status: HandleStatus::Issued(principal),
            },
        );
        Ok(handle)
    }

    /// Retires a current or former handle permanently.  A retired skeleton remains reserved
    /// forever, so it can never be rebound.
    pub fn retire(&mut self, raw: &str) -> Result<(), IdentityError> {
        let handle = self.parse_own(raw)?;
        let Some(record) = self.records.get_mut(&handle.as_str()) else {
            return Err(IdentityError::HandleRetired);
        };
        let principal = match &record.status {
            HandleStatus::Issued(principal) => *principal,
            status => {
                return Err(match status {
                    HandleStatus::Retired { .. } => IdentityError::HandleRetired,
                    HandleStatus::Reserved => IdentityError::PolicyDenied,
                    HandleStatus::Issued(_) => IdentityError::PolicyDenied,
                });
            }
        };
        record.status = HandleStatus::Retired {
            former_principal: Some(principal),
            forward: None,
        };
        Ok(())
    }

    /// Renames a principal while preserving its identity, keys, roles and spaces.
    pub fn rename(
        &mut self,
        old: &str,
        new: &str,
        principal: PrincipalId,
        initiator: RenameInitiator,
    ) -> Result<RenameEvent, IdentityError> {
        let old_handle = self.parse_own(old)?;
        let new_handle = self.parse_own(new)?;
        let Some(old_record) = self.records.get(&old_handle.as_str()) else {
            return Err(IdentityError::HandleRetired);
        };
        if old_record.status != HandleStatus::Issued(principal) {
            return Err(IdentityError::PolicyDenied);
        }
        if self.skeletons.contains(&new_handle.skeleton)
            || self.records.contains_key(&new_handle.as_str())
        {
            return Err(IdentityError::HandleUnavailable);
        }
        self.skeletons.insert(new_handle.skeleton.clone());
        if let Some(record) = self.records.get_mut(&old_handle.as_str()) {
            record.status = HandleStatus::Retired {
                former_principal: Some(principal),
                forward: None,
            };
        }
        self.records.insert(
            new_handle.as_str(),
            HandleRecord {
                handle: new_handle.clone(),
                status: HandleStatus::Issued(principal),
            },
        );
        Ok(RenameEvent {
            old: old_handle,
            new: new_handle,
            principal,
            initiator,
        })
    }

    /// Opts a retired handle into a forward lasting at most 90 days.
    pub fn publish_forward(
        &mut self,
        old: &str,
        principal: PrincipalId,
        now: Timestamp,
        duration: DurationMs,
    ) -> Result<(), IdentityError> {
        if duration > DurationMs::from_days(90) {
            return Err(IdentityError::PolicyDenied);
        }
        let handle = self.parse_own(old)?;
        let Some(record) = self.records.get_mut(&handle.as_str()) else {
            return Err(IdentityError::HandleRetired);
        };
        match &mut record.status {
            HandleStatus::Retired {
                former_principal,
                forward,
            } if former_principal.is_some_and(|id| id == principal) => {
                *forward = Some(HandleForward {
                    principal,
                    org: self.org.clone(),
                    until: now.saturating_add(duration),
                });
                Ok(())
            }
            _ => Err(IdentityError::PolicyDenied),
        }
    }

    /// Publishes a bounded forward to a successor in another organization after the old principal
    /// has opted in. The old namespace remains permanently retired.
    pub fn publish_cross_org_forward(
        &mut self,
        old: &str,
        principal: PrincipalId,
        successor_org: &str,
        now: Timestamp,
        duration: DurationMs,
    ) -> Result<(), IdentityError> {
        if duration > DurationMs::from_days(90) || successor_org.is_empty() {
            return Err(IdentityError::PolicyDenied);
        }
        let handle = self.parse_own(old)?;
        let Some(record) = self.records.get_mut(&handle.as_str()) else {
            return Err(IdentityError::HandleRetired);
        };
        match &mut record.status {
            HandleStatus::Retired {
                former_principal,
                forward,
            } if former_principal.is_some_and(|id| id == principal) => {
                *forward = Some(HandleForward {
                    principal,
                    org: successor_org.to_ascii_lowercase(),
                    until: now.saturating_add(duration),
                });
                Ok(())
            }
            _ => Err(IdentityError::PolicyDenied),
        }
    }

    /// Resolves an exact handle.  Invalid, reserved and unissued values are uniform `NotFound`.
    pub fn resolve(&self, raw: &str, now: Timestamp) -> HandleResolution {
        let Ok(handle) = self.parse_own(raw) else {
            return HandleResolution::NotFound;
        };
        let Some(record) = self.records.get(&handle.as_str()) else {
            return HandleResolution::NotFound;
        };
        match &record.status {
            HandleStatus::Reserved => HandleResolution::NotFound,
            HandleStatus::Issued(principal) => HandleResolution::Principal(*principal),
            HandleStatus::Retired { forward, .. } => HandleResolution::Retired {
                forward: forward
                    .as_ref()
                    .filter(|forward| now < forward.until)
                    .cloned(),
            },
        }
    }

    /// Returns the exact normalized record for internal authority/event construction.
    pub fn record(&self, raw: &str) -> Option<(&Handle, &HandleStatus)> {
        let handle = self.parse_own(raw).ok()?;
        let record = self.records.get(&handle.as_str())?;
        Some((&record.handle, &record.status))
    }

    fn parse_own(&self, raw: &str) -> Result<Handle, IdentityError> {
        if self.org_root.is_compromised() {
            return Err(IdentityError::PolicyDenied);
        }
        let handle = normalize_handle(raw)?;
        if handle.org != self.org {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(handle)
    }
}

/// Who initiated a rename.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RenameInitiator {
    /// The principal's controller.
    PrincipalController,
    /// The organization authority.
    Organization,
}

/// A rename event that downstream spaces publish to every member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenameEvent {
    /// Retired handle.
    pub old: Handle,
    /// New handle.
    pub new: Handle,
    /// Principal unchanged by the rename.
    pub principal: PrincipalId,
    /// Initiator, used for the org wording in member-visible events.
    pub initiator: RenameInitiator,
}

/// The two domain-separated signatures required for an identity attestation. Empty values cannot
/// represent an attestation, so callers must provide the actual signed evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityAttestation {
    /// Principal.
    principal: PrincipalId,
    /// Exact external key.
    key: KeyMaterial,
    /// Controller direction signature.
    controller_signature: Signature,
    /// External-key direction signature.
    external_signature: Signature,
    /// Statement validity interval.
    validity_start: Timestamp,
    /// Expiry.
    expiry: Timestamp,
}

impl IdentityAttestation {
    /// The bound principal.
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The exact bound key material.
    pub fn key(&self) -> &KeyMaterial {
        &self.key
    }

    /// Validity start.
    pub fn validity_start(&self) -> Timestamp {
        self.validity_start
    }

    /// Expiry.
    pub fn expiry(&self) -> Timestamp {
        self.expiry
    }

    /// Signs both directions of the canonical attestation with the controller and external keys.
    pub fn sign_ed25519(
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        controller: &SigningKey,
        external: &SigningKey,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        let controller_body = IdentityAttestationBody {
            principal,
            key: &key,
            validity_start,
            expiry,
            direction: "controller-to-external",
        };
        let external_body = IdentityAttestationBody {
            direction: "external-to-controller",
            ..controller_body.clone()
        };
        let controller_signature = controller
            .sign(IDENTITY_ATTESTATION, &controller_body)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let external_signature = external
            .sign(IDENTITY_ATTESTATION, &external_body)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        Self::new(
            principal,
            key,
            validity_start,
            expiry,
            controller_signature,
            external_signature,
            external_key_expiry,
        )
    }

    /// Constructs an attestation from both signed directions.
    fn new(
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        controller_signature: Signature,
        external_signature: Signature,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        Ok(Self {
            principal,
            key,
            controller_signature,
            external_signature,
            validity_start,
            expiry,
        })
    }

    /// Whether it is live at `now`.
    pub fn is_live(&self, now: Timestamp) -> bool {
        now >= self.validity_start && now < self.expiry
    }

    /// Verifies both domain-separated directions for native Ed25519 keys. SSH and OpenPGP
    /// callers use the adopted `rtk-crypto` verifiers over the same canonical body.
    pub fn verify_ed25519(
        &self,
        controller_key: &VerifyingKey,
        external_key: &VerifyingKey,
    ) -> Result<(), IdentityError> {
        let controller = IdentityAttestationBody {
            principal: self.principal,
            key: &self.key,
            validity_start: self.validity_start,
            expiry: self.expiry,
            direction: "controller-to-external",
        };
        let external = IdentityAttestationBody {
            direction: "external-to-controller",
            ..controller.clone()
        };
        controller_key
            .verify(
                IDENTITY_ATTESTATION,
                &controller,
                &self.controller_signature,
            )
            .map_err(|_| IdentityError::SignatureInvalid)?;
        external_key
            .verify(IDENTITY_ATTESTATION, &external, &self.external_signature)
            .map_err(|_| IdentityError::SignatureInvalid)
    }
}

/// External role-binding lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BindingState {
    /// Active and fresh.
    Live,
    /// Active, but its external status high-water mark is stale.
    ExternalStatusStale,
    /// Expired.
    Expired,
    /// Explicitly revoked.
    Revoked,
    /// Sequenced after `compromised-since`.
    Suspect,
}

/// A role binding with both-direction attestation and monitor metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRoleBinding {
    /// Principal.
    pub principal: PrincipalId,
    /// Controller or recovery role.
    pub role: BindingRole,
    /// Exact external key.
    pub key: KeyMaterial,
    /// Validity interval.
    pub validity_start: Timestamp,
    /// Expiry.
    pub expiry: Timestamp,
    /// Two-way identity attestation evidence.
    pub attestation: IdentityAttestation,
    /// Last successful status poll.
    pub status_high_water: Timestamp,
    /// Explicit revocation time, if any.
    pub revoked_at: Option<Timestamp>,
    /// Optional `compromised-since` range start.
    pub compromised_since: Option<Timestamp>,
}

impl ExternalRoleBinding {
    /// Creates a role binding only after both native Ed25519 attestation directions verify.
    pub fn new_verified_ed25519(
        principal: PrincipalId,
        role: BindingRole,
        attestation: IdentityAttestation,
        controller_key: &VerifyingKey,
        external_key: &VerifyingKey,
        status_high_water: Timestamp,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        attestation.verify_ed25519(controller_key, external_key)?;
        Self::new(
            principal,
            role,
            attestation.key.clone(),
            attestation.validity_start,
            attestation.expiry,
            status_high_water,
            attestation,
            external_key_expiry,
        )
    }

    /// Creates a live binding after checking the lifetime ceiling.
    #[allow(clippy::too_many_arguments)]
    fn new(
        principal: PrincipalId,
        role: BindingRole,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        status_high_water: Timestamp,
        attestation: IdentityAttestation,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        if attestation.principal != principal || attestation.key != key {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            principal,
            role,
            key,
            validity_start,
            expiry,
            attestation,
            status_high_water,
            revoked_at: None,
            compromised_since: None,
        })
    }

    /// Current lifecycle state with the monitor polling bound and sequencing time.
    pub fn state(
        &self,
        now: Timestamp,
        polling_bound: DurationMs,
        sequenced_at: Timestamp,
    ) -> BindingState {
        match crate::rotation::classify_statement(
            sequenced_at,
            self.expiry,
            self.revoked_at,
            self.compromised_since,
        ) {
            crate::rotation::StatementStatus::Rejected if self.revoked_at.is_some() => {
                BindingState::Revoked
            }
            crate::rotation::StatementStatus::Rejected => BindingState::Expired,
            crate::rotation::StatementStatus::Suspect => BindingState::Suspect,
            crate::rotation::StatementStatus::Valid
                if now < self.validity_start || now >= self.expiry =>
            {
                BindingState::Expired
            }
            crate::rotation::StatementStatus::Valid
                if polling_bound > DurationMs::from_days(7)
                    || now.saturating_since(self.status_high_water) > polling_bound =>
            {
                BindingState::ExternalStatusStale
            }
            crate::rotation::StatementStatus::Valid => BindingState::Live,
        }
    }

    /// Revokes the binding at a KT sequence and optionally marks a suspect range.
    pub fn revoke(&mut self, at: Timestamp, compromised_since: Option<Timestamp>) {
        self.revoked_at = Some(self.revoked_at.map_or(at, |old| old.max(at)));
        self.compromised_since = match (self.compromised_since, compromised_since) {
            (Some(old), Some(new)) => Some(old.min(new)),
            (old, new) => old.or(new),
        };
    }

    /// Re-signs both directions before the current binding expires.
    pub fn renew(
        &mut self,
        validity_start: Timestamp,
        expiry: Timestamp,
        attestation: IdentityAttestation,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<(), IdentityError> {
        if validity_start >= self.expiry {
            return Err(IdentityError::PolicyDenied);
        }
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        if attestation.principal != self.principal || attestation.key != self.key {
            return Err(IdentityError::PolicyDenied);
        }
        self.validity_start = validity_start;
        self.expiry = expiry;
        self.attestation = attestation;
        Ok(())
    }

    /// Whether a statement sequenced at `at` is suspect.
    pub fn statement_is_suspect(&self, at: Timestamp) -> bool {
        matches!(
            crate::rotation::classify_statement(
                at,
                self.expiry,
                self.revoked_at,
                self.compromised_since,
            ),
            crate::rotation::StatementStatus::Suspect
        )
    }
}
