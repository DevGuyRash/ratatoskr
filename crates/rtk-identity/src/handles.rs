//! F4 handle normalization, confusable-skeleton namespace rules, retirement and bindings.

use std::collections::{BTreeMap, BTreeSet};

use precis_profiles::UsernameCaseMapped;
use precis_profiles::precis_core::profile::Profile;
use rtk_proto::{BindingRole, KeyMaterial};
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use unicode_security::skeleton;

use crate::error::IdentityError;
use crate::org::check_external_binding_lifetime;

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
    let Some((local, org)) = input.rsplit_once('@') else {
        return Err(IdentityError::Invalid("handle"));
    };
    if local.is_empty() || org.is_empty() || org.contains('@') {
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
    Ok(Handle {
        local,
        org: org.to_owned(),
        skeleton,
    })
}

/// A principal's handle status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleStatus {
    /// Not issued (or reserved, which resolves identically).
    Unissued,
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
    org_root_verified: bool,
}

impl HandleNamespace {
    /// Creates a namespace after the caller has verified the org against its pinned root.
    pub fn new(org: impl Into<String>, org_root_verified: bool) -> Result<Self, IdentityError> {
        let org = org.into();
        if org.is_empty() || org.contains('@') {
            return Err(IdentityError::Invalid("handle org"));
        }
        Ok(Self {
            org,
            records: BTreeMap::new(),
            skeletons: BTreeSet::new(),
            org_root_verified,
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
    pub fn retire(
        &mut self,
        raw: &str,
        principal: Option<PrincipalId>,
    ) -> Result<(), IdentityError> {
        let handle = self.parse_own(raw)?;
        let Some(record) = self.records.get_mut(&handle.as_str()) else {
            return Err(IdentityError::HandleRetired);
        };
        record.status = HandleStatus::Retired {
            former_principal: principal,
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
            HandleStatus::Unissued | HandleStatus::Reserved => HandleResolution::NotFound,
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
        if !self.org_root_verified {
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

/// Two-way identity attestation between a principal controller and an external key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityAttestation {
    /// Principal.
    pub principal: PrincipalId,
    /// Exact external key.
    pub key: KeyMaterial,
    /// Controller statement was signed.
    pub controller_signed: bool,
    /// External key signed its reverse statement.
    pub external_signed: bool,
    /// Statement validity interval.
    pub validity_start: Timestamp,
    /// Expiry.
    pub expiry: Timestamp,
}

impl IdentityAttestation {
    /// A binding is displayable only when both directions are present and within the validity
    /// ceiling.
    pub fn new(
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        controller_signed: bool,
        external_signed: bool,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        if !controller_signed || !external_signed {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            principal,
            key,
            controller_signed,
            external_signed,
            validity_start,
            expiry,
        })
    }

    /// Whether it is live at `now`.
    pub fn is_live(&self, now: Timestamp) -> bool {
        self.controller_signed
            && self.external_signed
            && now >= self.validity_start
            && now < self.expiry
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
    /// Whether both directions are signed.
    pub attested_both_directions: bool,
    /// Last successful status poll.
    pub status_high_water: Timestamp,
    /// Explicit revocation time, if any.
    pub revoked_at: Option<Timestamp>,
    /// Optional `compromised-since` range start.
    pub compromised_since: Option<Timestamp>,
}

impl ExternalRoleBinding {
    /// Creates a live binding after checking the lifetime ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: PrincipalId,
        role: BindingRole,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        status_high_water: Timestamp,
        attested_both_directions: bool,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        if !attested_both_directions {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            principal,
            role,
            key,
            validity_start,
            expiry,
            attested_both_directions,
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
        if self
            .revoked_at
            .is_some_and(|revoked| sequenced_at >= revoked)
        {
            return BindingState::Revoked;
        }
        if self
            .compromised_since
            .is_some_and(|since| sequenced_at >= since)
        {
            return BindingState::Suspect;
        }
        if now >= self.expiry {
            return BindingState::Expired;
        }
        if now.saturating_since(self.status_high_water) > polling_bound {
            return BindingState::ExternalStatusStale;
        }
        BindingState::Live
    }

    /// Revokes the binding at a KT sequence and optionally marks a suspect range.
    pub fn revoke(&mut self, at: Timestamp, compromised_since: Option<Timestamp>) {
        self.revoked_at = Some(at);
        self.compromised_since = compromised_since;
    }

    /// Whether a statement sequenced at `at` is suspect.
    pub fn statement_is_suspect(&self, at: Timestamp) -> bool {
        self.compromised_since.is_some_and(|since| at >= since)
    }
}

/// A cross-org successor attestation.  It carries no authority or membership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuccessorAttestation {
    /// Old principal/org.
    pub old_principal: PrincipalId,
    /// New principal/org.
    pub new_principal: PrincipalId,
    /// Controller sets on both sides signed.
    pub old_controller_signed: bool,
    /// New controller set signed.
    pub new_controller_signed: bool,
    /// Statement time.
    pub signed_at: Timestamp,
}

impl SuccessorAttestation {
    /// Valid only as a two-way statement.
    pub fn verify(&self) -> bool {
        self.old_controller_signed && self.new_controller_signed
    }
}
