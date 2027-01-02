//! F4 handle normalization, confusable-skeleton namespace rules, retirement and bindings.

use std::collections::{BTreeMap, BTreeSet};

use precis_profiles::UsernameCaseMapped;
use precis_profiles::precis_core::profile::Profile;
use rtk_crypto::{KeyClass, Signature, SigningKey, StatementClass, VerifyingKey};
use rtk_proto::{BindingRole, ControllerStatementBody, KeyMaterial, SignedControllerStatement};
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};
use unicode_security::skeleton;

use crate::error::IdentityError;
use crate::org::OrgRoot;
use crate::org::check_external_binding_lifetime;

/// Device half of the §4.11 alternative role-binding authorization. Signs the canonical
/// `rtk_proto::ControllerStatement` whose body is `RoleBinding`.
pub const DEVICE_ROLE_BINDING_AUTHORIZATION: StatementClass =
    StatementClass::new("ratatoskr.identity.role-binding.device", KeyClass::Device);
/// Recovery-signer half of the same authorization; signs the identical canonical payload.
pub const RECOVERY_ROLE_BINDING_AUTHORIZATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.role-binding.recovery",
    KeyClass::RecoverySigner,
);

pub(crate) const IDENTITY_ATTESTATION: StatementClass = StatementClass::new(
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

impl HandleResolution {
    /// Retired handles always expose the PRD's typed outcome, even when an explicitly opted-in
    /// forward is attached. A forward is explanatory data, never a silent reassignment.
    pub fn outcome(&self) -> Option<rtk_types::Outcome> {
        match self {
            Self::Retired { .. } => Some(rtk_types::Outcome::HandleRetired),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct HandleRecord {
    handle: Handle,
    status: HandleStatus,
}

/// A per-org, non-enumerable handle namespace.
#[derive(Clone, Debug)]
pub struct HandleNamespace<'a> {
    org: String,
    records: BTreeMap<String, HandleRecord>,
    skeletons: BTreeSet<String>,
    org_root: &'a OrgRoot,
}

impl<'a> HandleNamespace<'a> {
    /// Creates a namespace only for the domain signed under the pinned root.
    pub fn new(org: impl Into<String>, org_root: &'a OrgRoot) -> Result<Self, IdentityError> {
        let org = org.into();
        if org.is_empty() || org.contains('@') || org != org.to_ascii_lowercase() {
            return Err(IdentityError::Invalid("handle org"));
        }
        if org_root.is_compromised() || org_root.namespace() != Some(org.as_str()) {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(Self {
            org,
            records: BTreeMap::new(),
            skeletons: BTreeSet::new(),
            org_root,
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
            return Err(IdentityError::NotAdmitted);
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
            return Err(IdentityError::NotAdmitted);
        };
        if old_record.status == HandleStatus::Reserved {
            return Err(IdentityError::NotAdmitted);
        }
        if matches!(old_record.status, HandleStatus::Retired { .. }) {
            return Err(IdentityError::HandleRetired);
        }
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

    /// Publishes a cross-org forward from a verified two-way successor statement. Replaying
    /// the statement never extends its signed deadline; the old handle remains retired.
    pub fn publish_successor_forward(
        &mut self,
        old: &str,
        successor: &crate::successor::VerifiedSuccessorAttestation,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        let statement = successor.statement();
        let handle = self.parse_own(old)?;
        let Some(until) = statement.forward_until else {
            return Err(IdentityError::PolicyDenied);
        };
        if successor.verified_at() != now
            || statement.from_org != self.org_root.org()
            || statement.from_handle != handle.as_str()
            || now >= until
            || now >= statement.expiry
        {
            return Err(IdentityError::PolicyDenied);
        }
        let record = self
            .records
            .get_mut(&handle.as_str())
            .ok_or(IdentityError::NotAdmitted)?;
        let HandleStatus::Retired {
            former_principal: Some(principal),
            forward,
        } = &mut record.status
        else {
            return Err(IdentityError::PolicyDenied);
        };
        if *principal != statement.from_principal {
            return Err(IdentityError::PolicyDenied);
        }
        *forward = Some(HandleForward {
            principal: statement.to_principal,
            org: normalize_handle(&statement.to_handle)?.org,
            until,
        });
        Ok(())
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

/// A domain-separated signature produced by one side of an external-key attestation. It is
/// evidence only: an attestation built from it confers nothing until both directions verify.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestationSignature {
    /// Native Ed25519 evidence.
    Ed25519(Signature),
    /// Armored SSH signature in the Ratatoskr controller namespace.
    Sshsig(String),
    /// OpenPGP detached signature and the exact signing fingerprint.
    OpenPgp { signer: Vec<u8>, armored: String },
    /// Assertion verified by the adopted WebAuthn adapter when creating a passkey binding.
    WebAuthn(rtk_proto::ControllerSignature),
    /// A detached CMS signature (DER or BER) by an S/MIME key, with the certificate it carries.
    Cms(#[serde(with = "serde_bytes")] Vec<u8>),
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
    controller_signature: AttestationSignature,
    /// External-key direction signature.
    external_signature: AttestationSignature,
    /// Statement validity interval.
    validity_start: Timestamp,
    /// Expiry.
    expiry: Timestamp,
}

impl IdentityAttestation {
    /// The external direction's signed WebAuthn flags, if this was a passkey.
    pub fn passkey_kind(&self) -> Option<rtk_proto::PasskeyKind> {
        let AttestationSignature::WebAuthn(assertion) = &self.external_signature else {
            return None;
        };
        rtk_proto::PasskeyKind::from_assertion(assertion)
    }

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

    /// §4.11. Prepare an external agent request and the controller's opposite direction.
    /// Verify the returned signature with `verify_external` before releasing a binding.
    pub fn agent_request(
        principal: PrincipalId,
        key: &KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        controller: &SigningKey,
    ) -> Result<(AttestationSignature, Vec<u8>), IdentityError> {
        let ours = IdentityAttestationBody {
            principal,
            key,
            validity_start,
            expiry,
            direction: "controller-to-external",
        };
        let signature = controller
            .sign(IDENTITY_ATTESTATION, &ours)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let [_, theirs] = Self::requests(principal, key, validity_start, expiry)?;
        Ok((AttestationSignature::Ed25519(signature), theirs))
    }

    /// What a controller signs, and what the external key signs, for signers that take bytes.
    pub fn requests(
        principal: PrincipalId,
        key: &KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
    ) -> Result<[Vec<u8>; 2], IdentityError> {
        let bytes = |direction| {
            rtk_crypto::signed_bytes(
                IDENTITY_ATTESTATION,
                &IdentityAttestationBody {
                    principal,
                    key,
                    validity_start,
                    expiry,
                    direction,
                },
            )
            .map_err(|_| IdentityError::Invalid("identity attestation"))
        };
        Ok([
            bytes("controller-to-external")?,
            bytes("external-to-controller")?,
        ])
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
            AttestationSignature::Ed25519(controller_signature),
            AttestationSignature::Ed25519(external_signature),
            external_key_expiry,
        )
    }

    /// Constructs an attestation from externally produced signatures. The caller must later
    /// verify it with the matching adopted key material and certificate.
    pub fn from_signatures(
        principal: PrincipalId,
        key: KeyMaterial,
        validity_start: Timestamp,
        expiry: Timestamp,
        controller_signature: AttestationSignature,
        external_signature: AttestationSignature,
        external_key_expiry: Option<Timestamp>,
    ) -> Result<Self, IdentityError> {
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
        controller_signature: AttestationSignature,
        external_signature: AttestationSignature,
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

    /// The evidence a role binding of this attestation is installed from (§4.11): both signed
    /// directions, with the armored certificate an OpenPGP key needs and the key's own expiry.
    pub fn evidence(
        &self,
        openpgp_certificate: Option<String>,
        external_key_expiry: Option<Timestamp>,
    ) -> crate::BindingEvidence {
        crate::BindingEvidence {
            controller_signature: self.controller_signature.clone(),
            external_signature: self.external_signature.clone(),
            openpgp_certificate,
            external_key_expiry,
            status: None,
        }
    }

    /// Verifies both domain-separated directions for native Ed25519 keys.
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
        let controller_material = KeyMaterial::Ed25519(*controller_key);
        verify_attestation_signature(
            &self.controller_signature,
            &controller_material,
            &controller,
            None,
        )?;
        verify_attestation_signature(
            &self.external_signature,
            &KeyMaterial::Ed25519(*external_key),
            &external,
            None,
        )
    }

    /// Verifies both directions with the adopted SSH/OpenPGP verifier for the external key.
    pub fn verify_external(
        &self,
        controller_key: &KeyMaterial,
        controller_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
        external_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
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
        verify_attestation_signature(
            &self.controller_signature,
            controller_key,
            &controller,
            controller_openpgp,
        )?;
        verify_attestation_signature(
            &self.external_signature,
            &self.key,
            &external,
            external_openpgp,
        )
    }
}

fn verify_attestation_signature(
    signature: &AttestationSignature,
    key: &KeyMaterial,
    body: &IdentityAttestationBody<'_>,
    openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
) -> Result<(), IdentityError> {
    #[cfg(not(feature = "openpgp"))]
    let _ = openpgp;
    match (signature, key) {
        (
            AttestationSignature::Ed25519(signature),
            KeyMaterial::Ed25519(key)
            | KeyMaterial::ExternalEd25519(key)
            | KeyMaterial::CloudKms { key, .. },
        ) => key
            .verify(IDENTITY_ATTESTATION, body, signature)
            .map_err(|_| IdentityError::SignatureInvalid),
        (AttestationSignature::Sshsig(armored), KeyMaterial::Ssh(public)) => {
            let public = rtk_crypto::SshPublicKey::from_openssh(public)
                .map_err(|_| IdentityError::SignatureInvalid)?;
            rtk_crypto::verify_sshsig(
                &public,
                rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                IDENTITY_ATTESTATION,
                body,
                armored,
                false,
            )
            .map_err(|_| IdentityError::SignatureInvalid)
        }
        #[cfg(not(feature = "openpgp"))]
        (AttestationSignature::OpenPgp { .. }, KeyMaterial::OpenPgp { .. }) => {
            Err(IdentityError::ExternalKeyUnavailable)
        }
        #[cfg(feature = "openpgp")]
        (
            AttestationSignature::OpenPgp { signer, armored },
            KeyMaterial::OpenPgp {
                fingerprint,
                primary,
            },
        ) => {
            if signer != fingerprint {
                return Err(IdentityError::PolicyDenied);
            }
            let Some((certificate, certificate_signer)) = openpgp else {
                return Err(IdentityError::PolicyDenied);
            };
            if *primary != certificate.fingerprint() {
                return Err(IdentityError::PolicyDenied);
            }
            if signer.as_slice() != certificate_signer {
                return Err(IdentityError::PolicyDenied);
            }
            rtk_crypto::verify_openpgp_detached(
                certificate,
                signer,
                IDENTITY_ATTESTATION,
                body,
                armored,
            )
            .map_err(|_| IdentityError::SignatureInvalid)
        }
        #[cfg(not(feature = "smime"))]
        (AttestationSignature::Cms(_), KeyMaterial::X509 { .. }) => {
            Err(IdentityError::ExternalKeyUnavailable)
        }
        #[cfg(feature = "smime")]
        (AttestationSignature::Cms(signature), KeyMaterial::X509 { spki }) => {
            let signer = rtk_crypto::verify_smime_statement(
                spki,
                IDENTITY_ATTESTATION,
                body,
                signature,
                body.validity_start,
            )
            .map_err(|_| IdentityError::SignatureInvalid)?;
            // A binding never outlives the external key's own validity (§4.11).
            if body.expiry > signer.not_after {
                return Err(IdentityError::PolicyDenied);
            }
            Ok(())
        }
        _ => Err(IdentityError::SignatureInvalid),
    }
}

pub(crate) fn verified_external_expiry(
    key: &KeyMaterial,
    evidence: Option<(&crate::OpenPgpCert, &[u8])>,
    declared: Option<Timestamp>,
) -> Result<Option<Timestamp>, IdentityError> {
    let KeyMaterial::OpenPgp {
        fingerprint,
        primary,
    } = key
    else {
        return Ok(declared);
    };
    #[cfg(not(feature = "openpgp"))]
    {
        let _ = (fingerprint, primary, evidence);
        Err(IdentityError::ExternalKeyUnavailable)
    }
    #[cfg(feature = "openpgp")]
    {
        let Some((cert, signer)) = evidence else {
            return Err(IdentityError::PolicyDenied);
        };
        if *primary != cert.fingerprint() || fingerprint.as_slice() != signer {
            return Err(IdentityError::PolicyDenied);
        }
        let actual = cert
            .signing_key_expiry(signer)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .map(|at| {
                at.duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|duration| u64::try_from(duration.as_millis()).ok())
                    .map(Timestamp::from_millis)
                    .ok_or(IdentityError::Invalid("external key expiry"))
            })
            .transpose()?;
        Ok(match (actual, declared) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }
}

fn validate_role_binding(
    attestation: &IdentityAttestation,
    authorization: &rtk_proto::ControllerStatement,
    now: Timestamp,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
) -> Result<BindingRole, IdentityError> {
    rtk_types::defaults::Param::KtMaxStaleness
        .check(rtk_types::defaults::Value::Duration(kt_max_staleness))
        .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtMaxStaleness))?;
    if !kt_head_at.is_fresh(now, kt_max_staleness) {
        return Err(IdentityError::PolicyInputStale);
    }
    if authorization.principal != attestation.principal {
        return Err(IdentityError::PolicyDenied);
    }
    let ControllerStatementBody::RoleBinding(binding) = &authorization.body else {
        return Err(IdentityError::PolicyDenied);
    };
    if matches!(binding.key, KeyMaterial::Ed25519(_))
        || (binding.role == BindingRole::IdentityAttestation
            && !matches!(binding.key, KeyMaterial::Ssh(_) | KeyMaterial::OpenPgp { .. }))
        // Mail is encrypted only to an OpenPGP or S/MIME key, and signed only by one (§4.11,
        // §17.6). An S/MIME key serves nothing but mail.
        || (matches!(
            binding.role,
            BindingRole::MailEncryption | BindingRole::MailSigning
        ) && !matches!(
                binding.key,
                KeyMaterial::OpenPgp { .. } | KeyMaterial::X509 { .. }
            ))
        || (matches!(binding.key, KeyMaterial::X509 { .. })
            && !matches!(
                binding.role,
                BindingRole::MailEncryption | BindingRole::MailSigning
            ))
        || binding.key != attestation.key
        || binding.validity_start != attestation.validity_start
        || binding.expiry != attestation.expiry
    {
        return Err(IdentityError::PolicyDenied);
    }
    Ok(binding.role)
}

/// How a role binding's authorization puts it in force (§4.11, F1). A binding is a high-risk
/// statement: the controller set at its change threshold, with two keys at least, puts it in
/// force where the journal holds its authorization; one key puts it in force only once the set's
/// objection window has passed, the principal's journal deciding that no veto stopped it, and it
/// has no effect during the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    AtOnce,
    /// From the first point at the end of the window.
    AfterWindow(crate::JournalPoint),
}

/// Where a journal holds a binding's authorization, if one decided it, and the objection windows of
/// its principal, by which one key's signature waits (§12.9).
#[derive(Clone, Debug, Default)]
pub struct Authorized {
    pub at: Option<crate::JournalPoint>,
    pub windows: rtk_proto::ObjectionWindows,
}

/// Under the shipped window.
impl From<Option<crate::JournalPoint>> for Authorized {
    fn from(at: Option<crate::JournalPoint>) -> Self {
        Self {
            at,
            ..Self::default()
        }
    }
}

impl Grant {
    /// Where the binding comes into force, given where the journal holds its authorization:
    /// nowhere earlier than that, and `None` for a binding decided by time alone at once.
    fn point(self, authorized: Option<crate::JournalPoint>) -> Option<crate::JournalPoint> {
        match self {
            Grant::AtOnce => authorized,
            Grant::AfterWindow(point) => Some(point),
        }
    }
}

/// The authorization's valid controller signatures, each counting through a binding live at
/// `at`, where the journal holds the authorization, or the time alone (§4.11), and how they put
/// the binding in force ([`Grant`]); fewer than the change threshold but more than one key
/// authorizes nothing.
#[allow(clippy::too_many_arguments)]
fn authorize_role_binding(
    principal: PrincipalId,
    role: BindingRole,
    attestation: &IdentityAttestation,
    controller_set: &rtk_proto::ControllerSet,
    controller_bindings: &[ExternalRoleBinding],
    authorization: &SignedControllerStatement,
    now: Timestamp,
    at: crate::JournalPoint,
    window: DurationMs,
    kt_head_at: Timestamp,
    kt_max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<Grant, IdentityError> {
    if principal != attestation.principal
        || role
            != validate_role_binding(
                attestation,
                &authorization.statement,
                now,
                kt_head_at,
                kt_max_staleness,
            )?
    {
        return Err(IdentityError::PolicyDenied);
    }
    let count = crate::controller::valid_controller_signature_count(
        controller_set,
        authorization,
        controller_bindings,
        now,
        at,
        kt_head_at,
        kt_max_staleness,
        verifier,
    )?;
    if count >= usize::from(controller_set.change_threshold())
        && crate::controller::effective_without_window(
            controller_set,
            &authorization.statement.body,
            count,
        )
    {
        return Ok(Grant::AtOnce);
    }
    if count == 1 {
        let ends = crate::controller::objection_window_end(at.at, window)?;
        // A binding that would expire before it comes into force authorizes nothing.
        if ends >= attestation.expiry {
            return Err(IdentityError::PolicyDenied);
        }
        return Ok(Grant::AfterWindow(crate::JournalPoint::first_at(ends)));
    }
    Err(IdentityError::PolicyDenied)
}

/// Converts attestation proof into the shared controller verifier's signature envelope.
fn attestation_controller_signature(
    signature: &AttestationSignature,
) -> rtk_proto::ControllerSignature {
    match signature {
        AttestationSignature::Ed25519(signature) => {
            rtk_proto::ControllerSignature::Ed25519(*signature)
        }
        AttestationSignature::Sshsig(signature) => {
            rtk_proto::ControllerSignature::Sshsig(signature.clone())
        }
        AttestationSignature::OpenPgp { armored, .. } => {
            rtk_proto::ControllerSignature::OpenPgp(armored.as_bytes().to_vec())
        }
        AttestationSignature::WebAuthn(signature) => signature.clone(),
        // No controller key signs in this form, so it matches none and counts for nothing.
        AttestationSignature::Cms(signature) => {
            rtk_proto::ControllerSignature::OpenPgp(signature.clone())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_attestation_controller(
    attestation: &IdentityAttestation,
    set: &rtk_proto::ControllerSet,
    bindings: &[ExternalRoleBinding],
    now: Timestamp,
    at: crate::JournalPoint,
    head: Timestamp,
    max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<(), IdentityError> {
    let body = IdentityAttestationBody {
        principal: attestation.principal,
        key: &attestation.key,
        validity_start: attestation.validity_start,
        expiry: attestation.expiry,
        direction: "controller-to-external",
    };
    let signature = attestation_controller_signature(&attestation.controller_signature);
    for key in set.keys() {
        if crate::controller::verify_controller_material(
            key,
            &signature,
            attestation.principal,
            IDENTITY_ATTESTATION,
            &body,
            bindings,
            now,
            at,
            head,
            max_staleness,
            verifier,
        )? {
            return Ok(());
        }
    }
    Err(IdentityError::SignatureInvalid)
}

#[allow(clippy::too_many_arguments)]
fn verify_binding_attestation(
    attestation: &IdentityAttestation,
    set: &rtk_proto::ControllerSet,
    bindings: &[ExternalRoleBinding],
    external_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
    now: Timestamp,
    at: crate::JournalPoint,
    head: Timestamp,
    max_staleness: DurationMs,
    verifier: Option<&dyn crate::WebAuthnVerifier>,
) -> Result<(), IdentityError> {
    verify_attestation_controller(
        attestation,
        set,
        bindings,
        now,
        at,
        head,
        max_staleness,
        verifier,
    )?;
    verify_attestation_signature(
        &attestation.external_signature,
        &attestation.key,
        &IdentityAttestationBody {
            principal: attestation.principal,
            key: &attestation.key,
            validity_start: attestation.validity_start,
            expiry: attestation.expiry,
            direction: "external-to-controller",
        },
        external_openpgp,
    )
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

impl BindingState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::ExternalStatusStale => "external-status-stale",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Suspect => "suspect",
        }
    }
}

/// A role binding with both-direction attestation and monitor metadata.
///
/// Creation and renewal take the endpoint's complete authenticated `controller_bindings`
/// snapshot alongside its controller set. An empty slice is appropriate only for native
/// controllers with no external role binding; it must never be selected by broker input.
/// External Ed25519 keys are explicitly marked in the signed controller set. The optional
/// verifier is required whenever a controller proof contains a passkey assertion.
///
/// Binding authority cannot be extended without verified renewal:
/// ```compile_fail
/// use rtk_identity::ExternalRoleBinding;
/// use rtk_types::Timestamp;
/// fn forge(binding: &mut ExternalRoleBinding) {
///     binding.expiry = Timestamp::from_millis(u64::MAX);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalRoleBinding {
    /// Principal.
    principal: PrincipalId,
    /// Controller or recovery role.
    role: BindingRole,
    /// Exact external key.
    key: KeyMaterial,
    /// Validity interval.
    validity_start: Timestamp,
    /// Expiry.
    expiry: Timestamp,
    /// Two-way identity attestation evidence.
    attestation: IdentityAttestation,
    /// Last successful status poll.
    status_high_water: Option<Timestamp>,
    /// Where an explicit revocation took effect, if any: its journal point, or the first point
    /// of its time when only that is known.
    revoked: Option<crate::JournalPoint>,
    /// Optional `compromised-since` range start.
    compromised_since: Option<Timestamp>,
    pub(crate) status_sources: Vec<String>,
    pub(crate) openpgp_certificate: Option<String>,
    pub(crate) initial_validity_start: Timestamp,
    /// Where the principal's journal put the binding in force, when it was decided against the
    /// journal: it counts only for what the journal holds after that point, whatever validity
    /// its signers gave it (§4.11).
    granted: Option<crate::JournalPoint>,
}

impl ExternalRoleBinding {
    pub(crate) fn record_status(&mut self, at: Timestamp) {
        self.status_high_water = Some(at);
    }
    /// Principal whose verified authorization granted this role.
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    /// Granted role.
    pub fn role(&self) -> BindingRole {
        self.role
    }
    /// Exact key covered by the signed binding.
    pub fn key(&self) -> &KeyMaterial {
        &self.key
    }
    /// Start of the signed validity interval.
    pub fn validity_start(&self) -> Timestamp {
        self.validity_start
    }
    /// End of the signed validity interval.
    pub fn expiry(&self) -> Timestamp {
        self.expiry
    }
    /// Verified two-way attestation.
    pub fn attestation(&self) -> &IdentityAttestation {
        &self.attestation
    }
    /// Last authenticated successful poll; absent until a signed monitor update is applied.
    pub fn status_high_water(&self) -> Option<Timestamp> {
        self.status_high_water
    }

    /// Stable identifier across renewal; a new issuance has a different validity start.
    pub fn binding_id(&self) -> Result<[u8; 32], IdentityError> {
        rtk_proto::tagged_digest(
            "ratatoskr.identity.role-binding-id",
            &(
                self.principal,
                self.role,
                &self.key,
                self.initial_validity_start,
            ),
        )
        .map_err(|_| IdentityError::Invalid("binding id"))
    }

    /// Certificate checked during this grant, for the authority's revocation monitor.
    pub fn monitored_certificate(&self) -> Option<&str> {
        self.openpgp_certificate.as_deref()
    }

    pub fn status_sources(&self) -> &[String] {
        &self.status_sources
    }
    /// When the recorded revocation was sequenced.
    pub fn revoked_at(&self) -> Option<Timestamp> {
        self.revoked.map(|revoked| revoked.at)
    }
    /// Where the recorded revocation took effect: its journal point, or the first point of its
    /// time when only that is known.
    pub fn revocation(&self) -> Option<crate::JournalPoint> {
        self.revoked
    }
    /// Start of the declared suspect range.
    pub fn compromised_since(&self) -> Option<Timestamp> {
        self.compromised_since
    }

    /// Apply an authenticated compromise learned later in the journal, without moving its
    /// ordinary revocation earlier (§4.11). Historical renewal checks need this binding's
    /// own controller-direction signature to be subject to the same suspect range as others.
    pub fn note_compromise(&mut self, since: Timestamp) {
        self.compromised_since = Some(self.compromised_since.map_or(since, |old| old.min(since)));
    }

    /// Passkey enrollment has the same two directions and authorization as every other external
    /// role. Its external direction uses the adopted WebAuthn adapter. `authorized` is as for
    /// [`Self::new_verified_ed25519`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified_passkey(
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &SignedControllerStatement,
        verifier: &dyn crate::external::WebAuthnVerifier,
        now: Timestamp,
        authorized: impl Into<Authorized>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
    ) -> Result<Self, IdentityError> {
        let Authorized {
            at: authorized,
            windows,
        } = authorized.into();
        let at = authorized.unwrap_or(now.into());
        let role = validate_role_binding(
            &attestation,
            &authorization.statement,
            now,
            kt_head_at,
            kt_max_staleness,
        )?;
        let grant = authorize_role_binding(
            attestation.principal,
            role,
            &attestation,
            controller_set,
            controller_bindings,
            authorization,
            now,
            at,
            windows.at(at.at),
            kt_head_at,
            kt_max_staleness,
            Some(verifier),
        )?;
        let body = IdentityAttestationBody {
            principal: attestation.principal,
            key: &attestation.key,
            validity_start: attestation.validity_start,
            expiry: attestation.expiry,
            direction: "controller-to-external",
        };
        verify_attestation_controller(
            &attestation,
            controller_set,
            controller_bindings,
            now,
            at,
            kt_head_at,
            kt_max_staleness,
            Some(verifier),
        )?;
        let AttestationSignature::WebAuthn(assertion) = &attestation.external_signature else {
            return Err(IdentityError::SignatureInvalid);
        };
        crate::external::verify_webauthn(
            Some(verifier),
            &attestation.key,
            IDENTITY_ATTESTATION,
            &IdentityAttestationBody {
                direction: "external-to-controller",
                ..body
            },
            assertion,
        )?;
        Self::new(
            role,
            attestation,
            None,
            &authorization.statement,
            grant.point(authorized),
        )
    }

    /// Renews a passkey role using fresh assertions in both directions before expiry. The
    /// passkey, as this binding holds it until the renewal, counts among the controllers that
    /// authorize the renewal and sign its attestation's controller direction, as any live
    /// controller of the set does (§4.11); `authorized` is where the journal holds the renewal. A
    /// renewal one key signs comes into force only after the set's objection window, so the
    /// binding must still be live then (F1).
    ///
    /// `now` is the time it is verified at, which the KT head must be fresh for. Whether the
    /// binding was still live to renew and whether the renewal's validity had begun are decided
    /// where the journal holds the renewal (`authorized`, or `now` without it), so an endpoint
    /// that catches up after the binding's old expiry decides as one that kept up (§4.11).
    #[allow(clippy::too_many_arguments)]
    pub fn renew_passkey(
        &mut self,
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &SignedControllerStatement,
        verifier: &dyn crate::external::WebAuthnVerifier,
        now: Timestamp,
        authorized: impl Into<Authorized>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
    ) -> Result<(), IdentityError> {
        let authorized = authorized.into();
        let decided = authorized.at.map_or(now, |point| point.at);
        if self.revoked.is_some()
            || decided >= self.expiry
            || attestation.validity_start > decided
            || attestation.validity_start >= self.expiry
            || attestation.validity_start < self.validity_start
            || attestation.expiry < self.expiry
            || attestation.principal != self.principal
            || attestation.key != self.key
        {
            return Err(IdentityError::PolicyDenied);
        }
        let authorizing = [controller_bindings, std::slice::from_ref(self)].concat();
        let mut renewed = Self::new_verified_passkey(
            attestation,
            controller_set,
            &authorizing,
            authorization,
            verifier,
            now,
            authorized,
            kt_head_at,
            kt_max_staleness,
        )?;
        // A renewal one key signs comes into force only after its objection window (F1): the
        // binding it renews must still be live then.
        if renewed.role != self.role
            || renewed
                .granted
                .is_some_and(|granted| granted.at >= self.expiry)
        {
            return Err(IdentityError::PolicyDenied);
        }
        if renewed.validity_start == self.validity_start
            && renewed.expiry == self.expiry
            && renewed.status_sources != self.status_sources
        {
            return Err(IdentityError::PolicyDenied);
        }
        renewed.initial_validity_start = self.initial_validity_start;
        renewed.granted = self.granted;
        renewed.compromised_since = self.compromised_since;
        renewed.status_high_water = if renewed.status_sources == self.status_sources {
            self.status_high_water
        } else {
            None
        };
        *self = renewed;
        Ok(())
    }

    /// Creates an external Ed25519 role binding only after both attestation directions verify.
    ///
    /// `now` is the time it is verified at. `authorized`, when the binding is decided against the
    /// principal's journal, is where the journal holds its authorization: the controllers that
    /// sign it count only through bindings live at that point, which a later grant does not
    /// reach back to and a later revocation does not undo, and the binding counts only for
    /// what the journal holds after it (§4.11). Without it, they count through bindings live at
    /// `now`. The controller set at its change threshold puts the binding in force there; one
    /// key of the set puts it in force only after the set's objection window, when the journal
    /// put it in force unvetoed (F1).
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified_ed25519(
        principal: PrincipalId,
        role: BindingRole,
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &SignedControllerStatement,
        external_key: &VerifyingKey,
        now: Timestamp,
        authorized: impl Into<Authorized>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
        external_key_expiry: Option<Timestamp>,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<Self, IdentityError> {
        if !matches!(&attestation.key, KeyMaterial::ExternalEd25519(key) | KeyMaterial::CloudKms { key, .. } if key == external_key)
        {
            return Err(IdentityError::PolicyDenied);
        }
        let Authorized {
            at: authorized,
            windows,
        } = authorized.into();
        let at = authorized.unwrap_or(now.into());
        let grant = authorize_role_binding(
            principal,
            role,
            &attestation,
            controller_set,
            controller_bindings,
            authorization,
            now,
            at,
            windows.at(at.at),
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        verify_binding_attestation(
            &attestation,
            controller_set,
            controller_bindings,
            None,
            now,
            at,
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        Self::new(
            role,
            attestation,
            external_key_expiry,
            &authorization.statement,
            grant.point(authorized),
        )
    }

    /// Creates a binding for an SSH or OpenPGP external key after adopted verification of both
    /// attestation directions and controller-set authorization. `authorized` is as for
    /// [`Self::new_verified_ed25519`].
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified_external(
        principal: PrincipalId,
        role: BindingRole,
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &SignedControllerStatement,
        external_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
        now: Timestamp,
        authorized: impl Into<Authorized>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
        external_key_expiry: Option<Timestamp>,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<Self, IdentityError> {
        let Authorized {
            at: authorized,
            windows,
        } = authorized.into();
        let at = authorized.unwrap_or(now.into());
        let grant = authorize_role_binding(
            principal,
            role,
            &attestation,
            controller_set,
            controller_bindings,
            authorization,
            now,
            at,
            windows.at(at.at),
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        verify_binding_attestation(
            &attestation,
            controller_set,
            controller_bindings,
            external_openpgp,
            now,
            at,
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        let external_key_expiry =
            verified_external_expiry(&attestation.key, external_openpgp, external_key_expiry)?;
        Self::new(
            role,
            attestation,
            external_key_expiry,
            &authorization.statement,
            grant.point(authorized),
        )
    }

    /// Creates a binding through the §4.11 device-plus-recovery alternative. Both signatures
    /// cover `authorization` under `DEVICE_ROLE_BINDING_AUTHORIZATION` and
    /// `RECOVERY_ROLE_BINDING_AUTHORIZATION`, respectively. Both attestation directions must
    /// still verify, including a controller direction from the principal's current set.
    #[allow(clippy::too_many_arguments)]
    pub fn new_verified_by_device_and_recovery(
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &rtk_proto::ControllerStatement,
        device_set: &crate::core::DeviceSet,
        device_signature: &Signature,
        recovery_signature: &Signature,
        external_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
        now: Timestamp,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
        external_key_expiry: Option<Timestamp>,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<Self, IdentityError> {
        let role = validate_role_binding(
            &attestation,
            authorization,
            now,
            kt_head_at,
            kt_max_staleness,
        )?;
        if attestation.principal != device_set.principal() {
            return Err(IdentityError::PolicyDenied);
        }
        if !device_set.active_device_keys().any(|key| {
            key.verify(
                DEVICE_ROLE_BINDING_AUTHORIZATION,
                authorization,
                device_signature,
            )
            .is_ok()
        }) || !device_set.recovery_key().is_some_and(|key| {
            key.verify(
                RECOVERY_ROLE_BINDING_AUTHORIZATION,
                authorization,
                recovery_signature,
            )
            .is_ok()
        }) {
            return Err(IdentityError::SignatureInvalid);
        }
        verify_binding_attestation(
            &attestation,
            controller_set,
            controller_bindings,
            external_openpgp,
            now,
            now.into(),
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        let external_key_expiry =
            verified_external_expiry(&attestation.key, external_openpgp, external_key_expiry)?;
        Self::new(role, attestation, external_key_expiry, authorization, None)
    }

    /// Creates a binding from the already verified attestation and authorization, in force
    /// after `granted` when the journal decided it.
    fn new(
        role: BindingRole,
        attestation: IdentityAttestation,
        external_key_expiry: Option<Timestamp>,
        authorization: &rtk_proto::ControllerStatement,
        granted: Option<crate::JournalPoint>,
    ) -> Result<Self, IdentityError> {
        check_external_binding_lifetime(
            attestation.validity_start,
            attestation.expiry,
            external_key_expiry,
        )?;
        let ControllerStatementBody::RoleBinding(binding) = &authorization.body else {
            return Err(IdentityError::PolicyDenied);
        };
        Ok(Self {
            principal: attestation.principal,
            role,
            key: attestation.key.clone(),
            validity_start: attestation.validity_start,
            expiry: attestation.expiry,
            attestation,
            // Issuance has no monitor signature. Only update_status establishes freshness.
            status_high_water: None,
            revoked: None,
            compromised_since: None,
            status_sources: binding.status_sources.clone(),
            openpgp_certificate: None,
            initial_validity_start: binding.validity_start,
            granted,
        })
    }

    /// The binding in force only from `point` on, when the journal put it in force later than
    /// where it holds the authorization: after an objection window (§12.9). It never comes into
    /// force earlier.
    pub fn effective_from(mut self, point: crate::JournalPoint) -> Self {
        self.granted = Some(self.granted.map_or(point, |granted| granted.max(point)));
        self
    }

    /// Current lifecycle state with the monitor polling bound, for a statement sequenced at
    /// `sequenced`: a journal point, or a time alone. A revocation is in force for what the
    /// journal sequenced after it, also in the same instant (§4.11).
    pub fn state(
        &self,
        now: Timestamp,
        polling_bound: DurationMs,
        sequenced: impl Into<crate::JournalPoint>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
    ) -> Result<BindingState, IdentityError> {
        let sequenced = sequenced.into();
        let sequenced_at = sequenced.at;
        rtk_types::defaults::Param::ExternalKeyStatusPolling
            .check(rtk_types::defaults::Value::Duration(polling_bound))
            .map_err(|_| {
                IdentityError::BoundViolated(rtk_types::Param::ExternalKeyStatusPolling)
            })?;
        rtk_types::defaults::Param::KtMaxStaleness
            .check(rtk_types::defaults::Value::Duration(kt_max_staleness))
            .map_err(|_| IdentityError::BoundViolated(rtk_types::Param::KtMaxStaleness))?;
        if !kt_head_at.is_fresh(now, kt_max_staleness) {
            return Err(IdentityError::PolicyInputStale);
        }
        if self.status_high_water.is_some_and(|at| at > now) {
            return Err(IdentityError::PolicyInputStale);
        }
        let revoked_at = self
            .revoked
            .filter(|revoked| !sequenced.precedes(*revoked))
            .map(|_| sequenced_at);
        let state = match crate::rotation::classify_statement(
            sequenced_at,
            self.expiry,
            revoked_at,
            self.compromised_since,
        ) {
            crate::rotation::StatementStatus::Rejected if revoked_at.is_some() => {
                BindingState::Revoked
            }
            crate::rotation::StatementStatus::Rejected => BindingState::Expired,
            crate::rotation::StatementStatus::Suspect => BindingState::Suspect,
            // Not yet in force for what the journal holds up to its grant.
            crate::rotation::StatementStatus::Valid
                if sequenced_at < self.initial_validity_start
                    || now < self.initial_validity_start
                    || self
                        .granted
                        .is_some_and(|granted| !granted.precedes(sequenced)) =>
            {
                BindingState::Expired
            }
            crate::rotation::StatementStatus::Valid
                if self
                    .status_high_water
                    .is_none_or(|at| now.saturating_since(at) > polling_bound) =>
            {
                BindingState::ExternalStatusStale
            }
            crate::rotation::StatementStatus::Valid => BindingState::Live,
        };
        Ok(state)
    }

    /// Revokes the binding at a journal point and optionally marks a suspect range; the earliest
    /// revocation stands.
    pub(crate) fn record_revocation(
        &mut self,
        at: crate::JournalPoint,
        compromised_since: Option<Timestamp>,
    ) {
        self.revoked = Some(self.revoked.map_or(at, |old| old.min(at)));
        if let Some(since) = compromised_since {
            self.note_compromise(since);
        }
    }

    /// Re-signs both directions before the current binding expires. The key, as this binding
    /// holds it until the renewal, counts among the controllers that authorize the renewal and
    /// sign its attestation's controller direction, as any live controller of the set does
    /// (§4.11). `authorized` is where the journal holds the renewal's authorization, as for
    /// [`Self::new_verified_ed25519`]; a renewal one key signs comes into force only after the
    /// set's objection window, so the binding must still be live then (F1).
    ///
    /// `now` is the time it is verified at, which the KT head must be fresh for. Whether the
    /// binding was still live to renew and whether the renewal's validity had begun are decided
    /// at `authorized` (or `now` without it), so an endpoint that catches up after the binding's
    /// old expiry decides as one that kept up (§4.11).
    #[allow(clippy::too_many_arguments)]
    pub fn renew(
        &mut self,
        validity_start: Timestamp,
        expiry: Timestamp,
        attestation: IdentityAttestation,
        controller_set: &rtk_proto::ControllerSet,
        controller_bindings: &[ExternalRoleBinding],
        authorization: &SignedControllerStatement,
        external_openpgp: Option<(&crate::OpenPgpCert, &[u8])>,
        now: Timestamp,
        authorized: impl Into<Authorized>,
        kt_head_at: Timestamp,
        kt_max_staleness: DurationMs,
        external_key_expiry: Option<Timestamp>,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<(), IdentityError> {
        let ControllerStatementBody::RoleBinding(binding) = &authorization.statement.body else {
            return Err(IdentityError::PolicyDenied);
        };
        let Authorized {
            at: authorized,
            windows,
        } = authorized.into();
        let at = authorized.unwrap_or(now.into());
        if validity_start == self.validity_start
            && expiry == self.expiry
            && binding.status_sources != self.status_sources
        {
            return Err(IdentityError::PolicyDenied);
        }
        if validity_start >= self.expiry
            || validity_start > at.at
            || validity_start < self.validity_start
            || expiry < self.expiry
            || at.at >= self.expiry
            || self.revoked.is_some()
            || validity_start != attestation.validity_start
            || expiry != attestation.expiry
        {
            return Err(IdentityError::PolicyDenied);
        }
        let external_key_expiry =
            verified_external_expiry(&self.key, external_openpgp, external_key_expiry)?;
        check_external_binding_lifetime(validity_start, expiry, external_key_expiry)?;
        if attestation.principal != self.principal || attestation.key != self.key {
            return Err(IdentityError::PolicyDenied);
        }
        // The key, as this binding holds it until the renewal, is a live controller like any
        // other of the set: it counts toward its own renewal's threshold and may sign its
        // attestation's controller direction (§4.11).
        let authorizing = [controller_bindings, std::slice::from_ref(self)].concat();
        let grant = authorize_role_binding(
            self.principal,
            self.role,
            &attestation,
            controller_set,
            &authorizing,
            authorization,
            now,
            at,
            windows.at(at.at),
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        // A renewal one key signs comes into force only after its objection window (F1): the
        // binding it renews must still be live then.
        if let Grant::AfterWindow(point) = grant
            && point.at >= self.expiry
        {
            return Err(IdentityError::PolicyDenied);
        }
        verify_binding_attestation(
            &attestation,
            controller_set,
            &authorizing,
            external_openpgp,
            now,
            at,
            kt_head_at,
            kt_max_staleness,
            verifier,
        )?;
        self.validity_start = validity_start;
        self.expiry = expiry;
        self.attestation = attestation;
        if self.status_sources != binding.status_sources {
            self.status_high_water = None;
        }
        self.status_sources = binding.status_sources.clone();
        Ok(())
    }

    /// Whether a statement sequenced at `at` is suspect.
    pub fn statement_is_suspect(&self, at: Timestamp) -> bool {
        matches!(
            crate::rotation::classify_statement(
                at,
                self.expiry,
                self.revoked_at(),
                self.compromised_since,
            ),
            crate::rotation::StatementStatus::Suspect
        )
    }
}
