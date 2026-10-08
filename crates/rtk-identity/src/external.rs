//! Authenticated external-role lifecycle (§4.11). Sequencing and current KT snapshots are
//! supplied by the endpoint driver; broker claims never substitute for signature evidence.
use rtk_crypto::{KeyClass, Signature, StatementClass};
use rtk_proto::{ControllerKeyId, ControllerSignature, Signed, Statement};
use rtk_types::{DurationMs, PrincipalId, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{
    ControllerSet, DeviceSet, ExternalRoleBinding, IdentityAuthorityKeyCertificate, IdentityError,
    KeyMaterial, OrgRoot, Principal,
};

/// Adapter to the adopted WebAuthn verifier in `rtk-crypto`, supplied by the SDK. An
/// implementation must verify the COSE key/algorithm, signature, configured RP and origin,
/// challenge equality, user presence and user verification. It must never trust broker flags.
/// No WebAuthn parser or cryptographic implementation is duplicated in this decision crate.
pub trait WebAuthnVerifier {
    fn verify(
        &self,
        credential_id: &[u8],
        cose_key: &[u8],
        challenge: [u8; 32],
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature: &[u8],
    ) -> Result<(), IdentityError>;
}

pub(crate) fn webauthn_evidence_digest<T: Serialize>(
    key: &KeyMaterial,
    class: StatementClass,
    value: &T,
    signature: &ControllerSignature,
) -> Result<[u8; 32], IdentityError> {
    rtk_proto::tagged_digest(
        "ratatoskr.identity.webauthn-evidence",
        &(key, class.tag(), value, signature),
    )
    .map_err(|_| IdentityError::Invalid("WebAuthn evidence"))
}

pub(crate) fn verify_webauthn<T: Serialize>(
    verifier: &impl WebAuthnVerifier,
    key: &KeyMaterial,
    class: StatementClass,
    value: &T,
    assertion: &ControllerSignature,
) -> Result<(), IdentityError> {
    let KeyMaterial::Passkey {
        credential_id,
        cose_key,
    } = key
    else {
        return Err(IdentityError::PolicyDenied);
    };
    let ControllerSignature::WebAuthn {
        authenticator_data,
        client_data_json,
        signature,
    } = assertion
    else {
        return Err(IdentityError::SignatureInvalid);
    };
    if credential_id.is_empty()
        || credential_id.len() > 1024
        || cose_key.len() > 4096
        || authenticator_data.len() > 65536
        || client_data_json.len() > 65536
        || signature.len() > 8192
    {
        return Err(IdentityError::Invalid("WebAuthn size"));
    }
    let bytes = rtk_crypto::signed_bytes(class, value)
        .map_err(|_| IdentityError::Invalid("WebAuthn statement"))?;
    verifier.verify(
        credential_id,
        cose_key,
        rtk_crypto::sha256(&bytes),
        authenticator_data,
        client_data_json,
        signature,
    )
}

pub const BINDING_REVOCATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.binding-revocation",
    KeyClass::Controller,
);
pub const DEVICE_BINDING_REVOCATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.binding-revocation.device",
    KeyClass::Device,
);
pub const RECOVERY_BINDING_REVOCATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.binding-revocation.recovery",
    KeyClass::RecoverySigner,
);
pub const REIDENTIFIED_BINDING_REVOCATION: StatementClass = StatementClass::new(
    "ratatoskr.identity.binding-revocation.reidentified",
    KeyClass::IdentityAuthority,
);
pub const BINDING_STATUS: StatementClass = StatementClass::new(
    "ratatoskr.identity.binding-status",
    KeyClass::IdentityAuthority,
);

/// Names one grant, rather than every past/future use of a key. Renewal retains this ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRevocation {
    pub principal: PrincipalId,
    pub binding: [u8; 32],
    pub compromised_since: Option<Timestamp>,
}
impl Statement for BindingRevocation {
    fn statement_class(&self) -> StatementClass {
        BINDING_REVOCATION
    }
}

/// Identity authority's re-identification authorization, distinct from a controller signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReidentifiedBindingRevocation(pub BindingRevocation);
impl Statement for ReidentifiedBindingRevocation {
    fn statement_class(&self) -> StatementClass {
        REIDENTIFIED_BINDING_REVOCATION
    }
}

/// Last successful poll of all the named sources. A failed poll must not issue this statement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingStatusUpdate {
    pub principal: PrincipalId,
    pub binding: [u8; 32],
    pub sources: Vec<String>,
    pub polled_at: Timestamp,
}
impl Statement for BindingStatusUpdate {
    fn statement_class(&self) -> StatementClass {
        BINDING_STATUS
    }
}

impl ExternalRoleBinding {
    /// A valid OpenPGP key/subkey revocation is self-authenticating. Any submitter may provide
    /// it. Its creation time is compromise evidence, never the KT revocation position.
    pub fn revoke_by_openpgp(
        &mut self,
        certificate: &str,
        revocation: &str,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if at > now || at < self.initial_validity_start {
            return Err(IdentityError::PolicyDenied);
        }
        let compromised = verify_openpgp_revocation(self.key(), certificate, revocation, at)?;
        self.record_revocation(at, compromised);
        Ok(())
    }
    /// Verifies and caches only this exact assertion for this bound key and statement. The
    /// normal controller evaluator still checks sequencing, expiry, revocation and KT freshness.
    pub fn verify_webauthn_statement<T: Statement>(
        &mut self,
        statement: &T,
        assertion: &ControllerSignature,
        verifier: &impl WebAuthnVerifier,
    ) -> Result<(), IdentityError> {
        verify_webauthn(
            verifier,
            self.key(),
            statement.statement_class(),
            statement,
            assertion,
        )?;
        self.verified_webauthn = Some(webauthn_evidence_digest(
            self.key(),
            statement.statement_class(),
            statement,
            assertion,
        )?);
        Ok(())
    }
    /// Constructs the exact payload that the revoking parties must sign.
    pub fn revocation_statement(
        &self,
        compromised_since: Option<Timestamp>,
    ) -> Result<BindingRevocation, IdentityError> {
        Ok(BindingRevocation {
            principal: self.principal(),
            binding: self.binding_id()?,
            compromised_since,
        })
    }

    fn check_revocation(
        &self,
        statement: &BindingRevocation,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if statement.principal != self.principal()
            || statement.binding != self.binding_id()?
            || at > now
            || at < self.initial_validity_start
            || statement.compromised_since.is_some_and(|since| since > at)
        {
            return Err(IdentityError::PolicyDenied);
        }
        Ok(())
    }

    /// Revocation needs the current controller set's change threshold. Signature IDs are
    /// deduplicated; a duplicate key or signature can never manufacture a threshold.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_by_controllers(
        &mut self,
        statement: &BindingRevocation,
        signatures: &[(ControllerKeyId, ControllerSignature)],
        set: &ControllerSet,
        bindings: &[ExternalRoleBinding],
        at: Timestamp,
        now: Timestamp,
        head: Timestamp,
        max_staleness: DurationMs,
    ) -> Result<(), IdentityError> {
        self.check_revocation(statement, at, now)?;
        let count = crate::controller::count_controller_proof(
            set,
            self.principal(),
            BINDING_REVOCATION,
            statement,
            signatures,
            bindings,
            now,
            at,
            head,
            max_staleness,
        )?;
        if count < usize::from(set.change_threshold()) {
            return Err(IdentityError::PolicyDenied);
        }
        self.record_revocation(at, statement.compromised_since);
        Ok(())
    }

    /// Both signatures cover the same binding and compromise range under separate key classes.
    pub fn revoke_by_device_and_recovery(
        &mut self,
        statement: &BindingRevocation,
        devices: &DeviceSet,
        device_signature: &Signature,
        recovery_signature: &Signature,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        self.check_revocation(statement, at, now)?;
        if devices.principal() != self.principal() {
            return Err(IdentityError::PolicyDenied);
        }
        if !devices.active_device_keys().any(|key| {
            key.verify(DEVICE_BINDING_REVOCATION, statement, device_signature)
                .is_ok()
        }) || !devices.recovery_key().is_some_and(|key| {
            key.verify(RECOVERY_BINDING_REVOCATION, statement, recovery_signature)
                .is_ok()
        }) {
            return Err(IdentityError::SignatureInvalid);
        }
        self.record_revocation(at, statement.compromised_since);
        Ok(())
    }

    /// The authority service emits this only after its re-identification procedure. The
    /// signature must chain to the principal's own pinned organization, never a broker key.
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_by_reidentification(
        &mut self,
        signed: &Signed<ReidentifiedBindingRevocation>,
        principal: &Principal,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        self.check_authority(principal, authority, root, now)?;
        let statement = &signed
            .verify(&authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .0;
        self.check_revocation(statement, at, now)?;
        self.record_revocation(at, statement.compromised_since);
        Ok(())
    }

    fn check_authority(
        &self,
        principal: &Principal,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if principal.id() != self.principal()
            || principal.org() != root.org()
            || principal.credential().expiry <= now
        {
            return Err(IdentityError::PolicyDenied);
        }
        authority.verify(root, now)
    }

    /// Applies a signed, source-bound high-water mark. Reordered/future observations fail
    /// closed. This only updates monitoring metadata and cannot un-revoke or extend a grant.
    pub fn update_status(
        &mut self,
        signed: &Signed<BindingStatusUpdate>,
        principal: &Principal,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        sequenced_at: Timestamp,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        self.check_authority(principal, authority, root, now)?;
        let status = signed
            .verify(&authority.key)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if status.principal != self.principal()
            || status.binding != self.binding_id()?
            || status.sources != self.status_sources()
        {
            return Err(IdentityError::PolicyDenied);
        }
        if status.polled_at < self.status_high_water()
            || status.polled_at < self.validity_start()
            || status.polled_at > sequenced_at
            || sequenced_at > now
        {
            return Err(IdentityError::PolicyInputStale);
        }
        self.record_status(status.polled_at);
        Ok(())
    }

    /// Attaches public verification material; fingerprints and key expiry are checked against
    /// the already authorized binding. A certificate does not itself create a role.
    pub fn attach_openpgp_certificate(&mut self, armored: &str) -> Result<(), IdentityError> {
        let certificate = rtk_crypto::OpenPgpCert::from_armored(armored)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        let KeyMaterial::OpenPgp {
            fingerprint,
            primary,
        } = self.key()
        else {
            return Err(IdentityError::PolicyDenied);
        };
        if *primary != certificate.fingerprint() {
            return Err(IdentityError::PolicyDenied);
        }
        let expiry = crate::handles::verified_external_expiry(
            self.key(),
            Some((&certificate, fingerprint)),
            None,
        )?;
        crate::check_external_binding_lifetime(self.validity_start(), self.expiry(), expiry)?;
        self.openpgp_certificate = Some(armored.to_owned());
        Ok(())
    }
}

/// Uses the adopted OpenPGP implementation for parsing and signature verification; inputs are
/// bounded before parsing. Only a primary-key or the exact bound subkey's revocation counts.
pub fn verify_openpgp_revocation(
    key: &KeyMaterial,
    certificate: &str,
    revocation: &str,
    sequenced_at: Timestamp,
) -> Result<Option<Timestamp>, IdentityError> {
    use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
    use pgp::packet::{RevocationCode, SignatureType};
    use pgp::types::KeyDetails;
    if certificate.len() > 1024 * 1024 || revocation.len() > 1024 * 1024 {
        return Err(IdentityError::Invalid("OpenPGP input size"));
    }
    let KeyMaterial::OpenPgp {
        fingerprint,
        primary,
    } = key
    else {
        return Err(IdentityError::PolicyDenied);
    };
    let (cert, _) =
        SignedPublicKey::from_string(certificate).map_err(|_| IdentityError::SignatureInvalid)?;
    if cert.primary_key.fingerprint().as_bytes() != primary {
        return Err(IdentityError::PolicyDenied);
    }
    if cert.primary_key.fingerprint().as_bytes() != fingerprint
        && !cert
            .public_subkeys
            .iter()
            .any(|subkey| subkey.key.fingerprint().as_bytes() == fingerprint)
    {
        return Err(IdentityError::PolicyDenied);
    }
    // GnuPG uses PUBLIC KEY BLOCK armor for standalone revocation signatures. Let the
    // adopted dearmorer decode that envelope, then require a signature packet below.
    let armor = pgp::armor::Dearmor::new(revocation.as_bytes());
    let revocation = DetachedSignature::from_bytes(std::io::BufReader::new(armor))
        .map_err(|_| IdentityError::SignatureInvalid)?;
    let signature = revocation.signature;
    let verified = match signature.typ() {
        Some(SignatureType::KeyRevocation) => signature.verify_key(&cert.primary_key).is_ok(),
        Some(SignatureType::SubkeyRevocation) => cert.public_subkeys.iter().any(|subkey| {
            subkey.key.fingerprint().as_bytes() == fingerprint
                && signature
                    .verify_subkey_binding(&cert.primary_key, &subkey.key)
                    .is_ok()
        }),
        _ => false,
    };
    if !verified {
        return Err(IdentityError::SignatureInvalid);
    }
    if signature.revocation_reason_code() == Some(&RevocationCode::KeyCompromised) {
        let created = signature.created().ok_or(IdentityError::SignatureInvalid)?;
        let at = Timestamp::from_millis(u64::from(created.as_secs()) * 1000);
        if at > sequenced_at {
            return Err(IdentityError::PolicyInputStale);
        }
        Ok(Some(at))
    } else {
        Ok(None)
    }
}
