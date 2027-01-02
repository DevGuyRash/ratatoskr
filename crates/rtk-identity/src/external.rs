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

pub use rtk_crypto::{SECURITY_KEY_ORIGIN, SECURITY_KEY_PARTY};

/// The relying party of [`SECURITY_KEY_PARTY`]. It is the same for everybody, so every endpoint
/// checks such a key without a deployment's configuration.
pub fn security_key_party() -> Result<rtk_crypto::WebAuthnRelyingParty, IdentityError> {
    rtk_crypto::WebAuthnRelyingParty::new(SECURITY_KEY_PARTY, SECURITY_KEY_ORIGIN)
        .map_err(|_| IdentityError::WebAuthnUnavailable)
}

/// The verifier of an endpoint whose deployment configured none: it knows no web relying party, and
/// what a security key signed for Ratatoskr's own is checked before any verifier is asked.
pub struct SecurityKeysOnly;

impl WebAuthnVerifier for SecurityKeysOnly {
    fn verify(
        &self,
        _credential_id: &[u8],
        _cose_key: &[u8],
        _challenge: [u8; 32],
        _authenticator_data: &[u8],
        _client_data_json: &[u8],
        _signature: &[u8],
    ) -> Result<(), IdentityError> {
        Err(IdentityError::WebAuthnUnavailable)
    }
}

/// Whether `assertion` was made for [`SECURITY_KEY_PARTY`]: the authenticator data begins with the
/// digest of the party it signed for.
pub(crate) fn by_security_key(assertion: &ControllerSignature) -> bool {
    matches!(assertion, ControllerSignature::WebAuthn { authenticator_data, .. }
        if authenticator_data.starts_with(&rtk_crypto::sha256(SECURITY_KEY_PARTY.as_bytes())))
}

pub(crate) fn verify_webauthn<T: Serialize>(
    verifier: Option<&dyn WebAuthnVerifier>,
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
    let challenge = rtk_crypto::sha256(&bytes);
    if by_security_key(assertion) {
        return security_key_party()?
            .verify_assertion(
                credential_id,
                cose_key,
                &challenge,
                authenticator_data,
                client_data_json,
                signature,
            )
            .map_err(|_| IdentityError::SignatureInvalid);
    }
    let verifier = verifier.ok_or(IdentityError::WebAuthnUnavailable)?;
    verifier.verify(
        credential_id,
        cose_key,
        challenge,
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

/// The attestation evidence a role binding is installed from (§4.11): the controller's and the
/// external key's signatures over the two directions of the identity attestation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingEvidence {
    /// The controller direction: "key K belongs to me".
    pub controller_signature: crate::AttestationSignature,
    /// The external key's direction: "I belong to principal P".
    pub external_signature: crate::AttestationSignature,
    /// The armored OpenPGP certificate of an OpenPGP key.
    pub openpgp_certificate: Option<String>,
    /// The external key's own expiry, when it declares one.
    pub external_key_expiry: Option<Timestamp>,
    /// For a recovery role that controllers granted who came after the enrollment: the authority's
    /// word on the set that was in force. Whoever checks a use of the role may know only the
    /// enrolled set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Box<rtk_proto::Signed<crate::ControllerStatus>>>,
}

/// How a binding revocation is authorized (§4.11).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum BindingRevocationProof {
    /// Signed by the controller set at its change threshold.
    Controllers {
        /// The revocation.
        statement: BindingRevocation,
        /// The controller signatures.
        signatures: Vec<(ControllerKeyId, ControllerSignature)>,
    },
    /// Signed by a device of the principal and its recovery signer.
    DeviceAndRecovery {
        /// The revocation.
        statement: BindingRevocation,
        /// The device's signature.
        device_signature: Signature,
        /// The recovery signer's signature.
        recovery_signature: Signature,
    },
    /// A self-authenticating OpenPGP revocation signature over the bound key.
    OpenPgp {
        /// The bound key's certificate.
        certificate: String,
        /// The armored revocation signature.
        revocation: String,
    },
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
        self.record_revocation(crate::JournalPoint::first_at(at), compromised);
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

    /// Re-apply a revocation this principal's sequencer journaled at `at` after it was verified.
    /// It can only end the binding and narrow what its key's statements count for, never extend
    /// it, so a replay needs no signer that may since have left the device set. Statements the
    /// journal holds before it, also in the same instant, keep their binding (§4.11); a
    /// revocation known only by its time ([`crate::JournalPoint::first_at`]) holds for every
    /// statement of that time.
    pub fn record_journaled_revocation(
        &mut self,
        statement: &BindingRevocation,
        at: crate::JournalPoint,
    ) -> Result<(), IdentityError> {
        self.check_revocation(statement, at.at, at.at)?;
        self.record_revocation(at, statement.compromised_since);
        Ok(())
    }

    /// Revocation needs the current controller set's change threshold, its signers' keys
    /// holding their role at `at` (a journal point, or a time alone). Signature IDs are
    /// deduplicated; a duplicate key or signature can never manufacture a threshold. The
    /// revocation is recorded by its time: only the journal's replay records where it was
    /// journaled ([`Self::record_journaled_revocation`]).
    #[allow(clippy::too_many_arguments)]
    pub fn revoke_by_controllers(
        &mut self,
        statement: &BindingRevocation,
        signatures: &[(ControllerKeyId, ControllerSignature)],
        set: &ControllerSet,
        bindings: &[ExternalRoleBinding],
        at: impl Into<crate::JournalPoint>,
        now: Timestamp,
        head: Timestamp,
        max_staleness: DurationMs,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<(), IdentityError> {
        let at = at.into();
        self.check_revocation(statement, at.at, now)?;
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
            verifier,
        )?;
        if count < usize::from(set.change_threshold()) {
            return Err(IdentityError::PolicyDenied);
        }
        self.record_revocation(
            crate::JournalPoint::first_at(at.at),
            statement.compromised_since,
        );
        Ok(())
    }

    /// Both signatures cover the same binding and compromise range under separate key classes:
    /// one by a device that was a member of `devices` at `at`, with the key it held there, the
    /// other by the recovery signer in force there.
    pub fn revoke_by_device_and_recovery(
        &mut self,
        statement: &BindingRevocation,
        devices: &DeviceSet,
        device_signature: &Signature,
        recovery_signature: &Signature,
        at: crate::JournalPoint,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        self.check_revocation(statement, at.at, now)?;
        if devices.principal() != self.principal() {
            return Err(IdentityError::PolicyDenied);
        }
        if !devices.active_device_keys_at(at).any(|key| {
            key.verify(DEVICE_BINDING_REVOCATION, statement, device_signature)
                .is_ok()
        }) || !devices.recovery_key_at(at).is_some_and(|key| {
            key.verify(RECOVERY_BINDING_REVOCATION, statement, recovery_signature)
                .is_ok()
        }) {
            return Err(IdentityError::SignatureInvalid);
        }
        self.record_revocation(
            crate::JournalPoint::first_at(at.at),
            statement.compromised_since,
        );
        Ok(())
    }

    /// Whether `proof` authorizes `revocation` of this binding at its journal position `at`
    /// (§4.11): signed by `set`, the controller set in force there, at its change
    /// threshold; by a device of the principal together with its recovery signer, as `devices`
    /// stood there; or a valid OpenPGP revocation of the bound key, whose evidence the declared
    /// compromise time must match. A journal receipt alone grants no authority, and a revocation
    /// may name no other binding, and no other compromise time, than its proof covers.
    #[allow(clippy::too_many_arguments)]
    pub fn authorizes(
        &self,
        proof: &BindingRevocationProof,
        revocation: &BindingRevocation,
        set: &ControllerSet,
        bindings: &[ExternalRoleBinding],
        devices: &DeviceSet,
        at: crate::JournalPoint,
        now: Timestamp,
        head: Timestamp,
        max_staleness: DurationMs,
        verifier: Option<&dyn crate::WebAuthnVerifier>,
    ) -> Result<(), IdentityError> {
        let mut binding = self.clone();
        match proof {
            BindingRevocationProof::Controllers {
                statement,
                signatures,
            } => {
                if statement != revocation {
                    return Err(IdentityError::PolicyDenied);
                }
                binding.revoke_by_controllers(
                    statement,
                    signatures,
                    set,
                    bindings,
                    at,
                    now,
                    head,
                    max_staleness,
                    verifier,
                )
            }
            BindingRevocationProof::DeviceAndRecovery {
                statement,
                device_signature,
                recovery_signature,
            } => {
                if statement != revocation {
                    return Err(IdentityError::PolicyDenied);
                }
                binding.revoke_by_device_and_recovery(
                    statement,
                    devices,
                    device_signature,
                    recovery_signature,
                    at,
                    now,
                )
            }
            BindingRevocationProof::OpenPgp {
                certificate,
                revocation: signature,
            } => {
                binding.check_revocation(revocation, at.at, now)?;
                let compromised =
                    verify_openpgp_revocation(self.key(), certificate, signature, at.at)?;
                if revocation.compromised_since != compromised {
                    return Err(IdentityError::PolicyDenied);
                }
                Ok(())
            }
        }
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
        self.record_revocation(
            crate::JournalPoint::first_at(at),
            statement.compromised_since,
        );
        Ok(())
    }

    fn check_authority(
        &self,
        principal: &Principal,
        authority: &IdentityAuthorityKeyCertificate,
        root: &OrgRoot,
        now: Timestamp,
    ) -> Result<(), IdentityError> {
        if principal.id() != self.principal() || principal.org() != root.org() {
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
        if self
            .status_high_water()
            .is_some_and(|at| status.polled_at < at)
            || status.polled_at < self.initial_validity_start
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
    ///
    /// Refreshed material must still authorize the signer. A certificate that revokes it or drops its signing flag is refused, leaving the prior material attached. The SDK must submit any revocation found in a refresh to KT and apply it through [`Self::revoke_by_openpgp`] at its authenticated sequencing time, even when attachment fails. A dropped signing flag requires a Ratatoskr revocation to end the existing role before expiry (§4.11).
    pub fn attach_openpgp_certificate(&mut self, armored: &str) -> Result<(), IdentityError> {
        #[cfg(not(feature = "openpgp"))]
        {
            let _ = armored;
            Err(IdentityError::ExternalKeyUnavailable)
        }
        #[cfg(feature = "openpgp")]
        {
            let certificate = crate::OpenPgpCert::from_armored(armored)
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
            if let Some(previous) = &self.openpgp_certificate {
                let previous = crate::OpenPgpCert::from_armored(previous)
                    .map_err(|_| IdentityError::SignatureInvalid)?;
                if certificate
                    .has_older_signing_metadata_than(&previous, fingerprint)
                    .map_err(|_| IdentityError::SignatureInvalid)?
                {
                    return Err(IdentityError::PolicyInputStale);
                }
            }
            self.openpgp_certificate = Some(armored.to_owned());
            Ok(())
        }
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
    #[cfg(not(feature = "openpgp"))]
    {
        let _ = (key, certificate, revocation, sequenced_at);
        Err(IdentityError::ExternalKeyUnavailable)
    }
    #[cfg(feature = "openpgp")]
    {
        let KeyMaterial::OpenPgp {
            fingerprint,
            primary,
        } = key
        else {
            return Err(IdentityError::PolicyDenied);
        };
        let certificate = crate::OpenPgpCert::from_armored(certificate)
            .map_err(|_| IdentityError::SignatureInvalid)?;
        if certificate.fingerprint() != *primary {
            return Err(IdentityError::PolicyDenied);
        }
        let compromised = certificate
            .verify_revocation(fingerprint, revocation)
            .map_err(|_| IdentityError::SignatureInvalid)?
            .map(|created| {
                created
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| Timestamp::from_millis(duration.as_millis() as u64))
                    .map_err(|_| IdentityError::SignatureInvalid)
            })
            .transpose()?;
        if compromised.is_some_and(|at| at > sequenced_at) {
            return Err(IdentityError::PolicyInputStale);
        }
        Ok(compromised)
    }
}
