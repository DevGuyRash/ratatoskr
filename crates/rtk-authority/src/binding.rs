//! Registration of an external-key role binding from serialized evidence (PRD §4.11; spec 02
//! §3.6, §6.11).
//!
//! rtk-identity's verified `ExternalRoleBinding` is never decoded from a wire. A caller sends the
//! raw evidence; the authority rebuilds the binding through rtk-identity, which verifies both
//! attestation directions with the adopted verifiers and the controller-set (or device plus
//! recovery signer) authorization, then registers it with the status monitor.
use crate::{
    Authority, BindingAuthorization, MonitorRegistration, OperatorCommand, Result,
    error::{denied, missing},
};
use rtk_crypto::{KeyStore, Signature};
use rtk_identity::{AttestationSignature, ExternalRoleBinding, IdentityAttestation};
use rtk_proto::{ControllerStatementBody, KeyMaterial, Signed};
use rtk_store::{JournalApplier, JournalStore};
use serde::{Deserialize, Serialize};

/// Bound on the certificate kept with a watch; the 1 MiB frame that carries it bounds it too.
const MAX_CERTIFICATE: usize = 256 * 1024;

/// One direction of an identity attestation, as produced by the key's own tooling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingSignature {
    Ed25519(Signature),
    Sshsig(String),
    OpenPgp {
        signer: Vec<u8>,
        armored: String,
    },
    /// A detached CMS signature by an S/MIME key.
    Cms(Vec<u8>),
}
impl From<BindingSignature> for AttestationSignature {
    fn from(signature: BindingSignature) -> Self {
        match signature {
            BindingSignature::Ed25519(signature) => Self::Ed25519(signature),
            BindingSignature::Sshsig(armored) => Self::Sshsig(armored),
            BindingSignature::OpenPgp { signer, armored } => Self::OpenPgp { signer, armored },
            BindingSignature::Cms(signature) => Self::Cms(signature),
        }
    }
}

/// Everything the authority cannot derive itself. The role, key, validity and status sources are
/// the authorization statement's own `RoleBinding` body, so they cannot disagree with it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBindingEvidence {
    /// The principal's controller set signed "key K belongs to me".
    pub controller_signature: BindingSignature,
    /// Key K signed "I belong to principal P".
    pub external_signature: BindingSignature,
    pub authorization: BindingAuthorization,
    /// Required for, and only for, an OpenPGP key: the certificate that carries the key.
    pub openpgp_certificate: Option<String>,
}

impl<P: JournalApplier, J: JournalStore, K: KeyStore + 'static> Authority<P, J, K> {
    /// Verify `evidence` and register the binding with the status monitor. Nothing is written
    /// unless every check passes; `monitor_binding` then rechecks the operator's registration
    /// against the verified binding.
    pub async fn register_monitor(
        &self,
        command: Signed<OperatorCommand<MonitorRegistration>>,
        evidence: ExternalBindingEvidence,
    ) -> Result<()> {
        if evidence
            .openpgp_certificate
            .as_ref()
            .is_some_and(|armored| armored.len() > MAX_CERTIFICATE)
        {
            return Err(crate::Error::Refused(rtk_types::Outcome::Malformed));
        }
        let principal = command.statement.action.principal;
        let record = self.principal(principal).await?;
        let controllers = record
            .enrollment
            .credential
            .statement
            .controller_set
            .clone()
            .ok_or_else(missing)?;
        let ExternalBindingEvidence {
            controller_signature,
            external_signature,
            authorization,
            openpgp_certificate,
        } = evidence;
        let (statement, device_set) = match &authorization {
            BindingAuthorization::Controllers(signed) => (&signed.statement, None),
            BindingAuthorization::DeviceAndRecovery { statement, .. } => (
                statement,
                Some(self.device_set(&record).await?.ok_or_else(missing)?),
            ),
        };
        let ControllerStatementBody::RoleBinding(body) = &statement.body else {
            return Err(denied());
        };
        let body = body.clone();
        let approval = authorization.clone();
        let kept_certificate = openpgp_certificate.clone();
        let authorized = rtk_identity::Authorized {
            at: None,
            windows: record
                .enrollment
                .credential
                .statement
                .objection_windows
                .clone(),
        };
        let now = self.clock.now();
        let binding = self
            .compute
            .submit(move || -> Result<ExternalRoleBinding> {
                let attestation = IdentityAttestation::from_signatures(
                    principal,
                    body.key.clone(),
                    body.validity_start,
                    body.expiry,
                    controller_signature.into(),
                    external_signature.into(),
                    None,
                )?;
                let staleness = rtk_types::defaults::KT_MAX_STALENESS;
                // The authority publishes the KT head it verifies against, so it is current.
                #[cfg(feature = "openpgp")]
                let certificate = openpgp_certificate
                    .as_deref()
                    .map(rtk_identity::OpenPgpCert::from_armored)
                    .transpose()?;
                #[cfg(not(feature = "openpgp"))]
                if openpgp_certificate.is_some() {
                    return Err(crate::Error::Refused(rtk_types::Outcome::CapabilityAbsent));
                }
                // An OpenPGP key is verified against its certificate; rtk-identity refuses one
                // that arrives without it, and no other key has a certificate.
                #[cfg(feature = "openpgp")]
                let external = match (&body.key, &certificate) {
                    (KeyMaterial::OpenPgp { fingerprint, .. }, Some(certificate)) => {
                        Some((certificate, fingerprint.as_slice()))
                    }
                    _ => None,
                };
                #[cfg(not(feature = "openpgp"))]
                let external: Option<(&rtk_identity::OpenPgpCert, &[u8])> = match &body.key {
                    KeyMaterial::OpenPgp { .. } => {
                        return Err(crate::Error::Refused(rtk_types::Outcome::CapabilityAbsent));
                    }
                    _ => None,
                };
                Ok(match (&approval, &body.key) {
                    (
                        BindingAuthorization::Controllers(signed),
                        KeyMaterial::ExternalEd25519(key) | KeyMaterial::CloudKms { key, .. },
                    ) => ExternalRoleBinding::new_verified_ed25519(
                        principal,
                        body.role,
                        attestation,
                        &controllers,
                        &[],
                        signed,
                        key,
                        now,
                        authorized,
                        now,
                        staleness,
                        None,
                        None,
                    )?,
                    (BindingAuthorization::Controllers(signed), _) => {
                        ExternalRoleBinding::new_verified_external(
                            principal,
                            body.role,
                            attestation,
                            &controllers,
                            &[],
                            signed,
                            external,
                            now,
                            authorized,
                            now,
                            staleness,
                            None,
                            None,
                        )?
                    }
                    (
                        BindingAuthorization::DeviceAndRecovery {
                            statement,
                            device_signature,
                            recovery_signature,
                            ..
                        },
                        _,
                    ) => ExternalRoleBinding::new_verified_by_device_and_recovery(
                        attestation,
                        &controllers,
                        &[],
                        statement,
                        &device_set.ok_or_else(missing)?,
                        device_signature,
                        recovery_signature,
                        external,
                        now,
                        now,
                        staleness,
                        None,
                        None,
                    )?,
                })
            })?
            .await??;
        self.register_binding(command, binding, authorization, kept_certificate)
            .await
    }
}
