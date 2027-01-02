//! PRD §4.2 and §4.11. Only the person at the signing device chooses a local agent.
//! No path, command, socket or signing option comes from a daemon request.
use crate::{
    Error, Result, endpoint::EndpointRuntime, ops::domain, second_device,
    secret_confirmation::DeviceInput,
};
use rtk_crypto::SigningKey;
use rtk_identity::{AttestationSignature, BindingEvidence, IdentityAttestation};
use rtk_proto::{
    BindingRole, ControllerSignature, ControllerStatement, ControllerStatementBody, KeyMaterial,
    RoleBinding, SignedControllerStatement, Statement,
};
use rtk_types::{Outcome, Timestamp};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

#[derive(serde::Deserialize)]
#[serde(tag = "agent", rename_all = "kebab-case", deny_unknown_fields)]
enum Selection {
    Pkcs11 {
        object: String,
        public_key: rtk_crypto::VerifyingKey,
        operator: Option<String>,
    },
    Ssh {
        public_key: PathBuf,
    },
    Openpgp {
        certificate: PathBuf,
        signer: String,
    },
}

pub(crate) struct Agent {
    pub key: KeyMaterial,
    source: Selection,
    certificate: Option<String>,
    expires: Option<Timestamp>,
}

fn unavailable() -> Error {
    Error::refused(
        Outcome::TargetUnavailable,
        "The selected signing agent did not return a signature. Check that the agent is running, the key is loaded and the card is connected.",
    )
}

pub(crate) fn public_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(1_048_577)
        .read_to_string(&mut text)?;
    if text.len() > 1_048_576 {
        return Err(Error::malformed("public signing material too large"));
    }
    Ok(text)
}

impl Agent {
    pub fn read(path: &Path) -> Result<Self> {
        let source: Selection = serde_json::from_str(&public_file(path)?)
            .map_err(|_| Error::malformed("local signer selection"))?;
        let (key, certificate, expires) = match &source {
            Selection::Pkcs11 {
                object,
                public_key,
                operator,
            } => {
                let key = crate::provider::Object::new(object.clone())
                    .map_err(domain)?
                    .public_key()
                    .map_err(domain)?;
                if key != *public_key {
                    return Err(Error::denied("provider signing key differs from selection"));
                }
                let key = match operator {
                    None => KeyMaterial::ExternalEd25519(key),
                    Some(operator) => KeyMaterial::CloudKms {
                        key,
                        operator: operator.clone(),
                    },
                };
                (key, None, None)
            }
            Selection::Ssh { public_key } => {
                let line = public_file(public_key)?;
                rtk_crypto::SshPublicKey::from_openssh(&line).map_err(domain)?;
                (KeyMaterial::Ssh(line.trim().to_owned()), None, None)
            }
            #[cfg(feature = "openpgp")]
            Selection::Openpgp {
                certificate,
                signer,
            } => {
                let armored = public_file(certificate)?;
                let cert = rtk_crypto::OpenPgpCert::from_armored(&armored).map_err(domain)?;
                let fingerprint = data_encoding::HEXUPPER
                    .decode(signer.to_ascii_uppercase().as_bytes())
                    .map_err(|_| Error::malformed("OpenPGP signing fingerprint"))?;
                let expires = cert
                    .signing_key_expiry(&fingerprint)
                    .map_err(domain)?
                    .map(|t| {
                        let ms = t
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_err(|_| Error::denied("expired signing key"))?
                            .as_millis();
                        Ok::<_, Error>(Timestamp::from_millis(
                            u64::try_from(ms).map_err(|_| Error::malformed("key expiry"))?,
                        ))
                    })
                    .transpose()?;
                (
                    KeyMaterial::OpenPgp {
                        fingerprint,
                        primary: cert.fingerprint(),
                    },
                    Some(armored),
                    expires,
                )
            }
            #[cfg(not(feature = "openpgp"))]
            Selection::Openpgp {
                certificate,
                signer,
            } => {
                let _ = (certificate, signer);
                return Err(Error::absent(
                    "OpenPGP signing requires the openpgp feature",
                ));
            }
        };
        Ok(Self {
            key,
            source,
            certificate,
            expires,
        })
    }

    /// Sign exactly the verifier's canonical bytes. Agent confirmation and PIN entry
    /// belong to the agent. Never include agent diagnostics or stdout in an error.
    async fn sign(&self, bytes: &[u8]) -> Result<String> {
        let mut command = match &self.source {
            Selection::Pkcs11 { .. } => return Err(unavailable()),
            Selection::Ssh { public_key } => {
                let mut c = Command::new("ssh-keygen");
                c.args(["-Y", "sign", "-U", "-f"])
                    .arg(public_key)
                    .args(["-n", rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE]);
                c
            }
            Selection::Openpgp { signer, .. } => {
                let mut c = Command::new("gpg");
                c.args([
                    "--no-options",
                    "--batch",
                    "--no-tty",
                    "--armor",
                    "--local-user",
                ])
                .arg(format!("{signer}!"))
                .args(["--output", "-", "--detach-sign"]);
                c
            }
        };
        let mut child = command
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(rtk_crypto::private_fs::nowhere())
            .spawn()
            .map_err(|_| unavailable())?;
        let mut input = child.stdin.take().ok_or_else(unavailable)?;
        let output = child.stdout.take().ok_or_else(unavailable)?;
        let action = async {
            input.write_all(bytes).await.map_err(|_| unavailable())?;
            drop(input);
            let mut armor = String::new();
            output
                .take(65537)
                .read_to_string(&mut armor)
                .await
                .map_err(|_| unavailable())?;
            if armor.len() > 65536 || !child.wait().await.map_err(|_| unavailable())?.success() {
                return Err(unavailable());
            }
            Ok(armor)
        };
        tokio::time::timeout(std::time::Duration::from_secs(300), action)
            .await
            .map_err(|_| Error::refused(Outcome::TimedOut, "signing agent"))?
    }

    pub async fn controller(&self, statement: &ControllerStatement) -> Result<ControllerSignature> {
        let class = statement.statement_class();
        let closed = statement.closed();
        self.detached(class, &*closed).await
    }

    pub(crate) async fn detached<T: serde::Serialize>(
        &self,
        class: rtk_crypto::StatementClass,
        value: &T,
    ) -> Result<ControllerSignature> {
        let bytes = rtk_crypto::signed_bytes(class, value).map_err(domain)?;
        if let Selection::Pkcs11 {
            object, public_key, ..
        } = &self.source
        {
            let signature = crate::provider::Object::new(object.clone())
                .map_err(domain)?
                .sign(&bytes)
                .map_err(domain)?;
            public_key
                .verify(class, value, &signature)
                .map_err(domain)?;
            return Ok(ControllerSignature::Ed25519(signature));
        }
        let armor = self.sign(&bytes).await?;
        match &self.key {
            KeyMaterial::Ssh(line) => {
                let key = rtk_crypto::SshPublicKey::from_openssh(line).map_err(domain)?;
                rtk_crypto::verify_sshsig(
                    &key,
                    rtk_crypto::SSHSIG_CONTROLLER_NAMESPACE,
                    class,
                    value,
                    &armor,
                    false,
                )
                .map_err(domain)?;
                Ok(ControllerSignature::Sshsig(armor))
            }
            #[cfg(feature = "openpgp")]
            KeyMaterial::OpenPgp { fingerprint, .. } => {
                let cert = rtk_crypto::OpenPgpCert::from_armored(
                    self.certificate.as_deref().ok_or_else(unavailable)?,
                )
                .map_err(domain)?;
                rtk_crypto::verify_openpgp_detached(&cert, fingerprint, class, value, &armor)
                    .map_err(domain)?;
                Ok(ControllerSignature::OpenPgp(armor.into_bytes()))
            }
            _ => Err(unavailable()),
        }
    }

    pub async fn evidence(
        &self,
        statement: &ControllerStatement,
        controller: &SigningKey,
    ) -> Result<BindingEvidence> {
        let ControllerStatementBody::RoleBinding(binding) = &statement.body else {
            return Err(Error::malformed("expected an external role binding"));
        };
        if self.key != binding.key || self.expires.is_some_and(|end| binding.expiry > end) {
            return Err(Error::denied(
                "binding does not match the signing key and its lifetime",
            ));
        }
        let (direction, bytes) = IdentityAttestation::agent_request(
            statement.principal,
            &self.key,
            binding.validity_start,
            binding.expiry,
            controller,
        )
        .map_err(domain)?;
        let external = match &self.source {
            Selection::Pkcs11 { object, .. } => AttestationSignature::Ed25519(
                crate::provider::Object::new(object.clone())
                    .map_err(domain)?
                    .sign(&bytes)
                    .map_err(domain)?,
            ),
            Selection::Ssh { .. } => AttestationSignature::Sshsig(self.sign(&bytes).await?),
            Selection::Openpgp { .. } => {
                let KeyMaterial::OpenPgp { fingerprint, .. } = &self.key else {
                    return Err(unavailable());
                };
                AttestationSignature::OpenPgp {
                    signer: fingerprint.clone(),
                    armored: self.sign(&bytes).await?,
                }
            }
        };
        let proof = IdentityAttestation::from_signatures(
            statement.principal,
            self.key.clone(),
            binding.validity_start,
            binding.expiry,
            direction,
            external,
            self.expires,
        )
        .map_err(domain)?;
        #[cfg(feature = "openpgp")]
        let cert = self
            .certificate
            .as_deref()
            .map(rtk_crypto::OpenPgpCert::from_armored)
            .transpose()
            .map_err(domain)?;
        #[cfg(feature = "openpgp")]
        let pgp = match (&cert, &self.key) {
            (Some(cert), KeyMaterial::OpenPgp { fingerprint, .. }) => {
                Some((cert, fingerprint.as_slice()))
            }
            _ => None,
        };
        #[cfg(not(feature = "openpgp"))]
        let pgp = None;
        proof
            .verify_external(&second_device::material(controller), None, pgp)
            .map_err(domain)?;
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Admission,
            "verified both directions of the external key attestation",
            principal = statement.principal
        );
        Ok(proof.evidence(self.certificate.clone(), self.expires))
    }

    pub async fn enroll(&self, runtime: &EndpointRuntime, input: &mut DeviceInput) -> Result<()> {
        let endpoint = runtime.endpoint();
        let set = endpoint.controller_set().await.map_err(domain)?;
        let keys = second_device::held_in(runtime, &set)?;
        let controller = keys
            .first()
            .ok_or_else(|| Error::denied("no local controller for identity attestation"))?;
        let now = endpoint.now();
        let bounds = endpoint.security_bounds().await.map_err(domain)?;
        let limit = now.saturating_add(bounds.external_key_role_binding_lifetime());
        let expiry = self.expires.map_or(limit, |t| t.min(limit));
        if expiry <= now {
            return Err(Error::denied("expired external key"));
        }
        let statement = ControllerStatement {
            principal: endpoint
                .identity()
                .await
                .map_err(domain)?
                .credential
                .statement
                .principal_id,
            signed_at: now,
            body: ControllerStatementBody::RoleBinding(RoleBinding {
                role: BindingRole::IdentityAttestation,
                key: self.key.clone(),
                validity_start: now,
                expiry,
                status_sources: Vec::new(),
            }),
        };
        crate::org_root::confirmed(
            input,
            rtk_policy::render_statement(&statement).map_err(domain)?,
        )
        .await?;
        let evidence = self.evidence(&statement, controller).await?;
        let signed =
            SignedControllerStatement::sign_ed25519(statement, &keys.iter().collect::<Vec<_>>())
                .map_err(domain)?;
        let proposal = endpoint
            .prepare_identity_decision(rtk_sdk::identity_ops::IdentityDecision::BindKey {
                statement: Box::new(signed),
                evidence,
            })
            .await
            .map_err(domain)?;
        let shown = endpoint.proposal(proposal).await.map_err(domain)?;
        let deadline = crate::secret_confirmation::decision_deadline(runtime, &shown.proposal);
        input.confirmed_by_human(deadline,|code|{
            println!("{}\nThis proves control of both keys at signing time. It grants no authority. To confirm, type CONFIRM {code}",shown.text);
            Ok(())
        }).await?;
        let confirmation = rtk_proto::Signed::sign(
            rtk_proto::CeremonyConfirmation {
                proposal,
                class: shown.proposal.class,
                decision: rtk_proto::CeremonyDecision::Confirm,
                rendered: shown.digest,
                channel: rtk_proto::CeremonyChannel::SeparateDevice,
                device: runtime.device(),
                confirmed_at: endpoint.now(),
            },
            &second_device::device_key(runtime)?,
        )
        .map_err(domain)?;
        let client = runtime.sequencer().await?;
        endpoint
            .confirm_identity(&client, proposal, confirmation)
            .await
            .map_err(domain)?;
        println!(
            "Identity attestation submitted. Check key list after any objection window and key transparency publication."
        );
        Ok(())
    }
}
