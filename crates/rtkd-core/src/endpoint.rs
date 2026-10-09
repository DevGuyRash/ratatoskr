//! Persistent endpoint assembly for the daemon surface.
//!
//! The SDK remains the owner of identity, MLS, storage and outbox decisions. This module only
//! supplies the daemon's durable inputs, performs the local first-device enrollment ceremony for
//! `rtk up`, and translates the small set of reference surface operations into SDK calls.
#![cfg(unix)]

use crate::{Error, Result};
use rtk_crypto::{
    ComputePool, FileKeyStore, KeyClass, KeyStore, MachineId, MachineKey, OsRng, SeededRng,
    SigningKey, Unlock,
};
use rtk_env::Clock;
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, IdentityAuthorityKeyCertificate, OrgRoot, TicketIssuer,
};
use rtk_kt::{
    IndependenceStatement, NoteRole, TransparencySigningKey, VrfKey, WitnessPolicy, WitnessRecord,
};
use rtk_mls::{ApprovedProfiles, ProfileRegistry, SuiteApproval};
use rtk_policy::{OperationRegistry, SpaceTemplate, TemplateDocument};
use rtk_proto::{PrincipalCredential, PrincipalKind, Signed};
use rtk_sdk::{Endpoint, EndpointConfig, Identity, KtTrust, SpaceInfo, SpaceKind, TrustAnchors};
use rtk_store::EndpointStore;
use rtk_types::{ClientClass, DeviceId, DurationMs, KeyCustody, OrgId, PrincipalId, Timestamp};
use std::{
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

const ROOT_KEY: &str = "daemon-org-root";
const AUTHORITY_KEY: &str = "daemon-identity-authority";
const RELEASE_KEY: &str = "daemon-release-signer";
const CONTROLLER_KEY: &str = "daemon-working-controller";
const RECOVERY_CONTROLLER_KEY: &str = "daemon-recovery-controller";
const ORG_FILE: &str = "daemon.org";

/// One persistent SDK endpoint owned by the `run` process.
#[derive(Clone)]
pub struct EndpointRuntime {
    endpoint: Endpoint,
    principal: PrincipalId,
    device: DeviceId,
    release: SigningKey,
    state_dir: PathBuf,
    root: rtk_crypto::VerifyingKey,
    broker: Arc<Mutex<Option<BrokerSession>>>,
}

/// The session and child have the same owner. A failed startup, cancelled `up`, or the last
/// endpoint handle going away closes the driver and reaps the separate broker process.
struct BrokerSession {
    client: Arc<rtk_sdk::BrokerClient>,
    child: std::process::Child,
    port: u16,
}
impl Drop for BrokerSession {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl EndpointRuntime {
    /// Open or create the endpoint in `state_dir`, then ensure a local agent identity exists.
    pub async fn open(state_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let key_dir = state_dir.join("endpoint");
        rtk_ipc::ensure_secure_socket_dir(&key_dir)?;
        let machine = MachineId::detect().map_err(domain)?;
        let machine_key =
            MachineKey::load_or_create(&key_dir.join("machine.key")).map_err(domain)?;
        let key_file = key_dir.join("keys.rce");
        let keystore = if key_file.exists() {
            FileKeyStore::open(&key_file, Unlock::MachineKey(&machine_key), &machine)
        } else {
            FileKeyStore::create(
                &key_file,
                Unlock::MachineKey(&machine_key),
                Default::default(),
                &machine,
            )
        }
        .map_err(domain)?;
        let keystore = Arc::new(keystore);
        let root = signing_key(keystore.as_ref(), ROOT_KEY, KeyClass::OrgRoot)?;
        let authority = signing_key(
            keystore.as_ref(),
            AUTHORITY_KEY,
            KeyClass::IdentityAuthority,
        )?;
        let release = signing_key(keystore.as_ref(), RELEASE_KEY, KeyClass::ReleaseSigner)?;
        let working_controller =
            signing_key(keystore.as_ref(), CONTROLLER_KEY, KeyClass::Controller)?;
        let recovery_controller = signing_key(
            keystore.as_ref(),
            RECOVERY_CONTROLLER_KEY,
            KeyClass::Controller,
        )?;
        let org = load_org(&state_dir.join(ORG_FILE))?;
        let now = rtk_env::SystemClock.now();
        let clock: Arc<dyn rtk_env::Clock> = Arc::new(rtk_env::SystemClock);
        let pool = Arc::new(
            ComputePool::new(
                NonZeroUsize::new(2).ok_or_else(|| Error::malformed("compute workers"))?,
                NonZeroUsize::new(64).ok_or_else(|| Error::malformed("compute queue"))?,
            )
            .map_err(domain)?,
        );
        let authority_certificate = IdentityAuthorityKeyCertificate::sign(
            org,
            authority.verifying_key(),
            Timestamp::from_millis(
                now.as_millis()
                    .saturating_sub(DurationMs::from_hours(1).as_millis()),
            ),
            now.saturating_add(DurationMs::from_days(30)),
            &root,
        )
        .map_err(domain)?;
        let trust = TrustAnchors {
            kt: local_kt_trust(),
            org_roots: vec![OrgRoot::new(org, root.verifying_key())],
            broker: rtk_sdk::local_broker::key(&state_dir.join("broker")).map_err(domain)?,
            release_signers: vec![release.verifying_key()],
        };
        let profiles = approved_profiles(&release)?;
        let config = EndpointConfig {
            keystore: keystore.clone(),
            clock,
            rng: Box::new(OsRng),
            pool,
            profiles,
            trust,
            operations: OperationRegistry::core(),
            wake: rtk_sdk::WakeLimits::default(),
        };
        let db_path = state_dir.join("endpoint.db");
        let endpoint = if db_path.exists() {
            Endpoint::open(EndpointStore::open(&db_path).map_err(domain)?, config)
                .await
                .map_err(domain)?
        } else {
            Endpoint::create(EndpointStore::open(&db_path).map_err(domain)?, config)
                .await
                .map_err(domain)?
        };
        if endpoint.identity().await.is_err() {
            let principal = PrincipalId::from_bytes(
                rtk_crypto::sha256(endpoint.device().as_bytes())[..16]
                    .try_into()
                    .map_err(|_| Error::malformed("principal id"))?,
            );
            let (mut ticket, token) = EnrollmentTicket::issue_default(
                TicketIssuer::Org(org),
                org,
                Some(principal),
                EnrollmentMode::AgentTicket,
                now,
                &mut OsRng,
            )
            .map_err(domain)?;
            let proof = endpoint.enrollment_proof(&ticket, &token).map_err(domain)?;
            let claim = ticket.redeem(&token, &proof, now).map_err(domain)?;
            let certificate = ticket
                .certificate_template(
                    &claim,
                    principal,
                    ClientClass::Native,
                    KeyCustody::PrincipalHeld,
                    now,
                    Some(endpoint.device()),
                )
                .map_err(domain)?;
            let certificate = endpoint.certify_device(certificate).await.map_err(domain)?;
            let credential = Signed::sign(
                PrincipalCredential {
                    principal_id: principal,
                    kind: PrincipalKind::Agent,
                    org,
                    handle: None,
                    controller_set: Some(
                        rtk_proto::ControllerSet::new(
                            1,
                            vec![
                                rtk_proto::KeyMaterial::Ed25519(working_controller.verifying_key()),
                                rtk_proto::KeyMaterial::Ed25519(
                                    recovery_controller.verifying_key(),
                                ),
                            ],
                            1,
                            2,
                        )
                        .map_err(domain)?,
                    ),
                    issued_at: Timestamp::from_millis(
                        now.as_millis()
                            .saturating_sub(DurationMs::from_secs(1).as_millis()),
                    ),
                    expiry: now.saturating_add(DurationMs::from_days(30)),
                },
                &authority,
            )
            .map_err(domain)?;
            endpoint
                .install_identity(Identity {
                    certificate: certificate.clone(),
                    certificate_signer: endpoint.device_key(),
                    credential,
                    authority: authority_certificate,
                })
                .await
                .map_err(domain)?;
        }
        let identity = endpoint.identity().await.map_err(domain)?;
        Ok(Self {
            principal: identity.certificate.statement.principal,
            device: identity.certificate.statement.device,
            endpoint,
            release,
            state_dir: state_dir.to_owned(),
            root: root.verifying_key(),
            broker: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// Public local enrollment trust for a broker role; no endpoint key material is shared.
    pub async fn broker_anchor(&self) -> Result<rtk_sdk::local_broker::TrustAnchor> {
        let identity = self.endpoint.identity().await.map_err(domain)?;
        Ok(rtk_sdk::local_broker::TrustAnchor {
            org: identity.credential.statement.org,
            root: self.root,
            authorities: vec![identity.authority],
            namespace: None,
            probationary: false,
        })
    }

    /// Public HTTPS origin of the live embedded sequencer, for its static locator pages.
    pub async fn embedded_broker_origin(&self) -> Result<Option<String>> {
        let mut broker = self.broker.lock().await;
        if let Some(session) = broker.as_mut()
            && session.child.try_wait()?.is_none()
        {
            return Ok(Some(format!("https://127.0.0.1:{}", session.port)));
        }
        Ok(None)
    }

    /// The live authenticated sequencer for domain dispatch and the EffectRunner. Callers
    /// still use the SDK's authorization and journal protocol for every operation.
    pub async fn sequencer(&self) -> Result<Arc<rtk_sdk::BrokerClient>> {
        let mut broker = self.broker.lock().await;
        let session = broker.as_mut().ok_or_else(|| {
            Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "sequencer is not running",
            )
        })?;
        if session.child.try_wait()?.is_some() {
            return Err(Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "sequencer exited",
            ));
        }
        Ok(session.client.clone())
    }
    pub fn release_template(&self, template: SpaceTemplate) -> Result<TemplateDocument> {
        TemplateDocument::builtin(template)
            .sign(&self.release)
            .map_err(domain)
    }

    /// Start the normal broker role as a separate child and establish its authenticated SDK
    /// session before reporting readiness. A requested remote broker needs provisioned trust;
    /// merely naming a URL cannot replace the endpoint's pinned authority.
    pub async fn start_embedded_broker(&self) -> Result<()> {
        let mut slot = self.broker.lock().await;
        if let Some(session) = slot.as_mut() {
            if session.child.try_wait()?.is_none() {
                return session
                    .client
                    .connected(std::time::Duration::from_secs(10))
                    .await
                    .map_err(domain);
            }
            *slot = None;
        }
        let identity = self.endpoint.identity().await.map_err(domain)?;
        let directory = self.state_dir.join("broker");
        rtk_ipc::ensure_secure_socket_dir(&directory)?;
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        rtk_sdk::local_broker::prepare(
            &directory,
            rtk_sdk::local_broker::TrustAnchor {
                org: identity.credential.statement.org,
                root: self.root,
                authorities: vec![identity.authority.clone()],
                namespace: None,
                probationary: false,
            },
            port,
        )
        .map_err(domain)?;
        rtk_sdk::local_broker::provision_identity(&directory, &identity)
            .await
            .map_err(domain)?;
        let connector =
            rtk_sdk::local_broker::connector(&directory, port, Arc::new(rtk_env::SystemClock))
                .map_err(domain)?;
        drop(listener);
        let mut command = std::process::Command::new(std::env::current_exe()?);
        command.arg("broker");
        #[cfg(target_os = "linux")]
        command
            .arg("--parent-pid")
            .arg(std::process::id().to_string());
        let child = command
            .arg("--config")
            .arg(directory.join("broker.toml"))
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .spawn()?;
        let mut session = BrokerSession {
            child,
            port,
            client: Arc::new(rtk_sdk::BrokerClient::start_bootstrap(
                self.endpoint.clone(),
                connector,
            )),
        };
        session
            .client
            .connected(std::time::Duration::from_secs(15))
            .await
            .map_err(domain)?;
        if session.child.try_wait()?.is_some() {
            return Err(Error::refused(
                rtk_types::Outcome::TargetUnavailable,
                "embedded broker exited",
            ));
        }
        for space in self.endpoint.spaces().await.map_err(domain)? {
            self.endpoint
                .publish_space(&session.client, space)
                .await
                .map_err(domain)?;
        }
        session.client.flush();
        *slot = Some(session);
        Ok(())
    }

    /// Create the local solo space used by `rtk up`. This operation is idempotent after the
    /// first successful bootstrap.
    pub async fn ensure_solo(&self) -> Result<(rtk_types::SpaceId, SpaceInfo)> {
        for space in self.endpoint.spaces().await.map_err(domain)? {
            let info = self.endpoint.space_info(space).await.map_err(domain)?;
            if info.kind == SpaceKind::Solo {
                return Ok((space, info));
            }
        }
        let space = self
            .endpoint
            .create_space(self.release_template(SpaceTemplate::Solo)?, SpaceKind::Solo)
            .await
            .map_err(domain)?;
        let info = self.endpoint.space_info(space).await.map_err(domain)?;
        Ok((space, info))
    }
}

fn domain(error: impl rtk_types::HasOutcome) -> Error {
    Error::refused(error.outcome(), "endpoint assembly")
}

fn signing_key(store: &dyn KeyStore, name: &str, class: KeyClass) -> Result<SigningKey> {
    if let Some(key) = store.signing_key(name).map_err(domain)? {
        return Ok(key);
    }
    let mut rng = OsRng;
    let key = SigningKey::generate(&mut rng, class);
    store.put_signing_key(name, &key).map_err(domain)?;
    Ok(key)
}

fn load_org(path: &Path) -> Result<OrgId> {
    match std::fs::read(path) {
        Ok(bytes) => {
            return Ok(OrgId::from_bytes(
                bytes
                    .try_into()
                    .map_err(|_| Error::malformed("org id file"))?,
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    use rand_core::RngCore;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| Error::refused(rtk_types::Outcome::Failed, "org identity entropy"))?;
    let org = OrgId::from_bytes(bytes);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(org.as_bytes())?;
    file.sync_all()?;
    Ok(org)
}

fn approved_profiles(release: &SigningKey) -> Result<ApprovedProfiles> {
    let record = Signed::sign(
        ProfileRegistry {
            generation: rtk_types::Generation(1),
            suites: vec![SuiteApproval {
                suite: 1,
                published_specification: "RFC 9420".into(),
                independent_interop: "daemon bootstrap".into(),
                review_record: "daemon bootstrap".into(),
            }],
        },
        release,
    )
    .map_err(domain)?;
    ApprovedProfiles::verify(&[record], &[release.verifying_key()], 1, None).map_err(domain)
}

fn local_kt_trust() -> KtTrust {
    let log = TransparencySigningKey::from_seed("daemon-kt-log", NoteRole::Log, &[0x31; 32])
        .expect("static KT key name");
    let vrf = VrfKey::from_secret(&[0x32; 32]);
    let witnesses = (1..=2)
        .map(|seed| {
            let key =
                SigningKey::generate(&mut SeededRng::from_seed([seed; 32]), KeyClass::Witness);
            WitnessRecord {
                name: format!("daemon-witness-{seed}"),
                public_key: TransparencySigningKey::from_seed(
                    format!("daemon-witness-{seed}"),
                    NoteRole::Witness,
                    &[seed; 32],
                )
                .expect("static witness key name")
                .public_key(),
                declared_operator: format!("daemon-op-{seed}"),
                declared_infrastructure: format!("daemon-infra-{seed}"),
                cosigning_endpoint: "https://127.0.0.1/unused".into(),
                independence: IndependenceStatement {
                    controlling_entity: format!("daemon-op-{seed}"),
                    administrators: vec![format!("daemon-admin-{seed}")],
                    hosting_account: format!("daemon-host-{seed}"),
                    state_backend: format!("daemon-state-{seed}"),
                    infrastructure: vec![format!("daemon-infra-{seed}")],
                },
                declaration_key: key.verifying_key(),
                declaration_signature: None,
            }
            .sign_declaration(&key)
            .expect("static witness declaration")
        })
        .collect();
    let host = IndependenceStatement {
        controlling_entity: "daemon-host".into(),
        administrators: vec!["daemon-host-admin".into()],
        hosting_account: "daemon-host-account".into(),
        state_backend: "daemon-host-state".into(),
        infrastructure: vec!["daemon-host-infra".into()],
    };
    KtTrust {
        origin: "rtkd/kt".into(),
        log_key: log.public_key(),
        vrf: vrf.public_key(),
        witnesses: WitnessPolicy::new(2, witnesses, host).expect("static witness policy"),
    }
}
