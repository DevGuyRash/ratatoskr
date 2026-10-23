//! Real `rtkd` with a provisioned authority: the org's side of PRD §4.2 and §4.11, and the
//! devices and humans that call it. Every call goes through the daemon's local API.
use rtk_authority::{
    EnrollmentBearer, EnrollmentPlan, EnrollmentResult, HumanEnrollment, IssueTicket,
    OperatorCommand, OrgConfiguration,
};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_env::{Clock, SystemClock};
use rtk_identity::{
    EnrollmentMode, EnrollmentProof, EnrollmentTicket, IdentityAuthorityKeyCertificate,
    RecoveryCode,
};
use rtk_proto::{
    Admitter, CeremonyChannel, CeremonyConfirmation, CeremonyDecision, ControllerSet,
    DeviceCertificate, KeyMaterial, PrincipalKind, Signed, rendered_digest,
};
use rtk_types::{ClientClass, DeviceId, DurationMs, KeyCustody, OrgId, PrincipalId};
use rtkd_core::roles::{
    AuthorityRefusal, AuthorityRequest, AuthorityResponse, AuthorityRoleConfiguration,
    AuthoritySecret,
};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub const NAMESPACE: &str = "roles.invalid";

pub fn binary() -> PathBuf {
    rtk_testkit::bin_path("rtkd", "rtkd")
}

/// The org: its offline root, its operator and the authority's provisioned state directory.
pub struct Org {
    pub state: tempfile::TempDir,
    pub operator: SigningKey,
    /// A broker key the org lets read its private replication feed.
    pub feed_reader: SigningKey,
    pub org: OrgId,
    pub configuration: AuthorityRoleConfiguration,
    pub rng: SeededRng,
    nonce: u64,
}
impl Org {
    /// Provision the authority's keys with the shipped `rtkd authority-key`, then certify them
    /// with an org root as the org's offline procedure would.
    pub fn new() -> Self {
        let state = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(binary())
            .args(["authority-key", "--state-dir"])
            .arg(state.path())
            .args(["--namespace", NAMESPACE])
            .output()
            .unwrap();
        assert!(output.status.success(), "authority-key failed");
        let public: rtkd_core::roles::AuthorityPublicKeys =
            serde_json::from_slice(&output.stdout).unwrap();
        let mut rng = SeededRng::from_u64(1257);
        let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let operator = SigningKey::generate(&mut rng, KeyClass::Controller);
        let feed_reader = SigningKey::generate(&mut rng, KeyClass::Broker);
        let org = OrgId::from_bytes([81; 16]);
        let now = SystemClock.now();
        let configuration = AuthorityRoleConfiguration {
            root: root.verifying_key(),
            organization: Signed::sign(
                OrgConfiguration {
                    version: 1,
                    org,
                    namespace: NAMESPACE.into(),
                    operators: vec![operator.verifying_key()],
                    feed_readers: vec![feed_reader.verifying_key()],
                    security_owners: vec![PrincipalId::from_bytes([82; 16])],
                    org_recovery_controller: SigningKey::generate(&mut rng, KeyClass::Controller)
                        .verifying_key(),
                    reidentification_threshold: 1,
                    authority: IdentityAuthorityKeyCertificate::sign(
                        org,
                        public.identity,
                        now,
                        now.saturating_add(DurationMs::from_days(30)),
                        &root,
                    )
                    .unwrap(),
                    kt_vrf: public.kt_vrf,
                    kt_log: public.kt_log,
                },
                &root,
            )
            .unwrap(),
            postgres: None,
            restored: false,
            last_verified_journal_head: None,
        };
        let org = Self {
            state,
            operator,
            feed_reader,
            org,
            configuration,
            rng,
            nonce: 0,
        };
        org.write_configuration();
        org
    }
    pub fn directory(&self) -> PathBuf {
        self.state.path().join("authority")
    }
    pub fn write_configuration(&self) {
        std::fs::write(
            self.directory().join("configuration.rce"),
            rtk_codec::to_vec(&self.configuration).unwrap(),
        )
        .unwrap();
    }
    /// An operator-signed command, valid now.
    pub fn command<T: serde::Serialize>(&mut self, action: T) -> Signed<OperatorCommand<T>> {
        self.nonce += 1;
        let mut nonce = [0; 16];
        nonce[..8].copy_from_slice(&self.nonce.to_be_bytes());
        let now = SystemClock.now();
        Signed::sign(
            OperatorCommand {
                org: self.org,
                signer: self.operator.verifying_key(),
                nonce,
                issued_at: now,
                expiry: now.saturating_add(DurationMs::from_mins(5)),
                action,
            },
            &self.operator,
        )
        .unwrap()
    }
    pub fn controllers(&mut self) -> ControllerSet {
        let keys = (0..3)
            .map(|_| {
                KeyMaterial::Ed25519(
                    SigningKey::generate(&mut self.rng, KeyClass::Controller).verifying_key(),
                )
            })
            .collect();
        ControllerSet::new(1, keys, 1, 2).unwrap()
    }
    pub fn agent_plan(&mut self, n: u8, controllers: ControllerSet) -> EnrollmentPlan {
        EnrollmentPlan {
            principal: PrincipalId::from_bytes([n; 16]),
            kind: PrincipalKind::Agent,
            controllers: Some(controllers),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            credential_expiry: SystemClock.now().saturating_add(DurationMs::from_days(7)),
            recovery_key: None,
        }
    }
}

/// A running `rtkd run`, reached the way any local client reaches it.
pub struct Daemon {
    pub child: tokio::process::Child,
    pub socket: PathBuf,
    pub token: rtk_ipc::BearerToken,
}
impl Daemon {
    pub async fn start(state: &Path) -> Self {
        Self::start_with(state, &binary()).await
    }
    pub async fn start_with(state: &Path, binary: &Path) -> Self {
        let mut daemon = Self::spawn(state, binary).await;
        let mut client = rtk_api::LocalClient::new(&daemon.socket, nix::unistd::geteuid().as_raw());
        client.set_token(clone_token(&daemon.token));
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                assert!(
                    daemon.child.try_wait().unwrap().is_none(),
                    "configured daemon exited at startup"
                );
                if client
                    .call::<rtk_api::ops::DaemonStatus>(
                        &rtk_api::dto::Empty {},
                        Duration::from_secs(5),
                    )
                    .await
                    .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        daemon
    }
    /// Start without waiting for readiness, for configurations the daemon must refuse.
    pub async fn spawn(state: &Path, binary: &Path) -> Self {
        use tokio::io::AsyncWriteExt;
        let seed = zeroize::Zeroizing::new([33; 32]);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let mut child = tokio::process::Command::new(binary)
            .args(["run", "--state-dir"])
            .arg(state)
            .arg("--token-stdin")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).await.unwrap();
        Self {
            socket: state.join("api/rtkd.sock"),
            token: token.authorization_header(),
            child,
        }
    }
    pub async fn call(
        &self,
        request: AuthorityRequest,
    ) -> Result<(AuthorityResponse, Option<AuthoritySecret>), AuthorityRefusal> {
        self.call_with(request, None).await
    }
    pub async fn call_with(
        &self,
        request: AuthorityRequest,
        secret: Option<&[u8]>,
    ) -> Result<(AuthorityResponse, Option<AuthoritySecret>), AuthorityRefusal> {
        rtkd_core::roles::call_local_authority(
            &self.socket,
            nix::unistd::geteuid().as_raw(),
            &self.token,
            &request,
            secret,
        )
        .await
    }
    /// SIGTERM, as the service manager stops it, and wait for a clean exit.
    pub async fn stop(mut self) {
        let id = self.child.id().unwrap();
        nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(id as i32),
            nix::sys::signal::Signal::SIGTERM,
        )
        .unwrap();
        let status = tokio::time::timeout(Duration::from_secs(30), self.child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success(), "daemon shutdown failed: {status}");
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}
fn clone_token(token: &rtk_ipc::BearerToken) -> rtk_ipc::BearerToken {
    rtk_ipc::BearerToken::from_authorization(zeroize::Zeroizing::new(token.as_str().to_owned()))
        .unwrap()
}

/// The ticket and bearer a call returned.
pub fn issued(
    reply: (AuthorityResponse, Option<AuthoritySecret>),
) -> (EnrollmentTicket, EnrollmentBearer) {
    let (AuthorityResponse::Ticket(ticket), Some(secret)) = reply else {
        panic!("a ticket and its bearer")
    };
    (*ticket, EnrollmentBearer::from_bytes(&secret).unwrap())
}
pub fn enrolled(reply: (AuthorityResponse, Option<AuthoritySecret>)) -> EnrollmentResult {
    let (AuthorityResponse::Enrolled(result), None) = reply else {
        panic!("an enrollment result")
    };
    *result
}

/// A human's first device, with the keys that never leave it.
pub struct Human {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub device_key: SigningKey,
    pub controllers: Vec<SigningKey>,
}
/// What a device sends to redeem a ticket; `bearer` is its private payload.
pub struct Redemption {
    pub request: AuthorityRequest,
    pub bearer: EnrollmentBearer,
}
/// A copy of a request, through its own wire encoding.
pub fn again(request: &AuthorityRequest) -> AuthorityRequest {
    rtk_codec::from_slice(&rtk_codec::to_vec(request).unwrap()).unwrap()
}
impl Org {
    /// The plan of a human's invitation: the first device supplies its own keys.
    pub fn human_plan(&self, n: u8) -> EnrollmentPlan {
        EnrollmentPlan {
            principal: PrincipalId::from_bytes([n; 16]),
            kind: PrincipalKind::Human,
            controllers: None,
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            credential_expiry: self.configuration.organization.statement.authority.expiry,
            recovery_key: None,
        }
    }
    /// An operator-signed invitation for a human's first device.
    pub fn invitation(&mut self, plan: &EnrollmentPlan) -> Signed<OperatorCommand<IssueTicket>> {
        self.command(IssueTicket {
            admitting_device: None,
            plan: plan.clone(),
            mode: EnrollmentMode::HumanFirstDevice,
            lifetime: DurationMs::from_hours(1),
        })
    }
    /// Invite a human and prepare the first-device ceremony, without redeeming the invitation.
    pub async fn prepare_human(&mut self, daemon: &Daemon, n: u8) -> (Human, Redemption) {
        let plan = self.human_plan(n);
        let invitation = self.invitation(&plan);
        let (ticket, bearer) = issued(
            daemon
                .call(AuthorityRequest::IssueTicket(invitation))
                .await
                .unwrap(),
        );
        let device = DeviceId::from_bytes([n; 16]);
        let device_key = SigningKey::generate(&mut self.rng, KeyClass::Device);
        let proof =
            EnrollmentProof::sign(&ticket, &bearer.token().unwrap(), device, &device_key).unwrap();
        let working = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let offline = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let recovery = RecoveryCode::generate(&mut self.rng);
        let enrollment = HumanEnrollment {
            ticket: ticket.id,
            certificate: Signed::sign(
                DeviceCertificate {
                    device,
                    principal: plan.principal,
                    device_key: device_key.verifying_key(),
                    client_class: plan.client_class,
                    key_custody: plan.key_custody,
                    admitted_by: Admitter::Device(device),
                    issued_at: SystemClock.now(),
                },
                &device_key,
            )
            .unwrap(),
            working_controller: working.verifying_key(),
            recovery_controller: offline.verifying_key(),
            recovery_key: recovery.verifying_key(),
            credential_expiry: plan.credential_expiry,
        };
        let proposal = enrollment.proposal(&ticket).unwrap();
        let confirmation = Signed::sign(
            CeremonyConfirmation {
                proposal: proposal.id,
                class: proposal.class,
                decision: CeremonyDecision::Confirm,
                rendered: rendered_digest(&proposal, &enrollment.render()).unwrap(),
                channel: CeremonyChannel::SeparateDevice,
                device,
                confirmed_at: SystemClock.now(),
            },
            &device_key,
        )
        .unwrap();
        let request = AuthorityRequest::EnrollHuman {
            proof,
            enrollment: Box::new(Signed::sign(enrollment, &device_key).unwrap()),
            confirmation,
        };
        (
            Human {
                principal: plan.principal,
                device,
                device_key,
                controllers: vec![working, offline],
            },
            Redemption { request, bearer },
        )
    }
    pub async fn enroll_human(&mut self, daemon: &Daemon, n: u8) -> (Human, EnrollmentResult) {
        let (human, redemption) = self.prepare_human(daemon, n).await;
        let result = enrolled(
            daemon
                .call_with(redemption.request, Some(redemption.bearer.as_bytes()))
                .await
                .unwrap(),
        );
        (human, result)
    }
    /// The certificates KT publishes for `principal`, verified against the org's pinned VRF key.
    pub async fn kt_devices(
        &self,
        daemon: &Daemon,
        principal: PrincipalId,
    ) -> Vec<DeviceCertificate> {
        let (AuthorityResponse::Lookup(result), _) = daemon
            .call(AuthorityRequest::Lookup(
                rtk_kt::LookupIdentifier::Principal(principal),
            ))
            .await
            .unwrap()
        else {
            panic!("a KT lookup")
        };
        let rtk_kt::LookupResult::Found(found) = *result else {
            return vec![];
        };
        rtk_kt::verify_lookup(&found, self.configuration.organization.statement.kt_vrf)
            .unwrap()
            .devices
            .to_vec()
    }
}

#[derive(serde::Serialize)]
struct AttestationBody<'a> {
    principal: PrincipalId,
    key: &'a KeyMaterial,
    validity_start: rtk_types::Timestamp,
    expiry: rtk_types::Timestamp,
    direction: &'static str,
}
impl Org {
    /// Register an external Ed25519 key for `human`, polled at `sources` every `polling`. The
    /// request carries what the key holders signed: both attestation directions and the
    /// controller set's authorization.
    pub fn monitor_binding(
        &mut self,
        human: &Human,
        sources: Vec<String>,
        polling: DurationMs,
    ) -> (rtk_proto::ControllerKeyId, AuthorityRequest) {
        use rtk_authority::{
            BindingAuthorization, BindingSignature, ExternalBindingEvidence, MonitorRegistration,
            StatusSource,
        };
        use rtk_proto::{
            BindingRole, ControllerStatement, ControllerStatementBody, RoleBinding,
            SignedControllerStatement,
        };
        let external = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let key = KeyMaterial::ExternalEd25519(external.verifying_key());
        let now = SystemClock.now();
        let expiry = now.saturating_add(DurationMs::from_days(1));
        let class = rtk_crypto::StatementClass::new(
            "ratatoskr.identity.identity-attestation",
            KeyClass::Controller,
        );
        let body = AttestationBody {
            principal: human.principal,
            key: &key,
            validity_start: now,
            expiry,
            direction: "controller-to-external",
        };
        let controller_signature = human.controllers[0].sign(class, &body).unwrap();
        let external_signature = external
            .sign(
                class,
                &AttestationBody {
                    direction: "external-to-controller",
                    ..body
                },
            )
            .unwrap();
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: human.principal,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role: BindingRole::Controller,
                    key: key.clone(),
                    validity_start: now,
                    expiry,
                    status_sources: sources.clone(),
                }),
                signed_at: now,
            },
            &human.controllers.iter().collect::<Vec<_>>(),
        )
        .unwrap();
        let mut registration = MonitorRegistration::new(
            human.principal,
            key.clone(),
            sources
                .into_iter()
                .map(|url| StatusSource::PublishedDocument { url })
                .collect(),
        );
        registration.polling = polling;
        (
            key.id().unwrap(),
            AuthorityRequest::MonitorBinding {
                command: self.command(registration),
                evidence: Box::new(ExternalBindingEvidence {
                    controller_signature: BindingSignature::Ed25519(controller_signature),
                    external_signature: BindingSignature::Ed25519(external_signature),
                    authorization: BindingAuthorization::Controllers(authorization),
                    openpgp_certificate: None,
                }),
            },
        )
    }
    /// Let the authority reach status sources on loopback, trusting `ca` for them.
    pub fn trust_status_origin(&self, ca: &[u8], origin: &str, address: std::net::IpAddr) {
        std::fs::write(
            self.directory().join("monitor-network.rce"),
            rtk_codec::to_vec(&rtkd_core::roles::AuthorityMonitorNetwork {
                ca: ca.to_vec(),
                internal: vec![rtkd_core::roles::InternalSource {
                    origin: origin.into(),
                    addresses: vec![address],
                }],
            })
            .unwrap(),
        )
        .unwrap();
    }
    pub async fn external_status(
        &self,
        daemon: &Daemon,
        principal: PrincipalId,
        key: rtk_proto::ControllerKeyId,
    ) -> rtk_authority::ExternalStatus {
        let (AuthorityResponse::ExternalStatus(status), None) = daemon
            .call(AuthorityRequest::ExternalStatus { principal, key })
            .await
            .unwrap()
        else {
            panic!("an external status")
        };
        *status
    }
}

/// A TLS status source on loopback: `/good` answers while `healthy`, `/bad` never does, and
/// any path in `documents` serves that document.
pub struct StatusSource {
    pub origin: String,
    pub address: std::net::IpAddr,
    pub ca: Vec<u8>,
    pub healthy: std::sync::Arc<std::sync::atomic::AtomicBool>,
    pub documents: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>>,
    pub bad_polls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl StatusSource {
    pub async fn start() -> Self {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let ca = rtk_testkit::TestCa::new();
        let certificate = ca.issue_localhost();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            certificate.chain(),
            zeroize::Zeroizing::new(certificate.key_der().secret_der().to_vec()),
        )
        .unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(
            rtk_net::tls::server_config(&identity, None, Arc::new(SystemClock)).unwrap(),
        );
        let healthy = Arc::new(AtomicBool::new(true));
        let bad_polls = Arc::new(AtomicUsize::new(0));
        let documents = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::<
            String,
            Vec<u8>,
        >::new()));
        let task = {
            let (healthy, bad, documents) = (healthy.clone(), bad_polls.clone(), documents.clone());
            tokio::spawn(async move {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    let Ok(Ok(mut stream)) =
                        tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await
                    else {
                        continue;
                    };
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while request.len() < 16 * 1024 && !request.ends_with(b"\r\n\r\n") {
                        if stream.read_exact(&mut byte).await.is_err() {
                            break;
                        }
                        request.push(byte[0]);
                    }
                    let current = request.starts_with(b"GET /good ");
                    if request.starts_with(b"GET /bad ") {
                        bad.fetch_add(1, Ordering::SeqCst);
                    }
                    let path = request
                        .strip_prefix(b"GET ")
                        .and_then(|rest| rest.split(|byte| *byte == b' ').next())
                        .and_then(|path| std::str::from_utf8(path).ok());
                    let served = path.and_then(|path| documents.lock().unwrap().get(path).cloned());
                    if let Some(body) = served {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                        let _ = stream.shutdown().await;
                        continue;
                    }
                    let ok = current && healthy.load(Ordering::SeqCst);
                    let response: &[u8] = if ok {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\nConnection: close\r\n\r\nstatus-current"
                    } else {
                        b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    };
                    let _ = stream.write_all(response).await;
                    let _ = stream.shutdown().await;
                }
            })
        };
        Self {
            origin: format!("https://{address}"),
            address: address.ip(),
            ca: ca.cert_der().as_ref().to_vec(),
            healthy,
            documents,
            bad_polls,
            task,
        }
    }
}
impl Drop for StatusSource {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A PostgreSQL server with TLS 1.3 and two databases, as the role is configured to reach them.
pub struct Postgres {
    _cluster: rtk_testkit::PgCluster,
    pub configuration: rtkd_core::roles::AuthorityPostgres,
}
impl Postgres {
    /// Store the CA the role verifies the server against in `directory`. Without PostgreSQL
    /// binaries the skip is recorded (and fails the run unless the build allows it).
    pub async fn start(directory: &Path) -> Option<Self> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let ca = rtk_testkit::TestCa::new();
        let certificate = ca.issue_localhost();
        let mut cluster = match rtk_testkit::PgCluster::start().await {
            Ok(cluster) => cluster,
            Err(skip) => {
                skip.report();
                return None;
            }
        };
        let data = cluster.primary().data_dir().to_owned();
        cluster.stop("primary").await;
        std::fs::write(data.join("server.crt"), certificate.cert_pem()).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(data.join("server.key"))
            .unwrap()
            .write_all(certificate.key_pem().as_bytes())
            .unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(data.join("postgresql.conf"))
            .unwrap()
            .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\n")
            .unwrap();
        cluster.restart("primary").await;
        let authority = directory.join("postgres-ca.pem");
        std::fs::write(&authority, ca.cert_pem()).unwrap();
        let database = || {
            let name = cluster.create_database();
            let port = cluster.primary().port();
            let authority = authority.clone();
            async move {
                rtkd_core::roles::AuthorityDatabase {
                    connection: format!(
                        "host=localhost hostaddr=127.0.0.1 port={port} user=postgres dbname={} connect_timeout=10",
                        name.await
                    ),
                    ca: authority,
                }
            }
        };
        let primary = database().await;
        let journal = database().await;
        Some(Self {
            configuration: rtkd_core::roles::AuthorityPostgres { primary, journal },
            _cluster: cluster,
        })
    }
}

/// An OpenPGP key a human binds to their principal: the live certificate, the same certificate
/// with a key-revocation signature, and the evidence for both attestation directions.
pub struct OpenPgpKey {
    pub material: KeyMaterial,
    pub certificate: String,
    pub revoked: String,
    external_signature: String,
}
impl OpenPgpKey {
    pub fn generate(
        rng: &mut SeededRng,
        human: &Human,
        window: (rtk_types::Timestamp, rtk_types::Timestamp),
    ) -> (Self, rtk_authority::BindingSignature) {
        use pgp::{
            composed::{
                ArmorOptions, DetachedSignature, KeyType, SignedKeyDetails, SignedPublicKey,
            },
            crypto::hash::HashAlgorithm,
            packet::{
                KeyFlags, PubKeyInner, PublicKey, SecretKey, SignatureConfig, SignatureType,
                Subpacket, SubpacketData,
            },
            types::{KeyDetails, KeyVersion, Password, Timestamp as PgpTime},
        };
        let created = PgpTime::from_secs(1);
        let (public, secret) = KeyType::Ed25519.generate(&mut *rng).unwrap();
        let primary = PublicKey::from_inner(
            PubKeyInner::new(
                KeyVersion::V6,
                KeyType::Ed25519.to_alg(),
                created,
                None,
                public,
            )
            .unwrap(),
        )
        .unwrap();
        let secret = SecretKey::new(primary.clone(), secret).unwrap();
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        let mut config = SignatureConfig::from_key(&mut *rng, &secret, SignatureType::Key).unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
            Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        ];
        let direct = config
            .sign_key(&secret, &Password::empty(), &primary)
            .unwrap();
        let mut certificate = SignedPublicKey::new(
            primary.clone(),
            SignedKeyDetails::new(vec![], vec![direct], vec![], vec![]),
            vec![],
        );
        let live = certificate
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let fingerprint = rtk_crypto::OpenPgpCert::from_armored(&live)
            .unwrap()
            .fingerprint();
        let material = KeyMaterial::OpenPgp {
            fingerprint: fingerprint.clone(),
            primary: fingerprint.clone(),
        };
        let class = rtk_crypto::StatementClass::new(
            "ratatoskr.identity.identity-attestation",
            KeyClass::Controller,
        );
        let body = AttestationBody {
            principal: human.principal,
            key: &material,
            validity_start: window.0,
            expiry: window.1,
            direction: "controller-to-external",
        };
        let controller = human.controllers[0].sign(class, &body).unwrap();
        let bytes = rtk_crypto::signed_bytes(
            class,
            &AttestationBody {
                direction: "external-to-controller",
                ..body
            },
        )
        .unwrap();
        let external_signature = DetachedSignature::sign_binary_data(
            &mut *rng,
            &secret,
            &Password::empty(),
            HashAlgorithm::Sha256,
            bytes.as_slice(),
        )
        .unwrap()
        .to_armored_string(ArmorOptions::default())
        .unwrap();
        let mut config =
            SignatureConfig::from_key(&mut *rng, &secret, SignatureType::KeyRevocation).unwrap();
        config.hashed_subpackets = vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(primary.fingerprint())).unwrap(),
        ];
        certificate.details.revocation_signatures.push(
            config
                .sign_key(&secret, &Password::empty(), &primary)
                .unwrap(),
        );
        (
            Self {
                material,
                certificate: live,
                revoked: certificate
                    .to_armored_string(ArmorOptions::default())
                    .unwrap(),
                external_signature,
            },
            rtk_authority::BindingSignature::Ed25519(controller),
        )
    }
    /// The registration request for this key, polled from `url` every `polling`.
    pub fn registration(
        &self,
        org: &mut Org,
        human: &Human,
        controller_signature: rtk_authority::BindingSignature,
        window: (rtk_types::Timestamp, rtk_types::Timestamp),
        url: String,
        polling: DurationMs,
    ) -> AuthorityRequest {
        use rtk_authority::{
            BindingAuthorization, BindingSignature, ExternalBindingEvidence, MonitorRegistration,
            StatusSource,
        };
        use rtk_proto::{
            BindingRole, ControllerStatement, ControllerStatementBody, RoleBinding,
            SignedControllerStatement,
        };
        let KeyMaterial::OpenPgp { fingerprint, .. } = &self.material else {
            unreachable!("an OpenPGP key")
        };
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: human.principal,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role: BindingRole::Controller,
                    key: self.material.clone(),
                    validity_start: window.0,
                    expiry: window.1,
                    status_sources: vec![url.clone()],
                }),
                signed_at: window.0,
            },
            &human.controllers.iter().collect::<Vec<_>>(),
        )
        .unwrap();
        let mut registration = MonitorRegistration::new(
            human.principal,
            self.material.clone(),
            vec![StatusSource::OpenPgp { url }],
        );
        registration.polling = polling;
        AuthorityRequest::MonitorBinding {
            command: org.command(registration),
            evidence: Box::new(ExternalBindingEvidence {
                controller_signature,
                external_signature: BindingSignature::OpenPgp {
                    signer: fingerprint.clone(),
                    armored: self.external_signature.clone(),
                },
                authorization: BindingAuthorization::Controllers(authorization),
                openpgp_certificate: Some(self.certificate.clone()),
            }),
        }
    }
}
