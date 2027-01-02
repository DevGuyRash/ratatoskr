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

#[path = "../../../rtkd-core/tests/support/static_kt.rs"]
pub mod static_kt;

pub const NAMESPACE: &str = "roles.invalid";

/// The `rtkd` under test: the one built here, or the one `RTK_E2E_RTKD` names where nothing builds.
pub fn binary() -> PathBuf {
    std::env::var_os("RTK_E2E_RTKD")
        .map_or_else(|| rtk_testkit::bin_path("rtkd", "rtkd"), PathBuf::from)
}

/// The org: its offline root, its operator and the authority's provisioned state directory.
pub struct Org {
    pub state: tempfile::TempDir,
    /// Read by the target in which the org classifies a machine itself.
    #[allow(dead_code)]
    pub root: SigningKey,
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
            recertified: Vec::new(),
            postgres: None,
            restored: false,
            last_verified_journal_head: None,
            bounds: Default::default(),
        };
        let org = Self {
            state,
            root,
            operator,
            feed_reader,
            org,
            configuration,
            rng,
            nonce: 0,
        };
        org.write_configuration();
        std::io::Write::write_all(
            &mut rtk_crypto::private_fs::create(org.directory().join("approval-store")).unwrap(),
            b"separate-service\n",
        )
        .unwrap();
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
            home_nonce: None,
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
    /// What the daemon wrote to its standard error, for the failure that needs it.
    errors: std::fs::File,
}
impl Daemon {
    pub async fn start(state: &Path) -> Self {
        Self::start_with(state, &binary()).await
    }
    pub async fn start_with(state: &Path, binary: &Path) -> Self {
        Self::ready(Self::spawn(state, binary).await, state).await
    }
    /// Also let the shipped commands use this test daemon's local API.
    #[allow(dead_code)]
    pub async fn start_shared(state: &Path) -> Self {
        Self::start_shared_with(state, &binary()).await
    }
    pub async fn start_shared_with(state: &Path, binary: &Path) -> Self {
        Self::ready(Self::launch(state, binary, true).await, state).await
    }
    async fn ready(mut daemon: Self, state: &Path) -> Self {
        let mut client = rtk_api::LocalClient::new(&daemon.socket, nix::unistd::geteuid().as_raw());
        client.set_token(clone_token(&daemon.token));
        // The daemon serves before its authority runs, and refuses authority calls until then.
        let authority = matches!(rtkd_core::roles::authority_provisioning(state), Ok(Some(_)));
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                if let Some(status) = daemon.child.try_wait().unwrap() {
                    panic!(
                        "configured daemon exited at startup: {status}: {}",
                        daemon.errors()
                    );
                }
                let status = client
                    .call::<rtk_api::ops::DaemonStatus>(
                        &rtk_api::dto::Empty {},
                        Duration::from_secs(5),
                    )
                    .await;
                if let Ok(rtk_api::dto::Response {
                    reply: rtk_api::dto::Reply::Completed { result },
                    ..
                }) = status
                    && (!authority
                        || result
                            .running
                            .contains(&rtk_api::dto::DaemonRole::Authority)
                        || daemon
                            .errors()
                            .contains("a process of the daemon did not start"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "configured daemon is not ready after two minutes: {}",
                daemon.errors()
            )
        });
        daemon
    }
    pub(super) fn errors(&self) -> String {
        use std::os::unix::fs::FileExt;
        let mut bytes = vec![0; 64 * 1024];
        let read = self.errors.read_at(&mut bytes, 0).unwrap_or(0);
        String::from_utf8_lossy(&bytes[..read]).into_owned()
    }
    /// Start without waiting for readiness, for configurations the daemon must refuse.
    pub async fn spawn(state: &Path, binary: &Path) -> Self {
        Self::launch(state, binary, false).await
    }
    async fn launch(state: &Path, binary: &Path, shared: bool) -> Self {
        use tokio::io::AsyncWriteExt;
        let seed = zeroize::Zeroizing::new([33; 32]);
        let (_, token) = rtkd_core::api::bootstrap_token(seed.clone()).unwrap();
        let errors = tempfile::tempfile().unwrap();
        let mut child = tokio::process::Command::new(binary)
            .args(["run", "--state-dir"])
            .arg(state)
            .arg("--token-stdin")
            .args(shared.then_some("--share-token"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(errors.try_clone().unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&*seed).await.unwrap();
        Self {
            socket: state.join("api/rtkd.sock"),
            token: token.authorization_header(),
            errors,
            child,
        }
    }
    /// The local API client any local program would use.
    pub fn client(&self) -> rtk_api::LocalClient {
        let mut client = rtk_api::LocalClient::new(&self.socket, nix::unistd::geteuid().as_raw());
        client.set_token(clone_token(&self.token));
        client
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
        assert!(
            status.success(),
            "daemon shutdown failed: {status}: {}",
            self.errors()
        );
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
    /// Read by the targets that recover somebody.
    #[allow(dead_code)]
    pub recovery_code: [u8; 16],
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
            home_nonce: None,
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
        self.redeem_human(n, ticket, bearer)
    }

    pub fn redeem_human(
        &mut self,
        n: u8,
        ticket: EnrollmentTicket,
        bearer: EnrollmentBearer,
    ) -> (Human, Redemption) {
        let plan = self.human_plan(n);
        assert_eq!(ticket.principal, Some(plan.principal));
        let device = DeviceId::from_bytes([n; 16]);
        let device_key = SigningKey::generate(&mut self.rng, KeyClass::Device);
        self.redeem_device(plan, ticket, bearer, device, device_key)
    }

    pub fn redeem_device(
        &mut self,
        plan: EnrollmentPlan,
        ticket: EnrollmentTicket,
        bearer: EnrollmentBearer,
        device: DeviceId,
        device_key: SigningKey,
    ) -> (Human, Redemption) {
        let proof =
            EnrollmentProof::sign(&ticket, &bearer.token().unwrap(), device, &device_key).unwrap();
        let working = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let offline = SigningKey::generate(&mut self.rng, KeyClass::Controller);
        let mut recovery_code = [0; 16];
        rand_core::RngCore::fill_bytes(&mut self.rng, &mut recovery_code);
        let recovery = RecoveryCode::from_bytes(&recovery_code).unwrap();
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
                recovery_code,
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
        let entry = self.kt_entry(daemon, principal).await;
        entry.map_or_else(Vec::new, |entry| entry.devices.to_vec())
    }
    /// What the authority's log says of `principal`.
    pub async fn kt_entry(
        &self,
        daemon: &Daemon,
        principal: PrincipalId,
    ) -> Option<rtk_kt::KtEntry> {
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
            return None;
        };
        let vrf = self.configuration.organization.statement.kt_vrf;
        Some(rtk_kt::verify_lookup(&found, vrf).unwrap().clone())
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

/// A PostgreSQL server that lets in over TLS 1.3 only whoever shows its certificate, and two
/// databases, as the role is configured to reach them.
pub struct Postgres {
    cluster: rtk_testkit::PgCluster,
    journal_database: String,
    pub configuration: rtkd_core::roles::AuthorityPostgres,
}
impl Postgres {
    /// Store the CA the role verifies the server against in `directory`. Without PostgreSQL
    /// binaries the skip is recorded (and fails the run unless the build allows it).
    pub async fn start(directory: &Path) -> Option<Self> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let (ca, clients) = (rtk_testkit::TestCa::new(), rtk_testkit::TestCa::new());
        let mut cluster = match rtk_testkit::PgCluster::start().await {
            Ok(cluster) => cluster,
            Err(skip) => {
                skip.report();
                return None;
            }
        };
        cluster
            .require_certificates(&ca.issue_localhost(), &clients)
            .await;
        let authority = directory.join("postgres-ca.pem");
        std::fs::write(&authority, ca.cert_pem()).unwrap();
        let shown = clients.issue_client("postgres");
        let client = rtk_broker::config::ClientCertificate {
            tls_cert: directory.join("postgres-client.pem"),
            tls_key: directory.join("postgres-client-key.pem"),
        };
        std::fs::write(&client.tls_cert, shown.cert_pem()).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&client.tls_key)
            .unwrap()
            .write_all(shown.key_pem().as_bytes())
            .unwrap();
        let database = || {
            let name = cluster.create_database();
            let port = cluster.primary().port();
            let (authority, client) = (authority.clone(), client.clone());
            async move {
                rtkd_core::roles::AuthorityDatabase {
                    connection: format!(
                        "host=localhost hostaddr=127.0.0.1 port={port} user=postgres dbname={} connect_timeout=10",
                        name.await
                    ),
                    ca: authority,
                    client: Some(client),
                }
            }
        };
        let primary = database().await;
        let journal = database().await;
        let journal_database = journal
            .connection
            .split_whitespace()
            .find_map(|part| part.strip_prefix("dbname="))
            .expect("the journal database is named")
            .to_owned();
        Some(Self {
            configuration: rtkd_core::roles::AuthorityPostgres { primary, journal },
            journal_database,
            cluster,
        })
    }
    /// A superuser session on the journal database, for tests that hold its locks.
    pub async fn journal_session(&self) -> tokio_postgres::Client {
        self.cluster.connect(&self.journal_database).await
    }
}

/// A second state directory with the same provisioned authority: its keys, configuration and
/// database, as a second host started from the same installation would have.
pub fn clone_authority_state(from: &Org) -> tempfile::TempDir {
    use std::os::unix::fs::DirBuilderExt;
    let state = tempfile::tempdir().unwrap();
    let directory = state.path().join("authority");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    for entry in std::fs::read_dir(from.directory()).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), directory.join(entry.file_name())).unwrap();
        }
    }
    state
}

#[path = "../../../rtk-authority/tests/support/openpgp.rs"]
pub mod openpgp;

impl Org {
    /// Bind a freshly generated OpenPGP key (or its signing subkey) to `human`, polled from `url`
    /// every `polling`. The request carries the key's own attestation and its certificate.
    pub fn openpgp_binding(
        &mut self,
        human: &Human,
        subkey: bool,
        url: String,
        polling: DurationMs,
    ) -> (
        openpgp::Fixture,
        rtk_proto::ControllerKeyId,
        AuthorityRequest,
    ) {
        use rtk_authority::{
            BindingAuthorization, BindingSignature, ExternalBindingEvidence, MonitorRegistration,
            StatusSource,
        };
        use rtk_proto::{
            BindingRole, ControllerStatement, ControllerStatementBody, RoleBinding,
            SignedControllerStatement,
        };
        let now = SystemClock.now();
        let window = (now, now.saturating_add(DurationMs::from_days(1)));
        let (key, controller_signature) = openpgp::Fixture::generate(
            &mut self.rng,
            human.principal,
            window,
            &human.controllers[0],
            subkey,
            true,
            &[],
        );
        let KeyMaterial::OpenPgp { fingerprint, .. } = &key.material else {
            unreachable!("an OpenPGP key")
        };
        let authorization = SignedControllerStatement::sign_ed25519(
            ControllerStatement {
                principal: human.principal,
                body: ControllerStatementBody::RoleBinding(RoleBinding {
                    role: BindingRole::Controller,
                    key: key.material.clone(),
                    validity_start: window.0,
                    expiry: window.1,
                    status_sources: vec![url.clone()],
                }),
                signed_at: now,
            },
            &human.controllers.iter().collect::<Vec<_>>(),
        )
        .unwrap();
        let mut registration = MonitorRegistration::new(
            human.principal,
            key.material.clone(),
            vec![StatusSource::OpenPgp { url }],
        );
        registration.polling = polling;
        let request = AuthorityRequest::MonitorBinding {
            command: self.command(registration),
            evidence: Box::new(ExternalBindingEvidence {
                controller_signature: BindingSignature::Ed25519(controller_signature),
                external_signature: BindingSignature::OpenPgp {
                    signer: fingerprint.clone(),
                    armored: key.external_signature.clone(),
                },
                authorization: BindingAuthorization::Controllers(authorization),
                openpgp_certificate: Some(key.certificate.clone()),
            }),
        };
        let id = key.material.id().unwrap();
        (key, id, request)
    }
    /// Whether KT shows the external-key binding revoked, and whether with a compromise time.
    pub async fn binding_state(
        &self,
        daemon: &Daemon,
        principal: PrincipalId,
        id: rtk_proto::ControllerKeyId,
    ) -> (bool, bool) {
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
            panic!("the principal is published")
        };
        let entry = rtk_kt::verify_lookup(&found, self.configuration.organization.statement.kt_vrf)
            .unwrap();
        entry
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                rtk_kt::KtAttribute::ExternalKeyRole(binding)
                    if binding.key_fingerprint == id.0 =>
                {
                    Some((
                        binding.revoked_at.is_some(),
                        binding.compromised_since.is_some(),
                    ))
                }
                _ => None,
            })
            .expect("the binding is published")
    }
}

impl Org {
    /// Set up the broker that serves the org's devices and enrolls headless ones beside its
    /// authority, and what such a device is given of it: the broker's trust and the KT log's.
    pub fn enrollment_broker(
        &self,
    ) -> (rtkd_core::endpoint::RemoteBrokerProvision, rtk_sdk::KtTrust) {
        let broker = self.directory().join("broker");
        let pins = &self.configuration.organization.statement;
        let anchor = rtk_sdk::local_broker::TrustAnchor {
            org: self.org,
            root: self.configuration.root,
            authorities: vec![pins.authority.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        };
        let port = rtk_testkit::free_port();
        rtk_sdk::local_broker::prepare(&broker, anchor.clone(), port).unwrap();
        std::fs::copy(
            broker.join("broker.toml"),
            self.directory().join("enrollment-broker.toml"),
        )
        .unwrap();
        let provision = rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: format!("wss://127.0.0.1:{port}/v1/ws"),
            ca: std::fs::read(broker.join("tls.der")).unwrap(),
            broker: rtk_sdk::local_broker::key(&broker).unwrap(),
            anchor,
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        };
        let kt = rtk_sdk::KtTrust {
            origin: format!("rtk.{}/kt/1", pins.namespace),
            log_key: pins.kt_log.clone(),
            vrf: pins.kt_vrf,
            ..static_kt::trust()
        };
        (provision, kt)
    }
}

/// The org's host with its authority and the broker that enrolls headless devices, both ready.
pub async fn start_enrollment_host(org: &Org) -> Daemon {
    use rtk_api::dto::{DaemonRole, Empty, Reply};
    let daemon = Daemon::start(org.state.path()).await;
    let client = daemon.client();
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Reply::Completed { result } = client
                .call::<rtk_api::ops::DaemonStatus>(&Empty {}, Duration::from_secs(5))
                .await
                .unwrap()
                .reply
                && result.running.contains(&DaemonRole::Broker)
                && result.running.contains(&DaemonRole::Authority)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("enrollment broker and authority ready");
    daemon
}

/// Enroll the device in `state` as a human of `org`, who can then approve headless devices.
pub async fn enroll_approver(org: &mut Org, daemon: &Daemon, state: &Path) -> Human {
    let plan = org.human_plan(2);
    enroll_with_plan(org, daemon, state, plan).await
}

/// Redeem the administrator's exact plan using the stopped endpoint's actual device.
pub async fn enroll_with_plan(
    org: &mut Org,
    daemon: &Daemon,
    state: &Path,
    plan: EnrollmentPlan,
) -> Human {
    use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, Unlock};
    let endpoint = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let device = endpoint.device();
    drop(endpoint);
    let directory = state.join("endpoint");
    let machine = MachineId::detect().unwrap();
    let machine_key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&machine_key),
        &machine,
    )
    .unwrap();
    let (ticket, bearer) = issued(
        daemon
            .call(AuthorityRequest::IssueTicket(org.invitation(&plan)))
            .await
            .unwrap(),
    );
    let (human, redemption) = org.redeem_device(
        plan,
        ticket,
        bearer,
        device,
        keys.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap(),
    );
    drop(keys);
    let endpoint = rtkd_core::endpoint::EndpointRuntime::open(state)
        .await
        .unwrap();
    let result = enrolled(
        daemon
            .call_with(redemption.request, Some(redemption.bearer.as_bytes()))
            .await
            .unwrap(),
    );
    install_person(org, endpoint.endpoint(), &human, result).await;
    human
}

/// Give a device the identity the org's authority enrolled `human` with on it. Like a client that
/// enrolls its own person, it knows the recovery signer of the code on their paper (§4.6).
pub async fn install_person(
    org: &Org,
    endpoint: &rtk_sdk::Endpoint,
    human: &Human,
    result: EnrollmentResult,
) {
    let authority = org.configuration.organization.statement.authority.clone();
    let signer = endpoint.device_key();
    let recovery = RecoveryCode::from_bytes(&human.recovery_code)
        .unwrap()
        .verifying_key();
    let binding = rtk_identity::RecoveryBinding {
        principal: human.principal,
        key: recovery,
        bound_at: SystemClock.now(),
    };
    endpoint
        .record_principal(rtk_sdk::PrincipalFacts {
            credential: result.credential.clone(),
            authority: authority.clone(),
            chain: vec![rtk_sdk::ChainEntry {
                proof: rtk_identity::DeviceProof::Enrollment,
                certificate: result.certificate.clone(),
                signer,
            }],
            recovery_key: Some(recovery),
            recovery_binding: Some(Signed::sign(binding, &human.device_key).unwrap()),
            recovery_changes: Vec::new(),
            kt: Vec::new(),
            removals: Vec::new(),
            rotations: Vec::new(),
        })
        .await
        .unwrap();
    endpoint
        .install_identity(rtk_sdk::Identity {
            certificate: result.certificate,
            credential: result.credential,
            certificate_signer: signer,
            authority,
        })
        .await
        .unwrap();
}

/// Put the controllers of `human` where a daemon that enrolled its own person keeps them (§12.9): in
/// the key store of the stopped daemon in `state`.
#[allow(dead_code)]
pub fn keep_controllers(state: &Path, human: &Human) {
    use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, Unlock};
    let directory = state.join("endpoint");
    let machine = MachineId::detect().unwrap();
    let key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    let keys = FileKeyStore::open(
        &directory.join("keys.rce"),
        Unlock::MachineKey(&key),
        &machine,
    )
    .unwrap();
    let names = ["daemon-working-controller", "daemon-recovery-controller"];
    for (name, key) in names.into_iter().zip(&human.controllers) {
        keys.put_signing_key(name, key).unwrap();
    }
}
