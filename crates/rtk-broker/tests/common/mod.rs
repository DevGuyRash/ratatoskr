//! The shared test harness: identities under a pinned org, brokers on SQLite and PostgreSQL
//! behind real TLS 1.3 on loopback (the testkit CA), a WSS client speaking the session protocol,
//! an HTTPS client for the fallback bindings, broker processes, and builders for headers and
//! MLS framing.
#![allow(dead_code)]

pub mod apns;
pub mod counting;
pub mod fcm;
pub mod peers;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use rtk_broker::config::{Limits, OperatorConfig, RateLimits};
use rtk_broker::wire::{
    Accepted, MembershipCommit, NoticeDeliver, SpaceCreate, SpaceCreated, TrustAnchor,
    WelcomeDeliver,
};
use rtk_broker::{
    Broker, BrokerBuilder, BrokerKeys, Leases, PushDispatcher, RestoreReport, ServingMode,
    SpacePolicy,
};
use rtk_crypto::{ContentCommitment, KeyClass, OsRng, SigningKey, VerifyingKey};
use rtk_identity::IdentityAuthorityKeyCertificate;
use rtk_proto::{
    Admitter, AncestryDigest, Audience, BrokerChallenge, BrokerId, CapabilityOffer, ChainLink,
    ClientHello, Cursor, Deliver, DeviceCertificate, Frame, FrameBatch, FrameBody, HeaderBurnClass,
    HttpRequestProof, IdempotencyKey, PrincipalCredential, PrincipalKind, PublicHeader,
    SendAccepted, SendMessage, SessionId, SessionProof, SessionProve, SessionReady, SessionResume,
    Signed, SignedAnnotation, SignedHeader, SizeBucket, StateChange,
};
use rtk_store::{JournalApplier, JournalStore, PrimaryStore};
use rtk_testkit::{PgCluster, ServerCert, TestCa};
use rtk_types::{
    ClientClass, DeviceId, EffectClass, Generation, KeyCustody, Kind, OpClass, OrgId, Outcome,
    PrincipalId, RequestId, RetentionClass, Seq, SpaceId, ThreadId, Timestamp, WakeLevel,
};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

/// Far enough ahead that nothing expires during a test (year 3000).
pub const FAR: Timestamp = Timestamp::from_millis(32_503_680_000_000);
/// How long a test waits for anything it expects.
pub const WAIT: Duration = Duration::from_secs(30);
/// How long a test waits to be sure something does not arrive.
pub const QUIET: Duration = Duration::from_millis(600);

pub fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
    bytes
}

pub fn now() -> Timestamp {
    rtk_env::Clock::now(&rtk_env::SystemClock)
}

/// Run each scenario as one test on SQLite and one on PostgreSQL.
#[macro_export]
macro_rules! on_both {
    ($($name:ident => $scenario:ident;)+) => {
        $(
            mod $name {
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn sqlite() {
                    if let Some(env) = $crate::common::Env::new($crate::common::Backend::Sqlite).await {
                        rtk_testkit::boxed(|| super::$scenario(env)).await;
                    }
                }

                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn postgres() {
                    if let Some(env) = $crate::common::Env::new($crate::common::Backend::Postgres).await {
                        rtk_testkit::boxed(|| super::$scenario(env)).await;
                    }
                }
            }
        )+
    };
}

/// A pinned org with its identity authority.
pub struct Org {
    pub id: OrgId,
    pub root: SigningKey,
    authority: SigningKey,
    openings: std::sync::Mutex<std::collections::BTreeMap<PrincipalId, [u8; 16]>>,
    pub anchor: TrustAnchor,
}

/// A principal's device with its certificate and credential.
#[derive(Clone)]
pub struct Identity {
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub key: SigningKey,
    pub certificate: Signed<DeviceCertificate>,
    pub credential: Signed<PrincipalCredential>,
}

impl Org {
    pub fn sign_credential(&self, credential: PrincipalCredential) -> Signed<PrincipalCredential> {
        Signed::sign(credential, &self.authority).unwrap()
    }
    /// Sign an enrollment certificate, including deliberately invalid issuer bindings in tests.
    pub fn sign_enrollment(&self, certificate: DeviceCertificate) -> Signed<DeviceCertificate> {
        Signed::sign(certificate, &self.authority).unwrap()
    }
    /// This org's identity authority's access to `principal`'s identity journal, issued at `at`.
    pub fn authority_access(
        &self,
        principal: PrincipalId,
        at: Timestamp,
    ) -> rtk_broker::wire::AuthorityAccess {
        rtk_broker::wire::AuthorityAccess {
            access: Signed::sign(
                rtk_broker::wire::IdentityAuthorityAccess {
                    org: self.id,
                    principal,
                    issued_at: at,
                },
                &self.authority,
            )
            .unwrap(),
            authority: self.anchor.authorities[0].clone(),
        }
    }
    /// Sign a statement as this org's identity authority.
    pub fn sign_as_authority<T: rtk_proto::Statement>(&self, statement: T) -> Signed<T> {
        Signed::sign(statement, &self.authority).unwrap()
    }
    /// Sign a KT publication as this org's identity authority.
    pub fn sign_kt(
        &self,
        publication: rtk_broker::wire::KtPublication,
    ) -> Signed<rtk_broker::wire::KtPublication> {
        Signed::sign(publication, &self.authority).unwrap()
    }
    pub fn principal_status(
        &self,
        principal: PrincipalId,
        version: u64,
        probationary: bool,
    ) -> rtk_broker::wire::PrincipalStatusSubmit {
        rtk_broker::wire::PrincipalStatusSubmit {
            status: Signed::sign(
                rtk_broker::wire::PrincipalStatus {
                    principal,
                    org: self.id,
                    version,
                    probationary,
                    issued_at: now(),
                },
                &self.authority,
            )
            .unwrap(),
        }
    }

    pub fn new(probationary: bool) -> Self {
        let id = OrgId::from_bytes(random16());
        let root = SigningKey::generate(&mut OsRng, KeyClass::OrgRoot);
        let authority = SigningKey::generate(&mut OsRng, KeyClass::IdentityAuthority);
        let certificate = IdentityAuthorityKeyCertificate::sign(
            id,
            authority.verifying_key(),
            Timestamp::UNIX_EPOCH,
            FAR,
            &root,
        )
        .unwrap();
        let anchor = TrustAnchor {
            org: id,
            root: root.verifying_key(),
            authorities: vec![certificate],
            namespace: Some(
                Signed::sign(
                    rtk_identity::OrgNamespace {
                        org: id,
                        domain: "example.test".into(),
                        root_generation: 0,
                    },
                    &root,
                )
                .unwrap(),
            ),
            probationary,
            generation: 0,
            signers: None,
        };
        Self {
            id,
            root,
            authority,
            openings: Default::default(),
            anchor,
        }
    }

    /// A new principal with one self-admitted device.
    pub fn identity(&self) -> Identity {
        // A scripted home answering a validation knows the first device ID,
        // so use those random bytes as the public opening in this fixture.
        let nonce = random16();
        let principal = PrincipalCredential::id_for_home(self.id, nonce);
        self.openings.lock().unwrap().insert(principal, nonce);
        self.make_device(principal, DeviceId::from_bytes(nonce), ClientClass::Native)
    }

    /// Another device of `principal`.
    pub fn device_of(&self, principal: PrincipalId) -> Identity {
        self.device_of_class(principal, ClientClass::Native)
    }

    /// A browser session's device: certified `host-trusting`.
    pub fn browser(&self) -> Identity {
        self.device_of_class(
            PrincipalId::from_bytes(random16()),
            ClientClass::HostTrusting,
        )
    }

    /// A new principal's device of `class`: an org-managed agent, whose device certificate the
    /// org's enrollment service signs (§4.2), so the broker authenticates it without a KT entry.
    pub fn device_of_class(&self, principal: PrincipalId, class: ClientClass) -> Identity {
        self.make_device(principal, DeviceId::from_bytes(random16()), class)
    }

    fn make_device(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        class: ClientClass,
    ) -> Identity {
        let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
        Identity {
            principal,
            device,
            certificate: self.enrolled(principal, device, &key, class),
            key,
            credential: self.credential(principal, PrincipalKind::Agent),
        }
    }

    /// A principal credential of `kind` for `principal`, issued by this org's identity
    /// authority.
    pub fn credential(
        &self,
        principal: PrincipalId,
        kind: PrincipalKind,
    ) -> Signed<PrincipalCredential> {
        Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: self.openings.lock().unwrap().get(&principal).copied(),
                principal_id: principal,
                kind,
                org: self.id,
                handle: None,
                controller_set: None,
                objection_windows: Default::default(),
                issued_at: Timestamp::UNIX_EPOCH,
                expiry: FAR,
            },
            &self.authority,
        )
        .unwrap()
    }

    /// A principal credential valid from `issued_at` until `expiry`.
    pub fn credential_between(
        &self,
        principal: PrincipalId,
        issued_at: Timestamp,
        expiry: Timestamp,
    ) -> Signed<PrincipalCredential> {
        Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: false,
                home_nonce: self.openings.lock().unwrap().get(&principal).copied(),
                principal_id: principal,
                kind: PrincipalKind::Agent,
                org: self.id,
                handle: None,
                controller_set: None,
                objection_windows: Default::default(),
                issued_at,
                expiry,
            },
            &self.authority,
        )
        .unwrap()
    }

    /// A device certificate for `key`, admitted by this org's enrollment service.
    pub fn enrolled(
        &self,
        principal: PrincipalId,
        device: DeviceId,
        key: &SigningKey,
        class: ClientClass,
    ) -> Signed<DeviceCertificate> {
        Signed::sign(
            DeviceCertificate {
                device,
                principal,
                device_key: key.verifying_key(),
                client_class: class,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::OrgEnrollment(self.id),
                issued_at: Timestamp::UNIX_EPOCH,
            },
            &self.authority,
        )
        .unwrap()
    }
}

/// A device certificate for `key` admitted by `admitted_by` and signed by `signer` (the device
/// itself for a first device, another device or the recovery signer otherwise).
pub fn certificate(
    principal: PrincipalId,
    device: DeviceId,
    key: &SigningKey,
    admitted_by: Admitter,
    signer: &SigningKey,
) -> Signed<DeviceCertificate> {
    Signed::sign(
        DeviceCertificate {
            device,
            principal,
            device_key: key.verifying_key(),
            client_class: ClientClass::Native,
            key_custody: KeyCustody::PrincipalHeld,
            admitted_by,
            issued_at: Timestamp::UNIX_EPOCH,
        },
        signer,
    )
    .unwrap()
}

/// A KT entry for `principal` whose device set is `devices`.
pub fn kt_entry_of(
    principal: PrincipalId,
    credential: &Signed<PrincipalCredential>,
    devices: &[&Signed<DeviceCertificate>],
) -> rtk_kt::KtEntry {
    rtk_kt::KtEntry {
        principal,
        devices: devices.iter().map(|cert| cert.statement.clone()).collect(),
        custodian_keys: Vec::new(),
        credentials: vec![credential.statement.clone()],
        controller_set: None,
        attributes: Vec::new(),
    }
}

/// Which stores back a broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

/// A PostgreSQL server with TLS 1.3 on, and one database per store.
pub struct PgEnv {
    pub cluster: PgCluster,
    pub root: Vec<u8>,
    pub primary: String,
    pub authority: String,
    pub evidence: String,
    pub leases: String,
}

impl PgEnv {
    pub fn conninfo(&self, db: &str) -> String {
        let config = self.cluster.config(db);
        if let [primary, first, second] = config.get_ports() {
            return format!(
                "host=localhost,localhost,localhost hostaddr=127.0.0.1,127.0.0.1,127.0.0.1 port={primary},{first},{second} user=postgres dbname={db} target_session_attrs=read-write connect_timeout=3"
            );
        }
        format!(
            "host=localhost hostaddr=127.0.0.1 port={} user=postgres dbname={db} connect_timeout=10",
            self.cluster.primary().port()
        )
    }

    pub fn pool(&self, db: &str, size: usize) -> deadpool_postgres::Pool {
        rtk_broker::pg::pool_with_roots(
            &self.conninfo(db),
            vec![rustls::pki_types::CertificateDer::from(self.root.clone())],
            None,
            size,
        )
        .unwrap()
    }

    /// Run SQL on `db` (plaintext loopback as the testkit's superuser; test setup only).
    pub async fn execute(&self, db: &str, sql: &str) {
        self.cluster
            .connect(db)
            .await
            .batch_execute(sql)
            .await
            .unwrap();
    }
}

/// Start a cluster and turn on TLS 1.3 (the stores refuse plaintext TCP sessions).
pub async fn pg_with_tls(ca: &TestCa) -> Option<PgEnv> {
    pg_env(PgCluster::start().await, &["primary"], ca).await
}

/// Another cluster, whose commits wait for one of two standbys: an independent journal store.
pub async fn replicated_pg_with_tls(ca: &TestCa) -> Option<PgEnv> {
    let nodes = ["primary", "s1", "s2"];
    pg_env(PgCluster::start_replicated().await, &nodes, ca).await
}

async fn pg_env(
    started: Result<PgCluster, rtk_testkit::Skip>,
    nodes: &[&str],
    ca: &TestCa,
) -> Option<PgEnv> {
    let mut cluster = match started {
        Ok(cluster) => cluster,
        Err(skip) => {
            skip.report();
            return None;
        }
    };
    let cert = ca.issue_localhost();
    for name in nodes.iter().rev() {
        let dir = cluster.node(name).data_dir().to_owned();
        cluster.stop(name).await;
        std::fs::write(dir.join("server.crt"), cert.cert_pem()).unwrap();
        #[cfg(not(windows))]
        private_file(&dir.join("server.key"), cert.key_pem().as_bytes());
        // initdb owns this separate cluster directory and its permissions.
        #[cfg(windows)]
        std::fs::write(dir.join("server.key"), cert.key_pem().as_bytes()).unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("postgresql.conf"))
            .unwrap()
            .write_all(b"\nssl=on\nssl_min_protocol_version='TLSv1.3'\nmax_connections=400\n")
            .unwrap();
    }
    for name in nodes {
        cluster.restart(name).await;
    }
    let primary = cluster.create_database().await;
    let authority = cluster.create_database().await;
    let evidence = cluster.create_database().await;
    let leases = cluster.create_database().await;
    Some(PgEnv {
        cluster,
        root: ca.cert_der().to_vec(),
        primary,
        authority,
        evidence,
        leases,
    })
}

/// Create the state directory before its operator files, using a private parent on Windows.
pub fn broker_directory(path: &Path) {
    #[cfg(windows)]
    rtk_crypto::private_fs::directory(path).unwrap();
    #[cfg(not(windows))]
    std::fs::create_dir_all(path).unwrap();
}

/// Start a second fixture holder of the same journals with the generation its predecessor
/// actually took. Leave their local logs and subsequent tenure records independent.
pub fn carry_tenure(previous: &Path, next: &Path) {
    broker_directory(next);
    std::fs::copy(previous.join("generation"), next.join("generation")).unwrap();
}

/// Write an owner-only file in this fixture.
pub fn private_file(path: &Path, bytes: &[u8]) {
    let mut file = match rtk_crypto::private_fs::create(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .unwrap(),
        Err(e) => panic!("create private fixture {}: {e}", path.display()),
    };
    file.write_all(bytes).unwrap();
}

/// Change access on an owned disposable fixture only.
pub fn extra_reader(path: &Path, enable: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(if enable { 0o640 } else { 0o600 }),
        )
        .unwrap();
    }
    #[cfg(windows)]
    {
        // Local System has a well-known SID independent of the machine's language.
        let change = if enable {
            ["/grant", "*S-1-5-18:(R)"]
        } else {
            ["/remove:g", "*S-1-5-18"]
        };
        let status = std::process::Command::new("icacls.exe")
            .arg(path)
            .args(change)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

/// Options for one broker start.
#[derive(Clone)]
pub struct Start {
    pub lease_pool: Option<(deadpool_postgres::Pool, rtk_types::DurationMs)>,
    pub metadata: Option<Arc<dyn rtk_broker::MetadataExtension>>,
    pub member_network: Option<rtk_net::Network>,
    pub secret_revocations: Option<Arc<dyn rtk_broker::SecretRevocations>>,
    pub limits: Limits,
    pub rates: RateLimits,
    pub restored: bool,
    pub file_fence: Option<rtk_types::Timestamp>,
    /// Inside a member's own daemon, and not a server for others.
    pub embedded: bool,
    /// One node of several over the same PostgreSQL stores, with the leases they share.
    pub node: bool,
    /// The operator dates checkpoints for a log without independent witnesses.
    pub member_operated_log: bool,
    pub push: Option<Arc<dyn PushDispatcher>>,
    pub trust: Option<Vec<TrustAnchor>>,
    /// The broker's clock (the system clock when `None`).
    pub clock: Option<Arc<rtk_env::ManualClock>>,
    /// The link service serving `/l/<id>`.
    pub links: Option<Arc<dyn rtk_broker::LinkService>>,
    /// Frame services by `(capability, op)`.
    pub services: Vec<(
        rtk_types::CapabilityId,
        &'static str,
        Arc<dyn rtk_broker::FrameService>,
    )>,
    /// Where the broker listens (any free loopback port when `None`).
    pub listen: Option<SocketAddr>,
    /// The journals' last witnessed heads to check at start.
    pub witnessed: Option<rtk_broker::WitnessedHeads>,
    pub witnessing: Option<rtk_broker::witnessing::JournalWitnessing>,
    /// The operator statement's inclusion in the release transparency log.
    pub inclusion: Option<rtk_broker::OperatorInclusion>,
    /// Who moderates transparent spaces for the operator.
    pub moderators: Vec<PrincipalId>,
    pub suppressed_cards: Vec<rtk_proto::CardSubject>,
    /// Peers that took over a space from another one, each with that one's key.
    pub stand_ins: Vec<(rtk_crypto::VerifyingKey, rtk_crypto::VerifyingKey)>,
}

impl Default for Start {
    fn default() -> Self {
        Self {
            lease_pool: None,
            metadata: None,
            member_network: None,
            secret_revocations: None,
            limits: Limits {
                compute_threads: 2,
                ..Limits::default()
            },
            rates: RateLimits::default(),
            restored: false,
            file_fence: None,
            embedded: false,
            node: false,
            member_operated_log: false,
            push: None,
            trust: None,
            clock: None,
            links: None,
            services: Vec::new(),
            listen: None,
            witnessed: None,
            witnessing: None,
            inclusion: None,
            moderators: Vec::new(),
            suppressed_cards: Vec::new(),
            stand_ins: Vec::new(),
        }
    }
}

/// One test's world: a CA and server certificate, a pinned org, the broker's key seed, and the
/// stores (SQLite files in `dir`, or a PostgreSQL server).
pub struct Env {
    pub backend: Backend,
    pub dir: tempfile::TempDir,
    pub ca: TestCa,
    pub cert: ServerCert,
    pub org: Org,
    pub seed: [u8; 32],
    pub pg: Option<PgEnv>,
}

type AuditRecords<'a> = Pin<
    Box<
        dyn Future<
                Output = rtk_broker::BrokerResult<Vec<Signed<rtk_retention::audit::AuditRecord>>>,
            > + Send
            + 'a,
    >,
>;

/// A broker running in this process, its store types erased.
pub trait Running: Send + Sync {
    /// Record every decision from now on (PRD §15.4). False if a sink is attached already.
    fn trace_decisions(&self, sink: std::sync::Arc<dyn rtk_env::TraceSink>) -> bool;
    fn audit_records(&self, scope: rtk_proto::Scope) -> AuditRecords<'_>;
    fn checkpoint_journals(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<rtk_broker::WitnessedHeads, rtk_broker::BrokerError>>
                + Send
                + '_,
        >,
    >;
    fn webhook_breaker_open(&self, id: rtk_types::RegistrationId) -> bool;
    fn authority(&self) -> rtk_broker::Authority;
    fn delivery_outcome(
        &self,
        target: rtk_types::MessageRef,
        device: DeviceId,
    ) -> Pin<Box<dyn Future<Output = Option<rtk_retention::copy::CopyState>> + Send + '_>>;
    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    fn tasks(&self) -> usize;
    fn peered(&self, peer: BrokerId) -> bool;
    fn peer_checkpoint(
        &self,
        peer: BrokerId,
        org: OrgId,
        checkpoint: rtk_kt::CheckpointNote,
    ) -> Pin<Box<dyn Future<Output = Result<(), rtk_broker::BrokerError>> + Send + '_>>;
    fn kt_append(
        &self,
        identifier: rtk_kt::LookupIdentifier,
        entry: rtk_kt::KtEntry,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    /// [`Self::kt_append`] of a broker that another one may have replaced.
    fn try_kt_append(
        &self,
        identifier: rtk_kt::LookupIdentifier,
        entry: rtk_kt::KtEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), rtk_broker::BrokerError>> + Send + '_>>;
    fn attach_sink(
        &self,
        class: rtk_broker::PoolClass,
        id: &Identity,
        cursors: Vec<rtk_proto::Cursor>,
        sink: Arc<dyn rtk_broker::FrameSink>,
    ) -> Pin<Box<dyn Future<Output = Result<rtk_broker::SinkSession, Outcome>> + Send + '_>>;
}

impl<P, J> Running for Broker<P, J>
where
    P: PrimaryStore + JournalApplier + Clone + 'static,
    J: JournalStore + Clone + 'static,
{
    fn trace_decisions(&self, sink: std::sync::Arc<dyn rtk_env::TraceSink>) -> bool {
        Self::trace_decisions(self, sink)
    }
    fn checkpoint_journals(
        &self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<rtk_broker::WitnessedHeads, rtk_broker::BrokerError>>
                + Send
                + '_,
        >,
    > {
        Box::pin(Broker::checkpoint_journals(self))
    }

    fn webhook_breaker_open(&self, id: rtk_types::RegistrationId) -> bool {
        Broker::webhook_breaker_open(self, id)
    }
    fn authority(&self) -> rtk_broker::Authority {
        Broker::authority(self)
    }
    fn audit_records(&self, scope: rtk_proto::Scope) -> AuditRecords<'_> {
        Box::pin(Broker::audit_records(self, scope, 1))
    }
    fn delivery_outcome(
        &self,
        target: rtk_types::MessageRef,
        device: DeviceId,
    ) -> Pin<Box<dyn Future<Output = Option<rtk_retention::copy::CopyState>> + Send + '_>> {
        Box::pin(async move {
            Broker::delivery_outcome(self, target, device)
                .await
                .unwrap()
        })
    }
    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(self.shutdown())
    }

    fn tasks(&self) -> usize {
        self.task_count()
    }

    fn peered(&self, peer: BrokerId) -> bool {
        Broker::peered(self, peer)
    }

    fn peer_checkpoint(
        &self,
        peer: BrokerId,
        org: OrgId,
        checkpoint: rtk_kt::CheckpointNote,
    ) -> Pin<Box<dyn Future<Output = Result<(), rtk_broker::BrokerError>> + Send + '_>> {
        Box::pin(Broker::peer_checkpoint(
            self,
            peer,
            org,
            checkpoint,
            Vec::new(),
        ))
    }

    fn kt_append(
        &self,
        identifier: rtk_kt::LookupIdentifier,
        entry: rtk_kt::KtEntry,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.try_kt_append(identifier, entry).await.unwrap();
        })
    }

    fn try_kt_append(
        &self,
        identifier: rtk_kt::LookupIdentifier,
        entry: rtk_kt::KtEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), rtk_broker::BrokerError>> + Send + '_>> {
        Box::pin(async move {
            Broker::kt_append(self, identifier, entry, now())
                .await
                .map(drop)
        })
    }

    fn attach_sink(
        &self,
        class: rtk_broker::PoolClass,
        id: &Identity,
        cursors: Vec<rtk_proto::Cursor>,
        sink: Arc<dyn rtk_broker::FrameSink>,
    ) -> Pin<Box<dyn Future<Output = Result<rtk_broker::SinkSession, Outcome>> + Send + '_>> {
        let certificate = id.certificate.clone();
        let credential = id.credential.clone();
        Box::pin(async move {
            Broker::attach_sink(self, class, certificate, credential, cursors, sink)
                .await
                .map_err(|error| rtk_types::HasOutcome::outcome(&error))
        })
    }
}

/// A running in-process broker.
pub struct TestBroker {
    pub addr: SocketAddr,
    pub federation_addr: Option<SocketAddr>,
    pub id: BrokerId,
    pub key: VerifyingKey,
    pub kt_vrf: rtk_kt::VrfPublicKey,
    pub kt_log: rtk_kt::TransparencyPublicKey,
    pub report: RestoreReport,
    pub mode: ServingMode,
    pub running: Box<dyn Running>,
}

impl TestBroker {
    /// Verify each record from genesis before checking its metadata (§9.3).
    pub async fn audited(
        &self,
        space: rtk_types::SpaceId,
    ) -> Vec<rtk_retention::audit::AuditEvent> {
        let scope = rtk_proto::Scope::Space(space);
        let mut chain = rtk_retention::audit::AuditLog::new(scope);
        self.running
            .audit_records(scope)
            .await
            .unwrap()
            .iter()
            .map(|record| chain.apply(record, &self.key).unwrap())
            .collect()
    }

    /// Shut down and check every broker task ended.
    pub async fn stop(self) {
        self.running.stop().await;
        assert_eq!(self.running.tasks(), 0, "broker tasks outlived shutdown");
    }
}

pub fn operator() -> OperatorConfig {
    OperatorConfig {
        independence: Default::default(),
        gateway_configs: Vec::new(),
        operator: "Example Operator".into(),
        jurisdiction: "EU".into(),
        client_ip_retention: "7 days".into(),
        session_log_retention: "7 days".into(),
        audit_log_retention: "1 year".into(),
        delivery_record_retention: "30 days".into(),
        link_webhook_log_retention: "30 days".into(),
        join_request_retention: "14 days".into(),
        call_metadata_retention: "7 days".into(),
        encryption_layer: None,
        at_rest_encryption: "LUKS2 full-volume encryption on every broker and database host".into(),
        backup_retention_days: Some(30),
        legal_demand_policy: "published at example.org/legal".into(),
        transparency_report_cadence: "yearly".into(),
        roles: Vec::new(),
        inclusion: None,
        moderators: Vec::new(),
    }
}

impl Env {
    /// A world on `backend`; `None` when PostgreSQL is unavailable and skipping is allowed.
    pub async fn new(backend: Backend) -> Option<Self> {
        let ca = TestCa::new();
        let cert = ca.issue_localhost();
        let pg = match backend {
            Backend::Sqlite => None,
            Backend::Postgres => Some(pg_with_tls(&ca).await?),
        };
        let mut seed = [0u8; 32];
        rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
        Some(Self {
            backend,
            dir: rtk_testkit::private_tempdir().unwrap(),
            ca,
            cert,
            org: Org::new(false),
            seed,
            pg,
        })
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn tls(&self) -> Arc<rustls::ServerConfig> {
        let rustls::pki_types::PrivateKeyDer::Pkcs8(key) = self.cert.key_der() else {
            unreachable!("the testkit issues PKCS#8 keys");
        };
        let identity = rtk_net::tls::TlsIdentity::from_pkcs8(
            self.cert.chain(),
            zeroize::Zeroizing::new(key.secret_pkcs8_der().to_vec()),
        )
        .unwrap();
        rtk_net::tls::server_config(&identity, None, Arc::new(rtk_env::SystemClock)).unwrap()
    }

    /// With the unwitnessed broker stopped, model a crash before the first
    /// collection. Keep both primary and journals, start with a legacy empty cursor.
    pub fn before_first_audit(&self) {
        rusqlite::Connection::open(self.path("state/audit.db")).unwrap().execute_batch(
            "BEGIN; DELETE FROM audit_heads; DELETE FROM audit_records; DROP TABLE audit_collection;
             CREATE TABLE audit_collection(scope BLOB PRIMARY KEY, authority INTEGER NOT NULL DEFAULT 1, messages INTEGER NOT NULL DEFAULT 1); COMMIT;"
        ).unwrap();
    }

    /// Start a broker in this process over this world's stores.
    pub async fn start(&self, options: Start) -> TestBroker {
        let stores = Stores::main(self);
        self.start_with(&stores, self.seed, options, None).await
    }

    /// Try to start a broker over this world's stores; its refusal when it does not start.
    pub async fn try_start(&self, options: Start) -> Result<TestBroker, rtk_broker::BrokerError> {
        let stores = Stores::main(self);
        self.try_start_with(&stores, self.seed, options, None).await
    }

    /// Start a broker over `stores` with `seed`, peering as `federation` says.
    pub async fn start_with(
        &self,
        stores: &Stores,
        seed: [u8; 32],
        options: Start,
        federation: Option<rtk_broker::federation::FederationSettings>,
    ) -> TestBroker {
        self.try_start_with(stores, seed, options, federation)
            .await
            .unwrap()
    }

    pub async fn try_start_with(
        &self,
        stores: &Stores,
        seed: [u8; 32],
        options: Start,
        federation: Option<rtk_broker::federation::FederationSettings>,
    ) -> Result<TestBroker, rtk_broker::BrokerError> {
        match self.backend {
            Backend::Sqlite => {
                let primary =
                    rtk_store::SqlitePrimaryStore::open(self.path(&stores.primary)).unwrap();
                let authority =
                    rtk_store::SqliteJournalStore::open(self.path(&stores.authority)).unwrap();
                let evidence =
                    rtk_store::SqliteJournalStore::open(self.path(&stores.evidence)).unwrap();
                self.run(
                    primary,
                    authority,
                    evidence,
                    options,
                    false,
                    seed,
                    &stores.state,
                    federation,
                )
                .await
            }
            Backend::Postgres => {
                let pg = self.pg.as_ref().unwrap();
                let primary =
                    rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&stores.primary, 16))
                        .await
                        .unwrap();
                let authority = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.authority, 8),
                    &primary,
                )
                .await
                .unwrap();
                let evidence = rtk_store_pg::PostgresJournalStore::from_pool(
                    pg.pool(&stores.evidence, 8),
                    &primary,
                )
                .await
                .unwrap();
                self.run(
                    primary,
                    authority,
                    evidence,
                    options,
                    true,
                    seed,
                    &stores.state,
                    federation,
                )
                .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run<P, J>(
        &self,
        primary: P,
        authority: J,
        evidence: J,
        options: Start,
        postgres: bool,
        seed: [u8; 32],
        state: &str,
        federation: Option<rtk_broker::federation::FederationSettings>,
    ) -> Result<TestBroker, rtk_broker::BrokerError>
    where
        P: PrimaryStore + JournalApplier + Clone + 'static,
        J: JournalStore + Clone + 'static,
    {
        let cluster = (options.node || options.lease_pool.is_some()).then_some(&self.seed);
        let keys = BrokerKeys::from_seeds(&seed, cluster, rtk_broker::KT_KEY_NAME).unwrap();
        let clock = match &options.clock {
            Some(clock) => clock.clone() as Arc<dyn rtk_env::Clock>,
            None => Arc::new(rtk_env::SystemClock),
        };
        let leases = if let Some((pool, ttl)) = options.lease_pool {
            Leases::postgres(keys.broker_id(), clock.clone(), pool, ttl).await?
        } else if options.node {
            let pg = self.pg.as_ref().unwrap();
            let ttl = rtk_types::DurationMs::from_millis(10_000);
            Leases::postgres(keys.broker_id(), clock.clone(), pg.pool(&pg.leases, 4), ttl).await?
        } else {
            Leases::single(keys.broker_id())
        };
        let push: Arc<dyn PushDispatcher> = match &options.push {
            Some(push) => push.clone(),
            None => Arc::new(rtk_broker::ProviderPush::new(None, None)),
        };
        let broker = BrokerBuilder::new(
            primary,
            authority,
            evidence,
            keys,
            leases,
            clock,
            self.tls(),
            options
                .listen
                .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()),
            rtk_broker::operator_statement(&operator()),
            push,
            self.path(state),
        )
        .limits(options.limits)
        .rates(options.rates)
        .suppressed_cards(options.suppressed_cards)
        .stand_ins(options.stand_ins)
        .moderators(options.moderators)
        .trust(
            options
                .trust
                .unwrap_or_else(|| vec![self.org.anchor.clone()]),
        )
        .allowed_origins(vec!["https://app.example".into()])
        .restored(options.restored)
        .embedded(options.embedded)
        .postgres(postgres);
        let broker = match options.file_fence {
            Some(at) => broker.restored_after_fencing(at),
            None => broker,
        };
        let broker = if options.member_operated_log {
            broker
                .member_operated_log(true)
                .kt_origin(rtk_broker::KT_ORIGIN)
        } else {
            broker
        };
        let broker = match options.metadata {
            Some(policy) => broker.metadata_extension(policy),
            None => broker,
        };
        let broker = match options.member_network {
            Some(network) => broker.member_network(network),
            None => broker,
        };
        let broker = match options.secret_revocations {
            Some(service) => broker.secret_revocations(service),
            None => broker,
        };
        let mut broker = match options.links {
            Some(links) => broker.links(links),
            None => broker,
        };
        for (cap, op, service) in options.services {
            broker = broker.service(cap, op, service).unwrap();
        }
        if let Some(witnessed) = options.witnessed {
            broker = broker.witnessed_heads(witnessed);
        }
        if let Some(configuration) = options.witnessing {
            broker = broker.journal_witnessing(configuration);
        }
        if let Some(inclusion) = options.inclusion {
            broker = broker.operator_inclusion(inclusion);
        }
        let broker = match federation {
            Some(settings) => broker.federation(settings),
            None => broker,
        }
        .start()
        .await?;
        Ok(TestBroker {
            federation_addr: broker.federation_addr(),
            addr: broker.local_addr(),
            id: broker.broker_id(),
            key: broker.verifying_key(),
            kt_vrf: broker.kt_vrf_key(),
            kt_log: broker.kt_log_key(),
            report: broker.restore_report().clone(),
            mode: broker.serving_mode(),
            running: Box::new(broker),
        })
    }
}

/// The stores one broker of a world runs over: SQLite file names, or PostgreSQL databases.
#[derive(Clone, Debug)]
pub struct Stores {
    pub primary: String,
    pub authority: String,
    pub evidence: String,
    /// The broker's state directory (KT log, attachment chunks).
    pub state: String,
}

impl Stores {
    /// The world's own stores.
    pub fn main(env: &Env) -> Self {
        match env.backend {
            Backend::Sqlite => Self {
                primary: "primary.db".into(),
                authority: "authority.db".into(),
                evidence: "evidence.db".into(),
                state: "state".into(),
            },
            Backend::Postgres => {
                let pg = env.pg.as_ref().unwrap();
                Self {
                    primary: pg.primary.clone(),
                    authority: pg.authority.clone(),
                    evidence: pg.evidence.clone(),
                    state: "state".into(),
                }
            }
        }
    }

    /// A further broker's own stores, named by `label`.
    pub async fn named(env: &Env, label: &str) -> Self {
        match env.backend {
            Backend::Sqlite => Self {
                primary: format!("{label}-primary.db"),
                authority: format!("{label}-authority.db"),
                evidence: format!("{label}-evidence.db"),
                state: format!("{label}-state"),
            },
            Backend::Postgres => {
                let cluster = &env.pg.as_ref().unwrap().cluster;
                Self {
                    primary: cluster.create_database().await,
                    authority: cluster.create_database().await,
                    evidence: cluster.create_database().await,
                    state: format!("{label}-state"),
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Direct store access (row counts and journal damage, as an operator or an attacker sees them)
// ---------------------------------------------------------------------------------------------

/// A query parameter for [`Env::query_count`] and [`Env::execute`].
#[derive(Clone, Debug)]
pub enum SqlParam {
    Bytes(Vec<u8>),
    Int(i64),
}

/// One of this world's databases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Db {
    Primary,
    Authority,
    Evidence,
}

impl Stores {
    /// The SQLite file or PostgreSQL database holding `db`.
    fn name(&self, db: Db) -> &str {
        match db {
            Db::Primary => &self.primary,
            Db::Authority => &self.authority,
            Db::Evidence => &self.evidence,
        }
    }
}

impl Env {
    fn sqlite_file(db: Db) -> &'static str {
        match db {
            Db::Primary => "primary.db",
            Db::Authority => "authority.db",
            Db::Evidence => "evidence.db",
        }
    }

    fn pg_db(&self, db: Db) -> String {
        let pg = self.pg.as_ref().unwrap();
        match db {
            Db::Primary => pg.primary.clone(),
            Db::Authority => pg.authority.clone(),
            Db::Evidence => pg.evidence.clone(),
        }
    }

    /// A single-number query (`SELECT count(*) …`) with `$1`-style parameters.
    pub async fn query_count(&self, db: Db, sql: &str, params: &[SqlParam]) -> i64 {
        self.query_count_in(&Stores::main(self), db, sql, params)
            .await
    }

    /// [`Env::query_count`] on another broker's `stores`.
    pub async fn query_count_in(
        &self,
        stores: &Stores,
        db: Db,
        sql: &str,
        params: &[SqlParam],
    ) -> i64 {
        match self.backend {
            Backend::Sqlite => {
                let conn = rusqlite::Connection::open(self.path(stores.name(db))).unwrap();
                conn.query_row(
                    sql,
                    rusqlite::params_from_iter(sqlite_values(params)),
                    |row| row.get(0),
                )
                .unwrap()
            }
            Backend::Postgres => {
                let client = self
                    .pg
                    .as_ref()
                    .unwrap()
                    .cluster
                    .connect(stores.name(db))
                    .await;
                let boxed = pg_values(params);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                    boxed.iter().map(|value| value.as_ref() as _).collect();
                client.query_one(sql, &refs).await.unwrap().get(0)
            }
        }
    }

    /// A query returning two integer columns, with `$1`-style parameters.
    pub async fn query_pairs(&self, db: Db, sql: &str, params: &[SqlParam]) -> Vec<(i64, i64)> {
        match self.backend {
            Backend::Sqlite => {
                let conn = rusqlite::Connection::open(self.path(Self::sqlite_file(db))).unwrap();
                let mut statement = conn.prepare(sql).unwrap();
                statement
                    .query_map(rusqlite::params_from_iter(sqlite_values(params)), |row| {
                        Ok((row.get(0)?, row.get(1)?))
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            }
            Backend::Postgres => {
                let client = self
                    .pg
                    .as_ref()
                    .unwrap()
                    .cluster
                    .connect(&self.pg_db(db))
                    .await;
                let boxed = pg_values(params);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                    boxed.iter().map(|value| value.as_ref() as _).collect();
                client
                    .query(sql, &refs)
                    .await
                    .unwrap()
                    .iter()
                    .map(|row| (row.get(0), row.get(1)))
                    .collect()
            }
        }
    }

    /// A statement with `$1`-style parameters; the rows it changed.
    pub async fn execute(&self, db: Db, sql: &str, params: &[SqlParam]) -> u64 {
        match self.backend {
            Backend::Sqlite => {
                let conn = rusqlite::Connection::open(self.path(Self::sqlite_file(db))).unwrap();
                conn.busy_timeout(Duration::from_secs(10)).unwrap();
                conn.execute(sql, rusqlite::params_from_iter(sqlite_values(params)))
                    .unwrap() as u64
            }
            Backend::Postgres => {
                let client = self
                    .pg
                    .as_ref()
                    .unwrap()
                    .cluster
                    .connect(&self.pg_db(db))
                    .await;
                let boxed = pg_values(params);
                let refs: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
                    boxed.iter().map(|value| value.as_ref() as _).collect();
                client.execute(sql, &refs).await.unwrap()
            }
        }
    }
}

fn sqlite_values(params: &[SqlParam]) -> Vec<rusqlite::types::Value> {
    params
        .iter()
        .map(|param| match param {
            SqlParam::Bytes(bytes) => rusqlite::types::Value::Blob(bytes.clone()),
            SqlParam::Int(value) => rusqlite::types::Value::Integer(*value),
        })
        .collect()
}

fn pg_values(params: &[SqlParam]) -> Vec<Box<dyn tokio_postgres::types::ToSql + Sync + Send>> {
    params
        .iter()
        .map(
            |param| -> Box<dyn tokio_postgres::types::ToSql + Sync + Send> {
                match param {
                    SqlParam::Bytes(bytes) => Box::new(bytes.clone()),
                    SqlParam::Int(value) => Box::new(*value),
                }
            },
        )
        .collect()
}

impl Env {
    /// The current head of `scope` in one of this world's journals (the broker stopped).
    pub async fn journal_head(&self, db: Db, scope: rtk_proto::Scope) -> rtk_proto::JournalHead {
        match self.backend {
            Backend::Sqlite => {
                let journal =
                    rtk_store::SqliteJournalStore::open(self.path(Self::sqlite_file(db))).unwrap();
                rtk_store::JournalStore::head(&journal, scope)
                    .await
                    .unwrap()
            }
            Backend::Postgres => rtk_store::JournalStore::head(&self.pg_journal(db).await, scope)
                .await
                .unwrap(),
        }
    }

    pub(super) async fn pg_journal(&self, db: Db) -> rtk_store_pg::PostgresJournalStore {
        let pg = self.pg.as_ref().unwrap();
        let primary = rtk_store_pg::PostgresPrimaryStore::from_pool(pg.pool(&pg.primary, 2))
            .await
            .unwrap();
        rtk_store_pg::PostgresJournalStore::from_pool(pg.pool(&self.pg_db(db), 2), &primary)
            .await
            .unwrap()
    }

    /// Do what anybody can who may write to the authority journal's store: append to `scope` a
    /// body made from the one at its head. The chain is unbroken afterwards.
    pub async fn append_after_last(
        &self,
        scope: rtk_proto::Scope,
        holder: BrokerId,
        body: impl FnOnce(&[u8]) -> Vec<u8>,
    ) {
        match self.backend {
            Backend::Sqlite => {
                let journal = rtk_store::SqliteJournalStore::open(
                    self.path(Self::sqlite_file(Db::Authority)),
                )
                .unwrap();
                append_after_last(&journal, scope, holder, body).await;
            }
            Backend::Postgres => {
                append_after_last(&self.pg_journal(Db::Authority).await, scope, holder, body).await;
            }
        }
    }
}

async fn append_after_last<J: rtk_store::JournalStore>(
    journal: &J,
    scope: rtk_proto::Scope,
    holder: BrokerId,
    body: impl FnOnce(&[u8]) -> Vec<u8>,
) {
    let head = journal.head(scope).await.unwrap();
    let last = journal.read_from(scope, head.position, 1).await.unwrap();
    let lease = rtk_store::SequencerLease::new(head.generation, holder);
    journal
        .append_cas(
            scope,
            head.position + 1,
            lease,
            head.hash,
            rtk_proto::DedupKey([0xee; 32]),
            body(last[0].body()),
        )
        .await
        .unwrap();
}

/// A witness's key and its pinned record, independent of every other witness made here.
fn witness(seed: u8) -> (rtk_kt::TransparencySigningKey, rtk_kt::WitnessRecord) {
    let key = rtk_kt::TransparencySigningKey::from_seed(
        format!("w{seed}"),
        rtk_kt::NoteRole::Witness,
        &[seed; 32],
    )
    .unwrap();
    let declaration = SigningKey::generate(&mut OsRng, KeyClass::Witness);
    let record = rtk_kt::WitnessRecord {
        name: format!("w{seed}"),
        public_key: key.public_key(),
        declared_operator: format!("operator {seed}"),
        declared_infrastructure: format!("infrastructure {seed}"),
        cosigning_endpoint: format!("https://w{seed}.example"),
        independence: rtk_kt::IndependenceStatement {
            controlling_entity: format!("entity {seed}"),
            administrators: vec![format!("admin {seed}")],
            hosting_account: format!("hosting {seed}"),
            state_backend: format!("state {seed}"),
            infrastructure: vec![format!("infrastructure {seed}")],
        },
        declaration_key: declaration.verifying_key(),
        declaration_signature: None,
    }
    .sign_declaration(&declaration)
    .unwrap();
    (key, record)
}

/// A transparency log of `leaves` under `origin`: its checkpoint, signed by `log_key` and
/// co-signed by two of three independent witnesses; the policy that asks for two; and each
/// leaf's inclusion proof.
pub struct CosignedLog {
    pub note: rtk_kt::CheckpointNote,
    pub policy: rtk_kt::WitnessPolicy,
    pub proofs: Vec<Vec<u8>>,
}

/// `head`, signed with `log_key` and by two of the three [`independent_witnesses`].
pub fn cosigned(
    head: rtk_kt::LogHead,
    log_key: &rtk_kt::TransparencySigningKey,
) -> rtk_kt::CheckpointNote {
    let mut note = rtk_kt::CheckpointNote::sign(head, log_key).unwrap();
    for n in 1..=2 {
        let (key, _) = witness(n);
        let cosignature = rtk_kt::Cosignature::sign(&key, &note, now())
            .unwrap()
            .to_note_signature(&key.public_key());
        note = note.with_signature(cosignature).unwrap();
    }
    note
}

pub fn independent_witnesses() -> rtk_kt::WitnessPolicy {
    let records = (1..=3).map(|n| witness(n).1).collect();
    rtk_kt::WitnessPolicy::new(2, records, witness(90).1.independence).unwrap()
}

pub fn cosigned_log(
    origin: &str,
    leaves: &[Vec<u8>],
    log_key: &rtk_kt::TransparencySigningKey,
) -> CosignedLog {
    let mut tree = ct_merkle::mem_backed_tree::MemoryBackedTree::<sha2::Sha256, Vec<u8>>::new();
    for leaf in leaves {
        tree.push(leaf.clone());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(tree.root().as_bytes());
    let head = rtk_kt::LogHead {
        origin: origin.into(),
        size: leaves.len() as u64,
        root,
    };
    CosignedLog {
        note: cosigned(head, log_key),
        policy: independent_witnesses(),
        proofs: (0..leaves.len())
            .map(|index| tree.prove_inclusion(index).as_bytes().to_vec())
            .collect(),
    }
}

/// Independently pinned org-log checkpoints, co-signed by the test's independent witnesses.
pub fn peer_kt(
    orgs: impl IntoIterator<Item = OrgId>,
) -> std::collections::BTreeMap<OrgId, rtk_broker::PeerKt> {
    orgs.into_iter()
        .map(|org| {
            let origin = format!("rtk.test/org/{org}");
            let key = log_key(7);
            let log = cosigned_log(&origin, &[rtk_codec::to_vec(&org).unwrap()], &key);
            (
                org,
                rtk_broker::PeerKt {
                    origin,
                    log_key: key.public_key(),
                    witnesses: log.policy,
                    checkpoint: log.note,
                    source: None,
                },
            )
        })
        .collect()
}

pub fn refresh_peer_note(note: &rtk_kt::CheckpointNote, at: Timestamp) -> rtk_kt::CheckpointNote {
    let mut note = rtk_kt::CheckpointNote::sign(note.head().clone(), &log_key(7)).unwrap();
    for n in 1..=2 {
        let (key, _) = witness(n);
        let signature = rtk_kt::Cosignature::sign(&key, &note, at)
            .unwrap()
            .to_note_signature(&key.public_key());
        note = note.with_signature(signature).unwrap();
    }
    note
}

/// The authority journal `heads` checkpointed in a co-signed log signed by `log_key`.
pub fn witnessed(
    heads: &[rtk_proto::JournalHead],
    log_key: &rtk_kt::TransparencySigningKey,
) -> rtk_broker::WitnessedHeads {
    witnessed_pair(heads, &[], log_key)
}

pub fn witnessed_pair(
    authority: &[rtk_proto::JournalHead],
    evidence: &[rtk_proto::JournalHead],
    log_key: &rtk_kt::TransparencySigningKey,
) -> rtk_broker::WitnessedHeads {
    let origin = "rtk.test/journal-heads";
    let heads = authority
        .iter()
        .map(|h| (rtk_kt::JournalKind::Authority, h))
        .chain(evidence.iter().map(|h| (rtk_kt::JournalKind::Evidence, h)));
    let leaves: Vec<_> = heads
        .clone()
        .map(|(kind, head)| rtk_kt::encode_journal_head(kind, head).unwrap())
        .collect();
    let log = cosigned_log(origin, &leaves, log_key);
    let mut records: Vec<_> = heads
        .zip(log.proofs)
        .enumerate()
        .map(
            |(index, ((kind, head), inclusion_proof))| rtk_kt::WitnessedJournalHead {
                kind,
                journal_head: *head,
                checkpoint: log.note.clone(),
                kt_index: index as u64,
                inclusion_proof,
            },
        )
        .collect();
    rtk_broker::WitnessedHeads {
        policy: log.policy,
        origin: origin.into(),
        log_key: log_key.public_key(),
        evidence: records.split_off(authority.len()),
        authority: records,
    }
}

/// A key a log signs its checkpoints with.
pub fn log_key(seed: u8) -> rtk_kt::TransparencySigningKey {
    rtk_kt::TransparencySigningKey::from_seed("rtk.test/log", rtk_kt::NoteRole::Log, &[seed; 32])
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// WSS client
// ---------------------------------------------------------------------------------------------

pub type Tls = TlsStream<TcpStream>;

pub async fn tls_connect(addr: SocketAddr, ca: &TestCa) -> Tls {
    tls_connect_buffered(addr, ca, None).await
}

/// A TLS connection whose socket receive buffer is fixed at `receive_buffer` bytes (no
/// autotuning), so a reader that stops reading makes the broker's writes block quickly.
pub async fn tls_connect_buffered(
    addr: SocketAddr,
    ca: &TestCa,
    receive_buffer: Option<u32>,
) -> Tls {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if let Some(size) = receive_buffer {
        socket.set_recv_buffer_size(size).unwrap();
    }
    let tcp = socket.connect(addr).await.unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(ca.client_config()))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap()
}

pub fn exporter(tls: &Tls) -> [u8; 32] {
    let mut out = [0u8; 32];
    tls.get_ref()
        .1
        .export_keying_material(&mut out, rtk_broker::EXPORTER_LABEL, None)
        .unwrap();
    out
}

pub fn offer() -> CapabilityOffer {
    CapabilityOffer::local(
        rtk_proto::mandatory()
            .map(|def| def.capability_id())
            .chain([rtk_types::capabilities::FILE_USE.parse().unwrap()]),
    )
    .unwrap()
}

/// How a test session binds its proof to the TLS connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Binding {
    /// The connection's real exporter.
    Exporter,
    /// Another value (a proof relayed from another connection).
    Wrong,
    /// No exporter at all.
    None,
    /// A browser at this origin: no exporter, and an `Origin` header on the upgrade.
    Browser(&'static str),
}

/// A WSS client with an established session. A background task reads the connection (as a
/// real endpoint does, so it answers the broker's liveness pings) into a bounded channel; a
/// test that stops consuming the channel stops the reads, and TCP backpressure follows.
pub struct Client {
    sink: futures::stream::SplitSink<WebSocketStream<Tls>, Message>,
    incoming: tokio::sync::mpsc::Receiver<Frame>,
    reader: tokio::task::JoinHandle<()>,
    pub id: Identity,
    pub offered: rtk_proto::CapabilityOffer,
    pub session: SessionId,
    /// When the session has to be established again.
    pub expires: Timestamp,
    session_key: SigningKey,
    batch: u64,
    corr: u64,
    inbox: VecDeque<Frame>,
}

/// Frames the reader may hold before it stops reading the connection.
const READ_AHEAD: usize = 16;

impl Client {
    /// Connect and establish a session, panicking on refusal.
    pub async fn connect(addr: SocketAddr, ca: &TestCa, id: &Identity) -> Client {
        Self::establish_with(addr, ca, id, Binding::Exporter, None)
            .await
            .unwrap_or_else(|(_, reason)| panic!("{reason}"))
    }

    /// Connect with a tiny socket receive buffer: once the test stops consuming, the broker's
    /// writes to this client block within a few kilobytes.
    pub async fn connect_slow(addr: SocketAddr, ca: &TestCa, id: &Identity) -> Client {
        Self::establish_with(addr, ca, id, Binding::Exporter, Some(4_096))
            .await
            .unwrap_or_else(|(_, reason)| panic!("{reason}"))
    }

    /// Connect and try to establish a session; the refusal's outcome on failure.
    pub async fn establish(
        addr: SocketAddr,
        ca: &TestCa,
        id: &Identity,
        binding: Binding,
    ) -> Result<Client, Outcome> {
        Self::establish_with(addr, ca, id, binding, None)
            .await
            .map_err(|(outcome, _)| outcome)
    }

    /// Connect offering `extra` optional capabilities besides the mandatory ones.
    pub async fn connect_offering(
        addr: SocketAddr,
        ca: &TestCa,
        id: &Identity,
        extra: &[rtk_types::CapabilityId],
    ) -> Client {
        let ids = rtk_proto::mandatory()
            .map(|def| def.capability_id())
            .chain(extra.iter().cloned());
        Self::establish_offer(
            addr,
            ca,
            id,
            Binding::Exporter,
            None,
            CapabilityOffer::local(ids).unwrap(),
            None,
        )
        .await
        .unwrap_or_else(|(_, reason)| panic!("{reason}"))
    }

    pub(super) async fn establish_with(
        addr: SocketAddr,
        ca: &TestCa,
        id: &Identity,
        binding: Binding,
        receive_buffer: Option<u32>,
    ) -> Result<Client, (Outcome, String)> {
        Self::establish_offer(addr, ca, id, binding, receive_buffer, offer(), None).await
    }

    pub(super) async fn establish_offer(
        addr: SocketAddr,
        ca: &TestCa,
        id: &Identity,
        binding: Binding,
        receive_buffer: Option<u32>,
        offer: CapabilityOffer,
        authority: Option<Vec<u8>>,
    ) -> Result<Client, (Outcome, String)> {
        let tls = tls_connect_buffered(addr, ca, receive_buffer).await;
        let bound = match binding {
            Binding::Exporter => Some(exporter(&tls)),
            Binding::Wrong => Some([7; 32]),
            Binding::None | Binding::Browser(_) => None,
        };
        let mut upgrade =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                "wss://localhost/v1/ws",
            )
            .unwrap();
        if let Binding::Browser(origin) = binding {
            upgrade.headers_mut().insert(
                "sec-websocket-protocol",
                http::HeaderValue::from_static("rtk.host-trusting.v1"),
            );
            upgrade
                .headers_mut()
                .insert("origin", http::HeaderValue::from_static(origin));
        }
        let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
            .read_buffer_size(rtk_net::WEBSOCKET_READ_BUFFER_BYTES);
        let mut ws =
            match tokio_tungstenite::client_async_with_config(upgrade, tls, Some(config)).await {
                Ok((ws, _)) => ws,
                Err(tokio_tungstenite::tungstenite::Error::Http(response))
                    if response.status() == http::StatusCode::FORBIDDEN =>
                {
                    return Err((Outcome::PolicyDenied, "websocket upgrade forbidden".into()));
                }
                Err(error) => panic!("websocket upgrade failed: {error}"),
            };
        let session_key = SigningKey::generate(&mut OsRng, KeyClass::Session);
        let hello = ClientHello {
            device: id.device,
            session_key: session_key.verifying_key(),
            nonce: rtk_crypto::sha256(&random16()),
            offer,
        };
        send_frame(&mut ws, &Frame::wrap(1, &hello).unwrap()).await;
        let challenge: Signed<BrokerChallenge> = session_reply(&mut ws).await?;
        challenge.statement.check(&hello).unwrap();
        let proof = SessionProof {
            device: id.device,
            session: challenge.statement.session,
            session_key: session_key.verifying_key(),
            transcript: rtk_proto::transcript(&hello, &challenge).unwrap(),
            tls_exporter: bound,
            expires: FAR,
        };
        let prove = SessionProve {
            proof: Signed::sign(proof, &id.key).unwrap(),
            certificate: id.certificate.clone(),
            credential: id.credential.clone(),
            authority,
            home: None,
        };
        send_frame(&mut ws, &Frame::wrap(2, &prove).unwrap()).await;
        let ready: SessionReady = session_reply(&mut ws).await?;
        let (sink, mut stream) = ws.split();
        let (tx, incoming) = tokio::sync::mpsc::channel(READ_AHEAD);
        let reader = tokio::spawn(async move {
            while let Some(message) = stream.next().await {
                match message {
                    Ok(Message::Binary(bytes)) => {
                        let frame = Frame::decode(&bytes, rtk_proto::MAX_FRAME_LEN).unwrap();
                        if tx.send(frame).await.is_err() {
                            return;
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => return,
                    // Pings are answered by the WebSocket layer as the stream is read.
                    Ok(_) => {}
                }
            }
        });
        Ok(Client {
            sink,
            incoming,
            reader,
            id: id.clone(),
            offered: challenge.statement.offer,
            session: ready.session,
            expires: ready.expires,
            session_key,
            batch: 0,
            corr: 100,
            inbox: VecDeque::new(),
        })
    }

    /// The bytes of a session-key-signed batch carrying `frames` (the next batch number).
    pub fn batch(&mut self, frames: Vec<Frame>) -> Vec<u8> {
        self.batch += 1;
        self.batch_numbered(self.batch, frames, None)
    }

    /// A batch naming another session, signed with this session's key.
    pub fn batch_for_session(&self, session: SessionId, batch: u64, frames: Vec<Frame>) -> Vec<u8> {
        let batch = FrameBatch {
            session,
            batch,
            frames,
        };
        rtk_codec::to_vec(&Signed::sign(batch, &self.session_key).unwrap()).unwrap()
    }

    /// A batch with an explicit number, signed by `key` (the session key when `None`).
    pub fn batch_numbered(
        &self,
        batch: u64,
        frames: Vec<Frame>,
        key: Option<&SigningKey>,
    ) -> Vec<u8> {
        let batch = FrameBatch {
            session: self.session,
            batch,
            frames,
        };
        let key = key.unwrap_or(&self.session_key);
        rtk_codec::to_vec(&Signed::sign(batch, key).unwrap()).unwrap()
    }

    /// Send raw bytes as one binary WebSocket message.
    pub async fn send_raw(&mut self, bytes: Vec<u8>) {
        self.sink.send(Message::Binary(bytes.into())).await.unwrap();
    }

    /// Try to send raw bytes; false when the connection is gone.
    pub async fn try_send_raw(&mut self, bytes: Vec<u8>) -> bool {
        self.sink.send(Message::Binary(bytes.into())).await.is_ok()
    }

    /// Wrap `body` in a frame with a fresh correlation.
    pub fn frame<B: FrameBody>(&mut self, body: &B) -> Frame {
        self.corr += 1;
        Frame::wrap(self.corr, body).unwrap()
    }

    /// `frame` with a fresh correlation.
    pub fn corr_frame(&mut self, mut frame: Frame) -> Frame {
        self.corr += 1;
        frame.corr = self.corr;
        frame
    }

    /// Send a prepared frame and wait for its response.
    pub async fn call_frame(&mut self, frame: Frame) -> Frame {
        self.exchange(frame)
            .await
            .expect("the connection ended before the response")
    }

    /// Send `body` and wait for its response, panicking if the connection ends first.
    pub async fn call<B: FrameBody>(&mut self, body: &B) -> Frame {
        self.try_call(body)
            .await
            .expect("the connection ended before the response")
    }

    /// Send `body` and wait for its response; `None` if the connection ends first.
    pub async fn try_call<B: FrameBody>(&mut self, body: &B) -> Option<Frame> {
        let frame = self.frame(body);
        self.exchange(frame).await
    }

    async fn exchange(&mut self, frame: Frame) -> Option<Frame> {
        let bytes = self.batch(vec![frame.clone()]);
        if !self.try_send_raw(bytes).await {
            return None;
        }
        let reply = self.response(frame.corr).await?;
        accepted_header(&frame, &reply);
        Some(reply)
    }

    /// Send several frames in one batch; their correlations, in order.
    pub async fn send_frames(&mut self, frames: Vec<Frame>) -> Vec<u64> {
        let corrs = frames.iter().map(|frame| frame.corr).collect();
        let bytes = self.batch(frames);
        self.send_raw(bytes).await;
        corrs
    }

    /// The response with `corr`, keeping other frames for later; `None` if the connection
    /// ends first.
    pub async fn response(&mut self, corr: u64) -> Option<Frame> {
        self.response_within(corr, WAIT).await
    }

    /// The same for an answer that takes longer than usual.
    pub async fn response_within(&mut self, corr: u64, wait: Duration) -> Option<Frame> {
        if let Some(i) = self.inbox.iter().position(|frame| frame.corr == corr) {
            return self.inbox.remove(i);
        }
        loop {
            let frame = tokio::time::timeout(wait, self.incoming.recv())
                .await
                .expect("a response within the wait")?;
            if frame.corr == corr {
                return Some(frame);
            }
            self.inbox.push_back(frame);
        }
    }

    /// Drain forwarded traffic accumulated while waiting on a request.
    pub fn drain_unsolicited(&mut self) -> usize {
        let count = self.inbox.len();
        self.inbox.retain(|frame| frame.corr != 0);
        count - self.inbox.len()
    }

    /// The next unsolicited frame (a delivery, a forwarded receipt, a close) within `wait`.
    pub async fn next(&mut self, wait: Duration) -> Option<Frame> {
        if let Some(i) = self.inbox.iter().position(|frame| frame.corr == 0) {
            return self.inbox.remove(i);
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = tokio::time::timeout(remaining, self.incoming.recv())
                .await
                .ok()
                .flatten()?;
            if frame.corr == 0 {
                return Some(frame);
            }
            self.inbox.push_back(frame);
        }
    }

    /// Wait for the broker to end the session: the reason it gave (`session.close` or a
    /// refusal), `Some(None)` if it closed without one, `None` if still open after `wait`.
    pub async fn ended(&mut self, wait: Duration) -> Option<Option<Outcome>> {
        let deadline = tokio::time::Instant::now() + wait;
        let mut reason = None;
        for frame in self.inbox.drain(..) {
            reason = close_reason(&frame).or(reason);
        }
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(remaining, self.incoming.recv()).await {
                Err(_) => return None,
                Ok(None) => return Some(reason),
                Ok(Some(frame)) => reason = close_reason(&frame).or(reason),
            }
        }
    }

    /// Close the connection cleanly and wait for the broker to finish the close handshake (it
    /// ends the session before answering).
    pub async fn close(mut self) {
        let _ = self.sink.send(Message::Close(None)).await;
        let _ = tokio::time::timeout(WAIT, async {
            while self.incoming.recv().await.is_some() {}
        })
        .await;
        let _ = tokio::time::timeout(WAIT, &mut self.reader).await;
    }

    /// Drop the connection without a close handshake (a crashed or unplugged endpoint).
    pub fn abort(self) {
        self.reader.abort();
    }
}

/// The reason a `session.close` or refusal frame gives.
fn close_reason(frame: &Frame) -> Option<Outcome> {
    if let Ok(close) = frame.open::<rtk_proto::SessionClose>() {
        return close.reason;
    }
    frame
        .open::<rtk_proto::Refused>()
        .ok()
        .map(|refused| refused.outcome)
}

pub async fn send_frame<S>(ws: &mut WebSocketStream<S>, frame: &Frame)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    ws.send(Message::Binary(frame.encode().unwrap().into()))
        .await
        .unwrap();
}

pub(super) async fn session_reply<B: FrameBody>(
    ws: &mut WebSocketStream<Tls>,
) -> Result<B, (Outcome, String)> {
    let started = std::time::Instant::now();
    let frame = recv_frame(ws).await.map_err(|reason| {
        let detail = format!(
            "{} after {:?}: transport {reason}",
            B::OP,
            started.elapsed()
        );
        (Outcome::TargetUnavailable, detail)
    })?;
    open_or_refusal(&frame).map_err(|outcome| {
        let detail = format!(
            "{} after {:?}: broker refused {outcome}",
            B::OP,
            started.elapsed()
        );
        (outcome, detail)
    })
}

async fn recv_frame<S>(ws: &mut WebSocketStream<S>) -> Result<Frame, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio_tungstenite::tungstenite::{Error, error::ProtocolError};
    loop {
        match ws.next().await.ok_or("end of stream")? {
            Ok(Message::Binary(bytes)) => {
                return Ok(Frame::decode(&bytes, rtk_proto::MAX_FRAME_LEN).unwrap());
            }
            Ok(Message::Close(_)) => return Err("close".into()),
            Err(Error::Io(error)) => return Err(format!("I/O {:?} ({error})", error.kind())),
            Err(Error::Protocol(ProtocolError::ResetWithoutClosingHandshake)) => {
                return Err("reset without close".into());
            }
            Err(Error::Protocol(_)) => return Err("protocol error".into()),
            Err(_) => return Err("WebSocket error".into()),
            Ok(_) => {}
        }
    }
}

/// The retry delay of an `overloaded` response.
pub fn retry_after(frame: &Frame) -> Option<rtk_types::DurationMs> {
    frame
        .open::<rtk_proto::Overloaded>()
        .ok()
        .map(|overloaded| overloaded.retry_after)
}

/// Open a response as `B`, or return the refusal's outcome.
pub fn open_or_refusal<B: FrameBody>(frame: &Frame) -> Result<B, Outcome> {
    if let Ok(body) = frame.open::<B>() {
        return Ok(body);
    }
    if let Ok(refused) = frame.open::<rtk_proto::Refused>() {
        return Err(refused.outcome);
    }
    if frame.open::<rtk_proto::Overloaded>().is_ok() {
        return Err(Outcome::Overloaded);
    }
    panic!("unexpected frame {} {}", frame.cap, frame.op);
}

/// The outcome a response refused with.
#[track_caller]
pub fn refused(frame: &Frame) -> Outcome {
    if let Ok(refused) = frame.open::<rtk_proto::Refused>() {
        return refused.outcome;
    }
    if frame.open::<rtk_proto::Overloaded>().is_ok() {
        return Outcome::Overloaded;
    }
    panic!("expected a refusal, got {} {}", frame.cap, frame.op);
}

// ---------------------------------------------------------------------------------------------
// Deliveries
// ---------------------------------------------------------------------------------------------

/// One delivered item of a space log.
#[derive(Clone, Debug)]
pub enum Item {
    Message(Deliver),
    Welcome(WelcomeDeliver),
    Notice(NoticeDeliver),
}

impl Item {
    pub fn from_frame(frame: &Frame) -> Option<Item> {
        if let Ok(deliver) = frame.open::<Deliver>() {
            return Some(Item::Message(deliver));
        }
        if let Ok(welcome) = frame.open::<WelcomeDeliver>() {
            return Some(Item::Welcome(welcome));
        }
        frame.open::<NoticeDeliver>().ok().map(Item::Notice)
    }

    pub fn annotation(&self) -> &SignedAnnotation {
        match self {
            Item::Message(deliver) => &deliver.annotation,
            Item::Welcome(welcome) => &welcome.annotation,
            Item::Notice(notice) => &notice.annotation,
        }
    }

    pub fn seq(&self) -> u64 {
        self.annotation().statement.seq.0
    }

    pub fn space(&self) -> SpaceId {
        self.annotation().statement.space
    }

    /// A message's payload (the opaque bytes after the MLS framing).
    pub fn body(&self) -> Option<Vec<u8>> {
        match self {
            Item::Message(deliver) => Some(mls_payload(&deliver.mls)),
            _ => None,
        }
    }
}

/// Collect delivered items until `count` arrive or `wait` passes.
pub async fn items(client: &mut Client, count: usize, wait: Duration) -> Vec<Item> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut out = Vec::new();
    while out.len() < count {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(frame) = client.next(remaining).await else {
            break;
        };
        if let Some(item) = Item::from_frame(&frame) {
            out.push(item);
        }
    }
    out
}

/// Collect delivered items until one at `seq` or later arrives (or `wait` passes).
pub async fn items_through(client: &mut Client, seq: u64, wait: Duration) -> Vec<Item> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut out: Vec<Item> = Vec::new();
    while out.last().is_none_or(|item| item.seq() < seq) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Some(frame) = client.next(remaining).await else {
            break;
        };
        if let Some(item) = Item::from_frame(&frame) {
            out.push(item);
        }
    }
    out
}

/// Check every annotation's signature and that the items are exactly `seqs`, in order.
pub fn assert_seqs(items: &[Item], broker: &VerifyingKey, seqs: &[u64]) {
    for item in items {
        item.annotation()
            .verify(broker)
            .expect("a broker-signed annotation");
    }
    let got: Vec<u64> = items.iter().map(Item::seq).collect();
    assert_eq!(got, seqs, "delivered sequence numbers");
}

// ---------------------------------------------------------------------------------------------
// Headers and MLS framing
// ---------------------------------------------------------------------------------------------

/// An `MLSMessage` carrying a `PrivateMessage` (RFC 9420 §6.3), framed exactly; the payload
/// stands in for the ciphertext, which the broker never opens.
pub fn mls_private(
    space: SpaceId,
    epoch: u64,
    content_type: u8,
    aad: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    vector(&mut out, space.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(content_type);
    vector(&mut out, aad);
    vector(&mut out, &[7u8; 12]);
    vector(&mut out, payload);
    out
}

/// Public RFC 9420 framing of an external commit. As with `mls_private`,
/// the body is opaque to the delivery service.
pub fn external_commit(commit: &mut MembershipCommit, epoch: u64) {
    let mut out = vec![0, 1, 0, 1];
    vector(&mut out, commit.header.statement.space.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.push(4); // new_member_commit
    vector(&mut out, &commit.header.aad().unwrap());
    out.push(3); // commit
    out.extend_from_slice(b"commit");
    commit.mls = out;
}

/// The payload [`mls_private`] framed.
pub fn mls_payload(mls: &[u8]) -> Vec<u8> {
    fn take(rest: &mut &[u8]) -> Vec<u8> {
        let (len, prefix) = match rest[0] >> 6 {
            0 => (usize::from(rest[0]), 1),
            1 => (
                usize::from(u16::from_be_bytes([rest[0] & 0x3f, rest[1]])),
                2,
            ),
            _ => (
                u32::from_be_bytes([rest[0] & 0x3f, rest[1], rest[2], rest[3]]) as usize,
                4,
            ),
        };
        let value = rest[prefix..prefix + len].to_vec();
        *rest = &rest[prefix + len..];
        value
    }
    let mut rest = &mls[4..];
    take(&mut rest); // group ID
    rest = &rest[9..]; // epoch and content type
    take(&mut rest); // authenticated data
    take(&mut rest); // encrypted sender data
    take(&mut rest)
}

/// An `MLSMessage` carrying a Welcome (opaque after its framing).
pub fn mls_welcome() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&3u16.to_be_bytes());
    out.extend_from_slice(&[9u8; 64]);
    out
}

fn vector(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 0x40 {
        out.push(len as u8);
    } else if len < 0x4000 {
        out.extend_from_slice(&((len as u16) | 0x4000).to_be_bytes());
    } else {
        out.extend_from_slice(&((len as u32) | 0x8000_0000).to_be_bytes());
    }
    out.extend_from_slice(bytes);
}

/// What a header carries beyond its defaults.
#[derive(Clone, Debug)]
pub struct Spec {
    pub kind: Kind,
    pub op_class: OpClass,
    pub request: RequestId,
    pub parent: Option<(RequestId, AncestryDigest, u32)>,
    pub idempotency: [u8; 16],
    pub policy_generation: Generation,
    pub wake: WakeLevel,
    pub targets: BTreeSet<PrincipalId>,
    pub audience: Audience,
    pub claim: Option<(StateChange, Generation)>,
    pub effect_class: Option<EffectClass>,
}

impl Spec {
    /// A text message to the thread's subscribers.
    pub fn text() -> Self {
        Self {
            kind: Kind::Text,
            op_class: OpClass::Inform,
            request: RequestId::from_bytes(random16()),
            parent: None,
            idempotency: random16(),
            policy_generation: Generation(1),
            wake: WakeLevel::None,
            targets: BTreeSet::new(),
            audience: Audience::ThreadSubscribers,
            claim: None,
            effect_class: None,
        }
    }

    /// A root request of effect class `class`.
    pub fn request(class: EffectClass) -> Self {
        Self {
            kind: Kind::Request,
            op_class: OpClass::Act,
            effect_class: Some(class),
            ..Self::text()
        }
    }

    /// A state change of request `request` (a claim, renewal, completion).
    pub fn claim(request: RequestId, change: StateChange, generation: Generation) -> Self {
        Self {
            kind: if change.is_progress() {
                Kind::Progress
            } else if change == StateChange::Complete {
                Kind::Result
            } else {
                Kind::Control
            },
            request,
            claim: Some((change, generation)),
            ..Self::text()
        }
    }

    /// Ask for a wake of `level` for `targets`.
    pub fn wake(
        mut self,
        level: WakeLevel,
        targets: impl IntoIterator<Item = PrincipalId>,
    ) -> Self {
        self.wake = level;
        self.targets = targets.into_iter().collect();
        self
    }
}

// Test identities can reconnect and use several transports. Remember only
// acknowledged headers, keyed by the fresh space and device IDs of each test.
type Heads = BTreeMap<(SpaceId, DeviceId), (u64, ChainLink)>;
static HEADS: std::sync::Mutex<Heads> = std::sync::Mutex::new(BTreeMap::new());

/// Continue the sender's chain when `reply` accepts `frame`. [`Client::call`] does so by itself;
/// a test that sends frames and awaits their responses apart has to.
pub fn accepted_header(frame: &Frame, reply: &Frame) {
    if reply.open::<SendAccepted>().is_err() {
        return;
    }
    let header = if let Ok(message) = frame.open::<SendMessage>() {
        message.header
    } else if let Ok(commit) = frame.open::<MembershipCommit>() {
        commit.header
    } else {
        return;
    };
    let h = &header.statement;
    let mut heads = HEADS.lock().unwrap();
    let (position, link) = heads
        .entry((h.space, h.sender_device))
        .or_insert((0, ChainLink::GENESIS));
    if h.prev_link == *link {
        *position += 1;
        *link = link.next(*position, &header).unwrap();
    }
}

/// Where the server has `id`'s chain in `space`, or let it go on from there again: a server that
/// comes back from a backup knows an earlier one.
pub fn sender_head(space: SpaceId, id: &Identity) -> Option<(u64, ChainLink)> {
    HEADS.lock().unwrap().get(&(space, id.device)).copied()
}
pub fn rewind_sender(space: SpaceId, id: &Identity, head: Option<(u64, ChainLink)>) {
    let mut heads = HEADS.lock().unwrap();
    heads.insert((space, id.device), head.unwrap_or((0, ChainLink::GENESIS)));
}

/// A signed header for a message whose content is `body` (the commitment covers it).
pub fn header(id: &Identity, space: SpaceId, spec: &Spec, body: &[u8]) -> SignedHeader {
    let (parent_request, ancestry_digest, hop_count) = match spec.parent {
        None => (None, AncestryDigest::root(&space, &spec.request), 0),
        Some((parent, digest, hops)) => (
            Some(parent),
            AncestryDigest::child(&digest, &spec.request),
            hops + 1,
        ),
    };
    let header = PublicHeader {
        space,
        thread: ThreadId::from_bytes([3; 16]),
        sender_device: id.device,
        kind: spec.kind.clone(),
        op_class: spec.op_class,
        request_id: spec.request,
        parent_request,
        ancestry_digest,
        hop_count,
        claimed_state_change: spec.claim.map(|(change, _)| change),
        claim_generation: spec
            .claim
            .map_or(Generation(0), |(_, generation)| generation),
        size_bucket: SizeBucket(256),
        audience: spec.audience.clone(),
        wake_requested: spec.wake,
        wake_targets: spec.targets.clone(),
        budget_claim: None,
        burn_class: HeaderBurnClass::default(),
        retention_class: RetentionClass::default(),
        effect_class: spec.effect_class,
        idempotency_key: IdempotencyKey(spec.idempotency),
        file_commitment: None,
        content_commitment: ContentCommitment(rtk_crypto::sha256(body)),
        policy_generation: spec.policy_generation,
        capability_ref: None,
        prev_link: HEADS
            .lock()
            .unwrap()
            .get(&(space, id.device))
            .map_or(ChainLink::GENESIS, |head| head.1),
    };
    Signed::sign(header, &id.key).unwrap()
}

/// A message whose MLS framing authenticates its signed header as AAD.
pub fn message(id: &Identity, space: SpaceId, epoch: u64, spec: &Spec, body: &[u8]) -> SendMessage {
    let header = header(id, space, spec, body);
    let mut mls = mls_private(space, epoch, 1, &header.aad().unwrap(), body);
    header.bind_frame(&id.key, &mut mls).unwrap();
    SendMessage {
        file_instruction: None,
        audit: None,
        parent_proof: None,
        header,
        mls,
        device_generation: 1,
    }
}

/// A message in the clear at `epoch`, as a member of a transparent space sends it.
pub fn clear_message(
    id: &Identity,
    space: SpaceId,
    epoch: u64,
    spec: &Spec,
    payload: rtk_proto::Payload,
) -> SendMessage {
    let franking = rtk_crypto::FrankingKey::from_bytes(random16().repeat(2).try_into().unwrap());
    let body = rtk_proto::SealedBody::new(payload, franking);
    let (bucket, plaintext) = body.to_plaintext(&[]).unwrap();
    let encoded = body.encode().unwrap();
    let mut statement = header(id, space, spec, &[]).statement;
    statement.kind = body.payload.kind();
    statement.size_bucket = bucket;
    statement.content_commitment = rtk_crypto::commit(
        &body.franking_key,
        &statement.commitment_input().unwrap(),
        &encoded,
    );
    let header = Signed::sign(statement, &id.key).unwrap();
    let mls = rtk_proto::ClearMessage::sign(&header, epoch, plaintext.to_vec(), &id.key)
        .unwrap()
        .encode()
        .unwrap();
    SendMessage {
        file_instruction: None,
        audit: None,
        parent_proof: None,
        header,
        mls,
        device_generation: 1,
    }
}

/// The message for an already signed header (for headers a test altered and re-signed).
pub fn message_with(header: SignedHeader, space: SpaceId, epoch: u64, body: &[u8]) -> SendMessage {
    let mls = mls_private(space, epoch, 1, &header.aad().unwrap(), body);
    SendMessage {
        file_instruction: None,
        audit: None,
        parent_proof: None,
        header,
        mls,
        device_generation: 1,
    }
}

/// `id`'s header for `spec`, altered by `alter` and signed again.
pub fn altered_header(
    id: &Identity,
    space: SpaceId,
    spec: &Spec,
    body: &[u8],
    alter: impl FnOnce(&mut PublicHeader),
) -> SignedHeader {
    let mut statement = header(id, space, spec, body).statement;
    alter(&mut statement);
    Signed::sign(statement, &id.key).unwrap()
}

/// The join-consent `invitee`'s device signs for `space` before `inviter` adds it (§4.3).
pub fn join_consent(
    invitee: &Identity,
    space: SpaceId,
    inviter: PrincipalId,
) -> Signed<rtk_proto::JoinConsent> {
    Signed::sign(
        rtk_proto::JoinConsent {
            space,
            key_package_ref: rtk_proto::KeyPackageRef([7; 32]),
            inviter_principal: inviter,
            expiry: now().saturating_add(rtk_types::DurationMs::from_hours(1)),
            redemption: None,
        },
        &invitee.key,
    )
    .unwrap()
}

/// A commit at `epoch` adding `adds`, each with the join-consent its device signed for the
/// space, and removing `removes`.
/// RFC 9420 Welcome public framing addressed to the supplied package references.
pub fn welcome_for(references: &[rtk_proto::KeyPackageRef]) -> Vec<u8> {
    let mut secrets = Vec::new();
    for reference in references {
        secrets.push(32);
        secrets.extend_from_slice(&reference.0);
        secrets.extend_from_slice(&[1, 0, 1, 0]);
    }
    let mut bytes = vec![0, 1, 0, 3, 0, 1];
    if secrets.len() < 64 {
        bytes.push(secrets.len() as u8);
    } else {
        bytes.extend_from_slice(&(0x4000u16 | secrets.len() as u16).to_be_bytes());
    }
    bytes.extend_from_slice(&secrets);
    bytes.extend_from_slice(&[1, 0]);
    bytes
}

pub fn commit(
    id: &Identity,
    space: SpaceId,
    epoch: u64,
    policy_generation: Generation,
    adds: &[&Identity],
    removes: &[DeviceId],
) -> MembershipCommit {
    let spec = Spec {
        kind: Kind::Control,
        op_class: OpClass::Membership,
        policy_generation,
        ..Spec::text()
    };
    let header = header(id, space, &spec, b"commit");
    let mls = mls_private(space, epoch, 3, &header.aad().unwrap(), b"commit");
    let consents: Vec<_> = adds
        .iter()
        .map(|invitee| join_consent(invitee, space, id.principal))
        .collect();
    MembershipCommit {
        device_generation: 0,
        header,
        mls,
        adds: adds.iter().map(|id| id.certificate.clone()).collect(),
        removes: removes.to_vec(),
        welcome: if adds.is_empty() {
            Vec::new()
        } else {
            welcome_for(
                &consents
                    .iter()
                    .map(|consent| consent.statement.key_package_ref)
                    .collect::<Vec<_>>(),
            )
        },
        rotation: None,
        permissions: Vec::new(),
        consents,
        rests_on: None,
    }
}

/// Add the permission of each of `invitees`, whom `commit` adds in this order.
pub fn permit(
    commit: &mut MembershipCommit,
    invitees: &[&Identity],
    space: SpaceId,
    sequencer: rtk_proto::BrokerId,
) {
    for (invitee, consent) in invitees.iter().zip(commit.consents.clone()) {
        commit.permissions.push(
            Signed::sign(
                rtk_broker::identity_admission::JournalPermission {
                    home: None,
                    principal: invitee.principal,
                    org: invitee.credential.statement.org,
                    device: invitee.device,
                    space,
                    sequencer,
                    expires: consent.statement.expiry,
                    consent: Some(consent),
                },
                &invitee.key,
            )
            .unwrap(),
        );
    }
}

/// The commit that adds `invitee`, with its device's permission for the sequencer to validate.
pub fn permitted_commit(
    owner: &Identity,
    invitee: &Identity,
    space: SpaceId,
    epoch: u64,
    sequencer: rtk_proto::BrokerId,
) -> rtk_broker::wire::MembershipCommit {
    let mut commit = commit(owner, space, epoch, Generation(1), &[invitee], &[]);
    permit(&mut commit, &[invitee], space, sequencer);
    commit
}

/// Send a root request of effect class `class` and claim it with the same client; the request.
pub async fn request_and_claim(
    client: &mut Client,
    space: SpaceId,
    class: EffectClass,
) -> RequestId {
    let spec = Spec::request(class);
    let request = spec.request;
    let reply = client
        .call(&message(
            &client.id,
            space,
            current_epoch(space),
            &spec,
            b"request",
        ))
        .await;
    open_or_refusal::<SendAccepted>(&reply).unwrap();
    let claim = Spec::claim(request, StateChange::Claim, Generation(1));
    let reply = client
        .call(&message(
            &client.id,
            space,
            current_epoch(space),
            &claim,
            b"claim",
        ))
        .await;
    open_or_refusal::<SendAccepted>(&reply).unwrap();
    request
}

/// Spaces in these tests sit at epoch 1 after [`space_with`].
pub fn current_epoch(_: SpaceId) -> u64 {
    1
}

/// A signed attempt record for `request`, executed by `id` under claim `generation`.
pub fn attempt(
    id: &Identity,
    space: SpaceId,
    request: RequestId,
    generation: Generation,
    class: EffectClass,
) -> rtk_proto::AttemptAppend {
    let record = rtk_proto::AttemptRecord {
        attempt_id: rtk_types::AttemptId::from_bytes(random16()),
        effect_id: rtk_crypto::effect_id(&space, &request, b"step-1"),
        request_id: request,
        claim_generation: generation,
        effect_class: class,
        executor: id.device,
        time: now(),
        disclosure_ref: None,
        args_commitment: rtk_proto::ArgsCommitment(rtk_crypto::sha256(&random16())),
    };
    let event = rtk_proto::AttemptEvent::new(
        Signed::sign(record, &id.key).unwrap(),
        None,
        Default::default(),
    )
    .unwrap();
    rtk_proto::AttemptAppend {
        approvals_through: None,
        space,
        event: rtk_proto::EvidenceEvent::Attempt(Box::new(event)),
    }
}

/// A directory card for `space`, signed by `id`'s device.
pub fn space_card(
    id: &Identity,
    space: SpaceId,
    name: &str,
    description: &str,
) -> Signed<rtk_proto::Card> {
    Signed::sign(
        rtk_proto::Card {
            subject: rtk_proto::CardSubject::Space(space),
            version: 1,
            name: name.into(),
            description: description.into(),
            capabilities: Vec::new(),
            accepted_operations: vec!["ask".into()],
            join_mode: Some(rtk_proto::JoinMode::RequestToJoin),
            admission_key: Some(rtk_crypto::X25519Public::from_bytes([5; 32])),
            label: Some(rtk_types::ConfidentialityLabel::OpenSealed),
            label_history: "open-sealed since listing".into(),
            owner: id.principal,
            egress: Some(rtk_proto::EgressSummary::default()),
            availability: None,
            gateway: None,
            handle: None,
            issued_at: now(),
        },
        &id.key,
    )
    .unwrap()
}

/// Create a private space owned by the client's principal; its ID.
pub async fn create_space(client: &mut Client) -> SpaceId {
    let space = SpaceId::from_bytes(random16());
    let policy = SpacePolicy::new_private(client.id.principal);
    let reply = client
        .call(&SpaceCreate {
            space,
            epoch: 0,
            policy,
            retention: None,
        })
        .await;
    open_or_refusal::<SpaceCreated>(&reply).unwrap();
    space
}

/// The owner adds `members` with a commit at `epoch`; the commit's sequence number.
pub async fn add_members(
    owner: &mut Client,
    space: SpaceId,
    epoch: u64,
    members: &[&Identity],
) -> u64 {
    let commit = commit(&owner.id, space, epoch, Generation(1), members, &[]);
    let reply = owner.call(&commit).await;
    let accepted = open_or_refusal::<SendAccepted>(&reply).unwrap();
    accepted.annotation.statement.seq.0
}

/// An existing admitted leaf explicitly upgrades; an unrelated or forged permission grants
/// no access. This takes the same public path maintenance uses for legacy memberships.
pub async fn upgrade_journal(
    client: &mut Client,
    identity: &Identity,
    space: SpaceId,
    sequencer: rtk_proto::BrokerId,
) -> Signed<rtk_broker::identity_admission::AdmissionReceipt> {
    let permission = Signed::sign(
        rtk_broker::identity_admission::JournalPermission {
            home: None,
            principal: identity.principal,
            org: identity.credential.statement.org,
            device: identity.device,
            space,
            sequencer,
            expires: now().saturating_add(rtk_types::DurationMs::from_hours(1)),
            consent: None,
        },
        &identity.key,
    )
    .unwrap();
    let ack: rtk_broker::wire::IdentityMembershipAccepted = open_or_refusal(
        &client
            .call(&rtk_broker::wire::IdentityMembership { permission })
            .await,
    )
    .unwrap();
    ack.receipt
}

/// Send a text message at `epoch`; its acceptance.
pub async fn send_text(
    client: &mut Client,
    space: SpaceId,
    epoch: u64,
    body: &[u8],
) -> SendAccepted {
    let message = message(&client.id, space, epoch, &Spec::text(), body);
    let reply = client.call(&message).await;
    open_or_refusal::<SendAccepted>(&reply).unwrap()
}

pub async fn feed_page(
    client: &mut Client,
    key: &rtk_crypto::VerifyingKey,
    space: SpaceId,
) -> rtk_broker::burn_feed::Page {
    use rtk_broker::burn_feed::{Page, Query};
    let mut nonce = [0; 32];
    rtk_crypto::rand_core::RngCore::fill_bytes(&mut OsRng, &mut nonce);
    let query = Query {
        witnessed: None,
        space,
        after: 0,
        nonce,
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "burn.sync".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query, &client.id.key).unwrap()).unwrap(),
    });
    let response = client.call_frame(frame).await;
    let page: Signed<Page> = rtk_codec::from_slice(&response.body).unwrap();
    page.verify(key).unwrap();
    page.statement
}

pub async fn delete_message(
    owner: &mut Client,
    sent: &SendAccepted,
) -> rtk_broker::wire::AuthorityAck {
    use rtk_broker::wire::BurnSubmit;
    let target = sent.annotation.statement.message_ref();
    let burn = BurnSubmit {
        request: Signed::sign(
            rtk_proto::BurnRequest {
                target,
                requester: owner.id.device,
                requested_at: now(),
            },
            &owner.id.key,
        )
        .unwrap(),
    };
    open_or_refusal(&owner.call(&burn).await).unwrap()
}

/// Subscribe the client to `space` after `after`.
pub async fn resume(client: &mut Client, space: SpaceId, after: u64) {
    let reply = client
        .call(&SessionResume {
            cursors: vec![Cursor {
                space,
                after: Seq(after),
            }],
        })
        .await;
    open_or_refusal::<Accepted>(&reply).unwrap();
}

/// Deletion and secret notices as a member receives them, by their own position.
pub async fn notices(
    env: &Env,
    broker: &TestBroker,
    reader: &Identity,
    space: SpaceId,
    through: u64,
) -> std::collections::BTreeMap<u64, rtk_proto::DeliveryAnnotation> {
    let mut client = Client::connect(broker.addr, &env.ca, reader).await;
    resume(&mut client, space, 0).await;
    let mut found = std::collections::BTreeMap::new();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let wait = if found.contains_key(&through) {
            left.min(QUIET)
        } else {
            left
        };
        let Some(frame) = client.next(wait).await else {
            break;
        };
        if let Some(item) = Item::from_frame(&frame)
            && matches!(&item, Item::Notice(said) if matches!(said.notice, rtk_broker::wire::Notice::Burn(_) | rtk_broker::wire::Notice::SecretRevoked(_)))
        {
            let annotation = item.annotation().verify(&broker.key).unwrap();
            let first = found
                .entry(annotation.seq.0)
                .or_insert_with(|| annotation.clone());
            assert!(first.same_item(annotation), "{first:?} and {annotation:?}");
        }
    }
    client.close().await;
    assert!(found.contains_key(&through), "{found:?}");
    found
}

/// End a secret of `space` that the broker has not heard of before.
pub fn end_secret(space: SpaceId) -> rtk_broker::wire::RevokeSubmit {
    rtk_broker::wire::RevokeSubmit {
        id: rtk_proto::RevocationId::from_bytes(random16()),
        target: rtk_proto::RevocationTarget::Secret {
            space,
            handle: rtk_types::SecretHandleId::from_bytes(random16()),
        },
        compromised_since: None,
        requested_at: now(),
    }
}

/// A space created by `owner` with `members` added at epoch 0 (so it is at epoch 1), every
/// client subscribed from the start and drained through the commit. Returns the space and the
/// commit's sequence number.
pub async fn space_with(owner: &mut Client, members: &mut [&mut Client]) -> (SpaceId, u64) {
    let space = create_space(owner).await;
    let ids: Vec<Identity> = members.iter().map(|client| client.id.clone()).collect();
    let refs: Vec<&Identity> = ids.iter().collect();
    let added = add_members(owner, space, 0, &refs).await;
    resume(owner, space, 0).await;
    let owned = items_through(owner, added, WAIT).await;
    assert_eq!(owned.last().map(Item::seq), Some(added));
    for member in members.iter_mut() {
        resume(member, space, 0).await;
        let got = items_through(member, added, WAIT).await;
        assert!(
            matches!(got.as_slice(), [Item::Welcome(_)]),
            "an added member's first item is its Welcome: {got:?}"
        );
    }
    (space, added)
}

/// Wait until somebody reached `pause`, which blocks a thread of the runtime there. That may be the
/// thread that would have watched the timers and sockets next. So this waits without either, on the
/// test's own thread, and then wakes another one to watch them.
pub async fn paused(pause: &rtk_env::failpoints::Pause) {
    let deadline = std::time::Instant::now() + WAIT;
    while !pause.entered() {
        assert!(std::time::Instant::now() < deadline, "nobody paused");
        std::thread::sleep(Duration::from_millis(5));
    }
    tokio::spawn(async {}).await.unwrap();
}

// ---------------------------------------------------------------------------------------------
// HTTPS client
// ---------------------------------------------------------------------------------------------

type Sender = hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>;

/// A response: status, headers and body.
pub struct Reply {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}

/// The HTTPS bindings: hello and prove on one connection, then proof-carrying requests.
pub struct Https {
    addr: SocketAddr,
    pub local_address: Option<std::net::Ipv4Addr>,
    config: Arc<rustls::ClientConfig>,
    pub session: Option<SessionId>,
    session_key: SigningKey,
    /// A browser's origin, sent on every request; the proof then carries no exporter.
    pub origin: Option<&'static str>,
}

impl Https {
    pub fn new(addr: SocketAddr, ca: &TestCa) -> Self {
        Self {
            addr,
            local_address: None,
            config: Arc::new(ca.client_config()),
            session: None,
            session_key: SigningKey::generate(&mut OsRng, KeyClass::Session),
            origin: None,
        }
    }

    /// The same client, as a browser page at `origin`.
    pub fn browser(mut self, origin: &'static str) -> Self {
        self.origin = Some(origin);
        self
    }

    fn with_origin<'a>(&self, headers: &[(&'a str, String)]) -> Vec<(&'a str, String)> {
        let mut all = headers.to_vec();
        if let Some(origin) = self.origin {
            all.push(("origin", origin.to_owned()));
            all.push(("rtk-browser-notice", "host-trusting".to_owned()));
        }
        all
    }

    async fn connection(&self) -> (Sender, [u8; 32]) {
        let tcp = if let Some(local) = self.local_address {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind((local, 0).into()).unwrap();
            socket.connect(self.addr).await.unwrap()
        } else {
            TcpStream::connect(self.addr).await.unwrap()
        };
        let tls = tokio_rustls::TlsConnector::from(self.config.clone())
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .unwrap();
        let bound = exporter(&tls);
        let (sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls))
                .await
                .unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        (sender, bound)
    }

    /// One request on a new connection.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        headers: &[(&str, String)],
    ) -> Reply {
        let (mut sender, _) = self.connection().await;
        let headers = self.with_origin(headers);
        send(&mut sender, method, path, body, &headers).await
    }

    /// Establish a session: hello and prove travel on one connection, whose exporter the proof
    /// binds.
    pub async fn establish(&mut self, id: &Identity) -> Result<SessionId, Outcome> {
        let (mut sender, bound) = self.connection().await;
        let origin = self.with_origin(&[]);
        let hello = ClientHello {
            device: id.device,
            session_key: self.session_key.verifying_key(),
            nonce: rtk_crypto::sha256(&random16()),
            offer: offer(),
        };
        let reply = send(
            &mut sender,
            "POST",
            "/v1/session/hello",
            Frame::wrap(1, &hello).unwrap().encode().unwrap(),
            &origin,
        )
        .await;
        if reply.status == 403 {
            return Err(Outcome::PolicyDenied);
        }
        let frame = Frame::decode(&reply.body, rtk_proto::MAX_FRAME_LEN).unwrap();
        let challenge: Signed<BrokerChallenge> = open_or_refusal(&frame)?;
        let proof = SessionProof {
            device: id.device,
            session: challenge.statement.session,
            session_key: self.session_key.verifying_key(),
            transcript: rtk_proto::transcript(&hello, &challenge).unwrap(),
            tls_exporter: self.origin.is_none().then_some(bound),
            expires: FAR,
        };
        let prove = SessionProve {
            proof: Signed::sign(proof, &id.key).unwrap(),
            certificate: id.certificate.clone(),
            credential: id.credential.clone(),
            authority: None,
            home: None,
        };
        let reply = send(
            &mut sender,
            "POST",
            "/v1/session/prove",
            Frame::wrap(2, &prove).unwrap().encode().unwrap(),
            &origin,
        )
        .await;
        if reply.status == 403 {
            return Err(Outcome::PolicyDenied);
        }
        let frame = Frame::decode(&reply.body, rtk_proto::MAX_FRAME_LEN).unwrap();
        let ready: SessionReady = open_or_refusal(&frame)?;
        self.session = Some(ready.session);
        Ok(ready.session)
    }

    /// A proof naming `session` but signed with this client's session key.
    pub fn proof_for(
        &self,
        session: SessionId,
        method: &str,
        path: &str,
        body: &[u8],
        at: Timestamp,
        nonce: [u8; 16],
    ) -> String {
        let proof = HttpRequestProof {
            session,
            method: method.into(),
            path: path.into(),
            body_hash: rtk_crypto::sha256(body),
            timestamp: at,
            nonce,
        };
        let signed = Signed::sign(proof, &self.session_key).unwrap();
        data_encoding::BASE64URL_NOPAD.encode(&rtk_codec::to_vec(&signed).unwrap())
    }

    /// The `rtk-proof` header value for a request.
    pub fn proof(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        at: Timestamp,
        nonce: [u8; 16],
    ) -> String {
        let proof = HttpRequestProof {
            session: self.session.expect("an established session"),
            method: method.into(),
            path: path.into(),
            body_hash: rtk_crypto::sha256(body),
            timestamp: at,
            nonce,
        };
        let signed = Signed::sign(proof, &self.session_key).unwrap();
        data_encoding::BASE64URL_NOPAD.encode(&rtk_codec::to_vec(&signed).unwrap())
    }

    /// A proof-carrying request.
    pub async fn authed(&self, method: &str, path: &str, body: Vec<u8>) -> Reply {
        let proof = self.proof(method, path, &body, now(), random16());
        self.request(method, path, body, &[(rtk_broker::PROOF_HEADER, proof)])
            .await
    }

    /// POST frames to `/v1/frames`; the response frames.
    pub async fn frames(&self, frames: Vec<Frame>) -> Vec<Frame> {
        let reply = self
            .authed("POST", "/v1/frames", rtk_codec::to_vec(&frames).unwrap())
            .await;
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        rtk_codec::from_slice::<Vec<Frame>>(&reply.body).unwrap()
    }

    /// One long-poll.
    pub async fn poll(&self, wait_ms: u64) -> Vec<Frame> {
        let reply = self
            .authed("GET", &format!("/v1/poll?wait_ms={wait_ms}"), Vec::new())
            .await;
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        rtk_codec::from_slice::<Vec<Frame>>(&reply.body).unwrap()
    }

    /// Open the server-sent event stream; its frames arrive on the returned channel.
    pub async fn events(&self) -> tokio::sync::mpsc::Receiver<Frame> {
        let (mut sender, _) = self.connection().await;
        let proof = self.proof("GET", "/v1/events", &[], now(), random16());
        let request = http::Request::builder()
            .method("GET")
            .uri("/v1/events")
            .header("host", "localhost")
            .header(rtk_broker::PROOF_HEADER, proof)
            .body(http_body_util::Full::new(bytes::Bytes::new()))
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/event-stream"
        );
        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        let mut body = response.into_body();
        tokio::spawn(async move {
            let _sender = sender;
            let mut buffer = String::new();
            while let Some(Ok(frame)) = http_body_util::BodyExt::frame(&mut body).await {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                buffer.push_str(&String::from_utf8_lossy(&data));
                while let Some(end) = buffer.find("\n\n") {
                    let event: String = buffer.drain(..end + 2).collect();
                    if let Some(payload) = event.strip_prefix("data: ") {
                        let bytes = data_encoding::BASE64URL_NOPAD
                            .decode(payload.trim().as_bytes())
                            .unwrap();
                        let frame = Frame::decode(&bytes, rtk_proto::MAX_FRAME_LEN).unwrap();
                        if tx.send(frame).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        rx
    }
}

async fn send(
    sender: &mut Sender,
    method: &str,
    path: &str,
    body: Vec<u8>,
    headers: &[(&str, String)],
) -> Reply {
    let mut builder = http::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost");
    for (name, value) in headers {
        builder = builder.header(*name, value.as_str());
    }
    let request = builder
        .body(http_body_util::Full::new(bytes::Bytes::from(body)))
        .unwrap();
    // A keep-alive connection takes the next request only once it has finished the last.
    sender.ready().await.unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

// ---------------------------------------------------------------------------------------------
// Broker processes
// ---------------------------------------------------------------------------------------------

/// Write a broker configuration (and the files it names) into `state`, over this world's
/// stores; `extra` is appended verbatim. Returns the configuration's path.
pub fn write_config(env: &Env, state: &Path, extra: &str) -> PathBuf {
    write_config_for(env, state, &Stores::main(env), &[&env.org.anchor], extra)
}

/// One `endpoint.feeds` exchange: the verified snapshot, or the refusal.
pub async fn feeds(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    spaces: &[SpaceId],
    cursors: &[rtk_broker::endpoint_feeds::FeedCursor],
) -> Result<rtk_broker::endpoint_feeds::FeedSnapshot, Outcome> {
    feeds_with(client, broker, spaces, cursors, None).await
}

/// [`feeds`] as a custodian asks it (§7.11): with the space's signed grants and every control after
/// them and `control_after`.
pub async fn feeds_with(
    client: &mut Client,
    broker: &rtk_crypto::VerifyingKey,
    spaces: &[SpaceId],
    cursors: &[rtk_broker::endpoint_feeds::FeedCursor],
    control_after: Option<rtk_types::Seq>,
) -> Result<rtk_broker::endpoint_feeds::FeedSnapshot, Outcome> {
    let query = rtk_broker::endpoint_feeds::FeedQuery {
        control_after,
        nonce: [random16(), random16()].concat().try_into().unwrap(),
        device: client.id.device,
        spaces: spaces.to_vec(),
        cursors: cursors.to_vec(),
    };
    let frame = client.corr_frame(Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "endpoint.feeds".into(),
        corr: 0,
        body: rtk_codec::to_vec(&Signed::sign(query.clone(), &client.id.key).unwrap()).unwrap(),
    });
    let reply = client.call_frame(frame).await;
    let Ok(signed) =
        rtk_codec::from_slice::<Signed<rtk_broker::endpoint_feeds::FeedSnapshot>>(&reply.body)
    else {
        return Err(refused(&reply));
    };
    signed.verify(broker).unwrap();
    let snapshot = signed.statement;
    assert_eq!(
        (
            snapshot.nonce,
            snapshot.device,
            &snapshot.spaces,
            &snapshot.after
        ),
        (query.nonce, query.device, &query.spaces, &query.cursors),
        "the snapshot answers exactly this query"
    );
    Ok(snapshot)
}

/// [`write_config`] for a broker over `stores` trusting `anchors`.
pub fn write_config_for(
    env: &Env,
    state: &Path,
    stores: &Stores,
    anchors: &[&TrustAnchor],
    extra: &str,
) -> PathBuf {
    broker_directory(state);
    if extra.contains("[lease]") && !state.join("cluster.seed").exists() {
        private_file(&state.join("cluster.seed"), &env.seed);
    }
    std::fs::write(state.join("cert.pem"), env.cert.cert_pem()).unwrap();
    private_file(&state.join("key.pem"), env.cert.key_pem().as_bytes());
    std::fs::write(state.join("ca.pem"), env.ca.cert_pem()).unwrap();
    let mut files = Vec::new();
    for (i, anchor) in anchors.iter().enumerate() {
        let name = if i == 0 {
            "org.rce".to_owned()
        } else {
            format!("org-{i}.rce")
        };
        std::fs::write(state.join(&name), rtk_codec::to_vec(anchor).unwrap()).unwrap();
        files.push(format!("\"{name}\""));
    }
    let anchors = files.join(", ");
    let stores = match env.backend {
        Backend::Sqlite => {
            let dir = env.dir.path().to_string_lossy().replace('\\', "/");
            format!(
                "[store]\nbackend = \"sqlite\"\npath = \"{dir}/{}\"\n\
                 [journal.authority]\nbackend = \"sqlite\"\npath = \"{dir}/{}\"\n\
                 [journal.evidence]\nbackend = \"sqlite\"\npath = \"{dir}/{}\"\n",
                stores.primary, stores.authority, stores.evidence
            )
        }
        Backend::Postgres => {
            let pg = env.pg.as_ref().unwrap();
            format!(
                "[store]\nbackend = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\n\
                 [journal.authority]\nbackend = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\n\
                 [journal.evidence]\nbackend = \"postgres\"\nconninfo = \"{}\"\nca = \"ca.pem\"\n",
                pg.conninfo(&stores.primary),
                pg.conninfo(&stores.authority),
                pg.conninfo(&stores.evidence)
            )
        }
    };
    let bootstrap_kt = std::fs::read_dir(state)
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.starts_with("kt-bootstrap-")
                .then(|| format!("\"{name}\""))
        })
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\ntls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n\
         [state]\ndir = \"{state}\"\nbootstrap_kt = [{bootstrap_kt}]\n\
         {stores}\
         [trust]\nanchors = [{anchors}]\n\
         [operator]\noperator = \"Example Operator\"\njurisdiction = \"EU\"\n\
         client_ip_retention = \"7 days\"\nsession_log_retention = \"7 days\"\n\
         audit_log_retention = \"1 year\"\ndelivery_record_retention = \"30 days\"\n\
         link_webhook_log_retention = \"30 days\"\njoin_request_retention = \"14 days\"\n\
         call_metadata_retention = \"7 days\"\nat_rest_encryption = \"LUKS2\"\n\
         backup_retention_days = 30\nlegal_demand_policy = \"published\"\n\
         transparency_report_cadence = \"yearly\"\n\
         [limits]\ncompute_threads = 2\n\
        {extra}\n",
        state = state.to_string_lossy().replace('\\', "/"),
    );
    let path = state.join("broker.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// A broker process.
pub struct Process {
    pub child: tokio::process::Child,
    pub addr: SocketAddr,
    pub mode: String,
    /// The lines it printed after its listening line (evidence gaps).
    pub lines: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Process {
    /// Start `rtk-broker` on `config` (without core dumps, since some runs crash on purpose)
    /// and wait for its listening line.
    pub async fn spawn(config: &Path, failpoints: Option<&str>, restore: bool) -> Process {
        let binary = option_env!("CARGO_BIN_EXE_rtk-broker")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker"));
        let mut command = tokio::process::Command::from(rtk_testkit::crash_command(binary));
        command
            .arg("--parent-stdin")
            .stdin(std::process::Stdio::piped());
        if restore {
            command.arg("--restore");
        }
        command
            .arg(config)
            .env("RUST_LOG", "warn")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .kill_on_drop(true);
        match failpoints {
            Some(spec) => command.env("RTK_FAILPOINTS", spec),
            None => command.env_remove("RTK_FAILPOINTS"),
        };
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut reader = tokio::io::BufReader::new(stdout);
        let (addr, mode) = tokio::time::timeout(Duration::from_secs(120), async {
            use tokio::io::AsyncBufReadExt;
            loop {
                let mut line = String::new();
                let read = reader.read_line(&mut line).await.unwrap();
                assert_ne!(read, 0, "the broker exited before listening");
                if let Some(rest) = line.trim().strip_prefix("rtk-broker listening on ") {
                    let (addr, mode) = rest.split_once(" mode ").unwrap();
                    return (addr.parse::<SocketAddr>().unwrap(), mode.to_owned());
                }
            }
        })
        .await
        .expect("the broker listens within the wait");
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let collected = lines.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let mut line = String::new();
            while reader.read_line(&mut line).await.is_ok_and(|n| n > 0) {
                collected.lock().unwrap().push(line.trim().to_owned());
                line.clear();
            }
        });
        Process {
            child,
            addr,
            mode,
            lines,
        }
    }

    /// Run `rtk-broker` on `config` expecting it to refuse to start: its exit status and
    /// everything it wrote to standard error.
    pub async fn refused(config: &Path) -> (std::process::ExitStatus, String) {
        Self::refused_with(config, None).await
    }
    /// The same with `failpoints`.
    pub async fn refused_with(
        config: &Path,
        failpoints: Option<&str>,
    ) -> (std::process::ExitStatus, String) {
        let output = tokio::time::timeout(
            Duration::from_secs(120),
            tokio::process::Command::new(
                option_env!("CARGO_BIN_EXE_rtk-broker")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| rtk_testkit::bin_path("rtk-broker", "rtk-broker")),
            )
            .arg(config)
            .env("RUST_LOG", "warn")
            .env("RTK_FAILPOINTS", failpoints.unwrap_or_default())
            .kill_on_drop(true)
            .output(),
        )
        .await
        .expect("the broker exits within the wait")
        .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !stdout.contains("rtk-broker listening"),
            "the broker must not serve: {stdout}"
        );
        (
            output.status,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// Wait for the process to exit; its status.
    pub async fn exit(&mut self) -> std::process::ExitStatus {
        tokio::time::timeout(WAIT, self.child.wait())
            .await
            .expect("the broker exits within the wait")
            .unwrap()
    }

    /// Ask the supervised process for an orderly shutdown.
    pub async fn stop(mut self) {
        drop(self.child.stdin.take());
        let status = self.exit().await;
        assert!(status.success(), "orderly shutdown: {status:?}");
    }

    pub fn kill(&mut self) {
        self.child.start_kill().unwrap();
    }

    #[cfg(unix)]
    /// Send a signal by its `kill -s` name.
    pub fn signal(&self, name: &str) {
        let pid = self.child.id().expect("the broker is running");
        let status = std::process::Command::new("kill")
            .args(["-s", name, &pid.to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -s {name} {pid}");
    }
}

/// A signed directory card used by public-surface scenarios.
pub fn principal_card(
    id: &Identity,
    version: u64,
    tier: rtk_types::WakeTier,
    name: &str,
) -> Signed<rtk_proto::Card> {
    Signed::sign(
        rtk_proto::Card {
            subject: rtk_proto::CardSubject::Principal(id.principal),
            version,
            name: name.into(),
            description: "an agent".into(),
            capabilities: Vec::new(),
            accepted_operations: vec!["review".into()],
            join_mode: None,
            admission_key: None,
            label: Some(rtk_types::ConfidentialityLabel::Sealed),
            label_history: String::new(),
            owner: id.principal,
            egress: Some(rtk_proto::EgressSummary::default()),
            availability: Some(rtk_proto::CardAvailability {
                wake_tier: Some(tier),
                declared_enforcement: None,
                declared_reach: None,
            }),
            gateway: None,
            handle: None,
            issued_at: now(),
        },
        &id.key,
    )
    .unwrap()
}

/// Opt in all rules in this deliberately public fixture projection.
pub fn consent_filter(
    id: &Identity,
    broker: rtk_proto::BrokerId,
    manifest: rtk_proto::ConsentManifest,
) -> rtk_proto::BrokerConsentFilter {
    rtk_policy::BrokerConsentFilter::issue(
        &manifest,
        &manifest
            .rules
            .iter()
            .map(rtk_policy::RuleRef::from_rule)
            .collect(),
        &rtk_policy::CapabilityIssuer::from_bytes(&rtk_crypto::sha256(&random16())),
        now(),
        data_encoding::HEXLOWER.encode(broker.as_bytes()),
        id.key.verifying_key().to_bytes(),
        None,
        &mut rtk_crypto::OsRng,
    )
    .unwrap()
    .to_wire()
}

/// Snapshot just the stopped primary. Keep both journals live across rollback (§19).
pub async fn older_primary(env: &Env) -> Stores {
    snapshot_primary(env, "before_decision").await
}

pub async fn snapshot_primary(env: &Env, name: &str) -> Stores {
    let main = Stores::main(env);
    Stores {
        primary: snapshot_store(env, &main.primary, name).await,
        ..main
    }
}

/// Copy one store of a stopped broker; what the copy is called in [`Stores`].
pub async fn snapshot_store(env: &Env, store: &str, name: &str) -> String {
    if let Some(pg) = &env.pg {
        pg.execute(
            "postgres",
            &format!("CREATE DATABASE {name} TEMPLATE \"{store}\""),
        )
        .await;
        name.into()
    } else {
        let backup = format!("{name}.db");
        rusqlite::Connection::open(env.path(store))
            .unwrap()
            .execute("VACUUM INTO ?1", [env.path(&backup).to_str().unwrap()])
            .unwrap();
        backup
    }
}

/// The owner's signed change of `space` to `policy`, keeping messages as `retention` says.
pub fn envelope_frame(
    owner: &Identity,
    space: SpaceId,
    policy: rtk_broker::SpacePolicy,
    retention: rtk_types::RetentionClass,
) -> Frame {
    let change = rtk_broker::retention_policy::Change {
        through: None,
        policy: rtk_broker::wire::PolicyChange { space, policy },
        retention,
    };
    Frame {
        cap: rtk_proto::caps::SIGNATURE_BINDING.parse().unwrap(),
        op: "retention.policy".into(),
        corr: 901,
        body: rtk_codec::to_vec(&Signed::sign(change, &owner.key).unwrap()).unwrap(),
    }
}

pub async fn upload_file(a: &mut Client, space: rtk_types::SpaceId) -> [u8; 32] {
    upload_ciphertext(a, space).await.ciphertext_hash
}

pub async fn upload_ciphertext(
    a: &mut Client,
    space: rtk_types::SpaceId,
) -> rtk_crypto::SealedAttachment {
    let (chunks, file) =
        rtk_crypto::seal_attachment(&mut rtk_crypto::OsRng, b"timed file").unwrap();
    let blob = file.ciphertext_hash;
    open_or_refusal::<rtk_broker::wire::Accepted>(
        &a.call(&rtk_broker::blob::BlobPut {
            cards: None,
            space,
            blob,
            index: 0,
            chunk: chunks[0].clone(),
        })
        .await,
    )
    .unwrap();
    open_or_refusal::<rtk_broker::wire::Accepted>(
        &a.call(&rtk_broker::blob::BlobSeal {
            space,
            blob,
            chunks: 1,
        })
        .await,
    )
    .unwrap();
    file
}

pub async fn attach(
    client: &mut Client,
    send: &mut rtk_proto::SendMessage,
    files: &[([u8; 32], Option<rtk_types::Timestamp>)],
    at: rtk_types::Timestamp,
) -> rtk_proto::files::SequencerKey {
    use rtk_proto::files::{FileEnd, FileUse};
    let opening = rtk_crypto::FileOpening::generate(&mut rtk_crypto::OsRng);
    let uses = files
        .iter()
        .map(|&(ciphertext_hash, end)| FileUse {
            ciphertext_hash,
            end: end.map_or(FileEnd::Message, FileEnd::At),
        })
        .collect::<Vec<_>>();
    let mut h = send.header.statement.clone();
    h.file_commitment = Some(rtk_proto::files::commitment(&opening, &uses).unwrap());
    let header = Signed::sign(h, &client.id.key).unwrap();
    let epoch = u64::from_be_bytes(send.mls[21..29].try_into().unwrap());
    *send = message_with(
        header,
        send.header.statement.space,
        epoch,
        &mls_payload(&send.mls),
    );
    declare(client, send, &opening, &uses, at).await
}

/// Seal the files of the signed message `send` to the sequencer's current key, again if it must be.
pub async fn declare(
    client: &mut Client,
    send: &mut rtk_proto::SendMessage,
    opening: &rtk_crypto::FileOpening,
    uses: &[rtk_proto::files::FileUse],
    at: rtk_types::Timestamp,
) -> rtk_proto::files::SequencerKey {
    let space = send.header.statement.space;
    let published = open_or_refusal::<rtk_broker::wire::Accepted>(
        &client
            .call(&rtk_broker::sequencer_key::KeyRequest { space })
            .await,
    )
    .unwrap();
    let key: Signed<rtk_proto::files::SequencerKey> =
        rtk_codec::from_slice(&published.data.unwrap()).unwrap();
    send.file_instruction = Some(
        rtk_proto::files::FileInstruction::seal(
            &key.statement,
            &send.header,
            &send.mls,
            opening,
            uses,
            at,
            &client.id.key,
        )
        .unwrap(),
    );
    key.statement
}

pub async fn read_for(
    client: &mut Client,
    message: rtk_types::MessageRef,
    blob: [u8; 32],
) -> rtk_broker::sequencer_key::FileRead {
    let space = message.space;
    let reply = open_or_refusal::<rtk_broker::wire::Accepted>(
        &client
            .call(&rtk_broker::sequencer_key::KeyRequest { space })
            .await,
    )
    .unwrap();
    let key: Signed<rtk_proto::files::SequencerKey> =
        rtk_codec::from_slice(&reply.data.unwrap()).unwrap();
    rtk_broker::sequencer_key::FileRead::seal(
        key.statement,
        client.id.device,
        message,
        rtk_broker::blob::BlobGet {
            space,
            blob,
            index: 0,
        },
    )
    .unwrap()
}
