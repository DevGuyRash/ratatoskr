#![allow(dead_code)]
//! Shared integration-test fixtures: a test PKI (org root, identity authority, broker and
//! release keys), endpoints enrolled through the client side of enrollment, and the in-test
//! broker.

pub mod blobs;
pub mod broker;
pub mod consent;
pub mod kt;
pub mod pg;
pub mod process;
pub mod raw;
pub mod recovery;
pub mod release;
pub mod withheld;

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use rtk_crypto::{ComputePool, KeyClass, MemoryKeyStore, SeededRng, SigningKey};
use rtk_env::{Clock, SystemClock};
use rtk_identity::{
    EnrollmentMode, EnrollmentTicket, IdentityAuthorityKeyCertificate, OrgRoot, TicketIssuer,
};
use rtk_mls::{ApprovedProfiles, ProfileRegistry, SuiteApproval};
use rtk_net::tls::{ClientTls, TrustRoots};
use rtk_net::{
    Dns, Error as NetError, ErrorKind as NetErrorKind, InternalDestination, Network, NetworkPolicy,
    Origin, Protocol,
};
use rtk_policy::{OperationDescriptor, OperationRegistry, Right, SpaceTemplate, TemplateDocument};
use rtk_proto::{
    ConsentAction, ConsentDecision, ConsentManifest, ConsentRule, ConsentScope, ConsentSubject,
    FeedHead, KtTreeHead, PrincipalCredential, PrincipalKind, Signed,
};
use rtk_sdk::{
    AuthorityFeeds, BrokerClient, ChainEntry, Endpoint, EndpointConfig, Identity, JoinDecision,
    PrincipalFacts, SpaceKind, TrustAnchors,
};
use rtk_store::{EndpointStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::{
    ClientClass, DeviceId, DurationMs, E3Stance, EffectClass, Generation, KeyCustody, OpClass,
    OrgId, PrincipalId, SpaceId, Timestamp,
};

pub use broker::TestBroker;

pub type SqliteBroker = TestBroker<SqlitePrimaryStore, SqliteJournalStore>;

/// The domain the test org's handles end in.
pub const HANDLE_DOMAIN: &str = "test.example";

// Only the enrollment's device number is fixed for the collision case.
// The keys and all subsequent draws still come from independent streams.
struct DeviceNumbers(Option<[u8; 16]>, SeededRng);

impl rtk_crypto::rand_core::CryptoRng for DeviceNumbers {}
impl rtk_crypto::rand_core::RngCore for DeviceNumbers {
    fn next_u32(&mut self) -> u32 {
        self.1.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.1.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.1.fill_bytes(dest);
        if dest.len() == 16
            && let Some(number) = self.0.take()
        {
            dest.copy_from_slice(&number);
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rtk_crypto::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

/// The trust roots of one test deployment.
pub struct Pki {
    list_number: std::sync::atomic::AtomicU64,
    pub same_number: Option<[u8; 16]>,
    pub kt_trust: rtk_sdk::KtTrust,
    kt_log: Arc<std::sync::Mutex<kt::Log>>,
    /// Roots of other orgs this deployment's endpoints pin (§18.1).
    pub peers: Vec<OrgRoot>,
    pub org: OrgId,
    pub root: SigningKey,
    pub authority: SigningKey,
    pub authority_cert: IdentityAuthorityKeyCertificate,
    pub broker: SigningKey,
    pub release: SigningKey,
    pub profiles: Signed<ProfileRegistry>,
    pub clock: Arc<dyn Clock>,
    pub pool: Arc<ComputePool>,
    /// By how many days the clock of a device enrolled now runs ahead when it dates its first
    /// certificate, the one document of an enrollment nobody can make again.
    pub certified_ahead: std::sync::atomic::AtomicU64,
    /// Whether a newly enrolled device runs code served by its host (§3.4).
    pub host_serves_code: std::sync::atomic::AtomicBool,
}

impl Pki {
    /// The org's declaration of `endpoint`'s device: controllers apart from its agents, which run
    /// at `enforcement`.
    pub async fn posture(
        &self,
        endpoint: &Endpoint,
        generation: u64,
        enforcement: rtk_types::EnforcementClass,
    ) -> Signed<rtk_sdk::MemberPosture> {
        let identity = endpoint.identity().await.unwrap();
        let controllers = identity
            .credential
            .statement
            .controller_set
            .as_ref()
            .unwrap()
            .keys()
            .iter()
            .map(|key| rtk_sdk::ControllerLocation {
                key: key.clone(),
                separation: rtk_types::ControllerSeparation::Cc1,
                on_agent_host: false,
            })
            .collect();
        Signed::sign(
            rtk_sdk::MemberPosture {
                principal: identity.credential.statement.principal_id,
                device: endpoint.device(),
                generation: Generation(generation),
                at: self.now(),
                expires: identity.credential.statement.expiry,
                declaration: rtk_policy::MemberDeclaration {
                    enforcement,
                    controller_separation: rtk_types::ControllerSeparation::Cc1,
                    ..Default::default()
                },
                controllers,
                issued: None,
            },
            &self.root,
        )
        .unwrap()
    }
    pub async fn install_posture(&self, endpoint: &Endpoint) {
        let posture = self
            .posture(endpoint, 1, rtk_types::EnforcementClass::X0)
            .await;
        endpoint.record_posture(posture).await.unwrap();
    }
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self::for_org(clock, OrgId::from_bytes([7; 16]), 4242)
    }

    /// Another org with a broker of its own, whose devices are in the same KT log. Each of the
    /// two pins the other's root.
    pub fn peer_org(&mut self, seed: u64) -> Self {
        let mut peer = Self::for_org(
            self.clock.clone(),
            OrgId::from_bytes([seed as u8; 16]),
            seed,
        );
        peer.kt_log = self.kt_log.clone();
        peer.peers = vec![OrgRoot::new(self.org, self.root.verifying_key())];
        self.peers
            .push(OrgRoot::new(peer.org, peer.root.verifying_key()));
        peer
    }

    /// Another org with a broker and a log of its own. The two know nothing of each other until an
    /// administrator says so ([`partners`]). Their logs have the same name and key, as two brokers'
    /// may, and say different things.
    pub fn separate_org(&self, seed: u64) -> Self {
        Self::for_org(
            self.clock.clone(),
            OrgId::from_bytes([seed as u8; 16]),
            seed,
        )
    }

    /// The connection file of this org's operator, whose broker listens at `address`.
    pub fn connection(
        &self,
        address: std::net::SocketAddr,
        ca: Vec<u8>,
    ) -> rtk_sdk::provision::Connection {
        rtk_sdk::provision::Connection {
            broker: rtk_sdk::provision::RemoteBrokerProvision {
                server_rotations: Vec::new(),
                endpoint: format!("wss://{address}/v1/ws"),
                ca,
                broker: self.broker.verifying_key(),
                anchor: rtk_broker::TrustAnchor {
                    org: self.org,
                    root: self.root.verifying_key(),
                    authorities: vec![self.authority_cert.clone()],
                    namespace: None,
                    probationary: false,
                    generation: 0,
                    signers: Some(self.signers()),
                },
                addresses: vec![address.ip()],
                behind_proxy: false,
            },
            kt: self.kt_trust.clone(),
            witness_routes: Default::default(),
        }
    }

    /// The list of partner orgs an administrator of this org signs.
    pub fn partners(
        &self,
        partners: Vec<rtk_sdk::provision::Connection>,
    ) -> Signed<rtk_sdk::PartnerList> {
        let list = rtk_sdk::PartnerList {
            issued_at: Timestamp::from_millis(
                self.list_number
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            ),
            org: self.org,
            partners,
        };
        Signed::sign(list, &self.root).unwrap()
    }

    fn for_org(clock: Arc<dyn Clock>, org: OrgId, seed: u64) -> Self {
        let mut rng = SeededRng::from_u64(seed);
        let root = SigningKey::generate(&mut rng, KeyClass::OrgRoot);
        let authority = SigningKey::generate(&mut rng, KeyClass::IdentityAuthority);
        let now = clock.now();
        let authority_cert = IdentityAuthorityKeyCertificate::sign(
            org,
            authority.verifying_key(),
            Timestamp::from_millis(now.as_millis() - 3_600_000),
            now.saturating_add(DurationMs::from_days(30)),
            &root,
        )
        .unwrap();
        let broker = SigningKey::generate(&mut rng, KeyClass::Broker);
        let release = SigningKey::generate(&mut rng, KeyClass::ReleaseSigner);
        let profiles = Signed::sign(
            ProfileRegistry {
                generation: Generation(1),
                suites: vec![SuiteApproval {
                    suite: 1,
                    published_specification: "RFC 9420".into(),
                    independent_interop: "test fixture attestation".into(),
                    review_record: "test-only release attestation; not production approval".into(),
                }],
            },
            &release,
        )
        .unwrap();
        let pool = Arc::new(
            ComputePool::new(
                NonZeroUsize::new(4).unwrap(),
                NonZeroUsize::new(512).unwrap(),
            )
            .unwrap(),
        );
        Pki {
            same_number: None,
            list_number: Default::default(),
            kt_trust: kt::trust(),
            kt_log: Arc::new(std::sync::Mutex::new(kt::Log::new())),
            peers: Vec::new(),
            org,
            root,
            authority,
            authority_cert,
            broker,
            release,
            profiles,
            clock,
            pool,
            certified_ahead: std::sync::atomic::AtomicU64::new(0),
            host_serves_code: Default::default(),
        }
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// Who has to agree before this org's root changes hands.
    pub fn signers(&self) -> rtk_identity::OrgSigners {
        rtk_identity::OrgSigners::new(vec![self.authority.verifying_key()], 1).unwrap()
    }

    pub fn trust(&self) -> TrustAnchors {
        // The org's domain is pinned under its root, so a handle `name@test.example` resolves to
        // a principal of this org and of no other (F4).
        let mut org = OrgRoot::new(self.org, self.root.verifying_key())
            .pinned(0, Some(self.signers()))
            .unwrap();
        org.pin_namespace(
            &Signed::sign(
                rtk_identity::OrgNamespace {
                    org: self.org,
                    domain: HANDLE_DOMAIN.into(),
                    root_generation: 0,
                },
                &self.root,
            )
            .unwrap(),
        )
        .unwrap();
        TrustAnchors {
            kt: self.kt_trust.clone(),
            org_roots: std::iter::once(org).chain(self.peers.clone()).collect(),
            broker: self.broker.verifying_key(),
            release_signers: vec![self.release.verifying_key()],
        }
    }

    pub fn approved(&self) -> ApprovedProfiles {
        ApprovedProfiles::verify(
            std::slice::from_ref(&self.profiles),
            &[self.release.verifying_key()],
            1,
            None,
        )
        .unwrap()
    }

    pub fn template(&self, template: SpaceTemplate) -> TemplateDocument {
        TemplateDocument::builtin(template)
            .sign(&self.release)
            .unwrap()
    }

    /// An unlisted, sealed group that people are invited to, and that need not be
    /// host-confidential.
    pub fn unlisted(&self) -> TemplateDocument {
        let mut document = TemplateDocument::builtin(SpaceTemplate::Team);
        document.policy.discoverability = rtk_types::Discoverability::Unlisted;
        document.policy.history_none = false;
        document.policy.expansion_hold = false;
        document.policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
        document.sign(&self.release).unwrap()
    }

    pub fn config(&self, keystore: Arc<MemoryKeyStore>, seed: u64) -> EndpointConfig {
        EndpointConfig {
            keystore,
            clock: self.clock.clone(),
            rng: Box::new(DeviceNumbers(self.same_number, SeededRng::from_u64(seed))),
            pool: self.pool.clone(),
            profiles: self.approved(),
            trust: self.trust(),
            operations: operations(),
            wake: rtk_sdk::WakeLimits::default(),
        }
    }

    /// KT inclusion evidence for a device at a head witnessed now by two independent
    /// operators (§4.3 check (b)).
    pub fn kt(&self, certificate: rtk_proto::DeviceCertificate) -> rtk_sdk::KtProof {
        self.kt_log.lock().unwrap().record(certificate, self.now())
    }
    /// KT inclusion evidence of `entry`, as its principal's identity authority would publish it.
    pub fn kt_entry(&self, entry: rtk_kt::KtEntry) -> rtk_sdk::KtProof {
        self.kt_log.lock().unwrap().record_entry(entry, self.now())
    }
    /// [`kt_entry`](Self::kt_entry), as its witnesses signed it at `at`.
    pub fn kt_entry_at(&self, entry: rtk_kt::KtEntry, at: Timestamp) -> rtk_sdk::KtProof {
        self.kt_log.lock().unwrap().record_entry(entry, at)
    }
    /// What the log says of `principal` now, freshly witnessed. Nothing is written to it.
    pub fn kt_current(&self, principal: PrincipalId) -> rtk_sdk::KtProof {
        self.kt_log.lock().unwrap().current(principal, self.now())
    }
    pub fn kt_with_attributes(
        &self,
        certificate: rtk_proto::DeviceCertificate,
        attributes: Vec<rtk_kt::KtAttribute>,
    ) -> rtk_sdk::KtProof {
        self.kt_log
            .lock()
            .unwrap()
            .record_with_attributes(certificate, attributes, self.now())
    }

    /// KT inclusion evidence that `handle` names `certificate`'s principal, at a head witnessed
    /// now: what a member holds of a peer whose handle it can resolve (§13.9).
    pub fn kt_handle(
        &self,
        certificate: rtk_proto::DeviceCertificate,
        handle: &str,
    ) -> rtk_sdk::KtProof {
        self.kt_log
            .lock()
            .unwrap()
            .record_handle(certificate, handle, self.now())
    }

    /// `handle` is the name of `certificate`'s principal from now on, or with `Retired` no longer. The
    /// proof shows the principal's own entry, which says so.
    pub fn kt_named(
        &self,
        certificate: rtk_proto::DeviceCertificate,
        handle: &str,
        status: rtk_kt::HandleStatus,
    ) -> rtk_sdk::KtProof {
        let binding = rtk_kt::HandleBinding {
            handle: handle.into(),
            principal: certificate.principal,
            status,
            kt_position: 1,
            forward_until: None,
        };
        let named = vec![rtk_kt::KtAttribute::Handle(binding)];
        self.kt_with_attributes(certificate, named)
    }
    /// What this log answers over HTTPS to a request for `path` with `body`, as a broker serves it.
    pub fn kt_answers(&self) -> impl Fn(&str, &[u8]) -> (u16, Vec<u8>) + Send + Sync + 'static {
        let (log, clock) = (self.kt_log.clone(), self.clock.clone());
        move |path, body| {
            let (log, now) = (log.lock().unwrap(), clock.now());
            if path != rtk_sdk::KT_LOOKUP_PATH {
                return (200, log.checkpoint(now).as_bytes().to_vec());
            }
            let Ok(rtk_kt::LookupIdentifier::Principal(asked)) = rtk_codec::from_slice(body) else {
                return (404, Vec::new());
            };
            match log.find(asked, now) {
                Some(proof) => (200, rtk_codec::to_vec(&proof.lookup).unwrap()),
                None => (404, Vec::new()),
            }
        }
    }

    pub fn kt_consistency(&self, old: &rtk_kt::LogHead) -> Vec<u8> {
        self.kt_log.lock().unwrap().consistency(old)
    }

    /// [`feeds`](Self::feeds) for an endpoint that reads KT from the log itself.
    pub fn feeds_without_kt(&self, position: u64) -> Signed<AuthorityFeeds> {
        let mut feeds = self.feeds(position).statement;
        feeds.kt_at = None;
        feeds.kt_head = None;
        Signed::sign(feeds, &self.broker).unwrap()
    }

    /// Fresh authority feed heads, as the broker would serve them.
    pub fn feeds(&self, position: u64) -> Signed<AuthorityFeeds> {
        Self::feeds_at(&self.broker, self.now(), position)
    }
    /// The same, for whoever serves them beside the deployment.
    pub fn feeds_at(broker: &SigningKey, now: Timestamp, position: u64) -> Signed<AuthorityFeeds> {
        Signed::sign(
            AuthorityFeeds {
                kt_at: Some(now),
                revocation_head: Some((
                    FeedHead {
                        position,
                        hash: [position as u8; 32],
                    },
                    now,
                )),
                revoked_tokens: Vec::new(),
                tombstones: Vec::new(),
                burn_head: Some((
                    FeedHead {
                        position,
                        hash: [position as u8; 32],
                    },
                    now,
                )),
                kt_head: Some(KtTreeHead {
                    tree_size: position,
                    root_hash: [position as u8; 32],
                }),
            },
            broker,
        )
        .unwrap()
    }

    /// The broker-signed head of a space's burn feed with no burns, confirming it complete
    /// through `through` now (§8.5).
    pub fn burn_head(
        &self,
        space: SpaceId,
        through: rtk_types::Seq,
    ) -> Signed<rtk_retention::feed::BurnFeedHead> {
        let genesis = rtk_proto::JournalHead::genesis(rtk_proto::Scope::Space(space));
        Signed::sign(
            rtk_retention::feed::BurnFeedHead {
                space,
                journal: FeedHead {
                    position: genesis.position,
                    hash: genesis.hash.0,
                },
                through,
                at: self.now(),
            },
            &self.broker,
        )
        .unwrap()
    }

    /// A global burn of `message` authorized by its author's signed burn request, as the burn
    /// feed carries it: the broker-signed tombstone in authority feeds at `position`.
    pub async fn global_burn<P, J>(
        &self,
        broker: &TestBroker<P, J>,
        author: &Member,
        message: rtk_types::MessageRef,
        position: u64,
    ) -> Signed<AuthorityFeeds>
    where
        P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Send + Sync + 'static,
        J: rtk_store::JournalStore + Send + Sync + 'static,
    {
        let request = author.endpoint.request_burn(message).await.unwrap();
        let header = broker
            .log(message.space)
            .await
            .into_iter()
            .find(|deliver| deliver.annotation.statement.seq == message.seq)
            .expect("sequenced")
            .header;
        let tombstone = Signed::sign(
            rtk_proto::Tombstone {
                seq: message.seq,
                signed_header: header,
                burn_authorization: rtk_proto::BurnAuthorization::Explicit(request),
                time: self.now(),
            },
            &self.broker,
        )
        .unwrap();
        let mut feeds = self.feeds(position);
        feeds.statement.tombstones = vec![tombstone];
        Signed::sign(feeds.statement, &self.broker).unwrap()
    }

    pub fn sqlite_broker(&self) -> SqliteBroker {
        TestBroker::new(
            self.broker.clone(),
            SqlitePrimaryStore::in_memory().unwrap(),
            SqliteJournalStore::in_memory().unwrap(),
            self.clock.clone(),
            self.pool.clone(),
        )
    }
}

/// An E2 extension operation: an external system that keeps idempotency keys durably for
/// 30 days and answers lookups by key.
pub const CHARGE_E2: &str = "billing.charge";
/// An E3 extension operation with the default `at-most-once` stance.
pub const NOTIFY_E3: &str = "pager.notify";
/// An E3 extension operation whose repeats are harmless: `at-least-once`.
pub const PING_E3: &str = "pager.ping";
/// An E2 extension operation whose registry entry requires a named approval.
pub const DEPLOY_E2: &str = "deploy.release";
/// An E2 extension operation whose registry entry requires a human decision (a ceremony).
pub const PAYOUT_E2: &str = "treasury.payout";

/// The deployment's operation registry: the core operations plus the test deployment's
/// declared extension operations.
pub fn operations() -> OperationRegistry {
    let mut registry = OperationRegistry::core();
    let mut charge = OperationDescriptor::new(
        CHARGE_E2,
        "billing.charge/1",
        [Right::new(CHARGE_E2).unwrap()],
        OpClass::Act,
        EffectClass::E2,
        E3Stance::AtMostOnce,
        false,
        false,
    )
    .unwrap();
    charge.external_retention_window = Some(DurationMs::from_days(30));
    registry.register(charge).unwrap();
    registry
        .register(
            OperationDescriptor::new(
                NOTIFY_E3,
                "rtk.scalar.u64/1",
                [Right::new(NOTIFY_E3).unwrap()],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtMostOnce,
                false,
                false,
            )
            .unwrap(),
        )
        .unwrap();
    registry
        .register(
            OperationDescriptor::new(
                PING_E3,
                "pager.ping/1",
                [Right::new(PING_E3).unwrap()],
                OpClass::Act,
                EffectClass::E3,
                E3Stance::AtLeastOnce,
                false,
                false,
            )
            .unwrap(),
        )
        .unwrap();
    for (op, schema, ceremony) in [
        (DEPLOY_E2, "deploy.release/1", false),
        (PAYOUT_E2, "rtk.scalar.u64/1", true),
    ] {
        let mut descriptor = OperationDescriptor::new(
            op,
            schema,
            [Right::new(op).unwrap()],
            OpClass::Act,
            EffectClass::E2,
            E3Stance::AtMostOnce,
            true,
            ceremony,
        )
        .unwrap();
        descriptor.external_retention_window = Some(DurationMs::from_days(30));
        registry.register(descriptor).unwrap();
    }
    registry
}

/// One enrolled endpoint.
pub struct Member {
    pub endpoint: Endpoint,
    pub principal: PrincipalId,
    pub device: DeviceId,
    pub facts: PrincipalFacts,
    pub keystore: Arc<MemoryKeyStore>,
    pub dir: tempfile::TempDir,
    /// The endpoint database file in use.
    pub db: std::path::PathBuf,
    pub seed: u64,
}

/// A device that has its keys and belongs to nobody yet.
pub struct NewDevice {
    pub endpoint: Endpoint,
    pub keystore: Arc<MemoryKeyStore>,
    dir: tempfile::TempDir,
    db: std::path::PathBuf,
    seed: u64,
}

impl NewDevice {
    pub async fn create(pki: &Pki, seed: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let keystore = Arc::new(MemoryKeyStore::new());
        let db = dir.path().join("endpoint.db");
        let store = EndpointStore::open(&db).unwrap();
        let endpoint = Endpoint::create(store, pki.config(keystore.clone(), seed))
            .await
            .unwrap();
        Self {
            endpoint,
            keystore,
            dir,
            db,
            seed,
        }
    }

    /// Make it a device of the principal `facts` are of, by the `certificate` that `signer` signed.
    pub async fn install(
        self,
        pki: &Pki,
        facts: PrincipalFacts,
        certificate: Signed<rtk_proto::DeviceCertificate>,
        signer: rtk_crypto::VerifyingKey,
    ) -> Member {
        let endpoint = self.endpoint;
        let principal = certificate.statement.principal;
        endpoint.record_principal(facts.clone()).await.unwrap();
        endpoint
            .install_identity(Identity {
                certificate,
                certificate_signer: signer,
                credential: facts.credential.clone(),
                authority: pki.authority_cert.clone(),
            })
            .await
            .unwrap();
        pki.install_posture(&endpoint).await;
        configure_default_consent(pki, &endpoint, principal).await;
        endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
        let device = endpoint.device();
        Member {
            endpoint,
            principal,
            device,
            facts,
            keystore: self.keystore,
            dir: self.dir,
            db: self.db,
            seed: self.seed,
        }
    }
}

enum EnrollmentOrigin {
    Legacy,
    New,
    Reissued,
}

impl Member {
    /// Create a device and run the client side of enrollment: the device generates its key,
    /// proves possession for a single-use ticket, self-signs its first-device certificate, and
    /// installs the credential the identity authority issued.
    pub async fn enroll(pki: &Pki, seed: u64, kind: PrincipalKind) -> Member {
        Self::enroll_with_feeds(pki, seed, kind, pki.feeds(1)).await
    }

    /// As [`Member::enroll`], with one more rule in its first consent manifest.
    pub async fn enroll_with_rule(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        rule: ConsentRule,
    ) -> Member {
        let (feeds, custody) = (pki.feeds(1), KeyCustody::PrincipalHeld);
        let member = Self::enroll_undecided(pki, seed, kind, feeds, custody, false).await;
        configure_first_consent(pki, &member.endpoint, member.principal, Some(rule)).await;
        member
    }

    /// As [`Member::enroll`], with the authority feeds this endpoint starts from.
    pub async fn enroll_with_feeds(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        feeds: Signed<AuthorityFeeds>,
    ) -> Member {
        Self::enroll_with_custody(pki, seed, kind, feeds, KeyCustody::PrincipalHeld).await
    }

    pub async fn enroll_with_custody(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        feeds: Signed<AuthorityFeeds>,
        custody: KeyCustody,
    ) -> Member {
        Self::enroll_mode(pki, seed, kind, feeds, custody, false).await
    }
    pub async fn enroll_org_managed(pki: &Pki, seed: u64) -> Member {
        Self::enroll_mode(
            pki,
            seed,
            PrincipalKind::Agent,
            pki.feeds(1),
            KeyCustody::PrincipalHeld,
            true,
        )
        .await
    }
    pub(crate) async fn enroll_mode(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        feeds: Signed<AuthorityFeeds>,
        custody: KeyCustody,
        org_managed: bool,
    ) -> Member {
        let member = Self::enroll_undecided(pki, seed, kind, feeds, custody, org_managed).await;
        configure_default_consent(pki, &member.endpoint, member.principal).await;
        member
    }

    /// As [`Member::enroll_mode`], with no consent manifest and no operator's lists: what a
    /// daemon finds after enrollment.
    pub async fn enroll_undecided(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        feeds: Signed<AuthorityFeeds>,
        custody: KeyCustody,
        org_managed: bool,
    ) -> Member {
        Self::enroll_identity(
            pki,
            seed,
            kind,
            feeds,
            custody,
            org_managed,
            EnrollmentOrigin::New,
        )
        .await
    }

    /// Reproduce a stored signature made before IDs were derived from the home.
    pub async fn legacy_human(pki: &Pki, seed: u64) -> Member {
        Self::enroll_identity(
            pki,
            seed,
            PrincipalKind::Human,
            pki.feeds(1),
            KeyCustody::PrincipalHeld,
            false,
            EnrollmentOrigin::Legacy,
        )
        .await
    }

    pub async fn reissued(pki: &Pki, seed: u64) -> Member {
        let member = Self::enroll_identity(
            pki,
            seed,
            PrincipalKind::Human,
            pki.feeds(1),
            KeyCustody::PrincipalHeld,
            false,
            EnrollmentOrigin::Reissued,
        )
        .await;
        configure_default_consent(pki, &member.endpoint, member.principal).await;
        member
    }

    async fn enroll_identity(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        feeds: Signed<AuthorityFeeds>,
        custody: KeyCustody,
        org_managed: bool,
        origin: EnrollmentOrigin,
    ) -> Member {
        let mut member =
            Self::unpublished(pki, seed, kind, custody, org_managed, None, origin).await;
        let endpoint = &member.endpoint;
        let certificate = endpoint.identity().await.unwrap().certificate.statement;
        member.facts.kt.push(pki.kt(certificate));
        endpoint
            .record_principal(member.facts.clone())
            .await
            .unwrap();
        pki.install_posture(endpoint).await;
        endpoint.apply_feeds(feeds).await.unwrap();
        member
    }

    /// Stop before publishing the first device, so a test with a running log can pin it
    /// at creation and obtain the first proof from that log.
    pub async fn enroll_unpublished(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        custody: KeyCustody,
        org_managed: bool,
        kt: Option<rtk_sdk::KtTrust>,
    ) -> Member {
        Self::unpublished(
            pki,
            seed,
            kind,
            custody,
            org_managed,
            kt,
            EnrollmentOrigin::New,
        )
        .await
    }

    async fn unpublished(
        pki: &Pki,
        seed: u64,
        kind: PrincipalKind,
        custody: KeyCustody,
        org_managed: bool,
        kt: Option<rtk_sdk::KtTrust>,
        origin: EnrollmentOrigin,
    ) -> Member {
        let dir = tempfile::tempdir().unwrap();
        let keystore = Arc::new(MemoryKeyStore::new());
        let db = dir.path().join("endpoint.db");
        let store = EndpointStore::open(&db).unwrap();
        let mut config = pki.config(keystore.clone(), seed);
        if let Some(kt) = kt {
            config.trust.kt = kt;
        }
        let endpoint = Endpoint::create(store, config).await.unwrap();
        let now = pki.now();
        let mut rng = SeededRng::from_u64(seed ^ 0xA5A5);
        let (mut ticket, token) = EnrollmentTicket::issue_default(
            TicketIssuer::Org(pki.org),
            pki.org,
            None,
            if org_managed {
                EnrollmentMode::OrgManaged
            } else {
                EnrollmentMode::AgentTicket
            },
            now,
            &mut rng,
        )
        .unwrap();
        let proof = endpoint.enrollment_proof(&ticket, &token).unwrap();
        let claim = ticket.redeem(&token, &proof, now).unwrap();
        let served = &pki.host_serves_code;
        let class = if served.load(std::sync::atomic::Ordering::Relaxed) {
            ClientClass::HostTrusting
        } else {
            ClientClass::Native
        };
        let nonce = rand16(&mut rng);
        let home_bound = !matches!(origin, EnrollmentOrigin::Legacy);
        let principal = if home_bound {
            PrincipalCredential::id_for_home(pki.org, nonce)
        } else {
            PrincipalId::from_bytes(nonce)
        };
        let mut template = ticket
            .certificate_template(&claim, principal, class, custody, now, Some(claim.device))
            .unwrap();
        template.issued_at = template.issued_at.saturating_add(DurationMs::from_days(
            pki.certified_ahead
                .load(std::sync::atomic::Ordering::Relaxed),
        ));
        let certificate = if org_managed {
            Signed::sign(template, &pki.authority).unwrap()
        } else {
            endpoint.certify_device(template).await.unwrap()
        };
        let certificate_signer = if org_managed {
            pki.authority.verifying_key()
        } else {
            endpoint.device_key()
        };
        let credential = Signed::sign(
            PrincipalCredential {
                agent_of: None,
                may_add_agents: false,
                recovery_receipts: Vec::new(),
                external_roles: Vec::new(),
                enrollment_passkey: None,
                reissued: matches!(origin, EnrollmentOrigin::Reissued),
                home_nonce: home_bound.then_some(nonce),
                principal_id: principal,
                kind,
                org: pki.org,
                handle: None,
                controller_set: Some(controllers(principal)),
                objection_windows: Default::default(),
                issued_at: Timestamp::from_millis(now.as_millis() - 1_000),
                expiry: now.saturating_add(DurationMs::from_days(30)),
            },
            &pki.authority,
        )
        .unwrap();
        endpoint
            .install_identity(Identity {
                certificate,
                certificate_signer,
                credential,
                authority: pki.authority_cert.clone(),
            })
            .await
            .unwrap();
        let facts = endpoint.identity_facts(principal).await.unwrap();
        let device = endpoint.device();
        Member {
            endpoint,
            principal,
            device,
            facts,
            keystore,
            dir,
            db,
            seed,
        }
    }

    /// Link another device to this member's principal (§4.3 device linking): this device
    /// certifies the new device's key, the principal's chain grows by that certificate with its
    /// KT evidence, and the new device installs the principal's credential. The caller records
    /// the grown facts (`self.facts` afterwards) at every other member.
    pub async fn link_device(&mut self, pki: &Pki, seed: u64) -> Member {
        use rtk_proto::{Admitter, DeviceCertificate};
        let made = NewDevice::create(pki, seed).await;
        let certificate = rtk_proto::Signed::sign(
            DeviceCertificate {
                device: made.endpoint.device(),
                principal: self.principal,
                device_key: made.endpoint.device_key(),
                client_class: ClientClass::Native,
                key_custody: KeyCustody::PrincipalHeld,
                admitted_by: Admitter::Device(self.device),
                issued_at: self.endpoint.now(),
            },
            &rtk_crypto::KeyStore::signing_key(&*self.keystore, rtk_sdk::DEVICE_KEY)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let mut facts = self.facts.clone();
        facts.chain.push(ChainEntry {
            proof: rtk_identity::DeviceProof::direct(
                &certificate,
                &rtk_crypto::KeyStore::signing_key(&*made.keystore, rtk_sdk::DEVICE_KEY)
                    .unwrap()
                    .unwrap(),
            )
            .unwrap(),
            certificate: certificate.clone(),
            signer: self.endpoint.device_key(),
        });
        facts.kt.push(pki.kt(certificate.statement.clone()));
        let device = made
            .install(pki, facts, certificate, self.endpoint.device_key())
            .await;
        self.facts = device.facts.clone();
        self.endpoint
            .record_principal(self.facts.clone())
            .await
            .unwrap();
        device
    }

    /// Reopen this member's endpoint from its database and key store (a restart). Each run of
    /// the process draws a fresh random stream, as `OsRng` does.
    pub async fn reopen(&mut self, pki: &Pki) {
        self.reopen_with_wake(pki, rtk_sdk::WakeLimits::default())
            .await;
    }

    pub async fn reopen_with_wake(&mut self, pki: &Pki, wake: rtk_sdk::WakeLimits) {
        self.seed += 1000;
        let mut config = pki.config(self.keystore.clone(), self.seed);
        config.wake = wake;
        self.reopen_with_config(pki, config).await;
    }

    pub async fn reopen_with_config(&mut self, pki: &Pki, config: EndpointConfig) {
        let mut recorded = self.endpoint.device_state().await.unwrap().statement;
        let store = EndpointStore::open(&self.db).unwrap();
        self.endpoint = Endpoint::open(store, config).await.unwrap();
        // The broker answers for every space the reopened copy asks about. One that is missing in
        // the later record is one this device was removed from, by a commit it had read.
        for (space, epoch) in self.endpoint.device_state().await.unwrap().statement.epochs {
            if recorded.epochs.iter().all(|(known, _)| *known != space) {
                recorded.epochs.push((space, epoch + 1));
            }
        }
        let challenge = self.endpoint.startup_challenge().await.unwrap();
        let evidence = Signed::sign(
            rtk_sdk::StartupEvidence {
                device: recorded.device,
                nonce: challenge.nonce,
                generation: recorded.generation,
                at: pki.now(),
                epochs: recorded
                    .epochs
                    .into_iter()
                    .map(|(space, epoch)| rtk_sdk::EpochObservation {
                        space,
                        epoch,
                        queued_handshakes: 0,
                    })
                    .collect(),
            },
            &pki.broker,
        )
        .unwrap();
        self.endpoint
            .synchronize_startup(evidence, Vec::new())
            .await
            .unwrap();
    }
}

impl Member {
    pub async fn withdraw_manifest(&self, pki: &Pki) {
        let withdrawal = rtk_policy::CapabilityWithdrawal {
            capability: "consent.manifest".parse().unwrap(),
            withdrawn_at: pki.now(),
            reason: "retired locally".into(),
        };
        self.endpoint
            .withdraw_capability(rtk_proto::Signed::sign(withdrawal, &pki.release).unwrap())
            .await
            .unwrap();
    }

    /// Narrow this member's consent manifest (version 1 → 2): the enrollment allowances for
    /// `keep` stay, within their original expiry, and `rules` are added (a deny for a subject,
    /// or an ask that replaces an allowance left out of `keep`).
    pub async fn narrow_consent(&self, pki: &Pki, rules: Vec<ConsentRule>, keep: &[ConsentAction]) {
        let now = pki.now();
        let allow = |action| {
            ConsentRule::new(
                ConsentSubject::Anyone,
                action,
                ConsentDecision::Allow,
                None,
                ConsentScope::Global,
                Some(now.saturating_add(DurationMs::from_days(29))),
                false,
                None,
                None,
            )
            .unwrap()
        };
        let mut all = rules;
        // Allowances these narrowings never touch are kept as they were.
        let untouched = [
            ConsentAction::Secrets,
            ConsentAction::Mention,
            ConsentAction::ReplyNotification,
            ConsentAction::SpacePosture,
            ConsentAction::Derivatives,
        ];
        for action in keep.iter().chain(untouched.iter()) {
            all.push(allow(*action));
        }
        self.endpoint
            .configure_consent(
                Some(ConsentManifest {
                    principal: self.principal,
                    version: 2,
                    base_version: Some(1),
                    rules: all,
                    issued_at: now,
                }),
                None,
            )
            .await
            .unwrap();
    }

    /// A copy of the endpoint database as it is on disk (a disk snapshot or backup).
    pub fn snapshot(&self) -> Vec<u8> {
        std::fs::read(&self.db).unwrap()
    }

    /// A snapshot of the endpoint database together with a copy of its key store as it is now
    /// (a whole-machine snapshot: the key store's counter goes back with the database).
    pub fn snapshot_with_keystore(&self) -> (Vec<u8>, Arc<MemoryKeyStore>) {
        use rtk_crypto::KeyStore;
        let copy = MemoryKeyStore::new();
        for name in [rtk_sdk::DEVICE_KEY] {
            if let Some(key) = self.keystore.signing_key(name).unwrap() {
                copy.put_signing_key(name, &key).unwrap();
            }
        }
        if let Some(key) = self.keystore.agreement_key(rtk_sdk::WRAP_KEY).unwrap() {
            copy.put_agreement_key(rtk_sdk::WRAP_KEY, &key).unwrap();
        }
        while copy.state_counter() < self.keystore.state_counter() {
            copy.advance_state_counter().unwrap();
        }
        (self.snapshot(), Arc::new(copy))
    }

    /// Restore a whole-machine snapshot: the database and the key store go back together.
    pub async fn restore_with_keystore(
        &mut self,
        pki: &Pki,
        snapshot: &[u8],
        keystore: Arc<MemoryKeyStore>,
    ) {
        self.keystore = keystore;
        self.restore(pki, snapshot).await;
    }

    /// Restore a disk snapshot under the same key store (whose monotonic counter moved on) and
    /// start the endpoint from it.
    pub async fn restore(&mut self, pki: &Pki, snapshot: &[u8]) {
        // Each restore has a file of its own: the endpoint still runs on the last one.
        let restored = (0..)
            .map(|n| {
                self.dir
                    .path()
                    .join(format!("restored-{}-{n}.db", self.seed))
            })
            .find(|path| !path.exists())
            .unwrap();
        std::fs::write(&restored, snapshot).unwrap();
        self.db = restored;
        self.reopen(pki).await;
    }
}

/// The enrollment consent manifest: everyone is allowed every inbound action for 30 days, and an
/// agent's operator policy names its own org.
pub async fn configure_default_consent(pki: &Pki, endpoint: &Endpoint, principal: PrincipalId) {
    configure_first_consent(pki, endpoint, principal, None).await;
}

async fn configure_first_consent(
    pki: &Pki,
    endpoint: &Endpoint,
    principal: PrincipalId,
    extra: Option<ConsentRule>,
) {
    let now = pki.now();
    let expires = now.saturating_add(DurationMs::from_days(30));
    let mut rules = default_rules(expires, ConsentDecision::Allow);
    rules.extend(extra);
    endpoint
        .configure_consent(
            Some(ConsentManifest {
                principal,
                version: 1,
                base_version: None,
                rules,
                issued_at: now,
            }),
            Some(rtk_policy::AgentConsentPolicy {
                own_org: Some(pki.org),
                operation_allow_list: if endpoint
                    .identity()
                    .await
                    .unwrap()
                    .credential
                    .statement
                    .kind
                    == PrincipalKind::Agent
                {
                    operations()
                        .descriptors()
                        .map(|op| op.op_name.clone())
                        .collect()
                } else {
                    Default::default()
                },
                ..Default::default()
            }),
        )
        .await
        .unwrap();
}

/// The rules a test member starts with, and `secrets` for the secrets sent to it.
fn default_rules(expires: Timestamp, secrets: ConsentDecision) -> Vec<ConsentRule> {
    [
        (ConsentAction::Contact, ConsentDecision::Allow),
        (ConsentAction::Admission, ConsentDecision::Allow),
        (ConsentAction::Dispatch, ConsentDecision::Allow),
        (ConsentAction::Wake, ConsentDecision::Allow),
        (ConsentAction::Secrets, secrets),
        (ConsentAction::Mention, ConsentDecision::Allow),
        (ConsentAction::ReplyNotification, ConsentDecision::Allow),
        (ConsentAction::SpacePosture, ConsentDecision::Allow),
        (ConsentAction::Derivatives, ConsentDecision::Allow),
    ]
    .map(|(action, decision)| {
        ConsentRule::new(
            ConsentSubject::Anyone,
            action,
            decision,
            None,
            ConsentScope::Global,
            Some(expires),
            false,
            None,
            None,
        )
        .unwrap()
    })
    .into()
}

/// `member` narrows its first consent manifest: it takes no secret sent to it any more.
pub async fn refuse_secrets(pki: &Pki, member: &Member) {
    let now = pki.now();
    // Shorter than what it started with, whenever that was: only a narrowing is its device's own.
    let expires = now.saturating_add(DurationMs::from_days(20));
    member
        .endpoint
        .configure_consent(
            Some(ConsentManifest {
                principal: member.principal,
                version: 2,
                base_version: Some(1),
                rules: default_rules(expires, ConsentDecision::Deny),
                issued_at: now,
            }),
            None,
        )
        .await
        .unwrap();
}

fn rand16(rng: &mut SeededRng) -> [u8; 16] {
    use rtk_crypto::rand_core::RngCore;
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    bytes
}

/// Turn `agent`, just enrolled, into one that `human`'s device admitted (§4.2), and whose first
/// device certified the returned one and was then removed by it.
pub async fn sponsor(pki: &Pki, human: &Member, agent: &mut Member, seed: u64) -> Member {
    use rtk_crypto::KeyStore;
    use rtk_proto::{Admitter, DeviceCertificate};
    let key = human.keystore.signing_key(rtk_sdk::DEVICE_KEY).unwrap();
    let first = Signed::sign(
        DeviceCertificate {
            admitted_by: Admitter::Device(human.device),
            ..agent.facts.chain[0].certificate.statement.clone()
        },
        &key.unwrap(),
    )
    .unwrap();
    let signer = human.endpoint.device_key();
    let confirmed = Signed::sign(
        rtk_proto::SponsoredAdmission::new(
            pki.org,
            PrincipalKind::Agent,
            signer,
            pki.now(),
            &first,
        )
        .unwrap(),
        &pki.authority,
    )
    .unwrap();
    let entry = |device: &DeviceCertificate| rtk_kt::KtEntry {
        principal: device.principal,
        devices: vec![device.clone()],
        custodian_keys: Vec::new(),
        credentials: Vec::new(),
        controller_set: None,
        attributes: vec![rtk_kt::KtAttribute::SponsoredAdmission(Box::new(
            confirmed.clone(),
        ))],
    };
    agent.facts.kt = vec![pki.kt_entry(entry(&first.statement))];
    agent.facts.chain = vec![ChainEntry {
        proof: rtk_identity::DeviceProof::Enrollment,
        certificate: first,
        signer,
    }];

    let dir = tempfile::tempdir().unwrap();
    let keystore = Arc::new(MemoryKeyStore::new());
    let db = dir.path().join("endpoint.db");
    let store = EndpointStore::open(&db).unwrap();
    let endpoint = Endpoint::create(store, pki.config(keystore.clone(), seed))
        .await
        .unwrap();
    let device = endpoint.device();
    let second = rtk_proto::Signed::sign(
        DeviceCertificate {
            device,
            device_key: endpoint.device_key(),
            admitted_by: Admitter::Device(agent.device),
            issued_at: pki.now(),
            ..agent.facts.chain[0].certificate.statement.clone()
        },
        &rtk_crypto::KeyStore::signing_key(&*agent.keystore, rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let certificate_signer = agent.endpoint.device_key();
    let mut facts = agent.facts.clone();
    let device_key = keystore.signing_key(rtk_sdk::DEVICE_KEY).unwrap().unwrap();
    facts.chain.push(ChainEntry {
        proof: rtk_identity::DeviceProof::direct(&second, &device_key).unwrap(),
        certificate: second.clone(),
        signer: certificate_signer,
    });
    facts.removals = vec![rtk_sdk::DeviceRemoval {
        after_certificates: 2,
        removal: Signed::sign(
            rtk_identity::DeviceSetRemoval {
                ground: None,
                principal: agent.principal,
                device: agent.device,
                removed_at: pki.now(),
            },
            &device_key,
        )
        .unwrap(),
        signer: device_key.verifying_key(),
        signed_after: None,
    }];
    facts.kt.push(pki.kt_entry(entry(&second.statement)));
    endpoint.record_principal(facts.clone()).await.unwrap();
    endpoint
        .install_identity(Identity {
            certificate: second,
            certificate_signer,
            credential: facts.credential.clone(),
            authority: pki.authority_cert.clone(),
        })
        .await
        .unwrap();
    pki.install_posture(&endpoint).await;
    configure_default_consent(pki, &endpoint, agent.principal).await;
    endpoint.apply_feeds(pki.feeds(1)).await.unwrap();
    Member {
        endpoint,
        principal: agent.principal,
        device,
        facts,
        keystore,
        dir,
        db,
        seed,
    }
}

/// Each member records the other's authenticated identity facts.
pub async fn introduce(a: &Member, b: &Member) {
    a.endpoint.record_principal(b.facts.clone()).await.unwrap();
    b.endpoint.record_principal(a.facts.clone()).await.unwrap();
    a.endpoint
        .record_posture(b.endpoint.posture(b.device).await.unwrap().unwrap())
        .await
        .unwrap();
    b.endpoint
        .record_posture(a.endpoint.posture(a.device).await.unwrap().unwrap())
        .await
        .unwrap();
}

/// The keys of the set [`controllers`] gives `principal`.
pub fn controller_keys(principal: PrincipalId) -> [SigningKey; 2] {
    let mut rng = SeededRng::from_seed(rtk_crypto::sha256(principal.as_bytes()));
    [(); 2].map(|()| SigningKey::generate(&mut rng, KeyClass::Controller))
}

/// The working one of [`controller_keys`].
pub fn controller_key(principal: PrincipalId) -> SigningKey {
    let [working, _] = controller_keys(principal);
    working
}

pub fn controllers(principal: PrincipalId) -> rtk_proto::ControllerSet {
    let keys = controller_keys(principal)
        .map(|key| rtk_proto::KeyMaterial::Ed25519(key.verifying_key()))
        .to_vec();
    rtk_proto::ControllerSet::new(1, keys, 1, 2).unwrap()
}

pub const WAIT: Duration = Duration::from_secs(20);

/// The body of a state anchor, as the endpoint would encode it, whose digest nobody holds. Its sender
/// says that it missed nothing: one that names what it missed contradicts nobody (§7.7).
pub fn false_anchor(epoch: u64) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Anchor {
        epoch: u64,
        digest: [u8; 32],
        missed: Missed,
    }
    #[derive(serde::Serialize)]
    struct Missed {
        named: std::collections::BTreeSet<rtk_types::Seq>,
        more: bool,
    }
    let missed = Missed {
        named: Default::default(),
        more: false,
    };
    let digest = [0; 32];
    rtk_codec::to_vec(&Anchor {
        epoch,
        digest,
        missed,
    })
    .unwrap()
}

/// Stop `client` and wait until its session has ended. The broker takes two living sessions of one
/// device for a copied key and ends both, so nobody connects that device again before.
pub async fn stopped(client: &BrokerClient) {
    let mut status = client.status();
    client.stop().await.unwrap();
    let closed = status.wait_for(|status| matches!(status, rtk_sdk::ClientStatus::Closed));
    tokio::time::timeout(WAIT, closed).await.unwrap().unwrap();
}

pub async fn shared_space(pki: &Pki, creator: &Member) -> SpaceId {
    creator
        .endpoint
        .create_named_space(
            pki.template(SpaceTemplate::Team),
            SpaceKind::Group,
            rtk_sdk::space_management::CreationOptions {
                name: "shared history".into(),
                policy: None,
                confidentiality: rtk_types::Confidentiality::Sealed,
                discoverability: rtk_types::Discoverability::Private,
                default_burn: None,
                retention: None,
                group: rtk_mls::GroupPolicy {
                    history: rtk_mls::HistoryPolicy::ReShare,
                    ..Default::default()
                },
                witness_k: None,
                kt_max_staleness: None,
                verified_within: None,
            },
        )
        .await
        .unwrap()
}

/// Create a direct space from `a` to `b` through the consent-gated join flow and return it once
/// `b` has joined.
pub async fn direct_space(pki: &Pki, a: &Member, a_client: &BrokerClient, b: &Member) -> SpaceId {
    let space = a
        .endpoint
        .create_space(
            pki.template(SpaceTemplate::Direct),
            SpaceKind::Direct { peer: b.principal },
        )
        .await
        .unwrap();
    join(pki, a, a_client, b, space).await;
    space
}

/// Admit `b` into `space` (created by `a`).
pub async fn join(_pki: &Pki, a: &Member, a_client: &BrokerClient, b: &Member, space: SpaceId) {
    let admit = async |offer| a.endpoint.admit(offer).await.unwrap();
    join_by(a, a_client, b, space, admit).await;
}

/// The same while a change of the space by `a` itself may be on its way: until `a` has applied it,
/// it judges nobody by what the change replaces, and has to be asked again.
pub async fn join_beside_a_change(a: &Member, a_client: &BrokerClient, b: &Member, space: SpaceId) {
    let admit = async |offer: rtk_sdk::JoinOffer| {
        let admitted = async {
            loop {
                match a.endpoint.admit(offer.clone()).await {
                    Err(rtk_sdk::SdkError::Outcome(rtk_types::Outcome::CasConflict)) => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    admitted => break admitted.unwrap(),
                }
            }
        };
        tokio::time::timeout(WAIT, admitted).await.unwrap()
    };
    join_by(a, a_client, b, space, admit).await;
}

async fn join_by(
    a: &Member,
    a_client: &BrokerClient,
    b: &Member,
    space: SpaceId,
    admit: impl AsyncFnOnce(rtk_sdk::JoinOffer) -> rtk_sdk::PendingAdmission,
) {
    let invitation = a.endpoint.invite(space, b.principal).await.unwrap();
    let offer = match b.endpoint.consider_invitation(invitation).await.unwrap() {
        JoinDecision::Offer(offer) => *offer,
        // An introduction (no shared space yet) waits for the controller's ceremony.
        JoinDecision::Held { .. } => accept_from_airlock(b, space).await,
        JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
    };
    a.endpoint
        .prepare_introductions(a_client, None, space, b.principal)
        .await
        .unwrap();
    let pending = admit(offer).await;
    a_client.wait_accepted(pending.commit, WAIT).await.unwrap();
    let welcome = a.endpoint.welcome(pending).await.unwrap();
    b.endpoint.accept_welcome(welcome).await.unwrap();
    // The admission is complete when the newcomer holds the space's locator key, which the
    // committer sends it right after the commit.
    eventually(&b.endpoint, || async {
        b.endpoint.create_space_locator(space).await.is_ok()
    })
    .await;
}

/// The member's human confirms on a separate device that the space's audience grew (§4.3), after
/// which what it writes reaches the newcomers. Nothing to do while no confirmation is asked for.
pub async fn confirm_growth(member: &Member, space: SpaceId) {
    let key = rtk_crypto::KeyStore::signing_key(&*member.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    confirm_growth_with_key(member, space, &key).await;
}

pub async fn confirm_growth_with_key(member: &Member, space: SpaceId, key: &SigningKey) {
    let changes = member.endpoint.membership_changes(space).await.unwrap();
    let Some(proposal) = changes.proposal else {
        return;
    };
    let confirmation = Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: proposal.id,
            class: rtk_proto::CeremonyClass::DestinationGrowth,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rtk_proto::rendered_digest(&proposal, &changes.rendered).unwrap(),
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        key,
    )
    .unwrap();
    member
        .endpoint
        .acknowledge_membership(space, Some(confirmation))
        .await
        .unwrap();
}

/// The member's human confirms a pending proposal of theirs, exactly as it is rendered, on a
/// separate device.
pub async fn confirmed(
    member: &Member,
    proposal: rtk_types::ProposalId,
) -> Signed<rtk_proto::CeremonyConfirmation> {
    answered(
        member,
        member,
        proposal,
        rtk_proto::CeremonyDecision::Confirm,
    )
    .await
}

/// What the human behind `member` says to a pending proposal there, signed by their device `by`.
pub async fn answered(
    member: &Member,
    by: &Member,
    proposal: rtk_types::ProposalId,
    decision: rtk_proto::CeremonyDecision,
) -> Signed<rtk_proto::CeremonyConfirmation> {
    let rendered = member.endpoint.proposal(proposal).await.unwrap();
    let key = rtk_crypto::KeyStore::signing_key(&*by.keystore, rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal,
            class: rendered.proposal.class,
            decision,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: by.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap()
}

/// The member's controller accepts what waits in its airlock for `space`, in a ceremony
/// confirmed on a separate device over exactly the rendered proposal.
pub async fn accept_from_airlock(member: &Member, space: SpaceId) -> rtk_sdk::JoinOffer {
    let confirmation = confirm_airlock(member, space).await;
    match member
        .endpoint
        .accept_from_airlock(space, confirmation)
        .await
        .unwrap()
    {
        JoinDecision::Offer(offer) => *offer,
        other => panic!("not accepted: {other:?}"),
    }
}

/// A confirmation of the airlock proposal for `space`, signed on a separate device of the
/// member's principal.
pub async fn confirm_airlock(
    member: &Member,
    space: SpaceId,
) -> Signed<rtk_proto::CeremonyConfirmation> {
    use rtk_crypto::KeyStore;
    let item = member
        .endpoint
        .airlock()
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.space == space)
        .expect("held in the airlock");
    let rendered = member.endpoint.proposal(item.proposal).await.unwrap();
    let key = member
        .keystore
        .signing_key(rtk_sdk::DEVICE_KEY)
        .unwrap()
        .unwrap();
    Signed::sign(
        rtk_proto::CeremonyConfirmation {
            proposal: rendered.proposal.id,
            class: rendered.proposal.class,
            decision: rtk_proto::CeremonyDecision::Confirm,
            rendered: rendered.digest,
            channel: rtk_proto::CeremonyChannel::SeparateDevice,
            device: member.device,
            confirmed_at: member.endpoint.now(),
        },
        &key,
    )
    .unwrap()
}

/// A clock that runs as the system's does, by so many milliseconds off: what another machine takes the
/// time to be. Clones run alike. What it was advanced by has passed, and what it was set by has not.
#[derive(Clone, Default)]
pub struct OffClock(
    Arc<std::sync::atomic::AtomicI64>,
    Arc<std::sync::atomic::AtomicU64>,
);
impl OffClock {
    pub fn new(ms: i64) -> Self {
        let clock = Self::default();
        clock.set(ms);
        clock
    }
    pub fn advance(&self, by: DurationMs) {
        self.0.fetch_add(
            i64::try_from(by.as_millis()).unwrap(),
            std::sync::atomic::Ordering::SeqCst,
        );
        self.1
            .fetch_add(by.as_millis(), std::sync::atomic::Ordering::SeqCst);
    }
    pub fn set(&self, ms: i64) {
        self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
    }
}
impl Clock for OffClock {
    fn now(&self) -> Timestamp {
        let right = rtk_env::SystemClock.now().as_millis();
        let off = self.0.load(std::sync::atomic::Ordering::SeqCst);
        Timestamp::from_millis(right.checked_add_signed(off).unwrap())
    }
    fn uptime(&self) -> rtk_types::Uptime {
        let passed = self.1.load(std::sync::atomic::Ordering::SeqCst);
        rtk_env::SystemClock
            .uptime()
            .later(DurationMs::from_millis(passed))
    }
}

/// A system-clock deployment.
pub fn system_pki() -> Pki {
    Pki::new(Arc::new(SystemClock))
}

/// No name resolution: tests dial loopback IP literals only.
struct NoDns;

impl Dns for NoDns {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<std::net::IpAddr>, NetError>> + Send + 'a>,
    > {
        Box::pin(async { Err(NetError::new(NetErrorKind::Dns)) })
    }
}

/// The outbound network an endpoint uses in tests: `rtk-net`'s policy with the operator's
/// internal-destination grant for `127.0.0.1` on exactly `ports` (HTTPS and WSS), TLS 1.3
/// pinned to the test CA. No bypass of the destination policy.
pub fn loopback_network(ca: &TestCa, clock: Arc<dyn Clock>, ports: &[u16]) -> Network {
    loopback_network_cert(ca.cert_der(), clock, ports)
}

pub fn loopback_network_cert(
    certificate: rustls::pki_types::CertificateDer<'static>,
    clock: Arc<dyn Clock>,
    ports: &[u16],
) -> Network {
    let mut policy = NetworkPolicy::default();
    for port in ports {
        policy.allowed_ports.insert((Protocol::Https, *port));
        policy.allowed_ports.insert((Protocol::Wss, *port));
        for scheme in ["https", "wss"] {
            policy.internal_destinations.push(InternalDestination {
                origin: Origin::parse(&format!("{scheme}://127.0.0.1:{port}")).unwrap(),
                addresses: ["127.0.0.1".parse().unwrap()].into(),
            });
        }
    }
    let tls = ClientTls::new(TrustRoots::Private(vec![certificate]), None, None, clock).unwrap();
    Network::new(policy, Arc::new(NoDns), tls)
}

/// The port of an `https://127.0.0.1:<port>/…` URL.
pub fn port_of(url: &str) -> u16 {
    let rest = url.split("://").nth(1).unwrap();
    let authority = rest.split('/').next().unwrap();
    authority.rsplit(':').next().unwrap().parse().unwrap()
}

// API response completion can precede the final task dropping its executor. Wait for the
// observable ownership condition, then join the test-owned transport driver.
pub async fn close_broker_client(mut client: Arc<BrokerClient>) {
    tokio::time::timeout(WAIT, async move {
        loop {
            match Arc::try_unwrap(client) {
                Ok(client) => {
                    client.close().await;
                    return;
                }
                Err(held) => client = held,
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("API tasks must release the broker client before teardown completes");
}

/// Wait until `predicate` holds for `endpoint`, re-checking on every change.
pub async fn eventually<F, Fut>(endpoint: &Endpoint, mut predicate: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut changes = endpoint.changes();
    tokio::time::timeout(WAIT, async {
        loop {
            if predicate().await {
                return;
            }
            let _ = tokio::time::timeout(Duration::from_millis(100), changes.changed()).await;
        }
    })
    .await
    .expect("condition reached");
}

/// Verify and collect pending outbound submissions from a history-free bundle (§5.1).
pub async fn exported_messages(
    sender: &Member,
    space: rtk_types::SpaceId,
) -> Vec<rtk_proto::SendMessage> {
    let items = exported_items(sender, space).await.into_iter();
    let sent = items.filter_map(|item| match item {
        rtk_proto::BundleItem::SignedOutbound(send) => Some(send.statement),
        _ => None,
    });
    sent.collect()
}

/// What `sender` puts into files of `space` besides what the server has already.
pub async fn exported_items(
    sender: &Member,
    space: rtk_types::SpaceId,
) -> Vec<rtk_proto::BundleItem> {
    let files = sender
        .endpoint
        .export_bundle(space, rtk_types::Seq(u64::MAX), 4 * 1024 * 1024, 128)
        .await
        .unwrap();
    let mut exported = Vec::new();
    for file in files {
        let bundle = rtk_proto::UnverifiedBundle::decode(&file)
            .unwrap()
            .verify(&sender.endpoint.device_key())
            .unwrap();
        exported.extend(bundle.items().iter().cloned());
    }
    exported
}

/// A delegate of `parent` on its own machine that may read, write and ask in `thread` for half an
/// hour from `now`.
pub async fn local_delegate(
    parent: &Endpoint,
    space: SpaceId,
    thread: rtk_types::ThreadId,
    now: Timestamp,
) -> PrincipalId {
    let key = SigningKey::generate(&mut rtk_crypto::OsRng, KeyClass::Session);
    let scope = rtk_sdk::DelegateScope {
        space,
        threads: [thread].into(),
        rights: ["read", "send", "request:root"]
            .map(|right| Right::new(right).unwrap())
            .into(),
        secrets: Default::default(),
        expires: now.saturating_add(DurationMs::from_mins(30)),
    };
    parent
        .create_local_delegate(key.verifying_key(), rtk_types::DelegateClass::D2, scope)
        .await
        .unwrap()
        .principal
}

/// `policy` as `creator` publishes it with a new space: without the wake levels that nobody holds
/// from the start and that the broker's own roles would give (§11.3).
pub fn as_published(
    policy: &rtk_broker::SpacePolicy,
    creator: PrincipalId,
) -> rtk_broker::SpacePolicy {
    let withheld = ["wake:urgent", "wake:interrupt"]
        .map(|right| rtk_policy::Right::new(right).unwrap())
        .into();
    let departure = rtk_broker::policy::Departure {
        withheld,
        ..Default::default()
    };
    policy.with_departures(&[(creator, departure)].into())
}

/// Grant the test member the spend right through a sequenced policy revision.
pub async fn permit_spend(
    member: &Member,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
) {
    let endpoint = &member.endpoint;
    let mut rights = endpoint
        .authority_view(space, member.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(Right::new("spend").unwrap());
    let outbox = endpoint
        .publish_authority(
            space,
            member.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let seq = client.wait_accepted(outbox, WAIT).await.unwrap();
    eventually(endpoint, || async {
        endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
}

/// Declare the member responsible for summaries without granting any extra rights.
pub async fn declare_summarizer(
    owner: &Member,
    client: &rtk_sdk::BrokerClient,
    space: rtk_types::SpaceId,
    member: &Member,
) {
    let write = rtk_sdk::RoleWrite {
        role: "summarizer".into(),
        expected: rtk_types::Generation(0),
        rights: Default::default(),
        constraints: Default::default(),
        holders: [member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "produce summaries".into(),
        stop: Default::default(),
    };
    let id = owner
        .endpoint
        .write_role(space, write, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    let seq = client.wait_accepted(id, WAIT).await.unwrap();
    eventually(&member.endpoint, || async {
        member.endpoint.space_info(space).await.unwrap().cursor >= seq
    })
    .await;
}
