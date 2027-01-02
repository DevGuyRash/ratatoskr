//! A real in-process broker with test-PKI members, shared by the service tests. The broker is
//! the production library (`rtk_broker::BrokerBuilder`), so authority-journal registrations,
//! membership locks and fencing behave as deployed.
#![allow(dead_code)]
use super::{enrollment, sdk};
use rtk_broker::{BrokerBuilder, BrokerKeys, Leases, ProviderPush, TrustAnchor};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, WssConnector};
use rtk_store::{SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::KeyCustody;
use std::sync::Arc;

pub struct Deployment<P = SqlitePrimaryStore, J = SqliteJournalStore> {
    pub pki: sdk::Pki,
    pub broker: rtk_broker::Broker<P, J>,
    pub ca: TestCa,
    pub port: u16,
    /// The one address inside this host the broker may send a webhook to.
    pub hook_port: u16,
    seed: [u8; 32],
    pub dir: tempfile::TempDir,
    /// The spaces the members' clients hear nothing new of for now ([`Holding`]).
    pub held: tokio::sync::watch::Sender<Held>,
}
/// What a client does not hear for now.
#[derive(Clone, Default)]
pub struct Held {
    /// What the broker has sequenced in these spaces.
    pub spaces: Vec<rtk_types::SpaceId>,
    /// Only from the client's own next change of the space's group on.
    pub from_commit: bool,
    /// Only what follows the next control of this device that the client gets.
    pub after_control: Option<rtk_types::DeviceId>,
}
/// A client's connection that hears everything but what the broker has sequenced in a held space.
/// That waits, in order, until the space is let go, so a test decides when a member learns what
/// became of its own change.
pub struct Holding<C> {
    inner: C,
    held: tokio::sync::watch::Sender<Held>,
}
impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Holding<C> {
    type Transport = HoldingTransport<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (inner, exporter) = self.inner.connect().await?;
        let transport = HoldingTransport {
            inner,
            held: self.held.subscribe(),
            committed: Default::default(),
            controlled: false,
            waiting: Default::default(),
        };
        Ok((transport, exporter))
    }
}
pub struct HoldingTransport<T> {
    inner: T,
    held: tokio::sync::watch::Receiver<Held>,
    /// The spaces whose group the client changed since anything was held.
    committed: std::collections::BTreeSet<rtk_types::SpaceId>,
    /// Whether the control that is waited for has come since anything was held.
    controlled: bool,
    waiting: std::collections::VecDeque<rtk_proto::Frame>,
}
/// The space `frame` tells of something sequenced in.
fn sequenced_in(frame: &rtk_proto::Frame) -> Option<rtk_types::SpaceId> {
    // The end of a cursor page cannot overtake its withheld deliveries.
    if let Ok(end) = frame.open::<rtk_proto::CursorEnd>() {
        return Some(end.space);
    }
    let accepted = frame.open::<rtk_proto::SendAccepted>();
    let annotation = accepted.map(|accepted| accepted.annotation).or_else(|_| {
        frame
            .open::<rtk_proto::Deliver>()
            .map(|sent| sent.annotation)
    });
    annotation.ok().map(|annotation| annotation.statement.space)
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for HoldingTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.inner.max_frame_len()
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        let batch = rtk_sdk::SessionBatch::open(&frame);
        for sent in batch.iter().flat_map(|batch| &batch.statement.frames) {
            if let Ok(commit) = sent.open::<rtk_broker::wire::MembershipCommit>() {
                self.committed.insert(commit.header.statement.space);
            }
        }
        self.inner.send(frame).await
    }
    // Cancellation-safe: a frame is returned or waits in `waiting`.
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        loop {
            let held = self.held.borrow_and_update().clone();
            if held.spaces.is_empty() {
                self.committed.clear();
                self.controlled = false;
            }
            if held.spaces.is_empty()
                && let Some(frame) = self.waiting.pop_front()
            {
                return Ok(frame);
            }
            tokio::select! {
                frame = self.inner.recv() => {
                    let frame = frame?;
                    let waits = sequenced_in(&frame).is_some_and(|space| {
                        held.spaces.contains(&space)
                            && (!held.from_commit || self.committed.contains(&space))
                            && (held.after_control.is_none() || self.controlled)
                    });
                    self.controlled |= frame.open::<rtk_proto::Deliver>().is_ok_and(|sent| {
                        let header = &sent.header.statement;
                        header.kind == rtk_types::Kind::Control
                            && held.after_control == Some(header.sender_device)
                    });
                    if !waits {
                        return Ok(frame);
                    }
                    self.waiting.push_back(frame);
                }
                Ok(()) = self.held.changed() => {}
            }
        }
    }
}
/// The key the broker of `seed` signs with.
fn broker_signer(seed: &[u8; 32]) -> SigningKey {
    let mut signing_seed = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        seed,
        b"ratatoskr.broker.signing",
        &mut *signing_seed,
    )
    .unwrap();
    SigningKey::generate(&mut SeededRng::from_seed(*signing_seed), KeyClass::Broker)
}
pub const SEED: [u8; 32] = [61; 32];
impl Deployment {
    pub async fn start() -> Self {
        Self::start_on(Arc::new(rtk_env::SystemClock)).await
    }
    /// As [`Self::start`], with every endpoint, the broker and the test PKI reading `clock`.
    pub async fn start_on(clock: Arc<dyn rtk_env::Clock>) -> Self {
        Self::with_key(clock, SEED).await
    }

    /// As [`Self::start_on`], with the broker's keys made from `seed`.
    pub async fn with_key(clock: Arc<dyn rtk_env::Clock>, seed: [u8; 32]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        Self::with_stores(
            clock,
            seed,
            SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap(),
            SqliteJournalStore::open(dir.path().join("authority.db")).unwrap(),
            SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap(),
            dir,
        )
        .await
    }
}

impl<P, J> Deployment<P, J>
where
    P: rtk_store::PrimaryStore + rtk_store::JournalApplier + Clone + 'static,
    J: rtk_store::JournalStore + Clone + 'static,
{
    pub async fn with_stores(
        clock: Arc<dyn rtk_env::Clock>,
        seed: [u8; 32],
        primary: P,
        authority: J,
        evidence: J,
        dir: tempfile::TempDir,
    ) -> Self {
        let mut pki = sdk::Pki::new(clock);
        let keys = BrokerKeys::from_seed(&seed, rtk_broker::KT_KEY_NAME).unwrap();
        // The members pin exactly the broker that serves them.
        pki.broker = broker_signer(&seed);
        assert_eq!(pki.broker.verifying_key(), keys.verifying_key());
        let ca = TestCa::new();
        let hook_port = rtk_testkit::free_port();
        let broker = Self::launch(
            &pki,
            dir.path(),
            (primary, authority, evidence),
            keys,
            &ca,
            hook_port,
            0,
        )
        .await;
        let port = broker.local_addr().port();
        Self {
            pki,
            seed,
            broker,
            ca,
            port,
            hook_port,
            dir,
            held: tokio::sync::watch::channel(Held::default()).0,
        }
    }
    async fn launch(
        pki: &sdk::Pki,
        dir: &std::path::Path,
        (primary, authority, evidence): (P, J, J),
        keys: BrokerKeys,
        ca: &TestCa,
        hook_port: u16,
        port: u16,
    ) -> rtk_broker::Broker<P, J> {
        let leases = Leases::single(keys.broker_id());
        BrokerBuilder::new(
            primary,
            authority,
            evidence,
            keys,
            leases,
            pki.clock.clone(),
            Arc::new(ca.issue_localhost().server_config()),
            format!("127.0.0.1:{port}").parse().unwrap(),
            rtk_broker::operator_statement(&rtk_broker::config::OperatorConfig {
                independence: Default::default(),
                gateway_configs: Vec::new(),
                operator: "bridge test operator".into(),
                jurisdiction: "test".into(),
                client_ip_retention: "test lifetime".into(),
                session_log_retention: "test lifetime".into(),
                audit_log_retention: "test lifetime".into(),
                delivery_record_retention: "test lifetime".into(),
                link_webhook_log_retention: "test lifetime".into(),
                join_request_retention: "test lifetime".into(),
                call_metadata_retention: "test lifetime".into(),
                encryption_layer: None,
                at_rest_encryption: "test fixture only".into(),
                backup_retention_days: None,
                legal_demand_policy: "test fixture only".into(),
                transparency_report_cadence: "test fixture only".into(),
                roles: Vec::new(),
                inclusion: None,
                moderators: Vec::new(),
            }),
            Arc::new(ProviderPush::new(None, None)),
            dir.join("state"),
        )
        .trust(vec![TrustAnchor {
            org: pki.org,
            root: pki.root.verifying_key(),
            authorities: vec![pki.authority_cert.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        }])
        .member_network(sdk::loopback_network(ca, pki.clock.clone(), &[hook_port]))
        .start()
        .await
        .unwrap()
    }

    /// Enroll a member and publish its identity in the broker's key-transparency log.
    pub async fn member(&self, seed: u64, kind: PrincipalKind, custody: KeyCustody) -> sdk::Member {
        let member = enrollment::enroll_custody(&self.pki, seed, kind, custody).await;
        self.register(&member).await;
        member
    }
    /// Publish an enrolled member's identity, with every device it knows its principal to have, in
    /// the key-transparency log. The broker serves no device that is not listed there.
    pub async fn register(&self, member: &sdk::Member) {
        let identity = member.endpoint.identity().await.unwrap();
        let chain = member.facts.chain.iter();
        self.broker
            .kt_append(
                rtk_kt::LookupIdentifier::Principal(member.principal),
                rtk_kt::KtEntry {
                    principal: member.principal,
                    devices: chain.map(|c| c.certificate.statement.clone()).collect(),
                    custodian_keys: Vec::new(),
                    credentials: vec![identity.credential.statement.clone()],
                    controller_set: identity.credential.statement.controller_set.clone(),
                    attributes: Vec::new(),
                },
                self.pki.now(),
            )
            .await
            .unwrap();
    }
    pub fn connector(&self) -> WssConnector {
        self.connector_at(self.port)
    }
    /// A connector to the broker where `port` leads to it.
    pub fn connector_at(&self, port: u16) -> WssConnector {
        WssConnector::new(
            sdk::loopback_network(&self.ca, self.pki.clock.clone(), &[port]),
            rtk_net::Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            rtk_net::Limits {
                request_bytes: rtk_proto::MAX_FRAME_LEN,
                response_bytes: rtk_proto::MAX_FRAME_LEN,
                ..Default::default()
            },
        )
    }
    pub async fn client(&self, member: &sdk::Member) -> Arc<BrokerClient> {
        let client = Arc::new(BrokerClient::start_bootstrap(
            member.endpoint.clone(),
            Holding {
                inner: self.connector(),
                held: self.held.clone(),
            },
        ));
        client.connected(sdk::WAIT).await.unwrap();
        client
    }
}

impl Deployment {
    /// Reopen the same stores at the address the clients already know.
    pub async fn restart(&mut self) {
        self.reopen(&self.dir.path().join("primary.db"), self.port)
            .await;
    }

    /// Restart on the earlier primary with the original journals (§19).
    pub async fn restart_on(&mut self, primary: &std::path::Path) {
        self.reopen(primary, 0).await;
    }

    /// Replace the broker's keys with the broker stopped, as its operator does (§7.6), and start
    /// it again. Returns the key before and the signed change.
    pub async fn change_keys(&mut self) -> (rtk_crypto::VerifyingKey, rtk_broker::KeyLine) {
        use std::io::Write;
        let old = self.broker.verifying_key();
        self.broker.shutdown().await;
        let state = self.dir.path().join("state");
        let seed = state.join("broker.seed");
        if !seed.exists() {
            let mut file = rtk_crypto::private_fs::create(seed).unwrap();
            file.write_all(&self.seed).unwrap();
            // The launcher claims the directory at its first start.
            rtk_broker::place::claim(&state, &state.canonicalize().unwrap()).unwrap();
        }
        let dir = self.dir.path().display();
        let config = rtk_broker::BrokerConfig::parse(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\ntls_cert = \"cert.pem\"\ntls_key = \"key.pem\"\n\
             [state]\ndir = \"{dir}/state\"\n\
             [store]\nbackend = \"sqlite\"\npath = \"{dir}/primary.db\"\n\
             [journal.authority]\nbackend = \"sqlite\"\npath = \"{dir}/authority.db\"\n\
             [journal.evidence]\nbackend = \"sqlite\"\npath = \"{dir}/evidence.db\"\n\
             [trust]\nanchors = []\n\
             [operator]\noperator = \"bridge test operator\"\njurisdiction = \"test\"\n\
             client_ip_retention = \"test\"\nsession_log_retention = \"test\"\n\
             audit_log_retention = \"test\"\ndelivery_record_retention = \"test\"\n\
             link_webhook_log_retention = \"test\"\njoin_request_retention = \"test\"\n\
             call_metadata_retention = \"test\"\nat_rest_encryption = \"test\"\n\
             legal_demand_policy = \"test\"\ntransparency_report_cadence = \"test\"\n"
        ))
        .unwrap();
        let held = rtk_broker::place::hold(&state).unwrap().unwrap();
        let change = rtk_broker::change_keys(&config, None, &held, |_| Ok(()))
            .await
            .unwrap();
        drop(held);
        self.restart().await;
        assert_eq!(self.broker.verifying_key(), change.verify().unwrap().broker);
        (old, rtk_broker::KeyLine::new(vec![change]))
    }

    async fn reopen(&mut self, primary: &std::path::Path, port: u16) {
        self.broker.shutdown().await;
        let state = self.dir.path().join("state");
        let keys = if state.join("broker.seed").exists() {
            BrokerKeys::load(&state, rtk_broker::KT_KEY_NAME)
        } else {
            BrokerKeys::from_seed(&self.seed, rtk_broker::KT_KEY_NAME)
        };
        self.broker = Self::launch(
            &self.pki,
            self.dir.path(),
            (
                SqlitePrimaryStore::open(primary).unwrap(),
                SqliteJournalStore::open(self.dir.path().join("authority.db")).unwrap(),
                SqliteJournalStore::open(self.dir.path().join("evidence.db")).unwrap(),
            ),
            keys.unwrap(),
            &self.ca,
            self.hook_port,
            port,
        )
        .await;
        self.port = self.broker.local_addr().port();
        assert_eq!(self.broker.serving_mode(), rtk_broker::ServingMode::Serving);
    }
}

impl<P, J> Deployment<P, J> {
    /// Admit `joiner` into `space` created by `owner`, over the broker's native membership
    /// commit path.
    pub async fn join(
        &self,
        owner: &sdk::Member,
        owner_client: &BrokerClient,
        joiner: &sdk::Member,
        space: rtk_types::SpaceId,
    ) {
        self.admit_member(owner, owner_client, joiner, space).await;
        sdk::eventually(&joiner.endpoint, || async {
            joiner.endpoint.create_space_locator(space).await.is_ok()
        })
        .await;
    }

    /// Commit the new roster and accept the welcome, before locator key delivery.
    pub async fn admit_member(
        &self,
        owner: &sdk::Member,
        owner_client: &BrokerClient,
        joiner: &sdk::Member,
        space: rtk_types::SpaceId,
    ) {
        let invitation = owner
            .endpoint
            .invite(space, joiner.principal)
            .await
            .unwrap();
        let offer = match joiner
            .endpoint
            .consider_invitation(invitation)
            .await
            .unwrap()
        {
            rtk_sdk::JoinDecision::Offer(offer) => *offer,
            rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(joiner, space).await,
            rtk_sdk::JoinDecision::Declined => panic!("the invitee's manifest allows the join"),
        };
        let pending = owner.endpoint.admit(offer).await.unwrap();
        owner.endpoint.bind_native_admission(pending).await.unwrap();
        owner
            .endpoint
            .commit_native_change(owner_client, pending.commit)
            .await
            .unwrap();
        let welcome = owner.endpoint.welcome(pending).await.unwrap();
        joiner.endpoint.accept_welcome(welcome).await.unwrap();
    }
}

impl<P, J> Deployment<P, J> {
    /// A team space of `owner` with `members`, each of whom took note of everybody in it: content is
    /// sent only to a membership its sender knows.
    pub async fn team(
        &self,
        owner: (&sdk::Member, &BrokerClient),
        members: &[(&sdk::Member, &BrokerClient)],
    ) -> rtk_types::SpaceId {
        let space = owner
            .0
            .endpoint
            .create_space(
                self.pki.template(rtk_policy::SpaceTemplate::Team),
                rtk_sdk::SpaceKind::Group,
            )
            .await
            .unwrap();
        self.publish(owner.0, owner.1, space).await;
        for (member, client) in members {
            client.flush();
            self.join(owner.0, owner.1, member, space).await;
        }
        for (member, _) in members.iter().chain([&owner]) {
            sdk::eventually(&member.endpoint, || async {
                let info = member.endpoint.space_info(space).await.unwrap();
                info.devices.len() == members.len() + 1
            })
            .await;
            sdk::confirm_growth(member, space).await;
            member
                .endpoint
                .acknowledge_membership(space, None)
                .await
                .unwrap();
        }
        space
    }

    /// Take `device` out of `space`, as `space.remove` does, and wait until the broker has it.
    pub async fn remove(
        &self,
        owner: (&sdk::Member, &BrokerClient),
        space: rtk_types::SpaceId,
        device: rtk_types::DeviceId,
    ) {
        let endpoint = &owner.0.endpoint;
        let removal = endpoint.queue_native_removal(space, device).await.unwrap();
        endpoint
            .commit_native_change(owner.1, removal)
            .await
            .unwrap();
    }

    /// Publish a newly created space to the broker and let every client pick it up.
    pub async fn publish(
        &self,
        owner: &sdk::Member,
        client: &BrokerClient,
        space: rtk_types::SpaceId,
    ) {
        owner.endpoint.publish_space(client, space).await.unwrap();
        client.flush();
    }
}

/// The system clock plus an offset the test can move forward: time passes as it does for the
/// other endpoints, and a test can add more.
#[derive(Clone, Default)]
pub struct OffsetClock(Arc<std::sync::atomic::AtomicU64>);
impl OffsetClock {
    pub fn advance(&self, by: rtk_types::DurationMs) {
        self.0
            .fetch_add(by.as_millis(), std::sync::atomic::Ordering::SeqCst);
    }
}
impl rtk_env::Clock for OffsetClock {
    fn now(&self) -> rtk_types::Timestamp {
        rtk_env::SystemClock
            .now()
            .saturating_add(rtk_types::DurationMs::from_millis(
                self.0.load(std::sync::atomic::Ordering::SeqCst),
            ))
    }
}

/// Let the reader see the sequenced declaration before reviewing it (§4.3).
pub async fn catch_up(member: &sdk::Member, space: rtk_types::SpaceId, publisher: &sdk::Member) {
    let through = publisher
        .endpoint
        .space_position(space)
        .await
        .unwrap()
        .cursor;
    sdk::eventually(&member.endpoint, || async {
        member.endpoint.space_position(space).await.unwrap().cursor >= through
    })
    .await;
}

/// Review exactly the destinations this member was shown, separately from any
/// opt-in. Return the wording so the caller can check the offer.
pub async fn review_destinations(member: &sdk::Member, space: rtk_types::SpaceId) -> String {
    let proposal = member
        .endpoint
        .propose_egress_acknowledgment(space)
        .await
        .unwrap();
    let shown = member.endpoint.proposal(proposal).await.unwrap();
    let decision = sdk::confirmed(member, proposal).await;
    member
        .endpoint
        .approve_with_ceremony(proposal, decision)
        .await
        .unwrap();
    shown.text
}
