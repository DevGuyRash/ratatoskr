//! Members of two orgs share a space, through the client every shipped daemon runs and real brokers
//! (PRD §18.1): at one broker that serves both, and across two that peer, each org with a root, a
//! log and a broker of its own. What lets them is the list of partners each org's administrator
//! signed; without it the invitation is refused.
#![cfg(unix)]
#[path = "../../rtk-sdk/tests/common/bridge_case.rs"]
mod bridge_case;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/gifts.rs"]
mod gifts;
#[path = "../../rtk-sdk/tests/common/join_runtime.rs"]
mod join_runtime;
#[path = "federated_space/moved.rs"]
mod moved;
#[path = "federated_space/removals.rs"]
mod removals;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;
use join_runtime::on_stack;
use sdk::{Member, WAIT, eventually};

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::{Backend, Env, Start};
use rtk_broker::TrustAnchor;
use rtk_broker::federation::{Peer, PeerMessage};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::{HasOutcome, Outcome, SpaceId};

/// The signing key a broker derives from `seed`, for the fixture that signs feeds as the broker.
fn broker_key(seed: &[u8; 32]) -> SigningKey {
    let mut signing = zeroize::Zeroizing::new([0; 32]);
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        seed,
        b"ratatoskr.broker.signing",
        &mut *signing,
    )
    .unwrap();
    SigningKey::generate(&mut SeededRng::from_seed(*signing), KeyClass::Broker)
}

fn anchor(pki: &sdk::Pki) -> TrustAnchor {
    TrustAnchor {
        org: pki.org,
        root: pki.root.verifying_key(),
        authorities: vec![pki.authority_cert.clone()],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    }
}

fn client(
    env: &Env,
    pki: &sdk::Pki,
    member: &sdk::Member,
    address: std::net::SocketAddr,
) -> BrokerClient {
    BrokerClient::start_bootstrap(member.endpoint.clone(), connector(env, pki, address))
}

fn connector(env: &Env, pki: &sdk::Pki, address: std::net::SocketAddr) -> rtk_sdk::WssConnector {
    rtk_sdk::WssConnector::new(
        sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
        rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
        rtk_net::Limits {
            request_bytes: rtk_proto::MAX_FRAME_LEN,
            response_bytes: rtk_proto::MAX_FRAME_LEN,
            ..Default::default()
        },
    )
}

async fn say(member: &sdk::Member, client: &BrokerClient, space: SpaceId, text: &str) {
    let thread = member.endpoint.space_info(space).await.unwrap().main_thread;
    let id = member
        .endpoint
        .send_text(space, thread, text.into())
        .await
        .unwrap();
    client.wait_accepted(id, sdk::WAIT).await.unwrap();
}

/// The broker's and the endpoints' own account of a failure, under `RUST_LOG`.
fn logged() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
}

/// Two orgs, their brokers, and a member of each: Alice of A's org and Bob, a person, of B's.
struct World {
    env: Env,
    a_pki: sdk::Pki,
    b_pki: sdk::Pki,
    /// `None` while it is stopped.
    a: Option<common::TestBroker>,
    b: Option<common::TestBroker>,
    /// How A's and B's broker are started, and with whom each peers.
    sites: Option<[(Site, Peer); 2]>,
    ca: PeerCa,
    observed: Observed,
}

impl World {
    /// Two brokers that peer, each homing its own org. No endpoint knows of the other org yet.
    async fn peered() -> Self {
        Self::peered_on(Backend::Sqlite).await
    }

    async fn peered_on(backend: Backend) -> Self {
        Self::peered_through(backend, None).await
    }

    async fn peered_through(backend: Backend, gate: Option<&mut removals::Gate>) -> Self {
        let env = Env::new(backend).await.unwrap();
        let ca = PeerCa::new();
        let mut a_pki = sdk::system_pki();
        let mut b_pki = a_pki.separate_org(9);
        let a_site = Site::main(&env, &ca, "a.peers.test", a_pki.org, "a.example");
        let b_site = Site::other(&env, &ca, "b.peers.test", b_pki.org, "b.example").await;
        a_pki.broker = broker_key(&a_site.seed);
        b_pki.broker = broker_key(&b_site.seed);
        assert_eq!(a_pki.broker.verifying_key(), a_site.key);
        let options = || trusting(&a_pki, &b_pki);
        let (mut a_peer, mut b_peer) = (a_site.as_peer(&ca), b_site.as_peer(&ca));
        if let Some(gate) = gate {
            // The lower broker ID initiates the one full-duplex link.
            gate.interpose(if a_site.id() < b_site.id() {
                &mut b_peer
            } else {
                &mut a_peer
            })
            .await;
        }
        let a = a_site.start(&env, vec![b_peer.clone()], options()).await;
        let b = b_site.start(&env, vec![a_peer.clone()], options()).await;
        wait_peered(&a, b_site.id()).await;
        wait_peered(&b, a_site.id()).await;
        World {
            env,
            a_pki,
            b_pki,
            a: Some(a),
            b: Some(b),
            sites: Some([(a_site, b_peer), (b_site, a_peer)]),
            ca,
            observed: Observed::default(),
        }
    }

    /// One broker that serves both orgs: what the same members do without federation.
    async fn shared() -> Self {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let mut a_pki = sdk::system_pki();
        let mut b_pki = a_pki.peer_org(9);
        a_pki.broker = broker_key(&env.seed);
        b_pki.broker = broker_key(&env.seed);
        let a = env.start(trusting(&a_pki, &b_pki)).await;
        World {
            env,
            a_pki,
            b_pki,
            a: Some(a),
            b: None,
            sites: None,
            ca: PeerCa::new(),
            observed: Observed::default(),
        }
    }

    /// Both administrators' lists name the other org.
    fn partners(&self) -> [rtk_proto::Signed<rtk_sdk::PartnerList>; 2] {
        let ca = self.env.ca.cert_der().to_vec();
        let a = self.a_pki.connection(self.alices().addr, ca.clone());
        let b = self.b_pki.connection(self.bobs().addr, ca);
        [self.a_pki.partners(vec![b]), self.b_pki.partners(vec![a])]
    }

    fn alices(&self) -> &common::TestBroker {
        self.a.as_ref().unwrap()
    }

    fn bobs(&self) -> &common::TestBroker {
        self.b.as_ref().unwrap_or_else(|| self.alices())
    }

    /// Start A's (0) or B's (1) broker again at `address`.
    async fn starts(&mut self, which: usize, address: std::net::SocketAddr) {
        let (site, peer) = &self.sites.as_ref().unwrap()[which];
        let again = Start {
            listen: Some(address),
            ..trusting(&self.a_pki, &self.b_pki)
        };
        let broker = site.start(&self.env, vec![peer.clone()], again).await;
        match which {
            0 => self.a = Some(broker),
            _ => self.b = Some(broker),
        }
        let [(a, _), (b, _)] = self.sites.as_ref().unwrap();
        wait_peered(self.alices(), b.id()).await;
        wait_peered(self.bobs(), a.id()).await;
    }

    /// The files B's broker keeps its record in, by path, while it is stopped.
    fn record_of_b(&self) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        let stores = &self.sites.as_ref().unwrap()[1].0.stores;
        let names = [&stores.primary, &stores.authority, &stores.evidence];
        std::fs::read_dir(self.env.path("."))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                path.is_file() && names.iter().any(|store| name.starts_with(store.as_str()))
            })
            .map(|path| (path.clone(), std::fs::read(path).unwrap()))
            .collect()
    }

    async fn close(self, seats: impl IntoIterator<Item = Seat>) {
        for seat in seats {
            seat.client.close().await;
        }
        for broker in [self.a, self.b].into_iter().flatten() {
            broker.stop().await;
        }
    }
}

/// Observe Bob's requests and their correlated replies at the transport boundary.
#[derive(Clone, Default)]
struct Observed {
    silent: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<SpaceId>>>,
    waiting: std::sync::Arc<std::sync::Mutex<Outstanding>>,
    unknown: std::sync::Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct Outstanding {
    session: Option<rtk_proto::SessionId>,
    sends: std::collections::BTreeMap<SpaceId, std::time::Instant>,
}

impl Outstanding {
    fn recent(&self) -> usize {
        // Leave the full ten-second delivery deadline inside the 30s reply budget.
        self.sends
            .values()
            .filter(|at| at.elapsed() < std::time::Duration::from_secs(20))
            .count()
    }
}

struct Observe<C>(C, Observed);
struct Link<T> {
    link: T,
    observed: Observed,
    pending: std::collections::BTreeSet<u64>,
}
impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Observe<C> {
    type Transport = Link<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (link, exporter) = self.0.connect().await?;
        *self.1.waiting.lock().unwrap() = Outstanding::default();
        Ok((
            Link {
                link,
                observed: self.1.clone(),
                pending: Default::default(),
            },
            exporter,
        ))
    }
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for Link<T> {
    fn max_frame_len(&self) -> usize {
        self.link.max_frame_len()
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        if rtk_sdk::SessionBatch::is(&frame) {
            let batch = rtk_sdk::SessionBatch::open(&frame).unwrap();
            let mut held = Vec::new();
            for inner in &batch.statement.frames {
                if inner.is::<rtk_proto::SendMessage>() {
                    let space = inner
                        .open::<rtk_proto::SendMessage>()
                        .unwrap()
                        .header
                        .statement
                        .space;
                    if self.observed.silent.lock().unwrap().contains(&space) {
                        held.push(space);
                    }
                    self.pending.insert(inner.corr);
                } else if inner.is::<rtk_broker::wire::MembershipCommit>() {
                    self.pending.insert(inner.corr);
                }
            }
            if !held.is_empty() {
                assert_eq!(
                    held.len(),
                    batch.statement.frames.len(),
                    "never drop a mixed batch"
                );
                let mut waiting = self.observed.waiting.lock().unwrap();
                waiting.session = Some(batch.statement.session);
                let now = std::time::Instant::now();
                waiting
                    .sends
                    .extend(held.into_iter().map(|space| (space, now)));
                return Ok(());
            }
        }
        self.link.send(frame).await
    }
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        let frame = self.link.recv().await?;
        if self.pending.remove(&frame.corr)
            && frame.is::<rtk_proto::Refused>()
            && matches!(
                frame.open::<rtk_proto::Refused>().unwrap().outcome,
                Outcome::OutcomeUnknown { reason: None }
            )
        {
            self.observed.unknown.notify_one();
        }
        Ok(frame)
    }
}

/// A's storage takes no message and no commit while this is held.
struct Stuck(tokio_postgres::Client);

impl Stuck {
    async fn at(world: &World) -> Self {
        let pg = world.env.pg.as_ref().unwrap();
        let client = pg.cluster.connect(&pg.primary).await;
        let lock = "BEGIN; LOCK TABLE space_log IN SHARE ROW EXCLUSIVE MODE";
        client.batch_execute(lock).await.unwrap();
        Self(client)
    }

    /// Bob's server has given up waiting for A's answer, and only then A stores what it was given.
    async fn outlasts_the_answer(self, world: &World) {
        tokio::time::timeout(PATIENCE, async {
            loop {
                let blocked = self.0.query_one("SELECT EXISTS (SELECT FROM pg_locks WHERE relation = 'space_log'::regclass AND NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))", &[]).await.unwrap();
                if blocked.get::<_,bool>(0) {break;}
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            world.observed.unknown.notified().await;
        }).await.expect("blocked write and outcome-unknown while the lock is held");
        self.0.batch_execute("ROLLBACK").await.unwrap();
    }
}

fn trusting(a: &sdk::Pki, b: &sdk::Pki) -> Start {
    Start {
        trust: Some(vec![anchor(a), anchor(b)]),
        ..Start::default()
    }
}

/// Alice and Bob, each connected to the own broker. Bob is a person: an agent accepts no inviter of
/// another org, whatever its manifest allows.
async fn seated(world: &World) -> (Seat, Seat) {
    seated_with(world, |c| c).await
}

async fn seated_with<C: rtk_sdk::Connector>(
    world: &World,
    observe: impl FnOnce(rtk_sdk::WssConnector) -> C,
) -> (Seat, Seat) {
    seats(
        world,
        observe,
        rtk_proto::PrincipalKind::Human,
        rtk_types::KeyCustody::PrincipalHeld,
    )
    .await
}

async fn seated_as(
    world: &World,
    kind: rtk_proto::PrincipalKind,
    custody: rtk_types::KeyCustody,
) -> (Seat, Seat) {
    seats(world, |c| c, kind, custody).await
}

async fn seats<C: rtk_sdk::Connector>(
    world: &World,
    observe: impl FnOnce(rtk_sdk::WssConnector) -> C,
    kind: rtk_proto::PrincipalKind,
    custody: rtk_types::KeyCustody,
) -> (Seat, Seat) {
    let alice = listed_member(
        &world.a_pki,
        world.alices(),
        9101,
        rtk_proto::PrincipalKind::Agent,
        true,
    )
    .await;
    seats_beside(world, alice, observe, kind, custody).await
}

/// A self-signed first device must be listed at its own broker before login.
async fn listed_member(
    pki: &sdk::Pki,
    broker: &common::TestBroker,
    seed: u64,
    kind: rtk_proto::PrincipalKind,
    org_managed: bool,
) -> sdk::Member {
    let member = sdk::Member::enroll_mode(
        pki,
        seed,
        kind,
        pki.feeds_without_kt(1),
        rtk_types::KeyCustody::PrincipalHeld,
        org_managed,
    )
    .await;
    list_member(broker, &member).await;
    member
}

/// Bob, a person, beside an `alice` who is enrolled and listed already.
async fn seated_beside(world: &World, alice: sdk::Member) -> (Seat, Seat) {
    seats_beside(
        world,
        alice,
        |c| c,
        rtk_proto::PrincipalKind::Human,
        rtk_types::KeyCustody::PrincipalHeld,
    )
    .await
}

async fn seats_beside<C: rtk_sdk::Connector>(
    world: &World,
    alice: sdk::Member,
    observe: impl FnOnce(rtk_sdk::WssConnector) -> C,
    kind: rtk_proto::PrincipalKind,
    custody: rtk_types::KeyCustody,
) -> (Seat, Seat) {
    // Both devices refresh authority from their own live logs. A synthetic
    // transparency head from enrollment cannot be continued by either broker.
    let feeds = world.b_pki.feeds_without_kt(1);
    let bob = sdk::Member::enroll_with_custody(&world.b_pki, 9102, kind, feeds, custody).await;
    list_b(world, &bob).await;
    let alice_client = BrokerClient::start_bootstrap(
        alice.endpoint.clone(),
        observe(connector(&world.env, &world.a_pki, world.alices().addr)),
    );
    let bob_client = BrokerClient::start_bootstrap(
        bob.endpoint.clone(),
        Observe(
            connector(&world.env, &world.b_pki, world.bobs().addr),
            world.observed.clone(),
        ),
    );
    alice_client.connected(sdk::WAIT).await.unwrap();
    bob_client.connected(sdk::WAIT).await.unwrap();
    alice_client.refresh_authority().await.unwrap();
    bob_client.refresh_authority().await.unwrap();
    (
        Seat {
            member: alice,
            client: alice_client,
        },
        Seat {
            member: bob,
            client: bob_client,
        },
    )
}

async fn list_b(world: &World, bob: &sdk::Member) {
    list_member(world.bobs(), bob).await;
}

async fn list_member(broker: &common::TestBroker, bob: &sdk::Member) {
    let identity = bob.endpoint.identity().await.unwrap();
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            rtk_kt::KtEntry {
                principal: bob.principal,
                devices: bob
                    .facts
                    .chain
                    .iter()
                    .map(|entry| entry.certificate.statement.clone())
                    .collect(),
                custodian_keys: vec![],
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: vec![],
            },
        )
        .await;
}

/// A space of Alice's, live at A's broker.
async fn opened(
    world: &World,
    alice: &Seat,
    template: rtk_policy::SpaceTemplate,
    kind: SpaceKind,
) -> SpaceId {
    let endpoint = &alice.member.endpoint;
    let space = endpoint
        .create_space(world.a_pki.template(template), kind)
        .await
        .unwrap();
    endpoint.publish_space(&alice.client, space).await.unwrap();
    alice.client.flush();
    space
}

/// Alice and Bob in one space at A's broker: a direct one, or a group.
async fn together(world: &World, group: bool) -> (Seat, Seat, SpaceId) {
    together_with(world, group, seated(world).await).await
}

async fn together_with(
    world: &World,
    group: bool,
    (alice, bob): (Seat, Seat),
) -> (Seat, Seat, SpaceId) {
    if world.b.is_some() {
        let [a, b] = world.partners();
        alice.member.endpoint.trust_partners(Some(a)).await.unwrap();
        bob.member.endpoint.trust_partners(Some(b)).await.unwrap();
    }
    sdk::introduce(&alice.member, &bob.member).await;
    let peer = bob.member.principal;
    let (template, kind) = match group {
        true => (rtk_policy::SpaceTemplate::Team, SpaceKind::Group),
        false => (
            rtk_policy::SpaceTemplate::Direct,
            SpaceKind::Direct { peer },
        ),
    };
    if group {
        // As a daemon does at its start: the invitation to a group hands on what the server says
        // of itself.
        let statement = rtk_kt::sign_operator_statement(operator(), &world.a_pki.broker).unwrap();
        let endpoint = &alice.member.endpoint;
        endpoint
            .record_broker_operator_statement(statement, None, None)
            .await
            .unwrap();
    }
    let space = opened(world, &alice, template, kind).await;
    bob.client.flush();
    joins(&alice, &bob, space).await;
    let label = bob
        .member
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .label_text;
    assert_eq!(
        label.contains("Another organization's broker runs this space"),
        world.b.is_some(),
        "{label}"
    );
    (alice, bob, space)
}

/// What A's server says of itself.
fn operator() -> rtk_kt::OperatorStatement {
    rtk_broker::operator_statement(&rtk_broker::config::OperatorConfig {
        independence: Default::default(),
        gateway_configs: Vec::new(),
        operator: "Operator of A".into(),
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
    })
}

/// Each says something, and both have it.
async fn talk(alice: &Seat, bob: &Seat, space: SpaceId) {
    say(&alice.member, &alice.client, space, "from one org").await;
    say(&bob.member, &bob.client, space, "from the other").await;
    for seat in [alice, bob] {
        has(seat, space, &["from one org", "from the other"]).await;
    }
}

async fn has(seat: &Seat, space: SpaceId, expected: &[&str]) {
    sdk::eventually(&seat.member.endpoint, || async {
        texts(&seat.member, space).await == expected
    })
    .await;
}

/// The pauses between tries grow, so the one that gets the answer may be some way off.
const PATIENCE: std::time::Duration = std::time::Duration::from_secs(90);

struct Seat {
    member: sdk::Member,
    client: BrokerClient,
}

async fn texts(member: &sdk::Member, space: SpaceId) -> Vec<String> {
    let mut texts = Vec::new();
    for entry in member.endpoint.history(space).await.unwrap() {
        if entry.kind != rtk_types::Kind::Text {
            continue;
        }
        let body = member.endpoint.body(entry.message).await;
        if matches!(
            entry.status,
            rtk_sdk::HistoryStatus::Denied(_) | rtk_sdk::HistoryStatus::Burned
        ) {
            assert_eq!(
                body.expect_err("metadata only").outcome(),
                if entry.status == rtk_sdk::HistoryStatus::Burned {
                    Outcome::TargetBurned
                } else {
                    Outcome::NotVisible
                }
            );
            continue;
        }
        let rtk_proto::Payload::Text(text) = body.unwrap().payload else {
            panic!("expected text")
        };
        texts.push(text.text);
    }
    texts
}

/// Alice's endpoint admits Bob's, as the shipped daemons do it.
async fn joins(alice: &Seat, bob: &Seat, space: SpaceId) {
    let (a, b) = (&alice.member.endpoint, &bob.member.endpoint);
    let invitation = a.invite(space, bob.member.principal).await.unwrap();
    // His manifest lets anybody add him to a group. An introduction to a direct space waits for him.
    let offer = match b.consider_invitation(invitation).await.unwrap() {
        rtk_sdk::JoinDecision::Offer(offer) => *offer,
        rtk_sdk::JoinDecision::Held { .. } => sdk::accept_from_airlock(&bob.member, space).await,
        rtk_sdk::JoinDecision::Declined => panic!("his manifest allows it"),
    };
    let pending = a.admit(offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    alice.client.flush();
    a.commit_native_change(&alice.client, pending.commit)
        .await
        .unwrap();
    let welcome = a.welcome(pending).await.unwrap();
    b.accept_welcome(welcome).await.unwrap();
    // The daemon does this by itself: a partner's space opens once its server's feeds were read.
    bob.client.follow_partners().await.unwrap();
    bob.client.flush();
    // Bob is in once he holds the key the committer sends him right after the commit.
    sdk::eventually(b, || async { b.create_space_locator(space).await.is_ok() }).await;
}

/// A ticket goes to the partner named by its origin over the guest's
/// existing session. Exercise this below operator provisioning (§13.8, §18.7).
#[test]
fn a_guest_ticket_reaches_the_partner_that_issued_it() {
    on_stack(|| guest_ticket(rtk_proto::PrincipalKind::Human));
}

#[test]
fn issuer_approval_alone_does_not_admit_a_partner_agent() {
    on_stack(|| guest_ticket(rtk_proto::PrincipalKind::Agent));
}

async fn seat_in(world: &World, of_b: bool, seed: u64) -> Seat {
    let kind = rtk_proto::PrincipalKind::Human;
    let custody = rtk_types::KeyCustody::PrincipalHeld;
    let (pki, broker) = match of_b {
        true => (&world.b_pki, world.bobs()),
        false => (&world.a_pki, world.alices()),
    };
    let feeds = pki.feeds_without_kt(1);
    // A colleague must be asked before accepting, without a standing manifest that answers for them.
    let member = sdk::Member::enroll_undecided(pki, seed, kind, feeds, custody, false).await;
    list_member(broker, &member).await;
    let client = client(&world.env, pki, &member, broker.addr);
    client.connected(sdk::WAIT).await.unwrap();
    client.refresh_authority().await.unwrap();
    Seat { member, client }
}

async fn guest_link(
    world: &World,
    alice: &Seat,
    space: SpaceId,
    expiry: rtk_types::Timestamp,
) -> (rtk_types::LinkId, String) {
    guest_link_with(world, alice, space, expiry, true, 1).await
}

async fn guest_link_with(
    world: &World,
    alice: &Seat,
    space: SpaceId,
    expiry: rtk_types::Timestamp,
    approve_on_redeem: bool,
    uses: u32,
) -> (rtk_types::LinkId, String) {
    use rtk_sdk::links::{JoinSpec, LinkCreate, LinkCredential};
    let host = &alice.member.endpoint;
    let main = host.space_info(space).await.unwrap().main_thread;
    let input = LinkCreate {
        space,
        level: rtk_types::LinkLevel::L1,
        verb: rtk_links::LinkVerb::JoinGuest,
        mode: if uses == 1 {
            rtk_links::RetrievalMode::Once
        } else {
            rtk_links::RetrievalMode::Repeatable
        },
        messages: vec![],
        expiry,
        rights: Default::default(),
        paste: false,
        drop: None,
        shortener: None,
        join: Some(JoinSpec {
            threads: [main].into(),
            approve_on_redeem,
            uses,
            projection: None,
        }),
        enroll: None,
    };
    let origin = format!("https://127.0.0.1:{}", world.alices().addr.port());
    let prepared = host.prepare_link(input, origin, None).await.unwrap();
    let created = alice.client.create_link(prepared.link).await.unwrap();
    let credential = LinkCredential::parse(&created.credential.unwrap()).unwrap();
    (
        created.summary.declaration.link,
        credential.share_url().unwrap().to_string(),
    )
}

async fn settled(seat: &Seat, request: rtk_types::RequestId) -> rtk_sdk::JoinStatus {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let endpoint = &seat.member.endpoint;
        endpoint.drive_pending_joins(&seat.client).await.unwrap();
        let status = endpoint
            .join_progress(request)
            .await
            .unwrap()
            .unwrap()
            .status;
        if status != rtk_sdk::JoinStatus::Pending || tokio::time::Instant::now() > deadline {
            return status;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// The server never says that a ticket ended (§13.4). So `seat` goes on asking, reads after a few
/// answers that the link may be gone, and its person gives up.
async fn asks_in_vain(seat: &Seat, seen: &rtk_sdk::LinkRedemption) {
    let (endpoint, request) = (&seat.member.endpoint, seen.request);
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        endpoint.drive_pending_joins(&seat.client).await.unwrap();
        let progress = endpoint.join_progress(request).await.unwrap().unwrap();
        assert_eq!(progress.status, rtk_sdk::JoinStatus::Pending);
        let waiting = progress.waiting.unwrap_or_default();
        if waiting.contains("again and again did not find the link") {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "{waiting:?}");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let ended = endpoint.cancel_redemption(seen.space, request).await;
    let ended = ended.unwrap().unwrap();
    assert_eq!(ended.status, rtk_sdk::JoinStatus::NotAdmitted);
}

/// The issuer is away when the guest redeems, and comes back. A second device that opened the box
/// before, and one whose link was revoked meanwhile, hear over the peer link of no ticket.
#[test]
fn interrupted_redemption_resumes_once_and_used_and_revoked_tickets_are_refused() {
    on_stack(redemption_after_restart);
}

async fn redemption_after_restart() {
    logged();
    let mut world = World::peered().await;
    let (alice, bob) = seated(&world).await;
    // The shipped daemon registers its initial generation before doing any offline work.
    bob.client.register_endpoint_state().await.unwrap();
    let carol = seat_in(&world, true, 9103).await;
    let [a, b] = world.partners();
    alice.member.endpoint.trust_partners(Some(a)).await.unwrap();
    for seat in [&bob, &carol] {
        seat.member
            .endpoint
            .trust_partners(Some(b.clone()))
            .await
            .unwrap();
    }
    let team = rtk_policy::SpaceTemplate::Team;
    let space = opened(&world, &alice, team, SpaceKind::Group).await;
    alice.client.register_endpoint_state().await.unwrap();
    let port = world.alices().addr.port();
    let network = sdk::loopback_network(&world.env.ca, world.b_pki.clock.clone(), &[port]);
    let host = &alice.member.endpoint;
    let expiry = host
        .now()
        .saturating_add(rtk_types::DurationMs::from_secs(10));
    let (expired, url) = guest_link(&world, &alice, space, expiry).await;
    let other = &carol.member.endpoint;
    let ticket = other.open_join_ticket(&url, None, &network).await.unwrap();
    assert!(other.now() < expiry);
    while other.now() < expiry {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let Err(error) = other.redeem_join_ticket(ticket).await else {
        panic!("an expired ticket was accepted");
    };
    assert_eq!(error.outcome(), Outcome::NotAdmitted);
    assert!(host.link_redeemers(expired).await.unwrap().is_empty());
    let expiry = host
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(30));
    let (link, url) = guest_link(&world, &alice, space, expiry).await;
    let (dead, dead_url) = guest_link(
        &world,
        &alice,
        space,
        expiry.saturating_add(rtk_types::DurationMs::from_mins(1)),
    )
    .await;
    assert_ne!(link, dead);
    let visitor = &bob.member.endpoint;
    let first = visitor
        .open_join_ticket(&url, None, &network)
        .await
        .unwrap();
    let second = other.open_join_ticket(&url, None, &network).await.unwrap();
    let third = other
        .open_join_ticket(&dead_url, None, &network)
        .await
        .unwrap();

    alice.client.revoke_link(space, dead).await.unwrap();
    let (_, late) = other.redeem_join_ticket(third).await.unwrap();
    asks_in_vain(&carol, &late).await;

    let (_, seen) = visitor.redeem_join_ticket(first).await.unwrap();
    let stopped = world.a.take().unwrap();
    let address = stopped.addr;
    stopped.stop().await;
    for _ in 0..3 {
        visitor.drive_pending_joins(&bob.client).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    let progress = visitor.join_progress(seen.request).await.unwrap().unwrap();
    assert_eq!(progress.status, rtk_sdk::JoinStatus::Pending);
    bob.client.close().await;
    let (bob, state) = starts_again(&world, bob.member).await;
    assert_eq!(state, rtk_sdk::StartupState::Normal);
    bob.client.refresh_authority().await.unwrap();
    let visitor = &bob.member.endpoint;
    assert_eq!(
        visitor
            .join_progress(seen.request)
            .await
            .unwrap()
            .unwrap()
            .status,
        rtk_sdk::JoinStatus::Pending
    );
    world.starts(0, address).await;
    alice.client.connected(sdk::WAIT).await.unwrap();

    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        visitor.drive_pending_joins(&bob.client).await.unwrap();
        let host = &alice.member.endpoint;
        host.drive_pending_joins(&alice.client).await.unwrap();
        if !host.link_redeemers(link).await.unwrap().is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "never reserved");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (_, taken) = other.redeem_join_ticket(second).await.unwrap();
    asks_in_vain(&carol, &taken).await;
    let waiting = alice.member.endpoint.link_redeemers(link).await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].device, bob.member.device);
    assert_eq!(
        finish_guest(&alice, &bob, &seen, true).await,
        rtk_sdk::JoinStatus::Admitted
    );
    assert_eq!(
        host.link_guests(space, link).await.unwrap(),
        [bob.member.principal]
    );
    world.close([alice, bob, carol]).await;
}

async fn guest_ticket(kind: rtk_proto::PrincipalKind) {
    let world = World::peered().await;
    let (alice, bob) = seated_as(&world, kind, rtk_types::KeyCustody::PrincipalHeld).await;
    let (host, visitor) = (&alice.member.endpoint, &bob.member.endpoint);
    let [a, b] = world.partners();
    host.trust_partners(Some(a)).await.unwrap();
    visitor.trust_partners(Some(b)).await.unwrap();
    let space = opened(
        &world,
        &alice,
        rtk_policy::SpaceTemplate::Team,
        SpaceKind::Group,
    )
    .await;
    alice.client.register_endpoint_state().await.unwrap();
    let (link, url) = guest_link(
        &world,
        &alice,
        space,
        host.now()
            .saturating_add(rtk_types::DurationMs::from_mins(30)),
    )
    .await;
    let status = complete_guest(&world, &alice, &bob, space, link, &url, true).await;
    if kind == rtk_proto::PrincipalKind::Agent {
        assert_eq!(status, rtk_sdk::JoinStatus::NotAdmitted);
        assert!(visitor.space_info(space).await.is_err());
        assert!(host.link_guests(space, link).await.unwrap().is_empty());
        world.close([alice, bob]).await;
        return;
    }
    assert_eq!(status, rtk_sdk::JoinStatus::Admitted);
    assert_eq!(
        host.link_guests(space, link).await.unwrap(),
        [bob.member.principal]
    );
    bob.client.follow_partners().await.unwrap();
    bob.client.flush();
    sdk::eventually(visitor, || async {
        visitor.create_space_locator(space).await.is_ok()
    })
    .await;
    say(&bob.member, &bob.client, space, "from a guest").await;
    has(&alice, space, &["from a guest"]).await;
    say(&alice.member, &alice.client, space, "to a guest").await;
    has(&bob, space, &["from a guest", "to a guest"]).await;
    assert!(!matches!(
        host.peer_verification(space).await.unwrap(),
        rtk_kt::VerificationState::Verified { .. }
    ));
    world.close([alice, bob]).await;
}

/// A bridge operated in the partner organization answers only the
/// admission handoff for its configured space (§17.6, §18.7). No platform
/// transport or mirroring is needed to become a member.
#[test]
fn a_bridge_joins_from_its_own_organization() {
    on_stack(partner_bridge);
}

async fn partner_bridge() {
    use rtk_bridges::{
        attach,
        bridge::{Bridge, Provision},
        registration::Local,
        store::BridgeStore,
    };
    use rtk_broker::wire::{Accepted, BridgeHandoffRead, BridgeHandoffSubmit, BridgeHandoffs};
    use rtk_webhooks::workers::{WorkerLimits, Workers};
    use std::sync::Arc;
    let world = World::peered().await;
    let (alice, Seat { member, client }) = seated_as(
        &world,
        rtk_proto::PrincipalKind::Service,
        rtk_types::KeyCustody::OperatedBy("Partner Bridges".parse().unwrap()),
    )
    .await;
    let client = Arc::new(client);
    let [a, b] = world.partners();
    let host = &alice.member.endpoint;
    host.trust_partners(Some(a)).await.unwrap();
    member.endpoint.trust_partners(Some(b)).await.unwrap();
    let space = opened(
        &world,
        &alice,
        rtk_policy::SpaceTemplate::Team,
        SpaceKind::Group,
    )
    .await;
    let mut rights = host
        .authority_view(space, alice.member.principal)
        .await
        .unwrap()
        .rights;
    rights.insert(rtk_policy::Right::new("bridge:attach").unwrap());
    let grant = host
        .publish_authority(
            space,
            alice.member.principal,
            rtk_sdk::AuthorityRules {
                rights: Some(rights),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    alice.client.wait_accepted(grant, sdk::WAIT).await.unwrap();
    host.publish_managed_policy(&alice.client, space)
        .await
        .unwrap();
    let human = seat_in(&world, false, 9151).await;
    human
        .member
        .endpoint
        .trust_partners(Some(world.partners()[0].clone()))
        .await
        .unwrap();
    sdk::introduce(&alice.member, &human.member).await;
    joins(&alice, &human, space).await;
    let registration = rtk_types::RegistrationId::from_bytes([37; 16]);
    let _: rtk_broker::wire::AuthorityAck = alice
        .client
        .request(
            &rtk_broker::wire::BridgeDeclare {
                space,
                registration,
            },
            sdk::WAIT,
        )
        .await
        .unwrap();
    let invitation = host
        .invite_handoff(None, space, member.principal)
        .await
        .unwrap();
    // A service named by its operator still needs the inviter's own card.
    // A genuine card for another principal cannot bootstrap that lookup.
    let mut wrong = invitation.clone();
    let rtk_sdk::JoinHandoff::Invitation(_, cards) = &mut wrong else {
        panic!("expected an invitation");
    };
    *cards = vec![member.endpoint.own_card(None).await.unwrap()];
    let address = world.bobs().addr;
    let kt = rtk_sdk::KtSource {
        network: sdk::loopback_network(&world.env.ca, world.b_pki.clock.clone(), &[address.port()]),
        broker: format!("https://{address}"),
    };
    let refused = member
        .endpoint
        .consider_handoff(Some(&kt), space, wrong)
        .await;
    assert_eq!(
        refused.expect_err("wrong inviter card").outcome(),
        Outcome::NotFound
    );
    assert!(
        member
            .endpoint
            .identity_facts(alice.member.principal)
            .await
            .is_err()
    );

    let mut submit = BridgeHandoffSubmit {
        space,
        registration,
        recipient: Some(member.principal),
        invitation: Some(rtk_codec::to_vec(&invitation).unwrap()),
        offer: None,
        welcome: None,
    };
    let _: Accepted = alice.client.request(&submit, sdk::WAIT).await.unwrap();

    let disk = tempfile::tempdir().unwrap();
    let store = BridgeStore::new(
        rtk_store::EndpointStore::open(disk.path().join("bridge.db")).unwrap(),
        world.b_pki.pool.clone(),
    );
    let provision = Provision {
        platform: rtk_bridges::Platform::Slack,
        local: Local {
            credential: rtk_types::SecretHandleId::from_bytes([8; 16]),
            namespace: "team".into(),
            target: "channel".into(),
        },
        private_repository: false,
    };
    let workers = Workers::new(WorkerLimits {
        total: 1,
        per_sink: 1,
        per_registrant: 1,
        max_sinks: 1,
        requests_per_minute: 1,
        breaker_failures: 1,
        breaker_cooldown: rtk_types::DurationMs::from_secs(1),
    })
    .unwrap();
    let bridge = Bridge::new(
        member.endpoint.clone(),
        client.clone(),
        store,
        SpaceId::from_bytes([3; 16]),
        provision,
        (),
        workers,
        Arc::new(rtk_env::SystemClock),
        Arc::new(SigningKey::generate(
            &mut SeededRng::from_u64(77),
            KeyClass::Device,
        )),
        Default::default(),
    );
    let named = rtk_bridges::service::Served {
        id: space,
        creator: alice.member.principal,
    };
    let served = bridge.serve_handoffs(&named).await.unwrap();
    assert_eq!(served.answered, [registration]);
    assert!(!served.joined);
    let read = BridgeHandoffRead { space };
    let held: BridgeHandoffs = alice.client.request(&read, sdk::WAIT).await.unwrap();
    assert_eq!(held.offers.len(), 1);
    assert_eq!(held.offers[0].0, registration);
    let answer: attach::Answer = rtk_codec::from_slice(&held.offers[0].1).unwrap();
    let wrong = host
        .meet_invitee_with_log(Some(&kt), alice.member.principal, answer.card.clone())
        .await;
    assert_eq!(wrong.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert!(host.identity_facts(member.principal).await.is_err());
    host.meet_invitee_with_log(None, member.principal, answer.card)
        .await
        .unwrap();
    let welcome = attach::admit(host, &alice.client, None, answer.offer)
        .await
        .unwrap();
    submit.invitation = None;
    submit.recipient = None;
    submit.welcome = Some(rtk_codec::to_vec(&welcome).unwrap());
    let _: Accepted = alice.client.request(&submit, sdk::WAIT).await.unwrap();
    assert!(bridge.serve_handoffs(&named).await.unwrap().joined);
    client.follow_partners().await.unwrap();
    client.flush();
    // Membership alone never activates a mirror. Sequence an approval without
    // the person's confirmation, then read through it on both servers.
    use rtk_labels::inventory::{Destination, DestinationId, DestinationKind, Placement};
    let mut destination = Destination {
        id: DestinationId([0; 16]),
        name: "Slack".into(),
        kind: DestinationKind::Bridge {
            platform: "slack".into(),
            mode: rtk_proto::BridgeMode::Mirror,
        },
        placement: Placement::Service {
            operator: Some("Partner Bridges".parse().unwrap()),
            infrastructure: None,
        },
    };
    destination.id = destination.expected_id().unwrap();
    let declaration = rtk_sdk::BridgeDeclaration {
        registration,
        generation: rtk_types::Generation(1),
        space,
        registrant: alice.member.principal,
        device: alice.member.device,
        destination,
        expires: host
            .now()
            .saturating_add(rtk_types::DurationMs::from_days(1)),
        approval_text: "Slack".into(),
    };
    sdk::eventually(&human.member.endpoint, || async {
        human
            .member
            .endpoint
            .space_info(space)
            .await
            .unwrap()
            .members
            .contains(&member.principal)
    })
    .await;
    sdk::confirm_growth(&human.member, space).await;
    let approved = bridge_case::approve(
        host,
        &human.member.endpoint,
        &human.client,
        declaration,
        member.principal,
    )
    .await;
    let mut incomplete = serde_json::to_value(&approved).unwrap();
    let carried = &mut incomplete["approved"]["approval"]["approvals"][0];
    assert!(carried["posture"].is_object());
    assert!(carried["ceremony"].is_object());
    carried["ceremony"] = serde_json::Value::Null;
    let incomplete: rtk_sdk::BridgeAnnouncement = serde_json::from_value(incomplete).unwrap();
    let thread = host.space_info(space).await.unwrap().main_thread;
    let announce = async |announcement: &rtk_sdk::BridgeAnnouncement| {
        let payload = rtk_proto::Payload::Control(rtk_proto::ControlPayload::Domain {
            name: rtk_sdk::BRIDGE_ATTACHMENT_CONTROL.into(),
            body: rtk_codec::to_vec(announcement).unwrap(),
        });
        let sent = host
            .send(rtk_sdk::Compose::new(space, thread, payload))
            .await
            .unwrap();
        alice.client.wait_accepted(sent, sdk::WAIT).await
    };
    let error = announce(&incomplete).await.unwrap_err();
    assert_eq!(error.outcome(), Outcome::CeremonyRequired);
    say(
        &alice.member,
        &alice.client,
        space,
        "after the bridge joined",
    )
    .await;
    sdk::eventually(&member.endpoint, || async {
        texts(&member, space).await == ["after the bridge joined"]
    })
    .await;
    for endpoint in [host, &member.endpoint] {
        assert!(endpoint.bridge_attachments(space).await.unwrap().is_empty());
    }
    assert!(bridge.adopt().await.unwrap().is_empty());
    announce(&approved).await.unwrap();
    for endpoint in [host, &member.endpoint] {
        sdk::eventually(endpoint, || async {
            endpoint
                .bridge_attachments(space)
                .await
                .unwrap()
                .iter()
                .any(|held| held.attachment.registration == registration)
        })
        .await;
    }
    drop(bridge);
    let client = Arc::into_inner(client).unwrap();
    world.close([alice, human, Seat { member, client }]).await;
}

/// What the two do where one broker serves both orgs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_at_one_broker() {
    logged();
    let world = World::shared().await;
    let (alice, bob, space) = together(&world, false).await;
    talk(&alice, &bob, space).await;
    let endpoint = &alice.member.endpoint;
    assert_eq!(endpoint.people_behind_partners(space).await.unwrap(), 0);
    world.close([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_number_shared_by_two_homes_keeps_separate_sender_chains() {
    logged();
    let mut world = World::peered().await;
    world.a_pki.same_number = Some([53; 16]);
    world.b_pki.same_number = world.a_pki.same_number;
    let (alice, bob, space) = together(&world, true).await;
    assert_eq!(alice.member.device, bob.member.device);
    assert_ne!(alice.member.principal, bob.member.principal);
    assert_ne!(
        alice.member.endpoint.device_key(),
        bob.member.endpoint.device_key()
    );
    talk(&alice, &bob, space).await;
    say(&alice.member, &alice.client, space, "still separate").await;
    has(
        &bob,
        space,
        &["from one org", "from the other", "still separate"],
    )
    .await;
    let endpoint = &alice.member.endpoint;
    let device = bob.member.device;
    assert!(endpoint.remove_device(space, device).await.is_err());
    let removal = endpoint
        .remove_member_device(space, bob.member.principal, device)
        .await
        .unwrap();
    alice
        .client
        .wait_accepted(removal, sdk::WAIT)
        .await
        .unwrap();
    sdk::eventually(&bob.member.endpoint, || async {
        bob.member
            .endpoint
            .space_info(space)
            .await
            .is_ok_and(|s| s.state == rtk_sdk::SpaceState::Removed)
    })
    .await;
    say(
        &alice.member,
        &alice.client,
        space,
        "only the other leaf left",
    )
    .await;
    assert_eq!(texts(&bob.member, space).await.len(), 3);
    world.close([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_across_two_brokers() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, false).await;
    talk(&alice, &bob, space).await;
    // Bob would need his own operator to reach a replacement of this server. Both know that early.
    let other = &bob.member.endpoint;
    assert_eq!(other.people_behind_partners(space).await.unwrap(), 1);
    let endpoint = &alice.member.endpoint;
    assert_eq!(endpoint.people_behind_partners(space).await.unwrap(), 1);
    // What the sequencer says of revocations and burns there is as current as at home.
    bob.client.refresh_authority().await.unwrap();
    bob.client.follow_partners().await.unwrap();
    let endpoint = &bob.member.endpoint;
    endpoint.require_fresh_authority().await.unwrap();
    assert!(!endpoint.partners_due().await.unwrap());
    // A forwarded session cannot register pings, but withdrawal must still
    // reconcile the partner space, including an empty list.
    let withdrawal = rtk_proto::Signed::sign(
        rtk_policy::CapabilityWithdrawal {
            capability: "webhook.ping".parse().unwrap(),
            withdrawn_at: world.b_pki.now(),
            reason: "retire".into(),
        },
        &world.b_pki.release,
    )
    .unwrap();
    endpoint.withdraw_capability(withdrawal).await.unwrap();
    bob.client.retire_withdrawn_pings().await.unwrap();
    world.close([alice, bob]).await;
}

/// A child sent through its author's home session follows a parent at home into
/// the partner space. Its recipient has never been admitted to the parent space (§6.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_request_follows_a_parent_on_the_home_broker() {
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let home = own_space(&world, &bob).await;
    bob.client.refresh_authority().await.unwrap();
    bob.client.follow_partners().await.unwrap();
    let endpoint = &bob.member.endpoint;
    let submit = async |space, parent, offline: bool| {
        let thread = endpoint.space_info(space).await.unwrap().main_thread;
        let lifetime = rtk_types::DurationMs::from_mins(5);
        let capability = endpoint
            .request_capability(space, "send".into(), lifetime)
            .await
            .unwrap();
        let (id, request) = endpoint
            .request(rtk_sdk::RequestSpec {
                space,
                thread,
                op: "send".into(),
                args: Vec::new(),
                capability,
                deadline: endpoint.now().saturating_add(lifetime),
                parent,
                audience: rtk_proto::Audience::ThreadSubscribers,
                wake: if offline {
                    rtk_types::WakeLevel::Normal
                } else {
                    rtk_types::WakeLevel::None
                },
                wake_targets: if offline {
                    [alice.member.principal].into()
                } else {
                    Default::default()
                },
            })
            .await
            .unwrap();
        if !offline {
            bob.client.wait_accepted(id, sdk::WAIT).await.unwrap();
        }
        request
    };
    let parent = submit(home, None, false).await;
    let limit = rtk_policy::Constraint::NoExternalEffects;
    let restriction = endpoint
        .add_request_constraints(home, parent, [limit.clone()].into())
        .await
        .unwrap();
    bob.client
        .wait_accepted(restriction, sdk::WAIT)
        .await
        .unwrap();
    let child = submit(space, Some(parent), false).await;
    let recipient = &alice.member.endpoint;
    sdk::eventually(recipient, || async {
        recipient
            .request_snapshot(space, child)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert!(
        recipient
            .inherited_constraints(space, child)
            .await
            .unwrap()
            .as_set()
            .contains(&limit)
    );
    let message = recipient.request_trace_message(child).await.unwrap();
    recipient
        .authorize_tool(message, "send".into(), Vec::new())
        .await
        .unwrap();
    let narrower = rtk_policy::Constraint::Operation("progress.send".into());
    let change = endpoint
        .add_request_constraints(home, parent, [narrower.clone()].into())
        .await
        .unwrap();
    bob.client.wait_accepted(change, sdk::WAIT).await.unwrap();
    sdk::eventually(recipient, || async {
        recipient
            .inherited_constraints(space, child)
            .await
            .unwrap()
            .as_set()
            .contains(&narrower)
    })
    .await;
    assert!(
        recipient
            .authorize_tool(message, "send".into(), Vec::new())
            .await
            .is_err()
    );
    let cancel = endpoint
        .safety_control(
            home,
            rtk_delivery::SafetyCommand::Cancel {
                request: parent,
                cleanup: vec![],
                reason: "parent stopped".into(),
            },
        )
        .await
        .unwrap();
    bob.client.wait_accepted(cancel, sdk::WAIT).await.unwrap();
    sdk::eventually(recipient, || async {
        recipient
            .cancellation(space, child)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    let parent = submit(home, None, false).await;
    let restriction = endpoint
        .add_request_constraints(home, parent, [limit.clone()].into())
        .await
        .unwrap();
    bob.client
        .wait_accepted(restriction, sdk::WAIT)
        .await
        .unwrap();
    bob.client.stop().await.unwrap();
    let after = endpoint.space_info(space).await.unwrap().cursor;
    let carried = submit(space, Some(parent), true).await;
    carry_twice(&alice, &bob, space, after).await;
    sdk::eventually(recipient, || async {
        recipient
            .request_snapshot(space, carried)
            .await
            .unwrap()
            .is_some()
    })
    .await;
    assert!(
        recipient
            .inherited_constraints(space, carried)
            .await
            .unwrap()
            .as_set()
            .contains(&limit)
    );
    let reference = recipient.request_trace_message(carried).await.unwrap();
    let trace = recipient.message_trace(reference).await.unwrap();
    assert_eq!(trace.requested, rtk_types::WakeLevel::Normal);
    assert_eq!(trace.granted, rtk_types::WakeLevel::None);
    world.close([alice, bob]).await;
}

/// §3.6. Only the server sequencing the space can speak for its admission path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_independent_admission_needs_the_sequencers_statement() {
    let world = World::peered().await;
    // Organization-managed enrollment itself opens the fraudulent-device path.
    let creator = listed_member(
        &world.a_pki,
        world.alices(),
        9101,
        rtk_proto::PrincipalKind::Agent,
        false,
    )
    .await;
    let seats = seated_beside(&world, creator).await;
    let (alice, bob, space) = together_with(&world, false, seats).await;
    let endpoint = &bob.member.endpoint;
    let home = rtk_kt::sign_operator_statement(operator(), &world.b_pki.broker).unwrap();
    endpoint
        .record_broker_operator_statement(home, None, None)
        .await
        .unwrap();
    let name = "host-independent admission";
    let before = endpoint.checked_conditions(space).await.unwrap();
    let host = rtk_kt::sign_operator_statement(operator(), &world.a_pki.broker).unwrap();
    endpoint
        .record_operator_statement(space, host, None, None)
        .await
        .unwrap();
    let after = endpoint.checked_conditions(space).await.unwrap();
    assert_eq!(
        (before.conditions.get(name), after.conditions.get(name)),
        (None, Some(&true))
    );
    world.close([alice, bob]).await;
}

/// Bob's device is off while Alice writes. After its restart it takes part again only once A's
/// broker has said what it saw of the device, and then has everything. Removed, it gets nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_across_brokers_restarts_and_is_removed() {
    logged();
    let world = World::peered().await;
    let (alice, mut bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;

    bob.client.close().await;
    say(&alice.member, &alice.client, space, "while he was away").await;
    bob.member.reopen(&world.b_pki).await;
    bob.client = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    bob.client.connected(sdk::WAIT).await.unwrap();
    bob.client.flush();
    let endpoint = &bob.member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let early = endpoint
        .send_text(space, thread, "back again".into())
        .await
        .unwrap();
    // Nothing goes out, and nothing comes in, before the comparison.
    let waits = bob
        .client
        .wait_accepted(early, std::time::Duration::from_secs(1))
        .await;
    assert_eq!(waits.unwrap_err().outcome(), Outcome::TargetUnavailable);
    assert!(endpoint.partners_due().await.unwrap());
    assert_eq!(texts(&bob.member, space).await.len(), 2);

    bob.client.follow_partners().await.unwrap();
    bob.client.wait_accepted(early, sdk::WAIT).await.unwrap();
    let all = [
        "from one org",
        "from the other",
        "while he was away",
        "back again",
    ];
    for seat in [&alice, &bob] {
        has(seat, space, &all).await;
    }

    let home = &alice.member.endpoint;
    let mut partner = operator();
    partner.operator = "Operator of B".into();
    home.record_operator_statement(
        space,
        rtk_kt::sign_operator_statement(partner, &world.b_pki.broker).unwrap(),
        None,
        None,
    )
    .await
    .unwrap();
    let label = home.space_info(space).await.unwrap().label_text;
    assert!(
        label.contains("Your home broker runs this space"),
        "{label}"
    );
    assert!(label.contains("Member home broker"), "{label}");
    let inventory = home
        .space_inventories(space)
        .await
        .unwrap()
        .operator_statements
        .join(" ");
    assert!(
        inventory.contains("Operator of A") && inventory.contains("Operator of B"),
        "{inventory}"
    );

    let removal = alice
        .member
        .endpoint
        .remove_device(space, bob.member.device)
        .await
        .unwrap();
    alice
        .client
        .wait_accepted(removal, sdk::WAIT)
        .await
        .unwrap();
    say(&alice.member, &alice.client, space, "without him").await;
    sdk::eventually(&bob.member.endpoint, || async {
        let record = bob.member.endpoint.space_info(space).await;
        record.is_ok_and(|info| info.state == rtk_sdk::SpaceState::Removed)
    })
    .await;
    assert_eq!(texts(&bob.member, space).await, all);
    // Still a trusted partner, but no longer on this route.
    let inventory = home
        .space_inventories(space)
        .await
        .unwrap()
        .operator_statements
        .join(" ");
    assert!(
        inventory.contains("Operator of A") && !inventory.contains("Operator of B"),
        "{inventory}"
    );
    assert!(
        !home
            .space_info(space)
            .await
            .unwrap()
            .label_text
            .contains("Member home broker")
    );
    world.close([alice, bob]).await;
}

/// Bob's administrator ends the partnership. What was said stays readable, nothing more goes either
/// way, and his own org's spaces are as they were. With a new list he has what he missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partner_taken_off_the_list_is_followed_no_longer() {
    logged();
    let world = World::peered().await;
    let (alice, mut bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;

    // The list counts from the start of a session.
    bob.client.close().await;
    bob.member.endpoint.trust_partners(None).await.unwrap();
    bob.client = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    bob.client.connected(sdk::WAIT).await.unwrap();
    bob.client.flush();
    say(&alice.member, &alice.client, space, "to nobody").await;
    let endpoint = &bob.member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let held = endpoint
        .send_text(space, thread, "unheard".into())
        .await
        .unwrap();
    let waits = bob
        .client
        .wait_accepted(held, std::time::Duration::from_secs(1))
        .await;
    assert_eq!(waits.unwrap_err().outcome(), Outcome::NotAdmitted);
    assert_eq!(
        texts(&bob.member, space).await,
        ["from one org", "from the other"]
    );
    bob.client.refresh_authority().await.unwrap();
    endpoint.require_fresh_authority().await.unwrap();

    let [_, list] = world.partners();
    endpoint.trust_partners(Some(list)).await.unwrap();
    bob.client.follow_partners().await.unwrap();
    bob.client.wait_accepted(held, sdk::WAIT).await.unwrap();
    let all = ["from one org", "from the other", "to nobody", "unheard"];
    for seat in [&alice, &bob] {
        has(seat, space, &all).await;
    }
    world.close([alice, bob]).await;
}

/// Bob's administrator ends the partnership as `docs/operations.md` says: first the new list for every
/// device, then the server without the partner. His client runs through the server's restart, and nobody
/// takes the partner's space, which his server no longer finds, for a loss at home.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partnership_that_ends_is_no_loss_at_home() {
    logged();
    let mut world = World::peered().await;
    let (alice, mut bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;
    let home = own_space(&world, &bob).await;

    // A cached comparison still names the partner's log after delisting.
    let view = alice.member.endpoint.comparison(space).await.unwrap();
    bob.member.endpoint.compare_peer(view).await.unwrap();
    bob.client.close().await;
    bob.member.endpoint.trust_partners(None).await.unwrap();
    bob.member.endpoint.space_info(space).await.unwrap();
    bob.client = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    bob.client.connected(sdk::WAIT).await.unwrap();
    bob.client.refresh_authority().await.unwrap();

    let b = world.b.take().unwrap();
    let address = b.addr;
    b.stop().await;
    let again = Start {
        listen: Some(address),
        ..trusting(&world.a_pki, &world.b_pki)
    };
    let site = &world.sites.as_ref().unwrap()[1].0;
    let alone = world.env.start_with(&site.stores, site.seed, again, None);
    world.b = Some(alone.await);

    say(&bob.member, &bob.client, home, "as before").await;
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!bob.member.endpoint.broker_regressed());
    }
    assert_eq!(
        texts(&bob.member, space).await,
        ["from one org", "from the other"]
    );
    say(&bob.member, &bob.client, home, "and after").await;
    world.close([alice, bob]).await;
}

/// The administrator of the space's own org ends the partnership. The space goes on, and what the
/// former partner's person writes there is no longer taken in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_former_partners_person_is_a_stranger_in_a_space_at_home() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, false).await;
    talk(&alice, &bob, space).await;
    let endpoint = &alice.member.endpoint;
    endpoint.trust_partners(None).await.unwrap();
    say(&bob.member, &bob.client, space, "still here?").await;
    say(&alice.member, &alice.client, space, "good bye").await;
    has(
        &bob,
        space,
        &["from one org", "from the other", "still here?", "good bye"],
    )
    .await;
    let foreign = bob
        .member
        .endpoint
        .history(space)
        .await
        .unwrap()
        .into_iter()
        .rfind(|e| e.sender == bob.member.principal && e.kind == rtk_types::Kind::Text)
        .unwrap();
    let history = endpoint.history(space).await.unwrap();
    let refused = history
        .iter()
        .find(|e| e.message == foreign.message)
        .unwrap();
    assert!(
        matches!(refused.status, rtk_sdk::HistoryStatus::Denied(_)),
        "{refused:?}"
    );
    assert_eq!(
        texts(&alice.member, space).await,
        ["from one org", "from the other", "good bye"]
    );
    world.close([alice, bob]).await;
}

/// Without a list an endpoint refuses the invitation before its person is asked and before it signs
/// anything (§18.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_list_the_invitation_is_refused_before_any_consent() {
    logged();
    let world = World::peered().await;
    let (alice, bob) = seated(&world).await;
    let [list, _] = world.partners();
    let endpoint = &alice.member.endpoint;
    endpoint.trust_partners(Some(list)).await.unwrap();
    endpoint
        .record_principal(bob.member.facts.clone())
        .await
        .unwrap();
    let (template, kind) = (rtk_policy::SpaceTemplate::Team, SpaceKind::Group);
    let space = opened(&world, &alice, template, kind).await;
    let invitation = endpoint.invite(space, bob.member.principal).await.unwrap();
    let endpoint = &bob.member.endpoint;
    let refused = endpoint.consider_invitation(invitation).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::NotAdmitted);
    assert!(endpoint.airlock().await.unwrap().is_empty());
    assert!(endpoint.spaces().await.unwrap().is_empty());
    world.close([alice, bob]).await;
}

/// A space of Bob's own at his org's broker, with something said in it.
async fn own_space(world: &World, bob: &Seat) -> SpaceId {
    let template = world.b_pki.template(rtk_policy::SpaceTemplate::Team);
    let endpoint = &bob.member.endpoint;
    let space = endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    endpoint.publish_space(&bob.client, space).await.unwrap();
    bob.client.flush();
    say(&bob.member, &bob.client, space, "at home").await;
    space
}

/// A number of a device's states that no device reaches.
const MADE_UP: u64 = u64::MAX / 2;

/// Bob's device starts again, and A's broker says that it saw a later state of it than he has.
async fn starts_behind(world: &World, alice: &Seat, mut bob: Seat, space: SpaceId) -> Seat {
    bob = behind_before_comparison(world, alice, bob, space).await;
    bob.client.follow_partners().await.unwrap();
    bob
}

async fn behind_before_comparison(
    world: &World,
    alice: &Seat,
    mut bob: Seat,
    space: SpaceId,
) -> Seat {
    use rtk_crypto::KeyStore;
    let epoch = alice.member.endpoint.space_info(space).await.unwrap().epoch;
    bob.client.close().await;

    let identity = bob.member.endpoint.identity().await.unwrap();
    let device = common::Identity {
        principal: bob.member.principal,
        device: bob.member.device,
        key: bob
            .member
            .keystore
            .signing_key(rtk_sdk::DEVICE_KEY)
            .unwrap()
            .unwrap(),
        certificate: identity.certificate,
        credential: identity.credential,
    };
    let mut raw = common::Client::connect(world.bobs().addr, &world.env.ca, &device).await;
    let mut sent = common::message(&device, space, epoch, &common::Spec::text(), b"unreadable");
    sent.device_generation = MADE_UP;
    let accepted = raw.call(&sent).await;
    common::open_or_refusal::<rtk_proto::SendAccepted>(&accepted).unwrap();
    raw.close().await;

    bob.member.reopen(&world.b_pki).await;
    bob.client = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    bob.client.connected(sdk::WAIT).await.unwrap();
    bob
}

/// He comes back to that space while a round with A's broker is under way that had read its feeds
/// before. They say nothing of the space, so the hold on effects there ends only once they were
/// read again (§4.6 step 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_space_that_comes_back_waits_for_feeds_that_cover_it() {
    logged();
    for pause in ["partner.feeds_received", "partner.feeds_read"] {
        return_during_feed_refresh(pause, false).await;
    }
    return_during_feed_refresh("partner.feeds_received", true).await;
}

async fn return_during_feed_refresh(pause: &'static str, same_space: bool) {
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let bob = if same_space {
        // Hold the very first answer, when Bob still follows the old leaf.
        // A concurrent round will compare, rejoin and return to this same ID.
        behind_before_comparison(&world, &alice, bob, space).await
    } else {
        starts_behind(&world, &alice, bob, space).await
    };
    let endpoint = &bob.member.endpoint;

    let (entered, there) = tokio::sync::oneshot::channel();
    let (go, held) = tokio::sync::oneshot::channel::<()>();
    rtk_env::failpoints::pause_once(pause, async move {
        let _ = entered.send(());
        let _ = held.await;
    });
    let mut early = Box::pin(bob.client.follow_partners());
    tokio::select! {
        done = &mut early => panic!("the round ended: {done:?}"),
        entered = there => entered.unwrap(),
    }
    if same_space {
        assert_eq!(
            endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Active
        );
        bob.client.follow_partners().await.unwrap();
        assert_eq!(
            endpoint.space_info(space).await.unwrap().state,
            rtk_sdk::SpaceState::Rejoining
        );
    }
    let returns = async {
        while endpoint.space_info(space).await.unwrap().state != rtk_sdk::SpaceState::Active {
            let _ = bob.client.follow_partners().await;
            let _ = alice
                .member
                .endpoint
                .drive_readmissions(&alice.client)
                .await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(sdk::WAIT * 6, returns).await.unwrap();
    assert!(!endpoint.has_read_lately(space).await.unwrap());
    if same_space {
        let (asked, again) = tokio::sync::oneshot::channel();
        rtk_env::failpoints::pause_once(pause, async move {
            let _ = asked.send(());
            std::future::pending::<()>().await;
        });
        go.send(()).unwrap();
        tokio::select! {
            done = &mut early => panic!("old feeds used without a fresh request: {done:?}"),
            asked = again => asked.unwrap(),
        }
        assert!(!endpoint.has_read_lately(space).await.unwrap());
        drop(early);
    } else {
        go.send(()).unwrap();
        let _ = early.await;
    }
    // As his daemon does: only while something is due.
    let rounds = async {
        while endpoint.partners_due().await.unwrap() {
            let _ = bob.client.follow_partners().await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(sdk::WAIT, rounds).await.unwrap();
    sdk::eventually(endpoint, || async {
        endpoint.has_read_lately(space).await.unwrap()
    })
    .await;
    world.close([alice, bob]).await;
}

/// A's broker says that it saw a later state of Bob's device than he has. That may be so, or made up:
/// here it holds a number nobody sent honestly. He starts anew in the space it sequences, and in no
/// other, and his own count goes on where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_word_of_a_later_state_ends_no_space_at_home() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let home = own_space(&world, &bob).await;
    let bob = starts_behind(&world, &alice, bob, space).await;
    let endpoint = &bob.member.endpoint;
    let state = async |space| endpoint.space_info(space).await.unwrap().state;
    assert_eq!(state(space).await, rtk_sdk::SpaceState::Rejoining);
    assert_eq!(state(home).await, rtk_sdk::SpaceState::Active);
    let own = endpoint.device_state().await.unwrap().statement.generation;
    assert!(own < MADE_UP);
    say(&bob.member, &bob.client, home, "still at home").await;
    world.close([alice, bob]).await;
}

/// A's server is gone when Bob's device starts. Everything at home is ready all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_server_that_is_away_holds_up_nothing_at_home() {
    logged();
    let world = World::peered().await;
    let (alice, mut bob, space) = together(&world, true).await;
    let home = own_space(&world, &bob).await;
    alice.client.close().await;
    bob.client.close().await;
    let World {
        env, b_pki, a, b, ..
    } = world;
    a.unwrap().stop().await;
    let b = b.unwrap();

    bob.member.reopen(&b_pki).await;
    bob.client = client(&env, &b_pki, &bob.member, b.addr);
    bob.client.connected(sdk::WAIT).await.unwrap();
    let endpoint = &bob.member.endpoint;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        bob.client.refresh_authority().await.unwrap();
        endpoint.require_fresh_authority().await.unwrap();
        assert!(!endpoint.resync_pending().await.unwrap());
        say(&bob.member, &bob.client, home, "still at home").await;
    })
    .await
    .expect("nothing at home waits for the partner");
    bob.client.follow_partners().await.unwrap();
    assert!(endpoint.partners_due().await.unwrap());
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let waiting = endpoint
        .send_text(space, thread, "later".into())
        .await
        .unwrap();
    assert_eq!(
        endpoint.outbox_status(waiting).await.unwrap(),
        rtk_sdk::OutboxStatus::Held(Outcome::TargetUnavailable)
    );
    bob.client.close().await;
    b.stop().await;
}

/// A's broker is away for a while under Bob's running client, as for an update. His client takes that
/// for no loss of the space, and goes on by itself once the broker is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_server_that_comes_back_is_met_again() {
    logged();
    let mut world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;
    let a = world.a.take().unwrap();
    let address = a.addr;
    a.stop().await;
    // Long enough for his client to connect again and to ask for the space.
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!bob.member.endpoint.broker_regressed());
    }
    // What he writes meanwhile waits.
    let endpoint = &bob.member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let early = endpoint.send_text(space, thread, "hello?".into()).await;
    let early = early.unwrap();
    let waits = std::time::Duration::from_secs(2);
    let waits = bob.client.wait_accepted(early, waits).await;
    assert_eq!(waits.unwrap_err().outcome(), Outcome::DurablyQueued);
    let status = endpoint.outbox_status(early).await.unwrap();
    assert_eq!(status, rtk_sdk::OutboxStatus::Queued);
    world.starts(0, address).await;
    bob.client.wait_accepted(early, PATIENCE).await.unwrap();
    say(&alice.member, &alice.client, space, "back again").await;
    let mut said = vec!["from one org", "from the other", "hello?", "back again"];
    has(&bob, space, &said).await;
    say(&bob.member, &bob.client, space, "so am I").await;
    said.push("so am I");
    has(&alice, space, &said).await;
    assert!(!bob.member.endpoint.broker_regressed());
    world.close([alice, bob]).await;
}

/// A's broker stores Bob's message after his own has given up waiting for the answer. Everybody has the
/// message once, his next one follows it, and Alice still writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_a_partners_server_answers_too_late_is_there_once() {
    logged();
    let world = World::peered_on(Backend::Postgres).await;
    let (alice, bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;
    let endpoint = &bob.member.endpoint;
    let thread = endpoint.space_info(space).await.unwrap().main_thread;
    let stuck = Stuck::at(&world).await;
    let sent = endpoint.send_text(space, thread, "stored late".into());
    let sent = sent.await.unwrap();
    stuck.outlasts_the_answer(&world).await;
    bob.client.wait_accepted(sent, PATIENCE).await.unwrap();
    say(&bob.member, &bob.client, space, "the next one").await;
    say(&alice.member, &alice.client, space, "and hers").await;
    let said = [
        "from one org",
        "from the other",
        "stored late",
        "the next one",
        "and hers",
    ];
    for seat in [&alice, &bob] {
        has(seat, space, &said).await;
    }
    world.close([alice, bob]).await;
}

/// The same with a commit: Bob burns what he said, so his device ends the epoch. Both are in the same
/// one afterwards, and both write.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_a_partners_server_answers_too_late_is_made_once() {
    logged();
    let world = World::peered_on(Backend::Postgres).await;
    let (alice, bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;
    let (a, b) = (&alice.member.endpoint, &bob.member.endpoint);
    let own = b.history(space).await.unwrap();
    let own = own
        .iter()
        .rfind(|entry| entry.sender == bob.member.principal);
    let burned = own.unwrap().message;
    let before = b.space_info(space).await.unwrap().epoch;
    let stuck = Stuck::at(&world).await;
    b.burn_local(burned).await.unwrap();
    bob.client.flush();
    stuck.outlasts_the_answer(&world).await;
    for endpoint in [a, b] {
        let moved = async || endpoint.space_info(space).await.unwrap().epoch == before + 1;
        sdk::eventually(endpoint, moved).await;
    }
    say(&alice.member, &alice.client, space, "a new epoch").await;
    say(&bob.member, &bob.client, space, "for me too").await;
    has(
        &alice,
        space,
        &[
            "from one org",
            "from the other",
            "a new epoch",
            "for me too",
        ],
    )
    .await;
    has(&bob, space, &["from one org", "a new epoch", "for me too"]).await;
    world.close([alice, bob]).await;
}

/// Bob is in two spaces at A's broker, which refuses to stream one of them when he comes back and still
/// reads it to him. His device asks for that one again, though the other was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_space_refused_beside_another_is_asked_for_again() {
    logged();
    // The broker with the lower ID dials, and the scripted one can only do that.
    let mut world = World::peered().await;
    while let Some([(a, _), (b, _)]) = &world.sites
        && a.id() > b.id()
    {
        world.close([]).await;
        world = World::peered().await;
    }
    let (alice, bob, refused) = together(&world, true).await;
    let kind = SpaceKind::Group;
    let other = opened(&world, &alice, rtk_policy::SpaceTemplate::Team, kind).await;
    joins(&alice, &bob, other).await;
    bob.client.close().await;
    alice.client.close().await;
    world.a.take().unwrap().stop().await;

    // From here on a scripted broker with A's key and certificate answers for A.
    let [(a_site, _), (b_site, _)] = world.sites.as_ref().unwrap();
    let key = broker_key(&a_site.seed);
    let mut a = FakePeer::connect(b_site, &world.ca, &a_site.cert, key, None).await;
    wait_peered(world.bobs(), a.id).await;
    let bobs = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    let bobs = std::sync::Arc::new(bobs);
    // As his daemon does. A tells him nothing of its feeds, as one that removed him somewhere, so he
    // reads on without them.
    let follower = tokio::spawn({
        let bobs = bobs.clone();
        async move {
            bobs.connected(sdk::WAIT).await.unwrap();
            bobs.refresh_authority().await.unwrap();
            loop {
                let _ = bobs.follow_partners().await;
                bobs.flush();
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    });
    let mut resumed = std::collections::BTreeMap::<SpaceId, u32>::new();
    let deadline = tokio::time::Instant::now() + sdk::WAIT;
    while resumed.get(&refused) < Some(&2) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "asked for {resumed:?}"
        );
        let message = a.recv(std::time::Duration::from_secs(1)).await;
        a.send(&PeerMessage::Ping).await;
        let answer = match message {
            Some(PeerMessage::Locate { id, space, .. }) => PeerMessage::Located {
                id,
                relays: [refused, other].contains(&space).then_some(0),
            },
            Some(PeerMessage::Request {
                id, space, frame, ..
            }) => {
                let refusal = |outcome| {
                    let refusal = rtk_proto::Refused { outcome };
                    rtk_proto::Frame::wrap(frame.corr, &refusal).unwrap()
                };
                let answer = if frame.is::<rtk_proto::SessionResume>() {
                    let times = resumed.entry(space).or_default();
                    *times += 1;
                    match space == refused && *times == 1 {
                        true => refusal(Outcome::TargetUnavailable),
                        false => rtk_proto::Frame::wrap(
                            frame.corr,
                            &rtk_broker::wire::Accepted {
                                seq: None,
                                data: None,
                            },
                        )
                        .unwrap(),
                    }
                } else if let Ok(read) = frame.open::<rtk_proto::CursorRead>() {
                    let end = rtk_proto::CursorEnd {
                        e1_available: None,
                        space,
                        through: read.after,
                    };
                    rtk_proto::Frame::wrap(frame.corr, &end).unwrap()
                } else {
                    refusal(Outcome::NotFound)
                };
                PeerMessage::Response {
                    id,
                    frames: vec![answer],
                }
            }
            _ => continue,
        };
        a.send(&answer).await;
    }
    // The one that was taken is not asked for again.
    assert_eq!(resumed.get(&other), Some(&1));
    follower.abort();
    let _ = follower.await;
    std::sync::Arc::into_inner(bobs).unwrap().close().await;
    drop(a);
    world.close([]).await;
}

/// Bob's program starts again on what it kept, and compares that with his own broker.
async fn starts_again(world: &World, mut member: sdk::Member) -> (Seat, rtk_sdk::StartupState) {
    let store = rtk_store::EndpointStore::open(&member.db).unwrap();
    let config = world.b_pki.config(member.keystore.clone(), 7301);
    member.endpoint = rtk_sdk::Endpoint::open(store, config).await.unwrap();
    let client = client(&world.env, &world.b_pki, &member, world.bobs().addr);
    client.connected(sdk::WAIT).await.unwrap();
    let state = client.synchronize_endpoint().await.unwrap();
    (Seat { member, client }, state)
}

/// What Bob wrote last went to A's broker, and his own has not heard of it. That is no loss of his
/// own broker's when he starts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writing_last_at_a_partners_server_is_no_loss_at_home() {
    logged();
    let mut world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let home = own_space(&world, &bob).await;
    // The daemon does this when it starts.
    bob.client.register_endpoint_state().await.unwrap();
    talk(&alice, &bob, space).await;
    bob.client.close().await;
    let b = world.b.take().unwrap();
    let address = b.addr;
    b.stop().await;
    world.starts(1, address).await;

    let (bob, state) = starts_again(&world, bob.member).await;
    assert_eq!(state, rtk_sdk::StartupState::Normal);
    bob.client.refresh_authority().await.unwrap();
    bob.client.follow_partners().await.unwrap();
    say(&bob.member, &bob.client, home, "home again").await;
    say(&bob.member, &bob.client, space, "here as well").await;
    let said = ["from one org", "from the other", "here as well"];
    has(&alice, space, &said).await;
    world.close([alice, bob]).await;
}

/// Bob's own broker comes back with an older record than it had confirmed to him. He notices.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_loss_at_home_is_noticed_beside_a_partners_space() {
    logged();
    let mut world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let home = own_space(&world, &bob).await;
    bob.client.register_endpoint_state().await.unwrap();
    let stopped = async |world: &mut World| {
        let b = world.b.take().unwrap();
        let address = b.addr;
        b.stop().await;
        address
    };
    let address = stopped(&mut world).await;
    let older = world.record_of_b();
    assert!(older.len() >= 3, "every store is there");
    world.starts(1, address).await;
    talk(&alice, &bob, space).await;
    say(&bob.member, &bob.client, home, "and then it was lost").await;
    bob.client.close().await;
    stopped(&mut world).await;
    for (path, _) in world.record_of_b() {
        std::fs::remove_file(path).unwrap();
    }
    for (path, record) in older {
        std::fs::write(path, record).unwrap();
    }
    world.starts(1, address).await;

    let (bob, state) = starts_again(&world, bob.member).await;
    assert_eq!(state, rtk_sdk::StartupState::Synchronizing);
    assert!(bob.member.endpoint.broker_regressed());
    world.close([alice, bob]).await;
}

/// Alice cannot infer that her two partners trust one another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_third_organization_waits_for_mutual_trust() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let third = world.a_pki.separate_org(11);
    let carol = sdk::Member::enroll(&third, 9103, rtk_proto::PrincipalKind::Human).await;
    let ca = world.env.ca.cert_der().to_vec();
    let list = world.a_pki.partners(vec![
        world.b_pki.connection(world.bobs().addr, ca.clone()),
        third.connection("127.0.0.1:9443".parse().unwrap(), ca),
    ]);
    let endpoint = &alice.member.endpoint;
    endpoint.trust_partners(Some(list)).await.unwrap();
    endpoint
        .record_principal(carol.facts.clone())
        .await
        .unwrap();
    let refused = endpoint.invite(space, carol.principal).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyInputStale);
    talk(&alice, &bob, space).await;
    world.close([alice, bob]).await;
}

/// The invitation to a group carries what the server of the space says of itself, under its own key.
/// Somebody at another server takes it for that server's word, and for nobody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_from_another_server_learns_who_runs_the_space() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let endpoint = &bob.member.endpoint;
    let told = endpoint.space_inventories(space).await.unwrap();
    assert!(
        told.operator_statements
            .iter()
            .any(|statement| statement.contains("Operator of A"))
    );
    // As the word of his own server it does not count.
    let statement = rtk_kt::sign_operator_statement(operator(), &world.a_pki.broker).unwrap();
    let refused = endpoint
        .record_broker_operator_statement(statement, None, None)
        .await;
    assert_eq!(refused.unwrap_err().outcome(), Outcome::SignatureInvalid);
    talk(&alice, &bob, space).await;
    world.close([alice, bob]).await;
}

/// A and C both sequence spaces of Bob at B. Run this same scenario with either transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forty_sends_to_a_silent_partner_and_another_leave_room_at_home() {
    let mut world = World::peered().await;
    let mut c = world.b_pki.separate_org(15);
    let site = Site::other(&world.env, &world.ca, "c.peers.test", c.org, "c.example").await;
    c.broker = broker_key(&site.seed);
    world.b.take().unwrap().stop().await;
    let [(a, _), (b, peer)] = world.sites.as_ref().unwrap();
    let third = site
        .start(
            &world.env,
            vec![b.as_peer(&world.ca)],
            trusting(&c, &world.b_pki),
        )
        .await;
    let mut options = trusting(&world.a_pki, &world.b_pki);
    options.trust.as_mut().unwrap().push(anchor(&c));
    world.b = Some(
        b.start(
            &world.env,
            vec![peer.clone(), site.as_peer(&world.ca)],
            options,
        )
        .await,
    );
    wait_peered(world.bobs(), a.id()).await;
    wait_peered(world.bobs(), site.id()).await;
    let (alice, bob, first) = together(&world, true).await;
    let endpoint = &bob.member.endpoint;
    let ca = world.env.ca.cert_der().to_vec();
    let both = world.b_pki.partners(vec![
        world.a_pki.connection(world.alices().addr, ca.clone()),
        c.connection(third.addr, ca.clone()),
    ]);
    endpoint.trust_partners(Some(both)).await.unwrap();
    let member = sdk::Member::enroll_org_managed(&c, 9103).await;
    let client = client(&world.env, &c, &member, third.addr);
    client.connected(sdk::WAIT).await.unwrap();
    let carol = Seat { member, client };
    let list = c.partners(vec![world.b_pki.connection(world.bobs().addr, ca)]);
    carol
        .member
        .endpoint
        .trust_partners(Some(list))
        .await
        .unwrap();
    let statement = rtk_kt::sign_operator_statement(operator(), &c.broker).unwrap();
    carol
        .member
        .endpoint
        .record_broker_operator_statement(statement, None, None)
        .await
        .unwrap();
    sdk::introduce(&carol.member, &bob.member).await;
    let home = own_space(&world, &bob).await;
    let removal = own_space(&world, &bob).await;
    let guest = sdk::Member::enroll_org_managed(&world.b_pki, 9104).await;
    sdk::introduce(&bob.member, &guest).await;
    let conn = crate::client(&world.env, &world.b_pki, &guest, world.bobs().addr);
    conn.connected(sdk::WAIT).await.unwrap();
    let guest = Seat {
        member: guest,
        client: conn,
    };
    joins(&bob, &guest, removal).await;
    let mut away = vec![first];
    for i in 1..40 {
        let (pki, owner) = if i % 2 == 0 {
            (&world.a_pki, &alice)
        } else {
            (&c, &carol)
        };
        let space = owner
            .member
            .endpoint
            .create_space(
                pki.template(rtk_policy::SpaceTemplate::Team),
                SpaceKind::Group,
            )
            .await
            .unwrap();
        owner
            .member
            .endpoint
            .publish_space(&owner.client, space)
            .await
            .unwrap();
        owner.client.flush();
        joins(owner, &bob, space).await;
        away.push(space);
    }
    world.observed.silent.lock().unwrap().extend(&away);
    for space in &away {
        let thread = endpoint.space_info(*space).await.unwrap().main_thread;
        endpoint
            .send_text(*space, thread, "waiting".into())
            .await
            .unwrap();
    }
    let mut previous = None;
    for round in 0..2 {
        if round == 1 {
            bob.client.reconnect();
        }
        bob.client.flush();
        // Let all the subscriptions and retry timers settle before timing the home send.
        let pressure = async {
            loop {
                {
                    let waiting = world.observed.waiting.lock().unwrap();
                    if waiting.session != previous && waiting.recent() >= 31 {
                        break waiting.session.unwrap();
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        };
        let session = tokio::time::timeout(PATIENCE, pressure)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "round {round}: {} recent foreign sends, client {:?}",
                    world.observed.waiting.lock().unwrap().recent(),
                    bob.client.status().borrow()
                );
            });
        previous = Some(session);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            say(&bob.member, &bob.client, home, "still here").await;
            if round == 1 {
                // The automatic remover calls remove_device then waits for this outbox entry.
                let id = endpoint
                    .remove_device(removal, guest.member.device)
                    .await
                    .unwrap();
                bob.client.wait_accepted(id, sdk::WAIT).await.unwrap();
                assert!(
                    !endpoint
                        .space_info(removal)
                        .await
                        .unwrap()
                        .devices
                        .contains(&guest.member.device)
                );
            }
        })
        .await
        .expect("home sends while both partners are silent");
        assert_eq!(
            world.observed.waiting.lock().unwrap().session,
            Some(session)
        );
    }
    assert_eq!(
        texts(&bob.member, home).await,
        ["at home", "still here", "still here"]
    );
    world.close([alice, bob, carol, guest]).await;
    third.stop().await;
}

/// A connection on which every answer about the state of a space takes its time.
struct Slow<C>(C);
struct SlowTransport<T> {
    transport: T,
    /// What came and is not due yet. It stays here when whoever waits for it stops waiting.
    held: Option<(tokio::time::Instant, rtk_proto::Frame)>,
}
const PAUSE: std::time::Duration = std::time::Duration::from_secs(4);

impl<C: rtk_sdk::Connector> rtk_sdk::Connector for Slow<C> {
    type Transport = SlowTransport<C::Transport>;
    async fn connect(&mut self) -> rtk_sdk::Result<(Self::Transport, Option<[u8; 32]>)> {
        let (transport, exporter) = self.0.connect().await?;
        let transport = SlowTransport {
            transport,
            held: None,
        };
        Ok((transport, exporter))
    }
}
impl<T: rtk_proto::FrameTransport> rtk_proto::FrameTransport for SlowTransport<T> {
    fn max_frame_len(&self) -> usize {
        self.transport.max_frame_len()
    }
    async fn send(&mut self, frame: rtk_proto::Frame) -> Result<(), rtk_proto::TransportError> {
        self.transport.send(frame).await
    }
    async fn recv(&mut self) -> Result<rtk_proto::Frame, rtk_proto::TransportError> {
        if self.held.is_none() {
            let frame = self.transport.recv().await?;
            let slow = frame.op == "burn.sync" || frame.op.starts_with("endpoint.");
            let pause = if slow { PAUSE } else { Default::default() };
            self.held = Some((tokio::time::Instant::now() + pause, frame));
        }
        if let Some((due, _)) = &self.held {
            tokio::time::sleep_until(*due).await;
        }
        let (_, frame) = self.held.take().expect("a frame is held");
        Ok(frame)
    }
}

/// Bob shares six spaces with a server that is slow. After a restart one round cannot ask about each.
/// All of them are read again after its first two answers, and the rounds after it go on where it
/// stopped until nothing is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_server_leaves_no_space_waiting() {
    logged();
    let world = World::peered().await;
    let (alice, mut bob, first) = together(&world, true).await;
    let mut spaces = vec![first];
    for _ in 0..5 {
        let (template, kind) = (rtk_policy::SpaceTemplate::Team, SpaceKind::Group);
        let space = opened(&world, &alice, template, kind).await;
        joins(&alice, &bob, space).await;
        spaces.push(space);
    }
    bob.client.close().await;
    for space in &spaces {
        say(&alice.member, &alice.client, *space, "while he was away").await;
    }
    bob.member.reopen(&world.b_pki).await;
    let address = world.bobs().addr;
    let connector = connector(&world.env, &world.b_pki, address);
    bob.client = BrokerClient::start_bootstrap(bob.member.endpoint.clone(), Slow(connector));
    bob.client.connected(sdk::WAIT).await.unwrap();
    bob.client.flush();
    bob.client.follow_partners().await.unwrap();
    let endpoint = &bob.member.endpoint;
    assert!(
        endpoint.partners_due().await.unwrap(),
        "one round does not get through all of them"
    );
    for space in &spaces {
        has(&bob, *space, &["while he was away"]).await;
    }
    for _ in 0..4 {
        if endpoint.partners_due().await.unwrap() {
            bob.client.follow_partners().await.unwrap();
        }
    }
    assert!(!endpoint.partners_due().await.unwrap());
    world.close([alice, bob]).await;
}

#[test]
fn a_colleague_sees_the_partner_before_accepting() {
    on_stack(colleague_invitation);
}

async fn colleague_invitation() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    let dora = seat_in(&world, false, 9104).await;
    let [list, _] = world.partners();
    dora.member
        .endpoint
        .trust_partners(Some(list))
        .await
        .unwrap();
    sdk::introduce(&alice.member, &dora.member).await;
    let host = &alice.member.endpoint;
    let label = host.space_info(space).await.unwrap().label_text;
    assert!(label.contains("Member home broker"), "control: {label}");
    assert!(
        label.contains(rtk_sdk::PARTNER_EXPOSURE),
        "the space itself says who sees what of it: {label}"
    );
    let invitation = host.invite(space, dora.member.principal).await.unwrap();
    let endpoint = &dora.member.endpoint;
    let decision = endpoint.consider_invitation(invitation).await.unwrap();
    assert!(
        matches!(decision, rtk_sdk::JoinDecision::Held { .. }),
        "{decision:?}"
    );
    let held = endpoint.airlock().await.unwrap();
    let held = held.iter().find(|held| held.space == space).unwrap();
    let text = endpoint.proposal(held.proposal).await.unwrap().text;
    assert!(
        text.contains("partner organization") && text.contains(rtk_sdk::PARTNER_EXPOSURE),
        "{text}"
    );
    world.close([alice, bob, dora]).await;
}

#[test]
fn two_partner_guests_join_an_open_link_without_creator_approval() {
    on_stack(two_guests);
}

async fn two_guests() {
    let world = World::peered().await;
    let (alice, bob) = seated(&world).await;
    let carol = seat_in(&world, true, 9103).await;
    let [a, b] = world.partners();
    let host = &alice.member.endpoint;
    host.trust_partners(Some(a)).await.unwrap();
    let space = opened(
        &world,
        &alice,
        rtk_policy::SpaceTemplate::Community,
        SpaceKind::Group,
    )
    .await;
    alice.client.register_endpoint_state().await.unwrap();
    let expiry = host
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(30));
    let (link, url) = guest_link_with(&world, &alice, space, expiry, false, 2).await;
    for guest in [&bob, &carol] {
        guest
            .member
            .endpoint
            .trust_partners(Some(b.clone()))
            .await
            .unwrap();
        assert_eq!(
            complete_guest(&world, &alice, guest, space, link, &url, false).await,
            rtk_sdk::JoinStatus::Admitted
        );
    }
    let guests = host.link_guests(space, link).await.unwrap();
    assert_eq!(guests.len(), 2);
    for guest in [&bob, &carol] {
        assert!(guests.contains(&guest.member.principal));
    }
    world.close([alice, bob, carol]).await;
}

async fn complete_guest(
    world: &World,
    alice: &Seat,
    bob: &Seat,
    space: SpaceId,
    link: rtk_types::LinkId,
    url: &str,
    approval: bool,
) -> rtk_sdk::JoinStatus {
    let visitor = &bob.member.endpoint;
    let port = world.alices().addr.port();
    let network = sdk::loopback_network(&world.env.ca, world.b_pki.clock.clone(), &[port]);
    let ticket = visitor.open_join_ticket(url, None, &network).await.unwrap();
    let (_, seen) = visitor.redeem_join_ticket(ticket).await.unwrap();
    assert_eq!((seen.space, seen.link), (space, link));
    finish_guest(alice, bob, &seen, approval).await
}

async fn finish_guest(
    alice: &Seat,
    bob: &Seat,
    seen: &rtk_sdk::LinkRedemption,
    approval: bool,
) -> rtk_sdk::JoinStatus {
    let (space, link) = (seen.space, seen.link);
    let (host, visitor) = (&alice.member.endpoint, &bob.member.endpoint);
    let mut approved = false;
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        visitor.drive_pending_joins(&bob.client).await.unwrap();
        host.drive_pending_joins(&alice.client).await.unwrap();
        if !approved && let Some(waiting) = host.link_redeemers(link).await.unwrap().first() {
            assert!(approval);
            assert_eq!(waiting.device, bob.member.device);
            assert_eq!(waiting.code, seen.code);
            assert!(visitor.space_info(space).await.is_err());
            let proposal = waiting.proposal.unwrap();
            let answer = sdk::confirmed(&alice.member, proposal).await;
            host.confirm_redemption(proposal, answer).await.unwrap();
            approved = true;
        }
        if let Some(held) = visitor
            .airlock()
            .await
            .unwrap()
            .iter()
            .find(|h| h.space == space)
        {
            let prompt = visitor.proposal(held.proposal).await.unwrap();
            assert!(
                prompt.text.contains("metadata for the entire space"),
                "{}",
                prompt.text
            );
            sdk::accept_from_airlock(&bob.member, space).await;
        }
        let progress = visitor.join_progress(seen.request).await.unwrap().unwrap();
        if progress.status != rtk_sdk::JoinStatus::Pending {
            assert_eq!(approved, approval);
            return progress.status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{:?}",
            progress.status
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Replacing a route after opening a ticket does not authorize forwarding that ticket to the new destination.
#[test]
fn a_pending_ticket_is_bound_to_its_original_partner_route() {
    on_stack(replaced_route);
}

async fn replaced_route() {
    let world = World::peered().await;
    let (alice, bob) = seated(&world).await;
    let (host, visitor) = (&alice.member.endpoint, &bob.member.endpoint);
    let [a, b] = world.partners();
    host.trust_partners(Some(a)).await.unwrap();
    visitor.trust_partners(Some(b)).await.unwrap();
    let space = opened(
        &world,
        &alice,
        rtk_policy::SpaceTemplate::Team,
        SpaceKind::Group,
    )
    .await;
    alice.client.register_endpoint_state().await.unwrap();
    let expiry = host
        .now()
        .saturating_add(rtk_types::DurationMs::from_mins(30));
    let (link, url) = guest_link(&world, &alice, space, expiry).await;
    let mut address = world.alices().addr;
    let network =
        sdk::loopback_network(&world.env.ca, world.b_pki.clock.clone(), &[address.port()]);
    let ticket = visitor
        .open_join_ticket(&url, None, &network)
        .await
        .unwrap();
    let (_, seen) = visitor.redeem_join_ticket(ticket).await.unwrap();
    address.set_port(rtk_testkit::free_port());
    let moved = world
        .a_pki
        .connection(address, world.env.ca.cert_der().to_vec());
    visitor
        .trust_partners(Some(world.b_pki.partners(vec![moved])))
        .await
        .unwrap();
    assert_eq!(
        settled(&bob, seen.request).await,
        rtk_sdk::JoinStatus::Failed(Outcome::TargetMismatch)
    );
    assert!(host.link_redeemers(link).await.unwrap().is_empty());
    let [_, restored] = world.partners();
    visitor.trust_partners(Some(restored)).await.unwrap();
    assert_eq!(
        complete_guest(&world, &alice, &bob, space, link, &url, true).await,
        rtk_sdk::JoinStatus::Admitted
    );
    world.close([alice, bob]).await;
}

/// Two brokers home the same organization. The ticket names the second, and the first
/// answers discovery questions but must never receive the redemption.
#[test]
fn only_the_named_home_receives_a_partner_ticket() {
    on_stack(second_home);
}

async fn second_home() {
    let mut world = World::peered().await;
    world.b.take().unwrap().stop().await;
    let [(issuer, _), (home, pinned)] = world.sites.as_ref().unwrap();
    let key = FakePeer::key_below(issuer.id().min(home.id()));
    let first = Peer {
        key: key.verifying_key(),
        name: "first.peers.test".into(),
        address: ([127, 0, 0, 1], rtk_testkit::free_port()).into(),
        handle_domains: Default::default(),
        ..pinned.clone()
    };
    let cert = world.ca.issue(&first.name);
    world.b = Some(
        home.start(
            &world.env,
            vec![first, pinned.clone()],
            trusting(&world.a_pki, &world.b_pki),
        )
        .await,
    );
    let mut earlier = FakePeer::connect(home, &world.ca, &cert, key, None).await;
    wait_peered(world.bobs(), earlier.id).await;
    wait_peered(world.bobs(), issuer.id()).await;
    wait_peered(world.alices(), home.id()).await;
    assert!(earlier.id < issuer.id());
    let visit = async {
        let (alice, bob) = seated(&world).await;
        let [a, b] = world.partners();
        let host = &alice.member.endpoint;
        host.trust_partners(Some(a)).await.unwrap();
        bob.member.endpoint.trust_partners(Some(b)).await.unwrap();
        let space = opened(
            &world,
            &alice,
            rtk_policy::SpaceTemplate::Team,
            SpaceKind::Group,
        )
        .await;
        alice.client.register_endpoint_state().await.unwrap();
        let expiry = host
            .now()
            .saturating_add(rtk_types::DurationMs::from_mins(30));
        let (link, url) = guest_link(&world, &alice, space, expiry).await;
        assert_eq!(
            complete_guest(&world, &alice, &bob, space, link, &url, true).await,
            rtk_sdk::JoinStatus::Admitted
        );
        assert_eq!(
            host.link_guests(space, link).await.unwrap(),
            [bob.member.principal]
        );
        [alice, bob]
    };
    let watch = async {
        loop {
            match earlier
                .recv(PATIENCE)
                .await
                .expect("first home remains connected")
            {
                PeerMessage::Request { id, frame, .. } => {
                    assert_ne!(frame.op, rtk_links::tickets::REDEEM);
                    let refused = rtk_proto::Refused {
                        outcome: Outcome::NotFound,
                    };
                    earlier
                        .send(&PeerMessage::Response {
                            id,
                            frames: vec![rtk_proto::Frame::wrap(frame.corr, &refused).unwrap()],
                        })
                        .await;
                }
                PeerMessage::Locate { id, .. } => {
                    earlier
                        .send(&PeerMessage::Located { id, relays: None })
                        .await
                }
                _ => {}
            }
        }
    };
    let seats = tokio::select! {
        seats = visit => seats,
        () = watch => unreachable!(),
    };
    world.close(seats).await;
}
/// §7.11, §18.6. Submit directly so that the maker sends no secret word.
/// No refresh of the partner feed between the commit and the observation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_end_crosses_the_link_live_and_on_member_resume() {
    use rtk_broker::wire::{RevokeSubmit, SecretRevocationAck};
    use rtk_proto::{RevocationId, RevocationTarget};
    use rtk_sdk::{SecretEnd, SecretStanding};
    use rtk_types::Generation;
    let mut world = World::peered().await;
    let clock = sdk::OffClock::default();
    world.b_pki.clock = std::sync::Arc::new(clock.clone());
    let (alice, mut bob, space) = together(&world, true).await;
    let (payload, gift) = gifts::sealed(&alice.member, space, 1, 1, &[&bob.member]).await;
    gifts::post((&alice.member, &alice.client), space, payload).await;
    let head = alice
        .member
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .cursor;
    sdk::eventually(&bob.member.endpoint, || async {
        bob.member.endpoint.space_info(space).await.unwrap().cursor >= head
    })
    .await;
    bob.client.follow_partners().await.unwrap();
    bob.member
        .endpoint
        .require_secret_standing(gift)
        .await
        .unwrap();
    let submit = async |seat: &Seat, id: u8, through: Option<Generation>| {
        let handle = gift.handle;
        let target = match through {
            Some(through) => RevocationTarget::SecretThrough {
                space,
                handle,
                through,
            },
            None => RevocationTarget::Secret { space, handle },
        };
        let answer: SecretRevocationAck = seat
            .client
            .request(
                &RevokeSubmit {
                    id: RevocationId::from_bytes([id; 16]),
                    target,
                    compromised_since: None,
                    requested_at: seat.member.endpoint.now(),
                },
                WAIT,
            )
            .await
            .unwrap();
        assert!(matches!(answer, SecretRevocationAck::Committed { .. }));
        answer
    };
    // This member's home broker cannot sign for the space. Even a genuine
    // annotation cannot be attached to a broader revocation over a gap.
    let end = rtk_broker::endpoint_feeds::RevokedSecret {
        space,
        handle: gift.handle,
        issuer: gift.creator,
        through: None,
    };
    let notice = rtk_broker::wire::Notice::SecretRevoked(end);
    let proposed = rtk_proto::DeliveryAnnotation {
        space,
        seq: rtk_types::Seq(head.0 + 10),
        generation: Generation(1),
        delivered_at: bob.member.endpoint.now(),
        wake_granted: rtk_types::WakeLevel::None,
        wake_window: None,
        header_digest: notice.digest().unwrap(),
        epoch: 1,
        franking_tag: rtk_crypto::FrankingTag([0; 32]),
        readmitted: None,
        proven_parent: None,
        request_hop_limit: None,
        claim_exhausted: false,
    };
    for (key, body) in [
        (&world.b_pki.broker, notice),
        (
            &world.a_pki.broker,
            rtk_broker::wire::Notice::SecretRevoked(rtk_broker::endpoint_feeds::RevokedSecret {
                through: Some(Generation(1)),
                ..end
            }),
        ),
    ] {
        let signed = rtk_proto::Signed::sign(proposed.clone(), key).unwrap();
        let delivery = rtk_broker::wire::NoticeDeliver::new(signed, body, None);
        assert!(
            bob.member
                .endpoint
                .apply_initial_broker_notice(delivery)
                .await
                .is_err()
        );
    }
    // A different issuer cannot close this handle or consume its dedup key.
    submit(&bob, 1, None).await;
    say(
        &alice.member,
        &alice.client,
        space,
        "after the other issuer",
    )
    .await;
    has(&bob, space, &["after the other issuer"]).await;
    bob.member
        .endpoint
        .require_secret_standing(gift)
        .await
        .unwrap();
    let first = submit(&alice, 2, Some(Generation(1))).await;
    sdk::eventually(&bob.member.endpoint, || async {
        gifts::standing(&bob.member, gift).await == SecretStanding::Ended(SecretEnd::Replaced)
    })
    .await;
    assert_eq!(first, submit(&alice, 3, Some(Generation(1))).await);
    let (payload, next) = gifts::sealed(&alice.member, space, 1, 2, &[&bob.member]).await;
    gifts::post((&alice.member, &alice.client), space, payload).await;
    let head = alice
        .member
        .endpoint
        .space_info(space)
        .await
        .unwrap()
        .cursor;
    sdk::eventually(&bob.member.endpoint, || async {
        bob.member.endpoint.space_info(space).await.unwrap().cursor >= head
    })
    .await;
    bob.client.follow_partners().await.unwrap();
    bob.member
        .endpoint
        .require_secret_standing(next)
        .await
        .unwrap();
    bob.client.close().await;
    let broker = world.b.take().unwrap();
    let address = broker.addr;
    broker.stop().await;
    submit(&alice, 4, None).await;
    clock.set(301_000);
    assert_eq!(
        bob.member
            .endpoint
            .require_secret_standing(next)
            .await
            .unwrap_err()
            .outcome(),
        Outcome::PolicyInputStale
    );
    clock.set(0);
    world.starts(1, address).await;
    // No in-memory queue survives at the sequencer either.
    let sequencer = world.a.take().unwrap();
    let original = sequencer.addr;
    sequencer.stop().await;
    world.starts(0, original).await;
    bob.client = client(&world.env, &world.b_pki, &bob.member, world.bobs().addr);
    bob.client.connected(WAIT).await.unwrap();
    bob.client.flush();
    sdk::eventually(&bob.member.endpoint, || async {
        gifts::standing(&bob.member, next).await
            == SecretStanding::Ended(SecretEnd::Revoked { burned: false })
    })
    .await;
    bob.client.follow_partners().await.unwrap();
    assert!(matches!(
        gifts::standing(&bob.member, next).await,
        SecretStanding::Ended(SecretEnd::Revoked { .. })
    ));
    world.close([alice, bob]).await;
}

/// §7.11, §18.1. The home broker forwards a separate reader's challenge.
/// Only the sequencer can answer it and the reader retains its own prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_custodians_question_survives_the_home_relay_and_partner_restart() {
    use rtk_proto::endpoint_feeds::{FeedQuery, FeedSnapshot, verified};
    let mut world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    bob.client.follow_partners().await.unwrap();
    let peer = world.a_pki.broker.verifying_key();
    let home = world.b_pki.broker.verifying_key();
    let mut query = FeedQuery {
        control_after: None,
        nonce: [43; 32],
        device: bob.member.device,
        spaces: vec![space],
        cursors: vec![],
    };
    let page = bob.client.custodian_feed(query.clone()).await.unwrap();
    let proof = page.admission.unwrap();
    let permission =
        rtk_proto::admission::verified(&proof, &home, &peer, bob.member.principal, space)
            .unwrap()
            .unwrap();
    assert_eq!(permission.device, query.device);
    assert_eq!(permission.org, world.b_pki.org);
    let signed: rtk_proto::Signed<FeedSnapshot> = rtk_codec::from_slice(&page.snapshot).unwrap();
    assert!(verified(&signed, &query, &home).is_err());
    let first = verified(&signed, &query, &peer).unwrap();
    assert!(first.feeds.is_some());
    query.cursors.clone_from(&first.cursors);
    query.nonce = [56; 32];
    let mut wrong = query.clone();
    wrong.device = alice.member.device;
    assert!(
        matches!(bob.client.custodian_feed(wrong).await,Err(e) if e.outcome()==Outcome::PolicyDenied)
    );
    let address = world.alices().addr;
    world.a.take().unwrap().stop().await;
    assert!(
        matches!(bob.client.custodian_feed(query.clone()).await,Err(e) if e.outcome()==Outcome::PolicyInputStale)
    );
    world.starts(0, address).await;
    bob.client.follow_partners().await.unwrap();
    let again = bob.client.custodian_feed(query.clone()).await.unwrap();
    let signed = rtk_codec::from_slice(&again.snapshot).unwrap();
    assert!(verified(&signed, &query, &peer).unwrap().feeds.is_some());
    bob.member.endpoint.trust_partners(None).await.unwrap();
    assert!(
        matches!(bob.client.custodian_feed(query).await,Err(e) if e.outcome()==Outcome::NotAdmitted)
    );
    world.close([alice, bob]).await;
}

/// §7.11, §18.1. A sequencer's receipt that lacks the home's opening proves nothing to a custodian. A
/// device keeps no such answer, and one that is stored all the same is replaced by a whole one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_incomplete_admission_receipt_is_replaced_before_the_custodian_needs_it() {
    use rtk_broker::wire::{IdentityMembership, IdentityMembershipAccepted};
    use rtk_proto::{Signed, admission::AdmissionReceipt};
    const KEPT: &str = "identity-membership-upgraded";
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    bob.client.follow_partners().await.unwrap();
    let peer = world.a_pki.broker.verifying_key();
    let home = world.b_pki.broker.verifying_key();
    let principal = bob.member.principal;
    let feed = async |nonce| {
        let query = rtk_proto::endpoint_feeds::FeedQuery {
            control_after: None,
            nonce: [nonce; 32],
            device: bob.member.device,
            spaces: vec![space],
            cursors: vec![],
        };
        let page = bob.client.custodian_feed(query).await.unwrap();
        *page.admission.unwrap()
    };
    let store = || rusqlite::Connection::open(&bob.member.db).unwrap();
    let kept = || -> Option<Signed<AdmissionReceipt>> {
        let read = store().query_row(
            "SELECT value FROM sdk_records WHERE kind=?1 AND key=?2",
            rusqlite::params![KEPT, space.as_bytes()],
            |row| row.get::<_, Vec<u8>>(0),
        );
        match read {
            Ok(bytes) => Some(rtk_codec::from_slice(&bytes).unwrap()),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(error) => panic!("{error}"),
        }
    };
    let proves = |receipt: &Signed<AdmissionReceipt>| {
        rtk_proto::admission::verified(receipt, &home, &peer, principal, space)
            .is_ok_and(|permission| permission.is_some())
    };

    // The background scan gets a receipt that both brokers signed, without the opening.
    let certificate = bob.member.facts.chain[0].certificate.clone();
    let (home_key, sequencer_key) = (world.b_pki.broker.clone(), world.a_pki.broker.clone());
    let answered = std::sync::Arc::new(std::sync::Mutex::new(None));
    let seen = answered.clone();
    let now = bob.member.endpoint.now();
    let faulty = world.b_pki.sqlite_broker();
    faulty.answer(
        rtk_broker::wire::ops::IDENTITY_MEMBERSHIP,
        Box::new(move |_, _, frame| {
            let asked: IdentityMembership = rtk_codec::from_slice(&frame.body).unwrap();
            let validation = rtk_proto::admission::ValidatedAdmission {
                home_nonce: None,
                certificate: certificate.clone(),
                permission: asked.permission,
            };
            let receipt = AdmissionReceipt {
                validation: Signed::sign(validation, &home_key).unwrap(),
                generation: rtk_types::Generation(1),
                joined_at: rtk_types::Seq(1),
                accepted_at: now,
            };
            let receipt = Signed::sign(receipt, &sequencer_key).unwrap();
            *seen.lock().unwrap() = Some(receipt.clone());
            Ok(rtk_codec::to_vec(&IdentityMembershipAccepted { receipt }).unwrap())
        }),
    );
    let other = BrokerClient::start(bob.member.endpoint.clone(), faulty.connector());
    other.connected(WAIT).await.unwrap();
    let _ = bob.member.endpoint.sync_member_identities(&other).await;
    other.close().await;
    let incomplete = answered.lock().unwrap().take().expect("the scan asked");
    assert!(!proves(&incomplete));
    assert!(proves(&feed(61).await));
    assert!(proves(&kept().unwrap()));

    // An earlier build may have stored such a receipt. The feed replaces it, and so does the scan.
    let plant = || {
        let store = store();
        store.busy_timeout(WAIT).unwrap();
        let changed = store.execute(
            "UPDATE sdk_records SET value=?3 WHERE kind=?1 AND key=?2",
            rusqlite::params![
                KEPT,
                space.as_bytes(),
                rtk_codec::to_vec(&incomplete).unwrap()
            ],
        );
        assert_eq!(changed.unwrap(), 1);
        assert!(!proves(&kept().unwrap()));
    };
    plant();
    assert!(proves(&feed(62).await));
    assert!(proves(&kept().unwrap()));
    plant();
    let endpoint = &bob.member.endpoint;
    // A round that finds the list of spaces at its end begins it anew the next time.
    for _ in 0..2 {
        endpoint.sync_member_identities(&bob.client).await.unwrap();
    }
    assert!(proves(&kept().unwrap()));
    world.close([alice, bob]).await;
}

#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/deployment.rs"]
mod deployment;
#[cfg(target_os = "linux")]
#[path = "../../rtk-bridges/tests/support/enrollment.rs"]
mod enrollment;
#[cfg(target_os = "linux")]
use rtk_bridges::{Platform, outbound::operation_descriptors};
#[cfg(target_os = "linux")]
#[path = "../../rtkd-core/tests/support/member_daemon.rs"]
mod member_daemon;
#[cfg(target_os = "linux")]
mod world {
    pub struct Base {
        pub world: super::deployment::Deployment,
        pub alice: super::sdk::Member,
        pub a: std::sync::Arc<rtk_sdk::BrokerClient>,
    }
}
#[cfg(target_os = "linux")]
#[path = "support/secret_parties.rs"]
mod parties;
#[cfg(target_os = "linux")]
#[path = "support/partner_secrets.rs"]
mod partner_secrets;

/// The partner's log signs two histories, after Bob compared views with somebody of it. His other
/// spaces, which his daemon reads at every start, are his own server's and go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_forked_log_shuts_nobody_out_of_their_own_server() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    talk(&alice, &bob, space).await;
    let home = own_space(&world, &bob).await;
    let endpoint = &bob.member.endpoint;
    let view = alice.member.endpoint.comparison(space).await.unwrap();
    endpoint.compare_peer(view).await.unwrap();
    assert_eq!(
        endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    // The same organization, operator and keys, and another log.
    let hidden = sdk::system_pki();
    assert_eq!(hidden.org, world.a_pki.org);
    for seed in 9201..9240 {
        let person = sdk::Member::enroll(&hidden, seed, rtk_proto::PrincipalKind::Human).await;
        let _ = endpoint.record_principal(person.facts.clone()).await;
        if endpoint.partners().await.unwrap().unwrap()[0].contradicted {
            break;
        }
    }
    assert!(
        endpoint.partners().await.unwrap().unwrap()[0].contradicted,
        "control: the partner's log is known to contradict itself"
    );
    assert_eq!(
        endpoint.space_info(home).await.unwrap().state,
        rtk_sdk::SpaceState::Active
    );
    assert_eq!(
        endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Contradicted
    );
    endpoint.verification_answer(space).await.unwrap();
    endpoint.contradictions(space).await.unwrap();
    endpoint.trust_partners(None).await.unwrap();
    assert_eq!(
        endpoint.space_info(space).await.unwrap().state,
        rtk_sdk::SpaceState::Contradicted
    );
    world.close([alice, bob]).await;
}

/// §5.1, §18.1. A partner's disconnected device has no proxied session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_carries_a_partners_offline_text_to_its_sequencer() {
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, true).await;
    bob.client.follow_partners().await.unwrap();
    bob.client.stop().await.unwrap();
    let endpoint = &bob.member.endpoint;
    let info = endpoint.space_info(space).await.unwrap();
    let text = "carried across organizations";
    endpoint
        .send_text(space, info.main_thread, text.into())
        .await
        .unwrap();
    carry_twice(&alice, &bob, space, info.cursor).await;
    has(&alice, space, &[text]).await;

    // The roster at A still lists the device. B removes it from its own log
    // after the second file was sealed. Neither the file nor A can admit it.
    endpoint
        .send_text(space, info.main_thread, "left before removal".into())
        .await
        .unwrap();
    let file = endpoint
        .export_bundle(
            space,
            info.cursor,
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap()
        .remove(0);
    let identity = endpoint.identity().await.unwrap();
    world
        .bobs()
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.member.principal),
            rtk_kt::KtEntry {
                principal: bob.member.principal,
                devices: Vec::new(),
                custodian_keys: Vec::new(),
                controller_set: identity.credential.statement.controller_set.clone(),
                credentials: vec![identity.credential.statement],
                attributes: Vec::new(),
            },
        )
        .await;
    let report = alice.client.import_bundle(file).await.unwrap();
    assert_eq!(
        report.items.last().unwrap().outcome,
        Some(Outcome::NotAdmitted),
        "{report:?}"
    );
    world.close([alice, bob]).await;
}

async fn carry_twice(courier: &Seat, sender: &Seat, space: SpaceId, after: rtk_types::Seq) {
    let files = sender
        .member
        .endpoint
        .export_bundle(
            space,
            after,
            rtk_proto::MAX_BUNDLE_LEN,
            rtk_proto::MAX_BUNDLE_ITEMS,
        )
        .await
        .unwrap();
    assert_eq!(files.len(), 1);
    for _ in 0..2 {
        let report = courier
            .client
            .import_bundle(files[0].clone())
            .await
            .unwrap();
        assert_eq!(report.items.len(), 1, "{report:?}");
        assert_eq!(report.items[0].outcome, None, "{report:?}");
    }
}
