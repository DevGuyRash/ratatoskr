//! A deployment with the real broker over WSS and HTTPS, for tests of links (PRD §13.4–13.8).
#![allow(dead_code)]
use std::sync::Arc;

use crate::common::{Member, WAIT, loopback_network};
use rtk_broker::config::OperatorConfig;
use rtk_broker::{BrokerBuilder, BrokerKeys, Leases, ProviderPush, TrustAnchor};
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_links::urls::OpenUrl;
use rtk_net::{Destination, Limits};
use rtk_policy::SpaceTemplate;
use rtk_proto::PrincipalKind;
use rtk_sdk::{BrokerClient, SpaceKind, WssConnector};
use rtk_store::{JournalApplier, PrimaryStore, SqliteJournalStore, SqlitePrimaryStore};
use rtk_testkit::TestCa;
use rtk_types::SpaceId;

pub struct World<P = SqlitePrimaryStore> {
    pub primary: P,
    pub pki: crate::common::Pki,
    pub alice: Member,
    pub client: BrokerClient,
    pub broker: rtk_broker::Broker<P, SqliteJournalStore>,
    pub ca: TestCa,
    pub port: u16,
    pub _dir: tempfile::TempDir,
}

impl<P> World<P> {
    pub fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    /// The network of a holder with no membership: it trusts the test CA and nothing else.
    pub fn holder(&self) -> rtk_net::Network {
        loopback_network(&self.ca, self.pki.clock.clone(), &[self.port])
    }

    /// Fetch the served box exactly as `rtk open` does: only the public URL leaves the host.
    pub async fn fetch(&self, url: &str, redeem: bool) -> Result<Vec<u8>, rtk_links::Error> {
        let mut open = OpenUrl::parse(url).unwrap();
        rtk_links::client::fetch_box(&self.holder(), &mut open, redeem)
            .await
            .map(|bytes| bytes.to_vec())
    }
}

/// What every shipped program lets a broker send at once. The default is for the answer to an
/// ordinary request, and a deposit in a drop box can be ten times as large.
fn frame_limits() -> Limits {
    Limits {
        request_bytes: rtk_proto::MAX_FRAME_LEN,
        response_bytes: rtk_proto::MAX_FRAME_LEN,
        ..Default::default()
    }
}

pub async fn world() -> World {
    broker_world(PrincipalKind::Human, rtk_types::KeyCustody::PrincipalHeld).await
}

pub async fn broker_world(kind: PrincipalKind, custody: rtk_types::KeyCustody) -> World {
    let pki = broker_pki();
    let alice = Member::enroll_with_custody(&pki, 311, kind, pki.feeds(1), custody).await;
    connect_world(pki, alice).await
}

pub fn broker_pki() -> crate::common::Pki {
    broker_pki_at(Arc::new(rtk_env::SystemClock))
}

/// As [`broker_pki`], on `clock`.
pub fn broker_pki_at(clock: Arc<dyn rtk_env::Clock>) -> crate::common::Pki {
    let mut pki = crate::common::Pki::new(clock);
    // The endpoint pins the broker's key: derive both from one seed.
    let mut seed = [0u8; 32];
    rtk_crypto::hkdf_sha256(
        b"ratatoskr.broker.keys/1",
        &[31; 32],
        b"ratatoskr.broker.signing",
        &mut seed,
    )
    .unwrap();
    pki.broker = SigningKey::generate(&mut SeededRng::from_seed(seed), KeyClass::Broker);
    pki
}

pub async fn connect_world(pki: crate::common::Pki, alice: Member) -> World {
    let dir = tempfile::tempdir().unwrap();
    let primary = SqlitePrimaryStore::open(dir.path().join("primary.db")).unwrap();
    let clock = pki.clock.clone();
    with_primary(pki, alice, dir, primary, clock).await
}

pub async fn start<P: PrimaryStore + JournalApplier + Clone + 'static>(
    pki: &crate::common::Pki,
    dir: &tempfile::TempDir,
    primary: P,
    ca: &TestCa,
    clock: Arc<dyn rtk_env::Clock>,
) -> rtk_broker::Broker<P, SqliteJournalStore> {
    builder(pki, dir, primary, ca, clock).start().await.unwrap()
}

pub fn builder<P: PrimaryStore + JournalApplier + Clone + 'static>(
    pki: &crate::common::Pki,
    dir: &tempfile::TempDir,
    primary: P,
    ca: &TestCa,
    clock: Arc<dyn rtk_env::Clock>,
) -> BrokerBuilder<P, SqliteJournalStore> {
    let keys = BrokerKeys::from_seed(&[31; 32], "sdk-links-test").unwrap();
    let leases = Leases::single(keys.broker_id());
    BrokerBuilder::new(
        primary,
        SqliteJournalStore::open(dir.path().join("authority.db")).unwrap(),
        SqliteJournalStore::open(dir.path().join("evidence.db")).unwrap(),
        keys,
        leases,
        clock,
        Arc::new(ca.issue_localhost().server_config()),
        "127.0.0.1:0".parse().unwrap(),
        rtk_broker::operator_statement(&OperatorConfig {
            independence: Default::default(),
            gateway_configs: Vec::new(),
            operator: "SDK integration fixture".into(),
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
        dir.path().join("state"),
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
}

pub async fn with_primary<P: PrimaryStore + JournalApplier + Clone + 'static>(
    pki: crate::common::Pki,
    alice: Member,
    dir: tempfile::TempDir,
    primary: P,
    clock: Arc<dyn rtk_env::Clock>,
) -> World<P> {
    with_limits(pki, alice, dir, primary, clock, Default::default()).await
}

pub async fn with_limits<P: PrimaryStore + JournalApplier + Clone + 'static>(
    pki: crate::common::Pki,
    alice: Member,
    dir: tempfile::TempDir,
    primary: P,
    clock: Arc<dyn rtk_env::Clock>,
    limits: rtk_broker::config::Limits,
) -> World<P> {
    let ca = TestCa::new();
    let broker = builder(&pki, &dir, primary.clone(), &ca, clock)
        .limits(limits)
        .start()
        .await
        .unwrap();
    attach(pki, alice, dir, primary, ca, broker).await
}

pub async fn attach<P: PrimaryStore + JournalApplier + Clone + 'static>(
    pki: crate::common::Pki,
    alice: Member,
    dir: tempfile::TempDir,
    primary: P,
    ca: TestCa,
    broker: rtk_broker::Broker<P, SqliteJournalStore>,
) -> World<P> {
    let identity = alice.endpoint.identity().await.unwrap();
    broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(alice.principal),
            rtk_kt::KtEntry {
                principal: alice.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            pki.now(),
        )
        .await
        .unwrap();
    let port = broker.local_addr().port();
    let client = BrokerClient::start_bootstrap(
        alice.endpoint.clone(),
        WssConnector::new(
            loopback_network(&ca, pki.clock.clone(), &[port]),
            Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
            frame_limits(),
        ),
    );
    client.connected(WAIT).await.unwrap();
    client.register_endpoint_state().await.unwrap();
    World {
        primary,
        pki,
        alice,
        client,
        broker,
        ca,
        port,
        _dir: dir,
    }
}

pub async fn bare_space<P>(world: &World<P>) -> SpaceId {
    bare_space_of(world, SpaceTemplate::Team).await
}

pub async fn bare_space_of<P>(world: &World<P>, template: SpaceTemplate) -> SpaceId {
    bare_space_from(world, world.pki.template(template)).await
}

pub async fn bare_space_from<P>(
    world: &World<P>,
    template: rtk_policy::TemplateDocument,
) -> SpaceId {
    let endpoint = &world.alice.endpoint;
    let space = endpoint
        .create_space(template, SpaceKind::Group)
        .await
        .unwrap();
    endpoint.publish_space(&world.client, space).await.unwrap();
    world.client.register_endpoint_state().await.unwrap();
    world.client.flush();
    space
}

pub async fn shutdown<P: PrimaryStore + JournalApplier + Clone + 'static>(world: World<P>) {
    world.client.stop().await.ok();
    world.broker.shutdown().await;
}

/// Publish the member's credentials without requiring a live session.
pub async fn publish_member<P: PrimaryStore + JournalApplier + Clone + 'static>(
    world: &World<P>,
    member: &Member,
) {
    let identity = member.endpoint.identity().await.unwrap();
    world
        .broker
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(member.principal),
            rtk_kt::KtEntry {
                principal: member.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: Vec::new(),
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: Vec::new(),
            },
            world.pki.now(),
        )
        .await
        .unwrap();
}

/// A session of `member` with the world's broker, which its KT log vouches for.
pub async fn session<P: PrimaryStore + JournalApplier + Clone + 'static>(
    world: &World<P>,
    member: &Member,
) -> BrokerClient {
    publish_member(world, member).await;
    let client = connect(world, member);
    client.connected(WAIT).await.unwrap();
    client
}

/// A client of the world's broker for `member`, whose KT entry it holds already.
pub fn connect<P>(world: &World<P>, member: &Member) -> BrokerClient {
    connect_by(connector(world), member)
}

pub fn connector<P>(world: &World<P>) -> WssConnector {
    let port = world.port;
    WssConnector::new(
        loopback_network(&world.ca, world.pki.clock.clone(), &[port]),
        Destination::parse(&format!("wss://127.0.0.1:{port}/v1/ws")).unwrap(),
        frame_limits(),
    )
}

pub fn connect_by(connector: impl rtk_sdk::Connector, member: &Member) -> BrokerClient {
    let client = BrokerClient::start_bootstrap(member.endpoint.clone(), connector);
    // As every program does once it is attached: from here on it reads and sends.
    client.flush();
    client
}

/// Another principal, a member of `space`, with its own session.
pub async fn second_member<P: PrimaryStore + JournalApplier + Clone + 'static>(
    world: &World<P>,
    space: SpaceId,
    seed: u64,
) -> (Member, BrokerClient) {
    let bob = Member::enroll(&world.pki, seed, PrincipalKind::Agent).await;
    let client = session(world, &bob).await;
    crate::common::introduce(&world.alice, &bob).await;
    crate::common::join(&world.pki, &world.alice, &world.client, &bob, space).await;
    (bob, client)
}

/// Give `member` the role that creates links at L1: no member may by default (§13.8).
pub async fn let_create_links(world: &World, space: SpaceId, member: &Member) {
    let rights = ["link:create:L1", "declassify", "request:root"];
    let given = give_role(world, space, member, &rights).await;
    align(world, space, given).await;
}

/// Alice gives `member` a role with `rights` in `space`. The position it took effect at.
pub async fn give_role(
    world: &World,
    space: SpaceId,
    member: &Member,
    rights: &[&str],
) -> rtk_types::Seq {
    let role = rtk_sdk::RoleWrite {
        role: "helpers".into(),
        expected: rtk_types::Generation(0),
        rights: rights
            .iter()
            .map(|right| rtk_policy::Right::new(*right).unwrap())
            .collect(),
        constraints: Default::default(),
        holders: [member.principal].into(),
        parents: Vec::new(),
        expires: None,
        reason: "they help us".into(),
        stop: Default::default(),
    };
    let id = world
        .alice
        .endpoint
        .write_role(space, role, rtk_sdk::RoleMutation::Create)
        .await
        .unwrap();
    world.client.wait_accepted(id, WAIT).await.unwrap()
}

/// Tell the broker what the role changed at `changed` confers, as the daemon does: until then it lets
/// nobody do what it knows no right of.
pub async fn align(world: &World, space: SpaceId, changed: rtk_types::Seq) {
    let alice = &world.alice.endpoint;
    crate::common::eventually(alice, || async {
        alice.space_info(space).await.unwrap().cursor >= changed
    })
    .await;
    let aligned = alice.align_broker_rights(&world.client, space).await;
    aligned.unwrap();
}

/// A session of `other`, which is another device of `member`'s.
pub async fn second_session(world: &World, member: &Member, other: &Member) -> BrokerClient {
    let mut devices = Vec::new();
    for endpoint in [&member.endpoint, &other.endpoint] {
        devices.push(endpoint.identity().await.unwrap().certificate.statement);
    }
    let credential = &member.facts.credential.statement;
    let entry = rtk_kt::KtEntry {
        principal: member.principal,
        devices,
        custodian_keys: Vec::new(),
        credentials: vec![credential.clone()],
        controller_set: credential.controller_set.clone(),
        attributes: Vec::new(),
    };
    let of = rtk_kt::LookupIdentifier::Principal(member.principal);
    let listed = world.broker.kt_append(of, entry, world.pki.now()).await;
    listed.unwrap();
    let client = connect(world, other);
    client.connected(WAIT).await.unwrap();
    client
}
