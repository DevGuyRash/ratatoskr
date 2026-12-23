//! A space sequenced by one broker, used by a member homed at a peer (PRD §18.1, §18.7), through
//! the client every shipped daemon runs and two real brokers.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "../../rtk-sdk/tests/common/mod.rs"]
mod sdk;

use common::peers::{PeerCa, Site, wait_peered};
use common::{Backend, Env, Start};
use rtk_broker::TrustAnchor;
use rtk_crypto::{KeyClass, SeededRng, SigningKey};
use rtk_sdk::{BrokerClient, SpaceKind};
use rtk_types::SpaceId;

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
    }
}

fn client(
    env: &Env,
    pki: &sdk::Pki,
    member: &sdk::Member,
    address: std::net::SocketAddr,
) -> BrokerClient {
    BrokerClient::start(
        member.endpoint.clone(),
        rtk_sdk::WssConnector::new(
            sdk::loopback_network(&env.ca, pki.clock.clone(), &[address.port()]),
            rtk_net::Destination::parse(&format!("wss://{address}/v1/ws")).unwrap(),
            rtk_net::Limits {
                request_bytes: rtk_proto::MAX_FRAME_LEN,
                response_bytes: rtk_proto::MAX_FRAME_LEN,
                ..Default::default()
            },
        ),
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
    a: common::TestBroker,
    b: Option<common::TestBroker>,
}

impl World {
    /// Two brokers that peer, each homing its own org.
    async fn peered() -> Self {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let ca = PeerCa::new();
        let mut a_pki = sdk::system_pki();
        let mut b_pki = a_pki.peer_org(9);
        let a_site = Site::main(&env, &ca, "a.peers.test", a_pki.org, "a.example");
        let b_site = Site::other(&env, &ca, "b.peers.test", b_pki.org, "b.example").await;
        a_pki.broker = broker_key(&a_site.seed);
        b_pki.broker = broker_key(&b_site.seed);
        assert_eq!(a_pki.broker.verifying_key(), a_site.key);
        let options = || trusting(&a_pki, &b_pki);
        let a = a_site
            .start(&env, vec![b_site.as_peer(&ca)], options())
            .await;
        let b = b_site
            .start(&env, vec![a_site.as_peer(&ca)], options())
            .await;
        wait_peered(&a, b_site.id()).await;
        wait_peered(&b, a_site.id()).await;
        World {
            env,
            a_pki,
            b_pki,
            a,
            b: Some(b),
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
            a,
            b: None,
        }
    }

    fn bobs(&self) -> &common::TestBroker {
        self.b.as_ref().unwrap_or(&self.a)
    }
}

fn trusting(a: &sdk::Pki, b: &sdk::Pki) -> Start {
    Start {
        trust: Some(vec![anchor(a), anchor(b)]),
        ..Start::default()
    }
}

/// Bob joins Alice's direct space, and each reads what the other writes.
async fn talk(world: World) {
    let alice = sdk::Member::enroll_org_managed(&world.a_pki, 9101).await;
    // A person: an agent accepts no inviter of another org, whatever its manifest allows.
    let bob = sdk::Member::enroll(&world.b_pki, 9102, rtk_proto::PrincipalKind::Human).await;
    let identity = bob.endpoint.identity().await.unwrap();
    world.bobs().running.kt_append(
        rtk_kt::LookupIdentifier::Principal(bob.principal),
        rtk_kt::KtEntry {
            principal: bob.principal,
            devices: vec![identity.certificate.statement.clone()],
            custodian_keys: vec![],
            credentials: vec![identity.credential.statement.clone()],
            controller_set: identity.credential.statement.controller_set.clone(),
            attributes: vec![],
        },
    );
    sdk::introduce(&alice, &bob).await;
    let alice_client = client(&world.env, &world.a_pki, &alice, world.a.addr);
    let bob_client = client(&world.env, &world.b_pki, &bob, world.bobs().addr);
    alice_client.connected(sdk::WAIT).await.unwrap();
    bob_client.connected(sdk::WAIT).await.unwrap();

    let space = alice
        .endpoint
        .create_space(
            world.a_pki.template(rtk_policy::SpaceTemplate::Direct),
            SpaceKind::Direct {
                peer: bob.principal,
            },
        )
        .await
        .unwrap();
    alice
        .endpoint
        .publish_space(&alice_client, space)
        .await
        .unwrap();
    sdk::join(&world.a_pki, &alice, &alice_client, &bob, space).await;
    say(&alice, &alice_client, space, "from the sequencer's side").await;
    say(&bob, &bob_client, space, "from the peer's side").await;
    for member in [&alice, &bob] {
        sdk::eventually(&member.endpoint, || async {
            texts(member, space).await == ["from the sequencer's side", "from the peer's side"]
        })
        .await;
    }
    alice_client.close().await;
    bob_client.close().await;
    world.a.stop().await;
    if let Some(b) = world.b {
        b.stop().await;
    }
}

async fn texts(member: &sdk::Member, space: SpaceId) -> Vec<String> {
    let mut texts = Vec::new();
    for entry in member.endpoint.history(space).await.unwrap() {
        if entry.kind == rtk_types::Kind::Text
            && let rtk_proto::Payload::Text(text) =
                member.endpoint.body(entry.message).await.unwrap().payload
        {
            texts.push(text.text);
        }
    }
    texts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_at_one_broker() {
    logged();
    talk(World::shared().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_homed_at_a_peer_uses_the_space() {
    logged();
    talk(World::peered().await).await;
}
