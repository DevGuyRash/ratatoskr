//! Members of two orgs, through the client every shipped daemon runs and real brokers (PRD §18.1):
//! at one broker they share a space, and across two peering brokers the invitation is refused.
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
    BrokerClient::start_bootstrap(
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

    async fn close(self, seats: [Seat; 2]) {
        for seat in seats {
            seat.client.close().await;
        }
        self.a.stop().await;
        if let Some(b) = self.b {
            b.stop().await;
        }
    }
}

fn trusting(a: &sdk::Pki, b: &sdk::Pki) -> Start {
    Start {
        trust: Some(vec![anchor(a), anchor(b)]),
        ..Start::default()
    }
}

/// Alice's direct space for Bob, live at A's broker, and both of them connected.
async fn invited(world: &World) -> (Seat, Seat, SpaceId) {
    let alice = sdk::Member::enroll_org_managed(&world.a_pki, 9101).await;
    // A person: an agent accepts no inviter of another org, whatever its manifest allows.
    let bob = sdk::Member::enroll(&world.b_pki, 9102, rtk_proto::PrincipalKind::Human).await;
    let identity = bob.endpoint.identity().await.unwrap();
    world
        .bobs()
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            rtk_kt::KtEntry {
                principal: bob.principal,
                devices: vec![identity.certificate.statement.clone()],
                custodian_keys: vec![],
                credentials: vec![identity.credential.statement.clone()],
                controller_set: identity.credential.statement.controller_set.clone(),
                attributes: vec![],
            },
        )
        .await;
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
    alice_client.flush();
    bob_client.flush();
    (
        Seat {
            member: alice,
            client: alice_client,
        },
        Seat {
            member: bob,
            client: bob_client,
        },
        space,
    )
}

struct Seat {
    member: sdk::Member,
    client: BrokerClient,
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

/// Alice's endpoint admits Bob's, as the shipped daemons do it.
async fn joins(alice: &Seat, bob: &Seat, space: SpaceId) {
    let (a, b) = (&alice.member.endpoint, &bob.member.endpoint);
    let invitation = a.invite(space, bob.member.principal).await.unwrap();
    let held = b.consider_invitation(invitation).await.unwrap();
    assert!(matches!(held, rtk_sdk::JoinDecision::Held { .. }));
    let offer = sdk::accept_from_airlock(&bob.member, space).await;
    let pending = a.admit(offer).await.unwrap();
    a.bind_native_admission(pending).await.unwrap();
    alice.client.flush();
    a.commit_native_change(&alice.client, pending.commit)
        .await
        .unwrap();
    let welcome = a.welcome(pending).await.unwrap();
    b.accept_welcome(welcome).await.unwrap();
    bob.client.flush();
    // Bob is in once he holds the key the committer sends him right after the commit.
    sdk::eventually(b, || async { b.create_space_locator(space).await.is_ok() }).await;
}

/// What the two do where one broker serves both orgs: the fixture of the test below is sound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_at_one_broker() {
    logged();
    let world = World::shared().await;
    let (alice, bob, space) = invited(&world).await;
    joins(&alice, &bob, space).await;
    say(&alice.member, &alice.client, space, "from one org").await;
    say(&bob.member, &bob.client, space, "from the other").await;
    for seat in [&alice, &bob] {
        sdk::eventually(&seat.member.endpoint, || async {
            texts(&seat.member, space).await == ["from one org", "from the other"]
        })
        .await;
    }
    world.close([alice, bob]).await;
}

/// An endpoint whose own broker does not sequence the space refuses the invitation before its
/// person is asked and before it signs anything (§18.1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invitation_to_a_space_at_another_broker_is_refused_before_any_consent() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = invited(&world).await;
    let endpoint = &alice.member.endpoint;
    let invitation = endpoint.invite(space, bob.member.principal).await.unwrap();
    let endpoint = &bob.member.endpoint;
    let refused = endpoint.consider_invitation(invitation).await.unwrap_err();
    assert_eq!(refused.outcome(), Outcome::CapabilityAbsent);
    assert!(endpoint.airlock().await.unwrap().is_empty());
    assert!(endpoint.spaces().await.unwrap().is_empty());
    world.close([alice, bob]).await;
}
