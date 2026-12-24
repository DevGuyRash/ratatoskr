//! Members of two orgs share a space, through the client every shipped daemon runs and real brokers
//! (PRD §18.1): at one broker that serves both, and across two that peer, each org with a root, a
//! log and a broker of its own. What lets them is the list of partners each org's administrator
//! signed; without it the invitation is refused.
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
    /// Two brokers that peer, each homing its own org. No endpoint knows of the other org yet.
    async fn peered() -> Self {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let ca = PeerCa::new();
        let mut a_pki = sdk::system_pki();
        let mut b_pki = a_pki.separate_org(9);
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

    /// Both administrators' lists name the other org.
    fn partners(&self) -> [rtk_proto::Signed<rtk_sdk::PartnerList>; 2] {
        let ca = self.env.ca.cert_der().to_vec();
        let a = self.a_pki.connection(self.a.addr, ca.clone());
        let b = self.b_pki.connection(self.bobs().addr, ca);
        [self.a_pki.partners(vec![b]), self.b_pki.partners(vec![a])]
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

/// Alice and Bob, each connected to the own broker. Bob is a person: an agent accepts no inviter of
/// another org, whatever its manifest allows.
async fn seated(world: &World) -> (Seat, Seat) {
    let alice = sdk::Member::enroll_org_managed(&world.a_pki, 9101).await;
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
    let alice_client = client(&world.env, &world.a_pki, &alice, world.a.addr);
    let bob_client = client(&world.env, &world.b_pki, &bob, world.bobs().addr);
    alice_client.connected(sdk::WAIT).await.unwrap();
    bob_client.connected(sdk::WAIT).await.unwrap();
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
    let (alice, bob) = seated(world).await;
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
    let space = opened(world, &alice, template, kind).await;
    bob.client.flush();
    joins(&alice, &bob, space).await;
    (alice, bob, space)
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

/// What the two do where one broker serves both orgs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_at_one_broker() {
    logged();
    let world = World::shared().await;
    let (alice, bob, space) = together(&world, false).await;
    talk(&alice, &bob, space).await;
    world.close([alice, bob]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_of_two_orgs_talk_across_two_brokers() {
    logged();
    let world = World::peered().await;
    let (alice, bob, space) = together(&world, false).await;
    talk(&alice, &bob, space).await;
    // What the sequencer says of revocations and burns there is as current as at home.
    bob.client.refresh_authority().await.unwrap();
    let endpoint = &bob.member.endpoint;
    endpoint.require_fresh_authority().await.unwrap();
    assert!(!endpoint.authority_due().await.unwrap());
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
    assert!(endpoint.authority_due().await.unwrap());
    assert_eq!(texts(&bob.member, space).await.len(), 2);

    bob.client.refresh_authority().await.unwrap();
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
    bob.client.refresh_authority().await.unwrap();
    bob.client.wait_accepted(held, sdk::WAIT).await.unwrap();
    let all = ["from one org", "from the other", "to nobody", "unheard"];
    for seat in [&alice, &bob] {
        has(seat, space, &all).await;
    }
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
