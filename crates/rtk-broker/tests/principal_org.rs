//! A principal has one org for good (§4.1, §18.1). A peer's identity authority can sign a credential
//! that names somebody of this broker's org as its own. Their certificates are public, and a first
//! device that certified itself names no org. Such a credential revokes nobody here, and nobody
//! reads or writes with it in their name. Both stores.

mod common;

use std::collections::BTreeSet;

use common::peers::{FakePeer, PeerCa, Site, wait_peered};
use common::*;
use rtk_broker::federation::{MAX_HOPS, Origin, Peer, PeerMessage, Route};
use rtk_crypto::{KeyClass, OsRng, SigningKey};
use rtk_proto::{
    Admitter, AuthorityEvent, CursorRead, Frame, PrincipalKind, RevocationId, RevocationTarget,
    SessionId,
};
use rtk_types::{DeviceId, Outcome, PrincipalId, Seq};

on_both! {
    a_legacy_duplicate_file_needs_operator_action => legacy_duplicates;
    a_peers_org_cannot_revoke_somebody_of_this_one => revoked_by_a_peer;
    a_peers_org_cannot_act_as_somebody_of_this_one => relayed_by_a_peer;
    a_revocation_from_before_the_home_binding_stops_no_link => revoked_before_the_binding;
    a_peers_device_with_a_borrowed_id_shuts_nobody_out => borrowed_device_id;
}

/// Alice, a person of the broker's own org, whose first device certified itself, and a scripted
/// peer that homes `peer_org`.
struct World {
    broker: TestBroker,
    alice: Identity,
    peer_org: Org,
    peer: FakePeer,
    other: TestBroker,
    bob: Identity,
}

async fn world(env: &Env) -> World {
    let peer_org = Org::new(false);
    let ca = PeerCa::new();
    let site = Site::main(env, &ca, "a.peers.test", env.org.id, "a.example");
    let key = FakePeer::key_below(site.id());
    let cert = ca.issue("f.peers.test");
    let pin = Peer {
        key: key.verifying_key(),
        name: "f.peers.test".into(),
        address: std::net::SocketAddr::from(([127, 0, 0, 1], rtk_testkit::free_port())),
        roots: vec![ca.root()],
        orgs: [peer_org.id].into(),
        kt: peer_kt([peer_org.id]),
        handle_domains: BTreeSet::new(),
    };
    let home = Org::new(false);
    let other = Site::other(env, &ca, "b.peers.test", home.id, "b.example").await;
    let bob = home.identity();
    let trust = vec![
        env.org.anchor.clone(),
        peer_org.anchor.clone(),
        home.anchor.clone(),
    ];
    let options = Start {
        trust: Some(trust.clone()),
        ..Start::default()
    };
    let broker = site
        .start(env, vec![pin, other.as_peer(&ca)], options)
        .await;
    let other_id = other.id();
    let other = other
        .start(
            env,
            vec![site.as_peer(&ca)],
            Start {
                trust: Some(trust),
                ..Start::default()
            },
        )
        .await;
    wait_peered(&broker, other_id).await;
    other
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(bob.principal),
            kt_entry_of(bob.principal, &bob.credential, &[&bob.certificate]),
        )
        .await;
    let peer = FakePeer::connect(&site, &ca, &cert, key, None).await;
    wait_peered(&broker, peer.id).await;

    let principal = PrincipalId::from_bytes(random16());
    let device = DeviceId::from_bytes(random16());
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let own = certificate(principal, device, &key, Admitter::Device(device), &key);
    let credential = env.org.credential(principal, PrincipalKind::Human);
    broker
        .running
        .kt_append(
            rtk_kt::LookupIdentifier::Principal(principal),
            kt_entry_of(principal, &credential, &[&own]),
        )
        .await;
    let alice = Identity {
        principal,
        device,
        certificate: own,
        key,
        credential,
    };
    World {
        broker,
        alice,
        peer_org,
        peer,
        other,
        bob,
    }
}

fn route(peer: &FakePeer, message: u8) -> Route {
    Route {
        message: [message; 32],
        path: vec![peer.id],
        hops_left: MAX_HOPS,
    }
}

fn revocation(peer: &FakePeer, message: u8, org: &Org, principal: PrincipalId) -> PeerMessage {
    PeerMessage::Authority {
        issuer: None,
        route: route(peer, message),
        credential: Box::new(org.credential(principal, PrincipalKind::Human)),
        event: Box::new(AuthorityEvent::Revocation {
            id: RevocationId::from_bytes(random16()),
            target: RevocationTarget::Principal(principal),
            compromised_since: None,
            at: now(),
        }),
    }
}

async fn revoked_by_a_peer(env: Env) {
    let mut world = world(&env).await;
    let mut alice = Client::connect(world.broker.addr, &env.ca, &world.alice).await;
    let forged = revocation(&world.peer, 1, &world.peer_org, world.alice.principal);
    world.peer.send(&forged).await;
    // One of its own people after it: the link stood, and both were judged.
    let stolen = world.bob.principal;
    let mut also_forged = revocation(&world.peer, 2, &world.peer_org, stolen);
    if let PeerMessage::Authority { credential, .. } = &mut also_forged {
        let mut claim = credential.statement.clone();
        claim.home_nonce = world.bob.credential.statement.home_nonce;
        **credential = world.peer_org.sign_credential(claim);
    }
    world.peer.send(&also_forged).await;
    let own = world.peer_org.identity().principal;
    let genuine = revocation(&world.peer, 3, &world.peer_org, own);
    world.peer.send(&genuine).await;
    let authority = world.broker.running.authority();
    tokio::time::timeout(WAIT, async {
        while !authority
            .revoked(RevocationTarget::Principal(own))
            .await
            .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the peer revokes its own people");
    let target = RevocationTarget::Principal(world.alice.principal);
    assert!(!authority.revoked(target).await.unwrap());
    assert!(
        !authority
            .revoked(RevocationTarget::Principal(stolen))
            .await
            .unwrap()
    );
    create_space(&mut alice).await;
    alice.close().await;
    drop(world.peer);
    world.other.stop().await;
    world.broker.stop().await;
}

async fn relayed_by_a_peer(env: Env) {
    let mut world = world(&env).await;
    let mut alice = Client::connect(world.broker.addr, &env.ca, &world.alice).await;
    let space = create_space(&mut alice).await;
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 16,
    };
    // Only a member gets the specific refusal of a private-space read.
    // The roster holds Bob's public certificate but no credential or home.
    add_members(&mut alice, space, 0, &[&world.bob]).await;
    let fake = world.peer_org.device_of(world.bob.principal);
    let mut forged = fake.credential.statement.clone();
    forged.home_nonce = world.bob.credential.statement.home_nonce;
    let claims = [
        (
            world.alice.certificate.clone(),
            world
                .peer_org
                .credential(world.alice.principal, PrincipalKind::Human),
            Outcome::NotAdmitted,
        ),
        (
            world.bob.certificate.clone(),
            fake.credential,
            Outcome::TargetUnavailable,
        ),
        (
            world.bob.certificate.clone(),
            world.peer_org.sign_credential(forged),
            Outcome::SignatureInvalid,
        ),
    ];
    for (message, (certificate, credential, expected)) in (1u8..).zip(claims) {
        let origin = Origin {
            forwarders: Vec::new(),
            certificate,
            credential,
            probationary: false,
            authorities: Vec::new(),
        };
        let request = PeerMessage::Request {
            id: 7,
            route: route(&world.peer, message),
            space,
            session: SessionId::from_bytes(random16()),
            origin: Box::new(origin),
            frame: Frame::wrap(5, &read).unwrap(),
        };
        world.peer.send(&request).await;
        let answer = tokio::time::timeout(WAIT, async {
            loop {
                if let Some(PeerMessage::Response { id: 7, frames }) = world.peer.recv(WAIT).await {
                    return frames;
                }
            }
        })
        .await
        .expect("the request is answered");
        assert_eq!(answer.len(), 1);
        assert_eq!(refused(&answer[0]), expected);
    }
    // It took nothing from her either: her own session goes on.
    create_space(&mut alice).await;
    alice.close().await;
    drop(world.peer);
    world.other.stop().await;
    world.broker.stop().await;
}

/// A peer that enrolled people before IDs were tied to an organization still revokes them. Such an
/// entry stays in its journal for good, so it must not end the link, and what follows it applies.
async fn revoked_before_the_binding(env: Env) {
    let mut world = world(&env).await;
    let before = PrincipalId::from_bytes(random16());
    let old = revocation(&world.peer, 1, &world.peer_org, before);
    world.peer.send(&old).await;
    let own = world.peer_org.identity().principal;
    let later = revocation(&world.peer, 2, &world.peer_org, own);
    world.peer.send(&later).await;
    let authority = world.broker.running.authority();
    tokio::time::timeout(WAIT, async {
        while !authority
            .revoked(RevocationTarget::Principal(own))
            .await
            .unwrap()
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the link outlives the old entry");
    assert!(
        !authority
            .revoked(RevocationTarget::Principal(before))
            .await
            .unwrap()
    );
    drop(world.peer);
    world.other.stop().await;
    world.broker.stop().await;
}

/// A device ID is chosen by its holder and every member of a space sees it. One of the peer's own
/// people presents Alice's: it may be refused, but her session goes on, and so does her next one.
async fn borrowed_device_id(env: Env) {
    let mut world = world(&env).await;
    let mut alice = Client::connect(world.broker.addr, &env.ca, &world.alice).await;
    let space = create_space(&mut alice).await;
    let own = world.peer_org.identity();
    let key = SigningKey::generate(&mut OsRng, KeyClass::Device);
    let device = world.alice.device;
    let origin = Origin {
        forwarders: Vec::new(),
        certificate: certificate(own.principal, device, &key, Admitter::Device(device), &key),
        credential: world
            .peer_org
            .credential(own.principal, PrincipalKind::Human),
        probationary: false,
        authorities: Vec::new(),
    };
    let read = CursorRead {
        space,
        after: Seq(0),
        max: 16,
    };
    let request = PeerMessage::Request {
        id: 7,
        route: route(&world.peer, 1),
        space,
        session: SessionId::from_bytes(random16()),
        origin: Box::new(origin),
        frame: Frame::wrap(5, &read).unwrap(),
    };
    world.peer.send(&request).await;
    tokio::time::timeout(WAIT, async {
        loop {
            if let Some(PeerMessage::Response { id: 7, .. }) = world.peer.recv(WAIT).await {
                break;
            }
        }
    })
    .await
    .expect("the request is answered");
    create_space(&mut alice).await;
    alice.close().await;
    let mut again = Client::connect(world.broker.addr, &env.ca, &world.alice).await;
    create_space(&mut again).await;
    again.close().await;
    drop(world.peer);
    world.other.stop().await;
    world.broker.stop().await;
}

async fn legacy_duplicates(env: Env) {
    let dir = env.path("state");
    broker_directory(&dir);
    let file = dir.join("device-duplicates");
    // Two old IDs have exactly the length of one new entry.
    let old = [random16(), random16()].concat();
    std::fs::write(&file, &old).unwrap();
    let Err(rtk_broker::BrokerError::Config(reason)) = env.try_start(Start::default()).await else {
        panic!("legacy duplicate records must stop startup");
    };
    assert!(
        reason.contains("device-duplicates") && reason.contains("revoke"),
        "{reason}"
    );
    assert_eq!(std::fs::read(file).unwrap(), old);
}
