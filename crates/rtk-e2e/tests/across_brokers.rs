//! Two organizations, each with its own broker and a shipped `rtkd`, and the two brokers peering
//! (PRD §18.1). Their people cannot share a space in this build. Whoever tries is told so at once,
//! in words, and nobody is left waiting for somebody who was never reached.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::peers::{PeerCa, Site};
use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_types::{Confidentiality, Discoverability, Outcome, SpaceId};
use std::time::Duration;
use support::{Daemon, Process, completed};

/// One organization: its person's daemon, and its broker.
struct Org {
    daemon: Daemon,
    up: UpResult,
    _broker: Process,
}

async fn orgs(env: &Env) -> (Org, Org) {
    let ca = PeerCa::new();
    let a = provisioned::Members::new(&[""]).await;
    let b = provisioned::Members::new(&[""]).await;
    let a_site = Site::main(env, &ca, "a.peers.test", a.anchor.org, "a.example");
    let b_site = Site::other(env, &ca, "b.peers.test", b.anchor.org, "b.example").await;
    let anchors = [a.anchor.clone(), b.anchor.clone()];
    let mut started = Vec::new();
    for (members, site, peer) in [(a, &a_site, &b_site), (b, &b_site, &a_site)] {
        members.list_in(&env.path(&format!("{}-process", site.name)));
        let trusted: Vec<_> = anchors.iter().collect();
        let config = site.config(env, &ca, &[peer.as_peer(&ca)], &trusted, "");
        let captures = env.path(&format!("{}-captures", site.name));
        let (broker, address, mode) = Process::broker(&config, &captures, None, false).await;
        assert_eq!(mode, "Serving");
        started.push((members, site.key, broker, address));
    }
    let mut ready = Vec::new();
    for (members, key, broker, address) in started {
        let (mut daemons, remote) = members.attach(env, key, address).await;
        let daemon = daemons.remove(0);
        let request = UpRequest {
            broker: Some(remote),
            display_name: None,
        };
        let up = completed(daemon.call::<ops::Up>(&request).await);
        ready.push(Org {
            daemon,
            up,
            _broker: broker,
        });
    }
    let b = ready.pop().unwrap();
    (ready.pop().unwrap(), b)
}

/// A space of `org` that anybody who knows its ID may ask to join.
async fn open_space(org: &Org) -> SpaceId {
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    let space = SpaceCreateRequest {
        name: "team".into(),
        template: "template.team".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Unlisted,
        required_capabilities: vec![],
        retention: None,
        policy: Some(policy),
        profile: CryptoProfile::Standard,
        history_policy: HistoryPolicy::None,
        archive_custodians: vec![],
        witnesses: None,
        kt_max_staleness: None,
        verified_within: None,
    };
    completed(org.daemon.call::<ops::SpaceCreate>(&space).await).space
}

async fn asks_to_join(org: &Org, space: SpaceId) -> (Outcome, String) {
    let ask = JoinRequest {
        space,
        note: "from the other organization".into(),
        introduction: None,
    };
    refusal(org.daemon.call::<ops::Join>(&ask).await.reply)
}

fn refusal<T: std::fmt::Debug>(reply: Reply<T>) -> (Outcome, String) {
    match reply {
        Reply::Reported {
            outcome, reason, ..
        } => (outcome, reason.unwrap_or_default()),
        reply => panic!("a refusal is expected: {reply:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_of_two_brokers_are_told_that_they_cannot_share_a_space() {
    let env = Env::new(Backend::Sqlite).await.unwrap();
    let (alice, bob) = orgs(&env).await;
    let space = open_space(&alice).await;

    // Until Alice's daemon has published the space's card it is as unknown to Bob as any other.
    // Then he learns that it exists and why he cannot join it.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let reason = loop {
        let (outcome, reason) = asks_to_join(&bob, space).await;
        if outcome == Outcome::CapabilityAbsent {
            break reason;
        }
        assert_eq!(outcome, Outcome::NotFound, "{reason}");
        assert!(tokio::time::Instant::now() < deadline, "the card is shown");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_eq!(
        reason,
        "this space is run by another organization's server, and this version cannot join it"
    );
    // The shipped `rtk` says the same.
    let ask = serde_json::json!({"space": space, "note": "again", "introduction": null});
    let (status, answer) = bob
        .daemon
        .cli(&["join", "--args", &ask.to_string()], None)
        .await;
    assert!(!status.success());
    assert_eq!(answer["reply"]["outcome"], "capability-absent", "{answer}");
    assert_eq!(answer["reply"]["reason"], reason.as_str(), "{answer}");

    // A space that shows nobody a card stays unknown, whichever broker it is at.
    for hidden in [alice.up.solo.space, SpaceId::from_bytes([0x5a; 16])] {
        assert_eq!(asks_to_join(&bob, hidden).await.0, Outcome::NotFound);
    }

    // Nothing was asked of Alice, and Bob is a member of nothing new.
    let page = PageRequest {
        space: Some(space),
        ..Default::default()
    };
    let asked = completed(alice.daemon.call::<ops::JoinList>(&page).await);
    assert!(asked.items.is_empty(), "{asked:?}");
    let spaces = completed(
        bob.daemon
            .call::<ops::SpaceList>(&PageRequest::default())
            .await,
    );
    assert!(spaces.items.iter().all(|held| held.space != space));

    // Alice cannot reach Bob either, and is told that instead of being left to wait for him.
    let contact = DmRequest::Direct {
        target: PrincipalTarget::Id {
            principal: bob.up.principal,
        },
        new: false,
        note: None,
    };
    let (outcome, reason) = refusal(alice.daemon.call::<ops::Dm>(&contact).await.reply);
    assert_eq!(outcome, Outcome::NotFound, "{reason}");
    assert!(reason.contains("another organization"), "{reason}");
}
