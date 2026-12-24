//! Two organizations, each with its own broker and a shipped `rtkd`, and the two brokers peering
//! (PRD §18.1). Their people cannot share a space in this build. Whoever tries is told so at once,
//! in words, and nobody is left waiting for somebody who was never reached.
#![cfg(target_os = "linux")]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::peers::PeerCa;
use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_types::{Confidentiality, Discoverability, Outcome, SpaceId};
use std::time::Duration;
use support::{Daemon, Process, completed};

/// One organization: its person's daemon, and its broker.
struct Org {
    daemon: Daemon,
    up: UpResult,
    _env: Env,
    _broker: Process,
}

/// What an operator writes down to peer a broker with another.
struct Site {
    name: &'static str,
    state: std::path::PathBuf,
    config: std::path::PathBuf,
    key: rtk_crypto::VerifyingKey,
    anchor: rtk_broker::TrustAnchor,
    /// The broker's log, as its operator hands it out with the broker's address (`rtk connect`).
    log: rtk_sdk::KtTrust,
    address: std::net::SocketAddr,
    peer_port: u16,
}

impl Site {
    /// The broker of an ordinary deployment, once it has stopped.
    fn of(env: &Env, name: &'static str, remote: &str) -> Self {
        let state = env.path("provisioned-broker");
        let anchor = std::fs::read(state.join("org.rce")).unwrap();
        let keys = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt").unwrap();
        let key = keys.verifying_key();
        // The key store has one user at a time.
        drop(keys);
        let log = rtk_sdk::local_broker::kt_trust(&state).unwrap();
        let address = remote.trim_start_matches("wss://");
        Site {
            name,
            config: state.join("broker.toml"),
            key,
            anchor: rtk_codec::from_slice(&anchor).unwrap(),
            log,
            address: address.trim_end_matches("/v1/ws").parse().unwrap(),
            peer_port: rtk_testkit::free_port(),
            state,
        }
    }

    /// Have it serve at its old address, trust the other's org, and peer with its broker.
    fn peer_with(&self, other: &Site, ca: &PeerCa) {
        let cert = ca.issue(self.name);
        common::private_file(&self.state.join("peer-key.pem"), cert.key_pem().as_bytes());
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(self.state.join(name), bytes).unwrap();
        write("peer-cert.pem", cert.cert_pem.as_bytes());
        write("peer-ca.pem", ca.root_pem().as_bytes());
        write("peer-org.rce", &rtk_codec::to_vec(&other.anchor).unwrap());
        let logs = common::peer_kt([other.anchor.org]);
        write("peer-kt.rce", &rtk_codec::to_vec(&logs).unwrap());
        let config = std::fs::read_to_string(&self.config).unwrap();
        let replaced = config
            .replacen(
                "listen = \"127.0.0.1:0\"",
                &format!("listen = \"{}\"", self.address),
                1,
            )
            .replacen(
                "anchors = [\"org.rce\"]",
                "anchors = [\"org.rce\", \"peer-org.rce\"]",
                1,
            )
            // As the shipped server has it: nobody but the operator watches this log.
            .replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1);
        assert!(replaced.contains("member_operated_log"));
        assert_ne!(config, replaced);
        let peering = format!(
            "\n[federation]\nlisten = \"127.0.0.1:{}\"\n\
             tls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n\
             [[federation.peers]]\nkey = \"{}\"\nname = \"{}\"\n\
             address = \"127.0.0.1:{}\"\nca = \"peer-ca.pem\"\n\
             orgs = [\"{}\"]\nhandle_domains = []\nkt = \"peer-kt.rce\"\n",
            self.peer_port,
            data_encoding::HEXLOWER.encode(&other.key.to_bytes()),
            other.name,
            other.peer_port,
            other.anchor.org,
        );
        std::fs::write(&self.config, replaced + &peering).unwrap();
    }
}

/// Two ordinary deployments, whose operators then peer their brokers.
async fn orgs() -> (Org, Org) {
    let mut sites = Vec::new();
    let mut started = Vec::new();
    for name in ["a.peers.test", "b.peers.test"] {
        let env = Env::new(Backend::Sqlite).await.unwrap();
        let (daemon, broker, remote) = provisioned::provisioned(&env, "").await;
        drop(broker);
        sites.push(Site::of(&env, name, &remote));
        started.push((env, daemon, remote));
    }
    let ca = PeerCa::new();
    sites[0].peer_with(&sites[1], &ca);
    sites[1].peer_with(&sites[0], &ca);
    let mut orgs = Vec::new();
    for ((env, mut daemon, remote), site) in started.into_iter().zip(&sites) {
        let captures = env.path("peered-captures");
        let (broker, address, mode) = Process::broker(&site.config, &captures, None, false).await;
        assert_eq!((address, mode.as_str()), (site.address, "Serving"));
        // Without its own org's log a daemon cannot show a stranger who is asking, and asks nobody.
        let log = rtk_codec::to_vec(&site.log).unwrap();
        std::fs::write(daemon.state.path().join("kt-trust.rce"), log).unwrap();
        daemon.restart().await;
        let request = UpRequest {
            broker: Some(remote),
            display_name: None,
        };
        let up = completed(daemon.call::<ops::Up>(&request).await);
        orgs.push(Org {
            daemon,
            up,
            _env: env,
            _broker: broker,
        });
    }
    let b = orgs.pop().unwrap();
    (orgs.pop().unwrap(), b)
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
    let ask = serde_json::json!({
        "space": space,
        "note": "from the other organization",
        "introduction": null,
    });
    let ask: JoinRequest = serde_json::from_value(ask).unwrap();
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
    let (alice, bob) = orgs().await;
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
