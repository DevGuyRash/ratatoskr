//! Two or three organizations, each with its own broker and a shipped `rtkd`, and the brokers peering
//! (PRD §18.1). Their people share spaces once each organization's administrator installed a signed
//! list that names the other. Without it they are refused, in words, and nobody is left waiting.
#![cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "support/authority.rs"]
mod authority;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[path = "support/provisioned.rs"]
mod provisioned;
mod support;

use common::peers::PeerCa;
use common::{Backend, Env};
use rtk_api::{dto::*, ops};
use rtk_types::{Confidentiality, Discoverability, Outcome, SpaceId};
use rtkd_core::endpoint::RemoteBrokerProvision;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use support::{Daemon, Process, completed};

/// One organization: its person's daemon, and its broker.
struct Org {
    daemon: Daemon,
    /// The person.
    principal: String,
    org: String,
    solo: SpaceId,
    /// The server's address, as `rtk up --broker` takes it.
    remote: String,
    site: Site,
    broker: Option<Process>,
    env: Env,
}

impl Org {
    /// Start the broker where it was and the daemon after it.
    async fn start(&mut self) {
        let captures = self.env.path("peered-captures");
        let (broker, address, mode) =
            Process::broker(&self.site.config, &captures, None, false).await;
        assert_eq!((address, mode.as_str()), (self.site.address, "Serving"));
        self.broker = Some(broker);
        self.start_daemon().await;
    }

    async fn start_daemon(&mut self) {
        self.daemon.restart().await;
        let request = UpRequest {
            broker: Some(self.remote.clone()),
            // Same display name and operator label, independent orgs.
            display_name: Some("Operations".into()),
        };
        let up = completed(self.daemon.call::<ops::Up>(&request).await);
        self.principal = up.principal.to_string();
        self.solo = up.solo.space;
    }

    /// Both of its programs end and start again.
    async fn restart(&mut self) {
        drop(self.daemon.process.take());
        drop(self.broker.take());
        self.start().await;
    }

    /// The connection file this organization's operator hands out.
    fn connection_file(&self) -> PathBuf {
        let state = self.daemon.state.path();
        let broker = std::fs::read(state.join("remote-broker.rce")).unwrap();
        let connection = rtk_sdk::provision::Connection {
            broker: rtk_codec::from_slice::<RemoteBrokerProvision>(&broker).unwrap(),
            kt: self.site.log.clone(),
            witness_routes: Default::default(),
        };
        let file = self.env.path("connection.toml");
        std::fs::write(&file, connection.to_toml().unwrap()).unwrap();
        file
    }

    /// Sign the list of this organization's `partners` with the root its stopped daemon keeps, as
    /// the operator who read what it says.
    fn signs(&self, partners: &[&Path]) -> PathBuf {
        let list = self.env.path("partners.rce");
        let mut signing = Command::new(self.daemon.executable())
            .args(["org-root", "partners", "--state-dir"])
            .arg(self.daemon.state.path())
            .arg("--out")
            .arg(&list)
            .args(partners)
            .env_clear()
            .env("RTK_E2E_PARTNERS", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut typed = signing.stdin.take().unwrap();
        let mut printed = Value::Null;
        for line in BufReader::new(signing.stdout.take().unwrap()).lines() {
            let line: Value = serde_json::from_str(&line.unwrap()).unwrap();
            match line["code"].as_str() {
                Some(code) => {
                    let rendered = line["rendered"].as_str().unwrap();
                    assert!(rendered.contains(&self.org), "{rendered}");
                    for file in partners {
                        let text = std::fs::read_to_string(file).unwrap();
                        let partner = rtk_sdk::provision::Connection::from_toml(&text).unwrap();
                        let org = partner.broker.anchor.org.to_string();
                        assert!(rendered.contains(&org), "{rendered}");
                    }
                    writeln!(typed, "CONFIRM {code}").unwrap();
                }
                None => printed = line,
            }
        }
        assert!(signing.wait().unwrap().success());
        let shown = printed["partners"].as_array().unwrap();
        assert_eq!(shown.len(), partners.len(), "{printed}");
        list
    }

    async fn installs(&self, list: &Path) -> Value {
        let state = self.daemon.state.path().to_str().unwrap().to_owned();
        let list = list.to_str().unwrap();
        let install = ["--state-dir", &state, "install", "--partner-orgs", list];
        self.reply(&install).await
    }

    /// Trust `partners` and nobody else from the daemon's next start, which follows.
    async fn trusts(&mut self, partners: &[&Path]) {
        drop(self.daemon.process.take());
        let list = self.signs(partners);
        let installed = self.installs(&list).await;
        assert_eq!(installed["status"], "completed", "{installed}");
        self.start_daemon().await;
    }

    async fn reply(&self, args: &[&str]) -> Value {
        self.daemon.cli(args, None).await.1["reply"].take()
    }

    async fn done(&self, args: &[&str]) -> Value {
        let mut reply = self.reply(args).await;
        assert_eq!(reply["status"], "completed", "rtk {args:?}: {reply}");
        reply["result"].take()
    }

    async fn says(&self, space: &str, text: &str) {
        let send = ["send", "--space", space, "--text", text];
        let sent = self.reply(&send).await;
        assert!(
            sent["status"] == "completed" || sent["outcome"] == "durably-queued",
            "{sent}"
        );
    }

    async fn has(&self, text: &str) -> bool {
        let query = json!({"query": text, "page": {"limit": 10}}).to_string();
        let found = self.done(&["message", "search", "--args", &query]).await;
        found.to_string().contains(text)
    }

    async fn hears(&self, text: &str) {
        eventually(text, || async { self.has(text).await.then_some(()) }).await;
    }

    /// The person reads who invites them to `space` or, where they do not know it yet, to any
    /// space, and says yes. Returns the space.
    async fn accepts(&self, from: &Org, space: Option<&str>) -> String {
        let held = eventually("the invitation reaches the person", || async {
            let airlock = self.done(&["airlock", "list"]).await;
            let mut held = airlock["held"].as_array().unwrap().iter();
            held.find(|held| space.is_none_or(|space| held["space"] == space))
                .cloned()
        })
        .await;
        assert_eq!(held["sender"], from.principal.as_str(), "{held}");
        assert_eq!(held["org"], from.org.as_str(), "{held}");
        let who = held["who"].as_str().unwrap();
        assert!(
            who.contains(&from.principal) && who.contains(&from.org),
            "{held}"
        );
        let proposal = held["proposal"].as_str().unwrap();
        let shown = self.reply(&["confirm", proposal]).await;
        let decision = shown["reason"].as_str().unwrap();
        assert!(decision.contains("of another organization"), "{decision}");
        assert!(decision.contains(who), "{decision}");
        let (_, code) = decision.rsplit_once("Code: ").unwrap();
        let said = self.reply(&["confirm", proposal, "--code", code]).await;
        assert_eq!(said["outcome"], "durably-queued", "{said}");
        held["space"].as_str().unwrap().to_owned()
    }

    async fn is_in(&self, space: &str) {
        let ask = json!({ "space": space }).to_string();
        eventually("the space opens", || async {
            let reply = self.reply(&["space", "get", "--args", &ask]).await;
            (reply["status"] == "completed").then_some(())
        })
        .await;
    }
}

/// What `look` finds, which has to be there within two minutes.
async fn eventually<T, F, Fut>(what: &str, look: F) -> T
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if let Some(found) = look().await {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"))
}

/// What an operator writes down to peer a broker with another.
struct Site {
    name: &'static str,
    state: PathBuf,
    config: PathBuf,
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
        // Its log took the operator's first entries when it started, and its people have written
        // newer ones of themselves since. A broker does not start over such a difference.
        let config: String = std::fs::read_to_string(&self.config)
            .unwrap()
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("bootstrap_kt = "))
            .collect();
        let replaced = config
            .replacen(
                "listen = \"127.0.0.1:0\"",
                &format!("listen = \"{}\"", self.address),
                1,
            )
            // As the shipped server has it: nobody but the operator watches this log.
            .replacen("[state]\n", "[state]\nmember_operated_log = true\n", 1);
        assert!(replaced.contains("member_operated_log"));
        assert_ne!(config, replaced);
        let peering = format!(
            "\n[federation]\nlisten = \"127.0.0.1:{}\"\n\
             tls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n",
            self.peer_port,
        );
        std::fs::write(&self.config, replaced + &peering).unwrap();
        self.add_peer(other);
    }

    fn add_peer(&self, other: &Site) {
        let anchor = format!("{}.org.rce", other.name);
        let logs = format!("{}.kt.rce", other.name);
        std::fs::write(
            self.state.join(&anchor),
            rtk_codec::to_vec(&other.anchor).unwrap(),
        )
        .unwrap();
        std::fs::write(
            self.state.join(&logs),
            rtk_codec::to_vec(&common::peer_kt([other.anchor.org])).unwrap(),
        )
        .unwrap();
        let config = std::fs::read_to_string(&self.config).unwrap();
        let replaced = config.replacen(
            "anchors = [\"org.rce\"",
            &format!("anchors = [\"org.rce\", \"{anchor}\""),
            1,
        );
        assert_ne!(config, replaced);
        let peering = format!(
            "[[federation.peers]]\nkey = \"{}\"\nname = \"{}\"\n\
             address = \"127.0.0.1:{}\"\nca = \"peer-ca.pem\"\n\
             orgs = [\"{}\"]\nhandle_domains = []\nkt = \"{logs}\"\n",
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
    let mut orgs = deployments(
        Backend::Sqlite,
        &[("a.peers.test", true), ("b.peers.test", false)],
        None,
    )
    .await;
    let b = orgs.pop().unwrap();
    (orgs.pop().unwrap(), b)
}

/// One person enrolls at a separate authority service. Its broker starts with
/// the authority's public credential and device, just as in provisioned_person.
async fn at_authority(env: &Env, org: &mut authority::Org) -> (Daemon, Process, String) {
    use rtk_crypto::KeyStore as _;
    let pg = if env.backend == Backend::Postgres {
        let pg = authority::Postgres::start(&org.directory()).await.unwrap();
        org.configuration.postgres = Some(pg.configuration.clone());
        org.write_configuration();
        Some(pg)
    } else {
        None
    };
    let binary = if pg.is_some() {
        rtk_testkit::bin_path_with_features("rtkd", "rtkd", &["postgres"])
    } else {
        authority::binary()
    };
    let service = authority::Daemon::start_with(org.state.path(), &binary).await;
    let state = tempfile::tempdir().unwrap();
    let broker = env.path("provisioned-broker");
    let log = rtk_sdk::local_broker::kt_trust(&broker).unwrap();
    let remote = RemoteBrokerProvision {
        endpoint: format!("wss://127.0.0.1:{}/v1/ws", rtk_testkit::free_port()),
        ca: env.ca.cert_der().to_vec(),
        broker: rtk_sdk::local_broker::key(&broker).unwrap(),
        anchor: rtk_broker::TrustAnchor {
            org: org.org,
            root: org.configuration.root,
            authorities: vec![org.configuration.organization.statement.authority.clone()],
            namespace: None,
            probationary: false,
            generation: 0,
            signers: None,
        },
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
    };
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&log).unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&remote).unwrap(),
    )
    .unwrap();
    let mut plan = org.human_plan(2);
    let nonce = common::random16();
    plan.home_nonce = Some(nonce);
    plan.principal = rtk_proto::PrincipalCredential::id_for_home(org.org, nonce);
    let human = authority::enroll_with_plan(org, &service, state.path(), plan).await;
    service.stop().await;
    let keys = provisioned::keys(state.path()).await;
    for (name, key) in ["daemon-working-controller", "daemon-recovery-controller"]
        .into_iter()
        .zip(&human.controllers)
    {
        keys.put_signing_key(name, key).unwrap();
    }
    drop(keys);
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(state.path())
        .await
        .unwrap();
    let identity = runtime.endpoint().identity().await.unwrap();
    assert_eq!(identity.credential.statement.home_nonce, Some(nonce));
    assert_eq!(identity.credential.statement.principal_id, human.principal);
    std::fs::write(
        broker.join("kt-bootstrap-0.rce"),
        rtk_codec::to_vec(&provisioned::entry(&identity)).unwrap(),
    )
    .unwrap();
    let config = common::write_config_for(
        env,
        &broker,
        &common::Stores::main(env),
        &[&remote.anchor],
        "",
    );
    let address = remote
        .endpoint
        .trim_start_matches("wss://")
        .trim_end_matches("/v1/ws");
    let template = std::fs::read_to_string(&config).unwrap();
    let bound = template
        .replacen("127.0.0.1:0", address, 1)
        .replace("[state]", "[state]\nmember_operated_log = true");
    std::fs::write(&config, bound).unwrap();
    let (process, _, _) = Process::broker(&config, &env.path("captures"), None, false).await;
    std::fs::write(&config, template).unwrap();
    runtime.start_remote_broker(&remote.endpoint).await.unwrap();
    let client = runtime.sequencer().await.unwrap();
    client.register_endpoint_state().await.unwrap();
    client.stop().await.unwrap();
    drop(client);
    runtime.stop_monitoring().await;
    drop(runtime);
    drop(provisioned::keys(state.path()).await);
    (Daemon::resume(state).await, process, remote.endpoint)
}

async fn deployments(
    backend: Backend,
    names: &[(&'static str, bool)],
    mut service: Option<&mut authority::Org>,
) -> Vec<Org> {
    let mut sites = Vec::new();
    let mut started = Vec::new();
    // The optional service enrolls the first person. Each group creator has
    // the separation declaration needed to open a team.
    for (name, separated) in names.iter().copied() {
        let env = Env::new(backend).await.unwrap();
        let (daemon, broker, remote) = match service.take() {
            Some(org) => at_authority(&env, org).await,
            None => provisioned::provisioned_person(&env, separated).await,
        };
        drop(broker);
        sites.push(Site::of(&env, name, &remote));
        started.push((env, daemon, remote));
    }
    let ca = PeerCa::new();
    for site in &sites {
        let mut peers = sites.iter().filter(|other| other.name != site.name);
        site.peer_with(peers.next().unwrap(), &ca);
        for other in peers {
            site.add_peer(other);
        }
    }
    let mut orgs = Vec::new();
    for ((env, daemon, remote), site) in started.into_iter().zip(sites) {
        // Without its own org's log a daemon cannot show a stranger who is asking, and asks nobody.
        let log = rtk_codec::to_vec(&site.log).unwrap();
        std::fs::write(daemon.state.path().join("kt-trust.rce"), log).unwrap();
        let mut org = Org {
            daemon,
            principal: String::new(),
            org: site.anchor.org.to_string(),
            solo: SpaceId::from_bytes([0; 16]),
            remote,
            site,
            broker: None,
            env,
        };
        org.daemon.enable_partner_test().await;
        org.start().await;
        orgs.push(org);
    }
    orgs
}

async fn two_partners(backend: Backend) {
    let mut service = authority::Org::new();
    let mut orgs = deployments(
        backend,
        &[
            ("a.peers.test", false),
            ("b.peers.test", true),
            ("c.peers.test", true),
        ],
        Some(&mut service),
    )
    .await;
    let mut carol = orgs.pop().unwrap();
    let mut bob = orgs.pop().unwrap();
    let mut alice = orgs.pop().unwrap();
    let (a, b, c) = (
        alice.connection_file(),
        bob.connection_file(),
        carol.connection_file(),
    );
    // Alice holds neither her org's root nor its issuing key.
    let partners = [&c, &b].map(|file| {
        rtk_sdk::provision::Connection::from_toml(&std::fs::read_to_string(file).unwrap()).unwrap()
    });
    let list = rtk_proto::Signed::sign(
        rtk_sdk::PartnerList {
            org: service.org,
            partners: partners.into(),
        },
        &service.root,
    )
    .unwrap();
    let file = alice.env.path("partners.rce");
    std::fs::write(&file, rtk_codec::to_vec(&list).unwrap()).unwrap();
    drop(alice.daemon.process.take());
    let installed = alice.installs(&file).await;
    assert_eq!(installed["status"], "completed", "{installed}");
    alice.start_daemon().await;
    bob.trusts(&[&a, &c]).await;
    carol.trusts(&[&a, &b]).await;
    let status = alice.done(&["daemon", "status"]).await;
    let partners = status["partners"].as_array().unwrap();
    assert_eq!(partners.len(), 2);
    assert_ne!(bob.org, carol.org);
    assert_eq!(partners[0]["domain"], partners[1]["domain"]);
    // Carol answers while Bob is unreachable. She cannot settle his home.
    drop(bob.daemon.process.take());
    drop(bob.broker.take());
    let waiting = alice.reply(&["dm", &bob.principal]).await;
    assert_eq!(waiting["outcome"], "ceremony-required", "{waiting}");
    assert!(
        waiting["reason"]
            .as_str()
            .unwrap()
            .contains("not known yet"),
        "{waiting}"
    );
    assert_eq!(carol.done(&["airlock", "list"]).await["held"], json!([]));
    bob.start().await;
    // No second dm command. Maintenance retries the original request.
    let direct = bob.accepts(&alice, None).await;
    bob.is_in(&direct).await;
    alice.is_in(&direct).await;
    bob.says(&direct, "the original introduction reached me")
        .await;
    alice.hears("the original introduction reached me").await;

    // The spaces, operator labels and display names match. Read both
    // invitations before accepting either, and decide in reverse order.
    let east = open_space(&bob).await.to_string();
    let west = open_space(&carol).await.to_string();
    let invitations = [
        (&bob, &east, "from the east"),
        (&carol, &west, "from the west"),
    ];
    for (other, group, _) in invitations {
        assert!(partners.iter().any(|p| p["org"] == other.org.as_str()));
        other.done(&["invite", group, &alice.principal]).await;
    }
    let held = eventually("both invitations are visible", || async {
        let airlock = alice.done(&["airlock", "list"]).await;
        let held = airlock["held"].as_array().unwrap();
        (held.len() == 2).then(|| held.clone())
    })
    .await;
    assert_eq!(held[0]["name"], "team");
    assert_eq!(held[1]["name"], "team");
    assert_ne!(held[0]["who"], held[1]["who"]);
    for (other, group, message) in invitations.into_iter().rev() {
        let item = held
            .iter()
            .find(|item| item["space"] == group.as_str())
            .unwrap();
        assert_eq!(item["org"], other.org.as_str());
        assert_eq!(item["sender"], other.principal.as_str());
        alice.accepts(other, Some(group)).await;
        alice.is_in(group).await;
        other.says(group, message).await;
        alice.hears(message).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_partners_sqlite() {
    two_partners(Backend::Sqlite).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_partners_postgres() {
    two_partners(Backend::Postgres).await;
}

/// [`orgs`], where each trusts the other.
async fn partners() -> (Org, Org) {
    let (mut alice, mut bob) = orgs().await;
    let (a, b) = (alice.connection_file(), bob.connection_file());
    alice.trusts(&[&b]).await;
    bob.trusts(&[&a]).await;
    (alice, bob)
}

/// A space of `org` that anybody who knows its ID may ask to join.
async fn open_space(org: &Org) -> SpaceId {
    let mut policy = rtk_policy::TemplateDocument::builtin(rtk_policy::SpaceTemplate::Team).policy;
    policy.discoverability = Discoverability::Unlisted;
    policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
    policy.min_label = rtk_types::ConfidentialityLabel::Sealed;
    // Bob says yes in a shell of the machine he works at.
    policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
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

/// Ask at `org`'s daemon to join `space`, once the space's owner has published its card.
async fn asks_to_join(org: &Org, space: SpaceId) -> Value {
    let ask = json!({"space": space, "note": "from the other organization", "introduction": null});
    let ask = ask.to_string();
    eventually("the card is shown", || async {
        let reply = org.reply(&["join", "--args", &ask]).await;
        (reply["outcome"] != "not-found").then_some(reply)
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_that_is_not_listed_stays_a_stranger() {
    let (alice, bob) = orgs().await;
    let space = open_space(&alice).await;
    let refused = asks_to_join(&bob, space).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("does not list as a partner"), "{reason}");
    // A space that shows nobody a card stays unknown, whichever broker it is at.
    for hidden in [alice.solo, SpaceId::from_bytes([0x5a; 16])] {
        let ask = json!({"space": hidden, "note": "hello", "introduction": null}).to_string();
        let refused = bob.reply(&["join", "--args", &ask]).await;
        assert_eq!(refused["outcome"], "not-found", "{refused}");
    }
    // Nothing was asked of Alice.
    let page = PageRequest {
        space: Some(space),
        ..Default::default()
    };
    let asked = completed(alice.daemon.call::<ops::JoinList>(&page).await);
    assert!(asked.items.is_empty(), "{asked:?}");

    // Alice cannot reach Bob either, and is told that instead of being left to wait for him.
    let refused = alice.reply(&["dm", &bob.principal]).await;
    assert_eq!(refused["outcome"], "not-found", "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("partner"), "{reason}");
    let airlock = bob.done(&["airlock", "list"]).await;
    assert_eq!(airlock["held"], json!([]), "{airlock}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_of_two_servers_share_a_direct_space_and_a_group() {
    let (mut alice, mut bob) = partners().await;
    // What an administrator sees, and a list that says nothing here.
    let status = alice.done(&["daemon", "status"]).await;
    assert_eq!(status["partners"][0]["org"], bob.org.as_str(), "{status}");
    assert!(status["partners_refused"].is_null(), "{status}");
    let foreign = alice.installs(&bob.env.path("partners.rce")).await;
    assert_eq!(foreign["outcome"], "policy-denied", "{foreign}");

    // Alice writes to Bob, who is asked first.
    let asked = alice.reply(&["dm", &bob.principal]).await;
    assert_eq!(asked["outcome"], "ceremony-required", "{asked}");
    let direct = bob.accepts(&alice, None).await;
    bob.is_in(&direct).await;
    let opened = eventually("the direct space opens for Alice", || async {
        let mut reply = alice.reply(&["dm", &bob.principal]).await;
        (reply["status"] == "completed").then(|| reply["result"].take())
    })
    .await;
    assert_eq!(opened["space"], direct.as_str());
    alice.says(&direct, "good morning from one server").await;
    bob.hears("good morning from one server").await;
    bob.says(&direct, "good morning from the other").await;
    alice.hears("good morning from the other").await;

    // And invites him to a group.
    let group = open_space(&alice).await.to_string();
    alice.done(&["invite", &group, &bob.principal]).await;
    bob.accepts(&alice, Some(&group)).await;
    bob.is_in(&group).await;
    alice.says(&group, "welcome to the team").await;
    bob.hears("welcome to the team").await;
    bob.says(&group, "glad to be here").await;
    alice.hears("glad to be here").await;

    // Each side's server and daemon end and start again.
    alice.restart().await;
    for (space, kind) in [(&direct, "directly"), (&group, "in the group")] {
        let (first, second) = (
            format!("alice is back {kind}"),
            format!("bob noticed {kind}"),
        );
        alice.says(space, &first).await;
        bob.hears(&first).await;
        bob.says(space, &second).await;
        alice.hears(&second).await;
    }
    bob.restart().await;
    for (space, kind) in [(&direct, "directly"), (&group, "in the group")] {
        let (first, second) = (
            format!("bob is back {kind}"),
            format!("alice noticed {kind}"),
        );
        bob.says(space, &first).await;
        alice.hears(&first).await;
        alice.says(space, &second).await;
        bob.hears(&second).await;
    }

    // Out of the group, Bob gets nothing more of it. What reaches him afterwards in the direct
    // space shows that his daemon was listening.
    alice
        .done(&["space", "remove", &group, &bob.principal])
        .await;
    alice.says(&group, "bob must not read this").await;
    alice.says(&direct, "sorry about the team").await;
    bob.hears("sorry about the team").await;
    assert!(!bob.has("bob must not read this").await);

    // An empty list ends the partnership: nothing of Bob is taken any more, nor is he reached.
    alice.trusts(&[]).await;
    let status = alice.done(&["daemon", "status"]).await;
    assert!(status["partners"].is_null(), "{status}");
    bob.reply(&["send", "--space", &direct, "--text", "are you there"])
        .await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(!alice.has("are you there").await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn somebody_of_another_server_asks_to_join() {
    let (alice, bob) = partners().await;
    let space = open_space(&alice).await;
    let asked = asks_to_join(&bob, space).await;
    assert_eq!(asked["status"], "completed", "{asked}");
    let request = asked["result"]["request"].as_str().unwrap();
    let page = PageRequest {
        space: Some(space),
        ..Default::default()
    };
    let requester = eventually("the join list identifies the requester", || async {
        let requests = completed(alice.daemon.call::<ops::JoinList>(&page).await);
        requests
            .items
            .into_iter()
            .find(|item| item.request.to_string() == request)
    })
    .await;
    assert_eq!(requester.org.to_string(), bob.org);
    assert!(requester.who.contains(&bob.principal) && requester.who.contains(&bob.org));
    let approval = JoinDecisionRequest {
        space: None,
        request: request.parse().unwrap(),
        approve: true,
        proposal: None,
    };
    eventually("Alice's daemon has the request", || async {
        let reply = alice.daemon.call::<ops::JoinApprove>(&approval).await.reply;
        let taken = Outcome::DurablyQueued;
        matches!(reply, Reply::Reported { outcome, .. } if outcome == taken).then_some(())
    })
    .await;
    let asked = json!({"space": space, "request": request}).to_string();
    let space = space.to_string();
    // A person is asked before they enter, also where they asked first.
    bob.accepts(&alice, Some(&space)).await;
    let mut said = Value::Null;
    for _ in 0..240 {
        said = bob.reply(&["request", "get", "--args", &asked]).await;
        if said["result"]["status"]["accepted"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let accepted = &said["result"]["status"]["accepted"];
    assert_eq!(accepted, true, "the newcomer is admitted: {said}");
    bob.is_in(&space).await;
    alice.says(&space, "you found us").await;
    bob.hears("you found us").await;
    bob.says(&space, "from the other side").await;
    alice.hears("from the other side").await;
}
