//! Two or three organizations, each with its own broker and a shipped `rtkd`, and the brokers peering
//! (PRD §18.1). Their people share spaces once each organization's administrator installed a signed
//! list that names the other. Without it they are refused, in words, and nobody is left waiting.
#![cfg(target_os = "linux")]
#![allow(
    clippy::duplicate_mod,
    reason = "both support files bring the same key transparency fixture"
)]
#[path = "support/agreed_opening.rs"]
mod agreed_opening;
#[allow(dead_code)]
#[path = "support/authority.rs"]
mod authority;
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
#[allow(dead_code)]
#[path = "support/dropbox.rs"]
mod dropbox;
#[path = "support/home.rs"]
mod homes;
#[path = "support/org_commands.rs"]
mod org_commands;
#[path = "support/provisioned.rs"]
mod provisioned;
#[allow(dead_code)]
#[path = "support/succession.rs"]
mod succession;
mod support;
#[path = "across_brokers/two_histories.rs"]
mod two_histories;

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
    device: rtk_types::DeviceId,
    /// Signs the person's answers as from a separate device, where the daemon expects those of somebody
    /// who has one (§20.1). It is the daemon's own key: this stands in for the form of such an answer
    /// and does not show that a device operated apart from the daemon gave it.
    apart: Option<rtk_crypto::SigningKey>,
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
        self.device = up.device;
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
        assert!(
            decision.contains("Another organization's broker runs this space"),
            "{decision}"
        );
        assert!(
            decision.contains("membership, who writes and when"),
            "{decision}"
        );
        for detail in [
            "space and device",
            "network address",
            "identity card",
            "cursor positions",
            "revocation identifiers",
            "timing",
            "no secret values",
        ] {
            assert!(decision.contains(detail), "{decision}");
        }
        assert!(decision.contains(who), "{decision}");
        let said = match &self.apart {
            Some(key) => {
                let proposal = proposal.parse().unwrap();
                let (_, text, confirmation) =
                    provisioned::confirmed(&self.daemon, key, self.device, proposal).await;
                assert!(text.contains(who), "{text}");
                let confirm = ConfirmRequest {
                    secret_grants: Vec::new(),
                    confirmation: Some(confirmation),
                    proposal,
                };
                let confirm = serde_json::to_string(&confirm).unwrap();
                self.reply(&["confirm", "--args", &confirm]).await
            }
            None => {
                let (_, code) = decision.rsplit_once("Code: ").unwrap();
                self.reply(&["confirm", proposal, "--code", code]).await
            }
        };
        assert_eq!(said["outcome"], "durably-queued", "{said}");
        held["space"].as_str().unwrap().to_owned()
    }

    /// The person is in `space`, which the broker of `host` runs, and is told whose broker that is.
    async fn is_in(&self, space: &str, host: &Org) {
        let ask = json!({ "space": space }).to_string();
        let last = std::sync::Mutex::new(Value::Null);
        let opened = in_time(|| async {
            let reply = self.reply(&["space", "get", "--args", &ask]).await;
            if reply["status"] != "completed" {
                *last.lock().unwrap() = reply;
                return None;
            }
            let label = reply["result"]["label_text"].as_str().unwrap();
            let runs = match host.org == self.org {
                true => "Your home broker runs this space",
                false => "Another organization's broker runs this space",
            };
            assert!(label.contains(runs), "{label}");
            assert!(label.contains("metadata for the entire space"), "{label}");
            assert!(
                label.contains("https://") && label.contains("/v1/operator-statement"),
                "{label}"
            );
            Some(())
        })
        .await;
        let last = last.into_inner().unwrap();
        assert!(
            opened.is_some(),
            "{space} does not open for {}: {last}",
            self.principal
        );
    }
}

/// What `look` finds, which has to be there within two minutes.
async fn eventually<T, F, Fut>(what: &str, look: F) -> T
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    in_time(look).await.unwrap_or_else(|| panic!("{what}"))
}

/// What `look` finds within two minutes.
async fn in_time<T, F, Fut>(look: F) -> Option<T>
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
    .ok()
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
        std::fs::write(&self.config, replaced).unwrap();
        self.federate(ca);
        self.add_peer(other);
    }

    /// Have it answer other servers, with a certificate of `ca`.
    fn federate(&self, ca: &PeerCa) {
        let cert = ca.issue(self.name);
        common::private_file(&self.state.join("peer-key.pem"), cert.key_pem().as_bytes());
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(self.state.join(name), bytes).unwrap();
        write("peer-cert.pem", cert.cert_pem.as_bytes());
        write("peer-ca.pem", ca.root_pem().as_bytes());
        let peering = format!(
            "\n[federation]\nlisten = \"127.0.0.1:{}\"\n\
             tls_cert = \"peer-cert.pem\"\ntls_key = \"peer-key.pem\"\n",
            self.peer_port,
        );
        let config = std::fs::read_to_string(&self.config).unwrap();
        std::fs::write(&self.config, config + &peering).unwrap();
    }

    /// Name `new`, which answers with a certificate of `ca`, beside `lost`, whose place its members
    /// gave it (§18.4).
    fn add_replacement(&self, lost: &Site, new: &Site, ca: &PeerCa) {
        std::fs::write(self.state.join("replacement-ca.pem"), ca.root_pem()).unwrap();
        let hex = |key: &rtk_crypto::VerifyingKey| data_encoding::HEXLOWER.encode(&key.to_bytes());
        let entry = format!(
            "[[federation.peers]]\nkey = \"{}\"\nname = \"{}\"\naddress = \"127.0.0.1:{}\"\n\
             ca = \"replacement-ca.pem\"\norgs = []\nreplaces = \"{}\"\n",
            hex(&new.key),
            new.name,
            new.peer_port,
            hex(&lost.key),
        );
        let config = std::fs::read_to_string(&self.config).unwrap();
        std::fs::write(&self.config, config + &entry).unwrap();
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
    orgs_on(Backend::Sqlite).await
}
async fn orgs_on(backend: Backend) -> (Org, Org) {
    let (mut orgs, _) = deployments(
        backend,
        &[("a.peers.test", true), ("b.peers.test", false)],
        None,
    )
    .await;
    let b = orgs.pop().unwrap();
    (orgs.pop().unwrap(), b)
}

/// Set up the authority's supervised broker and pin the log it actually serves.
/// Its own key dates the authority's heads as in a member-operated deployment.
fn authority_site(env: &Env, org: &mut authority::Org, name: &'static str) -> Site {
    let operator = env.path("operator");
    let key = org_commands::step(
        &["operator-key", "--key-dir", operator.to_str().unwrap()],
        "",
    )
    .unwrap();
    let mut pins = org.configuration.organization.statement.clone();
    pins.operators
        .push(serde_json::from_value(key[0]["key"].clone()).unwrap());
    org.configuration.organization = rtk_proto::Signed::sign(pins.clone(), &org.root).unwrap();
    org.write_configuration();
    let anchor = rtk_broker::TrustAnchor {
        org: org.org,
        root: org.configuration.root,
        authorities: vec![pins.authority],
        namespace: None,
        probationary: false,
        generation: 0,
        signers: None,
    };
    common::write_config_for(
        env,
        &env.path("provisioned-broker"),
        &common::Stores::main(env),
        &[&anchor],
        "",
    );
    let remote = format!("wss://127.0.0.1:{}/v1/ws", rtk_testkit::free_port());
    let mut site = Site::of(env, name, &remote);
    site.log.origin = format!("rtk.{}/kt/1", pins.namespace);
    site.log.vrf = pins.kt_vrf;
    site.log.log_key = pins.kt_log;
    site
}

async fn at_authority(env: &Env, org: &authority::Org, site: &Site) -> (Daemon, authority::Daemon) {
    std::fs::copy(&site.config, org.directory().join("enrollment-broker.toml")).unwrap();
    let host = org_commands::host(org).await;
    let state = tempfile::tempdir().unwrap();
    let remote = RemoteBrokerProvision {
        server_rotations: Vec::new(),
        endpoint: format!("wss://{}/v1/ws", site.address),
        ca: env.ca.cert_der().to_vec(),
        broker: site.key,
        anchor: site.anchor.clone(),
        addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
        behind_proxy: false,
    };
    std::fs::write(
        state.path().join("remote-broker.rce"),
        rtk_codec::to_vec(&remote).unwrap(),
    )
    .unwrap();
    std::fs::write(
        state.path().join("kt-trust.rce"),
        rtk_codec::to_vec(&site.log).unwrap(),
    )
    .unwrap();
    let config = rtkd_core::config::DaemonConfig::default()
        .with_broker_endpoint(&remote.endpoint)
        .unwrap();
    std::fs::write(state.path().join("daemon.toml"), config.to_toml().unwrap()).unwrap();
    let (invited, _) = org_commands::invite(
        org,
        &env.path("operator"),
        state.path(),
        &env.path("invitation"),
    );
    let (home, principal, _) = homes::home(state.path());
    assert_eq!(home, org.org);
    assert_eq!(invited, principal.to_string());
    (Daemon::resume(state).await, host)
}

async fn deployments(
    backend: Backend,
    names: &[(&'static str, bool)],
    mut service: Option<&mut authority::Org>,
) -> (Vec<Org>, Option<authority::Daemon>) {
    // Build before starting the clocks on introductions and space cards.
    support::binary("rtk-cli", "rtk").await;
    let mut sites = Vec::new();
    let mut started = Vec::new();
    // Prepare all peer pins before starting the enrollment service. The first
    // device enrolls against the same broker and log that handle introductions.
    for (name, separated) in names.iter().copied() {
        let env = Env::new(backend).await.unwrap();
        if sites.is_empty()
            && let Some(org) = service.as_deref_mut()
        {
            sites.push(authority_site(&env, org, name));
            started.push((env, None));
        } else {
            let (daemon, broker, remote) = provisioned::provisioned_person(&env, separated).await;
            drop(broker);
            sites.push(Site::of(&env, name, &remote));
            started.push((env, Some(daemon)));
        }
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
    let mut host = None;
    for ((env, daemon), site) in started.into_iter().zip(sites) {
        let supervised = daemon.is_none();
        let daemon = match daemon {
            Some(daemon) => {
                let log = rtk_codec::to_vec(&site.log).unwrap();
                std::fs::write(daemon.state.path().join("kt-trust.rce"), log).unwrap();
                daemon
            }
            None => {
                let (daemon, running) = at_authority(&env, service.take().unwrap(), &site).await;
                host = Some(running);
                daemon
            }
        };
        let remote = format!("wss://{}/v1/ws", site.address);
        let mut org = Org {
            daemon,
            principal: String::new(),
            org: site.anchor.org.to_string(),
            solo: SpaceId::from_bytes([0; 16]),
            remote,
            site,
            broker: None,
            env,
            device: rtk_types::DeviceId::from_bytes([0; 16]),
            apart: None,
        };
        if supervised {
            org.start_daemon().await;
        } else {
            org.start().await;
        }
        orgs.push(org);
    }
    (orgs, host)
}

async fn two_partners(backend: Backend) {
    let mut service = authority::Org::new();
    let _pg = if backend == Backend::Postgres {
        let pg = authority::Postgres::start(&service.directory())
            .await
            .unwrap();
        service.configuration.postgres = Some(pg.configuration.clone());
        Some(pg)
    } else {
        None
    };
    let (mut orgs, host) = deployments(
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
    let host = host.unwrap();
    bob.apart = Some(provisioned::device_key(&mut bob.daemon).await);
    carol.apart = Some(provisioned::device_key(&mut carol.daemon).await);
    let (org, person, number) = homes::home(alice.daemon.state.path());
    assert_eq!(org, service.org);
    assert_eq!(person.to_string(), alice.principal);
    let directory = org_commands::operator(&service, &alice.env.path("operator"), "members", &[]);
    assert_eq!(directory["members"][0]["principal"], alice.principal);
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
            issued_at: rtk_types::Timestamp::from_millis(2),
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
    let mut earlier = list.statement.clone();
    earlier.issued_at = rtk_types::Timestamp::from_millis(1);
    earlier.partners.clear();
    let old = rtk_proto::Signed::sign(earlier, &service.root).unwrap();
    let rejected = alice.env.path("other-list.rce");
    std::fs::write(&rejected, rtk_codec::to_vec(&old).unwrap()).unwrap();
    let stale = alice.installs(&rejected).await;
    assert_eq!(stale["outcome"], "policy-input-stale", "{stale}");
    let mut future = list.statement.clone();
    future.issued_at = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_days(1));
    let future = rtk_proto::Signed::sign(future, &service.root).unwrap();
    std::fs::write(&rejected, rtk_codec::to_vec(&future).unwrap()).unwrap();
    let refused = alice.installs(&rejected).await;
    assert_eq!(refused["outcome"], "policy-input-stale", "{refused}");
    let mut changed = list.clone();
    changed.statement.issued_at = rtk_types::Timestamp::from_millis(3);
    std::fs::write(&rejected, rtk_codec::to_vec(&changed).unwrap()).unwrap();
    let invalid = alice.installs(&rejected).await;
    assert_eq!(invalid["outcome"], "signature-invalid", "{invalid}");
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
    // Each partner publishes exactly what its operator installed. The third
    // organization can now enter the same MLS group through the ordinary CLI.
    for org in [&alice, &bob, &carol] {
        std::fs::copy(
            org.daemon.state.path().join(rtkd_core::partners::FILE),
            org.site.state.join(rtk_broker::config::PUBLIC_PARTNERS),
        )
        .unwrap();
    }
    bob.start().await;
    // No second dm command. Maintenance retries the original request.
    let direct = bob.accepts(&alice, None).await;
    bob.is_in(&direct, &alice).await;
    alice.is_in(&direct, &alice).await;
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
        alice.is_in(group, other).await;
        other.says(group, message).await;
        alice.hears(message).await;
    }
    eventually("mutual partner pins permit a third home", || async {
        let reply = bob.reply(&["invite", &east, &carol.principal]).await;
        (reply["status"] == "completed").then_some(())
    })
    .await;
    carol.accepts(&bob, Some(&east)).await;
    carol.is_in(&east, &bob).await;
    carol.says(&east, "one group across three homes").await;
    alice.hears("one group across three homes").await;
    bob.hears("one group across three homes").await;
    let live = service.kt_entry(&host, person).await.unwrap();
    assert!(
        live.credentials
            .iter()
            .any(|credential| credential.org == org
                && credential.principal_id == person
                && credential.home_nonce == Some(number))
    );
    assert_eq!(
        homes::home(alice.daemon.state.path()),
        (org, person, number)
    );
    host.stop().await;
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
    partners_on(Backend::Sqlite).await
}
async fn partners_on(backend: Backend) -> (Org, Org) {
    let (mut alice, mut bob) = orgs_on(backend).await;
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
        external_rejoin: false,
        name: "team".into(),
        template: "template.team".parse().unwrap(),
        confidentiality: Confidentiality::Sealed,
        discoverability: Discoverability::Unlisted,
        required_capabilities: vec![],
        required_proven: Vec::new(),
        keep_little: false,
        default_burn: None,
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

/// A link that lets a guest into a new space of `org`: its ID, and the files of `reader`'s that hold
/// its URL and its passphrase.
async fn guest_link(org: &Org, reader: &Org) -> (String, String, String) {
    let space = org.done(&["space", "create", "--name", "Visiting"]).await;
    let expiry = rtk_env::Clock::now(&rtk_env::SystemClock);
    let args = json!({
        "space": space["space"], "level": "L2", "verb": "join-guest", "mode": "once",
        "messages": [], "rights": [], "gateway": null, "approval": null, "shortener": null,
        "expiry": expiry.saturating_add(rtk_types::DurationMs::from_mins(30)),
        "join": {"threads": [], "approve_on_redeem": true},
    });
    let args = args.to_string();
    let create = ["link", "create", "--passphrase", "--args", &args];
    let made = org.done(&create).await;
    let kept = |name: &str, text: &Value| {
        let file = reader.daemon.state.path().join("captures").join(name);
        support::private(&file, text.as_str().unwrap().as_bytes());
        file.display().to_string()
    };
    let link = made["link"].as_str().unwrap().to_owned();
    let url = kept("link", &made["share_url"]);
    (
        link,
        format!("@{url}"),
        kept("passphrase", &made["passphrase"]),
    )
}

/// Ask at `org`'s daemon to join `space`, once the space's owner has published its card.
async fn asks_to_join(org: &Org, space: SpaceId) -> Value {
    eventually("the card is shown", || async {
        let reply = join_answer(org, space).await;
        (reply["outcome"] != "not-found").then_some(reply)
    })
    .await
}

/// What `org`'s daemon is told when it asks to join `space`, once its server heard from the other one.
/// A server that did not answer in time may have the space, so nothing is decided until then.
async fn join_answer(org: &Org, space: SpaceId) -> Value {
    let ask = json!({"space": space, "note": "from the other organization", "introduction": null});
    let ask = ask.to_string();
    eventually("the other server answers", || async {
        let reply = org.reply(&["join", "--args", &ask]).await;
        (reply["outcome"] != "target-unavailable").then_some(reply)
    })
    .await
}

/// Start `alice` with `list` as the one an earlier installation accepted. What is the organization's
/// own works, the custodian included, and no partner counts, for the reason `outcome`.
async fn starts_without_partners(
    alice: &mut Org,
    list: &rtk_proto::Signed<rtk_sdk::PartnerList>,
    outcome: &str,
) {
    std::fs::write(
        alice.daemon.state.path().join(rtkd_core::partners::FILE),
        rtk_codec::to_vec(list).unwrap(),
    )
    .unwrap();
    alice.start_daemon().await;
    let status = alice.done(&["daemon", "status"]).await;
    serves_its_own(&status);
    assert_eq!(status["partners_refused"]["outcome"], outcome, "{status}");
    assert_eq!(
        status["custodian_partners_refused"]["outcome"], outcome,
        "{status}"
    );
    assert!(status["partners"].is_null(), "{status}");
    alice
        .says(&alice.solo.to_string(), "a note meanwhile")
        .await;
}

fn serves_its_own(status: &Value) {
    let running = status["running"].as_array().unwrap();
    assert!(running.contains(&json!("custodian")), "{status}");
}

/// The list in `file`, dated a minute further ahead of the clock than one may be, signed by the
/// root of the stopped `org`.
async fn dated_ahead(org: &Org, file: &Path) -> rtk_proto::Signed<rtk_sdk::PartnerList> {
    use rtk_crypto::KeyStore as _;
    let signed = std::fs::read(file).unwrap();
    let mut list = rtk_codec::from_slice::<rtk_proto::Signed<rtk_sdk::PartnerList>>(&signed)
        .unwrap()
        .statement;
    list.issued_at = rtk_env::Clock::now(&rtk_env::SystemClock)
        .saturating_add(rtk_types::DurationMs::from_mins(6));
    let root = provisioned::keys(org.daemon.state.path())
        .await
        .signing_key("daemon-org-root");
    rtk_proto::Signed::sign(list, &root.unwrap().unwrap()).unwrap()
}

/// The machine started with a clock before the date of its good list. Once the clock is right the
/// partners count without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_dated_ahead_stops_only_the_partners_and_only_until_the_clock_is_right() {
    let (mut alice, bob) = orgs().await;
    drop(alice.daemon.process.take());
    let list = dated_ahead(&alice, &alice.signs(&[&bob.connection_file()])).await;
    starts_without_partners(&mut alice, &list, "policy-input-stale").await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let status = eventually("the partners count again", || async {
        let status = alice.done(&["daemon", "status"]).await;
        (status["partners_refused"].is_null() && status["custodian_partners_refused"].is_null())
            .then_some(status)
    })
    .await;
    assert_eq!(status["partners"][0]["org"], bob.org.as_str(), "{status}");
    serves_its_own(&status);
}

/// The administrator clears a wrong date with an empty list while the daemon runs. The list it
/// started with never comes into force afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_dated_ahead_that_was_replaced_meanwhile_never_counts() {
    let (mut alice, bob) = orgs().await;
    drop(alice.daemon.process.take());
    let list = dated_ahead(&alice, &alice.signs(&[&bob.connection_file()])).await;
    let empty = alice.signs(&[]);
    starts_without_partners(&mut alice, &list, "policy-input-stale").await;
    let installed = alice.installs(&empty).await;
    assert_eq!(installed["status"], "completed", "{installed}");
    // Past the date from which the first list could count, and past the next look at the clock.
    tokio::time::sleep(Duration::from_secs(80)).await;
    let status = alice.done(&["daemon", "status"]).await;
    assert!(status["partners"].is_null(), "{status}");
    assert!(status["partners_refused"].is_null(), "{status}");
    serves_its_own(&status);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_partner_list_is_reported_by_the_custodian() {
    let (mut alice, _bob) = orgs().await;
    drop(alice.daemon.process.take());
    std::fs::write(
        alice.daemon.state.path().join(rtkd_core::partners::FILE),
        b"unreadable",
    )
    .unwrap();
    alice.start_daemon().await;
    let status = alice.done(&["daemon", "status"]).await;
    serves_its_own(&status);
    assert_eq!(
        status["custodian_partners_refused"]["outcome"], "malformed",
        "{status}"
    );
}

/// The organization's root was replaced after it signed the installed list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_the_present_root_did_not_sign_stops_only_the_partners() {
    let (mut alice, bob) = orgs().await;
    drop(alice.daemon.process.take());
    let signed = std::fs::read(alice.signs(&[&bob.connection_file()])).unwrap();
    let list = rtk_codec::from_slice::<rtk_proto::Signed<rtk_sdk::PartnerList>>(&signed)
        .unwrap()
        .statement;
    let earlier =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::OrgRoot);
    let list = rtk_proto::Signed::sign(list, &earlier).unwrap();
    starts_without_partners(&mut alice, &list, "signature-invalid").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_that_is_not_listed_stays_a_stranger() {
    let (alice, mut bob) = orgs().await;
    let space = open_space(&alice).await;
    let refused = asks_to_join(&bob, space).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    assert!(reason.contains("does not list as a partner"), "{reason}");
    // A space that shows nobody a card stays unknown, whichever broker it is at.
    for hidden in [alice.solo, SpaceId::from_bytes([0x5a; 16])] {
        let refused = join_answer(&bob, hidden).await;
        assert_eq!(refused["outcome"], "not-found", "{refused}");
    }
    // A link of hers is refused as such. Nobody is asked to agree to it first.
    let (_, url, passphrase) = guest_link(&alice, &bob).await;
    let join = ["join", &url, "--passphrase-file", &passphrase];
    let refused = bob.reply(&join).await;
    assert_eq!(refused["outcome"], "target-mismatch", "{refused}");
    // Nothing was asked of Alice.
    let page = PageRequest {
        space: Some(space),
        ..Default::default()
    };
    let asked = completed(alice.daemon.call::<ops::JoinList>(&page).await);
    assert!(asked.items.is_empty(), "{asked:?}");

    // Bob's operator has now agreed. Alice's has not. A live broker
    // link and the other side's consent cannot take its place.
    bob.trusts(&[&alice.connection_file()]).await;
    let status = bob.done(&["daemon", "status"]).await;
    assert_eq!(status["partners"][0]["org"], alice.org.as_str(), "{status}");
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
    bob.is_in(&direct, &alice).await;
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
    bob.is_in(&group, &alice).await;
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
    bob.is_in(&space, &alice).await;
    alice.says(&space, "you found us").await;
    bob.hears("you found us").await;
    bob.says(&space, "from the other side").await;
    alice.hears("from the other side").await;
}

/// §13.8, §18.7. Two servers learn something when a partner's link is redeemed, so whoever redeems
/// it agrees first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partners_link_is_redeemed_only_after_the_person_agreed() {
    let (mut alice, bob) = partners().await;
    let (link, url, passphrase) = guest_link(&alice, &bob).await;
    let join = ["join", &url, "--passphrase-file", &passphrase];

    // The refusals come while the server that issued the link is away: none of them needs it.
    drop(alice.broker.take());
    let refused = bob.reply(&join).await;
    assert_eq!(refused["outcome"], "ceremony-required", "{refused}");
    let reason = refused["reason"].as_str().unwrap();
    for told in [
        "network address",
        "sealed to the issuing server",
        "--accept-disclosure",
    ] {
        assert!(reason.contains(told), "{reason}");
    }
    for answer in [Some(&b"no\n"[..]), None] {
        let (status, said) = bob.daemon.run_cli(false, &join, answer).await;
        let said = String::from_utf8(said).unwrap();
        assert!(!status.success(), "{said}");
        assert!(said.contains("--accept-disclosure"), "{said}");
    }
    alice.restart().await;
    let view = alice.done(&["link", "get", &link]).await;
    assert_eq!(view["join"]["redeemers"], json!([]), "{view}");

    let yes = Some(&b"yes\n"[..]);
    let (status, said) = bob.daemon.run_cli(false, &join, yes).await;
    let said = String::from_utf8(said).unwrap();
    assert!(status.success(), "{said}");
    let waiting = eventually("the redeemer reaches the creator", || async {
        let view = alice.done(&["link", "get", &link]).await;
        view["join"]["redeemers"].get(0).cloned()
    })
    .await;
    assert_eq!(waiting["principal"], bob.principal.as_str(), "{waiting}");
    let code = waiting["code"].as_str().unwrap();
    assert!(said.contains(code), "{said}");

    let agreed = bob
        .done(&[&join[..], &["--accept-disclosure"]].concat())
        .await;
    assert_eq!(agreed["code"], code, "{agreed}");
    let step = agreed["next_step"].as_str().unwrap();
    assert!(step.contains("network address"), "{step}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_partner_list_leaves_local_custody_running() {
    let (mut home, other) = partners().await;
    drop(home.daemon.process.take());
    // A well-formed list whose signer is not the current home root.
    std::fs::copy(
        other.env.path("partners.rce"),
        home.daemon.state.path().join(rtkd_core::partners::FILE),
    )
    .unwrap();
    home.start_daemon().await;
    let status = home.done(&["daemon", "status"]).await;
    assert!(status["partners_refused"].is_object(), "{status}");
    assert!(status["partners"].is_null() || status["partners"] == json!([]));
    let refused = asks_to_join(&home, open_space(&other).await).await;
    assert_eq!(refused["outcome"], "not-admitted", "{refused}");
}

/// The server that ordered a conversation between two organizations is gone with its disk. Both
/// people go on at the one that they had named. The partner stays at the own server, which passes
/// everything on. The lost server comes back from a copy, and nobody goes back to it (PRD §18.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_organizations_go_on_without_the_lost_servers_stores() {
    use agreed_opening::{agree_and_open, elsewhere, operator, take_report};
    let names = [("a.peers.test", true), ("b.peers.test", true)];
    let (mut orgs, _) = deployments(Backend::Sqlite, &names, None).await;
    let mut bob = orgs.pop().unwrap();
    let mut alice = orgs.pop().unwrap();
    let ka = provisioned::device_key(&mut alice.daemon).await;
    let kb = provisioned::device_key(&mut bob.daemon).await;
    bob.apart = Some(provisioned::device_key(&mut bob.daemon).await);
    let (a, b) = (alice.connection_file(), bob.connection_file());
    alice.trusts(&[&b]).await;
    bob.trusts(&[&a]).await;
    alice.reply(&["dm", &bob.principal]).await;
    let name = bob.accepts(&alice, None).await;
    bob.is_in(&name, &alice).await;
    eventually("the direct space opens for Alice", || async {
        let reply = alice.reply(&["dm", &bob.principal]).await;
        (reply["status"] == "completed").then_some(())
    })
    .await;

    // The operators prepare the other server, and both people learn that it may take over.
    let config = elsewhere(&alice.env, &alice.site.state, &alice.remote).await;
    let state = config.parent().unwrap().to_owned();
    let path = config.to_str().unwrap().to_owned();
    let (ca, log) = (PeerCa::new(), alice.site.log.clone());
    let candidate = operator(&alice.daemon, &["succession", "--config", &path]).await;
    let keys = rtk_broker::BrokerKeys::load_or_create(&state, "rtk.broker.kt").unwrap();
    let key = keys.verifying_key();
    drop(keys);
    let new = Site {
        name: "c.peers.test",
        config,
        key,
        anchor: alice.site.anchor.clone(),
        log,
        address: alice.site.address,
        peer_port: rtk_testkit::free_port(),
        state,
    };
    new.federate(&ca);
    // It pins the authority that signed the partner's certificate, as the lost server did.
    std::fs::copy(
        bob.site.state.join("peer-ca.pem"),
        new.state.join("peer-ca.pem"),
    )
    .unwrap();
    new.add_peer(&bob.site);
    let id = candidate["broker"].as_str().unwrap();
    alice
        .done(&["space", "successors", &name, "--name", id])
        .await;
    eventually("both know the plan", || async {
        for person in [&alice, &bob] {
            let plan = person.reply(&["space", "successors", &name]).await;
            let listed = plan["result"]["successors"].as_array()?;
            listed.iter().find(|s| s["broker"] == id)?;
        }
        Some(())
    })
    .await;
    succession::send_after_growth(&alice.daemon, &ka, alice.device, &name, "agreed stretch").await;
    bob.hears("agreed stretch").await;
    let space: SpaceId = name.parse().unwrap();
    let agreed = dropbox::search(&bob.daemon, space, "agreed stretch").await[0].message;

    drop(alice.broker.take());
    let stores = common::Stores::main(&alice.env);
    let copies = alice.env.path("copies");
    std::fs::create_dir(&copies).unwrap();
    let lost = [
        alice.env.path(&stores.primary),
        alice.env.path(&stores.evidence),
        alice.env.path(&stores.authority),
        alice.site.state.join("broker.seed"),
    ];
    for file in &lost {
        std::fs::rename(file, copies.join(file.file_name().unwrap())).unwrap();
    }
    bob.site.add_replacement(&alice.site, &new, &ca);
    bob.restart().await;

    let offer = take_report(&alice.env, &path, &alice.daemon, space, &candidate["key"]).await;
    let pair = [
        (&alice.daemon, &ka, alice.device),
        (&bob.daemon, &kb, bob.device),
    ];
    let (next, _new) =
        agree_and_open(&alice.env, &path, &pair, &name, &offer, agreed.seq, false).await;
    succession::send_after_growth(&alice.daemon, &ka, alice.device, &next, "on the new server")
        .await;
    bob.hears("on the new server").await;
    succession::send_after_growth(&bob.daemon, &kb, bob.device, &next, "through my own").await;
    alice.hears("through my own").await;

    // It serves again beside the partner's server, at another address for its own people.
    for file in &lost {
        std::fs::rename(copies.join(file.file_name().unwrap()), file).unwrap();
    }
    let again = std::fs::read_to_string(&alice.site.config).unwrap();
    let moved = again.replace(&alice.site.address.to_string(), "127.0.0.1:0");
    assert_ne!(again, moved);
    std::fs::write(&alice.site.config, moved).unwrap();
    let captures = alice.env.path("returned-captures");
    let (_returned, _, mode) = Process::broker(&alice.site.config, &captures, None, false).await;
    assert_eq!(mode, "Serving");
    alice.says(&next, "still on the new server").await;
    bob.hears("still on the new server").await;
    for person in [&alice, &bob] {
        let blocked = person
            .reply(&["send", "--space", &name, "--text", "to the old one"])
            .await;
        assert_eq!(blocked["status"], "reported", "{blocked}");
        assert!(!person.has("to the old one").await);
    }
}
