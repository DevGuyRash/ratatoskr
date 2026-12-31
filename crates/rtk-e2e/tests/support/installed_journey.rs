//! One or two organizations, two installed services and a friend, through the shipped programs alone
//! (PRD §18.7, §17.3, §17.5, §17.6, §7.11, §25 E3 and F2).
//!
//! The organization's operator runs the server. The endpoint and the Slack bridge are installed
//! under identities of their own and join it with invitations. Each principal has a second device,
//! where everything a person decides is decided. The platform fake takes
//! each of its two tokens only where Slack does, and only the custodians hold them: a post that
//! arrives was made by `rtkd run` or `rtkd bridge slack` through the installed custodian. Nothing here writes a state file.
use super::{first_device::Enrolling, *};
#[path = "journal_witness.rs"]
mod journal_witness;
use rtk_testkit::{
    TestCa,
    provider::{ProviderFake, known},
};

/// The organization's server, run by an account of its own.
const SERVER: u32 = 2004;
/// Another person in the same organization.
const FRIEND: u32 = 2005;
/// The friend's second device.
const FRIENDS_PHONE: u32 = 2006;
const ADDRESS: &str = "127.0.0.1:8443";
/// Where the platform fake has its socket, in turn. The credential's policy names neither.
const SOCKETS: [&str; 2] = ["wss-primary.slack.com", "wss-backup.slack.com"];

/// A conforming Slack on loopback origins, and the two tokens its operator got there.
struct Slack {
    fake: ProviderFake,
    bot: Vec<u8>,
    app: Vec<u8>,
}
impl Slack {
    async fn start(ca: &TestCa) -> Self {
        // Both families: a name with only one is asked of a server, and there is none.
        let mut hosts = fs::read_to_string("/etc/hosts").unwrap_or_default();
        for name in SOCKETS {
            hosts.push_str(&format!("\n127.0.0.1 {name}\n::1 {name}\n"));
        }
        fs::write("/etc/hosts", hosts).unwrap();
        let fake = ProviderFake::slack_at(ca, &SOCKETS).await;
        let (bot, app) = (fake.credential(), fake.app_token());
        Self { fake, bot, app }
    }
    /// What was posted in `channel`, in order.
    fn shown(&self, channel: &str) -> Vec<String> {
        let posts = self.fake.posts().into_iter();
        posts
            .filter_map(|post| (post.to == channel).then_some(post.text))
            .collect()
    }
    /// What was posted in the mirrored channel, in order.
    fn mirrored(&self) -> Vec<String> {
        self.shown(known::SLACK_CHANNEL)
    }
    /// A credential of `service` that is the bot's token, for these operations and nothing else.
    fn bot_token(&self, service: &str, operations: &[&str]) -> SecretHandleId {
        let pin = hex(&self.fake.spki());
        self.token(service, &self.bot, (&self.fake.url(), &pin), operations)
    }
    /// The bridge's credential that is the app-level token, which opens the socket.
    fn app_token(&self) -> SecretHandleId {
        let any = ("wss://*.slack.com", "public");
        self.token("bridge-slack", &self.app, any, &["receive"])
    }
    fn token(
        &self,
        service: &str,
        token: &[u8],
        (gateway, gateway_pin): (&str, &str),
        operations: &[&str],
    ) -> SecretHandleId {
        let up = result(rtk(OPERATOR, &["--service", service, "up"], b""));
        assert_eq!(up["classes"]["custodian"], "SC-2", "{up}");
        let pin = |value: &str| json!({"kind": "enumeration", "values": [value]});
        create_with(
            service,
            &up,
            std::str::from_utf8(token).unwrap(),
            |policy| {
                policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
                policy["bound_uses"] = operations
                    .iter()
                    .map(|operation| {
                        json!({
                            "adapter": "bridge-platform",
                            "operation": operation,
                            "parameters": {
                                "platform": pin("slack"),
                                "account": pin(known::TEAM),
                                "gateway": pin(gateway),
                                "gateway_pin": pin(gateway_pin),
                            },
                            "charged": false,
                            "twin": null,
                            "destination": {"kind": "origin", "origin": self.fake.url()},
                            "rate": {"uses": 600, "per": 60_000},
                        })
                    })
                    .collect();
            },
        )
    }
}

/// Somebody who types `rtk`, and the device they decide on.
struct Someone {
    user: u32,
    /// What names their daemon: `--service NAME` or `--state-dir DIR`.
    daemon: [String; 2],
    device: SecondDevice,
}
impl Someone {
    fn service(service: Service) -> Self {
        Self {
            user: OPERATOR,
            daemon: ["--service".into(), service.name()],
            device: phone(service),
        }
    }
    fn ask(&self, words: &[&str]) -> Value {
        let mut all: Vec<&str> = self.daemon.iter().map(String::as_str).collect();
        all.extend(words);
        rtk(self.user, &all, b"")
    }
    fn args(&self, words: &[&str], arguments: &Value) -> Value {
        let arguments = arguments.to_string();
        self.ask(&[words, &["--args", &arguments]].concat())
    }
    fn done(&self, words: &[&str], arguments: &Value) -> Value {
        result(self.args(words, arguments))
    }
    /// The proposal `reply` asks a person about.
    fn asked(reply: &Value) -> Value {
        refused(reply, "ceremony-required");
        reply["reply"]["proposal_id"].clone()
    }
    /// The person reads `proposal` on their device, types its code, and carries the answer back.
    fn decide(&self, proposal: &Value) -> String {
        let shown = self.args(&["proposal", "get"], &json!({ "proposal": proposal }));
        let (read, confirmation) =
            self.device
                .confirm(&program("rtkd"), "confirm", &shown.to_string());
        // The organization reads of a device that was just linked and declares it in its own time.
        let answered = eventually("the organization knows the device", || {
            let answered = self.ask(&["confirm", "--args", &confirmation]);
            (answered["reply"]["outcome"] != "separation-required")
                .then_some(answered.clone())
                .ok_or_else(|| answered.to_string())
        });
        assert!(
            answered["reply"]["status"] == "completed"
                || answered["reply"]["outcome"] == "durably-queued",
            "{answered}"
        );
        read["rendered"].as_str().unwrap().to_owned()
    }
    /// The controllers sign `body` on the person's device.
    fn sign(&self, body: &Value) -> Value {
        let (_, signed) = self
            .device
            .confirm(&program("rtkd"), "sign", &body.to_string());
        serde_json::from_str(&signed).unwrap()
    }
    /// Say `text` in `space`, which every bridge to Slack may mirror. When the space's readers grew
    /// since the person last looked, they are asked first (§4.3).
    fn say(&self, space: &Value, text: &str) {
        let message = json!({
            "space": space,
            "text": text,
            "idempotency_key": rtk_types::RequestId::from_bytes(common::random16()),
            "derivative_policy": rtk_proto::DerivativePolicy {
                cross_post: rtk_proto::DerivativeValue::Allow,
                bridge_platforms: ["slack".to_owned()].into(),
                ..Default::default()
            },
        });
        eventually("the message is taken", || {
            let sent = self.args(&["send"], &message);
            if sent["reply"]["status"] == "completed" {
                return Ok(());
            }
            match sent["reply"]["outcome"].as_str() {
                Some("durably-queued") => return Ok(()),
                Some("ceremony-required") => {
                    self.decide(&sent["reply"]["proposal_id"]);
                }
                _ => {}
            }
            Err(sent.to_string())
        });
    }
}

/// The server, and what its operator hands out.
struct Server {
    directory: PathBuf,
    fingerprint: String,
    process: Option<std::process::Child>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}
impl Server {
    fn stop(&mut self) {
        let Some(mut process) = self.process.take() else {
            return;
        };
        let _ = nix::sys::signal::kill(
            Pid::from_raw(process.id() as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        let _ = process.wait();
    }
}
impl Server {
    fn start(path: &str, domain: &str, address: &str) -> Self {
        let directory = Path::new(path).to_owned();
        let said = must(
            as_user(SERVER, program("rtkd"))
                .args(["server", "init", "--dir"])
                .arg(&directory)
                .args(["--domain", domain, "--address", address])
                .args(["--listen", address, "--member-address", "127.0.0.1"])
                .args(["--operator", "Example Org", "--jurisdiction", "NL"])
                .args(["--infrastructure", "our own rack"]),
        );
        let fingerprint = Self::fingerprint(&said);
        let mut server = Self {
            directory,
            fingerprint,
            process: None,
        };
        server.run();
        server
    }
    fn fingerprint(said: &str) -> String {
        said.lines()
            .find_map(|line| line.trim().strip_prefix("Fingerprint"))
            .unwrap_or_else(|| panic!("{said}"))
            .trim()
            .to_owned()
    }
    fn witnessed(&mut self) -> Vec<Process> {
        self.stop();
        let ca = TestCa::new();
        let authority = self.directory.join("witnesses-ca.pem");
        fs::write(&authority, ca.cert_pem()).unwrap();
        let mut join = as_user(SERVER, program("rtkd"));
        join.args(["server", "witnesses", "--dir"])
            .arg(&self.directory);
        let mut running = Vec::new();
        for name in ["north", "south"] {
            let dir = self.directory.join(name);
            fs::create_dir(&dir).unwrap();
            chown(&dir, Some(SERVER), Some(SERVER)).unwrap();
            fs::copy(
                self.directory.join("connection.toml"),
                dir.join("connection.toml"),
            )
            .unwrap();
            chown(dir.join("connection.toml"), Some(SERVER), Some(SERVER)).unwrap();
            let record = journal_witness::configure(
                as_user(SERVER, program("rtkd")),
                &dir,
                name,
                &ca.issue_localhost(),
            );
            chown(
                dir.join("witness/witness/tls-key.der"),
                Some(SERVER),
                Some(SERVER),
            )
            .unwrap();
            let file = dir.join("record.json");
            fs::write(&file, record).unwrap();
            join.arg("--witness").arg(format!(
                "{},address=127.0.0.1,authority={}",
                file.display(),
                authority.display()
            ));
            let mut witness = as_user(SERVER, program("rtkd"));
            witness
                .args(["witness", "--state-dir"])
                .arg(dir.join("witness"));
            running.push(Process::spawn(witness, &dir, "witness"));
        }
        let fingerprint = Self::fingerprint(&must(&mut join));
        assert_ne!(self.fingerprint, fingerprint);
        self.fingerprint = fingerprint;
        self.run();
        running
    }
    fn run(&mut self) {
        let process = as_user(SERVER, program("rtkd"))
            .args(["server", "run", "--dir"])
            .arg(&self.directory)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        self.process = Some(process);
        eventually("the server", || {
            let status = self.operator(&["daemon", "status"]);
            (status["reply"]["status"] == "completed")
                .then_some(())
                .ok_or_else(|| status.to_string())
        });
    }
    fn list(&self) -> PathBuf {
        self.directory.join("partners.rce")
    }
    fn open_peering(&self, address: &str) {
        must(
            as_user(SERVER, program("rtkd"))
                .args(["server", "peer", "open", "--dir"])
                .arg(&self.directory)
                .args(["--listen", address, "--address", address]),
        );
    }
    fn pin(&self, partner: &Self) {
        must(
            as_user(SERVER, program("rtkd"))
                .args(["server", "peer", "add", "--dir"])
                .arg(&self.directory)
                .arg("--connection")
                .arg(partner.directory.join("connection.toml"))
                .arg("--peering")
                .arg(partner.directory.join("peering.toml"))
                .arg("--fingerprint")
                .arg(&partner.fingerprint),
        );
    }
    fn sign(&self, partner: &Self) {
        use std::io::{BufRead, BufReader};
        let mut child = as_user(SERVER, program("rtkd"))
            .args(["org-root", "partners", "--state-dir"])
            .arg(self.directory.join("operator"))
            .arg("--out")
            .arg(self.list())
            .arg(partner.directory.join("connection.toml"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut typed = child.stdin.take().unwrap();
        for line in BufReader::new(child.stdout.take().unwrap()).lines() {
            let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
            if let Some(code) = value["code"].as_str() {
                assert!(value["rendered"].as_str().unwrap().contains("home broker"));
                writeln!(typed, "CONFIRM {code}").unwrap();
            }
        }
        assert!(child.wait().unwrap().success());
        result(self.operator(&["install", "--partner-orgs", self.list().to_str().unwrap()]));
    }
    fn operator(&self, words: &[&str]) -> Value {
        let state = self.directory.join("operator");
        let all = [&["--state-dir", state.to_str().unwrap()], words].concat();
        rtk(SERVER, &all, b"")
    }
    fn invitation(&self, kind: &[&str]) -> String {
        let ticket = result(self.operator(&[&["enroll", "--issue-ticket"], kind].concat()));
        ticket["handoff"].as_str().unwrap().to_owned()
    }
    /// `user` compares the connection file with what they were told, for the daemon in `state`.
    fn connect(&self, user: u32, state: &str) {
        let file = format!("{state}.connection");
        fs::copy(self.directory.join("connection.toml"), &file).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let joined = rtk(
            user,
            &[
                "--state-dir",
                state,
                "connect",
                &file,
                "--fingerprint",
                &self.fingerprint,
            ],
            b"",
        );
        assert_eq!(joined["installed"], true, "{joined}");
    }
}

/// The person's device takes `service`'s controllers over, admitted by root.
fn hold_controllers(service: Service) {
    let name = service.name();
    let device = phone(service);
    let invitation = result(rtk(
        OPERATOR,
        &["--service", &name, "enroll", "--add-device"],
        b"",
    ));
    let answer = device.join(&program("rtkd"), &invitation);
    let mut child = Command::new("/opt/ratatoskr/rtkd")
        .args(["device", "admit", "--service", &name, "--code", &answer[4]])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", answer[2]).unwrap();
    let admitted = child.wait_with_output().unwrap();
    assert!(
        admitted.status.success(),
        "{}",
        String::from_utf8_lossy(&admitted.stderr)
    );
    device.finish(
        &program("rtkd"),
        &serde_json::from_slice(&admitted.stdout).unwrap(),
    );
}

/// The administrator supplies the operator policy before starting agents.
pub(super) fn configure_consent(service: Service, settings: &str) {
    let path = service.state().join("daemon.toml");
    let before = fs::read_to_string(&path).unwrap_or_default();
    assert!(!before.contains("[consent]"), "{before}");
    fs::write(&path, format!("{before}\n[consent]\n{settings}\n")).unwrap();
    let owner = uid(&service.user());
    chown(&path, Some(owner), Some(owner)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    systemctl(&["restart", &service.unit()]);
}

pub async fn journey(report: &mut Report, across: bool) {
    for (name, id) in [
        ("operator", OPERATOR),
        ("phone", PHONE),
        ("server", SERVER),
        ("friend", FRIEND),
        ("friends-phone", FRIENDS_PHONE),
    ] {
        must(Command::new("/usr/bin/useradd").args([
            "--create-home",
            "--user-group",
            "--uid",
            &id.to_string(),
            name,
        ]));
    }
    let release = Release::new("release");
    let rtkd = program("rtkd");
    let env = common::Env::new(common::Backend::Sqlite).await.unwrap();
    let platform = Slack::start(&env.ca).await;
    let slack = Service::parse("bridge-slack").unwrap();

    // ---- An organization, and two services that join it ----
    let mut server = Server::start("/home/server/server", "example.org", ADDRESS);
    let mut witnesses = Vec::new();
    let partner = across.then(|| {
        let mut peer = Server::start("/home/server/partner", "example.net", "127.0.0.1:8444");
        witnesses.extend(server.witnessed());
        witnesses.extend(peer.witnessed());
        server.open_peering("127.0.0.1:9445");
        peer.open_peering("127.0.0.1:9446");
        server.pin(&peer);
        peer.pin(&server);
        server.stop();
        peer.stop();
        server.sign(&peer);
        peer.sign(&server);
        server.run();
        peer.run();
        peer.connect(OPERATOR, "/home/operator/partner");
        peer
    });
    server.connect(OPERATOR, "/home/operator/connected");
    let network = env.path("slack.network");
    fs::write(
        &network,
        rtk_codec::to_vec(&rtkd_core::custody::NetworkProvision {
            ca: env.ca.cert_der().to_vec(),
            destinations: [
                (platform.fake.url(), platform.fake.spki()),
                (format!("wss://{}", SOCKETS[0]), [0; 32]),
                (format!("wss://{}", SOCKETS[1]), [0; 32]),
            ]
            .map(|(origin, spki)| rtkd_core::custody::PinnedDestination {
                origin,
                addresses: ["127.0.0.1", "::1"].map(|ip| ip.parse().unwrap()).into(),
                spki,
            })
            .into(),
            postgres: None,
            bounds: Default::default(),
            ports: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let configured = |spaces: &[(&Value, &Value)]| {
        let path = env.path("bridge.toml");
        let spaces: Vec<_> = spaces
            .iter()
            .map(|(id, creator)| format!("{{ id = {id}, creator = {creator} }}"))
            .collect();
        fs::write(
            &path,
            format!(
                "operator = \"Acme Bridges\"\nspaces = [{}]\nworkspace = \"{}\"\ntarget = \"{}\"\n",
                spaces.join(", "),
                known::TEAM,
                known::SLACK_CHANNEL
            ),
        )
        .unwrap();
        ["--bridge".to_owned(), format!("slack={}", path.display())]
    };
    let mut options = with(release.options(&rtkd, true), &["--operator", "operator"]);
    options.extend(release.trust());
    options.extend(configured(&[]));
    for service in ["endpoint", "bridge-slack"] {
        let foreign = across && service == "bridge-slack";
        let source = if foreign {
            "/home/operator/partner"
        } else {
            "/home/operator/connected"
        };
        if let Some(peer) = &partner {
            let list = if foreign { peer.list() } else { server.list() };
            options.extend([
                "--partner-orgs".to_owned(),
                format!("{service}={}", list.display()),
            ]);
        }
        for (option, file) in [
            ("--broker", format!("{source}/remote-broker.rce")),
            ("--kt-trust", format!("{source}/kt-trust.rce")),
            ("--network", network.to_str().unwrap().to_owned()),
        ] {
            options.extend([option.to_owned(), format!("{service}={file}")]);
        }
    }
    installed(&options);
    let operated: &[&str] = &["--operated-by", "Acme Bridges"];
    for (service, kind) in [(Service::Endpoint, [].as_slice()), (slack, operated)] {
        let server = if service == slack {
            partner.as_ref().unwrap_or(&server)
        } else {
            &server
        };
        let name = service.name();
        let ask = |words: &[&str]| rtk(OPERATOR, &[&["--service", &name], words].concat(), b"");
        if service == slack {
            // Nobody would see who operates it.
            for wrong in [&[][..], &["--operated-by", "Somebody Else"]] {
                refused(
                    &ask(&["enroll", "--ticket", &server.invitation(wrong)]),
                    "not-admitted",
                );
            }
        }
        result(ask(&["enroll", "--ticket", &server.invitation(kind)]));
        eventually("the service serves its identity", || {
            let up = ask(&["up"]);
            let there = up["reply"]["status"] == "completed"
                || up["reply"]["outcome"] == "separation-required";
            there.then_some(()).ok_or_else(|| up.to_string())
        });
        hold_controllers(service);
        earns_sc2(&name);
    }
    report.step(if across {"the installed bridge joins the partner organization and the endpoint joins the home organization"} else {"the installed endpoint and bridge join one organization and earn SC-2"});

    // ---- A friend, with a device of their own ----
    server.connect(FRIEND, "/home/friend/state");
    if across {
        let list = "/home/friend/partners.rce";
        fs::copy(server.list(), list).unwrap();
        chown(list, Some(FRIEND), Some(FRIEND)).unwrap();
        result(rtk(
            FRIEND,
            &[
                "--state-dir",
                "/home/friend/state",
                "install",
                "--partner-orgs",
                list,
            ],
            b"",
        ));
    }
    let friend = Someone {
        user: FRIEND,
        daemon: ["--state-dir".into(), "/home/friend/state".into()],
        device: machine("friends-phone", FRIENDS_PHONE, Service::Endpoint),
    };
    // A person: only people approve what the space asks its members about (§6.9).
    let invitation = "/home/friend/invitation";
    fs::write(invitation, server.invitation(&["--human"])).unwrap();
    chown(invitation, Some(FRIEND), Some(FRIEND)).unwrap();
    let mut enroll = as_user(FRIEND, &rtkd);
    enroll.args(["device", "enroll", "--state-dir", "/home/friend/state"]);
    enroll.args(["--invitation", invitation]);
    // Off this thread's runtime, where the browser's requests may not block.
    std::thread::spawn(|| {
        let mut enrolling = Enrolling::start(enroll);
        enrolling.confirm();
        enrolling.finish()
    })
    .join()
    .unwrap();
    let mut daemon = as_user(FRIEND, program("rtk"));
    daemon.args(["--state-dir", "/home/friend/state", "daemon", "run"]);
    let _daemon = Process::spawn(daemon, &env.path("captures"), "friend");
    // Not `up`: it starts a daemon of its own for as long as it runs where none answers yet.
    eventually("the friend's daemon", || {
        let status = friend.ask(&["daemon", "status"]);
        (status["reply"]["status"] == "completed")
            .then_some(())
            .ok_or_else(|| status.to_string())
    });
    let their = result(friend.ask(&["up"]));
    let invitation = result(friend.ask(&["enroll", "--add-device"]));
    let answer = friend.device.join(&rtkd, &invitation);
    let answer: Vec<&str> = answer.iter().map(String::as_str).collect();
    friend.device.finish(&rtkd, &result(friend.ask(&answer)));

    // ---- A space they share ----
    let endpoint = Someone::service(Service::Endpoint);
    let bridge = Someone::service(slack);
    let made = result(eventually("a team space", || {
        let made = endpoint.ask(&["space", "create", "--name", "team"]);
        (made["reply"]["status"] == "completed")
            .then_some(made.clone())
            .ok_or_else(|| made.to_string())
    }));
    let space = made["space"].clone();
    let id = space.as_str().unwrap();
    result(endpoint.ask(&["invite", id, their["principal"].as_str().unwrap()]));
    // A person is asked each time who takes them into a space.
    let invited = eventually("the friend is invited", || {
        let list = friend.ask(&["airlock", "list"]);
        let held = list["reply"]["result"]["held"].as_array();
        held.and_then(|held| held.iter().find(|invitation| invitation["space"] == space))
            .map(|invitation| invitation["proposal"].clone())
            .filter(Value::is_string)
            .ok_or_else(|| list.to_string())
    });
    friend.decide(&invited);
    eventually("the friend is in the space", || {
        let got = friend.args(&["space", "get"], &json!({ "space": space }));
        (got["reply"]["status"] == "completed")
            .then_some(())
            .ok_or_else(|| got.to_string())
    });

    // ---- `rtkd run` tells its principal of activity ----
    let token = platform.bot_token("endpoint", &["notify"]);
    let notices = json!({
        "platform": "slack",
        "destinations": [{ "space": space, "space_alias": "team room" }],
        "mentions": false, "replies": false, "sender_alias": false,
        "choice": "every-message", "cadence": "immediate",
        "credential": token, "target": "C-ops",
    });
    // The endpoint is an agent: where its notices may go is its operator's to say, and the refusal
    // says where (§25 F3).
    let unapproved = endpoint.args(&["notify", "add"], &notices);
    refused(&unapproved, "policy-denied");
    let reason = unapproved["reply"]["reason"].as_str().unwrap();
    assert!(reason.contains("`approved_destinations`"), "{unapproved}");
    configure_consent(Service::Endpoint, r#"approved_destinations = ["slack"]"#);
    earns_sc2("endpoint");
    endpoint.done(&["notify", "add"], &notices);
    friend.say(&space, "the launch code is swordfish");
    let notice = eventually("a notice at the platform", || {
        platform
            .shown("C-ops")
            .pop()
            .ok_or_else(|| "no post yet".into())
    });
    assert_eq!(platform.fake.posts().len(), 1);
    let notice: Value = serde_json::from_str(&notice).unwrap();
    assert_eq!(notice["event"], "new-message");
    assert_eq!(notice["space_alias"], "team room");
    assert!(!notice.to_string().contains("swordfish"), "{notice}");
    report.step("`rtkd run`, installed, notices its principal at the platform with a credential the operator created and only the installed custodian holds");

    // Use a fresh disposable value. Neither platform credential permits reveal.
    reveal_on_phone(&endpoint, &platform.fake.url());
    report.step("the installed custodian seals a reveal only after the person's decision, and the separately enrolled device opens it");

    // ---- `rtkd bridge slack` mirrors the space ----
    let token = platform.bot_token("bridge-slack", &["send", "upload", "download"]);
    let credentials = format!("[credentials]\nslack = \"{token}\"\n");
    bridge.done(&["config", "set"], &json!({ "toml": credentials }));
    let mut reconfigured = release.options(&rtkd, true);
    reconfigured.extend(configured(&[(&space, &made["creator"])]));
    installed(&reconfigured);
    earns_sc2("bridge-slack");
    let principal = result(bridge.ask(&["up"]))["principal"].clone();
    let mut request = json!({
        "space": space, "principal": principal, "platform": "slack", "mode": "mirror",
        "operator": "Acme Bridges", "infrastructure": "Acme Cloud",
        "stance": rtk_bridges::Platform::Slack.outbound_kind().default_stance(),
        "approval": null,
    });
    // Creating a space does not bring the right to attach a bridge (§17.6): its creator gives it out.
    let creator = result(endpoint.ask(&["up"]))["principal"].clone();
    refused(
        &endpoint.args(
            &["role", "create"],
            &json!({
                "space": space, "role": "bridge-attacher", "if_generation": 0,
                "rights": ["bridge:attach"], "constraints": [], "holders": [creator],
                "parents": [], "expires": null, "reason": "the team's Slack channel",
            }),
        ),
        "durably-queued",
    );
    // The space decides: its member asks, and another one approves, each on their own device.
    let proposal = Someone::asked(&eventually("the attachment is proposed", || {
        let asked = endpoint.args(&["bridge", "attach"], &request);
        (asked["reply"]["outcome"] == "ceremony-required")
            .then_some(asked.clone())
            .ok_or_else(|| asked.to_string())
    }));
    endpoint.decide(&proposal);
    let waiting = eventually("the friend is asked", || {
        let list = friend.args(
            &["approval", "list"],
            &json!({ "space": space, "limit": 10 }),
        );
        list["reply"]["result"]["items"]
            .as_array()
            .and_then(|items| items.first().cloned())
            .ok_or_else(|| list.to_string())
    });
    assert!(
        waiting["rendered"]
            .as_str()
            .unwrap()
            .contains("Acme Bridges"),
        "{waiting}"
    );
    let approval = friend.args(
        &["approval", "propose"],
        &json!({ "message": waiting["message"] }),
    );
    let approval = approval["reply"]["result"]["proposal"].clone();
    let approval: rtk_api::dto::Rce<rtk_proto::Proposal> =
        serde_json::from_value(approval).unwrap();
    friend.decide(&json!(approval.decode().unwrap().id));
    request["approval"] = proposal;
    let attached = eventually("the bridge is attached", || {
        let made = endpoint.args(&["bridge", "attach"], &request);
        (made["reply"]["status"] == "completed")
            .then(|| made["reply"]["result"].clone())
            .ok_or_else(|| made.to_string())
    });
    // Nobody's messages leave before they said so themselves (§12.9).
    let opted = friend.sign(&json!({
        "bridge-opt-in": {
            "target": { "attachment": attached["registration"] },
            "space": space,
            "expiry": rtk_env::SystemClock.now().saturating_add(DurationMs::from_days(30)),
        }
    }));
    refused(
        &friend.args(&["consent", "bridge-opt-in"], &opted),
        "durably-queued",
    );
    let mut said = 0;
    eventually_with_diagnostics(
        "the mirrored message at the platform",
        || {
            said += 1;
            friend.say(&space, &format!("hello from the other side {said}"));
            std::thread::sleep(Duration::from_secs(5));
            let posts = platform.mirrored();
            posts
                .iter()
                .any(|text| text.starts_with("hello from the other side"))
                .then_some(())
                .ok_or_else(|| format!("{posts:?}"))
        },
        || {
            let mut details = String::new();
            for (name, device) in [
                ("friend", &friend),
                ("endpoint", &endpoint),
                ("bridge", &bridge),
            ] {
                let status = device.ask(&["daemon", "status"]);
                let inbox = device.ask(&["inbox"]);
                let received = inbox["reply"]["result"]["messages"]
                    .as_array()
                    .map(|messages| {
                        messages
                            .iter()
                            .filter(|message| {
                                message["text"].as_str().is_some_and(|text| {
                                    text.starts_with("hello from the other side")
                                })
                            })
                            .count()
                    });
                details.push_str(&format!("\n{name} daemon status (including reported outbox or delivery holds) {status}, matching inbox messages {received:?}"));
            }
            let (_, journal, error) =
                run(Command::new("/usr/bin/journalctl").args(["-o", "cat", "-u", &slack.unit()]));
            format!("{details}\nSlack bridge journal\n{journal}{error}")
        },
    );
    report.step("`rtkd bridge slack`, installed, mirrors a friend's message after they opted in, with a credential the operator created and only the installed custodian holds");

    // ---- What is said at the platform reaches the space ----
    platform
        .fake
        .slack_says("U0ANN", "hello from the channel", false);
    // The bridge tells its operator what it lacks for that, and takes it up while it runs.
    eventually("the service's log names the missing credential", || {
        let log = must(Command::new(program("rtk")).args(["logs", "--system", "--level", "warn"]));
        (log.contains("`[credentials]` has no `slack-socket`"))
            .then_some(())
            .ok_or_else(|| "missing bridge warning".to_owned())
    });
    assert_eq!(platform.fake.sessions().0, 0);
    let socket = platform.app_token();
    let credentials = format!("{credentials}slack-socket = \"{socket}\"\n");
    bridge.done(&["config", "set"], &json!({ "toml": credentials }));
    let heard = |text: &str| {
        let inbox = friend.ask(&["inbox"]);
        inbox["reply"]["result"]["messages"]
            .as_array()
            .and_then(|messages| messages.iter().find(|message| message["text"] == text))
            .cloned()
            .ok_or_else(|| inbox.to_string())
    };
    let hears = |text: &str| eventually(text, || heard(text));
    // Inbox delivery can precede the daemon's checks of the registration and
    // attacher's identity journals (docs/notes/newcomer-state.md).
    let expected = format!(
        "asserted by its bridge: \"U0ANN\" on \"slack/{}\"",
        known::TEAM
    );
    let message = eventually("the checked bridge attribution", || {
        let message = heard("hello from the channel")?;
        if message["provenance"] != expected {
            return Err(message.to_string());
        }
        Ok(message)
    });
    assert_eq!(message["message"]["space"], space, "{message}");
    assert_eq!(message["author"], principal, "{message}");
    if across {
        report.step(
            "the installed partner bridge mirrors both ways and the recipient sees its provenance",
        );
        return;
    }
    // Slack ends a connection after some hours, and the next one is at another host.
    platform.fake.disconnect(false);
    // What is said before that can still come over the old connection.
    eventually("the next connection", || {
        let connections = platform.fake.sessions().0;
        (connections == 2)
            .then_some(())
            .ok_or(connections.to_string())
    });
    let next = "hello over the next connection";
    platform.fake.slack_says("U0ANN", next, false);
    hears(next);
    report.step("what somebody writes in the channel reaches the space as what its bridge asserts of them, once the operator configured the token that Slack's socket needs");

    // ---- Somebody at the platform starts a conversation ----
    // The organization's operator gives the friend a name (§13.9) only now: the
    // bridge holds what the log said of them before.
    let named = json!({ "principal": their["principal"], "handle": "friend@example.org" });
    let named = named.to_string();
    result(server.operator(&["handle", "issue", "--args", &named]));
    // The installed bridge finds the name in the log by itself, once it learns that the log grew.
    let told = |text: &str| {
        // The Slack fake opens D0ANN for messages addressed to U0ANN.
        let mut count = 0;
        for post in platform
            .fake
            .posts()
            .into_iter()
            .filter(|post| post.text.contains(text))
        {
            assert_eq!(post.to, "D0ANN", "{post:?}");
            count += 1;
        }
        count
    };
    let mut asks = 0;
    eventually("the bridge says what it is about to create", || {
        asks += 1;
        let ask = format!("talk friend@example.org{}", " ".repeat(asks));
        platform.fake.slack_says("U0ANN", &ask, true);
        std::thread::sleep(Duration::from_secs(15));
        (told("Bridged conversation") > 0)
            .then_some(())
            .ok_or_else(|| format!("{:?}", platform.fake.posts()))
    });
    let invitations = || {
        let list = result(friend.ask(&["airlock", "list"]));
        list["held"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["proposal"] != invited)
            .cloned()
            .collect::<Vec<_>>()
    };
    let asked = eventually("the friend is asked about the conversation", || {
        let held = invitations();
        (held.len() == 1)
            .then(|| held[0].clone())
            .ok_or_else(|| format!("{held:?}"))
    });
    let pair = &asked["space"];
    assert!(pair.is_string() && *pair != space, "{asked}");
    let before = told("Bridged conversation");
    platform
        .fake
        .slack_says("U0ANN", "talk friend@example.org", true);
    eventually("a repeat request names the same conversation", || {
        (told("Bridged conversation") > before)
            .then_some(())
            .ok_or_else(|| format!("{:?}", platform.fake.posts()))
    });
    assert_eq!(invitations(), std::slice::from_ref(&asked));
    let read = friend.decide(&asked["proposal"]);
    assert!(read.contains("U0ANN"), "{read}");
    eventually("the one who asked hears that the friend came", || {
        (told("friend@example.org has joined") == 1)
            .then_some(())
            .ok_or_else(|| format!("{:?}", platform.fake.posts()))
    });
    let private = "is this the friend?";
    platform.fake.slack_says("U0ANN", private, true);
    eventually("one private message in the accepted pair alone", || {
        let inbox = result(friend.ask(&["inbox"]));
        assert!(inbox["next_cursor"].is_null(), "{inbox}");
        let destinations: Vec<_> = inbox["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["text"] == private)
            .map(|item| &item["message"]["space"])
            .collect();
        if destinations.is_empty() {
            return Err(inbox.to_string());
        }
        assert_eq!(destinations, [pair], "{inbox}");
        Ok(())
    });
    assert!(invitations().is_empty());
    assert_eq!(told("friend@example.org has joined"), 1);
    report.step("somebody at the platform asks the installed bridge for a member by the name the organization gave them; the member is asked first, and then hears them in a conversation of their own");

    // ---- Only root says which spaces the bridge serves ----
    let list = slack.configured("bridge", "toml");
    let before = fs::read_to_string(&list).unwrap();
    assert!(before.contains(id), "{before}");
    for user in [uid(&slack.user()), OPERATOR] {
        must(as_user(user, "/usr/bin/cat").arg(&list));
        for attempt in ["echo >> \"$0\"", "rm -f \"$0\"", "mv \"$0\" \"$0.old\""] {
            let tried = as_user(user, "/usr/bin/sh")
                .args(["-c", attempt])
                .arg(&list)
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(!tried.success(), "{user} did {attempt}");
        }
    }
    assert_eq!(fs::read_to_string(&list).unwrap(), before);
    report.step(
        "neither the bridge's own user nor an agent changes the list of spaces the bridge serves",
    );

    // ---- What is said while the bridge is away crosses when it is back, once ----
    systemctl(&["stop", &slack.unit()]);
    let away = "said while the bridge was away".to_owned();
    friend.say(&space, &away);
    let asked = "said in the channel while the bridge was away";
    platform.fake.slack_says("U0BEN", asked, false);
    std::thread::sleep(Duration::from_secs(10));
    assert!(!platform.mirrored().contains(&away));
    systemctl(&["start", &slack.unit()]);
    eventually("what was said meanwhile", || {
        let posts = platform.mirrored();
        posts
            .contains(&away)
            .then_some(())
            .ok_or_else(|| format!("{posts:?}"))
    });
    hears(asked);
    let posts = platform.mirrored();
    let once: std::collections::BTreeSet<_> = posts.iter().collect();
    assert_eq!(once.len(), posts.len(), "posted twice: {posts:?}");
    report
        .step("the bridge, stopped and started, carries over what was said meanwhile on either side, and posts nothing twice");

    // ---- Once detached, nothing crosses any more ----
    let end = json!({ "registration": attached["registration"] });
    endpoint.done(&["bridge", "detach"], &end);
    let after = "said after the bridge was detached".to_owned();
    friend.say(&space, &after);
    let late = "said in the channel after the bridge was detached";
    platform.fake.slack_says("U0ANN", late, false);
    std::thread::sleep(Duration::from_secs(30));
    assert!(!platform.mirrored().contains(&after));
    let direct = "still talking after detachment";
    endpoint.say(&space, direct);
    hears(direct);
    let inbox = result(friend.ask(&["inbox"]));
    let messages = inbox["messages"].as_array().unwrap();
    assert!(messages.iter().any(|message| message["text"] == direct));
    assert!(!messages.iter().any(|message| message["text"] == late));
    let listed = endpoint.done(&["bridge", "list"], &json!({ "space": space, "limit": 10 }));
    assert_eq!(listed["items"], json!([]), "{listed}");
    report.step("a detached bridge carries nothing more either way");

    for state in [
        "/var/lib/rtk-endpoint",
        "/var/lib/rtk-bridge-slack",
        "/home",
    ] {
        for token in [&platform.bot, &platform.app] {
            assert!(
                !holds(Path::new(state), token),
                "a credential's value reached {state}"
            );
        }
    }
    report.step("neither credential's value is on a disk outside the custodian's sealed store");
}

/// §7.11, §17.5, §20.1. Keep one device session alive from the fresh public key to
/// display. The operator relays the proposal and the sealed reply over the CLI.
fn reveal_on_phone(endpoint: &Someone, origin: &str) {
    use std::io::BufRead;
    let mut bytes = [0; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    let value = hex(&bytes);
    let up = result(endpoint.ask(&["up"]));
    let handle = create_with("endpoint", &up, &value, |policy| {
        policy["reveal"] = "controller".into();
        policy["acknowledgments"] = json!(["acknowledged: reveal-equivalent"]);
        policy["contained_uses"] = json!([{
            "form": {"kind": "http-header", "name": "authorization"},
            "destination": {"kind": "origin", "origin": origin, "method": "GET", "path_prefix": "/resource"},
            "rate": {"uses": 1, "per": 60_000},
        }]);
    });
    let mut child = endpoint
        .device
        .command(
            &program("rtkd"),
            &[
                "device",
                "reveal",
                "--state-dir",
                endpoint.device.state.to_str().unwrap(),
            ],
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut read = || -> Value { serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap() };
    let phone = read();
    let request =
        json!({"handle": handle, "recipient": up["principal"], "reveal_key": phone["reveal_key"]});
    let ask = || {
        let reply = endpoint.args(&["secret", "reveal"], &request);
        assert!(!reply.to_string().contains(&value));
        reply
    };
    let proposed = eventually("the authority has named the deciding device", || {
        let reply = ask();
        (reply["reply"]["status"] == "completed")
            .then_some(reply.clone())
            .ok_or_else(|| reply.to_string())
    });
    let proposal = result(proposed);
    assert!(proposal["sealed"].is_null());
    writeln!(input, "{proposal}").unwrap();
    let shown = read();
    let text = shown["rendered"].as_str().unwrap();
    assert!(text.contains(&handle.to_string()));
    assert!(text.contains(phone["reveal_key"].as_str().unwrap()));
    assert!(text.contains("rotate the credential at its source"));
    assert!(!text.contains(&value));
    writeln!(input, "CONFIRM {}", shown["code"].as_str().unwrap()).unwrap();
    let confirmation = read();
    assert!(!confirmation["secret_grants"].as_array().unwrap().is_empty());
    let waiting = result(ask());
    assert_eq!(waiting["proposal"], proposal["proposal"]);
    assert!(waiting["sealed"].is_null());
    let reply = endpoint.args(&["confirm"], &confirmation);
    assert!(!reply.to_string().contains(&value));
    assert!(result(reply)["seq"].as_u64().unwrap() > 0);
    let sealed = result(ask());
    assert_eq!(sealed["proposal"], proposal["proposal"]);
    assert!(sealed["sealed"].is_string());
    writeln!(input, "{sealed}").unwrap();
    assert!(read()["value"].as_str() == Some(value.as_str()));
    assert!(child.wait().unwrap().success());
    assert!(!holds(&Service::Endpoint.state(), value.as_bytes()));
}
