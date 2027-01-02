//! A team founded with `rtk up` loses its operator's keys to a thief and goes on under another root
//! (PRD §18.6, §4.1), with the shipped programs alone: `rtkd org-root` on the operator's stopped
//! daemon, `rtk org-root` on the running one, and `rtkd org-root repin` at each member.
#![cfg(unix)]
#[path = "../../rtk-broker/tests/common/mod.rs"]
mod common;
mod support;

use rtk_api::{dto::UpRequest, ops};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use support::{Daemon, completed};

#[path = "support/home.rs"]
mod homes;
use homes::home;

/// One offline `rtkd org-root` step: `carried` on its input, if any, and then the code it shows
/// typed back, unless the person walks away there. What it printed, or what it said on refusing.
fn step(
    rtkd: &Path,
    args: &[&str],
    carried: Option<&str>,
    confirm: bool,
    failpoint: Option<&str>,
) -> Result<Vec<Value>, String> {
    let (printed, refused) = watched(rtkd, args, carried, confirm, failpoint);
    refused.map_or(Ok(printed), Err)
}

/// [`step`], with what it printed even when it then refused.
fn watched(
    rtkd: &Path,
    args: &[&str],
    carried: Option<&str>,
    confirm: bool,
    failpoint: Option<&str>,
) -> (Vec<Value>, Option<String>) {
    let mut command = Command::new(rtkd);
    command.arg("org-root").args(args).env_clear();
    if let Some(failpoint) = failpoint {
        command.env("RTK_FAILPOINTS", failpoint);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take();
    if let Some(carried) = carried {
        let _ = writeln!(stdin.as_mut().unwrap(), "{carried}");
    }
    let mut printed = Vec::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
        match value["code"].as_str() {
            Some(code) if confirm => {
                writeln!(stdin.as_mut().unwrap(), "CONFIRM {code}").unwrap();
            }
            Some(_) => drop(stdin.take()),
            None => printed.push(value),
        }
    }
    let output = child.wait_with_output().unwrap();
    let refused =
        (!output.status.success()).then(|| String::from_utf8_lossy(&output.stderr).into_owned());
    (printed, refused)
}

/// The principals `list` names under `field`, each with its kind and when it was enrolled.
fn named<'a>(list: &'a Value, field: &str) -> Vec<&'a str> {
    list[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| {
            assert!(member["enrolled"].is_string() && member["kind"].is_string());
            text(&member["principal"])
        })
        .collect()
}

async fn reply(daemon: &Daemon, args: &[&str]) -> Value {
    let (_, value) = daemon.cli(args, None).await;
    value["reply"].clone()
}
async fn done(daemon: &Daemon, args: &[&str]) -> Value {
    let reply = reply(daemon, args).await;
    assert_eq!(reply["status"], "completed", "{args:?}: {reply}");
    reply["result"].clone()
}
fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("text: {value}"))
}

async fn attach_own(daemon: &Daemon) {
    completed(
        daemon
            .call::<ops::Up>(&UpRequest {
                broker: None,
                display_name: None,
            })
            .await,
    );
}

/// The operator's own agent `name`, added where it is new, while no daemon runs in `state`: the
/// command starts one for itself, so each call is another start of the daemon.
fn agent(state: &str, name: &str) -> String {
    let workspace = std::path::Path::new(state).join("work").join(name);
    std::fs::create_dir_all(&workspace).unwrap();
    let output = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .current_dir(workspace)
        .args(["--json", "--timeout-seconds", "300", "--state-dir", state])
        .args(["--agent", name, "up"])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr).into_owned();
    let up: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{said}"));
    assert_eq!(up["reply"]["status"], "completed", "{name}: {up} {said}");
    text(&up["reply"]["result"]["principal"]).to_owned()
}

/// A member on a machine of its own.
struct Member {
    daemon: Daemon,
    endpoint: String,
    principal: String,
}
impl Member {
    /// Enroll one with a ticket the operator's daemon issues.
    async fn enroll(operator: &Daemon) -> Self {
        let broker = operator.state.path().join("broker");
        let config: toml::Table =
            toml::from_str(&std::fs::read_to_string(broker.join("broker.toml")).unwrap()).unwrap();
        let endpoint = format!(
            "wss://{}/v1/ws",
            config["server"]["listen"].as_str().unwrap()
        );
        let state = tempfile::tempdir().unwrap();
        for (file, bytes) in [
            (
                "remote-broker.rce",
                rtk_codec::to_vec(&rtkd_core::endpoint::RemoteBrokerProvision {
                    server_rotations: Vec::new(),
                    endpoint: endpoint.clone(),
                    ca: std::fs::read(broker.join("tls.der")).unwrap(),
                    broker: rtk_sdk::local_broker::key(&broker).unwrap(),
                    anchor: operator.public_bootstrap().anchor,
                    addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
                    behind_proxy: false,
                }),
            ),
            (
                "kt-trust.rce",
                rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker).unwrap()),
            ),
        ] {
            std::fs::write(state.path().join(file), bytes.unwrap()).unwrap();
        }
        Self::enroll_at(operator, state, endpoint).await
    }

    async fn enroll_at(operator: &Daemon, state: tempfile::TempDir, endpoint: String) -> Self {
        std::fs::write(
            state.path().join("daemon.toml"),
            "[consent]\ninitial_direct_introductions = true\n",
        )
        .unwrap();
        let mut daemon = Daemon::resume(state).await;
        let ticket = done(operator, &["enroll", "--issue-ticket"]).await;
        let presented = done(&daemon, &["enroll", "--ticket", text(&ticket["handoff"])]).await;
        let redeem = json!({
            "new_device": false,
            "display_name": "",
            "link": {"step": "redeem-ticket", "claim": presented["claim"]},
        });
        let approval = done(operator, &["enroll", "--args", &redeem.to_string()]).await;
        done(
            &daemon,
            &["enroll", "--recovered", text(&approval["approval"])],
        )
        .await;
        daemon.restart().await;
        let mut member = Self {
            daemon,
            endpoint,
            principal: String::new(),
        };
        let up = member.up().await;
        assert_eq!(up["status"], "completed", "{up}");
        member.principal = text(&up["result"]["principal"]).to_owned();
        member.review_consent().await;
        member
    }
    /// Whoever controls the member decides that its organization may write to it. On a joined
    /// machine nobody has decided that for them (§25 F3).
    async fn review_consent(&self) {
        let shown = reply(&self.daemon, &["consent", "review"]).await;
        let (_, code) = text(&shown["reason"]).rsplit_once("Code: ").unwrap();
        let approved = reply(&self.daemon, &["consent", "review", "--code", code]).await;
        assert_eq!(approved["outcome"], "durably-queued", "{approved}");
    }
    async fn up(&self) -> Value {
        reply(&self.daemon, &["up", "--broker", &self.endpoint]).await
    }
    async fn root(&self) -> Value {
        done(&self.daemon, &["org-root", "get"]).await
    }
    async fn opens(&self, with: &str) -> String {
        // The first contact travels through the peer's airlock, so it may take a moment.
        let mut last = Value::Null;
        for _ in 0..60 {
            last = reply(&self.daemon, &["dm", with]).await;
            if last["status"] == "completed" {
                return text(&last["result"]["space"]).to_owned();
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("a direct space with {with}: {last}");
    }
    /// Whether `other` can read `space`, as this member's daemon says.
    async fn reads_with(&self, space: &str, other: &str) -> bool {
        let readers = done(&self.daemon, &["security", "readers", space]).await;
        let roster = &readers["answer"]["confidentiality"]["roster"];
        let roster = roster.as_array().unwrap_or_else(|| panic!("{readers}"));
        roster.iter().any(|member| member["principal"] == *other)
    }
    /// Stop, pin what the operator handed out, and start again.
    async fn repin(&mut self, rtkd: &Path, pin: &Value, told: &str) -> Result<(), String> {
        drop(self.daemon.process.take());
        let state = self.daemon.state.path().to_str().unwrap().to_owned();
        let args = ["repin", "--state-dir", &state, "--fingerprint", told];
        let result = step(rtkd, &args, Some(&pin.to_string()), true, None).map(|_| ());
        self.daemon.restart().await;
        result
    }
}

/// `words`, sent in `space` by `from`, arrive at `to`.
async fn hears(from: &Daemon, to: &Daemon, space: &str, words: &str) {
    done(from, &["send", "--space", space, "--text", words]).await;
    for _ in 0..120 {
        let inbox = done(to, &["inbox"]).await;
        if inbox.to_string().contains(words) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{words:?} does not arrive");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_team_whose_operators_keys_were_stolen_goes_on_under_another_root() {
    let mut operator = Daemon::start_person().await;
    let rtkd = operator.executable().to_owned();
    attach_own(&operator).await;
    let founder_home = home(operator.state.path());
    let mut prompt = Member::enroll(&operator).await;
    let mut late = Member::enroll(&operator).await;
    let prompt_home = home(prompt.daemon.state.path());
    let late_home = home(late.daemon.state.path());
    // The thief reached the operator's daemon and had it enroll somebody.
    let mut intruder = Member::enroll(&operator).await;
    let first = prompt.root().await;
    assert_eq!(first["generation"], 0);
    let space = prompt.opens(&late.principal).await;
    assert_eq!(late.opens(&prompt.principal).await, space);
    hears(&prompt.daemon, &late.daemon, &space, "before the theft").await;

    let with_intruder = prompt.opens(&intruder.principal).await;
    assert_eq!(intruder.opens(&prompt.principal).await, with_intruder);

    // Somebody is expelled while a member they share a space with is away.
    let mut leaver = Member::enroll(&operator).await;
    let shared = prompt.opens(&leaver.principal).await;
    assert_eq!(leaver.opens(&prompt.principal).await, shared);
    drop(prompt.daemon.process.take());
    operator.expel(&leaver.principal).await;

    // The operator declares the root stolen; the members who are connected learn of it.
    let state = operator.state.path().to_str().unwrap().to_owned();
    drop(operator.process.take());
    // An agent of the operator's own machine, which they know by its name.
    let bob = agent(&state, "bob");
    let since = rtk_env::Clock::now(&rtk_env::SystemClock)
        .as_millis()
        .to_string();
    let args = ["compromise", "--state-dir", &state, "--since", &since];
    let declared = step(&rtkd, &args, None, true, None).unwrap();
    let statement = declared.last().unwrap();
    assert!(statement["statement"].is_string(), "{statement}");
    operator.restart().await;
    attach_own(&operator).await;
    let declared = done(
        &operator,
        &["org-root", "apply", "--args", &statement.to_string()],
    )
    .await;
    assert!(!declared["compromised_since"].is_null());
    prompt.daemon.restart().await;
    for member in [&prompt, &late] {
        member.up().await;
        tokio::time::timeout(Duration::from_secs(150), async {
            while member.root().await["compromised_since"].is_null() {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("the member learns of the stolen root");
    }

    // Whoever holds the stolen root can expel anybody with it, so nobody is out on its word.
    let get = json!({ "space": shared }).to_string();
    let get = ["space", "get", "--args", &get];
    assert_eq!(done(&prompt.daemon, &get).await["leaving"], json!([]));
    assert!(prompt.reads_with(&shared, &leaver.principal).await);

    // The operator reads the list, does not know one of them, and stops there. A crash before the
    // new root is named changes nothing either.
    drop(operator.process.take());
    let replace = ["replace", "--state-dir", state.as_str()];
    step(&rtkd, &replace, None, false, None).unwrap_err();
    let without = [&replace[..], &["--without", intruder.principal.as_str()]].concat();
    let crash = Some("org-root.replace.before_commit=crash");
    step(&rtkd, &without, None, true, crash).unwrap_err();
    operator.restart().await;
    attach_own(&operator).await;
    let unchanged = done(&operator, &["org-root", "get"]).await;
    assert_eq!(unchanged["root"], first["root"]);
    drop(operator.process.take());

    let printed = step(&rtkd, &without, None, true, None).unwrap();
    let [list, pin] = printed.as_slice() else {
        panic!("the list and what to pin: {printed:?}")
    };
    let members = named(list, "members");
    assert_eq!(members.len(), 4, "{list}");
    let own = list["members"].as_array().unwrap();
    let own = own.iter().find(|member| member["principal"] == *bob);
    assert_eq!(own.unwrap()["name"], "bob", "{list}");
    assert!(members.contains(&prompt.principal.as_str()));
    assert!(members.contains(&late.principal.as_str()));
    assert_eq!(named(list, "left_out"), [intruder.principal.as_str()]);
    assert_eq!(named(list, "expelled"), [leaver.principal.as_str()]);
    let told = text(&pin["fingerprint"]);

    // The operator's daemon goes on under the new root, and so does a member who pinned it.
    operator.restart().await;
    attach_own(&operator).await;
    let second = done(&operator, &["org-root", "get"]).await;
    assert_ne!(second["root"], first["root"]);
    assert_eq!(second["generation"], 1);
    assert_eq!(home(operator.state.path()), founder_home);
    assert!(second["compromised_since"].is_null());
    // Their agents go on under it, one from before and one added since, also after later starts.
    drop(operator.process.take());
    let carol = agent(&state, "carol");
    for _ in 0..2 {
        assert_eq!(agent(&state, "bob"), bob);
        assert_eq!(agent(&state, "carol"), carol);
    }
    operator.restart().await;
    attach_own(&operator).await;
    let wrong = if told.starts_with('0') {
        told.replacen('0', "1", 1)
    } else {
        format!("0{}", &told[1..])
    };
    prompt.repin(&rtkd, pin, &wrong).await.unwrap_err();
    assert_eq!(prompt.root().await["root"], first["root"]);
    prompt.repin(&rtkd, pin, told).await.unwrap();
    let up = prompt.up().await;
    assert_eq!(up["status"], "completed", "{up}");
    assert_eq!(prompt.root().await["root"], second["root"]);
    assert_eq!(home(prompt.daemon.state.path()), prompt_home);
    // The daemon may already have committed the departure before space
    // get runs. Check any pending reason and the final readers in both DMs.
    for (space, removed) in [
        (&shared, &leaver.principal),
        (&with_intruder, &intruder.principal),
    ] {
        let get = json!({"space": space}).to_string();
        let view = done(&prompt.daemon, &["space", "get", "--args", &get]).await;
        for pending in view["leaving"].as_array().unwrap() {
            assert_eq!(pending["principal"], *removed, "{view}");
            assert_eq!(pending["reason"], "expelled", "{view}");
        }
        let question = rtk_api::dto::SecurityQuestion::Readers {
            space: space.parse().unwrap(),
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
        loop {
            let answer = completed(prompt.daemon.call::<ops::SecurityAnswer>(&question).await);
            let rtk_labels::TypedAnswer::Confidentiality(view) = answer.answer() else {
                panic!("expected reader roster");
            };
            if view.roster.len() == 1 {
                assert_eq!(view.roster[0].principal.to_string(), prompt.principal);
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "{removed} still reads {space}: {:?}",
                view.roster
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let _ = leaver.repin(&rtkd, pin, told).await;
    let up = leaver.up().await;
    assert_ne!(up["status"], "completed", "{up}");

    // One who has not pinned it is cut off and follows nothing, until they do.
    late.daemon.restart().await;
    assert_ne!(late.up().await["status"], "completed");
    let held = late.root().await;
    assert_eq!(held["root"], first["root"]);
    assert!(!held["compromised_since"].is_null());
    late.repin(&rtkd, pin, told).await.unwrap();
    let up = late.up().await;
    assert_eq!(up["status"], "completed", "{up}");
    assert_eq!(late.root().await["root"], second["root"]);
    assert_eq!(home(late.daemon.state.path()), late_home);

    // Both pinned the new root: the space they shared goes on.
    hears(&prompt.daemon, &late.daemon, &space, "we are still a team").await;
    hears(
        &late.daemon,
        &prompt.daemon,
        &space,
        "and under our own root",
    )
    .await;

    // The intruder pins the same text and still belongs to nobody. Somebody new is enrolled.
    let _ = intruder.repin(&rtkd, pin, told).await;
    let up = intruder.up().await;
    assert_ne!(up["status"], "completed", "{up}");
    let newcomer = Member::enroll(&operator).await;
    assert_eq!(newcomer.root().await["root"], second["root"]);
    let space = prompt.opens(&newcomer.principal).await;
    assert_eq!(newcomer.opens(&prompt.principal).await, space);
    hears(
        &newcomer.daemon,
        &prompt.daemon,
        &space,
        "hello, I am new here",
    )
    .await;

    // Another theft would find the same members, and nobody who was left out.
    drop(operator.process.take());
    let (printed, refused) = watched(&rtkd, &replace, None, false, None);
    assert!(refused.is_some());
    let members = named(&printed[0], "members");
    assert_eq!(members.len(), 6, "{printed:?}");
    for member in [&prompt, &late, &newcomer] {
        assert!(members.contains(&member.principal.as_str()));
    }
    assert!(!members.contains(&intruder.principal.as_str()));
}

struct Signers {
    keys: Vec<tempfile::TempDir>,
}

impl Signers {
    fn certify(rtkd: &Path, state: &str) -> Self {
        let keys: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
        let public: Vec<_> = keys
            .iter()
            .map(|dir| {
                let made = step(
                    rtkd,
                    &[
                        "create",
                        "--signer",
                        "--key-dir",
                        dir.path().to_str().unwrap(),
                    ],
                    None,
                    true,
                    None,
                )
                .unwrap();
                text(&made[0]["fingerprint"]).to_owned()
            })
            .collect();
        let mut args = vec!["certify", "--state-dir", state, "--threshold", "2"];
        for key in &public {
            args.extend(["--signer", key]);
        }
        let pin = step(rtkd, &args, None, true, None).unwrap();
        assert!(pin[0]["pin"].is_string());
        // Once pinned, even the founder cannot reset the threshold this way.
        assert!(step(rtkd, &args, None, true, None).is_err());
        Self { keys }
    }

    fn rotate(&self, rtkd: &Path, state: &str) -> (Value, Value) {
        let proposal = step(rtkd, &["rotate", "--state-dir", state], None, true, None).unwrap();
        let mut rotation = proposal[0].clone();
        assert_eq!(rotation["signatures_missing"], 2);
        for (i, key) in self.keys.iter().take(2).enumerate() {
            let signed = step(
                rtkd,
                &["sign", "--key-dir", key.path().to_str().unwrap()],
                Some(&rotation.to_string()),
                true,
                None,
            )
            .unwrap();
            rotation = signed[0].clone();
            assert_eq!(rotation["signatures_missing"], 1 - i);
            let installed = step(
                rtkd,
                &["install", "--state-dir", state],
                Some(&rotation.to_string()),
                true,
                None,
            );
            if i == 0 {
                assert!(installed.is_err());
            } else {
                let receipt = installed.unwrap();
                return (signed[1].clone(), receipt[0].clone());
            }
        }
        unreachable!()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_founder_needs_the_pinned_signers_to_rotate() {
    let mut founder = Daemon::start_person().await;
    attach_own(&founder).await;
    let before = done(&founder, &["org-root", "get"]).await;
    let rtkd = founder.executable().to_owned();
    let state = founder.state.path().to_str().unwrap().to_owned();
    drop(founder.process.take());
    let signers = Signers::certify(&rtkd, &state);
    signers.rotate(&rtkd, &state);
    founder.restart().await;
    attach_own(&founder).await;
    let after = done(&founder, &["org-root", "get"]).await;
    assert_eq!(after["generation"], 1);
    assert_ne!(after["root"], before["root"]);
    assert_eq!(after["signer_threshold"], 2);
    drop(founder);
}

/// The offline signer only sees public trust. Installation and startup need
/// neither the retired nor the new root key (§4.1, §18.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_rotation_and_partner_list_survive_removing_both_keys() {
    let mut operator = Daemon::start_person().await;
    attach_own(&operator).await;
    drop(operator.process.take());
    std::fs::write(
        operator.state.path().join("daemon.toml"),
        "[bounds]\ncontroller-objection-window=\"96h\"\n",
    )
    .unwrap();
    operator.restart().await;
    attach_own(&operator).await;
    let binary = operator.executable().to_owned();
    let state = operator.state.path().to_str().unwrap().to_owned();
    drop(operator.process.take());
    let media = tempfile::tempdir().unwrap();
    let old = media.path().join("old");
    let next = media.path().join("new");
    let list = media.path().join("list");
    let run = |args: &[&str], input: Option<&Value>| {
        step(
            &binary,
            args,
            input.map(Value::to_string).as_deref(),
            true,
            None,
        )
        .unwrap()
    };
    run(
        &[
            "renew",
            "--state-dir",
            &state,
            "--key-dir",
            old.to_str().unwrap(),
        ],
        None,
    );
    let signers = Signers::certify(&binary, &state);
    let trust = run(&["export", "--state-dir", &state], None);
    let encoded = data_encoding::BASE64
        .decode(text(&trust[0]["trust"]).as_bytes())
        .unwrap();
    let exported: rtkd_core::org_root::OrgTrust = rtk_codec::from_slice(&encoded).unwrap();
    assert_eq!(
        exported.configuration.bounds.controller_objection_window(),
        rtk_types::DurationMs::from_hours(96)
    );
    run(
        &[
            "partners",
            "--key-dir",
            old.to_str().unwrap(),
            "--out",
            list.to_str().unwrap(),
        ],
        Some(&trust[0]),
    );
    rtkd_core::partners::install(operator.state.path(), &list).unwrap();
    let mut rotation = run(
        &[
            "rotate",
            "--key-dir",
            old.to_str().unwrap(),
            "--new-key-dir",
            next.to_str().unwrap(),
        ],
        Some(&trust[0]),
    );
    for signer in &signers.keys[..2] {
        rotation = run(
            &["sign", "--key-dir", signer.path().to_str().unwrap()],
            Some(&rotation[0]),
        );
    }
    drop(media);
    let receipt = run(&["install", "--state-dir", &state], Some(&rotation[0]));
    assert_eq!(receipt[0]["generation"], 1);
    operator.restart().await;
    attach_own(&operator).await;
    assert_eq!(operator.public_bootstrap().anchor.generation, 1);
    assert_eq!(
        done(&operator, &["org-root", "get"]).await["signer_threshold"],
        2
    );
    drop(operator.process.take());
    let recovery = tempfile::tempdir().unwrap();
    let replace = run(
        &[
            "replace",
            "--state-dir",
            &state,
            "--new-key-dir",
            recovery.path().to_str().unwrap(),
        ],
        None,
    );
    drop(recovery);
    let resumed = run(&["replace", "--state-dir", &state, "--resume"], None);
    assert_eq!(resumed[0]["pin"], replace.last().unwrap()["pin"]);
    operator.restart().await;
    attach_own(&operator).await;
    assert_eq!(operator.public_bootstrap().anchor.generation, 2);
}

/// The shipped broker with independent primary and journal stores. Bootstrap
/// the founder only once. Every restart has to read the same journals.
struct Site {
    config: std::path::PathBuf,
    directory: std::path::PathBuf,
    endpoint: String,
}
impl Site {
    fn new(env: &common::Env, operator: &Daemon) -> Self {
        let directory = env.path("broker");
        let key = rtk_sdk::local_broker::key(&directory).unwrap();
        let bootstrap = operator.public_bootstrap();
        let identity = bootstrap.identity;
        let entry = rtk_kt::KtEntry {
            principal: identity.credential.statement.principal_id,
            devices: vec![identity.certificate.statement],
            custodian_keys: vec![],
            controller_set: identity.credential.statement.controller_set.clone(),
            credentials: vec![identity.credential.statement],
            attributes: vec![],
        };
        std::fs::write(
            directory.join("kt-bootstrap-founder.rce"),
            rtk_codec::to_vec(&entry).unwrap(),
        )
        .unwrap();
        let config = common::write_config_for(
            env,
            &directory,
            &common::Stores::main(env),
            &[&bootstrap.anchor],
            "",
        );
        let address = format!("127.0.0.1:{}", rtk_testkit::free_port());
        let endpoint = format!("wss://{address}/v1/ws");
        let mut settings: toml::Table =
            toml::from_str(&std::fs::read_to_string(&config).unwrap()).unwrap();
        settings["server"]["listen"] = address.into();
        settings["state"]
            .as_table_mut()
            .unwrap()
            .insert("member_operated_log".into(), true.into());
        std::fs::write(&config, toml::to_string(&settings).unwrap()).unwrap();
        operator.provision_remote(&rtkd_core::endpoint::RemoteBrokerProvision {
            server_rotations: Vec::new(),
            endpoint: endpoint.clone(),
            broker: key,
            anchor: bootstrap.anchor,
            ca: env.ca.cert_der().to_vec(),
            addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
            behind_proxy: false,
        });
        std::fs::write(
            operator.state.path().join("kt-trust.rce"),
            rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&directory).unwrap()).unwrap(),
        )
        .unwrap();
        Self {
            config,
            directory,
            endpoint,
        }
    }

    async fn start(&self) -> support::Process {
        let (process, _, mode) =
            support::Process::broker(&self.config, &self.directory.join("captures"), None, false)
                .await;
        assert_eq!(mode, "Serving");
        let mut settings: toml::Table =
            toml::from_str(&std::fs::read_to_string(&self.config).unwrap()).unwrap();
        settings["state"]
            .as_table_mut()
            .unwrap()
            .remove("bootstrap_kt");
        std::fs::write(&self.config, toml::to_string(&settings).unwrap()).unwrap();
        process
    }

    async fn member(&self, operator: &Daemon) -> Member {
        let state = tempfile::tempdir().unwrap();
        for file in ["remote-broker.rce", "kt-trust.rce"] {
            std::fs::copy(operator.state.path().join(file), state.path().join(file)).unwrap();
        }
        Member::enroll_at(operator, state, self.endpoint.clone()).await
    }

    async fn attach(&self, operator: &mut Daemon) {
        operator.restart().await;
        done(operator, &["up", "--broker", &self.endpoint]).await;
    }
}

on_both! {
    an_authority_objection_survives_an_interrupted_replacement => objection;
    a_sleeping_member_checks_every_step_of_the_founders_rotation => late_member;
    a_broker_pinned_ahead_keeps_the_steps_for_sleeping_members => ahead;
}

/// §12.9. The single controller proposes and the identity authority objects.
/// Replaying after a change of both keys must still show no pending change.
async fn objection(env: common::Env) {
    use rtk_crypto::KeyStore;
    use rtk_proto::{ControllerSetChange as Change, KeyMaterial};
    let mut operator = Daemon::start_person().await;
    let principal = operator
        .public_bootstrap()
        .identity
        .credential
        .statement
        .principal_id;
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path().to_str().unwrap().to_owned();
    drop(operator.process.take());
    // Sign the three CLI inputs with the two keys of this disposable test founder.
    let [working, recovery] = {
        let directory = operator.state.path().join("endpoint");
        let machine = rtk_crypto::MachineId::detect().unwrap();
        let unlock =
            rtk_crypto::MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
        let keys = rtk_crypto::FileKeyStore::open(
            &directory.join("keys.rce"),
            rtk_crypto::Unlock::MachineKey(&unlock),
            &machine,
        )
        .unwrap();
        ["daemon-working-controller", "daemon-recovery-controller"]
            .map(|name| keys.signing_key(name).unwrap().unwrap())
    };
    let site = Site::new(&env, &operator);
    let broker = site.start().await;
    site.attach(&mut operator).await;
    let removed = KeyMaterial::Ed25519(recovery.verifying_key()).id().unwrap();
    let other =
        rtk_crypto::SigningKey::generate(&mut rtk_crypto::OsRng, rtk_crypto::KeyClass::Controller);
    for (base_version, change) in [
        (
            1,
            Change::SetThresholds {
                use_threshold: 1,
                change_threshold: 1,
            },
        ),
        (2, Change::RemoveKey(removed)),
        (
            3,
            Change::AddKey(KeyMaterial::Ed25519(other.verifying_key())),
        ),
    ] {
        let now = rtk_env::Clock::now(&rtk_env::SystemClock);
        let keys = [&working, &recovery];
        let signed = rtk_proto::SignedControllerStatement::sign_ed25519(
            rtk_proto::ControllerStatement {
                principal,
                signed_at: now,
                body: rtk_proto::ControllerStatementBody::ControllerChange {
                    base_version,
                    change,
                    proposed_at: now,
                },
            },
            &keys[..if base_version == 3 { 1 } else { 2 }],
        )
        .unwrap();
        let args = json!({"statement":rtk_api::dto::Rce::new(&signed).unwrap()}).to_string();
        let result = reply(&operator, &["controller", "change", "--args", &args]).await;
        assert_eq!(result["outcome"], "durably-queued", "{result}");
    }
    let args = json!({"principal":principal}).to_string();
    let get = ["controller", "get", "--args", &args];
    let pending = done(&operator, &get).await;
    assert_eq!(pending["pending"].as_array().unwrap().len(), 1);
    let veto = json!({"new_device":false,"display_name":"","link":{
        "step":"authority-veto","principal":principal,"proposal":pending["pending"][0]
    }})
    .to_string();
    done(&operator, &["enroll", "--args", &veto]).await;
    assert_eq!(done(&operator, &get).await["pending"], json!([]));
    drop(operator.process.take());
    drop(broker);
    let selection = format!("{principal}:1");
    let unknown = [
        "replace",
        "--state-dir",
        &state,
        "--keep-decision",
        &selection,
    ];
    let refusal = step(&rtkd, &unknown, None, true, None).unwrap_err();
    assert!(refusal.contains("no matching decision"), "{refusal}");
    let args = ["replace", "--state-dir", &state];
    let (printed, failed) = watched(
        &rtkd,
        &args,
        None,
        true,
        Some("org-root.replace.after_commit=crash"),
    );
    assert!(failed.is_some());
    assert_eq!(printed[0]["decisions"][0]["kind"], "authority-veto");
    assert_eq!(printed[0]["decisions"][0]["keep"], true);
    let resume = ["replace", "--state-dir", &state, "--resume"];
    let pin = step(&rtkd, &resume, None, false, None).unwrap();
    assert_eq!(step(&rtkd, &resume, None, false, None).unwrap(), pin);
    step(
        &rtkd,
        &[
            "install",
            "--anchor",
            site.directory.join("org.rce").to_str().unwrap(),
        ],
        Some(&pin[0].to_string()),
        true,
        None,
    )
    .unwrap();
    let _broker = site.start().await;
    site.attach(&mut operator).await;
    let root = done(&operator, &["org-root", "get"]).await;
    assert_eq!(root["generation"], 1);
    let after = done(&operator, &get).await;
    assert_eq!(after["pending"], json!([]));
    assert_eq!(after["controller_set"], pending["controller_set"]);
}

async fn late_member(env: common::Env) {
    catch_up(env, false).await;
}

async fn ahead(env: common::Env) {
    catch_up(env, true).await;
}

/// A valid second rotation by itself does not authorize a jump from generation zero.
/// Only a restarted broker remains to supply the two journal entries (§18.6, §19).
async fn catch_up(env: common::Env, pinned_ahead: bool) {
    let mut operator = Daemon::start_person().await;
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path().to_str().unwrap().to_owned();
    drop(operator.process.take());
    let signers = Signers::certify(&rtkd, &state);
    operator.restart().await;
    drop(operator.process.take());
    let site = Site::new(&env, &operator);
    let broker = site.start().await;
    site.attach(&mut operator).await;
    let mut late = site.member(&operator).await;
    let before_home = home(late.daemon.state.path());
    let before = late.root().await;
    assert_eq!(before["generation"], 0);
    assert_eq!(before["signer_threshold"], 2);
    drop(operator.process.take());
    signers.rotate(&rtkd, &state);
    let (second, install) = signers.rotate(&rtkd, &state);
    let skipped = reply(
        &late.daemon,
        &["org-root", "apply", "--args", &second.to_string()],
    )
    .await;
    assert_eq!(skipped["outcome"], "policy-denied", "{skipped}");
    assert_eq!(late.root().await["root"], before["root"]);
    drop(late.daemon.process.take());
    let broker = if pinned_ahead {
        drop(broker);
        step(
            &rtkd,
            &[
                "install",
                "--anchor",
                site.directory.join("org.rce").to_str().unwrap(),
            ],
            Some(&install.to_string()),
            true,
            None,
        )
        .unwrap();
        site.start().await
    } else {
        broker
    };
    site.attach(&mut operator).await;
    let after = done(&operator, &["org-root", "get"]).await;
    assert_eq!(after["generation"], 2);
    assert_ne!(after["root"], before["root"]);
    drop(operator.process.take());
    drop(broker);
    let _restarted = site.start().await;
    late.daemon.restart().await;
    let up = late.up().await;
    assert_eq!(up["status"], "completed", "{up}");
    tokio::time::timeout(Duration::from_secs(150), async {
        while late.root().await["generation"] != 2 {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .expect("the journal supplies both signed steps with the founder away");
    assert_eq!(late.root().await["root"], after["root"]);
    late.daemon.restart().await;
    assert_eq!(late.root().await["root"], after["root"]);
    assert_eq!(home(late.daemon.state.path()), before_home);
}

/// Ask the operator's daemon for the invitation that replaces the lost `principal` (§4.6): the
/// decision it carries out, and the ticket.
async fn reissue(operator: &Daemon, principal: &str) -> (Value, rtk_identity::EnrollmentTicket) {
    let key = rtk_crypto::X25519Secret::generate(&mut rtk_crypto::OsRng).public_key();
    let request = serde_json::from_value(json!({
        "new_device": false,
        "display_name": "",
        "link": {
            "step": "reissue",
            "principal": principal,
            "recipient": data_encoding::HEXLOWER.encode(&key.to_bytes()),
            "kind": "agent",
        },
    }))
    .unwrap();
    let reply = completed(operator.call::<ops::Enroll>(&request).await);
    let grant: rtk_identity::TicketGrant = reply.ticket.unwrap().decode().unwrap();
    (json!(reply.proposal.unwrap()), grant.ticket)
}

/// §4.6, §18.6. The program says of a kept decision that it remains in force. So the operator can
/// still hand out its invitation after the replacement, and only a new one. Of a decision left out
/// nothing can be handed out any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reissue_kept_through_a_replacement_can_still_be_handed_out() {
    let mut operator = Daemon::start_person().await;
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path().to_str().unwrap().to_owned();
    attach_own(&operator).await;
    let kept = Member::enroll(&operator).await.principal;
    let left_out = Member::enroll(&operator).await.principal;
    let (kept_decision, kept_before) = reissue(&operator, &kept).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let since = rtk_env::Clock::now(&rtk_env::SystemClock)
        .as_millis()
        .to_string();
    let (_, left_out_before) = reissue(&operator, &left_out).await;

    // Whatever was decided since the theft is left out unless the operator names it.
    drop(operator.process.take());
    let compromise = ["compromise", "--state-dir", &state, "--since", &since];
    let declared = step(&rtkd, &compromise, None, true, None).unwrap();
    operator.restart().await;
    attach_own(&operator).await;
    let statement = declared.last().unwrap().to_string();
    done(&operator, &["org-root", "apply", "--args", &statement]).await;
    drop(operator.process.take());
    let replace = ["replace", "--state-dir", &state];
    let printed = step(&rtkd, &replace, None, true, None).unwrap();
    let decisions = printed[0]["decisions"].as_array().unwrap();
    let of = |principal: &str| {
        decisions
            .iter()
            .find(|decision| decision["principal"] == *principal)
            .unwrap_or_else(|| panic!("{principal}: {decisions:?}"))
    };
    assert_eq!(of(&kept)["keep"], true);
    assert!(text(&of(&kept)["effect"]).contains("remain in force"));
    assert_eq!(of(&left_out)["keep"], false);
    operator.restart().await;
    attach_own(&operator).await;

    for ticket in [&kept_before, &left_out_before] {
        let cancel = json!({"new_device": false, "display_name": "", "link": {
            "step": "cancel-ticket", "ticket": rtk_api::dto::Rce::new(ticket).unwrap(),
        }});
        let refused = reply(&operator, &["enroll", "--args", &cancel.to_string()]).await;
        assert_eq!(refused["outcome"], "not-found", "{refused}");
    }
    let (decision, kept_after) = reissue(&operator, &kept).await;
    assert_eq!(decision, kept_decision);
    assert_eq!(kept_after.principal, kept_before.principal);
    assert_ne!(kept_after.id, kept_before.id);
    let (_, left_out_after) = reissue(&operator, &left_out).await;
    assert_ne!(left_out_after.principal, left_out_before.principal);
}

/// The stopped founder publishes a list (§7.5). The real daemon takes it on
/// startup and the admission floor survives even after the file is removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_destination_list_is_installed_on_start_and_cannot_roll_back() {
    use rtk_types::{HasOutcome, Outcome};
    let mut operator = Daemon::start_person().await;
    attach_own(&operator).await;
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path();
    let list = state.join("approved-destinations.rce");
    drop(operator.process.take());
    let publish = |generation: &str| {
        step(
            &rtkd,
            &[
                "destinations",
                "--state-dir",
                state.to_str().unwrap(),
                "--generation",
                generation,
                "--out",
                list.to_str().unwrap(),
            ],
            None,
            true,
            None,
        )
        .unwrap();
    };
    publish("1");
    let earlier = rtk_codec::from_slice(&std::fs::read(&list).unwrap()).unwrap();
    publish("2");
    operator.restart().await;
    attach_own(&operator).await;
    drop(operator.process.take());
    std::fs::remove_file(list).unwrap();
    let runtime = rtkd_core::endpoint::EndpointRuntime::open(operator.state.path())
        .await
        .unwrap();
    let error = runtime
        .endpoint()
        .install_org_destinations(earlier)
        .await
        .unwrap_err();
    assert_eq!(error.outcome(), Outcome::PolicyInputStale);
}

/// PRD §7.5 "Locally enforced", §12.6, through the shipped programs: the organization's
/// administrator signs what the device of a confined agent declares, the room reads that it is
/// enforced, and it stops reading so when the agent's confinement ends.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_signs_what_the_device_of_a_confined_agent_declares() {
    use rtk_api::dto::{DeclarationStatus, SpaceInventoryResult, SpaceRequest};
    async fn inventory(daemon: &Daemon, space: rtk_types::SpaceId) -> SpaceInventoryResult {
        let request = SpaceRequest { space };
        completed(daemon.call::<ops::SpaceInventory>(&request).await)
    }
    fn read(inventory: &SpaceInventoryResult) -> (Option<&str>, Option<&str>) {
        let [
            DeclarationStatus {
                assurance,
                org_signature,
                ..
            },
        ] = &inventory.declarations[..]
        else {
            panic!("one device: {:?}", inventory.declarations);
        };
        (assurance.as_deref(), org_signature.as_deref())
    }
    // The device journals its class once a minute, and its declaration of posture follows.
    async fn until(
        daemon: &Daemon,
        space: rtk_types::SpaceId,
        expected: (Option<&str>, Option<&str>),
    ) -> SpaceInventoryResult {
        tokio::time::timeout(Duration::from_secs(300), async {
            loop {
                let now = inventory(daemon, space).await;
                if read(&now) == expected {
                    return now;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the room never read {expected:?}"))
    }
    const ENFORCED: (Option<&str>, Option<&str>) = (Some("locally-enforced"), Some("counts"));

    let mut operator = Daemon::start().await;
    attach_own(&operator).await;
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path().to_owned();
    let workspace = tempfile::tempdir().unwrap();
    let before = std::fs::read_to_string(state.join("daemon.toml")).unwrap_or_default();
    let configure = |confined: bool| {
        let agent = format!(
            "{before}\n[agent]\nwake_tier = \"D\"\nwake = \"normal\"\ncommand = [\"/bin/cat\"]\nworkspace = {:?}\nconfined = {confined}\n",
            workspace.path()
        );
        std::fs::write(state.join("daemon.toml"), agent).unwrap();
    };
    let created = done(
        &operator,
        &[
            "space",
            "create",
            "--name",
            "signed",
            "--template",
            "team",
            "--without-separation",
        ],
    )
    .await;
    let space_text = text(&created["space"]).to_owned();
    let space: rtk_types::SpaceId = space_text.parse().unwrap();
    let declare = ["egress", "declare", "--space", &space_text];
    done(&operator, &[&declare[..], &["--model", "none"]].concat()).await;
    let first = inventory(&operator, space).await;
    assert_eq!(read(&first), (Some("declared"), None));
    let declaration = serde_json::to_value(&first.egress_declarations[0].declaration).unwrap();

    drop(operator.process.take());
    configure(true);
    let signed = state.join("signed-declarations.json");
    let signed = signed.to_str().unwrap();
    let state_text = state.to_str().unwrap();
    let args = ["declaration", "--state-dir", state_text, "--out", signed];
    let printed = step(
        &rtkd,
        &[&args[..], &[text(&declaration)]].concat(),
        None,
        true,
        None,
    )
    .unwrap();
    let shown = text(&printed[0]["rendered"]);
    assert!(shown.contains(&space_text), "{shown}");
    assert!(shown.contains(rtk_env::log::NOTICE), "{shown}");

    operator.restart().await;
    attach_own(&operator).await;
    done(&operator, &[&declare[..], &["--signed", signed]].concat()).await;
    let enforced = until(&operator, space, ENFORCED).await;
    assert!(
        enforced
            .declared_destinations
            .contains("; locally-enforced."),
        "{}",
        enforced.declared_destinations
    );

    // A member's new destination is not what was signed, and the same signature cannot carry it.
    let elsewhere = [&declare[..], &["--model", "Example AI"]].concat();
    let refused = reply(&operator, &[&elsewhere[..], &["--signed", signed]].concat()).await;
    assert!(refused.to_string().contains("policy-denied"), "{refused}");
    assert!(
        refused
            .to_string()
            .contains("the device declares something else than what was signed"),
        "{refused}"
    );
    done(&operator, &elsewhere).await;
    let other = inventory(&operator, space).await;
    assert_eq!(read(&other), (Some("declared"), Some("other-content")));
    // Back to what was signed, the device takes the signature along by itself.
    done(&operator, &[&declare[..], &["--model", "none"]].concat()).await;
    assert_eq!(read(&inventory(&operator, space).await), ENFORCED);

    drop(operator.process.take());
    configure(false);
    operator.restart().await;
    attach_own(&operator).await;
    let ended = until(&operator, space, (Some("declared"), Some("unconfined"))).await;
    assert!(
        ended.declared_destinations.contains(
            "signature does not count: the device's agents are not known to run confined"
        ),
        "{}",
        ended.declared_destinations
    );
    // The signature still covers the content, so it is taken, and the reply says what is missing.
    let taken = done(&operator, &[&declare[..], &["--signed", signed]].concat()).await;
    let next = text(&taken["next_step"]);
    assert!(next.contains("does not count yet"), "{next}");
}

/// PRD §4.1. The operator takes the root away and later uses it to replace the online key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_founder_keeps_serving_and_changes_authority() {
    let mut operator = Daemon::start_person().await;
    attach_own(&operator).await;
    let first = operator.public_bootstrap();
    let rtkd = operator.executable().to_owned();
    let state = operator.state.path().to_owned();
    let media = tempfile::tempdir().unwrap();
    let keys = media.path().join("keys");
    let away = media.path().join("away");
    let renew = [
        "renew",
        "--state-dir",
        state.to_str().unwrap(),
        "--key-dir",
        keys.to_str().unwrap(),
    ];
    drop(operator.process.take());
    step(&rtkd, &renew, None, true, None).unwrap();
    std::fs::rename(&keys, &away).unwrap();
    operator.restart().await;
    attach_own(&operator).await;
    let second = operator.public_bootstrap();
    assert_eq!(first.anchor.root, second.anchor.root);
    assert_ne!(first.identity.authority.key, second.identity.authority.key);
    let mut member = Member::enroll(&operator).await;
    drop(member.daemon.process.take());
    drop(operator.process.take());
    assert!(step(&rtkd, &renew, None, true, None).is_err());
    std::fs::rename(&away, &keys).unwrap();
    step(&rtkd, &renew, None, true, None).unwrap();
    std::fs::rename(&keys, &away).unwrap();
    operator.restart().await;
    attach_own(&operator).await;
    let third = operator.public_bootstrap();
    assert_eq!(first.anchor.root, third.anchor.root);
    assert_ne!(second.identity.authority.key, third.identity.authority.key);
    assert_eq!(
        first.identity.credential.statement.principal_id,
        third.identity.credential.statement.principal_id
    );

    member.daemon.restart().await;
    let up = member.up().await;
    assert_eq!(up["status"], "completed", "{up}");
    drop(operator.process.take());
    let clock = std::sync::Arc::new(rtk_env::ManualClock::new(
        third.identity.credential.statement.expiry,
    ));
    let runtime = rtkd_core::endpoint::EndpointRuntime::open_at(
        &state,
        &rtkd_core::endpoint::EnrollAs::Person,
        clock.clone(),
    )
    .await
    .unwrap();
    let renewed = runtime.endpoint().identity().await.unwrap();
    assert!(renewed.credential.statement.expiry > third.identity.credential.statement.expiry);
    assert_eq!(renewed.authority, third.identity.authority);
    clock.advance(rtk_types::DurationMs::from_days(329));
    assert!(rtkd_core::renewal::renew_own(&runtime).await.unwrap());
    assert!(
        rtkd_core::renewal::overdue(&runtime)
            .await
            .iter()
            .any(|notice| !notice.lapsed && notice.remedy.contains("rtkd org-root renew"))
    );
}

/// The offline operator publishes, and a running endpoint reads and applies
/// the template using the public CLI (§6.15).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_confirms_the_template_before_anyone_can_apply_it() {
    let mut operator = Daemon::start_person().await;
    attach_own(&operator).await;
    let binary = operator.executable().to_owned();
    let state = operator.state.path().to_owned();
    drop(operator.process.take());
    let out = state.join("templates.rce");
    let args = [
        "templates",
        "--state-dir",
        state.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ];
    let name = "template.notes";
    let mut policy = rtk_policy::SpaceTemplate::Solo.policy();
    policy.webhooks_allowed = false;
    let list = json!([{"publish": {"id": name, "base": "solo", "policy": policy}}]).to_string();
    assert!(step(&binary, &args, Some(&list), false, None).is_err());
    assert!(!out.exists());
    let printed = step(&binary, &args, Some(&list), true, None).unwrap();
    assert_eq!(printed[0]["templates"], 1);
    operator.restart().await;
    attach_own(&operator).await;
    let get = json!({"template":name}).to_string();
    let view = done(&operator, &["template", "get", "--args", &get]).await;
    assert!(text(&view["description"]).contains(text(&printed[0]["organization"])));
    let create = json!({"create": {
        "name":"Private notes", "template":name,
        "confidentiality":"sealed", "discoverability":"private", "required_capabilities":[]
    }})
    .to_string();
    let made = done(&operator, &["template", "apply", "--args", &create]).await;
    assert_eq!(made["template_policy"]["webhooks_allowed"], false);
    let read = json!({"space":made["space"]}).to_string();
    let held = done(&operator, &["space", "get", "--args", &read]).await;
    assert_eq!(held["template_policy"]["webhooks_allowed"], false);
}
