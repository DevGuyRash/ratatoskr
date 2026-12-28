//! A team founded with `rtk up` loses its operator's keys to a thief and goes on under another root
//! (PRD §18.6, §4.1), with the shipped programs alone: `rtkd org-root` on the operator's stopped
//! daemon, `rtk org-root` on the running one, and `rtkd org-root repin` at each member.
#![cfg(unix)]
mod support;

use rtk_api::{dto::UpRequest, ops};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;
use support::{Daemon, completed};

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
    let output = Command::new(rtk_testkit::bin_path("rtk-cli", "rtk"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTKD_BIN", rtk_testkit::bin_path("rtkd", "rtkd"))
        .current_dir(state)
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
                    endpoint: endpoint.clone(),
                    ca: std::fs::read(broker.join("tls.der")).unwrap(),
                    broker: rtk_sdk::local_broker::key(&broker).unwrap(),
                    anchor: operator.public_bootstrap().anchor,
                    addresses: vec![std::net::Ipv4Addr::LOCALHOST.into()],
                }),
            ),
            (
                "kt-trust.rce",
                rtk_codec::to_vec(&rtk_sdk::local_broker::kt_trust(&broker).unwrap()),
            ),
        ] {
            std::fs::write(state.path().join(file), bytes.unwrap()).unwrap();
        }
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
    /// This member's daemon removes `other` from `space` by itself.
    async fn takes_out(&self, space: &str, other: &str) {
        tokio::time::timeout(Duration::from_secs(150), async {
            while self.reads_with(space, other).await {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .expect("whoever has to leave is out");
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
    let mut prompt = Member::enroll(&operator).await;
    let mut late = Member::enroll(&operator).await;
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
    // Whoever was expelled before is out under the new root, signed with its key. So is whoever the
    // operator left out by name. The member's daemon takes both out of their spaces (§4.7).
    prompt.takes_out(&shared, &leaver.principal).await;
    prompt.takes_out(&with_intruder, &intruder.principal).await;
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
