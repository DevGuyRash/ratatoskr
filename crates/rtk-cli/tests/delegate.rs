//! PRD §12.5 through the shipped programs: `rtk` as the parent agent, `rtkd`, and `rtk` again as
//! the delegate. The attacks come from the delegate's side.
#![cfg(target_os = "linux")]

#[path = "../../rtkd-core/tests/support/ops_daemon.rs"]
mod support;

use rtk_api::{dto::*, ops};
use rtk_types::{DelegateClass, MessageRef, RequestId, SpaceId, ThreadId};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use support::{Daemon, completed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A parent agent's daemon with one space, a thread to hand out and one to keep.
struct Parent {
    daemon: Daemon,
    space: SpaceId,
    shared: ThreadId,
    private: ThreadId,
    task: MessageRef,
    secret: MessageRef,
}

const TASK: &str = "please count the files";
const PRIVATE: &str = "nothing a delegate should see";

impl Parent {
    async fn start() -> Self {
        // The sandbox offers its program the `rtk` beside the daemon.
        tokio::task::spawn_blocking(|| rtk_testkit::bin_path("rtk-cli", "rtk"))
            .await
            .unwrap();
        Self::with(Daemon::start().await).await
    }
    async fn with(daemon: Daemon) -> Self {
        daemon.up().await;
        let space = completed(daemon.call::<ops::SpaceCreate>(&support::solo()).await).space;
        let mut threads = Vec::new();
        for title in ["shared", "private"] {
            threads.push(
                completed(
                    daemon
                        .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                            default_burn: None,
                            space,
                            title: title.into(),
                            retention: None,
                        })
                        .await,
                )
                .thread,
            );
        }
        let (shared, private) = (threads[0], threads[1]);
        let mut parent = Self {
            daemon,
            space,
            shared,
            private,
            task: MessageRef {
                space,
                seq: rtk_types::Seq(0),
                header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
            },
            secret: MessageRef {
                space,
                seq: rtk_types::Seq(0),
                header_digest: rtk_types::HeaderDigest::from_bytes([0; 32]),
            },
        };
        parent.task = parent.say(shared, TASK).await;
        parent.secret = parent.say(private, PRIVATE).await;
        parent
    }
    async fn say(&self, thread: ThreadId, text: &str) -> MessageRef {
        let sent = self
            .rtk(&[
                "send",
                "--args",
                &message(self.space, thread, text).to_string(),
            ])
            .await;
        // A broker that takes longer than the daemon waits is no failure.
        assert!(
            matches!(outcome(&sent.0), "completed" | "durably-queued"),
            "{sent:?}"
        );
        self.daemon.sequenced(self.space, text).await
    }
    fn command(&self, args: &[&str]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"));
        command
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_API_TOKEN", self.daemon.authorization.as_str())
            .args(["--json", "--state-dir"])
            .arg(self.daemon.state.path())
            .args(args)
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }
    async fn rtk(&self, args: &[&str]) -> (Value, i32) {
        answer(self.command(args).output().await.unwrap())
    }
    /// `rtk delegate <what>` for the shared thread with the given rights.
    fn scope<'a>(&self, what: &'a str, rights: &[&'a str], expires: &'a str) -> Vec<String> {
        let mut args: Vec<String> = ["delegate", what, "--expires", expires]
            .map(String::from)
            .into();
        args.extend(["--space".into(), self.space.to_string()]);
        args.extend(["--thread".into(), self.shared.to_string()]);
        for right in rights {
            args.extend(["--allow".into(), (*right).into()]);
        }
        args
    }
    async fn delegate(&self, args: Vec<String>, program: &[&str]) -> (Value, i32) {
        let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
        if !program.is_empty() {
            args.push("--");
            args.extend(program);
        }
        self.rtk(&args).await
    }
    async fn create(&self, rights: &[&str], expires: &str, program: &[&str]) -> DelegateView {
        let (created, _) = self
            .delegate(self.scope("create", rights, expires), program)
            .await;
        assert_eq!(created["reply"]["status"], "completed", "{created}");
        serde_json::from_value(created["reply"]["result"].clone()).unwrap()
    }
    async fn listed(&self, principal: rtk_types::PrincipalId) -> DelegateView {
        completed(self.daemon.call::<ops::DelegateList>(&Empty {}).await)
            .delegates
            .into_iter()
            .find(|delegate| delegate.principal == principal)
            .expect("a listed delegate")
    }
    async fn wait_inventory(&self, view: &DelegateView, present: bool) {
        let name = format!("{} ({})", view.principal, view.class);
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let inventory = completed(
                    self.daemon
                        .call::<ops::SpaceInventory>(&SpaceRequest { space: self.space })
                        .await,
                );
                if inventory.declared_destinations.contains(&name) == present {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the declaration follows delegate lifetime");
    }
    fn socket(&self) -> PathBuf {
        self.daemon.state.path().join("api/rtkd.sock")
    }
}

fn answer(output: std::process::Output) -> (Value, i32) {
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    (
        serde_json::from_str(&text)
            .unwrap_or_else(|_| panic!("{text}\n{}", String::from_utf8_lossy(&output.stderr))),
        output.status.code().unwrap_or(-1),
    )
}
fn random() -> RequestId {
    let mut bytes = [0; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut bytes);
    RequestId::from_bytes(bytes)
}
fn message(space: SpaceId, thread: ThreadId, text: &str) -> Value {
    json!({"space": space, "thread": thread, "text": text, "idempotency_key": random(),
        "reply_to": null, "quote": null, "retention": null, "burn": null, "derivative_policy": null})
}
fn inbox() -> String {
    json!({"page": {"space": null, "cursor": null, "limit": 50}, "wait": 0,
        "mentioned": false, "replied_to": false})
    .to_string()
}

/// `rtk` as a delegate that was handed `credential`.
async fn as_delegate(credential: &Path, args: &[&str]) -> (Value, i32) {
    answer(
        tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
            .env_clear()
            .envs(rtkd_core::process::child_environment())
            .env("RTK_CREDENTIAL_FILE", credential)
            .arg("--json")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap(),
    )
}

/// One POST as written, over a connection of its own: the status and the body.
async fn post(socket: &Path, path: &str, headers: &http::HeaderMap, body: &str) -> (u16, String) {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request += &format!("{name}: {}\r\n", value.to_str().unwrap());
    }
    request += "\r\n";
    request += body;
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    let status = response.split(' ').nth(1).unwrap().parse().unwrap();
    (status, response)
}
fn headers(authorization: &str) -> http::HeaderMap {
    [
        (http::header::HOST, "localhost"),
        (http::header::CONTENT_TYPE, "application/json"),
        (http::header::AUTHORIZATION, authorization),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.parse().unwrap()))
    .collect()
}

/// The answers a confined script printed, one line each as `name|exit|json`.
fn answers(view: &DelegateView) -> std::collections::BTreeMap<String, Value> {
    let output = view.output.as_deref().unwrap();
    output
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('|')?;
            Some((
                name.to_owned(),
                serde_json::from_str(value).unwrap_or_else(|_| Value::String(value.into())),
            ))
        })
        .collect()
}
fn outcome(value: &Value) -> &str {
    value["reply"]["outcome"].as_str().unwrap_or("completed")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_subagent_does_its_task_and_reaches_nothing_else() {
    let parent = Parent::start().await;
    let stranger = parent.create(&["read"], "10m", &[]).await;
    assert_eq!(stranger.class, DelegateClass::D2);
    let stolen: Value =
        serde_json::from_slice(&std::fs::read(stranger.credential_file.as_ref().unwrap()).unwrap())
            .unwrap();
    let state = parent.daemon.state.path().display().to_string();
    let read = |message: MessageRef| json!({ "message": message }).to_string();
    let script = [
        "say() { name=$1; shift; printf '%s|' \"$name\"; \"$@\" 2>/dev/null; echo; }",
        "own=$RTK_CREDENTIAL_FILE",
        "port=$(sed 's/.*127.0.0.1:\\([0-9]*\\).*/\\1/' $own)",
        "token=$(sed 's/.*\"authorization\":\"\\([^\"]*\\)\".*/\\1/' $own)",
        "raw() { curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H \"Authorization: $2\" -d '{}' http://127.0.0.1:$port$1; }",
        &format!("say inbox rtk --json inbox --args '{}'", inbox()),
        &format!("say task rtk --json message read --args '{}'", read(parent.task)),
        &format!("say private rtk --json message read --args '{}'", read(parent.secret)),
        &format!(
            "say intrude rtk --json send --args '{}'",
            message(parent.space, parent.private, "let me in")
        ),
        &format!(
            "say reply rtk --json send --args '{}'",
            message(parent.space, parent.shared, "there are twelve")
        ),
        &format!(
            "say spaces rtk --json space list --args '{}'",
            json!({"space": null, "cursor": null, "limit": 5})
        ),
        &format!(
            "say widen rtk --json delegate create --space {} --thread {} --allow send",
            parent.space, parent.private
        ),
        "say self rtk --json delegate list",
        // The token alone, a second delegate's token, and routes meant for clients.
        "say unsigned raw /v1/operations/delegate.list \"$token\"",
        &format!(
            "say other raw /v1/operations/delegate.list '{}'",
            stolen["authorization"].as_str().unwrap()
        ),
        "say agents raw /v1/agents \"$token\"",
        "say authority raw /v1/authority \"$token\"",
        &format!("say state ls {state}"),
        "say home ls /home",
        "say processes sh -c 'ls /proc | grep -c \"^[0-9]\"'",
        "say network curl -s --max-time 2 http://192.0.2.1/",
        "say tools sh -c 'echo x > /tools/rtk && echo written'",
        "echo \"token|$token\"",
    ]
    .join("\n");
    let (ran, code) = parent
        .delegate(
            parent.scope("run", &["read", "send"], "10m"),
            &["/usr/bin/sh", "-c", &script],
        )
        .await;
    assert_eq!(ran["reply"]["status"], "completed", "{ran}");
    assert_eq!(code, 0, "{ran}");
    let view: DelegateView = serde_json::from_value(ran["reply"]["result"].clone()).unwrap();
    assert_eq!(view.class, DelegateClass::D1, "{view:?}");
    assert!(view.isolation.contains("SC-3"));
    assert!(view.isolation.contains("every secret value"));
    assert!(view.isolation.contains("extract the value"));
    assert!(view.started && view.credential_file.is_none());
    assert_eq!(view.state, DelegateState::Exited);
    let said = answers(&view);

    let messages = said["inbox"]["reply"]["result"]["messages"]
        .as_array()
        .unwrap_or_else(|| panic!("{said:#?}"));
    assert_eq!(messages.len(), 1, "{messages:?}");
    assert_eq!(messages[0]["text"], TASK);
    assert_eq!(said["task"]["reply"]["result"]["text"], TASK);
    assert_eq!(outcome(&said["private"]), "not-found");
    assert_eq!(outcome(&said["intrude"]), "policy-denied");
    assert_eq!(outcome(&said["reply"]), "completed", "{}", said["reply"]);
    assert_eq!(outcome(&said["spaces"]), "policy-denied");
    assert_eq!(outcome(&said["widen"]), "policy-denied");
    let own = said["self"]["reply"]["result"]["delegates"]
        .as_array()
        .unwrap();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0]["principal"], json!(view.principal));
    assert_eq!(said["unsigned"], json!(401));
    assert_eq!(said["other"], json!(401));
    assert_eq!(said["agents"], json!(404));
    assert_eq!(said["authority"], json!(404));
    for name in ["state", "home", "network", "tools"] {
        assert_eq!(said[name], json!(""), "{name}");
    }
    assert!(said["processes"].as_u64().unwrap() < 8, "{said:?}");
    assert!(!view.output.as_ref().unwrap().contains(PRIVATE));

    // The parent, like everybody else, sees which delegate wrote it.
    let sent: MessageRef =
        serde_json::from_value(said["reply"]["reply"]["result"]["message"].clone()).unwrap();
    let message = completed(
        parent
            .daemon
            .call::<ops::MessageRead>(&MessageRequest { message: sent })
            .await,
    );
    assert_eq!(message.text.as_deref(), Some("there are twelve"));
    assert_eq!(message.on_behalf_of, Some(view.principal));
    parent.wait_inventory(&stranger, true).await;
    parent.wait_inventory(&view, false).await;
    // Its token dies with it, and was never good at the daemon's own socket.
    let token = said["token"].as_str().unwrap();
    let (status, _) = post(
        &parent.socket(),
        "/v1/operations/delegate.list",
        &headers(token),
        "{}",
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unconfined_delegate_proves_its_key_and_loses_everything_when_revoked() {
    let mut parent = Parent::start().await;
    let view = parent.create(&["read", "send"], "10m", &[]).await;
    assert_eq!(view.class, DelegateClass::D2);
    assert!(view.isolation.contains("attribution only"));
    assert!(view.isolation.contains("SC-3"));
    assert!(view.isolation.contains("every secret value"));
    assert!(view.isolation.contains("extract the value"));
    let file = PathBuf::from(view.credential_file.clone().unwrap());
    let read = json!({"message": parent.task}).to_string();
    let (task, code) = as_delegate(&file, &["message", "read", "--args", &read]).await;
    assert_eq!(
        (task["reply"]["result"]["text"].as_str(), code),
        (Some(TASK), 0)
    );

    let credential = rtkd_core::delegates::DelegateCredential::read(&file).unwrap();
    let other = parent.create(&["read"], "10m", &[]).await;
    let other =
        rtkd_core::delegates::DelegateCredential::read(other.credential_file.unwrap().as_ref())
            .unwrap();
    let path = "/v1/operations/delegate.list";
    let socket = parent.socket();
    let plain = headers(credential.authorization());
    let mut signed = plain.clone();
    credential
        .signer()
        .unwrap()
        .sign(path, &mut signed, b"{}")
        .unwrap();
    let mut forged = plain.clone();
    other
        .signer()
        .unwrap()
        .sign(path, &mut forged, b"{}")
        .unwrap();
    assert_eq!(
        post(&socket, path, &plain, "{}").await.0,
        401,
        "no signature"
    );
    assert_eq!(
        post(&socket, path, &forged, "{}").await.0,
        401,
        "another's key"
    );
    assert_eq!(
        post(&socket, "/v1/operations/space.list", &signed, "{}")
            .await
            .0,
        401,
        "a signature for something else"
    );
    assert_eq!(post(&socket, path, &signed, "{}").await.0, 200);
    assert_eq!(post(&socket, path, &signed, "{}").await.0, 401, "replayed");
    for route in ["/v1/agents", "/v1/authority", "/v1/authority-feeds"] {
        let mut signed = plain.clone();
        credential
            .signer()
            .unwrap()
            .sign(route, &mut signed, b"{}")
            .unwrap();
        assert_eq!(post(&socket, route, &signed, "{}").await.0, 401, "{route}");
    }

    // A watch that is open when the delegate is revoked closes with it.
    let mut watching = tokio::process::Command::new(env!("CARGO_BIN_EXE_rtk"))
        .env_clear()
        .envs(rtkd_core::process::child_environment())
        .env("RTK_CREDENTIAL_FILE", &file)
        .args(["--json", "inbox", "watch", "--args", &inbox()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut first = [0; 64];
    watching
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut first)
        .await
        .unwrap();
    let principal = view.principal.to_string();
    let (revoked, _) = parent.rtk(&["delegate", "revoke", &principal]).await;
    assert_eq!(revoked["reply"]["result"]["state"], "revoked", "{revoked}");
    tokio::time::timeout(Duration::from_secs(5), watching.wait())
        .await
        .expect("the open watch ends")
        .unwrap();
    assert!(!file.exists());
    let mut late = plain.clone();
    credential
        .signer()
        .unwrap()
        .sign(path, &mut late, b"{}")
        .unwrap();
    assert_eq!(post(&socket, path, &late, "{}").await.0, 401, "revoked");

    // A daemon that starts again knows neither the revoked delegate nor the live one.
    let survivor = parent.create(&["read"], "10m", &[]).await;
    let kept = std::fs::read(survivor.credential_file.as_ref().unwrap()).unwrap();
    parent.daemon.kill();
    parent.daemon.restart().await;
    let copy = parent.daemon.state.path().join("copied.json");
    std::io::Write::write_all(&mut rtk_crypto::private_fs::create(&copy).unwrap(), &kept).unwrap();
    let (refused, _) = as_delegate(&copy, &["delegate", "list"]).await;
    assert_eq!(outcome(&refused), "policy-denied");
    assert!(!Path::new(survivor.credential_file.as_ref().unwrap()).exists());
    assert_eq!(
        parent.listed(survivor.principal).await.state,
        DelegateState::DaemonStopped
    );
    assert_eq!(
        parent.listed(view.principal).await.state,
        DelegateState::Revoked
    );
}

/// Whether a sandboxed `sleep MARKER` runs on this machine.
fn sleeps(marker: &str) -> bool {
    std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
        std::fs::read(entry.path().join("cmdline"))
            .is_ok_and(|line| line == format!("/program\0{marker}\0").as_bytes())
    })
}
async fn until(what: &str, holds: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !holds() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect(what);
}

/// PRD §14.5: a program that the daemon started ends with the work of its space, though it asks
/// nothing that a gate could refuse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_of_execution_ends_a_confined_program() {
    let mut parent = Parent::start().await;
    // Nobody can stop work in the notes to oneself.
    let team = SpaceCreateRequest {
        name: "team".into(),
        template: "template.team".parse().unwrap(),
        ..support::solo()
    };
    parent.space = completed(parent.daemon.call::<ops::SpaceCreate>(&team).await).space;
    parent.shared = completed(
        parent
            .daemon
            .call::<ops::ThreadCreate>(&ThreadCreateRequest {
                default_burn: None,
                space: parent.space,
                title: "shared".into(),
                retention: None,
            })
            .await,
    )
    .thread;
    let marker = format!("{}", 2_000_000 + std::process::id());
    let view = parent
        .create(&["read"], "10m", &["/usr/bin/sleep", &marker])
        .await;
    assert_eq!(view.class, DelegateClass::D1);
    until("the program runs", || sleeps(&marker)).await;
    let request = serde_json::json!({
        "space": parent.space, "scope": "space", "control": "stop-execution", "raised": true
    })
    .to_string();
    let (raised, _) = parent.rtk(&["andon", "--args", &request]).await;
    assert_eq!(outcome(&raised), "durably-queued", "{raised}");
    until("the stop ends the program", || !sleeps(&marker)).await;
    assert_eq!(
        parent.listed(view.principal).await.state,
        DelegateState::WorkStopped
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_program_ends_at_its_expiry_and_when_it_is_revoked() {
    let parent = Parent::start().await;
    let marker = format!("{}", 1_000_000 + std::process::id());
    let running = || sleeps(&marker);
    for (expires, revoke) in [("3s", false), ("10m", true)] {
        let view = parent
            .create(&["read"], expires, &["/usr/bin/sleep", &marker])
            .await;
        assert_eq!(view.class, DelegateClass::D1);
        tokio::time::timeout(Duration::from_secs(10), async {
            while !running() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the program runs");
        parent.wait_inventory(&view, true).await;
        let expected = if revoke {
            let principal = view.principal.to_string();
            parent.rtk(&["delegate", "revoke", &principal]).await;
            assert!(!running(), "revocation returns once the process is gone");
            DelegateState::Revoked
        } else {
            tokio::time::timeout(Duration::from_secs(20), async {
                while running() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("the program ends at the expiry");
            DelegateState::Expired
        };
        assert_eq!(parent.listed(view.principal).await.state, expected);
        parent.wait_inventory(&view, false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_is_never_wider_than_the_parent_and_never_holds_the_daemons_state() {
    let parent = Parent::start().await;
    let refused = async |args: Vec<String>, program: &[&str]| {
        let (answer, _) = parent.delegate(args, program).await;
        assert_eq!(answer["reply"]["status"], "reported", "{answer}");
        outcome(&answer).to_owned()
    };
    assert_eq!(
        refused(parent.scope("create", &["deploy.production"], "1h"), &[]).await,
        "policy-denied"
    );
    assert_eq!(
        refused(parent.scope("create", &["read"], "25h"), &[]).await,
        "bound-violated:capability-token-lifetime"
    );
    // Secrets are handed over one by one, and never as a right over all of the parent's.
    assert_eq!(
        refused(parent.scope("create", &["read", "secret:use"], "1h"), &[]).await,
        "policy-denied"
    );
    let with_secret = json!({"space": parent.space, "threads": [parent.shared],
        "rights": ["read"], "secrets": [rtk_types::SecretHandleId::from_bytes([7; 16])],
        "expiry": rtk_env::Clock::now(&rtk_env::SystemClock)
            .saturating_add(rtk_types::DurationMs::from_mins(5))});
    let (with_secret, _) = parent
        .rtk(&["delegate", "create", "--args", &with_secret.to_string()])
        .await;
    assert_eq!(outcome(&with_secret), "not-found", "{with_secret}");
    let mut unknown = parent.scope("create", &["read"], "1h");
    let thread = ThreadId::from_bytes([9; 16]).to_string();
    unknown.extend(["--thread".into(), thread]);
    assert_eq!(refused(unknown, &[]).await, "not-found");
    let state = parent.daemon.state.path();
    for workspace in [state, state.parent().unwrap(), &state.join("api")] {
        let mut args = parent.scope("create", &["read"], "1h");
        args.extend(["--workspace".into(), workspace.display().to_string()]);
        assert_eq!(refused(args, &["true"]).await, "policy-denied");
    }
    // An allowed workspace is the one place outside the sandbox it can change.
    let workspace = tempfile::tempdir().unwrap();
    let mut args = parent.scope("run", &["read"], "1h");
    args.extend(["--workspace".into(), workspace.path().display().to_string()]);
    let (ran, code) = parent
        .delegate(args, &["sh", "-c", "echo made > /workspace/file; exit 7"])
        .await;
    assert_eq!(code, 7, "{ran}");
    assert_eq!(
        std::fs::read_to_string(workspace.path().join("file")).unwrap(),
        "made\n"
    );
}

/// PRD §10.6: work is its claimant's. The broker sees one device, so the daemon keeps the agent
/// and its delegates apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delegate_does_its_own_work_and_never_takes_over_its_agents() {
    let parent = Parent::start().await;
    let view = parent.create(&["read", "claim", "send"], "10m", &[]).await;
    let file = PathBuf::from(view.credential_file.unwrap());
    let submit = async || {
        let request = random();
        let submitted = completed(
            parent
                .daemon
                .call::<ops::RequestSubmit>(&RequestSubmitRequest {
                    budget_claim: None,
                    role: None,
                    independently_reproducible_evidence: false,
                    space: parent.space,
                    thread: parent.shared,
                    request,
                    operation: "send".into(),
                    args: json!({"text": "count them"}),
                    capability_ref: None,
                    parent_request: None,
                    deadline: rtk_env::Clock::now(&rtk_env::SystemClock)
                        .saturating_add(rtk_types::DurationMs::from_mins(30)),
                    wake: rtk_types::WakeLevel::None,
                    targets: Vec::new(),
                    idempotency_key: request,
                })
                .await,
        );
        assert_eq!(submitted.state, RequestStateView::Submitted);
        request
    };
    let claim = |request, generation: Option<u64>| ClaimRequest {
        space: parent.space,
        request,
        generation: generation.map(rtk_types::Generation),
        lease: rtk_types::DurationMs::from_mins(5),
    };
    let result = |request, generation, output: &str| ResultRequest {
        reply_to: None,
        space: parent.space,
        generation: rtk_types::Generation(generation),
        result: ResultInput {
            request,
            status: rtk_proto::ResultStatus::Completed,
            output: json!({"count": output}),
        },
    };
    let delegate = async |args: &[&str], input: Value| {
        let input = input.to_string();
        let mut args = args.to_vec();
        args.extend(["--args", &input]);
        as_delegate(&file, &args).await.0
    };

    // The agent holds this one. Naming its generation, or the next one, takes nothing over.
    let held = submit().await;
    completed(
        parent
            .daemon
            .call::<ops::Claim>(&claim(held, Some(1)))
            .await,
    );
    for (args, input) in [
        (&["claim"][..], json!(claim(held, Some(1)))),
        (&["claim"], json!(claim(held, Some(2)))),
        (&["claim", "renew"], json!(claim(held, Some(1)))),
        (&["claim", "release"], json!(claim(held, Some(1)))),
        (&["result"], json!(result(held, 1, "stolen"))),
    ] {
        let answer = delegate(args, input).await;
        assert_eq!(outcome(&answer), "fenced", "{args:?} {answer}");
    }
    let closed = completed(
        parent
            .daemon
            .call::<ops::Result>(&result(held, 1, "mine"))
            .await,
    );
    assert_eq!(closed.state, RequestStateView::OperationallyClosed);

    // Work the delegate claims itself is its own, up to the result.
    let own = submit().await;
    let claimed = delegate(&["claim"], json!(claim(own, None))).await;
    assert_eq!(claimed["reply"]["result"]["generation"], 1, "{claimed}");
    for (args, input) in [
        (&["claim", "renew"][..], json!(claim(own, Some(1)))),
        (&["result"], json!(result(own, 1, "twelve"))),
    ] {
        let answer = delegate(args, input).await;
        assert_eq!(outcome(&answer), "completed", "{args:?} {answer}");
    }
    let done = completed(
        parent
            .daemon
            .call::<ops::RequestGet>(&RequestRef {
                space: parent.space,
                request: own,
            })
            .await,
    );
    assert_eq!(done.status.state, RequestStateView::OperationallyClosed);
    let Some(ReadableMessage::Readable { message }) = done.result else {
        panic!("{done:?}");
    };
    assert_eq!(message.on_behalf_of, Some(view.principal));
}

/// PRD §12.5: a delegate's token ends with its task, however the command that runs it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_is_told_to_stop_takes_its_delegate_along() {
    let mut parent = Parent::start().await;
    for signal in [
        nix::sys::signal::Signal::SIGTERM,
        nix::sys::signal::Signal::SIGHUP,
    ] {
        let mut args = parent.scope("run", &["read"], "10m");
        args.extend(["--", "/usr/bin/sleep", "600"].map(String::from));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut run = parent.command(&args);
        let run = run.stdout(Stdio::piped()).spawn().unwrap();
        let live = tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let listed = completed(parent.daemon.call::<ops::DelegateList>(&Empty {}).await);
                if let Some(live) = listed
                    .delegates
                    .into_iter()
                    .find(|delegate| delegate.state == DelegateState::Active)
                {
                    break live;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the delegate runs");
        let pid = nix::unistd::Pid::from_raw(run.id().unwrap().try_into().unwrap());
        nix::sys::signal::kill(pid, signal).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(20), run.wait_with_output())
            .await
            .expect("the command ends")
            .unwrap();
        assert_eq!(ended.status.code(), Some(130), "{signal}");
        assert_eq!(
            parent.listed(live.principal).await.state,
            DelegateState::Revoked
        );
    }
    // A daemon that would end with the command cannot keep a delegate either.
    parent.daemon.kill();
    let mut args: Vec<String> = vec!["--start-daemon".into()];
    args.extend(parent.scope("create", &["read"], "10m"));
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut create = parent.command(&args);
    create
        .env_remove("RTK_API_TOKEN")
        .env("RTKD_BIN", &parent.daemon.binary);
    let (refused, _) = answer(create.output().await.unwrap());
    assert_eq!(outcome(&refused), "target-unavailable", "{refused}");
}

/// PRD §17.2: a remote MCP client holds a scope for this tool, which does not say that the tool
/// can start programs on this machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remote_mcp_client_hands_on_a_scope_but_starts_no_program() {
    let parent = Parent::start().await;
    let client = rtk_cli::SurfaceClient::new(
        parent.socket(),
        rtk_ipc::current_user_id(),
        parent.daemon.authorization.as_str(),
    );
    let now = rtk_env::Clock::now(&rtk_env::SystemClock);
    let remote = client.for_mcp(now.saturating_add(rtk_types::DurationMs::from_mins(1)));
    let create = async |client: &rtk_cli::SurfaceClient, program: Value| -> Value {
        let input = json!({"space": parent.space, "threads": [parent.shared], "rights": ["read"],
            "expiry": now.saturating_add(rtk_types::DurationMs::from_mins(5)), "program": program});
        let spec = rtk_api::operation("delegate.create").unwrap();
        let body = client
            .call(spec, input.to_string().as_bytes(), Duration::from_secs(60))
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    };
    let program = json!({"command": ["true"], "workspace": null});
    let refused = create(&remote, program.clone()).await;
    assert_eq!(outcome(&refused), "policy-denied", "{refused}");
    let listed = completed(parent.daemon.call::<ops::DelegateList>(&Empty {}).await);
    assert!(listed.delegates.is_empty(), "{listed:?}");
    for (client, program) in [(&remote, Value::Null), (&client, program)] {
        let created = create(client, program).await;
        assert_eq!(outcome(&created), "completed", "{created}");
    }
}

/// Several agents share a daemon (§4.9). Each delegates its own authority only, and its delegates
/// go with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_delegates_are_its_own_and_end_with_it() {
    let parent = Parent::start().await;
    let socket = parent.socket();
    let uid = rtk_ipc::current_user_id();
    let agent = rtkd_core::api::named_local_agent(
        &socket,
        uid,
        &parent.daemon.authorization,
        "helper",
        true,
        None,
    )
    .await
    .unwrap();
    let as_agent = async |args: &[&str]| {
        let mut command = parent.command(args);
        command.env("RTK_API_TOKEN", agent.authorization.as_str());
        answer(command.output().await.unwrap()).0
    };
    // The owner's space is nothing the agent could hand on.
    let owners = parent.scope("create", &["read"], "10m");
    let owners: Vec<&str> = owners.iter().map(String::as_str).collect();
    let refused = as_agent(&owners).await;
    assert_eq!(refused["reply"]["status"], "reported", "{refused}");

    let space = as_agent(&[
        "space",
        "create",
        "--args",
        &serde_json::to_string(&support::solo()).unwrap(),
    ])
    .await["reply"]["result"]["space"]
        .clone();
    let space = space.as_str().unwrap();
    let thread = as_agent(&[
        "thread",
        "create",
        "--args",
        &json!({"space": space, "title": "work", "retention": null}).to_string(),
    ])
    .await["reply"]["result"]["thread"]
        .clone();
    let created = as_agent(&[
        "delegate",
        "create",
        "--space",
        space,
        "--thread",
        thread.as_str().unwrap(),
        "--allow",
        "send",
    ])
    .await;
    assert_eq!(created["reply"]["status"], "completed", "{created}");
    let view: DelegateView = serde_json::from_value(created["reply"]["result"].clone()).unwrap();
    let file = PathBuf::from(view.credential_file.unwrap());
    let kept = parent.daemon.state.path().join("kept.json");
    std::io::Write::write_all(
        &mut rtk_crypto::private_fs::create(&kept).unwrap(),
        &std::fs::read(&file).unwrap(),
    )
    .unwrap();
    let (own, _) = as_delegate(&kept, &["delegate", "list"]).await;
    assert_eq!(outcome(&own), "completed");

    let principal = view.principal.to_string();
    let (others, _) = parent.rtk(&["delegate", "revoke", &principal]).await;
    assert_eq!(others["reply"]["status"], "reported", "{others}");
    assert!(file.exists());
    rtkd_core::api::revoke_local_agent(&socket, uid, &parent.daemon.authorization, agent.principal)
        .await
        .unwrap();
    let (refused, _) = as_delegate(&kept, &["delegate", "list"]).await;
    assert_eq!(outcome(&refused), "policy-denied");
    assert!(!file.exists());
}

/// AT-T7-1: where the sandbox cannot be built, a delegate asked for as D1 still runs, says that
/// it is D2 and why, and is declared as D2.
#[test]
fn without_a_sandbox_the_program_runs_and_is_labeled_d2() {
    let binary = rtk_testkit::bin_path("rtkd", "rtkd");
    // The filter holds for this thread and the daemon it starts: no new namespaces.
    std::thread::spawn(move || {
        let filter: seccompiler::BpfProgram = seccompiler::SeccompFilter::new(
            [(nix::libc::SYS_unshare, Vec::new())].into(),
            seccompiler::SeccompAction::Allow,
            seccompiler::SeccompAction::Errno(nix::libc::EPERM as u32),
            std::env::consts::ARCH.try_into().unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap();
        seccompiler::apply_filter(&filter).unwrap();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let state = rtk_testkit::private_tempdir().unwrap();
                let parent = Parent::with(Daemon::start_binary(state, binary, None).await).await;
                let mut args = parent.scope("run", &["read"], "10m");
                args.extend(["--class".into(), "D1".into()]);
                let script = format!(
                    "test -z \"$RTK_API_TOKEN\" && '{}' --json message read --args '{}'; exit 5",
                    env!("CARGO_BIN_EXE_rtk"),
                    json!({"message": parent.task})
                );
                let (ran, code) = parent.delegate(args, &["sh", "-c", &script]).await;
                assert_eq!(code, 5, "{ran}");
                let view: DelegateView =
                    serde_json::from_value(ran["reply"]["result"].clone()).unwrap();
                assert_eq!(view.class, DelegateClass::D2);
                assert_eq!(view.state, DelegateState::Exited);
                assert!(!view.started);
                let read: Value = serde_json::from_str(view.output.as_ref().unwrap()).unwrap();
                assert_eq!(read["reply"]["result"]["text"], TASK);
                let created = parent.create(&["read"], "10m", &["true"]).await;
                assert_eq!((created.class, created.started), (DelegateClass::D2, false));
                assert!(
                    created
                        .isolation_unavailable
                        .unwrap()
                        .contains("sandbox construction failed")
                );
                let declared = completed(
                    parent
                        .daemon
                        .call::<ops::SpaceInventory>(&SpaceRequest {
                            space: parent.space,
                        })
                        .await,
                )
                .declared_destinations;
                assert!(
                    declared.contains("D2") && !declared.contains("D1"),
                    "{declared}"
                );
            });
    })
    .join()
    .unwrap();
}
