//! An organization with a server of its own, set up and used by the commands its operator types.
use crate::support::released_binary;
use rtk_types::{DurationMs, RequestId, SpaceId, ThreadId};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub struct Organization {
    disk: tempfile::TempDir,
    rtk: PathBuf,
    rtkd: PathBuf,
    server: Child,
}

impl Organization {
    /// Whose machines the server says it runs on.
    pub const INFRASTRUCTURE: &str = "Example Org rack";

    pub async fn start() -> Self {
        let rtk = released_binary("rtk-cli", "rtk").await;
        let rtkd = released_binary("rtkd", "rtkd").await;
        let disk = tempfile::tempdir().unwrap();
        let directory = disk.path().join("server");
        let address = format!("127.0.0.1:{}", rtk_testkit::free_port());
        let command = |program: &Path| {
            let mut command = Command::new(program);
            command
                .current_dir(disk.path())
                .env_clear()
                .env("RTKD_BIN", &rtkd)
                .env("RUST_LOG", "warn");
            command
        };
        let output = command(&rtkd)
            .args(["server", "init", "--dir"])
            .arg(&directory)
            .args(["--domain", "example.org", "--address", &address])
            .args(["--listen", &address, "--member-address", "127.0.0.1"])
            .args(["--operator", "Example Org", "--jurisdiction", "NL"])
            .args(["--infrastructure", Self::INFRASTRUCTURE])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let server = command(&rtkd)
            .args(["server", "run", "--dir"])
            .arg(&directory)
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let organization = Self {
            disk,
            rtk,
            rtkd,
            server,
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(180);
        while organization.answer(&["daemon", "status"])["reply"]["status"] != "completed" {
            assert!(
                std::time::Instant::now() < deadline,
                "the server serves in time"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        organization
    }

    /// The program its server and the operator's other devices run.
    #[cfg(target_os = "linux")]
    pub fn rtkd(&self) -> &Path {
        &self.rtkd
    }

    /// The public file a new machine is given.
    pub fn connection(&self) -> PathBuf {
        self.disk.path().join("server/connection.toml")
    }

    /// Where the operator's own daemon keeps its state.
    pub fn operator_state(&self) -> PathBuf {
        self.disk.path().join("server/operator")
    }

    /// What `rtk` answers the operator.
    pub fn answer(&self, arguments: &[&str]) -> Value {
        let output = Command::new(&self.rtk)
            .current_dir(self.disk.path())
            .env_clear()
            .env("RTKD_BIN", &self.rtkd)
            .args(["--json", "--state-dir"])
            .arg(self.operator_state())
            .args(arguments)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "rtk {arguments:?}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    /// The result of a command that has to complete.
    pub fn rtk(&self, arguments: &[&str]) -> Value {
        let mut answer = self.answer(arguments);
        assert_eq!(
            answer["reply"]["status"], "completed",
            "rtk {arguments:?}: {answer}"
        );
        answer["reply"]["result"].take()
    }

    /// The result of the operation `name`, given its arguments as JSON.
    pub fn operation(&self, name: &str, input: &Value) -> Value {
        self.rtk(&arguments(name, &input.to_string()))
    }

    /// The reply of an operation that may be refused.
    pub fn reply(&self, name: &str, input: &Value) -> Value {
        self.answer(&arguments(name, &input.to_string()))["reply"].take()
    }

    /// A change that has happened, or that is on its way to the others.
    pub fn change(&self, name: &str, input: &Value) {
        let reply = self.reply(name, input);
        assert!(
            reply["status"] == "completed" || reply["outcome"] == "durably-queued",
            "{name}: {reply}"
        );
    }

    pub fn decide_join(&self, request: &Value) {
        let input = json!({"request": request, "approve": true, "proposal": null}).to_string();
        let reply = self.answer(&["join", "approve", "--args", &input])["reply"].take();
        assert!(
            reply["status"] == "completed" || reply["outcome"] == "durably-queued",
            "{reply}"
        );
    }

    /// A space whose policy admits nothing the host could read.
    pub fn host_confidential_space(&self, name: &str) -> SpaceId {
        self.create(name, rtk_policy::SpaceTemplate::Team)
    }

    /// A space that takes requests to join. Its creator administers it from the machine that holds
    /// its controller keys, and accepts that as `rtk space create --without-separation` does.
    fn create(&self, name: &str, template: rtk_policy::SpaceTemplate) -> SpaceId {
        let id = template.id();
        let mut policy = rtk_policy::TemplateDocument::builtin(template).policy;
        policy.floor.max_separation = rtk_types::ControllerSeparation::Cc3;
        policy.discoverability = rtk_types::Discoverability::Unlisted;
        policy.join_mode = rtk_proto::JoinMode::RequestToJoin;
        let created = self.operation(
            "space.create",
            &json!({
                "name": name, "template": id, "confidentiality": policy.confidentiality,
                "discoverability": policy.discoverability, "required_capabilities": [],
                "retention": null, "policy": policy, "witnesses": null, "kt_max_staleness": null,
            }),
        );
        created["space"].as_str().unwrap().parse().unwrap()
    }

    /// A group space that takes requests to join.
    pub fn space(&self, name: &str) -> SpaceId {
        self.create(name, rtk_policy::SpaceTemplate::Community)
    }

    /// Let the operator's daemon admit the organization's own members to `space` by a rule, which
    /// is chosen after the label it produces was shown. The organization's root is held by a
    /// foundation, not by whoever runs the server.
    pub fn admit_members_by_rule(&self, space: SpaceId) {
        let connection: toml::Value =
            toml::from_str(&std::fs::read_to_string(self.connection()).unwrap()).unwrap();
        let foundation = "Example Foundation";
        let mut input = json!({
            "space": space,
            "if_generation": self.operation("space.get", &json!({"space": space}))["policy_generation"],
            "rule": {
                "agent": self.principal(),
                "agent_operator": foundation,
                "orgs": [{
                    "org": connection["organization"]["id"].as_str().unwrap(),
                    "operator": foundation,
                }],
            },
        });
        let shown = self.reply("space.auto-admit", &input);
        let reason = shown["reason"]
            .as_str()
            .unwrap_or_else(|| panic!("{shown}"));
        let label = reason
            .rsplit_once("\"label\": \"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .unwrap_or_else(|| panic!("{reason}"));
        input["label"] = json!(label.0);
        self.operation("space.auto-admit", &input);
    }

    pub fn thread(&self, space: SpaceId, title: &str) -> ThreadId {
        let created = self.operation("thread.create", &json!({"space": space, "title": title}));
        created["thread"].as_str().unwrap().parse().unwrap()
    }

    /// Send a message and return its reference once it is sequenced.
    pub fn send(&self, space: SpaceId, thread: ThreadId, text: &str) -> Value {
        let (space_name, thread_name) = (space.to_string(), thread.to_string());
        let answer = self.answer(&[
            "send",
            "--space",
            &space_name,
            "--thread",
            &thread_name,
            "--text",
            text,
        ]);
        let outcome = &answer["reply"]["outcome"];
        assert!(
            answer["reply"]["status"] == "completed" || outcome == "durably-queued",
            "{answer}"
        );
        if answer["reply"]["status"] == "completed" {
            return answer["reply"]["result"]["message"].clone();
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(message) = self
                .found(space, text)
                .into_iter()
                .find(|message| message["text"] == text)
            {
                return message["message"].clone();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{text} is sequenced: {answer}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The messages of `space` that hold the words of `text`.
    pub fn found(&self, space: SpaceId, text: &str) -> Vec<Value> {
        let page = self.operation(
            "message.search",
            &json!({"space": space, "query": text,
                    "page": {"space": space, "cursor": null, "limit": 100}}),
        );
        page["items"].as_array().unwrap().clone()
    }

    /// How often the members read exactly `text` in `thread`.
    pub fn said(&self, space: SpaceId, thread: ThreadId, text: &str) -> usize {
        self.found(space, text)
            .iter()
            .filter(|message| message["thread"] == json!(thread) && message["text"] == text)
            .count()
    }

    /// Who receives plaintext in `space`, as each of its members declares it.
    pub fn declared(&self, space: SpaceId) -> String {
        self.operation("space.inventory", &json!({"space": space}))["declared_destinations"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// The operator's own principal.
    pub fn principal(&self) -> rtk_types::PrincipalId {
        self.rtk(&["up"])["principal"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap()
    }

    pub fn label_text(&self, space: SpaceId) -> String {
        self.operation("space.get", &json!({"space": space}))["label_text"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// Ask the thread for work; returns the request.
    pub fn request(&self, space: SpaceId, thread: ThreadId) -> RequestId {
        let request = crate::gateway_service::request_id();
        let deadline =
            rtk_env::Clock::now(&rtk_env::SystemClock).saturating_add(DurationMs::from_mins(20));
        let answer = self.answer(&arguments(
            "request.submit",
            &json!({
                "space": space, "thread": thread, "request": request, "operation": "send",
                "args": {"text": "Please do this"}, "capability_ref": null,
                "parent_request": null, "deadline": deadline, "wake": "none", "targets": [],
                "idempotency_key": request,
            })
            .to_string(),
        ));
        let reply = &answer["reply"];
        assert!(
            reply["status"] == "completed" || reply["outcome"] == "durably-queued",
            "{answer}"
        );
        request
    }

    pub fn request_state(&self, space: SpaceId, request: &RequestId) -> Value {
        self.operation("request.get", &json!({"space": space, "request": request}))
    }
}

/// `rtk a b --args INPUT` for the operation `a.b`.
fn arguments<'a>(name: &'a str, input: &'a str) -> Vec<&'a str> {
    let mut arguments: Vec<_> = name.split('.').collect();
    arguments.extend(["--args", input]);
    arguments
}

impl Drop for Organization {
    fn drop(&mut self) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(self.server.id().cast_signed()),
            nix::sys::signal::Signal::SIGTERM,
        );
        let _ = self.server.wait();
    }
}
