//! What separate containers earn, proved with the shipped image and the shipped programs (PRD §17.5
//! "Containers", §25 F2): the custodian is apart from the endpoint while it has its own account,
//! processes and volume, and SC-2 ends when the endpoint's container can see its processes or keys. An
//! agent that a message wakes in a container of its own is confined (X2), and nothing is started in one
//! that has a network or the volume with the keys. From there it uses a secret that a person confirmed
//! on a device of theirs, which only the administrator let in.
//!
//! It builds an image and starts containers, so it runs only when it is asked to:
//! `RTK_CONTAINER_RUNTIME=podman cargo test -p rtk-e2e --test containers -- --ignored`, and again
//! with `docker`. A passing run writes `containers-proof-RUNTIME.json` to the target directory, for
//! `rtkd release sign-conformance`.
#![cfg(target_os = "linux")]

#[path = "../examples/release-records.rs"]
mod release_records;
// Only what an operator sees of a service is used here.
#[allow(dead_code)]
#[path = "support/installed_service.rs"]
mod installed_service;

use installed_service::{Operator, eventually, fed, judging, must, refused, result};
use rtk_env::Clock;
use rtk_labels::platform::LINUX_CONTAINER;
use rtk_sdk::installation::BuildConformance;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// The containers of one run, which end with it.
struct Deployment {
    runtime: String,
    project: String,
    image: String,
    /// Compose files beside the shipped one.
    more: Vec<PathBuf>,
    /// The image of the agent's container, once it has one.
    agents: Option<String>,
    /// Where the person's device keeps its keys: on this machine, in none of the containers.
    phone: PathBuf,
}
impl Deployment {
    fn compose(&self) -> Command {
        let shipped =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/container/compose.yaml");
        let mut command = Command::new(&self.runtime);
        command
            .env("RATATOSKR_IMAGE", &self.image)
            .args(["compose", "--project-name", &self.project, "--file"])
            .arg(shipped);
        for file in &self.more {
            command.arg("--file").arg(file);
        }
        if let Some(image) = &self.agents {
            command.env("RATATOSKR_AGENT_IMAGE", image);
            command.args(["--profile", "agent"]);
        }
        command
    }
    fn up(&self) {
        must(self.compose().args(["up", "--detach"]));
    }
    fn down(&self, volumes: &[&str]) {
        must(self.compose().arg("down").args(volumes));
    }
}
impl Drop for Deployment {
    fn drop(&mut self) {
        let _ = self.compose().args(["down", "--volumes"]).status();
        for image in self.agents.iter().chain([&self.image]) {
            let _ = Command::new(&self.runtime)
                .args(["image", "rm", image])
                .status();
        }
    }
}
impl Operator for Deployment {
    fn endpoint(&self, arguments: &[&str]) -> Value {
        let output = self
            .compose()
            .args(["exec", "-T", "--user", "operator", "endpoint", "rtk"])
            .args(["--json", "--service", "endpoint"])
            .args(arguments)
            .output()
            .unwrap();
        // While a container starts there is nothing to ask.
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| json!({"said": String::from_utf8_lossy(&output.stderr)}))
    }
    fn admit(&self, administrator: bool, code: &str, answer: &str) -> Result<String, String> {
        let mut command = self.compose();
        if administrator {
            command.args(["--profile", "administrator", "run", "--rm", "-T"]);
            command.arg("administrator");
        } else {
            command.args(["exec", "-T", "--user", "operator", "endpoint"]);
            command.arg("/opt/ratatoskr/rtkd");
        }
        command.args(["device", "admit", "--service", "endpoint", "--code", code]);
        let (status, admitted, said) = fed(&mut command, answer);
        status.success().then_some(admitted).ok_or(said)
    }
    fn program(&self, name: &str) -> PathBuf {
        if name == "phone" {
            return self.phone.clone();
        }
        rtk_testkit::bin_path("rtkd", name)
    }
}

fn separated(deployment: &Deployment) {
    let classes = eventually("SC-2", || {
        let classes = deployment.classes();
        (classes["custodian"] == "SC-2")
            .then(|| classes.clone())
            .ok_or_else(|| classes.to_string())
    });
    assert_eq!(classes["construction_id"], LINUX_CONTAINER, "{classes}");
    assert!(
        !classes["unavailable"]
            .to_string()
            .contains("secret.s2.bound"),
        "{classes}"
    );
}

/// An agent of the service that this test speaks for, in the endpoint's container: its principal and
/// its credential.
struct Minted(String);
impl Minted {
    fn new(deployment: &Deployment) -> Self {
        let minted = Self(must(
            deployment
                .compose()
                .args(["exec", "-T", "--user", "operator", "endpoint"])
                .args(["/opt/ratatoskr/rtkd", "token", "--service", "endpoint"]),
        ));
        eventually("the agent is attached", || {
            let up = minted.ask(deployment, &["up"]);
            (up["reply"]["status"] == "completed")
                .then_some(())
                .ok_or_else(|| up.to_string())
        });
        minted
    }
    fn principal(&self) -> &str {
        self.0.lines().next().unwrap()
    }
    fn ask(&self, deployment: &Deployment, words: &[&str]) -> Value {
        let service = must(
            deployment
                .compose()
                .args(["exec", "-T", "endpoint", "id", "-u"]),
        );
        let output = deployment
            .compose()
            .args(["exec", "-T", "--user", "operator"])
            .args(["--env", "RTK_API_SOCKET=/run/rtk-endpoint/rtkd.sock"])
            .args(["--env", &format!("RTK_SERVER_UID={}", service.trim())])
            .args([
                "--env",
                &format!("RTK_API_TOKEN={}", self.0.lines().nth(1).unwrap()),
            ])
            .args(["endpoint", "rtk", "--json"])
            .args(words)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| json!({"said": String::from_utf8_lossy(&output.stderr)}))
    }
    /// The space that this agent and `other` alone are in.
    fn talk_to(&self, deployment: &Deployment, other: &str) -> Value {
        eventually("the two can talk", || {
            let opened = self.ask(deployment, &["dm", other]);
            (opened["reply"]["status"] == "completed")
                .then(|| opened["reply"]["result"]["space"].clone())
                .ok_or_else(|| opened.to_string())
        })
    }
    fn wake(&self, deployment: &Deployment, space: &Value, woken: &str, text: &str) {
        let mut key = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
        let message = json!({
            "space": space, "thread": null, "text": text,
            "idempotency_key": rtk_types::RequestId::from_bytes(key),
            "reply_to": null, "quote": null, "wake": "normal",
            "wake_targets": [woken], "retention": null, "burn": null,
            "derivative_policy": null,
        });
        result(self.ask(deployment, &["send", "--args", &message.to_string()]));
    }
}

/// What the agent of this proof does. It leaves a process behind, which must not outlive its run.
const AGENT: &str = r#"#!/bin/bash
cat > briefing
id -u > account
cp /proc/net/route routes
(exec 3<>/dev/tcp/192.0.2.1/9) 2> /dev/null; echo $? > network
(exec 3< /var/lib/rtk-agents/lock) 2> /dev/null; echo $? > records
rtk --json daemon status > status
rtk --json config set --args '{"toml": ""}' > config
sleep 600 &
echo $! > left
for use in genuine forged; do
    [ -e "$use" ] && rtk --json secret use --args "$(cat "$use")" > "$use-said"
done
echo ran >> runs
"#;

fn agent_in_a_container_of_its_own(deployment: &mut Deployment, work: &Path) {
    // The operator's own image: the shipped one, the agent's program, and what a wake starts.
    let context = work.join("agents");
    fs::create_dir(&context).unwrap();
    fs::write(context.join("agent.sh"), AGENT).unwrap();
    let (alice, bob) = (Minted::new(deployment), Minted::new(deployment));
    let started = "command = [\"/usr/local/bin/agent.sh\"]\nworkspace = \"/workspace\"\n";
    fs::write(
        context.join("agents.toml"),
        format!(
            "[agent]\n{started}[agents.\"{}\"]\n{started}",
            bob.principal()
        ),
    )
    .unwrap();
    fs::write(
        context.join("Containerfile"),
        format!(
            "FROM {}\nCOPY agents.toml /etc/ratatoskr/agents.toml\nCOPY --chmod=0755 agent.sh /usr/local/bin/agent.sh\n",
            deployment.image
        ),
    )
    .unwrap();
    let image = format!("{}-agents", deployment.image);
    must(
        Command::new(&deployment.runtime)
            .args(["build", "--tag", &image, "--file"])
            .arg(context.join("Containerfile"))
            .arg(&context),
    );

    // An agent that runs beside the services shares a volume with the custodian: no S2 for it, while
    // the service itself keeps its class.
    let beside = result(bob.ask(deployment, &["daemon", "status"]))["classes"].clone();
    assert_eq!(beside["custodian"], "SC-3", "{beside}");
    assert!(
        beside["s2_guidance"]
            .as_str()
            .unwrap()
            .contains("a container of its own"),
        "{beside}"
    );
    separated(deployment);

    let configuration = result(deployment.endpoint(&["config", "get"]));
    let woken = "wake_tier = \"D\"\nwake = \"normal\"\n";
    let configured = json!({
        "toml": format!(
            "{}\n[consent]\ninitial_direct_introductions = true\n\n[agent]\n{woken}\n[agents.\"{}\"]\n{woken}",
            configuration["toml"].as_str().unwrap(),
            bob.principal()
        ),
    });
    result(deployment.endpoint(&["config", "set", "--args", &configured.to_string()]));
    let named = work.join("agent.yaml");
    fs::write(
        &named,
        format!(
            "services:\n  agent:\n    command: [agent-starter, --agent, \"{}\"]\n",
            bob.principal()
        ),
    )
    .unwrap();
    // First with a network, and then with the keys: nothing is started, and the wake waits.
    let shown = |deployment: &Deployment, agent: &str| {
        let status = result(deployment.endpoint(&["adapter", "status"]));
        status["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|view| view["principal"] == agent)
            .unwrap()
            .clone()
    };
    deployment.agents = Some(image);
    let mut space = Value::Null;
    for (name, change, reason) in [
        (
            "network.yaml",
            "services:\n  agent:\n    network_mode: bridge\n",
            "has a network",
        ),
        (
            "agent-keys.yaml",
            "services:\n  agent:\n    volumes:\n      - custody:/mnt/keys:ro\n",
            "has a volume with keys",
        ),
    ] {
        let file = work.join(name);
        fs::write(&file, change).unwrap();
        deployment.down(&[]);
        deployment.more = vec![named.clone(), file];
        deployment.up();
        separated(deployment);
        if space.is_null() {
            space = alice.talk_to(deployment, bob.principal());
            alice.wake(deployment, &space, bob.principal(), "please deploy");
        }
        eventually("the container is refused", || {
            let view = shown(deployment, bob.principal());
            view["activation"]["last"]["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(reason))
                .then_some(())
                .ok_or_else(|| view.to_string())
        });
    }

    // As shipped the same wake starts it, confined.
    deployment.down(&[]);
    deployment.more = vec![named];
    deployment.up();
    let view = eventually("the wake that waited starts the agent", || {
        let view = shown(deployment, bob.principal());
        (view["activation"]["last"]["detail"] == "completed")
            .then(|| view.clone())
            .ok_or_else(|| view.to_string())
    });
    assert_eq!(view["enforcement"], "X2", "{view}");
    assert_eq!(view["custodian"], "SC-2", "{view}");
    let read = |deployment: &Deployment, name: &str| {
        must(
            deployment
                .compose()
                .args(["exec", "-T", "--user", "operator", "agent", "cat"])
                .arg(format!("/workspace/{name}")),
        )
    };
    assert_eq!(read(deployment, "runs").lines().count(), 1);
    assert_eq!(read(deployment, "account").trim(), "1000");
    assert!(read(deployment, "briefing").contains("  | please deploy\n"));
    assert_ne!(read(deployment, "network").trim(), "0");
    assert_ne!(read(deployment, "records").trim(), "0");
    assert_eq!(
        read(deployment, "routes").lines().count(),
        1,
        "only the heading"
    );
    let classes =
        result(serde_json::from_str(&read(deployment, "status")).unwrap())["classes"].clone();
    assert_eq!(classes["custodian"], "SC-2", "{classes}");
    refused(
        &serde_json::from_str(&read(deployment, "config")).unwrap(),
        "policy-denied",
    );
    let left = read(deployment, "left");
    let gone = deployment
        .compose()
        .args(["exec", "-T", "agent", "ls"])
        .arg(format!("/proc/{}/stat", left.trim()))
        .status()
        .unwrap();
    assert!(!gone.success(), "a process of the agent outlived its run");

    // The last run stays in status. A new connection cannot attest to it.
    let standing = |confined: bool| {
        let args = json!({"space": space}).to_string();
        eventually(
            "the other member sees the agent's current enforcement",
            || {
                let view = result(alice.ask(deployment, &["space", "get", "--args", &args]));
                view["member_classes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["principal"] == bob.principal())
                    .and_then(|row| row["declared_enforcement"].as_str())
                    .filter(|class| (*class == "X2") == confined)
                    .map(|_| ())
                    .ok_or_else(|| view.to_string())
            },
        );
    };
    standing(true);
    must(deployment.compose().args(["restart", "agent"]));
    standing(false);
    assert_eq!(shown(deployment, bob.principal())["enforcement"], "X2");

    // The service's own agent, for which the container as shipped is, uses a secret from there. No
    // agent could let in the device that confirmed it.
    deployment.link_device();
    let secret = deployment.secret();
    deployment.uses(&secret);
    deployment.down(&[]);
    deployment.more.clear();
    deployment.up();
    separated(deployment);
    let own = Operator::up(deployment);
    let space = alice.talk_to(deployment, &own);
    for (name, key) in [("genuine", secret.key()), ("forged", vec![7; 32])] {
        let (status, _, said) = fed(
            deployment
                .compose()
                .args(["exec", "-T", "--user", "operator", "agent"])
                .args(["dd", "status=none"])
                .arg(format!("of=/workspace/{name}")),
            &judging(&secret, &key),
        );
        assert!(status.success(), "{said}");
    }
    alice.wake(deployment, &space, &own, "please check who sent this");
    let view = eventually("the service's own agent ran", || {
        let view = shown(deployment, &own);
        (view["activation"]["last"]["detail"] == "completed")
            .then(|| view.clone())
            .ok_or_else(|| view.to_string())
    });
    assert_eq!(view["enforcement"], "X2", "{view}");
    for (name, valid) in [("genuine", true), ("forged", false)] {
        let said = read(deployment, &format!("{name}-said"));
        let judged = result(serde_json::from_str(&said).unwrap());
        assert_eq!(judged["output"]["valid"], valid, "{judged}");
    }
}

#[test]
#[ignore = "builds an image and starts containers; name the runtime in RTK_CONTAINER_RUNTIME"]
fn a_custodian_in_a_container_of_its_own_earns_sc2_until_the_endpoint_can_see_into_it() {
    let runtime = std::env::var("RTK_CONTAINER_RUNTIME").expect("docker or podman");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let work = tempfile::Builder::new()
        .prefix("containers-")
        .tempdir_in(target)
        .unwrap();
    let release = work.path().join("release");
    fs::create_dir(&release).unwrap();
    let rtkd = rtk_testkit::bin_path("rtkd", "rtkd");
    let bytes = fs::read(&rtkd).unwrap();
    let digest = rtk_crypto::sha256(&bytes);
    fs::copy(&rtkd, release.join("rtkd")).unwrap();
    fs::copy(rtk_testkit::bin_path("rtk-cli", "rtk"), release.join("rtk")).unwrap();
    let desk_home = rtk_testkit::private_tempdir().unwrap();
    let desk = release_records::Desk::open(desk_home.path()).unwrap();
    let record = desk.conformance(BuildConformance {
        sha256: digest,
        constructions: [LINUX_CONTAINER.to_owned()].into(),
        cell_init: None,
        proof: [0; 32],
        issued_at: rtk_env::SystemClock.now(),
    });
    for (name, bytes) in [
        (
            "release-trust.rce",
            rtk_codec::to_vec(&desk.trust().unwrap()),
        ),
        (
            "release.rce",
            rtk_codec::to_vec(&desk.release(1, &bytes, None, None).unwrap()),
        ),
        ("conformance.rce", rtk_codec::to_vec(&record.unwrap())),
    ] {
        fs::write(release.join(name), bytes.unwrap()).unwrap();
    }
    let unique = format!(
        "rtk-proof-{:08x}",
        rand_core::RngCore::next_u32(&mut rand_core::OsRng)
    );
    let mut deployment = Deployment {
        image: format!("localhost/{unique}"),
        project: unique,
        runtime: runtime.clone(),
        more: Vec::new(),
        agents: None,
        phone: work.path().join("phone"),
    };
    let containerfile =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/container/Containerfile");
    must(
        Command::new(&runtime)
            .args(["build", "--tag", &deployment.image, "--file"])
            .arg(&containerfile)
            .arg(&release),
    );
    // Whoever gets the image gets no seed with it.
    let listing = must(Command::new(&runtime).args([
        "run",
        "--rm",
        "--user",
        "0",
        "--entrypoint",
        "/usr/bin/find",
        &deployment.image,
        "/etc/ratatoskr",
        "/run",
    ]));
    assert!(
        !listing.contains("credentials") && !listing.contains("rtk-seeds"),
        "{listing}"
    );

    deployment.up();
    separated(&deployment);
    // The operator's own programs, in the endpoint's container, see neither process nor keys.
    let keys = ["exec", "-T", "--user", "operator", "endpoint", "ls", "-A"];
    let seen = deployment
        .compose()
        .args(keys)
        .arg("/var/lib/rtk-custodian-endpoint")
        .output()
        .unwrap();
    assert!(!seen.status.success() || seen.stdout.is_empty(), "{seen:?}");

    // The endpoint's container sees the volume with the keys, and then the custodian's processes.
    for (name, change, reason) in [
        (
            "keys.yaml",
            "services:\n  endpoint:\n    volumes:\n      - custody:/mnt/keys:ro\n",
            "has the volume with the custodian's keys",
        ),
        (
            "processes.yaml",
            "services:\n  endpoint:\n    pid: service:custodian\n",
            "shares its processes with this one",
        ),
    ] {
        let file = work.path().join(name);
        fs::write(&file, change).unwrap();
        deployment.down(&[]);
        deployment.more = vec![file];
        deployment.up();
        deployment.stays_sc3(reason);
    }
    // As shipped it has the same identity and the same keys as before, and the class back.
    deployment.down(&[]);
    deployment.more.clear();
    deployment.up();
    separated(&deployment);
    // Nobody inside sees who else has the keys, so the proof asks the runtime.
    let holders = must(Command::new(&runtime).args([
        "ps",
        "--all",
        "--filter",
        &format!("volume={}_custody", deployment.project),
        "--format",
        "{{.Names}}",
    ]));
    let holders: Vec<_> = holders.split_whitespace().collect();
    assert!(
        !holders.is_empty()
            && holders
                .iter()
                .all(|name| name.contains("custodian") || name.contains("volumes")),
        "{holders:?}"
    );
    agent_in_a_container_of_its_own(&mut deployment, work.path());

    fs::write(
        target.join(format!("containers-proof-{runtime}.json")),
        serde_json::to_vec_pretty(&json!({
            "construction": LINUX_CONTAINER,
            "build": data_encoding::HEXLOWER.encode(&digest),
            "passed": true,
            "arrangement": "packaging/container/compose.yaml",
            "containers_with_the_keys": holders,
            "agent_in_its_own_container": "X2",
            "agent_used_a_secret": true,
            "runtime": must(Command::new(&runtime).arg("--version")).trim(),
        }))
        .unwrap(),
    )
    .unwrap();
}
