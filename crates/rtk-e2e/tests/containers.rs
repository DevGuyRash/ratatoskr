//! What separate containers earn, proved with the shipped image and the shipped programs (PRD §17.5
//! "Containers", §25 F2): the custodian is apart from the endpoint while it has its own account,
//! processes and volume, and SC-2 ends when the endpoint's container can see its processes or keys. An
//! agent that a message wakes in a container of its own is confined (X2), and nothing is started in one
//! that has a network or the volume with the keys.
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

use installed_service::{Operator, eventually, must, refused, result};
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
    fn admit(&self, _: bool, _: &str, _: &str) -> Result<String, String> {
        Err("no device is linked here".into())
    }
    fn program(&self, name: &str) -> PathBuf {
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
    fn wake(&self, deployment: &Deployment, space: &Value, woken: &Self, text: &str) {
        let mut key = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
        let message = json!({
            "space": space, "thread": null, "text": text,
            "idempotency_key": rtk_types::RequestId::from_bytes(key),
            "reply_to": null, "quote": null, "wake": "normal",
            "wake_targets": [woken.principal()], "retention": null, "burn": null,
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
echo ran >> runs
"#;

fn agent_in_a_container_of_its_own(deployment: &mut Deployment, work: &Path) {
    // The operator's own image: the shipped one, the agent's program, and what a wake starts.
    let context = work.join("agents");
    fs::create_dir(&context).unwrap();
    fs::write(context.join("agent.sh"), AGENT).unwrap();
    let (alice, bob) = (Minted::new(deployment), Minted::new(deployment));
    fs::write(
        context.join("agents.toml"),
        format!(
            "[agents.\"{}\"]\ncommand = [\"/usr/local/bin/agent.sh\"]\nworkspace = \"/workspace\"\n",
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
    let configured = json!({
        "toml": format!(
            "{}\n[consent]\ninitial_direct_introductions = true\n\n[agents.\"{}\"]\nwake_tier = \"D\"\nwake = \"normal\"\n",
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
    let shown = |deployment: &Deployment| {
        let status = result(deployment.endpoint(&["adapter", "status"]));
        status["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|view| view["principal"] == bob.principal())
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
            space = eventually("the two agents can talk", || {
                let opened = alice.ask(deployment, &["dm", bob.principal()]);
                (opened["reply"]["status"] == "completed")
                    .then(|| opened["reply"]["result"]["space"].clone())
                    .ok_or_else(|| opened.to_string())
            });
            alice.wake(deployment, &space, &bob, "please deploy");
        }
        eventually("the container is refused", || {
            let view = shown(deployment);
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
        let view = shown(deployment);
        (view["activation"]["last"]["detail"] == "completed")
            .then(|| view.clone())
            .ok_or_else(|| view.to_string())
    });
    assert_eq!(view["enforcement"], "X2", "{view}");
    assert_eq!(view["custodian"], "SC-2", "{view}");
    let read = |name: &str| {
        must(
            deployment
                .compose()
                .args(["exec", "-T", "--user", "operator", "agent", "cat"])
                .arg(format!("/workspace/{name}")),
        )
    };
    assert_eq!(read("runs").lines().count(), 1);
    assert_eq!(read("account").trim(), "1000");
    assert!(read("briefing").contains("  | please deploy\n"));
    assert_ne!(read("network").trim(), "0");
    assert_ne!(read("records").trim(), "0");
    assert_eq!(read("routes").lines().count(), 1, "only the heading");
    let classes = result(serde_json::from_str(&read("status")).unwrap())["classes"].clone();
    assert_eq!(classes["custodian"], "SC-2", "{classes}");
    refused(
        &serde_json::from_str(&read("config")).unwrap(),
        "policy-denied",
    );
    let left = read("left");
    let gone = deployment
        .compose()
        .args(["exec", "-T", "agent", "ls"])
        .arg(format!("/proc/{}/stat", left.trim()))
        .status()
        .unwrap();
    assert!(!gone.success(), "a process of the agent outlived its run");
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
        .arg("/var/lib/rtk-custodian")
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
            "runtime": must(Command::new(&runtime).arg("--version")).trim(),
        }))
        .unwrap(),
    )
    .unwrap();
}
