//! What separate containers earn, proved with the shipped image and the shipped programs (PRD §17.5
//! "Containers", §25 F2): the custodian is apart from the endpoint while it has its own account,
//! processes and volume, and SC-2 ends when the endpoint's container can see its processes or keys.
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

use installed_service::{Operator, eventually, must};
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
        let _ = Command::new(&self.runtime)
            .args(["image", "rm", &self.image])
            .status();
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

    fs::write(
        target.join(format!("containers-proof-{runtime}.json")),
        serde_json::to_vec_pretty(&json!({
            "construction": LINUX_CONTAINER,
            "build": data_encoding::HEXLOWER.encode(&digest),
            "passed": true,
            "runtime": must(Command::new(&runtime).arg("--version")).trim(),
        }))
        .unwrap(),
    )
    .unwrap();
}
