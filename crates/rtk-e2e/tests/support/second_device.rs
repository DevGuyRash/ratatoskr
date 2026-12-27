//! A person's second device, linked with the shipped commands (PRD §12.9, §20.1). It runs on what
//! the kernel shows it as another machine: a mount namespace of its own with another machine
//! identity and boot identity, which is all `rtkd` can tell two machines apart by.
#![allow(dead_code)]
#[path = "recovery_client.rs"]
pub mod recovery_client;
use rtk_crypto::{FileKeyStore, KeyStore, MachineId, MachineKey, SigningKey, Unlock};
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};

const WORKING: &str = "daemon-working-controller";
const RECOVERY: &str = "daemon-recovery-controller";

/// The key store of the state directory `state`, on the machine `machine` names.
fn store(state: &Path, machine: &MachineId) -> Arc<FileKeyStore> {
    let directory = state.join("endpoint");
    let key = MachineKey::load_or_create(&directory.join("machine.key")).unwrap();
    Arc::new(
        FileKeyStore::open(
            &directory.join("keys.rce"),
            Unlock::MachineKey(&key),
            machine,
        )
        .unwrap(),
    )
}

/// The device key of the stopped daemon in `state`, for playing forged ceremony inputs.
pub fn device_key(state: &Path) -> SigningKey {
    store(state, &MachineId::detect().unwrap())
        .signing_key("rtk-sdk.device")
        .unwrap()
        .unwrap()
}

/// The deployment's release signer, which signs release templates and withdrawals of broken
/// mechanisms (§23.4), in the stopped daemon's `state`.
pub fn release_signer(state: &Path) -> SigningKey {
    store(state, &MachineId::detect().unwrap())
        .signing_key("daemon-release-signer")
        .unwrap()
        .unwrap()
}

/// A second device on its own machine.
pub struct SecondDevice {
    pub state: PathBuf,
    machine: PathBuf,
    boot: PathBuf,
    /// The account it runs under; the caller's own when it is not root.
    user: Option<u32>,
    /// What starts each of its programs, as one that moves their clock.
    under: Vec<std::ffi::OsString>,
    /// The recovery code it showed when it was linked.
    code: std::sync::OnceLock<String>,
}

impl SecondDevice {
    /// The machine whose device keeps its keys in `state`; its identity is kept beside that.
    pub fn new(state: &Path, user: Option<u32>) -> Self {
        std::fs::create_dir_all(state).unwrap();
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let beside = |suffix: &str, value: String| {
            let mut path = state.as_os_str().to_owned();
            path.push(suffix);
            let path = PathBuf::from(path);
            if !path.exists() {
                std::fs::write(&path, value).unwrap();
            }
            path
        };
        let mut random = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut random);
        let hex = data_encoding::HEXLOWER.encode(&random);
        Self {
            machine: beside(".machine-id", format!("{}\n", &hex[..32])),
            boot: beside(".boot-id", format!("{}\n", &hex[32..])),
            state: state.to_owned(),
            user,
            under: Vec::new(),
            code: Default::default(),
        }
    }

    /// The recovery code its person wrote down.
    pub fn code(&self) -> &str {
        self.code.get().expect("linking the device showed the code")
    }

    /// The same machine, with every program started by `starter`.
    pub fn under(mut self, starter: Vec<std::ffi::OsString>) -> Self {
        self.under = starter;
        self
    }

    fn identity(&self) -> MachineId {
        let id = std::fs::read_to_string(&self.machine).unwrap();
        MachineId::from_bytes(id.trim().as_bytes().to_vec())
    }

    /// `rtkd ARGUMENTS` on this machine. It sees no other difference.
    pub fn command(&self, rtkd: &Path, arguments: &[&str]) -> Command {
        let mut command = Command::new("/usr/bin/unshare");
        command.env_clear().env("PATH", "/usr/bin");
        if self.user.is_none() {
            command.args(["--user", "--map-root-user"]);
        }
        // `mount` may be set-user-ID to an owner this namespace does not map.
        command
            .args([
                "--mount",
                "/usr/bin/sh",
                "-c",
                "/usr/bin/setpriv --no-new-privs /usr/bin/mount --bind \"$1\" /etc/machine-id && /usr/bin/setpriv --no-new-privs /usr/bin/mount --bind \"$2\" /proc/sys/kernel/random/boot_id && shift 2 && exec \"$@\"",
                "second-device",
            ])
            .arg(&self.machine)
            .arg(&self.boot);
        if let Some(user) = self.user {
            command
                .arg("/usr/bin/setpriv")
                .arg(format!("--reuid={user}"))
                .arg(format!("--regid={user}"))
                .arg("--clear-groups");
        }
        command.args(&self.under).arg(rtkd).args(arguments);
        command
    }

    /// One step of `rtkd device` that reads `input` and prints one JSON line.
    pub fn step(&self, rtkd: &Path, step: &str, input: &str) -> serde_json::Value {
        self.run(rtkd, ["device", step], input)
    }

    /// The same for any command that keeps its state here.
    pub fn run(&self, rtkd: &Path, [group, step]: [&str; 2], input: &str) -> serde_json::Value {
        let mut child = self
            .command(
                rtkd,
                &[group, step, "--state-dir", self.state.to_str().unwrap()],
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{input}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "rtkd {group} {step}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Show `input` to the person and give back what the device prints once they typed the code.
    pub fn confirm(&self, rtkd: &Path, step: &str, input: &str) -> (serde_json::Value, String) {
        use std::io::BufRead;
        let mut child = self
            .command(
                rtkd,
                &["device", step, "--state-dir", self.state.to_str().unwrap()],
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "{input}").unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let Some(Ok(shown)) = lines.next() else {
            let output = child.wait_with_output().unwrap();
            panic!(
                "rtkd device {step}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        let shown: serde_json::Value = serde_json::from_str(&shown).unwrap();
        writeln!(stdin, "CONFIRM {}", shown["code"].as_str().unwrap()).unwrap();
        let answer = lines.next().unwrap().unwrap();
        assert!(child.wait().unwrap().success());
        (shown, answer)
    }

    /// Signing keys a test plays forged ceremony inputs with, read while no process of the device
    /// runs: its device key, and the two controller keys made on it.
    pub fn keys(&self) -> [SigningKey; 3] {
        let store = store(&self.state, &self.identity());
        ["rtk-sdk.device", WORKING, RECOVERY].map(|name| store.signing_key(name).unwrap().unwrap())
    }

    /// Take the second controller key away from the device, or give it back.
    pub fn hold_recovery(&self, key: Option<&SigningKey>) {
        let store = store(&self.state, &self.identity());
        match key {
            Some(key) => store.put_signing_key(RECOVERY, key).unwrap(),
            None => assert!(store.remove(RECOVERY).unwrap()),
        }
    }

    /// The device answers the daemon's invitation: the `rtk` arguments that admit it.
    pub fn join(&self, rtkd: &Path, invitation: &serde_json::Value) -> [String; 5] {
        let input = invitation["handover"].as_str().unwrap();
        let answer = if rtkd_core::second_device::invitation(input)
            .unwrap()
            .statement
            .installed
        {
            let mut client = recovery_client::Client::start(self.command(
                rtkd,
                &[
                    "device",
                    "join",
                    "--state-dir",
                    self.state.to_str().unwrap(),
                ],
            ));
            client.say(input);
            let (sheet, answer) = client.writes_down();
            let _ = self.code.set(sheet["code"].as_str().unwrap().to_owned());
            answer
        } else {
            self.step(rtkd, "join", input)
        };
        let text = |field: &str| answer[field].as_str().unwrap().to_owned();
        [
            "enroll".into(),
            "--admit-device".into(),
            text("handover"),
            "--code".into(),
            text("code"),
        ]
    }

    /// The daemon admitted the device and gave the controllers over: the device takes that in.
    pub fn finish(&self, rtkd: &Path, admitted: &serde_json::Value) {
        assert!(
            admitted["note"].as_str().unwrap().contains("destroyed"),
            "{admitted}"
        );
        let finished = self.step(rtkd, "finish", admitted["handover"].as_str().unwrap());
        assert_eq!(finished["controllers"].as_array().unwrap().len(), 2);
        assert_eq!(finished["other_controllers"], serde_json::json!([]));
        if let Some(code) = finished["recovery"]["code"].as_str() {
            let _ = self.code.set(code.to_owned());
        }
    }
}
