//! Prepare, upgrade and remove an offline image with the real installer, as root of an
//! unprivileged user namespace that has a range of subordinate users, so that the service
//! accounts are distinct users of it. Services do not run here: `rtk-e2e`'s `system_install`
//! proves them in a guest.
use rtk_crypto::{KeyClass, SigningKey};
use rtk_env::Clock;
use rtk_proto::Signed;
use rtk_sdk::installation::{BuildConformance, DistributionArtifact};
use rtk_types::{DurationMs, HasOutcome, Outcome};
use rtkd_core::service::{CONSTRUCTION, SystemInstaller, uninstall};
use std::{os::unix::fs::MetadataExt, path::Path, process::Command};

pub fn dispatch(args: &[String]) -> bool {
    if args
        .first()
        .is_none_or(|arg| arg != "installation-namespace")
    {
        return false;
    }
    use nix::mount::{MsFlags, mount};
    assert!(nix::unistd::geteuid().is_root());
    let root = Path::new(&args[1]);
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .unwrap();
    mount(
        Some("tmpfs"),
        root,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("mode=0755,size=32m"),
    )
    .unwrap();
    std::fs::create_dir(root.join("usr")).unwrap();
    mount(
        Some("/usr"),
        &root.join("usr"),
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .unwrap();
    // systemd-tmpfiles refuses to work without it.
    std::fs::create_dir(root.join("proc")).unwrap();
    mount(
        Some("/proc"),
        &root.join("proc"),
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .unwrap();
    for name in ["bin", "sbin", "lib", "lib64"] {
        let source = Path::new("/").join(name);
        if source.exists() {
            std::os::unix::fs::symlink(format!("usr/{name}"), root.join(name)).unwrap();
        }
    }
    for name in ["tmp", "image", "dev"] {
        std::fs::create_dir(root.join(name)).unwrap();
    }
    // The tools' discarded output opens /dev/null; a regular namespace-local sink is sufficient.
    std::fs::File::create(root.join("dev/null")).unwrap();
    nix::unistd::chroot(root).unwrap();
    std::env::set_current_dir("/").unwrap();
    image();
    true
}

/// `name` in `/release`, with a release signer's records for its exact bytes.
fn signed(key: &SigningKey, name: &str) -> SystemInstaller {
    let directory = Path::new("/release");
    std::fs::create_dir_all(directory).unwrap();
    let executable = directory.join(name);
    std::fs::write(&executable, name).unwrap();
    let digest = rtk_crypto::sha256(name.as_bytes());
    let now = rtk_env::SystemClock.now();
    let distribution = directory.join(format!("{name}.distribution"));
    let conformance = directory.join(format!("{name}.conformance"));
    std::fs::write(
        &distribution,
        rtk_codec::to_vec(
            &Signed::sign(
                DistributionArtifact {
                    executable: "rtkd".into(),
                    sha256: digest,
                    not_before: now,
                    expires: now.saturating_add(DurationMs::from_hours(1)),
                },
                key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &conformance,
        rtk_codec::to_vec(
            &Signed::sign(
                BuildConformance {
                    sha256: digest,
                    constructions: [CONSTRUCTION.to_owned()].into(),
                    proof: [1; 32],
                    issued_at: now,
                },
                key,
            )
            .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    SystemInstaller {
        root: "/image".into(),
        operator: Some("owner".into()),
        executable,
        distribution,
        conformance: Some(conformance),
        release_signers: vec![key.verifying_key()],
        bridges: Default::default(),
        networks: Default::default(),
        brokers: Default::default(),
    }
}

fn image() {
    let image = Path::new("/image");
    let at = |path: &str| image.join(path);
    std::fs::create_dir(at("etc")).unwrap();
    std::fs::write(
        at("etc/passwd"),
        "root:x:0:0::/:/usr/bin/bash\nowner:x:1000:1000::/:/usr/bin/bash\n",
    )
    .unwrap();
    std::fs::write(at("etc/group"), "owner:x:1000:\n").unwrap();
    let refused = |result: rtkd_core::Result<()>, outcome: Outcome| {
        assert_eq!(result.unwrap_err().outcome(), outcome);
    };
    let key = SigningKey::generate(&mut rand_core::OsRng, KeyClass::ReleaseSigner);
    let other = SigningKey::generate(&mut rand_core::OsRng, KeyClass::ReleaseSigner);
    let first = signed(&key, "first");

    // Refused with nothing changed: an unpinned signer, records of other bytes, no pins, no
    // operator, an unknown one, and a service identity or root as the operator.
    let mut unpinned = first.clone();
    unpinned.release_signers = vec![other.verifying_key()];
    refused(unpinned.apply(), Outcome::SignatureInvalid);
    let mut mismatched = first.clone();
    mismatched.conformance = signed(&key, "second").conformance;
    refused(mismatched.apply(), Outcome::SignatureInvalid);
    let mut unsigned = first.clone();
    unsigned.release_signers.clear();
    refused(unsigned.apply(), Outcome::Malformed);
    for (operator, outcome) in [
        (None, Outcome::Malformed),
        (Some("nobody-here"), Outcome::NotFound),
        (Some("rtk-custodian"), Outcome::PolicyDenied),
        (Some("root"), Outcome::PolicyDenied),
    ] {
        let mut installer = first.clone();
        installer.operator = operator.map(str::to_owned);
        refused(installer.apply(), outcome);
    }
    assert_eq!(std::fs::read_dir(image).unwrap().count(), 1);
    // An account of that name that the installer did not make is never adopted.
    let accounts = std::fs::read(at("etc/passwd")).unwrap();
    std::fs::write(
        at("etc/passwd"),
        "owner:x:1000:1000::/:/usr/bin/bash\nrtk-custodian:x:7:7::/:/usr/bin/bash\n",
    )
    .unwrap();
    refused(first.apply(), Outcome::PolicyDenied);
    std::fs::write(at("etc/passwd"), accounts).unwrap();

    first.apply().unwrap();
    let owner = |path: &str| {
        let metadata = std::fs::symlink_metadata(at(path)).unwrap();
        (metadata.uid(), metadata.mode() & 0o7777)
    };
    let passwd = std::fs::read_to_string(at("etc/passwd")).unwrap();
    let uid = |user: &str| -> u32 {
        let line = passwd.lines().find(|line| line.starts_with(user)).unwrap();
        line.split(':').nth(2).unwrap().parse().unwrap()
    };
    assert_ne!(uid("rtk-custodian:"), uid("rtk-endpoint:"));
    assert_eq!(
        owner("var/lib/rtk-custodian"),
        (uid("rtk-custodian:"), 0o700)
    );
    assert_eq!(owner("opt/ratatoskr/rtkd"), (0, 0o755));
    assert_eq!(owner("etc/ratatoskr/install.json"), (0, 0o644));
    assert_eq!(owner("etc/ratatoskr/credentials"), (0, 0o700));
    assert_eq!(owner("etc/ratatoskr/credentials/endpoint.link"), (0, 0o600));
    assert_eq!(
        owner("etc/ratatoskr/operator/endpoint.authorization"),
        (1000, 0o600)
    );
    assert!(
        at("etc/systemd/system/multi-user.target.wants/rtkd-custodian.service")
            .symlink_metadata()
            .is_ok()
    );

    // An upgrade replaces the executable and keeps the seeds, needs the pinned signer, keeps
    // the pins, and never overwrites an edit.
    let seed = std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap();
    let mut second = signed(&key, "second");
    second.release_signers.clear();
    second.operator = None;
    second.apply().unwrap();
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"second");
    assert!(!at("opt/ratatoskr/rtkd.previous").exists());
    assert_eq!(
        std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap(),
        seed
    );
    let mut foreign = signed(&other, "third");
    foreign.release_signers.clear();
    refused(foreign.apply(), Outcome::SignatureInvalid);
    foreign.release_signers = vec![other.verifying_key()];
    refused(foreign.apply(), Outcome::PolicyDenied);
    let unit = at("etc/systemd/system/rtkd-run.service");
    let text = std::fs::read(&unit).unwrap();
    std::fs::write(&unit, "edited").unwrap();
    refused(second.apply(), Outcome::PolicyDenied);
    refused(uninstall(image), Outcome::PolicyDenied);
    assert_eq!(std::fs::read(&unit).unwrap(), b"edited");
    std::fs::write(&unit, text).unwrap();
    // A record this build is not covered by goes with the build it covered.
    second.conformance = None;
    second.apply().unwrap();
    assert!(!at("etc/ratatoskr/conformance.rce").exists());

    uninstall(image).unwrap();
    for path in [
        "opt/ratatoskr",
        "etc/ratatoskr",
        "var/lib/rtk-custodian",
        "etc/systemd/system/rtkd-run.service",
        "etc/systemd/system/multi-user.target.wants/rtkd-run.service",
    ] {
        assert!(at(path).symlink_metadata().is_err(), "{path} is left");
    }
    let passwd = std::fs::read_to_string(at("etc/passwd")).unwrap();
    assert!(
        !passwd.contains("rtk-") && passwd.contains("owner:"),
        "{passwd}"
    );
    refused(uninstall(image), Outcome::NotFound);
}

/// `program` as root of a user namespace that has a range of subordinate users, or `None` where
/// this user has no such range.
pub fn namespace_root(program: &Path) -> Option<Command> {
    let command = |program: &Path| {
        let mut command = Command::new("/usr/bin/unshare");
        command
            .args(["--user", "--map-root-user", "--map-auto", "--mount"])
            .arg(program);
        command
    };
    command(Path::new("/usr/bin/true"))
        .output()
        .is_ok_and(|probe| probe.status.success())
        .then(|| command(program))
}

pub fn run() {
    let Some(mut installer) = namespace_root(&std::env::current_exe().unwrap()) else {
        println!(
            "installer image test skipped: no unprivileged user namespace with subordinate users"
        );
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let output = installer
        .arg("installation-namespace")
        .arg(root.path())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "installer namespace test: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
