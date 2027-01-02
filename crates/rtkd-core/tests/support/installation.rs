//! Prepare, upgrade and remove an offline image with the real installer, as root of an
//! unprivileged user namespace that has a range of subordinate users, so that the service
//! accounts are distinct users of it. Services do not run here: `rtk-e2e`'s `system_install`
//! proves them in a guest.
#[path = "../../../rtk-e2e/examples/release-records.rs"]
#[allow(dead_code)]
mod release_records;
use release_records::Desk;
use rtk_env::Clock;
use rtk_sdk::installation::BuildConformance;
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::service::{CONSTRUCTION, Service, SystemInstaller, remove_services, uninstall};
use std::{
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
};

pub fn dispatch(args: &[String]) -> bool {
    if args.first().is_some_and(|arg| arg == "installation-apply") {
        named(&args[1]).apply().unwrap();
        return true;
    }
    if args.first().is_some_and(|arg| arg == "installation-remove") {
        let service = Service::parse(&args[1]).unwrap();
        remove_services(Path::new("/image"), &[service].into()).unwrap();
        return true;
    }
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
    std::fs::set_permissions(
        root.join("dev/null"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    nix::unistd::chroot(root).unwrap();
    std::env::set_current_dir("/").unwrap();
    image();
    container_image();
    true
}

const RELEASE: &str = "/release";

/// The installer's input for the release `name`, whose files are in `/release`.
fn named(name: &str) -> SystemInstaller {
    let at = |suffix: &str| Path::new(RELEASE).join(format!("{name}{suffix}"));
    SystemInstaller {
        root: "/image".into(),
        container: false,
        operator: Some("owner".into()),
        person: None,
        executable: Some(at("")),
        release: Some(at(".release")),
        conformance: Some(at(".conformance")),
        cell_init: None,
        agent_image: None,
        gateway: None,
        release_trust: Some(Path::new(RELEASE).join("release-trust.rce")),
        bridges: Default::default(),
        networks: Default::default(),
        brokers: Default::default(),
        remote_custodians: Default::default(),
        kt_trust: Default::default(),
        partner_orgs: Default::default(),
        backup_keys: Default::default(),
    }
}

/// Release `name` as `version`: its bytes are its name.
fn released(desk: &Desk, name: &str, version: u64, from: Option<u64>) -> SystemInstaller {
    let put = |suffix: &str, bytes: Vec<u8>| {
        std::fs::write(Path::new(RELEASE).join(format!("{name}{suffix}")), bytes).unwrap();
    };
    put("", name.into());
    let record = desk.release(version, name.as_bytes(), from, None).unwrap();
    put(".release", rtk_codec::to_vec(&record).unwrap());
    let conformance = desk
        .conformance(BuildConformance {
            sha256: rtk_crypto::sha256(name.as_bytes()),
            constructions: [CONSTRUCTION.to_owned()].into(),
            cell_init: None,
            proof: [1; 32],
            issued_at: rtk_env::SystemClock.now(),
        })
        .unwrap();
    put(".conformance", rtk_codec::to_vec(&conformance).unwrap());
    named(name)
}

/// §17.5 "Containers": an image holds the programs, the accounts and the records, and no seed and no
/// unit. The next image is made from it, and only as an image.
fn container_image() {
    let image = Path::new("/container");
    let at = |path: &str| image.join(path);
    std::fs::create_dir_all(at("etc")).unwrap();
    let desk = Desk::open(Path::new("/container-desk")).unwrap();
    let trust = rtk_codec::to_vec(&desk.trust().unwrap()).unwrap();
    std::fs::write(Path::new(RELEASE).join("release-trust.rce"), trust).unwrap();
    let made = |name: &str, version, construction: &str| {
        let mut installer = released(&desk, name, version, None);
        let record = desk
            .conformance(BuildConformance {
                sha256: rtk_crypto::sha256(name.as_bytes()),
                constructions: [construction.to_owned()].into(),
                cell_init: None,
                proof: [1; 32],
                issued_at: rtk_env::SystemClock.now(),
            })
            .unwrap();
        let path = installer.conformance.as_ref().unwrap();
        std::fs::write(path, rtk_codec::to_vec(&record).unwrap()).unwrap();
        installer.root = image.to_owned();
        installer.container = true;
        installer
    };
    let own = rtk_labels::platform::LINUX_CONTAINER;
    let first = made("contained-one", 1, own);
    let outcome = |result: rtkd_core::Result<()>| result.unwrap_err().outcome();
    assert_eq!(outcome(first.apply()), Outcome::NotFound, "no base image");
    let accounts = "root:x:0:0::/:/usr/bin/bash\nowner:x:1000:1000::/:/usr/bin/bash\n";
    std::fs::write(at("etc/passwd"), accounts).unwrap();
    std::fs::write(at("etc/group"), "owner:x:1000:\n").unwrap();
    // A base that was once started has a name, which everybody with the image would share.
    std::fs::write(at("etc/machine-id"), "0123\n").unwrap();
    let mut live = first.clone();
    live.root = "/".into();
    assert_eq!(outcome(live.apply()), Outcome::Malformed);
    // What was proved of systemd's services says nothing about containers.
    let other = made("contained-one", 1, CONSTRUCTION);
    assert_eq!(outcome(other.apply()), Outcome::SignatureInvalid);

    made("contained-one", 1, own).apply().unwrap();
    let mut next = made("contained-two", 2, own);
    next.release_trust = None;
    next.apply().unwrap();
    let program = std::fs::read(at("opt/ratatoskr/rtkd")).unwrap();
    assert_eq!(program, b"contained-two");
    let accounts = std::fs::read_to_string(at("etc/passwd")).unwrap();
    for name in ["rtk-custodian-endpoint:", "rtk-endpoint:"] {
        assert!(accounts.lines().any(|line| line.starts_with(name)));
    }
    assert!(at("opt/ratatoskr/endpoint/conformance.rce").is_file());
    assert_eq!(
        std::fs::read(at("opt/ratatoskr/endpoint/rtkd")).unwrap(),
        program
    );
    for absent in [
        "etc/ratatoskr/credentials",
        "etc/ratatoskr/operator",
        "etc/systemd",
    ] {
        assert!(!at(absent).exists(), "{absent}");
    }
    let named = std::fs::read_link(at("etc/machine-id")).unwrap();
    assert_eq!(named, Path::new("/etc/ratatoskr/administered/machine-id"));
    next.container = false;
    assert_eq!(outcome(next.apply()), Outcome::PolicyDenied);
}

fn image() {
    let image = Path::new("/image");
    let at = |path: &str| image.join(path);
    std::fs::create_dir(at("etc")).unwrap();
    std::fs::write(
        at("etc/passwd"),
        "root:x:0:0::/:/usr/bin/bash\nowner:x:1000:1000::/:/usr/bin/bash\nsuccessor:x:1001:1000::/:/usr/bin/bash\n",
    )
    .unwrap();
    std::fs::write(at("etc/group"), "owner:x:1000:\n").unwrap();
    let refused = |result: rtkd_core::Result<()>, outcome: Outcome| {
        assert_eq!(result.unwrap_err().outcome(), outcome);
    };
    std::fs::create_dir(RELEASE).unwrap();
    let desk = Desk::open(Path::new("/desk")).unwrap();
    std::fs::write(
        Path::new(RELEASE).join("release-trust.rce"),
        rtk_codec::to_vec(&desk.trust().unwrap()).unwrap(),
    )
    .unwrap();
    let first = released(&desk, "first", 2, None);

    // Refused before the installation begins: records of other bytes, one signer of the two, no
    // trust, no operator, an unknown one, and a service identity or root as the operator.
    let mut mismatched = first.clone();
    mismatched.conformance = released(&desk, "second", 3, None).conformance;
    refused(mismatched.apply(), Outcome::SignatureInvalid);
    let one_signer = Path::new(RELEASE).join("one-signer");
    let signers = desk.signers().unwrap();
    std::fs::write(
        &one_signer,
        rtk_codec::to_vec(
            &desk
                .release(2, b"first", None, Some(&signers[..1]))
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut alone = first.clone();
    alone.release = Some(one_signer.clone());
    assert!(alone.apply().is_err(), "one signer of two is not a release");
    let mut unpinned = first.clone();
    unpinned.release_trust = None;
    refused(unpinned.apply(), Outcome::Malformed);
    for (operator, outcome) in [
        (None, Outcome::Malformed),
        (Some("nobody-here"), Outcome::NotFound),
        (Some("rtk-custodian-endpoint"), Outcome::PolicyDenied),
        (Some("root"), Outcome::PolicyDenied),
    ] {
        let mut installer = first.clone();
        installer.operator = operator.map(str::to_owned);
        refused(installer.apply(), outcome);
    }
    // A service is paired with a custodian on another machine once it stands, not before.
    let mut early = first.clone();
    early.remote_custodians = [(Service::Endpoint, PathBuf::new())].into();
    refused(early.apply(), Outcome::NotFound);
    assert!(!at("etc/ratatoskr").exists() && !at("opt").exists());
    // An account of that name that the installer did not make is never adopted.
    let accounts = std::fs::read(at("etc/passwd")).unwrap();
    std::fs::write(
        at("etc/passwd"),
        "owner:x:1000:1000::/:/usr/bin/bash\nrtk-custodian-endpoint:x:7:7::/:/usr/bin/bash\n",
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
    assert_ne!(uid("rtk-custodian-endpoint:"), uid("rtk-endpoint:"));
    assert_eq!(owner("var/lib/rtk-installer"), (0, 0o700));
    assert_eq!(owner("opt/ratatoskr/rtkd"), (0, 0o755));
    assert_eq!(owner("opt/ratatoskr/endpoint"), (0, 0o755));
    // The service runs a name of its own for the one installed program.
    let inode = |path: &str| std::fs::metadata(at(path)).unwrap().ino();
    assert_eq!(
        inode("opt/ratatoskr/endpoint/rtkd"),
        inode("opt/ratatoskr/rtkd")
    );
    assert_eq!(owner("opt/ratatoskr/endpoint/conformance.rce"), (0, 0o644));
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

    // Which custodian on another machine a service uses is kept like its other configuration, and
    // an upgrade that does not name it leaves it.
    let mut chosen = first.clone();
    chosen.remote_custodians = [(Service::Endpoint, PathBuf::new())].into();
    chosen.apply().unwrap();
    let kept = "etc/ratatoskr/remote-custodian-endpoint.rce";
    assert_eq!(owner(kept), (0, 0o644));
    first.apply().unwrap();
    assert_eq!(owner(kept), (0, 0o644));

    // Another account can hold a lock on whatever it can open, and that is nothing of the
    // installer's (finding 5).
    let mut holder = Command::new("/usr/bin/sh");
    holder
        .args([
            "-c",
            "for path in /image/etc /image/etc/ratatoskr /image/var/lib/rtk-installer; do (exec 9<\"$path\" && flock -x 9 && sleep 600) 2>/dev/null & done; echo held; wait",
        ])
        .uid(1000)
        .gid(1000)
        .process_group(0)
        .stdout(std::process::Stdio::piped());
    let mut holder = holder.spawn().unwrap();
    std::io::Read::read_exact(holder.stdout.as_mut().unwrap(), &mut [0; 5]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    first.apply().unwrap();
    nix::sys::signal::killpg(
        nix::unistd::Pid::from_raw(holder.id() as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();
    holder.wait().unwrap();

    // An upgrade replaces the executable and keeps the seeds, the trust and the operator.
    let seed = std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap();
    let mut second = released(&desk, "second", 3, None);
    second.release_trust = None;
    second.operator = None;
    second.apply().unwrap();
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"second");
    assert!(!at("opt/ratatoskr/rtkd.previous").exists());
    assert_eq!(
        std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap(),
        seed
    );
    let stranger = Desk::open(Path::new("/stranger")).unwrap();
    let mut foreign = released(&stranger, "third", 4, None);
    foreign.release_trust = None;
    assert!(foreign.apply().is_err(), "another shipper's release");
    let other_trust = Path::new(RELEASE).join("other-trust");
    std::fs::write(
        &other_trust,
        rtk_codec::to_vec(&stranger.trust().unwrap()).unwrap(),
    )
    .unwrap();
    foreign.release_trust = Some(other_trust);
    refused(foreign.apply(), Outcome::PolicyDenied);
    // An older release needs the signers' word that this installation may go back to it.
    let mut older = named("first");
    older.release_trust = None;
    assert!(older.apply().is_err(), "a downgrade nobody signed");
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"second");
    let mut back = released(&desk, "first", 2, Some(3));
    back.release_trust = None;
    back.apply().unwrap();
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"first");
    // Going back withdrew the version it left: the same release is refused, though its signers
    // log it again as the newest, and what follows needs a version of its own.
    let mut withdrawn = released(&desk, "second", 3, None);
    withdrawn.release_trust = None;
    refused(withdrawn.apply(), Outcome::PolicyDenied);
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"first");
    let mut second = released(&desk, "second", 4, None);
    second.release_trust = None;
    second.apply().unwrap();

    // What is left out stays: the build, and with it the record of what it earns.
    let mut kept = second.clone();
    (kept.executable, kept.release, kept.conformance) = (None, None, None);
    kept.operator = Some("successor".into());
    kept.apply().unwrap();
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"second");
    assert!(at("opt/ratatoskr/endpoint/conformance.rce").exists());
    assert_eq!(
        owner("etc/ratatoskr/operator/endpoint.authorization"),
        (1001, 0o600)
    );
    // A record this build is not covered by goes with the build it covered.
    let mut third = released(&desk, "third", 5, None);
    third.conformance = None;
    third.apply().unwrap();
    assert!(!at("opt/ratatoskr/endpoint/conformance.rce").exists());

    // An installed file that is missing is put back; one that was changed is the
    // administrator's, and nothing overwrites it.
    let unit = at("etc/systemd/system/rtkd-run.service");
    let text = std::fs::read(&unit).unwrap();
    std::fs::remove_file(&unit).unwrap();
    kept.apply().unwrap();
    assert_eq!(std::fs::read(&unit).unwrap(), text);
    std::fs::write(&unit, "edited").unwrap();
    refused(kept.apply(), Outcome::PolicyDenied);
    refused(uninstall(image), Outcome::PolicyDenied);
    assert_eq!(std::fs::read(&unit).unwrap(), b"edited");
    std::fs::write(&unit, text).unwrap();

    // Two runs of an upgrade cut off before they replaced anything, then the same upgrade: what
    // is on disk is still the version before both.
    let fourth = released(&desk, "fourth", 6, None);
    let failing = |release: &str, failpoints: &str| {
        let status = Command::new("/proc/self/exe")
            .args(["installation-apply", release])
            .env("RTK_FAILPOINTS", failpoints)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
    };
    for _ in 0..2 {
        failing("fourth", "install.receipt_written=crash");
        assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"third");
    }
    fourth.apply().unwrap();
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"fourth");

    // The log key was stolen (§7.8, §25 A2). Root alone moves the installation to no other trust,
    // and neither does one signer: a release whose signers changed the trust does, and keeps
    // everything else.
    let pinned = || std::fs::read(at("var/lib/rtk-installer/release-trust.rce")).unwrap();
    let before = pinned();
    let previous: rtk_kt::ReleaseTrust = rtk_codec::from_slice(&before).unwrap();
    let monitored = || {
        let bytes = std::fs::read(at("etc/ratatoskr/release-history-endpoint.rce")).unwrap();
        let history = rtk_codec::from_slice(&bytes).unwrap();
        rtk_kt::channel::MonitorChannel::System(std::sync::Arc::new(history))
            .resolve(&previous, Some(&previous))
            .unwrap()
    };
    desk.replace_log("release.ratatoskr.invalid/after-theft")
        .unwrap();
    let new_trust = rtk_codec::to_vec(&desk.trust().unwrap()).unwrap();
    assert_ne!(new_trust, before);
    let new_trust_file = Path::new(RELEASE).join("new-trust.rce");
    std::fs::write(&new_trust_file, &new_trust).unwrap();
    let mut named_alone = kept.clone();
    named_alone.release_trust = Some(new_trust_file);
    refused(named_alone.apply(), Outcome::PolicyDenied);
    let fourth = released(&desk, "fourth", 6, None);
    let record = fourth.release.clone().unwrap();
    let whole = std::fs::read(&record).unwrap();
    let mut one_signer: rtkd_core::release::ReleaseRecord = rtk_codec::from_slice(&whole).unwrap();
    one_signer.trust_changes[0].signatures.truncate(1);
    std::fs::write(&record, rtk_codec::to_vec(&one_signer).unwrap()).unwrap();
    assert!(fourth.apply().is_err());
    assert_eq!(pinned(), before);
    assert_eq!(monitored(), previous);
    std::fs::write(&record, whole).unwrap();
    fourth.apply().unwrap();
    assert_eq!(pinned(), new_trust);
    assert_eq!(monitored(), desk.trust().unwrap());
    assert_eq!(std::fs::read(at("opt/ratatoskr/rtkd")).unwrap(), b"fourth");
    assert_eq!(
        std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap(),
        seed
    );
    named_alone.apply().unwrap();

    // A separate release line, with its own version floor and trust.
    let gateway = Desk::open(Path::new("/gateway-desk")).unwrap();
    let trust = Path::new(RELEASE).join("gateway-trust");
    std::fs::write(
        &trust,
        rtk_codec::to_vec(&gateway.trust().unwrap()).unwrap(),
    )
    .unwrap();
    let mut add = kept.clone();
    let mut build = released(&gateway, "gateway-one", 1, None);
    add.gateway = Some(rtkd_core::service::GatewayRelease {
        executable: build.executable.take().unwrap(),
        release: build.release.take().unwrap(),
        trust: Some(trust),
    });
    std::fs::write(Path::new(RELEASE).join("gateway-one"), b"wrong").unwrap();
    assert!(add.apply().is_err());
    assert!(!at("opt/ratatoskr/rtk-gateway").exists());
    std::fs::write(Path::new(RELEASE).join("gateway-one"), b"gateway-one").unwrap();
    add.apply().unwrap();
    let accounts = std::fs::read_to_string(at("etc/passwd")).unwrap();
    let id = |name: &str| {
        accounts
            .lines()
            .find(|line| line.starts_with(name))
            .unwrap()
            .split(':')
            .nth(2)
            .unwrap()
            .parse::<u32>()
            .unwrap()
    };
    assert_ne!(id("rtk-gateway:"), id("rtk-custodian-gateway:"));
    assert_ne!(id("rtk-custodian-endpoint:"), id("rtk-custodian-gateway:"));
    assert_eq!(owner("etc/ratatoskr/credentials/gateway.link"), (0, 0o600));
    assert_eq!(owner("opt/ratatoskr/rtk-gateway"), (0, 0o755));
    let next = released(&gateway, "gateway-two", 2, None);
    let mut update = kept.clone();
    update.gateway = Some(rtkd_core::service::GatewayRelease {
        executable: next.executable.unwrap(),
        release: next.release.unwrap(),
        trust: None,
    });
    update.apply().unwrap();
    assert!(add.apply().is_err(), "gateway rollback");
    interrupted_upgrade(&desk, &kept, &failing);
    assert_eq!(
        std::fs::read(at("opt/ratatoskr/rtk-gateway")).unwrap(),
        b"gateway-two"
    );
    assert_eq!(owner("opt/ratatoskr/rtk-gateway"), (0, 0o755));

    swapped_configuration(&kept, &at("etc/ratatoskr/bridge-bridge-slack.toml"));
    one_service_removed(&kept, &failing);

    uninstall(image).unwrap();
    for path in [
        "opt/ratatoskr",
        "etc/ratatoskr",
        "var/lib/rtk-custodian-endpoint",
        "var/lib/rtk-gateway",
        "var/lib/rtk-custodian-gateway",
        "var/lib/rtk-installer",
        "etc/sysusers.d/ratatoskr-endpoint.conf",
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

/// The stores of a service hold keys and secrets nobody can make again. An upgrade is cut off, and
/// fails, at every point where it can be, and so is the way back: afterwards one version is whole,
/// with the stores that belong to it.
fn interrupted_upgrade(desk: &Desk, kept: &SystemInstaller, failing: &dyn Fn(&str, &str)) {
    let at = |path: &str| Path::new("/image").join(path);
    let stores = [
        "var/lib/rtk-endpoint/keys",
        "var/lib/rtk-custodian-endpoint/secrets",
        "var/lib/rtk-gateway/keys",
        "var/lib/rtk-custodian-gateway/secrets",
    ];
    let write = |text: &str| {
        for store in stores {
            std::fs::create_dir_all(at(store).parent().unwrap()).unwrap();
            std::fs::write(at(store), format!("{text} {store}")).unwrap();
        }
    };
    let hold = |text: &str, when: &str| {
        for store in stores {
            assert_eq!(
                std::fs::read_to_string(at(store)).unwrap(),
                format!("{text} {store}"),
                "{when}"
            );
        }
    };
    let installed = || std::fs::read_to_string(at("opt/ratatoskr/rtkd")).unwrap();
    let receipt = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(at("etc/ratatoskr/install.json")).unwrap()).unwrap()
    };
    let spare = || {
        ["state", "files", "undo.json"]
            .iter()
            .any(|name| at("var/lib/rtk-installer").join(name).exists())
            || ["", "endpoint/", "gateway/"]
                .iter()
                .any(|service| at(&format!("opt/ratatoskr/{service}rtkd.previous")).exists())
    };
    let runs = |service: &str| {
        std::fs::read_to_string(at(&format!("opt/ratatoskr/{service}/rtkd"))).unwrap()
    };
    let serve = |service: &str| {
        let attempt = receipt()["attempt"].as_str().unwrap().to_owned();
        std::fs::write(at(&format!("var/lib/rtk-{service}/served")), attempt).unwrap();
    };
    let mut version = 6;
    let mut next = || {
        version += 1;
        let name = format!("version-{version}");
        released(desk, &name, version, None);
        name
    };
    let all = [
        "install.going_back",
        "install.files_back",
        "install.store_removed",
        "install.stores_back",
        "install.old_receipt",
        "install.undo_given_up",
    ];
    // Each point of an upgrade, the points of settling it, and whether the new version may have
    // opened the stores by then. Until the way back is on disk there is nothing to settle; until
    // the receipt changed there is nothing to undo.
    let upgrade: [(&str, &[&str], bool); 7] = [
        ("install.files_saved", &[], false),
        ("install.stores_saved", &[], false),
        ("install.undo_written", &all[5..], false),
        ("install.receipt_written", &all, false),
        ("install.files_in_place", &all, false),
        ("install.complete", &all, true),
        ("install.started", &all, true),
    ];
    for (point, settling, opened) in upgrade {
        let before = installed();
        let whole = receipt();
        write("before");
        // An error: this run goes back by itself.
        failing(&next(), &format!("{point}=error"));
        assert_eq!(
            (installed(), receipt()),
            (before.clone(), whole.clone()),
            "{point}"
        );
        assert!(!spare(), "{point}");
        hold("before", point);

        // Cut off there, and cut off again at each point of the way back. A new version that
        // started without coming up has changed the stores by then.
        for again in std::iter::once(None).chain(settling.iter().map(Some)) {
            let when = format!("{point}, then {again:?}");
            failing(&next(), &format!("{point}=crash"));
            if opened {
                write("migrated");
            }
            // Asked for a third version, which it must not install over an unsettled second.
            if let Some(again) = again {
                failing(&next(), &format!("{again}=crash"));
            }
            kept.apply().unwrap();
            assert_eq!(installed(), before, "{when}");
            for service in ["endpoint", "gateway"] {
                assert_eq!(runs(service), before, "{service}: {when}");
            }
            assert!(!spare(), "{when}");
            hold("before", &when);
            assert_eq!(receipt()["progress"], "complete", "{when}");
        }
    }

    // An upgrade replaces even a missing service link. Its new bytes
    // must not block rollback, including a repeat after restoring files.
    let before = installed();
    let link = at("opt/ratatoskr/endpoint/rtkd");
    std::fs::remove_file(&link).unwrap();
    failing(&next(), "install.complete=crash");
    assert_ne!(runs("endpoint"), before);
    failing(&next(), "install.files_back=crash");
    kept.apply().unwrap();
    assert_eq!(installed(), before);
    assert_eq!(runs("endpoint"), before);
    assert!(!spare());

    // A failed lookup of the saved store is different from a completed
    // restore. An inaccessible copy still belongs to the undo record.
    write("original");
    failing(&next(), "install.complete=crash");
    write("migrated");
    let copy = at("var/lib/rtk-installer/state/endpoint");
    let parked = copy.with_extension("saved");
    std::fs::rename(&copy, &parked).unwrap();
    std::os::unix::fs::symlink(&copy, &copy).unwrap();
    assert!(kept.apply().is_err());
    assert!(at("var/lib/rtk-installer/undo.json").is_file());
    std::fs::remove_file(&copy).unwrap();
    std::fs::rename(&parked, &copy).unwrap();
    kept.apply().unwrap();
    hold("original", "store visible again");
    assert!(!spare());

    // A read failure is not evidence that the service never ran. Preserve the
    // used stores and the undo decision until both markers can be checked.
    let new = next();
    failing(&new, "install.started=crash");
    write("used");
    serve("endpoint");
    serve("gateway");
    let mark = at("var/lib/rtk-endpoint/served");
    let saved = mark.with_extension("saved");
    std::fs::rename(&mark, &saved).unwrap();
    std::fs::create_dir(&mark).unwrap();
    let whole = receipt();
    assert!(kept.apply().is_err());
    assert_eq!(receipt(), whole);
    assert!(spare());
    hold("used", "unreadable service marker");
    std::fs::remove_dir(&mark).unwrap();
    std::fs::rename(&saved, &mark).unwrap();
    kept.apply().unwrap();
    assert_eq!(installed(), new);
    hold("used", "readable again");
    assert!(!spare());

    // Every service of the new version served before the run was cut off: what they did stays done.
    for point in ["install.complete", "install.started"] {
        write("before");
        let new = next();
        failing(&new, &format!("{point}=crash"));
        write("used");
        serve("endpoint");
        serve("gateway");
        kept.apply().unwrap();
        assert_eq!(installed(), new, "{point}");
        hold("used", point);
        assert!(!spare(), "{point}");
    }

    // One served and the other did not. What the first did stays done; the other is at the version
    // before, with the stores it had there, and stays there until a run brings it along. The way
    // back can be cut off as well.
    for (serving, waiting) in [("endpoint", "gateway"), ("gateway", "endpoint")] {
        for again in std::iter::once(None).chain(all.iter().map(Some)) {
            let when = format!("{serving} served, then {again:?}");
            // `kept` names no build, so it installs the one that is there for every service.
            kept.apply().unwrap();
            let before = installed();
            write("before");
            let new = next();
            failing(&new, "install.started=crash");
            write("migrated");
            serve(serving);
            let attempt = receipt()["attempt"].clone();
            if let Some(again) = again {
                failing(&next(), &format!("{again}=crash"));
            }
            // This settles the upgrade and is refused before it installs anything itself.
            let mut refused = kept.clone();
            refused.executable = Some("/release/nothing-here".into());
            assert!(refused.apply().is_err(), "{when}");
            assert_eq!(installed(), new, "{when}");
            assert_eq!(runs(serving), new, "{when}");
            assert_eq!(runs(waiting), before, "{when}");
            assert!(!spare(), "{when}");
            for store in stores {
                let text = if store.contains(serving) {
                    "migrated"
                } else {
                    "before"
                };
                assert_eq!(
                    std::fs::read_to_string(at(store)).unwrap(),
                    format!("{text} {store}"),
                    "{when}"
                );
            }
            let settled = receipt();
            assert_eq!(settled["progress"], "complete", "{when}");
            // The one that serves is not asked to begin again.
            assert_eq!(settled["attempt"], attempt, "{when}");
            let digest = |text: &str| {
                let digest = rtk_crypto::sha256(text.as_bytes());
                digest.map(|byte| format!("{byte:02x}")).concat()
            };
            for (service, version) in [(serving, &new), (waiting, &before)] {
                let path = format!("/opt/ratatoskr/{service}/rtkd");
                assert_eq!(settled["files"][&path], digest(version), "{when}");
            }
        }
    }
    kept.apply().unwrap();
    assert_eq!(runs("endpoint"), installed());
    assert_eq!(runs("gateway"), installed());
    write("used");

    // And an upgrade nothing interrupts keeps them.
    let new = next();
    named(&new).apply().unwrap();
    assert_eq!(installed(), new);
    hold("used", "an upgrade");
    assert!(!spare());
}

/// One service goes, with its accounts, keys and files, also when its removal is cut off, and
/// nothing of another changes.
fn one_service_removed(kept: &SystemInstaller, failing: &dyn Fn(&str, &str)) {
    let image = Path::new("/image");
    let at = |path: &str| image.join(path);
    let receipt = || -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(at("etc/ratatoskr/install.json")).unwrap()).unwrap()
    };
    let gateway = Service::parse("gateway").unwrap();
    for (services, outcome) in [
        ([Service::Endpoint], Outcome::PolicyDenied),
        ([Service::parse("bridge-email").unwrap()], Outcome::NotFound),
    ] {
        let refused = remove_services(image, &services.into()).unwrap_err();
        assert_eq!(refused.outcome(), outcome);
    }
    // An edit of the administrator's is not deleted with the service.
    let unit = at("etc/systemd/system/rtkd-gateway.service");
    let text = std::fs::read(&unit).unwrap();
    std::fs::write(&unit, "edited").unwrap();
    let refused = remove_services(image, &[gateway].into()).unwrap_err();
    assert_eq!(refused.outcome(), Outcome::PolicyDenied);
    std::fs::write(&unit, text).unwrap();

    let before = receipt();
    let others: Vec<_> = before["files"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(path, _)| !path.contains("gateway"))
        .map(|(path, digest)| (path.clone(), digest.clone()))
        .collect();
    let keys = std::fs::read(at("var/lib/rtk-endpoint/keys")).unwrap();
    let link = std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap();
    for point in ["recorded", "stores_gone", "files_gone"] {
        let status = Command::new("/proc/self/exe")
            .args(["installation-remove", "gateway"])
            .env("RTK_FAILPOINTS", format!("remove.{point}=crash"))
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        // While it is recorded as going it is not installed any more for whoever asks.
        assert_eq!(receipt()["removing"][0], "gateway", "{point}");
        if point != "files_gone" {
            // Whatever run comes next finishes it first.
            failing("nothing-here", "remove.files_gone=crash");
        }
        kept.apply().unwrap();
        assert_eq!(
            receipt()["removing"].as_array().unwrap().len(),
            0,
            "{point}"
        );
        let passwd = std::fs::read_to_string(at("etc/passwd")).unwrap();
        assert!(!passwd.contains("gateway"), "{passwd}");
        assert!(passwd.contains("rtk-custodian-endpoint:"), "{passwd}");
        for gone in [
            "opt/ratatoskr/gateway",
            "opt/ratatoskr/rtk-gateway",
            "var/lib/rtk-gateway",
            "var/lib/rtk-custodian-gateway",
            "var/lib/rtk-installer/gateway-release.db",
            "etc/ratatoskr/credentials/gateway.link",
            "etc/ratatoskr/operator/gateway.authorization",
            "etc/sysusers.d/ratatoskr-gateway.conf",
            "etc/systemd/system/rtkd-gateway.service",
            "etc/systemd/system/multi-user.target.wants/rtkd-gateway.service",
        ] {
            assert!(at(gone).symlink_metadata().is_err(), "{gone} is left");
        }
        let after = receipt();
        for (path, digest) in &others {
            assert_eq!(&after["files"][path], digest, "{path}");
            assert!(at(&path[1..]).exists(), "{path}");
        }
        assert_eq!(
            std::fs::read(at("var/lib/rtk-endpoint/keys")).unwrap(),
            keys
        );
        assert_eq!(
            std::fs::read(at("etc/ratatoskr/credentials/endpoint.link")).unwrap(),
            link
        );
        // It can come again, with accounts and a link of its own.
        let mut again = kept.clone();
        again.gateway = Some(rtkd_core::service::GatewayRelease {
            executable: Path::new(RELEASE).join("gateway-two"),
            release: Path::new(RELEASE).join("gateway-two.release"),
            trust: Some(Path::new(RELEASE).join("gateway-trust")),
        });
        again.apply().unwrap();
        assert!(at("etc/ratatoskr/credentials/gateway.link").exists());
    }
}

/// Another account swaps what a named configuration path leads to while the installer runs:
/// the world-readable installed file is only ever bytes that were checked.
#[cfg(feature = "notify")]
fn swapped_configuration(installer: &SystemInstaller, installed: &Path) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let directory = Path::new("/swapped").to_owned();
    std::fs::create_dir(&directory).unwrap();
    let valid = "operator = \"Acme\"\nspaces = []\nworkspace = \"team\"\ntarget = \"C\"\n";
    std::fs::write(directory.join("valid"), valid).unwrap();
    std::fs::write(directory.join("private"), "root:only").unwrap();
    let named = directory.join("bridge.toml");
    std::os::unix::fs::symlink("valid", &named).unwrap();
    let mut installer = installer.clone();
    installer.operator = None;
    installer
        .bridges
        .insert(rtkd_core::process::BridgePlatform::Slack, named.clone());
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let next = directory.join("next");
            while !stop.load(Ordering::Relaxed) {
                for target in ["private", "valid"] {
                    std::os::unix::fs::symlink(target, &next).unwrap();
                    std::fs::rename(&next, &named).unwrap();
                }
            }
        });
        for _ in 0..25 {
            let _ = installer.apply();
            if let Ok(text) = std::fs::read_to_string(installed) {
                assert_eq!(text, valid);
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    std::fs::remove_file(&named).unwrap();
    std::os::unix::fs::symlink("valid", &named).unwrap();
    installer.apply().unwrap();
    assert_eq!(std::fs::read_to_string(installed).unwrap(), valid);
}
#[cfg(not(feature = "notify"))]
fn swapped_configuration(_: &SystemInstaller, _: &Path) {}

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
