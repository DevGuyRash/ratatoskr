//! Exercise the installer up to the distinct-UID boundary inside an unprivileged namespace.
use rtk_types::{HasOutcome, Outcome};
use rtkd_core::{
    process::ProcessRole,
    service::{SystemInstall, SystemInstallRequest},
};
use std::{path::Path, process::Command};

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
    let plan = SystemInstall::generate(&SystemInstallRequest {
        executable: "/usr/bin/true".into(),
        roles: vec![ProcessRole::Run, ProcessRole::Custodian],
    })
    .unwrap();
    let result = plan.apply(Path::new("/image"));
    // --map-root-user maps only UID 0. The real sysusers tool can write the accounts, but
    // tmpfiles cannot chown state to two distinct unmapped service UIDs. No SC-2 is claimed.
    assert_eq!(result.unwrap_err().outcome(), Outcome::Failed);
    let accounts = std::fs::read_to_string("/image/etc/passwd").unwrap();
    assert!(
        accounts
            .lines()
            .any(|line| line.starts_with("rtk-endpoint:"))
    );
    assert!(
        accounts
            .lines()
            .any(|line| line.starts_with("rtk-custodian:"))
    );
    assert!(Path::new("/image/etc/systemd/system/rtkd-custodian.service").is_file());
    assert!(Path::new("/image/etc/ratatoskr/install.json").is_file());
    plan.uninstall(Path::new("/image")).unwrap();
    assert!(!Path::new("/image/etc/ratatoskr/install.json").exists());
    let accounts = std::fs::read_to_string("/image/etc/passwd").unwrap();
    assert!(!accounts.contains("rtk-custodian:"));
    assert!(!accounts.contains("rtk-endpoint:"));
    true
}

pub fn run() {
    let probe = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "--mount", "/usr/bin/true"])
        .output()
        .unwrap();
    if !probe.status.success() {
        println!(
            "installer namespace boundary unavailable: unprivileged user/mount namespaces refused"
        );
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let output = Command::new("/usr/bin/unshare")
        .args(["--user", "--map-root-user", "--mount"])
        .arg(std::env::current_exe().unwrap())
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
