//! What a system install asks of Linux and systemd: accounts, directories and running services.
//! `macos` has the same functions for macOS.
use super::{
    CUSTODIAN_USER, RUNTIME, Service,
    install::{account, remove_tree},
    installation::{check_path, within},
};
use crate::{Error, Result};
use rtk_types::Outcome;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::Path,
    process::{Command, Stdio},
};

/// Where the generated files go.
pub(super) const DEFINITIONS: &str = "/etc";

fn tool(name: &str, arguments: &[OsString]) -> Result<()> {
    let status = Command::new(format!("/usr/bin/{name}"))
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        // The administrator sees why a system tool refused.
        .stderr(Stdio::inherit())
        .status()?;
    if !status.success() {
        return Err(Error::refused(
            Outcome::Failed,
            "a system tool failed; run the installer again, or uninstall",
        ));
    }
    Ok(())
}

fn systemctl(root: &Path, action: &str, units: &[OsString]) -> Result<()> {
    let mut args = Vec::new();
    if root != Path::new("/") {
        args.extend(["--root".into(), root.as_os_str().to_owned()]);
    }
    args.push(action.into());
    args.extend_from_slice(units);
    tool("systemctl", &args)
}

fn units(services: &BTreeSet<Service>) -> Vec<OsString> {
    services
        .iter()
        .flat_map(|service| [service.custodian_unit().into(), service.unit().into()])
        .collect()
}

/// Refuse a root this platform cannot install into. Any can hold an image.
pub(super) fn installable(_root: &Path) -> Result<()> {
    Ok(())
}

pub(super) fn account_exists(root: &Path, name: &str) -> Result<bool> {
    Ok(account(root, "passwd", name, 0)?.is_some() || account(root, "group", name, 0)?.is_some())
}

/// The accounts and directories that the files put in place name.
pub(super) fn prepare_accounts(root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    tool(
        "systemd-sysusers",
        &[
            "--root".into(),
            root.as_os_str().to_owned(),
            within(root, Path::new("/etc/sysusers.d/ratatoskr.conf")).into_os_string(),
        ],
    )?;
    tool(
        "systemd-tmpfiles",
        &[
            "--root".into(),
            root.as_os_str().to_owned(),
            "--create".into(),
            within(root, Path::new("/etc/tmpfiles.d/ratatoskr.conf")).into_os_string(),
        ],
    )
}

/// systemd itself hands each unit its seeds.
pub(super) fn hand_over(_root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    Ok(())
}
pub(super) fn take_back(_root: &Path, _service: Service) -> Result<()> {
    Ok(())
}

/// Have the service manager read the definitions again.
pub(super) fn reload(root: &Path) -> Result<()> {
    if root == Path::new("/") {
        systemctl(root, "daemon-reload", &[])?;
    }
    Ok(())
}
pub(super) fn enable(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    systemctl(root, "enable", &units(services))
}
pub(super) fn disable(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    systemctl(root, "disable", &units(services))
}

/// Ask `services` to stop, if they can be.
pub(super) fn halt(root: &Path, services: &BTreeSet<Service>) {
    let _ = systemctl(root, "stop", &units(services));
}

/// Stop every service, and make sure of it: a store that is still written to cannot be saved, nor
/// another put in its place.
pub(super) fn stop(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    // A unit that was never put in place cannot be stopped, and is not running.
    halt(root, services);
    for unit in units(services) {
        let state = Command::new("/usr/bin/systemctl")
            .args(["show", "--property=ActiveState", "--value"])
            .arg(&unit)
            .env_clear()
            .output()?;
        if !matches!(
            String::from_utf8_lossy(&state.stdout).trim(),
            "inactive" | "failed"
        ) {
            return Err(Error::refused(
                Outcome::Failed,
                "a service did not stop; nothing was changed",
            ));
        }
    }
    Ok(())
}

/// Start every service: the custodians, which act for nobody yet, and then each service in turn.
/// The units report readiness, so one that cannot serve fails here.
pub(super) fn start(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    // An earlier failure must not count against this start's limit.
    let _ = systemctl(root, "reset-failed", &units(services));
    let custodians: Vec<OsString> = services
        .iter()
        .map(|service| service.custodian_unit().into())
        .collect();
    systemctl(root, "start", &custodians)?;
    for service in services {
        let unit: OsString = service.unit().into();
        systemctl(root, "start", std::slice::from_ref(&unit))?;
        systemctl(root, "is-active", &[unit])?;
    }
    // `is-active` with several names succeeds if any one is active.
    for unit in custodians {
        systemctl(root, "is-active", &[unit])?;
    }
    Ok(())
}

/// Stop and disable what is there of `services`, before it is removed.
pub(super) fn retire(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    // Only units that were put in place can be stopped and disabled.
    let present: Vec<OsString> = units(services)
        .into_iter()
        .filter(|unit| within(root, &Path::new("/etc/systemd/system").join(unit)).exists())
        .collect();
    if !present.is_empty() {
        if root == Path::new("/") {
            systemctl(root, "stop", &present)?;
        }
        systemctl(root, "disable", &present)?;
    }
    Ok(())
}

/// Delete `user`, its private `state` and its sockets.
pub(super) fn remove_account(root: &Path, user: &str, state: &Path) -> Result<()> {
    let state = within(root, state);
    check_path(
        state
            .parent()
            .ok_or_else(|| Error::malformed("service state parent"))?,
    )?;
    remove_tree(&state)?;
    remove_tree(&within(root, &Path::new(RUNTIME).join(user)))?;
    let root = root.as_os_str().to_owned();
    if account(Path::new(&root), "passwd", user, 0)?.is_some() {
        tool("userdel", &["--root".into(), root.clone(), user.into()])?;
    }
    if account(Path::new(&root), "group", user, 0)?.is_some() {
        tool("groupdel", &["--root".into(), root, user.into()])?;
    }
    Ok(())
}

/// Remove what the installation shares between its services.
pub(super) fn remove_shared(root: &Path) -> Result<()> {
    remove_account(root, CUSTODIAN_USER, &super::custody_root())
}

pub(super) fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    tool(
        "cp",
        &[
            "--archive".into(),
            "--reflink=auto".into(),
            "--no-target-directory".into(),
            from.as_os_str().to_owned(),
            to.as_os_str().to_owned(),
        ],
    )
}

/// Everything written to the file system of `path` so far is on the disk.
pub(super) fn settle_disk(path: &Path) -> Result<()> {
    tool(
        "sync",
        &["--file-system".into(), path.as_os_str().to_owned()],
    )
}
