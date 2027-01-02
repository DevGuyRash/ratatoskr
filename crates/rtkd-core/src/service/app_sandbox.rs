//! The App Sandbox around the services of a macOS system install (PRD §17.5).
//!
//! macOS applies it to a program whose signature carries the entitlements, and a process keeps it
//! when it becomes another program. So launchd starts a small signed program for each account, which
//! becomes the installed `rtkd` (`packaging/macos/start.rs`). `rtkd` itself stays the program it is
//! in a user install, in the operator's hands and as the sandbox launcher. The starters are part of
//! its bytes, so what the release signers signed covers them too.
//!
//! A build without starters installs its services as they are, and their status says so.
use super::{
    Service,
    install::{accounts, remove_tree},
    plain::{account, command, directory, tool},
};
use crate::{Error, Result};
use rtk_env::log::{Step, note};
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

/// The home directories of the confined accounts. macOS puts a program's container into the home
/// directory of its account, and lets other programs, root's too, neither copy nor delete one
/// without asking. So it must not lie in a service's state, which an upgrade copies.
const HOMES: &str = "/var/lib/rtk-containers";

/// The starters for `service` and its custodian, named by their accounts.
#[cfg(signed_services)]
pub(super) fn starters(service: Service) -> Result<Vec<(String, &'static [u8])>> {
    macro_rules! starters {
        ($($name:literal),* $(,)?) => {
            match service.name().as_str() {
                $($name => [
                    include_bytes!(concat!(env!("RTK_MACOS_SERVICES"), "/rtk-", $name)).as_slice(),
                    include_bytes!(concat!(env!("RTK_MACOS_SERVICES"), "/rtk-custodian-", $name)).as_slice(),
                ],)*
                _ => return Err(Error::absent("this build has no signed starter for a service")),
            }
        };
    }
    let programs = starters!(
        "endpoint",
        "gateway",
        "bridge-email",
        "bridge-slack",
        "bridge-github",
        "bridge-discord",
        "bridge-sms",
        "bridge-teams",
        "bridge-voice",
        "bridge-matrix",
        "bridge-telegram",
    );
    Ok([service.user(), service.custody_account()]
        .into_iter()
        .zip(programs)
        .collect())
}
#[cfg(not(signed_services))]
pub(super) fn starters(_: Service) -> Result<Vec<(String, &'static [u8])>> {
    Ok(Vec::new())
}

/// Before launchd is told of the starters: that macOS accepts their signatures with the sandbox in
/// them, and that each account has a home directory for its container.
pub(super) fn prepare(service: Service) -> Result<()> {
    if !cfg!(signed_services) {
        note!(
            Warn,
            Step::Process,
            "this build carries no signed App Sandbox starters, so its services run unconfined"
        );
        return Ok(());
    }
    for (name, _) in accounts(service) {
        let signed = command("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg("-R=entitlement[\"com.apple.security.app-sandbox\"] exists")
            .arg(service.directory().join(&name))
            .status()?;
        if !signed.success() {
            note!(
                Refused,
                Step::Process,
                "macOS does not accept the sandbox signature of an installed starter",
                code = signed.code().unwrap_or_default()
            );
            return Err(Error::absent(
                "macOS does not accept the signature of a service's starter",
            ));
        }
        give_home(&name)?;
    }
    Ok(())
}

fn home(name: &str) -> PathBuf {
    Path::new(HOMES).join(name)
}

fn give_home(name: &str) -> Result<()> {
    let (uid, gid) = account(name)?;
    let home = home(name);
    // An account of an earlier installation had another number.
    if fs::symlink_metadata(&home).is_ok_and(|found| found.uid() != 0 && found.uid() != uid) {
        remove_tree(&home)?;
    }
    directory(Path::new(HOMES), 0o755, (0, 0))?;
    directory(&home, 0o700, (uid, gid))?;
    let home = home
        .to_str()
        .ok_or_else(|| Error::malformed("service home directory"))?;
    let user = format!("/Users/{name}");
    tool(
        "/usr/bin/dscl",
        [".", "-create", &user, "NFSHomeDirectory", home],
    )?;
    tool("/usr/bin/dscacheutil", ["-flushcache"])
}

/// Delete what the container of a removed account left. It holds temporary files only, so one that
/// macOS keeps stops no removal.
pub(super) fn forget(name: &str) {
    if let Err(error) = remove_tree(&home(name)) {
        eprintln!(
            "rtkd: macOS keeps the container of the removed account {name} ({error}); delete {HOMES} in the Finder"
        );
    }
    let _ = fs::remove_dir(HOMES);
}
