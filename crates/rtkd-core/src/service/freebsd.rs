//! What a system install asks of FreeBSD: accounts, directories and rc.d's services (PRD §17.5
//! "FreeBSD"). `systemd` and `macos` have the same functions, and `plain` holds what macOS has in
//! common with it. Sources: `docs/notes/service-confinement.md`.
use super::{
    Service,
    plain::{account, printed, ready_socket, serves, tool, within_time},
};
pub(super) use super::{
    plain::{
        account_exists, check_new_service, clear, copy_tree, hand_over, installable,
        prepare_accounts, settle_disk, take_back,
    },
    rcd::{LAUNCHER, STARTER},
};
use crate::{Error, Result};
use nix::unistd::{Group, User};
use rtk_types::Outcome;
use std::{collections::BTreeSet, path::Path, time::Duration};

/// Where the configuration of what is not part of the system is, and the scripts rc.d reads there.
pub(super) const DEFINITIONS: &str = "/usr/local/etc";
pub(super) const SCRIPTS: &str = "/usr/local/etc/rc.d";
/// `ls` marks a file that has an access control list beyond its mode with a `+`.
pub(super) const LISTS: &str = "-ld";
pub(super) const GRANTED: &str = "an installed file or a directory above it has an access control list, which can let another account in; `getfacl` shows it and `setfacl -b` removes it";

/// How long one may take to end after rc.d was told.
const STOP: Duration = Duration::from_secs(60);

const PW: &str = "/usr/sbin/pw";
const SERVICE: &str = "/usr/sbin/service";

/// Whether `ls -ld` printed a mode with a `+`: `drwxr-xr-x+ 3 root wheel …`.
pub(super) fn grants(listing: &str) -> bool {
    listing.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|mode| mode.ends_with('+'))
    })
}

/// Create the user `name` and its group, which nobody can log in as.
pub(super) fn create_account(name: &str, home: &Path) -> Result<(u32, u32)> {
    if let Ok(ids) = account(name) {
        return Ok(ids);
    }
    let home = home
        .to_str()
        .ok_or_else(|| Error::malformed("service state"))?;
    let mut arguments = vec![
        "useradd",
        "-n",
        name,
        "-c",
        "Ratatoskr",
        "-d",
        home,
        "-s",
        "/usr/sbin/nologin",
        "-w",
        "no",
    ];
    // A run that was cut off may have left the group. Without one `pw` makes it.
    if matches!(Group::from_name(name), Ok(Some(_))) {
        arguments.extend(["-g", name]);
    }
    tool(PW, arguments)?;
    account(name)
}

pub(super) fn delete_account(_root: &Path, user: &str) -> Result<()> {
    if matches!(User::from_name(user), Ok(Some(_))) {
        tool(PW, ["userdel", "-n", user])?;
    }
    // `pw` removes an empty group of the same name with the user.
    if matches!(Group::from_name(user), Ok(Some(_))) {
        tool(PW, ["groupdel", "-n", user])?;
    }
    Ok(())
}

/// rc.d reads a script when it is asked to do something and at every start of the machine, and the
/// installed ones are on by themselves. So there is nothing to read again, and none to enable.
pub(super) fn reload(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn enable(_root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    Ok(())
}
pub(super) fn disable(_root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    Ok(())
}

/// What this construction does not stop, and only the administrator can.
pub(super) fn say_what_still_reaches_the_keys() {
    eprintln!(
        "rtkd: the services keep their keys under accounts of their own. Two things still open them to a program of the operator's account: membership in the group `operator`, whose members read the disks themselves, and a way to become root, such as a `sudo` or `doas` that asks for no password. So give that account neither"
    );
}

/// An installed service serves only in the jail that its script makes for it.
pub fn require_enclosed() -> Result<()> {
    if rtk_ipc::enclosed() {
        Ok(())
    } else {
        Err(Error::refused(
            Outcome::CapabilityAbsent,
            "an installed service runs only in its own jail; start it with `service`",
        ))
    }
}

/// Whether the script `name` is there and what it starts runs.
fn runs(name: &str) -> Result<bool> {
    Ok(Path::new(SCRIPTS).join(name).exists() && printed(SERVICE, &[name, "onestatus"])?.is_some())
}

/// Ask `services` to stop, if they can be.
pub(super) fn halt(root: &Path, services: &BTreeSet<Service>) {
    let _ = stop(root, services);
}

/// Stop every service, and make sure of it: a store that is still written to cannot be saved, nor
/// another put in its place.
pub(super) fn stop(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    let names = services
        .iter()
        .map(|service| service.rcd_name())
        .chain(services.iter().map(|service| service.custodian_rcd_name()))
        .chain([LAUNCHER.to_owned()]);
    for name in names {
        end(&name)?;
    }
    for service in services {
        crate::sandbox::jail::clear(*service);
    }
    Ok(())
}

/// `daemon` passes the signal on, and ends once its program has.
fn end(name: &str) -> Result<()> {
    if runs(name)? {
        printed(SERVICE, &[name, "onestop"])?;
        if !within_time(STOP, || Ok(!runs(name)?))? {
            return Err(Error::refused(
                Outcome::Failed,
                "a service did not stop; nothing was changed",
            ));
        }
    }
    Ok(())
}

/// Stop what is there of `services`, before it is removed. There is nothing to disable.
pub(super) fn retire(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    stop(root, services)
}

/// Start every service, each after its custodian, which acts for nobody yet, and then the launcher.
/// One that does not come to serve fails here, after the others were started too.
pub(super) fn start(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    super::each(services, |service| {
        begin(&service.custodian_rcd_name(), &service.custodian_socket())?;
        begin(&service.rcd_name(), &ready_socket(service))
    })?;
    begin(LAUNCHER, &super::launcher_socket())
}

fn begin(name: &str, socket: &Path) -> Result<()> {
    if !runs(name)? {
        tool(SERVICE, [name, "onestart"])?;
    }
    serves(name, socket)
}

/// Start the operator's starter. rc.d runs it as that account, whether it is logged in or not. One
/// that runs is ended first, since it may be an earlier operator's.
pub(super) fn start_starter(_operator: u32) -> Result<()> {
    end(STARTER)?;
    tool(SERVICE, [STARTER, "onestart"])
}

/// End the operator's starter, before its program is removed.
pub(super) fn stop_starter(_operator: u32) -> Result<()> {
    end(STARTER)
}

#[cfg(test)]
mod tests {
    use super::grants;

    #[test]
    fn only_a_mode_with_a_plus_has_a_list() {
        assert!(!grants(
            "drwxr-xr-x  3 root wheel 96 Jan  1 00:00 /opt/a+b\n"
        ));
        assert!(grants(
            "drwxr-xr-x  3 root wheel 96 Jan  1 00:00 /opt\n-rw-r--r--+ 1 root wheel 5 Jan  1 00:00 /opt/x\n"
        ));
    }
}
