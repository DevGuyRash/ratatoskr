//! What a system install asks of macOS: accounts, directories and launchd's services (PRD §17.5
//! "macOS, system install"). `systemd` has the same functions for Linux.
//!
//! `plain` holds what FreeBSD has in common with it.
use super::{
    Service,
    plain::{account, printed, ready_socket, serves, tool, within_time},
};
pub(super) use super::{
    launchd::{LAUNCHER, STARTER},
    plain::{
        account_exists, check_new_service, clear, copy_tree, hand_over, installable,
        prepare_accounts, settle_disk, take_back,
    },
};
use crate::{Error, Result};
use nix::unistd::{Gid, Group, Uid, User};
use rtk_types::Outcome;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs::{self, Metadata},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// Where launchd's definitions go: those of system services, and those for each person's session.
pub(super) const DEFINITIONS: &str = "/Library";
pub(super) const SCRIPTS: &str = "/Library/LaunchDaemons";
/// How `ls` shows the entries of an access control list. macOS itself adds only some that deny.
pub(super) const LISTS: &str = "-lde";
pub(super) const GRANTED: &str = "an access control list lets another account at an installed file or a directory above it; `ls -lde` shows it and `chmod -N` removes it";

/// How long one may take to end. launchd kills it before that (`ExitTimeOut`).
const STOP: Duration = Duration::from_secs(60);
/// How long the directory service may take to know a new account.
const ACCOUNT: Duration = Duration::from_secs(30);

/// The identifiers a new account is given, as both its user's and its group's: the highest that is
/// free. Nearly all of Apple's own are below 400, and people's accounts begin at 501.
const IDENTIFIERS: std::ops::Range<u32> = 420..500;

const LAUNCHCTL: &str = "/bin/launchctl";
const DSCL: &str = "/usr/bin/dscl";

/// Where `path` leads if it is one of the two links macOS itself has on its sealed system volume
/// where other systems have directories.
pub(super) fn system_link(path: &Path, metadata: &Metadata) -> Option<PathBuf> {
    let target = match path.to_str()? {
        "/etc" => "private/etc",
        "/var" => "private/var",
        _ => return None,
    };
    let is_it = metadata.file_type().is_symlink()
        && metadata.uid() == 0
        && fs::read_link(path).is_ok_and(|link| link == Path::new(target));
    is_it.then(|| Path::new("/").join(target))
}

/// Whether `ls -le` printed an entry that allows something: ` 0: user:alice allow write`.
pub(super) fn grants(listing: &str) -> bool {
    listing.lines().any(|line| {
        line.trim_start()
            .split_once(": ")
            .is_some_and(|(index, entry)| {
                !index.is_empty()
                    && index.bytes().all(|byte| byte.is_ascii_digit())
                    && entry.split(' ').any(|word| word == "allow")
            })
    })
}

/// Create the user `name` and its group, which nobody can log in as.
pub(super) fn create_account(name: &str, home: &Path) -> Result<(u32, u32)> {
    if let Ok(ids) = account(name) {
        return Ok(ids);
    }
    let group = format!("/Groups/{name}");
    let user = format!("/Users/{name}");
    // A group from a run that was cut off keeps its number.
    let held = printed(DSCL, &[".", "-read", &group, "PrimaryGroupID"])?
        .and_then(|text| text.split_whitespace().last()?.parse::<u32>().ok());
    let id = match held {
        Some(id) => id,
        None => free_identifier()?,
    }
    .to_string();
    let home = home
        .to_str()
        .ok_or_else(|| Error::malformed("service state"))?;
    let create = |record: &str, attribute: &[&str]| {
        tool(DSCL, [&[".", "-create", record], attribute].concat())
    };
    create(&group, &[])?;
    create(&group, &["PrimaryGroupID", &id])?;
    create(&group, &["Password", "*"])?;
    create(&user, &[])?;
    for (key, value) in [
        ("RealName", "Ratatoskr"),
        ("UserShell", "/usr/bin/false"),
        ("NFSHomeDirectory", home),
        ("PrimaryGroupID", &id),
        ("Password", "*"),
        ("IsHidden", "1"),
        // Without its number no program finds the user, so it comes last.
        ("UniqueID", &id),
    ] {
        create(&user, &[key, value])?;
    }
    // The absence that was looked up before may be remembered.
    let known = within_time(ACCOUNT, || {
        printed("/usr/bin/dscacheutil", &["-flushcache"])?;
        Ok(account(name).is_ok() && matches!(Group::from_name(name), Ok(Some(_))))
    })?;
    if !known {
        return Err(Error::refused(
            Outcome::Failed,
            "the directory service does not know a new service account",
        ));
    }
    account(name)
}

fn free_identifier() -> Result<u32> {
    IDENTIFIERS
        .into_iter()
        .rev()
        .find(|id| {
            matches!(User::from_uid(Uid::from_raw(*id)), Ok(None))
                && matches!(Group::from_gid(Gid::from_raw(*id)), Ok(None))
        })
        .ok_or_else(|| Error::refused(Outcome::Failed, "no free identifier for a service account"))
}

pub(super) fn delete_account(_root: &Path, user: &str) -> Result<()> {
    for record in [format!("/Users/{user}"), format!("/Groups/{user}")] {
        if printed(DSCL, &[".", "-read", &record, "RecordName"])?.is_some() {
            tool(DSCL, [".", "-delete", &record])?;
        }
    }
    printed("/usr/bin/dscacheutil", &["-flushcache"])?;
    super::app_sandbox::forget(user);
    Ok(())
}

/// launchd reads a definition when a service is loaded, and at every start of the machine loads
/// those in [`SCRIPTS`]. So there is nothing to read again, and none to enable or disable.
pub(super) fn reload(_root: &Path) -> Result<()> {
    Ok(())
}
pub(super) fn enable(_root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    Ok(())
}
pub(super) fn disable(_root: &Path, _services: &BTreeSet<Service>) -> Result<()> {
    Ok(())
}

/// What launchd says of the service labelled `label`, if it has it.
fn loaded(label: &str) -> Result<Option<String>> {
    printed(LAUNCHCTL, &["print", &format!("system/{label}")])
}

/// Its process, while it runs.
fn process(described: &str) -> Option<i32> {
    described
        .lines()
        .find_map(|line| line.trim().strip_prefix("pid = "))
        .and_then(|pid| pid.parse().ok())
}

/// What this construction does not stop, and only the person at this Mac can. The installer says it
/// once, and the status for as long as the class stands (`docs/notes/macos-keys.md`).
pub(crate) const STILL_REACHES_THE_KEYS: &str = "The services keep their keys under accounts of their own. Two things still open them to a program of your account: Full Disk Access, with which it reads them out of a snapshot of the disk, and an administrator's password. No program can see for you who has Full Disk Access. Open System Settings, Privacy & Security, Full Disk Access: it lists the apps that asked for it. Turn it off for your agents and for the terminal, editor or app that starts them, because each passes it on to what it starts.";

pub(super) fn say_what_still_reaches_the_keys() {
    eprintln!("rtkd: {STILL_REACHES_THE_KEYS}");
}

/// Ask `services` to stop, if they can be.
pub(super) fn halt(root: &Path, services: &BTreeSet<Service>) {
    let _ = stop(root, services);
}

/// Stop every service, and make sure of it: a store that is still written to cannot be saved, nor
/// another put in its place. launchd forgets the services until [`start`] or the next start of the
/// machine.
pub(super) fn stop(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    let labels = services
        .iter()
        .map(|service| service.launchd_label())
        .chain(
            services
                .iter()
                .map(|service| service.custodian_launchd_label()),
        )
        .chain([LAUNCHER.to_owned()]);
    let mut stopping = Vec::new();
    for label in labels {
        let Some(described) = loaded(&label)? else {
            continue;
        };
        // It may answer before the service has ended.
        printed(LAUNCHCTL, &["bootout", &format!("system/{label}")])?;
        stopping.push((label, process(&described)));
    }
    let stopped = within_time(STOP, || {
        for (label, process) in &stopping {
            let runs = process.is_some_and(|process| {
                nix::sys::signal::kill(nix::unistd::Pid::from_raw(process), None).is_ok()
            });
            if runs || loaded(label)?.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    if !stopped {
        return Err(Error::refused(
            Outcome::Failed,
            "a service did not stop; nothing was changed",
        ));
    }
    Ok(())
}

/// Stop what is there of `services`, before it is removed. launchd has nothing to disable.
pub(super) fn retire(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    stop(root, services)
}

/// Start every service, each after its custodian, which acts for nobody yet. One that does not come
/// to serve fails here, after the others were started too.
pub(super) fn start(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    super::each(services, |service| {
        begin(
            &service.custodian_launchd_label(),
            &service.custodian_socket(),
        )?;
        begin(&service.launchd_label(), &ready_socket(service))
    })?;
    if Path::new(SCRIPTS)
        .join(format!("{LAUNCHER}.plist"))
        .exists()
    {
        begin(LAUNCHER, &super::launcher_socket())?;
    }
    Ok(())
}

/// Start the operator's starter now if they are logged in. Otherwise their next login does.
pub(super) fn start_starter(operator: u32) -> Result<()> {
    let session = format!("gui/{operator}");
    if printed(LAUNCHCTL, &["print", &session])?.is_some()
        && printed(LAUNCHCTL, &["print", &format!("{session}/{STARTER}")])?.is_none()
    {
        let definition = format!("/Library/LaunchAgents/{STARTER}.plist");
        tool(LAUNCHCTL, ["bootstrap", &session, &definition])?;
    }
    Ok(())
}

/// End the operator's starter, before its program is removed.
pub(super) fn stop_starter(operator: u32) -> Result<()> {
    printed(
        LAUNCHCTL,
        &["bootout", &format!("gui/{operator}/{STARTER}")],
    )?;
    Ok(())
}

fn begin(label: &str, socket: &Path) -> Result<()> {
    if loaded(label)?.is_none() {
        // One that an administrator disabled could not be loaded.
        tool(LAUNCHCTL, ["enable", &format!("system/{label}")])?;
        let definition = Path::new(SCRIPTS).join(format!("{label}.plist"));
        tool(
            LAUNCHCTL,
            [
                OsStr::new("bootstrap"),
                OsStr::new("system"),
                definition.as_os_str(),
            ],
        )?;
    }
    serves(label, socket)
}

#[cfg(test)]
mod tests {
    use super::grants;

    #[test]
    fn only_an_entry_that_allows_something_is_a_grant() {
        let denied =
            "drwxr-xr-x+ 3 root  wheel  96 Jan  1 00:00 /opt\n 0: group:everyone deny delete\n";
        assert!(!grants(denied));
        assert!(!grants(
            "-rw-r--r-- 1 root wheel 5 Jan 1 00:00 /opt/9: x allow write\n"
        ));
        for entry in [
            " 1: user:alice allow write\n",
            " 0: group:staff inherited allow list,add_file\n",
        ] {
            assert!(grants(&[denied, entry].concat()), "{entry}");
        }
    }
}
