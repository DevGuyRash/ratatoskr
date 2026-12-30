//! What a system install asks of macOS: accounts, directories and launchd's services (PRD §17.5
//! "macOS, system install"). `systemd` has the same functions for Linux.
//!
//! macOS differs in three ways that matter to the separation:
//!
//! - An access control list can let an account in that a file's mode keeps out, and the mode does not
//!   show it ([`Grants`]).
//! - launchd starts everything at once and learns of no readiness, so a service waits for its
//!   custodian ([`await_custodian`]) and the installer for each service's socket.
//! - launchd hands a service no secrets, so its seeds lie in files that it alone can read
//!   ([`hand_over`]).
use super::{
    RUNTIME, Service,
    install::{mkdir, remove, remove_tree, replace},
    installation::{Stamp, check_path, credential_file, read_root_owned, stamp},
    launchd::{HANDED, LAUNCHER, LOGS, STARTER, handed, log},
};
use crate::{Error, Result};
use nix::{
    libc,
    unistd::{Gid, Group, Uid, User},
};
use rtk_types::Outcome;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, Metadata, OpenOptions, Permissions},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// Where launchd's definitions go: those of system services, and those for each person's session.
pub(super) const DEFINITIONS: &str = "/Library";
const DAEMONS: &str = "/Library/LaunchDaemons";

/// How long a service may take until it serves, as under systemd.
const START: Duration = Duration::from_secs(120);
/// How long one may take to end. launchd kills it before that (`ExitTimeOut`).
const STOP: Duration = Duration::from_secs(60);
/// How long the directory service may take to know a new account.
const ACCOUNT: Duration = Duration::from_secs(30);
/// How long a service that launchd started first waits for its custodian.
const CUSTODIAN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);

/// The identifiers a new account is given, as both its user's and its group's: the highest that is
/// free. Nearly all of Apple's own are below 400, and people's accounts begin at 501.
const IDENTIFIERS: std::ops::Range<u32> = 420..500;

const LAUNCHCTL: &str = "/bin/launchctl";
const DSCL: &str = "/usr/bin/dscl";

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    command
}

fn tool<A: AsRef<OsStr>>(program: &str, arguments: impl IntoIterator<Item = A>) -> Result<()> {
    let status = command(program)
        .args(arguments)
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

/// What `program` prints, or nothing when it fails.
fn printed(program: &str, arguments: &[&str]) -> Result<Option<String>> {
    let output = command(program)
        .args(arguments)
        .stderr(Stdio::null())
        .output()?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned()))
}

/// Whether `done` holds before `limit` has passed.
fn within_time(limit: Duration, mut done: impl FnMut() -> Result<bool>) -> Result<bool> {
    let deadline = Instant::now() + limit;
    while !done()? {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(POLL);
    }
    Ok(true)
}

/// launchd and the directory service belong to the running system, so there is no image to prepare.
pub(super) fn installable(root: &Path) -> Result<()> {
    if root != Path::new("/") {
        return Err(Error::absent("an offline image of macOS"));
    }
    Ok(())
}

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

/// The paths on which no access control list lets anybody in, and what each looked like when that
/// was checked: changing a list moves the change time.
#[derive(Default)]
pub(super) struct Grants {
    checked: Mutex<BTreeMap<PathBuf, Stamp>>,
}
impl Grants {
    /// Refuse `paths` when an access control list allows anybody anything on one of them or on a
    /// directory above it. Lists that only deny, which macOS sets itself, stay.
    pub fn refuse(&self, paths: impl IntoIterator<Item = PathBuf>) -> Result<()> {
        let mut all = BTreeSet::new();
        for path in paths {
            all.extend(path.canonicalize()?.ancestors().map(Path::to_owned));
        }
        let mut checked = self.checked.lock().unwrap_or_else(PoisonError::into_inner);
        let mut changed = BTreeMap::new();
        for path in all {
            let now = stamp(&fs::symlink_metadata(&path)?);
            if checked.get(&path) != Some(&now) {
                changed.insert(path, now);
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        let listing = command("/bin/ls")
            .arg("-lde")
            .args(changed.keys())
            .output()?;
        if !listing.status.success() {
            return Err(Error::absent(
                "the access control lists of the installed files cannot be read",
            ));
        }
        if grants(&String::from_utf8_lossy(&listing.stdout)) {
            return Err(Error::absent(
                "an access control list lets another account at an installed file or a directory above it; `ls -lde` shows it and `chmod -N` removes it",
            ));
        }
        checked.append(&mut changed);
        Ok(())
    }
}

/// Whether `ls -le` printed an entry that allows something: ` 0: user:alice allow write`.
fn grants(listing: &str) -> bool {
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

pub(super) fn account_exists(_root: &Path, name: &str) -> Result<bool> {
    let lookup = |_| Error::refused(Outcome::Failed, "account lookup");
    Ok(User::from_name(name).map_err(lookup)?.is_some()
        || Group::from_name(name).map_err(lookup)?.is_some())
}

/// The user and group identifier of the service account `name`.
fn account(name: &str) -> Result<(u32, u32)> {
    User::from_name(name)
        .map_err(|_| Error::refused(Outcome::Failed, "account lookup"))?
        .map(|user| (user.uid.as_raw(), user.gid.as_raw()))
        .ok_or_else(|| Error::refused(Outcome::NotFound, "service account"))
}

/// The accounts and directories of `services` and their custodians. A run that was cut off may have
/// made some of them, or part of an account.
pub(super) fn prepare_accounts(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    let root = (0, 0);
    let runtime = Path::new(RUNTIME);
    directory(Path::new("/var/lib"), 0o755, root)?;
    directory(runtime, 0o755, root)?;
    directory(Path::new(LOGS), 0o755, root)?;
    for service in services {
        let custodian = create_account(service.custody_account(), &service.custody_root())?;
        directory(&service.custody_root(), 0o700, custodian)?;
        directory(&runtime.join(service.custody_account()), 0o711, custodian)?;
        let user = create_account(&service.user(), &service.state())?;
        directory(&service.state(), 0o700, user)?;
        directory(&runtime.join(service.user()), 0o711, user)?;
        directory(&service.custodian_state(), 0o700, custodian)?;
        directory(
            &runtime.join(service.custody_account()).join(service.name()),
            0o711,
            custodian,
        )?;
        create_log(&service.launchd_label(), user)?;
        create_log(&service.custodian_launchd_label(), custodian)?;
    }
    Grants::default().refuse(
        services
            .iter()
            .flat_map(|service| [service.state(), service.custody_root()])
            .chain([runtime.to_owned(), DAEMONS.into()]),
    )
}

/// Create the user `name` and its group, which nobody can log in as.
fn create_account(name: &str, home: &Path) -> Result<(u32, u32)> {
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
    Ok(())
}

/// Make the directory `path` with this mode and owner. Its parent may belong to a service, which
/// must not have root change something else, so only what was opened is changed, and only if it was
/// root's or the owner's.
fn directory(path: &Path, mode: u32, (uid, gid): (u32, u32)) -> Result<()> {
    let made = match fs::create_dir(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    owned(&directory, uid, gid)?;
    // `/var/lib` may be there already, for other programs too.
    if made || uid != 0 || directory.metadata()?.mode() & 0o022 != 0 {
        directory.set_permissions(Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// Give what `file` is to `uid`, unless it is another account's.
fn owned(file: &fs::File, uid: u32, gid: u32) -> Result<()> {
    let holder = file.metadata()?.uid();
    if holder != 0 && holder != uid {
        return Err(Error::denied("a service's directory is another account's"));
    }
    if uid != 0 {
        fchown(file, Some(uid), Some(gid))?;
    }
    Ok(())
}

/// launchd appends to it as the service's own user.
fn create_log(label: &str, (uid, gid): (u32, u32)) -> Result<()> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(log(label))?;
    owned(&file, uid, gid)
}

/// The two launchd jobs and the credentials each receives.
fn jobs(service: Service) -> [(String, String, &'static [&'static str]); 2] {
    [
        (
            service.launchd_label(),
            service.user(),
            service.credentials(),
        ),
        (
            service.custodian_launchd_label(),
            service.custody_account().to_owned(),
            &["link"],
        ),
    ]
}

/// Give each service and each custodian the seeds it uses, readable by it alone.
pub(super) fn hand_over(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    for &service in services {
        for (label, user, names) in jobs(service) {
            let (uid, _) = account(&user)?;
            let directory = handed(&label);
            mkdir(&directory, 0o755)?;
            for name in names {
                let seed =
                    zeroize::Zeroizing::new(read_root_owned(&credential_file(service, name), 32)?);
                replace(&directory.join(name), &seed, 0o400, uid)?;
            }
        }
    }
    Ok(())
}

/// The shared directories can contain unrelated files, even after installation.
fn remove_if_empty(directory: &Path) -> Result<()> {
    match fs::remove_dir(directory) {
        Err(e)
            if !matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Err(e.into())
        }
        _ => Ok(()),
    }
}

/// Do not adopt an existing log or credential directory for a new service.
pub(super) fn check_new_service(service: Service) -> Result<()> {
    for (label, _, _) in jobs(service) {
        for path in [log(&label), handed(&label)] {
            match fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(_) => {
                    return Err(Error::denied(
                        "service log or credential directory already exists",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Remove only the logs and seeds this service and its custodian received.
pub(super) fn take_back(_root: &Path, service: Service) -> Result<()> {
    check_path(Path::new(LOGS))?;
    for (label, _, names) in jobs(service) {
        let directory = handed(&label);
        check_path(&directory)?;
        for name in names {
            remove(&directory.join(name))?;
        }
        remove_if_empty(&directory)?;
        remove(&log(&label))?;
    }
    Ok(())
}

pub(super) fn clear(_root: &Path) -> Result<()> {
    remove(&log(LAUNCHER))?;
    remove_tree(&Path::new(RUNTIME).join("rtk-launcher"))?;
    for directory in [HANDED, RUNTIME, LOGS] {
        remove_if_empty(Path::new(directory))?;
    }
    Ok(())
}

/// launchd reads a definition when a service is loaded, and at every start of the machine loads
/// those in [`DAEMONS`]. So there is nothing to read again, and none to enable or disable.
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

/// What this construction does not stop, and only the person at this Mac can.
pub(super) fn say_what_still_reaches_the_keys() {
    eprintln!(
        "rtkd: the services keep their keys under accounts of their own. Two things still open them to a program of your account: Full Disk Access, with which it reads them out of a snapshot of the disk, and an administrator's password. So give neither to your agents, nor to the terminal or app they run in (System Settings, Privacy & Security, Full Disk Access)"
    );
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

/// Start every service: the custodians, which act for nobody yet, and then each service in turn.
/// One that does not come to serve fails here.
pub(super) fn start(_root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    for service in services {
        begin(
            &service.custodian_launchd_label(),
            &service.custodian_socket(),
        )?;
    }
    for service in services {
        let ready = if *service == Service::Gateway {
            service.state().join("ready.sock")
        } else {
            service.api_socket()
        };
        begin(&service.launchd_label(), &ready)?;
    }
    if Path::new(DAEMONS)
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
        let definition = Path::new(DAEMONS).join(format!("{label}.plist"));
        tool(
            LAUNCHCTL,
            [
                OsStr::new("bootstrap"),
                OsStr::new("system"),
                definition.as_os_str(),
            ],
        )?;
    }
    if !answers(socket, START)? {
        eprintln!(
            "rtkd: {label} does not serve; {} says why",
            log(label).display()
        );
        return Err(Error::refused(Outcome::Failed, "a service did not start"));
    }
    Ok(())
}

/// Whether a process takes connections on `socket` before `limit` has passed. A service binds its
/// socket when it is ready to serve.
fn answers(socket: &Path, limit: Duration) -> Result<bool> {
    within_time(limit, || Ok(UnixStream::connect(socket).is_ok()))
}

/// Wait for the custodian of `service`, which launchd starts at the same time.
pub fn await_custodian(service: Service) -> Result<()> {
    if !answers(&service.custodian_socket(), CUSTODIAN)? {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "the installed custodian is not running",
        ));
    }
    Ok(())
}

/// launchd asks for no word of readiness: the installer looks for the socket.
pub fn notify_ready() -> Result<()> {
    Ok(())
}

/// A copy with its owners, modes and times. `to` is not there yet.
pub(super) fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    tool(
        "/bin/cp",
        [OsStr::new("-a"), from.as_os_str(), to.as_os_str()],
    )
}

/// Everything written so far is on the disk.
pub(super) fn settle_disk(_path: &Path) -> Result<()> {
    tool::<&str>("/bin/sync", [])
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
