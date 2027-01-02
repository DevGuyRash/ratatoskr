//! What macOS and FreeBSD have in common for a system install: their service managers hand a service
//! no secrets and learn of no readiness. `macos` and `freebsd` hold the rest.
//!
//! - A service's seeds lie in files that it alone can read ([`hand_over`]).
//! - Everything starts at once, so a service waits for its custodian ([`await_custodian`]), and the
//!   installer for each service's socket ([`serves`]).
//! - An access control list can let an account in that a file's mode keeps out ([`Grants`]).
use super::{
    RUNTIME, Service,
    install::{mkdir, remove, remove_tree, replace},
    installation::{Stamp, check_path, credential_file, read_root_owned, stamp},
    launchd::{HANDED, LOGS, handed, log},
    manager,
};
use crate::{Error, Result};
use nix::{
    libc,
    unistd::{Group, User},
};
use rtk_types::Outcome;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::{self, OpenOptions, Permissions},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// How long a service may take until it serves, as under systemd.
const START: Duration = Duration::from_secs(120);
/// How long a service that was started first waits for its custodian.
const CUSTODIAN: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);

pub(super) fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    command
}

pub(super) fn tool<A: AsRef<OsStr>>(
    program: &str,
    arguments: impl IntoIterator<Item = A>,
) -> Result<()> {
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
pub(super) fn printed(program: &str, arguments: &[&str]) -> Result<Option<String>> {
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
pub(super) fn within_time(limit: Duration, mut done: impl FnMut() -> Result<bool>) -> Result<bool> {
    let deadline = Instant::now() + limit;
    while !done()? {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(POLL);
    }
    Ok(true)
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
            .arg(manager::LISTS)
            .args(changed.keys())
            .output()?;
        if !listing.status.success() {
            return Err(Error::absent(
                "the access control lists of the installed files cannot be read",
            ));
        }
        if manager::grants(&String::from_utf8_lossy(&listing.stdout)) {
            return Err(Error::absent(manager::GRANTED));
        }
        checked.append(&mut changed);
        Ok(())
    }
}

pub(super) fn account_exists(_root: &Path, name: &str) -> Result<bool> {
    let lookup = |_| Error::refused(Outcome::Failed, "account lookup");
    Ok(User::from_name(name).map_err(lookup)?.is_some()
        || Group::from_name(name).map_err(lookup)?.is_some())
}

/// The user and group identifier of the service account `name`.
pub(super) fn account(name: &str) -> Result<(u32, u32)> {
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
        let custodian =
            manager::create_account(&service.custody_account(), &service.custody_root())?;
        directory(&service.custody_root(), 0o700, custodian)?;
        directory(&runtime.join(service.custody_account()), 0o711, custodian)?;
        let user = manager::create_account(&service.user(), &service.state())?;
        directory(&service.state(), 0o700, user)?;
        directory(&runtime.join(service.user()), 0o711, user)?;
        create_log(&service.label(), user)?;
        create_log(&service.custodian_label(), custodian)?;
    }
    Grants::default().refuse(
        services
            .iter()
            .flat_map(|service| [service.state(), service.custody_root()])
            .chain([runtime.to_owned(), manager::SCRIPTS.into()]),
    )
}

/// Make the directory `path` with this mode and owner. Its parent may belong to a service, which
/// must not have root change something else, so only what was opened is changed, and only if it was
/// root's or the owner's.
pub(super) fn directory(path: &Path, mode: u32, (uid, gid): (u32, u32)) -> Result<()> {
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

/// The service manager appends to it as the service's own user.
fn create_log(label: &str, (uid, gid): (u32, u32)) -> Result<()> {
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(log(label))?;
    owned(&file, uid, gid)
}

/// The two processes and the credentials each receives.
fn jobs(service: Service) -> [(String, String, &'static [&'static str]); 2] {
    [
        (service.label(), service.user(), service.credentials()),
        (
            service.custodian_label(),
            service.custody_account(),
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
        remove_log(&label)?;
    }
    Ok(())
}

/// Delete the log of `label`, and the one before it that FreeBSD keeps.
fn remove_log(label: &str) -> Result<()> {
    let log = log(label);
    let mut before = log.clone().into_os_string();
    before.push(".0");
    remove(Path::new(&before))?;
    remove(&log)
}

pub(super) fn clear(_root: &Path) -> Result<()> {
    remove_log(manager::LAUNCHER)?;
    remove_log(manager::STARTER)?;
    remove_tree(&Path::new(RUNTIME).join("rtk-launcher"))?;
    for directory in [HANDED, RUNTIME, LOGS] {
        remove_if_empty(Path::new(directory))?;
    }
    Ok(())
}

/// Whether a process takes connections on `socket` before `limit` has passed. A service binds its
/// socket when it is ready to serve.
fn answers(socket: &Path, limit: Duration) -> Result<bool> {
    within_time(limit, || Ok(UnixStream::connect(socket).is_ok()))
}

/// Wait for the custodian of `service`, which starts at the same time.
pub fn await_custodian(service: Service) -> Result<()> {
    if !answers(&service.custodian_socket(), CUSTODIAN)? {
        return Err(Error::refused(
            Outcome::TargetUnavailable,
            "the installed custodian is not running",
        ));
    }
    Ok(())
}

/// The service manager asks for no word of readiness: the installer looks for the socket.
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

/// The accounts and the service manager are the running system's, so there is no image to prepare.
pub(super) fn installable(root: &Path) -> Result<()> {
    if root != Path::new("/") {
        return Err(Error::absent("an offline image of this system"));
    }
    Ok(())
}

/// Wait until the service labelled `label` takes connections on `socket`.
pub(super) fn serves(label: &str, socket: &Path) -> Result<()> {
    if !answers(socket, START)? {
        eprintln!(
            "rtkd: {label} does not serve; {} says why",
            log(label).display()
        );
        return Err(Error::refused(Outcome::Failed, "a service did not start"));
    }
    Ok(())
}

/// The socket by which the installer sees that `service` serves.
pub(super) fn ready_socket(service: Service) -> PathBuf {
    if service == Service::Gateway {
        service.state().join("ready.sock")
    } else {
        service.api_socket()
    }
}
