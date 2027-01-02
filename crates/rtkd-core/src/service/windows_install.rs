//! Applying, upgrading and removing a Windows system install as an administrator (PRD §17.5,
//! §20.1).
//!
//! Nothing here elevates: the caller is already an administrator. What may be installed is decided
//! by the release channel ([`crate::release`], §7.8) under the trust the first installation
//! pinned, and the receipt is written before anything else, so that an interrupted run is finished
//! by the next one or removed by `uninstall`.
//!
//! An upgrade has the same way back as the one on Linux (`install.rs` has the table): from the
//! moment the stores are saved until it is settled, [`Undo`] is on disk and names the previous
//! installation, and whoever finds it settles it first: a service that served keeps the new
//! version, and any other goes back by itself. The program that is being installed does the
//! upgrade, since only that knows the services of its version ([`hand_over`]).
use super::{
    CONSTRUCTION, Service,
    windows::{
        LAUNCHER, MAX_EXECUTABLE, MAX_FILE, Progress, Receipt, Unit, agent_image, credential_file,
        data, executable, hex, installer_program, operator_file, optional, prefix, read_receipt,
        receipt, release, served, service_account, service_directory, windows,
    },
    windows_acl::{self as acl, Right},
};
use crate::{Error, Result, process::BridgePlatform};
use rtk_env::Clock;
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::{HasOutcome, Outcome};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows_service::{
    service::{
        Service as Handle, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency,
        ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
        ServiceSidType, ServiceStartType, ServiceState, ServiceType,
    },
    service_manager::{ServiceManager, ServiceManagerAccess},
};
use zeroize::Zeroizing;

/// Why an installation for an operator who administers the computer earns no class.
pub(super) const ADMINISTERING_OPERATOR: &str = "the operator's account administers this computer, so the operator's programs can reach every key on it; install for a standard account";

/// How long a service may take to start or to stop.
const PATIENCE: Duration = Duration::from_secs(180);

/// What to install. Options left out of an upgrade keep what is installed.
#[derive(Clone, Debug)]
pub struct SystemInstaller {
    /// Only `/`, this computer: Windows accounts and services cannot be prepared in an image.
    pub root: PathBuf,
    /// The existing account that operates the services through their local APIs.
    pub operator: Option<String>,
    /// The `rtkd` to install, and the release record (`ReleaseRecord`) of its exact bytes.
    pub executable: Option<PathBuf>,
    pub release: Option<PathBuf>,
    /// The release signers' record (`ConformanceRecord`) that the §21.2 harness proved SC-2 with
    /// this build. Without one the services run and report SC-3.
    pub conformance: Option<PathBuf>,
    /// Refused: T-CELL is built on Linux only (§7.11).
    pub cell_init: Option<PathBuf>,
    /// The saved image of the machines agents are confined in.
    pub agent_image: Option<PathBuf>,
    /// The release trust (`ReleaseTrust`) to pin. Required first. Afterwards only the signers it
    /// names change it, by a rotation or a change of trust that a release record carries. One named
    /// then has to be what those changes lead to.
    pub release_trust: Option<PathBuf>,
    pub gateway: Option<super::GatewayRelease>,
    /// Bridges to run, each with its operator's configuration.
    pub bridges: BTreeMap<BridgePlatform, PathBuf>,
    pub networks: BTreeMap<Service, PathBuf>,
    pub brokers: BTreeMap<Service, PathBuf>,
    /// The directory in which a service was paired with a custodian on another machine. An empty
    /// one gives the service its own custodian back.
    pub remote_custodians: BTreeMap<Service, PathBuf>,
    pub kt_trust: BTreeMap<Service, PathBuf>,
    pub partner_orgs: BTreeMap<Service, PathBuf>,
    pub backup_keys: BTreeMap<Service, PathBuf>,
}

// ---- Windows services -------------------------------------------------------------------------

fn managed(error: windows_service::Error) -> Error {
    match error {
        windows_service::Error::Winapi(error) => Error::Io(error),
        error => Error::Io(std::io::Error::other(error)),
    }
}

/// The service manager, which opens itself for this only to an administrator.
fn administrator() -> Result<ServiceManager> {
    ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|_| {
        Error::denied(
            "system installation needs an administrator: run it from an elevated terminal",
        )
    })
}

/// The Windows services of `service`, the custodian first.
fn units(service: Service) -> [Unit; 2] {
    let name = service.name();
    let mut arguments: Vec<String> = match service {
        Service::Gateway => vec!["gateway-service".into()],
        Service::Endpoint => vec!["run".into()],
        Service::Bridge(platform) => vec!["bridge".into(), platform.as_str().into()],
    };
    if service != Service::Gateway {
        arguments.push("--service".into());
    }
    [
        Unit {
            name: service.custodian_user(),
            description: format!("Ratatoskr custodian of the {name} service"),
            program: service.program(),
            arguments: vec!["custodian".into(), "--service".into(), name.clone()],
            needs: None,
        },
        Unit {
            name: service.user(),
            description: format!("Ratatoskr {name} service"),
            program: service.program(),
            arguments,
            needs: Some(service.custodian_user()),
        },
    ]
}

/// The sandbox launcher ([`crate::sandbox::launcher`]). It keeps no key and answers for no person.
fn launcher() -> Unit {
    Unit {
        name: LAUNCHER.into(),
        description: "Ratatoskr sandbox launcher".into(),
        program: executable(),
        arguments: vec!["sandbox-launcher".into()],
        needs: None,
    }
}

fn existing(manager: &ServiceManager, name: &str) -> Result<Option<Handle>> {
    const MISSING: i32 = 1060;
    match manager.open_service(name, ServiceAccess::ALL_ACCESS) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(error)) if error.raw_os_error() == Some(MISSING) => {
            Ok(None)
        }
        Err(error) => Err(managed(error)),
    }
}

fn tool(name: &str, arguments: &[&OsStr], succeeded: impl Fn(i32) -> bool) -> Result<()> {
    let system = windows().join("System32");
    let output = Command::new(system.join(name))
        .args(arguments)
        .env_clear()
        .env("SystemRoot", windows())
        .current_dir(&system)
        .stdin(Stdio::null())
        .output()
        .map_err(during("starting", &system.join(name)))?;
    if !output.status.code().is_some_and(succeeded) {
        // The administrator sees why a system tool refused.
        let _ = std::io::stderr().write_all(&output.stdout);
        let _ = std::io::stderr().write_all(&output.stderr);
        return Err(Error::refused(
            Outcome::Failed,
            "a system tool failed; run the installer again, or uninstall",
        ));
    }
    Ok(())
}

/// Register `unit` under its own virtual account, or bring its registration up to date. It is
/// started at every start of the computer, and again however its process ends, until an
/// administrator stops it.
fn register(manager: &ServiceManager, unit: &Unit) -> Result<()> {
    let info = ServiceInfo {
        name: unit.name.clone().into(),
        display_name: unit.description.clone().into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: unit.program.clone(),
        launch_arguments: unit.arguments.iter().map(OsString::from).collect(),
        dependencies: unit
            .needs
            .iter()
            .map(|name| ServiceDependency::Service(name.into()))
            .collect(),
        account_name: Some(format!(r"NT SERVICE\{}", unit.name).into()),
        account_password: None,
    };
    let service = match existing(manager, &unit.name)? {
        Some(service) => {
            service.change_config(&info).map_err(managed)?;
            service
        }
        None => manager
            .create_service(&info, ServiceAccess::ALL_ACCESS)
            .map_err(managed)?,
    };
    let configured = || -> windows_service::Result<()> {
        service.set_description(&unit.description)?;
        // A restricted token (PRD §17.5): the service writes only where its own account, or
        // everyone, may. What other groups of its account may write stays closed to it. See
        // docs/notes/service-confinement.md.
        // The launcher alone has the ordinary token of its account: `wslc` acts for it by that token,
        // in directories that do not name the service.
        service.set_config_service_sid_info(if unit.name == LAUNCHER {
            ServiceSidType::Unrestricted
        } else {
            ServiceSidType::Restricted
        })?;
        service.update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(60)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(2),
            }]),
        })?;
        service.set_failure_actions_on_non_crash_failures(true)
    };
    configured().map_err(managed)?;
    // A service account may take on the identity of whoever connects to it unless told otherwise.
    tool(
        "sc.exe",
        &[
            "privs".as_ref(),
            unit.name.as_ref(),
            "SeChangeNotifyPrivilege".as_ref(),
        ],
        |code| code == 0,
    )
}

/// The task that runs the operator's starter ([`crate::agent::starter`]) while they are logged in.
const STARTER_TASK: &str = r"\Ratatoskr\agent-starter";

fn starter_task(action: &[&str]) -> Result<()> {
    let mut arguments: Vec<&OsStr> = action.iter().map(OsStr::new).collect();
    arguments.splice(1..1, ["/TN".as_ref(), STARTER_TASK.as_ref()]);
    tool("schtasks.exe", &arguments, |code| code == 0)
}

/// Register it for the account whose SID is `operator`, without any right of an administrator. The
/// scheduler looks every minute whether it still runs, since an upgrade ends it. `conhost` keeps a
/// console window from opening.
fn register_starter(operator: &str) -> Result<()> {
    let host = windows().join("System32").join("conhost.exe");
    let [host, program] = [host, executable()].map(|path| {
        path.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
    });
    let task = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><RegistrationInfo><Description>Starts the agents that messages wake (Ratatoskr)</Description></RegistrationInfo><Triggers><LogonTrigger><Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition><Enabled>true</Enabled><UserId>{operator}</UserId></LogonTrigger></Triggers><Principals><Principal id=\"Author\"><UserId>{operator}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Actions Context=\"Author\"><Exec><Command>{host}</Command><Arguments>--headless &quot;{program}&quot; agent-starter</Arguments></Exec></Actions></Task>"
    );
    let mut text = vec![0xff, 0xfe];
    text.extend(task.encode_utf16().flat_map(u16::to_le_bytes));
    let definition = installer().join("starter-task.xml");
    replace(&definition, &text, &[])?;
    let made = starter_task(&["/Create", "/F", "/XML", &definition.to_string_lossy()]);
    remove(&definition)?;
    made
}

/// Wait until `service` says that it serves; it is given up early once it stopped instead.
fn wait_until_serving(service: &Handle) -> Result<()> {
    let since = Instant::now();
    loop {
        let state = service.query_status().map_err(managed)?.current_state;
        if state == ServiceState::Running {
            return Ok(());
        }
        if state == ServiceState::Stopped || since.elapsed() > PATIENCE {
            return Err(Error::refused(
                Outcome::Failed,
                "a service did not start; its service.log says why",
            ));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Start every service, each after its custodian, and then the launcher. A service reports that it
/// runs once it serves. The others are started whatever becomes of one.
fn start(manager: &ServiceManager, services: &BTreeSet<Service>) -> Result<()> {
    super::each(services, |service| {
        units(service)
            .iter()
            .try_for_each(|unit| begin(manager, &unit.name))
    })?;
    match existing(manager, LAUNCHER)? {
        Some(_) => begin(manager, LAUNCHER),
        None => Ok(()),
    }
}

/// Whether Windows starts the service `name`: with the computer, for a service that needs it, and
/// again after it failed.
fn starts(name: &str, by_itself: bool) -> Result<()> {
    let start = if by_itself { "auto" } else { "disabled" };
    tool(
        "sc.exe",
        &[
            "config".as_ref(),
            name.as_ref(),
            "start=".as_ref(),
            start.as_ref(),
        ],
        |code| code == 0,
    )
}

fn begin(manager: &ServiceManager, name: &str) -> Result<()> {
    let service = existing(manager, name)?
        .ok_or_else(|| Error::absent("an installed service is not registered"))?;
    if service.query_config().map_err(managed)?.start_type == ServiceStartType::Disabled {
        starts(name, true)?;
    }
    if service.query_status().map_err(managed)?.current_state == ServiceState::Stopped {
        service.start(&[] as &[&OsStr]).map_err(managed)?;
    }
    wait_until_serving(&service).inspect_err(|_| {
        // Going back to the version before takes this file away with the rest.
        let log = service_directory(name).join("service.log");
        let said = fs::read_to_string(&log).unwrap_or_default();
        eprintln!(
            "rtkd: {name} did not start; {} ends with: {}",
            log.display(),
            said.lines().last().unwrap_or_default()
        );
    })
}

/// Stop every service, and make sure of it: a store that is still written to cannot be saved, nor
/// another put in its place. One that is not registered is not running. One that failed would be
/// started again a moment later, with the service it needs, so Windows starts it no more until
/// [`begin`] does. One that runs ends well when told to, and that starts nothing.
fn stop(manager: &ServiceManager, services: &BTreeSet<Service>) -> Result<()> {
    for unit in services
        .iter()
        .flat_map(|service| units(*service).into_iter().rev())
        .chain([launcher()])
    {
        let Some(service) = existing(manager, &unit.name)? else {
            continue;
        };
        if service.query_status().map_err(managed)?.current_state != ServiceState::Running {
            starts(&unit.name, false)?;
        }
        let since = Instant::now();
        loop {
            match service.query_status().map_err(managed)?.current_state {
                ServiceState::Stopped => break,
                // One that is just starting takes no word until it runs.
                ServiceState::Running => {
                    let _ = service.stop();
                }
                _ => {}
            }
            if since.elapsed() > PATIENCE {
                return Err(Error::refused(
                    Outcome::Failed,
                    "a service did not stop; run the installer again",
                ));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(())
}

// ---- Files ------------------------------------------------------------------------------------

/// The installer's own state: what the release channel accepted, and what an upgrade in progress
/// can go back to. The administrators' alone.
fn installer() -> PathBuf {
    data().join("installer")
}
fn pinned_trust() -> PathBuf {
    installer().join("release-trust.rce")
}
fn undo_path() -> PathBuf {
    installer().join("undo.json")
}
/// Where the files an upgrade replaces are kept while it can still go back.
fn saved_file(path: &Path) -> PathBuf {
    // One name for each: every service has a program and a record of the same name.
    let named = path
        .strip_prefix(prefix())
        .or_else(|_| path.strip_prefix(data()))
        .unwrap_or(path)
        .to_string_lossy()
        .replace(['\\', '/', ':'], "+");
    installer().join("files").join(named)
}
/// Where the services' directories are kept while an upgrade can still go back.
fn saved_state(name: &str) -> PathBuf {
    installer().join("state").join(name)
}

/// Make the administrators' directory at `path`, or check that the one that is there is theirs.
/// Everybody may make directories where Windows keeps programs' data, so one that another account
/// made before is never taken over.
fn directory(path: &Path, others: &[(&str, Right)]) -> Result<()> {
    directory_of(path, others).map_err(during("making the directory", path))
}
fn directory_of(path: &Path, others: &[(&str, Right)]) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {
            acl::administer(path, others)?;
            if fs::read_dir(path)?.next().is_some() {
                return Err(Error::denied(
                    "somebody put files into a directory of the installation while it was made",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let writer = others
                .iter()
                .find(|(_, right)| *right == Right::Change)
                .map(|(account, _)| *account);
            acl::check_directory(path, writer)?;
            // Refresh the package half on upgrade, after checking ownership.
            acl::administer(path, others)
        }
        Err(e) => Err(e.into()),
    }
}

fn directories() -> Result<()> {
    let readable = [(acl::EVERYONE, Right::Read)];
    directory(prefix(), &readable)?;
    directory(data(), &readable)?;
    for name in ["installer", "credentials", "operator", "services"] {
        directory(&data().join(name), &[])?;
    }
    for name in ["files", "state"] {
        directory(&installer().join(name), &[])?;
    }
    Ok(())
}

/// Only one installer works at a time. The file is in a directory only administrators can open.
fn lock() -> Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .share_mode(0)
        .open(installer().join("lock"))
        .map_err(|_| Error::refused(Outcome::Overloaded, "another installer is running"))
}

/// How long something may keep a file from being replaced or deleted that lets go of it by itself:
/// the program of a service that just stopped, or a scanner.
const RELEASE: Duration = Duration::from_secs(15);

/// Try `change` until nothing holds its file any more, for as long as [`RELEASE`].
fn patiently(mut change: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
    /// Another program opened the file without sharing it.
    const SHARING_VIOLATION: i32 = 32;
    let since = Instant::now();
    loop {
        match change() {
            Err(error)
                if since.elapsed() < RELEASE
                    && (error.kind() == std::io::ErrorKind::PermissionDenied
                        || error.raw_os_error() == Some(SHARING_VIOLATION)) =>
            {
                std::thread::sleep(Duration::from_millis(200));
            }
            result => return result,
        }
    }
}

/// An error of the system says neither what was being done nor to what, so this does.
fn during<E: Into<Error>>(step: &str, path: &Path) -> impl FnOnce(E) -> Error {
    move |error| match error.into() {
        Error::Io(error) => {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Process,
                "a step of the installation failed on a file",
                os_error = error.raw_os_error(),
                development_detail = format!("{step} {}", path.display())
            );
            Error::Explained {
                outcome: Outcome::Failed,
                reason: format!("{step} {}: {error}", path.display()),
            }
        }
        other => other,
    }
}

/// Put `bytes` at `path` whole, for the administrators and `readers`: a crash leaves the old file
/// or the new one.
pub(super) fn replace(path: &Path, bytes: &[u8], readers: &[&str]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::malformed("install file parent"))?;
    let readers: Vec<_> = readers.iter().map(|sid| (*sid, Right::Read)).collect();
    let written = || -> Result<PathBuf> {
        let mut file = tempfile::Builder::new()
            .prefix(".rtkd-install-")
            .tempfile_in(parent)?;
        acl::administer(file.path(), &readers)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        Ok(file.keep().map_err(|error| error.error)?.1)
    };
    let new = written().map_err(during("writing what becomes", path))?;
    // `tempfile` would replace no file that somebody reads at that moment. This does.
    let moved = match fs::rename(&new, path) {
        // The retired image may still be running this installer, so leave it alone unless a move is
        // necessary: Windows replaces no program that runs, and lets it be moved.
        Err(_) if path == executable() && path.exists() => remove(&retired()).and_then(|()| {
            fs::rename(path, retired()).map_err(during("moving aside", path))?;
            fs::rename(&new, path).map_err(during("replacing", path))
        }),
        Err(_) => patiently(|| fs::rename(&new, path)).map_err(during("replacing", path)),
        Ok(()) => Ok(()),
    };
    if moved.is_err() {
        let _ = fs::remove_file(&new);
    }
    moved
}
/// For everyone to read, as every file of the installation without a secret is.
pub(super) const PUBLIC: &[&str] = &[acl::EVERYONE];

/// The executable that was replaced last.
fn retired() -> PathBuf {
    prefix().join("rtkd.replaced.exe")
}

pub(super) fn remove(path: &Path) -> Result<()> {
    match patiently(|| fs::remove_file(path)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(during("deleting", path)(error))
        }
        _ => Ok(()),
    }
}

/// Make `to` the same as the directory `from`, with every file's owner and permissions. A
/// service's own directories are closed to the administrators too, whom only the right to make
/// backups lets in; this tool has it and uses it.
fn mirror(from: &Path, to: &Path) -> Result<()> {
    let options = [
        "/MIR",
        "/B",
        "/COPY:DATSO",
        "/DCOPY:DAT",
        "/XJ",
        "/R:2",
        "/W:1",
        "/NP",
        "/NFL",
        "/NDL",
        "/NJH",
        "/NJS",
    ];
    let mut arguments = vec![from.as_os_str(), to.as_os_str()];
    arguments.extend(options.iter().map(OsStr::new));
    // Below eight it says only what there was to do.
    tool("robocopy.exe", &arguments, |code| (0..8).contains(&code))
}

/// Delete the directory at `path` with everything in it.
fn remove_tree(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        _ => return Err(Error::denied("a service's directory was replaced")),
    }
    let empty = tempfile::Builder::new()
        .prefix("empty-")
        .tempdir_in(installer())?;
    mirror(empty.path(), path)?;
    patiently(|| fs::remove_dir_all(path)).map_err(during("deleting", path))
}

/// Bytes the administrator named, from a source only read, never trusted for its location.
fn source(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path).map_err(during("opening", path))?;
    if !file.metadata()?.is_file() {
        return Err(Error::malformed("installer input is not a file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::malformed("installer input size"));
    }
    Ok(bytes)
}

fn decoded<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    rtk_codec::from_slice(bytes)
        .map_err(|_| Error::refused(Outcome::SignatureInvalid, "signed release record"))
}

/// Whether `path` is configuration an administrator gave earlier, which stays unless this run
/// replaces it.
fn configured(path: &Path) -> bool {
    let programs = path.starts_with(prefix());
    !programs && path != release()
}

fn write_receipt(written: &Receipt) -> Result<()> {
    let bytes =
        serde_json::to_vec_pretty(written).map_err(|_| Error::malformed("installation receipt"))?;
    replace(&receipt(), &bytes, PUBLIC)
}

/// A service's private seed, made once, for the accounts `readers`.
fn seed(service: Service, name: &str, readers: &[&str]) -> Result<Zeroizing<[u8; 32]>> {
    let path = credential_file(service, name);
    let mut seed = Zeroizing::new([0; 32]);
    match optional(fs::read(&path).map(Zeroizing::new).map_err(Error::Io))? {
        Some(held) if held.len() == 32 => seed.copy_from_slice(&held),
        Some(_) => return Err(Error::malformed("installed service credential")),
        None => rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
            .map_err(|_| Error::refused(Outcome::Failed, "service credential entropy"))?,
    }
    // Written again also when it is held: a service that was registered anew has the same account.
    replace(&path, &*seed, readers)?;
    Ok(seed)
}

/// Each service's own directory, and the seeds and the operator's credential.
fn provision(services: &BTreeSet<Service>, operator: &str) -> Result<()> {
    for service in services {
        let mut accounts = Vec::new();
        for name in [service.custodian_user(), service.user()] {
            let account = service_account(&name)?;
            let path = service_directory(&name);
            let others = [
                (account.as_str(), Right::Change),
                // What a client reads of its custodian's directory to know that it is private.
                (acl::EVERYONE, Right::Inspect),
            ];
            directory(&path, &others)?;
            accounts.push(account);
        }
        // The custodian and its client share the first; the client alone has the second.
        let accounts: Vec<&str> = accounts.iter().map(String::as_str).collect();
        seed(*service, "link", &accounts)?;
        if !service.credentials().contains(&"api") {
            continue;
        }
        let api = seed(*service, "api", &accounts[1..])?;
        let (_, token) = crate::api::bootstrap_token(api)?;
        replace(
            &operator_file(*service),
            token.authorization_header().as_str().as_bytes(),
            &[operator],
        )?;
    }
    Ok(())
}

/// Delete the Windows service `name`, which is stopped, and its directory.
fn unregister(manager: &ServiceManager, name: &str) -> Result<()> {
    if let Some(registered) = existing(manager, name)? {
        registered.delete().map_err(managed)?;
    }
    remove_tree(&service_directory(name))
}

/// Delete one service: its registrations, its directories with its keys, and its credentials.
fn remove_service(manager: &ServiceManager, receipt: &Receipt, service: Service) -> Result<()> {
    stop(manager, &BTreeSet::from([service]))?;
    if let Some(owned) = receipt.owned.get(&service.name()) {
        for unit in owned.units.iter().rev() {
            unregister(manager, &unit.name)?;
        }
    }
    for name in ["link", "api"] {
        remove(&credential_file(service, name))?;
    }
    remove(&service.configured("import-device", "rce"))?;
    remove(&operator_file(service))
}

// ---- Installing -------------------------------------------------------------------------------

/// The way back from an upgrade, on disk while there is one.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Undo {
    /// The installation that was whole before it.
    old: Receipt,
}
fn undo() -> Result<Option<Undo>> {
    optional(acl::read_administered(&undo_path(), MAX_FILE))?
        .map(|bytes| {
            serde_json::from_slice(&bytes)
                .map_err(|_| Error::malformed("the record of an unfinished upgrade"))
        })
        .transpose()
}

/// Delete [`Undo`], and only then what it would have gone back to.
fn give_up_undo() -> Result<()> {
    remove(&undo_path())?;
    for name in ["files", "state"] {
        let path = installer().join(name);
        remove_tree(&path)?;
        directory(&path, &[])?;
    }
    // While one is the program that runs now it cannot be deleted; the next run does.
    for path in [retired(), installer_program()] {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

/// Stop the services, save everything `old` consists of, and write [`Undo`] once all of it is
/// there. Nothing of the installation changes here.
fn prepare(manager: &ServiceManager, old: &Receipt) -> Result<()> {
    give_up_undo()?;
    for path in old.files.keys() {
        // One that is missing has nothing to keep; this run puts it back.
        let bytes = optional(acl::read_administered(path, MAX_EXECUTABLE))
            .map_err(during("reading", path))?;
        if let Some(bytes) = bytes {
            replace(&saved_file(path), &bytes, &[])?;
        }
    }
    let services = old.services()?;
    stop(manager, &services)?;
    for unit in old.owned.values().flat_map(|owned| &owned.units) {
        mirror(&service_directory(&unit.name), &saved_state(&unit.name))?;
    }
    let bytes = serde_json::to_vec_pretty(&Undo { old: old.clone() })
        .map_err(|_| Error::malformed("installation receipt"))?;
    replace(&undo_path(), &bytes, &[])
}

/// Which version an upgrade that did not finish left.
enum Settled {
    /// The one before it, whole.
    Back,
    /// The new one, because every service of it served.
    Kept,
    /// The new one, but for these services, which never served with it.
    Apart(BTreeSet<Service>),
}

/// Bring an upgrade that did not finish to one of its ends.
fn settle(manager: &ServiceManager) -> Result<Settled> {
    let undo = undo()?.ok_or_else(|| Error::malformed("no unfinished upgrade"))?;
    let current =
        read_receipt()?.ok_or_else(|| Error::denied("the installation receipt is missing"))?;
    let services = current.services()?;
    if current == undo.old {
        give_up_undo()?;
        start(manager, &services)?;
        return Ok(Settled::Back);
    }
    // One that is just starting may serve until it is stopped.
    stop(manager, &services)?;
    let stay = served(&services, &current.attempt)?;
    if current.progress == Progress::Complete && stay.len() == services.len() {
        give_up_undo()?;
        start(manager, &services)?;
        return Ok(Settled::Kept);
    }
    let back: BTreeSet<Service> = services.difference(&stay).copied().collect();
    go_back(manager, &current, &undo.old, &back)?;
    if stay.is_empty() {
        rtk_env::log::note!(
            Warn,
            rtk_env::log::Step::Process,
            "no service of the new version served; the previous version is installed again"
        );
        return Ok(Settled::Back);
    }
    rtk_env::log::note!(
        Warn,
        rtk_env::log::Step::Process,
        "services that never served with the new version are at the previous one again",
        count = back.len()
    );
    Ok(Settled::Apart(back))
}

/// What the installation is once `back`, the services of `failed` that never served, are as `old`
/// had them. With none left that served, that is `old` itself.
fn without(failed: &Receipt, old: &Receipt, back: &BTreeSet<Service>) -> Result<Receipt> {
    if failed.services()?.is_subset(back) {
        return Ok(old.clone());
    }
    let mut kept = failed.clone();
    kept.progress = Progress::Complete;
    kept.previous = BTreeMap::new();
    for service in back {
        kept.forget(*service);
        let name = service.name();
        if !old.services.contains(&name) {
            continue;
        }
        for path in old.files_of(*service) {
            if let Some(digest) = old.files.get(&path) {
                kept.files.insert(path, digest.clone());
            }
        }
        if let Some(owned) = old.owned.get(&name) {
            kept.owned.insert(name.clone(), owned.clone());
        }
        kept.services.insert(name);
    }
    Ok(kept)
}

/// Put what `old` had for the services `back` in place of what `failed` has for them. They are
/// stopped and never served. When no service of `failed` did, all of `old` comes back.
fn go_back(
    manager: &ServiceManager,
    failed: &Receipt,
    old: &Receipt,
    back: &BTreeSet<Service>,
) -> Result<()> {
    let end = without(failed, old, back)?;
    let whole = end == *old;
    eprintln!(
        "rtkd: putting the previous version back{}",
        if whole { "" } else { " for what did not start" }
    );
    let kept = end.services()?;
    let mut going = failed.clone();
    going.progress = Progress::Installing;
    for (path, digest) in &old.files {
        going
            .previous
            .entry(path.clone())
            .or_default()
            .insert(digest.clone());
    }
    // From here on no service starts, also after a restart of the computer.
    write_receipt(&going)?;
    for service in back.difference(&kept) {
        remove_service(manager, failed, *service)?;
        let _ = fs::remove_dir_all(service.directory());
    }
    for path in failed.files.keys() {
        if !end.files.contains_key(path) {
            remove(path)?;
        }
    }
    let returning: Vec<Service> = back.intersection(&kept).copied().collect();
    let own: BTreeSet<PathBuf> = returning
        .iter()
        .flat_map(|service| old.files_of(*service))
        .collect();
    for path in old.files.keys().filter(|path| whole || own.contains(*path)) {
        if let Some(bytes) = optional(acl::read_administered(&saved_file(path), MAX_EXECUTABLE))? {
            replace(path, &bytes, PUBLIC)?;
        } else if let Some(bytes) = optional(acl::read_administered(path, MAX_EXECUTABLE))? {
            let actual = hex(rtk_crypto::sha256(&bytes));
            if old.files.get(path) != Some(&actual) {
                if failed.files.get(path) != Some(&actual) {
                    return Err(Error::denied(
                        "an installation file changed during rollback",
                    ));
                }
                remove(path)?;
                rtk_env::log::note!(
                    Change,
                    rtk_env::log::Step::Process,
                    "removed a replacement for a previously missing installation file",
                    from = true,
                    to = false
                );
            }
        }
    }
    let units = |receipt: &Receipt, service: &Service| {
        receipt
            .owned
            .get(&service.name())
            .map(|owned| owned.units.clone())
            .unwrap_or_default()
    };
    for service in &returning {
        let had = units(old, service);
        for unit in units(failed, service) {
            if !had.iter().any(|kept| kept.name == unit.name) {
                unregister(manager, &unit.name)?;
            }
        }
        for unit in &had {
            register(manager, unit)?;
            let saved = saved_state(&unit.name);
            if saved.try_exists()? {
                mirror(&saved, &service_directory(&unit.name))?;
            }
        }
    }
    provision(&kept, &end.operator)?;
    write_receipt(&end)?;
    give_up_undo()?;
    start(manager, &kept)
}

/// Let the program that is to be installed, whose release was accepted as `digest`, do this run with
/// the same arguments. It checks everything again, from the administrators' own copy of it.
fn hand_over(program: &[u8], digest: [u8; 32], held: fs::File) -> Result<()> {
    use std::io::BufRead;
    let path = installer_program();
    replace(&path, program, PUBLIC)?;
    drop(held);
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Process,
        "the program that is to be installed goes on with the installation"
    );
    let ran = Command::new(&path)
        .args(std::env::args_os().skip(1))
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            let mut last = String::new();
            for line in std::io::BufReader::new(child.stderr.take().expect("piped")).lines() {
                if !last.is_empty() {
                    eprintln!("{last}");
                }
                last = line?;
            }
            Ok((child.wait()?, last))
        });
    // Until an upgrade is settled that program is the one to settle it.
    if let Ok(_lock) = lock()
        && undo()?.is_none()
    {
        remove(&path)?;
    }
    let (status, last) = ran?;
    super::handed_back(status, &last, || {
        Ok(read_receipt()?.is_some_and(|receipt| {
            receipt.progress == Progress::Complete
                && receipt.files.get(&executable()) == Some(&hex(digest))
        }))
    })
}

impl SystemInstaller {
    /// Everything this run puts in place, every input verified before the first change. The
    /// files of `old` that this run does not name stay, unless they are another build's.
    fn plan(
        &self,
        channel: &mut rtk_kt::ReleaseChannel,
        trust: &rtk_kt::ReleaseTrust,
        services: &BTreeSet<Service>,
        old: Option<&Receipt>,
    ) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut files = BTreeMap::new();
        let binary = match &self.executable {
            Some(path) => source(path, MAX_EXECUTABLE)?,
            // The version this host has, whole: a run that was cut off left the old or the new.
            None => {
                let old = old
                    .ok_or_else(|| Error::malformed("a first installation names its executable"))?;
                let bytes = acl::read_administered(&executable(), MAX_EXECUTABLE)?;
                if !old.recorded(&executable(), &hex(rtk_crypto::sha256(&bytes))) {
                    return Err(Error::denied("the installed executable was changed"));
                }
                bytes
            }
        };
        let digest = rtk_crypto::sha256(&binary);
        let held = |path: &Path| -> Result<Option<Vec<u8>>> {
            if old.is_none_or(|old| !old.files.contains_key(path)) {
                return Ok(None);
            }
            optional(acl::read_administered(path, MAX_FILE))
        };
        match &self.release {
            Some(path) => {
                let bytes = source(path, MAX_FILE)?;
                crate::release::accept_file(
                    channel,
                    trust,
                    &decoded(&bytes)?,
                    &binary,
                    rtk_env::SystemClock.now(),
                )
                .map_err(|error| {
                    Error::refused(
                        error.outcome(),
                        "the release signers, log, downgrade rule or pinned trust do not allow this executable",
                    )
                })?;
                files.insert(release(), bytes);
            }
            None => {
                if !channel
                    .has_trusted(trust)
                    .map_err(|error| Error::refused(error.outcome(), "release trust"))?
                {
                    return Err(Error::denied(
                        "another release trust comes only with a release whose signers changed it",
                    ));
                }
                if old.is_none_or(|old| !old.recorded(&executable(), &hex(digest))) {
                    return Err(Error::refused(
                        Outcome::SignatureInvalid,
                        "a new executable needs its release record",
                    ));
                }
                if let Some(bytes) = held(&release())? {
                    files.insert(release(), bytes);
                }
            }
        }
        files.insert(executable(), binary);
        let gateway = prefix().join("rtk-gateway.exe");
        let record = Service::Gateway.configured("release", "rce");
        let first = old.is_none_or(|r| !r.services.contains("gateway"));
        if let Some(given) = &self.gateway {
            let binary = source(&given.executable, MAX_EXECUTABLE)?;
            let proof = source(&given.release, MAX_FILE)?;
            let (mut releases, trust) = Self::channel(first, given.trust.as_deref(), "gateway-")?;
            crate::release::accept_file(
                &mut releases,
                &trust,
                &decoded(&proof)?,
                &binary,
                rtk_env::SystemClock.now(),
            )?;
            let pin = installer().join("gateway-release-trust.rce");
            let bytes = rtk_codec::to_vec(releases.trust())
                .map_err(|_| Error::malformed("gateway trust"))?;
            if acl::read_administered(&pin, MAX_FILE)? != bytes {
                replace(&pin, &bytes, &[])?;
            }
            files.insert(gateway, binary);
            files.insert(record, proof);
        } else if !first {
            for path in [gateway, record] {
                if !path.try_exists()? {
                    return Err(Error::denied("supply the missing gateway release again"));
                }
                let bytes = acl::read_administered(&path, MAX_EXECUTABLE)?;
                if old.and_then(|r| r.files.get(&path)) != Some(&hex(rtk_crypto::sha256(&bytes))) {
                    return Err(Error::denied("the installed gateway release changed"));
                }
                files.insert(path, bytes);
            }
        }
        files.insert(
            Service::Endpoint.configured("release-history", "rce"),
            super::release_history(channel)?,
        );
        let signers = channel
            .signers()
            .map_err(|error| Error::refused(error.outcome(), "release signers"))?;
        let covers = |bytes: &[u8]| -> Result<()> {
            decoded::<ConformanceRecord>(bytes)?
                .check(CONSTRUCTION, digest, &signers)
                .map_err(|_| {
                    Error::refused(
                        Outcome::SignatureInvalid,
                        "the conformance record does not cover this executable under the release signers",
                    )
                })
        };
        // The installed record stays while the build does; another build's says nothing about it.
        let record = match &self.conformance {
            Some(path) => {
                let bytes = source(path, MAX_FILE)?;
                covers(&bytes)?;
                Some(bytes)
            }
            // One service may be at the version before; whichever has this build has its record.
            None => {
                let mut found = None;
                for service in services {
                    found = held(&service.conformance())?
                        .filter(|bytes| covers(bytes).is_ok())
                        .or(found);
                }
                found
            }
        };
        match record {
            Some(bytes) => {
                for service in services {
                    files.insert(service.conformance(), bytes.clone());
                }
            }
            None => eprintln!(
                "rtkd: the keys do not count as separated from the operator's programs: no conformance record covers this build, so its services report SC-3 and refuse S2 uses until one is installed with --conformance"
            ),
        }
        let image = match &self.agent_image {
            Some(path) => Some(source(path, MAX_EXECUTABLE)?),
            None => held(&agent_image())?,
        };
        if let Some(bytes) = image {
            files.insert(agent_image(), bytes);
        }
        for (platform, path) in &self.bridges {
            let bytes = source(path, MAX_FILE)?;
            #[cfg(feature = "notify")]
            crate::bridge_role::BridgeConfig::parse(
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::malformed("bridge configuration"))?,
            )?;
            files.insert(
                Service::Bridge(*platform).configured("bridge", "toml"),
                bytes,
            );
        }
        for (service, path) in &self.networks {
            let bytes = source(path, MAX_FILE)?;
            crate::custody::decode_network_provision(&bytes)?;
            files.insert(service.configured("network", "rce"), bytes);
        }
        let mut anchors = BTreeMap::new();
        for (service, path) in &self.brokers {
            let (bytes, log) = super::given_broker(
                source(path, MAX_FILE)?,
                *service,
                self.kt_trust.contains_key(service),
                held,
            )?;
            if let Some(log) = log {
                files.insert(service.configured("kt-trust", "rce"), log);
            }
            if self.partner_orgs.contains_key(service) {
                anchors.insert(*service, bytes.clone());
            }
            files.insert(service.configured("broker", "rce"), bytes);
        }
        for (service, path) in &self.kt_trust {
            let bytes = source(path, MAX_FILE)?;
            crate::decode_trust_bundle(&bytes)
                .map_err(|outcome| Error::refused(outcome, "key-transparency trust"))?;
            files.insert(service.configured("kt-trust", "rce"), bytes);
        }
        for (service, path) in &self.partner_orgs {
            let bytes = source(path, MAX_FILE)?;
            let broker = match anchors.remove(service) {
                Some(bytes) => Some(bytes),
                None => held(&service.configured("broker", "rce"))?,
            };
            let previous = held(&service.configured("partner-orgs", "rce"))?;
            crate::partners::check_service(broker.as_deref(), &bytes, previous.as_deref())?;
            files.insert(service.configured("partner-orgs", "rce"), bytes);
        }
        for (service, directory) in &self.remote_custodians {
            // Its seed is there: a service has to stand before it is paired with another machine.
            let held = optional(fs::read(credential_file(*service, "link")).map_err(Error::Io))?
                .map(Zeroizing::new)
                .ok_or_else(super::not_installed_yet)?;
            let seed = Zeroizing::new(
                <[u8; 32]>::try_from(held.as_slice())
                    .map_err(|_| Error::malformed("installed service credential"))?,
            );
            files.insert(
                service.configured(super::elsewhere::KIND, "rce"),
                super::elsewhere::given(*service, directory, &seed)?,
            );
        }
        for (service, path) in &self.backup_keys {
            let bytes = source(path, MAX_FILE)?;
            files.insert(
                service.configured("backup-key", "rce"),
                super::given_backup_key(&bytes)?,
            );
        }
        Ok(files)
    }

    /// The operator's account, by its SID.
    fn operator(&self, old: Option<&Receipt>) -> Result<String> {
        let Some(name) = &self.operator else {
            return old.map(|old| old.operator.clone()).ok_or_else(|| {
                Error::malformed("a first installation names its operator account")
            });
        };
        let (sid, person) = rtk_ipc::account_named(name)
            .map_err(|_| Error::refused(Outcome::NotFound, "operator account"))?;
        // The built-in administrator's programs are elevated without a question.
        if !person
            || !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-")
            || sid.starts_with("S-1-5-21-") && sid.ends_with("-500")
        {
            return Err(Error::denied(
                "the operator has to be a person's account, and not the built-in administrator",
            ));
        }
        Ok(sid)
    }

    /// Install, or bring an existing installation to what this names.
    pub fn apply(&self) -> Result<()> {
        only_this_computer(&self.root)?;
        if self.cell_init.is_some() {
            return Err(Error::absent("T-CELL is built on Linux only"));
        }
        let manager = administrator()?;
        directories()?;
        let lock = lock()?;
        let mut old = read_receipt()?;
        if old
            .as_ref()
            .is_some_and(|old| old.progress == Progress::Removing)
        {
            return Err(Error::denied(
                "a removal was interrupted; run uninstall again first",
            ));
        }
        if undo()?.is_some() {
            eprintln!("rtkd: an earlier upgrade was cut off; settling that first");
            settle(&manager)?;
            old = read_receipt()?;
        }
        if let Some(receipt) = &mut old
            && !receipt.removing.is_empty()
        {
            finish_removing(&manager, receipt)?;
        }
        let (mut channel, trust) = Self::channel(old.is_none(), self.release_trust.as_deref(), "")?;
        let operator = self.operator(old.as_ref())?;
        let known = match &old {
            Some(old) => old.services()?,
            None => BTreeSet::new(),
        };
        let mut services = known.clone();
        services.insert(Service::Endpoint);
        if self.gateway.is_some() {
            services.insert(Service::Gateway);
        }
        services.extend(
            self.bridges
                .keys()
                .map(|platform| Service::Bridge(*platform)),
        );
        if self
            .networks
            .keys()
            .chain(self.brokers.keys())
            .chain(self.kt_trust.keys())
            .chain(self.partner_orgs.keys())
            .chain(self.backup_keys.keys())
            .chain(self.remote_custodians.keys())
            .any(|service| !services.contains(service))
        {
            return Err(Error::refused(Outcome::NotFound, "installed service"));
        }
        let plan = self.plan(&mut channel, &trust, &services, old.as_ref())?;
        let bytes =
            rtk_codec::to_vec(channel.trust()).map_err(|_| Error::malformed("release trust"))?;
        if acl::read_administered(&pinned_trust(), MAX_FILE)? != bytes {
            // The channel's own state decides. This file is for whoever reads what is pinned, and
            // for a channel whose state was lost.
            replace(&pinned_trust(), &bytes, &[])?;
            eprintln!(
                "rtkd: the release signers changed what this installation trusts: the log is now {:?}",
                channel.trust().origin
            );
        }
        let signers = channel
            .signers()
            .map_err(|error| Error::refused(error.outcome(), "release signers"))?;
        let program = plan
            .get(&executable())
            .ok_or_else(|| Error::malformed("installed executable"))?;
        let digest = rtk_crypto::sha256(program);
        if crate::process::file_digest(fs::File::open(crate::process::program()?)?)? != digest {
            drop(channel);
            return hand_over(program, digest, lock);
        }
        let mut receipt = Receipt::new(operator, signers);
        if receipt.operator_administers {
            eprintln!(
                "rtkd: the keys are not separated from the operator's programs: {ADMINISTERING_OPERATOR}"
            );
        }
        receipt.services = services.iter().map(|service| service.name()).collect();
        for (path, bytes) in &plan {
            receipt
                .files
                .insert(path.clone(), hex(rtk_crypto::sha256(bytes)));
        }
        for service in &services {
            receipt.files.insert(service.program(), hex(digest));
        }
        if let Some(old) = &old {
            // Attempts that were cut off add up: any of them may have left its bytes at a path.
            receipt.previous = old.previous.clone();
            for (path, digest) in &old.files {
                receipt
                    .previous
                    .entry(path.clone())
                    .or_default()
                    .insert(digest.clone());
                if configured(path) && !receipt.files.contains_key(path) {
                    receipt.files.insert(path.clone(), digest.clone());
                }
            }
        }
        for service in &services {
            let gateway = [prefix().join("rtk-gateway.exe")];
            let ending = format!("-{}", service.name());
            let its = |path: &&PathBuf| {
                path.starts_with(service.directory())
                    || *service == Service::Gateway && gateway.contains(path)
                    || path.starts_with(data())
                        && **path != Service::Endpoint.configured("release-history", "rce")
                        && path
                            .file_stem()
                            .is_some_and(|name| name.to_string_lossy().ends_with(&ending))
            };
            let owned = receipt.owned.entry(service.name()).or_default();
            owned.files = receipt.files.keys().filter(its).cloned().collect();
            owned.units = units(*service).into();
        }
        check_conflicts(&manager, &known, &services, &receipt, old.as_ref())?;

        let upgrade = old
            .as_ref()
            .filter(|old| old.progress == Progress::Complete);
        match upgrade {
            Some(old) => {
                if let Err(error) = prepare(&manager, old) {
                    // Without whole copies, on a full disk, the previous version simply goes on.
                    give_up_undo()?;
                    start(&manager, &known)?;
                    return Err(error);
                }
            }
            None => stop(&manager, &known)?,
        }
        let applied = write_receipt(&receipt)
            .and_then(|()| put_in_place(&manager, &plan, &receipt, &services))
            .and_then(|()| {
                receipt.progress = Progress::Complete;
                receipt.previous = BTreeMap::new();
                write_receipt(&receipt)?;
                start(&manager, &services)?;
                // Only wakes wait for it, and the next login starts it too.
                if starter_task(&["/Run"]).is_err() {
                    eprintln!("rtkd: the operator's agent starter runs from their next login on");
                }
                Ok(())
            });
        let Err(error) = applied else {
            return give_up_undo();
        };
        if upgrade.is_none() {
            // Once a service of a first installation served, there is something to keep: it stays
            // installed, and the next run is an upgrade that saves it.
            if receipt.progress == Progress::Complete {
                if !served(&services, &receipt.attempt)?.is_empty() {
                    return Err(error);
                }
                stop(&manager, &services)?;
            } else {
                let _ = stop(&manager, &services);
            }
            if receipt.progress != Progress::Complete
                || served(&services, &receipt.attempt)?.is_empty()
            {
                receipt.progress = Progress::Installing;
                write_receipt(&receipt)?;
            }
            return Err(error);
        }
        eprintln!("rtkd: the upgrade failed ({error})");
        Err(Error::Explained {
            outcome: error.outcome(),
            reason: match settle(&manager)? {
                Settled::Back => {
                    "the upgrade failed; the previous version is installed again".into()
                }
                Settled::Kept => {
                    "the new version is installed and every service of it began to serve, so the previous version is not put back; look at the services that do not run now".into()
                }
                Settled::Apart(back) => {
                    let names: Vec<String> = back.iter().map(|service| service.name()).collect();
                    format!(
                        "the new version is installed, but not for {}: what did not start with it runs the previous version again, with its data as it was, or is not there if this run was to add it. The next run of the installer tries again",
                        names.join(", ")
                    )
                }
            },
        })
    }

    /// The release channel this installation pinned, or the one this first run pins (§7.8), and the
    /// trust that the release has to lead to: the one given, or else the pinned one.
    fn channel(
        first: bool,
        source_trust: Option<&Path>,
        prefix: &str,
    ) -> Result<(rtk_kt::ReleaseChannel, rtk_kt::ReleaseTrust)> {
        let given = source_trust
            .map(|path| source(path, MAX_FILE))
            .transpose()?;
        let database = installer().join(format!("{prefix}release.db"));
        let pin = installer().join(format!("{prefix}release-trust.rce"));
        let pinned = if first {
            // Nothing is installed: what an earlier refused run named pins nothing.
            let given = given
                .as_ref()
                .ok_or_else(|| Error::malformed("a first installation pins its release trust"))?;
            let pinned: rtk_kt::ReleaseTrust = decoded(given)?;
            for suffix in ["", "-wal", "-shm"] {
                let mut path = database.clone().into_os_string();
                path.push(suffix);
                remove(Path::new(&path))?;
            }
            replace(&pin, given, &[])?;
            pinned
        } else {
            decoded(&acl::read_administered(&pin, MAX_FILE)?)?
        };
        let trust = match given {
            Some(given) => decoded(&given)?,
            None => pinned.clone(),
        };
        Ok((crate::release::open(&database, &pinned)?, trust))
    }
}

fn only_this_computer(root: &Path) -> Result<()> {
    if root != Path::new("/") {
        return Err(Error::absent(
            "a Windows system install is made on the computer it is for, without --root",
        ));
    }
    Ok(())
}

/// Services and files this installation did not make are never adopted: an uninstall must not
/// delete what it did not create, and an edited file is the administrator's.
fn check_conflicts(
    manager: &ServiceManager,
    known: &BTreeSet<Service>,
    services: &BTreeSet<Service>,
    receipt: &Receipt,
    old: Option<&Receipt>,
) -> Result<()> {
    for unit in services
        .difference(known)
        .flat_map(|service| units(*service))
    {
        if existing(manager, &unit.name)?.is_some() || service_directory(&unit.name).exists() {
            return Err(Error::denied("a service of this name already exists"));
        }
    }
    for path in receipt.files.keys().chain(receipt.previous.keys()) {
        if fs::symlink_metadata(path).is_err() {
            continue;
        }
        let Some(old) = old else {
            return Err(Error::denied("system installation file already exists"));
        };
        let present = acl::read_administered(path, MAX_EXECUTABLE)
            .map(|bytes| hex(rtk_crypto::sha256(&bytes)))
            .map_err(|_| Error::denied("an installed file is not the administrators' alone"))?;
        if !old.recorded(path, &present) && !receipt.recorded(path, &present) {
            return Err(Error::denied(
                "an installed file was changed; restore it, or uninstall after saving the edit",
            ));
        }
    }
    Ok(())
}

fn put_in_place(
    manager: &ServiceManager,
    plan: &BTreeMap<PathBuf, Vec<u8>>,
    receipt: &Receipt,
    services: &BTreeSet<Service>,
) -> Result<()> {
    let program = plan
        .get(&executable())
        .ok_or_else(|| Error::malformed("installed executable"))?;
    // Copies and not links: Windows deletes and replaces no name of a program that runs, and the
    // installed one may be what runs this.
    let programs: Vec<_> = services.iter().map(|service| service.program()).collect();
    let plan_and_programs = plan
        .iter()
        .chain(programs.iter().map(|path| (path, program)));
    for (path, bytes) in plan_and_programs {
        // What stays the same is left alone: it may be the program that runs now.
        let present = optional(acl::read_administered(path, MAX_EXECUTABLE))
            .map_err(during("reading", path))?;
        if present.as_ref() == Some(bytes) {
            continue;
        }
        if let Some(parent) = path.parent()
            && parent.starts_with(prefix())
        {
            directory(parent, &[(acl::EVERYONE, Right::Read)])?;
        }
        replace(path, bytes, PUBLIC)?;
    }
    for path in receipt.previous.keys() {
        if !receipt.files.contains_key(path) {
            remove(path)?;
        }
    }
    for unit in services.iter().flat_map(|service| units(*service)) {
        register(manager, &unit)?;
    }
    if plan.contains_key(&agent_image()) {
        register(manager, &launcher())?;
        let account = service_account(LAUNCHER)?;
        directory(
            &service_directory(LAUNCHER),
            &[(account.as_str(), Right::Change)],
        )?;
    }
    provision(services, &receipt.operator)?;
    register_starter(&receipt.operator)
}

/// Refuse to remove `paths` where another hand changed one of them.
fn unchanged<'a>(receipt: &Receipt, paths: impl Iterator<Item = &'a PathBuf>) -> Result<()> {
    for path in paths {
        let Some(bytes) = optional(acl::read_administered(path, MAX_EXECUTABLE))? else {
            continue;
        };
        if !receipt.recorded(path, &hex(rtk_crypto::sha256(&bytes))) {
            return Err(Error::denied(
                "an installed file was changed; preserve the edit and restore the file first",
            ));
        }
    }
    Ok(())
}

/// Remove `services` with their state, keys and accounts. Every other service goes on, with all it
/// has. An interrupted removal is finished by the next run of the installer, whatever it is for.
pub fn remove_services(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    only_this_computer(root)?;
    let manager = administrator()?;
    if !receipt().try_exists()? {
        return Err(Error::refused(Outcome::NotFound, "installation"));
    }
    directories()?;
    let _lock = lock()?;
    if undo()?.is_some() {
        eprintln!("rtkd: an earlier upgrade was cut off; settling that first");
        settle(&manager)?;
    }
    let mut receipt =
        read_receipt()?.ok_or_else(|| Error::refused(Outcome::NotFound, "installation"))?;
    if receipt.progress != Progress::Complete {
        return Err(Error::denied(
            "a run of the installer was cut off; finish that one, or uninstall",
        ));
    }
    if services.contains(&Service::Endpoint) {
        return Err(Error::denied(
            "the other services need the endpoint; --uninstall removes everything",
        ));
    }
    if !services.is_subset(&receipt.services()?) {
        return Err(Error::refused(Outcome::NotFound, "installed service"));
    }
    let files: BTreeSet<PathBuf> = services.iter().flat_map(|s| receipt.files_of(*s)).collect();
    unchanged(&receipt, files.iter())?;
    receipt.removing.extend(services.iter().map(|s| s.name()));
    write_receipt(&receipt)?;
    finish_removing(&manager, &mut receipt)
}

/// Do what the receipt says is being removed. From when it says so no such service starts.
fn finish_removing(manager: &ServiceManager, receipt: &mut Receipt) -> Result<()> {
    let going: BTreeSet<Service> = receipt
        .removing
        .iter()
        .map(|name| Service::parse(name))
        .collect::<Result<_>>()?;
    for service in &going {
        remove_service(manager, receipt, *service)?;
        for path in receipt.files_of(*service) {
            remove(&path)?;
        }
        let _ = fs::remove_dir(service.directory());
        if *service == Service::Gateway {
            // Another gateway pins its own releases.
            for name in [
                "release-trust.rce",
                "release.db",
                "release.db-wal",
                "release.db-shm",
            ] {
                remove(&installer().join(format!("gateway-{name}")))?;
            }
        }
        receipt.forget(*service);
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Process,
            "removed an installed service with its keys; the others go on"
        );
    }
    write_receipt(receipt)?;
    // Stopping a service stops the launcher they share too.
    if receipt.progress == Progress::Complete {
        start(manager, &receipt.services()?)?;
    }
    Ok(())
}

/// Remove the installation: its services, their state and keys, and every file it put in place.
/// A file another hand changed stops the removal before it starts. An interrupted removal is
/// finished by running it again.
pub fn uninstall(root: &Path) -> Result<()> {
    only_this_computer(root)?;
    let manager = administrator()?;
    // Avoid creating an empty installation on a machine with nothing to remove.
    if !receipt().try_exists()? {
        return Err(Error::refused(Outcome::NotFound, "installation"));
    }
    directories()?;
    let lock = lock()?;
    let mut removing =
        read_receipt()?.ok_or_else(|| Error::refused(Outcome::NotFound, "installation"))?;
    unchanged(
        &removing,
        removing.files.keys().chain(removing.previous.keys()),
    )?;
    removing.progress = Progress::Removing;
    write_receipt(&removing)?;
    // An interrupted run may not have made them.
    let _ = starter_task(&["/End"]);
    let _ = starter_task(&["/Delete", "/F"]);
    if let Some(registered) = existing(&manager, LAUNCHER)? {
        stop(&manager, &BTreeSet::new())?;
        registered.delete().map_err(managed)?;
        remove_tree(&service_directory(LAUNCHER))?;
    }
    for service in removing.services()? {
        remove_service(&manager, &removing, service)?;
    }
    for path in removing.files.keys().chain(removing.previous.keys()) {
        if *path != executable() {
            remove(path)?;
        }
    }
    for service in removing.services()? {
        let _ = fs::remove_dir(service.directory());
    }
    // This may be the program that runs now, whose file can be moved and not deleted.
    for path in [retired(), installer_program()] {
        let _ = fs::remove_file(path);
    }
    if fs::remove_file(executable()).is_err() {
        let aside = windows()
            .join("Temp")
            .join(format!("rtkd-removed-{}.exe", removing.attempt));
        fs::rename(executable(), &aside).map_err(during("moving aside", &executable()))?;
        eprintln!("rtkd: delete {} yourself", aside.display());
    }
    // Only what this installation put there was removed.
    let _ = fs::remove_dir(prefix());
    // The receipt goes last: until then a run started again finishes the removal. An unfinished
    // upgrade's copies hold keys, so they go before it.
    for name in ["files", "state"] {
        remove_tree(&installer().join(name))?;
    }
    for name in ["credentials", "operator", "services"] {
        let path = data().join(name);
        patiently(|| fs::remove_dir_all(&path)).map_err(during("deleting", &path))?;
    }
    drop(lock);
    patiently(|| fs::remove_dir_all(installer())).map_err(during("deleting", &installer()))?;
    remove(&receipt())?;
    // Anything an administrator added beside it stays.
    let _ = fs::remove_dir(data());
    Ok(())
}
