//! An applied Windows system install as its running services and its operator's CLI use it
//! (PRD §17.5, §20.1): its names, the administrators' receipt and whether what it records is still
//! in place, and each process's life under the service manager.
//!
//! Every service runs under a virtual account of its own, `NT SERVICE\<name>`, which has no
//! password and nobody can log on with. A custodian's keys are in a directory only its account
//! can open, under that account's data protection, and its one pipe admits only its client.
use super::{CONSTRUCTION, Service, windows_acl as acl};
use crate::{Error, Result, process::file_digest};
use rtk_crypto::private_fs::{canonical, in_container};
use rtk_env::log::{Step, note};
use rtk_kt::ReleaseSignerSet;
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::File,
    io::Read,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, OnceLock, PoisonError},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use windows_service::{
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};
use zeroize::Zeroizing;

const RECEIPT_VERSION: u32 = 2;
/// The largest executable an installation takes.
pub(super) const MAX_EXECUTABLE: u64 = 2 * 1024 * 1024 * 1024;
/// The largest configuration file or record.
pub(super) const MAX_FILE: u64 = 1024 * 1024;

/// A directory of Windows itself, by the machine's own registry: an environment variable is the
/// person's to set, also for a program that they start elevated.
fn system_directory(key: &str, value: &str, usual: &str) -> PathBuf {
    windows_registry::LOCAL_MACHINE
        .open(key)
        .and_then(|key| key.get_string(value))
        .map(PathBuf::from)
        .ok()
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| usual.into())
}
/// Where the installed executable lives, so that no service or agent can replace what runs.
pub(super) fn prefix() -> &'static Path {
    static PREFIX: LazyLock<PathBuf> = LazyLock::new(|| {
        system_directory(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            "ProgramFilesDir",
            r"C:\Program Files",
        )
        .join("Ratatoskr")
    });
    &PREFIX
}
/// Everything else of the installation: configuration, receipt, credentials and state.
pub(super) fn data() -> &'static Path {
    static DATA: LazyLock<PathBuf> = LazyLock::new(|| {
        system_directory(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
            "Common AppData",
            r"C:\ProgramData",
        )
        .join("Ratatoskr")
    });
    &DATA
}
pub(super) fn windows() -> &'static Path {
    static WINDOWS: LazyLock<PathBuf> = LazyLock::new(|| {
        system_directory(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "SystemRoot",
            r"C:\Windows",
        )
    });
    &WINDOWS
}

pub(super) fn executable() -> PathBuf {
    prefix().join("rtkd.exe")
}
pub(super) fn receipt() -> PathBuf {
    data().join("install.json")
}
pub(super) fn release() -> PathBuf {
    data().join("release.rce")
}
/// The program that is being installed, while it installs itself.
pub(super) fn installer_program() -> PathBuf {
    prefix().join("rtkd.installer.exe")
}
pub(crate) fn credential_file(service: Service, name: &str) -> PathBuf {
    data()
        .join("credentials")
        .join(format!("{}.{name}", service.name()))
}
pub(super) fn operator_file(service: Service) -> PathBuf {
    data()
        .join("operator")
        .join(format!("{}.authorization", service.name()))
}
/// The administrators' own installer, once something is installed: while an upgrade is not finished
/// the one that began it.
pub fn own_installer() -> Option<PathBuf> {
    [installer_program(), executable()]
        .into_iter()
        .find(|path| path.exists())
}

/// The directory of the Windows service `name`: its account's to use, and the administrators'.
pub(super) fn service_directory(name: &str) -> PathBuf {
    data().join("services").join(name)
}
/// The Windows service of the sandbox launcher, and its account's name.
pub const LAUNCHER: &str = "rtk-launcher";
/// The path that names the pipe the sandbox launcher takes orders on.
pub fn launcher_socket() -> PathBuf {
    service_directory(LAUNCHER)
        .join("run")
        .join("launcher.sock")
}
/// The saved image of the machines it starts.
pub(crate) fn agent_image() -> PathBuf {
    prefix().join("agent-image.tar")
}
/// The full SID of a service's virtual account, which exists as long as the service does.
pub(super) fn service_account(name: &str) -> Result<String> {
    rtk_ipc::account_named(&format!(r"NT SERVICE\{name}"))
        .map(|(sid, _)| sid)
        .map_err(|_| Error::absent("an installed service account is missing"))
}

impl Service {
    /// What only this service runs: the program its Windows services name and the record of what the
    /// build earns, so that one service can stay at the version before or be removed alone.
    pub fn directory(self) -> PathBuf {
        prefix().join(self.name())
    }
    pub fn program(self) -> PathBuf {
        self.directory().join("rtkd.exe")
    }
    pub(super) fn conformance(self) -> PathBuf {
        self.directory().join("conformance.rce")
    }
    /// The Windows service that is this service's custodian, and its account's name.
    pub fn custodian_user(self) -> String {
        self.custody_account()
    }
    /// The service's private state. Its own first start makes it, so that it is its account's.
    pub fn state(self) -> PathBuf {
        service_directory(&self.user()).join("state")
    }
    /// The path that names the local API's pipe its operator reaches it by.
    pub fn api_socket(self) -> PathBuf {
        service_directory(&self.user())
            .join("run")
            .join("rtkd.sock")
    }
    /// The path that names the pipe it takes in the starter of its operator by
    /// ([`crate::agent::starter`]).
    pub fn starter_socket(self) -> PathBuf {
        service_directory(&self.user())
            .join("run")
            .join("starter.sock")
    }
    /// The directory the keys of the custodian that serves it are under: private to that
    /// custodian's account, and what a client observes to verify that they are.
    pub fn custody_root(self) -> PathBuf {
        service_directory(&self.custodian_user())
    }
    pub fn custodian_state(self) -> PathBuf {
        self.custody_root().join("state")
    }
    /// The path that names the one pipe that custodian takes its client's calls on.
    pub fn custodian_socket(self) -> PathBuf {
        self.custody_root().join("run").join("control.sock")
    }
    /// The service whose private state `directory` is.
    pub(crate) fn of_state(directory: &Path) -> Option<Self> {
        let same = |state: PathBuf| canonical(state).is_ok_and(|state| state == directory);
        Self::all().find(|service| same(service.state()) || same(service.custodian_state()))
    }
    /// Its file of the administrator's configuration.
    pub fn configured(self, kind: &str, extension: &str) -> PathBuf {
        data().join(format!("{kind}-{}.{extension}", self.name()))
    }
}

/// How far an installer got. Only a complete installation can earn a class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Progress {
    /// Files are being put in place, first or as an upgrade.
    Installing,
    Complete,
    /// The installation is being removed.
    Removing,
}

/// A Windows service of this installation: an installed service, or its custodian.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Unit {
    pub name: String,
    pub description: String,
    pub program: PathBuf,
    pub arguments: Vec<String>,
    pub needs: Option<String>,
}

/// What one service alone has: files the installer put in place for it, and its Windows services
/// as they were registered, the custodian first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owned {
    pub files: BTreeSet<PathBuf>,
    pub units: Vec<Unit>,
}

/// What the installer recorded: the administrators', readable by everyone, and without a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub version: u32,
    pub progress: Progress,
    pub services: BTreeSet<String>,
    /// The SID of the account whose processes may use the services' local APIs (§4.9).
    pub operator: String,
    /// Whether that account's programs could make themselves administrators when this was
    /// installed. [`Installation::verify`] asks again.
    pub operator_administers: bool,
    /// The release signers in force (§7.8).
    pub release_signers: ReleaseSignerSet,
    /// SHA-256 of every file this installation put in place, by absolute path.
    pub files: BTreeMap<PathBuf, String>,
    /// While installing: every digest an earlier version, or an attempt that was cut off, may have
    /// left at a path.
    pub previous: BTreeMap<PathBuf, BTreeSet<String>>,
    /// Which of the files, and which Windows services, belong to one of the services alone.
    pub owned: BTreeMap<String, Owned>,
    /// Services that are being removed while the others go on.
    pub removing: BTreeSet<String>,
    /// The run that made this installation ([`Installation::mark_serving`]).
    pub attempt: String,
}
impl Receipt {
    pub fn new(operator: String, release_signers: ReleaseSignerSet) -> Self {
        Self {
            version: RECEIPT_VERSION,
            progress: Progress::Installing,
            services: BTreeSet::new(),
            // An answer that cannot be had counts as yes.
            operator_administers: acl::administers(&operator).unwrap_or(true),
            operator,
            release_signers,
            files: BTreeMap::new(),
            previous: BTreeMap::new(),
            owned: BTreeMap::new(),
            removing: BTreeSet::new(),
            attempt: format!(
                "{:016x}",
                rand_core::RngCore::next_u64(&mut rand_core::OsRng)
            ),
        }
    }
    /// Whether this installation, or one it replaces, put `digest` at `path`.
    pub fn recorded(&self, path: &Path, digest: &String) -> bool {
        self.files.get(path) == Some(digest)
            || self
                .previous
                .get(path)
                .is_some_and(|digests| digests.contains(digest))
    }
    pub fn services(&self) -> Result<BTreeSet<Service>> {
        self.services
            .iter()
            .map(|name| Service::parse(name))
            .collect()
    }
    /// The files that are `service`'s alone.
    pub fn files_of(&self, service: Service) -> BTreeSet<PathBuf> {
        self.owned
            .get(&service.name())
            .map(|owned| owned.files.clone())
            .unwrap_or_default()
    }
    /// Take `service` out of the record, with what is its alone.
    pub fn forget(&mut self, service: Service) {
        let name = service.name();
        for path in self.files_of(service) {
            self.files.remove(&path);
            self.previous.remove(&path);
        }
        self.owned.remove(&name);
        self.services.remove(&name);
        self.removing.remove(&name);
    }
    /// What concerns `service`: all but what other services have alone. While that stays the same
    /// another one may come, go or change.
    pub fn concerning(&self, service: Option<Service>) -> Result<Self> {
        let mut record = self.clone();
        for other in self.services()? {
            if Some(other) != service {
                record.forget(other);
            }
        }
        Ok(record)
    }
}

pub(super) fn hex(digest: [u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(&digest)
}

/// `None` where the file does not exist.
pub(super) fn optional<T>(read: Result<T>) -> Result<Option<T>> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(super) fn read_receipt() -> Result<Option<Receipt>> {
    let Some(bytes) = optional(acl::read_administered(&receipt(), MAX_FILE))? else {
        return Ok(None);
    };
    let receipt: Receipt =
        serde_json::from_slice(&bytes).map_err(|_| Error::malformed("installation receipt"))?;
    if receipt.version != RECEIPT_VERSION {
        return Err(Error::absent("installation receipt of another version"));
    }
    receipt.services()?;
    Ok(Some(receipt))
}

/// In a service's directory: the attempt under which it last began to act for someone.
fn served_mark(service: Service) -> PathBuf {
    service_directory(&service.user()).join("served")
}

/// Those of `services` that began to act for someone under `attempt`.
pub(super) fn served(services: &BTreeSet<Service>, attempt: &str) -> Result<BTreeSet<Service>> {
    super::read_served(services, attempt, |service| {
        File::open(served_mark(service))
    })
}

/// What identifies an unchanged file without reading it again: only an administrator could change
/// its contents.
type Stamp = (u64, u64, u64);

/// The installation this process belongs to.
pub struct Installation {
    receipt: Receipt,
    /// The service this process is, or whose custodian it is.
    service: Option<Service>,
    operator: u32,
    build: [u8; 32],
    /// The files whose recorded digest was checked, and what they looked like then.
    checked: Mutex<BTreeMap<PathBuf, Stamp>>,
}
impl Installation {
    /// Read the installation this host has, without yet verifying it.
    pub fn load() -> Result<Self> {
        Self::read(None)
    }
    fn read(service: Option<Service>) -> Result<Self> {
        let receipt = read_receipt()?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "no system installation"))?;
        for installed in receipt.services()? {
            for unit in [installed.user(), installed.custodian_user()] {
                rtk_ipc::contained(&service_account(&unit)?, &unit, &service_directory(&unit));
            }
        }
        let build = receipt
            .files
            .get(&service.map_or_else(executable, Service::program))
            .and_then(|digest| data_encoding::HEXLOWER.decode(digest.as_bytes()).ok())
            .and_then(|digest| digest.try_into().ok())
            .ok_or_else(|| Error::malformed("installation receipt executable"))?;
        Ok(Self {
            // The first account a service numbers, so that its number is the same at every start.
            operator: rtk_ipc::account_id(&receipt.operator)?,
            build,
            receipt,
            service,
            checked: Mutex::default(),
        })
    }
    pub fn construction(&self) -> &'static str {
        CONSTRUCTION
    }
    pub fn in_container(&self) -> bool {
        false
    }
    /// [`Self::load`] for a process that uses the installation without being one of its services.
    pub fn whole() -> Result<Self> {
        Self::read(None)?.finished()
    }
    /// [`Self::load`] for `service` or its custodian, which is about to start: nothing starts while a run of the
    /// installer is not finished, because files and stores may belong to different versions.
    pub fn for_service(service: Service) -> Result<Self> {
        let installation = Self::read(Some(service))?.finished()?;
        if installation.receipt.removing.contains(&service.name()) {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "this service is being removed; run the installer again as an administrator to finish that",
            ));
        }
        Ok(installation)
    }
    fn finished(self) -> Result<Self> {
        if self.receipt.progress != Progress::Complete {
            eprintln!(
                "rtkd: an installation or upgrade was cut off, and nothing starts until it is settled; run `rtkd install --system` again as an administrator"
            );
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "a run of the installer was cut off; run it again as an administrator",
            ));
        }
        Ok(self)
    }
    /// Record that this installation begins to act for someone. From here on an upgrade cannot be
    /// taken back.
    pub fn mark_serving(&self, service: Service) -> Result<()> {
        let mark = served_mark(service);
        let mut file = tempfile::NamedTempFile::new_in(service_directory(&service.user()))?;
        std::io::Write::write_all(&mut file, self.receipt.attempt.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(mark).map_err(|error| error.error)?;
        Ok(())
    }
    /// The account whose processes may use the services' local APIs.
    pub fn operator_uid(&self) -> u32 {
        self.operator
    }
    /// No installation keeps an account apart for the person here yet, so a security key never
    /// counts as apart from the agents.
    pub fn person_uid(&self) -> Option<u32> {
        None
    }
    pub(crate) fn agents_apart(&self) -> bool {
        false
    }
    /// Whether `uid` is an account of this installation's services and custodians.
    pub(crate) fn is_service(&self, uid: u32) -> bool {
        self.launcher_clients()
            .is_ok_and(|accounts| accounts.contains(&uid))
    }
    /// The account of the sandbox launcher, where this installation has one.
    pub(crate) fn launcher_uid(&self) -> Result<u32> {
        if !self.receipt.files.contains_key(&agent_image()) {
            return Err(Error::absent(super::NO_AGENT_IMAGE));
        }
        Ok(rtk_ipc::account_id(&service_account(LAUNCHER)?)?)
    }
    /// Who may order a machine.
    pub(crate) fn launcher_clients(&self) -> Result<Vec<u32>> {
        let mut accounts = Vec::new();
        for service in self.receipt.services()? {
            accounts.extend([self.service_uid(service)?, self.custodian_uid(service)?]);
        }
        Ok(accounts)
    }
    /// The account of the custodian that serves `service`.
    pub fn custodian_uid(&self, service: Service) -> Result<u32> {
        self.account(service, &service.custodian_user())
    }
    pub fn service_uid(&self, service: Service) -> Result<u32> {
        self.account(service, &service.user())
    }
    fn account(&self, service: Service, name: &str) -> Result<u32> {
        if !self.receipt.services.contains(&service.name()) {
            return Err(Error::refused(Outcome::NotFound, "installed service"));
        }
        Ok(rtk_ipc::account_id(&service_account(name)?)?)
    }
    pub(crate) fn verify_gateway_account(&self) -> Result<()> {
        let account = service_account(&Service::Gateway.user())?;
        let own = rtk_ipc::account_id(&account)?;
        if own != rtk_ipc::current_user_id()
            || own == self.operator
            || own == self.custodian_uid(Service::Gateway)?
        {
            return Err(Error::absent("gateway virtual account separation"));
        }
        acl::check_private(&service_directory(&Service::Gateway.user()), &account)
    }
    pub(crate) fn gateway_program(&self) -> Result<PathBuf> {
        let path = prefix().join("rtk-gateway.exe");
        let file = acl::open_administered(&path)?;
        if self.receipt.files.get(&path) != Some(&hex(file_digest(file)?)) {
            return Err(Error::denied("the installed gateway changed"));
        }
        Ok(path)
    }
    /// SHA-256 of the program this service runs, or of the installed executable.
    pub fn build(&self) -> [u8; 32] {
        self.build
    }

    /// Whether the installation is whole: what the receipt says of this service is what it started
    /// under and records a finished installation, the operator's programs cannot make themselves
    /// administrators, and every listed file is present, unchanged and only the administrators'
    /// to change. Any defect is `capability-absent`: the construction is not there.
    pub fn verify(&self) -> Result<()> {
        let damaged = |reason| Error::absent(reason);
        let current = read_receipt()
            .map_err(|_| {
                damaged("the installation receipt cannot be read or is not the administrators'")
            })?
            .ok_or_else(|| damaged("the installation receipt is missing"))?;
        let own = self.receipt.concerning(self.service)?;
        if current.concerning(self.service)? != own {
            return Err(damaged(
                "the installation changed since this service started; restart it",
            ));
        }
        if current.progress != Progress::Complete {
            return Err(damaged("the installation is not complete"));
        }
        let administers = current.operator_administers
            || acl::administers(&current.operator).map_err(|error| {
                note!(
                    Refused,
                    Step::Process,
                    "Windows did not say whether the operator administers this computer",
                    outcome = rtk_types::HasOutcome::outcome(&error),
                    development_detail = error.to_string()
                );
                damaged(
                    "Windows did not say whether the operator's account administers this computer",
                )
            })?;
        if administers {
            return Err(damaged(super::windows_install::ADMINISTERING_OPERATOR));
        }
        let mut checked = self.checked.lock().unwrap_or_else(PoisonError::into_inner);
        for (path, digest) in &own.files {
            let file = acl::open_administered(path).map_err(|_| {
                damaged("an installed file is missing or another account can change it")
            })?;
            let metadata = file.metadata()?;
            let now = (
                metadata.file_size(),
                metadata.creation_time(),
                metadata.last_write_time(),
            );
            if checked.get(path) == Some(&now) {
                continue;
            }
            if hex(file_digest(file)?) != *digest {
                return Err(damaged("an installed file is not the one installed"));
            }
            checked.insert(path.clone(), now);
        }
        Ok(())
    }

    /// Whether this process runs the installed executable, which only administrators can replace.
    pub fn verify_self(&self) -> Result<()> {
        if self.service.is_some() && !in_container() {
            return Err(Error::absent("the service requires an AppContainer token"));
        }
        let own = canonical(crate::process::program()?)?;
        let installed = self.service.map_or_else(executable, Service::program);
        if own != canonical(installed)? || file_digest(File::open(own)?)? != self.build {
            return Err(Error::absent(
                "this process is not running the installed executable",
            ));
        }
        Ok(())
    }

    /// The release signers' record that the harness proved this construction with exactly the
    /// installed build (§25 F2).
    pub fn conformance(&self) -> Result<ConformanceRecord> {
        let service = self
            .service
            .ok_or_else(|| Error::absent("only an installed service has a class"))?;
        let record: ConformanceRecord = acl::read_administered(&service.conformance(), MAX_FILE)
            .ok()
            .and_then(|bytes| rtk_codec::from_slice(&bytes).ok())
            .ok_or_else(|| {
                Error::absent("no release-signed conformance record for this build is installed")
            })?;
        record
            .check(
                self.construction(),
                self.build,
                &self.receipt.release_signers,
            )
            .map_err(|_| {
                Error::absent("the installed conformance record does not cover this build")
            })?;
        Ok(record)
    }
}

/// How the installation's operator reaches one of its services.
pub struct Access {
    pub socket: PathBuf,
    pub server_uid: u32,
    pub custodian_uid: u32,
    /// The complete `Authorization` value.
    pub authorization: Zeroizing<String>,
}
impl Access {
    /// Read the operator's credential for `service`. Only the installed operator account, or an
    /// administrator, can.
    pub fn load(service: Service) -> Result<Self> {
        let installation = Installation::whole()?;
        let mut authorization = Zeroizing::new(String::new());
        File::open(operator_file(service))?
            .take(4096)
            .read_to_string(&mut authorization)?;
        Ok(Self {
            socket: service.api_socket(),
            server_uid: installation.service_uid(service)?,
            custodian_uid: installation.custodian_uid(service)?,
            authorization,
        })
    }
}

/// Open the token that the custodian with the local number `custodian` left at `path` for this
/// account ([`leave_token`]).
pub fn open_token(path: &Path, custodian: u32) -> Result<File> {
    acl::open_handed(path, &rtk_ipc::account_sid(custodian)?)
}
/// Leave `token` at `path`, in this service's own directory, for the operator to read. Windows
/// lets an account open a file it may read by its full name, also below a directory it may not
/// list.
pub(crate) fn leave_token(path: &Path, token: &[u8], operator: &str) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
        .open(path)?;
    acl::hand_to(&mut file, operator)?;
    std::io::Write::write_all(&mut file, token)?;
    file.sync_all()?;
    Ok(())
}

/// Bring the administrator's configuration of `kind` for `service` into the service's own state as
/// `target`, where the rest of the daemon reads it.
pub fn adopt(service: Service, kind: &str, target: &Path) -> Result<()> {
    let Some(bytes) = optional(acl::read_administered(
        &service.configured(kind, "rce"),
        MAX_FILE,
    ))?
    else {
        return Ok(());
    };
    let directory = target
        .parent()
        .ok_or_else(|| Error::malformed("service state"))?;
    rtk_ipc::ensure_secure_socket_dir(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.as_file().sync_all()?;
    file.persist(target).map_err(|error| error.error)?;
    Ok(())
}

/// The administrator's configuration of `kind` for `service`, if there is one.
pub(super) fn configuration(service: Service, kind: &str) -> Result<Option<Vec<u8>>> {
    record_file(&service.configured(kind, "rce"))
}
/// What an administrator wrote at `path`, if anything.
pub(super) fn record_file(path: &Path) -> Result<Option<Vec<u8>>> {
    optional(acl::read_administered(path, MAX_FILE))
}

/// The installed service whose state is `state` and whose remote broker the administrator set:
/// [`adopt`] writes that over the service's own at every start.
pub fn administered(state: &Path) -> Result<Option<Service>> {
    let state = canonical(state)?;
    for service in Service::all() {
        if canonical(service.state()).is_ok_and(|held| held == state)
            && service.configured("broker", "rce").try_exists()?
        {
            return Ok(Some(service));
        }
    }
    Ok(None)
}

// ---- Life under the service manager -----------------------------------------------------------

/// What the service manager runs in this process, once.
struct Work {
    /// The Windows service's name.
    name: String,
    /// The installed service it is, or whose custodian it is. The sandbox launcher is neither.
    service: Option<Service>,
    body: Box<dyn FnOnce() -> Result<()> + Send>,
}
static WORK: Mutex<Option<Work>> = Mutex::new(None);
static SERVING: OnceLock<Service> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
static STOP: LazyLock<CancellationToken> = LazyLock::new(CancellationToken::new);

/// How long a service may take to start or to stop before the service manager gives up on it.
const PATIENCE: Duration = Duration::from_secs(120);

fn report(state: ServiceState, exit: u32) {
    let running = state == ServiceState::Running;
    let status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: match exit {
            0 => ServiceExitCode::NO_ERROR,
            exit => ServiceExitCode::ServiceSpecific(exit),
        },
        checkpoint: 0,
        wait_hint: if running || state == ServiceState::Stopped {
            Duration::ZERO
        } else {
            PATIENCE
        },
        process_id: None,
    };
    if let Some(handle) = STATUS.get()
        && let Err(error) = handle.set_service_status(status)
    {
        note!(
            Warn,
            Step::Process,
            "the service manager was not told",
            os_error = match &error {
                windows_service::Error::Winapi(error) => error.raw_os_error(),
                _ => None,
            }
        );
    }
}

windows_service::define_windows_service!(service_entry, service_main);

fn service_main(_: Vec<OsString>) {
    let Some(work) = WORK.lock().unwrap_or_else(PoisonError::into_inner).take() else {
        return;
    };
    let handler = |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            report(ServiceState::StopPending, 0);
            STOP.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let handle = match service_control_handler::register(&work.name, handler) {
        Ok(handle) => handle,
        Err(error) => {
            note!(
                Error,
                Step::Process,
                "the service manager takes no control handler; the service does not run",
                os_error = match &error {
                    windows_service::Error::Winapi(error) => error.raw_os_error(),
                    _ => None,
                }
            );
            return;
        }
    };
    let _ = STATUS.set(handle);
    if let Some(service) = work.service {
        let _ = SERVING.set(service);
    }
    report(ServiceState::StartPending, 0);
    // The administrator reads why a service does not run here: its own state is closed to them.
    let log = service_directory(&work.name).join("service.log");
    let _ = crate::kept_small::add(&log, &"started");
    let ended = std::thread::Builder::new()
        .stack_size(rtk_env::STACK)
        .spawn(work.body)
        .map_err(Error::from)
        .and_then(|body| {
            body.join()
                .unwrap_or_else(|_| Err(Error::refused(Outcome::Failed, "service thread")))
        });
    if let Err(error) = &ended {
        let _ = crate::kept_small::add(&log, error);
    }
    // One that ends without being told to is started again, also after a clean end: a service ends
    // to serve an identity it was just given (§4.2).
    report(
        ServiceState::Stopped,
        match ended {
            Ok(()) if STOP.is_cancelled() => 0,
            _ => 1,
        },
    );
}

/// Run `body` as the installed Windows service `name`, which is `service` or its custodian, until
/// the service manager stops it.
pub fn run_as_service(
    name: String,
    service: Option<Service>,
    body: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<()> {
    if let Some(role) = service {
        if in_container() {
            if service_account(&name)? != rtk_ipc::current_account()? {
                return Err(Error::denied("wrong account for the contained service"));
            }
            let _ = SERVING.set(role);
            std::thread::Builder::new()
                .name("service-stop".into())
                .spawn(|| {
                    let _ = std::io::stdin().read_exact(&mut [0]);
                    STOP.cancel();
                })?;
            let result = body();
            if let Err(error) = &result {
                let _ =
                    crate::kept_small::add(&service_directory(&name).join("service.log"), error);
            }
            return result;
        }
        let unit = name.clone();
        return dispatch(name, service, move || supervise(&unit, role));
    }
    dispatch(name, service, body)
}

fn dispatch(
    name: String,
    service: Option<Service>,
    body: impl FnOnce() -> Result<()> + Send + 'static,
) -> Result<()> {
    *WORK.lock().unwrap_or_else(PoisonError::into_inner) = Some(Work {
        name: name.clone(),
        service,
        body: Box::new(body),
    });
    service_dispatcher::start(name, service_entry).map_err(|_| {
        Error::refused(
            Outcome::TargetUnavailable,
            "--service runs only under the Windows service manager",
        )
    })
}

/// Until the service manager asks this process to stop. A process it did not start is never asked.
pub async fn stop_requested() {
    STOP.cancelled().await;
}

/// Tell the service manager that this service serves: one that depends on it then starts, and an
/// installer learns that it works.
pub fn notify_ready() -> Result<()> {
    if in_container() {
        use std::io::Write;
        let mut output = std::io::stdout().lock();
        output.write_all(READY)?;
        output.flush()?;
    } else {
        report(ServiceState::Running, 0);
    }
    Ok(())
}

/// One of the seeds the installer made for this service, which only its account and its
/// custodian's can read.
pub fn credential(name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let service = SERVING.get().ok_or_else(|| {
        Error::refused(
            Outcome::TargetUnavailable,
            "--service runs only under the Windows service manager",
        )
    })?;
    let mut seed = Zeroizing::new([0; 32]);
    File::open(credential_file(*service, name))?.read_exact(&mut *seed)?;
    Ok(seed)
}

const READY: &[u8] = b"rtkd ready\n";
const CLIENT: &str = "internetClient";
const PRIVATE: &str = "privateNetworkClientServer";
const SERVER: &str = "internetClientServer";

/// Only the virtual account can create and remove its per-user profile. Keep durable
/// state outside it. A crash can leave a profile, which the next start reopens.
fn supervise(unit: &str, service: Service) -> Result<()> {
    use win_custody::AppContainerProfile;
    let directory = service_directory(unit);
    rtk_crypto::log::init(rtk_env::log::Program::Daemon, Some(directory.clone()));
    let account = rtk_ipc::current_account()?;
    if account != service_account(unit)? {
        return Err(Error::denied(
            "the service needs its dedicated virtual account",
        ));
    }
    let custodian = unit == service.custodian_user();
    let capabilities: &[&str] = if custodian {
        &[CLIENT, PRIVATE]
    } else {
        &[CLIENT, PRIVATE, SERVER]
    };
    let profile = AppContainerProfile::create_or_open_with_capabilities(
        unit,
        unit,
        "Ratatoskr installed service",
        capabilities,
    )
    .inspect_err(|error| {
        note!(
            Refused,
            Step::Process,
            "Windows refused the service AppContainer profile",
            os_error = error.raw_os_error().unwrap_or_default()
        );
    })?;
    let result = (|| {
        if profile.sid_string()? != rtk_ipc::container_sid(unit) {
            return Err(Error::absent("unexpected AppContainer profile SID"));
        }
        rtk_ipc::contained(&account, unit, &directory);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let path = directory.join("door.sock");
            let door = rtk_ipc::PeerListener::bind(&path, rtk_ipc::current_user_id()).await?;
            tokio::select! {
                result = child_service(&profile, &path, custodian) => result,
                () = rtk_ipc::door::serve(door) => Err(Error::absent("service loopback pipe stopped")),
            }
        })
    })();
    if let Err(error) = profile.delete() {
        note!(
            Warn,
            Step::Process,
            "Windows could not remove the stopped service profile",
            os_error = error.raw_os_error().unwrap_or_default()
        );
        let _ = crate::kept_small::add(
            &directory.join("service.log"),
            &"AppContainer profile cleanup failed",
        );
        return result.and(Err(error.into()));
    }
    result
}

/// The child's stdout carries readiness and its stdin stays open until stop. The job
/// owns every descendant even if startup fails or the service manager kills this process.
async fn child_service(
    profile: &win_custody::AppContainerProfile,
    path: &Path,
    custodian: bool,
) -> Result<()> {
    use win_custody::{Job, JobLimits, Launch, anonymous_pipe};
    let job = Job::create(&JobLimits::new().kill_on_close(true))?;
    let (input, lifetime) = anonymous_pipe()?;
    let (ready, output) = anonymous_pipe()?;
    let child = Launch::new(crate::process::program()?)
        .args(std::env::args_os().skip(1))
        .app_container(profile)
        .env(rtk_ipc::door::DOOR, path)
        .stdin(&input)
        .stdout(&output)
        .spawn_in_job(&job)?;
    drop((input, output));
    if !child.is_app_container()?
        || !child.has_capability(CLIENT)?
        || !child.has_capability(PRIVATE)?
        || child.has_capability(SERVER)? == custodian
    {
        note!(
            Refused,
            Step::Process,
            "service token does not match the required AppContainer and network capabilities",
            custodian
        );
        return Err(Error::absent(
            "Windows did not supply the service AppContainer and capabilities",
        ));
    }
    note!(
        Info,
        Step::Process,
        "service AppContainer token and network capabilities verified",
        custodian
    );
    let (signal, mut received) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("service-ready".into())
        .spawn(move || {
            let mut bytes = [0; READY.len()];
            let mut pipe = File::from(ready);
            if pipe.read_exact(&mut bytes).is_ok() && bytes == READY {
                let _ = signal.send(());
                let _ = std::io::copy(&mut pipe, &mut std::io::sink());
            }
        })?;
    let mut running = false;
    let mut stop = Some(lifetime);
    let mut deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        tokio::select! {
            result = &mut received, if !running => {
                result.map_err(|_| Error::absent("the contained service failed before readiness"))?;
                running = true;
                if stop.is_some() {
                    report(ServiceState::Running, 0);
                }
            }
            () = STOP.cancelled(), if stop.is_some() => {
                drop(stop.take());
                deadline = tokio::time::Instant::now() + PATIENCE;
            }
            () = tokio::time::sleep_until(deadline), if !running || stop.is_none() => {
                return Err(Error::absent("the contained service timed out starting or stopping"));
            }
            () = tokio::time::sleep(Duration::from_millis(100)) => {
                if let Some(code) = child.exit_code()? {
                    if code == 0 && running {
                        return Ok(());
                    }
                    return Err(Error::absent("the contained service exited unsuccessfully"));
                }
            }
        }
    }
}
