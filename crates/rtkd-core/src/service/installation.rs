//! An applied system install as its running services and its operator's CLI read it back
//! (PRD §17.5, §20.1): the root-owned receipt, and whether what it records is still in place.
use super::{CONSTRUCTION, PREFIX, Service};
use crate::{Error, Result, process::file_digest};
use rtk_kt::ReleaseSignerSet;
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::Outcome;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::Zeroizing;

pub(super) const RECEIPT: &str = "/etc/ratatoskr/install.json";
pub(super) const RELEASE: &str = "/etc/ratatoskr/release.rce";
pub(super) const OPERATOR: &str = "/etc/ratatoskr/operator";
pub(super) const CREDENTIALS: &str = "/etc/ratatoskr/credentials";
const RECEIPT_VERSION: u32 = 3;

pub(super) fn executable() -> PathBuf {
    Path::new(PREFIX).join("rtkd")
}
/// The executable an upgrade replaced, beside the new one until that served.
pub(super) fn previous() -> PathBuf {
    Path::new(PREFIX).join("rtkd.previous")
}
/// The program that is being installed, while it installs itself.
pub(super) fn installer() -> PathBuf {
    Path::new(PREFIX).join("rtkd.installer")
}
/// Root's own installer, once something is installed. While an upgrade is not finished that is the
/// one that began it, or else the previous executable: the new one may not run as a service.
pub fn own_installer() -> Option<PathBuf> {
    [installer(), previous(), executable()]
        .into_iter()
        .find(|path| path.exists())
}

/// The veiled programs an administrator put there, one directory per SHA-256 (§7.11).
#[cfg(all(target_os = "linux", feature = "cell-hypervisor"))]
pub(crate) fn veiled_programs() -> PathBuf {
    Path::new(PREFIX).join("veiled")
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

/// What one service alone has: files the installer put in place for it, and accounts it made.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owned {
    pub files: BTreeSet<PathBuf>,
    pub accounts: BTreeSet<String>,
}

/// What the installer recorded: root-owned, readable by everyone, and holding no secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    pub version: u32,
    pub progress: Progress,
    pub services: BTreeSet<String>,
    /// The account whose processes may use the services' local APIs (§4.9).
    pub operator: String,
    /// The account of the person who decides, where it is another than the operator's, under which
    /// their agents run (§12.9 CC-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<String>,
    /// The release signers in force (§7.8): those the first installation pinned, or the ones they
    /// rotated to since.
    pub release_signers: ReleaseSignerSet,
    /// SHA-256 of every file this installation put in place, by absolute path.
    pub files: BTreeMap<PathBuf, String>,
    /// While installing: every digest an earlier version, or an attempt that was cut off, may have
    /// left at a path.
    pub previous: BTreeMap<PathBuf, BTreeSet<String>>,
    /// Which of the files, and which accounts, belong to one of the services alone.
    pub owned: BTreeMap<String, Owned>,
    /// Services that are being removed while the others go on.
    pub removing: BTreeSet<String>,
    /// The run that made this installation. A service writes it into its own state before it acts
    /// for anyone ([`Installation::mark_serving`]), which is how a later run knows that it did.
    pub attempt: String,
    /// Whether this is an image whose services each run in a container of their own
    /// ([`super::container`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub container: bool,
}
impl Receipt {
    /// The §17.5 row its custodians construct.
    pub fn construction(container: bool) -> &'static str {
        if container {
            rtk_labels::platform::LINUX_CONTAINER
        } else {
            CONSTRUCTION
        }
    }
    pub fn new(operator: String, release_signers: ReleaseSignerSet) -> Self {
        Self {
            version: RECEIPT_VERSION,
            progress: Progress::Installing,
            services: BTreeSet::new(),
            operator,
            person: None,
            release_signers,
            files: BTreeMap::new(),
            previous: BTreeMap::new(),
            owned: BTreeMap::new(),
            removing: BTreeSet::new(),
            attempt: format!(
                "{:016x}",
                rand_core::RngCore::next_u64(&mut rand_core::OsRng)
            ),
            container: false,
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

/// The same absolute path inside `root`.
pub(super) fn within(root: &Path, path: &Path) -> PathBuf {
    root.join(path.strip_prefix("/").unwrap_or(path))
}

/// Refuse a path another account could swap: every existing ancestor, and `path` itself, must be
/// a root-owned directory nobody else can write to, and no symlink.
pub(super) fn check_path(path: &Path) -> Result<()> {
    for ancestor in path.ancestors() {
        match std::fs::symlink_metadata(ancestor) {
            Ok(m) => {
                #[cfg(target_os = "macos")]
                if let Some(target) = super::macos::system_link(ancestor, &m) {
                    check_path(&target)?;
                    continue;
                }
                let sticky_tmp =
                    ancestor == Path::new("/tmp") && m.uid() == 0 && m.mode() & 0o1000 != 0;
                if m.file_type().is_symlink()
                    || !m.is_dir()
                    || m.uid() != 0
                    || (m.mode() & 0o022 != 0 && !sticky_tmp)
                {
                    return Err(Error::denied(
                        "installation requires root-owned non-writable directories",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Open a root-owned regular file that no other account can write, checking the descriptor the
/// bytes are read from.
fn open_root_owned(path: &Path) -> Result<(File, Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;
    check_path(
        path.parent()
            .ok_or_else(|| Error::malformed("installed file path"))?,
    )?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(Error::denied(
            "installed files must be root-owned and writable by root alone",
        ));
    }
    Ok((file, metadata))
}

pub(super) fn read_root_owned(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let (file, metadata) = open_root_owned(path)?;
    if metadata.len() > limit {
        return Err(Error::malformed("installed file size"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(Error::malformed("installed file size"));
    }
    Ok(bytes)
}

/// The largest executable an installation takes.
pub(super) const MAX_EXECUTABLE: u64 = 2 * 1024 * 1024 * 1024;
/// The largest configuration file, record or unit.
pub(super) const MAX_FILE: u64 = 1024 * 1024;

pub(super) fn hex(digest: [u8; 32]) -> String {
    data_encoding::HEXLOWER.encode(&digest)
}

pub(super) fn read_receipt(root: &Path) -> Result<Option<Receipt>> {
    let bytes = match read_root_owned(&within(root, Path::new(RECEIPT)), MAX_FILE) {
        Ok(bytes) => bytes,
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let receipt: Receipt =
        serde_json::from_slice(&bytes).map_err(|_| Error::malformed("installation receipt"))?;
    if receipt.version != RECEIPT_VERSION {
        return Err(Error::absent("installation receipt of another version"));
    }
    receipt.services()?;
    Ok(Some(receipt))
}

fn record<T: Serialize + for<'de> Deserialize<'de>>(path: &Path) -> Result<T> {
    rtk_codec::from_slice(&read_root_owned(path, MAX_FILE)?)
        .map_err(|_| Error::refused(Outcome::SignatureInvalid, "installed signed record"))
}

/// The groups whose members become root without anybody's leave, or as good as.
const ADMINISTRATIVE: [&str; 6] = ["root", "wheel", "sudo", "admin", "docker", "lxd"];

/// The administrative group that the account `name` of this computer belongs to, if any. Agents who
/// run under such an account reach every other one.
pub(super) fn administrates(name: &str) -> Result<Option<&'static str>> {
    let user = nix::unistd::User::from_name(name)
        .map_err(|_| Error::absent("installed account lookup"))?
        .ok_or_else(|| Error::absent("an installed account is missing"))?;
    for group in ADMINISTRATIVE {
        let found = nix::unistd::Group::from_name(group)
            .map_err(|_| Error::absent("installed group lookup"))?;
        if found.is_some_and(|found| {
            found.gid == user.gid || found.mem.iter().any(|member| member == name)
        }) {
            return Ok(Some(group));
        }
    }
    Ok(None)
}

pub(super) fn uid(name: &str) -> Result<u32> {
    nix::unistd::User::from_name(name)
        .map_err(|_| Error::absent("installed account lookup"))?
        .map(|user| user.uid.as_raw())
        .ok_or_else(|| Error::absent("an installed account is missing"))
}

/// What identifies an unchanged file without reading it again: root alone could change its
/// contents, and doing so moves its change time.
pub(super) type Stamp = (u64, u64, u64, i64, i64);
pub(super) fn stamp(m: &Metadata) -> Stamp {
    (m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec())
}

/// In a service's state: the attempt under which it last began to act for someone.
const SERVED: &str = "served";

/// Those of `services` that began to act for someone under `attempt`.
pub(super) fn served(
    root: &Path,
    services: &BTreeSet<Service>,
    attempt: &str,
) -> BTreeSet<Service> {
    use std::os::unix::fs::OpenOptionsExt;
    let serves = |service: &Service| {
        let mut mark = String::new();
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(within(root, &service.state()).join(SERVED))
            .and_then(|file| file.take(64).read_to_string(&mut mark))
            .is_ok_and(|_| mark == attempt)
    };
    services.iter().copied().filter(serves).collect()
}

/// The installation this process belongs to.
pub struct Installation {
    receipt: Receipt,
    /// The service this process is, or whose custodian it is.
    service: Option<Service>,
    operator: u32,
    person: Option<u32>,
    build: [u8; 32],
    /// The digest of each file that was read, by what it looked like then. The programs of the
    /// services are links to one file.
    checked: Mutex<BTreeMap<Stamp, String>>,
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    grants: super::plain::Grants,
}
impl Installation {
    /// Read the installation this host has, without yet verifying it.
    pub fn load() -> Result<Self> {
        Self::read(None)
    }
    fn read(service: Option<Service>) -> Result<Self> {
        let receipt = read_receipt(Path::new("/"))?
            .ok_or_else(|| Error::refused(Outcome::TargetUnavailable, "no system installation"))?;
        let build = receipt
            .files
            .get(&service.map_or_else(executable, Service::program))
            .and_then(|digest| data_encoding::HEXLOWER.decode(digest.as_bytes()).ok())
            .and_then(|digest| digest.try_into().ok())
            .ok_or_else(|| Error::malformed("installation receipt executable"))?;
        Ok(Self {
            operator: uid(&receipt.operator)?,
            person: receipt.person.as_deref().map(uid).transpose()?,
            build,
            receipt,
            service,
            checked: Mutex::default(),
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            grants: Default::default(),
        })
    }
    /// [`Self::load`] for a process that uses the installation without being one of its services.
    pub fn whole() -> Result<Self> {
        Self::read(None)?.finished()
    }
    /// [`Self::load`] for `service` or its custodian, which is about to start. While a run of the installer is not
    /// finished, the files and stores it finds may belong to different versions, or a store may be
    /// missing that the next run puts back: beside an empty custodian an endpoint would certify a
    /// new one. So nothing starts until the receipt says that the installation is whole.
    pub fn for_service(service: Service) -> Result<Self> {
        let installation = Self::read(Some(service))?.finished()?;
        if installation.receipt.removing.contains(&service.name()) {
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "this service is being removed; run the installer again as root to finish that",
            ));
        }
        Ok(installation)
    }
    fn finished(self) -> Result<Self> {
        if self.receipt.progress != Progress::Complete {
            if let Some(installer) = own_installer() {
                eprintln!(
                    "rtkd: an installation or upgrade was cut off, and nothing starts until it is settled; run `sudo {} install --system`",
                    installer.display()
                );
            }
            return Err(Error::refused(
                Outcome::TargetUnavailable,
                "a run of the installer was cut off; run it again as root",
            ));
        }
        Ok(self)
    }
    /// Record in `service`'s own state that this installation begins to act for someone. From here
    /// on an upgrade cannot be taken back.
    pub fn mark_serving(&self, service: Service) -> Result<()> {
        let state = service.state();
        let mut file = tempfile::NamedTempFile::new_in(&state)?;
        std::io::Write::write_all(&mut file, self.receipt.attempt.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(state.join(SERVED))
            .map_err(|error| error.error)?;
        rtk_crypto::private_fs::sync_directory(&state)?;
        Ok(())
    }
    /// The §17.5 row this installation's custodians construct.
    pub fn construction(&self) -> &'static str {
        Receipt::construction(self.receipt.container)
    }
    /// Whether each of its services runs in a container of its own.
    pub fn in_container(&self) -> bool {
        self.receipt.container
    }
    #[cfg(target_os = "linux")]
    pub(super) fn services(&self) -> Result<BTreeSet<Service>> {
        self.receipt.services()
    }
    /// The account whose processes may use the services' local APIs.
    pub fn operator_uid(&self) -> u32 {
        self.operator
    }
    /// The account the person decides from with a security key, if the installation keeps one apart
    /// from the operator's.
    pub fn person_uid(&self) -> Option<u32> {
        self.person.filter(|person| *person != self.operator)
    }
    /// Whether no agent of this installation reaches the session of the person who decides (§25 B3):
    /// the service takes agents from the operator's account alone, the person has another, and the
    /// operator's gives nobody power over it.
    pub(crate) fn agents_apart(&self) -> bool {
        !self.in_container()
            && self.person_uid().is_some_and(|person| person != 0)
            && self.operator != 0
            && administrates(&self.receipt.operator).is_ok_and(|group| group.is_none())
    }
    pub fn custodian_uid(&self, service: Service) -> Result<u32> {
        self.account(service, &service.custody_account())
    }
    pub fn service_uid(&self, service: Service) -> Result<u32> {
        self.account(service, &service.user())
    }
    fn account(&self, service: Service, name: &str) -> Result<u32> {
        if !self.receipt.services.contains(&service.name()) {
            return Err(Error::refused(Outcome::NotFound, "installed service"));
        }
        uid(name)
    }
    /// Check both live identities as well as the directory which holds the
    /// gateway's device keys and supervisor socket. No other service shares either UID.
    pub(crate) fn verify_gateway_account(&self) -> Result<()> {
        let gateway = Service::Gateway;
        let own = self.service_uid(gateway)?;
        let custody = self.custodian_uid(gateway)?;
        let md = std::fs::symlink_metadata(gateway.state())?;
        let overlaps = |uid| uid == own || uid == custody;
        if own == custody
            || overlaps(0)
            || overlaps(self.operator)
            || own != rtk_ipc::current_user_id()
            || !md.is_dir()
            || md.uid() != own
            || md.mode() & 0o077 != 0
        {
            return Err(Error::absent(
                "gateway accounts or private state are not separate",
            ));
        }
        for service in self.receipt.services()? {
            if service != gateway
                && (overlaps(self.service_uid(service)?) || overlaps(self.custodian_uid(service)?))
            {
                return Err(Error::absent("another service shares a gateway account"));
            }
        }
        Ok(())
    }
    /// Only a program covered by this completed installation may act as the gateway.
    pub(crate) fn gateway_program(&self) -> Result<PathBuf> {
        let program = super::gateway_program();
        if !self.receipt.services()?.contains(&Service::Gateway)
            || !self.receipt.files.contains_key(&program)
        {
            return Err(Error::absent(
                "the gateway is missing from the installation receipt",
            ));
        }
        let file = open_root_owned(&program)?.0;
        if self.receipt.files.get(&program) != Some(&hex(file_digest(file)?)) {
            return Err(Error::denied("the installed gateway changed"));
        }
        Ok(program)
    }
    /// Whether `uid` is an account of this installation's services and custodians.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn is_service(&self, uid: u32) -> bool {
        self.accounts()
            .is_ok_and(|accounts| accounts.contains(&uid))
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn accounts(&self) -> Result<Vec<u32>> {
        let mut accounts = Vec::new();
        for service in self.receipt.services()? {
            accounts.extend([self.service_uid(service)?, self.custodian_uid(service)?]);
        }
        Ok(accounts)
    }
    /// The account of the sandbox launcher, where this installation has one.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn launcher_uid(&self) -> Result<u32> {
        if cfg!(target_os = "macos") && !self.receipt.files.contains_key(&super::agent_image()) {
            return Err(Error::absent(super::NO_AGENT_IMAGE));
        }
        Ok(0)
    }
    /// Who may order a machine. On FreeBSD nobody but the launcher can make one, so the operator's
    /// own agents need it too.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    pub(crate) fn launcher_clients(&self) -> Result<Vec<u32>> {
        let mut accounts = self.accounts()?;
        if cfg!(target_os = "freebsd") {
            accounts.push(self.operator);
        }
        Ok(accounts)
    }
    /// SHA-256 of the program this service runs, or of the installed executable.
    pub fn build(&self) -> [u8; 32] {
        self.build
    }

    /// Whether the installation is whole: what the receipt says of this service is what it started
    /// under and records a finished installation, and every file it lists for this service or for
    /// all is present, unchanged and writable by root alone. Any defect is `capability-absent`: the construction is not there.
    /// Digests are taken once and again whenever a file changed. What another service has alone is
    /// that one's to answer for.
    pub fn verify(&self) -> Result<()> {
        let damaged = |reason| Error::absent(reason);
        let current = read_receipt(Path::new("/"))
            .map_err(|_| damaged("the installation receipt cannot be read or is not root's"))?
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
        let mut checked = self
            .checked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (path, digest) in &own.files {
            let (file, metadata) = open_root_owned(path).map_err(|_| {
                damaged("an installed file is missing or another account can change it")
            })?;
            let now = stamp(&metadata);
            if checked.get(&now) == Some(digest) {
                continue;
            }
            if hex(file_digest(file)?) != *digest {
                return Err(damaged("an installed file is not the one installed"));
            }
            checked.insert(now, digest.clone());
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        self.grants.refuse(
            own.files
                .keys()
                .cloned()
                .chain([RECEIPT.into()])
                .chain(own.services()?.into_iter().map(Service::custody_root))
                .chain(own.services()?.into_iter().map(Service::state)),
        )?;
        Ok(())
    }

    /// Whether this process runs exactly the program installed for it.
    pub fn verify_self(&self) -> Result<()> {
        #[cfg(target_os = "linux")]
        let own = "/proc/self/exe";
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let own = crate::process::program()?;
        if file_digest(File::open(own)?)? != self.build {
            return Err(Error::absent(
                "this process is not running the installed executable",
            ));
        }
        // Where the installation has a starter for this account, the sandbox it gave must be there.
        #[cfg(target_os = "macos")]
        if let Some(service) = self.service
            && !rtk_ipc::observe_service_sandbox()
            && self
                .receipt
                .files
                .contains_key(&service.directory().join(service.user()))
        {
            return Err(Error::absent(
                "the App Sandbox this service was installed with is not in force",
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
        let record: ConformanceRecord = record(&service.conformance()).map_err(|_| {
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
    /// Read the credential for `service` of the installed operator account or of the person's. Only
    /// that account, or root, can.
    pub fn load(service: Service) -> Result<Self> {
        let installation = Installation::whole()?;
        let server_uid = installation.service_uid(service)?;
        let mut authorization = Zeroizing::new(String::new());
        let file = match File::open(operator_file(service)) {
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                File::open(person_file(service)).map_err(|_| error)?
            }
            opened => opened?,
        };
        file.take(4096).read_to_string(&mut authorization)?;
        Ok(Self {
            socket: service.api_socket(),
            server_uid,
            custodian_uid: installation.custodian_uid(service)?,
            authorization,
        })
    }
}

pub(super) fn operator_file(service: Service) -> PathBuf {
    Path::new(OPERATOR).join(format!("{}.authorization", service.name()))
}
pub(super) fn person_file(service: Service) -> PathBuf {
    Path::new(OPERATOR).join(format!("{}.person", service.name()))
}
pub(crate) fn credential_file(service: Service, name: &str) -> PathBuf {
    Path::new(CREDENTIALS).join(format!("{}.{name}", service.name()))
}

/// Bring root's configuration of `kind` for `service` into the service's own state as `target`,
/// where the rest of the daemon reads it. The administrator changes it by running the installer
/// again; what this service itself was given before the installation is left alone.
pub fn adopt(service: Service, kind: &str, target: &Path) -> Result<()> {
    let bytes = match read_root_owned(&service.configured(kind, "rce"), MAX_FILE) {
        Ok(bytes) => bytes,
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let directory = target
        .parent()
        .ok_or_else(|| Error::malformed("service state"))?;
    rtk_ipc::ensure_secure_socket_dir(directory)?;
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.as_file().sync_all()?;
    file.persist(target).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(directory)?;
    Ok(())
}

/// Root's configuration of `kind` for `service`, if there is one.
pub(crate) fn configuration(service: Service, kind: &str) -> Result<Option<Vec<u8>>> {
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    if let Some(outside) = crate::outside::held() {
        return outside.configured(kind);
    }
    record_file(&service.configured(kind, "rce"))
}
/// What root wrote at `path`, if anything.
pub(super) fn record_file(path: &Path) -> Result<Option<Vec<u8>>> {
    match read_root_owned(path, MAX_FILE) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The installed service whose state is `state` and whose remote broker the administrator set:
/// [`adopt`] writes that over the service's own at every start.
pub fn administered(state: &Path) -> Result<Option<Service>> {
    let state = state.canonicalize()?;
    for service in std::iter::once(Service::Endpoint)
        .chain(crate::process::BridgePlatform::ALL.map(Service::Bridge))
    {
        if service
            .state()
            .canonicalize()
            .is_ok_and(|held| held == state)
            && service.configured("broker", "rce").try_exists()?
        {
            return Ok(Some(service));
        }
    }
    Ok(None)
}

/// One of the seeds this service is handed from root's own directory, so that no service identity
/// can read another's: by systemd (`LoadCredential=`), on macOS by the installer, or in a container
/// by the one that prepared its volumes.
pub fn credential(name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let given = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from);
    #[cfg(target_os = "linux")]
    let given = given.or_else(|| super::container::seeds(name));
    let directory = given.ok_or_else(|| {
        Error::refused(
            Outcome::TargetUnavailable,
            "--service runs only as the installed service",
        )
    })?;
    let mut seed = Zeroizing::new([0; 32]);
    File::open(directory.join(name))?.read_exact(&mut *seed)?;
    Ok(seed)
}
