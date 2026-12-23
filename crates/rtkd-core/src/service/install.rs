//! Applying, upgrading and removing a Linux system install as root (PRD §17.5, §20.1).
//!
//! Nothing here elevates: the caller is already root. Every path is checked for another
//! account's write access before it is used, what may be installed is decided by the release
//! channel ([`crate::release`], §7.8) under the trust the first installation pinned, and the
//! receipt is written before anything else, so that an interrupted run is finished by the next one
//! or removed by `uninstall`. An upgrade that fails before any service serves puts the previous
//! version back, with the state its stores had; what that needs is on disk before the upgrade
//! touches anything, so a run that is cut off while it goes back is finished by the next one too.
use super::{
    CONFIGURATION, CUSTODIAN_USER, PREFIX, Service, SystemInstall, SystemInstallRequest,
    custody_root,
    installation::{
        CONFORMANCE, CREDENTIALS, MAX_EXECUTABLE, MAX_FILE, OPERATOR, Progress, RECEIPT, RELEASE,
        Receipt, cell_init, check_path, credential_file, executable, hex, operator_file,
        read_receipt, read_root_owned, within,
    },
};
use crate::{Error, Result, process::BridgePlatform};
use rtk_env::Clock;
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::Outcome;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

/// What to install. Options left out of an upgrade keep what is installed.
#[derive(Clone, Debug)]
pub struct SystemInstaller {
    /// `/` installs and starts; another root prepares an offline image and starts nothing.
    pub root: PathBuf,
    /// The existing account that operates the services through their local APIs.
    pub operator: Option<String>,
    /// The `rtkd` to install, and the release record (`ReleaseRecord`) of its exact bytes. Both are
    /// left out to keep the installed one.
    pub executable: Option<PathBuf>,
    pub release: Option<PathBuf>,
    /// The release signers' record (`ConformanceRecord`) that the §21.2 harness proved SC-2 with
    /// this build. Without one the services run and report SC-3.
    pub conformance: Option<PathBuf>,
    /// The `rtk-cell-init` that record names, for veiled uses (§7.11 T-CELL).
    pub cell_init: Option<PathBuf>,
    /// The release trust (`ReleaseTrust`) to pin. Required first; only the signers it names, by a
    /// rotation, ever change it.
    pub release_trust: Option<PathBuf>,
    /// Bridges to run, each with its operator's configuration.
    pub bridges: BTreeMap<BridgePlatform, PathBuf>,
    /// A service's custodian destinations, when they are not public (`NetworkProvision`).
    pub networks: BTreeMap<Service, PathBuf>,
    /// A service's remote broker and its pinned trust (`RemoteBrokerProvision`).
    pub brokers: BTreeMap<Service, PathBuf>,
    /// The key-transparency log of the organization a service enrolls in (`KtTrust`), when that
    /// is another than the one it makes for itself.
    pub kt_trust: BTreeMap<Service, PathBuf>,
}

/// A file to put in place, by absolute path.
struct Put {
    bytes: Vec<u8>,
    mode: u32,
}

fn privilege(root: &Path) -> Result<()> {
    if !nix::unistd::geteuid().is_root() {
        return Err(Error::denied(
            "system installation requires an explicit root invocation",
        ));
    }
    if !root.is_absolute()
        || root
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(Error::malformed("installation root"));
    }
    check_path(root)?;
    if !fs::metadata(root)?.is_dir() {
        return Err(Error::denied("installation root is not a directory"));
    }
    check_path(&within(root, Path::new("/etc")))
}

/// The installer's own state: what the release channel accepted, and what an upgrade in progress
/// can go back to. Root's alone.
const STATE: &str = "/var/lib/rtk-installer";

/// Only one installer works on a root at a time. The lock is on a directory only root can open,
/// so no other account can hold it, and it ends with the process.
fn lock(root: &Path) -> Result<fs::File> {
    let path = within(root, Path::new(STATE));
    mkdir(&path, 0o700)?;
    let directory = fs::File::open(path)?;
    directory
        .try_lock()
        .map_err(|_| Error::refused(Outcome::Overloaded, "another installer is running"))?;
    Ok(directory)
}

fn mkdir(path: &Path, mode: u32) -> Result<()> {
    check_path(path)?;
    if !path.exists() {
        if let Some(parent) = path.parent() {
            mkdir(parent, 0o755)?;
        }
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    check_path(path)
}

/// Put `bytes` at `path` whole: a crash leaves the old file or the new one.
fn replace(path: &Path, bytes: &[u8], mode: u32, owner: u32) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::malformed("install file parent"))?;
    mkdir(parent, 0o755)?;
    let mut file = tempfile::Builder::new()
        .prefix(".rtkd-install-")
        .tempfile_in(parent)?;
    file.write_all(bytes)?;
    file.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    std::os::unix::fs::fchown(file.as_file(), Some(owner), None)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    rtk_crypto::private_fs::sync_directory(parent)?;
    Ok(())
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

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

/// `field` of `name`'s line in the root's own account file.
fn account(root: &Path, file: &str, name: &str, field: usize) -> Result<Option<String>> {
    let path = within(root, Path::new("/etc")).join(file);
    match fs::read_to_string(path) {
        Ok(text) => Ok(text
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields.first() == Some(&name))
            .and_then(|fields| fields.get(field).map(|value| (*value).to_owned()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The operator's UID. A live installation finds the account as the services will, in whatever
/// directory this host's name service reads; an image has only its own file.
fn operator_account(root: &Path, name: &str) -> Result<u32> {
    let uid = if root == Path::new("/") {
        nix::unistd::User::from_name(name)
            .map_err(|error| Error::Io(error.into()))?
            .map(|user| user.uid.as_raw())
    } else {
        account(root, "passwd", name, 2)?.and_then(|uid| uid.parse().ok())
    };
    match uid {
        None => Err(Error::refused(Outcome::NotFound, "operator account")),
        // Nothing separates a custodian from root, which the operator's agents would run as.
        Some(0) => Err(Error::denied("root cannot operate the services")),
        Some(uid) => Ok(uid),
    }
}

/// Bytes the administrator named, from a source only read, never trusted for its location.
fn source(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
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

/// The configuration an administrator gave earlier, which stays unless this run replaces it.
fn configured(path: &Path) -> bool {
    path.parent() == Some(Path::new(CONFIGURATION))
        && ["bridge-", "network-", "broker-", "kt-trust-"]
            .iter()
            .any(|kind| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(kind))
            })
}

impl SystemInstaller {
    /// Everything this run puts in place, every input verified before the first change. The
    /// files of `old` that this run does not name stay, unless they are another build's.
    fn plan(
        &self,
        channel: &mut rtk_kt::ReleaseChannel,
        services: &BTreeSet<Service>,
        old: Option<&Receipt>,
    ) -> Result<BTreeMap<PathBuf, Put>> {
        let root = self.root.as_path();
        let mut files = BTreeMap::new();
        let binary = match &self.executable {
            Some(path) => source(path, MAX_EXECUTABLE)?,
            // The version this host has, whole: a run that was cut off left the old or the new.
            None => {
                let old = old
                    .ok_or_else(|| Error::malformed("a first installation names its executable"))?;
                let bytes = read_root_owned(&within(root, &executable()), MAX_EXECUTABLE)?;
                if !old.recorded(&executable(), &hex(rtk_crypto::sha256(&bytes))) {
                    return Err(Error::denied("the installed executable was changed"));
                }
                bytes
            }
        };
        let digest = rtk_crypto::sha256(&binary);
        let mut put = |path: PathBuf, bytes: Vec<u8>, mode: u32| {
            files.insert(path, Put { bytes, mode });
        };
        let held = |path: &Path| -> Result<Option<Vec<u8>>> {
            if old.is_none_or(|old| !old.files.contains_key(path)) {
                return Ok(None);
            }
            match read_root_owned(&within(root, path), MAX_EXECUTABLE) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        };
        match &self.release {
            Some(path) => {
                let bytes = source(path, MAX_FILE)?;
                crate::release::accept_file(
                    channel,
                    &decoded(&bytes)?,
                    &binary,
                    rtk_env::SystemClock.now(),
                )
                .map_err(|error| {
                    Error::refused(
                        rtk_types::HasOutcome::outcome(&error),
                        "the release signers, log or downgrade rule do not allow this executable",
                    )
                })?;
                put(RELEASE.into(), bytes, 0o644);
            }
            None => {
                if old.is_none_or(|old| !old.recorded(&executable(), &hex(digest))) {
                    return Err(Error::refused(
                        Outcome::SignatureInvalid,
                        "a new executable needs its release record",
                    ));
                }
                if let Some(bytes) = held(Path::new(RELEASE))? {
                    put(RELEASE.into(), bytes, 0o644);
                }
            }
        }
        put(executable(), binary, 0o755);
        let signers = channel.signers().map_err(|error| {
            Error::refused(rtk_types::HasOutcome::outcome(&error), "release signers")
        })?;
        let covers = |bytes: &[u8]| -> Result<ConformanceRecord> {
            let record: ConformanceRecord = decoded(bytes)?;
            record
                .check(super::CONSTRUCTION, digest, &signers)
                .map_err(|_| {
                    Error::refused(
                        Outcome::SignatureInvalid,
                        "the conformance record does not cover this executable under the release signers",
                    )
                })?;
            Ok(record)
        };
        // The installed record stays while the build does; another build's says nothing about it.
        let conformance = match &self.conformance {
            Some(path) => {
                let bytes = source(path, MAX_FILE)?;
                Some((covers(&bytes)?, bytes))
            }
            None => {
                held(Path::new(CONFORMANCE))?.and_then(|bytes| Some((covers(&bytes).ok()?, bytes)))
            }
        };
        let init = match &self.cell_init {
            Some(path) => Some(source(path, MAX_EXECUTABLE)?),
            None => held(&cell_init())?,
        };
        let init = init.filter(|bytes| {
            conformance.as_ref().is_some_and(|(record, _)| {
                record.conformance.cell_init == Some(rtk_crypto::sha256(bytes))
            })
        });
        if self.cell_init.is_some() && init.is_none() {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "the conformance record does not name this rtk-cell-init",
            ));
        }
        let cells = init.is_some();
        if let Some(bytes) = init {
            put(cell_init(), bytes, 0o755);
        }
        match conformance {
            Some((_, bytes)) => put(CONFORMANCE.into(), bytes, 0o644),
            None => eprintln!(
                "rtkd: no conformance record covers this build: its services report SC-3 and refuse S2 uses until one is installed with --conformance"
            ),
        }
        for (platform, path) in &self.bridges {
            let bytes = source(path, MAX_FILE)?;
            // The bytes that were read are the ones checked and installed: another account may
            // change what the path names in between.
            #[cfg(feature = "notify")]
            crate::bridge_role::BridgeConfig::parse(
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::malformed("bridge configuration"))?,
            )?;
            put(
                Service::Bridge(*platform).configured("bridge", "toml"),
                bytes,
                0o644,
            );
        }
        for (service, path) in &self.networks {
            let bytes = source(path, MAX_FILE)?;
            crate::custody::decode_network_provision(&bytes)?;
            put(service.configured("network", "rce"), bytes, 0o644);
        }
        for (service, path) in &self.brokers {
            let bytes = source(path, MAX_FILE)?;
            crate::endpoint::decode_remote_provision(&bytes)?;
            put(service.configured("broker", "rce"), bytes, 0o644);
        }
        for (service, path) in &self.kt_trust {
            let bytes = source(path, MAX_FILE)?;
            crate::decode_trust_bundle(&bytes)
                .map_err(|outcome| Error::refused(outcome, "key-transparency trust"))?;
            put(service.configured("kt-trust", "rce"), bytes, 0o644);
        }
        let generated = SystemInstall::generate(&SystemInstallRequest {
            executable: executable(),
            services: services.clone(),
            cells,
        })?;
        for file in generated.files {
            put(
                Path::new("/etc").join(file.relative_path),
                file.text.into_bytes(),
                0o644,
            );
        }
        Ok(files)
    }

    /// Install, or bring an existing installation to what this names.
    pub fn apply(&self) -> Result<()> {
        let root = self.root.as_path();
        privilege(root)?;
        let _lock = lock(root)?;
        let mut old = read_receipt(root)?;
        if old
            .as_ref()
            .is_some_and(|old| old.progress == Progress::Removing)
        {
            return Err(Error::denied(
                "a removal was interrupted; run uninstall again first",
            ));
        }
        if let Some(cut_off) = old.as_ref().filter(|old| old.restoring.is_some()) {
            eprintln!(
                "rtkd: an earlier run was cut off while it put the previous version back; finishing that first"
            );
            go_back(root, cut_off)?;
            old = read_receipt(root)?;
        }
        let mut channel = self.channel(old.as_ref())?;
        let operator = self
            .operator
            .clone()
            .or_else(|| old.as_ref().map(|old| old.operator.clone()))
            .ok_or_else(|| Error::malformed("a first installation names its operator account"))?;
        if operator.starts_with("rtk-") {
            return Err(Error::denied(
                "a service identity cannot operate the services",
            ));
        }
        let operator_uid = operator_account(root, &operator)?;
        let known = match &old {
            Some(old) => old.services()?,
            None => BTreeSet::new(),
        };
        let mut services = known.clone();
        services.insert(Service::Endpoint);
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
            .any(|service| !services.contains(service))
        {
            return Err(Error::refused(Outcome::NotFound, "installed service"));
        }
        let plan = self.plan(&mut channel, &services, old.as_ref())?;
        let signers = channel.signers().map_err(|error| {
            Error::refused(rtk_types::HasOutcome::outcome(&error), "release signers")
        })?;
        let mut receipt = Receipt::new(operator, signers);
        receipt.services = services.iter().map(|service| service.name()).collect();
        for (path, put) in &plan {
            receipt
                .files
                .insert(path.clone(), hex(rtk_crypto::sha256(&put.bytes)));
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
        self.check_conflicts(&known, &services, &receipt, old.as_ref())?;

        let live = root == Path::new("/");
        let upgrade = old
            .as_ref()
            .filter(|old| old.progress == Progress::Complete);
        if let Some(old) = upgrade {
            save(root, old)?;
        }
        write_receipt(root, &receipt)?;
        rtk_env::failpoint!("install.receipt_written").map_err(|_| {
            Error::refused(Outcome::Failed, "installation interrupted before its files")
        })?;
        if live && old.is_some() {
            // Units an interrupted first run never wrote cannot be stopped.
            let _ = systemctl(root, "stop", &units(&known));
        }
        // Its stores as the previous version left them: a later one may write what the previous
        // cannot read. Without a whole copy, on a full disk, the previous version goes on.
        if let Some(old) = upgrade
            && let Err(error) = save_state(root, &known)
        {
            remove_tree(&saved_state(root))?;
            write_receipt(root, old)?;
            forget(root)?;
            if live {
                start(root, &known, &mut false)?;
            }
            return Err(error);
        }
        let mut serving = false;
        let applied = self
            .put_in_place(&plan, &receipt, &services, operator_uid)
            .and_then(|()| {
                receipt.progress = Progress::Complete;
                receipt.previous = BTreeMap::new();
                write_receipt(root, &receipt)?;
                if live {
                    start(root, &services, &mut serving)
                } else {
                    Ok(())
                }
            });
        match (applied, upgrade) {
            (Ok(()), _) => forget(root),
            // What a service did since it began to serve cannot be taken back, and its stores
            // may hold what the previous version cannot read: this version stays.
            (Err(error), Some(_)) if serving => {
                forget(root)?;
                eprintln!(
                    "rtkd: the new version is installed and serving, but not every service started ({error})"
                );
                Err(Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "the new version is installed; a service of it did not start, and the previous version cannot be put back once another served",
                ))
            }
            (Err(error), Some(old)) => {
                eprintln!("rtkd: the upgrade failed ({error}); putting the previous version back");
                for (path, digest) in &old.files {
                    receipt
                        .previous
                        .entry(path.clone())
                        .or_default()
                        .insert(digest.clone());
                }
                receipt.progress = Progress::Installing;
                receipt.restoring = Some(Box::new(old.clone()));
                write_receipt(root, &receipt)?;
                go_back(root, &receipt)?;
                Err(Error::refused(
                    rtk_types::HasOutcome::outcome(&error),
                    "the upgrade failed; the previous version is installed again",
                ))
            }
            (Err(error), None) => {
                if live {
                    let _ = systemctl(root, "stop", &units(&services));
                }
                receipt.progress = Progress::Installing;
                write_receipt(root, &receipt)?;
                Err(error)
            }
        }
    }

    /// The release channel this installation pinned, or the one this first run pins (§7.8).
    fn channel(&self, old: Option<&Receipt>) -> Result<rtk_kt::ReleaseChannel> {
        let root = self.root.as_path();
        let pinned = within(root, &Path::new(STATE).join("release-trust.rce"));
        let given = self
            .release_trust
            .as_ref()
            .map(|path| source(path, MAX_FILE))
            .transpose()?;
        let bytes = if old.is_none() {
            // Nothing is installed: what an earlier refused run named pins nothing.
            given.ok_or_else(|| Error::malformed("a first installation pins its release trust"))?
        } else {
            let held = read_root_owned(&pinned, MAX_FILE)?;
            if given.is_some_and(|given| given != held) {
                return Err(Error::denied(
                    "an upgrade keeps the release trust the installation pinned",
                ));
            }
            held
        };
        let database = within(root, &Path::new(STATE).join("release.db"));
        if old.is_none() {
            for suffix in ["", "-wal", "-shm"] {
                let mut path = database.clone().into_os_string();
                path.push(suffix);
                remove(Path::new(&path))?;
            }
        }
        replace(&pinned, &bytes, 0o600, 0)?;
        rtk_kt::ReleaseChannel::open(&database, decoded(&bytes)?).map_err(|error| {
            Error::refused(rtk_types::HasOutcome::outcome(&error), "release trust")
        })
    }

    /// Accounts, state and files this installation did not make are never adopted: an uninstall
    /// must not delete what it did not create, and an edited file is the administrator's.
    fn check_conflicts(
        &self,
        known: &BTreeSet<Service>,
        services: &BTreeSet<Service>,
        receipt: &Receipt,
        old: Option<&Receipt>,
    ) -> Result<()> {
        let root = self.root.as_path();
        let mut new: Vec<(String, PathBuf)> = services
            .difference(known)
            .map(|service| (service.user(), service.state()))
            .collect();
        if old.is_none() {
            new.push((CUSTODIAN_USER.into(), custody_root()));
        }
        for (user, state) in new {
            if account(root, "passwd", &user, 0)?.is_some()
                || account(root, "group", &user, 0)?.is_some()
            {
                return Err(Error::denied("system service account already exists"));
            }
            if fs::symlink_metadata(within(root, &state)).is_ok() {
                return Err(Error::denied("service state already exists"));
            }
        }
        for path in receipt.files.keys().chain(receipt.previous.keys()) {
            let target = within(root, path);
            check_path(
                target
                    .parent()
                    .ok_or_else(|| Error::malformed("install file parent"))?,
            )?;
            if fs::symlink_metadata(&target).is_err() {
                continue;
            }
            let Some(old) = old else {
                return Err(Error::denied("system installation file already exists"));
            };
            let present = read_root_owned(&target, MAX_EXECUTABLE)
                .map(|bytes| hex(rtk_crypto::sha256(&bytes)))
                .map_err(|_| Error::denied("an installed file is not root's alone"))?;
            if !old.recorded(path, &present) && !receipt.recorded(path, &present) {
                return Err(Error::denied(
                    "an installed file was changed; restore it, or uninstall after saving the edit",
                ));
            }
        }
        Ok(())
    }

    fn put_in_place(
        &self,
        plan: &BTreeMap<PathBuf, Put>,
        receipt: &Receipt,
        services: &BTreeSet<Service>,
        operator: u32,
    ) -> Result<()> {
        let root = self.root.as_path();
        for (path, put) in plan {
            replace(&within(root, path), &put.bytes, put.mode, 0)?;
        }
        for path in receipt.previous.keys() {
            if !receipt.files.contains_key(path) {
                remove(&within(root, path))?;
            }
        }
        rtk_env::failpoint!("install.files_in_place").map_err(|_| {
            Error::refused(Outcome::Failed, "installation interrupted after its files")
        })?;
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
        )?;
        credentials(root, services, operator)?;
        if root == Path::new("/") {
            systemctl(root, "daemon-reload", &[])?;
        }
        systemctl(root, "enable", &units(services))
    }
}

/// Put back what `failed`, the receipt of an upgrade that did not come up, replaced. Every step
/// can be repeated: nothing that was saved is given up before it is in place again.
fn go_back(root: &Path, failed: &Receipt) -> Result<()> {
    let old = failed
        .restoring
        .as_deref()
        .ok_or_else(|| Error::malformed("installation receipt"))?;
    let live = root == Path::new("/");
    let services = failed.services()?;
    let kept = old.services()?;
    if live {
        let _ = systemctl(root, "stop", &units(&services));
    }
    let added: BTreeSet<_> = services.difference(&kept).copied().collect();
    if !added.is_empty() {
        let _ = systemctl(root, "disable", &units(&added));
    }
    for path in failed.files.keys() {
        if !old.files.contains_key(path) {
            remove(&within(root, path))?;
        }
    }
    for path in old.files.keys().filter(|path| **path != executable()) {
        match read_root_owned(&saved_file(root, path), MAX_EXECUTABLE) {
            Ok(bytes) => replace(&within(root, path), &bytes, mode(path), 0)?,
            // It was missing before the upgrade too.
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    match fs::rename(previous(root), within(root, &executable())) {
        // It was missing before the upgrade too, or is back already.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        renamed => renamed?,
    }
    restore_state(root, &kept)?;
    credentials(root, &kept, operator_account(root, &old.operator)?)?;
    if live {
        systemctl(root, "daemon-reload", &[])?;
    }
    for service in &added {
        remove_service(root, *service)?;
    }
    // From here on the previous version is the installation, and what was saved is spare.
    write_receipt(root, old)?;
    forget(root)?;
    if live {
        start(root, &kept, &mut false)?;
    }
    Ok(())
}

/// The executable an upgrade replaced, until the new one is up.
fn previous(root: &Path) -> PathBuf {
    within(root, &Path::new(PREFIX).join("rtkd.previous"))
}

/// Where the services' stores are kept while an upgrade can still go back.
fn saved_state(root: &Path) -> PathBuf {
    within(root, &Path::new(STATE).join("state"))
}

/// Where a small file an upgrade replaces is kept while it can still go back.
fn saved_file(root: &Path, path: &Path) -> PathBuf {
    within(&within(root, &Path::new(STATE).join("files")), path)
}

/// Give up what an upgrade could have gone back to.
fn forget(root: &Path) -> Result<()> {
    remove(&previous(root))?;
    remove_tree(&within(root, &Path::new(STATE).join("files")))?;
    remove_tree(&saved_state(root))
}

fn mode(path: &Path) -> u32 {
    if path == executable() || path == cell_init() {
        0o755
    } else {
        0o644
    }
}

/// Each directory a service and its custodian keep their stores in, and its copy.
fn stores(root: &Path, services: &BTreeSet<Service>) -> Vec<(PathBuf, PathBuf)> {
    services
        .iter()
        .flat_map(|service| {
            [
                (service.state(), service.name()),
                (
                    service.custodian_state(),
                    format!("custodian-{}", service.name()),
                ),
            ]
        })
        .map(|(state, name)| (within(root, &state), saved_state(root).join(name)))
        .collect()
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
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

/// Everything written below `path` so far is on the disk before anything that replaces it.
fn settle(path: &Path) -> Result<()> {
    tool(
        "sync",
        &["--file-system".into(), path.as_os_str().to_owned()],
    )
}

fn save_state(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    remove_tree(&saved_state(root))?;
    mkdir(&saved_state(root), 0o700)?;
    for (state, copy) in stores(root, services) {
        if state.exists() {
            copy_tree(&state, &copy)?;
        }
    }
    rtk_env::failpoint!("install.stores_saved")
        .map_err(|_| Error::refused(Outcome::Failed, "saving the services' stores"))?;
    settle(&saved_state(root))
}

/// Put each saved store in place of the one the failed version left. The saved one is moved, never
/// deleted, so that until it is in place it is still where the next run looks for it.
fn restore_state(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    for (state, copy) in stores(root, services) {
        if !copy.exists() {
            continue;
        }
        remove_tree(&state)?;
        rtk_env::failpoint!("install.store_removed").map_err(|_| {
            Error::refused(Outcome::Failed, "going back interrupted between its stores")
        })?;
        match fs::rename(&copy, &state) {
            // Another file system: the copy stays whole until the receipt names the version it
            // belongs to.
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                copy_tree(&copy, &state)?;
                settle(&state)?;
            }
            renamed => {
                renamed?;
                if let Some(parent) = state.parent() {
                    rtk_crypto::private_fs::sync_directory(parent)?;
                }
            }
        }
    }
    Ok(())
}

/// The operator's credential for each service, readable by that account alone.
fn credentials(root: &Path, services: &BTreeSet<Service>, operator: u32) -> Result<()> {
    mkdir(&within(root, Path::new(CREDENTIALS)), 0o700)?;
    mkdir(&within(root, Path::new(OPERATOR)), 0o755)?;
    for service in services {
        seed(root, *service, "link")?;
        let api = seed(root, *service, "api")?;
        let (_, token) = crate::api::bootstrap_token(api)?;
        replace(
            &within(root, &operator_file(*service)),
            token.authorization_header().as_str().as_bytes(),
            0o600,
            operator,
        )?;
    }
    Ok(())
}

/// Keep what an upgrade replaces: the executable beside itself, the small files with the
/// installer's own state. A file that is missing has nothing to keep; this run puts it back.
fn save(root: &Path, old: &Receipt) -> Result<()> {
    forget(root)?;
    for path in old.files.keys() {
        let target = within(root, path);
        if *path == executable() {
            match fs::hard_link(&target, previous(root)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                linked => linked?,
            }
            continue;
        }
        let limit = if *path == cell_init() {
            MAX_EXECUTABLE
        } else {
            MAX_FILE
        };
        match read_root_owned(&target, limit) {
            Ok(bytes) => replace(&saved_file(root, path), &bytes, 0o600, 0)?,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_receipt(root: &Path, receipt: &Receipt) -> Result<()> {
    let bytes =
        serde_json::to_vec_pretty(receipt).map_err(|_| Error::malformed("installation receipt"))?;
    replace(&within(root, Path::new(RECEIPT)), &bytes, 0o644, 0)
}

/// A service's private seed, made once.
fn seed(root: &Path, service: Service, name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let path = within(root, &credential_file(service, name));
    let mut seed = Zeroizing::new([0; 32]);
    match read_root_owned(&path, 32).map(Zeroizing::new) {
        Ok(held) if held.len() == 32 => {
            seed.copy_from_slice(&held);
            return Ok(seed);
        }
        Ok(_) => return Err(Error::malformed("installed service credential")),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut *seed)
        .map_err(|_| Error::refused(Outcome::Failed, "service credential entropy"))?;
    replace(&path, &*seed, 0o600, 0)?;
    Ok(seed)
}

/// Start every service: the custodians, which act for nobody yet, and then each service in turn.
/// The units report readiness, so one that cannot serve fails here. `serving` says whether a
/// service began to act for someone.
fn start(root: &Path, services: &BTreeSet<Service>, serving: &mut bool) -> Result<()> {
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
        *serving = true;
    }
    // `is-active` with several names succeeds if any one is active.
    for unit in custodians {
        systemctl(root, "is-active", &[unit])?;
    }
    Ok(())
}

/// Delete one service's accounts and state, after its units stopped.
fn remove_service(root: &Path, service: Service) -> Result<()> {
    remove_tree(&within(root, &service.custodian_state()))?;
    remove_account(root, &service.user(), &service.state())?;
    for name in ["link", "api"] {
        remove(&within(root, &credential_file(service, name)))?;
    }
    remove(&within(root, &operator_file(service)))
}

fn remove_tree(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(fs::remove_dir_all(path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::denied("service state directory replaced")),
    }
}

fn remove_account(root: &Path, user: &str, state: &Path) -> Result<()> {
    let state = within(root, state);
    check_path(
        state
            .parent()
            .ok_or_else(|| Error::malformed("service state parent"))?,
    )?;
    remove_tree(&state)?;
    remove_tree(&within(root, &Path::new("/run").join(user)))?;
    let root = root.as_os_str().to_owned();
    if account(Path::new(&root), "passwd", user, 0)?.is_some() {
        tool("userdel", &["--root".into(), root.clone(), user.into()])?;
    }
    if account(Path::new(&root), "group", user, 0)?.is_some() {
        tool("groupdel", &["--root".into(), root, user.into()])?;
    }
    Ok(())
}

/// Remove the installation at `root`: its services, their state and keys, their accounts and
/// every file it put in place. A file another hand changed stops the removal before it starts.
/// An interrupted removal is finished by running it again.
pub fn uninstall(root: &Path) -> Result<()> {
    privilege(root)?;
    let _lock = lock(root)?;
    let receipt =
        read_receipt(root)?.ok_or_else(|| Error::refused(Outcome::NotFound, "installation"))?;
    let services = receipt.services()?;
    for path in receipt.files.keys().chain(receipt.previous.keys()) {
        let digest = match read_root_owned(&within(root, path), MAX_EXECUTABLE) {
            Ok(bytes) => hex(rtk_crypto::sha256(&bytes)),
            // An interrupted install or removal.
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !receipt.recorded(path, &digest) {
            return Err(Error::denied(
                "an installed file was changed; preserve the edit and restore the file first",
            ));
        }
    }
    let mut removing = receipt.clone();
    removing.progress = Progress::Removing;
    write_receipt(root, &removing)?;
    // Only units that were put in place can be stopped and disabled.
    let present: Vec<OsString> = units(&services)
        .into_iter()
        .filter(|unit| within(root, &Path::new("/etc/systemd/system").join(unit)).exists())
        .collect();
    if !present.is_empty() {
        if root == Path::new("/") {
            systemctl(root, "stop", &present)?;
        }
        systemctl(root, "disable", &present)?;
    }
    for service in &services {
        remove_service(root, *service)?;
    }
    remove_account(root, CUSTODIAN_USER, &custody_root())?;
    for path in receipt.files.keys().chain(receipt.previous.keys()) {
        remove(&within(root, path))?;
    }
    remove(&previous(root))?;
    let prefix = within(root, Path::new(PREFIX));
    if prefix.exists() {
        // Only what this installation put there was removed.
        let _ = fs::remove_dir(prefix);
    }
    for directory in [CREDENTIALS, OPERATOR] {
        remove_tree(&within(root, Path::new(directory)))?;
    }
    if root == Path::new("/") {
        systemctl(root, "daemon-reload", &[])?;
    }
    // The receipt goes last: until then a run started again finishes the removal.
    remove(&within(root, Path::new(RECEIPT)))?;
    remove_tree(&within(root, Path::new(STATE)))?;
    let configuration = within(root, Path::new(CONFIGURATION));
    // Anything an administrator added beside it stays.
    let _ = fs::remove_dir(configuration);
    Ok(())
}
