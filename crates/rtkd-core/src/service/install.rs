//! Applying, upgrading and removing a Linux system install as root (PRD §17.5, §20.1).
//!
//! Nothing here elevates: the caller is already root. Every path is checked for another
//! account's write access before it is used, a signed distribution is verified against the
//! signers the first installation pinned, and the receipt is written before anything else, so
//! that an interrupted run is finished by the next one or removed by `uninstall`. An upgrade
//! that does not come up puts the previous version back.
use super::{
    CONFIGURATION, CUSTODIAN_USER, PREFIX, Service, SystemInstall, SystemInstallRequest,
    custody_root,
    installation::{
        CONFORMANCE, CREDENTIALS, DISTRIBUTION, MAX_EXECUTABLE, MAX_FILE, OPERATOR, Progress,
        RECEIPT, Receipt, check_path, credential_file, executable, hex, operator_file,
        read_receipt, read_root_owned, within,
    },
};
use crate::{Error, Result, process::BridgePlatform};
use rtk_crypto::VerifyingKey;
use rtk_env::Clock;
use rtk_proto::Signed;
use rtk_sdk::installation::{BuildConformance, DistributionArtifact};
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
    /// The `rtkd` to install, and the release signer's artifact covering its exact bytes.
    pub executable: PathBuf,
    pub distribution: PathBuf,
    /// The release signer's record that the §21.2 harness proved SC-2 with this build. Without
    /// one the services run and report SC-3.
    pub conformance: Option<PathBuf>,
    /// The release signers to pin. Required first; an upgrade never changes them.
    pub release_signers: Vec<VerifyingKey>,
    /// Bridges to run, each with its operator's configuration.
    pub bridges: BTreeMap<BridgePlatform, PathBuf>,
    /// A service's custodian destinations, when they are not public (`NetworkProvision`).
    pub networks: BTreeMap<Service, PathBuf>,
    /// A service's remote broker and its pinned trust (`RemoteBrokerProvision`).
    pub brokers: BTreeMap<Service, PathBuf>,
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

/// Only one installer works on a root at a time. The lock is on the directory itself, so a
/// refused run leaves nothing behind, and it ends with the process.
fn lock(root: &Path) -> Result<fs::File> {
    let path = within(root, Path::new("/etc"));
    mkdir(&path, 0o755)?;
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

fn signed<T: serde::Serialize + for<'de> serde::Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    rtk_codec::from_slice(bytes)
        .map_err(|_| Error::refused(Outcome::SignatureInvalid, "signed release record"))
}

impl SystemInstaller {
    /// Everything this run puts in place, every input verified before the first change.
    fn plan(
        &self,
        signers: &[VerifyingKey],
        services: &BTreeSet<Service>,
    ) -> Result<BTreeMap<PathBuf, Put>> {
        let mut files = BTreeMap::new();
        let binary = source(&self.executable, MAX_EXECUTABLE)?;
        let digest = rtk_crypto::sha256(&binary);
        let distribution = source(&self.distribution, MAX_FILE)?;
        let artifact: Signed<DistributionArtifact> = signed(&distribution)?;
        DistributionArtifact::check(
            &artifact,
            "rtkd",
            digest,
            rtk_env::SystemClock.now(),
            signers,
        )
        .map_err(|_| {
            Error::refused(
                Outcome::SignatureInvalid,
                "the distribution artifact does not cover this executable under a pinned release signer",
            )
        })?;
        let mut put = |path: PathBuf, bytes: Vec<u8>, mode: u32| {
            files.insert(path, Put { bytes, mode });
        };
        put(executable(), binary, 0o755);
        put(DISTRIBUTION.into(), distribution, 0o644);
        if let Some(path) = &self.conformance {
            let bytes = source(path, MAX_FILE)?;
            BuildConformance::check(&signed(&bytes)?, super::CONSTRUCTION, digest, signers)
                .map_err(|_| {
                    Error::refused(
                        Outcome::SignatureInvalid,
                        "the conformance record does not cover this executable under a pinned release signer",
                    )
                })?;
            put(CONFORMANCE.into(), bytes, 0o644);
        }
        for (platform, path) in &self.bridges {
            let bytes = source(path, MAX_FILE)?;
            #[cfg(feature = "notify")]
            crate::bridge_role::BridgeConfig::load(path)?;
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
        let generated = SystemInstall::generate(&SystemInstallRequest {
            executable: executable(),
            services: services.clone(),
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
        let old = read_receipt(root)?;
        if old
            .as_ref()
            .is_some_and(|old| old.progress == Progress::Removing)
        {
            return Err(Error::denied(
                "a removal was interrupted; run uninstall again first",
            ));
        }
        let signers = match &old {
            Some(old)
                if !self.release_signers.is_empty()
                    && self.release_signers != old.release_signers =>
            {
                return Err(Error::denied(
                    "an upgrade keeps the release signers the installation pinned",
                ));
            }
            Some(old) => old.release_signers.clone(),
            None if self.release_signers.is_empty() || self.release_signers.len() > 32 => {
                return Err(Error::malformed(
                    "a first installation pins its release signers",
                ));
            }
            None => self.release_signers.clone(),
        };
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
            .any(|service| !services.contains(service))
        {
            return Err(Error::refused(Outcome::NotFound, "installed service"));
        }
        let plan = self.plan(&signers, &services)?;
        let mut receipt = Receipt::new(operator, signers);
        receipt.services = services.iter().map(|service| service.name()).collect();
        for (path, put) in &plan {
            receipt
                .files
                .insert(path.clone(), hex(rtk_crypto::sha256(&put.bytes)));
        }
        if let Some(old) = &old {
            receipt.previous = old.files.clone();
            // What the administrator configured before stays, unless this run replaces it.
            for (path, digest) in &old.files {
                let configured = path.parent() == Some(Path::new(CONFIGURATION))
                    && ["bridge-", "network-", "broker-"].iter().any(|kind| {
                        path.file_name()
                            .and_then(|name| name.to_str())
                            .is_some_and(|name| name.starts_with(kind))
                    });
                if configured && !receipt.files.contains_key(path) {
                    receipt.files.insert(path.clone(), digest.clone());
                }
            }
        }
        self.check_conflicts(&known, &services, &receipt, old.as_ref())?;

        let live = root == Path::new("/");
        let upgrade = old
            .as_ref()
            .filter(|old| old.progress == Progress::Complete);
        let saved = match upgrade {
            Some(old) => save(root, old)?,
            None => BTreeMap::new(),
        };
        write_receipt(root, &receipt)?;
        if live && old.is_some() {
            // Units an interrupted first run never wrote cannot be stopped.
            let _ = systemctl(root, "stop", &units(&known));
        }
        let applied = self
            .put_in_place(&plan, &receipt, &services, operator_uid)
            .and_then(|()| {
                receipt.progress = Progress::Complete;
                receipt.previous = BTreeMap::new();
                write_receipt(root, &receipt)?;
                if live { start(root, &services) } else { Ok(()) }
            });
        match (applied, upgrade) {
            (Ok(()), _) => remove(&previous(root)),
            (Err(error), Some(old)) => {
                eprintln!("rtkd: the upgrade failed ({error}); putting the previous version back");
                self.roll_back(old, &receipt, saved, live)?;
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
            if ![
                old.files.get(path),
                old.previous.get(path),
                receipt.files.get(path),
            ]
            .contains(&Some(&present))
            {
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
        if root == Path::new("/") {
            systemctl(root, "daemon-reload", &[])?;
        }
        systemctl(root, "enable", &units(services))
    }

    /// Put `old` back after an upgrade that did not come up.
    fn roll_back(
        &self,
        old: &Receipt,
        failed: &Receipt,
        saved: BTreeMap<PathBuf, Put>,
        live: bool,
    ) -> Result<()> {
        let root = self.root.as_path();
        let services = failed.services()?;
        let kept = old.services()?;
        if live {
            let _ = systemctl(root, "stop", &units(&services));
        }
        let mut interrupted = failed.clone();
        interrupted.progress = Progress::Installing;
        interrupted.previous = old.files.clone();
        write_receipt(root, &interrupted)?;
        let added: BTreeSet<_> = services.difference(&kept).copied().collect();
        if !added.is_empty() {
            let _ = systemctl(root, "disable", &units(&added));
        }
        for path in failed.files.keys() {
            if !old.files.contains_key(path) {
                remove(&within(root, path))?;
            }
        }
        for (path, put) in saved {
            replace(&within(root, &path), &put.bytes, put.mode, 0)?;
        }
        fs::rename(previous(root), within(root, &executable()))?;
        if live {
            systemctl(root, "daemon-reload", &[])?;
        }
        for service in &added {
            remove_service(root, *service)?;
        }
        write_receipt(root, old)?;
        if live {
            start(root, &kept)?;
        }
        Ok(())
    }
}

/// The executable an upgrade replaced, until the new one is up.
fn previous(root: &Path) -> PathBuf {
    within(root, &Path::new(PREFIX).join("rtkd.previous"))
}

/// Keep what an upgrade replaces: the executable beside itself, the small files in memory.
fn save(root: &Path, old: &Receipt) -> Result<BTreeMap<PathBuf, Put>> {
    let mut saved = BTreeMap::new();
    for path in old.files.keys() {
        let target = within(root, path);
        if *path == executable() {
            remove(&previous(root))?;
            fs::hard_link(&target, previous(root))?;
            continue;
        }
        saved.insert(
            path.clone(),
            Put {
                bytes: read_root_owned(&target, MAX_FILE)?,
                mode: 0o644,
            },
        );
    }
    Ok(saved)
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

/// Start every service. The units report readiness, so a service that cannot serve fails here.
fn start(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    // An earlier failure must not count against this start's limit.
    let _ = systemctl(root, "reset-failed", &units(services));
    systemctl(root, "start", &units(services))?;
    // `is-active` with several names succeeds if any one is active.
    for unit in units(services) {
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
    let receipt =
        read_receipt(root)?.ok_or_else(|| Error::refused(Outcome::NotFound, "installation"))?;
    let _lock = lock(root)?;
    let services = receipt.services()?;
    for path in receipt.files.keys().chain(receipt.previous.keys()) {
        let digest = match read_root_owned(&within(root, path), MAX_EXECUTABLE) {
            Ok(bytes) => hex(rtk_crypto::sha256(&bytes)),
            // An interrupted install or removal.
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if receipt.files.get(path) != Some(&digest) && receipt.previous.get(path) != Some(&digest) {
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
    let configuration = within(root, Path::new(CONFIGURATION));
    // Anything an administrator added beside it stays.
    let _ = fs::remove_dir(configuration);
    Ok(())
}
