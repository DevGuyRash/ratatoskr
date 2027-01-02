//! Applying, upgrading and removing a system install as root (PRD §17.5, §20.1).
//!
//! Nothing here elevates: the caller is already root. Every path is checked for another
//! account's write access before it is used, what may be installed is decided by the release
//! channel ([`crate::release`], §7.8) under the trust the first installation pinned, or the one its
//! signers put in the place of that, and the receipt is written before anything else, so that an
//! interrupted run is finished by the next one or removed by `uninstall`.
//!
//! # An upgrade and its way back
//!
//! The stores hold keys and secrets nobody can make again. From the moment they are saved until a
//! service of the new version has served, [`Undo`] is on disk and names the previous installation;
//! nothing is saved while it is there, and the saved copies are deleted only after it is. Whoever
//! finds it settles it first ([`settle`]): the next run, or this one after an error.
//!
//! An upgrade runs through these steps. It can end after each, by a crash, a power cut or a full
//! disk, and an error in one is the same as an end before it.
//!
//! | Ended | On disk | What settles it |
//! |---|---|---|
//! | 1. before the small files are saved | the old installation, serving | nothing to do |
//! | 2. before the services are stopped | the same, and spare copies | the copies are deleted before the next are made |
//! | 3. while the stores are saved | the old installation, stopped; part of a copy | the same; the old services start again |
//! | 4. `Undo` written, receipt still the old one | nothing changed; whole copies | the receipt equals the one `Undo` names: it is given up, the old services start |
//! | 5. receipt `Installing` | old and new files mixed; no service starts ([`Installation::for_service`](super::Installation::for_service)) | go back |
//! | 6. receipt `Complete`, no service has served | the new version; it may have migrated a store | go back |
//! | 7. a service has served | the new version, in use: going back would undo what others saw | that service keeps the new version; one that has not served goes back by itself |
//! | 8. `Undo` deleted | the new version; spare copies | as 2 |
//!
//! Each service has its own directory below the installed program, with a link to that and what else
//! its version consists of, its own units, accounts and stores. So where some have served and others
//! have not, those others alone go back, and stay at the version before until the next run.
//!
//! An upgrade is made by the program that is being installed, once the running one has checked its
//! release ([`SystemInstaller::hand_over`]): only that knows the units, accounts and directories of
//! its version. It lies beside the installed one until it is done, and finishes what was cut off.
//!
//! Whether a service has served is its own word, written before it acts for anyone
//! ([`Installation::mark_serving`](super::Installation::mark_serving)), so a restart of the machine
//! in 6 decides it as this run would have. If a marker cannot be read, the installer
//! stops before rollback. Once it can be read, the next run repeats the decision.
//!
//! Going back can end after each of its steps too, and each can be repeated:
//!
//! | Ended | On disk | What settles it |
//! |---|---|---|
//! | a. before the receipt says `Installing` | as 6: the machine may start the new version, which then serves or not | as 6 or 7 |
//! | b. among the files or the executable | mixed files; no service starts | go back again: every saved file is still there, or in place |
//! | c. a store removed, its copy not yet in place | the copy | the copy is moved into place; one that is gone is in place already |
//! | d. on another file system, a copy partly made | the whole copy | the part is removed and copied again |
//! | e. the old receipt written | the old installation; whole or spare copies | as 4: nothing is copied again over a store that is in use |
//!
//! A first installation has nothing to go back to and saves nothing; its next run goes on with the
//! same accounts, seeds and stores. If a service of it served although another did not start, it
//! stays installed, and the next run is an upgrade.
use super::{
    CONFIGURATION, PREFIX, RUNTIME, Service, SystemInstall, SystemInstallRequest,
    installation::{
        CREDENTIALS, MAX_EXECUTABLE, MAX_FILE, OPERATOR, Progress, RECEIPT, RELEASE, Receipt,
        administrates, check_path, credential_file, executable, hex, installer, operator_file,
        person_file, read_receipt, read_root_owned, served, within,
    },
    manager,
};
use crate::{Error, Result, process::BridgePlatform};
use rtk_env::Clock;
use rtk_sdk::installation::ConformanceRecord;
use rtk_types::Outcome;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

use super::GatewayRelease;

/// What to install. Options left out of an upgrade keep what is installed.
#[derive(Clone, Debug)]
pub struct SystemInstaller {
    /// `/` installs and starts; another root prepares an offline image and starts nothing.
    pub root: PathBuf,
    /// Make the image of services that each run in a container of their own ([`super::container`]):
    /// below another `root`, without a service manager's definitions and without any seed.
    pub container: bool,
    /// The existing account that operates the services through their local APIs.
    pub operator: Option<String>,
    /// The person's own account, where their agents run under the operator's (§12.9 CC-2). The
    /// operator's own name takes one back.
    pub person: Option<String>,
    /// The `rtkd` to install, and the release record (`ReleaseRecord`) of its exact bytes. Both are
    /// left out to keep the installed one.
    pub executable: Option<PathBuf>,
    pub release: Option<PathBuf>,
    /// The release signers' record (`ConformanceRecord`) that the §21.2 harness proved SC-2 with
    /// this build. Without one the services run and report SC-3.
    pub conformance: Option<PathBuf>,
    /// The `rtk-cell-init` that record names, for veiled uses (§7.11 T-CELL).
    pub cell_init: Option<PathBuf>,
    /// The saved image of the machines agents are confined in, where the system confines them so.
    pub agent_image: Option<PathBuf>,
    /// The release trust (`ReleaseTrust`) to pin. Required first. Afterwards only the signers it
    /// names change it, by a rotation or a change of trust that a release record carries. One named
    /// then has to be what those changes lead to.
    pub release_trust: Option<PathBuf>,
    pub gateway: Option<GatewayRelease>,
    /// Bridges to run, each with its operator's configuration.
    pub bridges: BTreeMap<BridgePlatform, PathBuf>,
    /// A service's custodian destinations, when they are not public (`NetworkProvision`).
    pub networks: BTreeMap<Service, PathBuf>,
    /// A service's remote broker and its pinned trust (`RemoteBrokerProvision`).
    pub brokers: BTreeMap<Service, PathBuf>,
    /// The directory in which a service was paired with a custodian on another machine. An empty
    /// one gives the service its own custodian back.
    pub remote_custodians: BTreeMap<Service, PathBuf>,
    /// The key-transparency log a service's remote broker hosts (`KtTrust`). Without it a service
    /// believes only the log it makes for itself, and can be introduced to nobody there.
    pub kt_trust: BTreeMap<Service, PathBuf>,
    /// The signed list of partner organizations a service trusts (`Signed<PartnerList>`, §18.1).
    pub partner_orgs: BTreeMap<Service, PathBuf>,
    /// The text `rtkd recovery backup-key` printed for the person a service acts for: what its
    /// custodian may seal a backup to (§7.9).
    pub backup_keys: BTreeMap<Service, PathBuf>,
}

/// A file to put in place, by absolute path.
struct Put {
    /// What to write there. Without it the file is a link to the installed program.
    bytes: Option<Vec<u8>>,
    mode: u32,
    /// The one service it is for.
    service: Option<Service>,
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
    manager::installable(root)?;
    check_path(&within(root, Path::new("/etc")))
}

/// The installer's own state: what the release channel accepted, and what an upgrade in progress
/// can go back to. Root's alone.
const STATE: &str = "/var/lib/rtk-installer";

fn pinned_trust(root: &Path) -> PathBuf {
    within(root, &Path::new(STATE).join("release-trust.rce"))
}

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

pub(super) fn mkdir(path: &Path, mode: u32) -> Result<()> {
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
pub(super) fn replace(path: &Path, bytes: &[u8], mode: u32, owner: u32) -> Result<()> {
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

/// Make `path` a link to the installed program: a crash leaves the old file or the new one.
fn link_program(root: &Path, path: &Path) -> Result<()> {
    let path = within(root, path);
    let parent = path
        .parent()
        .ok_or_else(|| Error::malformed("install file parent"))?;
    mkdir(parent, 0o755)?;
    let next = parent.join(".rtkd-install-link");
    remove(&next)?;
    fs::hard_link(within(root, &executable()), &next)?;
    fs::rename(&next, &path)?;
    rtk_crypto::private_fs::sync_directory(parent)?;
    Ok(())
}

pub(super) fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

/// `field` of `name`'s line in the root's own account file.
pub(super) fn account(root: &Path, file: &str, name: &str, field: usize) -> Result<Option<String>> {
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

/// The person's own account, which the agents under `operator` must not reach.
fn person_account(root: &Path, person: &str, operator: &str) -> Result<u32> {
    let uid = operator_account(root, person)?;
    if person.starts_with("rtk-") {
        return Err(Error::denied("a service identity is nobody's own account"));
    }
    if root == Path::new("/")
        && let Some(group) = administrates(operator)?
    {
        return Err(Error::Explained {
            outcome: Outcome::PolicyDenied,
            reason: format!(
                "the operator account {operator} belongs to the group {group}, so the agents under it could take over any other account of this computer: take it out of that group first"
            ),
        });
    }
    Ok(uid)
}

/// The person's account in an installation that is put back.
fn person_of(root: &Path, receipt: &Receipt) -> Result<Option<u32>> {
    receipt
        .person
        .as_deref()
        .map(|person| operator_account(root, person))
        .transpose()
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
        && [
            "bridge-",
            "network-",
            "broker-",
            "kt-trust-",
            "partner-orgs-",
            "backup-key-",
            "remote-custodian-",
        ]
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
        trust: &rtk_kt::ReleaseTrust,
        services: &BTreeSet<Service>,
        operator: &str,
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
        let mut put_for = |service: Option<Service>, path: PathBuf, bytes: Vec<u8>| {
            let mode = mode(&path);
            let bytes = Some(bytes);
            files.insert(
                path,
                Put {
                    bytes,
                    mode,
                    service,
                },
            );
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
                    trust,
                    &decoded(&bytes)?,
                    &binary,
                    rtk_env::SystemClock.now(),
                )
                .map_err(|error| {
                    Error::refused(
                        rtk_types::HasOutcome::outcome(&error),
                        "the release signers, log, downgrade rule or pinned trust do not allow this executable",
                    )
                })?;
                put_for(None, RELEASE.into(), bytes);
            }
            None => {
                if !channel.has_trusted(trust).map_err(|error| {
                    Error::refused(rtk_types::HasOutcome::outcome(&error), "release trust")
                })? {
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
                if let Some(bytes) = held(Path::new(RELEASE))? {
                    put_for(None, RELEASE.into(), bytes);
                }
            }
        }
        put_for(None, executable(), binary);
        put_for(
            None,
            Service::Endpoint.configured("release-history", "rce"),
            super::release_history(channel)?,
        );
        let signers = channel.signers().map_err(|error| {
            Error::refused(rtk_types::HasOutcome::outcome(&error), "release signers")
        })?;
        let construction = Receipt::construction(self.container);
        let covers = |bytes: &[u8]| -> Result<ConformanceRecord> {
            let record: ConformanceRecord = decoded(bytes)?;
            record
                .check(construction, digest, &signers)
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
            // One service may be at the version before; whichever has this build has its record.
            None => {
                let mut found = None;
                for service in services {
                    if let Some(bytes) = held(&service.conformance())?
                        && let Ok(record) = covers(&bytes)
                    {
                        found = Some((record, bytes));
                    }
                }
                found
            }
        };
        let named = |bytes: &Vec<u8>| {
            conformance.as_ref().is_some_and(|(record, _)| {
                record.conformance.cell_init == Some(rtk_crypto::sha256(bytes))
            })
        };
        let init = match &self.cell_init {
            Some(path) => Some(source(path, MAX_EXECUTABLE)?).filter(named),
            None => {
                let mut found = None;
                for service in services {
                    found = held(&service.cell_init())?.filter(named).or(found);
                }
                found
            }
        };
        if self.cell_init.is_some() && init.is_none() {
            return Err(Error::refused(
                Outcome::SignatureInvalid,
                "the conformance record does not name this rtk-cell-init",
            ));
        }
        let cells = init.is_some();
        if conformance.is_none() {
            eprintln!(
                "rtkd: no conformance record covers this build, so do not count the keys as separated from the operator's agents: its services report SC-3 and refuse S2 uses until one is installed with --conformance"
            );
        }
        for service in services {
            if let Some(bytes) = &init {
                put_for(Some(*service), service.cell_init(), bytes.clone());
            }
            if let Some((_, bytes)) = &conformance {
                put_for(Some(*service), service.conformance(), bytes.clone());
            }
        }
        let image = match &self.agent_image {
            Some(_) if !cfg!(target_os = "macos") => {
                return Err(Error::absent("agents need no image on this system"));
            }
            Some(path) => Some(source(path, MAX_EXECUTABLE)?),
            None => held(&super::agent_image())?,
        };
        let launcher = image.is_some() || cfg!(target_os = "freebsd");
        if let Some(bytes) = image {
            put_for(None, super::agent_image(), bytes);
        }
        if services.contains(&Service::Gateway) {
            let program = super::gateway_program();
            let record = Service::Gateway.configured("release", "rce");
            let (binary, proof) = if let Some(gateway) = &self.gateway {
                let binary = source(&gateway.executable, MAX_EXECUTABLE)?;
                let proof = source(&gateway.release, MAX_FILE)?;
                let first = old.is_none_or(|old| !old.services.contains("gateway"));
                let (mut releases, trust) =
                    self.channel(first, gateway.trust.as_deref(), "gateway-")?;
                crate::release::accept_file(
                    &mut releases,
                    &trust,
                    &decoded(&proof)?,
                    &binary,
                    rtk_env::SystemClock.now(),
                )?;
                let pin = within(root, &Path::new(STATE).join("gateway-release-trust.rce"));
                let bytes = rtk_codec::to_vec(releases.trust())
                    .map_err(|_| Error::malformed("gateway release trust"))?;
                if read_root_owned(&pin, MAX_FILE)? != bytes {
                    replace(&pin, &bytes, 0o600, 0)?;
                }
                (binary, proof)
            } else {
                let keep = |path: &Path| -> Result<Vec<u8>> {
                    let bytes = held(path)?
                        .ok_or_else(|| Error::denied("supply the missing gateway release again"))?;
                    if old.and_then(|r| r.files.get(path)) != Some(&hex(rtk_crypto::sha256(&bytes)))
                    {
                        return Err(Error::denied("the installed gateway release changed"));
                    }
                    Ok(bytes)
                };
                (keep(&program)?, keep(&record)?)
            };
            put_for(Some(Service::Gateway), program, binary);
            put_for(Some(Service::Gateway), record, proof);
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
            let service = Service::Bridge(*platform);
            put_for(Some(service), service.configured("bridge", "toml"), bytes);
        }
        for (service, path) in &self.networks {
            let bytes = source(path, MAX_FILE)?;
            crate::custody::decode_network_provision(&bytes)?;
            put_for(Some(*service), service.configured("network", "rce"), bytes);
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
                put_for(Some(*service), service.configured("kt-trust", "rce"), log);
            }
            if self.partner_orgs.contains_key(service) {
                anchors.insert(*service, bytes.clone());
            }
            put_for(Some(*service), service.configured("broker", "rce"), bytes);
        }
        for (service, path) in &self.kt_trust {
            let bytes = source(path, MAX_FILE)?;
            crate::decode_trust_bundle(&bytes)
                .map_err(|outcome| Error::refused(outcome, "key-transparency trust"))?;
            put_for(Some(*service), service.configured("kt-trust", "rce"), bytes);
        }
        for (service, path) in &self.partner_orgs {
            let bytes = source(path, MAX_FILE)?;
            let broker = match anchors.remove(service) {
                Some(bytes) => Some(bytes),
                None => held(&service.configured("broker", "rce"))?,
            };
            let previous = held(&service.configured("partner-orgs", "rce"))?;
            crate::partners::check_service(broker.as_deref(), &bytes, previous.as_deref())?;
            put_for(
                Some(*service),
                service.configured("partner-orgs", "rce"),
                bytes,
            );
        }
        for (service, directory) in &self.remote_custodians {
            // Its seed is there: a service has to stand before it is paired with another machine.
            let seed = held_seed(root, *service)?;
            put_for(
                Some(*service),
                service.configured(super::elsewhere::KIND, "rce"),
                super::elsewhere::given(*service, directory, &seed)?,
            );
        }
        for (service, path) in &self.backup_keys {
            let bytes = source(path, MAX_FILE)?;
            put_for(
                Some(*service),
                service.configured("backup-key", "rce"),
                super::given_backup_key(&bytes)?,
            );
        }
        let generated = SystemInstall::native(&SystemInstallRequest {
            executable: executable(),
            services: services.clone(),
            cells,
            launcher,
            operator: operator.to_owned(),
        })?;
        for file in generated.files {
            // An image has no service manager, only accounts.
            if self.container && file.relative_path.starts_with("systemd") {
                continue;
            }
            let path = Path::new(manager::DEFINITIONS).join(file.relative_path);
            put_for(file.service, path, file.text.into_bytes());
        }
        for service in services {
            files.insert(
                service.program(),
                Put {
                    bytes: None,
                    mode: 0o755,
                    service: Some(*service),
                },
            );
        }
        Ok(files)
    }

    /// Install, or bring an existing installation to what this names.
    pub fn apply(&self) -> Result<()> {
        let root = self.root.as_path();
        privilege(root)?;
        if self.container {
            #[cfg(target_os = "linux")]
            super::container::check_image(root)?;
            #[cfg(not(target_os = "linux"))]
            return Err(Error::absent("container images hold Linux"));
        }
        let lock = lock(root)?;
        // An image can be another machine's, whose program does not run here. Settling an earlier
        // run may delete the file this program runs from, so it is read first.
        let live = root == Path::new("/");
        let running = if live {
            let program = fs::File::open(crate::process::program()?)?;
            Some(crate::process::file_digest(program)?)
        } else {
            None
        };
        let mut old = read_receipt(root)?;
        if old
            .as_ref()
            .is_some_and(|old| old.container != self.container)
        {
            return Err(Error::denied(
                "an installation stays what it is: an image is made with --container each time, and nothing else is",
            ));
        }
        if old
            .as_ref()
            .is_some_and(|old| old.progress == Progress::Removing)
        {
            return Err(Error::denied(
                "a removal was interrupted; run uninstall again first",
            ));
        }
        if undo(root)?.is_some() {
            eprintln!("rtkd: an earlier upgrade was cut off; settling that first");
            settle(root)?;
            old = read_receipt(root)?;
        }
        if let Some(receipt) = &mut old
            && !receipt.removing.is_empty()
        {
            finish_removing(root, receipt)?;
        }
        let (mut channel, trust) =
            self.channel(old.is_none(), self.release_trust.as_deref(), "")?;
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
        let person = self
            .person
            .clone()
            .or_else(|| old.as_ref().and_then(|old| old.person.clone()))
            .filter(|person| *person != operator);
        if self.container && person.is_some() {
            return Err(Error::absent(
                "a separate person account requires a system install outside a container",
            ));
        }
        let person_uid = person
            .as_deref()
            .map(|person| person_account(root, person, &operator))
            .transpose()?;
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
        let plan = self.plan(&mut channel, &trust, &services, &operator, old.as_ref())?;
        let bytes =
            rtk_codec::to_vec(channel.trust()).map_err(|_| Error::malformed("release trust"))?;
        if read_root_owned(&pinned_trust(root), MAX_FILE)? != bytes {
            // The channel's own state decides. This file is for whoever reads what is pinned, and
            // for a channel whose state was lost.
            replace(&pinned_trust(root), &bytes, 0o600, 0)?;
            eprintln!(
                "rtkd: the release signers changed what this installation trusts: the log is now {:?}",
                channel.trust().origin
            );
        }
        let signers = channel.signers().map_err(|error| {
            Error::refused(rtk_types::HasOutcome::outcome(&error), "release signers")
        })?;
        let program = plan
            .get(&executable())
            .and_then(|put| put.bytes.as_ref())
            .ok_or_else(|| Error::malformed("installed executable"))?;
        let digest = rtk_crypto::sha256(program);
        if running.is_some_and(|running| running != digest) {
            drop(channel);
            return hand_over(root, program, digest, lock);
        }
        #[cfg(target_os = "macos")]
        let plan = {
            // The program that runs is the accepted one, so what it carries is too.
            let mut plan = plan;
            for &service in &services {
                for (name, bytes) in super::app_sandbox::starters(service)? {
                    plan.insert(
                        service.directory().join(name),
                        Put {
                            bytes: Some(bytes.to_vec()),
                            mode: 0o755,
                            service: Some(service),
                        },
                    );
                }
            }
            plan
        };
        let mut receipt = Receipt::new(operator, signers);
        receipt.container = self.container;
        receipt.person = person;
        receipt.services = services.iter().map(|service| service.name()).collect();
        for service in &services {
            let owned = receipt.owned.entry(service.name()).or_default();
            owned
                .accounts
                .extend(accounts(*service).map(|(account, _)| account));
        }
        for (path, put) in &plan {
            let digest = put.bytes.as_ref().map_or(digest, |b| rtk_crypto::sha256(b));
            receipt.files.insert(path.clone(), hex(digest));
            if let Some(service) = put.service {
                let owned = receipt.owned.entry(service.name()).or_default();
                owned.files.insert(path.clone());
            }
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
                    for (service, had) in &old.owned {
                        if had.files.contains(path) {
                            let owned = receipt.owned.entry(service.clone()).or_default();
                            owned.files.insert(path.clone());
                        }
                    }
                }
            }
            for (service, had) in &old.owned {
                let owned = receipt.owned.entry(service.clone()).or_default();
                owned.accounts.extend(had.accounts.iter().cloned());
            }
        }
        self.check_conflicts(&services, &receipt, old.as_ref())?;

        let upgrade = old
            .as_ref()
            // An image that cannot be made is not made: the one before it is whole, and holds no store.
            .filter(|old| old.progress == Progress::Complete && !self.container);
        if let Some(old) = upgrade
            && let Err(error) = prepare(root, old, &known)
        {
            // Without whole copies, on a full disk, the previous version simply goes on.
            give_up_undo(root)?;
            if live {
                manager::start(root, &known)?;
            }
            return Err(error);
        }
        if live && upgrade.is_none() && old.is_some() {
            // Units an interrupted first run never wrote cannot be stopped.
            manager::halt(root, &known);
        }
        let point = |name: &str| {
            rtk_env::failpoint!(name)
                .map_err(|_| Error::refused(Outcome::Failed, "installation interrupted"))
        };
        let applied = write_receipt(root, &receipt)
            .and_then(|()| point("install.receipt_written"))
            .and_then(|()| self.put_in_place(&plan, &receipt, &services, operator_uid, person_uid))
            .and_then(|()| {
                receipt.progress = Progress::Complete;
                receipt.previous = BTreeMap::new();
                write_receipt(root, &receipt)?;
                point("install.complete")?;
                if live {
                    manager::start(root, &services)?;
                    // Only wakes wait for it, and its next login starts it too.
                    if let Err(error) = manager::start_starter(operator_uid) {
                        eprintln!("rtkd: the operator's agent starter does not run yet: {error}");
                    }
                }
                point("install.started")
            });
        let Err(error) = applied else {
            give_up_undo(root)?;
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            manager::say_what_still_reaches_the_keys();
            return Ok(());
        };
        let outcome = rtk_types::HasOutcome::outcome(&error);
        if upgrade.is_none() {
            // Once a service of a first installation served, there is something to keep: it stays
            // installed, and the next run is an upgrade that saves it.
            if receipt.progress == Progress::Complete {
                if !served(root, &services, &receipt.attempt)?.is_empty() {
                    return Err(error);
                }
                if live {
                    manager::stop(root, &services)?;
                }
            } else if live {
                manager::halt(root, &services);
            }
            if receipt.progress != Progress::Complete
                || served(root, &services, &receipt.attempt)?.is_empty()
            {
                receipt.progress = Progress::Installing;
                write_receipt(root, &receipt)?;
            }
            return Err(error);
        }
        eprintln!("rtkd: the upgrade failed ({error})");
        Err(Error::Explained {
            outcome,
            reason: match settle(root)? {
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
        &self,
        first: bool,
        source_trust: Option<&Path>,
        prefix: &str,
    ) -> Result<(rtk_kt::ReleaseChannel, rtk_kt::ReleaseTrust)> {
        let root = self.root.as_path();
        let given = source_trust
            .map(|path| source(path, MAX_FILE))
            .transpose()?;
        let database = within(root, &Path::new(STATE).join(format!("{prefix}release.db")));
        let pin = within(
            root,
            &Path::new(STATE).join(format!("{prefix}release-trust.rce")),
        );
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
            replace(&pin, given, 0o600, 0)?;
            pinned
        } else {
            decoded(&read_root_owned(&pin, MAX_FILE)?)?
        };
        let trust = match given {
            Some(given) => decoded(&given)?,
            None => pinned.clone(),
        };
        Ok((crate::release::open(&database, &pinned)?, trust))
    }

    /// Accounts, state and files this installation did not make are never adopted: an uninstall
    /// must not delete what it did not create, and an edited file is the administrator's.
    fn check_conflicts(
        &self,
        services: &BTreeSet<Service>,
        receipt: &Receipt,
        old: Option<&Receipt>,
    ) -> Result<()> {
        let root = self.root.as_path();
        let mut new = Vec::new();
        for service in services {
            let had = old.and_then(|old| old.owned.get(&service.name()));
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            if had.is_none() {
                manager::check_new_service(*service)?;
            }
            new.extend(
                accounts(*service)
                    .into_iter()
                    .filter(|(account, _)| had.is_none_or(|had| !had.accounts.contains(account))),
            );
        }
        for (user, state) in new {
            #[cfg(any(target_os = "macos", target_os = "freebsd"))]
            if Path::new(RUNTIME).join(&user).try_exists()? {
                return Err(Error::denied("service runtime directory already exists"));
            }
            if manager::account_exists(root, &user)? {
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
        person: Option<u32>,
    ) -> Result<()> {
        let root = self.root.as_path();
        for (path, put) in plan {
            if let Some(bytes) = &put.bytes {
                replace(&within(root, path), bytes, put.mode, 0)?;
            }
        }
        for (path, _) in plan.iter().filter(|(_, put)| put.bytes.is_none()) {
            link_program(root, path)?;
        }
        for path in receipt.previous.keys() {
            if !receipt.files.contains_key(path) {
                remove(&within(root, path))?;
            }
        }
        rtk_env::failpoint!("install.files_in_place").map_err(|_| {
            Error::refused(Outcome::Failed, "installation interrupted after its files")
        })?;
        manager::prepare_accounts(root, services)?;
        #[cfg(target_os = "macos")]
        for &service in services {
            super::app_sandbox::prepare(service)?;
        }
        if self.container {
            #[cfg(target_os = "linux")]
            super::container::leave_unnamed(root)?;
            // Whoever has the image must not have the seeds: each start makes its own once.
            return Ok(());
        }
        credentials(root, services, operator, person)?;
        manager::reload(root)?;
        manager::enable(root, services)
    }
}

/// The accounts of `service` and its custodian, each with its private directory.
pub(super) fn accounts(service: Service) -> [(String, PathBuf); 2] {
    [
        (service.user(), service.state()),
        (service.custody_account(), service.custody_root()),
    ]
}

/// Let the program that is to be installed, whose release was accepted as `digest`, do this run with
/// the same arguments. It checks everything again, from root's own copy of it.
fn hand_over(root: &Path, program: &[u8], digest: [u8; 32], held: fs::File) -> Result<()> {
    use std::io::BufRead;
    let path = within(root, &installer());
    replace(&path, program, 0o755, 0)?;
    drop(held);
    rtk_env::log::note!(
        Info,
        rtk_env::log::Step::Process,
        "the program that is to be installed goes on with the installation"
    );
    let ran = std::process::Command::new(&path)
        .args(std::env::args_os().skip(1))
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            // Its last line is what this run ends with; the rest is for whoever watches.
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
    if let Ok(_lock) = lock(root)
        && undo(root)?.is_none()
    {
        remove(&path)?;
        if read_receipt(root)?.is_none() {
            let _ = fs::remove_dir(within(root, Path::new(PREFIX)));
        }
    }
    let (status, last) = ran?;
    super::handed_back(status, &last, || {
        Ok(read_receipt(root)?.is_some_and(|receipt| {
            receipt.progress == Progress::Complete
                && receipt.files.get(&executable()) == Some(&hex(digest))
        }))
    })
}

/// The way back from an upgrade, on disk while there is one.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Undo {
    /// The installation that was whole before it.
    old: Receipt,
}

fn undo_path(root: &Path) -> PathBuf {
    within(root, &Path::new(STATE).join("undo.json"))
}

fn undo(root: &Path) -> Result<Option<Undo>> {
    match read_root_owned(&undo_path(root), MAX_FILE) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| Error::malformed("the record of an unfinished upgrade")),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Delete [`Undo`], and only then what it would have gone back to.
fn give_up_undo(root: &Path) -> Result<()> {
    remove(&undo_path(root))?;
    // Nothing is left for it to finish. It may be the program that runs now, whose file can go too.
    remove(&within(root, &installer()))?;
    rtk_crypto::private_fs::sync_directory(within(root, Path::new(STATE)))?;
    rtk_env::failpoint!("install.undo_given_up")
        .map_err(|_| Error::refused(Outcome::Failed, "installation interrupted at its end"))?;
    forget(root)
}

/// Stop `services`, save everything `old` consists of, and write [`Undo`] once all of it is on the
/// disk. Nothing of the installation changes here.
fn prepare(root: &Path, old: &Receipt, services: &BTreeSet<Service>) -> Result<()> {
    let point = |name: &str| {
        rtk_env::failpoint!(name)
            .map_err(|_| Error::refused(Outcome::Failed, "saving the previous version"))
    };
    save(root, old)?;
    point("install.files_saved")?;
    if root == Path::new("/") {
        manager::stop(root, services)?;
    }
    save_state(root, services)?;
    point("install.stores_saved")?;
    manager::settle_disk(&saved_state(root))?;
    let bytes = serde_json::to_vec_pretty(&Undo { old: old.clone() })
        .map_err(|_| Error::malformed("installation receipt"))?;
    replace(&undo_path(root), &bytes, 0o600, 0)?;
    point("install.undo_written")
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

/// Bring an upgrade that did not finish to one of its ends (see the tables above).
fn settle(root: &Path) -> Result<Settled> {
    let live = root == Path::new("/");
    let undo = undo(root)?.ok_or_else(|| Error::malformed("no unfinished upgrade"))?;
    let current =
        read_receipt(root)?.ok_or_else(|| Error::denied("the installation receipt is missing"))?;
    let services = current.services()?;
    if current == undo.old {
        give_up_undo(root)?;
        if live {
            manager::start(root, &services)?;
        }
        return Ok(Settled::Back);
    }
    let whole = |stay: &BTreeSet<Service>| {
        current.progress == Progress::Complete && stay.len() == services.len()
    };
    let mut stay = served(root, &services, &current.attempt)?;
    if live && !whole(&stay) {
        // One that is just starting may serve until it is stopped.
        manager::stop(root, &services)?;
        stay = served(root, &services, &current.attempt)?;
        if whole(&stay) {
            give_up_undo(root)?;
            manager::start(root, &services)?;
            return Ok(Settled::Kept);
        }
    }
    if whole(&stay) {
        give_up_undo(root)?;
        return Ok(Settled::Kept);
    }
    let back: BTreeSet<Service> = services.difference(&stay).copied().collect();
    go_back(root, &current, &undo.old, &back)?;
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
fn go_back(root: &Path, failed: &Receipt, old: &Receipt, back: &BTreeSet<Service>) -> Result<()> {
    let live = root == Path::new("/");
    let end = without(failed, old, back)?;
    let whole = end == *old;
    eprintln!(
        "rtkd: putting the previous version back{}",
        if whole { "" } else { " for what did not start" }
    );
    let mut going = failed.clone();
    going.progress = Progress::Installing;
    for (path, digest) in &old.files {
        going
            .previous
            .entry(path.clone())
            .or_default()
            .insert(digest.clone());
    }
    // From here on no service starts, also after a restart of the machine.
    write_receipt(root, &going)?;
    let point = |name: &str| {
        rtk_env::failpoint!(name)
            .map_err(|_| Error::refused(Outcome::Failed, "going back was interrupted"))
    };
    point("install.going_back")?;
    let kept = end.services()?;
    let added: BTreeSet<_> = back.difference(&kept).copied().collect();
    let returning: BTreeSet<_> = back.intersection(&kept).copied().collect();
    if !added.is_empty() {
        let _ = manager::disable(root, &added);
    }
    for path in failed.files.keys() {
        if !end.files.contains_key(path) {
            remove(&within(root, path))?;
        }
    }
    let own: BTreeSet<PathBuf> = returning
        .iter()
        .flat_map(|service| old.files_of(*service))
        .collect();
    let restored = || {
        old.files
            .iter()
            .filter(|(path, _)| whole || own.contains(*path))
    };
    for (path, _) in restored() {
        let target = within(root, path);
        let missing = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
        if path.starts_with(PREFIX) {
            match fs::rename(beside(root, path), &target) {
                // It was missing before the upgrade too, or is back already.
                Err(e) if missing(&e) => {}
                renamed => {
                    renamed?;
                    // On the disk before anything says that the previous version is back: `/opt`
                    // may be a file system of its own.
                    sync_parent(&target)?;
                }
            }
            continue;
        }
        match read_root_owned(&saved_file(root, path), MAX_FILE) {
            Ok(bytes) => replace(&target, &bytes, mode(path), 0)?,
            Err(Error::Io(e)) if missing(&e) => {}
            Err(e) => return Err(e),
        }
    }
    point("install.files_back")?;
    restore_state(root, &returning)?;
    credentials(
        root,
        &kept,
        operator_account(root, &end.operator)?,
        person_of(root, &end)?,
    )?;
    manager::reload(root)?;
    for service in &added {
        remove_service(root, failed, *service)?;
        let _ = fs::remove_dir(within(root, &service.directory()));
    }
    for service in &returning {
        // Accounts that only the new version has.
        let of = |receipt: &Receipt| {
            receipt
                .owned
                .get(&service.name())
                .map(|owned| owned.accounts.clone())
                .unwrap_or_default()
        };
        for account in of(failed).difference(&of(old)) {
            remove_account(root, account)?;
        }
    }
    for (path, digest) in restored() {
        match read_root_owned(&within(root, path), MAX_EXECUTABLE) {
            Ok(bytes) => {
                let actual = hex(rtk_crypto::sha256(&bytes));
                if actual == *digest {
                    continue;
                }
                // No saved copy and the failed build's file still here:
                // the previous installation was missing this file. Restore
                // that absence, never remove an administrator's edit.
                if failed.files.get(path) != Some(&actual) {
                    return Err(Error::denied(
                        "a file of the previous version did not come back; its stores are kept",
                    ));
                }
                let target = within(root, path);
                remove(&target)?;
                sync_parent(&target)?;
                rtk_env::log::note!(
                    Change,
                    rtk_env::log::Step::Process,
                    "removed a replacement for a previously missing installation file",
                    from = true,
                    to = false
                );
            }
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    point("install.stores_back")?;
    write_receipt(root, &end)?;
    point("install.old_receipt")?;
    give_up_undo(root)?;
    if live {
        manager::start(root, &kept)?;
    }
    Ok(())
}

/// Where a file below [`PREFIX`] is kept beside itself, as a link, while an upgrade can go back.
fn beside(root: &Path, path: &Path) -> PathBuf {
    let mut name = within(root, path).into_os_string();
    name.push(PREVIOUS);
    name.into()
}
const PREVIOUS: &str = ".previous";

/// Delete what [`beside`] kept, of whatever version it was.
fn forget_beside(root: &Path) -> Result<()> {
    let prefix = within(root, Path::new(PREFIX));
    let mut directories = vec![prefix.clone()];
    directories.extend(Service::all().map(|service| within(root, &service.directory())));
    for directory in directories {
        let entries = match fs::read_dir(&directory) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            entries => entries?,
        };
        for entry in entries {
            let entry = entry?;
            if entry.file_name().to_string_lossy().ends_with(PREVIOUS) {
                remove(&entry.path())?;
            }
        }
    }
    Ok(())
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
    if undo(root)?.is_some() {
        return Err(Error::denied(
            "an unfinished upgrade still needs what was saved",
        ));
    }
    forget_beside(root)?;
    remove_tree(&within(root, &Path::new(STATE).join("files")))?;
    remove_tree(&saved_state(root))
}

fn mode(path: &Path) -> u32 {
    let program = path.starts_with(PREFIX)
        && *path != super::agent_image()
        && path.extension().is_none_or(|extension| extension != "rce");
    if program || cfg!(target_os = "freebsd") && path.starts_with("/usr/local/etc/rc.d") {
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

fn save_state(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    remove_tree(&saved_state(root))?;
    mkdir(&saved_state(root), 0o700)?;
    for (state, copy) in stores(root, services) {
        if state.try_exists()? {
            manager::copy_tree(&state, &copy)?;
        }
    }
    Ok(())
}

/// Put each saved store in place of the one the failed version left. The saved one is moved, never
/// deleted, so that until it is in place it is still where the next run looks for it.
fn restore_state(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    for (state, copy) in stores(root, services) {
        if !copy.try_exists()? {
            continue;
        }
        remove_tree(&state)?;
        rtk_env::failpoint!("install.store_removed").map_err(|_| {
            Error::refused(Outcome::Failed, "going back interrupted between its stores")
        })?;
        match fs::rename(&copy, &state) {
            // Another file system: the copy stays whole until the receipt names the version it
            // belongs to, and is spare then.
            Err(e) if e.kind() == std::io::ErrorKind::CrossesDevices => {
                manager::copy_tree(&copy, &state)?;
                manager::settle_disk(&state)?;
            }
            renamed => {
                renamed?;
                sync_parent(&state)?;
            }
        }
    }
    Ok(())
}

/// The operator's credential for each service, readable by that account alone.
/// The one for the person's account is the same: whom the service hears is what the kernel says of
/// the caller.
pub(super) fn credentials(
    root: &Path,
    services: &BTreeSet<Service>,
    operator: u32,
    person: Option<u32>,
) -> Result<()> {
    mkdir(&within(root, Path::new(CREDENTIALS)), 0o700)?;
    mkdir(&within(root, Path::new(OPERATOR)), 0o755)?;
    for service in services {
        seed(root, *service, "link")?;
        if !service.credentials().contains(&"api") {
            continue;
        }
        let api = seed(root, *service, "api")?;
        let (_, token) = crate::api::bootstrap_token(api)?;
        let authorization = token.authorization_header();
        replace(
            &within(root, &operator_file(*service)),
            authorization.as_str().as_bytes(),
            0o600,
            operator,
        )?;
        let theirs = within(root, &person_file(*service));
        match person {
            Some(person) => replace(&theirs, authorization.as_str().as_bytes(), 0o600, person)?,
            None => remove(&theirs)?,
        }
    }
    manager::hand_over(root, services)
}

/// Keep what an upgrade replaces: programs beside themselves, the small files with the installer's
/// own state. A file that is missing has nothing to keep; this run puts it back.
fn save(root: &Path, old: &Receipt) -> Result<()> {
    forget(root)?;
    for path in old.files.keys() {
        let target = within(root, path);
        if path.starts_with(PREFIX) {
            match fs::hard_link(&target, beside(root, path)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                linked => {
                    linked?;
                    sync_parent(&target)?;
                }
            }
            continue;
        }
        match read_root_owned(&target, MAX_FILE) {
            Ok(bytes) => replace(&saved_file(root, path), &bytes, 0o600, 0)?,
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn sync_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        rtk_crypto::private_fs::sync_directory(parent)?;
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

/// The seed that `service` shares with its custodian, which an earlier run made.
fn held_seed(root: &Path, service: Service) -> Result<Zeroizing<[u8; 32]>> {
    let path = within(root, &credential_file(service, "link"));
    match read_root_owned(&path, 32).map(Zeroizing::new) {
        Ok(held) => Ok(Zeroizing::new(
            <[u8; 32]>::try_from(held.as_slice())
                .map_err(|_| Error::malformed("installed service credential"))?,
        )),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(super::not_installed_yet())
        }
        Err(e) => Err(e),
    }
}

/// Delete one service's accounts and state, after its units stopped.
fn remove_service(root: &Path, receipt: &Receipt, service: Service) -> Result<()> {
    if let Some(owned) = receipt.owned.get(&service.name()) {
        for account in &owned.accounts {
            remove_account(root, account)?;
        }
    }
    manager::take_back(root, service)?;
    for name in service.credentials() {
        remove(&within(root, &credential_file(service, name)))?;
    }
    remove(&within(root, &service.configured("import-device", "rce")))?;
    remove(&within(root, &person_file(service)))?;
    remove(&within(root, &operator_file(service)))
}

pub(super) fn remove_tree(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(fs::remove_dir_all(path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::denied("service state directory replaced")),
    }
}

/// Delete `user` with its private state and its sockets.
fn remove_account(root: &Path, user: &str) -> Result<()> {
    let state = within(root, &Path::new("/var/lib").join(user));
    check_path(
        state
            .parent()
            .ok_or_else(|| Error::malformed("service state parent"))?,
    )?;
    remove_tree(&state)?;
    remove_tree(&within(root, &Path::new(RUNTIME).join(user)))?;
    manager::delete_account(root, user)
}

/// Refuse to remove `paths` where another hand changed one of them.
fn unchanged<'a>(
    root: &Path,
    receipt: &Receipt,
    paths: impl Iterator<Item = &'a PathBuf>,
) -> Result<()> {
    for path in paths {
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
    Ok(())
}

/// Remove `services` with their state, keys and accounts. Every other service goes on, with all it
/// has. An interrupted removal is finished by the next run of the installer, whatever it is for.
pub fn remove_services(root: &Path, services: &BTreeSet<Service>) -> Result<()> {
    privilege(root)?;
    let _lock = lock(root)?;
    if undo(root)?.is_some() {
        eprintln!("rtkd: an earlier upgrade was cut off; settling that first");
        settle(root)?;
    }
    let mut receipt =
        read_receipt(root)?.ok_or_else(|| Error::refused(Outcome::NotFound, "installation"))?;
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
    unchanged(root, &receipt, files.iter())?;
    receipt.removing.extend(services.iter().map(|s| s.name()));
    write_receipt(root, &receipt)?;
    finish_removing(root, &mut receipt)
}

/// Do what the receipt says is being removed. From when it says so no such service starts.
fn finish_removing(root: &Path, receipt: &mut Receipt) -> Result<()> {
    let point = |name: &str| {
        rtk_env::failpoint!(name)
            .map_err(|_| Error::refused(Outcome::Failed, "a removal was interrupted"))
    };
    let going: BTreeSet<Service> = receipt
        .removing
        .iter()
        .map(|name| Service::parse(name))
        .collect::<Result<_>>()?;
    point("remove.recorded")?;
    manager::retire(root, &going)?;
    for service in &going {
        remove_service(root, receipt, *service)?;
        point("remove.stores_gone")?;
        for path in receipt.files_of(*service) {
            remove(&within(root, &path))?;
        }
        let _ = fs::remove_dir(within(root, &service.directory()));
        if *service == Service::Gateway {
            // Another gateway pins its own releases.
            for name in [
                "release-trust.rce",
                "release.db",
                "release.db-wal",
                "release.db-shm",
            ] {
                remove(&within(
                    root,
                    &Path::new(STATE).join(format!("gateway-{name}")),
                ))?;
            }
        }
    }
    manager::reload(root)?;
    point("remove.files_gone")?;
    for service in &going {
        receipt.forget(*service);
        rtk_env::log::note!(
            Info,
            rtk_env::log::Step::Process,
            "removed an installed service with its keys; the others go on"
        );
    }
    write_receipt(root, receipt)?;
    // Some systems stop what the services share with them.
    if root == Path::new("/") && receipt.progress == Progress::Complete {
        manager::start(root, &receipt.services()?)?;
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
    unchanged(
        root,
        &receipt,
        receipt.files.keys().chain(receipt.previous.keys()),
    )?;
    let mut removing = receipt.clone();
    removing.progress = Progress::Removing;
    write_receipt(root, &removing)?;
    manager::retire(root, &services)?;
    // The operator's account may be gone, and its session with it.
    if let Ok(operator) = super::installation::uid(&receipt.operator) {
        manager::stop_starter(operator)?;
    }
    for service in &services {
        remove_service(root, &receipt, *service)?;
    }
    manager::clear(root)?;
    for path in receipt.files.keys().chain(receipt.previous.keys()) {
        remove(&within(root, path))?;
    }
    forget_beside(root)?;
    remove(&within(root, &installer()))?;
    for service in &services {
        let _ = fs::remove_dir(within(root, &service.directory()));
    }
    let prefix = within(root, Path::new(PREFIX));
    if prefix.exists() {
        // Only what this installation put there was removed.
        let _ = fs::remove_dir(prefix);
    }
    for directory in [CREDENTIALS, OPERATOR] {
        remove_tree(&within(root, Path::new(directory)))?;
    }
    manager::reload(root)?;
    // The receipt goes last: until then a run started again finishes the removal. An unfinished
    // upgrade's copies hold keys, so they go before it.
    remove_tree(&within(root, Path::new(STATE)))?;
    remove(&within(root, Path::new(RECEIPT)))?;
    let configuration = within(root, Path::new(CONFIGURATION));
    // Anything an administrator added beside it stays.
    let _ = fs::remove_dir(configuration);
    Ok(())
}
