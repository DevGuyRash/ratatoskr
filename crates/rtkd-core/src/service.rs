//! The system install (PRD §17.5, §20.1): one signed `rtkd` run by systemd on Linux, launchd on
//! macOS, rc.d on FreeBSD or the Windows service manager under separate service identities, so that a custodian
//! earns SC-2.
//!
//! This module owns the names and the unit text and stages them without privileges. `systemd`,
//! `macos` and `freebsd` hold what each system does its own way, under the same names. `install`
//! applies, upgrades and removes an installation as root; [`Installation`] is what a running
//! service reads back and verifies. Installed artifacts do not earn a class: a class needs the
//! live construction, verified by [`crate::custody`]'s service peer.
use crate::{
    Error, Result,
    process::{BridgePlatform, ProcessRole},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
mod elsewhere;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub use elsewhere::remote_custodian;
#[cfg(target_os = "macos")]
mod app_sandbox;
#[cfg(any(target_os = "freebsd", all(test, unix)))]
pub(crate) mod enclosure;
#[cfg(target_os = "freebsd")]
mod freebsd;
mod launchd;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod plain;
mod rcd;
#[cfg(target_os = "freebsd")]
use freebsd as manager;
#[cfg(target_os = "freebsd")]
pub use freebsd::require_enclosed;
#[cfg(target_os = "macos")]
use macos as manager;
#[cfg(target_os = "linux")]
use systemd as manager;
#[cfg(target_os = "linux")]
mod systemd;

#[cfg(target_os = "linux")]
pub mod container;

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
mod install;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
mod installation;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
pub use install::{SystemInstaller, remove_services, uninstall};
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
pub(crate) use installation::configuration;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
pub(crate) use installation::credential_file;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
use installation::record_file;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
pub use installation::{Access, Installation, administered, adopt, credential, own_installer};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) mod windows_acl;
#[cfg(windows)]
mod windows_install;
#[cfg(target_os = "linux")]
pub use container::await_custodian;
#[cfg(all(target_os = "linux", feature = "cell-hypervisor"))]
pub(crate) use installation::veiled_programs;
#[cfg(target_os = "macos")]
pub(crate) use macos::STILL_REACHES_THE_KEYS;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use plain::{await_custodian, notify_ready};
#[cfg(target_os = "linux")]
pub use systemd::notify_ready;
#[cfg(windows)]
pub(crate) use windows::leave_token;
#[cfg(windows)]
pub use windows::{
    Access, Installation, LAUNCHER, administered, adopt, credential, launcher_socket, notify_ready,
    open_token, own_installer, run_as_service, stop_requested,
};
#[cfg(windows)]
pub(crate) use windows::{agent_image, credential_file};
#[cfg(windows)]
use windows::{configuration, record_file};
#[cfg(windows)]
pub use windows_install::{SystemInstaller, remove_services, uninstall};

/// A missing marker or a complete marker from another attempt permits rollback.
/// On an inconclusive read, leave the receipt, stores and undo record intact.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn read_served(
    services: &BTreeSet<Service>,
    attempt: &str,
    open: impl Fn(Service) -> std::io::Result<std::fs::File>,
) -> Result<BTreeSet<Service>> {
    use std::io::Read;
    let mut served = BTreeSet::new();
    for &service in services {
        let mut mark = String::new();
        let read = match open(service) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            result => result.and_then(|file| file.take(17).read_to_string(&mut mark)),
        };
        if read.is_err() || mark.len() != 16 || !mark.bytes().all(|b| b.is_ascii_hexdigit()) {
            rtk_env::log::note!(
                Refused,
                rtk_env::log::Step::Process,
                "cannot determine whether a service started, preserving the installation",
                read_failed = read.is_err()
            );
            read?;
            return Err(Error::malformed("service start marker"));
        }
        if mark == attempt {
            served.insert(service);
        }
    }
    Ok(served)
}

/// What to tell a person that whoever administers the computer has to do with the installed `rtkd`:
/// who, what they do, the arguments, and what follows.
macro_rules! administrator {
    ($does:literal, $arguments:literal, $rest:literal) => {
        if cfg!(windows) {
            concat!(
                "an administrator",
                $does,
                "`\"%ProgramFiles%\\Ratatoskr\\rtkd.exe\" ",
                $arguments,
                "` in an elevated command prompt",
                $rest
            )
        } else {
            concat!(
                "root",
                $does,
                "`sudo /opt/ratatoskr/rtkd ",
                $arguments,
                "`",
                $rest
            )
        }
    };
}
pub(crate) use administrator;

/// The gateway follows its own authenticated release log (§25 B2).
#[derive(Clone, Debug)]
pub struct GatewayRelease {
    pub executable: PathBuf,
    pub release: PathBuf,
    pub trust: Option<PathBuf>,
}

/// Where the installed executable lives: root-owned, so that no service or agent identity can
/// replace what runs.
pub const PREFIX: &str = "/opt/ratatoskr";
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
fn gateway_program() -> PathBuf {
    Path::new(PREFIX).join("rtk-gateway")
}
/// Root-owned configuration, signed records and the installation receipt.
pub const CONFIGURATION: &str = "/etc/ratatoskr";
/// The user unit of the starter (§17.5). It runs in the session of an account that enables it, as
/// that account, and never by the installation's own doing.
pub const STARTER_UNIT: &str = "rtkd-starter.service";
/// What the name of every custodian's account begins with (§17.5). Each has one of its own, so that
/// one that was taken over reaches nothing of another.
pub const CUSTODIAN_USER: &str = "rtk-custodian";
/// The §17.5 row a system install's custodian constructs, as `rtk_labels::platform` names it.
pub const CONSTRUCTION: &str = if cfg!(windows) {
    rtk_labels::platform::WINDOWS_SERVICE_ACCOUNT
} else if cfg!(target_os = "macos") {
    rtk_labels::platform::MACOS_SERVICE_IDENTITY
} else if cfg!(target_os = "freebsd") {
    rtk_labels::platform::FREEBSD_SERVICE_IDENTITY
} else {
    rtk_labels::platform::LINUX_SERVICE_IDENTITY
};
/// Where the services' sockets are. macOS and FreeBSD have no `/run` and empty `/var/run` at every start,
/// where a service without privileges could not make its directory again.
#[cfg(not(windows))]
const RUNTIME: &str = if cfg!(any(target_os = "macos", target_os = "freebsd")) {
    "/var/lib/rtk-run"
} else {
    "/run"
};

/// What an installation without a sandbox launcher answers whoever needs a machine.
#[cfg(any(target_os = "macos", target_os = "freebsd", windows))]
const NO_AGENT_IMAGE: &str = "this installation has no image to confine agents in: save one as the operator guide says, and run the installer again with --agent-image";
/// Where the sandbox launcher takes orders ([`crate::sandbox::launcher`]).
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub fn launcher_socket() -> PathBuf {
    Path::new(RUNTIME)
        .join("rtk-launcher")
        .join("launcher.sock")
}
/// The saved image of the machines it starts, with the agents' programs in it.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "freebsd"
))]
pub(crate) fn agent_image() -> PathBuf {
    Path::new(PREFIX).join("agent-image.tar")
}

/// A service that runs an endpoint, and so has a custodian of its own: the member's endpoint, or
/// a bridge or gateway with its own principal (§17.6). Each custodian admits one of these users.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Service {
    Endpoint,
    Bridge(BridgePlatform),
    Gateway,
}
impl Service {
    pub fn name(self) -> String {
        match self {
            Self::Endpoint => "endpoint".into(),
            Service::Gateway => "gateway".into(),
            Self::Bridge(platform) => format!("bridge-{}", platform.as_str()),
        }
    }
    pub fn parse(name: &str) -> Result<Self> {
        if name == "gateway" {
            return Ok(Self::Gateway);
        }
        if name == "endpoint" {
            return Ok(Self::Endpoint);
        }
        let platform = name
            .strip_prefix("bridge-")
            .ok_or_else(|| Error::malformed("installed service name"))?;
        match ProcessRole::parse(&["bridge".into(), platform.into()])? {
            ProcessRole::Bridge(platform) => Ok(Self::Bridge(platform)),
            _ => Err(Error::malformed("installed service name")),
        }
    }
    /// The service's dedicated system user.
    pub fn user(self) -> String {
        format!("rtk-{}", self.name())
    }
    pub fn unit(self) -> String {
        match self {
            Self::Endpoint => "rtkd-run.service".into(),
            Service::Gateway => "rtkd-gateway.service".into(),
            Self::Bridge(_) => format!("rtkd-{}.service", self.name()),
        }
    }
    pub fn custodian_unit(self) -> String {
        match self {
            Self::Endpoint => "rtkd-custodian.service".into(),
            Service::Gateway => "rtkd-custodian-gateway.service".into(),
            Self::Bridge(_) => format!("rtkd-custodian-{}.service", self.name()),
        }
    }
    /// The names this system's service manager knows the service and its custodian by.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn label(self) -> String {
        if cfg!(target_os = "freebsd") {
            self.rcd_name()
        } else {
            self.launchd_label()
        }
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    fn custodian_label(self) -> String {
        if cfg!(target_os = "freebsd") {
            self.custodian_rcd_name()
        } else {
            self.custodian_launchd_label()
        }
    }
    /// The operator reaches a gateway only through its own management
    /// socket. It has no daemon API or operator seed.
    pub(crate) fn credentials(self) -> &'static [&'static str] {
        match self {
            Self::Gateway => &["link"],
            _ => &["link", "api"],
        }
    }
    /// The dedicated system user of the custodian that serves it.
    pub fn custody_account(self) -> String {
        format!("{CUSTODIAN_USER}-{}", self.name())
    }
    /// What only this service runs: the program its units name, the init of its veiled cells and
    /// the record of what the build earns. So one service can stay at the version before, or be
    /// removed, while nothing of another changes.
    #[cfg(not(windows))]
    pub fn directory(self) -> PathBuf {
        Path::new(PREFIX).join(self.name())
    }
    #[cfg(not(windows))]
    pub fn program(self) -> PathBuf {
        self.directory().join("rtkd")
    }
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "freebsd"
    ))]
    fn conformance(self) -> PathBuf {
        self.directory().join("conformance.rce")
    }
    /// T-CELL's init, beside the program that starts it (§7.11).
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "freebsd"
    ))]
    #[cfg_attr(not(feature = "cell-hypervisor"), allow(dead_code))]
    pub(crate) fn cell_init(self) -> PathBuf {
        self.directory().join(crate::ops::daemon::CELL_INIT)
    }
    /// The service's private state.
    #[cfg(not(windows))]
    pub fn state(self) -> PathBuf {
        Path::new("/var/lib").join(self.user())
    }
    /// The local API socket its operator reaches it by.
    #[cfg(not(windows))]
    pub fn api_socket(self) -> PathBuf {
        Path::new(RUNTIME).join(self.user()).join("rtkd.sock")
    }
    /// The socket on which it takes in the starter its operator runs ([`crate::agent::starter`]).
    #[cfg(not(windows))]
    pub fn starter_socket(self) -> PathBuf {
        Path::new(RUNTIME).join(self.user()).join("starter.sock")
    }
    /// The directory the keys of the custodian that serves it are under: private to that
    /// custodian's account, and what a client observes to verify that they are.
    #[cfg(not(windows))]
    pub fn custody_root(self) -> PathBuf {
        Path::new("/var/lib").join(self.custody_account())
    }
    /// The state of the custodian that serves it.
    #[cfg(not(windows))]
    pub fn custodian_state(self) -> PathBuf {
        self.custody_root()
    }
    /// The one socket that custodian takes its client's calls on.
    #[cfg(not(windows))]
    pub fn custodian_socket(self) -> PathBuf {
        Path::new(RUNTIME)
            .join(self.custody_account())
            .join("control.sock")
    }
    /// Every service an installation can have.
    pub fn all() -> impl Iterator<Item = Self> {
        [Self::Endpoint, Self::Gateway]
            .into_iter()
            .chain(BridgePlatform::ALL.map(Self::Bridge))
    }
    /// The service whose private state `directory` is.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "freebsd"
    ))]
    pub(crate) fn of_state(directory: &Path) -> Option<Self> {
        Self::all()
            .find(|service| directory == service.state() || directory == service.custodian_state())
    }
    /// For a keeper under the service account. Separate from the operator socket.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) fn keeper_socket(self) -> PathBuf {
        // A pipe has an access list of its own and needs no directory.
        #[cfg(windows)]
        return self.api_socket().with_file_name("keeper.sock");
        #[cfg(not(windows))]
        self.api_socket()
            .with_file_name("private")
            .join("keeper.sock")
    }

    /// The administrator's activation list, independent of the operator's session.
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    pub(crate) fn agent_programs(self) -> Result<Option<Vec<u8>>> {
        record_file(&self.configured("agents", "toml"))
    }

    /// Only a dedicated workspace below directories the administrator controls.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub(crate) fn check_agent_workspace(self, directory: &Path) -> Result<()> {
        self.check_workspace_of(directory, rtk_ipc::current_user_id())
    }
    /// The same, asked by root about the service's `account`.
    #[cfg(any(target_os = "linux", target_os = "freebsd"))]
    pub(crate) fn check_workspace_of(self, directory: &Path, account: u32) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        crate::config::check_agent_directory(directory)?;
        installation::check_path(
            directory
                .parent()
                .ok_or_else(|| Error::denied("agent workspace"))?,
        )?;
        let metadata = std::fs::symlink_metadata(directory)?;
        if !metadata.is_dir()
            || metadata.uid() != account
            || metadata.mode() & 0o077 != 0
            || [
                self.state(),
                self.api_socket().with_file_name(""),
                PathBuf::from(CONFIGURATION),
                PathBuf::from(PREFIX),
            ]
            .iter()
            .any(|private| crate::agent::overlaps(directory, private))
        {
            return Err(Error::denied(
                "a separate private workspace owned by the endpoint service is required",
            ));
        }
        Ok(())
    }

    /// Its operator-provisioned files in [`CONFIGURATION`].
    #[cfg(not(windows))]
    pub fn configured(self, kind: &str, extension: &str) -> PathBuf {
        Path::new(CONFIGURATION).join(format!("{kind}-{}.{extension}", self.name()))
    }
}

/// How a run ended that the program to be installed made. Its last line, `last`, says why it failed;
/// one that ended well has to be what is `installed` now.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn handed_back(
    status: std::process::ExitStatus,
    last: &str,
    installed: impl FnOnce() -> Result<bool>,
) -> Result<()> {
    use rtk_types::Outcome;
    let said = last
        .split_once(": ")
        .and_then(|(outcome, reason)| Some((outcome.parse::<Outcome>().ok()?, reason)));
    if let (false, Some((outcome, reason))) = (status.success(), said) {
        return Err(Error::Explained {
            outcome,
            reason: reason.to_owned(),
        });
    }
    if !last.is_empty() {
        eprintln!("{last}");
    }
    if !status.success() {
        return Err(Error::refused(
            Outcome::Failed,
            "the program that was to be installed ended before it was done; run the installer again",
        ));
    }
    if !installed()? {
        return Err(Error::refused(
            Outcome::Failed,
            "the program that was to be installed did not install itself; the previous version is unchanged",
        ));
    }
    Ok(())
}

/// Do `act` for each of `services`, whatever becomes of the others, and end with the first error.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn each(services: &BTreeSet<Service>, act: impl Fn(Service) -> Result<()>) -> Result<()> {
    let ends: Vec<_> = services.iter().map(|service| act(*service)).collect();
    ends.into_iter().collect()
}

/// Only public trust history leaves the installer's private directory. The same installation
/// supplies every service, including bridges, and replaces this file with the executable.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn release_history(channel: &rtk_kt::ReleaseChannel) -> Result<Vec<u8>> {
    let history = channel
        .history()
        .map_err(|e| Error::refused(rtk_types::HasOutcome::outcome(&e), "release history"))?;
    rtk_codec::to_vec(&history).map_err(|_| Error::malformed("release history"))
}

pub(crate) fn monitor_channel(state: &Path) -> Result<Option<rtk_kt::channel::MonitorChannel>> {
    use rtk_kt::channel::MonitorChannel;
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    if Service::of_state(state).is_some() || {
        #[cfg(windows)]
        let path = rtk_crypto::private_fs::canonical(state)?;
        #[cfg(not(windows))]
        let path = state.canonicalize()?;
        Service::of_state(&path).is_some()
    } {
        return configuration(Service::Endpoint, "release-history")?
            .map(|bytes| {
                let history = rtk_codec::from_slice(&bytes)
                    .map_err(|_| Error::malformed("installed release history"))?;
                Ok(MonitorChannel::System(std::sync::Arc::new(history)))
            })
            .transpose();
    }
    Ok(Some(MonitorChannel::Database(state.join("release.db"))))
}

/// The service administrator's broker pin is independent of the user daemon and KT material.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn feed_broker(
    service: Service,
) -> Result<Option<crate::endpoint::RemoteBrokerProvision>> {
    configuration(service, "broker")?
        .map(|bytes| crate::endpoint::decode_remote_provision(&bytes))
        .transpose()
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn partner_list(
    service: Service,
) -> Result<Option<rtk_proto::Signed<rtk_sdk::PartnerList>>> {
    configuration(service, "partner-orgs")?
        .map(|bytes| crate::partners::decode(&bytes))
        .transpose()
}

/// What the administrator pinned for the custodian of `service` to check a named key with (§7.6,
/// §17.5): the root of its org, from the broker's connection, and the log, each as the installer
/// put it there. `None` where the installation was given no such connection. One that runs its own
/// broker is its own authority and log, and has nothing independent to pin.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn key_pins(service: Service) -> Result<Option<rtk_custodian::KeyPins>> {
    let (Some(broker), Some(log)) = (
        configuration(service, "broker")?,
        configuration(service, "kt-trust")?,
    ) else {
        return Ok(None);
    };
    let broker: crate::endpoint::RemoteBrokerProvision =
        rtk_codec::from_slice(&broker).map_err(|_| Error::malformed("remote broker"))?;
    let log =
        crate::decode_trust_bundle(&log).map_err(|outcome| Error::refused(outcome, "log trust"))?;
    crate::connection::recipient_pins(&broker, log).map(Some)
}

/// Where root keeps the admission of `service`'s confirming device. In containers `/etc` is the
/// image's, so it is on the volume that every service's container has ([`container::ADMINISTERED`]).
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn import_device_file(service: Service) -> PathBuf {
    let place = service.configured("import-device", "rce");
    #[cfg(target_os = "linux")]
    if let (volume, Some(name)) = (Path::new(container::ADMINISTERED), place.file_name())
        && volume.is_dir()
    {
        return volume.join(name);
    }
    place
}

/// Public admission for this service alone. The device is ordinarily admitted
/// after both processes start, so read the administrator's file on every decision.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn import_device(
    service: Service,
) -> Result<Option<rtk_custodian::ingest::ImportDevice>> {
    #[cfg(target_os = "freebsd")]
    let admitted = configuration(service, "import-device")?;
    #[cfg(not(target_os = "freebsd"))]
    let admitted = record_file(&import_device_file(service))?;
    admitted
        .map(|bytes| {
            rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("installed import device"))
        })
        .transpose()
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn set_import_device(
    service: Service,
    device: Option<&rtk_custodian::ingest::ImportDevice>,
) -> Result<()> {
    let path = import_device_file(service);
    #[cfg(unix)]
    use install::remove;
    #[cfg(windows)]
    use windows_install::remove;
    let Some(device) = device else {
        return remove(&path);
    };
    let bytes = rtk_codec::to_vec(device).map_err(crate::ops::domain)?;
    #[cfg(unix)]
    return install::replace(&path, &bytes, 0o644, 0);
    #[cfg(windows)]
    windows_install::replace(&path, &bytes, windows_install::PUBLIC)
}

/// What the person's recovery code says their backups are sealed to, as the administrator gave it
/// for `service` (§7.9). Nothing here knows the signer in force: the administrator vouches for it,
/// and the daemon checks it.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
pub(crate) fn backup_key(
    service: Service,
) -> Result<Option<rtk_proto::Signed<rtk_identity::BackupKeyBinding>>> {
    configuration(service, "backup-key")?
        .map(|bytes| rtk_codec::from_slice(&bytes).map_err(|_| Error::malformed("backup key")))
        .transpose()
}

/// What an installer keeps of a broker file: the broker's pins, and the trust in its log where the
/// file is the connection file that the broker's operator hands out. Such a file names both.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn given_broker(
    bytes: Vec<u8>,
    service: Service,
    supplying_log: bool,
    held: impl FnOnce(&Path) -> Result<Option<Vec<u8>>>,
) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
    let Some(connection) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| rtk_sdk::provision::Connection::from_toml(text).ok())
    else {
        crate::endpoint::decode_remote_provision(&bytes)?;
        if !supplying_log && held(&service.configured("kt-trust", "rce"))?.is_none() {
            rtk_env::log::note!(
                Warn,
                rtk_env::log::Step::Process,
                "installing a separate broker pin without supplied or retained trust in its key log"
            );
            let name = service.name();
            eprintln!(
                "rtkd: warning: {name} has no key log pin for this broker. Introductions and independent device checks need --kt-trust {name}=FILE or --broker {name}=connection.toml."
            );
        }
        return Ok((bytes, None));
    };
    Ok((
        rtk_codec::to_vec(&connection.broker).map_err(crate::ops::domain)?,
        Some(rtk_codec::to_vec(&connection.kt).map_err(crate::ops::domain)?),
    ))
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn not_installed_yet() -> Error {
    Error::refused(
        rtk_types::Outcome::NotFound,
        "install this service first, then pair it with a custodian on another machine",
    )
}

/// What an installer keeps of the text `rtkd recovery backup-key` printed, after it told the
/// administrator which code that is: an agent may have changed the file, and only the person can
/// tell.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    windows
))]
fn given_backup_key(printed: &[u8]) -> Result<Vec<u8>> {
    let binding = crate::recovery::printed_backup_key(printed)?;
    eprintln!(
        "rtkd: backups of principal {} will open with the code that `rtkd recovery backup-key` or `backup-code` named {}. If it named another, run this again with the right file",
        binding.statement.principal,
        crate::recovery::backup_key_name(&binding.statement.key),
    );
    rtk_codec::to_vec(&binding).map_err(crate::ops::domain)
}

/// What generated units need to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemInstallRequest {
    /// The absolute path of the installed program. Each service's units run the link to it in the
    /// directory of that service beside it ([`Service::program`]).
    pub executable: PathBuf,
    /// The installed services; the endpoint is always one.
    pub services: BTreeSet<Service>,
    /// Whether T-CELL's init is installed, whose machines the custodians then start (§7.11).
    pub cells: bool,
    /// Whether a sandbox launcher is installed, which starts the machines agents are confined in.
    pub launcher: bool,
    /// The account whose agents a message wakes. Only rc.d's scripts name it.
    pub operator: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallFile {
    pub relative_path: PathBuf,
    pub text: String,
    /// The one service it is for.
    pub service: Option<Service>,
}
/// The generated text: units, accounts and directories relative to `/etc`, launchd's definitions
/// relative to `/Library`, or rc.d's scripts relative to `/usr/local/etc/rc.d`.
#[derive(Clone, Debug)]
pub struct SystemInstall {
    pub files: Vec<InstallFile>,
}

/// Directives every service shares. The endpoint and the bridges launch confined runs, a bridge
/// only ones that mount a bound adapter, in unprivileged user namespaces, which mount their own
/// `/proc` and bind `/usr`; the kernel refuses both while parts of the service's own are masked, so
/// only the custodian also takes the directives that mask them.
const HARDENING: &str = "UMask=0077\nRestartSec=2s\nKillMode=control-group\nTimeoutStartSec=120s\nTimeoutStopSec=20s\nLimitCORE=0\nNoNewPrivileges=true\nCapabilityBoundingSet=\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nRestrictSUIDSGID=true\nLockPersonality=true\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n";
const CUSTODIAN_HARDENING: &str = "ProtectKernelTunables=true\nProtectKernelLogs=true\nProtectControlGroups=true\nProtectProc=invisible\nRestrictNamespaces=true\n";

/// A custodian that starts no veiled cell needs neither the kernel's files nor KVM.
const NO_CELLS: &str = "ProtectKernelModules=true\n";
/// T-CELL boots the running kernel's own image, which is among its modules, under KVM.
const CELLS: &str = "SupplementaryGroups=kvm\n";

/// Every unit is started again however its process ends: one ends cleanly to serve an identity it
/// was just given (§4.2), and a local caller's `daemon stop` does not keep it down. Stopping a
/// service for good is the administrator's, with `systemctl stop`.
struct Unit<'a> {
    description: String,
    dependencies: String,
    user: &'a str,
    command: String,
    state: String,
    runtime: String,
    credentials: String,
    hardening: &'a str,
}
impl Unit<'_> {
    fn text(&self) -> String {
        let Self {
            description,
            dependencies,
            user,
            command,
            state,
            runtime,
            credentials,
            hardening,
        } = self;
        format!(
            "[Unit]\nDescription=Ratatoskr {description}\n{dependencies}After=network-online.target nss-lookup.target\nWants=network-online.target\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=notify\nNotifyAccess=main\nUser={user}\nGroup={user}\nExecStart={command}\nStateDirectory={state}\nStateDirectoryMode=0700\nRuntimeDirectory={runtime}\nRuntimeDirectoryMode=0711\nRestart=always\n{credentials}{HARDENING}{hardening}\n[Install]\nWantedBy=multi-user.target\n"
        )
    }
}

fn credential_line(name: &str, service: Service) -> String {
    format!(
        "LoadCredential={name}:{CONFIGURATION}/credentials/{}.{name}\n",
        service.name()
    )
}

/// The program that the units of `service` run, beside the installed `executable`.
fn program(executable: &str, service: Service) -> String {
    let (directory, name) = executable.rsplit_once('/').unwrap_or(("", executable));
    format!("{directory}/{}/{name}", service.name())
}

/// The executable's path, once `request` is one that can be installed.
fn checked(request: &SystemInstallRequest) -> Result<&str> {
    let executable = request
        .executable
        .to_str()
        .ok_or_else(|| Error::malformed("service executable"))?;
    // The generated unit always names a Unix executable, even when staged on Windows.
    if !executable.starts_with('/')
        || executable.len() > 4096
        || !executable
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
        || executable.split('/').any(|part| part == "..")
    {
        return Err(Error::malformed(
            "service executable must be an absolute literal path",
        ));
    }
    if !request.services.contains(&Service::Endpoint) {
        return Err(Error::malformed("a system install includes the endpoint"));
    }
    if !cfg!(feature = "voice")
        && request
            .services
            .contains(&Service::Bridge(BridgePlatform::Voice))
    {
        return Err(Error::absent(
            "the voice bridge is not built into this daemon",
        ));
    }
    Ok(executable)
}

impl SystemInstall {
    /// What this platform's service manager reads.
    pub fn native(request: &SystemInstallRequest) -> Result<Self> {
        if cfg!(target_os = "macos") {
            Self::launchd(request, cfg!(signed_services))
        } else if cfg!(target_os = "freebsd") {
            Self::rcd(request)
        } else {
            Self::systemd(request)
        }
    }
    /// `sandboxed`: whether this build carries the signed programs that start each service in the
    /// App Sandbox.
    pub fn launchd(request: &SystemInstallRequest, sandboxed: bool) -> Result<Self> {
        let executable = checked(request)?;
        if request.cells {
            return Err(Error::absent("a veiled cell needs Linux"));
        }
        Ok(Self {
            files: launchd::definitions(executable, &request.services, request.launcher, sandboxed),
        })
    }
    pub fn rcd(request: &SystemInstallRequest) -> Result<Self> {
        let executable = checked(request)?;
        if request.cells {
            return Err(Error::absent("a veiled cell needs Linux"));
        }
        Ok(Self {
            files: rcd::definitions(executable, &request.services, &request.operator)?,
        })
    }
    pub fn systemd(request: &SystemInstallRequest) -> Result<Self> {
        let executable = checked(request)?;
        let mut files = Vec::new();
        let custodian_hardening = [
            CUSTODIAN_HARDENING,
            if request.cells { CELLS } else { NO_CELLS },
        ]
        .concat();
        for service in &request.services {
            let (name, user) = (service.name(), service.user());
            let account = service.custody_account();
            let program = program(executable, *service);
            let mut users = format!(
                "u {account} - \"Ratatoskr custodian of {name}\" /var/lib/{account}\nu {user} - \"Ratatoskr {name}\" /var/lib/{user}\n"
            );
            if request.cells {
                // Most distributions make it; whoever is in it may open `/dev/kvm`.
                users.push_str("g kvm -\n");
            }
            files.push(InstallFile {
                relative_path: format!("sysusers.d/ratatoskr-{name}.conf").into(),
                text: users,
                service: Some(*service),
            });
            files.push(InstallFile {
                relative_path: Path::new("systemd/system").join(service.custodian_unit()),
                text: Unit {
                    description: format!("custodian of the {name} service"),
                    dependencies: String::new(),
                    user: &account,
                    command: format!("{program} custodian --service {name}"),
                    state: account.clone(),
                    runtime: account.clone(),
                    credentials: credential_line("link", *service),
                    hardening: &custodian_hardening,
                }
                .text(),
                service: Some(*service),
            });
            let custodian = service.custodian_unit();
            files.push(InstallFile {
                relative_path: Path::new("systemd/system").join(service.unit()),
                text: Unit {
                    description: format!("{name} service"),
                    dependencies: format!("Requires={custodian}\nAfter={custodian}\n"),
                    user: &user,
                    command: match service {
                        Service::Endpoint => format!("{program} run --service"),
                        Service::Gateway => format!("{program} gateway-service"),
                        Service::Bridge(platform) => {
                            format!("{program} bridge {} --service", platform.as_str())
                        }
                    },
                    state: user.clone(),
                    runtime: user.clone(),
                    credentials: service
                        .credentials()
                        .iter()
                        .map(|name| credential_line(name, *service))
                        .collect(),
                    hardening: "",
                }
                .text(),
                service: Some(*service),
            });
        }
        files.push(InstallFile {
            relative_path: Path::new("systemd/user").join(STARTER_UNIT),
            text: format!(
                "[Unit]\nDescription=Ratatoskr starter of the agents that messages wake\nConditionPathExists={executable}\nStartLimitIntervalSec=0\n\n[Service]\nExecStart={executable} agent-starter\nRestart=always\nRestartSec=2s\nTimeoutStopSec=20s\n\n[Install]\nWantedBy=default.target\n"
            ),
            service: None,
        });
        Ok(Self { files })
    }
    /// Stage the text for review. Never overwrites and never follows a symlink: the caller
    /// selects a new directory. Nothing is activated.
    pub fn write(&self, target: &Path) -> Result<Vec<PathBuf>> {
        if target.exists() {
            return Err(Error::denied("installation target must be new"));
        }
        let parent = target
            .parent()
            .ok_or_else(|| Error::malformed("install target"))?;
        let stage = tempfile::Builder::new()
            .prefix("rtkd-install-")
            .tempdir_in(parent)?;
        for file in &self.files {
            let path = stage.path().join(&file.relative_path);
            std::fs::create_dir_all(
                path.parent()
                    .ok_or_else(|| Error::malformed("unit directory"))?,
            )?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o644);
            }
            let mut output = options.open(path)?;
            output.write_all(file.text.as_bytes())?;
            output.sync_all()?;
        }
        std::fs::rename(stage.path(), target)?;
        Ok(self
            .files
            .iter()
            .map(|f| target.join(&f.relative_path))
            .collect())
    }
}
