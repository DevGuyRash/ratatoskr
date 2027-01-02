use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

/// Whether this process is somebody else's program that carries the endpoint as a library.
static EMBEDDED: AtomicBool = AtomicBool::new(false);

/// Say that this process is not `rtkd` (PRD §17.5, "Library"). Its own executable then never
/// stands in for `rtkd`: it is neither started with `rtkd`'s arguments nor installed as a service.
pub fn embed() {
    EMBEDDED.store(true, Ordering::Relaxed);
}

/// The executable that serves the daemon's process roles: the one that is running. A host program
/// of the library has none, so what needs a separate process is refused in it.
pub(crate) fn program() -> Result<PathBuf> {
    if EMBEDDED.load(Ordering::Relaxed) {
        return Err(Error::Explained {
            outcome: rtk_types::Outcome::CapabilityAbsent,
            reason: "this program carries Ratatoskr as a library and has no process for that: ask a running daemon"
                .into(),
        });
    }
    Ok(std::env::current_exe()?)
}

/// SHA-256 of a file as large as an executable, read in pieces.
pub(crate) fn file_digest(mut file: std::fs::File) -> Result<[u8; 32]> {
    use std::io::Read;
    let mut hash = rtk_crypto::Sha256Stream::new();
    let mut piece = vec![0; 1024 * 1024];
    loop {
        match file.read(&mut piece)? {
            0 => return Ok(hash.finish()),
            read => hash.update(&piece[..read]),
        }
    }
}

/// A sandboxed service on macOS may write temporary files only where `TMPDIR` says.
/// Winsock loads providers under SystemRoot. Role scratch directories
/// need a writable temporary root after clearing the rest of the environment.
pub fn child_environment() -> impl Iterator<Item = (&'static str, OsString)> {
    #[cfg(windows)]
    {
        std::env::var_os("SystemRoot")
            .map(|root| ("SystemRoot", root))
            .into_iter()
            .chain([("TMP", std::env::temp_dir().into_os_string())])
            .chain(std::env::var_os(rtk_ipc::door::DOOR).map(|path| (rtk_ipc::door::DOOR, path)))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("TMPDIR")
            .map(|directory| ("TMPDIR", directory))
            .into_iter()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    std::iter::empty()
}

/// Closed platform names prevent unit-name, command and role-identity injection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BridgePlatform {
    Email,
    Slack,
    Github,
    Discord,
    Sms,
    Teams,
    Voice,
    Matrix,
    Telegram,
}
impl BridgePlatform {
    pub const ALL: [Self; 9] = [
        Self::Email,
        Self::Slack,
        Self::Github,
        Self::Discord,
        Self::Sms,
        Self::Teams,
        Self::Voice,
        Self::Matrix,
        Self::Telegram,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Github => "github",
            Self::Discord => "discord",
            Self::Sms => "sms",
            Self::Teams => "teams",
            Self::Voice => "voice",
            Self::Matrix => "matrix",
            Self::Telegram => "telegram",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProcessRole {
    Run,
    Custodian,
    Broker,
    Bridge(BridgePlatform),
    ExtHost,
    Authority,
    Witness,
    Verifier,
}
impl ProcessRole {
    pub fn name(self) -> String {
        match self {
            Self::Run => "run".into(),
            Self::Custodian => "custodian".into(),
            Self::Broker => "broker".into(),
            Self::Bridge(p) => format!("bridge-{}", p.as_str()),
            Self::ExtHost => "ext-host".into(),
            Self::Authority => "authority".into(),
            Self::Witness => "witness".into(),
            Self::Verifier => "verifier".into(),
        }
    }
    pub fn argv(self) -> Vec<OsString> {
        match self {
            Self::Bridge(p) => vec!["bridge".into(), p.as_str().into()],
            _ => vec![self.name().into()],
        }
    }
    pub fn parse(args: &[String]) -> Result<Self> {
        match args {
            [role] => match role.as_str() {
                "run" => Ok(Self::Run),
                "custodian" => Ok(Self::Custodian),
                "broker" => Ok(Self::Broker),
                "ext-host" => Ok(Self::ExtHost),
                "authority" => Ok(Self::Authority),
                "witness" => Ok(Self::Witness),
                "verifier" => Ok(Self::Verifier),
                _ => Err(Error::malformed("process role")),
            },
            [role, platform] if role == "bridge" => {
                let platform = match platform.as_str() {
                    "email" => BridgePlatform::Email,
                    "slack" => BridgePlatform::Slack,
                    "github" => BridgePlatform::Github,
                    "discord" => BridgePlatform::Discord,
                    "sms" => BridgePlatform::Sms,
                    "teams" => BridgePlatform::Teams,
                    "voice" => BridgePlatform::Voice,
                    "matrix" => BridgePlatform::Matrix,
                    "telegram" => BridgePlatform::Telegram,
                    _ => return Err(Error::malformed("bridge platform")),
                };
                Ok(Self::Bridge(platform))
            }
            _ => Err(Error::malformed("process role arguments")),
        }
    }
}

/// Bind a managed role to its expected parent before starting threads or loading keys.
/// Checking the supplied PID also closes the window where the parent died before child entry.
#[cfg(target_os = "linux")]
pub fn prepare_managed_child(expected_parent: u32) -> Result<()> {
    prepare_child_process(true)?;
    if expected_parent <= 1 || nix::unistd::getppid().as_raw() as u32 != expected_parent {
        return Err(Error::absent("managed parent exited before child entry"));
    }
    Ok(())
}

/// Opened messages and keys are in the memory of every role. The image of a crashed process would
/// keep them in a file that no burn reaches, so none is written. Only the soft limit falls: a
/// program that this one starts can raise its own again.
#[cfg(unix)]
pub fn without_core_dumps() -> Result<()> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    getrlimit(Resource::RLIMIT_CORE)
        .and_then(|(_, hard)| setrlimit(Resource::RLIMIT_CORE, 0, hard))
        .map_err(|_| Error::absent("core dump suppression"))
}

/// An installed custodian's process starts under systemd, not under a parent that prepared it:
/// no core dump of it is written, and no process of its own user can trace it or read its memory.
#[cfg(target_os = "linux")]
pub fn prepare_service() -> Result<()> {
    use nix::sys::{
        prctl,
        resource::{Resource, setrlimit},
    };
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(|_| Error::absent("core dump suppression"))?;
    prctl::set_dumpable(false).map_err(|_| Error::absent("process inspection suppression"))
}

/// The same on FreeBSD, where one setting keeps from both (`procctl(2)`, `PROC_TRACE_CTL`).
#[cfg(target_os = "freebsd")]
pub fn prepare_service() -> Result<()> {
    rustix::process::set_dumpable_behavior(None, rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| Error::absent("process inspection suppression"))
}

/// Give up every global name for good (`cap_enter(2)`): paths, addresses, other processes. What is
/// open stays usable.
#[cfg(target_os = "freebsd")]
pub(crate) fn enter_capability_mode() -> Result<()> {
    capsicum::enter().map_err(|_| Error::absent("this kernel has no capability mode"))?;
    in_capability_mode()
}
/// Whether the kernel says that this process is in it.
#[cfg(target_os = "freebsd")]
pub(crate) fn in_capability_mode() -> Result<()> {
    if capsicum::sandboxed() {
        Ok(())
    } else {
        Err(Error::absent("this process is not in capability mode"))
    }
}

/// Called only in a fresh binary entry, before a runtime or key loading. Both role and sandbox
/// re-execs use this home for inherited-descriptor and parent-lifetime handling.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_child_process(parent_death_signal: bool) -> Result<()> {
    use nix::{
        sys::{
            prctl,
            resource::{Resource, setrlimit},
            signal::Signal,
        },
        unistd,
    };
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(Error::absent(
            "child entry requires one thread before Tokio",
        ));
    }
    if parent_death_signal {
        let parent = unistd::getppid();
        prctl::set_pdeathsig(Signal::SIGKILL).map_err(|_| Error::absent("parent lifetime"))?;
        if unistd::getppid() != parent {
            return Err(Error::absent("parent exited during child entry"));
        }
    }
    setrlimit(Resource::RLIMIT_CORE, 0, 0).map_err(|_| Error::absent("core dump suppression"))?;
    let entries = std::fs::read_dir("/proc/self/fd")?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;
    for name in entries {
        if let Some(fd) = name
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|fd| *fd > 2)
        {
            // The descriptor used by read_dir is already closed after collection.
            match unistd::close(fd) {
                Ok(()) | Err(nix::errno::Errno::EBADF) => {}
                Err(_) => return Err(Error::absent("inherited descriptors")),
            }
        }
    }
    Ok(())
}
