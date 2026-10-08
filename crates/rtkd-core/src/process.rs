use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{ffi::OsString, path::PathBuf};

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
    Matrix,
    Telegram,
    Voice,
}
impl BridgePlatform {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Slack => "slack",
            Self::Github => "github",
            Self::Discord => "discord",
            Self::Sms => "sms",
            Self::Teams => "teams",
            Self::Matrix => "matrix",
            Self::Telegram => "telegram",
            Self::Voice => "voice",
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
                    "matrix" => BridgePlatform::Matrix,
                    "telegram" => BridgePlatform::Telegram,
                    "voice" => BridgePlatform::Voice,
                    _ => return Err(Error::malformed("bridge platform")),
                };
                Ok(Self::Bridge(platform))
            }
            _ => Err(Error::malformed("process role arguments")),
        }
    }
}

/// The same signed binary is re-executed for each role; no shell interpolation or ambient env.
#[derive(Clone, Debug)]
pub struct RoleCommand {
    pub executable: PathBuf,
    pub role: ProcessRole,
}
impl RoleCommand {
    pub fn new(executable: impl Into<PathBuf>, role: ProcessRole) -> Self {
        Self {
            executable: executable.into(),
            role,
        }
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
