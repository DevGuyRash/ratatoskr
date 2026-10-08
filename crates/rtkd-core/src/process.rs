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
