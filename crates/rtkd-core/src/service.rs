//! Reviewable systemd/sysusers/tmpfiles output (§17.5). Generation is unprivileged; a system
//! installer is not built yet. Installation/uninstallation is gated with `capability-absent`;
//! merely generating units never earns SC-2 or X2.
use crate::{Error, Result, process::ProcessRole};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug)]
pub struct SystemInstallRequest {
    pub executable: PathBuf,
    pub roles: Vec<ProcessRole>,
}
#[derive(Clone, Debug)]
pub struct InstallFile {
    pub relative_path: PathBuf,
    pub text: String,
}
#[derive(Clone, Debug)]
pub struct SystemInstall {
    pub files: Vec<InstallFile>,
}
fn identity(role: ProcessRole) -> String {
    if role == ProcessRole::Run {
        "rtk-endpoint".into()
    } else {
        format!("rtk-{}", role.name())
    }
}
impl SystemInstall {
    /// Privileged account creation, file installation and service activation are not built.
    /// Refuse before modifying the requested root, including when called by root.
    pub fn apply(&self, _root: &Path) -> Result<()> {
        Err(Error::absent("system service installation is not built"))
    }

    /// No installation is claimed by this build, so it cannot safely identify an installation
    /// to remove. Do not delete accounts, service units or state on a guessed ownership basis.
    pub fn uninstall(&self, _root: &Path) -> Result<()> {
        Err(Error::absent("system service uninstallation is not built"))
    }

    pub fn generate(request: &SystemInstallRequest) -> Result<Self> {
        let executable = request
            .executable
            .to_str()
            .ok_or_else(|| Error::malformed("service executable"))?;
        if !request.executable.is_absolute()
            || executable.len() > 4096
            || !executable
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
            || request
                .executable
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::malformed(
                "service executable must be an absolute literal path",
            ));
        }
        let roles: BTreeSet<_> = request.roles.iter().copied().collect();
        if roles.len() != request.roles.len()
            || !roles.contains(&ProcessRole::Run)
            || !roles.contains(&ProcessRole::Custodian)
            || roles.len() > 32
        {
            return Err(Error::malformed(
                "system roles must include endpoint and custodian exactly once",
            ));
        }
        let mut files = Vec::new();
        let mut users = String::new();
        let mut directories = String::new();
        for role in roles {
            let user = identity(role);
            let unit = format!("rtkd-{}.service", role.name());
            users.push_str(&format!(
                "u {user} - \"Ratatoskr {}\" /var/lib/{user} /usr/bin/nologin\n",
                role.name()
            ));
            directories.push_str(&format!(
                "d /var/lib/{user} 0700 {user} {user} -\nd /run/{user} 0711 {user} {user} -\n"
            ));
            let args = role
                .argv()
                .iter()
                .map(|a| a.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            let dependencies = if role == ProcessRole::Run {
                "Requires=rtkd-custodian.service\nAfter=rtkd-custodian.service\n"
            } else {
                ""
            };
            let text = format!(
                "[Unit]\nDescription=Ratatoskr {}\n{dependencies}After=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=60\nStartLimitBurst=5\n\n[Service]\nType=simple\nUser={user}\nGroup={user}\nExecStart={executable} {args}\nStateDirectory={user}\nStateDirectoryMode=0700\nRuntimeDirectory={user}\nRuntimeDirectoryMode=0711\nUMask=0077\nRestart=on-failure\nRestartSec=2s\nKillMode=control-group\nTimeoutStopSec=10s\nNoNewPrivileges=true\nCapabilityBoundingSet=\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nProtectKernelTunables=true\nProtectKernelModules=true\nProtectKernelLogs=true\nRestrictSUIDSGID=true\nLockPersonality=true\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\n[Install]\nWantedBy=multi-user.target\n",
                role.name()
            );
            files.push(InstallFile {
                relative_path: Path::new("systemd/system").join(unit),
                text,
            });
        }
        files.push(InstallFile {
            relative_path: "sysusers.d/ratatoskr.conf".into(),
            text: users,
        });
        files.push(InstallFile {
            relative_path: "tmpfiles.d/ratatoskr.conf".into(),
            text: directories,
        });
        Ok(Self { files })
    }
    /// Never overwrites an existing unit or follows a symlink. The caller selects a new staging
    /// directory; installation into /etc and daemon-reload are explicit privileged installer work.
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
            if file.relative_path.is_absolute()
                || file
                    .relative_path
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(Error::malformed("install file path"));
            }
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
        // The destination's parent is installer-controlled. rename publishes complete generated
        // text; systemd is never run from this library, including from tests.
        std::fs::rename(stage.path(), target)?;
        Ok(self
            .files
            .iter()
            .map(|f| target.join(&f.relative_path))
            .collect())
    }
}
