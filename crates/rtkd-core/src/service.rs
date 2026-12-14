//! Reviewable systemd/sysusers/tmpfiles installation (§17.5). Generation is unprivileged;
//! apply/uninstall require an explicit root invocation. Installed artifacts do not earn classes:
//! the classifier still requires authenticated live service identity and confinement evidence.
use crate::{Error, Result, process::ProcessRole};
use std::{
    collections::BTreeSet,
    io::Write,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SystemInstallRequest {
    pub executable: PathBuf,
    pub roles: Vec<ProcessRole>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct InstallFile {
    pub relative_path: PathBuf,
    pub text: String,
}
#[derive(Clone, Debug)]
pub struct SystemInstall {
    pub files: Vec<InstallFile>,
    #[cfg(target_os = "linux")]
    request: SystemInstallRequest,
}
fn identity(role: ProcessRole) -> String {
    if role == ProcessRole::Run {
        "rtk-endpoint".into()
    } else {
        format!("rtk-{}", role.name())
    }
}
impl SystemInstall {
    /// Install accounts, private state directories and service units, then enable services.
    /// `/` activates them with systemd; an alternate root stages an offline image and enables
    /// its units without contacting the host's service manager. Never invokes sudo or prompts.
    pub fn apply(&self, root: &Path) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux::apply(self, root)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            Err(Error::absent(
                "system service installation on this platform",
            ))
        }
    }

    /// Remove only an installation with this plan's receipt and unchanged owned unit files.
    /// Stops services before removing their state and dedicated accounts.
    pub fn uninstall(&self, root: &Path) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            linux::uninstall(self, root)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            Err(Error::absent(
                "system service uninstallation on this platform",
            ))
        }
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
        Ok(Self {
            files,
            #[cfg(target_os = "linux")]
            request: request.clone(),
        })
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

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        process::{Command, Stdio},
    };
    const RECEIPT: &str = "etc/ratatoskr/install.json";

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
        Ok(())
    }
    // Privileged operations run only in administrator-owned directories. Reject writable
    // ancestors and symlinks before creating files or calling a system tool with that root.
    fn check_path(path: &Path) -> Result<()> {
        for ancestor in path.ancestors() {
            match fs::symlink_metadata(ancestor) {
                Ok(m) => {
                    if m.file_type().is_symlink()
                        || !m.is_dir()
                        || m.uid() != 0
                        || m.mode() & 0o022 != 0
                    {
                        // A sticky root-owned /tmp is safe as an ancestor of a private root.
                        if !(ancestor == Path::new("/tmp")
                            && m.uid() == 0
                            && m.mode() & 0o1000 != 0)
                        {
                            return Err(Error::denied(
                                "installation requires root-owned non-writable directories",
                            ));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
    fn validate(plan: &SystemInstall) -> Result<()> {
        if plan.files != SystemInstall::generate(&plan.request)?.files {
            return Err(Error::denied("modified installation plan"));
        }
        Ok(())
    }
    fn mkdir(path: &Path) -> Result<()> {
        check_path(path)?;
        fs::create_dir_all(path)?;
        check_path(path)
    }
    fn create(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
        mkdir(
            path.parent()
                .ok_or_else(|| Error::malformed("install file parent"))?,
        )?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::File::open(
            path.parent()
                .ok_or_else(|| Error::malformed("install file parent"))?,
        )?
        .sync_all()?;
        Ok(())
    }
    fn tool(name: &str, arguments: &[std::ffi::OsString]) -> Result<()> {
        let status = Command::new(format!("/usr/bin/{name}"))
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(Error::refused(
                rtk_types::Outcome::Failed,
                "system installation tool failed; installation receipt retained for cleanup",
            ));
        }
        Ok(())
    }
    fn account_exists(root: &Path, file: &str, name: &str) -> Result<bool> {
        let path = root.join("etc").join(file);
        match fs::read_to_string(path) {
            Ok(text) => Ok(text
                .lines()
                .any(|line| line.split(':').next() == Some(name))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
    fn units(plan: &SystemInstall) -> Vec<std::ffi::OsString> {
        plan.request
            .roles
            .iter()
            .map(|role| format!("rtkd-{}.service", role.name()).into())
            .collect()
    }
    fn systemctl(root: &Path, action: &str, names: &[std::ffi::OsString]) -> Result<()> {
        let mut args = Vec::new();
        if root != Path::new("/") {
            args.extend(["--root".into(), root.as_os_str().to_owned()]);
        }
        args.push(action.into());
        args.extend_from_slice(names);
        tool("systemctl", &args)
    }
    pub(super) fn apply(plan: &SystemInstall, root: &Path) -> Result<()> {
        privilege(root)?;
        validate(plan)?;
        check_path(&root.join("etc"))?;
        // All conflicts are checked before the first mutation. Existing accounts are never
        // adopted: an uninstall must not delete an account or state it did not create.
        for role in &plan.request.roles {
            let user = identity(*role);
            if account_exists(root, "passwd", &user)? || account_exists(root, "group", &user)? {
                return Err(Error::denied("system service account already exists"));
            }
            for directory in [
                root.join("var/lib").join(&user),
                root.join("run").join(&user),
            ] {
                if fs::symlink_metadata(directory).is_ok() {
                    return Err(Error::denied("service state already exists"));
                }
            }
        }
        for path in plan
            .files
            .iter()
            .map(|file| root.join("etc").join(&file.relative_path))
            .chain([root.join(RECEIPT)])
        {
            check_path(
                path.parent()
                    .ok_or_else(|| Error::malformed("install file parent"))?,
            )?;
            if fs::symlink_metadata(path).is_ok() {
                return Err(Error::denied("system installation file already exists"));
            }
        }
        let receipt = serde_json::to_vec(&plan.request)
            .map_err(|_| Error::malformed("installation receipt"))?;
        // Publish ownership before external effects, so a failed tool invocation is removable.
        create(&root.join(RECEIPT), &receipt, 0o600)?;
        for file in &plan.files {
            create(
                &root.join("etc").join(&file.relative_path),
                file.text.as_bytes(),
                0o644,
            )?;
        }
        tool(
            "systemd-sysusers",
            &[
                "--root".into(),
                root.as_os_str().to_owned(),
                root.join("etc/sysusers.d/ratatoskr.conf").into_os_string(),
            ],
        )?;
        tool(
            "systemd-tmpfiles",
            &[
                "--root".into(),
                root.as_os_str().to_owned(),
                "--create".into(),
                root.join("etc/tmpfiles.d/ratatoskr.conf").into_os_string(),
            ],
        )?;
        if root == Path::new("/") {
            systemctl(root, "daemon-reload", &[])?;
        }
        systemctl(root, "enable", &units(plan))?;
        if root == Path::new("/") {
            systemctl(root, "start", &units(plan))?;
            // `start` can succeed before a Type=simple process exits with a startup error.
            // Check every role individually: systemctl with several names succeeds if any
            // one is active, which would conceal a missing required custodian or endpoint.
            for unit in units(plan) {
                systemctl(root, "is-active", &[unit])?;
            }
        }
        Ok(())
    }
    pub(super) fn uninstall(plan: &SystemInstall, root: &Path) -> Result<()> {
        privilege(root)?;
        validate(plan)?;
        let receipt = root.join(RECEIPT);
        check_path(
            receipt
                .parent()
                .ok_or_else(|| Error::malformed("installation receipt"))?,
        )?;
        let metadata = fs::symlink_metadata(&receipt)?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 64 * 1024
        {
            return Err(Error::denied("untrusted installation receipt"));
        }
        let recorded: SystemInstallRequest = serde_json::from_slice(&fs::read(&receipt)?)
            .map_err(|_| Error::malformed("installation receipt"))?;
        if recorded != plan.request {
            return Err(Error::denied(
                "installation receipt does not match this plan",
            ));
        }
        for file in &plan.files {
            let path = root.join("etc").join(&file.relative_path);
            check_path(
                path.parent()
                    .ok_or_else(|| Error::malformed("install file parent"))?,
            )?;
            match fs::symlink_metadata(&path) {
                Ok(m)
                    if m.is_file()
                        && m.uid() == 0
                        && m.mode() & 0o022 == 0
                        && m.len() == file.text.len() as u64
                        && fs::read(&path)? == file.text.as_bytes() => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {} // interrupted install/uninstall
                _ => {
                    return Err(Error::denied(
                        "installed service file changed; preserve operator edits",
                    ));
                }
            }
        }
        if root == Path::new("/") {
            systemctl(root, "stop", &units(plan))?;
        }
        systemctl(root, "disable", &units(plan))?;
        for role in plan.request.roles.iter().rev() {
            let user = identity(*role);
            for directory in [
                root.join("var/lib").join(&user),
                root.join("run").join(&user),
            ] {
                check_path(
                    directory
                        .parent()
                        .ok_or_else(|| Error::malformed("service state parent"))?,
                )?;
                match fs::symlink_metadata(&directory) {
                    Ok(m) if m.is_dir() => fs::remove_dir_all(directory)?,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return Err(Error::denied("service state directory replaced")),
                }
            }
            if account_exists(root, "passwd", &user)? {
                tool(
                    "userdel",
                    &[
                        "--root".into(),
                        root.as_os_str().to_owned(),
                        user.clone().into(),
                    ],
                )?;
            }
            if account_exists(root, "group", &user)? {
                tool(
                    "groupdel",
                    &["--root".into(), root.as_os_str().to_owned(), user.into()],
                )?;
            }
        }
        for file in &plan.files {
            match fs::remove_file(root.join("etc").join(&file.relative_path)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        fs::remove_file(receipt)?;
        if root == Path::new("/") {
            systemctl(root, "daemon-reload", &[])?;
        }
        Ok(())
    }
}
