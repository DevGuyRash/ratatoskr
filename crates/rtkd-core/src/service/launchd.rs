//! The launchd daemons of a macOS system install (PRD §17.5 "macOS, system install"), as text.
//!
//! launchd has neither systemd's `LoadCredential=` nor its `RuntimeDirectory=`: the installer hands
//! each service its seeds in a directory of its own below [`HANDED`], and makes its other
//! directories (`macos`). What a definition holds is static text and the checked path of the
//! executable, so nothing in it needs escaping.
use super::{InstallFile, Service};
use std::{collections::BTreeSet, path::PathBuf};

/// The seeds each service reads, in a directory for each reader.
pub(super) const HANDED: &str = "/etc/ratatoskr/handed";
/// What the services say on standard error, one file for each.
pub(super) const LOGS: &str = "/var/log/ratatoskr";

impl Service {
    /// The name launchd knows the service by.
    pub fn launchd_label(self) -> String {
        label(&self.unit())
    }
    /// The name launchd knows its custodian by.
    pub fn custodian_launchd_label(self) -> String {
        label(&self.custodian_unit())
    }
}
fn label(unit: &str) -> String {
    format!("org.ratatoskr.{}", unit.trim_end_matches(".service"))
}

/// Where the seeds of the process labelled `label` are.
pub(super) fn handed(label: &str) -> PathBuf {
    PathBuf::from(HANDED).join(label)
}
pub(super) fn log(label: &str) -> PathBuf {
    PathBuf::from(LOGS).join(format!("{label}.log"))
}

struct Daemon<'a> {
    label: String,
    user: &'a str,
    home: PathBuf,
    arguments: Vec<&'a str>,
}
impl Daemon<'_> {
    /// Started at every start of the machine and again however its process ends, as the systemd
    /// units are. No core of it is dumped. launchd's own limit of 256 open files is too low for a
    /// service with several stores and connections, and only `Interactive` keeps macOS from slowing
    /// down a process that others wait for.
    fn text(&self) -> String {
        let Self {
            label,
            user,
            home,
            arguments,
        } = self;
        let arguments: String = arguments
            .iter()
            .map(|argument| format!("<string>{argument}</string>"))
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{label}</string>\n<key>ProgramArguments</key><array>{arguments}</array>\n<key>UserName</key><string>{user}</string>\n<key>GroupName</key><string>{user}</string>\n<key>EnvironmentVariables</key><dict><key>CREDENTIALS_DIRECTORY</key><string>{}</string><key>HOME</key><string>{}</string></dict>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>5</integer>\n<key>ExitTimeOut</key><integer>20</integer>\n<key>ProcessType</key><string>Interactive</string>\n<key>Umask</key><integer>63</integer>\n<key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer><key>NumberOfFiles</key><integer>8192</integer></dict>\n<key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>\n<key>StandardErrorPath</key><string>{}</string>\n</dict></plist>\n",
            handed(label).display(),
            home.display(),
            log(label).display(),
        )
    }
}

/// The definitions of `services` and their custodians, relative to `/Library/LaunchDaemons`.
pub(super) fn definitions(executable: &str, services: &BTreeSet<Service>) -> Vec<InstallFile> {
    let mut files = Vec::new();
    for service in services {
        let (name, user) = (service.name(), service.user());
        let mut own = vec![executable];
        match service {
            #[cfg(not(windows))]
            Service::Gateway => own.push("gateway-service"),
            Service::Endpoint => own.push("run"),
            Service::Bridge(platform) => own.extend(["bridge", platform.as_str()]),
        }
        if service.name() != "gateway" {
            own.push("--service");
        }
        for daemon in [
            Daemon {
                label: service.custodian_launchd_label(),
                user: service.custody_account(),
                home: service.custodian_state(),
                arguments: vec![executable, "custodian", "--service", &name],
            },
            Daemon {
                label: service.launchd_label(),
                user: &user,
                home: service.state(),
                arguments: own,
            },
        ] {
            files.push(InstallFile {
                relative_path: format!("{}.plist", daemon.label).into(),
                text: daemon.text(),
            });
        }
    }
    files
}
