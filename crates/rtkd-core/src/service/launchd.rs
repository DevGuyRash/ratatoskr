//! The launchd daemons of a macOS system install (PRD §17.5 "macOS, system install"), as text.
//!
//! launchd has neither systemd's `LoadCredential=` nor its `RuntimeDirectory=`: the installer hands
//! each service its seeds in a directory of its own below [`HANDED`], and makes its other
//! directories (`macos`). What a definition holds is static text and the checked path of the
//! executable, so nothing in it needs escaping.
use super::{InstallFile, Service, program};
use crate::kept_small::LOG_FILE;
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

/// The name launchd knows the sandbox launcher by, and the one of each operator's starter.
pub(super) const LAUNCHER: &str = "org.ratatoskr.rtkd-launcher";
pub(super) const STARTER: &str = "org.ratatoskr.rtkd-starter";

/// The starter in the session of whoever logs in. It ends at once for everybody but the operator, and
/// starts again only when it failed, as it does once an upgrade replaced it.
fn starter(executable: &str) -> InstallFile {
    InstallFile {
        relative_path: format!("LaunchAgents/{STARTER}.plist").into(),
        text: format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{STARTER}</string>\n<key>ProgramArguments</key><array><string>{executable}</string><string>agent-starter</string></array>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>5</integer>\n<key>ExitTimeOut</key><integer>20</integer>\n</dict></plist>\n"
        ),
        service: None,
    }
}

struct Daemon<'a> {
    label: String,
    user: &'a str,
    group: &'a str,
    home: PathBuf,
    arguments: Vec<&'a str>,
    /// Its signed starter changes to the account itself, because macOS ends a sandboxed program that
    /// launchd starts under another account than root's (`packaging/macos/start.rs`).
    sandboxed: bool,
}
impl Daemon<'_> {
    fn file(&self, service: Option<Service>) -> InstallFile {
        InstallFile {
            relative_path: format!("LaunchDaemons/{}.plist", self.label).into(),
            text: self.text(),
            service,
        }
    }
    /// Started at every start of the machine and again however its process ends, as the systemd
    /// units are. No core of it is dumped. launchd's own limit of 256 open files is too low for a
    /// service with several stores and connections, and only `Interactive` keeps macOS from slowing
    /// down a process that others wait for.
    fn text(&self) -> String {
        let Self {
            label,
            user,
            group,
            home,
            arguments,
            sandboxed,
        } = self;
        let account = if *sandboxed {
            String::new()
        } else {
            format!(
                "<key>UserName</key><string>{user}</string>\n<key>GroupName</key><string>{group}</string>\n"
            )
        };
        let arguments: String = arguments
            .iter()
            .map(|argument| format!("<string>{argument}</string>"))
            .collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>{label}</string>\n<key>ProgramArguments</key><array>{arguments}</array>\n{account}<key>EnvironmentVariables</key><dict><key>CREDENTIALS_DIRECTORY</key><string>{}</string><key>HOME</key><string>{}</string><key>{LOG_FILE}</key><string>{}</string></dict>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>ThrottleInterval</key><integer>5</integer>\n<key>ExitTimeOut</key><integer>20</integer>\n<key>ProcessType</key><string>Interactive</string>\n<key>Umask</key><integer>63</integer>\n<key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer><key>NumberOfFiles</key><integer>8192</integer></dict>\n<key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>\n<key>StandardErrorPath</key><string>{}</string>\n</dict></plist>\n",
            handed(label).display(),
            home.display(),
            log(label).display(),
            log(label).display(),
        )
    }
}

/// The definitions of `services` and their custodians, relative to `/Library`, with the operator's
/// starter and, if there is one, the sandbox launcher. `sandboxed` services are started by the
/// signed program of their account.
pub(super) fn definitions(
    executable: &str,
    services: &BTreeSet<Service>,
    launcher: bool,
    sandboxed: bool,
) -> Vec<InstallFile> {
    let mut files = vec![starter(executable)];
    if launcher {
        // Only root may register the services of `container` outside a session.
        files.push(
            Daemon {
                label: LAUNCHER.into(),
                user: "root",
                group: "wheel",
                home: "/var/root".into(),
                arguments: vec![executable, "sandbox-launcher"],
                sandboxed: false,
            }
            .file(None),
        );
    }
    for service in services {
        let (name, user) = (service.name(), service.user());
        let account = service.custody_account();
        let program = program(executable, *service);
        let started = |account: &str| match program.rsplit_once('/') {
            Some((directory, _)) if sandboxed => format!("{directory}/{account}"),
            _ => program.clone(),
        };
        let (program, custody) = (started(&user), started(&account));
        let mut own = vec![program.as_str()];
        match service {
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
                user: &account,
                group: &account,
                home: service.custodian_state(),
                arguments: vec![&custody, "custodian", "--service", &name],
                sandboxed,
            },
            Daemon {
                label: service.launchd_label(),
                user: &user,
                group: &user,
                home: service.state(),
                arguments: own,
                sandboxed,
            },
        ] {
            files.push(daemon.file(Some(*service)));
        }
    }
    files
}

/// What the program that starts one account's service in the App Sandbox is signed with.
pub struct SandboxStarter {
    /// The account, which is also the program's name.
    pub account: String,
    pub entitlements: String,
    pub information: String,
}

const PLIST: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n";

impl Service {
    /// What the sandbox leaves the service and its custodian: the network, and the files below that
    /// each needs. macOS wants real paths, without the links `/etc` and `/var`, and a directory to
    /// end in a slash. Sockets need a rule of their own beside the one for files. File permissions
    /// still decide within that.
    pub fn sandbox_starters(self) -> [SandboxStarter; 2] {
        let (user, custodian) = (self.user(), self.custody_account());
        let runtime = "/private/var/lib/rtk-run";
        let starter = |account: &str, label: String, reads: &[String], talks_to: &[String]| {
            let read = [
                "/opt/ratatoskr/".to_owned(),
                "/private/etc/ratatoskr/".into(),
                // Each service checks that the definitions launchd starts it by are unchanged.
                "/Library/LaunchDaemons/".into(),
                "/Library/LaunchAgents/".into(),
            ];
            let write = [
                format!("/private/var/lib/{account}/"),
                format!("{runtime}/{account}/"),
                format!("{runtime}/rtk-launcher/launcher.sock"),
                format!("/private{}", log(&label).display()),
            ];
            let list = |access: &str, paths: [&[String]; 2]| {
                let paths: String = paths
                    .concat()
                    .iter()
                    .map(|path| format!("<string>{path}</string>\n"))
                    .collect();
                format!(
                    "<key>com.apple.security.temporary-exception.files.absolute-path.{access}</key><array>\n{paths}</array>\n"
                )
            };
            let path = |path: &String| format!("(subpath \"{}\")", path.trim_end_matches('/'));
            let own: String = write[..2].iter().map(path).collect();
            let others: String = write[2..3].iter().chain(talks_to).map(path).collect();
            SandboxStarter {
                entitlements: format!(
                    "{PLIST}<key>com.apple.security.app-sandbox</key><true/>\n<key>com.apple.security.network.client</key><true/>\n<key>com.apple.security.network.server</key><true/>\n{}{}<key>com.apple.security.temporary-exception.sbpl</key><array>\n<string>(allow network-bind network-inbound network-outbound {own})</string>\n<string>(allow network-outbound {others})</string>\n</array>\n</dict></plist>\n",
                    list("read-only", [&read, reads]),
                    list("read-write", [&write, talks_to]),
                ),
                information: format!(
                    "{PLIST}<key>CFBundleIdentifier</key><string>org.ratatoskr.{account}</string>\n<key>CFBundleName</key><string>{account}</string>\n<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>\n</dict></plist>\n"
                ),
                account: account.to_owned(),
            }
        };
        [
            // The service looks whether its custodian's directory is private, and calls it.
            starter(
                &user,
                self.launchd_label(),
                &[format!("/private/var/lib/{custodian}/")],
                // The custodian makes the sockets of its sessions while it runs, in directories whose
                // names nobody knows before. It decides at each of them whom it answers.
                &[format!("{runtime}/{custodian}/")],
            ),
            starter(&custodian, self.custodian_launchd_label(), &[], &[]),
        ]
    }
}
